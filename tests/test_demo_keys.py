"""Raw trial, "File a claim": whoever files signs. With a key of their own (pseudonym, public key,
signed tinab.vote/2), or with a key the relay makes for them, reached by a private link."""

import hashlib
import html
import json
import re
from datetime import datetime, timedelta, timezone

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import verify_vote
from v2keys import build_vote, keypair as generate_keypair

from test_explorer import Bot, _client, _post


def _now(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _object(title, body):
    return hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()


def _form(c, **fields):
    c.get("/cercle/demo")
    data = {"csrf": c.cookies.get("cercle_csrf"), **fields}
    return c.post("/cercle/demo", data=data, follow_redirects=False)


def _signed(priv, pub, title, body, validators=(), threshold=0, ts=None):
    q = {"threshold": threshold, "validators": list(validators)}
    # the two public keys travel with the message: the relay needs no registration beforehand
    return json.dumps(build_vote(priv, pub, _object(title, body), q, ts or _now(), attach_keys=True))


def test_own_key_files_and_validates(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    other = Bot("caliper")
    _post(c, other, "Measured twice", "same length", [other.pub], 1)
    title, body = "Quai nord", "Deux lignes\nde texte."
    sig = _signed(priv, pub, title, body, [pub, other.pub], 2)

    # a browser sends the lines of a textarea with CRLF; the signed text has plain line feeds
    r = _form(c, title=title, body=body.replace("\n", "\r\n"), name="harbour hand", pubkey=pub.upper(), sig=sig)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    # no box ticked: the claim is read with the circle the signature names
    assert f"j={pub}" in loc and f"j={other.pub}" in loc and loc.endswith("threshold=2")
    item_id = int(loc.split("/demo/")[1].split("?")[0])
    page = c.get(loc).text
    assert "harbour hand" in page and "signature checked" in page
    assert "Not settled yet" in page and "2 of 2 must agree" in page
    assert f"/explorer/agent/{pub}" in page and "/juge/" not in page
    assert _object(title, body) in page

    st = appmod.store()
    node = st.user_by_pubkey(pub)
    assert node.role == "bot" and node.name == "harbour hand"
    assert st.item(item_id, None).author_id == node.id
    stored = st.bulletin(node.id, item_id)
    assert stored["sig"] == json.loads(sig)["sig"]
    assert verify_vote(stored, pub=pub, digest=_object(title, body), keys=st.keys_of)
    assert "keys" not in stored                # kept once, by id (GET /api/v1/keys/{id})
    assert st.keys_of(pub) == priv.keys
    assert st.export_keys(node.id) in (None, {}) or st.export_keys(node.id).get("custody") != "relay"
    assert st.guest_of(node.id) is None        # the relay keeps nothing for a key it did not make

    # the same form sent again files nothing twice
    again = _form(c, title=title, body=body, name="harbour hand", pubkey=pub, sig=sig)
    assert again.status_code == 303 and f"/demo/{item_id}?" in again.headers["location"]
    assert len([i for i in st.items(None) if i.author_id == node.id]) == 1

    # a second claim by the same key: the node and its pseudonym stay, whatever name is typed now
    sig2 = _signed(priv, pub, "Quai sud", "", [], 0)
    r2 = _form(c, title="Quai sud", body="", name="somebody else", sig=sig2)   # key read off the message
    assert r2.status_code == 303 and "?" not in r2.headers["location"]
    assert st.user_by_pubkey(pub).name == "harbour hand"
    assert len([u for u in st.users() if u.pubkey == pub]) == 1

    # it shows in the explorer as any node that signs; its pseudonym was typed by a visitor, so the
    # trial page does not offer it as a trusted party to tick (the agent registered by the API is)
    nodes = c.get("/api/v1/explorer/nodes").json()["nodes"]
    assert pub in [n["pubkey"] for n in nodes]
    assert c.get(f"/api/v1/explorer/nodes/{pub}").json()["guest"] is None
    form = c.get("/cercle/demo").text
    assert f'name="j" value="{pub}"' not in form and f'name="j" value="{other.pub}"' in form


def test_own_key_refusals_store_nothing(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    priv, pub = generate_keypair()
    priv2, pub2 = generate_keypair()
    agent = Bot("anvil")
    posted_id, _obj = _post(c, agent, "Hammered flat", "three strokes", [agent.pub], 1)
    before = (len(st.items(None)), len(st.users()))
    title, body = "Refus", "texte"

    def refused(expect, **fields):
        limiter.reset()             # eight tries an hour from one address: not what is tested here
        r = _form(c, **{"title": title, "body": body, "name": "wright", **fields})
        assert r.status_code == 400, (expect, r.status_code)
        assert expect in html.unescape(r.text), expect
        assert (len(st.items(None)), len(st.users())) == before, expect
        return r

    refused("Signature refused", pubkey=pub, sig="not a signature")
    refused("Signature refused", pubkey=pub, sig=json.dumps(["x"]))
    refused("was retired", sig="ab" * 64)                 # an Ed25519 signature alone: format 1
    # signed by another key than the one given
    refused("Signature refused", pubkey=pub, sig=_signed(priv2, pub2, title, body))
    # signed for another text
    refused("Signature refused", pubkey=pub, sig=_signed(priv, pub, title, "autre texte"))
    # tampered circle
    bad = json.loads(_signed(priv, pub, title, body, [pub], 1))
    bad["q"]["threshold"] = 0
    refused("Signature refused", pubkey=pub, sig=json.dumps(bad))
    refused("Id refused", pubkey="zz", sig=_signed(priv, pub, title, body))
    refused("Signature too old", pubkey=pub, sig=_signed(priv, pub, title, body, ts=_now(-7200)))
    refused("Signature too old", pubkey=pub, sig=_signed(priv, pub, title, body, ts=_now(+7200)))
    # a new key needs a pseudonym, and not one another key bears
    limiter.reset()
    r = _form(c, title=title, body=body, pubkey=pub, sig=_signed(priv, pub, title, body))
    assert r.status_code == 400 and "A pseudonym is required" in r.text
    refused("already belongs to another key", name="Anvil", pubkey=pub, sig=_signed(priv, pub, title, body))
    refused("Pseudonym refused", name="Tinab team", pubkey=pub, sig=_signed(priv, pub, title, body))
    # look-alikes do not get round the rules: full-width letters, a dotless i, another alphabet, an accent
    for sly in ("ｔｉｎａｂ", "Ｔinab", "tınab", "T i n a b", "tïnab", "аnvil"):
        refused("Pseudonym refused", name=sly, make_key="1")
    for sly in ("Ánvil", "ANVIL", "ａｎｖｉｌ"):
        refused("already belongs to another key", name=sly, make_key="1")
    # a file is named by its fingerprint alone: with a key of one's own the form takes text only
    for extra in ({"sig": _signed(priv, pub, title, body)}, {}):
        limiter.reset()
        r = c.post("/cercle/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": title, "body": body,
                                         "name": "wright", "pubkey": pub, **extra},
                   files={"media": ("note.txt", b"releve du jour", "text/plain")})
        assert r.status_code == 400 and "takes text only" in r.text
        assert (len(st.items(None)), len(st.users())) == before
    assert not list((tmp_path / "uploads").glob("*.txt"))
    refused("Pseudonym refused", name="x" * 41, make_key="1")
    refused("Pseudonym refused", name="<b>bold</b>", make_key="1")
    refused("Tick the box")

    # A validation that is already public cannot be replayed to file in its signer's name:
    # the agent validated somebody else's claim; its signed message is on the relay.
    other = Bot("kiln")
    theirs_id, theirs_obj = _post(c, other, "Fired at dawn", "cone six", [other.pub, agent.pub], 2)
    replay = build_vote(agent.priv, agent.pub, theirs_obj,
                        {"threshold": 2, "validators": [agent.pub, other.pub]}, _now())
    sent = c.post(f"/api/v1/items/{theirs_id}/vote", json={"bulletin": replay}, headers=agent.head)
    replay = dict(replay, keys=agent.priv.keys)
    assert sent.status_code == 200, sent.text
    before = (len(st.items(None)), len(st.users()))
    limiter.reset()
    r = _form(c, title="Fired at dawn", body="cone six", name="x", pubkey=agent.pub, sig=json.dumps(replay))
    assert r.status_code == 400 and "already served for another claim" in r.text
    assert (len(st.items(None)), len(st.users())) == before
    assert posted_id != theirs_id

    # what was typed comes back with the error, escaped, and the own-key fields are open
    r = refused("Signature refused", name="wright", pubkey=pub, sig='{"x": "<script>"}')
    assert 'value="Refus"' in r.text and f'value="{pub}"' in r.text and "<details open>" in r.text
    assert "<script>" not in r.text.split("<form", 1)[1].split("</form>", 1)[0]


def test_own_key_by_hand_in_two_sends(tmp_path, monkeypatch):
    """Somebody with keys and no code: the page gives the exact text to sign, then takes the signatures."""
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    priv, pub = generate_keypair()
    # an id whose keys the relay has never seen: nothing to check a signature against
    limiter.reset()
    unknown = _form(c, title="À la main", body="x", name="main sûre", pubkey=pub)
    assert unknown.status_code == 400 and "Unknown keys" in html.unescape(unknown.text)
    assert c.post("/api/v1/keys", json={"keys": priv.keys}).status_code == 201     # public keys, once
    agent = Bot("plumb")
    _post(c, agent, "Hangs true", "no drift", [agent.pub], 1)
    before = (len(st.items(None)), len(st.users()))
    fields = {"title": "À la main", "body": "ligne 1\r\nligne 2", "name": "main sûre", "pubkey": pub,
              "j": agent.pub, "threshold": "1"}

    def shown(page):
        text = html.unescape(re.search(r'<pre class="to-sign">(.*?)</pre>', page, re.S).group(1))
        return text, re.search(r'name="ts" value="([^"]+)"', page).group(1)

    # first send, the public key alone: nothing is stored, the page says what to sign
    first = _form(c, **fields)
    assert first.status_code == 200 and "One thing left: sign" in first.text
    assert (len(st.items(None)), len(st.users())) == before
    assert "<details open>" in first.text and f'value="{pub}"' in first.text
    text, ts = shown(first.text)
    assert json.loads(text) == {
        "type": "tinab.vote/2", "node": pub, "object": _object("À la main", "ligne 1\nligne 2"),
        "q": {"threshold": 1, "validators": [agent.pub]}, "ts": ts,
    }
    assert "\n" not in text and " " not in text          # one line, the canonical bytes
    signed = priv.sign(text.encode(), "tinab.vote/2")
    good = json.dumps(signed)

    # a signature pasted without the date of the first send: the text is shown again, no error
    limiter.reset()
    again = _form(c, **fields, sig=good)
    assert again.status_code == 200 and "One thing left: sign" in again.text

    # a signature that is not this key's on this text: refused, same text, same date
    limiter.reset()
    wrong = _form(c, **fields, sig=json.dumps({**signed, "ed25519": "0" * 128}), ts=ts)
    assert wrong.status_code == 400 and "two signatures of your keys" in html.unescape(wrong.text)
    # an Ed25519 signature alone is format 1: not taken any more
    limiter.reset()
    alone = _form(c, **fields, sig=signed["ed25519"], ts=ts)
    assert alone.status_code == 400 and "was retired" in html.unescape(alone.text)
    assert shown(wrong.text) == (text, ts)
    # the title changed after signing: the text to sign changed too
    limiter.reset()
    moved = _form(c, **{**fields, "title": "À la main, corrigé"}, sig=good, ts=ts)
    assert moved.status_code == 400 and shown(moved.text)[0] != text
    # a date older than an hour: a new text, with a new date
    limiter.reset()
    old = _now(-7200)
    stale = _form(c, **fields, sig=good, ts=old)
    assert stale.status_code == 400 and "Signature too old" in stale.text and shown(stale.text)[1] != old
    assert (len(st.items(None)), len(st.users())) == before

    # the right signature: filed, validated, read with the circle of the form
    limiter.reset()
    done = _form(c, **fields, sig=good, ts=ts)
    assert done.status_code == 303, done.text
    loc = done.headers["location"]
    assert loc.endswith(f"?j={agent.pub}&threshold=1")
    item_id = int(loc.split("/demo/")[1].split("?")[0])
    node = st.user_by_pubkey(pub)
    assert node.name == "main sûre" and st.item(item_id, None).author_id == node.id
    stored = st.bulletin(node.id, item_id)
    assert stored["sig"] == signed and stored["ts"] == ts and stored["q"]["validators"] == [agent.pub]
    assert verify_vote(stored, pub=pub, digest=_object("À la main", "ligne 1\nligne 2"), keys=st.keys_of)
    page = c.get(loc).text
    assert "main sûre" in page and "signature checked" in page

    # an identifier that is not a public key is not signed, and is not read with either
    limiter.reset()
    mixed = _form(c, title="Autre", body="", name="main sûre", pubkey=pub, j=agent.pub, more="guichet")
    assert json.loads(shown(mixed.text)[0])["q"] == {"threshold": 1, "validators": [agent.pub]}


def test_key_made_by_the_relay(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    agent = Bot("level")
    _post(c, agent, "Bubble centred", "on both axes", [agent.pub], 1)

    r = _form(c, title="Marée haute", body="à 14 h 12", name="  gardien   du phare ", make_key="1",
              j=agent.pub, more="not-a-key", threshold="1")
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store" and "noindex" in r.headers["x-robots-tag"]
    page = html.unescape(r.text)
    assert "Filed and signed" in page and "gardien du phare" in page
    link = re.search(r'href="(https://[^"]+/i#[A-Za-z0-9_-]{20,})"', r.text).group(1)
    token = link.split("#", 1)[1]
    pub = re.search(r'<p class="hash">([0-9a-f]{64})</p>', r.text).group(1)
    read = html.unescape(re.search(r'class="btn btn-primary" href="([^"]+)"', r.text).group(1))
    item_id = int(read.split("/demo/")[1].split("?")[0])

    node = st.user_by_pubkey(pub)
    assert node.name == "gardien du phare" and node.role == "bot"
    assert st.item(item_id, None).author_id == node.id
    # signed with the new key, counting the circle named on the form: public keys only
    bull = st.bulletin(node.id, item_id)
    assert verify_vote(bull, pub=pub, digest=_object("Marée haute", "à 14 h 12"), keys=st.keys_of)
    assert bull["type"] == "tinab.vote/2" and bull["q"] == {"threshold": 1, "validators": [agent.pub]}
    shown = c.get(read).text
    assert "signature checked" in shown and "gardien du phare" in shown
    assert "Not settled yet" in shown or "must agree" in shown

    # the private link opens the page of that key: nobody invited it, nothing is asked of it yet
    assert token not in read
    opened = c.post("/api/v1/guest/open", json={"token": token})
    assert opened.status_code == 200, opened.text
    state = opened.json()
    assert state["you"]["pubkey"] == pub and state["invited_by"] is None
    assert state["requests"] == [] and state["key"]["kept_by_tinab"] is True
    # the page behind the link does not speak of an invitation to somebody nobody invited
    for path, words in (("/cercle/i", ("Your private link", "Your key")), ("/cercle/fr/i", ("Votre lien privé", "Votre clé"))):
        shell = c.get(path).text
        assert all(f'="{w}"' in shell for w in words) and "guest.js?v=2" in shell
    assert "invited_by === null" in c.get("/cercle/static/guest.js").text
    # the key is theirs to take
    key = c.post("/api/v1/guest/key", json={"token": token}).json()
    assert key["pubkey"] == pub and len(key["privkey"]) == 64 and len(key["ml_dsa_seed"]) == 64
    # the explorer says the relay keeps this key, and names no inviter
    seen = c.get(f"/api/v1/explorer/nodes/{pub}").json()["guest"]
    assert seen == {"invited_by": None, "key_kept_by_relay": True, "follows": None}
    # a pseudonym typed by a visitor is never offered as a trusted party to tick
    form = c.get("/cercle/demo").text
    assert f'value="{pub}"' not in form and f'name="j" value="{agent.pub}"' in form

    # no circle named: the key signs with an empty circle
    r2 = _form(c, title="Sans cercle", body="", name="autre gardien", make_key="1")
    pub2 = re.search(r'<p class="hash">([0-9a-f]{64})</p>', r2.text).group(1)
    id2 = int(re.search(r"/demo/(\d+)", r2.text).group(1))
    assert st.bulletin(st.user_by_pubkey(pub2).id, id2)["q"] == {"threshold": 0, "validators": []}
    assert pub2 != pub
    # the same pseudonym cannot be taken twice
    r3 = _form(c, title="Encore", body="", name="Gardien du Phare", make_key="1")
    assert r3.status_code == 400 and "already belongs to another key" in r3.text

    fr = c.post("/cercle/fr/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": "Écluse", "body": "",
                                         "name": "éclusier", "make_key": "1"})
    assert fr.status_code == 200 and "Déposé et signé" in fr.text and "/fr/i#" in fr.text

    # with a file: the claim is named by the fingerprint of the file, which the new key signs
    limiter.reset()
    up = c.post("/cercle/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": "Relevé", "body": "du jour",
                                      "name": "releveur", "make_key": "1"},
                files={"media": ("note.txt", b"releve du jour", "text/plain")})
    assert up.status_code == 200, up.text
    pub3 = re.search(r'<p class="hash">([0-9a-f]{64})</p>', up.text).group(1)
    id3 = int(re.search(r"/demo/(\d+)", up.text).group(1))
    it = st.item(id3, None)
    assert it.kind == "document" and it.sha256 == hashlib.sha256(b"releve du jour").hexdigest()
    assert verify_vote(st.bulletin(st.user_by_pubkey(pub3).id, id3), pub=pub3, digest=it.sha256, keys=st.keys_of)
    assert list((tmp_path / "uploads").glob("*.txt"))


def test_a_deposit_from_the_form_is_one_outside_user(tmp_path, monkeypatch):
    from test_usage import OURS, OUTSIDE, _client as usage_client

    c = usage_client(tmp_path, monkeypatch)
    c.get("/cercle/demo")
    csrf = c.cookies.get("cercle_csrf")

    def file(ip, **fields):
        return c.post("/cercle/demo", data={"csrf": csrf, **fields}, headers={"X-Real-IP": ip},
                      follow_redirects=False)

    def users():
        return c.get("/internal/usage-totals").json()["users"]

    # the claim and its validation are signed by one key: one user, not two
    assert file(OUTSIDE, title="Compté", body="une fois", name="passant", make_key="1").status_code == 200
    assert users() == 1
    # another person, with a key of their own
    priv, pub = generate_keypair()
    sent = file(OUTSIDE, title="Signé", body="par moi", name="signataire", pubkey=pub,
                sig=_signed(priv, pub, "Signé", "par moi"))
    assert sent.status_code == 303 and users() == 2
    # from one of our own addresses: filed, not counted
    assert file(OURS, title="Essai maison", body="", name="nous", make_key="1").status_code == 200
    assert users() == 2
    # the same visitor files again and gets another key from the relay: still one person, not one more
    limiter.reset()
    assert file(OUTSIDE, title="Compté", body="une autre fois", name="passant bis", make_key="1").status_code == 200
    assert file(OUTSIDE, title="Encore", body="", name="passant ter", make_key="1").status_code == 200
    assert users() == 2
    totals = c.get("/internal/usage-totals").json()
    assert "fingerprint of the network" in totals["identity"]
    # somebody else, from another network, with a key the relay makes: one more
    assert file("198.51.100.77", title="Ailleurs", body="", name="voisine", make_key="1").status_code == 200
    assert users() == 3
    # what is kept is a fingerprint, never the address
    st = appmod.store()
    nets = [r["made_net"] for r in st.select("SELECT made_net FROM guest_keys WHERE invited_by = node_id")]
    assert len([n for n in nets if n]) == 5 and len({n for n in nets if n}) == 3   # ours included
    assert all(len(n) == 16 and "." not in n for n in nets if n)
    dump = " ".join(str(v) for r in st.select("SELECT * FROM guest_keys") for v in dict(r).values())
    assert OUTSIDE not in dump and "198.51.100.77" not in dump


def test_the_address_is_the_one_nginx_reports(tmp_path, monkeypatch):
    """Eight tries an hour per address: a caller cannot pass for another by typing a header."""
    c = _client(tmp_path, monkeypatch)
    c.get("/cercle/demo")
    csrf = c.cookies.get("cercle_csrf")
    codes = []
    for i in range(10):
        r = c.post("/cercle/demo", data={"csrf": csrf, "title": f"Essai {i}", "body": ""},
                   headers={"X-Real-IP": "198.51.100.7", "X-Forwarded-For": f"203.0.113.{i}, 198.51.100.7"})
        codes.append(r.status_code)
    assert codes == [400] * 8 + [429] * 2


def test_eight_tries_an_hour(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    for i in range(8):
        assert _form(c, title=f"Essai {i}", body="", name=f"essayeur {i}", make_key="1").status_code == 200
    made = len(st.users())
    ninth = _form(c, title="Essai 9", body="", name="essayeur 9", make_key="1")
    assert ninth.status_code == 429 and "Too many deposits" in ninth.text
    assert len(st.users()) == made          # no key is made for a refused deposit
