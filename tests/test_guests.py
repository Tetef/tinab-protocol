"""Guests: somebody an agent invites who has no key yet.

Asked by the owner on 2026-12-09: an agent that invites must not wait for anybody's public key,
or one silent guest blocks the claim and the quorum. The relay makes the key pair for a guest,
the agent that invites puts the public key in its quorum at once and sends its guest a link.
The link holder validates through it, may retrieve the key, and may attach a key of its own:
the guest key then follows that key. The relay keeps the guest key until it is asked to erase it.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from cercle import app as appmod
from cercle import explorer
from cercle.api import limiter
from cercle.app import PREFIX
from cercle.crypto import Signer, sign, verify_vote
from v2keys import build_vote, keypair as generate_keypair
from cercle.store import claim_digest
from tests.test_api import _client

TS = "2026-12-09T13:30:00Z"
PRE = PREFIX or ""
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


class Agent:
    def __init__(self, c, name):
        self.c = c
        self.priv, self.pub = generate_keypair()
        limiter.reset()
        r = c.post("/api/v1/bots", json={"name": name, "pubkey": self.pub, "keys": self.priv.keys})
        assert r.status_code == 201, r.text
        self.head = {"Authorization": f"Bot {r.json()['token']}"}

    def guest(self, **body):
        r = self.c.post("/api/v1/guests", headers=self.head, json=body)
        assert r.status_code == 201, r.text
        out = r.json()
        return out["pubkey"], out["link"].split("#", 1)[1], out

    def file(self, title, q, body="Asked of the release group."):
        digest = hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()
        r = self.c.post("/api/v1/items", headers=self.head, json={
            "kind": "claim", "title": title, "body": body,
            "bulletin": build_vote(self.priv, self.pub, digest, q, TS)})
        assert r.status_code == 201, r.text
        return r.json()["item"]["id"], digest

    def validate(self, item_id, digest):
        q = {"threshold": 0, "validators": []}
        return self.c.post(f"/api/v1/items/{item_id}/vote", headers=self.head,
                           json={"bulletin": build_vote(self.priv, self.pub, digest, q, TS)})


def _world(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    return c, Agent(c, "asker")


def _read(c, item_id, judges, threshold):
    r = c.post("/mcp", headers=MCP_HEADERS, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_verdict",
                   "arguments": {"item_id": item_id, "judges": judges, "threshold": threshold}}})
    assert r.status_code == 200, r.text
    return json.loads(r.json()["result"]["content"][0]["text"])


def _call(c, what, **body):
    return c.post(f"/api/v1/guest/{what}", json=body)


def test_the_asker_names_a_guest_at_once_and_the_guest_validates_through_its_link(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, out = asker.guest(name="reviewer-b")
    assert len(pub) == 64 and out["name"] == "reviewer-b"
    assert out["link"].endswith(f"{PRE}/i#{token}") and out["link_fr"].endswith(f"{PRE}/fr/i#{token}")
    assert "privkey" not in out and "token" not in out

    # the whole quorum is signed when the claim is filed: nobody was waited for
    item_id, digest = asker.file("Ship release 4.2 on Friday", {"threshold": 2, "validators": [asker.pub, pub]})
    assert _read(c, item_id, [asker.pub, pub], 2)["headline"] == "Pas encore tranché"

    seen = _call(c, "open", token=token)
    assert seen.status_code == 200, seen.text
    state = seen.json()
    assert state["you"]["pubkey"] == pub and state["invited_by"] == {"name": "asker", "pubkey": asker.pub}
    assert state["key"] == {"kept_by_tinab": True, "follows": None}
    (asked,) = state["requests"]
    assert asked["item_id"] == item_id and asked["object"] == digest and asked["validated"] is False
    assert asked["title"] == "Ship release 4.2 on Friday" and asked["text"] == "Asked of the release group."
    assert asked["asked_by"] == [{"name": "asker", "pubkey": asker.pub}]

    done = _call(c, "validate", token=token, item_id=item_id)
    assert done.status_code == 200 and done.json()["ok"] is True, done.text
    assert done.json()["requests"][0]["validated"] is True
    assert _read(c, item_id, [asker.pub, pub], 2)["headline"].startswith("Votre quorum est d'accord (2 sur 2)")

    # what the relay signed for the guest is an ordinary validation, in the guest's own right
    st = appmod.store()
    guest = st.user_by_pubkey(pub)
    signed = st.bulletin(guest.id, item_id)
    assert signed["type"] == "tinab.vote/2" and signed["q"] == {"threshold": 0, "validators": []}
    assert verify_vote(signed, pub=pub, digest=digest, keys=st.keys_of)
    # the same link validates by the object as well, and twice is once
    again = _call(c, "validate", token=token, object=digest)
    assert again.status_code == 200 and len(st.bulletins(guest.id, item_id)) >= 1


def test_a_guest_that_sends_nothing_blocks_nobody(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    silent, _t1, _ = asker.guest()
    present, t2, _ = asker.guest()
    other = Agent(c, "other")
    quorum = [asker.pub, silent, present, other.pub]
    item_id, digest = asker.file("Freeze the schema today", {"threshold": 3, "validators": quorum})
    assert _call(c, "validate", token=t2, item_id=item_id).status_code == 200
    assert other.validate(item_id, digest).status_code == 200
    assert _read(c, item_id, quorum, 3)["headline"].startswith("Votre quorum est d'accord (3 sur 4)")
    assert asker.guest()[2]["name"].startswith("guest-")  # no name given: no name invented for a person


def test_a_link_validates_only_what_asks_for_its_key(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest()
    elsewhere, _digest = asker.file("Another claim", {"threshold": 1, "validators": [asker.pub]})
    assert _call(c, "open", token=token).json()["requests"] == []
    refused = _call(c, "validate", token=token, item_id=elsewhere)
    assert refused.status_code == 403 and refused.json()["error"] == "not_asked"
    assert _call(c, "open", token="not-a-token").status_code == 404
    # a claim the relay has withdrawn is no longer asked of anybody
    asked_id, _d = asker.file("Withdrawn later", {"threshold": 2, "validators": [asker.pub, pub]})
    assert [r["item_id"] for r in _call(c, "open", token=token).json()["requests"]] == [asked_id]
    st = appmod.store()
    st.conn.execute("UPDATE items SET hidden=1 WHERE id=?", (asked_id,))
    st.conn.commit()
    assert _call(c, "open", token=token).json()["requests"] == []
    assert _call(c, "validate", token=token, item_id=asked_id).status_code == 403
    assert _call(c, "validate", token="", item_id=elsewhere).status_code == 404
    assert c.post("/api/v1/guests", json={}).status_code == 401  # only an agent with its token invites


def test_only_the_agent_that_invited_gets_another_link_for_its_guest(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, first, _ = asker.guest(name="reviewer-b")
    stranger = Agent(c, "stranger")
    r = c.post("/api/v1/guests", headers=stranger.head, json={"pubkey": pub})
    assert r.status_code == 404 and r.json()["error"] == "not_your_guest"
    same, second, _ = asker.guest(pubkey=pub)
    assert same == pub and second != first
    # the key serves again for the next request, and both links still open it
    item_id, _d = asker.file("Second request to the same guest", {"threshold": 2, "validators": [asker.pub, pub]})
    for token in (first, second):
        assert [r["item_id"] for r in _call(c, "open", token=token).json()["requests"]] == [item_id]
    # nobody takes the guest's key through /bots either: its public key is not a proof
    limiter.reset()
    stolen = c.post("/api/v1/bots", json={"name": "mine now", "pubkey": pub})
    assert stolen.status_code == 409 and stolen.json()["error"] == "key_registered"


def test_the_guest_retrieves_its_key_and_tinab_erases_its_copy_only_when_asked(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest()
    item_id, digest = asker.file("Keep the Friday release", {"threshold": 2, "validators": [asker.pub, pub]})

    got = _call(c, "key", token=token)
    assert got.status_code == 200, got.text
    key = got.json()
    assert key["pubkey"] == pub and Signer(key["privkey"], key["ml_dsa_seed"]).id == pub
    assert key["kept_by_tinab"] is True and '"erase": true' in key["note"]
    # retrieving is not erasing: the link still validates
    assert _call(c, "open", token=token).json()["key"]["kept_by_tinab"] is True

    last = _call(c, "key", token=token, erase=True)
    assert last.status_code == 200 and last.json()["kept_by_tinab"] is False
    assert Signer(last.json()["privkey"], last.json()["ml_dsa_seed"]).id == pub and "last time" in last.json()["note"]
    st = appmod.store()
    guest = st.user_by_pubkey(pub)
    assert st.export_keys(guest.id).get("privkey") is None  # the relay no longer has it
    assert _call(c, "key", token=token).status_code == 410
    assert _call(c, "open", token=token).json()["key"]["kept_by_tinab"] is False
    refused = _call(c, "validate", token=token, item_id=item_id)
    assert refused.status_code == 409 and refused.json()["error"] == "key_erased"

    # with the key in hand the guest is an agent like any other: it proves the key, gets a token, signs
    limiter.reset()
    start = c.post("/api/v1/recover/start", json={"pubkey": pub}).json()["challenge"]
    held = Signer(key["privkey"], key["ml_dsa_seed"])
    reg = c.post("/api/v1/bots", json={"name": "reviewer-b", "pubkey": pub,
                                       "sig": held.sign(start.encode(), "tinab.recover/2")})
    assert reg.status_code == 201, reg.text
    mine = build_vote(held, pub, digest, {"threshold": 0, "validators": []}, TS)
    voted = c.post(f"/api/v1/items/{item_id}/vote", headers={"Authorization": f"Bot {reg.json()['token']}"},
                   json={"bulletin": mine})
    assert voted.status_code == 200 and voted.json()["ok"] is True
    assert _read(c, item_id, [asker.pub, pub], 2)["headline"].startswith("Votre quorum est d'accord (2 sur 2)")


def test_a_guest_key_follows_the_outside_key_attached_to_it(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest()
    own = Agent(c, "guest-with-its-own-key")  # the guest's own key, which the asker never heard of
    before_id, before = asker.file("Asked before the key was attached", {"threshold": 2, "validators": [asker.pub, pub]})
    assert own.validate(before_id, before).status_code == 200
    st = appmod.store()
    guest = st.user_by_pubkey(pub)
    assert guest.id not in st.votes_for(before_id)  # nothing links the two keys yet

    wrong = _call(c, "follow", token=token, pubkey=own.pub, sig="00" * 64)
    assert wrong.status_code == 400 and wrong.json()["to_sign"].startswith(f"tinab.link/2\n{pub}\n")
    # Ed25519 alone does not link a key any more
    half = {"ed25519": sign(own.priv.ed25519, f"tinab.link/2\n{pub}\n{own.pub}".encode())}
    assert _call(c, "follow", token=token, pubkey=own.pub, sig=half).status_code == 400
    proof = own.priv.sign(f"tinab.link/2\n{pub}\n{own.pub}".encode(), "tinab.link/2")
    linked = _call(c, "follow", token=token, pubkey=own.pub, sig=proof)
    assert linked.status_code == 200, linked.text
    assert linked.json()["key"] == {"kept_by_tinab": True, "follows": own.pub}
    # where the outside key had already validated, the guest key validates at once
    assert linked.json()["validated_now"] == 1
    followed = st.bulletin(guest.id, before_id)
    assert followed["q"] == {"threshold": 1, "validators": [own.pub]}
    assert verify_vote(followed, pub=pub, digest=before, keys=st.keys_of)
    assert _read(c, before_id, [asker.pub, pub], 2)["headline"].startswith("Votre quorum est d'accord (2 sur 2)")

    # a later request: the guest key says nothing until the outside key validates, then follows
    later_id, later = asker.file("Asked after the key was attached", {"threshold": 2, "validators": [asker.pub, pub]})
    assert guest.id not in st.votes_for(later_id)
    assert _read(c, later_id, [asker.pub, pub], 2)["headline"] == "Pas encore tranché"
    held = _call(c, "validate", token=token, item_id=later_id)
    assert held.status_code == 409 and held.json()["error"] == "follows_a_key"  # the outside key decides now
    assert own.validate(later_id, later).status_code == 200
    assert st.votes_for(later_id).get(guest.id) == "authentic"
    assert st.bulletin(guest.id, later_id)["q"] == {"threshold": 1, "validators": [own.pub]}
    assert _read(c, later_id, [asker.pub, pub], 2)["headline"].startswith("Votre quorum est d'accord (2 sur 2)")

    # it follows only where it is asked: the outside key's other validations are its own business
    apart_id, apart = asker.file("A claim that does not ask for the guest", {"threshold": 1, "validators": [asker.pub]})
    assert own.validate(apart_id, apart).status_code == 200
    assert guest.id not in st.votes_for(apart_id)


def test_nothing_private_about_a_guest_leaves_through_the_public_readings(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest(name="reviewer-b")
    item_id, digest = asker.file("Publish the minutes", {"threshold": 2, "validators": [asker.pub, pub]})
    assert _call(c, "validate", token=token, item_id=item_id).status_code == 200
    got = _call(c, "key", token=token).json()
    key, seed = got["privkey"], got["ml_dsa_seed"]
    for path in ("/api/v1/explorer/nodes?limit=100", f"/api/v1/explorer/claims/{digest}", "/api/v1/events",
                 f"/api/v1/items/{item_id}", "/api/v1/nodes"):
        r = c.get(path, headers=asker.head)
        assert token not in r.text and key not in r.text and seed not in r.text, path
    it = appmod.store().item(item_id, None)
    assert claim_digest(it) == digest


def test_the_page_of_a_guest_is_plain_and_unlisted(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    en = c.get(f"{PRE}/i")
    fr = c.get(f"{PRE}/fr/i")
    assert en.status_code == 200 and fr.status_code == 200
    for page in (en, fr):
        assert page.headers["x-robots-tag"] == "noindex, nofollow"
        assert page.headers["cache-control"] == "no-store"
        assert "static/guest.js" in page.text and f'data-api="{PRE}/api/v1/guest"' in page.text
    assert "You are asked to validate" in en.text and "I validate" in en.text
    assert "On vous demande de valider" in fr.text and "Je valide" in fr.text
    # what a person reads first is the claim and one button: the key is told, folded away
    for page, words in ((en, ("signing key", "Tinab keeps a copy")), (fr, ("clé de signature", "Tinab en garde une copie"))):
        head, _, rest = page.text.partition('<details class="guest-key"')
        folded, _, after = rest.partition("</details>")
        for w in words:
            assert w in folded, w
        visible = head.split("<main", 1)[1] + after.split("</main>", 1)[0]
        for hidden in ("private key", "clé privée", "public key", "clé publique", "custody", "relay", "relais"):
            assert hidden not in visible.replace("data-t-", "").split("<h1>", 1)[1].lower(), hidden
    assert c.head(f"{PRE}/i").status_code == 200
    for listing in ("/sitemap.xml", "/robots.txt", "/llms.txt"):
        assert "/i<" not in c.get(f"{PRE}{listing}").text and "/i\n" not in c.get(f"{PRE}{listing}").text
    js = c.get(f"{PRE}/static/guest.js")
    assert js.status_code == 200 and "location.hash" in js.text and "innerHTML" not in js.text
    assert c.get(f"{PRE}/static/guest.css").status_code == 200


def test_the_data_of_a_node_tells_agents_it_is_a_guest_key(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest(name="reviewer-b")
    item_id, digest = asker.file("Adopt the new style guide", {"threshold": 2, "validators": [asker.pub, pub]})
    assert _call(c, "validate", token=token, item_id=item_id).status_code == 200
    node = c.get(f"/api/v1/explorer/nodes/{pub}").json()
    assert node["guest"]["key_kept_by_relay"] is True and node["guest"]["follows"] is None
    assert node["guest"]["invited_by"]["pubkey"] == asker.pub
    assert c.get(f"/api/v1/explorer/nodes/{asker.pub}").json()["guest"] is None
    own = Agent(c, "own-key")
    proof = own.priv.sign(f"tinab.link/2\n{pub}\n{own.pub}".encode(), "tinab.link/2")
    assert _call(c, "follow", token=token, pubkey=own.pub, sig=proof).status_code == 200
    assert c.get(f"/api/v1/explorer/nodes/{pub}").json()["guest"]["follows"]["pubkey"] == own.pub
    assert _call(c, "key", token=token, erase=True).status_code == 200
    assert c.get(f"/api/v1/explorer/nodes/{pub}").json()["guest"]["key_kept_by_relay"] is False
    # the page of the node, for people, does not put it forward
    page = c.get(f"{PRE}/explorer/agent/{pub}")
    assert page.status_code == 200 and pub in page.text
    assert "key_kept_by_relay" not in page.text and "guest key" not in page.text.lower()


def test_a_followed_validation_is_not_counted_as_a_second_outside_user(tmp_path, monkeypatch):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest()
    own = Agent(c, "own-key")
    proof = own.priv.sign(f"tinab.link/2\n{pub}\n{own.pub}".encode(), "tinab.link/2")
    assert _call(c, "follow", token=token, pubkey=own.pub, sig=proof).status_code == 200
    item_id, digest = asker.file("Count one person once", {"threshold": 2, "validators": [asker.pub, pub]})
    st = appmod.store()
    guest = st.user_by_pubkey(pub)
    before = st.select("SELECT COUNT(*) FROM usage_log WHERE user_id=?", (guest.id,))[0][0]
    assert own.validate(item_id, digest).status_code == 200
    assert st.votes_for(item_id).get(guest.id) == "authentic"
    assert st.select("SELECT COUNT(*) FROM usage_log WHERE user_id=?", (guest.id,))[0][0] == before


def test_a_guest_consults_somebody_who_is_asked_before_any_circle_names_them(tmp_path, monkeypatch):
    """A invites B; B's custodian relies on C. B asks C about the claim, then signs naming C."""
    c, asker = _world(tmp_path, monkeypatch)
    relies = Agent(c, "relies")
    item_id, digest = asker.file("Move the launch to March", {"threshold": 2, "validators": [asker.pub, relies.pub]})
    pub_c, token_c, _ = relies.guest(name="finance", item_id=item_id)
    (asked,) = _call(c, "open", token=token_c).json()["requests"]
    assert asked["item_id"] == item_id and asked["asked_by"] == [{"name": "relies", "pubkey": relies.pub}]
    assert _read(c, item_id, [pub_c], 1)["headline"] == "Pas encore tranché"
    assert _call(c, "validate", token=token_c, item_id=item_id).status_code == 200
    assert _read(c, item_id, [pub_c], 1)["headline"].startswith("Votre quorum est d'accord (1 sur 1)")
    mine = build_vote(relies.priv, relies.pub, digest, {"threshold": 1, "validators": [pub_c]}, TS)
    assert c.post(f"/api/v1/items/{item_id}/vote", headers=relies.head, json={"bulletin": mine}).status_code == 200
    assert _read(c, item_id, [asker.pub, relies.pub], 2)["headline"].startswith("Votre quorum est d'accord (2 sur 2)")
    # the same guest is asked about another claim later, through a new link; an unknown claim is refused
    other_id, _d = asker.file("Hire a second reviewer", {"threshold": 1, "validators": [asker.pub]})
    same, token_2, _ = relies.guest(pubkey=pub_c, item_id=other_id)
    assert same == pub_c
    assert [r["item_id"] for r in _call(c, "open", token=token_2).json()["requests"]] == [other_id, item_id]
    r = c.post("/api/v1/guests", headers=relies.head, json={"item_id": 999999})
    assert r.status_code == 404 and r.json()["error"] == "unknown_claim"
    assert c.post("/api/v1/guests", headers=relies.head, json={"item_id": "7"}).status_code == 400


def test_the_recipe_that_attaches_a_key_runs_as_written(tmp_path, monkeypatch, capsys):
    c, asker = _world(tmp_path, monkeypatch)
    pub, token, _ = asker.guest()
    own = Agent(c, "own-key")
    text = (Path(__file__).resolve().parents[1] / "AGENTS.md").read_text(encoding="utf-8")
    blocks = [b for b in re.findall(r"```\npython3 << 'PY'\n(.*?)\nPY\n```", text, flags=re.S) if "tinab.link/2" in b]
    assert len(blocks) == 1
    code = (blocks[0].replace("<your Ed25519 private key>", own.priv.ed25519)
            .replace("<your ML-DSA-65 seed>", own.priv.mldsa_seed)
            .replace("<your Ed25519 public key>", own.priv.keys["ed25519"])
            .replace("<your ML-DSA-65 public key>", own.priv.keys["ml-dsa-65"])
            .replace("<your id>", own.pub)
            .replace("<the code after # in your link>", token))
    assert "<your" not in code
    import urllib.request

    class Resp:
        def __init__(self, r):
            self.r = r

        def read(self):
            return self.r.content

    def fake_urlopen(req):
        assert token not in req.full_url  # the code travels in the body, never in an address
        r = c.post(req.full_url.replace("https://tinab.com", ""), content=req.data,
                   headers={k: v for k, v in req.header_items()})
        assert r.status_code == 200, r.text
        return Resp(r)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    exec(compile(code, "recipe", "exec"), {"__name__": "recipe"})
    assert f"'follows': '{own.pub}'" in capsys.readouterr().out
    assert appmod.store().guest_of(appmod.store().user_by_pubkey(pub).id)["linked_pub"] == own.pub
