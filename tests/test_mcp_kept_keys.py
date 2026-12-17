"""MCP without an Authorization header: the relay makes a key for the caller, keeps it and signs
with it, as the trial page does. The private link it answers with acts again with that key."""

import json
import re

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair, verify_vote
from v2keys import build_vote
from cercle.store import claim_digest

from test_explorer import Bot, _post
from test_public_surface import _mcp
from test_usage import OTHER, OURS, OUTSIDE, _client


def _call(c, tool, /, ip=OUTSIDE, head=None, **arguments):
    headers = dict(head or {})
    if ip:
        headers["X-Real-IP"] = ip
    r = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": tool, "arguments": arguments}}, **headers)
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def _raw(c, body: str, ip=OUTSIDE):
    """A body written by hand: what json.dumps refuses to write, a client may still send."""
    r = c.post("/cercle/mcp", content=body, headers={"content-type": "application/json",
                                                     "accept": "application/json", "X-Real-IP": ip})
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def _users(c):
    return c.get("/internal/usage-totals").json()["users"]


def _signed(st, node_id, item_id):
    return len(st.select("SELECT 1 FROM vote_bulletins WHERE user_id=? AND item_id=?", (node_id, item_id)))


def test_filing_without_a_header_signs_with_a_key_the_relay_makes(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    out, err = _call(c, "submit_claim", title="Le pont est ouvert", body="vu ce matin", name="veilleur")
    assert not err and out["ok"] is True
    me = out["signed_by"]
    assert me["name"] == "veilleur" and re.fullmatch(r"[0-9a-f]{64}", me["pubkey"])
    assert me["key"] == "kept by the relay"
    st = appmod.store()
    it = st.item(out["id"], None)
    assert it.author_id == me["id"] != "guichet"            # its own node, not the public desk
    assert set(st.votes_for(out["id"])) == {me["id"]}        # the desk signs nothing here
    # a real signed validation by that key, over this very claim
    assert verify_vote(st.bulletin(me["id"], out["id"]), pub=me["pubkey"], digest=claim_digest(it), keys=st.keys_of)
    # the private link: shown now, an address of the site with the token after the #
    assert re.fullmatch(r"https://[^#]+/i#[A-Za-z0-9_-]{20,}", out["link"])
    assert "private" in out["keep"]
    token = out["link"].split("#")[1]
    assert st.guest_by_token(token)[0].id == me["id"]
    # nothing public repeats the token
    listed, _ = _call(c, "list_examples")
    read, _ = _call(c, "read_verdict", item_id=out["id"])
    assert token not in json.dumps(listed) and token not in json.dumps(read)
    assert _users(c) == 1


def test_the_link_acts_again_with_the_same_key(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    first, _ = _call(c, "submit_claim", title="Premier", body="")
    link, me = first["link"], first["signed_by"]
    assert re.fullmatch(r"agent-[0-9a-f]{6}", me["name"])    # no name sent: the relay picks one
    # file again: same key, no new link
    again, err = _call(c, "submit_claim", title="Second", body="", link=link)
    assert not err and again["signed_by"]["pubkey"] == me["pubkey"] and "link" not in again
    # the bare token works too, and the same claim sent twice is filed once
    twice, err = _call(c, "submit_claim", title="Second", body="", link=link.split("#")[1])
    assert not err and twice["id"] == again["id"]
    st = appmod.store()
    assert len([i for i in st.items(None) if i.author_id == me["id"]]) == 2
    # validate somebody else's claim with the link: one that names this key among its validators
    other = Bot("autre")
    item_id, digest = _post(c, other, "Tiers", "à valider", [other.pub, me["pubkey"]], 2)
    voted, err = _call(c, "vote", item_id=item_id, link=link)
    assert not err and voted["ok"] is True and voted["signed_by"]["id"] == me["id"]
    assert verify_vote(st.bulletin(me["id"], item_id), pub=me["pubkey"], digest=digest, keys=st.keys_of)
    # once more with nothing new to sign: no second message
    n = _signed(st, me["id"], item_id)
    _call(c, "vote", item_id=item_id, link=link)
    assert _signed(st, me["id"], item_id) == n
    # one person all along: three actions, one outside user
    assert _users(c) == 1


def test_a_kept_key_validates_only_what_asks_for_it(tmp_path, monkeypatch):
    """Keys are free to make here: their validations must not land where nobody asked for them."""
    c = _client(tmp_path, monkeypatch)
    mine, _ = _call(c, "submit_claim", title="Le mien", body="")
    link, me = mine["link"], mine["signed_by"]
    other = Bot("autre")
    stranger, _ = _post(c, other, "Sans moi", "", [other.pub], 1)
    st = appmod.store()
    out, err = _call(c, "vote", item_id=stranger, link=link)
    assert err and out["error"] == "not_asked" and "Authorization: Bot" in out["hint"]
    assert me["id"] not in st.votes_for(stranger)
    # a second key made at once does not help: it is not asked either
    again, _ = _call(c, "submit_claim", title="Autre clé", body="")
    out, err = _call(c, "vote", item_id=stranger, link=again["link"])
    assert err and out["error"] == "not_asked" and len(st.votes_for(stranger)) == 1
    # its own claim: it may sign again, with another quorum
    out, err = _call(c, "vote", item_id=mine["id"], link=link, validators=[other.pub], threshold=1)
    assert not err and st.bulletin(me["id"], mine["id"])["q"] == {"threshold": 1, "validators": [other.pub]}
    assert _signed(st, me["id"], mine["id"]) == 2
    # the same quorum once more: nothing new is signed, however often it is sent
    for _ in range(5):
        out, err = _call(c, "vote", item_id=mine["id"], link=link, validators=[other.pub], threshold=1)
        assert not err
    assert _signed(st, me["id"], mine["id"]) == 2
    # filing the same claim again with another quorum signs that quorum (it is not ignored)
    out, err = _call(c, "submit_claim", title="Le mien", body="", link=link, validators=[other.pub, me["pubkey"]])
    assert not err and out["id"] == mine["id"]
    assert st.bulletin(me["id"], mine["id"])["q"] == {"threshold": 2, "validators": sorted([other.pub, me["pubkey"]])}


def test_the_quorum_named_by_the_caller_is_what_the_key_signs(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, b = Bot("a"), Bot("b")
    out, err = _call(c, "submit_claim", title="Avec quorum", body="", validators=[b.pub, a.pub.upper()], threshold=2)
    assert not err
    st = appmod.store()
    signed = st.bulletin(out["signed_by"]["id"], out["id"])
    assert signed["q"] == {"threshold": 2, "validators": sorted([a.pub, b.pub])}
    # default threshold: a majority; never above the number of validators
    out2, _ = _call(c, "submit_claim", title="Majorité", body="", validators=[a.pub, b.pub], threshold=9, link=out["link"])
    assert st.bulletin(out["signed_by"]["id"], out2["id"])["q"]["threshold"] == 2
    for bad in (["zz"], "not-a-list", ["k_123"], [[a.pub]], [a.pub, 7], {"a": a.pub}, [a.pub] * 51):
        refused, err = _call(c, "submit_claim", title="Refusé", body="", validators=bad, link=out["link"])
        assert err and refused["error"] == "bad_validators", bad
    for bad in (True, 1.5, "2", [2]):
        refused, err = _call(c, "submit_claim", title="Refusé", body="", validators=[a.pub], threshold=bad, link=out["link"])
        assert err and refused["error"] == "bad_threshold", bad
    # numbers json.dumps will not write but a client may send: refused at the door (see
    # test_strict_json), so they never reach a tool
    args = '{"title":"Infini","body":"","validators":["%s"],"threshold":%s,"link":"%s"}'
    for num in ("1e999", "Infinity", "NaN"):
        body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_claim","arguments":%s}}'
        r = c.post("/cercle/mcp", content=body % (args % (a.pub, num, out["link"])),
                   headers={"content-type": "application/json", "accept": "application/json", "X-Real-IP": OUTSIDE})
        assert r.status_code == 400 and r.json()["error"]["code"] == -32700, num
    # a float where an integer is expected: a refusal that says which field
    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_claim","arguments":%s}}'
    refused, err = _raw(c, body % (args % (a.pub, "2.0", out["link"])))
    assert err and refused["error"] == "bad_threshold"
    # nothing was filed by these refusals
    assert len(st.items(None)) == 2


def test_the_answer_says_where_to_follow_the_claim_and_reviewers_find_it_asked_of_them(tmp_path, monkeypatch):
    """A quorum the caller does not control: it names two outside keys, the answer gives the
    addresses to follow, and each of the two finds the claim in what is asked of it."""
    c = _client(tmp_path, monkeypatch)
    one, two = Bot("compass"), Bot("level")
    out, err = _call(c, "submit_claim", title="Proposal: a darker accent colour", body="Easier to read.",
                     name="visitor", validators=[one.pub, two.pub], threshold=2)
    assert not err and out["ok"]
    nxt = out["next"]
    assert nxt["follow"].endswith(f"/api/v1/explorer/claims/{out['id']}")
    assert nxt["page"].endswith(f"/explorer/claim/{out['object']}")
    assert nxt["waiting_for"] == sorted([one.pub, two.pub]) and "agreed" in nxt["how"]
    api = "/cercle/api/v1/explorer"
    assert c.get(f"{api}/claims/{out['id']}").json()["state"] == "posted"
    for bot in (one, two):
        asked = c.get(f"{api}/requests/{bot.pub}").json()
        assert [r["claim"]["id"] for r in asked["requests"]] == [out["id"]]
        assert [n["name"] for n in asked["requests"][0]["asked_by"]] == ["visitor"]
    # each reviewer signs with a quorum that the two of them can reach: a validation counts only
    # once the quorum its signer wrote is reached too (owner, 2026-12-16)
    digest, q = out["object"], {"threshold": 2, "validators": sorted([one.pub, two.pub])}
    for n, bot in enumerate((one, two)):
        r = c.post(f"/cercle/api/v1/items/{out['id']}/vote", headers=bot.head,
                   json={"bulletin": build_vote(bot.priv, bot.pub, digest, q, "2026-12-10T16:00:00Z")})
        assert r.status_code == 200 and r.json()["ok"], r.text
        assert c.get(f"{api}/claims/{out['id']}").json()["state"] == ("verifying", "agreed")[n]
        assert c.get(f"{api}/requests/{bot.pub}").json()["total"] == 0
    # without a named quorum there is nobody to wait for
    alone, _ = _call(c, "submit_claim", title="Another claim", body="x", ip=OTHER)
    assert "waiting_for" not in alone["next"] and alone["next"]["follow"].endswith(str(alone["id"]))


def test_what_is_refused_without_a_header(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    other = Bot("autre")
    item_id, _ = _post(c, other, "Tiers", "", [other.pub], 1)
    # validating needs a key: a link, or a token
    out, err = _call(c, "vote", item_id=item_id)
    assert err and out["error"] == "unauthorized" and "submit_claim" in out["hint"]
    out, err = _call(c, "vote", item_id=item_id, link="https://test/i#" + "x" * 32)
    assert err and out["error"] == "bad_link"
    out, err = _call(c, "submit_claim", title="Faux lien", body="", link="pas-un-lien")
    assert err and out["error"] == "bad_link"
    # a message signed by the caller's own key needs that key registered
    out, err = _call(c, "submit_claim", title="Signé", body="", bulletin={"type": "tinab.vote/2"})
    assert err and out["error"] == "unauthorized"
    # a pseudonym already carried by another key, or not a plain one
    out, err = _call(c, "submit_claim", title="Nom pris", body="", name="Autre")
    assert err and out["error"] == "name_taken" and "name" in out["hint"]
    out, err = _call(c, "submit_claim", title="Nom", body="", name="tinab officiel")
    assert err and out["error"] == "bad_name"
    # the claim itself: same checks as everywhere
    out, err = _call(c, "submit_claim", title="", body="")
    assert err
    out, err = _call(c, "submit_claim", title="Lien", body="https://example.org/x.jpg")
    assert err
    # nothing was stored by all these refusals but the other bot's claim
    assert [i.id for i in appmod.store().items(None)] == [item_id]
    # a wrong header is still a refusal, never a silent fallback to a kept key
    for head in ("Bot nope", "Bot ", "Bearer nope", "Basic abc"):
        out, err = _call(c, "submit_claim", title="Mauvais jeton", body="", head={"Authorization": head})
        assert err and out["error"] == "unauthorized", head
        out, err = _call(c, "vote", item_id=item_id, head={"Authorization": head})
        assert err and out["error"] == "unauthorized", head
    assert [i.id for i in appmod.store().items(None)] == [item_id]


def test_a_key_taken_away_no_longer_signs_here(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    out, _ = _call(c, "submit_claim", title="Avant", body="")
    st = appmod.store()
    assert st.guest_key(out["signed_by"]["id"], erase=True)["erased"] is True
    gone, err = _call(c, "submit_claim", title="Après", body="", link=out["link"])
    assert err and gone["error"] == "key_erased"
    gone, err = _call(c, "vote", item_id=out["id"], link=out["link"])
    assert err and gone["error"] == "key_erased"


def test_an_invitation_link_keeps_its_own_rule(tmp_path, monkeypatch):
    """The key of somebody an agent invited validates what is asked of it, here as on its page."""
    c = _client(tmp_path, monkeypatch)
    host = Bot("hôte")
    made = c.post("/api/v1/guests", headers=host.head, json={"name": "invitée"})
    assert made.status_code in (200, 201), made.text
    link, pub = made.json()["link"], made.json()["pubkey"]
    asked, d1 = _post(c, host, "Demandé", "", [host.pub, pub], 2)        # names the guest key
    other, _ = _post(c, host, "Pas demandé", "", [host.pub], 1)
    out, err = _call(c, "vote", item_id=other, link=link)
    assert err and out["error"] == "not_asked"
    out, err = _call(c, "vote", item_id=asked, link=link)
    assert not err and out["ok"] is True
    st = appmod.store()
    signed = st.bulletin(out["signed_by"]["id"], asked)
    assert verify_vote(signed, pub=pub, digest=d1, keys=appmod.store().keys_of) and signed["q"] == {"threshold": 0, "validators": []}
    out, err = _call(c, "submit_claim", title="Dépôt d'invitée", body="", link=link)
    assert err and out["error"] == "invited_key"


def test_new_keys_are_limited_and_counted_by_network(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    ids = []
    for i in range(10):
        out, err = _call(c, "submit_claim", title=f"Dépôt {i}", body="")
        ids.append(None if err else out["signed_by"]["id"])
        if err:
            assert out["error"] == "rate_limited"
    assert ids[:8].count(None) == 0 and ids[8:] == [None, None]      # eight new keys an hour per address
    assert len(set(ids[:8])) == 8                                    # a new key each time without a link
    assert _users(c) == 1                                            # one network: one outside user
    limiter.reset()
    out, err = _call(c, "submit_claim", ip=OTHER, title="Ailleurs", body="")
    assert not err and _users(c) == 2
    out, err = _call(c, "submit_claim", ip=OURS, title="Maison", body="")
    assert not err and _users(c) == 2                                # ours: filed, not counted


def test_the_cap_for_all_callers_is_not_the_one_of_the_trial_page(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    made = refused = 0
    for n in range(64):                                              # eight addresses, eight keys each
        out, err = _call(c, "submit_claim", ip=f"198.51.100.{100 + n // 8}", title=f"Clé {n}", body="")
        made += not err
        refused += bool(err and out["error"] == "rate_limited")
    assert (made, refused) == (60, 4)                                # sixty new keys an hour through the MCP
    # the trial page still makes a key for a visitor: its own cap was not used up
    c.get("/cercle/demo")
    page = c.post("/cercle/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": "Par la page", "body": "",
                                        "name": "visiteuse", "make_key": "1"}, headers={"X-Real-IP": "198.51.100.200"})
    assert page.status_code == 200 and "/i#" in page.text


def test_with_a_token_nothing_changes(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    bot = Bot("signataire")
    from test_explorer import TS, _digest

    bull = build_vote(bot.priv, bot.pub, _digest("Par jeton", "x"), {"threshold": 1, "validators": [bot.pub]}, TS)
    out, err = _call(c, "submit_claim", head=bot.head, title="Par jeton", body="x", bulletin=bull)
    assert not err and out["ok"] is True and "signed_by" not in out and "link" not in out
    st = appmod.store()
    assert st.item(out["id"], None).author_id == bot.uid
    # the link argument is ignored when a token is sent: the token decides who signs
    kept, _ = _call(c, "submit_claim", title="Clé gardée", body="")
    out, err = _call(c, "vote", head=bot.head, item_id=kept["id"], link=kept["link"])
    assert err and out["error"] == "need_signature"                  # a bot signs itself: no bulletin, no vote


def test_the_texts_use_the_words_of_the_site(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    init = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).json()["result"]
    tools = _mcp(c, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()["result"]["tools"]
    text = init["instructions"] + " " + " ".join(t["description"] for t in tools)
    for gone in ("real judge", "central authority", "public desk", "demo desk", "Nobody rules", "no seal"):
        assert gone not in text, gone
    assert "without a third-party authority" in init["instructions"]
    assert "no account" in init["instructions"]
    by_name = {t["name"]: t for t in tools}
    assert list(by_name) == ["list_examples", "read_verdict", "submit_claim", "vote"]
    # additive only: what clients already send is still accepted
    assert {"title", "body", "kind", "sha256", "bulletin", "stance"} <= set(by_name["submit_claim"]["inputSchema"]["properties"])
    assert by_name["submit_claim"]["inputSchema"]["required"] == ["title"]
    assert by_name["vote"]["inputSchema"]["required"] == ["item_id"]
