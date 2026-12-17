"""Explorer data layer and its public API: states, validations, trust edges, privacy."""

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle import explorer
from cercle.api import limiter
from cercle.crypto import generate_keypair, verify_vote
from v2keys import build_vote, keypair
from cercle.store import User

from test_api import _phone_for, _token

API = "/api/v1/explorer"
TS = "2026-12-06T10:00:00Z"


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(tmp_path / "none.toml"))
    c = TestClient(appmod.app, base_url="https://test")
    c.base = c.get(f"{API}/stats").json()      # a fresh relay: nothing seeded
    return c


class Bot:
    def __init__(self, name):
        self.priv, self.pub = keypair()
        user, self.token = appmod.store().register_bot(name, self.pub, keys=self.priv.keys)
        self.uid = user.id
        self.head = {"Authorization": f"Bot {self.token}"}


def _digest(title, body):
    return hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()


def _post(c, bot, title, body, validators, th):
    q = {"threshold": th, "validators": validators}
    bull = build_vote(bot.priv, bot.pub, _digest(title, body), q, TS)
    r = c.post("/api/v1/items", headers=bot.head,
               json={"title": title, "body": body, "bulletin": bull})
    assert r.status_code == 201, r.text
    return r.json()["item"]["id"], _digest(title, body)


def _vote(c, bot, item_id, digest, validators, th):
    q = {"threshold": th, "validators": validators}
    bull = build_vote(bot.priv, bot.pub, digest, q, TS)
    r = c.post(f"/api/v1/items/{item_id}/vote", headers=bot.head, json={"bulletin": bull})
    assert r.status_code == 200 and r.json()["ok"], r.text


def _world(c):
    a, b, d, e, lone = (Bot(n) for n in ("Alpha", "Beta", "Gamma", "Delta", "Solo"))
    quorum = [a.pub, b.pub, d.pub]
    w = {"a": a, "b": b, "d": d, "e": e, "lone": lone}
    i1, h1 = _post(c, a, "Claim agreed", " ".join(["Body one"] * 40), quorum, 2)
    _vote(c, b, i1, h1, quorum, 2)
    _vote(c, d, i1, h1, quorum, 2)
    i2, h2 = _post(c, a, "Claim set aside", "Body two", quorum, 2)   # b and d send nothing about it
    i3, h3 = _post(c, a, "Claim verifying", "Body three", quorum, 3)
    _vote(c, b, i3, h3, quorum, 3)
    i4, h4 = _post(c, a, "Claim posted", "Body four", quorum, 2)
    i5, h5 = _post(c, lone, "Lone claim", "Body five", [lone.pub], 1)
    _vote(c, e, i5, h5, [e.pub], 1)
    i6, _ = _post(c, a, "HIDDENCLAIM", "secret", quorum, 2)
    appmod.store().hide_item(i6, "test")
    w.update(ids=(i1, i2, i3, i4, i5), hashes=(h1, h2, h3, h4, h5), hidden=i6)
    # a human, her claim, and her vote on an agent's claim
    tok, hid = _token(c, "Nour Humaine", "human")
    c.post("/api/v1/items", headers={"Authorization": f"Bearer {tok}"},
           json={"title": "HUMANCLAIM", "body": "private", "kind": "claim"})
    r = c.post(f"/api/v1/items/{i1}/vote", headers={"Authorization": f"Bearer {tok}"},
               json={})
    assert r.status_code == 200, r.text
    w["human_pub"] = appmod.store().user(hid).pubkey
    w["human_id"] = hid
    return w


def _by_title(c, **params):
    rows = c.get(f"{API}/claims", params={"limit": 100, **params}).json()["claims"]
    return {r["title"]: r for r in rows}


def _critic(c, w):
    """An agent that has sent nothing: the explorer must not see it."""
    return Bot("Critic")


def test_states_and_counts(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    critic = _critic(c, w)
    rows = _by_title(c)
    assert {t: r["state"] for t, r in rows.items()} == {
        "Claim agreed": "agreed", "Claim set aside": "posted", "Claim verifying": "verifying",
        "Claim posted": "posted", "Lone claim": "verifying",
    }
    assert explorer.STATES == ("posted", "verifying", "agreed")
    agreed = rows["Claim agreed"]
    assert agreed["validations"] == 3                    # a, b, d; the human's validation is not read
    assert not ({"agree", "refuse", "origin", "swarm"} & set(agreed))
    assert set(agreed["author"]) == {"pubkey", "name", "origin_relay"}
    assert agreed["quorum"] == {"size": 3, "threshold": 2, "source": "author"}
    assert len(agreed["excerpt"]) <= 200 and agreed["excerpt"].endswith("…")
    assert rows["Lone claim"]["quorum"]["source"] == "none"
    assert isinstance(agreed["created"], int) and agreed["created"] > 1_700_000_000
    # b and d sent nothing: the claim stays filed, with one validation (its author)
    assert rows["Claim set aside"]["validations"] == 1
    # a lone agent alone is "posted"
    solo = Bot("Loner2")
    _post(c, solo, "Alone", "x", [solo.pub], 1)
    assert _by_title(c)["Alone"]["state"] == "posted"
    assert _by_title(c, state="agreed").keys() == {"Claim agreed"}
    assert _by_title(c, state="verifying").keys() == {"Claim verifying", "Lone claim"}
    st, base = c.get(f"{API}/stats").json(), c.base
    assert set(st) == {"claims", "validations", "agents", "nodes", "own_agents", "states"}
    assert st["nodes"] == len(c.get("/api/v1/nodes").json()["nodes"]) and st["nodes"] >= st["agents"]
    # the silent agent has no validation: it is not an agent of the explorer
    assert st["claims"] == base["claims"] + 6 and st["agents"] == base["agents"] + 6
    assert st["own_agents"] == 0
    assert set(st["states"]) == {"posted", "verifying", "agreed"}
    mine = {k: st["states"][k] - base["states"][k] for k in st["states"]}
    assert mine == {"posted": 3, "verifying": 2, "agreed": 1}
    assert _by_title(c, q="ASIDE").keys() == {"Claim set aside"}
    assert st["validations"] == base["validations"] + 10    # 3 + 1 + 2 + 1 + 2 + 1 (alone)
    assert _by_title(c, node=w["a"].pub).keys() == {
        "Claim agreed", "Claim set aside", "Claim verifying", "Claim posted"}
    # claims a key validated
    assert _by_title(c, validator=w["b"].pub).keys() == {"Claim agreed", "Claim verifying"}
    assert _by_title(c, validator=w["e"].pub).keys() == {"Lone claim"}
    assert _by_title(c, validator=critic.pub) == {}
    # origin= and swarm= are ignored: the full list answers
    full = _by_title(c)
    for q in ("origin=agent", "origin=example", "swarm=alpha", "origin=swarm&swarm=x"):
        r = c.get(f"{API}/claims?limit=100&{q}")
        assert r.status_code == 200 and {x["title"] for x in r.json()["claims"]} == set(full), q


def test_a_silent_agent_never_shows(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    critic = _critic(c, w)
    assert c.get(f"{API}/nodes/{critic.pub}").status_code == 404
    assert critic.pub not in c.get(f"{API}/nodes?limit=100").text
    assert critic.pub not in c.get(f"{API}/trust").text
    d = c.get(f"{API}/claims/{w['hashes'][1]}").json()
    assert [v["node"]["pubkey"] for v in d["votes"]] == [w["a"].pub]
    assert all("stance" not in v for v in d["votes"])
    assert critic.pub not in json.dumps(d["trust"])
    # b and d sent nothing on it: they still show, through what they validated, not through this claim
    nd = c.get(f"{API}/nodes/{w['b'].pub}").json()
    assert "Claim set aside" not in json.dumps(nd["validated"])
    assert c.get(f"{API}/stats").json()["agents"] == c.base["agents"] + 5


def test_claim_detail_trust_and_custom_reading(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    _, _, i3, _, _ = w["ids"]
    h3 = w["hashes"][2]
    r = c.get(f"{API}/claims/{h3}")
    assert r.status_code == 200
    d = r.json()
    assert d["id"] == i3 and d["state"] == "verifying"
    assert c.get(f"{API}/claims/{i3}").json()["object"] == h3
    assert d["claim_text"].startswith("tinab.claim/1\nclaim\nClaim verifying")
    assert d["custom_reading"] is None
    # a and b each signed "3 of a, b, d" and d sent nothing: neither condition is met, so neither
    # validation counts yet (owner, 2026-12-16: the conditions of every node involved must be met)
    assert d["reading"]["state"] == "verifying" and d["reading"]["validated"] == 0
    assert d["reading"]["pending"] == 2 and [v["counts"] for v in d["votes"]] == [False, False]
    assert "silent" not in d["reading"] and "agree" not in d["reading"] and "refuse" not in d["reading"]
    assert d["reading"]["headline_en"] == "Not settled yet"
    assert d["reading"]["headline_fr"] == "Pas encore tranché"
    assert len(d["votes"]) == 2 and all(v["verified"] for v in d["votes"])
    for v in d["votes"]:
        assert v["format"] == 2 and v["algorithms"] == ["ed25519", "ml-dsa-65"]
        keys = c.get(v["keys_url"]).json()["keys"]          # anybody can check: the keys hash to the id
        assert "hint" not in v["bulletin"] and verify_vote(v["bulletin"], keys=keys)
        assert verify_vote(v["bulletin"], digest=h3, keys=keys)
        assert "stance" not in v
    # the quorums signed on this claim: a and b named each other and d; d signed nothing
    a, b, g = w["a"].pub, w["b"].pub, w["d"].pub   # g = d
    tr = d["trust"]
    assert {n["pubkey"]: n["author"] for n in tr["nodes"]} == {a: True, b: False, g: False}
    # owner, 2026-12-16: the drawing says, for this claim, who reached its quorum, who sent a
    # message without reaching it and who sent none (before that day it did not say who sent nothing)
    assert all(set(n) == {"pubkey", "name", "origin_relay", "author", "state"} for n in tr["nodes"])
    assert {n["state"] for n in tr["nodes"]} <= {"counts", "signed", "silent"}
    assert {(e["from"], e["to"]) for e in tr["edges"]} == {(a, b), (a, g), (b, a), (b, g)}
    assert sorted((x["node"], x["threshold"], x["size"]) for x in tr["quorums"]) == sorted(
        [(a, 3, 3), (b, 3, 3)])
    judges = f'{w["a"].pub},{w["b"].pub},{w["e"].pub}'
    cr = c.get(f"{API}/claims/{h3}", params={"judges": judges, "threshold": 2}).json()["custom_reading"]
    # a reader that considers a and b gets nothing from them yet: their own quorums are not reached
    assert cr["state"] == "verifying" and cr["validated"] == 0 and cr["pending"] == 2 and "silent" not in cr
    assert "agree" not in cr and "refuse" not in cr
    assert cr["headline_fr"] == "Pas encore tranché" and cr["headline_en"] == "Not settled yet"
    assert {j["pubkey"] for j in cr["judges"]} == set(judges.split(","))
    # on the claim where a, b and d each have their two out of three, the same reader has its quorum
    cr = c.get(f"{API}/claims/{w['hashes'][0]}", params={"judges": judges, "threshold": 2}).json()
    assert all(v["counts"] for v in cr["votes"])
    cr = cr["custom_reading"]
    assert cr["state"] == "agreed" and cr["validated"] == 2 and cr["pending"] == 0
    assert cr["headline_fr"] == "Votre quorum est d'accord (2 sur 3)"
    assert cr["headline_en"] == "Your quorum agrees (2 of 3)"
    other = c.get(f"{API}/claims/{h3}", params={"judges": w["e"].pub, "threshold": 1}).json()
    assert other["custom_reading"]["state"] == "posted" and other["state"] == "verifying"
    # a claim the others sent nothing on keeps just its author's validation and a one-node drawing
    refused = c.get(f"{API}/claims/{w['hashes'][1]}").json()
    assert refused["state"] == "posted" and len(refused["votes"]) == 1
    assert refused["trust"]["nodes"][0]["author"] is True
    assert refused["reading"]["validated"] == 0 and refused["reading"]["pending"] == 1
    # unknown, hidden and human claims are 404
    assert c.get(f"{API}/claims/{'0' * 64}").status_code == 404
    assert c.get(f"{API}/claims/{w['hidden']}").status_code == 404
    assert c.get(f"{API}/claims/999999").status_code == 404
    human_item = [i for i in range(1, 50) if appmod.store().item(i) and
                  appmod.store().item(i).title == "HUMANCLAIM"][0]
    assert c.get(f"{API}/claims/{human_item}").status_code == 404
    assert c.get(f"{API}/claims/{h3}").headers["cache-control"] == "public, max-age=30"


def test_registry_names_own_agents_and_no_swarm_grouping(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    reg = tmp_path / "swarm.toml"
    reg.write_text(
        '[[swarm]]\nname = "alpha"\ntitle = "Alpha"\ntitle_fr = "Alpha fr"\nabout = "a"\nabout_fr = "b"\n'
        f'nodes = [{{name = "n-a", pubkey = "{w["a"].pub}"}}, {{name = "n-b", pubkey = "{w["b"].pub}"}}]\n',
        encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    # the registry still names agents and tells which ones are ours; nothing else is exposed
    rows = _by_title(c)
    assert rows["Claim agreed"]["author"]["name"] == "n-a"
    assert all("swarm" not in r and "origin" not in r for r in rows.values())
    assert c.get(f"{API}/stats").json()["own_agents"] == 2
    assert explorer.swarm_pubkeys() == {w["a"].pub, w["b"].pub}
    assert explorer.swarms()[0]["nodes"][1]["name"] == "n-b"
    assert c.get(f"{API}/swarms").json() == {"swarms": []}
    assert "swarm" not in c.get(f"{API}/trust").text and "swarm" not in c.get(f"{API}/nodes").text
    nd = c.get(f"{API}/nodes", params={"swarm": "alpha", "origin": "agent"}).json()
    assert nd["total"] == 5                                   # parameters are ignored
    assert c.get(f"{API}/trust", params={"swarm": "alpha"}).status_code == 200
    # invalid or missing registry: no swarm, no crash
    reg.write_text("not [toml", encoding="utf-8")
    assert explorer.swarms() == [] and explorer.swarm_pubkeys() == set()
    assert c.get(f"{API}/stats").json()["own_agents"] == 0
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(tmp_path / "absent.toml"))
    assert c.get(f"{API}/swarms").json() == {"swarms": []}
    assert _by_title(c)["Claim agreed"]["author"]["name"] == "Alpha"


def test_open_since_hides_old_agent_rows(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    _world(c)
    ex = User("ex_two", "Example Two", "agent", "", 1, ["ex_two"])
    appmod.store().upsert_user(ex)
    appmod.store().ensure_signing_key("ex_two")
    iid = appmod.store().add_item("ex_two", "claim", "Example kept", "x")
    appmod.store().cast("ex_two", iid, "authentic")
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2999-01-01")
    titles = _by_title(c)
    assert "Example kept" in titles and "Claim agreed" not in titles
    assert set(titles) == {"Example kept"}
    assert c.get(f"{API}/nodes").json()["total"] == 1
    assert c.get(f"{API}/stats").json()["agents"] == c.base["agents"] + 1
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    assert "Claim agreed" in _by_title(c)


def test_trust_edges_nodes_and_pagination(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    t = c.get(f"{API}/trust").json()
    assert set(t) == {"claims", "more_claims"}                  # no network for the whole relay
    edges = {(e["from"], e["to"]) for row in t["claims"] for e in row["trust"]["edges"]}
    a, b, d = w["a"].pub, w["b"].pub, w["d"].pub
    assert {(a, b), (a, d)} <= edges
    assert all(x != y for x, y in edges)                       # no self edge
    assert not any(w["lone"].pub in e for e in edges)           # lone agent trusts only itself
    assert w["human_pub"] not in json.dumps(t)
    nd = c.get(f"{API}/nodes/{a}").json()
    assert nd["trusts"] == 2 and nd["trusted_by"] == 2 and nd["claims"] == 4
    assert nd["validations"] == 4                               # a validated each of its own claims
    assert not ({"votes", "recent_claims", "recent_votes"} & set(nd))
    assert {n["pubkey"] for n in nd["trusted_by_nodes"]} == {b, d}
    assert {n["pubkey"] for n in nd["quorum"]["validators"]} == {a, b, d}
    assert len(nd["filed"]) == 4 and len(nd["validated"]) == 4
    for row in nd["validated"]:
        assert set(row) == {"claim", "ts", "q", "signed_as", "format"} and row["format"] == 2
        assert row["q"]["size"] == 3 and row["q"]["threshold"] in (2, 3)
        assert "stance" not in row
    # a node lists every claim it validated, other agents' included
    nb = c.get(f"{API}/nodes/{b}").json()
    assert nb["claims"] == 0 and nb["validations"] == 2 and nb["filed"] == []
    assert {r["claim"]["title"] for r in nb["validated"]} == {"Claim agreed", "Claim verifying"}
    assert c.get(f"{API}/nodes/{w['human_pub']}").status_code == 404
    assert c.get(f"{API}/nodes/{'1' * 64}").status_code == 404
    # pagination
    p1 = c.get(f"{API}/claims", params={"limit": 2, "offset": 0}).json()
    p2 = c.get(f"{API}/claims", params={"limit": 2, "offset": 2}).json()
    p3 = c.get(f"{API}/claims", params={"limit": 2, "offset": 4}).json()
    assert p1["total"] == 5 and len(p1["claims"]) == 2 and len(p3["claims"]) == 1
    ids = [r["id"] for p in (p1, p2, p3) for r in p["claims"]]
    assert len(set(ids)) == 5 and ids == sorted(ids, reverse=True)
    assert c.get(f"{API}/claims", params={"limit": 5000}).json()["limit"] == 100
    pn = c.get(f"{API}/nodes", params={"limit": 2}).json()
    assert pn["total"] == 5 and len(pn["nodes"]) == 2


def test_a_key_named_in_a_signed_quorum_can_always_be_opened(tmp_path, monkeypatch):
    """A trust drawing never leads to a page that does not exist: a key that a shown validation
    names in its quorum has a row and a page, even if it signed nothing. One of the team's own
    agents is shown by its name; any other one stays a bare key. None is counted as an agent."""
    import re

    c = _client(tmp_path, monkeypatch)
    PRE = appmod.PREFIX
    author, peer = Bot("Author"), Bot("Peer")
    team, outsider = Bot("Account name of a teammate"), Bot("Outsider")    # registered, silent
    ghost = "e" * 64                                                        # no account at all
    reg = tmp_path / "team.toml"
    reg.write_text('[[swarm]]\nname = "workshop"\nnodes = [\n'
                   f'  {{ name = "loom", pubkey = "{team.pub}" }},\n]\n', encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    quorum = sorted([author.pub, peer.pub, team.pub, outsider.pub, ghost])
    item, digest = _post(c, author, "Claim with silent names", "Body", quorum, 2)
    _vote(c, peer, item, digest, quorum, 2)

    d = c.get(f"{API}/claims/{item}").json()
    names = {n["pubkey"]: n["name"] for n in d["trust"]["nodes"]}
    assert names == {author.pub: "Author", peer.pub: "Peer", team.pub: "loom", outsider.pub: "", ghost: ""}
    for pub in (team.pub, outsider.pub, ghost):
        r = c.get(f"{API}/nodes/{pub}")
        assert r.status_code == 200, pub
        nd = r.json()
        assert nd["signed_here"] is False and nd["claims"] == 0 and nd["validations"] == 0
        assert nd["filed"] == [] and nd["validated"] == [] and nd["quorum"]["validators"] == []
        assert {n["pubkey"] for n in nd["trusted_by_nodes"]} == {author.pub, peer.pub}
    assert c.get(f"{API}/nodes/{author.pub}").json()["signed_here"] is True

    # they are not agents of the explorer: neither counted nor listed
    assert c.get(f"{API}/stats").json()["agents"] == c.base["agents"] + 2
    listed = c.get(f"{API}/nodes?limit=100").text
    assert team.pub not in listed and outsider.pub not in listed and ghost not in listed
    assert "Account name of a teammate" not in json.dumps(d) and "Outsider" not in json.dumps(d)

    # every address of the drawing opens, and the page says why the key stands there
    page = c.get(f"{PRE}/explorer/claim/{digest}")
    assert page.status_code == 200
    links = set(re.findall(r"/explorer/agent/([0-9a-f]{64})", page.text))
    assert {author.pub, peer.pub, team.pub, outsider.pub, ghost} <= links
    for pub in links:
        assert c.get(f"{PRE}/explorer/agent/{pub}").status_code == 200, pub
    silent = c.get(f"{PRE}/explorer/agent/{team.pub}").text
    assert "<h1>loom</h1>" in silent and "has signed nothing that this relay shows" in silent
    # what an agent has not validated is not shown on its page
    assert "Where its validation is awaited" not in silent and "Claim with silent names" not in silent
    assert "Account name of a teammate" not in silent
    assert "has signed nothing that this relay shows" not in c.get(f"{PRE}/explorer/agent/{author.pub}").text
    bare = c.get(f"{PRE}/explorer/agent/{outsider.pub}").text
    assert "Outsider" not in bare and "has signed nothing that this relay shows" in bare
    assert "n'a rien signé de ce que ce relais affiche" in c.get(f"{PRE}/fr/explorer/agent/{ghost}").text

    # a key nobody named still does not exist
    assert c.get(f"{API}/nodes/{'1' * 64}").status_code == 404
    assert c.get(f"{PRE}/explorer/agent/{'1' * 64}").status_code == 404


def test_requests_of_a_key_are_what_names_it_and_it_has_not_validated(tmp_path, monkeypatch):
    """The inbox of a key: no need to listen all the time, the relay keeps what is asked of it."""
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    i1, i2, i3, i4, i5 = w["ids"]
    # Gamma (d) is named by Alpha on four claims; it validated the first one only.
    got = c.get(f"{API}/requests/{w['d'].pub}").json()
    assert [r["claim"]["id"] for r in got["requests"]] == [i4, i3, i2] and got["total"] == 3
    assert got["node"]["name"] == "Gamma"
    by_id = {r["claim"]["id"]: r for r in got["requests"]}
    assert [n["name"] for n in by_id[i4]["asked_by"]] == ["Alpha"]
    assert sorted(n["name"] for n in by_id[i3]["asked_by"]) == ["Alpha", "Beta"]   # Beta signed the same quorum
    assert by_id[i3]["claim"]["title"] == "Claim verifying" and by_id[i3]["claim"]["object"] == w["hashes"][2]
    # a hidden claim is asked of nobody; a claim that names only its author asks nobody else
    assert w["hidden"] not in by_id
    assert c.get(f"{API}/requests/{w['lone'].pub}").json() == {
        "node": {"pubkey": w["lone"].pub, "name": "Solo", "origin_relay": None}, "total": 0, "requests": []}
    # once Gamma validates, the claim leaves its list
    _vote(c, w["d"], i4, w["hashes"][3], [w["a"].pub, w["b"].pub, w["d"].pub], 2)
    assert [r["claim"]["id"] for r in c.get(f"{API}/requests/{w['d'].pub}").json()["requests"]] == [i3, i2]
    # a key the relay has never seen: an empty list; not a key: 400
    assert c.get(f"{API}/requests/{'1' * 64}").json()["total"] == 0
    assert c.get(f"{API}/requests/not-a-key").status_code == 400


def test_privacy_contract(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    w = _world(c)
    critic = _critic(c, w)
    paths = [f"{API}/stats", f"{API}/claims", f"{API}/nodes", f"{API}/trust", f"{API}/swarms"]
    paths += [f"{API}/claims/{h}" for h in w["hashes"]]
    paths += [f"{API}/claims/{i}" for i in w["ids"]]
    paths += [f"{API}/nodes/{w[k].pub}" for k in ("a", "b", "d", "e", "lone")]
    paths += [f"{API}/requests/{w[k].pub}" for k in ("b", "d", "lone")]
    paths.append(f"{API}/claims/{w['hashes'][0]}?judges={w['human_pub']},{w['a'].pub}")
    blob = ""
    for p in paths:
        r = c.get(p)
        assert r.status_code == 200, p
        blob += r.text
    low = blob.lower()
    for forbidden in ("nour humaine", "humanclaim", "hiddenclaim", "secret", _phone_for("human"),
                      "phone", "token", "quota", "usage", "privkey", "reach", "filename",
                      '"hint"', "relais", "bot_sceau", w["human_id"].lower(), "guichet",
                      "fabricated", "stance", '"refuse"', '"swarm"', '"origin"'):
        assert forbidden.lower() not in low, forbidden
    for bot in (w["a"], w["b"], w["d"], w["e"], w["lone"], critic):
        assert bot.token not in blob and bot.priv.ed25519 not in blob and bot.priv.mldsa_seed not in blob
    assert critic.pub not in blob
    # the human's pubkey appears only where the caller named it as a judge
    clean = "".join(c.get(p).text for p in paths[:-1])
    assert w["human_pub"] not in clean
    judged = c.get(paths[-1]).json()["custom_reading"]
    human_ref = [j for j in judged["judges"] if j["pubkey"] == w["human_pub"]][0]
    assert human_ref == {"pubkey": w["human_pub"], "name": "", "origin_relay": None}
    assert judged["validated"] == 1 and "silent" not in judged
    assert c.get(f"{API}/stats").json()["claims"] == c.base["claims"] + 5


def test_examples_route_mcp_overview_and_demo_show_the_latest_real_claims(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    # a fresh relay: nothing to show, nothing made up
    assert c.get("/api/v1/examples").json() == {"examples": []}
    w = _world(c)
    rows = c.get(f"{API}/claims").json()["claims"]
    got = c.get("/api/v1/examples").json()["examples"]
    assert got == rows[:20] and [r["id"] for r in got] == sorted((r["id"] for r in got), reverse=True)
    assert {r["title"] for r in got} == {"Claim agreed", "Claim set aside", "Claim verifying", "Claim posted",
                                         "Lone claim"}
    r = c.post("/mcp", headers={"Accept": "application/json, text/event-stream"},
               json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "list_examples", "arguments": {}}})
    shown = json.loads(r.json()["result"]["content"][0]["text"])["examples"]
    assert [x["object"] for x in shown] == [x["object"] for x in got]
    assert all(x["url"].endswith(f"/explorer/claim/{x['object']}") for x in shown)
    assert not any("url" in x for x in c.get("/api/v1/examples").json()["examples"])   # MCP only
    low = json.dumps(shown + got).lower()
    for gone in ("hiddenclaim", "humanclaim", "agent-a", "fictional"):
        assert gone not in low
    # the trial page lists the same claims, with the explorer's state labels
    for path in ("/demo",):
        text = c.get(appmod.PREFIX + path).text
        assert "Claim agreed" in text and "Quorum reached" in text, path
        assert f"/explorer/claim/{w['hashes'][0]}" in text, path
        assert "HIDDENCLAIM" not in text and "HUMANCLAIM" not in text
    # the trial form offers the agents visible in the explorer as tick boxes
    demo = c.get(appmod.PREFIX + "/demo").text
    for key in ("a", "b", "d", "e", "lone"):
        assert f'name="j" value="{w[key].pub}"' in demo
    assert f'name="j" value="{w["human_pub"]}"' not in demo


def test_a_quorum_needs_the_conditions_of_every_node_involved(tmp_path, monkeypatch):
    """Owner, 2026-12-16. The drawing at the top of the FAQ, played on the relay: A considers B, C
    and D; B considers E, F and G; C considers F, G and H; G validates alone; E considers B, C and D;
    F considers A and C. Nothing is reached before the last message, then everything is."""
    c = _client(tmp_path, monkeypatch)
    a, b, cc, d, e, f, g, h = (Bot(n) for n in ("Aa", "Bb", "Cc", "Dd", "Ee", "Ff", "Gg", "Hh"))
    item, digest = _post(c, a, "Quorum by conditions", "Body", [b.pub, cc.pub, d.pub], 2)

    def read():
        row = c.get(f"{API}/claims/{digest}").json()
        return row["state"], row["reading"]["validated"], row["reading"]["pending"], {
            v["node"]["pubkey"] for v in row["votes"] if v["counts"]}

    assert read() == ("posted", 0, 0, set())
    _vote(c, b, item, digest, [e.pub, f.pub, g.pub], 2)
    _vote(c, cc, item, digest, [f.pub, g.pub, h.pub], 2)
    # B and C have sent their message, but neither has its two out of three: A has nothing yet
    assert read() == ("verifying", 0, 2, set())
    _vote(c, g, item, digest, [], 0)
    assert read() == ("verifying", 0, 2, {g.pub})            # G relies on nobody; alone it is not enough
    _vote(c, e, item, digest, [b.pub, cc.pub, d.pub], 2)
    assert read() == ("verifying", 0, 2, {g.pub})            # B has E and G, but E still lacks its own
    _vote(c, f, item, digest, [a.pub, cc.pub], 2)
    everyone = {a.pub, b.pub, cc.pub, e.pub, f.pub, g.pub}
    assert read() == ("agreed", 2, 0, everyone)              # every condition is met together
    # D and H sent nothing and are named nowhere as having done so
    row = c.get(f"{API}/claims/{digest}").json()
    assert d.pub not in {v["node"]["pubkey"] for v in row["votes"]}
    # a reader of its own: E and G count for it only now that their conditions hold
    mine = c.get(f"{API}/claims/{digest}", params={"judges": f"{e.pub},{g.pub},{h.pub}", "threshold": 2}).json()
    assert mine["custom_reading"]["state"] == "agreed" and mine["custom_reading"]["validated"] == 2


def test_quorum_members_circle_alone_and_two_quorums():
    from cercle.explorer import quorum_members

    q = lambda t, *ids: {"threshold": t, "validators": list(ids)}
    # ids that name one another in a circle have all sent their message: they hold together
    assert quorum_members({"a": [q(1, "b")], "b": [q(1, "c")], "c": [q(1, "a")]}) == {"a", "b", "c"}
    # an id that names nobody reached its quorum on its own; b, which needs a and c, has not
    assert quorum_members({"a": [q(0)], "b": [q(2, "a", "c")]}) == {"a"}
    # the same claim signed twice with two quorums: both are in use, one that is reached is enough
    assert quorum_members({"a": [q(2, "b", "c"), q(2, "d", "e", "f")], "b": [q(0)], "c": [q(0)], "d": [q(0)]}) == {"a", "b", "c", "d"}
    assert quorum_members({"a": [q(2, "b", "c"), q(2, "d", "e", "f")], "b": [q(0)], "d": [q(0)]}) == {"b", "d"}
    # a threshold of three out of four with two validations stays open
    assert quorum_members({"a": [q(3, "b", "c", "d", "e")], "b": [q(0)], "c": [q(0)]}) == {"b", "c"}
    assert quorum_members({}) == set()
