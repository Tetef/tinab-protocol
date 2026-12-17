"""A relay can follow another relay: pull synchronisation of signed claims and validations.

Two independent relays (two data directories, both alive at once; a request goes to
the one that owns it). Agents sign with real keys (tinab.vote/2: Ed25519 and ML-DSA-65); the
follower never sees a private key and never trusts the peer: it recomputes every claim hash,
reads the two public keys of each node from the peer and checks they hash to its id, and
verifies every bulletin itself (`cercle.sync`). Messages of format 1 are counted as refused. What is NOT proved here: any consensus
between relays, or any network transport (the peer is reached through a TestClient).
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time

from cercle import app as appmod, sync
from cercle.api import limiter
from cercle.crypto import build_legacy_vote, generate_keypair, pubkey_of
from cercle.store import CLAIM_TYPE, LEGACY_CLAIM_TYPE, REQUEST_ORIGIN, User
from v2keys import build_vote, keypair

from tests.test_api import _client

PEER = "https://relay-a.example"
TS = "2026-12-08T10:00:00Z"


def _caller(client):
    def call(method, path, body=None, headers=None):
        if path == "/api/v1/bots":
            limiter.reset()  # registering many agents from one test address
        r = client.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json()

    return call


def digest_of(kind, title, body, head=CLAIM_TYPE):
    return hashlib.sha256(f"{head}\n{kind}\n{title}\n{body}".encode()).hexdigest()


class Agent:
    def __init__(self, name):
        self.name = name
        self.priv, self.pub = keypair()
        self.token = None

    def refusal(self, obj):
        """A signed refusal of the earlier type (cercle.vote/1), by the Ed25519 half of the keys."""
        ed = pubkey_of(self.priv.ed25519)
        return build_legacy_vote(self.priv.ed25519, ed, obj, "fabricated", {"threshold": 1, "validators": [ed]}, TS)

    def headers(self):
        return {"Authorization": f"Bot {self.token}"}

    def q(self):
        return {"threshold": 1, "validators": [self.pub]}


class Relay:
    """One relay with its own data directory; `call` always talks to this one."""

    def __init__(self, tmp_path, monkeypatch, name):
        d = tmp_path / name
        d.mkdir()
        self.client = _client(d, monkeypatch)
        self.client.get("/api/v1/health")
        self.store = appmod.store()
        self._call = _caller(self.client)
        self.ids = {}   # id -> object, for what was filed here

    def call(self, method, path, body=None, headers=None):
        appmod._store = self.store
        return self._call(method, path, body, headers)

    def register(self, name, agent=None):
        agent = agent or Agent(name)
        status, out = self.call("POST", "/api/v1/bots", {"name": name, "pubkey": agent.pub, "keys": agent.priv.keys})
        assert status == 201, out
        agent.token = out["token"]
        return agent

    def deposit(self, agent, title, body, validate=True):
        digest = digest_of("claim", title, body)
        payload = {"kind": "claim", "title": title, "body": body}
        if validate:
            payload["bulletin"] = build_vote(agent.priv, agent.pub, digest, agent.q(), TS)
        else:
            payload["validate"] = False
        status, out = self.call("POST", "/api/v1/items", payload, agent.headers())
        assert status == 201, out
        item = out["item"]
        assert item["object"] == digest
        self.ids[item["id"]] = digest
        return item["id"]

    def history(self, title, body, n):
        """A claim and its validations as stored before format 2: cercle.claim/1 text, nodes whose
        id is an Ed25519 key, cercle.vote/1 messages. Written to the store: no entry takes them now."""
        keys = [generate_keypair() for _ in range(n)]
        obj = digest_of("claim", title, body, LEGACY_CLAIM_TYPE)
        uids = []
        for i, (_priv, pub) in enumerate(keys):
            uid = f"k_hist{i}{pub[:6]}"
            with self.store._lock:
                self.store._upsert_user_unlocked(User(uid, f"old-{i}", "bot", "", 1, [uid], pub, None, False))
                self.store.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
                self.store.conn.commit()
            uids.append(uid)
        item_id = self.store.add_item(uids[0], "claim", title, body, None, None, None)
        self.store.conn.execute("UPDATE items SET claim_type=? WHERE id=?", (LEGACY_CLAIM_TYPE, item_id))
        for (priv, pub), uid in zip(keys, uids):
            msg = build_legacy_vote(priv, pub, obj, "authentic", {"threshold": 1, "validators": [pub]}, TS)
            blob = json.dumps(msg)
            self.store.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                                    (uid, item_id, "authentic", blob))
            self.store.conn.execute(
                "INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                (uid, item_id, blob, "2026-12-08 10:00 UTC"))
        self.store.conn.commit()
        self.ids[item_id] = obj
        return item_id, [pub for _p, pub in keys], [priv for priv, _p in keys]

    def validate(self, agent, item_id):
        digest = self.ids[item_id] if item_id in self.ids else self.object_of(item_id)
        bull = build_vote(agent.priv, agent.pub, digest, agent.q(), TS)
        status, out = self.call("POST", f"/api/v1/items/{item_id}/vote", {"bulletin": bull}, agent.headers())
        assert status == 200 and out["ok"], out

    def object_of(self, item_id):
        return self.call("GET", f"/api/v1/items/{item_id}")[1]["item"]["object"]

    def item_id(self, obj):
        status, out = self.call("GET", f"/api/v1/explorer/claims/{obj}")
        return out["id"] if status == 200 else None

    def read(self, obj, judges, threshold):
        status, out = self.call(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "read_verdict",
                        "arguments": {"item_id": self.item_id(obj), "judges": judges, "threshold": threshold}}},
            {"Accept": "application/json, text/event-stream"},
        )
        assert status == 200, out
        return json.loads(out["result"]["content"][0]["text"])["headline"]

    def table(self, name):
        return self.store.select(f"SELECT COUNT(*) FROM {name}")[0][0]

    def record(self):
        """{(object, validator pubkey)} of every verified validation the explorer shows."""
        out = set()
        for c in self.claims():
            _, d = self.call("GET", f"/api/v1/explorer/claims/{c['object']}")
            for v in d["votes"]:
                if v["verified"]:
                    out.add((c["object"], v["node"]["pubkey"]))
        return out

    def claims(self):
        """The agents' claims, oldest first."""
        _, lst = self.call("GET", "/api/v1/explorer/claims?order=asc&limit=100")
        return lst["claims"]

    def objects(self):
        return [c["object"] for c in self.claims()]


def _sync(follower, peer, **kw):
    return sync.sync_from(follower.store, PEER, peer.call, **kw)


def _scenario(a):
    """Five agents and three claims on relay `a`: quorum reached, nothing validated, a short count."""
    ag = [a.register(n) for n in ("agent-a", "agent-b", "agent-c", "agent-d", "agent-e")]
    x, b, c, e, _f = ag
    pubs = [x.pub, b.pub, c.pub, e.pub]
    ok = a.deposit(x, "Patch 9c1f4e: the 12 tests pass", "Patch, validated by three.")
    a.validate(b, ok)
    a.validate(c, ok)                       # e sends nothing
    no = a.deposit(x, "Patch 5b07d2: the migration fails", "Patch, nobody validates.", validate=False)
    tie = a.deposit(x, "Patch 2d6c90: a regression", "Patch, validated by two.")
    a.validate(b, tie)                      # c and e send nothing
    objs = {"ok": a.ids[ok], "no": a.ids[no], "tie": a.ids[tie]}
    return ag, pubs, objs, {"ok": ok, "no": no, "tie": tie}


def test_follower_holds_same_objects_votes_and_verdicts(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    _ag, pubs, objs, _ids = _scenario(a)
    rep = _sync(b, a)
    assert rep["error"] is None
    assert (rep["claims_new"], rep["claims_refused"], rep["claims_skipped"]) == (3, 0, 0)
    # ok 3 (x, b, c), no 0, tie 2 (x, b)
    assert (rep["votes_new"], rep["votes_refused"], rep["votes_conflicts"]) == (5, 0, 0)
    assert rep["nodes_new"] == 3                     # x, b, c; e never sent anything: no node
    assert sorted(b.objects()) == sorted(a.objects())
    assert b.record() == a.record() and len(b.record()) == 5
    # the same reading on both relays
    assert a.read(objs["ok"], pubs, 3) == b.read(objs["ok"], pubs, 3)
    assert b.read(objs["ok"], pubs, 3).startswith("Votre quorum est d'accord (3 sur 4)")
    assert a.read(objs["tie"], pubs, 3) == b.read(objs["tie"], pubs, 3)
    assert b.read(objs["tie"], pubs, 3).startswith("Pas encore tranché")
    assert a.read(objs["no"], pubs, 3) == b.read(objs["no"], pubs, 3)
    assert b.read(objs["no"], pubs, 3).startswith("Pas encore tranché")
    st, got = b.call("GET", f"/api/v1/items/{b.item_id(objs['ok'])}")
    assert st == 200 and got["item"]["object"] == objs["ok"]
    assert got["item"]["claim_text"].startswith("tinab.claim/1\n")
    assert all(v["verified"] for v in got["item"]["voters"])
    assert all(v["bulletin"]["type"] == "tinab.vote/2" for v in got["item"]["voters"] if v["bulletin"])
    # imported nodes carry no token and no quota
    assert b.table("bot_keys") == 0


def test_older_claims_arrive_with_the_same_object_and_format_1_is_not_copied(tmp_path, monkeypatch):
    from cercle import explorer

    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    ag = [a.register(n) for n in ("new-a", "new-b", "new-c", "new-d")]
    x, y, z, w = ag
    pubs = [p.pub for p in ag]
    old, old_pubs, old_privs = a.history("A claim filed by an older client", "Hashed with cercle.claim/1.", 3)
    # its author moved to format 2 (a link signed by the old key and both new keys)
    from cercle.crypto import build_rekey, new_signer

    moved = new_signer()
    st, out = a.call("POST", "/api/v1/keys", {"keys": moved.keys,
                                               "rekey": build_rekey(old_privs[0], moved, "2026-12-11T09:00:00Z")})
    assert st == 201 and out["linked"]["old"] == old_pubs[0], out
    for agent in (x, y, z):
        a.validate(agent, old)                      # current messages on the older claim
    new = a.deposit(x, "A claim filed today", "Hashed with tinab.claim/1.")
    a.validate(y, new)
    a.validate(w, new)
    assert a.ids[old] == digest_of("claim", "A claim filed by an older client", "Hashed with cercle.claim/1.", LEGACY_CLAIM_TYPE)
    assert a.read(a.ids[old], old_pubs, 3).startswith("Votre quorum est d'accord (3 sur 3)")   # stored: it counts
    rep = _sync(b, a)
    assert rep["error"] is None and (rep["claims_new"], rep["claims_refused"]) == (2, 0)
    # three validations of format 1 are refused: no relay takes them as new, a copy included
    assert (rep["votes_new"], rep["votes_refused"]) == (6, 3)
    assert sorted(b.objects()) == sorted(a.objects())
    assert a.ids[old] in b.objects() and a.ids[new] in b.objects()
    assert b.record() == {r for r in a.record() if r[1] not in old_pubs} and len(b.record()) == 6
    for obj in (a.ids[old], a.ids[new]):
        assert a.read(obj, pubs, 3) == b.read(obj, pubs, 3)
    assert b.read(a.ids[old], pubs, 3).startswith("Votre quorum est d'accord (3 sur 4)")
    assert b.read(a.ids[new], pubs, 3).startswith("Votre quorum est d'accord (3 sur 4)")
    assert b.read(a.ids[old], old_pubs, 3).startswith("Pas encore tranché")
    assert all(b.store.user_by_pubkey(p) is None for p in old_pubs)
    # the copy of the earlier claim is filed under the id its author has now
    author = b.store.user_by_pubkey(moved.id)
    assert author is not None and b.store.item(b.item_id(a.ids[old]), None).author_id == author.id
    _, got = b.call("GET", f"/api/v1/items/{b.item_id(a.ids[old])}")
    assert got["item"]["claim_text"].startswith("cercle.claim/1\n")
    assert got["item"]["object"] == a.ids[old]
    _, got = b.call("GET", f"/api/v1/items/{b.item_id(a.ids[new])}")
    assert got["item"]["claim_text"].startswith("tinab.claim/1\n")
    # the peer shows each message with its format; the follower holds format 2 only
    _, d = a.call("GET", f"/api/v1/explorer/claims/{a.ids[old]}")
    assert {(v["bulletin"]["type"], v["format"]) for v in d["votes"]} == {("cercle.vote/1", 1), ("tinab.vote/2", 2)}
    assert {tuple(v["algorithms"]) for v in d["votes"]} == {("ed25519",), ("ed25519", "ml-dsa-65")}
    _, d = b.call("GET", f"/api/v1/explorer/claims/{a.ids[old]}")
    assert {v["bulletin"]["type"] for v in d["votes"]} == {"tinab.vote/2"}


def test_a_legacy_refusal_served_by_a_peer_is_counted_and_not_stored(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    x, y, z = (a.register(n) for n in ("ref-a", "ref-b", "ref-c"))
    item = a.deposit(x, "A claim a peer still serves a refusal on", "Body.")
    a.validate(y, item)
    obj = a.ids[item]

    def serving_a_refusal(method, path, body=None, headers=None):
        status, out = a.call(method, path, body, headers)
        if status != 200 or "/explorer/claims/" not in path:
            return status, out
        out = copy.deepcopy(out)
        refusal = z.refusal(obj)
        assert refusal["type"] == "cercle.vote/1"
        out["votes"].append({"node": {"pubkey": z.pub, "name": "ref-c"}, "verified": True, "bulletin": refusal})
        return status, out

    rep = sync.sync_from(b.store, PEER, serving_a_refusal)
    assert rep["error"] is None and rep["claims_new"] == 1
    assert rep["votes_refused"] == 1 and rep["votes_new"] == 2      # x and y
    assert b.store.user_by_pubkey(z.pub) is None                     # the refusal created no node
    assert b.table("retired_refusals") == 0
    assert all(row[0] != "fabricated" for row in b.store.select("SELECT stance FROM votes"))
    assert (obj, z.pub) not in b.record() and len(b.record()) == 2


def test_second_run_is_a_no_op_and_new_votes_arrive_later(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    ag, pubs, objs, ids = _scenario(a)
    _sync(b, a)
    tables = ("items", "votes", "vote_bulletins", "users", "events", "sync_origin")
    before = {t: b.table(t) for t in tables}
    rep = _sync(b, a)
    assert (rep["claims_new"], rep["votes_new"], rep["nodes_new"], rep["error"]) == (0, 0, 0, None)
    assert {t: b.table(t) for t in tables} == before
    # a validation made on A afterwards shows up on B after the next run, and only that one
    f = ag[4]
    a.validate(f, ids["tie"])
    rep = _sync(b, a)
    assert (rep["votes_new"], rep["nodes_new"], rep["claims_new"]) == (1, 1, 0)
    assert b.record() == a.record()
    # tie: x, b, f validate; c and e sent nothing
    assert b.read(objs["tie"], pubs + [f.pub], 3).startswith("Votre quorum est d'accord (3 sur 5)")
    assert a.read(objs["tie"], pubs + [f.pub], 3).startswith("Votre quorum est d'accord (3 sur 5)")
    assert _sync(b, a)["votes_new"] == 0


def test_tampered_entries_are_refused_and_counted_the_rest_imports(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    ag, _pubs, objs, _ids = _scenario(a)
    f = ag[4]
    liar_ids = a.deposit(ag[1], "Claim validated by f", "Body.")
    a.validate(f, liar_ids)
    liar_obj = a.ids[liar_ids]

    def lying(method, path, body=None, headers=None):
        status, out = a.call(method, path, body, headers)
        if status != 200 or "/explorer/claims/" not in path:
            return status, out
        out = copy.deepcopy(out)
        if out["object"] == objs["ok"]:
            for v in out["votes"]:
                pub = v["node"]["pubkey"]
                if pub == ag[1].pub:
                    v["bulletin"]["ts"] = "2026-12-09T00:00:00Z"      # signed field changed
                elif pub == ag[2].pub:
                    v["bulletin"]["sig"] = "0" * 128
        if out["object"] == objs["tie"]:
            for v in out["votes"]:
                if v["node"]["pubkey"] == ag[1].pub:
                    v["bulletin"]["object"] = objs["no"]
        if out["object"] == objs["no"]:
            out["body"] = out["body"] + " (edited)"  # the text no longer hashes to its object
        for v in out["votes"]:
            if v["node"]["pubkey"] == f.pub:
                # a genuine, signed refusal of the earlier type: it is not a message any more
                v["bulletin"] = f.refusal(liar_obj)
        return status, out

    rep = sync.sync_from(b.store, PEER, lying)
    assert rep["error"] is None
    assert rep["claims_refused"] == 1  # the edited claim
    assert rep["votes_refused"] == 4  # two on "ok", one on "tie", one refusal by f
    assert rep["claims_new"] == 3 and rep["votes_new"] == 3
    assert b.objects().count(objs["no"]) == 0
    assert f.pub not in {pub for (_o, pub) in b.record()}  # a refused message creates no node
    assert b.store.user_by_pubkey(f.pub) is None


def test_hidden_items_are_not_exported(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    _ag, _pubs, objs, ids = _scenario(a)
    a.store.hide_item(ids["no"], "spam")
    _, lst = a.call("GET", "/api/v1/explorer/claims?order=asc&limit=100")
    assert objs["no"] not in [c["object"] for c in lst["claims"]]
    assert a.call("GET", f"/api/v1/explorer/claims/{objs['no']}")[0] == 404
    assert a.call("GET", f"/api/v1/explorer/claims/{ids['no']}")[0] == 404
    rep = _sync(b, a)
    assert rep["claims_new"] == 2 and objs["no"] not in b.objects()
    # hidden later: B never deletes what it already holds
    a.store.hide_item(ids["tie"], "spam")
    assert _sync(b, a)["claims_new"] == 0 and objs["tie"] in b.objects()


def test_feed_order_is_stable_and_bulletins_are_complete(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    _ag, _pubs, objs, ids = _scenario(a)
    pages = [a.call("GET", f"/api/v1/explorer/claims?order=asc&limit=4&offset={o}")[1] for o in (0, 4, 8)]
    got = [c["id"] for p in pages for c in p["claims"]]
    assert got == sorted(got) and set(ids.values()) <= set(got)
    _, d = a.call("GET", f"/api/v1/explorer/claims/{objs['ok']}")
    for v in d["votes"]:
        assert set(v["bulletin"]) == {"type", "node", "object", "q", "ts", "sig"}
        assert v["bulletin"]["type"] == "tinab.vote/2"
        assert v["bulletin"]["node"] == v["node"]["pubkey"] and v["bulletin"]["object"] == objs["ok"]


def test_local_data_untouched_and_the_conflict_rule(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    ag, _pubs, objs, _ids = _scenario(a)
    # B has its own agent and claim. Agent e (same key as on A, where it validated nothing)
    # filed the same claim here, which validated it.
    mine = b.register("local-agent")
    own = b.deposit(mine, "A local claim", "Only here.")
    e = ag[3]
    b.register("agent-d", agent=e)   # the same key, registered on B too (the token is B's own)
    same = b.deposit(e, "Patch 9c1f4e: the 12 tests pass", "Patch, validated by three.")
    assert b.ids[same] == objs["ok"]
    snapshot = lambda: b.store.select(
        "SELECT v.user_id, v.item_id, v.stance, v.bulletin FROM votes v ORDER BY 1,2"
    )
    local_before = [tuple(r) for r in snapshot() if r[1] in (own, same)]
    items_before = [tuple(r) for r in b.store.select("SELECT * FROM items WHERE id IN (?,?)", (own, same))]
    rep = _sync(b, a)
    assert rep["votes_conflicts"] == 0
    assert [tuple(r) for r in b.store.select("SELECT * FROM items WHERE id IN (?,?)", (own, same))] == items_before
    after = [tuple(r) for r in snapshot() if r[1] in (own, same)]
    assert all(row in after for row in local_before)  # nothing local changed
    assert b.store.votes_for(same)[b.store.user_by_pubkey(e.pub).id] == "authentic"
    # the other validations of A on that claim attached to the local item (same object)
    assert b.item_id(objs["ok"]) == same
    assert len(b.store.votes_for(same)) == 4         # x, b, c from A, and e's own
    assert b.store.claim_origin(same) is None  # the claim itself is local


def test_two_relays_following_each_other_converge(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    _ag, _pubs, objs, _ids = _scenario(a)
    g, h = b.register("agent-g"), b.register("agent-h")
    mine = b.deposit(g, "A claim filed on B", "Body.")
    assert h.pub and mine                              # h sends nothing about it
    for _ in range(2):
        _sync(b, a)
        sync.sync_from(a.store, "https://relay-b.example", b.call)
    assert sorted(a.objects()) == sorted(b.objects()) and len(a.objects()) == 4
    assert a.record() == b.record() and len(a.record()) == 6   # 5 + g's own
    assert sync.sync_from(a.store, "https://relay-b.example", b.call)["votes_new"] == 0
    assert _sync(b, a)["claims_new"] == 0


def test_imports_never_reach_the_usage_counters(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    _scenario(a)
    g = b.register("agent-g")
    b.deposit(g, "A local claim", "Body.")
    usage = lambda: [tuple(r) for r in b.store.select("SELECT user_id, kind, ours FROM usage_log")]
    local = usage()
    assert local  # a local claim over the network is logged
    token = REQUEST_ORIGIN.set("203.0.113.9")  # even inside a request context
    try:
        rep = _sync(b, a)
    finally:
        REQUEST_ORIGIN.reset(token)
    assert rep["votes_new"] == 5
    assert usage() == local
    totals = b.store.usage_totals(0, int(time.time()) + 86400)
    assert json.dumps(totals).count("agent-") == 0


def test_a_later_registration_attaches_to_the_imported_node(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    ag, _pubs, objs, _ids = _scenario(a)
    _sync(b, a)
    c = ag[2]
    node = b.store.user_by_pubkey(c.pub)
    _, nodes = b.call("GET", "/api/v1/explorer/nodes?limit=100")
    row = next(n for n in nodes["nodes"] if n["pubkey"] == c.pub)
    assert row["origin_relay"] == PEER
    assert {x["origin_relay"] for x in b.claims()} == {PEER}
    # The key is known here (it came with the copy): whoever registers it proves they hold it.
    status, out = b.call("POST", "/api/v1/bots", {"name": "agent-c", "pubkey": c.pub})
    assert status == 409 and out["error"] == "key_registered"
    _, started = b.call("POST", "/api/v1/recover/start", {"pubkey": c.pub})
    proof = c.priv.sign(started["challenge"].encode(), "tinab.recover/2")
    status, out = b.call("POST", "/api/v1/bots", {"name": "agent-c", "pubkey": c.pub, "sig": proof})
    assert status == 201 and out["me"]["id"] == node.id  # same node, now with a token
    assert b.store.user_by_pubkey(c.pub).id == node.id
    _, nodes = b.call("GET", "/api/v1/explorer/nodes?limit=100")
    assert next(n for n in nodes["nodes"] if n["pubkey"] == c.pub)["origin_relay"] is None
    # the peer's own rows say null
    assert {x["origin_relay"] for x in a.claims()} == {None}


def test_malformed_peer_answers_never_raise(tmp_path, monkeypatch):
    b = Relay(tmp_path, monkeypatch, "b")

    def boom(*_a, **_k):
        raise OSError("connection refused")

    assert "network" in sync.sync_from(b.store, PEER, boom)["error"]
    assert sync.sync_from(b.store, PEER, lambda *a, **k: (500, {}))["error"]
    assert sync.sync_from(b.store, PEER, lambda *a, **k: (200, {"claims": "x"}))["error"]
    assert sync.sync_from(b.store, PEER, lambda *a, **k: (200, None))["error"]
    junk = [None, 3, "x", {}, {"object": "zz"}, {"object": "a" * 64, "validations": "many"},
            {"object": "a" * 64, "agree": "many"}]
    rep = sync.sync_from(b.store, PEER, lambda *a, **k: (200, {"claims": junk}))
    assert rep["error"] is None and rep["claims_refused"] == len(junk) and rep["claims_new"] == 0

    obj = "a" * 64
    row = {"object": obj, "kind": "claim", "title": "T", "validations": 0}

    def call(method, path, body=None, headers=None):
        if "/explorer/claims/" in path:
            return 200, {"object": obj, "kind": "claim", "title": "T", "body": "B", "author": "no"}
        return 200, {"claims": [row]}

    rep = sync.sync_from(b.store, PEER, call)
    assert rep["claims_refused"] == 1 and rep["error"] is None and b.objects() == []
    row = {"object": obj, "kind": "claim", "title": "T", "agree": 0, "refuse": 0}   # an older peer
    rep = sync.sync_from(b.store, PEER, call)
    assert rep["claims_refused"] == 1 and rep["error"] is None and b.objects() == []


def test_empty_peers_file_starts_nothing(tmp_path, monkeypatch):
    b = Relay(tmp_path, monkeypatch, "b")
    assert sync.load_peers() == []  # the tracked config/peers.toml lists nobody
    empty = tmp_path / "peers.toml"
    empty.write_text("# no peers\n")
    calls = []
    before = {t.name for t in threading.enumerate()}
    assert sync.start_background(b.store, empty, make_call=lambda u: calls.append(u)) is None
    assert {t.name for t in threading.enumerate()} == before and not calls
    assert "tinab-sync" not in before
    st, out = b.call("GET", "/api/v1/sync/status")
    assert (st, out) == (200, {"peers": []})


def test_peer_list_rules_and_background_loop_with_status(tmp_path, monkeypatch):
    a = Relay(tmp_path, monkeypatch, "a")
    b = Relay(tmp_path, monkeypatch, "b")
    _scenario(a)
    cfg = tmp_path / "peers2.toml"
    cfg.write_text(
        '[[peer]]\nurl = "http://example.org"\n[[peer]]\nurl = "ftp://x.example"\n'
        '[[peer]]\nurl = "https://user:pw@x.example"\n[[peer]]\nurl = "https://r.example/"\nevery = 5\n'
        '[[peer]]\nurl = "http://127.0.0.1:9"\nevery = 900\n'
    )
    assert sync.load_peers(cfg) == [
        {"url": "https://r.example", "every": 60}, {"url": "http://127.0.0.1:9", "every": 900},
    ]
    cfg.write_text('[[peer]]\nurl = "http://127.0.0.1:9"\n')
    monkeypatch.setenv("CERCLE_PEERS", str(cfg))
    st, out = b.call("GET", "/api/v1/sync/status")
    assert out == {"peers": [{"url": "http://127.0.0.1:9", "every": 600, "last_run": None, "report": None}]}
    t = sync.start_background(b.store, cfg, make_call=lambda url: a.call)
    try:
        assert t is not None and t.daemon and t.name == "tinab-sync"
        for _ in range(100):
            out = {"peers": sync.status()}
            if out["peers"][0]["last_run"]:
                break
            time.sleep(0.1)
    finally:
        sync.stop_background()
        t.join(5)
    peer = out["peers"][0]
    assert peer["report"]["claims_new"] == 3 and peer["report"]["error"] is None
    assert set(peer) == {"url", "every", "last_run", "report"}
    assert len(b.objects()) == 3
