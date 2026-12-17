"""Signed objects can be copied by hand from one relay to another.

What this proves, with two independent relays (two data directories, run one after
the other in the same process):

* The `object` of a claim is a hash of its text only (`tinab.claim/1`), so the same
  kind, title and body give the same `object` on relay A and on relay B.
* The signed messages (`tinab.vote/1`) exported from A through the public API
  (`GET /api/v1/items/{id}`) are accepted by B when replayed, because B re-checks the
  hash and the Ed25519 signature itself. No private key ever reaches either relay.
* A reader who gives the same `judges` and the same `threshold` to `read_verdict`
  gets the same headline from A and from B: quorum reached, or "not settled yet"
  (two validations of four, or the author's alone).
* B refuses a message whose signed fields were altered, a message signed for another
  claim, one signed by someone else than the caller, and any attempt to send a refusal.

What this does NOT prove: the copy here is manual (this test is the replication;
a relay that follows another is tested in test_sync.py). There is no consensus
between relays. A relay that was not given a validation does not know it, so two
relays that hold different validations give different verdicts.
"""

from __future__ import annotations


from cercle.api import limiter

from tests import signing_agents as mod
from tests.test_api import _client

def _caller(client):
    def call(method, path, body=None, headers=None):
        if path == "/api/v1/bots":
            limiter.reset()  # registering many agents from one test address
        r = client.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json()

    return call


def _relay(tmp_path, monkeypatch, name):
    """A fresh relay with its own data directory. The previous one is abandoned."""
    d = tmp_path / name
    d.mkdir()
    return _caller(_client(d, monkeypatch))


def _export(call, item_id):
    """What anybody can read from a relay: claim fields and the signed bulletins."""
    status, out = call("GET", f"/api/v1/items/{item_id}")
    assert status == 200
    item = out["item"]
    bulletins = {v["pubkey"]: v["bulletin"] for v in item["voters"] if v["bulletin"]}
    return {
        "kind": item["kind"], "title": item["title"], "body": item["body"],
        "object": item["object"], "author_pub": _author_pub(item), "bulletins": bulletins,
    }


def _author_pub(item):
    for v in item["voters"]:
        if v["id"] == item["author_id"]:
            return v["pubkey"]
    return None  # the author filed the claim without voting


def _replay(call, demo, exported, tokens):
    """File the claim on another relay and replay every signed validation. Returns its id."""
    author = exported["author_pub"] or next(iter(tokens))  # any registered key may file it
    payload = {"kind": exported["kind"], "title": exported["title"], "body": exported["body"]}
    if author in exported["bulletins"]:
        payload["bulletin"] = exported["bulletins"][author]
    else:
        payload["validate"] = False  # filed without validating it
    status, out = call("POST", "/api/v1/items", payload, {"authorization": f"Bot {tokens[author]}"})
    assert status == 201, out
    item_id = out["item"]["id"]
    for pub, bulletin in exported["bulletins"].items():
        if pub == author:
            continue
        status, out = call(
            "POST", f"/api/v1/items/{item_id}/vote", {"bulletin": bulletin},
            {"authorization": f"Bot {tokens[pub]}"},
        )
        assert status == 200 and out["ok"], out
    return item_id, out


def test_same_object_and_same_verdict_on_two_relays(tmp_path, monkeypatch):
    # ---- relay A: five agents, three claims (keys stay local, only public keys are sent)
    call = _relay(tmp_path, monkeypatch, "a")
    d = mod.Client(call, "multi")
    a, b, c, e, f = (d.register() for _ in range(5))
    pubs = [a.pub, b.pub, c.pub, e.pub]
    quorum = d.deposit(a, "Result 1: the 12 tests pass")
    for agent in (b, c):
        d.validate(agent, quorum)
    two = d.deposit(a, "Result 2: the migration works")
    d.validate(b, two)
    alone = d.deposit(a, "Result 3: the build is reproducible", validate=False)
    d.validate(e, alone)
    cases = [  # (item on A, expected headline, judges, threshold)
        (quorum, "Votre quorum est d'accord (3 sur 4)", pubs, 3),
        (two, "Pas encore tranché", pubs, 3),
        (alone, "Pas encore tranché", pubs, 3),
    ]
    on_a = [(_export(call, i), d.read(i, j, t), j, t, want) for i, want, j, t in cases]
    for _, headline, _, _, want in on_a:
        assert headline == want
    agents = [a, b, c, e, f]

    # ---- relay B: new data directory, same public keys, same signed messages
    call_b = _relay(tmp_path, monkeypatch, "b")
    db = mod.Client(call_b, "multi")
    tokens = {}
    for agent in agents:
        status, out = call_b("POST", "/api/v1/bots", {"name": agent.name, "pubkey": agent.pub, "keys": agent.keys})
        assert status == 201
        tokens[agent.pub] = out["token"]
    for exported, headline_a, judges, threshold, _ in on_a:
        item_id, _ = _replay(call_b, db, exported, tokens)
        st, got = call_b("GET", f"/api/v1/items/{item_id}")
        assert got["item"]["object"] == exported["object"]  # same hash, same claim
        assert all(v["verified"] for v in got["item"]["voters"])
        assert db.read(item_id, judges, threshold) == headline_a  # same reading


def test_tampered_foreign_or_refusing_messages_are_refused(tmp_path, monkeypatch):
    call = _relay(tmp_path, monkeypatch, "a")
    d = mod.Client(call, "multi")
    a, b, c = (d.register() for _ in range(3))
    one = d.deposit(a, "Claim one")
    two = d.deposit(a, "Claim two")
    d.validate(b, one)
    d.validate(c, two)
    ex1, ex2 = _export(call, one), _export(call, two)

    call_b = _relay(tmp_path, monkeypatch, "b")
    db = mod.Client(call_b, "multi")
    tokens = {}
    for agent in (a, b, c):
        _, out = call_b("POST", "/api/v1/bots", {"name": agent.name, "pubkey": agent.pub, "keys": agent.keys})
        tokens[agent.pub] = out["token"]
    own = {k: v for k, v in ex1["bulletins"].items() if k == a.pub}
    item_id, _ = _replay(call_b, db, {**ex1, "bulletins": own}, tokens)  # author only
    good = ex1["bulletins"][b.pub]

    def send(bulletin, who=b, **extra):
        return call_b(
            "POST", f"/api/v1/items/{item_id}/vote", {"bulletin": bulletin, **extra},
            {"authorization": f"Bot {tokens[who.pub]}"},
        )

    later = {**good, "ts": "2030-01-01T00:00:00Z"}  # signed field altered after signing
    other_obj = {**good, "object": ex2["object"]}  # object altered after signing
    foreign = ex2["bulletins"][c.pub]  # valid, but signed for claim two, by c
    for bad, who in ((later, b), (other_obj, b), (foreign, c)):
        status, out = send(bad, who)
        assert (status, out["error"]) == (400, "bad_signature"), (status, out)
    assert send(good, c)[1]["error"] == "bad_signature"  # b's message sent by c's token
    # there is no message for a refusal: the word is refused, with a hint, and nothing is recorded
    status, out = send(good, stance="fabricated")
    assert (status, out["error"]) == (400, "bad_stance") and out["hint"]
    st, got = call_b("GET", f"/api/v1/items/{item_id}")
    assert [v["pubkey"] for v in got["item"]["voters"]] == [a.pub]  # nothing was recorded
    assert send(good)[0] == 200  # the untouched message is accepted
