"""Weekly count of outside users: a signed claim or a vote received over the network."""

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter

from test_api import _token

OUTSIDE = "198.51.100.21"
OTHER = "198.51.100.22"
OURS = "203.0.113.200"


def _client(tmp_path: Path, monkeypatch, peer="127.0.0.1") -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    lst = tmp_path / "usage-exclusions.toml"
    lst.write_text(f'[[exclude]]\nip = "{OURS}"\nreason = "ours"\n', encoding="utf-8")
    monkeypatch.setenv("USAGE_EXCLUSIONS", str(lst))
    return TestClient(appmod.app, base_url="https://test", client=(peer, 50000))


def _claim(c, token, ip, title):
    head = {"Authorization": f"Bearer {token}"}
    if ip:
        head["X-Real-IP"] = ip
    r = c.post("/api/v1/items", headers=head, json={"title": title, "body": "x", "kind": "claim"})
    assert r.status_code == 201, r.text
    return r.json()["item"]["id"]


def test_totals_count_outside_accounts_only(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, a_id = _token(c, "Ana", "a")
    b, _ = _token(c, "Ben", "b")
    o, _ = _token(c, "Nous", "o")
    item = _claim(c, a, OUTSIDE, "La plage 12 est à moi")       # outside account: counted
    v = c.post(
        f"/api/v1/items/{item}/vote",
        headers={"Authorization": f"Bearer {b}", "X-Real-IP": OTHER},
        json={"stance": "authentic"},
    )
    assert v.status_code == 200 and v.json()["ok"] is True, v.text  # second outside account
    _claim(c, o, OURS, "Essai depuis notre adresse")             # listed address: left out
    _claim(c, o, "", "Essai local")                              # this machine: left out
    data = c.get("/internal/usage-totals").json()
    assert data["users"] == 2 and data["returning"] == 0
    last = data["weeks"][-1]
    assert last["users"] == 2 and last["excluded_actions"] >= 2
    # Example bots that answer inside the same request are never users.
    db = sqlite3.connect(str(tmp_path / "c.db"))
    logged = [r[0] for r in db.execute("SELECT user_id FROM usage_log WHERE ours=0")]
    cols = [r[1] for r in db.execute("PRAGMA table_info(usage_log)")]
    # The same account active the week before: it comes back.
    db.execute(
        "INSERT INTO usage_log (ts, user_id, kind, ours) "
        "SELECT ts-7*86400, user_id, kind, 0 FROM usage_log WHERE user_id=? LIMIT 1",
        (a_id,),
    )
    db.commit()
    db.close()
    assert a_id in logged and cols == ["id", "ts", "user_id", "kind", "ours"]  # no address column
    again = c.get("/internal/usage-totals").json()
    assert again["users"] == 2 and again["returning"] == 1
    text = json.dumps(again)
    assert a_id not in text and OUTSIDE not in text


def test_totals_route_is_closed_from_outside(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.get("/internal/usage-totals").status_code == 200
    assert c.get("/internal/usage-totals", headers={"X-Real-IP": OUTSIDE}).status_code == 404
    assert c.get("/internal/usage-totals", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404
    remote = _client(tmp_path, monkeypatch, peer=OUTSIDE)
    assert remote.get("/internal/usage-totals").status_code == 404


def test_swarm_registry_nodes_are_never_outside_users(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, a_id = _token(c, "Ana", "a")
    s, s_id = _token(c, "Essaim", "s")
    pub = appmod.store().user(s_id).pubkey
    reg = tmp_path / "swarm-nodes.toml"
    reg.write_text(
        f'[[swarm]]\nname = "alpha"\ntitle = "Alpha"\nnodes = [{{name = "n1", pubkey = "{pub}"}}]\n',
        encoding="utf-8",
    )
    _claim(c, a, OUTSIDE, "Une preuve venue de dehors")
    _claim(c, s, OTHER, "Une preuve de notre essaim")
    before = c.get("/internal/usage-totals").json()
    assert before["users"] == 2                      # no registry yet: both count
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    after = c.get("/internal/usage-totals").json()
    assert after["users"] == 1                       # the registry node is ours
    assert pub not in json.dumps(after) and s_id not in json.dumps(after)


def test_origin_check_says_whether_an_address_would_count(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.get("/api/v1/usage/origin", headers={"X-Real-IP": OUTSIDE}).json() == {"counted": True}
    assert c.get("/api/v1/usage/origin", headers={"X-Real-IP": OURS}).json() == {"counted": False}
    assert c.get("/api/v1/usage/origin").json() == {"counted": False}  # this machine, not through nginx
    assert "/api/v1/usage/origin" not in json.dumps(c.get("/openapi.json").json())
    assert c.get("/internal/usage-totals").json()["weeks"][-1]["excluded_actions"] == 0  # asking is not an action

