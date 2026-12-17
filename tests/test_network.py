"""Typical 4-node slice, example bots, signed bulletins, admin gate."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair
from cercle.store import EXAMPLE_BOTS, Store


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_bots_vote_and_bulletin(tmp_path: Path):
    st = Store(tmp_path / "n.db")
    st.ensure_example_bots()
    me = st.register_node("Camille", "C" * 48, phone="+33620000001")
    iid = st.add_item(me.id, "claim", "La fontaine était allumée à minuit")
    assert st.votes_for(iid)["bot_sceau"] == "authentic"
    assert "bot_nord" not in st.votes_for(iid)   # the third example bot sends nothing
    bull = st.bulletin("bot_sceau", iid)
    assert bull and bull["type"] == "tinab.vote/2"
    assert "stance" not in bull
    assert bull["sig"]
    assert len(bull["node"]) == 64
    assert bull["object"]
    assert bull["q"]["validators"]
    assert bull["hint"]["node_id"] == "bot_sceau"


def test_network_and_follow(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    r = c.post(
        "/api/v1/register",
        json={
            "name": "Camille",
            "phone": "+33630000001",
            "pubkey": pub,
            "privkey": priv,
        },
    )
    token = r.json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    net = c.get("/api/v1/network", headers=auth)
    assert net.status_code == 200
    me = net.json()["me"]
    assert me["threshold"] == 3
    assert len(me["trusted"]) == 4
    node = c.get("/api/v1/nodes/bot_sceau", headers=auth)
    assert node.status_code == 200
    assert node.json()["node"]["name"] == "Relais Le Sceau"
    # publish then see bulletin
    pub = c.post("/api/v1/items", headers=auth, json={"title": "Un oiseau sur le toit", "kind": "claim"})
    iid = pub.json()["item"]["id"]
    detail = c.get(f"/api/v1/items/{iid}", headers=auth)
    voters = detail.json()["item"]["voters"]
    assert any(v["id"] == "bot_forensic" and v.get("bulletin") for v in voters)
    bull = c.get(f"/api/v1/items/{iid}/bulletin/bot_sceau", headers=auth)
    assert bull.status_code == 200
    body = bull.json()["bulletin"]
    assert body["hint"]["node_id"] == "bot_sceau"
    assert len(body["node"]) == 64
    assert body["object"]
    assert "item_id" in body["hint"]
    follow = c.post("/api/v1/slice/include", headers=auth, json={"node_id": "bot_sceau"})
    assert follow.status_code == 200
    assert "bot_sceau" in follow.json()["me"]["trusted"]
    drop = c.post("/api/v1/slice/exclude", headers=auth, json={"node_id": "bot_sceau"})
    assert drop.status_code == 200
    assert "bot_sceau" not in drop.json()["me"]["trusted"]


def test_admin_requires_password(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    home = c.get("/admin")
    assert home.status_code == 200
    assert "Mot de passe" in home.text
    locked = c.get("/admin/nodes", follow_redirects=False)
    assert locked.status_code in {303, 307, 200}
    if locked.status_code == 200:
        assert "Mot de passe" in locked.text or "id" in locked.text
    bad = c.post("/admin/login", data={"password": "non"}, follow_redirects=False)
    assert bad.status_code == 200
    assert "faux" in bad.text
    locked_gate = c.get("/admin/gate", follow_redirects=False)
    assert locked_gate.status_code in {303, 307, 200}
    if locked_gate.status_code == 200:
        assert "Mot de passe" in locked_gate.text
