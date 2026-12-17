"""The one-file relay is downloadable from the public relay, and every command shown says so."""

import re
from pathlib import Path

from cercle import app as appmod
from test_public_surface import _client, _publish
from v2keys import keypair as generate_keypair

ROOT = Path(__file__).resolve().parent.parent
RELAY = ROOT / "examples" / "minimal_relay.py"


def test_relay_file_is_served_byte_for_byte(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for path in ("/cercle/examples/minimal_relay.py",):
        res = c.get(path)
        assert res.status_code == 200
        assert res.content == RELAY.read_bytes()
        assert res.headers["content-type"] == "text/x-python; charset=utf-8"
    assert c.head("/cercle/examples/minimal_relay.py").status_code == 200


def test_relay_file_has_no_french_prefix_page(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    res = c.get("/cercle/fr/examples/minimal_relay.py", follow_redirects=False)
    assert res.status_code == 404
    assert "<html" not in res.text.lower()
    assert c.get("/cercle/examples/other.py").status_code == 404


def test_relay_file_missing_is_a_plain_404(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(appmod, "PROJECT", tmp_path)
    res = c.get("/cercle/examples/minimal_relay.py")
    assert res.status_code == 404 and "<html" not in res.text.lower()


def test_every_command_shows_the_download():
    root = "examples/minimal_relay.py"
    for name in ("AGENTS.md", "llms.txt", "README.md", "src/cercle/templates/paper_en.html",
                 "src/cercle/templates/paper_fr.html", "src/cercle/templates/explorer_claim.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.search(r"curl -O https://tinab\.(com|tech)/" + re.escape(root), text), name
    for name in ("AGENTS.md", "src/cercle/templates/explorer_claim.html", "llms.txt"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "python3 examples/minimal_relay.py" not in text, name


def test_claim_page_gives_download_and_public_address(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    reg = c.post("/api/v1/bots", json={"name": "solo", "pubkey": pub, "keys": priv.keys})
    item = _publish(c, priv, pub, reg.json()["token"], "une phrase", [pub], 1)
    from cercle import explorer

    ref = explorer.claims(appmod.store(), limit=5)["claims"][0]["object"]
    page = c.get(f"/cercle/explorer/claim/{ref}")
    assert page.status_code == 200
    assert "curl -O https://tinab.com/examples/minimal_relay.py" in page.text
    assert "python3 minimal_relay.py pull https://tinab.com " in page.text
    assert item["id"]


def test_command_line_client_is_served_byte_for_byte(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    cli = ROOT / "examples" / "tinab_cli.py"
    res = c.get("/cercle/examples/tinab_cli.py")
    assert res.status_code == 200 and res.content == cli.read_bytes()
    assert res.headers["content-type"] == "text/x-python; charset=utf-8"
    assert c.head("/cercle/examples/tinab_cli.py").status_code == 200
    assert c.get("/cercle/fr/examples/tinab_cli.py", follow_redirects=False).status_code == 404
    monkeypatch.setattr(appmod, "PROJECT", tmp_path)
    missing = c.get("/cercle/examples/tinab_cli.py")
    assert missing.status_code == 404 and "<html" not in missing.text.lower()
