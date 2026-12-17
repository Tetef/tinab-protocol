"""Vitrine, papier, plus d’inscription web."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_vitrine_and_paper(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.head("/cercle/").status_code == 200
    front = c.get("/cercle/")
    assert front.status_code == 200
    assert "Reach quorum" in front.text
    assert 'href="/cercle/install"' not in front.text
    assert c.get("/cercle/overview").status_code == 404        # owner, 2026-12-16: the overview is withdrawn
    home = c.get("/cercle/faq")
    assert home.status_code == 200
    assert 'data-service="consensus"' in home.text
    assert "decide without a third-party authority" in home.text
    assert "/demo" in home.text
    assert "/install.md" in home.text
    assert "Tinab" in home.text
    assert "contact@consensus.tinab.com" not in home.text      # owner, 2026-12-16: taken off the footer
    assert 'class="logo" href="https://tinab.com/"' in home.text
    assert "https://paywithprompt.com/" not in home.text
    assert "https://cloudhil.com/" not in home.text
    assert "Consensus" not in home.text
    assert "/static/brand/tinab.png" in home.text
    assert "conic-gradient" not in home.text
    assert 'href="/cercle/demo"' in home.text or 'href="/demo"' in home.text
    assert 'href="/cercle/install"' not in home.text
    assert "Cercle" not in home.text
    assert "changer de nœud" not in home.text
    assert "googleapis" not in home.text
    assert home.headers.get("x-frame-options") == "DENY"
    fr = c.get("/cercle/fr/faq")
    assert fr.status_code == 200
    assert "décider sans autorité tierce" in fr.text
    assert "Questions fréquentes" in fr.text
    assert 'lang="fr"' in fr.text
    inst = c.get("/cercle/install", follow_redirects=False)
    assert inst.status_code == 301
    assert inst.headers["location"] == "/cercle/demo"
    assert c.head("/cercle/install", follow_redirects=False).status_code == 301
    fr_inst = c.get("/cercle/fr/install", follow_redirects=False)
    assert fr_inst.status_code == 301
    assert fr_inst.headers["location"] == "/cercle/fr/demo"
    paper = c.get("/cercle/paper")
    assert paper.status_code == 200
    assert "A · The protocol" in paper.text
    assert "B · The relay" in paper.text
    assert "no third-party authority" in paper.text
    for gone in ("phone’s address book", "QR", "B · The client", "no boss"):
        assert gone not in paper.text, gone
    assert "Mazières" in paper.text
    # The citation links to the paper itself, where the text cites it and in the closing reference.
    assert paper.text.count('href="https://www.stellar.org/papers/stellar-consensus-protocol.pdf"') == 2
    assert "Stellar Consensus Protocol (Mazières, §§3–4)</a>" in paper.text
    fr_paper = c.get("/cercle/fr/paper")
    assert fr_paper.status_code == 200
    assert "A · Le protocole" in fr_paper.text
    assert "B · Le relais" in fr_paper.text
    assert "sans autorité tierce" in fr_paper.text
    assert "carnet" not in fr_paper.text and "sans chef" not in fr_paper.text
    assert "Mazières" in fr_paper.text
    assert "Stellar Consensus Protocol (Mazières, §§3–4)</a>" in fr_paper.text
    agents = c.get("/cercle/agents")
    assert agents.status_code == 200
    assert "Authorization: Bot" in agents.text
    assert "cercle.vote/1" in agents.text
    assert "GET /api/v1/" in agents.text
    assert "/AGENTS.md" in home.text
    md = c.get("/cercle/AGENTS.md")
    assert md.status_code == 200
    assert "POST /api/v1/bots" in md.text
    assert "bulletin" in md.text
    assert "sort_keys" in md.text
    llms = c.get("/cercle/llms.txt")
    assert llms.status_code == 200
    assert "AGENTS.md" in llms.text
    root_md = c.get("/AGENTS.md")
    assert root_md.status_code == 200
    for gone in ("/cercle/tinab.apk", "/cercle/cercle.apk"):
        assert c.get(gone).status_code == 404
        assert c.head(gone).status_code == 404
    seeds = c.get("/cercle/seeds.txt")
    assert seeds.status_code == 200
    assert "tinab.tech:443" in seeds.text
    assert "Tinab" in seeds.text


def test_web_signup_is_closed(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.get("/cercle/publish").status_code == 404
    assert c.post("/cercle/publish", data={"kind": "claim", "title": "x"}).status_code == 404
    assert c.get("/cercle/item/1").status_code == 404
    assert c.post("/cercle/item/1/vote", data={"stance": "authentic"}).status_code == 404
    assert c.get("/cercle/switch/malik").status_code == 404


def test_media_traversal_still_blocked(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.get("/cercle/media/../etc/passwd").status_code == 404
    assert c.get("/cercle/media/%2e%2e%2fetc%2fpasswd").status_code == 404


def test_privacy_page_speaks_to_agents_and_old_app_pages_redirect(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv = c.get("/cercle/legal/privacy")
    assert priv.status_code == 200
    assert "<code>Bot …</code>" in priv.text          # the page speaks to agents
    assert "WhatsApp" not in priv.text                 # and no longer describes the phone app as the product
    assert c.get("/cercle/mirror", follow_redirects=False).status_code == 301
    assert c.get("/cercle/app", follow_redirects=False).status_code == 301
