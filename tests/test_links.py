"""Links that led nowhere: the old legal-notice address, and a French link to a file that has no French copy."""
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod

P = appmod.PREFIX


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    from cercle.api import limiter

    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test", follow_redirects=False)


def test_the_old_legal_notice_address_leads_to_the_page_of_today(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for old, new in (("/mentions-legales/", "/legal/mentions"), ("/mentions-legales", "/legal/mentions"),
                     ("/fr/mentions-legales/", "/fr/legal/mentions"), ("/fr/mentions-legales", "/fr/legal/mentions")):
        moved = c.get(P + old)
        assert moved.status_code == 301 and moved.headers["location"] == P + new, old
        assert c.get(moved.headers["location"]).status_code == 200, old
    head = c.head(P + "/mentions-legales/")
    assert head.status_code == 301 and head.headers["location"] == P + "/legal/mentions"
    assert "mentions-legales" not in c.get("/sitemap.xml").text        # an old address is not advertised


def test_the_french_claim_page_links_to_the_agent_file_that_exists(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for path in ("/fr/demo", "/demo"):
        page = c.get(P + path)
        assert page.status_code == 200
        assert "/fr/AGENTS.md" not in page.text, path
        assert f'href="{P}/AGENTS.md"' in page.text, path
    assert c.get(P + "/AGENTS.md").status_code == 200
    assert c.get(P + "/fr/AGENTS.md").status_code == 404               # there is no French copy to link to


BROWSER = {"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def test_a_dead_address_shows_a_page_to_a_person(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    en = c.get(P + "/an-old-page", headers=BROWSER)
    assert en.status_code == 404 and en.headers["content-type"].startswith("text/html")
    assert "Nothing at this address" in en.text and "no longer does" in en.text
    assert f'href="{P}/explorer"' in en.text and f'href="{P}/guide"' in en.text      # the menu is there
    fr = c.get(P + "/fr/une-vieille-page.html", headers=BROWSER)
    assert fr.status_code == 404 and "Rien à cette adresse" in fr.text and f'href="{P}/fr/explorer"' in fr.text
    assert "quorum" not in en.text.lower().split("<main")[1].split("</main>")[0]     # nothing technical on it


def test_programs_keep_the_json_answer(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    plain = c.get(P + "/an-old-page")                                   # no HTML asked: as before
    assert plain.status_code == 404 and plain.json() == {"detail": "Not Found"}
    for path in ("/api/v1/no-such-route", "/mcp/nothing", "/.well-known/nothing", "/fr/AGENTS.md", "/logo.png"):
        r = c.get(P + path, headers=BROWSER)                            # API and file addresses: as before
        assert r.status_code == 404 and r.headers["content-type"].startswith("application/json"), path
        assert r.json() == {"detail": "Not Found"}, path
    assert c.post(P + "/an-old-page", headers=BROWSER).json() == {"detail": "Not Found"}
    assert c.get(P + "/api/v1/explorer/stats", headers=BROWSER).status_code == 200


def test_the_trust_page_and_the_paper_speak_of_validations(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    trust = c.get(P + "/explorer/trust").text
    # the legend of the drawings only shows once a claim has a network: the template is read for it
    assert "whose validations it considers" in trust and "vote" not in trust.split("<main")[1].split("</main>")[0]
    trust_fr = c.get(P + "/fr/explorer/trust").text
    assert "dont il considère la validation" in trust_fr and "le vote" not in trust_fr.split("<main")[1].split("</main>")[0]
    template = (Path(appmod.__file__).parent / "templates" / "explorer_trust.html").read_text(encoding="utf-8")
    assert "A considers the validations of B" in template and "A considère la validation de B" in template
    assert "vote" not in template
    paper = c.get(P + "/paper").text
    assert "who considers whose validations" in paper and "counts the vote" not in paper
    assert "Nothing to install and no signup form." in paper and "There is no app" not in paper
    paper_fr = c.get(P + "/fr/paper").text
    assert "qui considère la validation de qui" in paper_fr and "Rien à installer" in paper_fr
