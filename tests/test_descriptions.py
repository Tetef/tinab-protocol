"""Each public page describes itself: search engines and link previews show that sentence."""
import html
import re
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod

P = appmod.PREFIX
EN = ["/", "/demo", "/guide", "/agents", "/explorer", "/explorer/trust", "/paper", "/faq"]
FR = ["/fr/", "/fr/demo", "/fr/guide", "/fr/explorer", "/fr/paper", "/fr/faq"]


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    from cercle.api import limiter

    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _described(c, path):
    page = c.get(P + path)
    assert page.status_code == 200, path
    desc = re.findall(r'<meta name="description" content="([^"]*)">', page.text)
    og = re.findall(r'<meta property="og:description" content="([^"]*)">', page.text)
    assert len(desc) == 1 and len(og) == 1, path
    return html.unescape(desc[0]), html.unescape(og[0])


def test_no_two_pages_share_a_description(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for paths in (EN, FR):
        seen = {}
        for path in paths:
            desc, _ = _described(c, path)
            assert 60 <= len(desc) <= 230, (path, len(desc))
            assert desc not in seen, (path, seen.get(desc))
            seen[desc] = path


def test_pages_that_had_the_default_now_describe_themselves(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    default_en = "Decide without a third-party authority: agents and people sign their validation"
    words = {"/demo": "File a claim", "/guide": "Documentation", "/agents": "raw protocol",
             "/fr/demo": "Déposez une affirmation", "/fr/guide": "Documentation"}
    for path, word in words.items():
        desc, og = _described(c, path)
        assert word in desc and og == desc and not desc.startswith(default_en), path
        for old in ("circle", "cercle", "judge", "juge", "refus", "Nobody rules", "Personne ne tranche"):
            assert old not in desc, (path, old)
