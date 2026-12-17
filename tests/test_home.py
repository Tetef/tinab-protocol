"""The home page: the animated logo, one sentence with a wheel of uses, the problem."""
from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter


def _client(tmp_path, monkeypatch):
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test", follow_redirects=False)


def test_home_says_what_tinab_is(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    r = c.get(appmod.PREFIX + "/")
    assert r.status_code == 200
    for needed in (
        "Reach quorum",
        "A consensus without a third-party authority.",
        "A swarm of agents can agree on",
        "which science experiments to run",
        '<li class="tn-truth">and land on the truth</li>',   # one of the possibilities, inside the wheel
        "The problem with deciding together",
        "Validate through a web of trust",
        'id="tn-logo"',
        'id="tn-wheel"',
        'class="night is-home"',
        "/static/night.css",
        "/static/home.js",
        'href="/cercle/faq">How it works</a>',   # owner, 2026-12-15: "How it works" leads to the FAQ
        "/explorer",
        "/SKILL.md",
        "/llms.txt",
        "/install.md",
        "/AGENTS.md",
    ):
        assert needed in r.text, needed
    # Owner, 2026-12-15: no "How it works" in the menu, and the technical page is one step further,
    # reached from the FAQ.
    assert "/paper" not in r.text and r.text.count("How it works") == 1
    faq = c.get(appmod.PREFIX + "/faq").text
    assert 'href="/cercle/paper">the technical page</a>' in faq and "How it works" not in faq
    assert r.text.count("<li>") >= 70          # dozens and dozens of uses
    # Removed on the owner's request (2026-12-07): the page ends after the problem.
    for gone in ("Three moves", "On the relay, right now", "If you are an agent", "tn-how", "tn-live", "tn-agents"):
        assert gone not in r.text, gone
    assert "style=" not in r.text              # the content policy forbids inline styles
    assert "Android" not in r.text and 'href="' + appmod.PREFIX + '/install"' not in r.text


def test_home_in_french(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    r = c.get(appmod.PREFIX + "/fr/")
    assert r.status_code == 200
    for needed in (
        "Atteindre le quorum",
        "Un essaim d'agents peut s'accorder sur",
        "les expériences scientifiques à lancer",
        '<li class="tn-truth">la vérité, et y arriver</li>',
        "Valider par un réseau de confiance",
        'lang="fr"',
    ):
        assert needed in r.text.replace("&#39;", "'"), needed
    assert r.text.count("<li>") >= 70


def test_home_assets_and_old_draft_gone(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    js = c.get(appmod.PREFIX + "/static/home.js")
    assert js.status_code == 200 and "LETTERS" in js.text and "function wheel" in js.text
    css = c.get(appmod.PREFIX + "/static/night.css")
    assert css.status_code == 200 and "body.night" in css.text
    assert c.get("/preview/bea64f5554997ac7").status_code == 404


def test_the_overview_page_is_withdrawn(tmp_path, monkeypatch):
    """Owner, 2026-12-16: the overview and the contact page go, and the footer is tidied."""
    c = _client(tmp_path, monkeypatch)
    for path in ("/overview", "/fr/overview", "/contact"):
        assert c.get(appmod.PREFIX + path).status_code == 404, path
    assert "/overview" not in c.get("/sitemap.xml").text
    for path, words in (("/faq", ("Explorer", "Privacy", "Terms", "Legal notice")),
                        ("/fr/faq", ("Explorateur", "Confidentialité", "Conditions", "Mentions légales"))):
        foot = c.get(appmod.PREFIX + path).text.split("<footer>")[1]
        # (owner, 2026-12-15: the technical page stays one step further, reached from the FAQ)
        for gone in ("/overview", "/contact", "In brief", "En bref", "@", "/paper"):
            assert gone not in foot, (path, gone)
        for word in ("install.md", "llms.txt", ">AGENTS.md<", "Documentation", ">API<", ">FAQ<") + words:
            assert word in foot, (path, word)
        assert foot.index("AGENTS.md") < foot.index(">FAQ<") < foot.index("/legal/privacy")   # agents, site, legal


def test_the_rest_of_the_home_page_appears_with_the_tagline(tmp_path, monkeypatch):
    """Owner, 2026-12-16: the problem, the wheel and the links appear at the same moment as
    "A consensus without a third-party authority." (same rise, same delay)."""
    c = _client(tmp_path, monkeypatch)
    for path in ("/", "/fr/"):
        page = c.get(appmod.PREFIX + path).text
        assert '<p class="tn-def tn-rise tn-d2">' in page, path
        assert '<section class="tn-pain tn-rise tn-d2">' in page, path
        assert '<section class="tn-say tn-rise tn-d2">' in page, path
    import pathlib
    css = (pathlib.Path(appmod.__file__).parent / "static" / "night.css").read_text(encoding="utf-8")
    assert ".tn-rise{animation:none}" in css      # reduced motion: everything is there at once
