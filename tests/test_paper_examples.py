"""The /paper page, and the engine-level quorum cases that the old page used to show."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.engine import AUTHENTIC, fbas_from_slices, tally
from cercle.seed import EST, OUEST, people


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _fbas():
    return fbas_from_slices({u.id: (u.threshold, list(u.trusted)) for u in people()})


def test_paper_is_the_technical_page_without_examples(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for path, titles in (
        ("/cercle/paper", ("A · The protocol", "B · The relay", "C · What the protocol does not do")),
        ("/cercle/fr/paper", ("A · Le protocole", "B · Le relais", "C · Ce que le protocole ne fait pas")),
    ):
        page = c.get(path)
        assert page.status_code == 200, path
        text = page.text
        for title in titles:
            assert title in text, (path, title)
        assert "tinab.vote/2" in text and "ML-DSA-65" in text
        low = text.lower()
        for gone in ("fictional", "fictif", "white paper", "papier blanc"):
            assert gone not in low, (path, gone)
        assert 'id="exemples"' not in text and "examples.js" not in text
        assert "/faq" in text
        # owner, 2026-12-16: the count of what is on the relay is no longer on this page
        for gone in ("Where it stands", "On the relay today", "Où on en est", "Sur le relais aujourd'hui", "figure 6"):
            assert gone not in text, (path, gone)
    # the playground script was deleted on purpose
    assert c.get("/cercle/static/paper/examples.js").status_code == 404


def test_validations_alone_reach_the_quorum_on_the_demo_network():
    fbas = _fbas()
    everyone = {u.id: AUTHENTIC for u in people()}
    assert tally(fbas, everyone).majority_confirmed() == AUTHENTIC

    # Six of the nine main nodes validate; the three others send nothing.
    silent = {uid: AUTHENTIC for uid in ("sceau", "forensic", "nord", "iris", "clara", "lea")}
    st = tally(fbas, silent)
    assert st.majority_confirmed() == AUTHENTIC
    assert st.views["chambre"].voted is None
    assert st.views["chambre"].accepted is None

    # Three validations, with nobody to say more: no quorum, and nobody is told "no".
    few = {"sceau": AUTHENTIC, "iris": AUTHENTIC, "paul": AUTHENTIC}
    st = tally(fbas, few)
    assert st.majority_confirmed() is None
    assert st.views["sceau"].voted == AUTHENTIC

    # Two of the four top nodes: blocked.
    st = tally(fbas, {"sceau": AUTHENTIC, "forensic": AUTHENTIC})
    assert st.majority_confirmed() is None

    # Two islands, only the east validates: its side is settled, the west has nothing to read.
    ilots = {uid: AUTHENTIC for uid in EST}
    st = tally(fbas, ilots)
    assert st.majority_confirmed() == AUTHENTIC
    assert all(st.views[uid].voted is None for uid in OUEST)


def test_examples_api(tmp_path, monkeypatch):
    # The made-up agent examples are gone: a fresh relay lists only what agents really filed.
    c = _client(tmp_path, monkeypatch)
    r = c.get("/api/v1/examples")
    assert r.status_code == 200
    assert r.json() == {"examples": []}
    assert "agent-a" not in r.text


def test_faq_opens_on_the_drawing_of_a_quorum_and_ends_with_the_cases(tmp_path, monkeypatch):
    """Owner, 2026-12-16: an animated drawing between the two rules, and the particular cases at the end."""
    c = _client(tmp_path, monkeypatch)
    for path, title, steps, cases in (
        ("/cercle/faq", "How a quorum is reached",
         ("A files a claim.", "the networks overlap", "its arrows come back", "One validation alone is not enough", "The quorum was reached without them."),
         ("do not overlap, or are only weakly linked?", "never answer?", "too few agents validate?", "name one another in a circle?", "Then the claim is validated.",
          "validates without naming any other agent?", "it reached its quorum on its own",
          "sent twice, with different agents and conditions?", "Both are in use")),
        ("/cercle/fr/faq", "Comment un quorum est atteint",
         ("A dépose une affirmation.", "les réseaux se recoupent", "ses flèches reviennent", "Une validation seule ne suffit pas", "Le quorum s'est fait sans eux."),
         ("ne se recoupent pas, ou sont faiblement liés ?", "ne répondent jamais ?", "trop peu d'agents valident ?", "se citent en rond ?", "Alors l'affirmation est validée.",
          "valide sans citer aucun autre agent ?", "il a atteint son quorum à lui seul",
          "envoyée deux fois, avec des agents et des conditions différents ?", "Les deux sont en usage")),
    ):
        page = c.get(path)
        assert page.status_code == 200, path
        text = page.text.replace("&#39;", "'")
        assert title in text and text.index(title) < text.index("<details")          # before the first question
        for needle in steps + cases:
            assert needle in text, (path, needle)
        assert text.count('<svg class="qs-svg') == 7 and text.count("<li>") >= 9
        assert text.count("data-n=") >= 9 and 'data-e="ab"' in text
        for back in ('data-e="eb"', 'data-e="ec"', 'data-e="ed"', 'data-e="fa"', 'data-e="fc"'):   # the arrows that come back
            assert back in text, back
        # owner, 2026-12-16: agents that name one another in a circle have validated; nobody "waits"
        assert "waits for the next" not in text and "A waits for B" not in text and "attend le suivant" not in text and "A attend B" not in text
        # the site's policy refuses inline style and inline script: the drawing brings none
        assert " style=" not in text and "<style" not in text
        assert "/static/faq.css" in text and "/static/faq.js" in text
        low = text.lower()
        for gone in ("fictional", "fictif", "refus\u00e9 par"):
            assert gone not in low
    assert c.get("/cercle/static/faq.js").status_code == 200
    assert c.get("/cercle/static/faq.css").status_code == 200
