"""X posts become unanswered assertions. The analyst label is not a verdict."""

import json
from pathlib import Path

import pytest

from cercle import app as appmod
from cercle.public_demo import example_items
from cercle.store import RETIRED_EXAMPLE
from cercle.ximport import classify, import_records
from tests.test_api import _client


def _record(**extra) -> dict:
    base = {
        "id": "111",
        "url": "https://x.com/nasa/status/111",
        "author": "nasa",
        "date": "2026-01-02T00:00:00Z",
        "text": "The Pillars of Creation, seen by Webb.",
        "has_media": True,
        "media_type": "",
        "likes": 10,
        "reposts": 1,
        "views": 100,
        "category": "true",
        "note_evidence": "note mentioned in replies",
        "note_content": "DO NOT QUOTE THIS NOTE",
        "why": "space photo",
        "claim_en": "Webb photographed the Pillars of Creation",
        "claim_fr": "Webb a photographié les Piliers de la création",
    }
    base.update(extra)
    return base


def test_classify_skips_harm_and_masks_politics():
    assert classify(_record(text="the epstein emails", claim_en="emails")) == "skip"
    assert classify(_record(claim_en="Trump signed a letter")) == "political"
    assert classify(_record()) == "neutral"
    assert classify(_record(why="a 17-year-old student")) == "skip"


def test_import_is_idempotent_and_unanswered(tmp_path: Path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    records = [
        _record(),
        _record(
            id="222",
            url="https://x.com/someone/status/222",
            author="someone",
            text="The president announced a new tariff.",
            claim_en="A president announced a tariff",
            claim_fr="Un président a annoncé un tarif",
            category="contested",
            note_evidence="replies ask for note",
            note_content="still not official",
            why="named office",
        ),
        _record(
            id="333",
            text="epstein files",
            claim_en="Files about epstein",
            claim_fr="Dossiers",
            note_content="hidden note",
        ),
        {"id": "", "claim_en": "missing"},
    ]
    first = import_records(st, records)
    assert first["inserted"] == 2
    assert first["skipped"] == 2
    assert first["political"] == 1
    assert first["neutral"] == 1
    second = import_records(st, records)
    assert second["inserted"] == 0
    assert second["updated"] == 2
    assert second["skipped"] == 2
    rows = st.conn.execute(
        "SELECT id, source_id, topic, analyst, note_hint FROM items WHERE source_id != ''"
    ).fetchall()
    by_source = {row["source_id"]: row for row in rows}
    assert set(by_source) == {"111", "222"}
    assert by_source["111"]["topic"] == ""
    assert by_source["222"]["topic"] == "political"
    assert by_source["111"]["analyst"] == "true"
    assert by_source["111"]["note_hint"] == 1
    assert by_source["222"]["note_hint"] == 0
    neutral_id = int(by_source["111"]["id"])
    political_id = int(by_source["222"]["id"])
    assert st.votes_for(neutral_id) == {}
    assert st.votes_for(political_id) == {}
    st.backfill_bot_votes()
    assert st.votes_for(neutral_id) == {}
    assert example_items(st) == []   # the made-up agent examples are gone

    # Retired: whatever the importer writes is hidden, in every public view.
    for iid in (neutral_id, political_id):
        assert st.item(iid).hidden
        assert st.item(iid).hidden_reason == RETIRED_EXAMPLE
    assert not any(it.source_id for it in st.items(None))
    listed = {row["id"] for row in c.get("/api/v1/items?limit=200").json()["items"]}
    showed = {row["id"] for row in c.get("/api/v1/items?status=all&limit=200").json()["items"]}
    assert not ({neutral_id, political_id} & (listed | showed))
    for iid in (neutral_id, political_id):
        item = c.get(f"/api/v1/items/{iid}?lang=en").json()["item"]
        assert item["withdrawn"] is True
        assert item["title"] == "Retiré" and not item.get("source") and not item.get("images")
        assert c.get(f"/cercle/demo/{iid}").status_code == 404
    for path in ("/cercle/", "/cercle/fr/", "/cercle/demo", "/cercle/fr/demo"):
        text = c.get(path).text
        assert "Webb photograph" not in text and "x.com/nasa" not in text, path
    # Running the importer again never makes a row visible.
    import_records(st, records)
    assert st.item(neutral_id).hidden and st.item(political_id).hidden


def test_real_file_import_is_idempotent(tmp_path: Path):
    path = Path("x-examples/examples.json")
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        pytest.skip("source file not readable by this account")
    from cercle.store import Store

    st = Store(tmp_path / "ximport.db")
    first = import_records(st, records)
    assert first["inserted"] + first["skipped"] == len(records)
    assert first["political"] + first["neutral"] == first["inserted"]
    assert first["inserted"] > 0
    assert first["skipped"] > 0
    assert first["political"] > 0
    second = import_records(st, records)
    assert second["inserted"] == 0
    assert second["updated"] == first["inserted"]
    rows = st.conn.execute(
        "SELECT id, source_id, topic, note_hint, body FROM items WHERE IFNULL(source_id,'') != ''"
    ).fetchall()
    assert len(rows) == first["inserted"]
    by_source = {row["source_id"]: row for row in rows}
    assert "2021557604468806102" not in by_source
    nasa = by_source.get("2029580499312627881")
    assert nasa is not None
    assert nasa["topic"] == ""
    for row in rows:
        assert st.votes_for(int(row["id"])) == {}
        assert "note_content" not in (row["body"] or "")
    st.backfill_bot_votes()
    for row in rows:
        assert st.votes_for(int(row["id"])) == {}
