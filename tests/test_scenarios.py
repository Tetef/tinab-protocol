"""Demo cases. Readings through ``read_verdict`` (judges + threshold) on claims the test files
itself with real registered agents; the old engine behaviours are kept on inline items."""

import json
from pathlib import Path

from cercle.engine import AUTHENTIC
from cercle.seed import EST, OUEST, ensure_people, people
from cercle.store import Store
from tests.test_api import _client
from tests.test_explorer import Bot, _post, _vote

HEADERS = {"Accept": "application/json, text/event-stream"}
MAIN_TOP = ["sceau", "forensic", "nord", "chambre"]


def _demo(tmp_path: Path) -> Store:
    st = Store(tmp_path / "s.db")
    for u in people():
        st.upsert_user(u)
    ensure_people(st)
    return st


def _inline(st: Store, title: str, author: str, authentic=()):
    """File a claim; the nodes listed validate it, every other node sends nothing."""
    iid = st.add_item(author, "claim", title, "")
    for uid in authentic:
        st.cast(uid, iid, AUTHENTIC)
    return next(it for it in st.items() if it.id == iid)


def _read(c, item_id, judges, threshold):
    r = c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "read_verdict",
                         "arguments": {"item_id": item_id, "judges": judges, "threshold": threshold}}},
        headers=HEADERS,
    )
    return json.loads(r.json()["result"]["content"][0]["text"])


def test_fresh_relay_has_no_made_up_agent_examples(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    from cercle import app as appmod

    titles = {it.title for it in appmod.store().items(None)}
    assert not any(t.startswith(("Correctif ", "T1 :", "T2 :", "T3 :")) for t in titles)
    for uid in ("agent-a", "agent-b", "agent-c", "agent-d"):
        assert appmod.store().user(uid) is None
    assert c.get("/api/v1/examples").json() == {"examples": []}


def test_readings_with_judges_and_threshold(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    bots = [Bot(f"Reader {i}") for i in range(4)]
    a, b, d, e = bots
    quorum = [x.pub for x in bots]

    def filed(title, author, votes, validators=quorum, th=3):
        iid, digest = _post(c, author, title, "real agents, signed bulletins", validators, th)
        for bot in votes:
            _vote(c, bot, iid, digest, validators, th)
        return iid

    ok = filed("accepted 3 of 4", a, [b, d])
    quiet = filed("others send nothing", a, [])            # only its author validated
    short = filed("two of four", a, [b])                   # below the threshold of 3
    nobody = filed("competing, nobody approves", b, [])
    assert _read(c, ok, quorum, 3)["headline"] == "Votre quorum est d'accord (3 sur 4)"
    # Nothing is said against a claim: the others sent nothing, so it is not settled.
    quiet_reading = _read(c, quiet, quorum, 3)
    assert quiet_reading["headline"] == "Pas encore tranché"
    assert quiet_reading["validations"] == 1
    assert _read(c, short, quorum, 3)["headline"] == "Pas encore tranché"
    assert _read(c, nobody, quorum[:3], 2)["headline"] == "Pas encore tranché"
    # The same claim read with a stricter threshold than its validations: not settled.
    assert _read(c, ok, quorum, 4)["headline"] == "Pas encore tranché"
    # Shared job: three agents, one claim validated by all three.
    trio = quorum[:3]
    shared = filed("T1 taken by a", a, [b, d], validators=trio, th=2)
    assert _read(c, shared, trio, 2)["headline"] == "Votre quorum est d'accord (3 sur 3)"


# Engine behaviours formerly shown by the five old seeded scenarios, kept inline.
def test_unanimous_is_ratified_authentic(tmp_path):
    st = _demo(tmp_path)
    it = _inline(st, "inline unanimous", "iris", authentic=["sceau", "forensic", "nord", "chambre", "iris",
                                                              "clara", "malik", "lea", "noura", "paul", *EST, *OUEST])
    s = it.status
    assert s.majority_confirmed() == AUTHENTIC
    assert s.ratified_authentic is True
    assert s.voted_fabricated == 0


def test_quorum_is_reached_by_validations_alone(tmp_path):
    st = _demo(tmp_path)
    it = _inline(st, "inline silent minority", "sceau",
                 authentic=["sceau", "forensic", "nord", "iris", "clara", "lea"])
    s = it.status
    assert s.majority_confirmed() == AUTHENTIC
    assert s.voted_authentic == 6
    assert s.views["chambre"].voted is None            # chambre sent nothing
    assert s.views["chambre"].accepted is None


def test_too_few_validations_is_not_ratified(tmp_path):
    st = _demo(tmp_path)
    it = _inline(st, "inline few validations", "forensic", authentic=["sceau", "iris", "paul"])
    s = it.status
    assert s.majority_confirmed() is None
    assert s.ratified_authentic is False
    assert s.views["sceau"].voted == AUTHENTIC


def test_stuck_not_ratified(tmp_path):
    st = _demo(tmp_path)
    it = _inline(st, "inline stuck", "lea", authentic=["sceau", "forensic"])
    s = it.status
    assert s.majority_confirmed() is None
    assert s.ratified_authentic is False
    assert s.voted_authentic == 2


def test_islands_authentic_side_ratifies(tmp_path):
    st = _demo(tmp_path)
    assert not st.fbas().has_quorum_intersection()
    it = _inline(st, "inline islands", "est_gazette", authentic=EST)
    s = it.status
    assert s.majority_confirmed() == AUTHENTIC
    assert s.ratified_authentic is True
    for uid in EST:
        assert s.views[uid].voted == AUTHENTIC
    for uid in OUEST:
        assert s.views[uid].voted is None
