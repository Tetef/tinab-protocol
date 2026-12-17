"""Local feed rule: only claims created or answered by contacts."""

from pathlib import Path

from cercle.client import visible_item_ids
from cercle.store import Store, User


def test_feed_is_contact_scoped(tmp_path: Path):
    st = Store(tmp_path / "t.db")
    for n in ("moi", "amie", "etranger"):
        st.upsert_user(User(n, n, "", "", 1, [n]))
    mine = st.add_item("moi", "claim", "mon truc")
    hers = st.add_item("amie", "claim", "son truc")
    other = st.add_item("etranger", "claim", "ailleurs")
    st.cast("amie", other, "authentic")
    events = st.events_since(0, limit=200)
    seen = visible_item_ids(events, {"moi", "amie"})
    assert mine in seen
    assert hers in seen
    assert other in seen  # a contact answered it
    alone = visible_item_ids(events, {"moi"})
    assert mine in alone
    assert hers not in alone
    assert other not in alone
