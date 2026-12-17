"""Store invariants: one vote, slice clamp, self always in Q."""

from pathlib import Path

from cercle.crypto import build_vote
from cercle.engine import AUTHENTIC, FABRICATED
from cercle.store import MAX_VOTE_BULLETINS, Store, User, claim_digest


def _tiny(tmp: Path) -> Store:
    st = Store(tmp / "t.db")
    ids = ["a", "b", "c", "d"]
    for n in ids:
        st.upsert_user(User(n, n, "n", "", 3, ids))
    return st


def test_double_vote_and_bad_stance(tmp_path: Path):
    st = _tiny(tmp_path)
    iid = st.add_item("a", "claim", "x")
    assert st.cast("a", iid, AUTHENTIC)
    assert not st.cast("a", iid, FABRICATED)
    assert st.cast("a", iid, AUTHENTIC)
    assert len(st.bulletins("a", iid)) >= 1
    assert not st.cast("a", iid, "maybe")
    assert not st.cast("a", 999, AUTHENTIC)
    assert not st.cast("nope", iid, AUTHENTIC)
    assert st.votes_for(iid) == {"a": AUTHENTIC}


def test_bulletin_cap_and_backfill(tmp_path: Path):
    st = _tiny(tmp_path)
    iid = st.add_item("a", "claim", "y")
    assert st.cast("a", iid, AUTHENTIC)
    for i in range(MAX_VOTE_BULLETINS - 1):
        st.conn.execute(
            """INSERT INTO vote_bulletins (user_id, item_id, bulletin, created)
               VALUES (?, ?, ?, ?)""",
            ("a", iid, f'{{"pad":{i}}}', "2026-01-01 00:00 UTC"),
        )
    st.conn.commit()
    u = st.user("a")
    signer = st._signer_unlocked("a")
    assert signer.id == u.pubkey
    it = st.item(iid)
    extra = build_vote(
        signer,
        claim_digest(it),
        {"threshold": 1, "validators": [u.pubkey]},
        "2026-01-02T00:00:00Z",
    )
    assert not st.cast("a", iid, AUTHENTIC, bulletin=extra)
    assert st.votes_for(iid) == {"a": AUTHENTIC}
    st.conn.execute("DELETE FROM vote_bulletins")
    st.conn.commit()
    st2 = Store(tmp_path / "t.db")
    assert len(st2.bulletins("a", iid)) == 1
    st3 = Store(tmp_path / "t.db")
    n = st3.conn.execute("SELECT COUNT(*) FROM vote_bulletins").fetchone()[0]
    assert n == 1


def test_slice_includes_self_and_clamps(tmp_path: Path):
    st = _tiny(tmp_path)
    u = st.set_slice("a", 0, ["b"])  # drop self, threshold 0
    assert "a" in u.trusted
    assert u.threshold == 1
    u = st.set_slice("a", 99, ["a", "b", "ghost"])
    assert "ghost" not in u.trusted
    assert u.threshold == len(u.trusted)
    fbas = st.fbas()
    assert fbas.qset("a").satisfied_by(set(u.trusted))


def test_invite_and_pubkey_survive_upsert(tmp_path: Path):
    st = _tiny(tmp_path)
    born = st.register_node("Ada", "P" * 48)
    assert born.pubkey == "P" * 48
    st.set_slice(born.id, 1, [born.id, "a"])
    again = st.user(born.id)
    assert again is not None
    assert again.pubkey == "P" * 48
    code = st.create_invite(born.id)
    other = st.register_node("Bo", "Q" * 48)
    pair = st.accept_invite(code, other.id)
    assert pair is not None
    assert other.id in st.user(born.id).trusted
    assert born.id in st.user(other.id).trusted
    assert st.accept_invite(code, other.id) is None


def test_book_is_trusted_until_excluded(tmp_path: Path):
    from cercle.client import majority_threshold

    assert majority_threshold(4) == 3
    assert majority_threshold(1) == 1
    st = _tiny(tmp_path)
    me = st.register_node("Moi", "M" * 48, phone="+33610000001")
    a = st.register_node("A", "A" * 48, phone="+33610000002")
    b = st.register_node("B", "B" * 48, phone="+33610000003")
    c = st.register_node("C", "C" * 48, phone="+33610000004")
    u = st.sync_book(me.id, [a.id, b.id, c.id])
    assert set(u.book) == {a.id, b.id, c.id}
    assert set(u.trusted) == {me.id, a.id, b.id, c.id}
    assert u.threshold == 3
    d = st.register_node("D", "D" * 48, phone="+33610000005")
    u = st.sync_book(me.id, [a.id, b.id, c.id, d.id])
    assert len(u.trusted) == 4
    assert u.threshold == 3
    assert d.id in u.book
    u = st.exclude_node(me.id, c.id)
    assert c.id in u.excluded
    assert c.id not in u.trusted
    # Fourth book contact (or an example bot) fills the typical 4-node slice.
    assert u.threshold == 3
    assert len(u.trusted) == 4
    u = st.include_node(me.id, c.id)
    assert c.id not in u.excluded
    assert c.id in u.trusted
    outsider = st.register_node("Labo", "L" * 48, phone="+33610000009")
    u = st.include_node(me.id, outsider.id)
    assert outsider.id in u.extras
    assert outsider.id in u.trusted
    hits = st.search_users("Labo")
    assert any(h.id == outsider.id for h in hits)
    hits = st.search_users(outsider.id[:6])
    assert any(h.id == outsider.id for h in hits)


def test_phone_unique_and_profile(tmp_path: Path):
    from cercle.phone import PhoneTaken, normalize_phone

    assert normalize_phone("06 12 34 56 78") == "+33612345678"
    assert normalize_phone("+33 6 12 34 56 78") == "+33612345678"
    st = _tiny(tmp_path)
    a = st.register_node("Ada", "A" * 48, phone="0612345678", bio="photo")
    assert a.phone == "+33612345678"
    assert a.bio == "photo"
    assert a.id.startswith("k_")
    try:
        st.register_node("Bo", "B" * 48, phone="+33 6 12 34 56 78")
        raise AssertionError("expected PhoneTaken")
    except PhoneTaken:
        pass
    same = st.register_node("Ada 2", "A" * 48, phone="0612345678")
    assert same.id == a.id
    st.set_profile(a.id, name="Ada K.", bio="Est")
    assert st.user(a.id).name == "Ada K."
    assert st.user(a.id).bio == "Est"
    code = st.start_phone_challenge(a.id, a.phone)
    assert st.verify_phone_challenge(a.id, a.phone, code).phone_verified
