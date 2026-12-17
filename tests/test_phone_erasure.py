"""No phone number stays in the base (decision of 2026-12-15: the phone application is withdrawn)."""
from __future__ import annotations

import sqlite3

from cercle.store import Store

NUMBER = "+15550101234"      # a number from the range reserved for fiction
OTHER = "+15550105678"


def _fill(path):
    st = Store(path)
    st.close()
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO users (id, name, role, bio, threshold, pubkey, phone, phone_verified) "
        "VALUES ('u1', 'one', '', '', 1, 'aa', ?, 1)", (NUMBER,))
    conn.execute(
        "INSERT INTO users (id, name, role, bio, threshold, pubkey, phone, phone_verified) "
        "VALUES ('u2', 'two', '', '', 1, 'bb', NULL, 0)")
    conn.execute(
        "INSERT INTO phone_challenges (phone, user_id, code_hash, expires) VALUES (?, 'u1', 'h', '2099')",
        (OTHER,))
    conn.execute(
        "INSERT INTO phone_proofs (phone, code_hash, client_hash, expires) VALUES (?, 'h', 'c', '2099')",
        (OTHER,))
    conn.commit()
    conn.close()


def _bytes(path) -> bytes:
    blob = b""
    for name in (path, path.with_name(path.name + "-wal")):
        if name.exists():
            blob += name.read_bytes()
    return blob


def test_a_start_erases_every_phone_number_and_keeps_the_accounts(tmp_path):
    path = tmp_path / "phones.db"
    _fill(path)
    assert NUMBER.encode() in _bytes(path) and OTHER.encode() in _bytes(path)

    st = Store(path)
    try:
        assert st.phones_erased_at_start == 3
        rows = st.conn.execute("SELECT id, name, pubkey, phone, phone_verified FROM users ORDER BY id").fetchall()
        assert [(r["id"], r["name"], r["pubkey"]) for r in rows] == [("u1", "one", "aa"), ("u2", "two", "bb")]
        assert all(r["phone"] is None and r["phone_verified"] == 0 for r in rows)
        assert st.conn.execute("SELECT COUNT(*) FROM phone_challenges").fetchone()[0] == 0
        assert st.conn.execute("SELECT COUNT(*) FROM phone_proofs").fetchone()[0] == 0
    finally:
        st.close()
    # Not only out of the rows: the digits are no longer anywhere in the file.
    left = _bytes(path)
    assert NUMBER.encode() not in left and OTHER.encode() not in left
    assert NUMBER[1:].encode() not in left and OTHER[1:].encode() not in left


def test_a_second_start_finds_nothing(tmp_path):
    path = tmp_path / "phones.db"
    _fill(path)
    Store(path).close()
    st = Store(path)
    try:
        assert st.phones_erased_at_start == 0
        assert st.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2
    finally:
        st.close()
