"""SQLite persistence for Tinab."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import secrets
from dataclasses import dataclass, field
import contextlib
import contextvars
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from cercle.crypto import (
    LEGACY_VOTE_TYPE,
    LINK_TYPE_V2,
    MLDSA_AVAILABLE,
    RECOVER_TYPE_V2,
    VOTE_TYPE,
    Signer,
    build_rekey,
    build_vote,
    clean_keys,
    is_ed25519_key,
    is_pubkey,
    is_retired,
    is_validation,
    keys_for,
    new_signer,
    node_id,
    pubkey_of,
    signed_fields,
    verify,
    verify_both,
    verify_rekey,
    verify_vote,
    vote_format,
    vote_stance,
)

RECOVER_TYPE = "cercle.recover/1"   # a node of format 1 (Ed25519 alone) that has not moved yet
# What an outside key signs so that a key the relay keeps for a guest follows it:
# "tinab.link/1\n<guest public key>\n<outside public key>".
GUEST_LINK_TYPE = "tinab.link/1"
GUEST_LINKS_KEPT = 12
# First line of the text whose SHA-256 names a claim. Claims filed before 2026-12-08
# keep the earlier line: their hash is what their validations signed.
CLAIM_TYPE = "tinab.claim/1"
LEGACY_CLAIM_TYPE = "cercle.claim/1"
CLAIM_TYPES = (CLAIM_TYPE, LEGACY_CLAIM_TYPE)
from cercle.engine import (
    AUTHENTIC,
    ItemStatus,
    NodeView,
    fbas_from_slices,
    tally,
)
from cercle.phone import BadPhone, PhoneTaken, code_hash, normalize_phone
from scp.quorum import FBAS
from scp.types import NodeId

MAX_VOTE_BULLETINS = 32
# Address of the HTTP request being served, set by the app for each request. It is
# never stored: the usage log keeps only "ours or not" next to the account.
REQUEST_ORIGIN: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "cercle_request_origin", default=None
)
USAGE_KINDS = ("claim", "vote")
REPORT_REASONS = ("illegal_minor", "illegal", "nsfw", "spam", "other")
AUTO_HIDE_REASONS = frozenset({"illegal_minor", "illegal"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    bio TEXT NOT NULL DEFAULT '',
    threshold INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS trusts (
    user_id TEXT NOT NULL,
    other_id TEXT NOT NULL,
    PRIMARY KEY (user_id, other_id)
);
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    filename TEXT,
    sha256 TEXT,
    mime TEXT,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS votes (
    user_id TEXT NOT NULL,
    item_id INTEGER NOT NULL,
    stance TEXT NOT NULL,
    PRIMARY KEY (user_id, item_id)
);
CREATE TABLE IF NOT EXISTS invites (
    code TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL,
    created TEXT NOT NULL,
    used_by TEXT,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS phone_challenges (
    phone TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    author_id TEXT,
    item_id INTEGER,
    body TEXT NOT NULL DEFAULT '{}',
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS book (
    user_id TEXT NOT NULL,
    other_id TEXT NOT NULL,
    PRIMARY KEY (user_id, other_id)
);
CREATE TABLE IF NOT EXISTS excluded (
    user_id TEXT NOT NULL,
    other_id TEXT NOT NULL,
    PRIMARY KEY (user_id, other_id)
);
CREATE TABLE IF NOT EXISTS extras (
    user_id TEXT NOT NULL,
    other_id TEXT NOT NULL,
    PRIMARY KEY (user_id, other_id)
);
CREATE TABLE IF NOT EXISTS secrets (
    user_id TEXT PRIMARY KEY,
    privkey TEXT NOT NULL
);
"""


@dataclass
class User:
    id: str
    name: str
    role: str
    bio: str
    threshold: int
    trusted: list[str]
    pubkey: str | None = None
    phone: str | None = None
    phone_verified: bool = False
    book: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    extras: list[str] = field(default_factory=list)
    blocked: bool = False


@dataclass
class Item:
    id: int
    author_id: str
    kind: str
    title: str
    body: str
    filename: str | None
    sha256: str | None
    mime: str | None
    created: str
    status: ItemStatus | None = None
    hidden: bool = False
    hidden_reason: str | None = None
    source_id: str | None = None
    source_url: str | None = None
    source_handle: str | None = None
    source_date: str | None = None
    topic: str = ""
    title_fr: str | None = None
    analyst: str | None = None
    note_hint: int = 0
    claim_type: str = CLAIM_TYPE


# Moderation reason for the public examples that were withdrawn on purpose.
RETIRED_EXAMPLE = "retired_example"
# Author of the posts imported from X (see cercle.ximport).
RETIRED_X_AUTHOR = "xposts"

# Events that concern an item are served only while the item is visible.
_EVENT_ITEM_VISIBLE = (
    "(item_id IS NULL OR item_id NOT IN (SELECT id FROM items WHERE IFNULL(hidden,0)=1))"
)


@contextlib.contextmanager
def _no_usage():
    """What is written inside is not a local action: no line in the usage log."""
    token = REQUEST_ORIGIN.set(None)
    try:
        yield
    finally:
        REQUEST_ORIGIN.reset(token)


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    # While this file exists, a start-up rolls format 2 back (see _format2_down and the runbook).
    DOWN_FLAG: Path | None = Path(__file__).resolve().parent.parent.parent / "config" / "format2-down"

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS recover_challenges (
                pubkey TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                expires TEXT NOT NULL
            )"""
        )
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(users)")}
        if "pubkey" not in cols:
            self.conn.execute("ALTER TABLE users ADD COLUMN pubkey TEXT")
        if "phone" not in cols:
            self.conn.execute("ALTER TABLE users ADD COLUMN phone TEXT")
        if "phone_verified" not in cols:
            self.conn.execute(
                "ALTER TABLE users ADD COLUMN phone_verified INTEGER NOT NULL DEFAULT 0"
            )
        vcols = {r[1] for r in self.conn.execute("PRAGMA table_info(votes)")}
        if "bulletin" not in vcols:
            self.conn.execute("ALTER TABLE votes ADD COLUMN bulletin TEXT")
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS users_phone_unique "
            "ON users(phone) WHERE phone IS NOT NULL AND phone != ''"
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS vote_bulletins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                item_id INTEGER NOT NULL,
                bulletin TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS vote_bulletins_item "
            "ON vote_bulletins(item_id, user_id)"
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS reach (
                pubkey TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 0,
                last_seen TEXT NOT NULL,
                last_probe TEXT,
                probe_ok INTEGER NOT NULL DEFAULT 0
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS bot_keys (
                token_hash TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                name TEXT NOT NULL,
                quota INTEGER NOT NULL DEFAULT 200,
                used INTEGER NOT NULL DEFAULT 0,
                period TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS bot_keys_node ON bot_keys(node_id)"
        )
        # A guest: somebody an agent invites who has no key yet. The relay makes the key pair and
        # keeps it (table secrets) until the guest asks for it to be erased.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS guest_keys (
                node_id TEXT PRIMARY KEY,
                invited_by TEXT NOT NULL,
                created TEXT NOT NULL,
                linked_pub TEXT,
                linked_at TEXT,
                erased_at TEXT
            )"""
        )
        # A key the relay makes for a visitor of the trial page: somebody who files three claims
        # gets three keys. The weekly count of outside users must see one person, so each such key
        # remembers a salted fingerprint of the network it was made from. The address is not kept.
        if "made_net" not in {r[1] for r in self.conn.execute("PRAGMA table_info(guest_keys)")}:
            self.conn.execute("ALTER TABLE guest_keys ADD COLUMN made_net TEXT")
        self.conn.execute("CREATE TABLE IF NOT EXISTS usage_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.conn.execute("INSERT OR IGNORE INTO usage_meta (key, value) VALUES ('salt', ?)", (secrets.token_hex(16),))
        # Nodes born on the trial page with a key of their holder's own: their pseudonym was typed
        # by a visitor, so the page never offers them as trusted parties to tick.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS form_nodes (
                node_id TEXT PRIMARY KEY,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS guest_links (
                token_hash TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS guest_links_node ON guest_links(node_id)"
        )
        # A claim an inviter asks its guest about before any signed quorum names the guest's key
        # (the inviter is itself waiting for that guest before it signs).
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS guest_asks (
                node_id TEXT NOT NULL,
                item_id INTEGER NOT NULL,
                asked_by TEXT NOT NULL,
                created TEXT NOT NULL,
                PRIMARY KEY (node_id, item_id)
            )"""
        )
        icols = {r[1] for r in self.conn.execute("PRAGMA table_info(items)")}
        if "hidden" not in icols:
            self.conn.execute(
                "ALTER TABLE items ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0"
            )
        if "hidden_reason" not in icols:
            self.conn.execute("ALTER TABLE items ADD COLUMN hidden_reason TEXT")
        if "hidden_at" not in icols:
            self.conn.execute("ALTER TABLE items ADD COLUMN hidden_at TEXT")
        icols = {r[1] for r in self.conn.execute("PRAGMA table_info(items)")}
        for name, ddl in (
            ("source_id", "ALTER TABLE items ADD COLUMN source_id TEXT"),
            ("source_url", "ALTER TABLE items ADD COLUMN source_url TEXT"),
            ("source_handle", "ALTER TABLE items ADD COLUMN source_handle TEXT"),
            ("source_date", "ALTER TABLE items ADD COLUMN source_date TEXT"),
            ("topic", "ALTER TABLE items ADD COLUMN topic TEXT NOT NULL DEFAULT ''"),
            ("title_fr", "ALTER TABLE items ADD COLUMN title_fr TEXT"),
            ("analyst", "ALTER TABLE items ADD COLUMN analyst TEXT"),
            ("note_hint", "ALTER TABLE items ADD COLUMN note_hint INTEGER NOT NULL DEFAULT 0"),
            # Rows that existed before the column are the claims filed with the earlier line.
            ("claim_type", f"ALTER TABLE items ADD COLUMN claim_type TEXT NOT NULL DEFAULT '{LEGACY_CLAIM_TYPE}'"),
        ):
            if name not in icols:
                self.conn.execute(ddl)
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS items_source_id "
            "ON items(source_id) WHERE source_id IS NOT NULL AND source_id != ''"
        )
        ucols = {r[1] for r in self.conn.execute("PRAGMA table_info(users)")}
        if "blocked" not in ucols:
            self.conn.execute(
                "ALTER TABLE users ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0"
            )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_id INTEGER NOT NULL,
                reporter_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            )"""
        )
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS reports_one "
            "ON reports(item_id, reporter_id)"
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS gate_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                backend TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL DEFAULT '',
                filename TEXT NOT NULL DEFAULT '',
                sha256 TEXT NOT NULL DEFAULT '',
                ages TEXT NOT NULL DEFAULT '',
                created TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS phone_proofs (
                phone TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL,
                client_hash TEXT NOT NULL,
                proof TEXT NOT NULL DEFAULT '',
                verified INTEGER NOT NULL DEFAULT 0,
                expires TEXT NOT NULL,
                mismatch INTEGER NOT NULL DEFAULT 0
            )"""
        )
        pcols = {r[1] for r in self.conn.execute("PRAGMA table_info(phone_proofs)")}
        if "mismatch" not in pcols:
            self.conn.execute(
                "ALTER TABLE phone_proofs ADD COLUMN mismatch INTEGER NOT NULL DEFAULT 0"
            )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS usage_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                user_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                ours INTEGER NOT NULL
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS telegram_handoffs (
                chat_id TEXT PRIMARY KEY,
                code TEXT NOT NULL,
                updated TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS sync_origin (
                kind TEXT NOT NULL,
                ref TEXT NOT NULL,
                node TEXT NOT NULL DEFAULT '',
                peer TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                seen INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (kind, ref, node)
            )"""
        )
        self.conn.commit()
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        for row in self.conn.execute(
            "SELECT user_id, item_id, bulletin FROM votes WHERE bulletin IS NOT NULL AND bulletin != ''"
        ).fetchall():
            have = self.conn.execute(
                """SELECT 1 FROM vote_bulletins
                   WHERE user_id=? AND item_id=? AND bulletin=?""",
                (row[0], row[1], row[2]),
            ).fetchone()
            if not have:
                self.conn.execute(
                    """INSERT INTO vote_bulletins (user_id, item_id, bulletin, created)
                       VALUES (?, ?, ?, ?)""",
                    (row[0], row[1], row[2], now),
                )
        # Format 2 (2026-12): the public keys of each id, and the links from an id of format 1
        # (an Ed25519 key) to the id of format 2 of the same node. Public data only.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS node_keys (
                id TEXT PRIMARY KEY,
                ed25519 TEXT NOT NULL,
                mldsa65 TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS id_links (
                old_id TEXT PRIMARY KEY,
                new_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                record TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        self.conn.execute("CREATE INDEX IF NOT EXISTS id_links_user ON id_links(user_id)")
        # Links set aside by a rollback of format 2 (format2_down), put back by the next start.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS id_links_down (
                old_id TEXT PRIMARY KEY,
                new_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                record TEXT NOT NULL,
                created TEXT NOT NULL
            )"""
        )
        # The ML-DSA-65 seed of a key the relay holds, next to its Ed25519 private key.
        if "mldsa" not in {r[1] for r in self.conn.execute("PRAGMA table_info(secrets)")}:
            self.conn.execute("ALTER TABLE secrets ADD COLUMN mldsa TEXT")
        self.conn.commit()
        self._keys_cache: dict[str, dict] = {}
        self._retire_refusals()
        self.phones_erased_at_start = self._erase_phone_numbers()
        if self.DOWN_FLAG is not None and Path(self.DOWN_FLAG).exists():
            self.moved_back_at_start = self._format2_down()
            self.upgraded_at_start = 0
        else:
            self.moved_back_at_start = 0
            self._format2_up_again()
            self.upgraded_at_start = self._upgrade_held_keys()
        if not MLDSA_AVAILABLE:
            import logging

            logging.getLogger("cercle").warning(
                "ML-DSA-65 is not available (cryptography >= 48, bin/vendor-deps): no message of "
                "format 2 verifies, and the keys this relay holds were not moved to format 2.")

    def _erase_phone_numbers(self) -> int:
        """Leave no phone number in the base (decision of 2026-12-15).

        The phone application and its routes are withdrawn, so nothing reads a number any more.
        The number of each account is set to NULL with its "verified" mark, and the pending
        codes and proofs, which are keyed by a number, are deleted. The accounts, their keys and
        what they signed are not touched. ``secure_delete`` makes SQLite overwrite the bytes it
        frees, and the first run rebuilds the file so that pages freed long ago go too.
        Runs at every start; a second run finds nothing. Returns how many rows held a number.
        """
        with self._lock:
            self.conn.execute("PRAGMA secure_delete=ON")
            held = self.conn.execute(
                "UPDATE users SET phone=NULL, phone_verified=0 "
                "WHERE phone IS NOT NULL OR phone_verified != 0"
            ).rowcount
            held += self.conn.execute("DELETE FROM phone_challenges").rowcount
            held += self.conn.execute("DELETE FROM phone_proofs").rowcount
            self.conn.commit()
            if held:
                try:
                    self.conn.execute("VACUUM")
                    self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    import logging

                    logging.getLogger("cercle").warning(
                        "phone numbers erased, but the file could not be rebuilt: bytes of "
                        "rows deleted in the past may remain in its free pages")
        return held

    def _retire_refusals(self) -> int:
        """Set aside what was stored as a refusal (decision of 2026-12-08).

        A node that does not agree sends nothing, so a refusal is no longer a
        message: the relay does not take one and does not serve one. The rows
        signed under the earlier type are moved, as they were, to
        ``retired_refusals``; nothing is destroyed. Their signer is then free to
        validate the same claim later. Runs at every start; a second run moves nothing.
        """
        moved = 0
        with self._lock:
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS retired_refusals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    row TEXT NOT NULL,
                    moved TEXT NOT NULL
                )"""
            )
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

            def keep(source: str, row: sqlite3.Row) -> None:
                self.conn.execute(
                    "INSERT INTO retired_refusals (source, row, moved) VALUES (?, ?, ?)",
                    (source, json.dumps({k: row[k] for k in row.keys()}, ensure_ascii=False), now),
                )

            def refusal(blob: str | None) -> bool:
                try:
                    body = json.loads(blob) if blob else None
                except json.JSONDecodeError:
                    return False
                return isinstance(body, dict) and bool(body.get("stance")) and not is_validation(body)

            for row in self.conn.execute(
                "SELECT * FROM votes WHERE stance != ?", (AUTHENTIC,)
            ).fetchall():
                keep("votes", row)
                self.conn.execute(
                    "DELETE FROM votes WHERE user_id=? AND item_id=?", (row["user_id"], row["item_id"])
                )
                moved += 1
            for row in self.conn.execute("SELECT * FROM vote_bulletins").fetchall():
                if refusal(row["bulletin"]):
                    keep("vote_bulletins", row)
                    self.conn.execute("DELETE FROM vote_bulletins WHERE id=?", (row["id"],))
                    moved += 1
            for row in self.conn.execute("SELECT * FROM events WHERE kind='vote'").fetchall():
                if refusal(row["body"]):
                    keep("events", row)
                    self.conn.execute("DELETE FROM events WHERE id=?", (row["id"],))
                    moved += 1
            self.conn.commit()
        return moved

    def _priv_unlocked(self, uid: str) -> str | None:
        row = self.conn.execute(
            "SELECT privkey FROM secrets WHERE user_id=?", (uid,)
        ).fetchone()
        return str(row[0]) if row else None

    def _seed_unlocked(self, uid: str) -> str | None:
        row = self.conn.execute("SELECT mldsa FROM secrets WHERE user_id=?", (uid,)).fetchone()
        return str(row[0]) if row and row[0] else None

    def _signer_unlocked(self, uid: str) -> Signer | None:
        """The keys the relay holds for this node, when they are of format 2 and they are its id."""
        priv, seed = self._priv_unlocked(uid), self._seed_unlocked(uid)
        user = self._user_unlocked(uid)
        if not priv or not seed or not user or not MLDSA_AVAILABLE:
            return None
        signer = Signer(priv, seed)
        return signer if signer.id == user.pubkey else None

    # --- format 2: public keys of an id, links from format 1 -------------

    def keys_of(self, node: str) -> dict | None:
        """The two public keys of an id of format 2, as registered here; None otherwise."""
        node = str(node or "").strip().lower()
        hit = self._keys_cache.get(node)
        if hit is not None:
            return dict(hit)
        if not is_pubkey(node):
            return None
        with self._lock:
            row = self.conn.execute("SELECT ed25519, mldsa65 FROM node_keys WHERE id=?", (node,)).fetchone()
        if not row:
            return None
        keys = {"ed25519": row["ed25519"], "ml-dsa-65": row["mldsa65"]}
        self._keys_cache[node] = keys
        return dict(keys)

    def _register_keys_unlocked(self, keys) -> str:
        clean = clean_keys(keys)
        node = node_id(clean) if clean else None
        if not node:
            raise ValueError("bad_keys")
        self.conn.execute(
            "INSERT OR IGNORE INTO node_keys (id, ed25519, mldsa65, created) VALUES (?, ?, ?, ?)",
            (node, clean["ed25519"], clean["ml-dsa-65"], _utc_stamp()),
        )
        return node

    def register_keys(self, keys) -> str:
        """Record the public keys of an id (the id is their hash, so nobody else's). Returns the id."""
        with self._lock:
            node = self._register_keys_unlocked(keys)
            self.conn.commit()
        return node

    def node_with_ed25519(self, ed25519: str) -> "User | None":
        """The node whose keys of format 2 include this Ed25519 public key, or whose id of format 1
        it was; None if none. Several ids may share an Ed25519 key: the oldest is given."""
        pub = (ed25519 or "").strip().lower()
        found = self.user_by_pubkey(pub) if is_pubkey(pub) else None
        if found is not None:
            return found
        for row in self.conn.execute("SELECT id FROM node_keys WHERE ed25519=? ORDER BY created", (pub,)):
            user = self.user_by_pubkey(str(row[0]))
            if user is not None:
                return user
        return None

    def link_of(self, old: str) -> dict | None:
        """The signed link from an id of format 1 to the id of format 2 of the same node."""
        with self._lock:
            row = self.conn.execute("SELECT * FROM id_links WHERE old_id=?", (str(old or "").lower(),)).fetchone()
        if not row:
            return None
        try:
            record = json.loads(row["record"])
        except json.JSONDecodeError:
            record = None
        return {"old": row["old_id"], "new": row["new_id"], "user_id": row["user_id"], "record": record,
                "created": row["created"]}

    def links(self) -> dict[str, str]:
        """{id of format 1: id of format 2} for every node that moved."""
        with self._lock:
            return {r[0]: r[1] for r in self.conn.execute("SELECT old_id, new_id FROM id_links")}

    def ids_of(self, uid: str) -> set[str]:
        """Every id this node signed with: today's, and those of format 1 it moved from."""
        with self._lock:
            user = self._user_unlocked(uid)
            old = [r[0] for r in self.conn.execute("SELECT old_id FROM id_links WHERE user_id=?", (uid,))]
        out = set(old)
        if user and is_pubkey(user.pubkey):
            out.add(user.pubkey)
        return out

    def verify_stored(
        self, uid: str, body, digest: str | None = None, stance: str | None = None, ids: set[str] | None = None
    ) -> bool:
        """A stored message of this node holds: signed by one of its ids, for this object.

        A message of format 1 is history: ``cast`` tied it to this node when it was written
        (``node`` was the node's key that day), and the key of a node may have changed since
        (``set_pubkey``). It holds as it always did, on its signature alone, and counts under the
        id that signed it."""
        if not isinstance(body, dict):
            return False
        if vote_format(body) == 1:
            return verify_vote(body, digest=digest, stance=stance)
        if str(body.get("node") or "") not in (ids if ids is not None else self.ids_of(uid)):
            return False
        return verify_vote(body, digest=digest, stance=stance, keys=self.keys_of)

    def _link_unlocked(self, uid: str, old: str, record: dict, keys: dict) -> None:
        new = self._register_keys_unlocked(keys)
        self.conn.execute(
            "INSERT INTO id_links (old_id, new_id, user_id, record, created) VALUES (?, ?, ?, ?, ?)",
            (old, new, uid, json.dumps(record, ensure_ascii=False, sort_keys=True), _utc_stamp()),
        )
        self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (new, uid))
        # What was filed under the old key follows the node; a pending challenge lapses.
        self.conn.execute("UPDATE OR IGNORE reach SET pubkey=? WHERE pubkey=?", (new, old))
        self.conn.execute("DELETE FROM recover_challenges WHERE pubkey=?", (old,))

    def earlier_ids(self, new: str) -> list[dict]:
        """The ids of format 1 that link to this id, with their signed records."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT old_id, record, created FROM id_links WHERE new_id=? ORDER BY created", (new,)
            ).fetchall()
        out = []
        for r in rows:
            try:
                record = json.loads(r["record"])
            except json.JSONDecodeError:
                record = None
            out.append({"id": r["old_id"], "record": record, "created": r["created"]})
        return out

    def link_node(self, record: dict, keys: dict) -> tuple[User, bool]:
        """Record a signed ``tinab.rekey/2`` sent by the holder of a node of format 1: the node
        keeps everything it had and takes the new id. (node, True) when linked now, (node, False)
        when the same link was recorded before. Raises ValueError with a short code otherwise."""
        if not verify_rekey(record, keys):
            raise ValueError("bad_signature")
        old, new = str(record["old"]), str(record["new"])
        with self._lock:
            done = self.conn.execute("SELECT new_id, user_id FROM id_links WHERE old_id=?", (old,)).fetchone()
            if done:
                if done["new_id"] != new:
                    raise ValueError("already_linked")
                user = self._user_unlocked(done["user_id"])
                if not user:
                    raise ValueError("unknown_old_id")
                return user, False
            row = self.conn.execute("SELECT id, role FROM users WHERE pubkey=?", (old,)).fetchone()
            if not row:
                raise ValueError("unknown_old_id")
            if self.conn.execute("SELECT 1 FROM users WHERE pubkey=?", (new,)).fetchone():
                raise ValueError("id_taken")
            self._link_unlocked(row["id"], old, record, keys)
            self.conn.commit()
            return self._user_unlocked(row["id"]), True  # type: ignore[return-value]

    def _upgrade_held_unlocked(self, uid: str, priv: str, old: str) -> str:
        """A key the relay holds moves to format 2: it keeps its Ed25519 key, gets an ML-DSA-65
        key next to it, and the signed link old -> new is recorded. Returns the new id."""
        signer = new_signer(priv)
        record = build_rekey(priv, signer, _utc_stamp())
        self.conn.execute("UPDATE secrets SET mldsa=? WHERE user_id=?", (signer.mldsa_seed, uid))
        if self.conn.execute("SELECT 1 FROM id_links WHERE old_id=?", (old,)).fetchone():
            # linked already (should not happen): the node takes the new keys without a second link
            self._register_keys_unlocked(signer.keys)
            self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (signer.id, uid))
        else:
            self._link_unlocked(uid, old, record, signer.keys)
        return signer.id

    def _format2_down(self) -> int:
        """Rollback of format 2, run at start-up while ``config/format2-down`` exists: every node
        that moved goes back to its id of format 1 (users.pubkey, reach), and its link is set
        aside in id_links_down, so that the code of before format 2 finds what it expects.
        Nothing is deleted: the ML-DSA-65 seeds, the keys of format 2 and the messages of format 2
        stay (the code of before ignores them, and cannot verify the messages)."""
        with self._lock:
            rows = self.conn.execute("SELECT old_id, new_id, user_id FROM id_links").fetchall()
            for r in rows:
                self.conn.execute("UPDATE users SET pubkey=? WHERE id=? AND pubkey=?",
                                  (r["old_id"], r["user_id"], r["new_id"]))
                self.conn.execute("UPDATE OR IGNORE reach SET pubkey=? WHERE pubkey=?", (r["old_id"], r["new_id"]))
            self.conn.execute("INSERT OR REPLACE INTO id_links_down SELECT old_id, new_id, user_id, record, created "
                              "FROM id_links")
            self.conn.execute("DELETE FROM id_links")
            self.conn.commit()
        return len(rows)

    def _format2_up_again(self) -> int:
        """After a rollback (format2_down), the next start of format 2 puts the links back, with
        the same ids, for every node still on its old id. A held key whose Ed25519 key changed in
        between gets a fresh ML-DSA-65 key from the migration instead."""
        with self._lock:
            rows = self.conn.execute("SELECT old_id, new_id, user_id, record, created FROM id_links_down").fetchall()
            back = 0
            for r in rows:
                user = self.conn.execute(
                    "SELECT u.pubkey, s.privkey, s.mldsa FROM users u LEFT JOIN secrets s ON s.user_id = u.id "
                    "WHERE u.id=?", (r["user_id"],)).fetchone()
                if user is None or user["pubkey"] != r["old_id"]:
                    continue
                if user["privkey"] and user["mldsa"] and MLDSA_AVAILABLE:
                    if Signer(user["privkey"], user["mldsa"]).id != r["new_id"]:
                        self.conn.execute("UPDATE secrets SET mldsa='' WHERE user_id=?", (r["user_id"],))
                        continue
                self.conn.execute("INSERT OR IGNORE INTO id_links (old_id, new_id, user_id, record, created) "
                                  "VALUES (?,?,?,?,?)", tuple(r))
                self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (r["new_id"], r["user_id"]))
                self.conn.execute("UPDATE OR IGNORE reach SET pubkey=? WHERE pubkey=?", (r["new_id"], r["old_id"]))
                back += 1
            self.conn.execute("DELETE FROM id_links_down")
            self.conn.commit()
        return back

    def format_counts(self) -> dict:
        """Totals only, for /api/v1/health: keys the relay holds that are still of format 1
        (the start-up migration leaves none when ML-DSA-65 is available), and links from ids
        of format 1 to ids of format 2."""
        with self._lock:
            held = self.conn.execute(
                """SELECT COUNT(*) FROM secrets s JOIN users u ON u.id = s.user_id
                   WHERE IFNULL(s.mldsa, '') = '' AND u.pubkey IS NOT NULL AND u.pubkey != ''"""
            ).fetchone()[0]
            links = self.conn.execute("SELECT COUNT(*) FROM id_links").fetchone()[0]
        return {"held_keys_format_1": int(held), "linked_ids": int(links),
                "upgraded_at_start": int(getattr(self, "upgraded_at_start", 0))}

    def _upgrade_held_keys(self) -> int:
        """Start-up migration (2026-12): every key the relay holds that is still of format 1 gets
        its ML-DSA-65 key and its new id. Idempotent: a second run finds nothing to do. Nothing is
        deleted; the old id stays as a link, for display and addresses."""
        if not MLDSA_AVAILABLE:
            return 0
        moved = 0
        with self._lock:
            rows = self.conn.execute(
                """SELECT s.user_id, s.privkey, u.pubkey FROM secrets s JOIN users u ON u.id = s.user_id
                   WHERE IFNULL(s.mldsa, '') = ''"""
            ).fetchall()
            for row in rows:
                priv, pub = str(row["privkey"] or ""), str(row["pubkey"] or "")
                try:
                    if not is_pubkey(pub) or pubkey_of(priv) != pub:
                        continue   # not the key of this node: left as it is
                except ValueError:
                    continue
                self._upgrade_held_unlocked(row["user_id"], priv, pub)
                moved += 1
            self.conn.commit()
        return moved

    def _ensure_signing_key_unlocked(self, uid: str) -> None:
        """Mint a relay-held pair only when the node has no usable id.

        A valid id without matching secrets is self-custody: do not overwrite. A relay-held key
        of format 1 moves to format 2 (see ``_upgrade_held_unlocked``).
        """
        user = self._user_unlocked(uid)
        if not user:
            return
        priv = self._priv_unlocked(uid)
        if priv and self._seed_unlocked(uid):
            return
        if priv and is_pubkey(user.pubkey) and pubkey_of(priv) == user.pubkey:
            if MLDSA_AVAILABLE:
                self._upgrade_held_unlocked(uid, priv, user.pubkey)  # type: ignore[arg-type]
                self.conn.commit()
            return
        if is_pubkey(user.pubkey):
            return
        if user.pubkey and not is_pubkey(user.pubkey):
            # Legacy non-Ed25519 identity string — do not replace.
            return
        if not MLDSA_AVAILABLE:
            return
        signer = new_signer()
        self.conn.execute(
            "INSERT INTO secrets (user_id, privkey, mldsa) VALUES (?, ?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET privkey=excluded.privkey, mldsa=excluded.mldsa",
            (uid, signer.ed25519, signer.mldsa_seed),
        )
        self._register_keys_unlocked(signer.keys)
        self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (signer.id, uid))
        self.conn.commit()

    def ensure_signing_key(self, uid: str) -> None:
        with self._lock:
            self._ensure_signing_key_unlocked(uid)

    def ensure_all_signing_keys(self) -> None:
        for u in self.users():
            self.ensure_signing_key(u.id)

    def store_keys(self, uid: str, priv_hex: str, pub_hex: str, mldsa_seed: str | None = None) -> None:
        """The relay holds this node's keys. ``priv_hex`` is the Ed25519 private key and
        ``pub_hex`` either its public key (format 1: the relay adds an ML-DSA-65 key and links the
        old id to the new one) or, with ``mldsa_seed``, the id of format 2 of the pair."""
        pub_hex = (pub_hex or "").strip().lower()
        priv_hex = (priv_hex or "").strip().lower()
        seed = (mldsa_seed or "").strip().lower() or None
        try:
            ed_pub = pubkey_of(priv_hex)
        except ValueError:
            raise ValueError("keypair") from None
        if seed:
            if not MLDSA_AVAILABLE:
                raise ValueError("keypair")
            try:
                signer = Signer(priv_hex, seed)
                ok = signer.id == pub_hex
            except ValueError:
                ok = False
            if not ok:
                raise ValueError("keypair")
        elif not is_pubkey(pub_hex) or ed_pub != pub_hex:
            raise ValueError("keypair")
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            if self._priv_unlocked(uid) == priv_hex and self._seed_unlocked(uid) and not seed:
                return   # the relay holds this key already, in format 2
            if seed:
                self._register_keys_unlocked(signer.keys)
            self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pub_hex, uid))
            self.conn.execute(
                "INSERT INTO secrets (user_id, privkey, mldsa) VALUES (?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET privkey=excluded.privkey, mldsa=excluded.mldsa",
                (uid, priv_hex, seed),
            )
            self.conn.commit()
            if not seed:
                self._ensure_signing_key_unlocked(uid)

    def export_keys(self, uid: str) -> dict | None:
        """The keys of a node as the relay knows them. ``privkey`` is the Ed25519 private key and
        ``ml_dsa_seed`` the ML-DSA-65 one, only when the relay holds them (custody "relay")."""
        with self._lock:
            user = self._user_unlocked(uid)
            if user and not is_pubkey(user.pubkey) and not user.pubkey:
                self._ensure_signing_key_unlocked(uid)
                user = self._user_unlocked(uid)
            priv = self._priv_unlocked(uid)
            seed = self._seed_unlocked(uid)
        if not user or not is_pubkey(user.pubkey):
            return None
        keys = self.keys_of(user.pubkey)
        out = {"pubkey": user.pubkey, "id": user.pubkey, "format": 2 if keys else 1, "keys": keys}
        held = False
        try:
            held = bool(priv) and (
                (seed is not None and MLDSA_AVAILABLE and Signer(priv, seed).id == user.pubkey)
                or (not seed and pubkey_of(priv) == user.pubkey)
            )
        except ValueError:
            held = False
        if held:
            return {**out, "privkey": priv, "ml_dsa_seed": seed, "custody": "relay"}
        return {**out, "privkey": None, "ml_dsa_seed": None, "custody": "self"}

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # --- users / slices -------------------------------------------------

    def upsert_user(self, user: User) -> None:
        with self._lock:
            self._upsert_user_unlocked(user)
        self.ensure_signing_key(user.id)

    def _upsert_user_unlocked(self, user: User) -> None:
        self.conn.execute(
            """INSERT INTO users (id, name, role, bio, threshold, pubkey, phone, phone_verified)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name, role=excluded.role,
                 bio=excluded.bio, threshold=excluded.threshold,
                 pubkey=COALESCE(excluded.pubkey, users.pubkey),
                 phone=COALESCE(excluded.phone, users.phone),
                 phone_verified=CASE
                   WHEN excluded.phone IS NOT NULL AND excluded.phone = users.phone
                     THEN MAX(users.phone_verified, excluded.phone_verified)
                   WHEN excluded.phone IS NOT NULL AND excluded.phone != users.phone
                     THEN excluded.phone_verified
                   ELSE users.phone_verified
                 END""",
            (
                user.id,
                user.name,
                user.role,
                user.bio,
                user.threshold,
                user.pubkey,
                user.phone,
                1 if user.phone_verified else 0,
            ),
        )
        self.conn.execute("DELETE FROM trusts WHERE user_id=?", (user.id,))
        trusted = set(user.trusted) | {user.id}
        self.conn.executemany(
            "INSERT INTO trusts (user_id, other_id) VALUES (?, ?)",
            [(user.id, o) for o in sorted(trusted)],
        )
        self.conn.commit()

    def user(self, uid: str) -> User | None:
        with self._lock:
            return self._user_unlocked(uid)

    def _user_unlocked(self, uid: str) -> User | None:
        row = self.conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            return None
        trusted = [
            r[0]
            for r in self.conn.execute(
                "SELECT other_id FROM trusts WHERE user_id=? ORDER BY other_id",
                (uid,),
            )
        ]
        keys = row.keys()
        phone = row["phone"] if "phone" in keys else None
        verified = row["phone_verified"] if "phone_verified" in keys else 0
        return User(
            id=row["id"],
            name=row["name"],
            role=row["role"],
            bio=row["bio"],
            threshold=row["threshold"],
            trusted=trusted,
            pubkey=row["pubkey"] if "pubkey" in keys else None,
            phone=phone or None,
            phone_verified=bool(verified),
            book=self._id_list_unlocked("book", uid),
            excluded=self._id_list_unlocked("excluded", uid),
            extras=self._id_list_unlocked("extras", uid),
            blocked=bool(row["blocked"]) if "blocked" in keys else False,
        )

    def _id_list_unlocked(self, table: str, uid: str) -> list[str]:
        if table not in {"book", "excluded", "extras"}:
            return []
        return [
            r[0]
            for r in self.conn.execute(
                f"SELECT other_id FROM {table} WHERE user_id=? ORDER BY other_id",
                (uid,),
            )
        ]

    def users(self) -> list[User]:
        with self._lock:
            ids = [r[0] for r in self.conn.execute("SELECT id FROM users ORDER BY id")]
            return [u for uid in ids if (u := self._user_unlocked(uid))]

    def names_for(self, ids: Iterable[str]) -> dict[str, str]:
        uniq = [i for i in dict.fromkeys(ids) if i]
        if not uniq:
            return {}
        marks = ",".join("?" for _ in uniq)
        with self._lock:
            rows = self.conn.execute(
                f"SELECT id, name FROM users WHERE id IN ({marks})",
                uniq,
            ).fetchall()
        return {str(r["id"]): str(r["name"]) for r in rows}

    def node_created_raw(self, uid: str) -> list[str]:
        """Timestamps that can date a node. Users have no created column."""
        with self._lock:
            found: list[str] = []
            row = self.conn.execute(
                "SELECT created FROM bot_keys WHERE node_id=? ORDER BY created ASC LIMIT 1",
                (uid,),
            ).fetchone()
            if row and row["created"]:
                found.append(str(row["created"]))
            ev = self.conn.execute(
                "SELECT created FROM events WHERE author_id=? ORDER BY id ASC LIMIT 1",
                (uid,),
            ).fetchone()
            if ev and ev["created"]:
                found.append(str(ev["created"]))
            return found

    def circles_for(self, ids: list[str]) -> tuple[dict[str, int], int]:
        """Other people's quorums that trust these ids, and the distinct count.

        A self-trust row does not count. Display context only.
        """
        clean: list[str] = []
        seen: set[str] = set()
        for raw in ids:
            key = str(raw)
            if key and key not in seen:
                seen.add(key)
                clean.append(key)
        if not clean:
            return {}, 0
        marks = ",".join("?" * len(clean))
        with self._lock:
            per = {i: 0 for i in clean}
            rows = self.conn.execute(
                f"""SELECT other_id, COUNT(DISTINCT user_id) AS n
                    FROM trusts
                    WHERE other_id IN ({marks}) AND user_id != other_id
                    GROUP BY other_id""",
                clean,
            ).fetchall()
            for row in rows:
                per[str(row["other_id"])] = int(row["n"])
            distinct_row = self.conn.execute(
                f"""SELECT COUNT(DISTINCT user_id) AS n FROM trusts
                    WHERE other_id IN ({marks}) AND user_id != other_id""",
                clean,
            ).fetchone()
        return per, int(distinct_row["n"] if distinct_row else 0)

    def set_slice(self, uid: str, threshold: int, trusted: Iterable[str]) -> User:
        """Always include self; clamp threshold to ``1..len(validators)``."""
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            known = {
                r[0] for r in self.conn.execute("SELECT id FROM users")
            }
            names = {uid} | {t for t in trusted if t in known}
            try:
                t = int(threshold)
            except (TypeError, ValueError):
                t = 1
            t = max(1, min(t, len(names)))
            user.threshold = t
            user.trusted = sorted(names)
            self._upsert_user_unlocked(user)
            self._append_event_unlocked(
                "slice", uid, None, {"threshold": t, "trusted": user.trusted}
            )
            self.conn.commit()
            return user

    def _rebuild_slice_unlocked(self, uid: str) -> User:
        from cercle.client import TYPICAL_SLICE, majority_threshold

        user = self._user_unlocked(uid)
        if not user:
            raise KeyError(uid)
        known = {r[0] for r in self.conn.execute("SELECT id FROM users")}
        blocked = set(user.excluded)
        extras = [e for e in user.extras if e in known and e not in blocked and e != uid]
        book = [
            b
            for b in user.book
            if b in known and b not in blocked and b != uid and b not in extras
        ]
        bots = [
            bid
            for bid, *_ in EXAMPLE_BOTS
            if bid in known and bid not in blocked and bid != uid and bid not in extras and bid not in book
        ]
        # Follows always stay. Fill to 4 with book then example bots.
        pool = extras + book + bots
        slots = max(len(extras), TYPICAL_SLICE - 1)
        chosen = pool[:slots]
        names = {uid} | set(chosen)
        user.trusted = sorted(names)
        user.threshold = majority_threshold(len(user.trusted))
        self._upsert_user_unlocked(user)
        self._append_event_unlocked(
            "slice",
            uid,
            None,
            {"threshold": user.threshold, "trusted": user.trusted, "auto": True},
        )
        self.conn.commit()
        return self._user_unlocked(uid)  # type: ignore[return-value]

    def sync_book(self, uid: str, contact_ids: Iterable[str]) -> User:
        """Address book matches become the default slice (minus exclusions)."""
        with self._lock:
            if not self._user_unlocked(uid):
                raise KeyError(uid)
            known = {r[0] for r in self.conn.execute("SELECT id FROM users")}
            ids = {str(c) for c in contact_ids if c in known and c != uid}
            self.conn.execute("DELETE FROM book WHERE user_id=?", (uid,))
            self.conn.executemany(
                "INSERT INTO book (user_id, other_id) VALUES (?, ?)",
                [(uid, o) for o in sorted(ids)],
            )
            return self._rebuild_slice_unlocked(uid)

    def exclude_node(self, uid: str, other_id: str) -> User:
        if other_id == uid:
            raise ValueError("self")
        with self._lock:
            if not self._user_unlocked(uid) or not self._user_unlocked(other_id):
                raise KeyError(other_id)
            self.conn.execute(
                "INSERT OR IGNORE INTO excluded (user_id, other_id) VALUES (?, ?)",
                (uid, other_id),
            )
            return self._rebuild_slice_unlocked(uid)

    def include_node(self, uid: str, other_id: str) -> User:
        """Trust someone: undo an exclusion, or add a person found outside the book."""
        if other_id == uid:
            raise ValueError("self")
        with self._lock:
            if not self._user_unlocked(uid) or not self._user_unlocked(other_id):
                raise KeyError(other_id)
            self.conn.execute(
                "DELETE FROM excluded WHERE user_id=? AND other_id=?",
                (uid, other_id),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO extras (user_id, other_id) VALUES (?, ?)",
                (uid, other_id),
            )
            return self._rebuild_slice_unlocked(uid)

    def search_users(self, q: str, limit: int = 20) -> list[User]:
        needle = (q or "").strip()
        if len(needle) < 2:
            return []
        limit = max(1, min(int(limit or 20), 40))
        like = _like_pattern(needle)
        with self._lock:
            rows = self.conn.execute(
                """SELECT id FROM users
                   WHERE id LIKE ? ESCAPE '\\'
                      OR name LIKE ? ESCAPE '\\'
                      OR IFNULL(pubkey,'') LIKE ? ESCAPE '\\'
                   ORDER BY name LIMIT ?""",
                (like, like, like, limit),
            ).fetchall()
            return [u for r in rows if (u := self._user_unlocked(r[0]))]

    def search_items(self, q: str, limit: int = 20, viewer_id: str | None = None) -> list[Item]:
        """Whole archive: title, body, hash, author — not only the contact feed."""
        needle = (q or "").strip()
        if len(needle) < 2:
            return []
        limit = max(1, min(int(limit or 20), 40))
        like = _like_pattern(needle)
        with self._lock:
            rows = self.conn.execute(
                """SELECT i.id FROM items i
                   JOIN users u ON u.id = i.author_id
                   WHERE IFNULL(i.hidden,0)=0 AND (
                      i.title LIKE ? ESCAPE '\\' COLLATE NOCASE
                      OR i.body LIKE ? ESCAPE '\\' COLLATE NOCASE
                      OR IFNULL(i.sha256,'') LIKE ? ESCAPE '\\'
                      OR u.name LIKE ? ESCAPE '\\' COLLATE NOCASE
                      OR u.id LIKE ? ESCAPE '\\'
                      OR IFNULL(u.pubkey,'') LIKE ? ESCAPE '\\'
                   )
                   ORDER BY i.id DESC LIMIT ?""",
                (like, like, like, like, like, like, limit),
            ).fetchall()
        out: list[Item] = []
        for r in rows:
            it = self.item(int(r[0]), viewer_id)
            if it:
                out.append(it)
        return out

    def fbas(self) -> FBAS:
        slices: dict[NodeId, tuple[int, list[NodeId]]] = {}
        for u in self.users():
            slices[u.id] = (u.threshold, list(u.trusted))
        return fbas_from_slices(slices)

    # --- items / votes --------------------------------------------------

    def add_item(
        self,
        author_id: str,
        kind: str,
        title: str,
        body: str = "",
        filename: str | None = None,
        sha256: str | None = None,
        mime: str | None = None,
        claim_type: str = CLAIM_TYPE,
    ) -> int:
        created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        author = self.user(author_id)
        if author and author.blocked:
            raise PermissionError("blocked")
        if claim_type not in CLAIM_TYPES:
            claim_type = CLAIM_TYPE
        with self._lock:
            cur = self.conn.execute(
            """INSERT INTO items
               (author_id, kind, title, body, filename, sha256, mime, created, claim_type)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (author_id, kind, title, body, filename, sha256, mime, created, claim_type),
            )
            eid = int(cur.lastrowid)
            self._append_event_unlocked(
                "claim", author_id, eid, {"kind": kind, "title": title, "sha256": sha256}
            )
            self.conn.commit()
        self._example_bots_vote(author_id, eid)
        return eid

    def same_claim_by(
        self, author_id: str, kind: str, title: str, body: str, sha256: str | None,
        claim_type: str = CLAIM_TYPE,
    ) -> int | None:
        """The claim this author already filed with the same kind, text, file and first line of
        the hashed text (so that it has the very same object), if any."""
        with self._lock:
            row = self.conn.execute(
                """SELECT id FROM items WHERE author_id=? AND kind=? AND title=?
                   AND IFNULL(body,'')=? AND IFNULL(sha256,'')=? AND IFNULL(hidden,0)=0
                   AND IFNULL(claim_type, ?)=?
                   ORDER BY id LIMIT 1""",
                (author_id, kind, title, body or "", sha256 or "", CLAIM_TYPE, claim_type),
            ).fetchone()
        return int(row[0]) if row else None

    def signature_known(self, sig) -> bool:
        """True when a signed validation with this signature is already recorded here. For a
        ``tinab.vote/2`` the Ed25519 signature stands for the message (it is deterministic)."""
        if isinstance(sig, dict):
            sig = sig.get("ed25519")
        sig = (sig if isinstance(sig, str) else "").strip().lower()
        if len(sig) != 128 or any(c not in "0123456789abcdef" for c in sig):
            return False
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM vote_bulletins WHERE instr(bulletin, ?) > 0 LIMIT 1", (sig,)
            ).fetchone()
        return bool(row)

    def upsert_source_item(
        self,
        *,
        author_id: str,
        source_id: str,
        source_url: str,
        source_handle: str,
        source_date: str,
        title: str,
        title_fr: str,
        body: str,
        topic: str,
        analyst: str,
        note_hint: int,
        created: str,
    ) -> tuple[int, str]:
        """Insert or update one sourced assertion. Does not write a reply."""
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM items WHERE source_id=?",
                (source_id,),
            ).fetchone()
            if row:
                self.conn.execute(
                    """UPDATE items
                       SET title=?, title_fr=?, body=?, source_url=?, source_handle=?,
                           source_date=?, topic=?, analyst=?, note_hint=?
                       WHERE id=?""",
                    (
                        title,
                        title_fr,
                        body,
                        source_url,
                        source_handle,
                        source_date,
                        topic,
                        analyst,
                        1 if note_hint else 0,
                        int(row["id"]),
                    ),
                )
                self.conn.commit()
                return int(row["id"]), "updated"
            cur = self.conn.execute(
                """INSERT INTO items
                   (author_id, kind, title, body, filename, sha256, mime, created,
                    source_id, source_url, source_handle, source_date, topic,
                    title_fr, analyst, note_hint, claim_type)
                   VALUES (?, 'claim', ?, ?, NULL, NULL, NULL, ?,
                           ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    author_id,
                    title,
                    body,
                    created,
                    source_id,
                    source_url,
                    source_handle,
                    source_date,
                    topic,
                    title_fr,
                    analyst,
                    1 if note_hint else 0,
                    CLAIM_TYPE,
                ),
            )
            eid = int(cur.lastrowid)
            self._append_event_unlocked(
                "claim",
                author_id,
                eid,
                {"kind": "claim", "title": title, "source": "x"},
            )
            self.conn.commit()
            return eid, "inserted"

    def item_heads(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                """SELECT id, author_id, created, IFNULL(topic, '') AS topic
                   FROM items WHERE IFNULL(hidden, 0)=0"""
            ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "author_id": row["author_id"],
                "created": row["created"] or "",
                "topic": row["topic"] or "",
            }
            for row in rows
        ]

    def feed_relations(self, viewer_id: str | None) -> dict:
        empty = {
            "contacts": set(),
            "circle": set(),
            "publishers": set(),
            "answered": set(),
            "agreed": {},
        }
        if not viewer_id:
            return empty
        me = self.user(viewer_id)
        if not me:
            return empty
        contacts = {uid for uid in me.book if uid != viewer_id}
        circle = {uid for uid in me.trusted if uid != viewer_id}
        publishers = set()
        for user in self.users():
            if user.id != viewer_id and viewer_id in (user.trusted or []):
                publishers.add(user.id)
        agreed: dict[int, str] = {}
        answered: set[int] = set()
        with self._lock:
            for row in self.conn.execute(
                "SELECT item_id, stance FROM votes WHERE user_id=?",
                (viewer_id,),
            ):
                if row["stance"] == AUTHENTIC:
                    agreed[int(row["item_id"])] = ""
            for row in self.conn.execute(
                """SELECT item_id, MIN(created) AS created
                   FROM vote_bulletins WHERE user_id=? GROUP BY item_id""",
                (viewer_id,),
            ):
                iid = int(row["item_id"])
                if iid in agreed:
                    agreed[iid] = row["created"] or ""
            if circle:
                marks = ",".join("?" * len(circle))
                for row in self.conn.execute(
                    f"SELECT DISTINCT item_id FROM votes WHERE user_id IN ({marks})",
                    tuple(circle),
                ):
                    answered.add(int(row["item_id"]))
        return {
            "contacts": contacts,
            "circle": circle,
            "publishers": publishers,
            "answered": answered,
            "agreed": agreed,
        }

    def ranked_ids(
        self,
        viewer_id: str | None,
        *,
        mode: str,
        seed: str,
        ignored: list[int],
    ) -> tuple[list[int], int]:
        from cercle.feed_rank import order_feed

        rel = self.feed_relations(viewer_id)
        return order_feed(
            self.item_heads(),
            mode=mode,
            seed=seed,
            contacts=rel["contacts"],
            circle=rel["circle"],
            publishers=rel["publishers"],
            answered=rel["answered"],
            agreed=rel["agreed"],
            ignored=ignored,
        )

    def item(self, item_id: int, viewer_id: str | None = None) -> Item | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
        if not row:
            return None
        it = _item_from_row(row)
        it.status = self.status_for(item_id, viewer_id)
        return it

    def items(self, viewer_id: str | None = None, *, include_hidden: bool = False) -> list[Item]:
        with self._lock:
            if include_hidden:
                rows = self.conn.execute("SELECT * FROM items ORDER BY id DESC").fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM items WHERE IFNULL(hidden,0)=0 ORDER BY id DESC"
                ).fetchall()
        out: list[Item] = []
        roster = self._roster() if rows else None
        for row in rows:
            it = _item_from_row(row)
            it.status = self.status_for(it.id, viewer_id, roster=roster)
            out.append(it)
        return out

    def _roster(self) -> tuple[list, dict, dict]:
        """Users, their published slices and the key-to-id map.

        Identical for every item, so a listing reads it once instead of once
        per item.
        """
        with self._lock:
            users = [self._user_unlocked(r[0]) for r in self.conn.execute("SELECT id FROM users")]
        slices: dict[str, tuple[int, list[str]]] = {}
        id_of: dict[str, str] = {}
        with self._lock:
            for old, uid in self.conn.execute("SELECT old_id, user_id FROM id_links"):
                id_of[str(old)] = str(uid)
        for u in users:
            if not u or not is_pubkey(u.pubkey):
                continue
            id_of[u.pubkey] = u.id
            with self._lock:
                q = self._q_unlocked(u)
            if q["validators"]:
                th = min(int(q["threshold"]), len(q["validators"]))
                if th >= 1:
                    slices[u.pubkey] = (th, list(q["validators"]))
        return users, slices, id_of

    def votes_for(self, item_id: int) -> dict[str, str]:
        with self._lock:
            return self._votes_unlocked(item_id)

    def _votes_unlocked(self, item_id: int) -> dict[str, str]:
        rows = self.conn.execute(
            "SELECT user_id, stance FROM votes WHERE item_id=?", (item_id,)
        )
        return {r[0]: r[1] for r in rows}

    def status_for(
        self, item_id: int, viewer_id: str | None = None, *, roster: tuple | None = None
    ) -> ItemStatus:
        """Seal from verified bulletins. Unsigned rows do not vote.

        One voice per key. Every signed slice of that key may complete a
        quorum. With a viewer, any of *their* published slices counts.
        """
        item_row = None
        with self._lock:
            item_row = self.conn.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
            vote_rows = self.conn.execute(
                "SELECT user_id, stance, bulletin FROM votes WHERE item_id=?",
                (item_id,),
            ).fetchall()
        if not item_row:
            return tally(fbas_from_slices({"_": (1, ["_"])}), {})
        digest = claim_digest(_item_from_row(item_row))
        users, base_slices, base_ids = roster if roster is not None else self._roster()
        # Copies: the votes below add their own signed slices for this item only.
        slices: dict[str, tuple[int, list[str]]] = dict(base_slices)
        id_of: dict[str, str] = dict(base_ids)
        votes: dict[str, str] = {}
        extra_qsets: dict[str, list[tuple[int, list[str]]]] = {}
        for row in vote_rows:
            # One voice per id that signed: an id of format 1 and the id of format 2 of the same
            # node are two voices for the quorums, each counting where it is named, never in
            # place of the other.
            by_node: dict[str, list[dict]] = {}
            ids = self.ids_of(row["user_id"])
            for body in self.bulletins(row["user_id"], item_id):
                if self.verify_stored(row["user_id"], body, digest=digest, stance=row["stance"], ids=ids):
                    by_node.setdefault(str(body["node"]), []).append(body)
            for pub, good in by_node.items():
                votes[pub] = row["stance"]
                extra = []
                for body in good:
                    q = (body or {}).get("q") or {}
                    vals = [str(v) for v in (q.get("validators") or []) if is_pubkey(str(v))]
                    if vals:
                        th = min(int(q.get("threshold") or 1), len(vals))
                        extra.append((max(1, th), vals))
                        slices[pub] = extra[-1]
                extra_qsets[pub] = extra
                id_of.setdefault(pub, row["user_id"])
        viewer_pub = None
        if viewer_id:
            vu = next((u for u in users if u and u.id == viewer_id), None)
            if vu and is_pubkey(vu.pubkey):
                viewer_pub = vu.pubkey
                id_of.setdefault(vu.pubkey, vu.id)
        if not slices:
            return tally(fbas_from_slices({"_": (1, ["_"])}), {})
        raw = tally(
            fbas_from_slices(slices),
            votes,
            viewer=viewer_pub,
            extra_qsets=extra_qsets,
        )
        # Per signing id, for a reading that names ids: a validation counts under the id that
        # signed it, and never for another id of the same node.
        raw.by_id = {pub: view for pub, view in raw.views.items() if is_pubkey(pub)}
        remapped = {}
        for pub, view in raw.views.items():
            nid = id_of.get(pub, pub)
            if nid in remapped and (remapped[nid].voted or not view.voted):
                continue   # two ids of one node: the view of the one that validated is kept
            remapped[nid] = NodeView(
                node=nid,
                voted=view.voted,
                accepted=view.accepted,
                confirmed=view.confirmed,
                voted_against=view.voted_against,
            )
        raw.views = remapped
        return raw

    def resign_votes(self) -> int:
        """Rewrite legacy bulletins we can still sign. Unsigned rows stay inert."""
        n = 0
        with self._lock:
            rows = self.conn.execute(
                "SELECT user_id, item_id, stance, bulletin FROM votes"
            ).fetchall()
        for row in rows:
            uid, iid, stance = row["user_id"], int(row["item_id"]), row["stance"]
            with self._lock:
                irow = self.conn.execute("SELECT * FROM items WHERE id=?", (iid,)).fetchone()
                user = self._user_unlocked(uid)
            if not irow or not user:
                continue
            item = _item_from_row(irow)
            try:
                bull = json.loads(row["bulletin"]) if row["bulletin"] else None
            except json.JSONDecodeError:
                bull = None
            if bull and self.verify_stored(uid, bull, digest=claim_digest(item), stance=stance):
                continue
            self.ensure_signing_key(uid)
            with self._lock:
                user = self._user_unlocked(uid)
                if not user:
                    continue
                made = self._bulletin_unlocked(user, item, stance)
                if not made:
                    continue
                self.conn.execute(
                    "UPDATE votes SET bulletin=? WHERE user_id=? AND item_id=?",
                    (json.dumps(made, ensure_ascii=False), uid, iid),
                )
                self.conn.commit()
                n += 1
        return n

    def cast(
        self,
        user_id: str,
        item_id: int,
        stance: str = AUTHENTIC,
        bulletin: dict | None = None,
    ) -> bool:
        """Record a validation. There is no other message: anything else is refused."""
        ok = self._cast_one(user_id, item_id, stance, bulletin)
        if ok:
            self.follow_outside_keys(item_id)
        return ok

    def _cast_one(
        self,
        user_id: str,
        item_id: int,
        stance: str = AUTHENTIC,
        bulletin: dict | None = None,
    ) -> bool:
        if stance != AUTHENTIC:
            return False
        with self._lock:
            user = self._user_unlocked(user_id)
            if not user:
                return False
            row = self.conn.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
            if not row:
                return False
            existing = self.conn.execute(
                "SELECT stance FROM votes WHERE user_id=? AND item_id=?",
                (user_id, item_id),
            ).fetchone()
            if existing and existing["stance"] != stance:
                return False
            item = _item_from_row(row)
            made = self._bulletin_unlocked(user, item, stance, incoming=bulletin)
            if not made:
                return False
            blob = json.dumps(made, ensure_ascii=False)
            if existing:
                dup = self.conn.execute(
                    """SELECT 1 FROM vote_bulletins
                       WHERE user_id=? AND item_id=? AND bulletin=?""",
                    (user_id, item_id, blob),
                ).fetchone()
                if dup:
                    return True
                n = self.conn.execute(
                    "SELECT COUNT(*) FROM vote_bulletins WHERE user_id=? AND item_id=?",
                    (user_id, item_id),
                ).fetchone()[0]
                if int(n) >= MAX_VOTE_BULLETINS:
                    return False
                self.conn.execute(
                    "UPDATE votes SET bulletin=? WHERE user_id=? AND item_id=?",
                    (blob, user_id, item_id),
                )
            else:
                self.conn.execute(
                    "INSERT INTO votes (user_id, item_id, stance, bulletin) VALUES (?, ?, ?, ?)",
                    (user_id, item_id, stance, blob),
                )
            created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            self.conn.execute(
                """INSERT INTO vote_bulletins (user_id, item_id, bulletin, created)
                   VALUES (?, ?, ?, ?)""",
                (user_id, item_id, blob, created),
            )
            self._append_event_unlocked("vote", user_id, item_id, made)
            self.conn.commit()
            return True

    def _q_unlocked(self, user: User) -> dict:
        validators: list[str] = []
        for tid in user.trusted:
            other = self._user_unlocked(tid)
            if other and is_pubkey(other.pubkey):
                validators.append(other.pubkey)
            elif other:
                self._ensure_signing_key_unlocked(tid)
                other = self._user_unlocked(tid)
                if other and is_pubkey(other.pubkey):
                    validators.append(other.pubkey)
        return {"threshold": int(user.threshold), "validators": sorted(set(validators))}

    def _bulletin_unlocked(
        self,
        user: User,
        item: Item,
        stance: str,
        *,
        incoming: dict | None = None,
    ) -> dict | None:
        digest = claim_digest(item)
        if not is_pubkey(user.pubkey):
            self._ensure_signing_key_unlocked(user.id)
            user = self._user_unlocked(user.id)  # type: ignore[assignment]
            if not user or not is_pubkey(user.pubkey):
                return None
        if stance != AUTHENTIC:
            return None
        if incoming:
            # tinab.vote/2 only: format 1 is no longer taken as a new message.
            if is_retired(incoming):
                return None
            if not verify_vote(incoming, pub=user.pubkey, digest=digest, stance=AUTHENTIC, keys=self.keys_of):
                return None
            if not self.keys_of(user.pubkey):
                # the keys came attached to the message: they hash to its node, so they are its keys
                self._register_keys_unlocked(incoming.get("keys"))
            body = signed_fields(incoming)
        else:
            signer = self._signer_unlocked(user.id)
            if not signer:
                return None
            body = build_vote(
                signer, digest, self._q_unlocked(user), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            )
        body["hint"] = {
            "name": user.name,
            "bio": user.bio,
            "item_id": item.id,
            "node_id": user.id,
        }
        return body

    def bulletins(self, user_id: str, item_id: int) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                """SELECT bulletin FROM vote_bulletins
                   WHERE user_id=? AND item_id=? ORDER BY id ASC""",
                (user_id, item_id),
            ).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r[0]))
            except json.JSONDecodeError:
                continue
        if out:
            return out
        one = self.bulletin(user_id, item_id)
        return [one] if one else []

    def bulletin(self, user_id: str, item_id: int) -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT bulletin FROM votes WHERE user_id=? AND item_id=?",
                (user_id, item_id),
            ).fetchone()
        if not row or not row[0]:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def votes_of(self, user_id: str) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                """SELECT v.item_id, v.stance, v.bulletin, i.title
                   FROM votes v JOIN items i ON i.id=v.item_id
                   WHERE v.user_id=? AND IFNULL(i.hidden,0)=0
                   ORDER BY v.item_id DESC""",
                (user_id,),
            ).fetchall()
        out = []
        for r in rows:
            try:
                bull = json.loads(r["bulletin"]) if r["bulletin"] else None
            except json.JSONDecodeError:
                bull = None
            out.append(
                {
                    "item_id": int(r["item_id"]),
                    "stance": r["stance"],
                    "title": r["title"],
                    "bulletin": bull,
                }
            )
        return out

    def all_votes(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT user_id, item_id, stance, bulletin FROM votes ORDER BY item_id DESC"
            ).fetchall()
        out = []
        for r in rows:
            try:
                bull = json.loads(r["bulletin"]) if r["bulletin"] else None
            except json.JSONDecodeError:
                bull = None
            out.append(
                {
                    "user_id": r["user_id"],
                    "item_id": int(r["item_id"]),
                    "stance": r["stance"],
                    "bulletin": bull,
                }
            )
        return out

    def select(self, sql: str, params: tuple | list = ()) -> list:
        """Read-only helper: run one SELECT and return its rows (used by cercle.explorer)."""
        if not sql.lstrip().lower().startswith("select"):
            raise ValueError("select_only")
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def quorum_of(self, uid: str) -> dict:
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            return self._q_unlocked(user)

    def set_pubkey(self, uid: str, pubkey: str, privkey: str | None = None) -> None:
        if not is_pubkey(pubkey):
            raise ValueError("pubkey")
        if not self.keys_of(pubkey) and not is_ed25519_key(pubkey):
            raise ValueError("degenerate_pubkey")
        with self._lock:
            # An id names one node: not the id of another node, and not an id a node moved from
            # (its history is signed with it, and stays its own).
            if self.conn.execute("SELECT 1 FROM users WHERE pubkey=? AND id!=?", (pubkey, uid)).fetchone() \
                    or self.conn.execute("SELECT 1 FROM id_links WHERE old_id=?", (pubkey,)).fetchone():
                raise ValueError("id_taken")
        if privkey:
            self.store_keys(uid, privkey, pubkey)
            return
        with self._lock:
            self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pubkey, uid))
            self.conn.commit()

    def user_by_pubkey(self, pubkey: str) -> User | None:
        """The node of an id: today's id, or an id of format 1 it moved from (the same node)."""
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM users WHERE pubkey=?", (pubkey,)
            ).fetchone()
            if not row:
                row = self.conn.execute("SELECT user_id FROM id_links WHERE old_id=?", (pubkey,)).fetchone()
            if not row:
                return None
            return self._user_unlocked(row[0])

    def register_node(
        self,
        name: str,
        pubkey: str,
        *,
        phone: str | None = None,
        bio: str = "",
        privkey: str | None = None,
        keys: dict | None = None,
        mldsa_seed: str | None = None,
    ) -> User:
        """Create a leaf node. Protocol id = pubkey fingerprint; phone is app-unique.

        ``pubkey`` is an id of format 2 (with its ``keys``, or keys registered earlier), or an
        Ed25519 public key: with ``privkey`` the relay holds it and moves it to format 2; without,
        the node is of format 1 and can sign nothing new until it links new keys."""
        if keys is not None:
            made = node_id(keys)
            if not made or (pubkey and pubkey != made):
                raise ValueError("bad_keys")
            pubkey = made
            self.register_keys(keys)
        elif is_pubkey(pubkey) and not self.keys_of(pubkey) and not is_ed25519_key(pubkey):
            raise ValueError("degenerate_pubkey")
        uid = "k_" + hashlib.sha256(pubkey.encode()).hexdigest()[:12]
        e164 = normalize_phone(phone) if phone else None
        existed = False
        with self._lock:
            if e164:
                taken = self.conn.execute(
                    "SELECT id FROM users WHERE phone=? AND id!=?", (e164, uid)
                ).fetchone()
                if taken:
                    raise PhoneTaken(e164)
            existing = self._user_unlocked(uid)
            if existing:
                existed = True
                if not existing.pubkey:
                    self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pubkey, uid))
                if e164 and existing.phone != e164:
                    self.conn.execute(
                        "UPDATE users SET phone=?, phone_verified=0 WHERE id=?",
                        (e164, uid),
                    )
                if bio and not existing.bio:
                    self.conn.execute("UPDATE users SET bio=? WHERE id=?", (bio[:500], uid))
                if name and name != existing.name and name != "mobile":
                    self.conn.execute("UPDATE users SET name=? WHERE id=?", (name[:80], uid))
                self.conn.commit()
            else:
                self._upsert_user_unlocked(
                    User(
                        uid,
                        (name[:80] or uid),
                        "mobile",
                        bio[:500],
                        1,
                        [uid],
                        pubkey,
                        e164,
                        False,
                    )
                )
                self.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pubkey, uid))
                if e164:
                    self.conn.execute("UPDATE users SET phone=? WHERE id=?", (e164, uid))
                self._append_event_unlocked(
                    "node", uid, None, {"name": name[:80], "has_phone": bool(e164)}
                )
                self.conn.commit()
        self.ensure_example_bots()
        if privkey:
            try:
                self.store_keys(uid, privkey, pubkey, mldsa_seed)
            except ValueError:
                if not is_pubkey(pubkey):
                    self.ensure_signing_key(uid)
        elif not is_pubkey(pubkey):
            self.ensure_signing_key(uid)
        with self._lock:
            return self._rebuild_slice_unlocked(uid)

    # --- copies from other relays (see cercle.sync) ----------------------
    # Nothing here issues a token or a quota, and nothing is counted as a local
    # action: the usage log is only written for requests served here.

    def import_node(self, name: str, pubkey: str, peer: str, keys: dict | None = None) -> tuple[User, bool]:
        """The node of this id: the existing one, or a new token-less agent.

        The id is of format 2: its ``keys`` (from the other relay; they must hash to it) or keys
        registered here earlier. The name is a label given by the other relay, never a proof of
        anything. A later POST /bots for the same keys attaches to this node.
        """
        pub = (pubkey or "").strip().lower()
        if not is_pubkey(pub):
            raise ValueError("bad_pubkey")
        if keys is not None and node_id(keys) == pub:
            self.register_keys(keys)
        if not self.keys_of(pub):
            raise ValueError("need_keys")
        existing = self.user_by_pubkey(pub)
        if existing:
            return existing, False
        uid = "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]
        with self._lock:
            if self._user_unlocked(uid):
                raise ValueError("id_taken")
            self._upsert_user_unlocked(
                User(uid, (name[:80] or "agent"), "bot", "", 1, [uid], pub, None, False)
            )
            self.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
            self.conn.execute(
                "INSERT OR IGNORE INTO sync_origin (kind, ref, node, peer, first_seen) VALUES ('node', ?, '', ?, ?)",
                (uid, peer, _utc_stamp()),
            )
            self.conn.commit()
            return self._user_unlocked(uid), True  # type: ignore[return-value]

    def find_claim(
        self, kind: str, title: str, body: str, claim_type: str | None = None
    ) -> tuple[int, bool] | None:
        """(id, hidden) of the local text claim with this kind, title and body, if any.

        With ``claim_type``, only a claim hashed under that first line: the same text
        under the other line is another object.
        """
        with self._lock:
            row = self.conn.execute(
                """SELECT id, IFNULL(hidden,0) FROM items
                   WHERE kind=? AND title=? AND body=? AND IFNULL(sha256,'')=''
                     AND (? IS NULL OR claim_type=?)
                   ORDER BY id LIMIT 1""",
                (kind, title, body, claim_type, claim_type),
            ).fetchone()
        return (int(row[0]), bool(row[1])) if row else None

    def import_claim(
        self, author_id: str, kind: str, title: str, body: str, created: int, peer: str, seen: int = 0,
        claim_type: str = CLAIM_TYPE,
    ) -> int:
        with self._lock, _no_usage():
            item_id = self.add_item(author_id, kind, title, body, claim_type=claim_type)
            if created > 0:
                self.conn.execute(
                    "UPDATE items SET created=? WHERE id=?",
                    (datetime.fromtimestamp(created, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), item_id),
                )
            self.conn.execute(
                "INSERT OR IGNORE INTO sync_origin (kind, ref, node, peer, first_seen, seen) "
                "VALUES ('claim', ?, '', ?, ?, ?)",
                (str(item_id), peer, _utc_stamp(), int(seen)),
            )
            self.conn.commit()
        return item_id

    def import_vote(self, user_id: str, item_id: int, bulletin: dict, peer: str) -> bool:
        """Record a vote whose bulletin was already verified; cast() checks it again."""
        with self._lock, _no_usage():
            ok = self.cast(user_id, item_id, vote_stance(bulletin), bulletin=bulletin)
            if ok:
                self.conn.execute(
                    "INSERT OR IGNORE INTO sync_origin (kind, ref, node, peer, first_seen) "
                    "VALUES ('vote', ?, ?, ?, ?)",
                    (str(item_id), user_id, peer, _utc_stamp()),
                )
                self.conn.commit()
            return ok

    def claim_origin(self, item_id: int) -> tuple[str, int] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT peer, seen FROM sync_origin WHERE kind='claim' AND ref=?", (str(item_id),)
            ).fetchone()
        return (row[0], int(row[1])) if row else None

    def set_claim_seen(self, item_id: int, seen: int) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE sync_origin SET seen=? WHERE kind='claim' AND ref=?", (int(seen), str(item_id))
            )
            self.conn.commit()

    def ensure_example_bots(self) -> None:
        ids = [b[0] for b in EXAMPLE_BOTS]
        for bid, name, bio in EXAMPLE_BOTS:
            if self.user(bid):
                continue
            self.upsert_user(User(bid, name, "bot", bio, 3, ids))

    def backfill_bot_votes(self, limit: int = 30) -> None:
        """Example bots answer recent mobile claims so a new phone isn't silent."""
        self.ensure_example_bots()
        with self._lock:
            rows = self.conn.execute(
                """SELECT i.id, i.author_id FROM items i
                   JOIN users u ON u.id = i.author_id
                   WHERE u.role = 'mobile'
                     AND IFNULL(i.source_id, '') = ''
                   ORDER BY i.id DESC LIMIT ?""",
                (max(1, min(int(limit or 30), 80)),),
            ).fetchall()
        for row in rows:
            self._example_bots_vote(row["author_id"], int(row["id"]))

    def _example_bots_vote(self, author_id: str, item_id: int) -> None:
        if author_id.startswith("bot_"):
            return
        author = self.user(author_id)
        if not author or author.role != "mobile":
            return
        with self._lock:
            sourced = self.conn.execute(
                "SELECT source_id FROM items WHERE id=?",
                (item_id,),
            ).fetchone()
        if sourced and (sourced["source_id"] or ""):
            return
        self.ensure_example_bots()
        # Two of the three validate; the third sends nothing, so the claim is not unanimous.
        self.cast("bot_sceau", item_id, AUTHENTIC)
        self.cast("bot_forensic", item_id, AUTHENTIC)

    def network_for(self, uid: str) -> dict:
        me = self.user(uid)
        if not me:
            raise KeyError(uid)
        self.ensure_example_bots()
        trusted = set(me.trusted)
        book = set(me.book)
        people = {u.id: u for u in self.users()}
        slice_users = [people[i] for i in me.trusted if i in people]
        potentials = []
        seen = set(trusted)
        for i in list(me.book) + list(me.extras) + [b[0] for b in EXAMPLE_BOTS]:
            if i in seen or i == uid or i not in people:
                continue
            seen.add(i)
            potentials.append(people[i])
        return {
            "slice": slice_users,
            "potentials": potentials,
            "book_ids": sorted(book),
        }

    def user_by_phone(self, phone: str) -> User | None:
        try:
            e164 = normalize_phone(phone)
        except BadPhone:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM users WHERE phone=?", (e164,)
            ).fetchone()
            if not row:
                return None
            return self._user_unlocked(row[0])

    def claim_phone(self, uid: str, phone: str) -> User:
        e164 = normalize_phone(phone)
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            taken = self.conn.execute(
                "SELECT id FROM users WHERE phone=? AND id!=?", (e164, uid)
            ).fetchone()
            if taken:
                raise PhoneTaken(e164)
            verified = 1 if user.phone == e164 and user.phone_verified else 0
            self.conn.execute(
                "UPDATE users SET phone=?, phone_verified=? WHERE id=?",
                (e164, verified, uid),
            )
            self.conn.commit()
            return self._user_unlocked(uid)  # type: ignore[return-value]

    def start_phone_challenge(self, uid: str, phone: str) -> str:
        e164 = normalize_phone(phone)
        with self._lock:
            if not self._user_unlocked(uid):
                raise KeyError(uid)
            taken = self.conn.execute(
                "SELECT id FROM users WHERE phone=? AND id!=?", (e164, uid)
            ).fetchone()
            if taken:
                raise PhoneTaken(e164)
            code = f"{secrets.randbelow(1_000_000):06d}"
            expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            self.conn.execute(
                """INSERT INTO phone_challenges (phone, user_id, code_hash, expires)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(phone) DO UPDATE SET
                     user_id=excluded.user_id,
                     code_hash=excluded.code_hash,
                     expires=excluded.expires""",
                (e164, uid, code_hash(e164, code), expires),
            )
            self.conn.commit()
            return code

    def start_recover_challenge(self, pubkey: str) -> dict | None:
        """A text to sign to prove one holds the keys of an id. Format 2: both keys sign
        ``tinab.recover/2``. A node of format 1 that has not moved: its Ed25519 key signs
        ``cercle.recover/1``. An id of format 1 that moved proves nothing any more."""
        pub = (pubkey or "").strip().lower()
        if not is_pubkey(pub):
            return None
        user = self.user_by_pubkey(pub)
        if not user or user.pubkey != pub:
            return None
        kind = RECOVER_TYPE_V2 if self.keys_of(pub) else RECOVER_TYPE
        nonce = secrets.token_hex(16)
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        with self._lock:
            self.conn.execute(
                """INSERT INTO recover_challenges (pubkey, nonce, expires)
                   VALUES (?, ?, ?)
                   ON CONFLICT(pubkey) DO UPDATE SET
                     nonce=excluded.nonce, expires=excluded.expires""",
                (pub, nonce, expires),
            )
            self.conn.commit()
        challenge = f"{kind}\n{pub}\n{nonce}"
        out = {"challenge": challenge, "pubkey": pub, "node_id": user.id}
        if kind == RECOVER_TYPE_V2:
            out["sign_with"] = "Ed25519 (hex) and ML-DSA-65 with the context tinab.recover/2 (base64url)"
        return out

    def finish_recover_challenge(self, pubkey: str, sig) -> User | None:
        """``sig``: for an id of format 2, both signatures, {"ed25519": hex, "ml-dsa-65":
        base64url} (or that object as a JSON string); for a node of format 1, the Ed25519 hex."""
        pub = (pubkey or "").strip().lower()
        if not is_pubkey(pub) or not sig:
            return None
        if isinstance(sig, str) and sig.strip().startswith("{"):
            try:
                sig = json.loads(sig)
            except json.JSONDecodeError:
                return None
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            row = self.conn.execute(
                "SELECT nonce, expires FROM recover_challenges WHERE pubkey=?",
                (pub,),
            ).fetchone()
            if not row or row["expires"] < now:
                return None
            keys = self.keys_of(pub)
            if keys:
                challenge = f"{RECOVER_TYPE_V2}\n{pub}\n{row['nonce']}"
                if not verify_both(keys, challenge.encode(), sig, RECOVER_TYPE_V2):
                    return None
            else:
                challenge = f"{RECOVER_TYPE}\n{pub}\n{row['nonce']}"
                if not isinstance(sig, str) or not verify(pub, challenge.encode(), sig.strip().lower()):
                    return None
            self.conn.execute("DELETE FROM recover_challenges WHERE pubkey=?", (pub,))
            self.conn.commit()
            row_u = self.conn.execute(
                "SELECT id FROM users WHERE pubkey=?", (pub,)
            ).fetchone()
            if not row_u:
                return None
            return self._user_unlocked(row_u[0])

    def start_login_challenge(self, phone: str) -> tuple[User, str] | None:
        """OTP for an existing phone — recovers the same protocol node."""
        e164 = normalize_phone(phone)
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM users WHERE phone=?", (e164,)
            ).fetchone()
            if not row:
                return None
            uid = row[0]
            code = f"{secrets.randbelow(1_000_000):06d}"
            expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            self.conn.execute(
                """INSERT INTO phone_challenges (phone, user_id, code_hash, expires)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(phone) DO UPDATE SET
                     user_id=excluded.user_id,
                     code_hash=excluded.code_hash,
                     expires=excluded.expires""",
                (e164, uid, code_hash(e164, code), expires),
            )
            self.conn.commit()
            user = self._user_unlocked(uid)
            return (user, code) if user else None

    def verify_phone_challenge(self, uid: str, phone: str, code: str) -> User | None:
        try:
            e164 = normalize_phone(phone)
        except BadPhone:
            return None
        code = re.sub(r"\D", "", str(code))
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            row = self.conn.execute(
                "SELECT user_id, code_hash, expires FROM phone_challenges WHERE phone=?",
                (e164,),
            ).fetchone()
            if not row or row["user_id"] != uid or row["expires"] < now:
                return None
            expect = code_hash(e164, code)
            if not hmac_ok(row["code_hash"], expect):
                return None
            taken = self.conn.execute(
                "SELECT id FROM users WHERE phone=? AND id!=?", (e164, uid)
            ).fetchone()
            if taken:
                return None
            self.conn.execute(
                "UPDATE users SET phone=?, phone_verified=1 WHERE id=?", (e164, uid)
            )
            self.conn.execute("DELETE FROM phone_challenges WHERE phone=?", (e164,))
            self.conn.commit()
            return self._user_unlocked(uid)

    def start_phone_proof(self, phone: str) -> tuple[str, str, str]:
        """Pending reverse check. Returns E.164, the handoff code, and a client secret.

        The handoff code is what the user sends from their own WhatsApp. It is
        not an outbound OTP and must not be returned as dev_code.
        """
        e164 = normalize_phone(phone)
        code = f"{secrets.randbelow(1_000_000):06d}"
        client = secrets.token_urlsafe(24)
        expires = (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        with self._lock:
            self.conn.execute(
                """INSERT INTO phone_proofs
                   (phone, code_hash, client_hash, proof, verified, expires, mismatch)
                   VALUES (?, ?, ?, '', 0, ?, 0)
                   ON CONFLICT(phone) DO UPDATE SET
                     code_hash=excluded.code_hash,
                     client_hash=excluded.client_hash,
                     proof='',
                     verified=0,
                     mismatch=0,
                     expires=excluded.expires""",
                (e164, code_hash(e164, code), code_hash(e164, client), expires),
            )
            self.conn.commit()
        return e164, code, client

    def _proof_row(self, e164: str):
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        row = self.conn.execute(
            """SELECT code_hash, client_hash, proof, verified, expires,
                      IFNULL(mismatch, 0) AS mismatch
               FROM phone_proofs WHERE phone=?""",
            (e164,),
        ).fetchone()
        if not row or row["expires"] < now:
            return None
        return row

    def mark_phone_proof_inbound(
        self, phone_raw: str, text: str = "", *, contact: bool = False
    ) -> bool:
        try:
            e164 = normalize_phone(phone_raw)
        except BadPhone:
            return False
        code = ""
        if not contact:
            found = re.search(r"(?<!\d)(\d{6})(?!\d)", text or "")
            if not found:
                return False
            code = found.group(1)
        with self._lock:
            row = self._proof_row(e164)
            if not row:
                return False
            if not contact and not hmac_ok(row["code_hash"], code_hash(e164, code)):
                return False
            proof = secrets.token_urlsafe(24)
            self.conn.execute(
                "UPDATE phone_proofs SET verified=1, proof=? WHERE phone=?",
                (proof, e164),
            )
            self.conn.commit()
            return True

    def phone_proof_status(self, phone: str, client_secret: str) -> dict:
        e164 = normalize_phone(phone)
        with self._lock:
            row = self._proof_row(e164)
            if not row or not hmac_ok(row["client_hash"], code_hash(e164, client_secret)):
                return {"phone": e164, "verified": False, "account": False}
            if not row["verified"] or not row["proof"]:
                out = {"phone": e164, "verified": False, "account": False}
                if int(row["mismatch"] or 0):
                    out["mismatch"] = True
                return out
            user = self.conn.execute(
                "SELECT id FROM users WHERE phone=?", (e164,)
            ).fetchone()
            return {
                "phone": e164,
                "verified": True,
                "account": bool(user),
                "proof": row["proof"],
            }

    def remember_telegram_handoff(self, chat_id, code: str) -> None:
        digits = re.sub(r"\D", "", str(code or ""))
        if len(digits) != 6 or chat_id is None or str(chat_id).strip() in {"", "0"}:
            return
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self.conn.execute(
                """INSERT INTO telegram_handoffs (chat_id, code, updated)
                   VALUES (?, ?, ?)
                   ON CONFLICT(chat_id) DO UPDATE SET
                     code=excluded.code,
                     updated=excluded.updated""",
                (str(chat_id), digits, now),
            )
            self.conn.commit()

    def telegram_handoff_code(self, chat_id) -> str:
        if chat_id is None or str(chat_id).strip() in {"", "0"}:
            return ""
        now = datetime.now(timezone.utc)
        with self._lock:
            row = self.conn.execute(
                "SELECT code, updated FROM telegram_handoffs WHERE chat_id=?",
                (str(chat_id),),
            ).fetchone()
            if not row:
                return ""
            try:
                updated = datetime.strptime(row["updated"], "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                return ""
            if now - updated > timedelta(minutes=20):
                return ""
            return str(row["code"] or "")

    def _phone_for_code_unlocked(self, code: str) -> str | None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        rows = self.conn.execute(
            "SELECT phone, code_hash, expires FROM phone_proofs"
        ).fetchall()
        for row in rows:
            if row["expires"] < now:
                continue
            phone = str(row["phone"])
            if hmac_ok(row["code_hash"], code_hash(phone, code)):
                return phone
        return None

    def mark_phone_proof_contact(self, phone_raw: str, code: str) -> str:
        """Bind a shared Telegram contact to the /start handoff code.

        Returns verified, mismatch, unknown, or bad_phone. Does not rotate a
        proof that is already verified.
        """
        try:
            shared = normalize_phone(phone_raw)
        except BadPhone:
            return "bad_phone"
        digits = re.sub(r"\D", "", str(code or ""))
        if len(digits) != 6:
            return "unknown"
        with self._lock:
            expected = self._phone_for_code_unlocked(digits)
            if not expected:
                return "unknown"
            if expected != shared:
                row = self._proof_row(expected)
                if row and not int(row["verified"] or 0):
                    self.conn.execute(
                        "UPDATE phone_proofs SET mismatch=1 WHERE phone=? AND verified=0",
                        (expected,),
                    )
                    self.conn.commit()
                return "mismatch"
            row = self._proof_row(shared)
            if not row or not hmac_ok(row["code_hash"], code_hash(shared, digits)):
                return "unknown"
            if int(row["verified"] or 0) and row["proof"]:
                return "verified"
            proof = secrets.token_urlsafe(24)
            self.conn.execute(
                "UPDATE phone_proofs SET verified=1, proof=?, mismatch=0 WHERE phone=?",
                (proof, shared),
            )
            self.conn.commit()
            return "verified"

    def consume_phone_proof(self, phone: str, client_secret: str, proof: str) -> str | None:
        try:
            e164 = normalize_phone(phone)
        except BadPhone:
            return None
        proof = (proof or "").strip()
        if not proof or not client_secret:
            return None
        with self._lock:
            row = self._proof_row(e164)
            if not row or not row["verified"]:
                return None
            if not hmac_ok(row["client_hash"], code_hash(e164, client_secret)):
                return None
            if not hmac_ok(row["proof"], proof):
                return None
            self.conn.execute("DELETE FROM phone_proofs WHERE phone=?", (e164,))
            self.conn.commit()
            return e164

    def mark_user_phone_verified(self, uid: str) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE users SET phone_verified=1 WHERE id=?", (uid,)
            )
            self.conn.commit()

    def set_profile(self, uid: str, name: str | None = None, bio: str | None = None) -> User:
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            if name is not None:
                cleaned = name.strip()[:80]
                if cleaned:
                    user.name = cleaned
            if bio is not None:
                user.bio = bio.strip()[:500]
            self._upsert_user_unlocked(user)
            return user

    def title_exists(self, title: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT 1 FROM items WHERE title=?", (title,)
            ).fetchone()
            return row is not None

    def replace_item_body(self, title: str, body: str) -> None:
        """Rewrite one existing item's text. Does not insert a row or touch votes."""
        with self._lock:
            self.conn.execute(
                "UPDATE items SET body=? WHERE title=? AND IFNULL(body, '')!=?",
                (body, title, body),
            )
            self.conn.commit()

    def counts(self) -> tuple[int, int]:
        with self._lock:
            n = self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            i = self.conn.execute(
                "SELECT COUNT(*) FROM items WHERE IFNULL(hidden,0)=0"
            ).fetchone()[0]
            return int(n), int(i)

    def rename(self, uid: str, name: str) -> User:
        with self._lock:
            user = self._user_unlocked(uid)
            if not user:
                raise KeyError(uid)
            user.name = name[:80] or user.name
            self._upsert_user_unlocked(user)
            return user

    def votes_by(self, uid: str) -> list[tuple[int, str, str]]:
        """(item_id, stance, title) for one node, newest first."""
        with self._lock:
            rows = self.conn.execute(
                """SELECT v.item_id, v.stance, i.title
                   FROM votes v JOIN items i ON i.id = v.item_id
                   WHERE v.user_id=? AND IFNULL(i.hidden,0)=0
                   ORDER BY v.item_id DESC""",
                (uid,),
            ).fetchall()
            return [(int(r[0]), str(r[1]), str(r[2])) for r in rows]

    def create_invite(self, issuer_id: str) -> str:
        if not self.user(issuer_id):
            raise KeyError(issuer_id)
        code = secrets.token_urlsafe(12)
        created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._lock:
            self.conn.execute(
                "INSERT INTO invites (code, issuer_id, created) VALUES (?, ?, ?)",
                (code, issuer_id, created),
            )
            self.conn.commit()
        return code

    def pending_invites(self, issuer_id: str) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                """SELECT code, created FROM invites
                   WHERE issuer_id=? AND used_by IS NULL ORDER BY created DESC""",
                (issuer_id,),
            ).fetchall()
            return [{"code": r[0], "created": r[1]} for r in rows]

    def _append_event_unlocked(
        self,
        kind: str,
        author_id: str | None,
        item_id: int | None,
        body: dict,
    ) -> None:
        created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self.conn.execute(
            """INSERT INTO events (kind, author_id, item_id, body, created)
               VALUES (?, ?, ?, ?, ?)""",
            (kind, author_id, item_id, json.dumps(body, ensure_ascii=False), created),
        )
        origin = REQUEST_ORIGIN.get()
        if origin is not None and author_id and kind in USAGE_KINDS:
            # A signed claim or a vote that came in through the network: one line
            # for the weekly count of outside users. The address is not kept.
            from cercle import usagecount

            ours = usagecount.ours("", origin, usagecount.load_exclusions())
            self.conn.execute(
                "INSERT INTO usage_log (ts, user_id, kind, ours) VALUES (?, ?, ?, ?)",
                (int(time.time()), author_id, kind, 1 if ours else 0),
            )

    def usage_totals(self, since: int, now: int) -> dict:
        """Weekly numbers of outside accounts with a signed claim or a vote. Numbers only.

        Left out: what came from our own addresses, the listed accounts, the
        example bots (bot_…), the nodes of the swarm registry and the demo profiles
        (any role but mobile or bot).

        A key the relay made for a visitor of the trial page counts by the network it was made
        from, not by itself: three claims filed with three such keys are one user.
        """
        from cercle import explorer, usagecount

        swarm = explorer.swarm_pubkeys()
        swarm |= {new for old, new in self.links().items() if old in swarm}
        with self._lock:
            rows = self.conn.execute(
                """SELECT l.ts, l.user_id, l.ours, IFNULL(u.role, '') AS role,
                          IFNULL(u.pubkey, '') AS pubkey, IFNULL(g.made_net, '') AS net
                   FROM usage_log l LEFT JOIN users u ON u.id = l.user_id
                   LEFT JOIN guest_keys g ON g.node_id = l.user_id AND g.invited_by = g.node_id
                   WHERE l.ts >= ?""",
                (since,),
            ).fetchall()
        events = []
        for r in rows:
            uid = r["user_id"]
            flagged = (
                bool(r["ours"])
                or uid.startswith("bot_")
                or r["role"] not in ("mobile", "bot")
                or r["pubkey"] in swarm  # a node of a listed swarm is ours, never an outside user
            )
            who = "net:" + r["net"] if r["net"] else "account:" + uid
            events.append((r["ts"], who, None, flagged, False))
        return usagecount.totals(
            "tinab",
            "signed claim or vote received over the network",
            "account (public key); a key the relay made on the trial page counts by the salted "
            "fingerprint of the network it was made from (address not kept)",
            events,
            since,
            now,
            usagecount.load_exclusions(),
        )

    def events_since(
        self,
        since_id: int = 0,
        authors: list[str] | None = None,
        limit: int = 200,
    ) -> list[dict]:
        limit = max(1, min(int(limit or 200), 500))
        since_id = max(0, int(since_id or 0))
        with self._lock:
            if authors:
                marks = ",".join("?" * len(authors))
                rows = self.conn.execute(
                    f"""SELECT id, kind, author_id, item_id, body, created FROM events
                        WHERE id>? AND author_id IN ({marks}) AND {_EVENT_ITEM_VISIBLE}
                        ORDER BY id ASC LIMIT ?""",
                    [since_id, *authors, limit],
                ).fetchall()
            else:
                rows = self.conn.execute(
                    f"""SELECT id, kind, author_id, item_id, body, created FROM events
                       WHERE id>? AND {_EVENT_ITEM_VISIBLE} ORDER BY id ASC LIMIT ?""",
                    (since_id, limit),
                ).fetchall()
            out = []
            for r in rows:
                try:
                    payload = json.loads(r["body"] or "{}")
                except json.JSONDecodeError:
                    payload = {}
                out.append(
                    {
                        "id": int(r["id"]),
                        "kind": r["kind"],
                        "author_id": r["author_id"],
                        "item_id": r["item_id"],
                        "body": payload,
                        "created": r["created"],
                    }
                )
            return out

    def backfill_events(self) -> int:
        """One-shot: turn existing rows into a journal if the log is empty."""
        with self._lock:
            n = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if n:
                return 0
            added = 0
            for u in [self._user_unlocked(r[0]) for r in self.conn.execute("SELECT id FROM users")]:
                if not u:
                    continue
                self._append_event_unlocked(
                    "node",
                    u.id,
                    None,
                    {"name": u.name, "phone": bool(u.phone)},
                )
                added += 1
            for row in self.conn.execute("SELECT * FROM items ORDER BY id"):
                self._append_event_unlocked(
                    "claim",
                    row["author_id"],
                    int(row["id"]),
                    {"kind": row["kind"], "title": row["title"], "sha256": row["sha256"]},
                )
                added += 1
            for row in self.conn.execute("SELECT user_id, item_id, stance FROM votes"):
                self._append_event_unlocked(
                    "vote",
                    row["user_id"],
                    int(row["item_id"]),
                    {"stance": row["stance"]},
                )
                added += 1
            self.conn.commit()
            return added

    def directory_by_phones(self, phones: list[str]) -> list[User]:
        found: list[User] = []
        seen: set[str] = set()
        for raw in phones:
            u = self.user_by_phone(str(raw))
            if u and u.id not in seen:
                seen.add(u.id)
                found.append(u)
        return found

    def accept_invite(self, code: str, uid: str) -> tuple[User, User] | None:
        """One-shot: add issuer ↔ invitee to each other's slices."""
        with self._lock:
            row = self.conn.execute(
                "SELECT issuer_id, used_by FROM invites WHERE code=?", (code,)
            ).fetchone()
            if not row or row["used_by"]:
                return None
            issuer_id = row["issuer_id"]
            if issuer_id == uid:
                return None
            issuer = self._user_unlocked(issuer_id)
            invitee = self._user_unlocked(uid)
            if not issuer or not invitee:
                return None
            used_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            self.conn.execute(
                "UPDATE invites SET used_by=?, used_at=? WHERE code=?",
                (uid, used_at, code),
            )
            self.conn.commit()
        self.include_node(issuer_id, uid)
        self.include_node(uid, issuer_id)
        a = self.user(issuer_id)
        b = self.user(uid)
        if not a or not b:
            return None
        return a, b

    def announce_reach(self, user: User, host: str, port: int) -> dict:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pub = (user.pubkey or "").strip().lower()
        if not is_pubkey(pub):
            raise ValueError("need_pubkey")
        with self._lock:
            self.conn.execute(
                """INSERT INTO reach (pubkey, node_id, host, port, last_seen, last_probe, probe_ok)
                   VALUES (?, ?, ?, ?, ?, NULL, 0)
                   ON CONFLICT(pubkey) DO UPDATE SET
                     node_id=excluded.node_id,
                     host=excluded.host,
                     port=excluded.port,
                     last_seen=excluded.last_seen""",
                (pub, user.id, host, int(port), now),
            )
            self.conn.commit()
        return self.reach_of(pub) or {}

    def reach_of(self, pubkey: str) -> dict | None:
        pub = (pubkey or "").strip().lower()
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM reach WHERE pubkey=?", (pub,)
            ).fetchone()
        return _reach_row(row) if row else None

    def list_reach(self, limit: int = 80) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM reach ORDER BY last_seen DESC LIMIT ?",
                (max(1, min(int(limit or 80), 200)),),
            ).fetchall()
        return [_reach_row(r) for r in rows]

    def record_probe(self, pubkey: str, ok: bool) -> dict | None:
        pub = (pubkey or "").strip().lower()
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self.conn.execute(
                "UPDATE reach SET last_probe=?, probe_ok=? WHERE pubkey=?",
                (now, 1 if ok else 0, pub),
            )
            self.conn.commit()
        return self.reach_of(pub)

    def register_bot(
        self,
        name: str,
        pubkey: str = "",
        *,
        privkey: str | None = None,
        keys: dict | None = None,
        mldsa_seed: str | None = None,
    ) -> tuple[User, str]:
        """An agent and its token. Its id is of format 2: ``keys`` (the two public keys), or an id
        whose keys are registered here already. With ``privkey`` (Ed25519) and no keys, the relay
        holds the key and makes its ML-DSA-65 key (as for people's accounts)."""
        pub = (pubkey or "").strip().lower()
        held = None
        if keys is not None:
            made = node_id(keys)
            if not made:
                raise ValueError("bad_keys")
            if pub and pub != made:
                raise ValueError("id_mismatch")
            pub = made
            self.register_keys(keys)
        elif privkey and not pub and MLDSA_AVAILABLE:
            try:
                held = Signer(privkey.strip().lower(), mldsa_seed.strip().lower()) if mldsa_seed else new_signer(privkey.strip().lower())
                pub = held.id
            except ValueError:
                raise ValueError("keypair") from None
            self.register_keys(held.keys)
        elif not is_pubkey(pub):
            raise ValueError("bad_pubkey")
        elif not self.keys_of(pub):
            if not is_ed25519_key(pub):
                raise ValueError("degenerate_pubkey")
            raise ValueError("need_keys")
        uid = "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]
        existing = self.user_by_pubkey(pub)
        if existing and existing.role != "bot":
            raise ValueError("not_a_bot")
        with self._lock:
            if not existing:
                self._upsert_user_unlocked(
                    User(uid, (name[:80] or "bot"), "bot", "", 1, [uid], pub, None, False)
                )
                self.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
                self._append_event_unlocked("node", uid, None, {"name": name[:80], "bot": True})
                self.conn.commit()
            else:
                uid = existing.id
                if name:
                    self.conn.execute("UPDATE users SET name=? WHERE id=?", (name[:80], uid))
                    self.conn.commit()
        if held is not None:
            self.store_keys(uid, held.ed25519, pub, held.mldsa_seed)
        elif privkey:
            try:
                self.store_keys(uid, privkey, pub, mldsa_seed)
            except ValueError:
                pass
        raw = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        period = datetime.now(timezone.utc).strftime("%Y-%m")
        quota = _bot_quota_default()
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            # A new token for a key that had one keeps what was used this month: registering
            # again is not a way to start the quota afresh.
            had = self.conn.execute(
                "SELECT quota, used, period FROM bot_keys WHERE node_id=? ORDER BY created DESC LIMIT 1", (uid,)
            ).fetchone()
            used = int(had["used"]) if had and had["period"] == period else 0
            if had:
                quota = int(had["quota"])
            self.conn.execute("DELETE FROM bot_keys WHERE node_id=?", (uid,))
            self.conn.execute(
                """INSERT INTO bot_keys (token_hash, node_id, name, quota, used, period, created)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (digest, uid, (name[:80] or "bot"), quota, used, period, now),
            )
            self.conn.commit()
            user = self._user_unlocked(uid)
        if not user:
            raise ValueError("bot_missing")
        return user, raw

    # -- guests: keys the relay makes for somebody invited who has none --

    def create_guest(
        self, inviter: User, name: str = "", pubkey: str = "", item_id: int | None = None
    ) -> tuple[User, str]:
        """A key pair for a guest of `inviter`, and the token of the link to send them.

        Without `pubkey` the relay makes a new pair and keeps it. With the public key of a guest
        this inviter already has, it only makes one more link: the same key serves again. Nobody
        else can ask for a link to a guest's key, since the link is what lets its holder validate.
        `item_id` names a claim to ask this guest about; a claim whose signed quorum names the
        guest's key is asked of it without that.
        """
        pub = (pubkey or "").strip().lower()
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if item_id is not None:
            with self._lock:
                known = self.conn.execute(
                    "SELECT 1 FROM items WHERE id=? AND IFNULL(hidden,0)=0", (item_id,)
                ).fetchone()
            if not known:
                raise ValueError("unknown_claim")
        if pub:
            guest = self.user_by_pubkey(pub) if is_pubkey(pub) else None
            row = self.guest_of(guest.id) if guest else None
            if not guest or not row or row["invited_by"] != inviter.id:
                raise ValueError("not_your_guest")
            uid = guest.id
        else:
            uid = self._make_kept_key(name, inviter.id, now)
        raw = self._make_guest_link(uid, now, item_id, inviter.id)
        with self._lock:
            user = self._user_unlocked(uid)
        if not user:
            raise ValueError("guest_missing")
        return user, raw

    def create_own_key(self, name: str) -> tuple[User, str]:
        """A key pair the relay makes for somebody who files a claim by hand and has no key:
        nobody invited them. Same custody and same link as a guest key."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        uid = self._make_kept_key(name, None, now)
        raw = self._make_guest_link(uid, now, None, uid)
        with self._lock:
            net = self._net_fingerprint_unlocked(REQUEST_ORIGIN.get())
            if net:
                self.conn.execute("UPDATE guest_keys SET made_net=? WHERE node_id=?", (net, uid))
                self.conn.commit()
            user = self._user_unlocked(uid)
        if not user:
            raise ValueError("guest_missing")
        return user, raw

    def _net_fingerprint_unlocked(self, origin: str | None) -> str:
        """Salted fingerprint of the caller's network (a /64 for IPv6), '' without an address.
        Only this is stored: the address itself is not."""
        import ipaddress

        try:
            addr = ipaddress.ip_address((origin or "").strip().strip("[]"))
        except ValueError:
            return ""
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped:
            addr = mapped
        net = str(ipaddress.ip_network(f"{addr}/64", strict=False)) if addr.version == 6 else str(addr)
        row = self.conn.execute("SELECT value FROM usage_meta WHERE key='salt'").fetchone()
        salt = row[0] if row else ""
        return hashlib.sha256(f"{salt}:{net}".encode()).hexdigest()[:16]

    def ensure_key_node(self, name: str, pubkey: str, keys: dict | None = None) -> User:
        """The node of an id whose holder signs by itself, made on its first signed claim.
        No token is issued: the signature of each message is the proof. The id is of format 2:
        its ``keys`` (they must hash to it) or keys registered here earlier."""
        pub = (pubkey or "").strip().lower()
        if not is_pubkey(pub):
            raise ValueError("bad_pubkey")
        if keys is not None and node_id(keys) == pub:
            self.register_keys(keys)
        if not self.keys_of(pub):
            raise ValueError("need_keys")
        existing = self.user_by_pubkey(pub)
        if existing:
            if existing.role not in ("bot", "agent"):
                raise ValueError("not_a_bot")
            return existing
        uid = "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]
        label = " ".join(str(name or "").split())[:80] or "node-" + pub[:6]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._upsert_user_unlocked(User(uid, label, "bot", "", 1, [uid], pub, None, False))
            self.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
            self.conn.execute("INSERT OR IGNORE INTO form_nodes (node_id, created) VALUES (?, ?)", (uid, now))
            self._append_event_unlocked("node", uid, None, {"name": label, "bot": True})
            self.conn.commit()
            user = self._user_unlocked(uid)
        if not user:
            raise ValueError("bot_missing")
        return user

    def visitor_named_pubkeys(self) -> set[str]:
        """Public keys whose pseudonym a visitor typed: keys the relay made for somebody, and nodes
        born on the trial page."""
        with self._lock:
            rows = self.conn.execute(
                """SELECT u.pubkey FROM users u WHERE u.pubkey IS NOT NULL AND (
                       u.id IN (SELECT node_id FROM guest_keys) OR u.id IN (SELECT node_id FROM form_nodes))"""
            ).fetchall()
        return {str(r[0]) for r in rows}

    def _make_kept_key(self, name: str, invited_by: str | None, now: str) -> str:
        """New keys (format 2) kept by the relay. `invited_by` None: its holder asked for them itself."""
        signer = new_signer()
        pub = signer.id
        uid = "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]
        label = " ".join(str(name or "").split())[:80] or "guest-" + pub[:6]
        with self._lock:
            self._upsert_user_unlocked(User(uid, label, "bot", "", 1, [uid], pub, None, False))
            self.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
            self.conn.execute(
                "INSERT INTO guest_keys (node_id, invited_by, created) VALUES (?, ?, ?)",
                (uid, invited_by or uid, now),
            )
            self._append_event_unlocked("node", uid, None, {"name": label, "bot": True})
            self.conn.commit()
        self.store_keys(uid, signer.ed25519, pub, signer.mldsa_seed)
        return uid

    def _make_guest_link(self, uid: str, now: str, item_id: int | None, asked_by: str) -> str:
        raw = secrets.token_urlsafe(24)
        with self._lock:
            self.conn.execute(
                "INSERT INTO guest_links (token_hash, node_id, created) VALUES (?, ?, ?)",
                (hashlib.sha256(raw.encode()).hexdigest(), uid, now),
            )
            # The latest links stay good; older ones lapse, so the table cannot grow without end.
            self.conn.execute(
                """DELETE FROM guest_links WHERE node_id=? AND token_hash NOT IN (
                       SELECT token_hash FROM guest_links WHERE node_id=?
                       ORDER BY created DESC, rowid DESC LIMIT ?)""",
                (uid, uid, GUEST_LINKS_KEPT),
            )
            if item_id is not None:
                self.conn.execute(
                    "INSERT OR IGNORE INTO guest_asks (node_id, item_id, asked_by, created) VALUES (?, ?, ?, ?)",
                    (uid, item_id, asked_by, now),
                )
            self.conn.commit()
        return raw

    def guest_of(self, node_id: str) -> dict | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM guest_keys WHERE node_id=?", (node_id,)).fetchone()
        return dict(row) if row else None

    def guest_by_token(self, token: str) -> tuple[User, dict] | None:
        raw = (token or "").strip()
        if not raw or len(raw) > 200:
            return None
        digest = hashlib.sha256(raw.encode()).hexdigest()
        with self._lock:
            row = self.conn.execute(
                """SELECT g.* FROM guest_links l JOIN guest_keys g ON g.node_id = l.node_id
                   WHERE l.token_hash=?""",
                (digest,),
            ).fetchone()
            user = self._user_unlocked(row["node_id"]) if row else None
        return (user, dict(row)) if row and user else None

    def guest_requests(self, guest: User) -> dict[int, list[str]]:
        """Claims asked of this key: those on which somebody else's signed validation names it in
        its quorum, and those its inviter asked it about by name.
        {item id: [public keys of those who ask]}, most recent claim first."""
        pub = guest.pubkey or ""
        if not is_pubkey(pub):
            return {}
        with self._lock:
            rows = self.conn.execute(
                "SELECT item_id, bulletin FROM vote_bulletins WHERE bulletin LIKE ? ORDER BY item_id DESC, id",
                (f"%{pub}%",),
            ).fetchall()
            named = self.conn.execute(
                """SELECT a.item_id, u.pubkey FROM guest_asks a JOIN users u ON u.id = a.asked_by
                   WHERE a.node_id=?""",
                (guest.id,),
            ).fetchall()
        asked: dict[int, list[str]] = {}
        for row in named:
            if is_pubkey(row["pubkey"] or ""):
                asked.setdefault(int(row["item_id"]), []).append(row["pubkey"])
        for row in rows:
            try:
                body = json.loads(row["bulletin"])
                names = (body.get("q") or {}).get("validators") or []
                node = str(body.get("node") or "")
            except (ValueError, AttributeError, TypeError):
                continue
            if pub in names and node != pub and is_pubkey(node):
                who = asked.setdefault(int(row["item_id"]), [])
                if node not in who:
                    who.append(node)
        return dict(sorted(asked.items(), reverse=True))

    def guest_validate(
        self, guest: User, item_id: int, *, relying_on: str | None = None, q: dict | None = None
    ) -> bool:
        """The relay signs with a key it keeps for a guest: in the guest's own right (empty quorum,
        the link holder pressed Validate), relying on the outside key this key follows, or with
        the quorum `q` its holder named when filing a claim by hand."""
        with self._lock:
            self._ensure_signing_key_unlocked(guest.id)
            signer = self._signer_unlocked(guest.id)
            row = self.conn.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
        if not signer or not row:
            return False
        if relying_on:
            q = {"threshold": 1, "validators": [relying_on]}
        elif not q:
            q = {"threshold": 0, "validators": []}
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = build_vote(signer, claim_digest(_item_from_row(row)), q, ts)
        return self._cast_one(guest.id, item_id, AUTHENTIC, bulletin=body)

    def guest_key(self, node_id: str, *, erase: bool = False) -> dict | None:
        """The guest's key pair as the relay holds it. With `erase` the relay hands it over one last
        time and deletes its copy: from then on only the guest can sign with it."""
        keys = self.export_keys(node_id)
        if not keys or not self.guest_of(node_id):
            return None
        if erase and keys.get("custody") == "relay":
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            with self._lock:
                self.conn.execute("DELETE FROM secrets WHERE user_id=?", (node_id,))
                self.conn.execute("UPDATE guest_keys SET erased_at=? WHERE node_id=?", (now, node_id))
                self.conn.commit()
            keys = {**keys, "erased": True}
        return keys

    def guest_follow(self, guest: User, outside_pub: str, sig, keys: dict | None = None) -> bool:
        """Attach an outside id (format 2): the holder of its two keys signs, with both,
        "tinab.link/2\\n<guest id>\\n<outside id>" (ML-DSA context tinab.link/2)."""
        outside = (outside_pub or "").strip().lower()
        if not is_pubkey(outside) or outside == guest.pubkey or not self.guest_of(guest.id):
            return False
        if isinstance(sig, str) and sig.strip().startswith("{"):
            try:
                sig = json.loads(sig)
            except json.JSONDecodeError:
                return False
        found = keys_for(outside, self.keys_of(outside) or keys)
        message = f"{LINK_TYPE_V2}\n{guest.pubkey}\n{outside}".encode()
        if found is None or not verify_both(found, message, sig, LINK_TYPE_V2):
            return False
        self.register_keys(found)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self.conn.execute(
                "UPDATE guest_keys SET linked_pub=?, linked_at=? WHERE node_id=?", (outside, now, guest.id)
            )
            self.conn.commit()
        return True

    def follow_outside_keys(self, item_id: int | None = None) -> int:
        """Guest keys that follow an outside key validate wherever they are asked and the outside
        key has validated. Returns how many validations were signed.

        A signed quorum cannot say "I agree if that key agrees": a validation counts as soon as it
        exists. So the relay signs for the key it keeps at the moment the condition holds, with a
        quorum of one that names the outside key."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT node_id, linked_pub FROM guest_keys WHERE linked_pub IS NOT NULL AND erased_at IS NULL"
            ).fetchall()
        signed = 0
        for _round in range(8):  # a guest key may follow a key that itself follows another
            before = signed
            for row in rows:
                guest = self.user(row["node_id"])
                outside = self.user_by_pubkey(row["linked_pub"])
                if not guest or not outside:
                    continue
                for asked in self.guest_requests(guest):
                    if item_id is not None and asked != item_id:
                        continue
                    votes = self.votes_for(asked)
                    if votes.get(guest.id) or votes.get(outside.id) != AUTHENTIC:
                        continue
                    # Not a second outside user: the one who acted is the holder of the outside key.
                    # The quorum names the outside node by its id of today (an old link may name
                    # the id of format 1 it moved from).
                    with _no_usage():
                        done = self.guest_validate(guest, asked, relying_on=outside.pubkey)
                    if done:
                        signed += 1
            if signed == before:
                break
        return signed

    def bot_by_token(self, token: str) -> tuple[User, dict] | None:
        digest = hashlib.sha256((token or "").encode()).hexdigest()
        period = datetime.now(timezone.utc).strftime("%Y-%m")
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM bot_keys WHERE token_hash=?", (digest,)
            ).fetchone()
            if not row:
                return None
            if row["period"] != period:
                self.conn.execute(
                    "UPDATE bot_keys SET period=?, used=0 WHERE token_hash=?",
                    (period, digest),
                )
                self.conn.commit()
                row = self.conn.execute(
                    "SELECT * FROM bot_keys WHERE token_hash=?", (digest,)
                ).fetchone()
            user = self._user_unlocked(row["node_id"])
        if not user:
            return None
        return user, _bot_row(row)

    def consume_bot_quota(self, token_hash: str, n: int = 1) -> dict | None:
        period = datetime.now(timezone.utc).strftime("%Y-%m")
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM bot_keys WHERE token_hash=?", (token_hash,)
            ).fetchone()
            if not row:
                return None
            used = int(row["used"] or 0)
            quota = int(row["quota"] or 0)
            if row["period"] != period:
                used = 0
                self.conn.execute(
                    "UPDATE bot_keys SET period=?, used=0 WHERE token_hash=?",
                    (period, token_hash),
                )
            if used + n > quota:
                self.conn.commit()
                return {
                    "ok": False,
                    "used": used,
                    "quota": quota,
                    "period": period,
                    "token_hash": token_hash,
                }
            used += n
            self.conn.execute(
                "UPDATE bot_keys SET used=?, period=? WHERE token_hash=?",
                (used, period, token_hash),
            )
            self.conn.commit()
            return {
                "ok": True,
                "used": used,
                "quota": quota,
                "period": period,
                "token_hash": token_hash,
            }

    def set_bot_quota(self, node_id: str, quota: int) -> dict | None:
        quota = max(0, int(quota))
        with self._lock:
            self.conn.execute(
                "UPDATE bot_keys SET quota=? WHERE node_id=?", (quota, node_id)
            )
            self.conn.commit()
            row = self.conn.execute(
                "SELECT * FROM bot_keys WHERE node_id=? ORDER BY created DESC LIMIT 1",
                (node_id,),
            ).fetchone()
        return _bot_row(row) if row else None

    def list_bots(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM bot_keys ORDER BY created DESC"
            ).fetchall()
        return [_bot_row(r) for r in rows]

    def add_report(self, reporter_id: str, item_id: int, reason: str, detail: str = "") -> dict:
        reason = (reason or "").strip()
        if reason not in REPORT_REASONS:
            raise ValueError("bad_reason")
        it = self.item(item_id)
        if not it:
            raise KeyError("missing")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            have = self.conn.execute(
                "SELECT id FROM reports WHERE item_id=? AND reporter_id=?",
                (item_id, reporter_id),
            ).fetchone()
            if have:
                raise ValueError("already_reported")
            cur = self.conn.execute(
                """INSERT INTO reports (item_id, reporter_id, reason, detail, created, status)
                   VALUES (?, ?, ?, ?, ?, 'open')""",
                (item_id, reporter_id, reason, (detail or "").strip()[:500], now),
            )
            self._append_event_unlocked(
                "report", reporter_id, item_id, {"reason": reason}
            )
            self.conn.commit()
            rid = int(cur.lastrowid)
        hidden = False
        filename = None
        if reason in AUTO_HIDE_REASONS and not it.hidden:
            filename = self.hide_item(item_id, reason)
            hidden = True
        return {
            "id": rid,
            "item_id": item_id,
            "reason": reason,
            "hidden": hidden or it.hidden,
            "filename": filename,
        }

    def retire_examples(self, leftovers: list[tuple[int, str, str]]) -> int:
        """Hide the retired public examples. Idempotent. Rows are kept.

        Hides every X import (a ``source_id`` is set, or the author is the
        import account) and each explicitly listed ``(id, author_id, title)``
        row. A listed row only matches when all three agree, so a later item
        that happens to reuse a title is never touched. Items already hidden
        keep their own reason. Returns the number of rows newly hidden.
        """
        stamp = _utc_stamp()
        changed = 0
        with self._lock:
            cur = self.conn.execute(
                """UPDATE items SET hidden=1, hidden_reason=?, hidden_at=?
                   WHERE IFNULL(hidden,0)=0
                     AND (IFNULL(source_id,'')!='' OR author_id=?)""",
                (RETIRED_EXAMPLE, stamp, RETIRED_X_AUTHOR),
            )
            changed += max(cur.rowcount, 0)
            for item_id, author_id, title in leftovers:
                cur = self.conn.execute(
                    """UPDATE items SET hidden=1, hidden_reason=?, hidden_at=?
                       WHERE id=? AND author_id=? AND title=? AND IFNULL(hidden,0)=0""",
                    (RETIRED_EXAMPLE, stamp, int(item_id), author_id, title),
                )
                changed += max(cur.rowcount, 0)
            self.conn.commit()
        return changed

    def retire_titles(self, pairs: list[tuple[str, str]]) -> int:
        """Hide rows matching an exact ``(author_id, title)``. Idempotent; rows are kept.

        Used for the withdrawn demo scenarios, whose ids differ between databases.
        Items already hidden keep their own reason. Returns rows newly hidden.
        """
        stamp = _utc_stamp()
        changed = 0
        with self._lock:
            for author_id, title in pairs:
                cur = self.conn.execute(
                    """UPDATE items SET hidden=1, hidden_reason=?, hidden_at=?
                       WHERE author_id=? AND title=? AND IFNULL(hidden,0)=0""",
                    (RETIRED_EXAMPLE, stamp, author_id, title),
                )
                changed += max(cur.rowcount, 0)
            self.conn.commit()
        return changed

    def hide_item(self, item_id: int, reason: str) -> str | None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            row = self.conn.execute(
                "SELECT filename, hidden FROM items WHERE id=?", (item_id,)
            ).fetchone()
            if not row:
                raise KeyError("missing")
            filename = row["filename"]
            self.conn.execute(
                """UPDATE items SET hidden=1, hidden_reason=?, hidden_at=? WHERE id=?""",
                (reason[:40], now, item_id),
            )
            self._append_event_unlocked("hide", None, item_id, {"reason": reason})
            self.conn.commit()
        return filename

    def filename_hidden(self, name: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT hidden FROM items WHERE filename=?", (name,)
            ).fetchone()
        return bool(row and row["hidden"])

    def list_reports(self, status: str | None = "open") -> list[dict]:
        with self._lock:
            if status:
                rows = self.conn.execute(
                    "SELECT * FROM reports WHERE status=? ORDER BY id DESC",
                    (status,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM reports ORDER BY id DESC LIMIT 200"
                ).fetchall()
        return [
            {
                "id": r["id"],
                "item_id": r["item_id"],
                "reporter_id": r["reporter_id"],
                "reason": r["reason"],
                "detail": r["detail"],
                "created": r["created"],
                "status": r["status"],
            }
            for r in rows
        ]

    def close_report(self, report_id: int) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE reports SET status='done' WHERE id=?", (int(report_id),)
            )
            self.conn.commit()

    def add_gate_log(
        self,
        node_id: str,
        reason: str,
        *,
        backend: str = "",
        title: str = "",
        kind: str = "",
        filename: str = "",
        sha256: str = "",
        ages: list | None = None,
    ) -> dict:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ages_s = json.dumps(ages or [], ensure_ascii=False)
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO gate_log
                   (node_id, reason, backend, title, kind, filename, sha256, ages, created, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')""",
                (
                    node_id,
                    reason[:80],
                    (backend or "")[:40],
                    (title or "")[:200],
                    (kind or "")[:20],
                    (filename or "")[:80],
                    (sha256 or "")[:64],
                    ages_s[:500],
                    now,
                ),
            )
            self._append_event_unlocked(
                "gate",
                node_id,
                None,
                {"reason": reason, "sha256": sha256, "ages": ages or []},
            )
            self.conn.commit()
            rid = int(cur.lastrowid)
        return {"id": rid, "reason": reason, "status": "open", "sha256": sha256}

    def list_gate_log(self, status: str | None = "open") -> list[dict]:
        with self._lock:
            if status:
                rows = self.conn.execute(
                    "SELECT * FROM gate_log WHERE status=? ORDER BY id DESC LIMIT 200",
                    (status,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM gate_log ORDER BY id DESC LIMIT 200"
                ).fetchall()
        out = []
        for r in rows:
            try:
                ages = json.loads(r["ages"] or "[]")
            except json.JSONDecodeError:
                ages = []
            out.append(
                {
                    "id": r["id"],
                    "node_id": r["node_id"],
                    "reason": r["reason"],
                    "backend": r["backend"],
                    "title": r["title"],
                    "kind": r["kind"],
                    "filename": r["filename"],
                    "sha256": r["sha256"],
                    "ages": ages,
                    "created": r["created"],
                    "status": r["status"],
                }
            )
        return out

    def close_gate_log(self, log_id: int) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE gate_log SET status='done' WHERE id=?", (int(log_id),)
            )
            self.conn.commit()

    def set_blocked(self, uid: str, blocked: bool) -> User | None:
        with self._lock:
            self.conn.execute(
                "UPDATE users SET blocked=? WHERE id=?", (1 if blocked else 0, uid)
            )
            self.conn.commit()
            return self._user_unlocked(uid)


def _bot_quota_default() -> int:
    raw = os.environ.get("CERCLE_BOT_QUOTA", "200")
    try:
        return max(0, int(raw))
    except ValueError:
        return 200


def _bot_row(row: sqlite3.Row) -> dict:
    return {
        "node_id": row["node_id"],
        "name": row["name"],
        "quota": int(row["quota"]),
        "used": int(row["used"]),
        "period": row["period"],
        "created": row["created"],
        "token_hash": row["token_hash"],
    }


def _reach_row(row: sqlite3.Row) -> dict:
    return {
        "pubkey": row["pubkey"],
        "node_id": row["node_id"],
        "host": row["host"],
        "port": int(row["port"] or 0),
        "last_seen": row["last_seen"],
        "last_probe": row["last_probe"],
        "probe_ok": bool(row["probe_ok"]),
        "pipe": "relay",
    }


def _item_from_row(row: sqlite3.Row) -> Item:
    keys = row.keys()
    hidden = bool(row["hidden"]) if "hidden" in keys else False

    def _opt(name: str, default=None):
        if name not in keys:
            return default
        return row[name]

    return Item(
        id=row["id"],
        author_id=row["author_id"],
        kind=row["kind"],
        title=row["title"],
        body=row["body"],
        filename=row["filename"],
        sha256=row["sha256"],
        mime=row["mime"],
        created=row["created"],
        hidden=hidden,
        hidden_reason=row["hidden_reason"] if hidden and "hidden_reason" in keys else None,
        source_id=_opt("source_id") or None,
        source_url=_opt("source_url") or None,
        source_handle=_opt("source_handle") or None,
        source_date=_opt("source_date") or None,
        topic=_opt("topic") or "",
        title_fr=_opt("title_fr") or None,
        analyst=_opt("analyst") or None,
        note_hint=int(_opt("note_hint") or 0),
        claim_type=_opt("claim_type") or LEGACY_CLAIM_TYPE,
    )


EXAMPLE_BOTS = (
    ("bot_sceau", "Relais Le Sceau", "Un bot d’exemple. Vote souvent authentique sur les dépôts des nouveaux nœuds."),
    ("bot_forensic", "Relais Forensic", "Bot laboratoire d’exemple. Vérifie le hash, pas l’intention."),
    ("bot_nord", "Relais Nord", "Bot OSINT d’exemple. Croise les sources ouvertes."),
)


def _like_pattern(needle: str) -> str:
    esc = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{esc}%"


def claim_text(item: Item) -> str | None:
    """The exact text whose SHA-256 is the object of a claim. None for a file.

    Built from the stored title and body, never from the display form.
    """
    digest = (item.sha256 or "").strip().lower()
    if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
        return None
    raw = (item.sha256 or "").strip()
    if raw.startswith("Qm") or raw.startswith("bafy"):
        return None
    head = item.claim_type if item.claim_type in CLAIM_TYPES else CLAIM_TYPE
    return f"{head}\n{item.kind}\n{item.title}\n{item.body or ''}"


def claim_digests(kind: str, title: str, body: str) -> dict[str, str]:
    """``{object: first line}`` for a text claim: today's line first, then the earlier one.

    Whoever receives a signed object for a text tries both, and keeps the line that matches.
    """
    out: dict[str, str] = {}
    for head in CLAIM_TYPES:
        text = f"{head}\n{kind}\n{title}\n{body or ''}"
        out[hashlib.sha256(text.encode()).hexdigest()] = head
    return out


def claim_type_for(kind: str, title: str, body: str, bulletin: dict | None) -> str:
    """The first line the signer hashed: read off the object it signed, today's line otherwise."""
    if isinstance(bulletin, dict):
        return claim_digests(kind, title, body).get(str(bulletin.get("object") or ""), CLAIM_TYPE)
    return CLAIM_TYPE


def claim_digest(item: Item) -> str:
    """SHA-256 of the file if present, otherwise of the canonical claim text."""
    payload = claim_text(item)
    if payload is None:
        raw = (item.sha256 or "").strip()
        low = raw.lower()
        if len(low) == 64 and all(c in "0123456789abcdef" for c in low):
            return low
        return raw
    return hashlib.sha256(payload.encode()).hexdigest()


def make_bulletin(node_id: str, item_id: int, stance: str) -> dict:
    """Legacy helper kept for imports — new votes go through Store.cast."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "type": LEGACY_VOTE_TYPE,
        "node": node_id,
        "object": "",
        "stance": stance,
        "q": {"threshold": 1, "validators": [node_id]},
        "ts": ts,
        "sig": "",
        "hint": {"node_id": node_id, "item_id": item_id},
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_ok(got: str, expect: str) -> bool:
    if not got or not expect or len(got) != len(expect):
        return False
    return hmac.compare_digest(got, expect)
