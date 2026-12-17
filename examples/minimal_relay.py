#!/usr/bin/env python3
"""A minimal, self-contained relay for signed validations (protocol "tinab-relay").

    python3 examples/minimal_relay.py serve --port 8099 --db relay.db
    python3 examples/minimal_relay.py pull https://RELAY_BASE ITEM_ID --db relay.db
    python3 examples/minimal_relay.py serve --db relay.db --follow https://RELAY_BASE --every 600

HTTP (JSON): GET / (catalog), GET /claims, GET /claims/OBJECT, GET /claims/OBJECT/votes,
GET /verdict/OBJECT?judges=ID1,ID2&threshold=2[&lang=en], GET /export, GET /keys/ID,
POST /claims {kind, title, body}, POST /votes {bulletin[, stance]}, POST /import.
`stance` is optional: absent, or "authentic" (the earlier spelling). Any other word is
refused with {"error": "bad_stance", "hint": ...}.

It does not import the Tinab code. It re-implements the protocol core so that
bytes are identical to the full relay: the canonical message (type "tinab.vote/2",
signed twice, Ed25519 and ML-DSA-65: sending it means "I validate this object"), the
id of a node (SHA-256 of "tinab.id/2\n" and its two public keys), the claim text
("tinab.claim/1") and its SHA-256, and the reading rule. Needs the standard library
and `cryptography` (48 or later, for ML-DSA-65).

There is no message for "no": an agent that does not agree sends nothing, and may
validate later. The messages of format 1, "tinab.vote/1" and the earlier "cercle.vote/1",
signed with Ed25519 alone, are not taken any more (error "format_retired"); those a
database already holds stay and count. A message of format 2 carries its two public keys
under "keys" (not signed: their hash is the node), or the relay knows them already.
Claims filed before the change of 2026-12-08 hash a text that
starts with "cercle.claim/1": a claim copied from another relay is tried with both
first lines and keeps the one that equals the signed object; the relay stores which
line a claim uses so its own exports stay verifiable.

What it is: signed objects can be copied from one relay to another (by hand with
`pull` and `/import`, or by polling with `--follow`), each relay re-checks the hash
and every signature, and a reader who names the same judges (the keys whose
validations they consider) and the same threshold gets the same verdict from each:
"quorum reached" or "not settled yet", nothing else. What it is not: no consensus
between relays, no accounts, no spam control, no content filter. A valid signature is
the only authentication.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from pathlib import Path

_VENDOR = Path(__file__).resolve().parent.parent / "vendor"
if _VENDOR.is_dir() and str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))  # run from the Tinab repository: its pinned cryptography

import base64  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402
except ImportError:  # cryptography older than 48: format 2 cannot be checked
    mldsa = None

VOTE_TYPE = "tinab.vote/2"  # no stance field: sending it validates the object; two signatures
V1_VOTE_TYPE = "tinab.vote/1"  # format 1: Ed25519 alone, not taken as new any more
LEGACY_VOTE_TYPE = "cercle.vote/1"  # earlier message, with a signed stance (format 1)
VOTE_TYPES = (VOTE_TYPE, V1_VOTE_TYPE, LEGACY_VOTE_TYPE)
ID_DOMAIN = b"tinab.id/2\n"
MLDSA65_PUBLIC, MLDSA65_SIG = 1952, 3309
RETIRED_HINT = (
    "Messages of format 1 (tinab.vote/1, cercle.vote/1), signed with Ed25519 alone, are not taken any "
    "more: sign tinab.vote/2, with Ed25519 and ML-DSA-65 (see AGENTS.md, section Format 2)."
)
VALIDATION = "authentic"  # the only stance a message may carry (legacy field)
CLAIM_TYPE = "tinab.claim/1"  # first line of the text a new claim hashes
LEGACY_CLAIM_TYPE = "cercle.claim/1"  # first line of claims filed before the change
CLAIM_TYPES = (CLAIM_TYPE, LEGACY_CLAIM_TYPE)
EXPORT_FORMAT, LEGACY_EXPORT_FORMAT = "tinab-relay-export/1", "cercle-relay-export/1"
NO_REFUSAL_HINT = (
    "There is one message, " + VOTE_TYPE + ": sending it validates the claim. "
    "To set a claim aside, send nothing."
)
MAX_TITLE, MAX_BODY = 200, 32_000  # same limits as the full relay
MAX_POST = 1_000_000  # bytes accepted on POST /claims and /votes
MAX_IMPORT = 16_000_000  # bytes accepted on POST /import
PUB_RE = re.compile(r"^[0-9a-f]{64}$")
SIG_RE = re.compile(r"^[0-9a-f]{128}$")

# ---------------------------------------------------------------- protocol core


def vote_type(body: dict) -> str:
    """The type a message declares. One with no type is of format 1 (with a stance: the earliest)."""
    declared = str(body.get("type") or "")
    if declared:
        return declared
    return LEGACY_VOTE_TYPE if body.get("stance") else V1_VOTE_TYPE


def vote_stance(body: dict) -> str:
    """What a message says: "authentic", or the signed stance of a cercle.vote/1."""
    return str(body.get("stance") or "") if vote_type(body) == LEGACY_VOTE_TYPE else VALIDATION


def is_validation(body) -> bool:
    return isinstance(body, dict) and vote_type(body) in VOTE_TYPES and vote_stance(body) == VALIDATION


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64u(text, length: int) -> bytes | None:
    """base64url without padding, exactly `length` bytes, written the one canonical way."""
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    return raw if len(raw) == length and b64u(raw) == text else None


def node_id(keys) -> str | None:
    """The id of two public keys, or None if they are not two acceptable keys."""
    if not isinstance(keys, dict) or set(keys) != {"ed25519", "ml-dsa-65"}:
        return None
    ed, ml = str(keys["ed25519"]), unb64u(keys["ml-dsa-65"], MLDSA65_PUBLIC)
    if not ed25519_key_ok(ed) or ml is None:
        return None
    return hashlib.sha256(ID_DOMAIN + bytes.fromhex(ed) + ml).hexdigest()


def signed_fields(body: dict) -> dict:
    """Keep only what is signed (plus sig). Raises on a malformed message."""
    q = body.get("q") or {}
    kind = vote_type(body)
    fields = {
        "type": kind,
        "node": str(body["node"]),
        "object": str(body["object"]),
        "q": {"threshold": int(q["threshold"]), "validators": sorted(str(v) for v in (q.get("validators") or []))},
        "ts": str(body["ts"]),
    }
    if kind == LEGACY_VOTE_TYPE:
        fields["stance"] = str(body["stance"])
    sig = body["sig"]
    if kind == VOTE_TYPE:
        if not isinstance(sig, dict):
            raise ValueError("sig")
        return {**fields, "sig": {"ed25519": str(sig.get("ed25519") or ""), "ml-dsa-65": str(sig.get("ml-dsa-65") or "")}}
    return {**fields, "sig": str(sig)}


def canonical_vote(body: dict) -> bytes:
    """The exact bytes that are signed: key-sorted compact JSON, no hint, no sig."""
    fields = signed_fields({**body, "sig": body.get("sig") or ({} if vote_type(body) == VOTE_TYPE else "")})
    del fields["sig"]
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def _ed25519_ok(pub_hex: str, sig_hex: str, raw: bytes) -> bool:
    if not ed25519_key_ok(pub_hex) or not SIG_RE.fullmatch(sig_hex or ""):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig_hex), raw)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_vote(body, *, digest: str | None = None, stance: str | None = None, keys=None) -> bool:
    """True iff the message is well formed and its signature(s) hold.

    tinab.vote/2: `keys` (or the message's own "keys") must hash to the node, and both the
    Ed25519 and the ML-DSA-65 signature (context "tinab.vote/2") must verify. Format 1: the
    node's Ed25519 signature. This is the signature check only: `add_vote` takes format 2 alone,
    and never a refusal.
    """
    try:
        f = signed_fields(body)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    if f["type"] not in VOTE_TYPES:
        return False
    if (digest and f["object"] != digest) or (stance and vote_stance(f) != stance):
        return False
    raw = canonical_vote(f)
    if f["type"] != VOTE_TYPE:
        return _ed25519_ok(f["node"], f["sig"], raw)
    keys = keys if keys is not None else body.get("keys")
    if mldsa is None or node_id(keys) != f["node"]:
        return False
    ml_pub, ml_sig = unb64u(keys["ml-dsa-65"], MLDSA65_PUBLIC), unb64u(f["sig"]["ml-dsa-65"], MLDSA65_SIG)
    if ml_sig is None or not _ed25519_ok(keys["ed25519"], f["sig"]["ed25519"], raw):
        return False
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(ml_pub).verify(ml_sig, raw, VOTE_TYPE.encode())
        return True
    except (InvalidSignature, ValueError):
        return False


# The eight points of small order of edwards25519 verify, as public keys, signatures made without
# any private key; OpenSSL takes them. A key is refused when it is not a canonical encoding of a
# point (RFC 8032, 5.1.3), which covers the other spellings of those points, or when 8·P is the
# identity.
_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P


def _ed_point(raw: bytes):
    n = int.from_bytes(raw, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if len(raw) != 32 or y >= _P:
        return None
    u, v = (y * y - 1) % _P, (_D * y * y + 1) % _P
    x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
    if (v * x * x) % _P == (-u) % _P:
        x = (x * pow(2, (_P - 1) // 4, _P)) % _P
    elif (v * x * x) % _P != u:
        return None
    if x == 0 and sign:
        return None
    return (_P - x if (x & 1) != sign else x), y


def ed25519_key_ok(pub_hex: str) -> bool:
    """A 64-hex Ed25519 public key that is a canonical point of order greater than 8."""
    p = _ed_point(bytes.fromhex(pub_hex)) if PUB_RE.fullmatch(pub_hex or "") else None
    if p is None:
        return False
    for _ in range(3):  # P -> 8P, affine addition (complete on this curve)
        x, y = p
        t = (_D * x * x * y * y) % _P
        p = ((2 * x * y * pow(1 + t, _P - 2, _P)) % _P, ((y * y + x * x) * pow(1 - t, _P - 2, _P)) % _P)
    return p != (0, 1)


def claim_text(kind: str, title: str, body: str, claim_type: str = CLAIM_TYPE) -> str:
    return f"{claim_type}\n{kind}\n{title}\n{body}"


def claim_digest(kind: str, title: str, body: str, claim_type: str = CLAIM_TYPE) -> str:
    """The `object` of a claim. The author is not in the hash: the same text gives
    the same object on every relay."""
    return hashlib.sha256(claim_text(kind, title, body, claim_type).encode()).hexdigest()


def claim_digests(kind: str, title: str, body: str) -> dict[str, str]:
    """{object: first line} for a text claim, today's line first, then the earlier one."""
    return {claim_digest(kind, title, body, head): head for head in CLAIM_TYPES}


HEADLINES = {
    "fr": ("Votre quorum est d'accord ({n} sur {m})", "Pas encore tranché"),
    "en": ("Your quorum agrees ({n} of {m})", "Not settled yet"),
}


def headline(validated: int, quorum_met: bool, size: int, lang="fr"):
    """Two outcomes only: the quorum is met, or not settled yet."""
    agreed, pending = HEADLINES["en" if lang == "en" else "fr"]
    if validated > 0 and quorum_met:
        return agreed.format(n=validated, m=size if size > 0 else validated), "authentic"
    return pending, "neutral"


class RelayError(ValueError):
    """Carries a short error code (bad_title, bad_signature, ...) and, for bad_stance, a hint."""

    def __init__(self, code: str, hint: str = ""):
        super().__init__(code)
        self.hint = hint


def no_refusal() -> RelayError:
    return RelayError("bad_stance", NO_REFUSAL_HINT)


# ------------------------------------------------------------------ the relay


class Relay:
    """Two tables: claims (by object) and votes (full signed message). No socket here."""

    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript(
            """CREATE TABLE IF NOT EXISTS claims (
                   object TEXT PRIMARY KEY, kind TEXT, title TEXT, body TEXT);
               CREATE TABLE IF NOT EXISTS votes (
                   object TEXT, node TEXT, stance TEXT, bulletin TEXT,
                   PRIMARY KEY (object, node));
               CREATE TABLE IF NOT EXISTS retired_refusals (
                   object TEXT, node TEXT, stance TEXT, bulletin TEXT);
               CREATE TABLE IF NOT EXISTS node_keys (
                   id TEXT PRIMARY KEY, ed25519 TEXT, mldsa65 TEXT);"""
        )
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(claims)")]
        if "claim_type" not in cols:  # a database from before the change: its claims hash the earlier line
            self.db.execute(f"ALTER TABLE claims ADD COLUMN claim_type TEXT NOT NULL DEFAULT '{LEGACY_CLAIM_TYPE}'")
        with self.lock, self.db:  # stored refusals are moved aside: served nowhere, counted nowhere
            self.db.execute("INSERT INTO retired_refusals SELECT * FROM votes WHERE stance != ?", (VALIDATION,))
            self.db.execute("DELETE FROM votes WHERE stance != ?", (VALIDATION,))

    def add_claim(self, kind: str, title: str, body: str, claim_type: str = CLAIM_TYPE) -> str:
        """File a claim. `claim_type` is the first line of the hashed text (today's line by default)."""
        kind, title, body = str(kind or "claim"), str(title or "").strip(), str(body or "").strip()
        if kind != "claim":
            raise RelayError("bad_kind")  # files and photos are out of scope here
        if not title:
            raise RelayError("need_title")
        if len(title) > MAX_TITLE or len(body) > MAX_BODY:
            raise RelayError("too_big")
        if claim_type not in CLAIM_TYPES:
            raise RelayError("bad_claim_type")
        obj = claim_digest(kind, title, body, claim_type)
        with self.lock, self.db:
            self.db.execute("INSERT OR IGNORE INTO claims VALUES (?,?,?,?,?)", (obj, kind, title, body, claim_type))
        return obj

    def add_claim_declared(self, kind: str, title: str, body: str, declared: str | None, hint: str | None = None) -> str:
        """File a claim received from elsewhere. The declared object is never trusted: the text is
        hashed with both first lines and the one that equals the declared object is kept."""
        title, body = str(title or "").strip(), str(body or "").strip()
        if declared is None:
            return self.add_claim(kind, title, body, hint if hint in CLAIM_TYPES else CLAIM_TYPE)
        found = claim_digests(str(kind or "claim"), title, body).get(str(declared))
        if found is None:
            raise RelayError("object_mismatch")
        return self.add_claim(kind, title, body, found)

    def keys_of(self, node: str) -> dict | None:
        row = self.db.execute("SELECT ed25519, mldsa65 FROM node_keys WHERE id=?", (node,)).fetchone()
        return {"ed25519": row[0], "ml-dsa-65": row[1]} if row else None

    def add_vote(self, bulletin, stance=None, keys=None) -> str:
        """Store one signed message of format 2. Returns "added" or "same".

        A refusal does not exist: a `fabricated` stance (or any word but `authentic`) is
        refused with bad_stance and nothing is stored. A message of format 1 is refused with
        format_retired. The two public keys come from `keys`, the message ("keys") or this
        relay; they must hash to the node. A second message from the same node on the same
        claim is accepted and the newest replaces the shown one.
        """
        if stance not in (None, "", VALIDATION):
            raise no_refusal()
        if not isinstance(bulletin, dict):
            raise RelayError("bad_bulletin")
        if (bulletin.get("type") or bulletin.get("stance")) and (
            vote_type(bulletin) in VOTE_TYPES and not is_validation(bulletin)
        ):
            raise no_refusal()
        if vote_type(bulletin) != VOTE_TYPE:
            raise RelayError("format_retired", RETIRED_HINT)
        node = str(bulletin.get("node") or "")
        found = next((k for k in (keys, bulletin.get("keys"), self.keys_of(node)) if node_id(k) == node), None)
        if found is None or not verify_vote(bulletin, keys=found):
            raise RelayError("bad_signature")
        f = signed_fields(bulletin)
        with self.lock, self.db:
            self.db.execute("INSERT OR IGNORE INTO node_keys VALUES (?,?,?)", (node, found["ed25519"], found["ml-dsa-65"]))
            if not self.db.execute("SELECT 1 FROM claims WHERE object=?", (f["object"],)).fetchone():
                raise RelayError("unknown_claim")
            prev = self.db.execute("SELECT 1 FROM votes WHERE object=? AND node=?", (f["object"], f["node"])).fetchone()
            self.db.execute(
                "INSERT OR REPLACE INTO votes VALUES (?,?,?,?)",
                (f["object"], f["node"], VALIDATION, json.dumps(f, ensure_ascii=False)),
            )
        return "same" if prev else "added"

    def claim(self, obj: str) -> dict | None:
        row = self.db.execute("SELECT kind,title,body,claim_type FROM claims WHERE object=?", (obj,)).fetchone()
        if not row:
            return None
        kind, title, body, head = row
        return {"object": obj, "kind": kind, "title": title, "body": body,
                "claim_type": head, "claim_text": claim_text(kind, title, body, head)}

    def claims(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """Newest first. `limit` is capped at 200 for the HTTP listing; export() asks for all."""
        rows = self.db.execute(
            "SELECT object FROM claims ORDER BY rowid DESC LIMIT ? OFFSET ?",
            (max(1, int(limit)), max(0, int(offset))),
        ).fetchall()
        return [self.claim(r[0]) for r in rows]

    def bulletins(self, obj: str, with_keys: bool = False) -> list[dict]:
        """The signed messages on a claim; `with_keys` attaches the two public keys of each
        node (unsigned), so that a copy can be checked by itself."""
        rows = self.db.execute("SELECT bulletin FROM votes WHERE object=? ORDER BY rowid", (obj,)).fetchall()
        out = [json.loads(r[0]) for r in rows]
        if with_keys:
            for b in out:
                k = self.keys_of(str(b.get("node"))) if b.get("type") == VOTE_TYPE else None
                if k:
                    b["keys"] = k
        return out

    def counts(self) -> dict:
        c = self.db.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        v = self.db.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        return {"claims": c, "votes": v}

    def verdict(self, obj: str, judges, threshold, lang: str = "fr") -> dict | None:
        """Read one claim through a quorum: the judges (public keys) and a threshold.

        Only judges count. Duplicates are merged; a judge who has sent nothing, or whose
        key is unknown, still counts in the size of the quorum. The threshold is
        clamped to the quorum size; a threshold below 1 is never met.
        """
        if self.claim(obj) is None:
            return None
        resolved = list(dict.fromkeys(j.strip().lower() for j in (judges or []) if str(j).strip()))
        validated = {r[0] for r in self.db.execute("SELECT node FROM votes WHERE object=?", (obj,))}
        ok = {n for n in resolved if n in validated}
        try:
            need = int(threshold)
        except (TypeError, ValueError):
            need = 0
        need_hit = max(1, min(need, len(resolved))) if need >= 1 and resolved else None
        met = need_hit is not None and len(ok) >= need_hit
        text, badge = headline(len(ok), met, len(resolved), lang)
        return {"object": obj, "headline": text, "badge": badge, "quorum": {"x": len(ok), "y": len(resolved)}}

    def export(self) -> dict:
        return {
            "format": EXPORT_FORMAT,
            "claims": [{**c, "bulletins": self.bulletins(c["object"], with_keys=True)} for c in self.claims(10**6)],
        }

    def import_(self, data) -> dict:
        """Re-verify everything. The declared `object` is never trusted: it is recomputed with
        both first lines. Reads `tinab-relay-export/1` and `cercle-relay-export/1`."""
        out = {"claims": 0, "claims_rejected": 0, "votes_kept": 0, "votes_rejected": 0}
        if isinstance(data, dict) and data.get("format") not in (None, EXPORT_FORMAT, LEGACY_EXPORT_FORMAT):
            return out
        for c in (data.get("claims") if isinstance(data, dict) else None) or []:
            try:
                obj = self.add_claim_declared(c["kind"], c["title"], c["body"], c.get("object"), c.get("claim_type"))
            except (RelayError, KeyError, TypeError):
                out["claims_rejected"] += 1
                continue
            out["claims"] += 1
            for b in c.get("bulletins") or []:
                try:
                    if signed_fields(b)["object"] != obj:
                        raise RelayError("other_claim")
                    self.add_vote(b)
                    out["votes_kept"] += 1
                except (RelayError, KeyError, TypeError, ValueError):
                    out["votes_rejected"] += 1
        return out


def remote_keys(relay: Relay, fetch_json, base: str, bulletin, cache: dict) -> dict | None:
    """The two public keys of a message's node: known here, attached, or read from the full
    relay (GET /api/v1/keys/ID). Whatever their source, add_vote checks that they hash to it."""
    node = str((bulletin or {}).get("node") or "") if isinstance(bulletin, dict) else ""
    if not PUB_RE.fullmatch(node) or (isinstance(bulletin, dict) and bulletin.get("type") != VOTE_TYPE):
        return None
    if relay.keys_of(node) or node_id(bulletin.get("keys")) == node:
        return None
    if node not in cache:
        try:
            cache[node] = fetch_json(f"{base.rstrip('/')}/api/v1/keys/{node}").get("keys")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RelayError):
            cache[node] = None
    return cache[node]


def pull_item(relay: Relay, fetch_json, base: str, item_id: int) -> dict:
    """Copy one claim and its signed validations from a full relay's public API.

    `fetch_json(url) -> dict` is injected so tests need no socket. Nothing from the
    remote is trusted: the text is hashed with both first lines (tinab.claim/1, then
    cercle.claim/1) and the one that equals the announced object is kept; every message
    is verified again and must point at that object. A message of format 1 (tinab.vote/1,
    cercle.vote/1) is counted as rejected.
    """
    item = fetch_json(f"{base.rstrip('/')}/api/v1/items/{int(item_id)}")["item"]
    obj = relay.add_claim_declared(item.get("kind"), item.get("title"), item.get("body"), item.get("object"))
    head = relay.claim(obj)
    if item.get("claim_text") != head["claim_text"]:
        raise RelayError("object_mismatch")
    kept = rejected = 0
    cache: dict = {}
    for voter in item.get("voters") or []:
        for b in voter.get("bulletins") or ([voter["bulletin"]] if voter.get("bulletin") else []):
            try:
                if signed_fields(b)["object"] != obj:
                    raise RelayError("other_claim")
                relay.add_vote(b, keys=remote_keys(relay, fetch_json, base, b, cache))
                kept += 1
            except (RelayError, KeyError, TypeError, ValueError):
                rejected += 1
    return {"object": obj, "kept": kept, "rejected": rejected}


def follow_once(relay: Relay, fetch_json, base: str) -> dict:
    """Pull everything a full relay's public feed (explorer API) shows, and keep what verifies.

    Same rules as `pull_item`: the object is recomputed from kind, title and body (both
    first lines) and must equal the one announced, and every message goes through `add_vote`
    (hash of the claim, both signatures; a message of format 1 is not taken). A bad entry is
    counted and skipped. Running it
    twice changes nothing the second time.
    """
    base, out, offset = base.rstrip("/"), {"claims": 0, "claims_rejected": 0, "votes_kept": 0, "votes_rejected": 0}, 0
    cache: dict = {}
    while True:
        rows = fetch_json(f"{base}/api/v1/explorer/claims?order=asc&limit=100&offset={offset}")["claims"]
        for row in rows:
            if (row.get("author") or {}).get("origin") == "example":
                continue  # entries the full relay marks as examples are not copied
            try:
                c = fetch_json(f"{base}/api/v1/explorer/claims/{row['object']}")
                obj = relay.add_claim_declared(c["kind"], c["title"], c["body"], row["object"])
            except (RelayError, KeyError, TypeError, ValueError, AttributeError):
                out["claims_rejected"] += 1
                continue
            out["claims"] += 1
            for v in c.get("votes") or []:
                try:
                    relay.add_vote(v["bulletin"], keys=remote_keys(relay, fetch_json, base, v["bulletin"], cache))
                    out["votes_kept"] += 1
                except (RelayError, KeyError, TypeError, ValueError):
                    out["votes_rejected"] += 1
        if len(rows) < 100:
            return out
        offset += 100


def follow_loop(relay: Relay, base: str, every: int) -> None:
    """Poll forever (run in a daemon thread). A failed poll is reported and retried later."""
    while True:
        try:
            print("follow", base, follow_once(relay, http_fetch_json, base), flush=True)
        except (OSError, ValueError, KeyError, TypeError, RelayError) as exc:
            print("follow", base, "failed:", type(exc).__name__, flush=True)
        time.sleep(max(60, every))


def http_fetch_json(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise RelayError("bad_url")
    with urllib.request.urlopen(url, timeout=20) as r:
        return json.loads(r.read(8_000_000))


# ----------------------------------------------------------------- HTTP layer


def make_handler(relay: Relay):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, data, code=200):
            raw = json.dumps(data, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json; charset=utf-8")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def body(self, limit):
            n = int(self.headers.get("content-length") or 0)
            if n > limit:
                raise RelayError("too_big")
            data = json.loads(self.rfile.read(n) or b"null")
            if not isinstance(data, dict):
                raise RelayError("bad_json")
            return data

        def do_GET(self):
            url, parts = urlparse(self.path), urlparse(self.path).path.strip("/").split("/")
            qs = {k: v[0] for k, v in parse_qs(url.query).items()}
            if parts == [""]:
                return self.reply({"product": "Tinab minimal relay", "protocol": "tinab-relay", "vote": VOTE_TYPE,
                                   "object": "SHA-256 of tinab.claim/1\\nkind\\ntitle\\nbody", **relay.counts()})
            if parts == ["claims"]:
                try:
                    return self.reply({"claims": relay.claims(min(int(qs.get("limit", 50)), 200), qs.get("offset", 0))})
                except ValueError:
                    return self.reply({"error": "bad_page"}, 400)
            if parts == ["export"]:
                return self.reply(relay.export())
            if len(parts) == 2 and parts[0] == "keys":
                found = relay.keys_of(parts[1])
                return self.reply({"id": parts[1], "keys": found}) if found else self.reply({"error": "missing"}, 404)
            if len(parts) >= 2 and parts[0] in ("claims", "verdict"):
                obj = parts[1]
                if parts[0] == "verdict":
                    judges = [j for j in qs.get("judges", "").split(",") if j]
                    found = relay.verdict(obj, judges, qs.get("threshold"), qs.get("lang", "fr"))
                elif parts[2:] == ["votes"]:
                    found = {"bulletins": relay.bulletins(obj)} if relay.claim(obj) else None
                else:
                    found = relay.claim(obj) if len(parts) == 2 else None
                return self.reply(found, 200) if found else self.reply({"error": "missing"}, 404)
            self.reply({"error": "missing"}, 404)

        def do_POST(self):
            path = urlparse(self.path).path.rstrip("/")
            try:
                if path == "/claims":
                    d = self.body(MAX_POST)
                    return self.reply({"object": relay.add_claim(d.get("kind"), d.get("title"), d.get("body"))}, 201)
                if path == "/votes":
                    d = self.body(MAX_POST)
                    return self.reply({"ok": True, "result": relay.add_vote(d.get("bulletin"), d.get("stance"))})
                if path == "/import":
                    return self.reply(relay.import_(self.body(MAX_IMPORT)))
            except RelayError as exc:
                return self.reply({"error": str(exc), **({"hint": exc.hint} if exc.hint else {})}, 400)
            except (ValueError, OSError):  # bad JSON, bad length
                return self.reply({"error": "bad_json"}, 400)
            self.reply({"error": "missing"}, 404)

        def log_message(self, *args):  # quiet: no client addresses in logs
            pass

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the relay")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8099)
    s.add_argument("--db", default="relay.db")
    s.add_argument("--follow", metavar="URL", help="also poll this full relay and import what verifies")
    s.add_argument("--every", type=int, default=600, help="seconds between polls (minimum 60)")
    p = sub.add_parser("pull", help="copy one item and its signed validations from a full relay")
    p.add_argument("base")
    p.add_argument("item_id", type=int)
    p.add_argument("--db", default="relay.db")
    args = ap.parse_args(argv)
    relay = Relay(args.db)
    if args.cmd == "serve":
        print(f"serving on http://{args.host}:{args.port} (db {args.db})")
        if args.follow:
            threading.Thread(target=follow_loop, args=(relay, args.follow, args.every), daemon=True).start()
        ThreadingHTTPServer((args.host, args.port), make_handler(relay)).serve_forever()
    else:
        out = pull_item(relay, http_fetch_json, args.base, args.item_id)
        print(f"object {out['object']}  validations kept {out['kept']}  rejected {out['rejected']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
