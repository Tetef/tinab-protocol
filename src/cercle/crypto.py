"""Keys and the one signed message (paper §3.1, §5.1).

Nodes are named by an id. Q(v) travels in every message from v. The signatures cover only the
protocol fields, never the display hint.

There is one message, ``tinab.vote/2``: sending it validates an object. There is no message for
disagreeing: a node that does not agree sends nothing.

Format 2 (since 2026-12). A node holds two key pairs, Ed25519 and ML-DSA-65 (FIPS 204, pure
ML-DSA). Its id is ``hex(SHA-256(b"tinab.id/2\n" + Ed25519 public key (32 bytes) + ML-DSA-65
public key (1952 bytes)))``: 64 hex characters, so quorums, addresses and registries keep their
shape, and the id commits to both keys. A message carries both signatures over the same canonical
bytes; it counts only when the keys hash to ``node`` and both signatures verify. The keys travel
as an unsigned attachment (``keys``) or are registered once with the relay, which serves them.

Format 1 (retired). ``tinab.vote/1`` and the earlier ``cercle.vote/1`` (with a signed
``stance``) are signed with Ed25519 alone, and ``node`` is the Ed25519 public key itself. They are
no longer taken as new messages. Those already stored still verify, byte for byte, and keep
counting for the claims they decided.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

try:  # ML-DSA is in the wheels of cryptography from 48; the system copy may be older (see bin/vendor-deps)
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa

    _mldsa.MLDSA65PrivateKey.generate()
    MLDSA_AVAILABLE = True
except Exception:  # ImportError, or a backend without ML-DSA
    _mldsa = None
    MLDSA_AVAILABLE = False

PUB_RE = re.compile(r"^[0-9a-f]{64}$")
SIG_RE = re.compile(r"^[0-9a-f]{128}$")
VOTE_TYPE = "tinab.vote/2"
V1_VOTE_TYPE = "tinab.vote/1"
LEGACY_VOTE_TYPE = "cercle.vote/1"
# Formats that are no longer taken as new messages: stored ones still verify.
RETIRED_VOTE_TYPES = (V1_VOTE_TYPE, LEGACY_VOTE_TYPE)
VOTE_TYPES = (VOTE_TYPE,) + RETIRED_VOTE_TYPES
# What a message means. Also the only value the legacy ``stance`` field may carry.
VALIDATION = "authentic"

ED25519 = "ed25519"
ML_DSA_65 = "ml-dsa-65"
ALGORITHMS = (ED25519, ML_DSA_65)      # the pair format 2 accepts, today exactly this one
ID_DOMAIN = b"tinab.id/2\n"
MLDSA65_PUBLIC_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
# Other signed texts of format 2, each with its own ML-DSA context string.
RECOVER_TYPE_V2 = "tinab.recover/2"
LINK_TYPE_V2 = "tinab.link/2"
REKEY_TYPE = "tinab.rekey/2"

DOCS_URL = "https://tinab.tech/AGENTS.md"
FORMAT_RETIRED = {
    "error": "format_retired",
    "hint": "tinab.vote/1 (and the earlier cercle.vote/1 and cercle.claim/1) were retired in "
    "December 2026, because Ed25519 alone may not stay safe for a public record kept this long; "
    "sign tinab.vote/2 instead, with Ed25519 and ML-DSA-65, as described in " + DOCS_URL
    + " (section \"Format 2\").",
    "format": VOTE_TYPE,
    "docs": DOCS_URL,
}
NEED_KEYS = {
    "error": "need_keys",
    "hint": "Since December 2026 a node holds two public keys, Ed25519 and ML-DSA-65, and its id "
    "is the SHA-256 of both: send them as keys = {\"ed25519\": <64 hex>, \"ml-dsa-65\": "
    "<base64url, no padding>}. An agent registered with an Ed25519 key alone links it to its new "
    "keys with tinab.rekey/2 (POST /api/v1/keys). See " + DOCS_URL + " (section \"Format 2\").",
    "docs": DOCS_URL,
}


def generate_keypair() -> tuple[str, str]:
    """An Ed25519 pair: ``(priv_hex, pub_hex)``, 32 bytes each. One half of a node's keys."""
    sk = Ed25519PrivateKey.generate()
    priv = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub


def is_pubkey(value: str | None) -> bool:
    """The shape of a node id: 64 lowercase hex. A quorum may name any such string."""
    return bool(value and PUB_RE.fullmatch(value))


# --- Ed25519 public keys that no private key stands behind ------------------
#
# edwards25519 has eight points of small order (order 1, 2, 4 or 8). Taken as a public key, such
# a point lets a signature made without any private key verify: always for the identity, for a
# share of the messages for the seven others. OpenSSL, and so pyca/cryptography, accepts them.
# A key made from a private key (RFC 8032) is never one of them. The check below decodes the
# point strictly (RFC 8032, 5.1.3: y < p, no "negative zero") and computes 8·P: a key is refused
# when 8·P is the identity, and any non-canonical encoding is refused outright, which covers the
# other spellings of the same eight points (y + p for y = 0 and y = 1, and x = 0 with the sign
# bit set). Arithmetic on public values only: nothing secret goes through it.

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)


def _decode_point(raw: bytes) -> tuple[int, int] | None:
    """(x, y) of a canonical encoding of a point of edwards25519, None otherwise."""
    if len(raw) != 32:
        return None
    n = int.from_bytes(raw, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= _P:
        return None                                   # non-canonical: y + p
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _SQRT_M1) % _P
    elif vx2 != u:
        return None                                   # not on the curve
    if x == 0 and sign:
        return None                                   # non-canonical: "negative zero"
    if (x & 1) != sign:
        x = _P - x
    return x, y


def _add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    """Affine addition on -x² + y² = 1 + d·x²·y² (complete: d is not a square)."""
    x1, y1 = p1
    x2, y2 = p2
    t = (_D * x1 * x2 * y1 * y2) % _P
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P)) % _P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P)) % _P
    return x3, y3


_ED_KEY_CACHE: dict[str, bool] = {}


def is_ed25519_key(value: str | None) -> bool:
    """True for a 64-hex Ed25519 public key that a signature can stand on: a canonical encoding of
    a point of the curve whose order is not small. False for the eight degenerate keys, for any
    other spelling of them and for anything that is not a point."""
    if not is_pubkey(value):
        return False
    hit = _ED_KEY_CACHE.get(value)          # type: ignore[arg-type]
    if hit is not None:
        return hit
    point = _decode_point(bytes.fromhex(value))  # type: ignore[arg-type]
    ok = False
    if point is not None:
        q = point
        for _ in range(3):
            q = _add(q, q)
        ok = q != _IDENTITY
    if len(_ED_KEY_CACHE) > 50_000:
        _ED_KEY_CACHE.clear()
    _ED_KEY_CACHE[value] = ok                    # type: ignore[index]
    return ok


def is_degenerate_ed25519(value: str | None) -> bool:
    """True for the eight points of small order, in any of their spellings (y taken mod p, the sign
    of x = 0 ignored): the keys that ``is_ed25519_key`` refuses because no private key stands
    behind them. False for anything else, including a string that is not a point at all."""
    if not is_pubkey(value):
        return False
    n = int.from_bytes(bytes.fromhex(value), "little")  # type: ignore[arg-type]
    sign, y = n >> 255, (n & ((1 << 255) - 1)) % _P
    point = _decode_point((y | (sign << 255)).to_bytes(32, "little")) or _decode_point(y.to_bytes(32, "little"))
    if point is None:
        return False
    q = point
    for _ in range(3):
        q = _add(q, q)
    return q == _IDENTITY


DEGENERATE_KEY_ERROR = {
    "error": "degenerate_pubkey",
    "hint": "This public key is one of the eight points of small order of edwards25519, or not a "
    "canonical encoding of a point: a signature made without any private key can verify under it, "
    "so Tinab does not take it. Use the public key of an Ed25519 private key (RFC 8032).",
}


def pubkey_of(priv_hex: str) -> str:
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign(priv_hex: str, message: bytes) -> str:
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    return sk.sign(message).hex()


def verify(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    """Ed25519. Never true under a degenerate key (see ``is_ed25519_key``)."""
    if not is_ed25519_key(pub_hex) or not SIG_RE.fullmatch(sig_hex or ""):
        return False
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pk.verify(bytes.fromhex(sig_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- format 2: ML-DSA-65, the pair of keys, the id ------------------------------------------

_B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def b64u(raw: bytes) -> str:
    """base64url without padding (RFC 4648, section 5): how the ML-DSA-65 key and signature travel."""
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64u(text, length: int) -> bytes | None:
    """The bytes of a base64url text without padding, of exactly ``length`` bytes, written the
    one canonical way; None for anything else (padding, other alphabet, other length)."""
    if not isinstance(text, str) or not _B64U_RE.fullmatch(text):
        return None
    if len(text) != (4 * length + 2) // 3:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        return None
    if len(raw) != length or b64u(raw) != text:
        return None
    return raw


def _need_mldsa() -> None:
    if not MLDSA_AVAILABLE:
        raise RuntimeError("ML-DSA-65 is not available: cryptography >= 48 is needed (bin/vendor-deps)")


def generate_mldsa_seed() -> str:
    """A new ML-DSA-65 private key, as its 32-byte seed (FIPS 204 ξ), in hex."""
    _need_mldsa()
    return _mldsa.MLDSA65PrivateKey.generate().private_bytes_raw().hex()


def mldsa_public(seed_hex: str) -> str:
    """The ML-DSA-65 public key of a seed, base64url (1952 bytes)."""
    _need_mldsa()
    sk = _mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seed_hex))
    return b64u(sk.public_key().public_bytes_raw())


def mldsa_sign(seed_hex: str, message: bytes, context: str) -> str:
    _need_mldsa()
    sk = _mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seed_hex))
    return b64u(sk.sign(message, context.encode()))


def mldsa_verify(pub_b64: str, message: bytes, sig_b64: str, context: str) -> bool:
    if not MLDSA_AVAILABLE:
        return False
    pub = unb64u(pub_b64, MLDSA65_PUBLIC_BYTES)
    sig = unb64u(sig_b64, MLDSA65_SIGNATURE_BYTES)
    if pub is None or sig is None:
        return False
    try:
        _mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, message, context.encode())
        return True
    except (InvalidSignature, ValueError):
        return False


def clean_keys(keys) -> dict | None:
    """``{"ed25519": hex, "ml-dsa-65": base64url}`` in canonical form, or None. A degenerate
    Ed25519 key (see ``is_ed25519_key``) or an ML-DSA key of the wrong size is refused."""
    if not isinstance(keys, dict) or set(keys) != set(ALGORITHMS):
        return None
    ed = keys.get(ED25519)
    ml = keys.get(ML_DSA_65)
    if not isinstance(ed, str) or not is_ed25519_key(ed):
        return None
    if unb64u(ml, MLDSA65_PUBLIC_BYTES) is None:
        return None
    return {ED25519: ed, ML_DSA_65: ml}


def node_id(keys) -> str | None:
    """The id of a pair of public keys: SHA-256 of b"tinab.id/2\\n", the 32 bytes of the Ed25519
    key and the 1952 bytes of the ML-DSA-65 key, in hex. None when the keys are not acceptable."""
    clean = clean_keys(keys)
    if clean is None:
        return None
    raw = ID_DOMAIN + bytes.fromhex(clean[ED25519]) + unb64u(clean[ML_DSA_65], MLDSA65_PUBLIC_BYTES)
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Signer:
    """The private half of a node of format 2: an Ed25519 private key and an ML-DSA-65 seed."""

    ed25519: str        # 32-byte Ed25519 private key, hex
    mldsa_seed: str     # 32-byte ML-DSA-65 seed, hex

    @property
    def keys(self) -> dict:
        return {ED25519: pubkey_of(self.ed25519), ML_DSA_65: mldsa_public(self.mldsa_seed)}

    @property
    def id(self) -> str:
        return node_id(self.keys) or ""

    def sign(self, message: bytes, context: str) -> dict:
        """Both signatures of the same bytes. Ed25519 is pure Ed25519 (no context); ML-DSA-65
        is pure ML-DSA with ``context`` as its context string."""
        return {ED25519: sign(self.ed25519, message), ML_DSA_65: mldsa_sign(self.mldsa_seed, message, context)}


def new_signer(ed25519_priv: str | None = None) -> Signer:
    """A new node of format 2; with ``ed25519_priv``, one that keeps that Ed25519 key."""
    return Signer(ed25519_priv or generate_keypair()[0], generate_mldsa_seed())


def verify_both(keys, message: bytes, sig, context: str) -> bool:
    """True when both signatures of ``sig`` verify ``message`` under ``keys``."""
    clean = clean_keys(keys)
    if clean is None or not isinstance(sig, dict) or set(sig) != set(ALGORITHMS):
        return False
    ed_sig = sig.get(ED25519)
    if not isinstance(ed_sig, str) or not verify(clean[ED25519], message, ed_sig):
        return False
    return mldsa_verify(clean[ML_DSA_65], message, sig.get(ML_DSA_65), context)


def keys_for(node: str, keys) -> dict | None:
    """The keys of ``node`` from ``keys`` (the keys themselves, a dict id -> keys, or a function
    id -> keys), when they hash to it."""
    found = keys(node) if callable(keys) else keys
    if isinstance(found, dict) and node in found:
        found = found[node]
    if found is None:
        return None
    clean = clean_keys(found)
    return clean if clean is not None and node_id(clean) == node else None


# --- the message ----------------------------------------------------------------------------

def vote_type(body: dict) -> str:
    """The type a message declares. One with no type is format 1: with a stance, the earlier
    ``cercle.vote/1``, otherwise ``tinab.vote/1``."""
    declared = str(body.get("type") or "")
    if declared:
        return declared
    return LEGACY_VOTE_TYPE if body.get("stance") else V1_VOTE_TYPE


def vote_stance(body: dict) -> str:
    """What a message says: ``authentic`` for ``tinab.vote/2`` and ``/1``, the signed stance for
    a ``cercle.vote/1``."""
    if vote_type(body) in (VOTE_TYPE, V1_VOTE_TYPE):
        return VALIDATION
    return str(body.get("stance") or "")


def is_validation(body: dict | None) -> bool:
    """True for ``tinab.vote/2`` and ``/1``, and for a ``cercle.vote/1`` whose stance is
    ``authentic``. Says nothing about whether it is still taken: see ``is_retired``."""
    if not isinstance(body, dict) or not (body.get("type") or body.get("stance")):
        return False
    return vote_type(body) in VOTE_TYPES and vote_stance(body) == VALIDATION


def is_retired(body) -> bool:
    """A message of format 1 (``tinab.vote/1``, ``cercle.vote/1``): no longer taken as new."""
    if not isinstance(body, dict) or not (body.get("type") or body.get("stance") or body.get("sig")):
        return False
    return vote_type(body) in RETIRED_VOTE_TYPES


def vote_format(body) -> int:
    """2 for ``tinab.vote/2``, 1 for a message signed with Ed25519 alone, 0 otherwise."""
    if not isinstance(body, dict):
        return 0
    kind = vote_type(body)
    return 2 if kind == VOTE_TYPE else 1 if kind in RETIRED_VOTE_TYPES else 0


def _protocol_fields(body: dict) -> dict:
    q = body.get("q") or {}
    kind = vote_type(body)
    fields = {
        "type": kind,
        "node": str(body["node"]),
        "object": str(body["object"]),
        "q": {
            "threshold": int(q["threshold"]),
            "validators": sorted(str(v) for v in (q.get("validators") or [])),
        },
        "ts": str(body["ts"]),
    }
    if kind == LEGACY_VOTE_TYPE:
        fields["stance"] = str(body["stance"])
    return fields


def canonical_vote(body: dict) -> bytes:
    """Deterministic JSON of the signed fields, key-sorted, no hint, no sig, no keys."""
    return json.dumps(
        _protocol_fields(body), ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode()


def _sig_of(body: dict, kind: str):
    raw = body["sig"]
    if kind == VOTE_TYPE:
        if not isinstance(raw, dict):
            raise ValueError("sig")
        return {ED25519: str(raw.get(ED25519) or ""), ML_DSA_65: str(raw.get(ML_DSA_65) or "")}
    if isinstance(raw, (dict, list)):
        raise ValueError("sig")
    return str(raw)


def signed_fields(body: dict) -> dict:
    """The signed fields and the signature(s): what a relay stores and serves. No hint, no keys."""
    fields = _protocol_fields(body)
    fields["sig"] = _sig_of(body, fields["type"])
    return fields


def build_vote(signer: Signer, digest: str, q: dict, ts: str, *, attach_keys: bool = False) -> dict:
    """A signed ``tinab.vote/2``: the node of ``signer`` validates ``digest``, counting the quorum ``q``."""
    body = {
        "type": VOTE_TYPE,
        "node": signer.id,
        "object": digest,
        "q": {
            "threshold": int(q["threshold"]),
            "validators": sorted(str(v) for v in (q.get("validators") or [])),
        },
        "ts": ts,
    }
    body["sig"] = signer.sign(canonical_vote(body), VOTE_TYPE)
    if attach_keys:
        body["keys"] = signer.keys
    return body


def build_vote_v1(priv_hex: str, pub_hex: str, digest: str, q: dict, ts: str) -> dict:
    """A signed ``tinab.vote/1`` as nodes sent it until 2026-12 (Ed25519 alone). For tests of
    stored history and for old clients: no relay takes it as a new message."""
    body = {
        "type": V1_VOTE_TYPE,
        "node": pub_hex,
        "object": digest,
        "q": {
            "threshold": int(q["threshold"]),
            "validators": sorted(str(v) for v in (q.get("validators") or [])),
        },
        "ts": ts,
    }
    body["sig"] = sign(priv_hex, canonical_vote(body))
    return body


def build_legacy_vote(
    priv_hex: str,
    pub_hex: str,
    digest: str,
    stance: str,
    q: dict,
    ts: str,
) -> dict:
    """A signed ``cercle.vote/1``, as nodes sent it before 2026-12-08. For tests and old clients."""
    body = {
        "type": LEGACY_VOTE_TYPE,
        "node": pub_hex,
        "object": digest,
        "stance": stance,
        "q": {
            "threshold": int(q["threshold"]),
            "validators": sorted(str(v) for v in (q.get("validators") or [])),
        },
        "ts": ts,
    }
    body["sig"] = sign(priv_hex, canonical_vote(body))
    return body


_GOOD: dict[bytes, bool] = {}


def verify_vote(
    body: dict,
    *,
    pub: str | None = None,
    digest: str | None = None,
    stance: str | None = None,
    keys=None,
) -> bool:
    """True when the signature(s) hold. ``pub`` and ``digest``, when given, must be the node and
    the object; ``stance``, when given, what the message says.

    ``tinab.vote/2``: the keys (``keys``: a dict, or a function id -> dict; else the message's own
    ``keys`` attachment) must hash to ``node``, and both signatures must verify. Format 1: the
    Ed25519 signature of ``node``. This checks signatures only: whether a format-1 message is still
    taken as a new one is ``is_retired``.
    """
    try:
        fields = signed_fields(body)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    kind = fields["type"]
    if kind not in VOTE_TYPES:
        return False
    if pub and fields["node"] != pub:
        return False
    if digest and fields["object"] != digest:
        return False
    if stance and vote_stance(fields) != stance:
        return False
    raw = canonical_vote(fields)
    if kind != VOTE_TYPE:
        return verify(fields["node"], raw, fields["sig"])
    if not is_pubkey(fields["node"]):
        return False
    # A positive result is kept: the id commits to its keys, so the same node, bytes and
    # signatures verify the same way whichever copy of the keys is given.
    memo = hashlib.sha256(
        raw + b"\x00" + fields["node"].encode() + b"\x00" + json.dumps(fields["sig"], sort_keys=True).encode()
    ).digest()
    if memo in _GOOD:
        return True
    found = keys_for(fields["node"], keys if keys is not None else body.get("keys"))
    if found is None and keys is not None and isinstance(body.get("keys"), dict):
        found = keys_for(fields["node"], body.get("keys"))
    if found is None or not verify_both(found, raw, fields["sig"], VOTE_TYPE):
        return False
    if len(_GOOD) > 100_000:
        _GOOD.clear()
    _GOOD[memo] = True
    return True


# --- the link from an id of format 1 to its id of format 2 -----------------------------------

def rekey_fields(record: dict) -> dict:
    return {"type": REKEY_TYPE, "old": str(record["old"]), "new": str(record["new"]), "ts": str(record["ts"])}


def canonical_rekey(record: dict) -> bytes:
    return json.dumps(rekey_fields(record), ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def build_rekey(old_ed25519_priv: str, signer: Signer, ts: str) -> dict:
    """``tinab.rekey/2``: "the node whose id was the Ed25519 key ``old`` is now ``new``", signed
    by the old key and by both new keys. Display only: it never makes a signature count for
    another id."""
    record = {"type": REKEY_TYPE, "old": pubkey_of(old_ed25519_priv), "new": signer.id, "ts": ts}
    raw = canonical_rekey(record)
    sig = signer.sign(raw, REKEY_TYPE)
    sig["old-ed25519"] = sign(old_ed25519_priv, raw)
    record["sig"] = sig
    return record


def verify_rekey(record, keys) -> bool:
    """The link holds: ``old`` is an Ed25519 key that signed it, and ``keys`` (of ``new``) hash
    to ``new`` and signed it with both algorithms."""
    try:
        fields = rekey_fields(record)
        sig = record["sig"]
    except (KeyError, TypeError, AttributeError):
        return False
    if record.get("type") != REKEY_TYPE or not isinstance(sig, dict):
        return False
    if set(sig) != {"old-ed25519", ED25519, ML_DSA_65} or fields["old"] == fields["new"]:
        return False
    found = keys_for(fields["new"], keys)
    raw = canonical_rekey(fields)
    if found is None or not verify(fields["old"], raw, str(sig.get("old-ed25519") or "")):
        return False
    return verify_both(found, raw, {ED25519: sig.get(ED25519), ML_DSA_65: sig.get(ML_DSA_65)}, REKEY_TYPE)
