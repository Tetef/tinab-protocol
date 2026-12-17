"""BIP39 24-word encoding of a 32-byte Ed25519 seed.

The ASCII form and the 24 words are the same 32 bytes: entropy in, entropy out.
Checksum is the first 8 bits of SHA-256(entropy), as in BIP-0039.
"""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import Path

WORDLIST_PATH = Path(__file__).resolve().parent / "data" / "bip39_english.txt"
HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    words = tuple(
        line.strip()
        for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )
    if len(words) != 2048:
        raise RuntimeError("bip39 wordlist must have 2048 words")
    return words


def _index(words: tuple[str, ...]) -> dict[str, int]:
    return {w: i for i, w in enumerate(words)}


def entropy_to_mnemonic(entropy: bytes) -> str:
    if len(entropy) != 32:
        raise ValueError("entropy")
    words = wordlist()
    digest = hashlib.sha256(entropy).digest()
    bits = (int.from_bytes(entropy, "big") << 8) | digest[0]
    out: list[str] = []
    for i in range(24):
        idx = (bits >> (11 * (23 - i))) & 2047
        out.append(words[idx])
    return " ".join(out)


def mnemonic_to_entropy(phrase: str) -> bytes:
    words = wordlist()
    lookup = _index(words)
    parts = [p for p in re.split(r"\s+", (phrase or "").strip().lower()) if p]
    if len(parts) != 24:
        raise ValueError("words")
    bits = 0
    for part in parts:
        if part not in lookup:
            raise ValueError("word")
        bits = (bits << 11) | lookup[part]
    entropy = (bits >> 8).to_bytes(32, "big")
    checksum = bits & 0xFF
    if hashlib.sha256(entropy).digest()[0] != checksum:
        raise ValueError("checksum")
    return entropy


def parse_secret(text: str) -> str:
    """Accept 64-hex ASCII or 24 BIP39 words. Return lowercase 64-hex seed."""
    raw = (text or "").strip()
    compact = re.sub(r"\s+", "", raw).lower()
    if HEX_RE.fullmatch(compact):
        return compact
    return mnemonic_to_entropy(raw).hex()
