"""Keys of format 2 for the tests, in the shape the tests used with format 1: ``priv, pub``.

``priv`` is a :class:`cercle.crypto.Signer` (Ed25519 and ML-DSA-65), ``pub`` its id, the SHA-256
of its two public keys. ``build_vote(priv, pub, ...)`` signs ``tinab.vote/2``. Not a test module.
"""

from __future__ import annotations

from cercle import crypto
from cercle.crypto import Signer, new_signer


def keypair() -> tuple[Signer, str]:
    s = new_signer()
    return s, s.id


def build_vote(priv: Signer, pub: str, digest: str, q: dict, ts: str, *, attach_keys: bool = False) -> dict:
    assert isinstance(priv, Signer) and priv.id == pub, "a format-2 signer and its id"
    return crypto.build_vote(priv, digest, q, ts, attach_keys=attach_keys)


def register(name: str, priv: Signer):
    """``Store.register_bot`` for a key of format 2: (user, token)."""
    from cercle import app as appmod

    return appmod.store().register_bot(name, priv.id, keys=priv.keys)
