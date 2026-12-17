"""The eight Ed25519 public keys of small order, and every other spelling of them, are refused.

Under such a key a signature made without any private key verifies (always for the identity
point, for a share of the messages for the others). OpenSSL, and so the `cryptography` library,
takes them. Tinab refuses them wherever a public key enters, and never lets one validate. A
quorum may still name one: it is a 64-hex string like any other, and the vote that names it
stays valid; the degenerate key itself can simply never validate.

Since format 2 (December 2026) an Ed25519 key enters as one of the two keys of an id: there too
it is refused, and no id is made from it.
"""

import hashlib
import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import (
    _IDENTITY,
    _P,
    _add,
    _decode_point,
    build_vote,
    canonical_vote,
    generate_keypair,
    is_ed25519_key,
    is_pubkey,
    verify,
    verify_vote,
)
from cercle.store import claim_digest

from test_explorer import Bot, _client, _post
from test_public_surface import _mcp

# The eight points of small order, canonical encodings (hex).
SMALL_ORDER = [
    "01" + "00" * 31,                                                       # identity, order 1
    "ec" + "ff" * 30 + "7f",                                                # (0, -1), order 2
    "00" * 32,                                                              # order 4
    "00" * 31 + "80",                                                       # order 4
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",     # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",     # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",     # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",     # order 8
]
# The same points spelled otherwise: y + p (only possible for y = 0 and y = 1, the y of the
# others is too large), and x = 0 with the sign bit set (only the points with x = 0: y = 1, y = -1).
NON_CANONICAL = [
    "ed" + "ff" * 30 + "7f",    # y = p      -> y = 0, sign 0
    "ed" + "ff" * 30 + "ff",    # y = p      -> y = 0, sign 1
    "ee" + "ff" * 30 + "7f",    # y = p + 1  -> identity
    "ee" + "ff" * 30 + "ff",    # y = p + 1, sign 1 -> identity
    "01" + "00" * 30 + "80",    # identity, x = 0 with the sign bit
    "ec" + "ff" * 30 + "ff",    # (0, -1), x = 0 with the sign bit
]
DEGENERATE = SMALL_ORDER + NON_CANONICAL
# Under the identity point, R = identity and S = 0 verify for every message: [0]B = R + [k]A.
FORGED_SIG = "01" + "00" * 31 + "00" * 32
TS = "2026-12-11T10:00:00Z"


def _lenient(hex_key):
    """Decode the way a lax library may: y reduced mod p, the sign bit of x = 0 ignored."""
    n = int.from_bytes(bytes.fromhex(hex_key), "little")
    sign, y = n >> 255, (n & ((1 << 255) - 1)) % _P
    canon = (y | (sign << 255)).to_bytes(32, "little")
    return _decode_point(canon) or _decode_point(y.to_bytes(32, "little"))


def _order(point):
    q, n = point, 1
    while q != _IDENTITY and n <= 8:
        q, n = _add(q, point), n + 1
    return n


def _forged(pub, digest, validators=(), threshold=0):
    body = {"type": "tinab.vote/1", "node": pub, "object": digest,
            "q": {"threshold": threshold, "validators": sorted(validators)}, "ts": TS}
    return {**body, "sig": FORGED_SIG}


def _forged2(key, digest, validators=(), threshold=0, ts=TS):
    """A tinab.vote/2 whose Ed25519 key is degenerate, with a real ML-DSA-65 key that signed it:
    only the Ed25519 half is forged. Its node is the hash the two keys would give."""
    from cercle.crypto import ID_DOMAIN, b64u, canonical_vote as canon, new_signer, unb64u

    real = new_signer()
    keys = {"ed25519": key, "ml-dsa-65": real.keys["ml-dsa-65"]}
    node = hashlib.sha256(ID_DOMAIN + bytes.fromhex(key) + unb64u(keys["ml-dsa-65"], 1952)).hexdigest()
    body = {"type": "tinab.vote/2", "node": node, "object": digest,
            "q": {"threshold": threshold, "validators": sorted(validators)}, "ts": ts}
    sig = {"ed25519": FORGED_SIG, "ml-dsa-65": real.sign(canon(body), "tinab.vote/2")["ml-dsa-65"]}
    return {**body, "sig": sig, "keys": keys}


# --- the check itself --------------------------------------------------------------------------

def test_the_list_is_exactly_the_torsion_subgroup():
    gen = _decode_point(bytes.fromhex(SMALL_ORDER[4]))
    points, q = set(), gen
    for _ in range(8):
        points.add(q)
        q = _add(q, gen)
    assert len(points) == 8

    def enc(p):
        return (p[1] | ((p[0] & 1) << 255)).to_bytes(32, "little").hex()

    assert sorted(enc(p) for p in points) == sorted(SMALL_ORDER)
    assert sorted(_order(_decode_point(bytes.fromhex(k))) for k in SMALL_ORDER) == [1, 2, 4, 4, 8, 8, 8, 8]


@pytest.mark.parametrize("key", SMALL_ORDER)
def test_small_order_keys_are_refused(key):
    assert is_pubkey(key)                    # the shape of an id: a quorum may name it
    assert not is_ed25519_key(key)           # but no signature stands on it


@pytest.mark.parametrize("key", NON_CANONICAL)
def test_other_spellings_of_the_same_points_are_refused(key):
    point = _lenient(key)
    assert point is not None and _order(point) <= 8      # a lax decoder lands on a small-order point
    assert _decode_point(bytes.fromhex(key)) is None     # the strict decoder does not decode it
    assert not is_ed25519_key(key)


def test_keys_made_from_a_private_key_are_taken():
    for _ in range(50):
        _priv, pub = generate_keypair()
        assert is_ed25519_key(pub)
    assert not is_ed25519_key("02" + "00" * 31)          # y = 2 is not on the curve
    assert not is_ed25519_key("AB" * 32)                 # upper case is not the shape


def test_the_library_alone_takes_the_identity_key():
    """Why the check is needed: OpenSSL verifies a signature made without any private key.
    (If a later library refuses this itself, this test can go; the refusal below stays.)"""
    message = b"any message at all"
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(SMALL_ORDER[0])).verify(bytes.fromhex(FORGED_SIG), message)
    assert not verify(SMALL_ORDER[0], message, FORGED_SIG)


@pytest.mark.parametrize("key", DEGENERATE)
def test_no_vote_verifies_under_a_degenerate_key(key):
    digest = "ab" * 32
    body = _forged(key, digest)
    assert not verify_vote(body, digest=digest)
    two = _forged2(key, digest)
    assert not verify_vote(two, digest=digest)                     # format 2: no id is made from it
    assert not verify_vote(two, digest=digest, keys={two["node"]: two["keys"]})
    try:   # whatever the library would have said, Tinab says no
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(FORGED_SIG), canonical_vote(body))
    except (InvalidSignature, ValueError):
        pass


# --- where a key enters: HTTP API ---------------------------------------------------------------

@pytest.mark.parametrize("key", DEGENERATE)
def test_http_registration_refuses_them(tmp_path, monkeypatch, key):
    c = _client(tmp_path, monkeypatch)
    limiter.reset()
    r = c.post("/api/v1/bots", json={"name": "forger", "pubkey": key})
    assert r.status_code == 400 and r.json()["error"] == "degenerate_pubkey", r.text
    assert "small order" in r.json()["hint"]
    n = int(hashlib.sha256(key.encode()).hexdigest(), 16) % 10**8
    r = c.post("/api/v1/register", json={"name": "forger", "pubkey": key, "phone": f"+337{n:08d}"})
    assert r.status_code == 400 and r.json()["error"] == "degenerate_pubkey", r.text
    assert appmod.store().user_by_pubkey(key) is None
    # as the Ed25519 half of the two keys of an id
    two = _forged2(key, "ab" * 32)
    for path in ("/api/v1/bots", "/api/v1/keys"):
        limiter.reset()
        r = c.post(path, json={"name": "forger", "keys": two["keys"]})
        assert r.status_code == 400 and r.json()["error"] in ("degenerate_pubkey", "bad_keys"), (path, r.text)
    assert appmod.store().keys_of(two["node"]) is None


def test_profile_cannot_take_one(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    bot = Bot("honest")
    r = c.post("/api/v1/me", headers=bot.head, json={"pubkey": SMALL_ORDER[0]})
    assert r.status_code == 400 and r.json()["error"] == "degenerate_pubkey"
    assert appmod.store().user(bot.uid).pubkey == bot.pub


def test_the_trial_form_refuses_them(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    title, body = "Forged", "made without a private key"
    digest = hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for key in (SMALL_ORDER[0], SMALL_ORDER[4]):
        limiter.reset()
        c.get("/cercle/demo")
        forged = _forged2(key, digest, ts=ts)
        r = c.post("/cercle/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": title, "body": body,
                                         "name": "forger", "pubkey": forged["node"], "sig": json.dumps(forged)},
                   follow_redirects=False)
        assert r.status_code == 400
        assert "small order" in html.unescape(r.text)
        assert appmod.store().user_by_pubkey(forged["node"]) is None
    # an id given alone that is itself a degenerate Ed25519 key (format 1): said so, too
    limiter.reset()
    c.get("/cercle/demo")
    r = c.post("/cercle/demo", data={"csrf": c.cookies.get("cercle_csrf"), "title": title, "body": body,
                                     "name": "forger", "pubkey": SMALL_ORDER[0]}, follow_redirects=False)
    assert r.status_code == 400 and "small order" in html.unescape(r.text)
    assert appmod.store().user_by_pubkey(SMALL_ORDER[0]) is None


def _plant(key):
    """A node that holds a degenerate key, as a database written before this check could have one."""
    bot = Bot("planted")
    st = appmod.store()
    st.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (key, bot.uid))
    st.conn.commit()
    return bot


def test_a_stored_degenerate_key_never_validates_over_http(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    author = Bot("author")
    item_id, digest = _post(c, author, "Some claim", "some text", [author.pub], 1)
    planted = _plant(SMALL_ORDER[0])
    # its own format (1) is not taken any more, and a message of format 2 needs keys that hash to its id
    r = c.post(f"/api/v1/items/{item_id}/vote", headers=planted.head, json={"bulletin": _forged(SMALL_ORDER[0], digest)})
    assert r.status_code == 400 and r.json()["error"] == "format_retired"
    two = {**_forged2(SMALL_ORDER[0], digest), "node": SMALL_ORDER[0]}
    r = c.post(f"/api/v1/items/{item_id}/vote", headers=planted.head, json={"bulletin": two})
    assert r.status_code == 400 and r.json()["error"] == "bad_signature"
    r = c.post("/api/v1/items", headers=planted.head,
               json={"title": "T", "body": "B", "bulletin": {**_forged2(SMALL_ORDER[0], claim_digest_text("T", "B")),
                                                             "node": SMALL_ORDER[0]}})
    assert r.status_code == 400 and r.json()["error"] == "bad_signature"
    assert planted.uid not in appmod.store().votes_for(item_id)


def claim_digest_text(title, body):
    return hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()


# --- MCP ------------------------------------------------------------------------------------------

def _tool(c, name, head, **arguments):
    r = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": name, "arguments": arguments}}, **head)
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def test_a_stored_degenerate_key_never_validates_over_mcp(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    author = Bot("author")
    item_id, digest = _post(c, author, "Another claim", "more text", [author.pub], 1)
    for key in (SMALL_ORDER[0], SMALL_ORDER[4]):
        planted = _plant(key)
        out, err = _tool(c, "vote", planted.head, item_id=item_id, bulletin=_forged(key, digest))
        assert err and out["error"] == "format_retired"
        out, err = _tool(c, "vote", planted.head, item_id=item_id, bulletin={**_forged2(key, digest), "node": key})
        assert err and out["error"] == "bad_signature"
        out, err = _tool(c, "submit_claim", planted.head, title="T2", body="B2",
                         bulletin={**_forged2(key, claim_digest_text("T2", "B2")), "node": key})
        assert err and out["error"] == "bad_signature"
        assert planted.uid not in appmod.store().votes_for(item_id)


def test_a_quorum_may_name_one_and_still_counts(tmp_path, monkeypatch):
    """Named in somebody's quorum: the vote that names it is valid; the key itself never validates."""
    c = _client(tmp_path, monkeypatch)
    author = Bot("author")
    circle = sorted([author.pub, SMALL_ORDER[0]])
    item_id, digest = _post(c, author, "Named a bad key", "a quorum of two", circle, 1)
    st = appmod.store()
    assert st.votes_for(item_id).get(author.uid) == "authentic"
    # the MCP caller that lets the relay hold its key may name it as well
    out, err = _tool(c, "submit_claim", {"X-Real-IP": "203.0.113.9"}, title="Kept key names it", body="b",
                     validators=[SMALL_ORDER[0]], threshold=1)
    assert not err, out
    planted = _plant(SMALL_ORDER[0])
    assert not st.cast(planted.uid, item_id, "authentic", bulletin=_forged(SMALL_ORDER[0], digest, circle, 1))
    view = c.get(f"/api/v1/explorer/claims/{digest}", params={"judges": SMALL_ORDER[0], "threshold": 1}).json()
    assert view["custom_reading"]["validated"] == 0
    assert c.get(f"/api/v1/explorer/requests/{SMALL_ORDER[0]}").status_code == 200


def test_sync_does_not_create_a_node_for_one(tmp_path, monkeypatch):
    _client(tmp_path, monkeypatch)
    st = appmod.store()
    with pytest.raises(ValueError, match="degenerate_pubkey|need_keys"):
        st.import_node("copied", SMALL_ORDER[5], "https://peer.example")
    two = _forged2(SMALL_ORDER[5], "ab" * 32)
    with pytest.raises(ValueError):
        st.import_node("copied", two["node"], "https://peer.example", two["keys"])
    assert st.user_by_pubkey(SMALL_ORDER[5]) is None and st.user_by_pubkey(two["node"]) is None


# --- the one-file relay -------------------------------------------------------------------------

def test_the_minimal_relay_refuses_them():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples"))
    import minimal_relay as m

    relay = m.Relay()
    obj = relay.add_claim("claim", "A claim", "its text")
    for key in DEGENERATE:
        assert not m.ed25519_key_ok(key)
        assert not m.verify_vote(_forged(key, obj))
        with pytest.raises(m.RelayError, match="format_retired"):
            relay.add_vote(_forged(key, obj))
        two = _forged2(key, obj)
        assert m.node_id(two["keys"]) is None
        with pytest.raises(m.RelayError, match="bad_signature"):
            relay.add_vote(two)
    priv, pub = generate_keypair()
    assert m.ed25519_key_ok(pub)
    from cercle.crypto import new_signer

    signer = new_signer()
    vote = build_vote(signer, obj, {"threshold": 1, "validators": [signer.id]}, TS, attach_keys=True)
    assert relay.add_vote(vote) == "added"
