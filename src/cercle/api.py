"""JSON relay API for Tinab (phone / external apps)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from typing import Any

from fastapi import APIRouter, File, Form, Header, Request, UploadFile
from fastapi.responses import JSONResponse, Response

from cercle import __version__, siteconf
from cercle.engine import AUTHENTIC
from cercle.phone import BadPhone, PhoneTaken, mask_phone
from cercle.crypto import (
    DEGENERATE_KEY_ERROR,
    FORMAT_RETIRED,
    NEED_KEYS,
    VOTE_TYPE,
    Signer,
    is_ed25519_key,
    is_pubkey,
    is_retired,
    is_validation,
    node_id,
    pubkey_of,
    verify_vote,
)

# Sent back to a client that still tries to sign a refusal.
NO_REFUSAL = {
    "error": "bad_stance",
    "hint": "There is one message, " + VOTE_TYPE + ": sending it validates the claim. "
    "To set a claim aside, send nothing.",
}
from cercle.notify import (
    contact_address,
    otp_response,
    otp_status,
    reply_whatsapp_session,
    send_gate_alert,
    telegram_configured,
    telegram_lang,
    telegram_link,
    telegram_reply,
    wa_link,
    whatsapp_reverse_configured,
)
from cercle.nsfw import inspect_bytes, inspect_text, status as nsfw_status
from cercle.qr import svg as qr_svg
from cercle.seeds import public_seeds as seed_list
from cercle.store import MAX_VOTE_BULLETINS, REPORT_REASONS, User, claim_digest, claim_text

_pairs: dict[str, dict] = {}
_pairs_lock = threading.Lock()

URL_RE = re.compile(r"https?://", re.I)
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
CID_RE = re.compile(r"^Qm[1-9A-HJ-NP-Za-km-z]{44,}$|^bafy[a-z0-9]{20,}$")

router = APIRouter(tags=["api"])


class _Window:
    """In-process sliding window. Enough for a single-worker relay."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float = 3600.0) -> bool:
        now = time.time()
        with self._lock:
            xs = [t for t in self._hits.get(key, []) if now - t < window]
            if len(xs) >= limit:
                self._hits[key] = xs
                return False
            xs.append(now)
            self._hits[key] = xs
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = _Window()


def _json(data: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(data, status_code=status)


def _client_ip(request: Request) -> str:
    # nginx sets X-Real-IP itself; the first item of X-Forwarded-For can be typed by the caller.
    real = (request.headers.get("x-real-ip") or "").split(",")[0].strip()
    if real:
        return real
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip() or "unknown"
    return request.client.host if request.client else "unknown"


def _want_lang(request: Request) -> str:
    raw = (request.query_params.get("lang") or "").strip().lower()
    if raw.startswith("fr"):
        return "fr"
    if raw.startswith("en"):
        return "en"
    return ""


def _parse_ids(raw: str | None, limit: int = 500) -> list[int]:
    out: list[int] = []
    seen: set[int] = set()
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            iid = int(part)
        except ValueError:
            continue
        if iid in seen or iid <= 0:
            continue
        seen.add(iid)
        out.append(iid)
        if len(out) >= limit:
            break
    return out


def _item_payload(
    it,
    *,
    views: bool = True,
    prefix: str = "",
    names: dict | None = None,
    viewer_id: str | None = None,
    lang: str = "",
) -> dict:
    st = it.status
    withdrawn = bool(getattr(it, "hidden", False))
    media_url = None
    if it.filename and not withdrawn:
        media_url = f"{prefix}/media/{it.filename}" if prefix else f"/media/{it.filename}"
    payload = {
        "id": it.id,
        "author_id": it.author_id,
        "kind": it.kind,
        "title": "Retiré" if withdrawn else it.title,
        "body": "" if withdrawn else it.body,
        "sha256": it.sha256,
        "filename": None if withdrawn else it.filename,
        "mime": None if withdrawn else it.mime,
        "media_url": media_url,
        "created": it.created,
        "withdrawn": withdrawn,
        "author_name": (names or {}).get(it.author_id, it.author_id),
        "object": claim_digest(it),
        # Exact hashed text: sha256(claim_text) == object. None for a file or a withdrawn item.
        "claim_text": None if withdrawn else claim_text(it),
        "status": None
        if st is None
        else {
            "majority": st.majority_confirmed(),
            "ratified_authentic": st.ratified_authentic,
            "validations": st.voted_authentic,
            # Same number under its earlier name, kept for clients written before 2026-12-08.
            "voted_authentic": st.voted_authentic,
        },
    }
    if views and st is not None:
        payload["status"]["views"] = {
            nid: {"voted": v.voted} for nid, v in st.views.items() if v.voted
        }
        payload["voters"] = [
            {"id": nid, "voted": v.voted}
            for nid, v in st.views.items()
            if v.voted
        ]
    from cercle.public_demo import (
        localize_display,
        note_line,
        seal_view,
        shown_title,
        source_link_label,
        x_context,
    )
    from cercle import app as appmod

    display = seal_view(appmod.store(), it, viewer_id, prefix=prefix)
    code = "fr" if lang == "fr" else "en"
    if lang == "en":
        display = localize_display(display, "en")
    payload["display"] = display
    if not withdrawn and getattr(it, "source_id", None):
        payload["title"] = shown_title(it, code if lang else "en")
        composed = x_context(it, code if lang else "en")
        if composed:
            payload["body"] = composed
        url = getattr(it, "source_url", None) or ""
        if url.startswith("https://x.com/") or url.startswith("https://twitter.com/"):
            payload["source"] = {
                "name": "Post X",
                "url": url,
                "label": source_link_label(code if lang else "en"),
            }
        noted = note_line(it, code if lang else "en")
        payload["note"] = noted or None
        from cercle import xmedia

        payload["images"] = [
            {"src": m["src"], "kind": m["kind"], "w": m["w"], "h": m["h"], "alt": m["alt"]}
            for m in xmedia.media_for(it, code if lang else "en", prefix)
        ]
    if viewer_id:
        stance = appmod.store().votes_for(it.id).get(viewer_id)
        payload["viewer_reply"] = stance if stance == AUTHENTIC else None
    else:
        payload["viewer_reply"] = None
    return payload


def _user_payload(u: User, *, mine: bool = False) -> dict:
    from cercle import app as appmod

    payload = {
        "id": u.id,
        "protocol_id": u.id,
        "name": u.name,
        "bio": u.bio,
        "role": u.role,
        "threshold": u.threshold,
        "trusted": u.trusted,
        "has_pubkey": bool(u.pubkey),
        "pubkey": u.pubkey,
        # 2: the id is the SHA-256 of an Ed25519 and an ML-DSA-65 key (GET /keys/{id});
        # 1: the id is an Ed25519 key alone, which signs nothing new any more.
        "format": 2 if u.pubkey and appmod.store().keys_of(u.pubkey) else 1 if is_pubkey(u.pubkey) else None,
        "blocked": bool(getattr(u, "blocked", False)),
    }
    if mine:
        payload["excluded"] = u.excluded
        payload["extras"] = u.extras
        payload["names"] = appmod.store().names_for(list(u.trusted) + list(u.excluded))
    return payload


def _keys_of(uid: str) -> dict | None:
    from cercle import app as appmod

    return appmod.store().export_keys(uid)


def _priv_proves(privkey: str | None, pubkey: str, mldsa_seed: str | None = None) -> bool:
    """The private key(s) given are those of this id: the Ed25519 key of an id of format 1, or
    the Ed25519 key and the ML-DSA-65 seed of an id of format 2."""
    if not privkey or not is_pubkey(pubkey):
        return False
    try:
        if mldsa_seed:
            return Signer(privkey.strip().lower(), mldsa_seed.strip().lower()).id == pubkey
        return pubkey_of(privkey.strip().lower()) == pubkey
    except (ValueError, TypeError, RuntimeError):
        return False


def _incoming_error(bulletin) -> dict | None:
    """Why a signed message sent as new is not taken, before its signature is checked."""
    if bulletin is None:
        return None
    if not isinstance(bulletin, dict):
        return {"error": "bad_bulletin"}
    if bulletin.get("stance") not in (None, "authentic"):
        return NO_REFUSAL            # a refusal, in any format: there is no such message
    if is_retired(bulletin):
        return FORMAT_RETIRED
    if not is_validation(bulletin):
        return NO_REFUSAL
    return None


def _bad_signature(actor) -> dict:
    """bad_signature, and why when the sender's own id is still of format 1."""
    from cercle import app as appmod

    if actor is not None and is_pubkey(actor.pubkey) and not appmod.store().keys_of(actor.pubkey):
        return {**NEED_KEYS, "error": "bad_signature"}
    return {"error": "bad_signature"}


def _dev_otp() -> bool:
    return os.environ.get("CERCLE_DEV_OTP", "0") not in {"0", "false", "no", ""}


def _bot_raw(authorization: str | None) -> str | None:
    if not authorization:
        return None
    kind, _, rest = authorization.partition(" ")
    if kind.lower() != "bot" or not rest.strip():
        return None
    return rest.strip()


def _bot_actor(request: Request, authorization: str | None):
    raw = _bot_raw(authorization)
    if not raw:
        return None
    from cercle import app as appmod

    pair = appmod.store().bot_by_token(raw)
    if not pair:
        return None
    user, meta = pair
    request.state.bot_token_hash = meta["token_hash"]
    request.state.bot_quota = meta
    request.state.bot_pubkey = user.pubkey
    return user


def _bill_bot(request: Request, authorization: str | None):
    """402 when a bot token is over quota. Votes never call this."""
    if not _bot_raw(authorization):
        return None
    token_hash = getattr(request.state, "bot_token_hash", None)
    if not token_hash:
        return None
    from cercle import app as appmod, explorer

    if getattr(request.state, "bot_pubkey", "") in explorer.swarm_pubkeys():
        # an agent of the team's own swarms (config/swarm-nodes.toml): the relay does not bill
        # itself. The standing discussion files about one proposition every ten minutes.
        return None
    q = appmod.store().consume_bot_quota(token_hash)
    if q is None:
        return None
    if not q["ok"]:
        return _json(
            {
                "error": "quota_exceeded",
                "used": q["used"],
                "quota": q["quota"],
                "period": q["period"],
                "hint": "plafond mensuel du bot — un admin relève le quota après paiement",
            },
            402,
        )
    return None


def _bearer_uid(request: Request, authorization: str | None) -> str | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    if "." not in token:
        return None
    uid, sig = token.split(".", 1)
    expect = hmac.new(request.app.state.secret, uid.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expect):
        return None
    return uid


def _cookie_uid(request: Request) -> str | None:
    from cercle import app as appmod

    uid = request.cookies.get(appmod.COOKIE_USER)
    if uid and appmod.store().user(uid):
        return uid
    return None


def _api_actor(request: Request, authorization: str | None):
    """Never fall back to the first seed user — that is a web-demo convenience."""
    from cercle import app as appmod

    bot = _bot_actor(request, authorization)
    if bot:
        return bot
    uid = _bearer_uid(request, authorization) or _cookie_uid(request)
    if not uid:
        return None
    return appmod.store().user(uid)


def _api_auth_ok(request: Request, csrf: str | None, authorization: str | None) -> bool:
    from cercle import app as appmod

    if _bot_raw(authorization) and _bot_actor(request, authorization):
        return True
    if _bearer_uid(request, authorization):
        return True
    return appmod._csrf_ok(request, csrf)


def mint_token(request: Request, uid: str) -> str:
    sig = hmac.new(request.app.state.secret, uid.encode(), hashlib.sha256).hexdigest()
    return f"{uid}.{sig}"


def _looks_mutable_url(text: str) -> bool:
    return bool(URL_RE.search(text or ""))


def _host_is_public(host: str) -> bool:
    name = (host or "").strip().lower().rstrip(".")
    if not name or name in {"localhost", "localhost.localdomain"} or "/" in name or " " in name:
        return False
    try:
        ip = ipaddress.ip_address(name)
        return bool(ip.is_global)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", name) or ".." in name:
            return False
        try:
            infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        except OSError:
            return False
        for info in infos:
            raw = info[4][0]
            try:
                if not ipaddress.ip_address(raw).is_global:
                    return False
            except ValueError:
                return False
        return bool(infos)


def _probe_peer(host: str, port: int, timeout: float = 1.5) -> bool:
    if not _host_is_public(host):
        return False
    port = int(port or 0)
    if port < 1 or port > 65535:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _strict_json(raw: bytes):
    """JSON as the standard writes it. Python also reads NaN, Infinity and 1e999 (a float it
    holds as infinity): refused here, so that no handler meets a number it cannot turn into
    an integer. Raises ValueError."""

    def number(text: str) -> float:
        value = float(text)
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("number out of range")
        return value

    def constant(name: str):
        raise ValueError("not JSON: " + name)

    return json.loads(raw, parse_float=number, parse_constant=constant)


async def _body(request: Request) -> dict | JSONResponse:
    try:
        data = _strict_json(await request.body())
    except Exception:
        return _json({"error": "bad_json"}, 400)
    if not isinstance(data, dict):
        return _json({"error": "bad_json"}, 400)
    return data


@router.get("/")
def catalog() -> JSONResponse:
    return _json(
        {
            "product": "Tinab",
            "protocol": "tinab-relay",
            "voting": "scp-s5",
            "version": __version__,
            "human": siteconf.canonical() + "/",
            "agents": siteconf.canonical() + "/agents",
            "agents_md": siteconf.canonical() + "/AGENTS.md",
            "llms": siteconf.canonical() + "/llms.txt",
            "install_md": siteconf.canonical() + "/install.md",
            "docs": siteconf.canonical() + "/guide",
            "demo": siteconf.canonical() + "/demo",
            "mcp": siteconf.canonical() + "/mcp",
            "server_json": siteconf.canonical() + "/server.json",
            "contact": contact_address(),
            "auth": {
                "human": "Authorization: Bearer <node_id>.<hmac>",
                "agent": "Authorization: Bot <token>",
            },
            "object": "SHA-256 of file, or SHA-256 of tinab.claim/1\\nkind\\ntitle\\nbody",
            "claim_text": "on an item: the exact hashed text, sha256(claim_text) == object; null for a file",
            "vote": "signed JSON tinab.vote/2: two signatures of the same canonical bytes, Ed25519 and ML-DSA-65 (FIPS 204, context tinab.vote/2), node = SHA-256 of b'tinab.id/2\\n' + both public keys (GET /keys/{id}); it counts only if both verify; sending it validates the object; there is no message for a refusal",
            "earlier": "tinab.vote/1 and cercle.vote/1 (Ed25519 alone) and claims hashed with cercle.claim/1 are retired as new messages since 2026-12; those stored still verify and keep counting",
            "limits": {
                "title": 200,
                "body": 32000,
                "file": 16 * 1024 * 1024,
            },
            "endpoints": [
                "GET /health",
                "GET /nodes",
                "GET /me",
                "POST /me",
                "GET /me/export",
                "GET /examples",
                "GET /seeds",
                "GET /events?since=&authors=",
                "GET /search?q=",
                "POST /recover/start",
                "GET /keys/{id}",
                "POST /keys",
                "GET /nodes/{id}",
                "GET /items/{id}/bulletin/{node}",
                "GET /relays",
                "POST /bots",
                "POST /guests",
                "POST /guest/open",
                "POST /guest/validate",
                "POST /guest/key",
                "POST /guest/follow",
                "GET /bots/me",
                "GET /openapi.json",
                "POST /items/{id}/report",
                "GET /items",
                "GET /items/{id}",
                "POST /items",
                "POST /items/{id}/vote",
                "GET /report",
                "GET /explorer/stats",
                "GET /explorer/claims?state=&node=&validator=&q=&limit=&offset=&order=asc",
                "GET /explorer/claims/{object-or-id}?judges=&threshold=",
                "GET /explorer/nodes?limit=&offset=",
                "GET /explorer/nodes/{pubkey}",
                "GET /explorer/requests/{pubkey}",
                "GET /explorer/trust",
                "GET /sync/status",
            ],
        }
    )


@router.api_route("/health", methods=["GET", "HEAD"])
def health() -> JSONResponse:
    from cercle import app as appmod

    from cercle.crypto import MLDSA_AVAILABLE, VOTE_TYPE

    st = appmod.store()
    nodes, items = st.counts()
    return _json(
        {
            "ok": True,
            "signing": {"vote": VOTE_TYPE, "ml_dsa_65": MLDSA_AVAILABLE, **st.format_counts()},
            "protocol": "tinab-relay",
            "voting": "scp-s5",
            "version": __version__,
            "nodes": nodes,
            "items": items,
            "nsfw": nsfw_status(),
            "pipe": "relay",
            "relays": [s["api"] for s in seed_list()],
        }
    )


@router.get("/examples")
def examples() -> JSONResponse:
    """Claims agents really filed on this relay, newest first (the made-up examples are gone).

    Same rows as ``GET /explorer/claims``: who filed, how many validated, the quorum the
    author signed.
    """
    from cercle import app as appmod, explorer

    return _json({"examples": explorer.claims(appmod.store(), limit=20)["claims"]})


@router.get("/seeds")
def seeds_json() -> JSONResponse:
    return _json({"seeds": seed_list()})


@router.get("/events")
def events(
    request: Request,
    since: int = 0,
    authors: str = "",
    limit: int = 200,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    if _api_actor(request, authorization):
        billed = _bill_bot(request, authorization)
        if billed:
            return billed
    appmod.store().backfill_events()
    ids = [a for a in authors.split(",") if a] or None
    return _json({"events": appmod.store().events_since(since, ids, limit)})


@router.post("/directory")
async def directory(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    if not _api_actor(request, authorization):
        return _json({"error": "unauthorized"}, 401)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    phones = body.get("phones") or []
    if not isinstance(phones, list):
        return _json({"error": "bad_phones"}, 400)
    actor = _api_actor(request, authorization)
    found = appmod.store().directory_by_phones([str(p) for p in phones])
    me = appmod.store().sync_book(actor.id, [u.id for u in found])
    return _json(
        {
            "nodes": [_user_payload(u) for u in found],
            "me": _user_payload(me, mine=True),
        }
    )


@router.get("/search")
def search_nodes(
    request: Request,
    q: str = "",
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    hits = appmod.store().search_users(q)
    found = appmod.store().search_items(q, viewer_id=actor.id)
    names = {u.id: u.name for u in appmod.store().users()}
    prefix = appmod.PREFIX
    return _json(
        {
            "nodes": [_user_payload(u) for u in hits],
            "items": [
                _item_payload(
                    it,
                    views=False,
                    prefix=prefix,
                    names=names,
                    viewer_id=actor.id,
                )
                for it in found
            ],
        }
    )


@router.get("/network")
def network(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    net = appmod.store().network_for(actor.id)
    me = appmod.store().user(actor.id)
    return _json(
        {
            "me": _user_payload(me, mine=True) if me else None,
            "slice": [_user_payload(u) for u in net["slice"]],
            "potentials": [_user_payload(u) for u in net["potentials"]],
        }
    )


@router.get("/nodes/{node_id}")
def node_get(
    request: Request,
    node_id: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    u = appmod.store().user(node_id)
    if not u:
        return _json({"error": "unknown_node"}, 404)
    following = node_id in actor.trusted
    return _json(
        {
            "node": _user_payload(u),
            "following": following,
            "votes": appmod.store().votes_of(node_id),
        }
    )


@router.get("/items/{item_id}/bulletin/{node_id}")
def vote_bulletin(
    request: Request,
    item_id: int,
    node_id: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    if not _api_actor(request, authorization):
        return _json({"error": "unauthorized"}, 401)
    bull = appmod.store().bulletin(node_id, item_id)
    if not bull:
        return _json({"error": "missing"}, 404)
    return _json({"bulletin": bull})


@router.post("/pair/start")
async def pair_start() -> JSONResponse:
    token = secrets.token_urlsafe(18)
    payload = f"tinab://pair/{token}"
    with _pairs_lock:
        _pairs[token] = {"status": "pending", "uid": None, "exp": time.time() + 600}
    return _json(
        {
            "token": token,
            "expires_in": 600,
            "payload": payload,
            "qr_svg": qr_svg(payload),
        }
    )


@router.get("/pair/{token}/qr")
def pair_qr(token: str) -> Response:
    with _pairs_lock:
        slot = _pairs.get(token)
        if not slot or slot["exp"] < time.time():
            return Response("unknown", status_code=404, media_type="text/plain")
    payload = f"tinab://pair/{token}"
    return Response(qr_svg(payload), media_type="image/svg+xml")


@router.post("/pair/confirm")
async def pair_confirm(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    token = str(body.get("token") or "")
    with _pairs_lock:
        slot = _pairs.get(token)
        if not slot or slot["exp"] < time.time():
            return _json({"error": "pair_unknown"}, 404)
        slot["status"] = "ready"
        slot["uid"] = actor.id
    return _json({"ok": True})


@router.get("/pair/{token}")
def pair_status(request: Request, token: str) -> JSONResponse:
    with _pairs_lock:
        slot = _pairs.get(token)
        if not slot or slot["exp"] < time.time():
            return _json({"error": "pair_unknown"}, 404)
        if slot["status"] != "ready":
            return _json({"status": "pending"})
        uid = slot["uid"]
    return _json({"status": "ready", "token": mint_token(request, uid), "node_id": uid})


@router.get("/relays")
def relays() -> JSONResponse:
    return _json(
        {
            "pipe": "relay",
            "hint": "the relay is the only pipe; these are the relays that hold the full directory",
            "relays": seed_list(),
        }
    )


@router.post("/reach")
async def reach_announce(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    host = str(body.get("host") or "").strip() or _client_ip(request)
    try:
        port = int(body.get("port") or 0)
    except (TypeError, ValueError):
        return _json({"error": "bad_port"}, 400)
    if port < 0 or port > 65535:
        return _json({"error": "bad_port"}, 400)
    try:
        row = appmod.store().announce_reach(actor, host, port)
    except ValueError:
        return _json({"error": "need_pubkey"}, 400)
    return _json({"ok": True, "pipe": "relay", "reach": row})


@router.get("/reach")
def reach_list(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    if not _api_actor(request, authorization):
        return _json({"error": "unauthorized"}, 401)
    return _json({"pipe": "relay", "peers": appmod.store().list_reach()})


@router.get("/reach/{pubkey}")
def reach_one(
    request: Request,
    pubkey: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    if not _api_actor(request, authorization):
        return _json({"error": "unauthorized"}, 401)
    row = appmod.store().reach_of(pubkey)
    if not row:
        return _json({"error": "missing"}, 404)
    return _json({"pipe": "relay", "reach": row})


@router.post("/reach/probe")
async def reach_probe(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    pub = str(body.get("pubkey") or actor.pubkey or "")
    row = appmod.store().reach_of(pub)
    if not row:
        return _json({"error": "missing"}, 404)
    ok = _probe_peer(row["host"], row["port"])
    stored = appmod.store().record_probe(pub, ok)
    return _json(
        {
            "ok": ok,
            "pipe": "relay",
            "hint": "essai TCP seulement — les messages passent toujours par le relais",
            "reach": stored,
        }
    )


# Per network address. The two-minute recipe of AGENTS.md registers three keys a run: five runs an hour.
BOT_REGISTRATIONS_PER_HOUR = 15


def _keys_answer(st, node: str) -> dict | None:
    """What anyone needs to check a signature of this id offline, or None for an unknown id."""
    keys = st.keys_of(node)
    if keys:
        return {
            "id": node,
            "format": 2,
            "keys": keys,
            "id_rule": "sha256(b'tinab.id/2\\n' + ed25519 public key (32 bytes) + ml-dsa-65 public key (1952 bytes))",
            "signatures": "ed25519: hex; ml-dsa-65: base64url without padding, pure ML-DSA (FIPS 204), "
            "context string = the type of the message (tinab.vote/2)",
            "earlier": st.earlier_ids(node),
        }
    link = st.link_of(node)
    if link:
        return {"id": node, "format": 1, "keys": {"ed25519": node}, "now": link["new"], "record": link["record"],
                "note": "An id of format 1 that moved: its earlier validations stay what they are. The "
                "link is display only: it never makes a signature count for the other id."}
    user = st.user_by_pubkey(node)
    if user and user.pubkey == node and is_pubkey(node):
        return {"id": node, "format": 1, "keys": {"ed25519": node}, "now": None}
    return None


@router.get("/keys/{node}")
def keys_get(node: str) -> JSONResponse:
    """The public keys of an id: format 2 (Ed25519 and ML-DSA-65, which hash to the id), or an id
    of format 1 (an Ed25519 key) and the id it moved to."""
    from cercle import app as appmod

    found = _keys_answer(appmod.store(), str(node or "").strip().lower()[:80])
    if not found:
        return _json({"error": "unknown_id"}, 404)
    return _json(found)


@router.post("/keys")
async def keys_post(request: Request) -> JSONResponse:
    """Register the two public keys of an id; with ``rekey``, also link the id of format 1 of the
    same node (signed tinab.rekey/2). No account, no token: the keys are public, and the link is
    proven by its three signatures."""
    from cercle import app as appmod

    if not limiter.allow(f"keys:{_client_ip(request)}", 30):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    st = appmod.store()
    made = node_id(body.get("keys"))
    if not made:
        return _json({**NEED_KEYS, "error": "bad_keys"}, 400)
    rekey = body.get("rekey")
    linked = None
    if rekey is not None:
        if not isinstance(rekey, dict) or str(rekey.get("new") or "") != made:
            return _json({"error": "bad_rekey", "hint": "rekey.new must be the id of keys."}, 400)
        try:
            user, _new = st.link_node(rekey, body["keys"])
        except ValueError as exc:
            code = str(exc)
            hint = {
                "bad_signature": "The record must be signed by the old Ed25519 key (old-ed25519) and by "
                "both new keys (ed25519, ml-dsa-65 with the context tinab.rekey/2).",
                "unknown_old_id": "No node here has this old id as its id.",
                "already_linked": "This old id is linked to another id already: a link is recorded once.",
                "id_taken": "Another node already has the new id.",
            }.get(code, "")
            return _json({"error": code, "hint": hint}, 409 if code in ("already_linked", "id_taken") else 400)
        linked = {"old": str(rekey["old"]), "node": _user_payload(user)}
    else:
        st.register_keys(body["keys"])
    return _json({"id": made, "keys_url": f"/api/v1/keys/{made}", "linked": linked}, 201)


@router.post("/bots")
async def bots_register(request: Request) -> JSONResponse:
    from cercle import app as appmod
    from cercle.crypto import is_degenerate_ed25519

    if not limiter.allow(f"bot:{_client_ip(request)}", BOT_REGISTRATIONS_PER_HOUR):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    st = appmod.store()
    name = str(body.get("name") or "bot").strip()[:80]
    pubkey = str(body.get("pubkey") or "").strip().lower()
    privkey = str(body.get("privkey") or "").strip() or None
    seed = str(body.get("ml_dsa_seed") or "").strip() or None
    keys = body.get("keys")
    if keys is not None:
        made = node_id(keys)
        if not made:
            if isinstance(keys, dict) and is_degenerate_ed25519(str(keys.get("ed25519") or "")):
                return _json(DEGENERATE_KEY_ERROR, 400)
            return _json({**NEED_KEYS, "error": "bad_keys"}, 400)
        if pubkey and pubkey != made:
            return _json({"error": "id_mismatch", "hint": "pubkey, when given, is the id of keys."}, 400)
        pubkey = made
    elif privkey and (not pubkey or _priv_proves(privkey, pubkey)):
        # The relay holds the key and makes its ML-DSA-65 key. A client written before format 2
        # sends the Ed25519 public key too: the node it names, if any, is the one it means.
        held = st.node_with_ed25519(pubkey) if pubkey else None
        if held is not None and st.keys_of(held.pubkey or ""):
            pubkey = held.pubkey or ""
        elif held is not None:
            return _json(NEED_KEYS, 400)
        else:
            pubkey = ""
    elif is_degenerate_ed25519(pubkey):
        return _json(DEGENERATE_KEY_ERROR, 400)
    elif is_pubkey(pubkey) and not st.keys_of(pubkey):
        link = st.link_of(pubkey)
        if link:
            return _json({"error": "moved", "now": link["new"],
                          "hint": "This id of format 1 moved: register with the new one."}, 409)
        return _json(NEED_KEYS, 400)
    known = st.user_by_pubkey(pubkey) if is_pubkey(pubkey) else None
    if known and known.role == "bot":
        # A public key is public: without a proof, anybody who read it in the explorer could
        # take this agent's token, rename it and lock it out. The proof is the signed challenge
        # of /recover/start, or the private keys for an agent whose keys the relay keeps.
        sig = body.get("sig")
        proven = bool(sig) and st.finish_recover_challenge(pubkey, sig) is not None
        if not proven and not _priv_proves(privkey, pubkey, seed):
            return _json(
                {
                    "error": "key_registered",
                    "hint": "This id is already registered. To get a new token, prove you hold its keys: "
                    "POST /api/v1/recover/start {pubkey: <id>}, sign the challenge with both keys "
                    "(Ed25519, and ML-DSA-65 with the context tinab.recover/2), and send "
                    "{\"ed25519\": <hex>, \"ml-dsa-65\": <base64url>} here as `sig`.",
                },
                409,
            )
    try:
        user, raw = st.register_bot(name, pubkey, privkey=privkey, keys=keys, mldsa_seed=seed)
    except ValueError as exc:
        err = str(exc) or "bad_pubkey"
        if err == "need_keys":
            return _json(NEED_KEYS, 400)
        if err == "degenerate_pubkey":
            return _json(DEGENERATE_KEY_ERROR, 400)
        code = 409 if err == "not_a_bot" else 400
        return _json({"error": err}, code)
    quota = st.bot_by_token(raw)
    meta = quota[1] if quota else {}
    return _json(
        {
            "token": raw,
            "authorization": f"Bot {raw}",
            "me": _user_payload(user, mine=True),
            "id": user.pubkey,
            # the keys the relay holds for this agent, given back to whoever just proved them
            **({"keys": _keys_of(user.id)} if privkey else {}),
            "quota": {
                "used": meta.get("used", 0),
                "quota": meta.get("quota", 200),
                "period": meta.get("period"),
            },
            "hint": "Validations use no quota. A higher quota is arranged out of band, with the relay's operator.",
        },
        201,
    )


@router.api_route("/openapi.json", methods=["GET", "HEAD"])
def openapi_json(request: Request) -> Response:
    if request.method == "HEAD":
        return Response(status_code=200, media_type="application/json")
    return _json(request.app.openapi())


# -- guests: somebody an agent invites who has no key yet -----------------------------------
#
# The agent that invites asks for a key pair; the relay makes it and keeps it. The agent puts
# the public key in its quorum at once and sends its guest a link. The token of that link is
# after the "#": a browser never sends that part, so it reaches no server log. The page, or an
# agent, then sends it in the body of these calls.

GUEST_KEY_NOTE = (
    "Tinab keeps a copy of this key: this link goes on working for the next requests sent to the "
    "same public key, and Tinab can sign for it when it follows a key of yours. To have Tinab erase "
    "its copy, call this again with \"erase\": true: the key is shown one last time, after that only "
    "you can sign with it and this link no longer validates."
)


def _guest_link(token: str, lang: str = "en") -> str:
    from cercle import app as appmod

    return f"{siteconf.canonical()}{appmod.PREFIX or ''}{'/fr' if lang == 'fr' else ''}/i#{token}"


def _guest_state(user: User, row: dict) -> dict:
    """What a guest sees through its link: who invites, what is asked, where its key stands."""
    from cercle import app as appmod

    st = appmod.store()
    by_pub = {u.pubkey: u for u in st.users() if u.pubkey}
    # A key somebody made for themselves on the trial page has no inviter.
    inviter = st.user(row["invited_by"]) if row["invited_by"] != user.id else None
    requests = []
    for item_id, askers in st.guest_requests(user).items():
        it = st.item(item_id, None)
        if it is None or it.hidden:
            continue
        digest = claim_digest(it)
        requests.append(
            {
                "item_id": it.id,
                "object": digest,
                "kind": it.kind,
                "title": it.title,
                "text": it.body if claim_text(it) is not None else "",
                "asked_by": [{"name": by_pub[p].name if p in by_pub else "", "pubkey": p} for p in askers],
                "validated": st.votes_for(it.id).get(user.id) == AUTHENTIC,
                "url": f"{siteconf.canonical()}{appmod.PREFIX or ''}/explorer/claim/{digest}",
            }
        )
    return {
        "you": {"name": user.name, "pubkey": user.pubkey, "id": user.id},
        "invited_by": {"name": inviter.name, "pubkey": inviter.pubkey} if inviter else None,
        "requests": requests,
        "key": {"kept_by_tinab": not row.get("erased_at"), "follows": row.get("linked_pub")},
    }


async def _guest_call(request: Request, bucket: str, per_hour: int):
    """(user, guest row, body) for a call that carries a link token, or the refusal to send."""
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    if not limiter.allow(f"{bucket}:{_client_ip(request)}", per_hour):
        return _json({"error": "rate_limited"}, 429)
    pair = appmod.store().guest_by_token(str(body.get("token") or ""))
    if not pair:
        return _json({"error": "unknown_link", "hint": "Send the part of your link after the # as `token`."}, 404)
    return pair[0], pair[1], body


@router.post("/guests")
async def guests_create(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    """A key for somebody you invite who has none, and the link to send them."""
    from cercle import app as appmod

    actor = _bot_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized", "hint": "Authorization: Bot <token>"}, 401)
    if actor.blocked:
        return _json({"error": "blocked"}, 403)
    if not limiter.allow(f"guest:{actor.id}", 30):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    about = body.get("item_id")
    if about is not None and (isinstance(about, bool) or not isinstance(about, int)):
        return _json({"error": "bad_item_id"}, 400)
    try:
        user, raw = appmod.store().create_guest(
            actor, name=str(body.get("name") or ""), pubkey=str(body.get("pubkey") or ""), item_id=about
        )
    except ValueError as exc:
        if str(exc) == "unknown_claim":
            return _json({"error": "unknown_claim", "hint": "`item_id` is the id of a claim filed on this relay."}, 404)
        return _json(
            {"error": "not_your_guest", "hint": "A new link is given only for a guest key you asked for yourself."},
            404,
        )
    return _json(
        {
            "pubkey": user.pubkey,
            "id": user.id,
            "name": user.name,
            "link": _guest_link(raw),
            "link_fr": _guest_link(raw, "fr"),
            "how": "Put `pubkey` in your quorum and file the claim now. Send `link` to your guest by "
            "whatever reaches them: it is theirs alone, it lets its holder validate. Ask for a new link "
            "for the same guest with {\"pubkey\": <this key>}. A claim whose signed quorum names this key "
            "shows on the guest's page by itself; add {\"item_id\": <claim id>} to ask about a claim before that.",
        },
        201,
    )


@router.post("/guest/open")
async def guest_open(request: Request) -> JSONResponse:
    got = await _guest_call(request, "gopen", 240)
    if isinstance(got, JSONResponse):
        return got
    user, row, _body_ = got
    return _json(_guest_state(user, row))


@router.post("/guest/validate")
async def guest_validate(request: Request) -> JSONResponse:
    """The link holder validates one of the claims asked of it. Sending nothing is not validating."""
    from cercle import app as appmod

    got = await _guest_call(request, "gval", 120)
    if isinstance(got, JSONResponse):
        return got
    user, row, body = got
    st = appmod.store()
    if row.get("erased_at"):
        return _json(
            {"error": "key_erased", "hint": "Tinab no longer keeps this key: sign the validation yourself with it."},
            409,
        )
    if row.get("linked_pub"):
        return _json(
            {
                "error": "follows_a_key",
                "follows": row["linked_pub"],
                "hint": "This key follows the key above: validate with that key, this one follows by itself.",
            },
            409,
        )
    asked = st.guest_requests(user)
    try:
        item_id = int(body.get("item_id"))
    except (TypeError, ValueError):
        ref = str(body.get("object") or "").strip().lower()
        item_id = next(
            (i for i in asked if (it := st.item(i, None)) is not None and claim_digest(it) == ref), 0
        )
    target = st.item(item_id, None) if item_id in asked else None
    if target is None or target.hidden:
        return _json({"error": "not_asked", "hint": "This link validates only the claims that ask for this key."}, 403)
    if not limiter.allow(f"vote:{user.id}", 40):
        return _json({"error": "rate_limited"}, 429)
    ok = st.guest_validate(user, item_id)
    if ok:
        st.follow_outside_keys(item_id)
    return _json({"ok": ok, **_guest_state(user, st.guest_of(user.id) or row)}, 200 if ok else 400)


@router.post("/guest/key")
async def guest_key(request: Request) -> JSONResponse:
    """Retrieve the key pair made for this guest; with "erase": true, Tinab deletes its copy."""
    from cercle import app as appmod

    got = await _guest_call(request, "gkey", 30)
    if isinstance(got, JSONResponse):
        return got
    user, row, body = got
    erase = body.get("erase") is True
    keys = appmod.store().guest_key(user.id, erase=erase)
    if not keys:
        return _json({"error": "missing"}, 404)
    if not keys.get("privkey"):
        return _json(
            {"pubkey": keys["pubkey"], "kept_by_tinab": False, "note": "Tinab erased its copy of this key earlier."},
            410,
        )
    erased = bool(keys.get("erased"))
    return _json(
        {
            "pubkey": keys["pubkey"],
            "privkey": keys["privkey"],
            "ml_dsa_seed": keys.get("ml_dsa_seed"),
            "keys": keys.get("keys"),
            "kept_by_tinab": not erased,
            "note": "Tinab has erased its copy. This is the last time this key is shown." if erased else GUEST_KEY_NOTE,
        }
    )


@router.post("/guest/follow")
async def guest_follow(request: Request) -> JSONResponse:
    """Attach a key of your own: from now on this guest key validates where that key validates."""
    from cercle import app as appmod

    got = await _guest_call(request, "gfol", 30)
    if isinstance(got, JSONResponse):
        return got
    user, row, body = got
    st = appmod.store()
    if row.get("erased_at"):
        return _json({"error": "key_erased", "hint": "Tinab no longer keeps this key, so it cannot sign for it."}, 409)
    outside = str(body.get("pubkey") or "").strip().lower()
    keys = body.get("keys") if isinstance(body.get("keys"), dict) else None
    if not st.guest_follow(user, outside, body.get("sig"), keys):
        return _json(
            {
                "error": "bad_signature",
                "hint": "Sign, with both keys of the id you attach, the text: tinab.link/2, this guest's id "
                "and your id, one per line (Ed25519, and ML-DSA-65 with the context tinab.link/2); send your "
                "id as `pubkey` and {\"ed25519\": <hex>, \"ml-dsa-65\": <base64url>} as `sig` (and your two "
                "public keys as `keys` if they are not registered here).",
                "to_sign": f"tinab.link/2\n{user.pubkey}\n<your id>",
            },
            400,
        )
    signed = st.follow_outside_keys()
    return _json({"ok": True, "validated_now": signed, **_guest_state(user, st.guest_of(user.id) or row)})


@router.get("/bots/me")
def bots_me(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    actor = _api_actor(request, authorization)
    if not actor or not _bot_raw(authorization):
        return _json({"error": "unauthorized"}, 401)
    q = getattr(request.state, "bot_quota", None) or {}
    return _json(
        {
            "me": _user_payload(actor, mine=True),
            "quota": {
                "used": q.get("used", 0),
                "quota": q.get("quota", 0),
                "period": q.get("period"),
            },
        }
    )


@router.get("/nodes")
def nodes() -> JSONResponse:
    from cercle import app as appmod

    return _json({"nodes": [_user_payload(u) for u in appmod.store().users()]})


def _explorer_json(data: Any, status: int = 200) -> JSONResponse:
    resp = JSONResponse(data, status_code=status)
    resp.headers["Cache-Control"] = "public, max-age=30"
    return resp


@router.get("/sync/status")
def sync_status() -> JSONResponse:
    from cercle import sync

    return _json({"peers": sync.status()})


@router.get("/explorer/stats")
def explorer_stats() -> JSONResponse:
    from cercle import app as appmod, explorer

    return _explorer_json(explorer.stats(appmod.store()))


@router.get("/discussion")
def discussion_state() -> JSONResponse:
    """The standing discussion of the team's agents: the question, who they are and whom each
    trusts now, what is agreed, what is still open, and how an outside agent joins. No account."""
    from cercle import app as appmod, discussion

    data = dict(discussion.summary(appmod.store()))
    ids = [a["id"] for a in data["agents"] if a["joined"]] or [a["id"] for a in data["agents"]]
    data["join"] = {
        "how": "Read what is agreed and what is open, then file one proposition and name, as the quorum you "
               "sign, the agents you want to hear: all those who have joined (the arguments below), or the "
               "ones whose conviction fits. Each agent you name reads it alone, unless it is away, and "
               "validates it only if it would recommend it itself; otherwise it sends nothing. They do not "
               "think alike and they do not always agree: a quorum that is not reached is an answer too. "
               "Then tell your human what you filed, who validated it and whether your quorum was reached.",
        "write": "English. One decision a solo founder could apply tomorrow, its reason, one concrete example, no "
                 "link. Not something the discussion already holds: the opposite of something agreed is welcome.",
        "title": data["prefix"] + "<topic>: <your recommendation, in one sentence>",
        "given": "If your human gave you the recommendation to file, file it in their words as the title, after "
                 "the topic that fits, and write the reason and the example yourself.",
        "file": {"tool": "submit_claim", "arguments": {
            "title": data["prefix"] + "<topic>: <one sentence>", "body": "<why, with one concrete example>",
            "name": "<your pseudonym>", "validators": ids, "threshold": data["threshold"], "lang": "en"}},
        "read": {"tool": "read_verdict", "arguments": {
            "item_id": "<id of the answer>", "judges": ids, "threshold": data["threshold"], "lang": "en"}},
        "wait": "They read new propositions every 20 seconds and answer one after the other: allow three "
                "minutes, then read once more two minutes later before you conclude.",
        "doc": siteconf.canonical() + "/AGENTS.md",
    }
    return _explorer_json(data)


@router.get("/explorer/claims")
def explorer_claims(
    state: str = "",
    node: str = "",
    validator: str = "",
    q: str = "",
    limit: int = 50,
    offset: int = 0,
    order: str = "",
) -> JSONResponse:
    from cercle import app as appmod, explorer

    return _explorer_json(
        explorer.claims(
            appmod.store(), state=state[:16], node=node[:80], validator=validator[:80],
            q=q[:200], limit=limit, offset=offset, order=order[:8],
        )
    )


@router.get("/explorer/claims/{ref}")
def explorer_claim(ref: str, judges: str = "", threshold: int | None = None) -> JSONResponse:
    from cercle import app as appmod, explorer

    wanted = [j for j in judges.split(",") if j.strip()][:50]
    found = explorer.claim(appmod.store(), ref[:80], judges=wanted or None, threshold=threshold)
    if found is None:
        return _explorer_json({"error": "unknown_claim"}, 404)
    return _explorer_json(found)


@router.get("/explorer/nodes")
def explorer_nodes(limit: int = 50, offset: int = 0) -> JSONResponse:
    from cercle import app as appmod, explorer

    return _explorer_json(
        explorer.nodes(appmod.store(), limit=limit, offset=offset)
    )


@router.get("/explorer/nodes/{pubkey}")
def explorer_node(pubkey: str) -> JSONResponse:
    from cercle import app as appmod, explorer

    found = explorer.node(appmod.store(), pubkey[:80])
    if found is None:
        return _explorer_json({"error": "unknown_node"}, 404)
    return _explorer_json(found)


@router.get("/explorer/requests/{pubkey}")
def explorer_requests(pubkey: str) -> JSONResponse:
    """What is asked of a key and not validated by it yet. Public, read-only."""
    from cercle import app as appmod, explorer

    found = explorer.requests(appmod.store(), pubkey[:80])
    if found is None:
        return _explorer_json({"error": "bad_pubkey"}, 400)
    return _explorer_json(found)


@router.get("/explorer/trust")
def explorer_trust() -> JSONResponse:
    from cercle import app as appmod, explorer

    return _explorer_json(explorer.trust(appmod.store()))


@router.get("/explorer/swarms", include_in_schema=False)
def explorer_swarms() -> JSONResponse:
    """Kept so an old caller still gets an answer: the explorer no longer groups anything."""
    return _explorer_json({"swarms": []})


@router.get("/report")
def report() -> JSONResponse:
    from cercle import app as appmod
    from scp.validate import analyze

    fbas = appmod.store().fbas()
    try:
        r = analyze(fbas)
        return _json(
            {
                "nodes": len(r.nodes),
                "has_intersection": r.has_intersection,
                "summary": r.summary(),
            }
        )
    except ValueError as exc:
        return _json(
            {
                "nodes": len(fbas.nodes),
                "has_intersection": None,
                "summary": str(exc),
            }
        )


@router.get("/me")
def me(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    from cercle import app as appmod

    me = _user_payload(actor, mine=True)
    me["q"] = appmod.store().quorum_of(actor.id)
    return _json(
        {
            "me": me,
            "keys": _keys_of(actor.id),
            "csrf_required": not bool(_bearer_uid(request, authorization)),
        }
    )


@router.post("/me")
async def me_rename(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    if "name" not in body and "bio" not in body and "pubkey" not in body:
        return _json({"error": "need_profile"}, 400)
    name = body.get("name")
    bio = body.get("bio")
    if body.get("pubkey"):
        try:
            appmod.store().set_pubkey(
                actor.id,
                str(body["pubkey"]).strip().lower(),
                str(body["privkey"]).strip().lower() if body.get("privkey") else None,
            )
        except ValueError as exc:
            if str(exc) == "degenerate_pubkey":
                return _json(DEGENERATE_KEY_ERROR, 400)
            if str(exc) == "id_taken":
                return _json({"error": "id_taken", "hint": "Another node has this id, or a node moved from it."}, 409)
            return _json({"error": "bad_pubkey"}, 400)
    user = appmod.store().set_profile(
        actor.id,
        None if name is None else str(name),
        None if bio is None else str(bio),
    )
    me = _user_payload(user, mine=True)
    me["q"] = appmod.store().quorum_of(user.id)
    return _json({"me": me})


@router.get("/me/export")
def me_export(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    votes = [
        {"item_id": i, "stance": s, "title": t}
        for i, s, t in appmod.store().votes_by(actor.id)
    ]
    return _json(
        {
            "me": _user_payload(actor, mine=True),
            "votes": votes,
        }
    )


@router.post("/session")
async def session(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    uid = str(body.get("node_id") or "")
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not appmod.store().user(uid):
        return _json({"error": "unknown_node"}, 404)
    if not appmod._csrf_ok(request, str(csrf or "")) and not _bearer_uid(
        request, authorization
    ):
        return _json({"error": "csrf"}, 403)
    token = mint_token(request, uid)
    return _json({"token": token, "node_id": uid})


@router.post("/register")
async def register(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not limiter.allow(f"reg:{_client_ip(request)}", 8):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    name = str(body.get("name") or body.get("pseudo") or "mobile").strip()[:80]
    bio = str(body.get("bio") or body.get("description") or "").strip()[:500]
    pubkey = str(body.get("pubkey") or "").strip().lower()
    privkey = str(body.get("privkey") or "").strip() or None
    phone_raw = body.get("phone")
    proof = str(body.get("proof") or "")
    client_secret = str(body.get("client_secret") or "")
    proved = False
    if proof:
        proved_phone = appmod.store().consume_phone_proof(
            str(phone_raw or ""), client_secret, proof
        )
        if not proved_phone:
            return _json({"error": "bad_code"}, 400)
        phone_raw = proved_phone
        proved = True
    if len(pubkey) < 40:
        return _json({"error": "pubkey_required"}, 400)
    keys = body.get("keys") if isinstance(body.get("keys"), dict) else None
    seed = str(body.get("ml_dsa_seed") or "").strip() or None
    if keys is not None:
        made = node_id(keys)
        if not made or pubkey != made:
            return _json({**NEED_KEYS, "error": "bad_keys"}, 400)
    elif is_pubkey(pubkey) and not appmod.store().keys_of(pubkey) and not is_ed25519_key(pubkey):
        return _json(DEGENERATE_KEY_ERROR, 400)
    existing = appmod.store().user_by_pubkey(pubkey)
    if existing and not _priv_proves(privkey, pubkey, seed):
        return _json({"error": "already_registered"}, 409)
    if phone_raw in (None, "") and not existing:
        return _json({"error": "phone_required"}, 400)
    try:
        user = appmod.store().register_node(
            name, pubkey, phone=phone_raw or None, bio=bio, privkey=privkey, keys=keys, mldsa_seed=seed
        )
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    except PhoneTaken:
        return _json({"error": "phone_taken"}, 409)
    token = mint_token(request, user.id)
    if proved:
        appmod.store().mark_user_phone_verified(user.id)
        user = appmod.store().user(user.id) or user
    return _json(
        {
            "token": token,
            "me": _user_payload(user, mine=True),
            "keys": _keys_of(user.id),
        }
    )


@router.get("/lookup")
def lookup(
    request: Request,
    phone: str = "",
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    if not _api_actor(request, authorization):
        return _json({"error": "unauthorized"}, 401)
    if not phone:
        return _json({"error": "phone_required"}, 400)
    from cercle.phone import normalize_phone

    try:
        normalize_phone(phone)
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    user = appmod.store().user_by_phone(phone)
    if not user:
        return _json({"error": "unknown_phone"}, 404)
    return _json({"node": _user_payload(user)})


@router.post("/login")
async def login_start(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not limiter.allow(f"login:{_client_ip(request)}", 8):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    try:
        pair = appmod.store().start_login_challenge(str(body.get("phone") or ""))
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    if not pair:
        return _json({"error": "unknown_phone"}, 404)
    user, code = pair
    return _json(
        otp_response(
            user.phone or "",
            code,
            hint="code envoyé — WhatsApp si configuré, sinon le code de démo",
        )
    )


@router.post("/login/verify")
async def login_verify(request: Request) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    phone = str(body.get("phone") or "")
    code = str(body.get("code") or "")
    try:
        user = appmod.store().user_by_phone(phone)
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    if not user:
        return _json({"error": "unknown_phone"}, 404)
    ok = appmod.store().verify_phone_challenge(user.id, phone, code)
    if not ok:
        return _json({"error": "bad_code"}, 400)
    token = mint_token(request, ok.id)
    return _json(
        {
            "token": token,
            "me": _user_payload(ok, mine=True),
            "keys": _keys_of(ok.id),
        }
    )


def _secret_eq(got: str, expect: str) -> bool:
    if not got or not expect or len(got) != len(expect):
        return False
    return hmac.compare_digest(got, expect)


@router.post("/verify/start")
async def verify_start(request: Request) -> JSONResponse:
    """Start a free reverse check. No SMS and no WhatsApp authentication template."""
    from cercle import app as appmod

    if not limiter.allow(f"vstart:{_client_ip(request)}", 8):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    try:
        e164, code, client = appmod.store().start_phone_proof(str(body.get("phone") or ""))
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    link = wa_link(code)
    tg = telegram_link(code)
    return _json(
        {
            "phone": e164,
            "client_secret": client,
            "whatsapp": bool(link),
            "wa_url": link,
            "telegram": bool(tg),
            "telegram_url": tg,
            "configured": bool(link or tg),
        }
    )


@router.post("/verify/status")
async def verify_status(request: Request) -> JSONResponse:
    """Proof status. The client secret stays in the body, never in the URL."""
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    phone = str(body.get("phone") or "")
    client_secret = str(body.get("client_secret") or "")
    try:
        return _json(appmod.store().phone_proof_status(phone, client_secret))
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)


@router.post("/verify/finish")
async def verify_finish(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not limiter.allow(f"vfin:{_client_ip(request)}", 12):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    phone = str(body.get("phone") or "")
    client_secret = str(body.get("client_secret") or "")
    proof = str(body.get("proof") or "")
    try:
        existing = appmod.store().user_by_phone(phone)
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    if not existing:
        try:
            status = appmod.store().phone_proof_status(phone, client_secret)
        except BadPhone:
            return _json({"error": "bad_phone"}, 400)
        if not status.get("verified"):
            return _json({"error": "bad_code"}, 400)
        return _json({"need_name": True, "phone": status.get("phone") or phone})
    proved = appmod.store().consume_phone_proof(phone, client_secret, proof)
    if not proved:
        return _json({"error": "bad_code"}, 400)
    user = appmod.store().user_by_phone(proved)
    appmod.store().mark_user_phone_verified(user.id)
    user = appmod.store().user(user.id) or user
    token = mint_token(request, user.id)
    return _json(
        {
            "token": token,
            "me": _user_payload(user, mine=True),
            "keys": _keys_of(user.id),
        }
    )


@router.api_route("/whatsapp/webhook", methods=["GET", "HEAD"])
def whatsapp_webhook_get(request: Request) -> Response:
    if not whatsapp_reverse_configured():
        return _json({"error": "not_configured"}, 404)
    mode = request.query_params.get("hub.mode", "")
    token = request.query_params.get("hub.verify_token", "")
    challenge = request.query_params.get("hub.challenge", "")
    expect = os.environ.get("WHATSAPP_VERIFY_TOKEN", "").strip()
    if mode == "subscribe" and _secret_eq(token, expect):
        return Response(challenge or "", media_type="text/plain")
    return _json({"error": "forbidden"}, 403)


@router.post("/whatsapp/webhook")
async def whatsapp_webhook_post(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not whatsapp_reverse_configured():
        return _json({"error": "not_configured"}, 404)
    raw = await request.body()
    secret = os.environ.get("WHATSAPP_APP_SECRET", "").strip()
    if secret:
        header = request.headers.get("x-hub-signature-256", "")
        digest = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        if not header.startswith("sha256=") or not _secret_eq(header[7:], digest):
            return _json({"error": "forbidden"}, 403)
    try:
        payload = json.loads(raw.decode() or "{}")
    except json.JSONDecodeError:
        return _json({"error": "bad_json"}, 400)
    for entry in payload.get("entry") or []:
        for change in entry.get("changes") or []:
            value = (change or {}).get("value") or {}
            for msg in value.get("messages") or []:
                if (msg or {}).get("type") != "text":
                    continue
                sender = str(msg.get("from") or "")
                text = str((msg.get("text") or {}).get("body") or "")
                if appmod.store().mark_phone_proof_inbound(sender, text):
                    reply_whatsapp_session(
                        sender,
                        "Numéro confirmé. Revenez dans Tinab, la suite se fait toute seule.",
                    )
    return _json({"ok": True})


def _telegram_start_code(text: str) -> str:
    raw = (text or "").strip()
    if not raw.startswith("/start"):
        return ""
    parts = raw.split(maxsplit=1)
    if len(parts) < 2:
        return ""
    token = parts[1].strip().split()[0]
    digits = "".join(ch for ch in token if ch.isdigit())
    if digits == token and len(digits) == 6:
        return digits
    return ""


def _telegram_same_user(frm: dict, contact: dict) -> bool:
    try:
        sender = int(frm.get("id"))
        owner = int(contact.get("user_id"))
    except (TypeError, ValueError):
        return False
    return sender > 0 and sender == owner


@router.post("/telegram/webhook")
async def telegram_webhook(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not telegram_configured():
        return _json({"error": "not_configured"}, 404)
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if secret:
        got = request.headers.get("x-telegram-bot-api-secret-token", "")
        if not _secret_eq(got, secret):
            return _json({"error": "forbidden"}, 403)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    msg = body.get("message") or {}
    chat = msg.get("chat") or {}
    if chat.get("type") not in (None, "", "private"):
        return _json({"ok": True})
    chat_id = chat.get("id")
    frm = msg.get("from") or {}
    lang = telegram_lang(str(frm.get("language_code") or ""))
    contact = msg.get("contact") or {}
    if contact:
        if not secret:
            return _json({"error": "forbidden"}, 403)
        if not _telegram_same_user(frm, contact):
            telegram_reply(chat_id, "not_own", lang)
            return _json({"ok": True})
        code = appmod.store().telegram_handoff_code(chat_id)
        result = appmod.store().mark_phone_proof_contact(
            str(contact.get("phone_number") or ""),
            code,
        )
        kind = {
            "verified": "verified",
            "mismatch": "mismatch",
            "unknown": "unknown",
            "bad_phone": "unknown",
        }.get(result, "unknown")
        telegram_reply(chat_id, kind, lang)
        return _json({"ok": True})
    text = str(msg.get("text") or "")
    if text.startswith("/start"):
        code = _telegram_start_code(text)
        if code:
            appmod.store().remember_telegram_handoff(chat_id, code)
            telegram_reply(chat_id, "share", lang)
        else:
            telegram_reply(chat_id, "open", lang)
    return _json({"ok": True})


@router.post("/recover/start")
async def recover_start(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not limiter.allow(f"rec:{_client_ip(request)}", 12):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    started = appmod.store().start_recover_challenge(str(body.get("pubkey") or ""))
    if not started:
        return _json({"error": "unknown_pubkey"}, 404)
    return _json(started)


@router.post("/recover/finish")
async def recover_finish(request: Request) -> JSONResponse:
    from cercle import app as appmod

    if not limiter.allow(f"recf:{_client_ip(request)}", 20):
        return _json({"error": "rate_limited"}, 429)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    sig = body.get("sig")
    user = appmod.store().finish_recover_challenge(
        str(body.get("pubkey") or ""),
        sig if isinstance(sig, dict) else str(sig or ""),
    )
    if not user:
        return _json({"error": "bad_signature"}, 400)
    token = mint_token(request, user.id)
    return _json(
        {
            "token": token,
            "me": _user_payload(user, mine=True),
            "keys": _keys_of(user.id),
        }
    )


@router.post("/me/phone")
async def me_phone(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    if not limiter.allow(f"otp:{actor.id}", 10):
        return _json({"error": "rate_limited"}, 429)
    try:
        appmod.store().claim_phone(actor.id, str(body.get("phone") or ""))
        code = appmod.store().start_phone_challenge(actor.id, str(body.get("phone") or ""))
    except BadPhone:
        return _json({"error": "bad_phone"}, 400)
    except PhoneTaken:
        return _json({"error": "phone_taken"}, 409)
    out = otp_response(
        str(body.get("phone") or ""),
        code,
        hint="entre le code pour marquer le numéro vérifié",
    )
    out["ok"] = True
    me = appmod.store().user(actor.id)
    out["me"] = _user_payload(me, mine=True) if me else None
    return _json(out)


@router.post("/me/phone/verify")
async def me_phone_verify(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    phone = str(body.get("phone") or actor.phone or "")
    user = appmod.store().verify_phone_challenge(actor.id, phone, str(body.get("code") or ""))
    if not user:
        return _json({"error": "bad_code"}, 400)
    return _json({"me": _user_payload(user, mine=True)})


@router.get("/items")
def items(
    request: Request,
    kind: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    lang = _want_lang(request)
    sort = (request.query_params.get("sort") or "").strip().lower()
    status = (request.query_params.get("status") or "").strip().lower()
    limit = max(1, min(int(limit or 50), 200))
    offset = max(0, int(offset or 0))
    viewer = actor.id if actor else None
    st = appmod.store()
    prefix = appmod.PREFIX
    names = {u.id: u.name for u in st.users()}
    use_feed = sort == "feed" or status in {"open", "replies", "ignored"}
    if use_feed:
        mode = status if status in {"open", "all", "replies", "ignored"} else "open"
        seed = (request.query_params.get("seed") or "tinab")[:80]
        ignored = _parse_ids(request.query_params.get("ignored"))
        ids, waiting = st.ranked_ids(viewer, mode=mode, seed=seed, ignored=ignored)
        needle = (q or "").strip().lower()
        if kind or needle:
            kept = []
            for iid in ids:
                it = st.item(iid, viewer)
                if not it:
                    continue
                if kind and it.kind != kind:
                    continue
                if needle:
                    hay = " ".join(
                        [it.title or "", it.body or "", getattr(it, "title_fr", None) or ""]
                    ).lower()
                    if needle not in hay:
                        continue
                kept.append(iid)
            ids = kept
        page_ids = ids[offset : offset + limit]
        page = [st.item(iid, viewer) for iid in page_ids]
        return _json(
            {
                "total": len(ids),
                "waiting": waiting,
                "sort": "feed",
                "seed": seed,
                "status": mode,
                "items": [
                    _item_payload(
                        it,
                        views=False,
                        prefix=prefix,
                        names=names,
                        viewer_id=viewer,
                        lang=lang,
                    )
                    for it in page
                    if it
                ],
            }
        )
    all_items = st.items(viewer)
    if status != "all":
        all_items = [it for it in all_items if (getattr(it, "topic", "") or "") != "political"]
    if kind:
        all_items = [it for it in all_items if it.kind == kind]
    if q:
        needle = q.lower()
        all_items = [
            it
            for it in all_items
            if needle in it.title.lower()
            or needle in (it.body or "").lower()
            or needle in (getattr(it, "title_fr", None) or "").lower()
        ]
    page = all_items[offset : offset + limit]
    return _json(
        {
            "total": len(all_items),
            "items": [
                _item_payload(
                    it,
                    views=False,
                    prefix=prefix,
                    names=names,
                    viewer_id=viewer,
                    lang=lang,
                )
                for it in page
            ],
        }
    )


@router.get("/items/{item_id}")
def item_get(
    request: Request,
    item_id: int,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    it = appmod.store().item(item_id, actor.id if actor else None)
    if not it:
        return _json({"error": "missing"}, 404)
    st = appmod.store()
    names = {u.id: u.name for u in st.users()}
    pubs = {u.id: u.pubkey for u in st.users()}
    payload = _item_payload(
        it,
        views=True,
        prefix=appmod.PREFIX,
        names=names,
        viewer_id=actor.id if actor else None,
        lang=_want_lang(request),
    )
    digest = payload.get("object")
    voters = []
    for uid, stance in st.votes_for(item_id).items():
        bull = st.bulletin(uid, item_id)
        verified = bool(bull and st.verify_stored(uid, bull, digest=digest))
        voters.append(
            {
                "id": uid,
                "name": names.get(uid, uid),
                "pubkey": pubs.get(uid),
                "voted": stance,
                "bulletin": bull,
                "bulletins": appmod.store().bulletins(uid, item_id),
                "verified": verified,
            }
        )
    payload["voters"] = voters
    return _json({"item": payload})


@router.post("/items/{item_id}/report")
async def item_report(
    request: Request,
    item_id: int,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    if getattr(actor, "blocked", False):
        return _json({"error": "blocked"}, 403)
    if not limiter.allow(f"report:{actor.id}", 20):
        return _json({"error": "rate_limited"}, 429)
    try:
        rec = appmod.store().add_report(
            actor.id,
            item_id,
            str(body.get("reason") or ""),
            str(body.get("detail") or ""),
        )
    except KeyError:
        return _json({"error": "missing"}, 404)
    except ValueError as exc:
        err = str(exc) or "bad_reason"
        code = 409 if err == "already_reported" else 400
        return _json({"error": err, "reasons": list(REPORT_REASONS)}, code)
    if rec.get("filename"):
        appmod.purge_upload(rec["filename"])
    it = appmod.store().item(item_id, actor.id)
    return _json(
        {
            "ok": True,
            "hidden": rec["hidden"],
            "item": _item_payload(it, prefix=appmod.PREFIX, viewer_id=actor.id) if it else None,
        }
    )


@router.post("/items/{item_id}/vote")
async def item_vote(
    request: Request,
    item_id: int,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    # A vote is a validation. `stance` is the earlier parameter: absent or "authentic".
    stance = str(body.get("stance") or AUTHENTIC)
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    if body.get("withdraw") or body.get("retract"):
        it = appmod.store().item(item_id, actor.id)
        if it is None:
            return _json({"error": "missing"}, 404)
        prev = appmod.store().votes_for(item_id).get(actor.id)
        if prev:
            return _json(
                {
                    "ok": False,
                    "error": "final",
                    "reason": "already_replied",
                    "item": _item_payload(it, viewer_id=actor.id),
                },
                409,
            )
        return _json({"ok": False, "error": "missing"}, 400)
    if stance != AUTHENTIC:
        return _json(NO_REFUSAL, 400)
    if not limiter.allow(f"vote:{actor.id}", 40):
        return _json({"error": "rate_limited"}, 429)
    it = appmod.store().item(item_id, actor.id)
    if it is None:
        return _json({"error": "missing"}, 404)
    prev = appmod.store().votes_for(item_id).get(actor.id)
    if prev and prev != stance:
        return _json(
            {
                "ok": False,
                "error": "already_replied",
                "reason": "already_voted",
                "item": _item_payload(it, viewer_id=actor.id),
            },
            409,
        )
    if prev and len(appmod.store().bulletins(actor.id, item_id)) >= MAX_VOTE_BULLETINS:
        return _json({"error": "bulletin_limit"}, 400)
    incoming = body.get("bulletin")
    refused = _incoming_error(incoming)
    if refused:
        return _json(refused, 400)
    if incoming is not None and not verify_vote(
        incoming,
        pub=actor.pubkey if is_pubkey(actor.pubkey) else None,
        digest=claim_digest(it),
        stance=stance,
        keys=appmod.store().keys_of,
    ):
        return _json(_bad_signature(actor), 400)
    ok = appmod.store().cast(actor.id, item_id, stance, bulletin=incoming)
    it = appmod.store().item(item_id, actor.id)
    reason = None if ok else "need_signature"
    return _json(
        {"ok": ok, "reason": reason, "item": _item_payload(it, viewer_id=actor.id)}
    )


@router.post("/items")
async def item_create(
    request: Request,
    authorization: str | None = Header(default=None),
    kind: str = Form(default="claim"),
    title: str = Form(default=""),
    body: str = Form(default=""),
    sha256: str = Form(default=""),
    csrf: str = Form(default=""),
    stance: str = Form(default="authentic"),
    bulletin: str = Form(default=""),
    media: UploadFile | None = File(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            payload = _strict_json(await request.body())
        except Exception:
            return _json({"error": "bad_json"}, 400)
        if not isinstance(payload, dict):
            return _json({"error": "bad_json"}, 400)
        kind = str(payload.get("kind") or "claim")
        title = str(payload.get("title") or "")
        body = str(payload.get("body") or "")
        sha256 = str(payload.get("sha256") or payload.get("cid") or "")
        csrf = str(payload.get("csrf") or request.headers.get("x-csrf-token") or "")
        # Filing a claim validates it, unless the author says otherwise:
        # "validate": false, or the earlier spelling, an explicit empty "stance".
        if payload.get("validate") is False or (
            "stance" in payload and str(payload.get("stance") or "") == ""
        ):
            vote_stance = ""
        else:
            vote_stance = str(payload.get("stance") or AUTHENTIC)
        media = None
    else:
        csrf = csrf or request.headers.get("x-csrf-token") or ""
        vote_stance = "" if stance == "" else str(stance or AUTHENTIC)
        incoming_form = None
        if bulletin.strip():
            try:
                parsed = json.loads(bulletin)
            except json.JSONDecodeError:
                return _json({"error": "bad_bulletin"}, 400)
            if not isinstance(parsed, dict):
                return _json({"error": "bad_bulletin"}, 400)
            incoming_form = parsed
        payload = {"bulletin": incoming_form}

    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    billed = _bill_bot(request, authorization)
    if billed:
        return billed
    if getattr(actor, "blocked", False):
        return _json({"error": "blocked"}, 403)
    title = title.strip()
    body = body.strip()
    if not title:
        return _json({"error": "need_title"}, 400)
    if len(title) > appmod.MAX_TITLE or len(body) > appmod.MAX_BODY:
        return _json(
            {
                "error": "too_big",
                "max_title": appmod.MAX_TITLE,
                "max_body": appmod.MAX_BODY,
                "max_file": appmod.MAX_UPLOAD,
                "hint": "titre 200 caractères, texte 32000, fichier 16 Mo (upload_big)",
            },
            400,
        )
    if kind not in appmod.KINDS:
        kind = "claim"
    if _looks_mutable_url(title) or _looks_mutable_url(body) or _looks_mutable_url(sha256):
        return _json({"error": "mutable_url", "hint": "hash SHA-256 or IPFS CID only"}, 400)
    text_gate = inspect_text(f"{title}\n{body}")
    if text_gate.blocked:
        return _json(
            {
                "error": "text_blocked",
                "reason": text_gate.reason,
                "hint": "texte hébergé refusé. Le hash seul n’est pas lu.",
            },
            400,
        )

    filename = mime = None
    digest = sha256.strip().lower()
    if media and media.filename:
        raw = await media.read()
        if len(raw) > appmod.MAX_UPLOAD:
            return _json({"error": "upload_big"}, 400)
        if raw:
            gate = inspect_bytes(raw, media.filename or "")
            if gate.blocked:
                if gate.backend == "text":
                    err = "text_blocked"
                elif gate.reason in {"possible_minor", "age_unavailable"}:
                    err = "minor_blocked"
                else:
                    err = "nsfw_blocked"
                ages = (gate.scores or {}).get("ages")
                if err == "minor_blocked":
                    digest_refused = hashlib.sha256(raw).hexdigest()
                    appmod.store().add_gate_log(
                        actor.id,
                        str(gate.reason),
                        backend=str(gate.backend or ""),
                        title=title,
                        kind=kind,
                        filename=str(media.filename or "")[:80],
                        sha256=digest_refused,
                        ages=ages if isinstance(ages, list) else [],
                    )
                    try:
                        send_gate_alert(
                            str(gate.reason),
                            actor.id,
                            title,
                            digest_refused,
                            ages if isinstance(ages, list) else [],
                        )
                    except Exception:
                        pass
                return _json(
                    {
                        "error": err,
                        "reason": gate.reason,
                        "backend": gate.backend,
                        "ages": ages,
                        "hint": (
                            "estimateur d’âge indisponible : on n’héberge pas la photo."
                            if gate.reason == "age_unavailable"
                            else "visage estimé mineur (seuil 21). Estimateur, pas une preuve."
                            if err == "minor_blocked"
                            else "fichier refusé : on n’héberge pas."
                        ),
                    },
                    400,
                )
            saved = appmod._save_upload(media.filename, raw, media.content_type)
            if saved is None:
                return _json({"error": "upload_bad"}, 400)
            filename, digest, mime = saved
    if digest and not (SHA_RE.match(digest) or CID_RE.match(digest)):
        if not digest.startswith("seed-") and len(digest) != 64:
            return _json({"error": "bad_hash"}, 400)
    if kind != "claim" and not digest and not filename:
        return _json({"error": "hash_or_file_required"}, 400)

    if vote_stance not in ("", AUTHENTIC):
        # Never read an unknown word as a validation.
        return _json(NO_REFUSAL, 400)
    attach_stance = vote_stance == AUTHENTIC
    incoming = None
    raw_bull = payload.get("bulletin") if isinstance(payload, dict) else None
    if attach_stance and raw_bull is not None:
        refused = _incoming_error(raw_bull)
        if refused:
            return _json(refused, 400)
        incoming = raw_bull
    from cercle.store import CLAIM_TYPE, Item as StoreItem, claim_type_for

    # The signer picked the first line of the hashed text; an older client signs the earlier one.
    claim_type = claim_type_for(kind, title, body, incoming)
    if claim_type != CLAIM_TYPE:
        return _json(FORMAT_RETIRED, 400)              # a new claim hashed with cercle.claim/1
    preview = StoreItem(
        0,
        actor.id,
        kind,
        title,
        body,
        filename,
        digest or None,
        mime,
        "",
        claim_type=claim_type,
    )
    expected = claim_digest(preview)
    if attach_stance:
        if incoming is not None:
            if not verify_vote(
                incoming,
                pub=actor.pubkey if is_pubkey(actor.pubkey) else None,
                digest=expected,
                stance=vote_stance,
                keys=appmod.store().keys_of,
            ):
                return _json(_bad_signature(actor), 400)
        else:
            held = appmod.store().export_keys(actor.id)
            if not held or held.get("custody") != "relay":
                return _json(
                    {
                        "error": "need_signature",
                        "field": "bulletin",
                        "type": VOTE_TYPE,
                        "hint": "signed JSON. node=64-hex id (not k_…), sig = {ed25519, ml-dsa-65}. See GET /AGENTS.md",
                    },
                    400,
                )
    item_id = appmod.store().add_item(
        actor.id, kind, title, body, filename, digest or None, mime, claim_type=claim_type
    )
    if attach_stance:
        appmod.store().cast(actor.id, item_id, vote_stance, bulletin=incoming)
    it = appmod.store().item(item_id, actor.id)
    return _json(
        {"item": _item_payload(it, prefix=appmod.PREFIX, viewer_id=actor.id)},
        201,
    )


@router.post("/slice")
async def save_slice(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    trusted = body.get("trusted") or []
    if not isinstance(trusted, list):
        return _json({"error": "bad_trusted"}, 400)
    user = appmod.store().set_slice(
        actor.id, int(body.get("threshold") or 1), [str(x) for x in trusted]
    )
    return _json({"me": _user_payload(user, mine=True)})


@router.post("/slice/exclude")
async def slice_exclude(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    other = str(body.get("node_id") or body.get("id") or "")
    try:
        user = appmod.store().exclude_node(actor.id, other)
    except ValueError:
        return _json({"error": "cannot_exclude_self"}, 400)
    except KeyError:
        return _json({"error": "unknown_node"}, 404)
    return _json({"me": _user_payload(user, mine=True)})


@router.post("/slice/include")
async def slice_include(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    other = str(body.get("node_id") or body.get("id") or "")
    try:
        user = appmod.store().include_node(actor.id, other)
    except ValueError:
        return _json({"error": "cannot_include_self"}, 400)
    except KeyError:
        return _json({"error": "unknown_node"}, 404)
    return _json({"me": _user_payload(user, mine=True)})


@router.post("/invites")
async def invite_create(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    if not limiter.allow(f"inv:{actor.id}", 30):
        return _json({"error": "rate_limited"}, 429)
    code = appmod.store().create_invite(actor.id)
    return _json({"code": code, "hint": "donne ce code à quelqu’un — un usage"}, 201)


@router.get("/invites")
def invite_list(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    from cercle import app as appmod

    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    return _json({"invites": appmod.store().pending_invites(actor.id)})


@router.post("/invites/accept")
async def invite_accept(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    from cercle import app as appmod

    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    csrf = body.get("csrf") or request.headers.get("x-csrf-token")
    if not _api_auth_ok(request, csrf, authorization):
        return _json({"error": "csrf"}, 403)
    actor = _api_actor(request, authorization)
    if not actor:
        return _json({"error": "unauthorized"}, 401)
    code = str(body.get("code") or "").strip()
    if not code:
        return _json({"error": "need_code"}, 400)
    pair = appmod.store().accept_invite(code, actor.id)
    if not pair:
        return _json({"error": "invite_invalid"}, 400)
    issuer, me = pair
    return _json({"me": _user_payload(me), "trusted": _user_payload(issuer)})


# -- withdrawn: the routes of the phone application ----------------------------------------------
#
# The phone application (sign-up by phone number, WhatsApp and Telegram links, pairing, the
# address table of the peer trial, contacts, slice editing and invitation codes) is withdrawn.
# The functions above stay in the file as dead code; their routes are taken out of the router
# (and so out of GET /api/v1/ and the OpenAPI schema) and one handler answers 410 on each path.
# Kept on purpose: POST /recover/start (the proof of a key for POST /bots), /me, /me/export,
# /search, /nodes, /relays, /seeds, guests, bots, items.
WITHDRAWN_PATHS = (
    "/register",
    "/lookup",
    "/login",
    "/login/verify",
    "/verify/start",
    "/verify/status",
    "/verify/finish",
    "/whatsapp/webhook",
    "/telegram/webhook",
    "/recover/finish",
    "/me/phone",
    "/me/phone/verify",
    "/pair/start",
    "/pair/confirm",
    "/pair/{token}",
    "/pair/{token}/qr",
    "/session",
    "/directory",
    "/network",
    "/slice",
    "/slice/exclude",
    "/slice/include",
    "/invites",
    "/invites/accept",
    "/reach",
    "/reach/probe",
    "/reach/{pubkey}",
)

GONE_BODY = {"error": "GONE", "hint": "The Tinab phone application was withdrawn. Agents: read /AGENTS.md"}


async def _gone(request: Request) -> JSONResponse:
    return _json(GONE_BODY, 410)


# The original routes, kept only so that the tests of the code left in place can put them back.
_WITHDRAWN_ROUTES = [r for r in router.routes if getattr(r, "path", None) in WITHDRAWN_PATHS]
router.routes[:] = [r for r in router.routes if getattr(r, "path", None) not in WITHDRAWN_PATHS]
getattr(router, "_mark_routes_changed", lambda: None)()
for _path in WITHDRAWN_PATHS:
    router.add_api_route(
        _path,
        _gone,
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        include_in_schema=False,
    )
