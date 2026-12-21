"""Tinab web app — trust network for attesting claims and media."""

from __future__ import annotations

import hmac
import os
import re
import secrets
from pathlib import Path

from fastapi import FastAPI, File, Form, Query, Request, UploadFile
from fastapi.exception_handlers import http_exception_handler
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from starlette.exceptions import HTTPException as StarletteHTTPException

from cercle import __version__, discussion, siteconf, sitechanges
from cercle.admin import router as admin_router
from cercle.api import router as api_router
from cercle.engine import AUTHENTIC
from cercle.retired import retire_examples
from cercle.seed import seed
from cercle.store import REQUEST_ORIGIN, Store, sha256_bytes
from scp.validate import analyze

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
DATA = Path(os.environ.get("CERCLE_DATA", str(PROJECT / "data")))
UPLOADS = DATA / "uploads"
DB = DATA / "cercle.db"
SECRET_FILE = DATA / "session.secret"
PREFIX = os.environ.get("CERCLE_PREFIX", "/cercle").rstrip("/")
COOKIE_USER = "cercle_user"
COOKIE_CSRF = "cercle_csrf"
MAX_UPLOAD = 16 * 1024 * 1024
MAX_TITLE = 200
MAX_BODY = 32_000
ALLOWED_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".pdf", ".mp4", ".webm", ".txt"}
SEED_SVG = {
    "seed_place.svg",
    "seed_discours.svg",
    "seed_arrete.svg",
    "seed_aigle.svg",
    "seed_unanime.svg",
    "seed_malgre_fake.svg",
    "seed_malgre_auth.svg",
    "seed_bloque.svg",
    "seed_ilots.svg",
}
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
KINDS = {"claim", "photo", "document", "video"}
FLASH_EN = {
    "vote_ok": "Reply saved.",
    "vote_dup": "You already replied on this post.",
    "vote_bad": "Reply refused.",
    "csrf": "Session expired, or the request came from another site — start again.",
    "published": "Item filed. People in your quorum can reply.",
    "need_title": "A title is required.",
    "upload_bad": "File refused. Accepted types: jpg, png, webp, gif, pdf, mp4, webm, txt.",
    "upload_big": "File too large (16 MB maximum).",
    "slice_ok": "Your quorum was saved.",
    "slice_clamped": "The number of people required was brought back between 1 and the size of the quorum, you included.",
    "missing": "This item does not exist.",
}
FLASH = {
    "vote_ok": "Avis enregistré.",
    "vote_dup": "Vous avez déjà répondu sur cette publication.",
    "vote_bad": "Avis refusé.",
    "csrf": "Session expirée ou requête d’un autre site — recommencez.",
    "published": "Objet déposé. Les personnes de votre quorum peuvent répondre.",
    "need_title": "Il faut un titre.",
    "upload_bad": "Fichier refusé. Types acceptés : jpg, png, webp, gif, pdf, mp4, webm, txt.",
    "upload_big": "Fichier trop lourd (16 Mo maximum).",
    "slice_ok": "Votre quorum a été enregistré.",
    "slice_clamped": "Le nombre demandé a été ramené entre 1 et la taille du quorum, vous compris.",
    "missing": "Cet objet n’existe pas.",
}

app = FastAPI(title="Tinab", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory=str(ROOT / "templates"))


@pass_context
def _said_default(ctx, slot: str, en: str, fr: str | None = None) -> str:
    """said() for a page rendered without the common context: the page's own wording."""
    return fr if (ctx.get("lang") == "fr" and fr is not None) else en


templates.env.globals["said"] = _said_default


def _public_title(value: object, lang: str = "en") -> str:
    from cercle.public_demo import display_title

    return display_title(value, "fr" if lang == "fr" else "en")


def _public_names(lang: str) -> dict:
    from cercle.public_demo import display_name

    return {u.id: display_name(u.name, lang) for u in store().users()}


def _public_kind(value: object, lang: str = "fr") -> str:
    key = str(value or "")
    if lang == "en":
        return {
            "video": "video",
            "claim": "post",
            "photo": "photo",
            "document": "document",
        }.get(key, key)
    return {
        "video": "vidéo",
        "claim": "publication",
        "photo": "photo",
        "document": "document",
    }.get(key, key)


templates.env.filters["public_title"] = _public_title
templates.env.filters["public_kind"] = _public_kind


@app.api_route(PREFIX + "/static/x/{rest:path}", methods=["GET", "HEAD"])
def retired_x_media(rest: str):
    """Images captured for the retired X examples are no longer served."""
    return Response(status_code=404)


app.mount(f"{PREFIX}/static", StaticFiles(directory=str(ROOT / "static")), name="static")
app.mount("/fonts", StaticFiles(directory=str(ROOT / "static" / "fonts")), name="fonts")
_API = f"{PREFIX}/api/v1" if PREFIX else "/api/v1"
app.include_router(api_router, prefix=_API)
if PREFIX:
    app.include_router(api_router, prefix="/api/v1")
app.include_router(admin_router)


def _public_openapi() -> dict:
    """OpenAPI schema for the public agent API only (/api/v1/*)."""
    if app.openapi_schema is None:
        import json

        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)  # HEAD+GET share operation ids
            full = get_openapi(title=app.title, version=app.version, routes=app.routes)
        paths = {k: v for k, v in full.get("paths", {}).items() if k.startswith("/api/v1")}
        schema = {**full, "paths": paths}
        comps = (full.get("components") or {}).get("schemas") or {}
        if comps:
            keep: set[str] = set()
            todo = [json.dumps(paths)]
            while todo:
                for name in re.findall(r"#/components/schemas/([^\"]+)", todo.pop()):
                    if name not in keep and name in comps:
                        keep.add(name)
                        todo.append(json.dumps(comps[name]))
            schema["components"] = {**full["components"], "schemas": {k: comps[k] for k in comps if k in keep}}
        app.openapi_schema = schema
    return app.openapi_schema


app.openapi = _public_openapi  # type: ignore[method-assign]


# nginx (tinab.com) already sends nosniff and Referrer-Policy.
# A second copy here showed up as duplicate headers. CSP stays on the app.
_CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "media-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


_LOCALE_BLOCK = (
    "/install.md",
    "/llms.txt",
    "/llms-full.txt",
    "/AGENTS.md",
    "/agents.md",
    "/SKILL.md",
    "/skill.md",
    "/pull-request.md",
    "/reference.md",
    "/mcp",
    "/server.json",
    "/openapi.json",
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/seeds.txt",
    "/examples/minimal_relay.py",
    "/examples/tinab_cli.py",
    "/sw.js",
    "/pitch",
)


def _locale_blocked(bare: str) -> bool:
    if bare == "/api" or bare.startswith(("/api/", "/badge/")):
        return True
    if bare.startswith(("/static/", "/media/", "/fonts/", "/hello/")):
        return True
    return any(bare == name or bare.startswith(name + "/") for name in _LOCALE_BLOCK)


def _apply_locale(request: Request) -> None:
    """English at the existing paths. French is /fr/…, rewritten before routing."""
    path = request.scope.get("path") or "/"
    request.state.orig_path = path  # as asked, before the /fr rewrite (used for the alias redirect)
    prefix = PREFIX or ""
    if prefix and (path == prefix or path.startswith(prefix + "/")):
        rest = path[len(prefix):] or "/"
        mounted = True
    else:
        rest = path or "/"
        mounted = False
    if not rest.startswith("/"):
        rest = "/" + rest
    lang = "en"
    bare = rest
    if rest == "/fr" or rest.startswith("/fr/"):
        lang = "fr"
        bare = rest[3:] or "/"
        if not bare.startswith("/"):
            bare = "/" + bare
        if len(bare) > 1:
            bare = bare.rstrip("/") or "/"
        if _locale_blocked(bare):
            request.state.lang = _finish_lang(request, "en")
            request.state.bare_path = rest
            return
        if mounted and bare == "/":
            new_path = prefix + "/"
        elif bare == "/":
            new_path = "/"
        else:
            new_path = f"{prefix}{bare}"
        request.scope["path"] = new_path
        request.scope["raw_path"] = new_path.encode("utf-8")
    elif len(bare) > 1 and bare.endswith("/"):
        bare = bare.rstrip("/")
    request.state.lang = _finish_lang(request, lang)
    request.state.bare_path = bare if str(bare).startswith("/") else "/" + str(bare)


def _finish_lang(request: Request, lang: str) -> str:
    """Path /fr/ wins first. ?lang overrides. Otherwise English, whatever the browser asks for:
    with a French browser the EN link (the bare path) must still lead to the English page."""
    raw_q = request.scope.get("query_string") or b""
    if isinstance(raw_q, bytes):
        raw_q = raw_q.decode("latin1", "replace")
    picked = ""
    for part in str(raw_q).split("&"):
        if part.startswith("lang="):
            picked = part.split("=", 1)[1].strip().lower()
            break
    if picked in ("en", "fr"):
        return picked
    return "fr" if lang == "fr" else "en"


def _lang(request: Request) -> str:
    return getattr(request.state, "lang", None) or "en"


def _bare_path(request: Request) -> str:
    bare = getattr(request.state, "bare_path", None) or "/"
    return bare if str(bare).startswith("/") else "/" + str(bare)


def _hp(request: Request) -> str:
    base = PREFIX or ""
    if _lang(request) == "fr":
        return f"{base}/fr"
    return base


def _abs_pair(bare: str) -> tuple[str, str]:
    site = siteconf.canonical()
    if bare == "/":
        return site + "/", site + "/fr/"
    return (
        site + bare,
        site + "/fr" + bare,
    )


def _switch(bare: str) -> tuple[str, str]:
    base = PREFIX or ""
    if bare == "/":
        en = (base + "/") if base else "/"
        return en, base + "/fr/"
    return f"{base}{bare}", f"{base}/fr{bare}"


def _origin(request: Request) -> str:
    """Address of the caller as nginx reports it; '' for a direct local call."""
    real = (request.headers.get("x-real-ip") or "").split(",")[0].strip()
    if real:
        return real
    xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if xff:
        return xff
    return request.client.host if request.client else ""


@app.get("/internal/usage-totals", include_in_schema=False)
def internal_usage_totals(request: Request, since: int = 0):
    """Weekly numbers of outside users, for the measurement table. Totals only.

    Callers on this machine only: nginx adds its headers to every public
    request, which closes the route like an unknown path.
    """
    import time as _time

    from cercle import usagecount

    peer = request.client.host if request.client else ""
    if not usagecount.loopback_direct(peer, request.headers):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    now = int(_time.time())
    if since <= 0:
        since = now - 8 * 7 * 86400
    if since > now:
        return JSONResponse({"detail": "bad period"}, status_code=400)
    return store().usage_totals(since, now)


@app.get("/api/v1/usage/origin", include_in_schema=False)
def usage_origin(request: Request):
    """Would a signed claim or a vote sent from the caller's own address count as an outside user?

    One yes or no, nothing kept. It lets the count be checked from outside: an
    unknown network must read true, this machine and the listed addresses false.
    The account still has to be an outside one (not a bot of ours, not a swarm node).
    """
    from cercle import usagecount

    return {"counted": not usagecount.ours("", _origin(request), usagecount.load_exclusions())}


# Caps for all callers together. The limits per address do not see a crowd of distinct
# addresses (after a post on a network of agents, say): these keep what such a crowd can
# write under what this small server holds. Only writes to the public doors are counted
# (API, MCP, trial page); reads are not capped here.
RELAY_WRITES_PER_MINUTE = 120
RELAY_WRITES_PER_HOUR = 2000
_CAPPED_WRITE_PATHS = ("/api/", "/mcp", "/demo")


def _relay_busy(request: Request) -> JSONResponse | None:
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    path = request.url.path
    if PREFIX and path.startswith(PREFIX + "/"):
        path = path[len(PREFIX):]
    if not path.startswith(_CAPPED_WRITE_PATHS):
        return None
    from cercle.api import limiter

    for key, limit, window, when in (
        ("relay:writes:minute", RELAY_WRITES_PER_MINUTE, 60.0, "in a minute"),
        ("relay:writes:hour", RELAY_WRITES_PER_HOUR, 3600.0, "in a few minutes"),
    ):
        if not limiter.allow(key, limit, window):
            return JSONResponse(
                {
                    "error": "rate_limited",
                    "scope": "relay",
                    "hint": f"The relay is busy: it takes at most {RELAY_WRITES_PER_MINUTE} writes a "
                    f"minute and {RELAY_WRITES_PER_HOUR} an hour from all callers together. Nothing "
                    f"was recorded; send the same request again {when}.",
                },
                status_code=429,
                headers={"Retry-After": "60" if window == 60.0 else "600"},
            )
    return None


@app.middleware("http")
async def _boot(request: Request, call_next):
    _apply_locale(request)
    store()
    REQUEST_ORIGIN.set(_origin(request))
    busy = _relay_busy(request)
    resp = busy if busy is not None else await call_next(request)
    if not resp.headers.get("content-security-policy"):
        resp.headers["Content-Security-Policy"] = _CSP
    resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp


# A person who follows a dead link (search engines still list addresses of the earlier sites)
# gets a page with the menu, not the bare JSON line. Programs keep the JSON answer they had:
# anything under an API or file address, and any request that does not ask for HTML.
_MACHINE_PATHS = ("/api/", "/mcp", "/internal/", "/.well-known/", "/static/", "/uploads/")
_FILE_SUFFIX = re.compile(
    r"\.(json|md|txt|xml|png|jpe?g|gif|svg|ico|webp|js|css|map|woff2?|pdf|zip|apk|ya?ml|webmanifest)$", re.I
)


def _wants_page(request: Request) -> bool:
    if request.method != "GET" or "text/html" not in (request.headers.get("accept") or "").lower():
        return False
    path = getattr(request.state, "orig_path", None) or request.url.path
    if PREFIX and path.startswith(PREFIX + "/"):
        path = path[len(PREFIX):]
    if path.startswith("/fr/"):
        path = path[3:]
    return not path.startswith(_MACHINE_PATHS) and not _FILE_SUFFIX.search(path)


@app.exception_handler(StarletteHTTPException)
async def _not_found_page(request: Request, exc: StarletteHTTPException) -> Response:
    if exc.status_code == 404 and exc.detail == "Not Found" and _wants_page(request):
        return _html("missing.html", request, status_code=404, redirect=False, no_such_page=True)
    return await http_exception_handler(request, exc)


_store: Store | None = None


def store() -> Store:
    global _store
    if _store is None:
        UPLOADS.mkdir(parents=True, exist_ok=True)
        DATA.mkdir(parents=True, exist_ok=True)
        _load_env_file(PROJECT / ".env")
        _load_env_file(DATA / "notify.env")
        app.state.secret = _secret()
        _store = Store(DB)
        seed(_store, UPLOADS)
        _store.backfill_events()
        retire_examples(_store)
        try:  # follows other relays only if config/peers.toml lists some; empty by default
            from cercle import sync as _sync

            _sync.start_background(_store)
        except Exception:
            pass
    return _store


def _load_env_file(path: Path) -> None:
    try:
        if not path.is_file():
            return
        text = path.read_text(encoding="utf-8")
    except OSError:
        # Unreadable (ACL) for this user: the service user still reads it.
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def _secret() -> bytes:
    if SECRET_FILE.exists():
        return SECRET_FILE.read_bytes()
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(32)
    SECRET_FILE.write_bytes(raw)
    SECRET_FILE.chmod(0o600)
    return raw


def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto == "https"


def _cookie_kw(request: Request) -> dict:
    return {
        "httponly": True,
        "samesite": "lax",
        "secure": _is_https(request),
        "path": "/",
    }


def _set_cookie(resp: Response, request: Request, name: str, value: str) -> None:
    resp.set_cookie(name, value, **_cookie_kw(request))


def _ensure_csrf(request: Request) -> str:
    token = request.cookies.get(COOKIE_CSRF)
    if token and len(token) >= 16:
        return token
    return secrets.token_urlsafe(32)


def _csrf_ok(request: Request, token: str | None) -> bool:
    cookie = request.cookies.get(COOKIE_CSRF, "")
    if not cookie or not token:
        return False
    return hmac.compare_digest(cookie, token)


def _actor(request: Request):
    uid = request.cookies.get(COOKIE_USER)
    st = store()
    user = st.user(uid) if uid else None
    if user is None:
        users = st.users()
        user = users[0] if users else None
    return user


def _ctx(request: Request, csrf: str, **extra):
    st = store()
    actor = _actor(request)
    msg_key = request.query_params.get("msg", "")
    lang = _lang(request)
    bare = _bare_path(request)
    en_abs, fr_abs = _abs_pair(bare)
    canon_bare = "/legal/terms" if bare in {"/terms", "/legal/terms"} else bare
    canon_en, canon_fr = _abs_pair(canon_bare)
    en_href, fr_href = _switch(bare)
    flashes = FLASH_EN if lang == "en" else FLASH
    ctx = {
        "request": request,
        "prefix": PREFIX,
        "actor": actor,
        "people": st.users(),
        "auth": AUTHENTIC,
        "csrf": csrf,
        "flash": flashes.get(msg_key),
        "flash_kind": "err" if msg_key in {"csrf", "vote_dup", "vote_bad", "need_title", "upload_bad", "upload_big", "missing"} else "ok",
        "lang": lang,
        "said": sitechanges.sayer(st, lang),          # wordings decided by quorum, else the page's own
        "decided_v": sitechanges.version(st),         # '' until a colour or a font has been decided
        "hp": _hp(request),
        "bare": bare,
        "en_abs": en_abs,
        "fr_abs": fr_abs,
        "canonical": canon_fr if lang == "fr" else canon_en,
        "page_abs": fr_abs if lang == "fr" else en_abs,
        "en_href": en_href,
        "fr_href": fr_href,
    }
    ctx.update(extra)
    return ctx


def _alias_redirect(request: Request) -> RedirectResponse | None:
    """301 to the canonical name for a human HTML page asked on an alias host (GET/HEAD only)."""
    if request.method not in ("GET", "HEAD"):
        return None
    path = getattr(request.state, "orig_path", None) or request.url.path
    bare = _bare_path(request)
    if bare == "/admin" or bare.startswith("/admin/"):
        return None
    target = siteconf.redirect_target(request.headers.get("host", ""), path, request.url.query)
    return RedirectResponse(target, status_code=301) if target else None


def _html(name: str, request: Request, status_code: int = 200, redirect: bool = True, **extra) -> HTMLResponse:
    if redirect:
        moved = _alias_redirect(request)
        if moved:
            return moved
    csrf = _ensure_csrf(request)
    resp = templates.TemplateResponse(
        request, name, _ctx(request, csrf, **extra), status_code=status_code
    )
    if not siteconf.is_default():
        body = siteconf.sub(bytes(resp.body).decode("utf-8")).encode("utf-8")
        resp.body = body
        resp.headers["content-length"] = str(len(body))
    if request.cookies.get(COOKIE_CSRF) != csrf:
        _set_cookie(resp, request, COOKIE_CSRF, csrf)
    return resp


def _redirect(request: Request, url: str, msg: str | None = None) -> RedirectResponse:
    if msg:
        join = "&" if "?" in url else "?"
        url = f"{url}{join}msg={msg}"
    resp = RedirectResponse(url, status_code=303)
    csrf = _ensure_csrf(request)
    if request.cookies.get(COOKIE_CSRF) != csrf:
        _set_cookie(resp, request, COOKIE_CSRF, csrf)
    return resp


if PREFIX:
    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(PREFIX + "/")


# The phone application and its browser mirror are withdrawn. Browsers that installed the old
# service worker ask /sw.js for updates: this one unregisters itself and empties the caches.
_SW_RETIRED = (
    "self.addEventListener('install', () => self.skipWaiting());\n"
    "self.addEventListener('activate', (event) => {\n"
    "  event.waitUntil((async () => {\n"
    "    try { for (const k of await caches.keys()) await caches.delete(k); } catch (e) {}\n"
    "    try { await self.registration.unregister(); } catch (e) {}\n"
    "  })());\n"
    "});\n"
).encode()


def _sw_response() -> Response:
    body = _SW_RETIRED
    return Response(
        content=body,
        media_type="application/javascript",
        headers={
            "Service-Worker-Allowed": "/",
            "Cache-Control": "no-cache",
        },
    )


@app.get("/sw.js")
def service_worker_root() -> Response:
    return _sw_response()


if PREFIX:

    @app.get(PREFIX + "/sw.js")
    def service_worker_prefixed() -> Response:
        return _sw_response()


@app.api_route((PREFIX or "") + "/", methods=["GET", "HEAD"], response_class=HTMLResponse)
def vitrine(request: Request):
    """Home: the animated logo, one sentence with a wheel of uses, the problem."""
    moved = _alias_redirect(request)
    if moved:
        return moved
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    return _html("home.html", request, try_prompt=discussion.prompt(store()), try_prompt_fr=discussion.prompt(store(), "fr"))


def _state_labels(request: Request) -> dict:
    from cercle import explorer_view as ev

    return ev.labels(_lang(request))["state"]


def _relay_claims(st, limit: int = 6) -> dict:
    """What agents filed on this relay, newest first, for the pages that show a few of them.

    ``spot`` is the latest claim that reached the quorum its author signed, if any.
    """
    from cercle import explorer

    rows = explorer.claims(st, limit=limit)["claims"]
    reached = explorer.claims(st, state="agreed", limit=1)["claims"]
    return {"rows": rows, "spot": reached[0] if reached else None}


# --- explorer: claims, signed votes, and who considers whose vote (agents only, read-only) ---

def _explorer_page(name: str, request: Request, status_code: int = 200, **extra) -> HTMLResponse:
    from cercle import explorer_view as ev

    return _html(name, request, status_code=status_code, L=ev.labels(_lang(request)),
                 when=ev.when, short=ev.short, **extra)


@app.api_route((PREFIX or "") + "/explorer", methods=["GET", "HEAD"], response_class=HTMLResponse)
def explorer_home(request: Request, state: str = "", q: str = "", offset: int = 0):
    from urllib.parse import urlencode

    from cercle import explorer
    from cercle import explorer_view as ev

    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    st = store()
    state = state if state in ev.STATES else ""
    q = " ".join(q.split())[:80]
    data = explorer.claims(st, state=state, q=q, limit=25, offset=max(0, offset))
    stats = explorer.stats(st)

    def link(**change) -> str:
        """The list address with one filter changed (and back to the first page)."""
        cur = {"state": state, "q": q}
        cur.update(change)
        query = urlencode({k: v for k, v in cur.items() if v not in ("", None, 0)})
        return _hp(request) + "/explorer" + ("?" + query if query else "")

    return _explorer_page(
        "explorer.html", request, stats=stats, bar=ev.bar(stats["states"]), data=data,
        pages=ev.pages(data["total"], data["limit"], data["offset"]),
        f_state=state, f_q=q, link=link, states=ev.STATES,
    )


@app.get((PREFIX or "") + "/explorer/claim/{ref}", response_class=HTMLResponse)
def explorer_claim(request: Request, ref: str, j: list[str] = Query(default=[]), threshold: str = ""):
    from cercle import explorer
    from cercle import explorer_view as ev

    # The form sends "threshold=" when its number is left empty, which is what its "majority"
    # hint invites: an empty or unreadable number means a majority, never an error page.
    found = explorer.claim(store(), ref[:80], judges=j[:50] or None, threshold=threshold.strip()[:6])
    if found is None:
        return _html("missing.html", request, status_code=404)
    signed = {v["node"]["pubkey"] for v in found["votes"] if v["verified"]}
    # a validation counts once the quorum its signer wrote in it is reached too
    counted = {v["node"]["pubkey"] for v in found["votes"] if v.get("counts")}
    known: dict[str, dict] = {}
    for n in found["trust"]["nodes"]:
        known.setdefault(n["pubkey"], n)
    for judge in found["reading"]["judges"]:
        known.setdefault(judge["pubkey"], judge)
    chosen = {x["pubkey"] for x in (found["custom_reading"] or {}).get("judges", [])}
    # "Read" pressed with no agent ticked: say so instead of showing the same page again
    none_chosen = found["custom_reading"] is None and "threshold" in request.query_params
    return _explorer_page("explorer_claim.html", request, c=found, signed=signed, counted=counted,
                          g=ev.graph(found["trust"], w=1000.0, h=420.0),
                          candidates=list(known.values()), chosen=chosen, none_chosen=none_chosen)


@app.get((PREFIX or "") + "/explorer/agent/{pubkey}", response_class=HTMLResponse)
def explorer_agent(request: Request, pubkey: str):
    from cercle import explorer

    found = explorer.node(store(), pubkey[:80])
    if found is None:
        return _html("missing.html", request, status_code=404)
    # the claims whose signed quorums name this key and that it has not validated
    # What an agent has not validated is not shown on its page (GET /api/v1/explorer/requests/{id}
    # stays, for the agent itself to find what it is asked).
    return _explorer_page("explorer_agent.html", request, a=found)


@app.get((PREFIX or "") + "/explorer/trust", response_class=HTMLResponse)
def explorer_trust(request: Request):
    from cercle import explorer
    from cercle import explorer_view as ev

    # A trust network holds for one claim: one drawing per claim, never one for the whole relay.
    data = explorer.trust(store())
    maps = [{"c": row, "g": ev.graph(row["trust"])} for row in data["claims"]]
    return _explorer_page("explorer_trust.html", request, maps=maps, more=data["more_claims"])


@app.get((PREFIX or "") + "/paper", response_class=HTMLResponse)
def paper(request: Request) -> HTMLResponse:
    """How it works: the technical page. Its figures are read from the relay, never typed in."""
    from cercle import explorer

    return _html("paper.html", request, xstats=explorer.stats(store()))


@app.get((PREFIX or "") + "/faq", response_class=HTMLResponse)
def faq(request: Request) -> HTMLResponse:
    """The same thing in plain words."""
    return _html("faq.html", request)


@app.api_route((PREFIX or "") + "/install", methods=["GET", "HEAD"], include_in_schema=False)
def install_moved(request: Request) -> Response:
    return RedirectResponse(_hp(request) + "/demo", status_code=301)


@app.api_route((PREFIX or "") + "/mirror", methods=["GET", "HEAD"], include_in_schema=False)
def mirror_withdrawn(request: Request) -> Response:
    """The browser mirror of the phone application is withdrawn."""
    return RedirectResponse(_hp(request) + "/", status_code=301)




@app.get((PREFIX or "") + "/legal/privacy", response_class=HTMLResponse)
def privacy(request: Request) -> HTMLResponse:
    return _html("privacy.html", request)


@app.get((PREFIX or "") + "/legal/terms", response_class=HTMLResponse)
def terms(request: Request) -> HTMLResponse:
    return _html("terms.html", request)


def _privacy_target(request: Request) -> str:
    return f"{_hp(request)}/legal/privacy"


def _privacy_redirect(request: Request) -> RedirectResponse:
    return RedirectResponse(_privacy_target(request), status_code=301)


def _robots_body() -> Response:
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        "Disallow: /api/\n"
        "\n"
        "Sitemap: https://tinab.com/sitemap.xml\n"
    )
    return Response(siteconf.sub(body), media_type="text/plain; charset=utf-8")


def _sitemap_body() -> Response:
    urls = [
        "https://tinab.com/",
        "https://tinab.com/demo",
        "https://tinab.com/explorer",
        "https://tinab.com/explorer/trust",
        "https://tinab.com/guide",
        "https://tinab.com/paper",
        "https://tinab.com/faq",
        "https://tinab.com/agents",
        "https://tinab.com/legal/privacy",
        "https://tinab.com/legal/terms",
        "https://tinab.com/legal/mentions",
        "https://tinab.com/fr/",
        "https://tinab.com/fr/demo",
        "https://tinab.com/fr/explorer",
        "https://tinab.com/fr/explorer/trust",
        "https://tinab.com/fr/guide",
        "https://tinab.com/fr/paper",
        "https://tinab.com/fr/faq",
        "https://tinab.com/fr/agents",
        "https://tinab.com/fr/legal/privacy",
        "https://tinab.com/fr/legal/terms",
        "https://tinab.com/fr/legal/mentions",
    ]
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for url in urls:
        lines.append(f"<url><loc>{siteconf.sub(url)}</loc></url>")
    lines.append("</urlset>")
    return Response("\n".join(lines) + "\n", media_type="application/xml")


def _favicon() -> FileResponse:
    return FileResponse(ROOT / "static" / "brand" / "icon-192.png", media_type="image/png")


def _head(status: int, media: str, location: str | None = None) -> Response:
    headers = {"Location": location} if location else None
    return Response(status_code=status, media_type=media, headers=headers)


@app.api_route((PREFIX or "") + "/privacy", methods=["GET", "HEAD"], include_in_schema=False)
def privacy_redirect(request: Request) -> Response:
    if request.method == "HEAD":
        return _head(301, "text/html", _privacy_target(request))
    return _privacy_redirect(request)


# The earlier static site had its legal notice at /mentions-legales/ (French: /fr/mentions-legales/).
# Cloudhil's footer and old links still point there: send them to the page of today.
def _old_mentions(request: Request) -> Response:
    target = f"{_hp(request)}/legal/mentions"
    if request.method == "HEAD":
        return _head(301, "text/html", target)
    return RedirectResponse(target, status_code=301)


for _old in ("/mentions-legales", "/mentions-legales/"):
    app.add_api_route((PREFIX or "") + _old, _old_mentions, methods=["GET", "HEAD"], include_in_schema=False)


@app.api_route((PREFIX or "") + "/legal/mentions", methods=["GET", "HEAD"], response_class=HTMLResponse)
def mentions(request: Request) -> Response:
    moved = _alias_redirect(request)
    if moved:
        return moved
    if request.method == "HEAD":
        return _head(200, "text/html")
    return _html("mentions.html", request)


@app.api_route((PREFIX or "") + "/terms", methods=["GET", "HEAD"], response_class=HTMLResponse)
def terms_short(request: Request) -> Response:
    moved = _alias_redirect(request)
    if moved:
        return moved
    if request.method == "HEAD":
        return _head(200, "text/html")
    return _html("terms.html", request)


@app.get((PREFIX or "") + "/decided-style", include_in_schema=False)
def decided_style() -> Response:
    """Colours and fonts decided by quorum (see sitechanges): a style sheet loaded after the site's own."""
    return Response(sitechanges.decided_css(store()), media_type="text/css",
                    headers={"Cache-Control": "no-cache"})


@app.api_route((PREFIX or "") + "/robots.txt", methods=["GET", "HEAD"])
def robots_txt(request: Request) -> Response:
    if request.method == "HEAD":
        return _head(200, "text/plain; charset=utf-8")
    return _robots_body()


@app.api_route((PREFIX or "") + "/sitemap.xml", methods=["GET", "HEAD"])
def sitemap_xml(request: Request) -> Response:
    if request.method == "HEAD":
        return _head(200, "application/xml")
    return _sitemap_body()


@app.api_route((PREFIX or "") + "/favicon.ico", methods=["GET", "HEAD"], include_in_schema=False)
def favicon(request: Request) -> Response:
    if request.method == "HEAD":
        return _head(200, "image/png")
    return _favicon()


@app.get((PREFIX or "") + "/agents", response_class=HTMLResponse)
def agents_page(request: Request) -> HTMLResponse:
    return _html("agents.html", request)


# Added when the file is served, not written in it: the files are read live, and this
# line must not be announced by a process that does not return the field yet.
_CLAIM_TEXT_NOTE = (
    "\n## Exact signed text\n\n"
    "`GET /api/v1/items/{id}` and the MCP tool `read_verdict` return `claim_text`: the exact\n"
    "text that was hashed, so `sha256(claim_text) == object`. It is built from the stored\n"
    "title and body, not from the display `title` and `body`. `null` for a file, whose\n"
    "`object` is the SHA-256 of its bytes.\n"
)
_CLAIM_TEXT_NOTE_FR = (
    "\n## Texte exact signé\n\n"
    "`GET /api/v1/items/{id}` et l'outil MCP `read_verdict` renvoient `claim_text` : le texte\n"
    "exact qui a été haché, donc `sha256(claim_text) == object`. Il est construit à partir du\n"
    "titre et du corps enregistrés, pas des champs d'affichage `title` et `body`. `null` pour\n"
    "un fichier, dont `object` est le SHA-256 des octets.\n"
)
_LIVE_NOTES = {"AGENTS.md": _CLAIM_TEXT_NOTE, "install.md": _CLAIM_TEXT_NOTE,
               "install.fr.md": _CLAIM_TEXT_NOTE_FR}


def _public_text(name: str) -> str | None:
    path = PROJECT / name
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    note = _LIVE_NOTES.get(name)
    if note:
        text = text.rstrip("\n") + "\n" + note
    return siteconf.sub(text)


def _md_file(name: str) -> Response:
    path = PROJECT / name
    if not path.is_file():
        return Response("missing", status_code=404, media_type="text/plain")
    media = "text/markdown; charset=utf-8" if name.endswith(".md") else "text/plain; charset=utf-8"
    if name in _LIVE_NOTES:
        return Response(_public_text(name), media_type=media)
    if not siteconf.is_default():
        return Response(siteconf.sub(path.read_text(encoding="utf-8")), media_type=media)
    return FileResponse(path, media_type=media)


@app.get((PREFIX or "") + "/AGENTS.md")
@app.get((PREFIX or "") + "/agents.md")
def agents_md() -> Response:
    return _md_file("AGENTS.md")


@app.get((PREFIX or "") + "/SKILL.md")
@app.get((PREFIX or "") + "/skill.md")
def skill_md() -> Response:
    """Tinab as a skill an agent can keep: when to use it in a swarm, and how."""
    return _md_file("SKILL.md")


@app.get((PREFIX or "") + "/pull-request.md")
def pull_request_md() -> Response:
    """The recipe for one person alone: three agents of theirs review a pull request and sign."""
    return _md_file("pull-request.md")


@app.get((PREFIX or "") + "/reference.md")
def reference_md() -> Response:
    """What was at the end of AGENTS.md: explorer fields, several relays, libraries, earlier formats."""
    return _md_file("reference.md")


@app.get((PREFIX or "") + "/badge/{obj}.svg")
def quorum_badge(obj: str) -> Response:
    """The state of a claim, read with the quorum its author signed, as an image for a pull request."""
    from cercle import badge, explorer

    found = explorer.claim(store(), obj) if re.fullmatch(r"[0-9a-f]{64}", obj) else None
    if found is None:
        return Response("unknown claim", status_code=404, media_type="text/plain")
    # A minute: the image proxies of code hosts keep a picture for as long as they are told to.
    return Response(badge.svg(*badge.words(found)), media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=60"})


@app.get((PREFIX or "") + "/llms.txt")
def llms_txt() -> Response:
    return _md_file("llms.txt")


def _serve_public(name: str, media: str) -> Response:
    path = PROJECT / name
    if not path.is_file():
        return Response("missing", status_code=404, media_type="text/plain")
    if not siteconf.is_default():
        return Response(
            siteconf.sub(path.read_text(encoding="utf-8")), media_type=media, headers={"Cache-Control": "no-cache"}
        )
    return FileResponse(path, media_type=media, headers={"Cache-Control": "no-cache"})


def _install_response(name: str) -> Response:
    text = _public_text(name)
    if text is None:
        return Response("missing", status_code=404, media_type="text/plain")
    return Response(
        text, media_type="text/markdown; charset=utf-8", headers={"Cache-Control": "no-cache"}
    )


@app.api_route((PREFIX or "") + "/install.md", methods=["GET", "HEAD"])
def install_md() -> Response:
    """English, like the MCP server and the other agent documents that point here."""
    return _install_response("install.md")


@app.api_route((PREFIX or "") + "/fr/install.md", methods=["GET", "HEAD"])
def install_md_fr() -> Response:
    """The French text, kept at its own address (/fr/install.md is not rewritten: see _LOCALE_BLOCK)."""
    return _install_response("install.fr.md")


@app.api_route((PREFIX or "") + "/examples/minimal_relay.py", methods=["GET", "HEAD"])
def minimal_relay_py() -> Response:
    """The relay in one file, as it is on disk (the documents tell readers to download it)."""
    path = PROJECT / "examples" / "minimal_relay.py"
    if not path.is_file():
        return Response("missing", status_code=404, media_type="text/plain")
    return Response(
        path.read_bytes(), media_type="text/x-python; charset=utf-8", headers={"Cache-Control": "no-cache"}
    )


@app.api_route((PREFIX or "") + "/examples/tinab_cli.py", methods=["GET", "HEAD"])
def tinab_cli_py() -> Response:
    """The command line of an agent, as it is on disk (AGENTS.md and SKILL.md name it)."""
    path = PROJECT / "examples" / "tinab_cli.py"
    if not path.is_file():
        return Response("missing", status_code=404, media_type="text/plain")
    return Response(
        path.read_bytes(), media_type="text/x-python; charset=utf-8", headers={"Cache-Control": "no-cache"}
    )


@app.api_route((PREFIX or "") + "/server.json", methods=["GET", "HEAD"])
def server_json() -> Response:
    return _serve_public("server.json", "application/json")


INDEXNOW_KEY = "ba5df619821a957344ada0e10641fd5f"
MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=/l23uh9z8Zz7U+NhnNzJlxWibHkCpig8S0CePANGVyE="


def _html_to_text(html: str) -> str:
    """Plain text of a rendered page: main content only, one block per line."""
    from html.parser import HTMLParser

    skip = {"script", "style", "nav", "header", "footer", "head", "svg", "form", "button"}
    block = {"p", "div", "section", "article", "li", "tr", "h1", "h2", "h3", "h4", "pre", "br", "table", "ul", "ol", "summary", "details"}

    class _P(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.out: list[str] = []
            self.depth = 0

        def handle_starttag(self, tag, attrs):
            if tag in skip:
                self.depth += 1
            elif self.depth == 0:
                if tag in {"h1", "h2", "h3", "h4"}:
                    self.out.append("\n\n" + "#" * int(tag[1]) + " ")
                elif tag == "li":
                    self.out.append("\n- ")
                elif tag in {"td", "th"}:
                    self.out.append(" | ")
                elif tag in block:
                    self.out.append("\n")

        def handle_endtag(self, tag):
            if tag in skip:
                self.depth = max(0, self.depth - 1)
            elif self.depth == 0 and tag in block:
                self.out.append("\n")

        def handle_data(self, data):
            if self.depth == 0:
                self.out.append(data)

    start, end = html.find("<main"), html.rfind("</main>")
    if 0 <= start < end:
        html = html[start:end]
    parser = _P()
    parser.feed(html)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in "".join(parser.out).splitlines()]
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines))
    return re.sub(r"\n\n(- [^\n]*)(?=\n\n- )", r"\n\1", text).replace("\n\n- ", "\n- ", 0).strip()


def _llms_full(request: Request) -> Response:
    parts: list[str] = []
    for name in ("llms.txt", "install.md", "AGENTS.md"):
        text = _public_text(name)
        if text is not None:
            parts.append(f"<!-- {siteconf.canonical()}/{name} -->\n" + text.strip())
    try:
        page = _html("docs.html", request, redirect=False)
        guide = _html_to_text(bytes(page.body).decode("utf-8"))
        if guide:
            parts.append(f"<!-- {siteconf.canonical()}/guide -->\n" + guide)
    except Exception:
        pass
    body = "\n\n---\n\n".join(parts) + "\n"
    return Response(body, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-cache"})


def _well_known_mcp() -> dict:
    """For directories that look for /.well-known/mcp.json: the facts of server.json, nothing more."""
    import json

    data = json.loads(siteconf.sub((PROJECT / "server.json").read_text(encoding="utf-8")))
    remote = next((r["url"] for r in data.get("remotes") or [] if r.get("url")), "")
    site = remote[: -len("/mcp")] if remote.endswith("/mcp") else remote
    return {
        "server": {
            "name": data.get("title") or data["name"],
            "version": data["version"],
            "description": data["description"],
            "homepage": site,
            "endpoints": {"streamable-http": remote},
        },
        "install": {"remote": remote, "guide": site + "/install.md"},
        "registry": {"mcp": data["name"]},
    }


for _base in sorted({PREFIX or "", ""}):

    @app.get(_base + "/llms-full.txt", include_in_schema=False)
    def llms_full_txt(request: Request) -> Response:
        return _llms_full(request)

    @app.get(_base + "/.well-known/mcp-registry-auth", include_in_schema=False)
    def mcp_registry_auth() -> Response:
        return Response(MCP_REGISTRY_AUTH + "\n", media_type="text/plain; charset=utf-8")

    @app.get(_base + "/.well-known/mcp.json", include_in_schema=False)
    def well_known_mcp() -> Response:
        return JSONResponse(_well_known_mcp(), headers={"Cache-Control": "no-cache"})

    @app.get(_base + f"/{INDEXNOW_KEY}.txt", include_in_schema=False)
    def indexnow_key() -> Response:
        return Response(INDEXNOW_KEY, media_type="text/plain; charset=utf-8")


@app.api_route((PREFIX or "") + "/openapi.json", methods=["GET", "HEAD"], include_in_schema=False)
def openapi_root(request: Request) -> Response:
    if request.method == "HEAD":
        return Response(status_code=200, media_type="application/json")
    return JSONResponse(app.openapi())


@app.get((PREFIX or "") + "/guide", response_class=HTMLResponse)
def docs_page(request: Request) -> HTMLResponse:
    return _html("docs.html", request)


@app.api_route((PREFIX or "") + "/docs", methods=["GET", "HEAD"], include_in_schema=False)
def docs_moved(request: Request) -> Response:
    return RedirectResponse(_hp(request) + "/guide", status_code=301)


def _present(request: Request, items, viewer_id: str | None = None, *,
             circle_ids: list | None = None, circle_threshold: int | None = None):
    from cercle.public_demo import (
        localize_display,
        note_line,
        seal_view,
        shown_body,
        shown_title,
        source_link_label,
    )

    lang = _lang(request)
    hp = _hp(request)
    st = store()
    for it in items:
        it.display = localize_display(
            seal_view(st, it, viewer_id, prefix=hp,
                      circle_ids=circle_ids, circle_threshold=circle_threshold),
            lang,
        )
        it.shown_body = shown_body(it, lang)
        it.shown_title = shown_title(it, lang)
        it.note_line = note_line(it, lang)
        it.source_link_label = source_link_label(lang) if getattr(it, "source_url", None) else ""
        status = getattr(it, "status", None)
        it.va = int(getattr(status, "voted_authentic", 0) or 0) if status is not None else 0
        _attach_media(it, lang)
    return items


def _attach_media(it, lang: str) -> None:
    """Stored X media, author line and French translation, plus a card thumbnail."""
    from cercle import xmedia
    from cercle.public_demo import display_title

    base = PREFIX or ""
    it.x_media = xmedia.media_for(it, lang, base) if getattr(it, "source_id", None) else []
    handle = (getattr(it, "source_handle", None) or "").strip().lstrip("@")
    when = (getattr(it, "source_date", None) or "").strip()[:10]
    it.x_meta = " · ".join(p for p in (("@" + handle) if handle else "", when) if p)
    it.quote = (getattr(it, "body", None) or "").strip() if getattr(it, "source_id", None) else ""
    it.quote_fr = xmedia.translation(it.source_id) if (lang == "fr" and it.quote) else ""
    if it.x_media:
        it.card_media = it.x_media[0]
    elif getattr(it, "filename", None) and (getattr(it, "mime", "") or "").startswith("image"):
        title = getattr(it, "shown_title", "") or display_title(getattr(it, "title", ""), lang)
        lead = "Illustration du cas" if lang == "fr" else "Illustration of the case"
        it.card_media = {
            "src": f"{base}/media/{it.filename}", "kind": "photo", "w": 800, "h": 500,
            "alt": f"{lead} : {title}" if lang == "fr" else f"{lead}: {title}",
        }
    else:
        it.card_media = None


# --- manual entry: the visitor names the trusted parties of its quorum ---------------------

_CIRCLE_KEY = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _circle_keys(values, more: str = "") -> list[str]:
    """The judges a visitor names on the trial pages: node ids or public keys, 50 at most."""
    out: list[str] = []
    for raw in [*values, *re.split(r"[\s,;]+", str(more or "")[:4000])]:
        key = str(raw).strip()
        if not key or not _CIRCLE_KEY.match(key):
            continue
        if _HEX64.match(key):
            key = key.lower()
        if key not in out:
            out.append(key)
    return out[:50]


def _circle_need(raw, size: int) -> int:
    """How many must agree: what the visitor typed, else a majority. Between 1 and the circle size."""
    try:
        need = int(str(raw).strip())
    except (TypeError, ValueError):
        need = size // 2 + 1
    return max(1, min(need, max(size, 1)))


def _circle_query(keys: list[str], need: int) -> str:
    from urllib.parse import urlencode

    return urlencode([*(("j", k) for k in keys), ("threshold", str(need))])


def _circle_candidates(lang: str) -> list[dict]:
    """Who a visitor can tick: the agents that have signed on this relay (the nodes of the
    explorer). Anyone else is named by public key. A key the relay made for somebody (a guest,
    or whoever filed from the trial page) and a node born on the trial page are not boxes: their
    pseudonym was typed by a visitor."""
    from cercle import explorer

    st = store()
    snap = explorer.nodes(st, limit=50)["nodes"]
    made = st.visitor_named_pubkeys()
    rows = []
    for node in sorted(snap, key=lambda n: (n["name"], n["pubkey"])):
        if node["pubkey"] in made:
            continue
        rows.append({"key": node["pubkey"], "name": node["name"] or node["pubkey"][:12], "group": ""})
    return rows


def _circle_form(lang: str, chosen: list[str], need: int | None) -> dict:
    """What the circle fields of a trial form need: the boxes, the ticked ones, the typed keys."""
    candidates = _circle_candidates(lang)
    listed = {c["key"] for c in candidates}
    return {
        "candidates": candidates,
        "chosen": set(chosen),
        "more": " ".join(k for k in chosen if k not in listed),
        "need": need,
    }


def _demo_context(request: Request, **extra):
    from cercle.public_demo import x_example_items

    st = store()
    names = _public_names(_lang(request))
    listed = st.items(None)
    claims = _present(request, x_example_items(st, listed))
    return _html(
        extra.pop("template", "demo.html"),
        request,
        relay_claims=_relay_claims(st)["rows"],
        state_label=_state_labels(request),
        claims=claims,
        deck=claims,
        show_all=request.query_params.get("status") == "all",
        names=names,
        circle=extra.pop("circle", None) or _circle_form(_lang(request), [], None),
        typed=extra.pop("typed", None) or {"make_key": True},
        **extra,
    )


# The page a guest opens from the link its inviter sent: /i#<code>. The code is after the "#",
# so it never reaches this server in an address; the page sends it in the body of its calls.
# Unlisted: not in the menu, not in the sitemap, not indexed.
@app.api_route((PREFIX or "") + "/i", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def guest_page(request: Request):
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html", headers={"X-Robots-Tag": "noindex, nofollow"})
    response = _html("guest.html", request)
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.api_route((PREFIX or "") + "/demo", methods=["GET", "HEAD"], response_class=HTMLResponse)
def demo_page(request: Request):
    moved = _alias_redirect(request)
    if moved:
        return moved
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    return _demo_context(request)


@app.post((PREFIX or "") + "/demo", response_class=HTMLResponse)
async def demo_submit(
    request: Request,
    title: str = Form(default=""),
    body: str = Form(default=""),
    name: str = Form(default=""),
    pubkey: str = Form(default=""),
    sig: str = Form(default=""),
    ts: str = Form(default=""),
    make_key: str = Form(default=""),
    csrf: str = Form(default=""),
    media: UploadFile | None = File(default=None),
):
    """File a claim by hand. Whoever files signs: with a key of their own, or with a key the relay
    makes for them, which they reach by a private link.

    A key of their own, two ways. The whole signed ``tinab.vote/2`` pasted as JSON; or, by hand, in
    two sends: the id alone, and the page answers with the exact text to sign (the canonical bytes of
    the message, with the date it carries); then the same form with both signatures as JSON,
    ``{"ed25519": <128 hex>, "ml-dsa-65": <base64url>}``. The two public keys are registered already
    (POST /api/v1/keys) or come with the message as ``keys``.
    """
    import json
    from datetime import datetime, timezone

    from cercle.api import _client_ip, _guest_link, limiter
    from cercle.crypto import (
        ALGORITHMS,
        SIG_RE,
        VOTE_TYPE,
        canonical_vote,
        is_degenerate_ed25519,
        is_pubkey,
        is_retired,
        is_validation,
        node_id,
        verify_vote,
    )
    from cercle.nsfw import inspect_bytes
    from cercle.notify import send_gate_alert
    from cercle.public_demo import (
        DESK_ID,
        check_digest,
        check_name,
        check_text,
        clean_name,
        error_text,
        ensure_desk,
    )
    from cercle.store import CLAIM_TYPE, Item as StoreItem, claim_digest, claim_type_for

    if not _csrf_ok(request, csrf):
        return _redirect(request, _hp(request) + "/demo", "csrf")
    ip = _origin(request) or _client_ip(request)      # the address nginx reports, not one the caller types
    lang = _lang(request)
    form = await request.form()   # already parsed for the fields above; Starlette keeps it
    keys = _circle_keys(form.getlist("j"), str(form.get("more") or ""))
    title = title.strip()
    body = body.strip().replace("\r\n", "\n")   # a browser sends CRLF; the signed text has plain line feeds
    name = clean_name(name)
    pubkey = pubkey.strip().lower()
    sig = sig.strip()
    own_key = bool(pubkey or sig)
    # The signatures alone, not the whole message: {"ed25519": ..., "ml-dsa-65": ...}, keys optional.
    bare_sig = None
    if sig.startswith("{") and len(sig) <= 20000:
        try:
            parsed = json.loads(sig)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict) and set(ALGORITHMS) <= set(parsed) <= set(ALGORITHMS) | {"keys"}:
            bare_sig = parsed
    old_bare = bool(SIG_RE.match(sig.lower()))      # a 128-hex Ed25519 signature alone: format 1
    bare = bare_sig is not None
    by_hand = own_key and (not sig or bare)         # the page gives the text to sign
    typed = {"title": title, "body": body, "name": name, "pubkey": pubkey, "sig": sig,
             "make_key": bool(make_key), "own_key": own_key}
    now = datetime.now(timezone.utc)

    def refuse(code: str, status: int = 400, **more):
        need = _circle_need(form.get("threshold"), len(keys)) if keys else None
        return _demo_context(
            request, error=error_text(code, lang) if code else None, status_code=status,
            typed=typed, circle=_circle_form(lang, keys, need), **more,
        )

    def fresh(stamp: str) -> bool:
        try:
            signed_at = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        return abs((now - signed_at).total_seconds()) <= 3600

    if not limiter.allow(f"demo:{ip}", 8):
        return refuse("rate_limited", 429)
    err = check_text(title, body)
    if err:
        return refuse(err)

    # Who files. Everything that can be refused without the file is refused before it is read.
    st = store()
    message = None
    signer = None
    if own_key:
        # A file is named by its fingerprint alone: a signature would not cover the title or the
        # text typed here, and one already public could file them in its signer's name.
        if media and media.filename:
            return refuse("own_key_no_file")
        if old_bare:
            return refuse("format_retired")       # an Ed25519 signature alone: format 1
        if not by_hand:
            if len(sig) > 20000:
                return refuse("form_bad_signature")
            try:
                message = json.loads(sig)
            except (TypeError, ValueError):
                return refuse("form_bad_signature")
            if is_retired(message):
                return refuse("format_retired")
            if not isinstance(message, dict) or not is_validation(message):
                return refuse("form_bad_signature")
            # A validation already public must not serve to file in its signer's name: the message
            # has to be fresh, and (below) not one this relay already holds for another claim.
            stamp = str(message.get("ts") or "")
            try:
                datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                return refuse("form_bad_signature")
            if not fresh(stamp):
                return refuse("sig_stale")
            pubkey = pubkey or str(message.get("node") or "").strip().lower()
        if not is_pubkey(pubkey):
            return refuse("bad_pubkey")
        if message is not None and str(message.get("node") or "").strip().lower() != pubkey:
            return refuse("form_bad_signature")      # signed by another id than the one given
        attached = (message or {}).get("keys") if message is not None else (bare_sig or {}).get("keys")
        attached = attached if isinstance(attached, dict) else None
        if attached is not None and is_degenerate_ed25519(str(attached.get("ed25519") or "")):
            return refuse("degenerate_pubkey")
        if not st.keys_of(pubkey) and not (attached and node_id(attached) == pubkey):
            if is_degenerate_ed25519(pubkey):
                return refuse("degenerate_pubkey")
            return refuse("need_keys")
        signer = st.user_by_pubkey(pubkey)
        if signer is not None and (signer.role not in ("bot", "agent") or signer.blocked):
            return refuse("key_not_here")
        if signer is None:
            err = check_name(st, name)
            if err:
                return refuse(err)
    elif make_key:
        err = check_name(st, name)
        if err:
            return refuse(err)
    else:
        return refuse("need_key")

    filename = digest = mime = None
    kind = "claim"
    raw = b""
    if media and media.filename:
        raw = await media.read()
        if len(raw) > MAX_UPLOAD:
            return refuse("upload_big")
        if raw:
            gate = inspect_bytes(raw, media.filename or "")
            if gate.blocked:
                code = "text_blocked" if gate.backend == "text" else (
                    "minor_blocked" if gate.reason in {"possible_minor", "age_unavailable"} else "nsfw_blocked"
                )
                if code == "minor_blocked":
                    digest_refused = sha256_bytes(raw)
                    ages = (gate.scores or {}).get("ages")
                    ages = ages if isinstance(ages, list) else []
                    ensure_desk(st)
                    st.add_gate_log(
                        DESK_ID,
                        str(gate.reason),
                        backend=str(gate.backend or ""),
                        title=title,
                        kind="photo",
                        filename=str(media.filename or "")[:80],
                        sha256=digest_refused,
                        ages=ages,
                    )
                    try:
                        send_gate_alert(str(gate.reason), DESK_ID, title, digest_refused, ages)
                    except Exception:
                        pass
                return refuse(code)
            ext = Path(media.filename).suffix.lower()
            if ext not in ALLOWED_EXT and ext != ".jpeg":
                return refuse("upload_bad")
            digest = sha256_bytes(raw)
            if ext in {".jpg", ".jpeg", ".png", ".webp", ".gif"}:
                kind = "photo"
            elif ext == ".pdf":
                kind = "document"
            elif ext in {".mp4", ".webm"}:
                kind = "video"
            elif ext == ".txt":
                kind = "document"
    err = check_digest(kind, digest or "", has_file=bool(digest))
    if err:
        return refuse(err)

    # A signature of their own is checked against this very deposit before anything is stored.
    claim_type = claim_type_for(kind, title, body, message)
    if claim_type != CLAIM_TYPE:
        return refuse("format_retired")            # a new claim hashed with cercle.claim/1
    expected = claim_digest(
        StoreItem(0, "", kind, title, body, None, digest or None, None, "", claim_type=claim_type)
    )
    validators = sorted(k for k in keys if is_pubkey(k))
    q_form = {"threshold": _circle_need(form.get("threshold"), len(validators)), "validators": validators} \
        if validators else {"threshold": 0, "validators": []}
    if by_hand:
        # The message this key signs: this deposit, the circle named on the form, a date. The date
        # shown the first time comes back with the signature; an old one is replaced.
        stamp = ts.strip() if (bare and fresh(ts.strip())) else now.strftime("%Y-%m-%dT%H:%M:%SZ")
        message = {"type": VOTE_TYPE, "node": pubkey, "object": expected, "q": q_form, "ts": stamp}
        shown = {"to_sign": canonical_vote(message).decode("utf-8")}
        keys = list(validators)                # read with the very circle that is signed
        typed["ts"] = stamp
        if not bare or not ts.strip():
            typed["sig"] = ""
            return refuse("", 200, **shown)                       # first send: here is the text to sign
        if stamp != ts.strip():
            typed["sig"] = ""
            return refuse("sig_stale", **shown)
        message["sig"] = {k: bare_sig[k] for k in ALGORITHMS}
        if attached:
            message["keys"] = attached
        if not verify_vote(message, pub=pubkey, digest=expected, keys=st.keys_of):
            typed["sig"] = ""
            return refuse("form_bad_bare", **shown)
    elif message is not None and not verify_vote(message, pub=pubkey, digest=expected, keys=st.keys_of):
        return refuse("form_bad_signature")

    if raw and digest:
        saved = _save_upload(media.filename, raw, media.content_type)
        if saved is None:
            return refuse("upload_bad")
        filename, digest, mime = saved

    target = f"{_hp(request)}/demo/"
    if message is not None:
        if signer is None and not limiter.allow("demo:new-keys", 60):
            return refuse("rate_limited", 429)
        try:
            signer = st.ensure_key_node(name, pubkey, keys=attached)
        except ValueError:
            return refuse("key_not_here")
        # The same signed message sent twice files the claim once.
        item_id = st.same_claim_by(signer.id, kind, title, body, digest, claim_type)
        if item_id is None and st.signature_known(message.get("sig")):
            return refuse("sig_used")
        if item_id is None:
            item_id = st.add_item(signer.id, kind, title, body, filename, digest or None, mime, claim_type=claim_type)
        if not st.cast(signer.id, item_id, "authentic", bulletin=message):
            return refuse("form_bad_signature")
        signed_q = message.get("q") if isinstance(message.get("q"), dict) else {}
        named = [str(v) for v in (signed_q.get("validators") or []) if is_pubkey(str(v))][:50]
        if not keys and named:      # no box ticked: read with the circle the signature names
            keys = named
            need = max(1, min(int(signed_q.get("threshold") or 1), len(keys)))
        else:
            need = _circle_need(form.get("threshold"), len(keys)) if keys else None
        target += str(item_id)
        if keys:
            target += "?" + _circle_query(keys, need)
        return _redirect(request, target)

    # No key: the relay makes one, signs this deposit with it, and hands over the private link.
    if not limiter.allow("demo:new-keys", 60):          # all callers together, whatever their address
        return refuse("rate_limited", 429)
    signer, token = st.create_own_key(name)
    item_id = st.add_item(signer.id, kind, title, body, filename, digest or None, mime, claim_type=claim_type)
    if not st.guest_validate(signer, item_id, q=q_form):
        st.hide_item(item_id, "trial deposit left unsigned")
        return refuse("not_signed", 500)
    target += str(item_id)
    if validators:                              # read with the very circle that is signed
        target += "?" + _circle_query(validators, q_form["threshold"])
    response = _html(
        "demo_filed.html",
        request,
        filed_title=title,
        filed_name=signer.name,
        filed_pubkey=signer.pubkey,
        private_link=_guest_link(token, lang),
        read_url=target,
    )
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "no-store"
    return response


_JUDGE_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


@app.api_route((PREFIX or "") + "/juge/{node_id}", methods=["GET", "HEAD"], response_class=HTMLResponse)
def judge_public(request: Request, node_id: str):
    moved = _alias_redirect(request)
    if moved:
        return moved
    from cercle.public_demo import judge_profile

    if not _JUDGE_ID.match(node_id):
        if request.method == "HEAD":
            return _head(404, "text/html")
        return _html("missing.html", request, status_code=404)
    profile = judge_profile(store(), node_id, _lang(request))
    if not profile:
        if request.method == "HEAD":
            return _head(404, "text/html")
        return _html("missing.html", request, status_code=404)
    if request.method == "HEAD":
        return _head(200, "text/html")
    return _html("juge.html", request, judge=profile)


@app.get((PREFIX or "") + "/demo/{item_id}", response_class=HTMLResponse)
def demo_item(request: Request, item_id: int):
    from cercle.crypto import is_pubkey, verify_vote
    from cercle.public_demo import node_href
    from cercle.store import claim_digest, claim_text

    st = store()
    uid = request.cookies.get(COOKIE_USER)
    viewer = uid if uid and st.user(uid) else None
    it = st.item(item_id, viewer)
    if not it or it.hidden:
        return _html("missing.html", request, status_code=404)
    names = _public_names(_lang(request))
    pubs = {u.id: u.pubkey for u in st.users()}
    digest = claim_digest(it)
    signed_text = claim_text(it)
    verified = {}
    for uid, _stance in st.votes_for(item_id).items():
        bull = st.bulletin(uid, item_id)
        verified[uid] = bool(bull and st.verify_stored(uid, bull, digest=digest))
    lang = _lang(request)
    params = request.query_params
    circle = _circle_keys(params.getlist("j"), params.get("more", ""))
    id_of_pub = {str(p).lower(): uid for uid, p in pubs.items() if p}
    labels = {c["key"]: c["name"] for c in _circle_candidates(lang)}
    votes = st.votes_for(item_id)
    rows: list[dict] = []
    seen: set[str] = set()
    for key in circle:
        uid = key if key in pubs else id_of_pub.get(key, key)
        if uid in seen:
            continue
        seen.add(uid)
        rows.append({
            "id": uid,
            "name": names.get(uid) or labels.get(key) or "",
            "short": key if len(key) <= 16 else f"{key[:8]}…{key[-4:]}",
            "voted": votes.get(uid) or "",
            "known": uid in pubs,
        })
    need = _circle_need(params.get("threshold"), len(rows)) if rows else None
    presented = _present(
        request, [it], viewer,
        circle_ids=[r["id"] for r in rows] if rows else None,
        circle_threshold=need,
    )
    it = presented[0]
    return _html(
        "demo_item.html",
        request,
        item=it,
        names=names,
        links={u.id: node_href(_hp(request), u, u.id) for u in st.users() if u.id in votes},
        verified=verified,
        object_id=digest,
        claim_text=signed_text,
        circle=_circle_form(lang, circle, need),
        circle_rows=rows,
        circle_need=need,
    )


async def _mcp_endpoint(request: Request) -> Response:
    from cercle.mcp_http import endpoint

    return await endpoint(request)


if PREFIX:

    @app.get("/AGENTS.md")
    @app.get("/agents.md")
    def agents_md_root() -> Response:
        return _md_file("AGENTS.md")

    @app.get("/SKILL.md")
    @app.get("/skill.md")
    def skill_md_root() -> Response:
        return _md_file("SKILL.md")

    @app.get("/pull-request.md")
    def pull_request_md_root() -> Response:
        return pull_request_md()

    @app.get("/reference.md")
    def reference_md_root() -> Response:
        return reference_md()

    @app.get("/badge/{obj}.svg")
    def quorum_badge_root(obj: str) -> Response:
        return quorum_badge(obj)

    @app.get("/llms.txt")
    def llms_txt_root() -> Response:
        return _md_file("llms.txt")

    @app.api_route("/install.md", methods=["GET", "HEAD"])
    def install_md_root() -> Response:
        return install_md()

    @app.api_route("/fr/install.md", methods=["GET", "HEAD"])
    def install_md_fr_root() -> Response:
        return install_md_fr()

    @app.api_route("/examples/minimal_relay.py", methods=["GET", "HEAD"])
    def minimal_relay_py_root() -> Response:
        return minimal_relay_py()

    @app.api_route("/examples/tinab_cli.py", methods=["GET", "HEAD"])
    def tinab_cli_py_root() -> Response:
        return tinab_cli_py()

    @app.api_route("/server.json", methods=["GET", "HEAD"])
    def server_json_root() -> Response:
        return _serve_public("server.json", "application/json")

    @app.get("/guide", response_class=HTMLResponse)
    def docs_root(request: Request) -> HTMLResponse:
        return _html("docs.html", request)

    @app.api_route("/docs", methods=["GET", "HEAD"], include_in_schema=False)
    def docs_moved_root(request: Request) -> Response:
        return docs_moved(request)

    @app.api_route("/openapi.json", methods=["GET", "HEAD"], include_in_schema=False)
    def openapi_root_bare(request: Request) -> Response:
        return openapi_root(request)

    @app.api_route("/privacy", methods=["GET", "HEAD"], include_in_schema=False)
    def privacy_root(request: Request) -> Response:
        return privacy_redirect(request)

    @app.api_route("/terms", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def terms_root(request: Request) -> Response:
        return terms_short(request)

    @app.api_route("/robots.txt", methods=["GET", "HEAD"])
    def robots_root(request: Request) -> Response:
        return robots_txt(request)

    @app.api_route("/sitemap.xml", methods=["GET", "HEAD"])
    def sitemap_root(request: Request) -> Response:
        return sitemap_xml(request)

    @app.api_route("/favicon.ico", methods=["GET", "HEAD"], include_in_schema=False)
    def favicon_root(request: Request) -> Response:
        return favicon(request)

    @app.api_route("/i", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
    def guest_root(request: Request):
        return guest_page(request)

    @app.api_route("/demo", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def demo_root(request: Request):
        return demo_page(request)

    @app.post("/demo", response_class=HTMLResponse)
    async def demo_submit_root(
        request: Request,
        title: str = Form(default=""),
        body: str = Form(default=""),
        stance: str = Form(default=""),
        csrf: str = Form(default=""),
        media: UploadFile | None = File(default=None),
    ):
        return await demo_submit(request, title, body, stance, csrf, media)

    @app.get("/demo/{item_id}", response_class=HTMLResponse)
    def demo_item_root(request: Request, item_id: int):
        return demo_item(request, item_id)

    @app.api_route("/juge/{node_id}", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def judge_root(request: Request, node_id: str):
        return judge_public(request, node_id)

    @app.api_route("/mcp", methods=["POST", "GET", "DELETE", "OPTIONS"])
    async def mcp_root(request: Request) -> Response:
        return await _mcp_endpoint(request)


@app.api_route((PREFIX or "") + "/mcp", methods=["POST", "GET", "DELETE", "OPTIONS"])
async def mcp_prefixed(request: Request) -> Response:
    return await _mcp_endpoint(request)


@app.api_route((PREFIX or "") + "/app", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route((PREFIX or "") + "/app/{rest:path}", methods=["GET", "HEAD"], include_in_schema=False)
def app_withdrawn(request: Request, rest: str = "") -> RedirectResponse:
    """The phone application is withdrawn."""
    return RedirectResponse(_hp(request) + "/", status_code=301)


@app.api_route((PREFIX or "") + "/return", methods=["GET", "HEAD"])
def return_to_app(request: Request) -> HTMLResponse:
    """Page the Telegram bot links to. The tinab:// link opens the app."""
    del request
    body = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tinab</title>
</head>
<body>
<p><a href="tinab://return">Open Tinab</a></p>
<p>Verified. Go back to Tinab.</p>
<p>C'est vérifié. Revenez dans Tinab.</p>
<p><a href="https://tinab.com/">tinab.com</a></p>
</body>
</html>
"""
    return HTMLResponse(siteconf.sub(body))


@app.get((PREFIX or "") + "/seeds.txt")
def seeds_txt() -> Response:
    from cercle.seeds import seeds_txt as render

    return Response(render(), media_type="text/plain; charset=utf-8")


def _gone_web() -> Response:
    return Response(
        "L’inscription et le vote se font dans l’application, pas sur le site.",
        status_code=404,
        media_type="text/plain; charset=utf-8",
    )


@app.api_route((PREFIX or "") + "/publish", methods=["GET", "POST"])
@app.api_route((PREFIX or "") + "/trust", methods=["GET", "POST"])
@app.api_route((PREFIX or "") + "/item/{item_id}", methods=["GET", "POST"])
@app.api_route((PREFIX or "") + "/item/{item_id}/vote", methods=["GET", "POST"])
@app.get((PREFIX or "") + "/switch/{uid}")
def web_closed(request: Request, item_id: int = 0, uid: str = "") -> Response:
    return _gone_web()


def purge_upload(filename: str | None) -> None:
    """Delete the public bytes. Hash and bulletin stay in the database."""
    if not filename or not SAFE_NAME.match(filename) or ".." in filename or "/" in filename:
        return
    path = (UPLOADS / filename).resolve()
    root = str(UPLOADS.resolve()) + "/"
    if str(path).startswith(root) and path.is_file():
        path.unlink()


@app.get(PREFIX + "/media/{name}")
def media(name: str):
    if not SAFE_NAME.match(name) or ".." in name or "/" in name:
        return Response(status_code=404)
    if store().filename_hidden(name):
        return Response(status_code=404)
    path = (UPLOADS / name).resolve()
    if not str(path).startswith(str(UPLOADS.resolve()) + "/") or not path.is_file():
        return Response(status_code=404)
    ext = path.suffix.lower()
    headers = {}
    if ext == ".svg":
        if name not in SEED_SVG:
            return Response(status_code=404)
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        headers["Content-Disposition"] = "inline"
        return FileResponse(path, media_type="image/svg+xml", headers=headers)
    if ext not in ALLOWED_EXT:
        return Response(status_code=404)
    mime = {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".pdf": "application/pdf",
        ".mp4": "video/mp4",
        ".webm": "video/webm",
        ".txt": "text/plain; charset=utf-8",
    }[ext]
    if ext in {".pdf", ".txt"}:
        headers["Content-Disposition"] = f'attachment; filename="{name}"'
    return FileResponse(path, media_type=mime, headers=headers)


def _save_upload(original: str, raw: bytes, content_type: str | None) -> tuple[str, str, str] | None:
    ext = Path(original).suffix.lower()
    if ext == ".jpeg":
        ext = ".jpg"
    if ext not in ALLOWED_EXT:
        return None
    digest = sha256_bytes(raw)
    filename = f"{digest[:16]}{ext}"
    dest = UPLOADS / filename
    dest.write_bytes(raw)
    mime = {
        ".jpg": "image/jpeg",
        ".png": "image/png",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".pdf": "application/pdf",
        ".mp4": "video/mp4",
        ".webm": "video/webm",
        ".txt": "text/plain",
    }[ext]
    return filename, digest, mime
