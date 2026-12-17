"""Password-gated admin view of nodes, claims, votes, events."""

from __future__ import annotations

import hmac
import html
import os
import secrets
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from cercle.store import EXAMPLE_BOTS

router = APIRouter()
COOKIE = "cercle_admin"

SESSION_TTL = 12 * 3600  # seconds a login stays valid
MAX_FAILS = 5  # failed logins per IP before a lockout
LOCKOUT = 15 * 60  # seconds an IP stays locked out

_lock = threading.Lock()
_sessions: dict[str, float] = {}  # token -> expiry (monotonic)
_fails: dict[str, list[float]] = {}  # ip -> [failures, locked_until]


def reset_admin_state() -> None:
    """Drop every session and lockout (tests, or a forced logout)."""
    with _lock:
        _sessions.clear()
        _fails.clear()


def _login_ip(request: Request) -> str:
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        return real
    return request.client.host if request.client else "unknown"


def _locked(ip: str, now: float) -> bool:
    with _lock:
        entry = _fails.get(ip)
        if not entry:
            return False
        if entry[1] and now >= entry[1]:
            _fails.pop(ip, None)
            return False
        return bool(entry[1])


def _record_fail(ip: str, now: float) -> None:
    with _lock:
        entry = _fails.setdefault(ip, [0, 0.0])
        entry[0] += 1
        if entry[0] >= MAX_FAILS:
            entry[1] = now + LOCKOUT


def _new_session(now: float) -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        for old in [t for t, exp in _sessions.items() if exp <= now]:
            _sessions.pop(old, None)
        _sessions[token] = now + SESSION_TTL
    return token


def _secret_file() -> Path:
    from cercle import app as appmod

    return appmod.DATA / "admin.secret"


def admin_password() -> str:
    path = _secret_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    raw = secrets.token_urlsafe(18)
    path.write_text(raw + "\n", encoding="utf-8")
    path.chmod(0o600)
    return raw


def _ok(request: Request) -> bool:
    got = request.cookies.get(COOKIE, "")
    if not got:
        return False
    now = time.monotonic()
    with _lock:
        exp = _sessions.get(got)
        if exp is None:
            return False
        if exp <= now:
            _sessions.pop(got, None)
            return False
    return True


def _page(title: str, body: str) -> HTMLResponse:
    html = f"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{title} · admin Tinab</title>
    <style>
      body {{ font-family: Georgia, serif; background:#efe4cc; color:#1b2033; margin:0; padding:1.2rem; }}
      a {{ color:#1b2033; }}
      table {{ border-collapse: collapse; width:100%; background:#f7efdb; font-size:.9rem; }}
      th, td {{ border:1px solid #c9b896; padding:.35rem .45rem; text-align:left; vertical-align:top; }}
      th {{ font-variant: small-caps; }}
      nav {{ margin:0 0 1rem; }}
      code {{ font-size:.8rem; word-break:break-all; }}
      input {{ font: inherit; padding:.3rem; }}
    </style></head><body>
    <nav><a href="/admin">admin</a> ·
      <a href="/admin/nodes">nœuds</a> ·
      <a href="/admin/items">affirmations</a> ·
      <a href="/admin/votes">votes</a> ·
      <a href="/admin/events">messages</a> ·
      <a href="/admin/bots">bots</a> ·
      <a href="/admin/reports">signalements</a> ·
      <a href="/admin/gate">refus mineurs</a> ·
      <a href="/">site</a>
      <form method="post" action="/admin/logout" style="display:inline">
      <button type="submit">déconnexion</button></form></nav>
    <h1>{title}</h1>{body}</body></html>"""
    return HTMLResponse(html)


@router.get("/admin", response_class=HTMLResponse)
def admin_home(request: Request):
    if not _ok(request):
        return _page(
            "Connexion",
            """<form method="post" action="/admin/login">
            <label>Mot de passe</label><br>
            <input type="password" name="password" required>
            <button type="submit">Entrer</button>
            <p>Le mot de passe est dans <code>data/admin.secret</code> sur le serveur.</p>
            </form>""",
        )
    from cercle import app as appmod

    n, i = appmod.store().counts()
    gates = len(appmod.store().list_gate_log("open"))
    bots = ", ".join(b[1] for b in EXAMPLE_BOTS)
    return _page(
        "Tableau de bord",
        f"<p>{n} nœuds · {i} affirmations · {gates} refus mineurs ouverts.</p>"
        f"<p>Bots d’exemple : {bots}.</p>",
    )


@router.post("/admin/login")
def admin_login(request: Request, password: str = Form(...)):
    ip = _login_ip(request)
    now = time.monotonic()
    if _locked(ip, now):
        resp = _page("Connexion", "<p>Trop d’essais. Réessaie dans 15 minutes.</p>")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(LOCKOUT)
        return resp
    if not hmac.compare_digest(password.strip().encode(), admin_password().encode()):
        _record_fail(ip, now)
        return _page("Connexion", "<p>Mot de passe faux.</p>")
    with _lock:
        _fails.pop(ip, None)
    resp = RedirectResponse("/admin", status_code=303)
    resp.set_cookie(
        COOKIE,
        _new_session(now),
        max_age=SESSION_TTL,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return resp


@router.post("/admin/logout")
def admin_logout(request: Request):
    got = request.cookies.get(COOKIE, "")
    if got:
        with _lock:
            _sessions.pop(got, None)
    resp = RedirectResponse("/admin", status_code=303)
    resp.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return resp


def _need(request: Request):
    if not _ok(request):
        return RedirectResponse("/admin", status_code=303)
    return None


@router.get("/admin/nodes", response_class=HTMLResponse)
def admin_nodes(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    rows = "".join(
        f"<tr><td><code>{u.id}</code></td><td>{u.name}</td><td>{u.role}</td>"
        f"<td>{u.threshold}</td><td>{', '.join(u.trusted)}</td></tr>"
        for u in appmod.store().users()
    )
    return _page("Nœuds", f"<table><tr><th>id</th><th>nom</th><th>rôle</th><th>seuil</th><th>slice</th></tr>{rows}</table>")


@router.get("/admin/items", response_class=HTMLResponse)
def admin_items(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    rows = "".join(
        f"<tr><td>{it.id}</td><td>{it.author_id}</td><td>{it.kind}</td>"
        f"<td>{it.title}</td><td>{(it.status.majority_confirmed() if it.status else '')}</td></tr>"
        for it in appmod.store().items()
    )
    return _page("Affirmations", f"<table><tr><th>id</th><th>auteur</th><th>type</th><th>titre</th><th>sceau</th></tr>{rows}</table>")


@router.get("/admin/votes", response_class=HTMLResponse)
def admin_votes(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    rows = "".join(
        f"<tr><td>{v['user_id']}</td><td>{v['item_id']}</td><td>{v['stance']}</td>"
        f"<td><code>{v['bulletin']}</code></td></tr>"
        for v in appmod.store().all_votes()
    )
    return _page("Votes / bulletins", f"<table><tr><th>nœud</th><th>objet</th><th>voix</th><th>bulletin</th></tr>{rows}</table>")


@router.get("/admin/events", response_class=HTMLResponse)
def admin_events(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    evs = appmod.store().events_since(0, None, 500)
    rows = "".join(
        f"<tr><td>{e['id']}</td><td>{e['kind']}</td><td>{e['author_id']}</td>"
        f"<td>{e['item_id']}</td><td><code>{e['body']}</code></td></tr>"
        for e in evs
    )
    return _page("Messages (journal)", f"<table><tr><th>id</th><th>type</th><th>auteur</th><th>objet</th><th>corps</th></tr>{rows}</table>")


@router.get("/admin/bots", response_class=HTMLResponse)
def admin_bots(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    rows = "".join(
        f"<tr><td><code>{b['node_id']}</code></td><td>{b['name']}</td>"
        f"<td>{b['used']} / {b['quota']}</td><td>{b['period']}</td>"
        f"<td><form method='post' action='/admin/bots/quota'>"
        f"<input type='hidden' name='node_id' value='{b['node_id']}'>"
        f"<input name='quota' value='{b['quota']}' size='6'>"
        f"<button type='submit'>fixer</button></form></td></tr>"
        for b in appmod.store().list_bots()
    )
    body = (
        "<p>Les votes ne consomment rien. Le plafond est mensuel. "
        "Paiement hors bande : vous relevez le quota ici.</p>"
        f"<table><tr><th>nœud</th><th>nom</th><th>consommé</th><th>période</th><th>quota</th></tr>"
        f"{rows or '<tr><td colspan=5>aucun bot à clé</td></tr>'}</table>"
    )
    return _page("Bots / quota", body)


@router.post("/admin/bots/quota")
def admin_bots_quota(request: Request, node_id: str = Form(...), quota: str = Form(...)):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    try:
        n = int(quota)
    except ValueError:
        n = 0
    appmod.store().set_bot_quota(node_id, n)
    return RedirectResponse("/admin/bots", status_code=303)


@router.get("/admin/reports", response_class=HTMLResponse)
def admin_reports(request: Request):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    rows = []
    for r in appmod.store().list_reports("open"):
        it = appmod.store().item(r["item_id"])
        author = it.author_id if it else "?"
        hid = "oui" if it and it.hidden else "non"
        rows.append(
            "<tr>"
            f"<td>{r['id']}</td><td>{r['item_id']}</td><td><code>{author}</code></td>"
            f"<td>{r['reason']}</td><td><code>{r['reporter_id']}</code></td>"
            f"<td>{hid}</td>"
            f"<td><form method='post' action='/admin/reports/hide' style='display:inline'>"
            f"<input type='hidden' name='item_id' value='{r['item_id']}'>"
            f"<input type='hidden' name='reason' value='{r['reason']}'>"
            f"<button type='submit'>retirer fichier</button></form> "
            f"<form method='post' action='/admin/reports/block' style='display:inline'>"
            f"<input type='hidden' name='node_id' value='{author}'>"
            f"<button type='submit'>bloquer nœud</button></form> "
            f"<form method='post' action='/admin/reports/done' style='display:inline'>"
            f"<input type='hidden' name='report_id' value='{r['id']}'>"
            f"<button type='submit'>clos</button></form></td></tr>"
        )
    body = (
        "<p>Le fichier public est effacé. Le hash et les bulletins restent. "
        "Pas de filtre IA. Mineurs / illégal : retrait dès le signalement.</p>"
        "<table><tr><th>id</th><th>objet</th><th>auteur</th><th>motif</th>"
        "<th>par</th><th>retiré</th><th></th></tr>"
        f"{''.join(rows) or '<tr><td colspan=7>aucun ouvert</td></tr>'}</table>"
    )
    return _page("Signalements", body)


@router.post("/admin/reports/hide")
def admin_hide(request: Request, item_id: int = Form(...), reason: str = Form("other")):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    try:
        filename = appmod.store().hide_item(int(item_id), reason)
    except KeyError:
        filename = None
    appmod.purge_upload(filename)
    return RedirectResponse("/admin/reports", status_code=303)


@router.post("/admin/reports/block")
def admin_block(request: Request, node_id: str = Form(...)):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    appmod.store().set_blocked(node_id, True)
    return RedirectResponse("/admin/reports", status_code=303)


@router.post("/admin/reports/done")
def admin_report_done(request: Request, report_id: int = Form(...)):
    gate = _need(request)
    if gate:
        return gate
    from cercle import app as appmod

    appmod.store().close_report(int(report_id))
    return RedirectResponse("/admin/reports", status_code=303)


@router.get("/admin/gate", response_class=HTMLResponse)
def admin_gate(request: Request):
    locked = _need(request)
    if locked:
        return locked
    from cercle import app as appmod

    rows = []
    for r in appmod.store().list_gate_log("open"):
        ages = ", ".join(str(a) for a in (r.get("ages") or []))
        raw_node = r.get("node_id") or ""
        title = html.escape(r.get("title") or "")
        node_show = html.escape(raw_node)
        sha = html.escape(r.get("sha256") or "")
        reason = html.escape(r.get("reason") or "")
        node_attr = html.escape(raw_node, quote=True)
        rows.append(
            "<tr>"
            f"<td>{r['id']}</td><td><code>{node_show}</code></td>"
            f"<td>{reason}</td><td>{title}</td>"
            f"<td>{html.escape(ages)}</td>"
            f"<td><code>{sha}</code></td><td>{html.escape(r.get('created') or '')}</td>"
            f"<td><form method='post' action='/admin/gate/block' style='display:inline'>"
            f"<input type='hidden' name='node_id' value=\"{node_attr}\">"
            f"<button type='submit'>bloquer nœud</button></form> "
            f"<form method='post' action='/admin/gate/done' style='display:inline'>"
            f"<input type='hidden' name='log_id' value='{int(r['id'])}'>"
            f"<button type='submit'>clos</button></form></td></tr>"
        )
    body = (
        "<p>Refus automatiques <code>minor_blocked</code>. "
        "Le fichier n’est <strong>pas</strong> gardé — seulement hash, titre, âges, nœud. "
        "Revue humaine des faux positifs ; bloquer le nœud si besoin.</p>"
        "<table><tr><th>id</th><th>nœud</th><th>motif</th><th>titre</th>"
        "<th>âges</th><th>sha256</th><th>quand</th><th></th></tr>"
        f"{''.join(rows) or '<tr><td colspan=8>aucun ouvert</td></tr>'}</table>"
    )
    return _page("Refus mineurs", body)


@router.post("/admin/gate/done")
def admin_gate_done(request: Request, log_id: int = Form(...)):
    locked = _need(request)
    if locked:
        return locked
    from cercle import app as appmod

    appmod.store().close_gate_log(int(log_id))
    return RedirectResponse("/admin/gate", status_code=303)


@router.post("/admin/gate/block")
def admin_gate_block(request: Request, node_id: str = Form(...)):
    locked = _need(request)
    if locked:
        return locked
    from cercle import app as appmod

    appmod.store().set_blocked(node_id, True)
    return RedirectResponse("/admin/gate", status_code=303)
