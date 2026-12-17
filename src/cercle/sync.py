"""A relay can follow other relays: it pulls their public record and re-checks all of it.

The feed is the public explorer API of the peer (`/api/v1/explorer/claims`, then one
claim at a time). Nothing is trusted because the peer said so:

* the `object` of a claim is recomputed from kind, title and body (`tinab.claim/1`, or the
  earlier `cercle.claim/1` for a claim filed before 2026-12-08);
* every signed bulletin (`tinab.vote/2`) is verified with the existing code against that object
  and against the two public keys of its `node`, read from the peer (`/api/v1/keys/{id}`) and
  checked against the id, which is their hash. A message of format 1 (`tinab.vote/1`, or the
  earlier `cercle.vote/1`), signed with Ed25519 alone, is no longer taken as new: counted as
  refused and skipped;
* a refusal is not a message: one that a peer still serves is counted as refused and skipped;
* what fails is counted and skipped, the run goes on.

What is kept is created locally like any other agent claim and vote, so the explorer,
`read_verdict` and `GET /api/v1/items/{id}` show it. Nodes are created by public key
only, with no token and no quota. Nothing local is deleted or overwritten; votes are
final, so a local vote wins over a different one from the peer (counted as a conflict).
Imports are not local actions: they never reach the usage log.

    python3 -m cercle.sync --peer https://relay.example [--once] [--data DIR]

The service can run the same loop in the background from `config/peers.toml`
(empty by default: then nothing starts and nothing leaves the machine).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import threading
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from cercle.crypto import is_pubkey, is_retired, node_id, signed_fields, verify_vote, vote_stance
from cercle.engine import AUTHENTIC
from cercle.nsfw import inspect_text
from cercle.store import Item, claim_digest, claim_digests

log = logging.getLogger("cercle.sync")

PEERS_FILE = Path(__file__).resolve().parent.parent.parent / "config" / "peers.toml"
MIN_EVERY = 60
DEFAULT_EVERY = 600
PAGE = 100  # the explorer's own maximum
MAX_CLAIMS = 100_000  # listing guard
MAX_DETAILS = 500  # claims read in full per run; the rest waits for the next run
MAX_VOTES_PER_CLAIM = 2000
MAX_TITLE, MAX_BODY = 200, 32_000  # same limits as POST /items
MAX_ANSWER = 8_000_000
_HEX = re.compile(r"^[0-9a-f]{64}$")
_LOCAL_HOSTS = ("127.0.0.1", "localhost")


class _Net(Exception):
    """The peer could not be reached or answered with an error status."""


# --- peers -------------------------------------------------------------------

def peer_url_ok(url: str) -> bool:
    """https only; plain http only for a trial on this machine."""
    try:
        u = urlparse(url)
        host = u.hostname or ""
        u.port  # noqa: B018 - raises on a bad port
    except ValueError:
        return False
    if u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        return False
    return (u.scheme == "https" and bool(host)) or (u.scheme == "http" and host in _LOCAL_HOSTS)


def peers_path() -> Path:
    env = os.environ.get("CERCLE_PEERS", "").strip()
    return Path(env) if env else PEERS_FILE


def load_peers(path: Path | None = None) -> list[dict]:
    """[{url, every}] from the TOML file. Missing, empty or invalid file: nothing."""
    path = path or peers_path()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out: list[dict] = []
    for raw in data.get("peer", []) or []:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or "").strip().rstrip("/")
        if not peer_url_ok(url) or any(p["url"] == url for p in out):
            log.warning("sync: peer ignored (https only): %.80s", url)
            continue
        try:
            every = int(raw.get("every", DEFAULT_EVERY))
        except (TypeError, ValueError):
            every = DEFAULT_EVERY
        out.append({"url": url, "every": max(MIN_EVERY, every)})
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_call(base: str, timeout: int = 20):
    """call(method, path, body=None, headers=None) -> (status, json) over the network."""
    base = base.rstrip("/")
    opener = urllib.request.build_opener(_NoRedirect)

    def call(method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, method=method)
        req.add_header("accept", "application/json")
        req.add_header("user-agent", "tinab-sync/1")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status, raw = resp.status, resp.read(MAX_ANSWER)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(MAX_ANSWER)
        try:
            return status, json.loads(raw or b"null")
        except ValueError:
            return status, {"error": "not_json"}

    return call


# --- one run -----------------------------------------------------------------

def _label(value) -> str:
    """A display name from the peer: an unverified label, short, no control characters."""
    text = "".join(c for c in str(value or "") if c.isprintable()).strip()
    return text[:80] or "agent"


def _report(peer: str) -> dict:
    return {
        "peer": peer, "claims_seen": 0, "claims_new": 0, "claims_refused": 0, "claims_known": 0,
        "claims_skipped": 0, "votes_seen": 0, "votes_new": 0, "votes_refused": 0, "votes_known": 0, "votes_skipped": 0, "votes_conflicts": 0,
        "nodes_new": 0, "error": None,
    }


def _peer_keys(call, node: str, cache: dict) -> dict | None:
    """The two public keys of an id, from the peer, when they hash to it; None otherwise. A
    failure here skips one node, it does not end the run."""
    if node in cache:
        return cache[node]
    found = None
    if is_pubkey(node):
        try:
            status, out = call("GET", f"/api/v1/keys/{node}")
        except Exception:
            status, out = 0, None
        if status == 200 and isinstance(out, dict) and out.get("format") == 2:
            keys = out.get("keys")
            if node_id(keys) == node:
                found = keys
        elif status == 200 and isinstance(out, dict) and is_pubkey(str(out.get("now") or "")):
            cache[("now", node)] = str(out["now"])     # an id of format 1 that moved, per the peer
    cache[node] = found
    return found


def _author_now(store, call, node: str, cache: dict) -> tuple[str, dict] | None:
    """(id, keys) under which to file a claim whose author signed it with ``node``: ``node`` itself
    when it is of format 2, else the id of format 2 the peer says it moved to. The claim carries no
    signature of its own: the author's format-1 validation is refused like any other, and the
    later id is only where the copy is filed (display), never a signature for the earlier one."""
    keys = store.keys_of(node) or _peer_keys(call, node, cache)
    if keys:
        return node, keys
    now = cache.get(("now", node))
    if now:
        keys = store.keys_of(now) or _peer_keys(call, now, cache)
        if keys:
            return now, keys
    return None


def _get(call, path: str):
    try:
        status, out = call("GET", path)
    except Exception as exc:  # any transport failure ends the run
        raise _Net(f"network: {type(exc).__name__}") from None
    if status != 200 or not isinstance(out, dict):
        raise _Net(f"peer answered {status}")
    return out


def sync_from(store, base_url: str, call, *, max_details: int = MAX_DETAILS) -> dict:
    """Pull the public record of one peer into `store`. Returns a report; never raises."""
    base = str(base_url or "").rstrip("/")
    rep = _report(base)
    try:
        _run(store, base, call, rep, max_details)
    except _Net as exc:
        rep["error"] = str(exc)[:200]
    except Exception as exc:  # a bug or a full disk must not take the service down
        log.exception("sync: unexpected failure")
        rep["error"] = f"unexpected: {type(exc).__name__}"
    return rep


def _run(store, base: str, call, rep: dict, max_details: int) -> None:
    rep["_keys"] = {}           # keys read from the peer during this run
    rep["_call"] = call
    try:
        _run_pages(store, base, call, rep, max_details)
    finally:
        rep.pop("_keys", None)
        rep.pop("_call", None)


def _run_pages(store, base: str, call, rep: dict, max_details: int) -> None:
    rows: list = []
    offset = 0
    while offset < MAX_CLAIMS:
        page = _get(call, f"/api/v1/explorer/claims?order=asc&limit={PAGE}&offset={offset}")
        got = page.get("claims")
        if not isinstance(got, list):
            raise _Net("peer answer is not a claim list")
        rows.extend(got)
        offset += PAGE
        if len(got) < PAGE:
            break
    details = 0
    for row in rows:
        rep["claims_seen"] += 1
        try:
            obj = row["object"]
            # "validations" since 2026-12-08; an older peer still sends "agree" and "refuse"
            counted = int(row.get("validations", int(row.get("agree", 0)) + int(row.get("refuse", 0))))
            if not isinstance(obj, str) or not _HEX.match(obj):
                raise ValueError("object")
        except (KeyError, TypeError, ValueError, AttributeError):
            rep["claims_refused"] += 1
            continue
        if _is_example(row.get("author")):
            rep["claims_skipped"] += 1  # the peer's fictional seed agents are not copied
            continue
        if details >= max_details:
            continue  # the next run goes on from here
        try:
            if not _claim_changed(store, row, counted):
                rep["claims_known"] += 1
                continue
            details += 1
            try:
                detail = _get(call, f"/api/v1/explorer/claims/{obj}")
            except _Net as exc:
                if "404" not in str(exc):  # gone since the listing (hidden): skipped
                    raise
                rep["claims_refused"] += 1
                continue
            _one_claim(store, base, obj, counted, detail, rep)
        except _Net:
            raise
        except Exception:
            rep["claims_refused"] += 1


def _is_example(ref) -> bool:
    return isinstance(ref, dict) and ref.get("origin") == "example"


def _claim_changed(store, row: dict, counted: int) -> bool:
    """False when this claim was imported earlier and has no new verified vote on the peer."""
    kind, title = str(row.get("kind")), str(row.get("title"))
    for r in store.select(
        "SELECT id, body, claim_type FROM items WHERE kind=? AND title=? AND IFNULL(sha256,'')='' ORDER BY id",
        (kind, title),
    ):
        origin = store.claim_origin(int(r["id"]))
        digest = claim_digest(
            Item(0, "", kind, title, r["body"] or "", None, None, None, "", claim_type=r["claim_type"])
        )
        if origin and digest == row["object"] and origin[1] == counted:
            return False
    return True


def _one_claim(store, base: str, obj: str, counted: int, detail: dict, rep: dict) -> None:
    kind, title, body = detail.get("kind"), detail.get("title"), detail.get("body")
    author = detail.get("author")
    if _is_example(author):
        rep["claims_skipped"] += 1
        return
    if not (isinstance(kind, str) and isinstance(title, str) and isinstance(body, str)
            and isinstance(author, dict)):
        rep["claims_refused"] += 1
        return
    # The object names the text under one of the two first lines; keep the one that matches.
    claim_type = claim_digests(kind, title, body).get(obj)
    apub = str(author.get("pubkey") or "").lower()
    if (kind != "claim" or claim_type is None or detail.get("object") != obj or not is_pubkey(apub)
            or not title.strip() or len(title) > MAX_TITLE or len(body) > MAX_BODY
            or inspect_text(f"{title}\n{body}").blocked):
        rep["claims_refused"] += 1
        return
    found = store.find_claim(kind, title, body, claim_type)
    if found and found[1]:  # hidden here: a local decision, kept
        rep["claims_refused"] += 1
        return
    if found:
        item_id = found[0]
        rep["claims_known"] += 1  # the same text is already here: only its votes can be new
    else:
        existing = store.user_by_pubkey(apub)
        if existing and existing.role not in ("bot", "agent"):
            rep["claims_refused"] += 1  # that key belongs to a person here, not to an agent
            return
        found = _author_now(store, rep["_call"], apub, rep["_keys"])
        if not found:
            rep["claims_refused"] += 1  # an author of format 1 that never moved, or keys that do not hash
            return
        apub, keys = found
        existing = store.user_by_pubkey(apub)
        if existing and existing.role not in ("bot", "agent"):
            rep["claims_refused"] += 1
            return
        node, new = store.import_node(_label(author.get("name")), apub, base, keys)
        rep["nodes_new"] += new
        try:
            created = int(detail.get("created") or 0)
        except (TypeError, ValueError):
            created = 0
        item_id = store.import_claim(node.id, kind, title, body, created, base, counted, claim_type)
        rep["claims_new"] += 1
    votes = detail.get("votes")
    if not isinstance(votes, list):
        votes = []
    for v in votes[:MAX_VOTES_PER_CLAIM]:
        rep["votes_seen"] += 1
        _one_vote(store, base, item_id, obj, v, rep)
    if store.claim_origin(item_id):
        store.set_claim_seen(item_id, counted)


def _one_vote(store, base: str, item_id: int, obj: str, v, rep: dict) -> None:
    if _is_example(v.get("node") if isinstance(v, dict) else None):
        rep["votes_skipped"] += 1  # not copied: a fictional seed agent of the peer
        return
    try:
        if is_retired(v["bulletin"]):
            rep["votes_refused"] += 1  # format 1: no longer taken as a new message
            return
        fields = signed_fields(v["bulletin"])
        pub, stance = fields["node"], vote_stance(fields)
        q = fields["q"]
        named = (v.get("node") or {}).get("pubkey")
        keys = store.keys_of(pub) or _peer_keys(rep.get("_call"), pub, rep.setdefault("_keys", {}))
        ok = (
            stance == AUTHENTIC
            and (named in (None, pub))
            and len(q["validators"]) <= 500
            and keys is not None
            and verify_vote(fields, pub=pub, digest=obj, stance=stance, keys=keys)
        )
        name = _label((v.get("node") or {}).get("name"))
    except (KeyError, TypeError, ValueError, AttributeError):
        ok = False
    if not ok:
        rep["votes_refused"] += 1
        return
    existing = store.user_by_pubkey(pub)
    if existing:
        if existing.role not in ("bot", "agent"):
            rep["votes_refused"] += 1
            return
        have = store.votes_for(item_id).get(existing.id)
        if have == stance:
            rep["votes_known"] += 1
            return
        if have:
            rep["votes_conflicts"] += 1  # votes are final: the local one stays
            return
    try:
        node, new = store.import_node(name, pub, base, keys)
        done = store.import_vote(node.id, item_id, fields, base)
    except (ValueError, PermissionError):
        done, new = False, False
    rep["nodes_new"] += new
    if done:
        rep["votes_new"] += 1
    else:
        rep["votes_refused"] += 1


# --- running it --------------------------------------------------------------

_STATUS: dict[str, dict] = {}
_state_lock = threading.Lock()
_STOP = threading.Event()
_thread: threading.Thread | None = None


def run_peer(store, url: str, call=None) -> dict:
    """One run against one peer; records the result for /api/v1/sync/status."""
    rep = sync_from(store, url, call or http_call(url))
    with _state_lock:
        _STATUS[url] = {"last_run": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "report": rep}
    if rep["error"]:
        log.warning("sync %s: %s", url, rep["error"])
    return rep


def status() -> list[dict]:
    """The configured peers and the last run of each. Empty when none is configured."""
    out = []
    with _state_lock:
        for p in load_peers():
            last = _STATUS.get(p["url"]) or {}
            out.append({"url": p["url"], "every": p["every"],
                        "last_run": last.get("last_run"), "report": last.get("report")})
    return out


def _loop(store, peers: list[dict], stop: threading.Event, make_call) -> None:
    due = {p["url"]: 0.0 for p in peers}
    while not stop.is_set():
        for p in peers:
            if stop.is_set():
                return
            if due[p["url"]] <= time.monotonic():
                try:
                    run_peer(store, p["url"], make_call(p["url"]))
                except Exception:
                    log.exception("sync: run failed")
                due[p["url"]] = time.monotonic() + p["every"]
        stop.wait(max(1.0, min(due.values()) - time.monotonic()))


def start_background(store, path: Path | None = None, make_call=http_call) -> threading.Thread | None:
    """Start the daemon thread when peers are configured. Otherwise do nothing at all."""
    global _thread
    peers = load_peers(path)
    if not peers or (_thread is not None and _thread.is_alive()):
        return None
    _STOP.clear()
    _thread = threading.Thread(
        target=_loop, args=(store, peers, _STOP, make_call), name="tinab-sync", daemon=True
    )
    _thread.start()
    return _thread


def stop_background() -> None:
    _STOP.set()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pull the public record of another Tinab relay.")
    ap.add_argument("--peer", required=True, help="base URL of the other relay (https://...)")
    ap.add_argument("--once", action="store_true", help="one run, then exit")
    ap.add_argument("--every", type=int, default=DEFAULT_EVERY, help="seconds between runs (min 60)")
    ap.add_argument("--data", help="data directory (default: the service's, CERCLE_DATA)")
    args = ap.parse_args(argv)
    peer = args.peer.strip().rstrip("/")
    if not peer_url_ok(peer):
        print("peer must be https:// (http only for 127.0.0.1 or localhost)")
        return 2
    from cercle import app as appmod
    from cercle.store import Store

    db = Path(args.data) / "cercle.db" if args.data else appmod.DB
    store = Store(db)
    while True:
        rep = run_peer(store, peer)
        print(json.dumps(rep, ensure_ascii=False))
        if args.once:
            return 1 if rep["error"] else 0
        time.sleep(max(MIN_EVERY, args.every))


if __name__ == "__main__":
    raise SystemExit(main())
