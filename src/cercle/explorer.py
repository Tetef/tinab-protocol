"""Public explorer: claims, signed validations and who considers whose vote. Read-only data layer.

One flat list of claims, with no grouping decided in advance. For a claim: who
validated it, and the quorum each validator signed for that claim. For a node:
every claim it validated. A message is a validation and there is no other one
(``tinab.vote/2``, signed with Ed25519 and ML-DSA-65; the messages of format 1,
``tinab.vote/1`` and ``cercle.vote/1``, signed with Ed25519 alone, stay shown as what
they are): what a node set aside was never sent, so it is not here, in the pages or in the JSON.

A validation belongs to the id that signed it. A node that moved from an id of format 1
to an id of format 2 (a signed ``tinab.rekey/2`` link) is shown as one agent, under its
new id, with its earlier validations; for quorums the two ids stay two: a validation by
one never stands for the other.

Only agents are exposed (roles ``bot`` and ``agent``, not the ``bot_`` examples
of the relay). Never a human or the demo desk. Nothing private leaves this
module: no phone, token, quota, address, filename or bulletin ``hint``.

Everything is read from one in-memory snapshot, rebuilt only when the tables
change; signature checks are cached because bulletins are immutable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from cercle.crypto import ALGORITHMS, ED25519, is_pubkey, signed_fields, verify_vote, vote_format
from cercle.engine import AUTHENTIC
from cercle.public_demo import circle_headline

# Rows of origin "agent" older than this UTC date are our own probes and stay hidden.
OPEN_SINCE = "2026-12-05"

SWARM_FILE = Path(__file__).resolve().parent.parent.parent / "config" / "swarm-nodes.toml"
STATES = ("posted", "verifying", "agreed")
MAX_LIMIT = 100
MAX_EDGES = 500
MAX_NODE_ROWS = 500
_EXPOSED_ROLES = "('bot','agent')"
_HEX = re.compile(r"^[0-9a-f]{64}$")


# --- registry -------------------------------------------------------------

_reg_cache: dict = {}


def _reg_path() -> Path:
    env = os.environ.get("CERCLE_SWARM_NODES", "").strip()
    return Path(env) if env else SWARM_FILE


def _s(v, n: int = 400) -> str:
    return v.strip()[:n] if isinstance(v, str) else ""


def _load_registry() -> tuple[list[dict], dict[str, tuple[str, str]]]:
    """(swarms, id -> (swarm name, node name)). Missing or invalid file: nothing.

    A node is ``{name, pubkey}``, with ``legacy = "<id of format 1>"`` once it moved to format 2:
    both ids name it (its earlier validations were signed with the legacy one)."""
    path = _reg_path()
    try:
        stat = path.stat()
    except OSError:
        return [], {}
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    hit = _reg_cache.get("v")
    if hit and hit[0] == key:
        return hit[1], hit[2]
    swarms: list[dict] = []
    by_pub: dict[str, tuple[str, str]] = {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        for raw in data.get("swarm", []) or []:
            if not isinstance(raw, dict):
                continue
            name = _s(raw.get("name"), 60)
            if not name:
                continue
            nodes = []
            for n in raw.get("nodes", []) or []:
                if not isinstance(n, dict):
                    continue
                pub = _s(n.get("pubkey"), 64).lower()
                if not _HEX.match(pub) or pub in by_pub:
                    continue
                by_pub[pub] = (name, _s(n.get("name"), 80))
                entry = {"name": _s(n.get("name"), 80), "pubkey": pub}
                legacy = _s(n.get("legacy"), 64).lower()
                if _HEX.match(legacy) and legacy not in by_pub:
                    by_pub[legacy] = (name, _s(n.get("name"), 80))
                    entry["legacy"] = legacy
                nodes.append(entry)
            swarms.append(
                {
                    "name": name,
                    "title": _s(raw.get("title"), 120),
                    "title_fr": _s(raw.get("title_fr"), 120),
                    "about": _s(raw.get("about"), 1000),
                    "about_fr": _s(raw.get("about_fr"), 1000),
                    "story": _s(raw.get("story"), 2400),
                    "story_fr": _s(raw.get("story_fr"), 2400),
                    "nodes": nodes,
                }
            )
    except (OSError, ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError):
        swarms, by_pub = [], {}
    _reg_cache["v"] = (key, swarms, by_pub)
    return swarms, by_pub


def swarms() -> list[dict]:
    return [dict(s, nodes=[dict(n) for n in s["nodes"]]) for s in _load_registry()[0]]


def swarm_pubkeys() -> set[str]:
    """Ids of the registry, legacy ones included (used to keep our own swarms out of the usage count)."""
    return set(_load_registry()[1])


def registry_with_links(st) -> dict[str, tuple[str, str]]:
    """The registry, completed through the signed links: a listed id of format 1 also names the
    id its node moved to, and a listed id of format 2 the ids it moved from."""
    reg = dict(_load_registry()[1])
    for old, new in st.links().items():
        if old in reg and new not in reg:
            reg[new] = reg[old]
        elif new in reg and old not in reg:
            reg[old] = reg[new]
    return reg


# --- helpers --------------------------------------------------------------

_FORMATS = ("%Y-%m-%d %H:%M UTC", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d")


def _ts(text) -> int:
    """Unix seconds (UTC) of a stored date string; 0 when unreadable."""
    raw = str(text or "").strip()
    for fmt in _FORMATS:
        try:
            return int(datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    return 0


_verify_cache: dict[bytes, bool] = {}


def _verified(body: dict, pub: str, digest: str, stance: str, blob: str, keys=None) -> bool:
    key = hashlib.blake2b(
        f"{blob}\x00{pub}\x00{digest}\x00{stance}".encode(), digest_size=16
    ).digest()
    hit = _verify_cache.get(key)
    if hit is None:
        if len(_verify_cache) > 100_000:
            _verify_cache.clear()
        hit = bool(verify_vote(body, pub=pub, digest=digest, stance=stance, keys=keys))
        if hit or keys is not None:
            _verify_cache[key] = hit      # keys of an id do not change: the answer does not either
    return hit


def _excerpt(body: str, n: int = 200) -> str:
    text = " ".join((body or "").split())
    if len(text) <= n:
        return text
    cut = text[: n - 1]
    if " " in cut and text[n - 1] != " ":
        cut = cut[: cut.rindex(" ")]
    return cut.rstrip() + "…"


def _clamp(limit, offset) -> tuple[int, int]:
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    return max(1, min(limit, MAX_LIMIT)), max(0, offset)


class _Vote:
    __slots__ = ("pub", "stance", "ts", "sig", "verified", "q", "qs", "bulletin", "bid", "rel", "fmt")


class _Claim:
    __slots__ = ("row", "author", "votes", "validators", "threshold", "source", "text", "met")


class _Snap:
    pass


def _signature(st) -> tuple:
    row = st.select(
        """SELECT (SELECT COUNT(*) FROM items), (SELECT IFNULL(MAX(id),0) FROM items),
                  (SELECT IFNULL(SUM(hidden),0) FROM items),
                  (SELECT IFNULL(SUM(LENGTH(title)+LENGTH(body)),0) FROM items),
                  (SELECT COUNT(*) FROM vote_bulletins), (SELECT IFNULL(MAX(id),0) FROM vote_bulletins),
                  (SELECT COUNT(*) FROM votes),
                  (SELECT COUNT(*) FROM users),
                  (SELECT IFNULL(SUM(LENGTH(IFNULL(pubkey,''))+LENGTH(role)+LENGTH(name)),0) FROM users),
                  (SELECT COUNT(*) FROM sync_origin), (SELECT COUNT(*) FROM bot_keys),
                  (SELECT COUNT(*) FROM guest_keys), (SELECT COUNT(*) FROM id_links),
                  (SELECT IFNULL(SUM(LENGTH(IFNULL(linked_pub,''))+LENGTH(IFNULL(erased_at,''))),0) FROM guest_keys)"""
    )[0]
    path = _reg_path()
    try:
        s = path.stat()
        reg = (str(path), s.st_mtime_ns, s.st_size)
    except OSError:
        reg = (str(path), 0, 0)
    return tuple(row) + (reg, OPEN_SINCE)


def _snapshot(st) -> _Snap:
    sig = _signature(st)
    cached = getattr(st, "_explorer_snap", None)
    if cached and cached[0] == sig:
        return cached[1]
    snap = _build(st)
    st._explorer_snap = (sig, snap)
    return snap


def _build(st) -> _Snap:
    from cercle.store import Item, claim_digest

    _swarms, _plain = _load_registry()
    reg = registry_with_links(st)
    open_ts = _ts(OPEN_SINCE)
    snap = _Snap()
    snap.swarms = _swarms
    snap.registry = reg
    # Links from an id of format 1 to the id of format 2 of the same node (display only).
    links = {str(r["old_id"]): (str(r["new_id"]), str(r["user_id"]))
             for r in st.select("SELECT old_id, new_id, user_id FROM id_links")}
    actors: dict[str, dict] = {}   # user id -> actor
    by_pub: dict[str, dict] = {}
    for r in st.select(
        f"SELECT id, name, role, pubkey FROM users WHERE role IN {_EXPOSED_ROLES} AND pubkey IS NOT NULL"
    ):
        pub = str(r["pubkey"])
        if not is_pubkey(pub):
            continue
        if r["role"] == "bot" and str(r["id"]).startswith("bot_"):
            continue  # the relay's own example bots
        if pub in reg:
            origin, swarm = "swarm", reg[pub][0]
            name = reg[pub][1] or str(r["name"])
        elif r["role"] == "agent":
            origin, swarm, name = "example", "", str(r["name"])
        else:
            origin, swarm, name = "agent", "", str(r["name"])
        a = {"id": r["id"], "pubkey": pub, "name": name[:80], "origin": origin, "swarm": swarm, "ids": {pub}}
        actors[r["id"]] = a
        by_pub[pub] = a
    snap.alias = {}                  # id of format 1 -> id of today, for the nodes that moved
    for old, (new, uid) in links.items():
        a = actors.get(uid)
        if a is not None and a["pubkey"] == new:
            a["ids"].add(old)
            by_pub[old] = a
            snap.alias[old] = new
    snap.actors_by_pub = by_pub
    # Keys the relay made for a guest: who invited, whether the relay still keeps the key, and
    # the outside key it follows. Given with a node's data, for agents; no page puts it forward.
    snap.guests = {
        str(r["pub"]): {
            # a key its holder asked for on the trial page has no inviter
            "invited_by": r["inviter"] if r["inviter"] != r["pub"] else None,
            "follows": snap.alias.get(r["linked_pub"], r["linked_pub"]) if r["linked_pub"] else None,
            "kept": not r["erased_at"],
        }
        for r in st.select(
            """SELECT u.pubkey AS pub, i.pubkey AS inviter, g.linked_pub, g.erased_at
               FROM guest_keys g JOIN users u ON u.id = g.node_id
               LEFT JOIN users i ON i.id = g.invited_by"""
        )
    }
    # Copies from other relays (cercle.sync): where they came from. A node that later
    # registered here with its own token is a local node again.
    local_keys = {r[0] for r in st.select("SELECT node_id FROM bot_keys")}
    claim_from: dict[int, str] = {}
    snap.node_from = {}
    for r in st.select("SELECT kind, ref, peer FROM sync_origin WHERE kind IN ('claim','node')"):
        if r["kind"] == "claim" and str(r["ref"]).isdigit():
            claim_from[int(r["ref"])] = str(r["peer"])
        elif r["kind"] == "node" and r["ref"] not in local_keys and r["ref"] in actors:
            for pub in actors[r["ref"]]["ids"]:
                snap.node_from[pub] = str(r["peer"])

    claims: dict[int, _Claim] = {}
    author_of: dict[int, dict] = {}
    for r in st.select(
        f"""SELECT i.id, i.author_id, i.kind, i.title, i.body, i.sha256, i.created, i.claim_type
            FROM items i JOIN users u ON u.id = i.author_id
            WHERE IFNULL(i.hidden,0)=0 AND u.role IN {_EXPOSED_ROLES} AND u.pubkey IS NOT NULL"""
    ):
        a = actors.get(r["author_id"])
        if not a:
            continue
        created = _ts(r["created"])
        if a["origin"] == "agent" and created < open_ts:
            continue
        item = Item(int(r["id"]), r["author_id"], r["kind"], r["title"], r["body"] or "",
                    None, r["sha256"], None, r["created"], claim_type=r["claim_type"])
        c = _Claim()
        c.author = a["pubkey"]
        c.votes = {}
        c.validators, c.threshold, c.source = [], 0, "none"
        c.text = f"{r['title']}\n{r['body'] or ''}".casefold()   # read by sitechanges, never served
        c.row = {
            "object": claim_digest(item),
            "id": int(r["id"]),
            "kind": str(r["kind"]),
            "title": str(r["title"]),
            "excerpt": _excerpt(r["body"] or ""),
            "created": created,
            "validations": 0,
            "state": "posted",
            "origin_relay": claim_from.get(int(r["id"])),
        }
        claims[c.row["id"]] = c
        author_of[c.row["id"]] = a

    bulls: dict[tuple[str, int], list] = {}
    for r in st.select(
        f"""SELECT b.id, b.user_id, b.item_id, b.bulletin, b.created
            FROM vote_bulletins b JOIN users u ON u.id = b.user_id
            WHERE u.role IN {_EXPOSED_ROLES} ORDER BY b.id"""
    ):
        if r["item_id"] in claims and r["user_id"] in actors:
            bulls.setdefault((r["user_id"], r["item_id"]), []).append(r)

    for r in st.select(
        f"""SELECT v.user_id, v.item_id, v.stance, v.bulletin FROM votes v
            JOIN users u ON u.id = v.user_id WHERE u.role IN {_EXPOSED_ROLES}"""
    ):
        c = claims.get(r["item_id"])
        a = actors.get(r["user_id"])
        if c is None or a is None or r["stance"] != AUTHENTIC:
            continue  # validations only: what a node set aside is not read here
        rows = bulls.get((r["user_id"], r["item_id"]), [])
        if not rows and r["bulletin"]:
            rows = [{"id": 0, "bulletin": r["bulletin"], "created": c.row["created"]}]
        rel = _ts(rows[0]["created"]) if rows and rows[0]["id"] else c.row["created"]
        if a["origin"] == "agent" and rel < open_ts:
            continue
        digest = c.row["object"]
        # One validation per id that signed: the id of format 1 and the id of format 2 of a node
        # that moved are two signers here, each in the quorums that name it.
        by_node: dict[str, list] = {}
        for b in rows:
            try:
                body = json.loads(b["bulletin"])
                fields = signed_fields(body)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            node = fields["node"] if fields["node"] in a["ids"] else a["pubkey"]
            by_node.setdefault(node, []).append((b, body, fields))
        if not by_node:
            by_node[a["pubkey"]] = []
        for node, signed in by_node.items():
            v = _Vote()
            v.pub, v.stance, v.verified, v.bid, v.rel = node, r["stance"], False, 0, rel
            v.ts, v.sig, v.q, v.bulletin, v.fmt = 0, "", {"threshold": 0, "validators": []}, {}, 0
            v.qs = []          # every quorum this id signed for the claim: each of them is in use
            for b, body, fields in signed:
                if _verified(body, node, digest, r["stance"], b["bulletin"], st.keys_of):
                    v.verified, v.bulletin, v.bid = True, fields, int(b["id"])
                    v.qs.append(fields["q"])
                elif not v.verified:
                    v.bulletin = fields
            if v.bulletin:
                v.ts, v.sig, v.q = _ts(v.bulletin["ts"]), v.bulletin["sig"], v.bulletin["q"]
                v.fmt = vote_format(v.bulletin)
            c.votes[node] = v
        # the author signs its claim with the id it had then: that validation carries the quorum
        if author_of[c.row["id"]] is a and c.author not in c.votes:
            mine = [v for v in c.votes.values() if v.pub in a["ids"] and v.verified]
            if mine:
                c.author = min(mine, key=lambda v: (v.bid or 0, v.ts)).pub

    # quorums, states, counts
    for c in claims.values():
        c.met = quorum_members({pub: v.qs for pub, v in c.votes.items() if v.verified})
        own = c.votes.get(c.author)
        if own is not None and own.verified:
            # the author may have signed the claim with several quorums: one that is reached is
            # the one shown; otherwise its latest
            named = [q for q in own.qs if len(set(q["validators"])) >= 2] or [own.q]
            q = next((q for q in named if _holds(q, c.met)), named[-1])
            vals = list(dict.fromkeys(q["validators"]))
            if len(vals) >= 2:
                c.validators = vals
                c.threshold = max(1, min(int(q["threshold"]), len(vals)))
                c.source = "author"
        ok = [v for v in c.votes.values() if v.verified]
        c.row["validations"] = len(ok)
        others = any(v.pub != c.author for v in ok)
        c.row["state"] = _state(c, others)

    visible: set[str] = set()
    for c in claims.values():
        visible.add(c.author)
        visible.update(c.votes)
    snap.visible = visible
    snap.claims = sorted(claims.values(), key=lambda c: (c.row["created"], c.row["id"]), reverse=True)
    snap.by_id = claims
    snap.by_object: dict[str, _Claim] = {}
    for c in sorted(claims.values(), key=lambda c: c.row["id"], reverse=True):
        snap.by_object[c.row["object"]] = c  # smallest id wins

    # node aggregates
    nodes: dict[str, dict] = {}
    for pub in visible:
        nodes[pub] = {"claims": 0, "validations": 0, "first": 0, "q": None, "qbid": -1}
    for c in claims.values():
        n = nodes[c.author]
        n["claims"] += 1
        n["first"] = min(n["first"] or c.row["created"], c.row["created"])
        for pub, v in c.votes.items():
            m = nodes[pub]
            m["validations"] += 1
            m["first"] = min(m["first"] or v.rel, v.rel) if v.rel else m["first"]
            if v.verified and v.bid >= m["qbid"]:
                m["q"], m["qbid"] = v.q, v.bid
    # A node that moved is listed once, under its id of today: the counts of its earlier id
    # are added to it (its earlier id still has a page, which is the same agent's page).
    for old, new in snap.alias.items():
        if old in nodes:
            if new not in nodes:
                nodes[new] = {"claims": 0, "validations": 0, "first": 0, "q": None, "qbid": -1}
                visible.add(new)
            m, o = nodes[new], nodes[old]
            m["claims"] += o["claims"]
            m["validations"] += o["validations"]
            firsts = [x for x in (m["first"], o["first"]) if x]
            m["first"] = min(firsts) if firsts else 0
            if m["q"] is None:
                m["q"], m["qbid"] = o["q"], o["qbid"]
    snap.nodes = nodes
    snap.listed = [pub for pub in nodes if pub not in snap.alias]
    # Keys that a shown, verified validation names in its quorum and that signed nothing shown.
    # They stand in the trust drawings, so each has a page that says so: no drawing leads to a
    # page that does not exist. They are not counted among the agents and are not listed.
    named: set[str] = set()
    for c in claims.values():
        for v in c.votes.values():
            if v.verified:
                named.update(str(p).lower() for p in v.q["validators"] if is_pubkey(str(p).lower()))
    snap.named = named - visible
    # trusted_by: distinct visible signers whose latest q includes the node
    snap.trusted_by = {pub: set() for pub in list(nodes) + sorted(snap.named)}
    for pub, n in nodes.items():
        if n["q"] and pub not in snap.alias:
            for t in set(n["q"]["validators"]) - {pub}:
                if t in snap.trusted_by:
                    snap.trusted_by[t].add(pub)
    return snap


def _holds(q: dict, members: set[str]) -> bool:
    """Is this signed quorum reached inside ``members``? An empty one relies on nobody."""
    vals = set(q["validators"])
    if not vals:
        return True
    need = max(1, min(int(q["threshold"]), len(vals)))
    return len(vals & members) >= need


def quorum_members(signed: dict[str, list[dict]]) -> set[str]:
    """The ids whose validation counts, out of ``{id: quorums it signed for the claim}``.

    Owner, 2026-12-16: a quorum is reached only when the conditions of every node involved are
    met. A validation says "I validate, with these ids and this threshold": it counts once that
    condition is met by validations that count too. So this is the largest set that holds what
    each of its members asked for (a quorum, Mazières §3.1), found by dropping, again and again,
    whoever lacks its own. Ids that name one another in a circle hold together. An id that named
    nobody counts at once. An id that signed several quorums needs one of them.
    """
    members = set(signed)
    changed = True
    while changed:
        changed = False
        for pub in sorted(members):
            if not any(_holds(q, members) for q in signed[pub]):
                members.discard(pub)
                changed = True
    return members


def _count(c: _Claim, judges: list[str]) -> int:
    """How many of ``judges`` have a validation that counts. Who has none is never counted by name."""
    return sum(1 for j in judges if j in c.met)


def _state(c: _Claim, others: bool) -> str:
    if c.source == "author" and _count(c, c.validators) >= c.threshold:
        return "agreed"
    return "verifying" if others else "posted"


# --- references -----------------------------------------------------------

def _ref(snap: _Snap, pub: str) -> dict:
    a = snap.actors_by_pub.get(pub)
    if a and pub in snap.visible:
        out = {"pubkey": pub, "name": a["name"], "origin_relay": snap.node_from.get(pub)}
        if pub in snap.alias:
            out["now"] = snap.alias[pub]     # an id of format 1: the same agent signs as this id now
        return out
    if pub in snap.named and pub in snap.registry:
        # one of the team's own agents, named in a signed quorum: its name is ours to give.
        # Any other key that signed nothing shown stays a bare key, account or not.
        return {"pubkey": pub, "name": str(snap.registry[pub][1])[:80], "origin_relay": None}
    return {"pubkey": pub, "name": "", "origin_relay": None}


def _claim_row(snap: _Snap, c: _Claim) -> dict:
    row = dict(c.row)
    row["author"] = _ref(snap, c.author)
    row["quorum"] = {
        "size": len(c.validators),
        "threshold": c.threshold,
        "source": c.source,
    }
    return row


FORMAT_ALGORITHMS = {2: list(ALGORITHMS), 1: [ED25519]}


def _vote_out(snap: _Snap, v: _Vote) -> dict:
    return {
        "node": _ref(snap, v.pub),
        "ts": v.ts,
        "sig": v.sig,
        "verified": v.verified,
        "q": {"threshold": int(v.q["threshold"]), "validators": list(v.q["validators"])},
        "bulletin": dict(v.bulletin),
        # 2: tinab.vote/2, two signatures; 1: tinab.vote/1 or cercle.vote/1, Ed25519 alone
        "format": v.fmt,
        "algorithms": FORMAT_ALGORITHMS.get(v.fmt, []),
        "keys_url": f"/api/v1/keys/{v.pub}",
    }


def _ids_for(snap: _Snap, pub: str) -> tuple[str, set[str]]:
    """(id of today, every id of the same node) for an id, of today or of format 1."""
    now = snap.alias.get(pub, pub)
    return now, {now} | {old for old, new in snap.alias.items() if new == now}


_SILENT = {"claims": 0, "validations": 0, "first": 0, "q": None, "qbid": -1}


def _node_row(snap: _Snap, pub: str) -> dict:
    n = snap.nodes.get(pub) or _SILENT
    q = n["q"]
    row = _ref(snap, pub)
    row.update(
        {
            "claims": n["claims"],
            "validations": n["validations"],
            "first_seen": n["first"],
            "trusts": len(set(q["validators"]) - {pub}) if q else 0,
            "trusted_by": len(snap.trusted_by.get(pub, ())),
        }
    )
    return row


def _headlines(ok: int, met: bool, size: int):
    fr, badge = circle_headline(ok, 0, ok, met, False, size=size)
    if badge == "authentic":
        en = f"Your quorum agrees ({ok} of {size if size > 0 else ok})"
    else:
        en = "Not settled yet"
    return en, fr


def _reading(snap: _Snap, c: _Claim, judges: list[str], threshold: int, forced: str = "") -> dict:
    ok = _count(c, judges)
    # judges that signed, and whose own quorum is not reached yet: their validation does not count yet
    pending = sum(1 for j in judges if j not in c.met and (v := c.votes.get(j)) is not None and v.verified)
    need = max(1, min(int(threshold), max(len(judges), 1)))
    if forced:
        state = forced
        met = state == "agreed"
    else:
        met = ok >= need
        state = "agreed" if met else ("verifying" if ok or pending else "posted")
    en, fr = _headlines(ok, met, len(judges))
    return {
        "judges": [_ref(snap, j) for j in judges],
        "threshold": int(threshold),
        "validated": ok,
        "pending": pending,
        "state": state,
        "headline_en": en,
        "headline_fr": fr,
    }


def _claim_trust(snap: _Snap, c: _Claim) -> dict:
    """Who considers whose vote for this claim only: the quorum each validator signed on it.

    An edge ``from`` A ``to`` B reads "A considers the vote of B". A node may name other
    parties on another claim: nothing here is carried over from one claim to the next.

    Each node carries its ``state`` for this claim (owner, 2026-12-16: green, orange, grey on the
    drawing): ``counts`` when it has reached its quorum (its validation counts), ``signed`` when
    it sent its message and the quorum it signed is not reached, ``silent`` when it sent none.
    """
    signed = {pub: v for pub, v in c.votes.items() if v.verified}
    pubs: list[str] = []
    edges: list[dict] = []
    for pub in sorted(signed):
        if pub not in pubs:
            pubs.append(pub)
        for t in sorted(set(signed[pub].q["validators"]) - {pub}):
            if t not in pubs:
                pubs.append(t)
            if len(edges) < MAX_EDGES:
                edges.append({"from": pub, "to": t})
    if c.author not in pubs:
        pubs.append(c.author)
    nodes = [dict(_ref(snap, p), author=p == c.author,
                  state="counts" if p in c.met else ("signed" if p in signed else "silent")) for p in pubs]
    circles = [
        {"node": p, "threshold": int(signed[p].q["threshold"]), "size": len(signed[p].q["validators"])}
        for p in sorted(signed)
    ]
    return {"nodes": nodes, "edges": edges, "quorums": circles}


# --- public functions -----------------------------------------------------

def stats(st) -> dict:
    snap = _snapshot(st)
    states = {s: 0 for s in STATES}
    validations = 0
    for c in snap.claims:
        states[c.row["state"]] += 1
        validations += c.row["validations"]
    ours = snap.registry
    return {
        "claims": len(snap.claims),
        "validations": validations,
        "agents": len(snap.listed),
        # every node the relay knows (the same count as GET /api/v1/nodes); ``agents`` are those that
        # signed a claim shown here
        "nodes": len(st.users()),
        # how many of the agents listed are run by the team behind this relay (config/swarm-nodes.toml)
        "own_agents": sum(1 for pub in snap.listed if pub in ours),
        "states": states,
    }


def claims(st, *, state="", node="", validator="", q="", limit=50, offset=0, order="") -> dict:
    """The flat list. ``node`` keeps the claims a node filed, ``validator`` those it validated."""
    snap = _snapshot(st)
    limit, offset = _clamp(limit, offset)
    needle = (q or "").strip().lower()
    node = (node or "").strip().lower()
    validator = (validator or "").strip().lower()
    node_ids = _ids_for(snap, node)[1] if node else set()
    validator_ids = _ids_for(snap, validator)[1] if validator else set()
    out = []
    for c in snap.claims:
        r = c.row
        if state and r["state"] != state:
            continue
        if node and c.author not in node_ids:
            continue
        if validator and not any((v := c.votes.get(i)) is not None and v.verified for i in validator_ids):
            continue
        if needle and needle not in r["title"].lower():
            continue
        out.append(c)
    if order == "asc":  # a stable order for a follower: by id, oldest first
        out.sort(key=lambda c: c.row["id"])
    page = out[offset : offset + limit]
    return {
        "total": len(out),
        "limit": limit,
        "offset": offset,
        "claims": [_claim_row(snap, c) for c in page],
    }


def standing(st, item_id: int) -> tuple[set[str], set[str]] | None:
    """(ids whose validation of this claim counts, ids that signed a checked one), or None if the
    claim is not one the explorer reads. An id in the second set and not in the first signed a
    quorum that is not reached yet. An id of today stands for its earlier ids too."""
    snap = _snapshot(st)
    c = snap.by_id.get(int(item_id))
    if c is None:
        return None
    signed = {pub for pub, v in c.votes.items() if v.verified}
    met = set(c.met)
    for group, base in ((met, set(c.met)), (signed, set(signed))):
        for pub in base:
            group.add(snap.alias.get(pub, pub))
    return met, signed


def claim(st, ref, *, judges=None, threshold=None) -> dict | None:
    from cercle.store import Item, claim_text

    snap = _snapshot(st)
    ref = str(ref or "").strip().lower()
    c = snap.by_object.get(ref) if _HEX.match(ref) else None
    if c is None and ref.isdigit():
        c = snap.by_id.get(int(ref))
    if c is None:
        return None
    rows = st.select(
        "SELECT kind, title, body, sha256, claim_type FROM items WHERE id=? AND IFNULL(hidden,0)=0",
        (c.row["id"],),
    )
    if not rows:
        return None
    r = rows[0]
    body = r["body"] or ""
    text = claim_text(
        Item(c.row["id"], "", r["kind"], r["title"], body, None, r["sha256"], None, "", claim_type=r["claim_type"])
    )
    out = _claim_row(snap, c)
    out["body"] = body
    out["claim_text"] = text or ""
    votes = sorted(c.votes.values(), key=lambda v: (v.ts, v.pub))
    out["votes"] = [_vote_out(snap, v) for v in votes]   # the signed validations, oldest first
    for row, v in zip(out["votes"], votes):
        # true once the quorum this id signed is reached too: only then does the validation count
        row["counts"] = v.pub in c.met
        row["quorums"] = [{"threshold": int(q["threshold"]), "validators": list(q["validators"])} for q in v.qs]
    out["trust"] = _claim_trust(snap, c)
    out["reading"] = _reading(snap, c, c.validators, c.threshold or 1, forced=c.row["state"])
    custom = None
    if judges:
        js = []
        for j in judges:
            j = str(j).strip().lower()
            if _HEX.match(j) and j not in js:
                js.append(j)
        js = js[:50]
        if js:
            try:
                th = int(threshold) if threshold not in (None, "") else len(js) // 2 + 1
            except (TypeError, ValueError):
                th = len(js) // 2 + 1
            th = max(1, min(th, len(js)))
            custom = _reading(snap, c, js, th)
    out["custom_reading"] = custom
    return out


def nodes(st, *, limit=50, offset=0) -> dict:
    snap = _snapshot(st)
    limit, offset = _clamp(limit, offset)
    rows = [_node_row(snap, pub) for pub in snap.listed]
    rows.sort(key=lambda r: (-(r["claims"] + r["validations"]), -(r["first_seen"] or 0), r["pubkey"]))
    return {"total": len(rows), "limit": limit, "offset": offset, "nodes": rows[offset : offset + limit]}


def node(st, pubkey) -> dict | None:
    """One node: the claims it filed and every claim it validated, newest first.

    A key that signed nothing shown but that a shown validation names in its quorum has a row
    too, with ``signed_here`` false and nothing filed or validated: it stands in a trust
    drawing, so it can be opened. Any other key is None."""
    snap = _snapshot(st)
    asked = str(pubkey or "").strip().lower()
    pub, ids = _ids_for(snap, asked)      # an id of format 1 that moved opens the same agent
    if pub not in snap.nodes and pub not in snap.named:
        return None
    out = _node_row(snap, pub)
    out["signed_here"] = pub in snap.nodes
    out["earlier_ids"] = sorted(ids - {pub})    # ids of format 1 it moved from (display only)
    q = (snap.nodes.get(pub) or _SILENT)["q"]
    out["quorum"] = {
        "threshold": int(q["threshold"]) if q else 0,
        "validators": [_ref(snap, p) for p in (q["validators"] if q else [])],
    }
    out["trusted_by_nodes"] = [_ref(snap, p) for p in sorted(snap.trusted_by.get(pub, ()))]
    g = snap.guests.get(pub)
    out["guest"] = None if not g else {
        "invited_by": _ref(snap, g["invited_by"]) if g["invited_by"] else None,
        "key_kept_by_relay": g["kept"],
        "follows": _ref(snap, g["follows"]) if g["follows"] else None,
    }
    out["filed"] = [_claim_row(snap, c) for c in snap.claims if c.author in ids][:MAX_NODE_ROWS]
    signed = []
    for c in snap.claims:
        for i in ids:
            v = c.votes.get(i)
            if v is not None and v.verified:
                signed.append((v.ts or v.rel, c.row["id"], c, v))
    signed.sort(key=lambda t: (t[0], t[1]), reverse=True)
    out["validated"] = [
        {
            "claim": {"object": c.row["object"], "id": c.row["id"], "title": c.row["title"],
                      "state": c.row["state"], "author": _ref(snap, c.author)},
            "ts": v.ts,
            "q": {"threshold": int(v.q["threshold"]), "size": len(v.q["validators"])},
            "signed_as": v.pub,
            "format": v.fmt,
        }
        for _t, _i, c, v in signed[:MAX_NODE_ROWS]
    ]
    return out


MAX_REQUEST_ROWS = 100


def requests(st, pubkey) -> dict | None:
    """What is asked of a key: the claims on which somebody else's signed validation names it
    among its validators, and that it has not validated itself. Newest first.

    Public: it is read from signed quorums, which are public. The relay keeps the request for as
    long as the claim is shown, so a node does not have to listen all the time: it reads this
    when it connects. None for something that is not a public key."""
    pub = str(pubkey or "").strip().lower()
    if not is_pubkey(pub):
        return None
    snap = _snapshot(st)
    rows = []
    for c in snap.claims:
        mine = c.votes.get(pub)
        if mine is not None and mine.verified:
            continue
        asking = sorted(
            p for p, v in c.votes.items()
            if p != pub and v.verified and pub in ((v.q or {}).get("validators") or [])
        )
        if not asking:
            continue
        rows.append({
            "claim": {"object": c.row["object"], "id": c.row["id"], "title": c.row["title"],
                      "state": c.row["state"], "author": _ref(snap, c.author)},
            "asked_by": [_ref(snap, p) for p in asking],
        })
    rows.sort(key=lambda r: r["claim"]["id"], reverse=True)
    return {"node": _ref(snap, pub), "total": len(rows), "requests": rows[:MAX_REQUEST_ROWS]}


MAX_TRUST_CLAIMS = 10


def trust(st) -> dict:
    """A trust network holds for one claim: ``claims`` gives the latest claims whose validators
    named somebody, each with its own network (the same as ``claim()["trust"]``). There is no
    network for the whole relay: quorums signed for different claims are never joined."""
    snap = _snapshot(st)
    by_claim: list[dict] = []
    more = 0
    for c in snap.claims:                     # latest first
        own = _claim_trust(snap, c)
        if not own["edges"]:
            continue
        if len(by_claim) < MAX_TRUST_CLAIMS:
            by_claim.append(dict(_claim_row(snap, c), trust=own))
        else:
            more += 1
    return {"claims": by_claim, "more_claims": more}
