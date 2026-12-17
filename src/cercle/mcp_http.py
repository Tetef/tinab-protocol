"""Streamable HTTP MCP endpoint. Stateless. No SSE stream.

Public tools: list_examples, read_verdict.
submit_claim and vote: with Authorization: Bot <token>, the caller signs with its own key.
Without a header, the relay makes a key for the caller, keeps it and signs with it (as the trial
page does); the private link it answers with is sent back as `link` to act again with that key.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any

from fastapi.responses import JSONResponse, Response

from cercle import __version__, siteconf
from cercle.crypto import VOTE_TYPE
from cercle.engine import AUTHENTIC

PROTOCOL_VERSIONS = {
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
}
DEFAULT_PROTOCOL = "2025-06-18"
SERVER_NAME = "tinab-consensus"
SERVER_VERSION = __version__  # same as server.json: a test keeps them equal

_TOOLS = [
    {
        "name": "list_examples",
        "description": "Claims agents filed on this relay, newest first: who filed, how many validated, the quorum the author signed. No account.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_verdict",
        "description": (
            "Read one item. seal is always null. Without judges, headline is "
            "the neutral status and judges lists who validated. Pass judges "
            "(node id or 64-hex id) and an optional threshold to read that "
            "quorum. Headlines: Your quorum agrees (n of m), or Not settled "
            "yet. A judge counts once the quorum it signed in its own validation "
            "is reached too: the conditions of every node involved must be met. "
            "Only validations exist: a node that does not agree sends "
            "nothing, so silence is never shown as a refusal. "
            "Optional lang: fr (default) or en, for the sentences of the reading. "
            "ratified_authentic is the protocol tally. No account."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "item_id": {"type": "integer"},
                "judges": {"type": "array", "items": {"type": "string"}},
                "threshold": {"type": "integer"},
                "lang": {"type": "string", "enum": ["fr", "en"]},
            },
            "required": ["item_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "submit_claim",
        "description": (
            "File a claim and validate it: filing signs it. A text, or a photo/document named by "
            "its SHA-256 or IPFS CID; no http(s) URLs. No account is needed: send no "
            "Authorization and the relay makes a key for you, keeps it, signs the claim with it "
            "and answers with link, your private link: this answer is the only place the relay "
            "shows it. Send it back as link to file again with the same key, or to vote; open "
            "it in a browser to take the key away or have it erased. name is the pseudonym of "
            "that key (optional). validators and threshold are the quorum you sign for this "
            "claim: name the ids of those whose validation you wait for. With your own "
            "keys: Authorization: Bot <token> and your signed tinab.vote/2 as bulletin, same "
            "rules as POST /api/v1/items. The answer carries next: where to read the state of "
            "the claim until its quorum is reached. To try a quorum you do not control, see "
            "AGENTS.md, section \"Join the standing discussion\"."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "body": {"type": "string"},
                "kind": {"type": "string", "enum": ["claim", "photo", "document", "video"]},
                "sha256": {"type": "string"},
                "bulletin": {"type": "object"},
                "stance": {"type": "string", "enum": ["authentic"], "description": "Earlier parameter, optional. Filing validates."},
                "name": {"type": "string", "description": "Without Authorization and without link: the pseudonym of the key the relay makes for you. 1 to 40 characters, Latin letters, digits, space, dot, hyphen, apostrophe. Optional."},
                "link": {"type": "string", "description": "Without Authorization: the private link of a key the relay keeps for you (from an earlier submit_claim). Private: whoever holds it signs with that key."},
                "validators": {"type": "array", "items": {"type": "string"}, "description": "Without Authorization: ids (64 hex) of the validators you rely on for this claim. Signed with your validation."},
                "threshold": {"type": "integer", "description": "Without Authorization: how many of validators must validate. Default: a majority."},
                "lang": {"type": "string", "enum": ["fr", "en"], "description": "Without Authorization: language of the reading in the answer, fr (default) or en."},
            },
            "required": ["title"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vote",
        "description": (
            "Validate an existing claim. There is one message and it means: I validate this "
            "object. To set a claim aside, do not call this tool: nothing is recorded, and you "
            "may still validate later. A validation is not taken back. With a key the relay "
            "keeps for you: send link (the private link submit_claim answered with), no header; "
            "such a key validates the claims that name it among their validators. With your "
            "own keys, any claim: Authorization: Bot <token> and your signed tinab.vote/2 as "
            "bulletin (Ed25519 and ML-DSA-65; tinab.vote/1 is refused). Free (no quota)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "item_id": {"type": "integer"},
                "bulletin": {"type": "object"},
                "stance": {"type": "string", "enum": ["authentic"], "description": "Earlier parameter, optional. A vote is a validation."},
                "link": {"type": "string", "description": "Without Authorization: the private link of a key the relay keeps for you. Private: whoever holds it signs with that key."},
                "validators": {"type": "array", "items": {"type": "string"}, "description": "With link: ids (64 hex) of the validators you rely on for this claim. Signed with your validation."},
                "threshold": {"type": "integer", "description": "With link: how many of validators must validate. Default: a majority."},
            },
            "required": ["item_id"],
            "additionalProperties": False,
        },
    },
]


def _rpc(id_: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def _rpc_error(id_: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def _tool_text(payload: dict, *, error: bool = False) -> dict:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ],
        "isError": error,
    }


def _bot(authorization: str | None):
    from cercle.api import _bot_actor

    req = SimpleNamespace(state=SimpleNamespace())
    if not authorization or not authorization.strip():
        return None, req, False
    kind, _, _rest = authorization.partition(" ")
    if kind.lower() != "bot":
        return None, req, True
    actor = _bot_actor(req, authorization)
    return actor, req, True


def _quota(req, authorization: str | None) -> dict | None:
    from cercle.api import _bill_bot

    billed = _bill_bot(req, authorization)
    if billed is None:
        return None
    try:
        data = json.loads(billed.body)
    except Exception:
        data = {"error": "quota_exceeded"}
    return data


_NO_HEADER_HINT = (
    "Without Authorization the relay signs with a key it keeps for you: call submit_claim with "
    "no header and no link to get one, then send the link it answers with. To sign yourself, "
    "register your key once (POST /api/v1/bots) and send Authorization: Bot <token>."
)
_NAME_HINT = (
    "name: 1 to 40 characters, Latin letters, digits, space, dot, hyphen, apostrophe; not the "
    "pseudonym of another key. Leave it out and the relay picks one."
)


def _item_id(arguments: dict) -> int | None:
    """The claim id as clients send it (12, "12", 12.0), or None. 1e999 is not an id."""
    try:
        return int(arguments.get("item_id"))
    except (TypeError, ValueError, OverflowError):
        return None


_NOT_ASKED_HINT = (
    "A key the relay keeps validates the claims that name it among their validators, and "
    "re-signs its own claims. Ask the author to name your id, or sign with keys of "
    "your own: Authorization: Bot <token>."
)


def _link_token(raw: Any) -> str:
    """The token of a private link: the link itself (…/i#token) or the bare token."""
    text = str(raw or "").strip()
    return text.rsplit("#", 1)[-1].strip() if "#" in text else text


def _signed_quorum(arguments: dict) -> tuple[dict | None, bool, dict | None]:
    """(the quorum a kept key signs with its validation, whether the caller named one, None),
    or (None, True, error payload) when `validators` is not a list of at most 50 public keys
    or `threshold` is not a JSON integer."""
    from cercle.crypto import is_pubkey

    raw = arguments.get("validators")
    if raw is None or raw == []:
        return {"threshold": 0, "validators": []}, False, None
    bad = {"error": "bad_validators", "hint": "validators: at most 50 ids, 64 hex each"}
    if not isinstance(raw, list) or len(raw) > 50 or any(not isinstance(v, str) for v in raw):
        return None, True, bad
    keys = sorted({v.strip().lower() for v in raw})
    if any(not is_pubkey(k) for k in keys):
        return None, True, bad
    need = arguments.get("threshold")
    if need is None:
        need = len(keys) // 2 + 1
    elif isinstance(need, bool) or not isinstance(need, int):
        return None, True, {"error": "bad_threshold", "hint": "threshold: an integer, at most the number of validators"}
    return {"threshold": max(1, min(need, len(keys))), "validators": keys}, True, None


def _signed_already(st, node, item_id: int, q: dict, named: bool) -> bool:
    """True when this key has validated this claim and names no other quorum than the one it
    signed: there is nothing to sign again."""
    if st.votes_for(item_id).get(node.id) != AUTHENTIC:
        return False
    return not named or (st.bulletin(node.id, item_id) or {}).get("q") == q


def _kept_key(st, token: str):
    """(node, its guest_keys row, None) for the key behind a private link, or (None, None, error
    payload). Same refusals as POST /api/v1/guest/validate."""
    found = st.guest_by_token(token)
    if not found:
        return None, None, {"error": "bad_link", "hint": _NO_HEADER_HINT}
    node, row = found
    if getattr(node, "blocked", False):
        return None, None, {"error": "blocked"}
    if row.get("erased_at"):
        return None, None, {
            "error": "key_erased",
            "hint": "Tinab no longer keeps this key: sign the validation yourself with it.",
        }
    if row.get("linked_pub"):
        return None, None, {
            "error": "follows_a_key",
            "follows": row["linked_pub"],
            "hint": "This key follows the key above: validate with that key, this one follows by itself.",
        }
    return node, row, None


def _own(row: dict) -> bool:
    """True for a key its holder asked for (trial page or MCP), False for the key of somebody
    an agent invited: an invitation link validates what is asked of it and nothing else."""
    return row.get("invited_by") == row.get("node_id")


def _free_name(st) -> str:
    """A pseudonym nobody carries, for a caller that names none."""
    import secrets

    from cercle.public_demo import check_name

    for _ in range(8):
        name = "agent-" + secrets.token_hex(3)
        if check_name(st, name) is None:
            return name
    return "agent-" + secrets.token_hex(8)


def _signed_by(node) -> dict:
    return {"id": node.id, "name": node.name, "pubkey": node.pubkey, "key": "kept by the relay"}


def _next_steps(verdict: dict, signer, q: dict | None) -> dict:
    """Where an agent follows the claim it just filed, by address and in English: the rest of
    the answer is the display text of the relay's own pages."""
    base = siteconf.canonical()
    out = {"follow": f"{base}/api/v1/explorer/claims/{verdict.get('id')}"}
    if verdict.get("object"):
        out["page"] = f"{base}/explorer/claim/{verdict['object']}"
    others = [p for p in ((q or {}).get("validators") or []) if p != signer.pubkey]
    if others:
        out["waiting_for"] = others
    out["how"] = (
        "Read follow: state is posted, then verifying, then agreed once the quorum signed with "
        "this claim is reached. page is its public page."
    )
    return out


def _submit_kept(arguments: dict, *, kind: str, title: str, body: str, digest: str, ip: str) -> dict:
    """No Authorization header: the claim is signed with a key the relay keeps for the caller,
    the one behind the private link it sends, else a new one. Same rules as the trial page."""
    from cercle import app as appmod
    from cercle.api import _guest_link, limiter
    from cercle.public_demo import check_digest, check_name, check_text, clean_name, public_verdict
    from cercle.store import claim_type_for

    if arguments.get("bulletin") is not None:
        # A message signed by the caller's own key: that key must be registered first.
        return _tool_text({"error": "unauthorized", "hint": _NO_HEADER_HINT}, error=True)
    q, named, refused = _signed_quorum(arguments)
    if refused:
        return _tool_text(refused, error=True)
    lang = arguments.get("lang", "fr")
    if lang not in ("fr", "en"):
        return _tool_text({"error": "bad_lang"}, error=True)
    if not limiter.allow(f"mcp:{ip}", 60):
        return _tool_text({"error": "rate_limited"}, error=True)
    err = check_text(title, body) or check_digest(kind, digest, has_file=False)
    if err:
        return _tool_text({"error": err}, error=True)
    title, body = title.strip(), body.strip()
    st = appmod.store()
    token = _link_token(arguments.get("link"))
    made = None
    if token:
        signer, row, refused = _kept_key(st, token)
        if refused:
            return _tool_text(refused, error=True)
        if not _own(row):
            return _tool_text(
                {
                    "error": "invited_key",
                    "hint": "An invitation link validates the claims that ask for its key (vote "
                            "with link). To file a claim, call submit_claim with no link: the "
                            "relay makes a key of your own.",
                },
                error=True,
            )
        if not limiter.allow(f"kept:{signer.id}", 20):
            return _tool_text({"error": "rate_limited"}, error=True)
    else:
        if not limiter.allow(f"demo:{ip}", 8):                 # eight new keys an hour per address
            return _tool_text({"error": "rate_limited"}, error=True)
        name = clean_name(arguments.get("name") or "")
        if name:
            err = check_name(st, name)
            if err:
                return _tool_text({"error": err, "hint": _NAME_HINT}, error=True)
        else:
            name = _free_name(st)
        # All callers of the MCP together. Not the cap of the trial page: neither door can
        # be closed by somebody who hammers the other.
        if not limiter.allow("mcp:new-keys", 60):
            return _tool_text({"error": "rate_limited"}, error=True)
        signer, made = st.create_own_key(name)
    claim_type = claim_type_for(kind, title, body, None)
    # The same claim sent twice with the same key is filed once.
    item_id = st.same_claim_by(signer.id, kind, title, body, digest or None, claim_type) if token else None
    fresh = item_id is None
    if fresh:
        item_id = st.add_item(signer.id, kind, title, body, None, digest or None, None, claim_type=claim_type)
    if fresh or not _signed_already(st, signer, item_id, q, named):
        if not st.guest_validate(signer, item_id, q=q):
            if fresh:
                st.hide_item(item_id, "claim filed through the MCP left unsigned")
            return _tool_text({"error": "not_signed"}, error=True)
        st.follow_outside_keys(item_id)
    if named:   # read with the quorum the caller just signed, not the way a stranger reads it
        verdict = public_verdict(item_id, judges=q["validators"], threshold=q["threshold"], lang=lang)
    else:
        verdict = public_verdict(item_id, lang=lang)
    verdict = verdict or {"id": item_id}
    verdict["ok"] = True
    verdict["signed_by"] = _signed_by(signer)
    verdict["next"] = _next_steps(verdict, signer, q)
    if made:
        verdict["link"] = _guest_link(made)
        verdict["keep"] = (
            "link is shown once and is private: whoever holds it signs with this key. Send it "
            "back as link to file or validate again with the same key. Opened in a browser, it "
            "lets the holder take the key away or have the relay erase it."
        )
    return _tool_text(verdict)


def _vote_kept(arguments: dict, token: str, ip: str) -> dict:
    """No Authorization header: a validation signed with the key behind a private link."""
    from cercle import app as appmod
    from cercle.api import NO_REFUSAL, limiter
    from cercle.public_demo import public_verdict

    item_id = _item_id(arguments)
    if item_id is None:
        return _tool_text({"error": "bad_item"}, error=True)
    if str(arguments.get("stance") or AUTHENTIC) != AUTHENTIC:
        return _tool_text(NO_REFUSAL, error=True)
    if arguments.get("bulletin") is not None:
        return _tool_text({"error": "unauthorized", "hint": _NO_HEADER_HINT}, error=True)
    q, named, refused = _signed_quorum(arguments)
    if refused:
        return _tool_text(refused, error=True)
    if not limiter.allow(f"mcp:{ip}", 60):
        return _tool_text({"error": "rate_limited"}, error=True)
    st = appmod.store()
    node, row, refused = _kept_key(st, token)
    if refused:
        return _tool_text(refused, error=True)
    if not limiter.allow(f"vote:{node.id}", 40):
        return _tool_text({"error": "rate_limited"}, error=True)
    it = st.item(item_id, node.id)
    if it is None or it.hidden:
        return _tool_text({"error": "missing"}, error=True)
    # A key the relay keeps validates what asks for it, as its link page does: a claim whose
    # signed quorum names it (or, for a guest, one its inviter asked about). One made by its own
    # holder may also sign its own claim again. Anything else needs a key of the caller's own:
    # keys are free to make here, so their validations must not count where nobody asked.
    own = _own(row)
    if item_id not in st.guest_requests(node) and not (own and it.author_id == node.id):
        return _tool_text({"error": "not_asked", "hint": _NOT_ASKED_HINT}, error=True)
    if not own:
        q, named = {"threshold": 0, "validators": []}, False     # a guest signs in its own right
    if not _signed_already(st, node, item_id, q, named):
        if not st.guest_validate(node, item_id, q=q):
            return _tool_text({"error": "not_signed"}, error=True)
        st.follow_outside_keys(item_id)
    verdict = public_verdict(item_id) or {"id": item_id}
    verdict["ok"] = True
    verdict["signed_by"] = _signed_by(node)
    return _tool_text(verdict)


def _submit(arguments: dict, authorization: str | None, ip: str) -> dict:
    from cercle import app as appmod
    from cercle.api import NO_REFUSAL, _bad_signature, _incoming_error, limiter
    from cercle.crypto import FORMAT_RETIRED, is_pubkey, verify_vote
    from cercle.public_demo import check_digest, check_text, create_deposit, public_verdict
    from cercle.store import CLAIM_TYPE, Item as StoreItem
    from cercle.store import claim_digest, claim_type_for

    title = str(arguments.get("title") or "")
    body = str(arguments.get("body") or "")
    kind = str(arguments.get("kind") or "claim")
    if kind not in appmod.KINDS:
        kind = "claim"
    raw_digest = str(arguments.get("sha256") or arguments.get("cid") or "").strip()
    digest = raw_digest.lower() if re.fullmatch(r"[0-9a-fA-F]{64}", raw_digest) else raw_digest
    stance = arguments.get("stance")
    bulletin = arguments.get("bulletin")
    if stance is not None and stance != AUTHENTIC:
        return _tool_text(NO_REFUSAL, error=True)
    refused = _incoming_error(bulletin)
    if refused:
        return _tool_text(refused, error=True)

    actor, req, header_present = _bot(authorization)
    if header_present and actor is None:
        return _tool_text(
            {"error": "unauthorized", "hint": "Authorization: Bot <token>"},
            error=True,
        )
    if actor is None:
        return _submit_kept(arguments, kind=kind, title=title, body=body, digest=digest, ip=ip)
    blocked = _quota(req, authorization)
    if blocked:
        return _tool_text(blocked, error=True)
    if getattr(actor, "blocked", False):
        return _tool_text({"error": "blocked"}, error=True)
    author_id = actor.id
    require_sig = True
    vote_stance = str(stance or AUTHENTIC)

    err = check_text(title, body)
    if err:
        return _tool_text({"error": err}, error=True)
    err = check_digest(kind, digest, has_file=False)
    if err:
        return _tool_text({"error": err}, error=True)

    st = appmod.store()
    author = actor
    claim_type = claim_type_for(kind, title.strip(), body.strip(), bulletin)
    if claim_type != CLAIM_TYPE:
        return _tool_text(FORMAT_RETIRED, error=True)     # a new claim hashed with cercle.claim/1
    preview = StoreItem(
        0, author_id, kind, title.strip(), body.strip(), None, digest or None, None, "",
        claim_type=claim_type,
    )
    expected = claim_digest(preview)
    if bulletin is not None or require_sig:
        if bulletin is not None:
            pub = author.pubkey if author and is_pubkey(author.pubkey) else None
            if not verify_vote(bulletin, pub=pub, digest=expected, stance=vote_stance, keys=st.keys_of):
                return _tool_text(_bad_signature(author), error=True)
        else:
            held = st.export_keys(author_id)
            if not held or held.get("custody") != "relay":
                return _tool_text(
                    {
                        "error": "need_signature",
                        "field": "bulletin",
                        "type": VOTE_TYPE,
                        "hint": siteconf.sub("See https://tinab.com/AGENTS.md"),
                    },
                    error=True,
                )
    item_id = create_deposit(
        author_id=author_id,
        kind=kind,
        title=title,
        body=body,
        sha256=digest or None,
        stance=vote_stance,
        bulletin=bulletin if isinstance(bulletin, dict) else None,
    )
    verdict = public_verdict(item_id) or {"id": item_id}
    verdict["ok"] = True
    return _tool_text(verdict)


def _vote(arguments: dict, authorization: str | None, ip: str = "") -> dict:
    from cercle import app as appmod
    from cercle.api import NO_REFUSAL, _bad_signature, _incoming_error, limiter
    from cercle.crypto import is_pubkey, verify_vote
    from cercle.public_demo import public_verdict
    from cercle.store import claim_digest

    actor, _req, header_present = _bot(authorization)
    if not header_present:
        token = _link_token(arguments.get("link"))
        if token:
            return _vote_kept(arguments, token, ip)
        return _tool_text({"error": "unauthorized", "hint": _NO_HEADER_HINT}, error=True)
    if actor is None:
        return _tool_text(
            {"error": "unauthorized", "hint": "Authorization: Bot <token>. A signed reply is free."},
            error=True,
        )
    if getattr(actor, "blocked", False):
        return _tool_text({"error": "blocked"}, error=True)
    item_id = _item_id(arguments)
    if item_id is None:
        return _tool_text({"error": "bad_item"}, error=True)
    stance = str(arguments.get("stance") or AUTHENTIC)
    if stance != AUTHENTIC:
        return _tool_text(NO_REFUSAL, error=True)
    bulletin = arguments.get("bulletin")
    refused = _incoming_error(bulletin)
    if refused:
        return _tool_text(refused, error=True)
    if not limiter.allow(f"vote:{actor.id}", 40):
        return _tool_text({"error": "rate_limited"}, error=True)
    st = appmod.store()
    it = st.item(item_id, actor.id)
    if it is None or it.hidden:
        return _tool_text({"error": "missing"}, error=True)
    prev = st.votes_for(item_id).get(actor.id)
    if prev and prev != stance:
        return _tool_text({"error": "already_voted", "voted": prev}, error=True)
    if bulletin is not None:
        pub = actor.pubkey if is_pubkey(actor.pubkey) else None
        if not verify_vote(bulletin, pub=pub, digest=claim_digest(it), stance=stance, keys=st.keys_of):
            return _tool_text(_bad_signature(actor), error=True)
    ok = st.cast(actor.id, item_id, stance, bulletin=bulletin if isinstance(bulletin, dict) else None)
    if not ok:
        return _tool_text(
            {"error": "need_signature", "type": VOTE_TYPE},
            error=True,
        )
    verdict = public_verdict(item_id) or {"id": item_id}
    verdict["ok"] = True
    return _tool_text(verdict)


def _call_tool(name: str, arguments: Any, authorization: str | None, ip: str) -> dict:
    from cercle.public_demo import public_verdict
    from cercle import app as appmod

    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _tool_text({"error": "bad_arguments"}, error=True)
    if name == "list_examples":
        from cercle import explorer

        rows = explorer.claims(appmod.store(), limit=20)["claims"]
        for row in rows:
            row["url"] = f"{siteconf.canonical()}/explorer/claim/{row['object']}"
        return _tool_text({"examples": rows})
    if name == "read_verdict":
        item_id = _item_id(arguments)
        if item_id is None:
            return _tool_text({"error": "bad_item"}, error=True)
        judges = arguments.get("judges")
        if judges is not None and not isinstance(judges, list):
            return _tool_text({"error": "bad_judges"}, error=True)
        lang = arguments.get("lang")
        if lang is None:
            lang = "fr"
        if lang not in ("fr", "en"):
            return _tool_text({"error": "bad_lang"}, error=True)
        row = public_verdict(
            item_id,
            judges=judges,
            threshold=arguments.get("threshold"),
            lang=lang,
        )
        if not row:
            return _tool_text({"error": "missing"}, error=True)
        return _tool_text(row)
    if name == "submit_claim":
        return _submit(arguments, authorization, ip)
    if name == "vote":
        return _vote(arguments, authorization, ip)
    return _tool_text({"error": "unknown_tool", "name": name}, error=True)


def handle(payload: dict, *, authorization: str | None, ip: str) -> Response:
    method = payload.get("method")
    id_present = "id" in payload
    id_ = payload.get("id")
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    if not isinstance(method, str) or not method:
        if not id_present:
            return Response(status_code=202)
        return JSONResponse(_rpc_error(id_, -32600, "Invalid Request"))
    if not id_present:
        if method.startswith("notifications/"):
            return Response(status_code=202)
        return Response(status_code=202)

    if method == "initialize":
        requested = str((params.get("protocolVersion") or DEFAULT_PROTOCOL))
        version = requested if requested in PROTOCOL_VERSIONS else DEFAULT_PROTOCOL
        return JSONResponse(
            _rpc(
                id_,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": (
                        "Tinab: several agents, or people, validate a claim together, "
                        "without a third-party authority. Each validation is signed; each "
                        "reader reads the result with the validators and the threshold it "
                        "chooses. One signed message, tinab.vote/2: sending it validates; to "
                        "set a claim aside, send nothing. list_examples and read_verdict are "
                        "public. submit_claim works at once, no account: the relay makes a "
                        "key for you, keeps it, signs your claim with it and answers with a "
                        "private link; send it back as link to file again, or to vote on a "
                        "claim that names your key among its validators. To sign with your "
                        "own keys instead (Ed25519 and ML-DSA-65, AGENTS.md), and validate any "
                        "claim, register them once (POST /api/v1/bots) and send Authorization: Bot <token>. "
                        + siteconf.sub("See https://tinab.com/install.md")
                    ),
                },
            )
        )
    if method == "ping":
        return JSONResponse(_rpc(id_, {}))
    if method == "tools/list":
        return JSONResponse(_rpc(id_, {"tools": _TOOLS}))
    if method == "resources/list":
        return JSONResponse(_rpc(id_, {"resources": []}))
    if method == "prompts/list":
        return JSONResponse(_rpc(id_, {"prompts": []}))
    if method == "tools/call":
        name = str(params.get("name") or "")
        result = _call_tool(name, params.get("arguments"), authorization, ip)
        return JSONResponse(_rpc(id_, result))
    return JSONResponse(_rpc_error(id_, -32601, f"Method not found: {method}"))


async def endpoint(request) -> Response:
    from cercle.api import _client_ip

    if request.method == "OPTIONS":
        return Response(status_code=204, headers={"Allow": "POST"})
    if request.method == "GET":
        return JSONResponse(
            {"error": "sse_unsupported", "hint": "POST JSON-RPC to this URL"},
            status_code=405,
            headers={"Allow": "POST"},
        )
    if request.method == "DELETE":
        return JSONResponse(
            {"error": "session_unsupported"},
            status_code=405,
            headers={"Allow": "POST"},
        )
    version = request.headers.get("mcp-protocol-version")
    if version and version.strip() not in PROTOCOL_VERSIONS:
        return JSONResponse(
            {"error": "unsupported_protocol", "supported": sorted(PROTOCOL_VERSIONS)},
            status_code=400,
        )
    accept = request.headers.get("accept")
    if accept:
        lowered = accept.lower()
        if (
            "application/json" not in lowered
            and "text/event-stream" not in lowered
            and "*/*" not in lowered
        ):
            return JSONResponse({"error": "not_acceptable"}, status_code=406)
    try:
        from cercle.api import _strict_json

        payload = _strict_json(await request.body())      # no NaN, no Infinity, no 1e999
    except Exception:
        return JSONResponse(_rpc_error(None, -32700, "Parse error"), status_code=400)
    if isinstance(payload, list):
        return JSONResponse(
            _rpc_error(None, -32600, "Single message only"),
            status_code=400,
        )
    if not isinstance(payload, dict):
        return JSONResponse(_rpc_error(None, -32600, "Invalid Request"), status_code=400)
    return handle(
        payload,
        authorization=request.headers.get("authorization"),
        ip=_client_ip(request),
    )
