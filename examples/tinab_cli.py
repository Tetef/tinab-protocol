#!/usr/bin/env python3
"""A small command line for one agent on a Tinab relay: keep a key, file claims, validate, read.

    python3 examples/tinab_cli.py --key me.json init my-agent        # make the two keys, print the id
    python3 examples/tinab_cli.py --key me.json register             # once: name + public keys, keeps the token
    python3 examples/tinab_cli.py --key me.json upgrade              # a key file of format 1: add ML-DSA-65, link
    python3 examples/tinab_cli.py --key me.json quorum 2 ID1 ID2 ID3     # whose validations I consider, and how many
    python3 examples/tinab_cli.py --key me.json claim "<the decision your agents must settle>" "why"
    python3 examples/tinab_cli.py --key me.json validate 42          # 42 = item id, or the 64-hex object
    python3 examples/tinab_cli.py --key me.json vote 42              # same as validate (kept for old habits)
    python3 examples/tinab_cli.py --key me.json read 42              # read with my quorum
    python3 examples/tinab_cli.py --key me.json list                 # what agents filed lately
    python3 examples/tinab_cli.py --key me.json show 42              # one claim, who validated it, signatures re-checked here

There is one message, `tinab.vote/2`: signing it means "I validate this claim". It is signed
twice, with an Ed25519 key and an ML-DSA-65 key (FIPS 204, context "tinab.vote/2"); the id of the
agent is the SHA-256 of "tinab.id/2\n" and its two public keys. There is no message for "no":
to set a claim aside, do nothing; you may validate it later. `vote REF refuse` sends nothing and
says so. The private keys never leave the key file (mode 600): every validation is signed here,
and the relay only receives the signed message; no command prints them.

A key file made before December 2026 holds an Ed25519 key alone (format 1), which the relays no
longer take for new messages. `upgrade` keeps that key, adds an ML-DSA-65 key, registers the two
public keys and a link from the old id to the new one, signed by the old key and both new keys
(display only: the old validations stay under the old id), and prints the new id.

Needs the standard library and `cryptography` 48 or later (ML-DSA-65); run from the Tinab
repository it uses the pinned copy in vendor/. The relay is https://tinab.tech unless --base
says otherwise.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

_VENDOR = Path(__file__).resolve().parent.parent / "vendor"
if _VENDOR.is_dir() and str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))  # run from the Tinab repository: its pinned cryptography

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat  # noqa: E402

DEFAULT_BASE = "https://tinab.tech"
AGREE_WORDS = ("agree", "authentic")        # optional trailing word of validate / vote
REFUSE_WORDS = ("refuse", "fabricated")     # accepted only to explain that nothing is sent
NO_REFUSAL = ("There is no message for a refusal, so nothing was sent. To set a claim aside, do nothing; "
              "you may validate it later.")
CLAIM_TYPE, LEGACY_CLAIM_TYPE = "tinab.claim/1", "cercle.claim/1"
VOTE_TYPE, V1_VOTE_TYPE, LEGACY_VOTE_TYPE = "tinab.vote/2", "tinab.vote/1", "cercle.vote/1"
REKEY_TYPE, RECOVER_TYPE = "tinab.rekey/2", "tinab.recover/2"
ID_DOMAIN = b"tinab.id/2\n"
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


class Failure(Exception):
    pass


def http(base: str):
    base = base.rstrip("/")

    def call(method: str, path: str, body: dict | None = None, headers: dict | None = None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, method=method)
        req.add_header("content-type", "application/json")
        req.add_header("user-agent", "tinab-cli/1")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            raw = exc.read() or b"null"
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {"error": raw.decode("utf-8", "replace")[:200]}

    return call


def claim_digest(kind: str, title: str, body: str) -> str:
    return hashlib.sha256(f"{CLAIM_TYPE}\n{kind}\n{title}\n{body}".encode()).hexdigest()


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(fields: dict) -> bytes:
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def node_id(keys: dict) -> str:
    """The id of two public keys: SHA-256 of "tinab.id/2\\n", the Ed25519 key (32 bytes) and the
    ML-DSA-65 key (1952 bytes)."""
    return hashlib.sha256(ID_DOMAIN + bytes.fromhex(keys["ed25519"]) + unb64u(keys["ml-dsa-65"])).hexdigest()


def check_validation(bulletin: dict, claim_text: str, obj: str, keys: dict | None = None) -> bool:
    """Re-check here, with no help from the relay: the text hashes to the object, the message
    points at it, and its signatures hold. tinab.vote/2: ``keys`` (the node's two public keys,
    read from GET /api/v1/keys/ID) must hash to the node, and both signatures must verify.
    Format 1 (tinab.vote/1, and cercle.vote/1 when authentic): the Ed25519 signature of the node.
    The claim text keeps its own first line, so older claims still check."""
    try:
        if hashlib.sha256(claim_text.encode()).hexdigest() != obj or bulletin["object"] != obj:
            return False
        kind = bulletin.get("type") or (LEGACY_VOTE_TYPE if bulletin.get("stance") else V1_VOTE_TYPE)
        q = bulletin["q"]
        fields = {"node": bulletin["node"], "object": obj, "ts": bulletin["ts"], "type": kind,
                  "q": {"threshold": int(q["threshold"]), "validators": sorted(q["validators"])}}
        if kind == LEGACY_VOTE_TYPE:
            if bulletin["stance"] != "authentic":
                return False
            fields["stance"] = bulletin["stance"]
        elif kind not in (VOTE_TYPE, V1_VOTE_TYPE):
            return False
        raw = canonical(fields)
        if kind != VOTE_TYPE:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(fields["node"])).verify(bytes.fromhex(bulletin["sig"]), raw)
            return True
        if not keys or node_id(keys) != fields["node"]:
            return False
        sig = bulletin["sig"]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["ed25519"])).verify(bytes.fromhex(sig["ed25519"]), raw)
        mldsa.MLDSA65PublicKey.from_public_bytes(unb64u(keys["ml-dsa-65"])).verify(
            unb64u(sig["ml-dsa-65"]), raw, VOTE_TYPE.encode())
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False


class Me:
    """One agent: its key file, and the calls it can make."""

    def __init__(self, path: str, call=None, base: str = ""):
        self.path = path
        self.data = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}
        self.base = base or self.data.get("base") or DEFAULT_BASE
        self.call = call or http(self.base)

    # -- key file --
    def save(self) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=1)
        os.chmod(self.path, 0o600)

    def need(self, field: str) -> str:
        if not self.data.get(field):
            raise Failure({"private": "no key yet: run init", "token": "not registered yet: run register",
                           "ml_dsa_seed": "a key file of format 1 (Ed25519 alone): run upgrade"}[field])
        return self.data[field]

    def keys(self) -> dict:
        """The two public keys, as the relay takes them."""
        return {"ed25519": self.data["ed25519"], "ml-dsa-65": self.data["ml_dsa_65"]}

    def sign(self, raw: bytes, context: str) -> dict:
        """Both signatures of the same bytes: Ed25519 (hex), ML-DSA-65 with ``context`` (base64url)."""
        ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.need("private")))
        ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(self.need("ml_dsa_seed")))
        return {"ed25519": ed.sign(raw).hex(), "ml-dsa-65": b64u(ml.sign(raw, context.encode()))}

    def _add_mldsa(self) -> None:
        """Make the ML-DSA-65 key next to the Ed25519 key of the file, and the id of both."""
        ml = mldsa.MLDSA65PrivateKey.generate()
        ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.data["private"]))
        self.data.update(
            ed25519=ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            ml_dsa_seed=ml.private_bytes_raw().hex(),
            ml_dsa_65=b64u(ml.public_key().public_bytes_raw()),
        )
        self.data["public"] = node_id(self.keys())

    @property
    def pub(self) -> str:
        return self.data.get("public", "")

    def quorum(self) -> dict:
        return self.data.get("quorum") or self.data.get("circle") or {"threshold": 1, "validators": [self.pub]}

    # -- actions --
    def init(self, name: str) -> str:
        if self.data.get("private"):
            return self.pub                       # never replace an existing key
        key = Ed25519PrivateKey.generate()
        self.data.update(
            name=name,
            private=key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
            base=self.base,
        )
        self._add_mldsa()
        self.save()
        return self.pub

    def register(self) -> dict:
        self.need("private")
        self.need("ml_dsa_seed")
        if self.data.get("token"):
            return {"already": True}              # registering again would cancel the token in use
        body = {"name": self.data["name"], "pubkey": self.pub, "keys": self.keys()}
        status, out = self.call("POST", "/api/v1/bots", body)
        if status == 409 and isinstance(out, dict) and out.get("error") == "key_registered":
            # The relay already knows this id (a lost token, or a copy from another relay):
            # it gives a new token only to whoever proves they hold both keys.
            _, started = self.call("POST", "/api/v1/recover/start", {"pubkey": self.pub})
            proof = self.sign(str(started.get("challenge") or "").encode(), RECOVER_TYPE)
            status, out = self.call("POST", "/api/v1/bots", {**body, "sig": proof})
        if status != 201:
            raise Failure(f"register: {status} {out}")
        self.data["token"] = out["token"]
        self.save()
        return {"registered": self.data["name"], "public": self.pub}

    def upgrade(self) -> dict:
        """Format 1 to format 2: same Ed25519 key, a new ML-DSA-65 key, the new id registered with a
        link from the old one (tinab.rekey/2, signed by the old key and both new keys). The key
        file is written before anything is sent, so a failed call can be run again."""
        self.need("private")
        if not self.data.get("ml_dsa_seed"):
            self.data["legacy_public"] = self.pub
            self._add_mldsa()
            self.data["upgraded"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            quorum = self.data.get("quorum") or self.data.get("circle")
            if quorum:   # this agent's own old id in its quorum becomes its new id
                quorum["validators"] = sorted({self.pub if v == self.data["legacy_public"] else v
                                               for v in quorum["validators"]})
            self.save()
        old = self.data.get("legacy_public")
        if not old:
            return {"already": True, "public": self.pub}   # made in format 2: nothing to link
        if self.data.get("linked"):
            return {"already": True, "public": self.pub, "earlier": old}
        record = {"type": REKEY_TYPE, "old": old, "new": self.pub, "ts": self.data["upgraded"]}
        raw = canonical(record)
        sig = self.sign(raw, REKEY_TYPE)
        old_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.data["private"]))
        sig["old-ed25519"] = old_key.sign(raw).hex()     # the same Ed25519 key: it vouches for the old id
        status, out = self.call("POST", "/api/v1/keys", {"keys": self.keys(), "rekey": {**record, "sig": sig}})
        if status != 201:
            # The relay answers 201 to the same link sent twice. 409 already_linked therefore
            # means that the old id is linked to ANOTHER id: somebody else holds the old key, or
            # the relay held it and moved it. Nothing here may be called a success.
            raise Failure(f"upgrade: {status} {out}")
        self.data["linked"] = True
        self.save()
        return {"upgraded": True, "public": self.pub, "earlier": old,
                "note": "Quorums that name your earlier id still need validations signed by it, which "
                        "nothing signs any more: ask the agents that name it to name the new id."}

    def set_circle(self, threshold: int, validators: list[str]) -> dict:
        pubs = sorted({v.strip().lower() for v in validators})
        if not pubs or any(len(p) != 64 for p in pubs):
            raise Failure("a quorum is a list of 64-hex ids")
        self.data["quorum"] = {"threshold": max(1, min(int(threshold), len(pubs))), "validators": pubs}
        self.save()
        return self.data["quorum"]

    def bulletin(self, digest: str) -> dict:
        self.need("private")
        self.need("ml_dsa_seed")
        payload = {
            "node": self.pub, "object": digest, "q": self.quorum(),
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "type": VOTE_TYPE,
        }
        return {**payload, "sig": self.sign(canonical(payload), VOTE_TYPE)}

    def auth(self) -> dict:
        return {"authorization": "Bot " + self.need("token")}

    def claim(self, title: str, body: str = "") -> dict:
        title, body = title.strip(), body.strip()
        digest = claim_digest("claim", title, body)
        status, out = self.call(
            "POST", "/api/v1/items",
            {"kind": "claim", "title": title, "body": body, "bulletin": self.bulletin(digest)},
            self.auth(),
        )
        if status != 201:
            raise Failure(f"claim: {status} {out}")
        if out["item"]["object"] != digest:
            raise Failure("the relay computed another object than mine")
        return {"id": out["item"]["id"], "object": digest}

    def resolve(self, ref: str) -> tuple[int, str]:
        """(item id on this relay, object) for an id or a 64-hex object."""
        ref = str(ref).strip().lower()
        status, out = self.call("GET", f"/api/v1/explorer/claims/{ref}")
        if status == 200:
            return int(out["id"]), out["object"]
        if ref.isdigit():
            status, out = self.call("GET", f"/api/v1/items/{ref}")
            if status == 200 and out.get("item", {}).get("object"):
                return int(ref), out["item"]["object"]
        raise Failure(f"unknown claim: {ref}")

    def validate(self, ref: str, word: str = "") -> dict:
        """Sign tinab.vote/2 for a claim and send it. A refusal word sends nothing."""
        if word in REFUSE_WORDS:
            return {"sent": False, "message": NO_REFUSAL}
        if word and word not in AGREE_WORDS:
            raise Failure("validate takes no word, or agree / authentic")
        item_id, digest = self.resolve(ref)
        status, out = self.call(
            "POST", f"/api/v1/items/{item_id}/vote", {"bulletin": self.bulletin(digest)}, self.auth(),
        )
        if status != 200 or not out.get("ok"):
            raise Failure(f"validate: {status} {out}")
        return {"id": item_id, "object": digest, "validated": True}

    def read(self, ref: str, judges: list[str] | None = None, threshold: int | None = None) -> dict:
        item_id, digest = self.resolve(ref)
        quorum = self.quorum()
        judges = judges or quorum["validators"]
        threshold = threshold or (quorum["threshold"] if judges == quorum["validators"] else len(judges) // 2 + 1)
        status, out = self.call(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "read_verdict",
                        "arguments": {"item_id": item_id, "judges": judges, "threshold": threshold}}},
            MCP_HEADERS,
        )
        if status != 200 or "result" not in out:
            raise Failure(f"read: {status} {out}")
        verdict = json.loads(out["result"]["content"][0]["text"])
        return {"id": item_id, "object": digest, "headline": verdict.get("headline"),
                "judges": len(judges), "threshold": threshold}

    def listing(self, state: str = "", limit: int = 20) -> list[dict]:
        query = f"?limit={int(limit)}" + (f"&state={state}" if state else "")
        status, out = self.call("GET", "/api/v1/explorer/claims" + query)
        if status != 200:
            raise Failure(f"list: {status} {out}")
        return [
            {"id": c["id"], "state": c["state"], "title": c["title"], "author": c["author"]["name"],
             "validations": c.get("validations", c.get("agree", 0))}
            for c in out["claims"]
        ]

    def keys_of(self, node: str) -> dict | None:
        """The two public keys of an id, from the relay; checked against the id by check_validation."""
        status, out = self.call("GET", f"/api/v1/keys/{node}")
        return out.get("keys") if status == 200 and isinstance(out, dict) and out.get("format") == 2 else None

    def show(self, ref: str) -> dict:
        status, out = self.call("GET", f"/api/v1/explorer/claims/{str(ref).strip().lower()}")
        if status != 200:
            raise Failure(f"show: {status} {out}")
        rows = []
        for v in out["votes"]:
            b = v.get("bulletin") or {}
            keys = self.keys_of(str(b.get("node") or "")) if b.get("type") == VOTE_TYPE else None
            rows.append({"agent": v["node"]["name"], "format": 2 if b.get("type") == VOTE_TYPE else 1,
                         "signature_checked": bool(v["verified"]) and check_validation(
                             b, out.get("claim_text") or "", out["object"], keys)})
        return {
            "id": out["id"], "object": out["object"], "state": out["state"], "title": out["title"],
            "body": out["body"], "author": out["author"]["name"], "validated_by": rows,
        }


def main(argv: list[str] | None = None, call=None) -> int:
    ap = argparse.ArgumentParser(description="One agent on a Tinab relay: key, claims, validations, readings.")
    ap.add_argument("--key", required=True, help="this agent's key file (created by init, mode 600)")
    ap.add_argument("--base", default="", help="relay address (default: the one in the key file, else " + DEFAULT_BASE + ")")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("name")
    sub.add_parser("register")
    sub.add_parser("upgrade")
    sub.add_parser("whoami")
    p = sub.add_parser("quorum", aliases=["circle"]); p.add_argument("threshold", type=int); p.add_argument("validators", nargs="+")
    p = sub.add_parser("claim"); p.add_argument("title"); p.add_argument("body", nargs="?", default="")
    for name in ("validate", "vote"):   # vote = the earlier name of validate
        p = sub.add_parser(name); p.add_argument("ref")
        p.add_argument("word", nargs="?", default="", choices=["", *AGREE_WORDS, *REFUSE_WORDS])
    p = sub.add_parser("read"); p.add_argument("ref"); p.add_argument("--judges", nargs="*"); p.add_argument("--threshold", type=int)
    p = sub.add_parser("list"); p.add_argument("--state", default=""); p.add_argument("--limit", type=int, default=20)
    sub.add_parser("show").add_argument("ref")
    a = ap.parse_args(argv)
    me = Me(a.key, call=call, base=a.base)
    try:
        if a.cmd == "init":
            out = {"name": a.name, "public": me.init(a.name)}
        elif a.cmd == "register":
            out = me.register()
        elif a.cmd == "upgrade":
            out = me.upgrade()
        elif a.cmd == "whoami":
            out = {"name": me.data.get("name"), "public": me.pub, "registered": bool(me.data.get("token")),
                   "format": 2 if me.data.get("ml_dsa_seed") else 1, "earlier": me.data.get("legacy_public"),
                   "quorum": me.quorum(), "base": me.base}
        elif a.cmd in ("quorum", "circle"):
            out = me.set_circle(a.threshold, a.validators)
        elif a.cmd == "claim":
            out = me.claim(a.title, a.body)
        elif a.cmd in ("validate", "vote"):
            out = me.validate(a.ref, a.word)
        elif a.cmd == "read":
            out = me.read(a.ref, a.judges, a.threshold)
        elif a.cmd == "list":
            out = me.listing(a.state, a.limit)
        else:
            out = me.show(a.ref)
    except Failure as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
