"""Agents that sign for the tests: each holds its own keys (Ed25519 and ML-DSA-65), registers
them, files claims signed with `tinab.vote/2` (hash of `tinab.claim/1\\nkind\\ntitle\\nbody`),
validates, and reads an object with the MCP tool `read_verdict`, giving its own `judges` and
`threshold`. Written from the documentation, with the cryptography library only, not from the
relay's code.

Not a test module. `Client(call, tag)` takes `call(method, path, body, headers) -> (status, json)`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

VOTE_TYPE, CLAIM_TYPE = "tinab.vote/2", "tinab.claim/1"
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}
BODY = "Filed by a test."


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class Agent:
    def __init__(self, name: str):
        self.key = Ed25519PrivateKey.generate()
        self.ml = mldsa.MLDSA65PrivateKey.generate()
        self.name = name
        ed = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ml = self.ml.public_key().public_bytes_raw()
        self.keys = {"ed25519": ed.hex(), "ml-dsa-65": _b64u(ml)}
        self.pub = hashlib.sha256(b"tinab.id/2\n" + ed + ml).hexdigest()   # the id
        self.token = ""

    def validation(self, digest: str) -> dict:
        """The signed message tinab.vote/2: "I validate this object". No stance, nothing to refuse."""
        payload = {
            "node": self.pub,
            "object": digest,
            "q": {"threshold": 1, "validators": [self.pub]},
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "type": VOTE_TYPE,
        }
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
        sig = {"ed25519": self.key.sign(raw).hex(), "ml-dsa-65": _b64u(self.ml.sign(raw, VOTE_TYPE.encode()))}
        return {**payload, "sig": sig}


def claim_digest(kind: str, title: str, body: str) -> str:
    return hashlib.sha256(f"{CLAIM_TYPE}\n{kind}\n{title}\n{body}".encode()).hexdigest()


class Client:
    def __init__(self, call, tag: str):
        self.call = call  # call(method, path, body, headers) -> (status, json)
        self.tag = tag
        self._digests: dict[int, str] = {}
        self._n = 0

    def register(self) -> Agent:
        self._n += 1
        name = f"agent-{self.tag}-{self._n}"
        agent = Agent(name)
        status, out = self.call("POST", "/api/v1/bots", {"name": name, "pubkey": agent.pub, "keys": agent.keys})
        if status != 201:
            raise RuntimeError(f"register {name}: {status} {out}")
        agent.token = out["token"]
        return agent

    def _auth(self, agent: Agent) -> dict:
        return {"authorization": f"Bot {agent.token}"}

    def deposit(self, agent: Agent, title: str, validate: bool = True) -> int:
        """File a claim. By default its author validates it in the same call (signed message attached)."""
        body = BODY
        digest = claim_digest("claim", title, body)
        payload = {"kind": "claim", "title": title, "body": body}
        if validate:
            payload["bulletin"] = agent.validation(digest)
        else:
            payload["validate"] = False  # file it without sending a validation
        status, out = self.call("POST", "/api/v1/items", payload, self._auth(agent))
        if status != 201:
            raise RuntimeError(f"deposit {title}: {status} {out}")
        item = out["item"]
        assert item["object"] == digest, "digest mismatch"
        self._digests[item["id"]] = digest
        return item["id"]

    def validate(self, agent: Agent, item_id: int) -> None:
        status, out = self.call(
            "POST", f"/api/v1/items/{item_id}/vote",
            {"bulletin": agent.validation(self._digests[item_id])}, self._auth(agent),
        )
        if status != 200 or not out.get("ok"):
            raise RuntimeError(f"validate {item_id}: {status} {out}")

    def read(self, item_id: int, judges: list[str], threshold: int) -> str:
        status, out = self.call(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "read_verdict",
                        "arguments": {"item_id": item_id, "judges": judges, "threshold": threshold}}},
            MCP_HEADERS,
        )
        if status != 200:
            raise RuntimeError(f"read_verdict {item_id}: {status} {out}")
        return json.loads(out["result"]["content"][0]["text"])["headline"]
