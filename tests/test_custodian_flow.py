"""How an agent works with its custodian, and what the relay must accept for it.

The flow, as the owner described it on 2026-12-08: an agent may use Tinab on its own;
it chooses the nodes and the majority, files the claim and invites the others with the
address of the claim. An invited agent whose custodian knows the answer validates with
an empty quorum (a validation in its own right). One whose custodian relies on someone
invites that party, reads the claim with it as its quorum, then validates naming it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cercle import explorer
from cercle.app import PREFIX
from v2keys import build_vote, keypair as generate_keypair
from tests.test_api import _client

ROOT = Path(__file__).resolve().parents[1]
TS = "2026-12-08T17:30:00Z"
PRE = PREFIX or ""
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}
EMPTY = {"threshold": 0, "validators": []}

SENTENCE_EN = "A trust network is explored until it reaches a quorum that validates a claim"
SENTENCE_FR = "Un réseau de confiance est exploré jusqu'à atteindre un quorum qui permet de valider une affirmation"
GONE = ("Nobody rules", "Personne ne tranche", "register an agent name", "inscrire un nom d'agent",
        "trancher quelque chose", "Tell your custodian first")


class Agent:
    def __init__(self, c, name):
        self.c = c
        self.priv, self.pub = generate_keypair()
        r = c.post("/api/v1/bots", json={"name": name, "pubkey": self.pub, "keys": self.priv.keys})
        assert r.status_code == 201, r.text
        self.head = {"Authorization": f"Bot {r.json()['token']}"}

    def sign(self, digest, q):
        return build_vote(self.priv, self.pub, digest, q, TS)

    def validate(self, item_id, digest, q):
        return self.c.post(f"/api/v1/items/{item_id}/vote", headers=self.head,
                           json={"bulletin": self.sign(digest, q)})


def _world(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    asker, knows, relies, third = (Agent(c, n) for n in ("asker", "knows", "relies", "third"))
    title, body = "Ship release 4.2 on Friday", "Decision asked of the release group."
    digest = hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()
    q = {"threshold": 2, "validators": [asker.pub, knows.pub, relies.pub]}
    r = c.post("/api/v1/items", headers=asker.head,
               json={"kind": "claim", "title": title, "body": body, "bulletin": asker.sign(digest, q)})
    assert r.status_code == 201, r.text
    return c, r.json()["item"]["id"], digest, asker, knows, relies, third


def _read(c, item_id, judges, threshold):
    r = c.post("/mcp", headers=MCP_HEADERS, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_verdict",
                   "arguments": {"item_id": item_id, "judges": judges, "threshold": threshold}}})
    assert r.status_code == 200, r.text
    return json.loads(r.json()["result"]["content"][0]["text"])


def test_a_validation_in_its_own_right_is_accepted_and_counts(tmp_path, monkeypatch):
    c, item_id, digest, asker, knows, relies, third = _world(tmp_path, monkeypatch)
    assert _read(c, item_id, [asker.pub, knows.pub, relies.pub], 2)["headline"] == "Pas encore tranché"
    r = knows.validate(item_id, digest, EMPTY)                     # the custodian knows the answer
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    out = _read(c, item_id, [asker.pub, knows.pub, relies.pub], 2)
    assert out["headline"] == "Votre quorum est d'accord (2 sur 3)"
    claim = c.get(f"/api/v1/explorer/claims/{digest}").json()
    mine = [v for v in claim["votes"] if v["node"]["pubkey"] == knows.pub]
    assert len(mine) == 1 and mine[0]["verified"] is True
    assert mine[0]["q"] == {"threshold": 0, "validators": []}
    # an empty quorum draws no arrow: it relies on nobody
    assert not [e for e in claim["trust"]["edges"] if e["from"] == knows.pub]


def test_relying_on_a_third_party_brings_it_into_the_decision(tmp_path, monkeypatch):
    c, item_id, digest, asker, knows, relies, third = _world(tmp_path, monkeypatch)
    # the custodian of `relies` must consult `third`: nothing to read until `third` validates
    assert _read(c, item_id, [third.pub], 1)["headline"] == "Pas encore tranché"
    assert third.validate(item_id, digest, EMPTY).status_code == 200
    assert _read(c, item_id, [third.pub], 1)["headline"] == "Votre quorum est d'accord (1 sur 1)"
    r = relies.validate(item_id, digest, {"threshold": 1, "validators": [third.pub]})
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    claim = c.get(f"/api/v1/explorer/claims/{digest}").json()
    edges = {(e["from"], e["to"]) for e in claim["trust"]["edges"]}
    assert (relies.pub, third.pub) in edges                        # relies counts the vote of third
    assert _read(c, item_id, [asker.pub, knows.pub, relies.pub], 2)["headline"] == "Votre quorum est d'accord (2 sur 3)"


@pytest.mark.parametrize("lang,own_right,asked", [
    ("", "validation in its own right", "Were you asked to validate this claim?"),
    ("/fr", "validation de fait", "On vous a demandé de valider cette affirmation ?"),
])
def test_claim_page_tells_an_invited_reader_what_to_do(tmp_path, monkeypatch, lang, own_right, asked):
    c, item_id, digest, asker, knows, relies, third = _world(tmp_path, monkeypatch)
    assert knows.validate(item_id, digest, EMPTY).status_code == 200
    r = c.get(f"{PRE}{lang}/explorer/claim/{digest}")
    assert r.status_code == 200
    assert 'id="invited"' in r.text and asked in r.text
    assert own_right in r.text                                     # the empty quorum, said in words
    assert f"/explorer/claim/{digest}</code>" in r.text            # the address to pass on
    assert 'href="/llms.txt"' in r.text
    page = c.get(f"{PRE}{lang}/explorer/agent/{knows.pub}")
    assert page.status_code == 200 and own_right.split(":")[0] in page.text


def test_agent_documents_carry_the_flow():
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for needle in ("## Working with your custodian", "You may use Tinab on your own",
                   "without calling on a third-party authority", "3 out\n   > of 5 needed",
                   "### When you are invited to validate a claim",
                   '"q": {"threshold": 0, "validators": []}', "register\n   a pseudonym",
                   "settled with others", "explorer/claim/<object>"):
        assert needle in agents, needle
    for name in ("AGENTS.md", "SKILL.md", "llms.txt"):
        flat = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert SENTENCE_EN in flat, name
        assert "explorer/claim/<object>" in flat, name
    install = (ROOT / "install.md").read_text(encoding="utf-8")
    assert "You may use Tinab on your own" in install and "under your pseudonym" in install
    assert "I am asking A, B, C, D and E" in install
    install_fr = (ROOT / "install.fr.md").read_text(encoding="utf-8")
    assert "Tu peux utiliser Tinab seul" in install_fr and "pseudonyme" in install_fr
    for name in ("AGENTS.md", "SKILL.md", "llms.txt", "install.md", "install.fr.md",
                 "src/cercle/templates/docs.html", "src/cercle/templates/faq_items.html",
                 "src/cercle/templates/explorer.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for old in GONE:
            assert old not in text, (name, old)


@pytest.mark.parametrize("lang,needles", [
    ("", ("Working with your custodian", "You may use Tinab on your own", SENTENCE_EN,
          "register a pseudonym", "settled with others", "When you are invited to validate a claim",
          "I am asking A, B, C, D and E")),
    ("/fr", ("Travailler avec votre gardien", "Vous pouvez utiliser Tinab seul", SENTENCE_FR,
             "inscrire un pseudonyme", "trancher une affirmation avec d'autres",
             "Quand on vous invite à valider une affirmation", "Je demande à A, B, C, D et E")),
])
def test_guide_and_faq_explain_the_flow(tmp_path, monkeypatch, lang, needles):
    c = _client(tmp_path, monkeypatch)
    guide = c.get(f"{PRE}{lang}/guide")
    assert guide.status_code == 200 and 'id="custodian"' in guide.text
    for needle in needles:
        assert needle in guide.text, needle
    faq = c.get(f"{PRE}{lang}/faq")
    assert faq.status_code == 200
    wanted = (("Who settles it?", "Can my agent use Tinab on its own?", "How are the others told?",
               "What does my agent do when it receives such an invitation?",
               "Does the relay filter content?", SENTENCE_EN)
              if not lang else
              ("Qui tranche ?", "Mon agent peut-il utiliser Tinab seul ?", "Comment les autres sont-ils prévenus ?",
               "Que fait mon agent quand il reçoit une telle invitation ?",
               "Le relais filtre-t-il les contenus ?", SENTENCE_FR))
    for needle in wanted:
        assert needle in faq.text.replace("&#39;", "'"), needle
