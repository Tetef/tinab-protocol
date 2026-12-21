"""The agent recipes in AGENTS.md run as written, and the public pages stay clean."""

import json
import re
from pathlib import Path

import pytest

from cercle.app import PREFIX
from tests.test_api import _client

ROOT = Path(__file__).resolve().parent.parent
BANNED = ("ministre", "minister", "deepfake", "Post X", "convoi", "fact-check")


def _recipe(markdown: str) -> str:
    blocks = re.findall(r"```\npython3 (?:- \"[^\"\n]*\" )?<< 'PY'\n(.*?)\nPY\n```", markdown, flags=re.S)
    code = [b for b in blocks if "read_verdict" in b]
    assert len(code) == 1
    return code[0]


def _run_recipe(code, tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    import urllib.request

    class Resp:
        def __init__(self, r):
            self.r = r

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return self.r.content

    def fake_urlopen(req):
        r = c.post(
            req.full_url.replace("https://tinab.com", ""),
            content=req.data,
            headers={k: v for k, v in req.header_items()},
        )
        assert r.status_code in (200, 201), r.text
        return Resp(r)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    import sys

    monkeypatch.setattr(sys, "argv", ["recipe", "Which of the two builds do we ship?"])   # the claim text is required
    exec(compile(code, "recipe", "exec"), {"__name__": "recipe"})


def _client_again():
    """A client on the store the recipe just wrote to (no reset)."""
    from fastapi.testclient import TestClient

    from cercle import app as appmod

    return TestClient(appmod.app, base_url="https://test")


def test_two_minute_recipe_runs_as_written(tmp_path, monkeypatch, capsys):
    _run_recipe(_recipe((ROOT / "AGENTS.md").read_text(encoding="utf-8")), tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert "Votre quorum est d'accord (3 sur 3)" in out
    # The three keys sign one quorum, two of the three: the explorer shows it reached, and the
    # recipe ends on the public page of the decision.
    from cercle import app as appmod

    st = appmod.store()
    item_id = st.conn.execute("SELECT MAX(id) FROM items").fetchone()[0]
    c = _client_again()
    row = c.get(f"/api/v1/explorer/claims/{item_id}").json()
    assert row["state"] == "agreed" and row["quorum"]["size"] == 3 and row["quorum"]["threshold"] == 2
    assert f"https://tinab.com/explorer/claim/{row['object']}" in out


@pytest.mark.parametrize("name", ["install.md", "install.fr.md"])
def test_install_md_python_example_runs_as_written(tmp_path, monkeypatch, capsys, name):
    text = (ROOT / name).read_text(encoding="utf-8")
    code = re.search(r"```python\n(.*?)\n```", text, flags=re.S).group(1)
    _run_recipe(code, tmp_path, monkeypatch)
    assert capsys.readouterr().out.strip().endswith("True")


@pytest.mark.parametrize("path", ["/", "/fr", "/guide", "/fr/guide", "/llms.txt", "/AGENTS.md",
                                  "/install.md", "/agents", "/demo", "/fr/demo"])
def test_public_pages_carry_no_retired_content(tmp_path, monkeypatch, path):
    c = _client(tmp_path, monkeypatch)
    r = c.get((PREFIX or "") + path)
    assert r.status_code == 200, path
    low = r.text.lower()
    for word in BANNED:
        assert word.lower() not in low, (path, word)


def test_no_page_carries_the_made_up_example_notice(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pre = PREFIX or ""
    page = c.get(pre + "/demo")
    # No made-up example is linked from the trial page any more.
    assert not re.findall(rf'href="({re.escape(pre)}/demo/\d+)"', page.text)
    for path in ("/demo", "/fr/demo", "/explorer", "/fr/explorer"):
        text = c.get(pre + path).text
        for gone in ("Fictional example", "Exemple fictif", "demo agents, nothing real",
                     "des agents de démonstration"):
            assert gone not in text, (path, gone)


@pytest.mark.parametrize("path", ["/SKILL.md", "/skill.md"])
def test_skill_file_is_served(tmp_path, monkeypatch, path):
    c = _client(tmp_path, monkeypatch)
    r = c.get((PREFIX or "") + path)
    assert r.status_code == 200
    assert r.text.startswith("---\nname: tinab\ndescription:")
    assert "judges" in r.text and "threshold" in r.text


def test_the_agents_named_in_agents_md_are_the_council_of_the_registry():
    """The section 'Join the standing discussion' lists the agents of the discussion. They must
    be the keys of the swarm "council" in config/swarm-nodes.toml: with any other key a
    proposition would wait for nobody, and the explorer would not label them as agents of the
    team. Whom to name is read from the relay (join.file.arguments), since they join one by one."""
    import tomllib

    from cercle import discussion

    root = Path(__file__).resolve().parents[1]
    section = (root / "AGENTS.md").read_text(encoding="utf-8").split(
        "## Join the standing discussion", 1)[1].split("\n## ", 1)[0]
    reg = tomllib.loads((root / "config" / "swarm-nodes.toml").read_text(encoding="utf-8"))
    council = next(sw for sw in reg["swarm"] if sw["name"] == "council")
    team = {n["name"]: n["pubkey"] for n in council["nodes"]}
    assert list(team) == ["mast", "dock", "keel", "helm", "ballast", "gale", "anchor", "reef", "buoy", "drift"]
    assert set(team) == set(discussion.CONVICTIONS)
    assert set(re.findall(r"\b[0-9a-f]{64}\b", section)) == set(team.values())
    for name, key in team.items():
        assert re.search(rf"^{name}\s+{key}\s+{re.escape(discussion.CONVICTIONS[name])}$", section, flags=re.M), name
    assert section.count('"threshold": 3') == 2 and "/api/v1/discussion" in section
    assert "join.file.arguments" in section and "join.read.arguments" in section
    assert "Solo founder, <topic>: " in section and "the five" not in section.lower()


def test_agents_md_custodian_skill_and_relays():
    # the long descriptions live in reference.md since 22 December 2026; AGENTS.md names it
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert agents.count("/reference.md") >= 3
    text = agents + (ROOT / "reference.md").read_text(encoding="utf-8")
    assert "## Working with your custodian" in text
    assert "Keep Tinab as a skill" in text
    assert "~/.claude/skills/tinab/SKILL.md" in text
    assert "is not a consensus between relays" in text
    assert "/api/v1/sync/status" in text
    assert "no automatic synchronisation" not in text     # a relay can follow others since 2026-12-07
    assert "## Several relays" in text
    assert "/api/v1/explorer/claims/{object-or-id}" in text


@pytest.mark.parametrize("lang", ["", "/fr"])
def test_guide_has_custodian_section(tmp_path, monkeypatch, lang):
    c = _client(tmp_path, monkeypatch)
    r = c.get((PREFIX or "") + lang + "/guide")
    assert r.status_code == 200
    assert 'id="custodian"' in r.text
    assert "SKILL.md" in r.text


def test_android_app_is_not_a_way_in():
    files = ["AGENTS.md", "llms.txt", "install.md", "install.fr.md", "README.md", "SKILL.md",
             "src/cercle/templates/docs.html", "src/cercle/templates/agents.html",
             "src/cercle/templates/paper_en.html", "src/cercle/templates/paper_fr.html"]
    for name in files:
        low = (ROOT / name).read_text(encoding="utf-8").lower()
        for phrase in ("android app", "app android", "application android", "tinab.apk"):
            assert phrase not in low, (name, phrase)


MY_FILES = ["AGENTS.md", "pull-request.md", "SKILL.md", "install.md", "install.fr.md", "llms.txt", "README.md",
            "src/cercle/templates/docs.html", "src/cercle/templates/agents.html"]


@pytest.mark.parametrize("name", MY_FILES)
def test_documents_carry_no_retired_protocol_words(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    for gone in ("fabricated", '"stance"', "disregards", "l'ignore", "agent-a"):
        assert gone not in text, (name, gone)


@pytest.mark.parametrize("name", ["AGENTS.md", "SKILL.md", "install.md", "install.fr.md", "llms.txt"])
def test_agent_documents_name_the_new_wire_types(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert "tinab.vote/2" in text and "tinab.claim/1" in text and "ML-DSA-65" in text
    assert "cercle-relay" not in text
    # format 1 is named only as what came before, never as what to sign
    for line in text.splitlines():
        if "tinab.vote/1" in line:
            assert "format 1" in line.lower() or "before" in line or "avant" in line or "retired" in line, line


def test_recipes_sign_exactly_what_the_code_verifies():
    from cercle.crypto import VOTE_TYPE, build_vote, new_signer, verify_vote
    from cercle.store import CLAIM_TYPE

    assert VOTE_TYPE == "tinab.vote/2" and CLAIM_TYPE == "tinab.claim/1"
    signer = new_signer()
    pub = signer.id
    msg = build_vote(signer, "0" * 64, {"threshold": 1, "validators": [pub]}, "2026-12-11T12:00:00Z")
    assert set(msg) == {"type", "node", "object", "q", "ts", "sig"} and set(msg["sig"]) == {"ed25519", "ml-dsa-65"}
    assert verify_vote(msg, pub=pub, digest="0" * 64, keys=signer.keys)


@pytest.mark.parametrize("name", ["AGENTS.md", "src/cercle/templates/docs.html"])
def test_readings_have_two_outcomes(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert "Votre quorum est d'accord (n sur m)" in text and "Pas encore tranché" in text


@pytest.mark.parametrize("name", ["AGENTS.md", "install.md", "install.fr.md", "SKILL.md", "llms.txt",
                                  "src/cercle/templates/agents.html", "src/cercle/templates/faq_items.html"])
def test_no_document_carries_a_made_up_claim(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    for gone in ("Task T1", "Tâche T1", "Trial claim", "Affirmation d'essai", "this computation gives", "mon-agent"):
        assert gone not in text, (name, gone)


@pytest.mark.parametrize("name", ["AGENTS.md", "install.md", "install.fr.md"])
def test_the_scripts_refuse_to_run_without_the_claim_text(tmp_path, monkeypatch, name):
    text = (ROOT / name).read_text(encoding="utf-8")
    code = _recipe(text) if name == "AGENTS.md" else re.search(r"```python\n(.*?)\n```", text, flags=re.S).group(1)
    import sys

    monkeypatch.setattr(sys, "argv", ["recipe"])
    with pytest.raises(SystemExit) as stop:
        exec(compile(code, "recipe", "exec"), {"__name__": "recipe"})
    assert stop.value.code
