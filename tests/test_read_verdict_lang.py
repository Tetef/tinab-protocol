"""read_verdict speaks French (default) or English, with the words of today."""

from pathlib import Path

from test_public_surface import _client, _mcp, _node_id, _publish, _verdict
from v2keys import keypair as generate_keypair

ROOT = Path(__file__).resolve().parent.parent
OLD = ("connectez-vous", "scellé", "juges de confiance", "sign in", "sealed", "Non vérifié",
       "Personne n'est d'accord", "Nobody agrees", "refus", "rejet", "authentique")


def _setup(c):
    priv, pub = generate_keypair()
    reg = c.post("/api/v1/bots", json={"name": "solo", "pubkey": pub, "keys": priv.keys})
    item = _publish(c, priv, pub, reg.json()["token"], "une phrase", [pub], 1)
    return pub, item


def test_read_verdict_default_is_unchanged_and_en_is_english(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pub, item = _setup(c)
    fr_default = _verdict(c, item["id"], judges=[pub], threshold=1)
    fr = _verdict(c, item["id"], judges=[pub], threshold=1, lang="fr")
    assert fr == fr_default
    assert fr["headline"] == "Votre quorum est d'accord (1 sur 1)"
    en = _verdict(c, item["id"], judges=[pub], threshold=1, lang="en")
    assert en["headline"] == "Your quorum agrees (1 of 1)"
    assert set(en) == set(fr)
    unmet = _verdict(c, item["id"], judges=[_node_id("00" * 32)], threshold=1)
    assert unmet["headline"] == "Pas encore tranché"
    assert _verdict(c, item["id"], judges=["a" * 64], threshold=1, lang="en")["headline"] == "Not settled yet"
    assert _verdict(c, item["id"], lang="fr")["headline"] == (
        "Pas lu avec votre quorum — indiquez les nœuds dont vous considérez la validation")
    assert _verdict(c, item["id"], lang="en")["headline"] == (
        "Not read with your quorum — name the nodes whose validation you consider")


def test_read_verdict_rejects_an_unknown_language(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    _pub, item = _setup(c)
    for bad in ("de", "EN ", 3, ["en"]):
        res = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "read_verdict", "arguments": {"item_id": item["id"], "lang": bad}}})
        body = res.json()["result"]
        assert body["isError"] is True and "bad_lang" in body["content"][0]["text"]
    tools = _mcp(c, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "read_verdict")["inputSchema"]
    assert schema["properties"]["lang"]["enum"] == ["fr", "en"] and "lang" not in schema["required"]


def test_read_verdict_has_none_of_the_old_phrases(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pub, item = _setup(c)
    for lang in ("fr", "en"):
        for args in ({}, {"judges": [pub], "threshold": 1}, {"judges": ["b" * 64], "threshold": 1}):
            text = str(_verdict(c, item["id"], lang=lang, **args))
            for old in OLD:
                assert old not in text, (lang, args, old)
    # a node that validated, and none (the notes about quorums and nodes)
    from cercle.public_demo import _circles_note, _circles_note_en, _factual, _factual_en

    for n in (0, 1, 3):
        for text in (_circles_note(n), _circles_note_en(n)):
            assert not any(old in text for old in OLD), text
    assert not any(old in _factual([]) + _factual_en([]) for old in OLD)


def test_documents_describe_the_argument():
    for name in ("AGENTS.md", "install.md", "install.fr.md", "llms.txt", "SKILL.md",
                 "src/cercle/templates/docs.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "lang" in text and ("\"en\"" in text), name
    for name in ("install.md", "install.fr.md", "AGENTS.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for old in ("connectez-vous", "juges de confiance", "Non vérifié par votre quorum"):
            assert old not in text, (name, old)
