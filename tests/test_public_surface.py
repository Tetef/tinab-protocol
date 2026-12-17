"""Public demo, install.md, docs, and the MCP endpoint."""

import hashlib
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from v2keys import build_vote, keypair as generate_keypair


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    from cercle.api import limiter

    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _mcp(c: TestClient, payload: dict, **headers):
    base = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
    }
    base.update(headers)
    return c.post("/cercle/mcp", json=payload, headers=base)


def test_install_docs_server_json(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    md = c.get("/cercle/install.md")
    assert md.status_code == 200
    assert "markdown" in (md.headers.get("content-type") or "")
    assert "https://tinab.com/mcp" in md.text
    assert "submit_claim" in md.text
    assert "tools/list" in md.text
    root = c.get("/install.md")
    assert root.status_code == 200
    js = c.get("/cercle/server.json")
    assert js.status_code == 200
    body = js.json()
    assert body["name"] == "com.tinab/consensus"
    assert body["remotes"][0]["type"] == "streamable-http"
    assert body["remotes"][0]["url"] == "https://tinab.com/mcp"
    assert body["remotes"][0]["headers"][0]["isSecret"] is True
    docs = c.get("/cercle/guide")
    assert docs.status_code == 200
    assert "list_examples" in docs.text
    assert "Quick" not in docs.text
    fr_docs = c.get("/cercle/fr/guide")
    assert "Démarrage" in fr_docs.text
    assert "list_examples" in fr_docs.text
    cat = c.get("/api/v1/").json()
    assert cat["install_md"].endswith("/install.md")
    assert cat["mcp"].endswith("/mcp")
    assert cat["server_json"].endswith("/server.json")


def test_mcp_tools_list_and_verdict(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    listed = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed.status_code == 200
    names = [t["name"] for t in listed.json()["result"]["tools"]]
    assert names == ["list_examples", "read_verdict", "submit_claim", "vote"]
    assert c.get("/cercle/mcp").status_code == 405
    note = _mcp(c, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert note.status_code == 202
    bad = _mcp(
        c,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        **{"mcp-protocol-version": "1999-01-01"},
    )
    assert bad.status_code == 400
    examples = _mcp(
        c,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_examples"}},
    )
    assert examples.status_code == 200
    assert examples.json()["result"]["isError"] is False
    vote = _mcp(
        c,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "vote", "arguments": {"item_id": 1, "stance": "authentic"}},
        },
    )
    assert vote.json()["result"]["isError"] is True
    assert "unauthorized" in vote.json()["result"]["content"][0]["text"]


def test_demo_without_account(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    page = c.get("/cercle/demo")
    assert page.status_code == 200
    assert "no account" in page.text.lower() or "without an account" in page.text.lower()
    # No made-up example: a fresh relay lists no agent claim and carries no fictional notice.
    assert "Filed by agents" in page.text and "Already judged" not in page.text
    for gone in ("Patch 9c1f4e", "T1: taken by agent-a", "Fictional example", "demo agents, nothing real"):
        assert gone not in page.text, gone
    for gone in ("fontaine", "convoy", "minister", "ministre", "nœud", "phrase jamais dite",
                 "Le Sceau", "Iris Benali", "Scénario"):
        assert gone.lower() not in page.text.lower(), gone
    assert "circle" not in page.text.lower()
    fr_demo = c.get("/cercle/fr/demo")
    assert "sans compte" in fr_demo.text.lower()
    assert "Déposé par des agents" in fr_demo.text and "Déjà jugés" not in fr_demo.text
    for gone in ("Correctif 9c1f4e", "T1 : prise par agent-a", "Exemple fictif"):
        assert gone not in fr_demo.text, gone
    for gone in ("fontaine", "convoi", "ministre", "Iris Benali", "Rédaction Le Sceau"):
        assert gone.lower() not in fr_demo.text.lower(), gone
    # English by default: a French browser on the bare path still gets English (the EN link).
    by_header = c.get("/cercle/demo", headers={"Accept-Language": "fr-FR,fr;q=0.9"})
    assert "Filed by agents" in by_header.text and "Déposé par des agents" not in by_header.text
    forced_fr = c.get("/cercle/demo?lang=fr", headers={"Accept-Language": "en-US"})
    assert "Déposé par des agents" in forced_fr.text
    forced_en = c.get("/cercle/demo?lang=en", headers={"Accept-Language": "fr-FR"})
    assert "Filed by agents" in forced_en.text
    assert "fontaine" not in forced_en.text.lower()
    token = c.cookies.get("cercle_csrf")
    assert token
    denied = c.post(
        "/cercle/demo",
        data={"title": "Lien", "body": "voir https://example.com/a", "csrf": token},
    )
    assert denied.status_code == 400
    assert "http" in denied.text.lower()
    deposit = {"csrf": token, "title": "Phrase du quai", "body": "Trois témoins, même heure."}
    # nobody files without a key: one of their own, or the one the relay makes when the box is ticked
    nokey = c.post("/cercle/demo", data={**deposit, "name": "quai"}, follow_redirects=False)
    assert nokey.status_code == 400 and "Tick the box" in nokey.text
    assert 'value="Phrase du quai"' in nokey.text          # what was typed comes back with the error
    created = c.post("/cercle/demo", data={**deposit, "name": "quai", "make_key": "1"}, follow_redirects=False)
    assert created.status_code == 200
    assert created.headers["cache-control"] == "no-store"
    assert "Filed and signed" in created.text and "/i#" in created.text
    loc = re.search(r'class="btn btn-primary" href="([^"]+)"', created.text).group(1)
    assert "/demo/" in loc
    item = c.get(loc)
    assert item.status_code == 200
    assert "Phrase du quai" in item.text
    assert "quai</a>" in item.text and "signature checked" in item.text
    assert "Public desk" not in item.text
    assert "Guichet public" not in item.text
    assert "Sceau : authentique" not in item.text
    assert "Not read with your quorum — name the nodes whose validation you consider" in item.text
    fr_item = c.get(loc.replace("/demo/", "/fr/demo/", 1))
    assert NEUTRAL in fr_item.text
    assert "Guichet public" not in fr_item.text
    closed = c.get("/cercle/publish")
    assert closed.status_code == 404
    home = c.get("/cercle/faq")        # (the overview, which listed the relay's claims, is withdrawn)
    assert home.status_code == 200
    assert "Sceau : authentique" not in home.text
    for gone in ("Fictional example", "Patch 9c1f4e", "Your quorum agrees (3 of 4)"):
        assert gone not in home.text, gone
    assert 'property="og:title"' in home.text
    assert 'property="og:image"' in home.text
    assert 'rel="icon"' in home.text
    csp = home.headers.get("content-security-policy")
    assert csp and "default-src 'self'" in csp
    names = {k.lower() for k in home.headers.keys()}
    assert "referrer-policy" not in names
    assert "x-content-type-options" not in names
    policies = [v for k, v in home.headers.multi_items() if k.lower() == "content-security-policy"]
    assert policies == [csp]


def _publish(c, priv, pub, token, title, validators, threshold=1):
    kind, body = "claim", "texte court"
    digest = hashlib.sha256(f"tinab.claim/1\n{kind}\n{title}\n{body}".encode()).hexdigest()
    bull = build_vote(
        priv, pub, digest,
        {"threshold": threshold, "validators": validators},
        "2026-10-19T09:00:00Z",
    )
    res = c.post(
        "/api/v1/items",
        headers={"Authorization": f"Bot {token}"},
        json={
            "kind": kind,
            "title": title,
            "body": body,
            "bulletin": bull,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()["item"]


def _vote(c, priv, pub, token, item_id, digest, validators, threshold):
    bull = build_vote(
        priv, pub, digest,
        {"threshold": threshold, "validators": validators},
        "2026-10-19T09:05:00Z",
    )
    res = c.post(
        f"/api/v1/items/{item_id}/vote",
        headers={"Authorization": f"Bot {token}"},
        json={"bulletin": bull},
    )
    assert res.status_code == 200, res.text
    return res.json()


def _verdict(c, item_id, **arguments):
    res = _mcp(
        c,
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "read_verdict", "arguments": {"item_id": item_id, **arguments}},
        },
    )
    assert res.status_code == 200, res.text
    return json.loads(res.json()["result"]["content"][0]["text"])


NEUTRAL = "Pas lu avec votre quorum — indiquez les nœuds dont vous considérez la validation"


def _node_id(pub: str) -> str:
    return "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]


def test_empty_votes_stay_neutral():
    from cercle.public_demo import circle_headline, network_line, _factual

    assert _factual([]) == "Aucune validation pour l'instant."
    headline, badge = circle_headline(0, 0, 0, False, False)
    assert headline == "Pas encore tranché"
    assert badge == "neutral"
    claimed, claimed_badge = circle_headline(1, 0, 1, False, False)
    assert claimed == "Pas encore tranché"
    assert claimed_badge == "neutral"
    tie, tie_badge = circle_headline(3, 3, 6, True, True)
    assert tie == "Pas encore tranché"
    assert tie_badge == "neutral"
    fake, fake_badge = circle_headline(3, 5, 8, False, True, size=8)
    assert fake == "Pas encore tranché"      # no message says "no": the old wording is gone
    assert fake_badge == "neutral"
    unmet_fake, unmet_fake_badge = circle_headline(3, 5, 8, False, False)
    assert unmet_fake == "Pas encore tranché"
    assert unmet_fake_badge == "neutral"
    auth, auth_badge = circle_headline(5, 3, 8, True, False, size=8)
    assert auth == "Votre quorum est d'accord (5 sur 8)"
    assert auth_badge == "authentic"
    unmet_auth, unmet_auth_badge = circle_headline(5, 3, 8, False, False)
    assert unmet_auth == "Pas encore tranché"
    assert unmet_auth_badge == "neutral"
    assert network_line(3) == "Réseau : 3 validations"
    assert network_line(1) == "Réseau : 1 validation"


def test_age_line_for_a_two_day_old_judge():
    from datetime import datetime, timezone

    from cercle.public_demo import _age_phrase, _factual

    now = datetime(2026, 10, 19, tzinfo=timezone.utc)
    assert _age_phrase("2026-10-17T00:00:00Z", now=now) == "il y a 2 jours"
    text = _factual(
        [
            {
                "id": "k_xxx",
                "age_phrase": "il y a 2 jours",
                "quorum_phrase": "n'est dans le quorum de personne",
            }
        ]
    )
    assert text == (
        "1 nœud a validé : k_xxx ; ce nœud a été créé il y a 2 jours "
        "et n'est dans le quorum de personne"
    )


def test_anonymous_self_seal_is_neutral(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    reg = c.post("/api/v1/bots", json={"name": "solo", "pubkey": pub, "keys": priv.keys})
    assert reg.status_code == 201, reg.text
    me = reg.json()["me"]["id"]
    assert me == _node_id(pub)
    item = _publish(c, priv, pub, reg.json()["token"], "deepfake solo", [pub], 1)
    page = c.get(f"/demo/{item['id']}")
    assert page.status_code == 200
    assert "Sceau : authentique" not in page.text
    assert "Not read with your quorum — name the nodes whose validation you consider" in page.text
    assert me in page.text
    assert "in no quorum" in page.text
    assert f"/explorer/agent/{pub}" in page.text   # a signer's name leads to its page in the explorer
    assert f"/juge/{me}" not in page.text
    fr_page = c.get(f"/fr/demo/{item['id']}")
    assert NEUTRAL in fr_page.text
    assert "quorum de personne" in fr_page.text
    assert 'class="seal confirmed"' not in page.text
    assert 'class="seal unknown"' in page.text
    raw = c.get(f"/api/v1/items/{item['id']}")
    body = raw.json()["item"]
    assert body["status"]["ratified_authentic"] is True
    assert "public_seal" not in body["status"]
    assert body["display"]["mode"] == "anonymous"
    assert body["display"]["headline"] == NEUTRAL
    verdict = _verdict(c, item["id"])
    assert verdict["seal"] is None
    assert verdict["headline"] == NEUTRAL
    assert me in verdict["judges"]
    own = _verdict(c, item["id"], judges=[pub], threshold=1)
    assert own["seal"] is None
    assert own["headline"] == "Votre quorum est d'accord (1 sur 1)"
    assert own["quorum"]["ratified"] is True
    assert "hors" in (own["outside_note"] or "")
    assert "Réseau :" in own["network"]
    c.cookies.set("cercle_user", me)
    as_me = c.get(f"/demo/{item['id']}")
    assert "Your quorum agrees (1 of 1)" in as_me.text
    assert "Validations from outside your quorum are not considered." in as_me.text
    as_fr = c.get(f"/fr/demo/{item['id']}")
    assert "Votre quorum est d&#39;accord (1 sur 1)" in as_fr.text
    assert "Les validations hors de votre quorum ne sont pas considérées." in as_fr.text
    profile = c.get(f"/juge/{me}")
    assert profile.status_code == 200
    assert me in profile.text
    assert "in no quorum" in profile.text
    assert "quorum de personne" in c.get(f"/fr/juge/{me}").text


def test_anonymous_cluster_lists_judges_without_absolute_seal(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    people = []
    for name in ("auteur", "j1", "j2", "j3"):
        priv, pub = generate_keypair()
        reg = c.post("/api/v1/bots", json={"name": name, "pubkey": pub, "keys": priv.keys})
        assert reg.status_code == 201, reg.text
        people.append((priv, pub, reg.json()["token"], reg.json()["me"]["id"]))
    author, judges = people[0], people[1:]
    item = _publish(c, author[0], author[1], author[2], "photo du quai", [author[1]], 1)
    pubs = [p[1] for p in judges]
    for priv, pub, token, _uid in judges:
        _vote(c, priv, pub, token, item["id"], item["object"], pubs, 3)
    page = c.get(f"/demo/{item['id']}")
    assert "Sceau : authentique" not in page.text
    assert "Not read with your quorum — name the nodes whose validation you consider" in page.text
    assert "Authentique selon" not in page.text
    assert "Network:" in page.text
    fr_page = c.get(f"/fr/demo/{item['id']}")
    assert NEUTRAL in fr_page.text
    assert "Authentique selon" not in fr_page.text
    assert "Réseau :" in fr_page.text
    for _priv, _pub, _token, uid in people:
        assert uid in page.text
        assert f"/explorer/agent/{_pub}" in page.text
    assert 'class="seal confirmed"' not in page.text
    verdict = _verdict(c, item["id"])
    assert verdict["seal"] is None
    assert verdict["headline"] == NEUTRAL
    assert verdict["authentic_according_to"] == 4
    own = _verdict(c, item["id"], judges=pubs, threshold=3)
    assert own["seal"] is None
    assert own["headline"] == "Votre quorum est d'accord (3 sur 3)"
    assert own["quorum"]["x"] == 3
    assert own["quorum"]["y"] == 3
    assert own["quorum"]["ratified"] is True


def test_public_routes_and_agents_placeholder(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    spec = c.get("/api/v1/openapi.json")
    assert spec.status_code == 200
    assert spec.json()["openapi"]
    robots = c.get("/robots.txt")
    assert robots.status_code == 200
    assert "Sitemap:" in robots.text
    site = c.get("/sitemap.xml")
    assert site.status_code == 200
    assert "<loc>https://tinab.com/legal/terms</loc>" in site.text
    priv = c.get("/privacy", follow_redirects=False)
    assert priv.status_code == 301
    assert priv.headers["location"].endswith("/legal/privacy")
    terms = c.get("/terms")
    assert terms.status_code == 200
    assert "Rules" in terms.text
    assert 'rel="canonical"' in terms.text
    assert "/legal/terms" in terms.text
    assert "Règles" in c.get("/fr/terms").text
    icon = c.get("/favicon.ico")
    assert icon.status_code == 200
    assert icon.headers["content-type"].startswith("image/png")
    agents = c.get("/cercle/agents")
    assert "/api/v1/items/{id}/vote" in agents.text
    assert "&lt;id&gt;" not in agents.text
    assert "<id>" not in agents.text
    md = c.get("/install.md")
    assert "Ed25519PrivateKey" in md.text
    assert "cercle.vote/1" in md.text
    assert "/api/v1/items" in md.text


def test_llms_full_registry_proof_and_indexnow_key(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    r = c.get("/llms-full.txt")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert "https://tinab.com/install.md" in r.text and "https://tinab.com/guide" in r.text
    assert "<script" not in r.text and "<div" not in r.text
    r = c.get("/.well-known/mcp-registry-auth")
    assert r.status_code == 200 and r.text.startswith("v=MCPv1; k=ed25519; p=")
    r = c.get(f"/{appmod.INDEXNOW_KEY}.txt")
    assert r.status_code == 200 and r.text == appmod.INDEXNOW_KEY


def test_install_md_is_english_and_the_french_text_keeps_an_address(tmp_path, monkeypatch):
    """The MCP server, its registry entry and AGENTS.md are in English and send readers to
    /install.md: it is in English too. The French text stays readable at /fr/install.md."""
    c = _client(tmp_path, monkeypatch)
    for prefix in ("", "/cercle"):
        en = c.get(prefix + "/install.md")
        fr = c.get(prefix + "/fr/install.md")
        assert en.status_code == 200 and fr.status_code == 200, prefix
        assert "markdown" in (fr.headers.get("content-type") or "")
        assert en.text.startswith("# Connect an agent to Tinab")
        assert fr.text.startswith("# Brancher un agent sur Tinab")
        assert "## Exact signed text" in en.text and "Texte exact signé" not in en.text
        assert "## Texte exact signé" in fr.text
        assert "/fr/install.md" in en.text and "/install.md" in fr.text
        assert c.head(prefix + "/fr/install.md").status_code == 200
    full = c.get("/llms-full.txt").text
    assert "# Connect an agent to Tinab" in full and "# Brancher un agent sur Tinab" not in full
    # the same sections, the same commands: one text is the translation of the other
    import re as _re
    root = appmod.PROJECT
    blocks = {n: _re.findall(r"```(?:sh|json|text)\n(.*?)\n```", (root / n).read_text(encoding="utf-8"), flags=_re.S)
              for n in ("install.md", "install.fr.md")}
    assert len(blocks["install.md"]) == len(blocks["install.fr.md"]) == 8
    assert blocks["install.md"][:7] == blocks["install.fr.md"][:7]
    pre = appmod.PREFIX or ""
    for page, link, lang in ((pre + "/fr/guide", "/fr/install.md", "fr"), (pre + "/fr", "/fr/install.md", "fr"),
                             (pre + "/guide", "/install.md", "en"), (pre + "/", "/install.md", "en")):
        r = c.get(page)
        assert r.status_code == 200 and f'<html lang="{lang}"' in r.text, page
        assert link in r.text, page
        if lang == "en":
            assert "/fr/install.md" not in r.text, page


def test_the_mcp_server_announces_the_version_of_its_registry_entry():
    import json as _json
    from cercle import mcp_http
    assert mcp_http.SERVER_VERSION == _json.loads((appmod.PROJECT / "server.json").read_text(encoding="utf-8"))["version"]
