"""Canonical name: substitution in served content, 301 for HTML pages on alias hosts only."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle import siteconf

COM = "https://tinab.com"
TECH = "https://tinab.tech"
P = appmod.PREFIX  # "/cercle" in tests, "" in production


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    from cercle.api import limiter

    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test", follow_redirects=False)


@pytest.fixture()
def tech(tmp_path, monkeypatch):
    saved = (siteconf.canonical(), list(siteconf._aliases))
    siteconf.set_site(TECH, [COM])
    yield _client(tmp_path, monkeypatch)
    siteconf.set_site(*saved)


def test_default_is_com_and_never_redirects(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert siteconf.canonical() == COM
    res = c.get(P + "/", headers={"host": "tinab.com"})
    assert res.status_code == 200
    assert COM in res.text
    assert "tinab.tech" not in c.get(P + "/llms.txt").text


def test_html_pages_redirect_from_alias(tech):
    for path in ("/", "/guide", "/agents", "/demo", "/fr/", "/fr/guide", "/legal/mentions"):
        full = P + path
        res = tech.get(full, headers={"host": "tinab.com"})
        assert res.status_code == 301, path
        assert res.headers["location"] == TECH + full
    # owner, 2026-12-16: the contact page is withdrawn, and no page links to it
    assert tech.get(P + "/contact", headers={"host": "tinab.tech"}).status_code == 404
    assert "/contact" not in tech.get(P + "/", headers={"host": "tinab.tech"}).text
    assert tech.head(P + "/", headers={"host": "tinab.com"}).status_code == 301


def test_query_string_is_kept(tech):
    res = tech.get(P + "/demo?x=1&y=a", headers={"host": "tinab.com"})
    assert res.status_code == 301
    assert res.headers["location"] == TECH + P + "/demo?x=1&y=a"


def test_canonical_host_serves_tech_only(tech):
    for path in ("/", "/guide", "/agents", "/demo", "/paper"):
        res = tech.get(P + path, headers={"host": "tinab.tech"})
        assert res.status_code == 200, path
        assert TECH in res.text
        assert COM not in res.text, path
    home = tech.get(P + "/", headers={"host": "tinab.tech"}).text
    # owner, 2026-12-16: this address is no longer shown at the foot of the pages
    assert "contact@consensus.tinab.com" not in home


def test_unknown_host_is_never_redirected(tech):
    for host in ("127.0.0.1:8088", "testserver", "tinab.example"):
        assert tech.get(P + "/", headers={"host": host}).status_code == 200


def test_everything_else_answers_on_both_hosts(tech):
    for host in ("tinab.com", "tinab.tech"):
        h = {"host": host}
        for path in ("/llms.txt", "/AGENTS.md", "/install.md", "/server.json", "/robots.txt", "/sitemap.xml",
                     "/seeds.txt", "/api/v1/", "/api/v1/health", "/.well-known/mcp-registry-auth", "/sw.js",
                     "/return", "/openapi.json"):
            res = tech.get(P + path, headers=h)
            assert res.status_code == 200, (host, path)
        assert tech.get("/sw.js", headers=h).status_code == 200
        res = tech.post(P + "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=h)
        assert res.status_code not in (301, 302, 307, 308), host
        res = tech.post(P + "/demo", data={"title": "x"}, headers=h)
        assert res.status_code not in (301, 302, 307, 308), host


def test_text_files_and_api_use_canonical_name(tech):
    for path in ("/llms.txt", "/AGENTS.md", "/install.md", "/server.json", "/llms-full.txt", "/robots.txt",
                 "/sitemap.xml", "/api/v1/"):
        body = tech.get(P + path, headers={"host": "tinab.com"}).text
        assert TECH in body, path
        assert COM not in body, path
    assert tech.get(P + "/api/v1/").json()["mcp"] == TECH + "/mcp"
    # the MCP registry namespace is not a URL and must not change
    assert tech.get(P + "/server.json").json()["name"] == "com.tinab/consensus"


def test_llms_full_keeps_guide_on_alias_host(tech):
    body = tech.get(P + "/llms-full.txt", headers={"host": "tinab.com"}).text
    assert f"<!-- {TECH}/guide -->" in body


def test_mcp_instructions_use_canonical_name(tech):
    res = tech.post(
        P + "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        headers={"accept": "application/json, text/event-stream"},
    )
    text = res.json()["result"]["instructions"]
    assert TECH + "/install.md" in text
    assert COM not in text


def test_sub_is_exact():
    saved = (siteconf.canonical(), list(siteconf._aliases))
    siteconf.set_site(TECH, [COM])
    try:
        assert siteconf.sub("https://tinab.com/mcp https://tinab.com. https://tinab.com") == (
            f"{TECH}/mcp {TECH}. {TECH}"
        )
        for keep in ("https://sub.tinab.com/x", "contact@consensus.tinab.com", "com.tinab/consensus",
                     "https://tinab.community", "https://tinab.com.evil.example", "https://tinab.com-x"):
            assert siteconf.sub(keep) == keep
    finally:
        siteconf.set_site(*saved)


def test_well_known_mcp_json_repeats_server_json_under_the_canonical_name(tech):
    """What open MCP directories look for on the domain before they list a server."""
    import json as _json
    from pathlib import Path as _Path
    entry = _json.loads((_Path(__file__).resolve().parent.parent / "server.json").read_text(encoding="utf-8"))
    for host in ("tinab.tech", "tinab.com"):                   # never redirected: machines read it
        res = tech.get("/.well-known/mcp.json", headers={"host": host})
        assert res.status_code == 200 and res.headers["content-type"].startswith("application/json"), host
        got = res.json()
        assert got["server"]["version"] == entry["version"]
        assert got["server"]["description"] == entry["description"]
        assert got["server"]["endpoints"] == {"streamable-http": TECH + "/mcp"}
        assert got["server"]["homepage"] == TECH
        assert got["install"] == {"remote": TECH + "/mcp", "guide": TECH + "/install.md"}
        assert got["registry"] == {"mcp": entry["name"]}
