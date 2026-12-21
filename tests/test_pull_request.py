"""A quorum on a pull request: the recipe runs as written, and the badge says what the page says."""
import re
from pathlib import Path
from xml.dom import minidom

import pytest

from cercle import badge
from cercle.api import limiter
from tests.test_tinab_cli import SCRIPT, _load, _setup

RECIPE = (Path(__file__).resolve().parent.parent / "pull-request.md").read_text(encoding="utf-8")


def _badge(c, obj):
    r = c.get(f"/badge/{obj}.svg")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml")
    assert "max-age=60" in r.headers["cache-control"]
    minidom.parseString(r.text)
    assert "<script" not in r.text and "http" not in r.text.replace("http://www.w3.org/2000/svg", "")
    return re.search(r"<title>Tinab: (.*?)</title>", r.text).group(1)


def test_three_reviewers_and_the_badge_that_follows(tmp_path, monkeypatch, capsys):
    c, call, run, _, sent = _setup(tmp_path, monkeypatch, capsys)
    ids = {}
    for who in ("author", "correctness", "security", "tests"):
        ids[who] = run(who, "init", f"my-{who}")[1]["public"]
        limiter.reset()
        assert run(who, "register")[0] == 0
    run("author", "quorum", "2", ids["correctness"], ids["security"], ids["tests"])
    code, out = run("author", "claim", "Merge owner/name#12 at commit " + "ab12" * 10, "Fixes the parser. Unit tests pass.")
    assert code == 0
    obj = out["object"]
    assert _badge(c, obj) == "0 of 3 validated · 2 needed"          # the author is not one of its reviewers
    assert run("correctness", "validate", obj)[0] == 0
    assert _badge(c, obj) == "1 of 3 validated · 2 needed"          # each reviewer relies on itself: it counts at once
    assert run("tests", "validate", obj)[0] == 0
    assert _badge(c, obj) == "quorum reached · 2 of 3"
    assert "(2 " in run("author", "read", obj)[1]["headline"]       # the reading of the recipe says the same
    assert run("security", "validate", obj)[0] == 0
    assert _badge(c, obj) == "quorum reached · 3 of 3"
    assert c.get(f"/cercle/badge/{obj}.svg").status_code == 200


def test_the_rule_of_the_recipe_is_the_one_of_the_protocol():
    """Two of three reviewers, each relying on itself: a quorum of the author without the author's own word."""
    from cercle.explorer import quorum_members

    alone = lambda who: [{"threshold": 1, "validators": [who]}]
    asks = [{"threshold": 2, "validators": ["r1", "r2", "r3"]}]
    assert "author" not in quorum_members({"author": asks, "r1": alone("r1")})
    assert {"author", "r1", "r3"} <= set(quorum_members({"author": asks, "r1": alone("r1"), "r3": alone("r3")}))


def test_no_badge_for_what_is_not_a_claim(tmp_path, monkeypatch, capsys):
    c, *_ = _setup(tmp_path, monkeypatch, capsys)
    for ref in ("0" * 64, "1", "../../etc", "A" * 64):
        assert c.get(f"/badge/{ref}.svg").status_code == 404, ref


def test_a_claim_with_no_quorum_says_so():
    assert badge.words({"reading": {"judges": [{"pubkey": "a"}], "validated": 1, "threshold": 1}, "state": "posted", "votes": []}) \
        == ("signed by its author", False)
    assert "&lt;b&gt;" in badge.svg("<b>", False)


@pytest.mark.parametrize("path", ["/pull-request.md", "/cercle/pull-request.md"])
def test_the_recipe_is_served_and_named(tmp_path, monkeypatch, capsys, path):
    c, *_ = _setup(tmp_path, monkeypatch, capsys)
    r = c.get(path)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "three agents" in r.text
    for page in ("/llms.txt", "/SKILL.md", "/AGENTS.md", "/cercle/", "/cercle/fr"):
        assert "/pull-request.md" in c.get(page).text, page


def test_the_recipe_names_commands_that_exist():
    known = set(re.findall(r'add_parser\("([a-z]+)"', SCRIPT.read_text(encoding="utf-8"))) | {"validate"}
    used = set(re.findall(r"--key \S+ ([a-z]+)", RECIPE))
    assert used == {"init", "register", "quorum", "claim", "validate", "read"} and used <= known
    assert _load().DEFAULT_BASE == "https://tinab.tech"
