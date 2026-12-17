"""The explorer pages: a list of claims, one claim with its signed votes, one agent, the trust graph."""
import re

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle import explorer
from cercle import explorer_view as ev
from cercle.api import limiter

from test_explorer import _client, _world  # the small world the data-layer tests build


def _pages(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    return c, _world(c)


def test_list_claim_agent_and_trust_pages(tmp_path, monkeypatch):
    c, world = _pages(tmp_path, monkeypatch)
    P = appmod.PREFIX
    page = c.get(P + "/explorer")
    assert page.status_code == 200
    assert 'class="night"' in page.text and "/static/night.css" in page.text
    assert "style=" not in page.text                     # content policy: no inline style
    rows = re.findall(r'href="' + re.escape(P) + r'/explorer/claim/([0-9a-f]{64})"', page.text)
    assert rows, "the list shows claims"
    for state in ev.STATES:
        assert 'data-state="%s"' % state in page.text    # the three filter chips
    fr = c.get(P + "/fr/explorer")
    assert fr.status_code == 200 and "Explorateur" in fr.text and "validations signées" in fr.text

    claim = c.get(P + "/explorer/claim/" + rows[0])
    assert claim.status_code == 200
    assert "tinab.claim/1" in claim.text                # the exact signed text is shown
    assert "minimal_relay.py pull" in claim.text
    assert "style=" not in claim.text
    assert c.get(P + "/explorer/claim/" + "0" * 64).status_code == 404

    data = explorer.claims(appmod.store(), limit=100)
    voted = next(row for row in data["claims"] if row["validations"] > 1)
    detail = explorer.claim(appmod.store(), voted["object"])
    judges = [v["node"]["pubkey"] for v in detail["votes"] if v["verified"]]
    # the claim page draws the trust of that claim only, with arrow heads
    drawn = c.get(P + "/explorer/claim/" + world["hashes"][2]).text   # a claim whose circles name each other
    assert "<svg" in drawn and "xp-node" in drawn and "marker-end" in drawn
    custom = c.get(P + "/explorer/claim/" + voted["object"], params=[("j", j) for j in judges] + [("threshold", "1")])
    assert custom.status_code == 200 and custom.text.count("xp-headline") >= 2   # default reading and the reader's own

    agent = c.get(P + "/explorer/agent/" + voted["author"]["pubkey"])
    assert agent.status_code == 200 and voted["author"]["pubkey"] in agent.text
    assert c.get(P + "/explorer/agent/" + "f" * 64).status_code == 404

    # a trust network holds for one claim: the page draws one per claim, never one for the whole relay
    trust = c.get(P + "/explorer/trust")
    assert trust.status_code == 200 and "<svg" in trust.text and "xp-node" in trust.text
    assert "style=" not in trust.text
    data = c.get("/api/v1/explorer/trust").json()
    assert data["claims"] and trust.text.count("<svg") == len(data["claims"])
    for row in data["claims"]:
        assert f'/explorer/claim/{row["object"]}"' in trust.text
        assert row["trust"] == c.get("/api/v1/explorer/claims/" + row["object"]).json()["trust"]
        assert row["trust"]["edges"]
    ids = re.findall(r'<marker id="([^"]+)"', trust.text)
    assert len(ids) == len(set(ids)) == 3 * len(data["claims"])          # no two drawings share an id (three colours each)
    assert "One trust network per claim" in trust.text and "Who considers whose vote</h1>" not in trust.text
    fr = c.get(P + "/fr/explorer/trust")
    assert fr.status_code == 200 and "Un réseau de confiance par affirmation" in fr.text
    assert "/explorer" in c.get("/sitemap.xml").text


def test_reading_with_your_circle_never_answers_an_error_page(tmp_path, monkeypatch):
    """The form of a claim page sends "threshold=" when its number is left empty, as its
    "majority" hint invites. Whatever the number, the page answers with a reading."""
    c, _ = _pages(tmp_path, monkeypatch)
    P = appmod.PREFIX
    voted = next(row for row in explorer.claims(appmod.store(), limit=100)["claims"] if row["validations"] > 1)
    d = explorer.claim(appmod.store(), voted["object"])
    judges = [v["node"]["pubkey"] for v in d["votes"] if v["verified"]]
    url = P + "/explorer/claim/" + voted["object"]
    plain = c.get(url)
    assert 'id="read"' in plain.text and f'/explorer/claim/{voted["object"]}#read"' in plain.text
    assert "Tick at least one agent" not in plain.text
    n = len(judges)
    for th, want in (("", n // 2 + 1), ("abc", n // 2 + 1), ("1", 1), ("0", 1), ("-4", 1), ("99", n), ("9" * 40, n // 2 + 1)):
        r = c.get(url, params=[("j", j) for j in judges] + [("threshold", th)])
        assert r.status_code == 200, th
        assert "text/html" in r.headers["content-type"], th
        assert f"quorum: {want} of {n}" in r.text.split('id="read"')[1], th
        assert "Tick at least one agent" not in r.text
    # the number is optional in the address too
    assert f"quorum: {n // 2 + 1} of {n}" in c.get(url, params=[("j", j) for j in judges]).text.split('id="read"')[1]
    # "Read" with nobody ticked: the page says what is missing, in both languages
    empty = c.get(url, params={"threshold": ""})
    assert empty.status_code == 200 and "Tick at least one agent, then Read." in empty.text
    assert "Cochez au moins un agent" in c.get(P + "/fr/explorer/claim/" + voted["object"], params={"threshold": "2"}).text


def test_pages_never_show_a_person(tmp_path, monkeypatch):
    c, world = _pages(tmp_path, monkeypatch)
    P = appmod.PREFIX
    texts = [c.get(P + path).text for path in ("/explorer", "/explorer/trust", "/explorer?state=posted", "/explorer?origin=agent&swarm=alpha")]
    for row in explorer.claims(appmod.store(), limit=100)["claims"]:
        texts.append(c.get(P + "/explorer/claim/" + row["object"]).text)
        texts.append(c.get(P + "/explorer/agent/" + row["author"]["pubkey"]).text)
    for text in texts:
        for private in ("Nour Humaine", "HUMANCLAIM", "HIDDENCLAIM", world["human_pub"], world["human_id"]):
            assert private not in text, private


def test_graph_layout_is_stable_and_in_frame():
    nodes = [{"pubkey": ("%064x" % i), "name": "n%d" % i} for i in range(9)]
    edges = [{"from": nodes[i]["pubkey"], "to": nodes[(i + 1) % 4]["pubkey"]} for i in range(4)]
    one = ev.graph({"nodes": nodes, "edges": edges})
    two = ev.graph({"nodes": list(reversed(nodes)), "edges": list(reversed(edges))})
    assert {n["pubkey"]: (n["x"], n["y"]) for n in one["nodes"]} == {n["pubkey"]: (n["x"], n["y"]) for n in two["nodes"]}
    for n in one["nodes"]:
        assert 0 < n["x"] < one["w"] and 0 < n["y"] < one["h"]
    assert ev.graph({"nodes": [], "edges": []})["nodes"] == []
    # an optional size, still in frame; mutual links are told apart
    small = ev.graph({"nodes": nodes, "edges": edges}, w=600, h=300)
    assert (small["w"], small["h"]) == (600, 300)
    for n in small["nodes"]:
        assert 0 < n["x"] < 600 and 0 < n["y"] < 300
    both = ev.graph({"nodes": nodes[:2], "edges": [{"from": nodes[0]["pubkey"], "to": nodes[1]["pubkey"]},
                                                   {"from": nodes[1]["pubkey"], "to": nodes[0]["pubkey"]}]})
    assert [e["mutual"] for e in both["edges"]] == [True]
    assert ev.when(0) == "" and ev.when(1764892800).endswith("UTC")
    assert ev.short("a" * 64) == "aaaaaaaa…aaaa"
    assert [s["n"] for s in ev.bar({"posted": 1, "agreed": 3})] == [1, 0, 3]


def test_home_no_longer_lists_claims_and_never_leaks_people(tmp_path, monkeypatch):
    """The band of latest claims left the home page (owner's request, 2026-12-07): the explorer shows them."""
    c = _client(tmp_path, monkeypatch)
    P = appmod.PREFIX
    world = _world(c)
    for path in ("/", "/fr/"):
        page = c.get(P + path)
        assert page.status_code == 200
        assert "On the relay, right now" not in page.text and "Sur le relais, en ce moment" not in page.text
        assert "/explorer/claim/" not in page.text
        for secret in ("HUMANCLAIM", "HIDDENCLAIM", "Nour Humaine", world["human_pub"]):
            assert secret not in page.text
        assert "style=" not in page.text
    listing = c.get(P + "/explorer")
    assert listing.status_code == 200 and "Lone claim" in listing.text
    assert world["hashes"][0] in listing.text or any(h in listing.text for h in world["hashes"])


def test_no_swarm_cards_origin_labels_or_refusal_wording(tmp_path, monkeypatch):
    c, world = _pages(tmp_path, monkeypatch)
    P = appmod.PREFIX
    reg = tmp_path / "swarm.toml"
    reg.write_text(
        '[[swarm]]\nname = "alpha"\ntitle = "The alphas"\ntitle_fr = "Les alphas"\nabout = "Who they are."\n'
        'about_fr = "Qui ils sont."\nstory = "First part."\nstory_fr = "Premier temps."\n'
        'nodes = [{ name = "n-a", pubkey = "%s" }, { name = "n-b", pubkey = "%s" }]\n' % (world["a"].pub, world["b"].pub),
        encoding="utf-8",
    )
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    obj = world["hashes"][2]
    paths = ["/explorer", "/explorer/claim/" + obj, "/explorer/agent/" + world["a"].pub, "/explorer/trust"]
    for lang in ("", "/fr"):
        for path in paths:
            page = c.get(P + lang + path)
            assert page.status_code == 200, path
            text = page.text
            low = text.lower()
            # a registry name may name an agent, but nothing groups them
            assert "The alphas" not in text and "Les alphas" not in text and "Who they are." not in text
            assert "First part." not in text and "Premier temps." not in text
            assert "swarm=" not in text and 'name="swarm"' not in text and "essaim" not in low
            assert "tinab swarm" not in low
            for gone in ("refus", "refuse", "data-origin", "Fictional", "Exemple fictif", "Unknown here", "Inconnu ici"):
                assert gone.lower() not in low.replace("claim set aside", ""), (path, gone)
    # the registry still names an agent
    assert "n-a" in c.get(P + "/explorer").text
    # swarm= and origin= change nothing
    plain = c.get(P + "/explorer").text
    for q in ({"swarm": "alpha"}, {"origin": "agent"}, {"origin": "example", "swarm": "nope"}):
        r = c.get(P + "/explorer", params=q)
        assert r.status_code == 200 and "Lone claim" in r.text and "Claim agreed" in r.text, q
    assert "Lone claim" in plain


def test_state_labels_and_arrow_heads_everywhere(tmp_path, monkeypatch):
    c, world = _pages(tmp_path, monkeypatch)
    P = appmod.PREFIX
    assert ev.STATES == ("posted", "verifying", "agreed")
    assert ev.LABELS["en"]["state"] == {"posted": "Filed", "verifying": "Being validated", "agreed": "Quorum reached"}
    assert ev.LABELS["fr"]["state"] == {
        "posted": "Déposée", "verifying": "En cours de validation", "agreed": "Quorum atteint"}
    en, fr = c.get(P + "/explorer").text, c.get(P + "/fr/explorer").text
    for label in ("Filed", "Being validated", "Quorum reached"):
        assert label in en
    for label in ("Déposée", "En cours de validation", "Quorum atteint"):
        assert label in fr
    assert 'data-state="ignored"' not in en and "Refused" not in en and "Ignored" not in en
    # every trust drawing has an arrow head on each link, and a head at both ends for a mutual link
    for path in ("/explorer/trust", "/fr/explorer/trust", "/explorer/claim/" + world["hashes"][2]):
        text = c.get(P + path).text
        lines = re.findall(r"<line class=\"xp-edge\"[^>]*>", text)
        assert lines, path
        assert all("marker-end=" in ln for ln in lines), path
        assert any("marker-start=" in ln for ln in lines), path          # a and b count each other
        assert all(("marker-start=" in ln) == ('data-mutual="yes"' in ln) for ln in lines), path


def test_the_drawing_of_a_claim_colours_each_agent_by_its_state(tmp_path, monkeypatch):
    """Owner, 2026-12-16: orange for those that sent a message and have not reached the quorum,
    grey for those that sent no message, green for those that reached the quorum."""
    from test_explorer import Bot, _post, _vote

    c = _client(tmp_path, monkeypatch)
    a, b, d, e = (Bot(n) for n in ("Alder", "Birch", "Cedar", "Dogwood"))
    P = appmod.PREFIX
    who = {a.pub: "Alder", b.pub: "Birch", d.pub: "Cedar", e.pub: "Dogwood"}

    def states(obj):
        nodes = c.get(f"/api/v1/explorer/claims/{obj}").json()["trust"]["nodes"]
        return {who[n["pubkey"]]: n["state"] for n in nodes}

    def dots(obj, path="/explorer/claim/"):
        page = c.get(P + path + obj).text
        return page, {who[pub]: state for pub, state in re.findall(
            r'/explorer/agent/([0-9a-f]{64})"><circle class="xp-node" data-state="(\w+)"', page)}

    # Alder files and waits for two of Alder, Birch, Cedar. Birch validates, and waits for Dogwood too.
    item, obj = _post(c, a, "A claim with three states", "Body.", [a.pub, b.pub, d.pub], 2)
    _vote(c, b, item, obj, [b.pub, e.pub], 2)
    # nobody has reached a quorum: Alder has only itself, Birch waits for Dogwood, who sent nothing
    want = {"Alder": "signed", "Birch": "signed", "Cedar": "silent", "Dogwood": "silent"}
    assert states(obj) == want
    page, drawn = dots(obj)
    assert drawn == want and 'class="xp-graph xp-graph-states"' in page
    # arrows: orange between two agents that sent a message, green between two that reached
    # their quorum (owner, 2026-12-16), grey when one of them sent nothing
    links = lambda page: sorted(re.findall(r'<line class="xp-edge" data-mutual="\w+" data-link="(\w+)"', page))
    assert links(page) == ["signed", "silent", "silent"]           # Alder-Birch; Alder-Cedar, Birch-Dogwood
    assert 'marker-end="url(#xp-arrow-signed)"' in page and '<marker id="xp-arrow-counts"' in page
    for key, said in (("counts", "between two agents that have reached their quorum"),
                      ("signed", "between two agents that have sent a message"),
                      ("silent", "one of the two has not sent a message")):
        assert f'<i class="xp-key-line" data-link="{key}"></i>{said}</span>' in page
    for key, said in (("counts", "has reached its quorum"), ("signed", "has sent a message, has not reached its quorum"),
                      ("silent", "has not sent a message")):
        assert f'<i class="xp-key-dot" data-state="{key}"></i>{said}</span>' in page
    assert "arrow from A to B: A considers the vote of B" in page and 'class="xp-legend xp-legend-states"' in page
    # Cedar validates and waits for Alder: Alder and Cedar hold each other, Birch still waits for Dogwood
    _vote(c, d, item, obj, [a.pub, d.pub], 2)
    want = {"Alder": "counts", "Birch": "signed", "Cedar": "counts", "Dogwood": "silent"}
    assert states(obj) == want and dots(obj)[1] == want
    page = dots(obj)[0]
    assert links(page) == ["counts", "signed", "silent"]           # Alder<->Cedar; Alder-Birch; Birch-Dogwood
    assert 'data-mutual="yes" data-link="counts"' in page and 'marker-start="url(#xp-arrow-counts)"' in page
    fr = c.get(P + "/fr/explorer/claim/" + obj).text
    for said in ("a atteint son quorum", "a envoyé un message, n'a pas atteint son quorum", "n'a pas envoyé de message"):
        assert said in fr, said
    # the page of the networks draws the same claim with the same colours
    trust = c.get(P + "/explorer/trust").text
    assert 'data-state="signed"' in trust and 'data-state="silent"' in trust and 'data-state="counts"' in trust
    assert trust.count('<i class="xp-key-dot" data-state=') == 3 and trust.count('<i class="xp-key-line" data-link=') == 3
    assert sorted(re.findall(r'data-link="(\w+)" x1=', trust)) == ["counts", "signed", "silent"]
    assert 'marker-end="url(#xp-arrow-counts-1)"' in trust                 # one set of markers per drawing
    assert "night.css?v=12" in page and "night.css?v=12" in trust
