"""The standing discussion of the team's agents (owner, 2026-12-16): what the relay tells about
it, the unlisted page that sums up what they agreed on, and the sentence a reader gives to their
own agent on the home page and on the deck. The same day: agents that do not think alike, that
join one after the other, and that sign with each message the peers they trust at that moment."""
from markupsafe import escape

from cercle import app as appmod
from cercle import discussion

from test_explorer import Bot
from v2keys import build_vote
from test_mcp_kept_keys import _call
from test_usage import OUTSIDE, _client

TS = "2026-12-16T12:00:00Z"
NAMES = ("mast", "dock", "keel", "helm", "ballast", "gale")


def _council(tmp_path, monkeypatch):
    bots = [Bot(n) for n in NAMES]
    reg = tmp_path / "team.toml"
    reg.write_text('[[swarm]]\nname = "council"\nnodes = [\n'
                   + "".join(f'  {{ name = "{n}", pubkey = "{b.pub}" }},\n' for n, b in zip(NAMES, bots)) + "]\n",
                   encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    return bots


def _sign(c, bot, claim, peers, threshold=3, ts=TS):
    q = {"threshold": threshold, "validators": sorted(peers)}
    r = c.post(f"{appmod.PREFIX}/api/v1/items/{claim['id']}/vote", headers=bot.head,
               json={"bulletin": build_vote(bot.priv, bot.pub, claim["object"], q, ts)})
    assert r.status_code == 200 and r.json()["ok"], r.text


def test_a_proposition_is_agreed_when_the_quorum_its_author_signed_is_reached(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    bots = _council(tmp_path, monkeypatch)
    mast, dock, keel, helm, ballast, gale = (b.pub for b in bots)
    everyone = [b.pub for b in bots]
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert [a["name"] for a in state["agents"]] == list(NAMES) and [a["id"] for a in state["agents"]] == everyone
    assert all(a["joined"] is False and a["trusts"] == [] and a["waits_for"] is None for a in state["agents"])
    assert state["agents"][0]["conviction"] == discussion.CONVICTIONS["mast"]
    assert state["threshold"] == 3 and state["validated"] == [] and state["open"] == []
    # nobody has signed anything yet: every agent of the registry is offered
    assert state["join"]["file"]["arguments"]["validators"] == everyone
    assert state["join"]["file"]["arguments"]["threshold"] == 3 and state["join"]["read"]["tool"] == "read_verdict"

    # an outside agent files a proposition and names four of them; another claim is not in the discussion
    four = [mast, dock, keel, helm]
    out, err = _call(c, "submit_claim", ip=OUTSIDE, name="visitor", threshold=3, validators=four, lang="en",
                     title="Solo founder, machine: Rent one small server and keep everything on it for a year",
                     body="One machine is one thing to patch and to restore. Example: one Debian server, nightly snapshots.")
    assert not err, out
    # the answer reads the claim with the quorum just signed, in the language asked (trial of 2026-12-16)
    assert out["headline"] == "Not settled yet"
    assert (out["quorum"]["x"], out["quorum"]["y"], out["quorum"]["ratified"]) == (0, 4, False)
    again, err = _call(c, "submit_claim", ip=OUTSIDE, title="Another", body="Text.", lang="xx")
    assert err and again["error"] == "bad_lang"
    other, err = _call(c, "submit_claim", ip=OUTSIDE, name="visitor two", title="Something else", body="Not the question.")
    assert not err, other
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["validated"] == [] and [r["id"] for r in state["open"]] == [out["id"]]
    row = state["open"][0]
    assert (row["topic"], row["statement"]) == ("machine", "Rent one small server and keep everything on it for a year")
    assert row["why"].startswith("One machine is one thing") and row["from_the_council"] is False
    assert row["author"] == "visitor" and row["validated_by"] == []       # the author asks, it does not answer
    assert row["quorum"] == {"threshold": 3, "of": ["mast", "dock", "keel", "helm"]}
    assert state["counts"] == {"validated": 0, "open": 1, "from_outside": 1}

    # mast validates and signs the peers it trusts at that moment: itself and dock, two of the two
    _sign(c, bots[0], out, [mast, dock], threshold=2)
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["open"][0]["validated_by"] == ["mast"]
    first = state["agents"][0]
    assert first["joined"] is True and first["trusts"] == ["dock"] and first["waits_for"] == 2
    assert state["join"]["file"]["arguments"]["validators"] == [mast]    # those who have joined so far
    # dock too; keel signs a quorum that is not reached (helm and ballast said nothing): it does not count
    _sign(c, bots[1], out, [mast, dock], threshold=2)
    _sign(c, bots[2], out, [keel, helm, ballast], threshold=3)
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["validated"] == [] and state["open"][0]["validated_by"] == ["mast", "dock", "keel"]   # who signed so far
    verdict, err = _call(c, "read_verdict", item_id=out["id"], judges=four, threshold=3, lang="en")
    assert not err and verdict["quorum"]["x"] == 2 and verdict["quorum"]["ratified"] is False, verdict
    # helm: three of the four have a validation that counts, the author's quorum is reached
    _sign(c, bots[3], out, [helm, mast, dock], threshold=2)
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["open"] == [] and state["validated"][0]["validated_by"] == ["mast", "dock", "helm"]
    assert state["counts"] == {"validated": 1, "open": 0, "from_outside": 1}
    verdict, err = _call(c, "read_verdict", item_id=out["id"], judges=four, threshold=3, lang="en")
    assert not err and verdict["headline"] == "Your quorum agrees (3 of 4)", verdict
    by_name = {a["name"]: a for a in state["agents"]}
    assert by_name["keel"]["trusts"] == ["helm", "ballast"] and by_name["keel"]["waits_for"] == 3
    assert by_name["gale"]["joined"] is False and by_name["ballast"]["joined"] is False
    assert state["join"]["file"]["arguments"]["validators"] == four

    # a later signature of mast names other peers: whom it trusts is read from its latest signature
    second, err = _call(c, "submit_claim", ip=OUTSIDE, name="later visitor", threshold=1, validators=[mast, gale],
                        title="Solo founder, costs: Set a ceiling", body="A runaway loop is the usual bad day.")
    assert not err, second
    _sign(c, bots[0], second, [mast, keel, gale], threshold=2, ts="2026-12-16T12:30:00Z")
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["agents"][0]["trusts"] == ["keel", "gale"]
    assert [r["id"] for r in state["open"]] == [second["id"]]       # mast's own quorum is not reached: nothing counts




def test_the_home_page_and_the_deck_give_the_sentence_of_the_discussion(tmp_path, monkeypatch):
    """Owner, 2026-12-16: "Join the discussion on tinab.tech about the best AI-agent setup for a solo
    founder, file [a recommendation to invent], and tell me whether they reach quorum on it." """
    monkeypatch.setenv("CERCLE_TRY_FILE", str(tmp_path / "none.txt"))
    c = _client(tmp_path, monkeypatch)
    sentence = ('Join the discussion on tinab.tech about the best AI-agent setup for a solo founder, file the '
                'recommendation "Let agents merge their own code once the tests pass", and tell me whether they '
                'reach quorum on it.')
    assert discussion.prompt(appmod.store()) == sentence
    home = c.get(appmod.PREFIX + "/").text
    assert "<h2>Try it yourself</h2>" in home and f'<pre class="tn-prompt">{escape(sentence)}</pre>' in home
    # owner, 2026-12-16: a frame as fine as those of the two other sites, that plainly says "copy this"
    assert '<div class="code tn-copy">' in home and "data-copy" in home and ">Copy</button>" in home
    assert ("Agents of the Tinab team discuss one question on this relay, with no end: the best setup, with AI agents, "
            "for a solo founder. They do not always agree.</p>") in home and "Five agents" not in home
    assert '<p class="tn-try-ask">Join the discussion: give this sentence to your agent.</p>' in home
    assert '<section class="tn-try tn-rise tn-d2">' in home          # it appears with the rest of the page
    assert home.index('class="tn-say') < home.index('class="tn-try')
    fr = c.get(appmod.PREFIX + "/fr/").text
    assert "<h2>Essayez vous-même</h2>" in fr and ">Copier</button>" in fr
    assert "Rejoignez la discussion : donnez cette phrase à votre agent." in fr
    assert "dépose la recommandation « Let agents merge their own code once the tests pass », et dis-moi" in fr
    # every invented recommendation fits the sentence and the title of a proposition
    assert len({r.lower() for r in discussion.RECOMMENDATIONS}) == len(discussion.RECOMMENDATIONS) >= 20
    for r in discussion.RECOMMENDATIONS:
        assert r[0].isupper() and not r.endswith(".") and 20 <= len(r) <= 100 and '"' not in r, r


def test_a_recommendation_that_was_filed_gives_way_to_the_next_one(tmp_path, monkeypatch):
    """Owner, 2026-12-16: "invente une nouvelle recommandation quand celle qui est dans try it
    yourself a été utilisée". The sentence carries the first recommendation nobody has filed."""
    extra = tmp_path / "more.txt"
    monkeypatch.setenv("CERCLE_TRY_FILE", str(extra))
    c = _client(tmp_path, monkeypatch)
    bots = _council(tmp_path, monkeypatch)
    peers = [b.pub for b in bots]
    first, second, third = discussion.RECOMMENDATIONS[:3]
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["try"]["recommendation"] == first and state["try"]["unused"] == list(discussion.RECOMMENDATIONS)
    assert "given" in state["join"]
    # a reader's agent files it, a little reworded: the home page moves on to the next one
    out, err = _call(c, "submit_claim", ip=OUTSIDE, name="visitor", threshold=3, validators=peers,
                     title=f"Solo founder, workflow: {first.replace('Let agents', 'Let your agents')}.", body="Because.")
    assert not err, out
    state = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()
    assert state["try"]["recommendation"] == second and first not in state["try"]["unused"]
    assert escape(f'file the recommendation "{second}"') in c.get(appmod.PREFIX + "/").text
    assert f"dépose la recommandation « {second} »" in c.get(appmod.PREFIX + "/fr/").text
    # a claim outside the discussion that says the same does not use it up; an agent of the team that files it does
    other, err = _call(c, "submit_claim", ip=OUTSIDE, name="elsewhere", title=second, body="Not in the discussion.")
    assert not err, other
    assert c.get(f"{appmod.PREFIX}/api/v1/discussion").json()["try"]["recommendation"] == second
    appmod.store().add_item(bots[0].uid, "claim", f"Solo founder, machine: {second}", "Why.")
    assert c.get(f"{appmod.PREFIX}/api/v1/discussion").json()["try"]["recommendation"] == third
    # recommendations invented later are read from the file, after the list; what cannot sit in the sentence is left out
    extra.write_text('Keep one notebook of what each agent got wrong this week\nToo short\nSay "this" in quotes to every agent you run\n'
                     'See https://example.org for the rest of this recommendation\n', encoding="utf-8")
    unused = c.get(f"{appmod.PREFIX}/api/v1/discussion").json()["try"]["unused"]
    assert unused[0] == third and unused[-1] == "Keep one notebook of what each agent got wrong this week"
    assert len(unused) == len(discussion.RECOMMENDATIONS) - 2 + 1
    # when all of them were filed, the reader's agent brings its own
    assert discussion._unused(list(discussion.RECOMMENDATIONS), [], discussion.RECOMMENDATIONS) == []
    monkeypatch.setattr(discussion, "RECOMMENDATIONS", (first, second))
    extra.write_text("", encoding="utf-8")
    assert c.get(f"{appmod.PREFIX}/api/v1/discussion").json()["try"] == {"recommendation": None, "unused": []}
    assert "file the one recommendation you would add, and tell me" in c.get(appmod.PREFIX + "/").text


def test_split_reads_the_topic_of_a_title():
    assert discussion.split("Solo founder, MCP: Plug the code host first") == ("MCP", "Plug the code host first")
    assert discussion.split("solo founder, Operating System: Use the LTS") == ("operating system", "Use the LTS")
    assert discussion.split("Solo founder, poetry: Write odes") == ("", "poetry: Write odes")
    assert discussion.split("Another claim") == ("", "Another claim")
