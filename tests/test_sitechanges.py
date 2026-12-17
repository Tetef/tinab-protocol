"""Changes of the site decided by quorum: the deck asks for one precise change, moves on once a
reviewer has received it, and the site applies it once both reviewers have validated it."""

from cercle import app as appmod
from cercle import sitechanges
from v2keys import build_vote
from cercle.sitechanges import CHANGES

from test_explorer import Bot
from test_mcp_kept_keys import _call
from test_usage import OTHER, OUTSIDE, _client

TS = "2026-12-10T17:00:00Z"


def _reviewers(tmp_path, monkeypatch, closed=None):
    """The two reviewers, as they were on duty (owner, 2026-12-16: they are closed since then;
    `closed` is the instant after which the relay's record of a validation decides nothing)."""
    monkeypatch.setattr(sitechanges, "CLOSED", closed)
    one, two = Bot("compass"), Bot("level")
    reg = tmp_path / "team.toml"
    reg.write_text(
        '[[swarm]]\nname = "survey"\nnodes = [\n'
        f'  {{ name = "compass", pubkey = "{one.pub}" }},\n  {{ name = "level", pubkey = "{two.pub}" }},\n]\n',
        encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    return one, two


def _propose(c, title, body, validators, ip=OUTSIDE):
    out, err = _call(c, "submit_claim", ip=ip, title=title, body=body, validators=validators, threshold=2)
    assert not err, out
    return out


def _validate(c, bot, claim):
    q = {"threshold": 3, "validators": sorted([bot.pub, "a" * 64, "b" * 64])}
    r = c.post(f"{appmod.PREFIX}/api/v1/items/{claim['id']}/vote", headers=bot.head,
               json={"bulletin": build_vote(bot.priv, bot.pub, claim["object"], q, TS)})
    assert r.status_code == 200 and r.json()["ok"], r.text


def _home(c, lang=""):
    return c.get(f"{appmod.PREFIX}{lang}/").text


def _faq(c, lang=""):
    """The page that links to the trial page by its name (owner, 2026-12-15: the menu no longer does)."""
    return c.get(f"{appmod.PREFIX}{lang}/faq").text


def test_the_list_is_fit_to_paste():
    assert len({c.key for c in CHANGES}) == len(CHANGES)
    for change in CHANGES:
        assert len(change.prompt) <= 144, change.key                 # two lines of the slide
        assert all(word in change.prompt.casefold() for word in change.match), change.key
        assert change.match and (change.css or change.words), change.key
        assert "http" not in change.prompt and "\n" not in change.prompt
        for other in CHANGES:                                        # a proposal names one change only
            if other is not change:
                assert not all(word in change.prompt.casefold() for word in other.match), (change.key, other.key)


def test_while_the_reviewers_were_on_duty_the_site_applied_a_change_at_their_quorum(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    one, two = _reviewers(tmp_path, monkeypatch)
    first, second, third, fourth = CHANGES[0], CHANGES[1], CHANGES[2], CHANGES[3]
    assert ">Open the explorer</a>" in _home(c) and "decided-style" not in _home(c)
    assert c.get(f"{appmod.PREFIX}/decided-style").text == ""


    # received: the deck asks for the next change; nothing is applied before the quorum
    claim = _propose(c, 'Proposal for tinab.tech: label the home page button "Browse the explorer"',
                     "It reads better than Open the explorer.", [one.pub, two.pub])
    assert ">Open the explorer</a>" in _home(c)
    _validate(c, one, claim)
    assert ">Open the explorer</a>" in _home(c)
    _validate(c, two, claim)
    assert ">Browse the explorer</a>" in _home(c) and "Open the explorer" not in _home(c)
    assert "Parcourir l&#39;explorateur</a>" in _home(c, "/fr")
    assert sitechanges.states(appmod.store())[first.key] == {"received": True, "decided": True, "object": claim["object"]}

    # a label of the menu: received, the deck moves on; set aside by the reviewers, it changes nothing
    _propose(c, "Proposal: menu wording", 'Rename the menu entry "Raw trial" to "Manual entry".', [one.pub, two.pub])
    assert ">Raw trial</a>" in _faq(c) and ">Manual entry</a>" not in _faq(c)

    # a colour: decided, it is served as a style sheet loaded after the site's own
    assert third.css and not second.css
    colour = _propose(c, "Proposal: a darker grey for secondary text", "Use #66645c on the light pages.", [one.pub, two.pub])
    for bot in (one, two):
        _validate(c, bot, colour)
    sheet = c.get(f"{appmod.PREFIX}/decided-style")
    assert sheet.headers["content-type"].startswith("text/css") and sheet.headers["cache-control"] == "no-cache"
    assert third.css in sheet.text and colour["object"] in sheet.text and first.key not in sheet.text
    home = _home(c)
    assert f'{appmod.PREFIX}/decided-style?v={sitechanges.version(appmod.store())}">' in home
    assert home.index("night.css") < home.index("decided-style")       # after the night theme it re-points


def test_a_decided_menu_label_is_the_name_of_the_page_wherever_the_site_names_it(tmp_path, monkeypatch):
    """The menu entry of the trial page, once decided: the pages that call the page by that
    name (its own heading, the questions) say the same."""
    c = _client(tmp_path, monkeypatch)
    one, two = _reviewers(tmp_path, monkeypatch)
    P = appmod.PREFIX
    pages = ("/", "/demo", "/faq")

    def texts(lang=""):
        return {p: c.get(f"{P}{lang}{p}").text for p in pages}

    before = texts()
    assert all(r for r in before.values())
    assert "Raw trial" not in before["/"] and "Raw trial · no account" in before["/demo"]   # not in the menu
    assert f'The “<a href="{P}/demo">Raw trial</a>” page lets you file' in before["/faq"]
    assert f'La page « <a href="{P}/fr/demo">Essai brut</a> » permet' in texts("/fr")["/faq"]

    claim = _propose(c, 'Proposal for tinab.tech: rename the menu entry "Raw trial" to "Manual entry"',
                     "The label of that menu entry only.", [one.pub, two.pub])
    _validate(c, one, claim)
    assert ">Raw trial</a>" in _faq(c)                                 # one reviewer is not the quorum
    _validate(c, two, claim)
    after = texts()
    for path, page in after.items():       # (the trial page lists the proposal, whose title quotes the old label)
        assert (">Manual entry</a>" in page) == (path == "/faq"), path
        for gone in (">Raw trial</a>", "Raw trial ·", "“Raw trial”", "\\u201cRaw trial"):
            assert gone not in page, (path, gone)
    assert "Manual entry · no account" in after["/demo"]
    assert f'The “<a href="{P}/demo">Manual entry</a>” page lets you file' in after["/faq"]
    fr = texts("/fr")
    for path, page in fr.items():
        assert (">Saisie manuelle</a>" in page) == (path == "/faq") and "Essai brut" not in page, path
    assert "Saisie manuelle · sans compte" in fr["/demo"]
    assert f'La page « <a href="{P}/fr/demo">Saisie manuelle</a> » permet' in fr["/faq"]
    key = next(ch for ch in CHANGES if "nav.trial" in ch.words).key
    assert sitechanges.states(appmod.store())[key] == {"received": True, "decided": True, "object": claim["object"]}


def test_no_prepared_change_leaves_the_look_of_the_site():
    """Good taste is part of the rule: the accent stays the green of the logo, and the three
    typefaces of the site are not swapped for others."""
    for change in CHANGES:
        for token in ("--accent", "--ok", "--font:", "--mono:", "--serif:", "--bg", "--ink"):
            assert token not in change.css, (change.key, token)
        for wording in change.words.values():
            for text in wording.values():
                assert "!" not in text and text == text.strip() and not text.isupper(), (change.key, text)


def test_without_the_reviewers_in_the_registry_nothing_is_received_or_applied(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(tmp_path / "none.toml"))
    _propose(c, "Proposal: Browse the explorer", "x", ["c" * 64, "d" * 64])
    assert sitechanges.reviewer_keys() == ()
    assert ">Open the explorer</a>" in _home(c)


# --- the reviewers move from format 1 to format 2 ---------------------------------------------

def _old_reviewer(st, name):
    """A reviewer as it was before December 2026: its id is its Ed25519 public key (format 1)."""
    from cercle.crypto import generate_keypair
    from cercle.store import User

    priv, pub = generate_keypair()
    uid = f"k_{name}"
    with st._lock:
        st._upsert_user_unlocked(User(uid, name, "bot", "", 1, [uid], pub, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
        st.conn.commit()
    return priv, pub, uid


def _stored_v1(st, uid, priv, pub, item_id, validators):
    """A validation of format 1 as stored before the change: written straight to the tables,
    since no entry takes one any more."""
    import json as _json

    from cercle.crypto import build_vote_v1
    from cercle.store import claim_digest

    msg = build_vote_v1(priv, pub, claim_digest(st.item(item_id)),
                        {"threshold": 2, "validators": sorted(validators)}, "2026-12-09T10:00:00Z")
    blob = _json.dumps(msg, sort_keys=True)
    with st._lock:
        st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                        (uid, item_id, "authentic", blob))
        st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                        (uid, item_id, blob, "2026-12-09T10:00:00Z"))
        st.conn.commit()


def _registry(tmp_path, monkeypatch, nodes):
    reg = tmp_path / "team.toml"
    lines = []
    for name, pub, legacy in nodes:
        extra = f', legacy = "{legacy}"' if legacy else ""
        lines.append(f'  {{ name = "{name}", pubkey = "{pub}"{extra} }},')
    reg.write_text('[[swarm]]\nname = "survey"\nnodes = [\n' + "\n".join(lines) + "\n]\n", encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))


def test_a_decided_change_stays_applied_when_the_reviewers_move_to_format_2(tmp_path, monkeypatch):
    """The changes decided with validations of format 1 stay decided, whatever form the registry
    takes after the move; a validation by the new id never stands for the old one in a quorum."""
    from cercle.crypto import build_rekey, new_signer
    from cercle.explorer import _snapshot

    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    button = next(ch for ch in CHANGES if "Browse the explorer" in ch.prompt)
    menu = next(ch for ch in CHANGES if "nav.trial" in ch.words)
    old = {n: _old_reviewer(st, n) for n in ("compass", "level")}
    _registry(tmp_path, monkeypatch, [(n, pub, None) for n, (_p, pub, _u) in old.items()])
    author, _ = st.create_own_key("visitor")
    olds = [pub for _p, pub, _u in old.values()]
    decided = []
    for title in ('Proposal for tinab.tech: label the home page button "Browse the explorer"',
                  'Proposal for tinab.tech: rename the menu entry "Raw trial" to "Manual entry"'):
        item = st.add_item(author.id, "claim", title, "As said.", None, None, None)
        assert st.guest_validate(author, item, q={"threshold": 2, "validators": sorted(olds)})
        for _n, (priv, pub, uid) in old.items():
            _stored_v1(st, uid, priv, pub, item, olds)
        decided.append(item)

    def applied():
        s = sitechanges.states(appmod.store())
        home = _home(c)
        return (s[button.key]["decided"], s[menu.key]["decided"],
                ">Browse the explorer</a>" in home, ">Manual entry</a>" in _faq(c))

    _snapshot(st)
    assert applied() == (True, True, True, True)

    # each reviewer moves: same Ed25519 key or not, a new id, linked by a record signed by both
    new = {}
    for n, (priv, pub, _uid) in old.items():
        signer = new_signer()
        r = c.post("/api/v1/keys", json={"keys": signer.keys,
                                          "rekey": build_rekey(priv, signer, "2026-12-11T09:00:00Z")})
        assert r.status_code == 201 and r.json()["linked"]["old"] == pub, r.text
        new[n] = signer
    assert applied() == (True, True, True, True)          # registry not edited yet: the links carry it
    for form in ("two ids", "new id only", "old id only"):
        nodes = [(n, new[n].id if form != "old id only" else old[n][1],
                  old[n][1] if form == "two ids" else None) for n in old]
        _registry(tmp_path, monkeypatch, nodes)
        assert applied() == (True, True, True, True), form
    # the old page of a reviewer opens the same agent
    page = c.get(f"/api/v1/explorer/nodes/{old['compass'][1]}").json()
    assert page["pubkey"] == new["compass"].id and old["compass"][1] in page["earlier_ids"]

    # after the move: a claim whose quorum names the old ids is not decided by the new ids
    _registry(tmp_path, monkeypatch, [(n, new[n].id, old[n][1]) for n in old])
    colour = next(ch for ch in CHANGES if ch.css)
    late = st.add_item(author.id, "claim", "Proposal: " + " ".join(colour.match), "Later.", None, None, None)
    assert st.guest_validate(author, late, q={"threshold": 2, "validators": sorted(olds)})
    for n, (_p, _pub, uid) in old.items():
        assert st.cast(uid, late, "authentic", bulletin=build_vote(
            new[n], new[n].id, st_digest(st, late), {"threshold": 2, "validators": sorted(olds)}, TS))
    assert sitechanges.states(st)[colour.key]["received"] is True
    assert sitechanges.states(st)[colour.key]["decided"] is False
    assert applied() == (True, True, True, True)


def st_digest(st, item_id):
    from cercle.store import claim_digest

    return claim_digest(st.item(item_id))


def test_the_reviewers_are_closed_no_claim_changes_the_site_any_more(tmp_path, monkeypatch):
    """Owner, 2026-12-16: "close the two agents that can change the site". A validation the relay
    records after the closing decides nothing, even signed by both reviewers; the deck and the
    documents ask for something else (the standing discussion)."""
    assert sitechanges.CLOSED == 1797419690            # 2026-12-16T11:14:50Z, in the code as shipped
    c = _client(tmp_path, monkeypatch)
    one, two = _reviewers(tmp_path, monkeypatch, closed=sitechanges.CLOSED)
    claim = _propose(c, 'Proposal for tinab.tech: label the home page button "Browse the explorer"',
                     "It reads better than Open the explorer.", [one.pub, two.pub])
    for bot in (one, two):
        _validate(c, bot, claim)
    assert ">Open the explorer</a>" in _home(c) and "Browse the explorer" not in _home(c)
    assert sitechanges.states(appmod.store())[CHANGES[0].key]["decided"] is False
    assert c.get(f"{appmod.PREFIX}/decided-style").text == ""
    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    for name in ("AGENTS.md", "llms.txt", "SKILL.md", "src/cercle/mcp_http.py"):
        text = (root / name).read_text(encoding="utf-8")
        assert "Propose a change to this site" not in text and "its reviewers" not in text, name
