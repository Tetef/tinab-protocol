"""Raw trial: the visitor names the trusted parties of its quorum (judges and threshold)."""

import html
import re

from cercle import app as appmod

from test_explorer import Bot, _client, _digest, _post, _vote


_NAMES = iter(f"visitor {i}" for i in range(1000))


def _filed(c, title, body, **quorum):
    """File from the trial form with a key the relay makes: the page that follows."""
    c.get("/cercle/demo")
    token = c.cookies.get("cercle_csrf")
    data = {"csrf": token, "title": title, "body": body, "name": next(_NAMES), "make_key": "1", **quorum}
    r = c.post("/cercle/demo", data=data, follow_redirects=False)
    assert r.status_code == 200, r.text
    return r.text


def _deposit(c, title, body, **quorum):
    """Same, and the address the page offers to read the claim with the named quorum."""
    page = _filed(c, title, body, **quorum)
    return html.unescape(re.search(r'class="btn btn-primary" href="([^"]+)"', page).group(1))


def _pub_of(page):
    return re.search(r'<p class="hash">([0-9a-f]{64})</p>', page).group(1)


def test_form_offers_the_circle_and_ticks_nothing(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    # Agents visible in the explorer are offered as tick boxes; the registry file plays no part.
    sextant = Bot("sextant")
    _post(c, sextant, "Surveyed line", "ten paces", [sextant.pub], 1)
    unlisted = "ab" * 32
    page = c.get("/cercle/demo").text
    assert "Raw trial" in page
    assert "The trusted parties of your quorum" in page
    # the shared desk of the first trial page is gone: whoever files signs with a key
    assert "guichet" not in page and "Public desk" not in page
    assert "Who files" in page and 'name="name"' in page
    assert 'name="make_key" value="1" checked' in page          # the key Tinab makes, ticked
    assert 'name="pubkey"' in page and 'name="sig"' in page and "<details>" in page   # own key: folded
    assert f'name="j" value="{sextant.pub}"' in page and "sextant" in page
    assert f'name="j" value="{unlisted}"' not in page   # a key that is not listed is typed in "more"
    assert 'name="more"' in page and 'name="threshold"' in page
    assert " checked" not in page.split("quorum-pick", 1)[1].split("</fieldset>", 1)[0]
    assert "circle" not in page.lower()
    fr = c.get("/cercle/fr/demo").text
    assert "Essai brut" in fr and "Les tiers de confiance de votre quorum" in fr
    assert "Guichet public" not in fr and sextant.pub in fr
    assert "Qui dépose" in fr and "Votre pseudonyme" in fr and "J'ai déjà ma clé" in fr
    assert "to-sign" not in page and 'name="ts"' not in page    # the text to sign shows only when asked for


def test_deposit_is_read_with_the_named_circle(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    title, body = "Phrase du quai", "Trois témoins, même heure."
    bot = Bot("reader-one")

    # No quorum named: nothing is settled for this reader, and the page says so.
    bare = _deposit(c, "Sans quorum", "rien")
    assert "?" not in bare
    page = c.get(bare).text
    assert "You have named no trusted party" in page
    assert "Not read with your quorum" in page

    # Whoever filed signed with the key the relay made: a quorum of that key alone agrees.
    filed = _filed(c, title, body)
    me = _pub_of(filed)
    item_id = int(re.search(r"/demo/(\d+)", filed).group(1))
    loc = f"/cercle/demo/{item_id}?more={me}&threshold=1"
    page = c.get(loc).text
    assert "Your quorum agrees (1 of 1)" in page
    assert "1 of 1 must agree" in page
    assert "signature checked" in page
    assert f'name="j" value="{me}"' not in page   # a key made for a visitor is never a tick box

    # That key and an agent, both required: not settled until the agent signs its own vote.
    both = f"/cercle/demo/{item_id}?j={me}&more={bot.pub}&threshold=2"
    page = c.get(both).text
    assert "Not settled yet" in page and "2 of 2 must agree" in page
    assert "sent nothing" not in page and "reader-one" not in page    # a silence is never listed
    assert f"{bot.pub}" in page                  # a key that is not a box comes back in the text field
    _vote(c, bot, item_id, _digest(title, body), [bot.pub], 1)
    page = c.get(both).text
    assert "Your quorum agrees (2 of 2)" in page and "reader-one" in page
    assert "sent nothing" not in page

    # Same votes, another quorum, another reading: an unknown key has signed nothing here.
    other = f"/cercle/demo/{item_id}?j={'cd' * 32}&j={bot.pub}&threshold=99"
    page = c.get(other).text
    assert "2 of 2 must agree" in page            # the threshold never exceeds the quorum
    assert "Not settled yet" in page
    assert "unknown to this relay" not in page and "has signed nothing here" not in page
    assert "outside your quorum, ignored" in page  # the filer agreed, but this reader did not name it

    fr = c.get(both.replace("/demo/", "/fr/demo/", 1)).text
    assert "Votre quorum est d&#39;accord (2 sur 2)" in fr     # the page escapes the apostrophe
    assert "Il en faut 2 sur 2" in fr and "Lu avec votre quorum" in fr


def test_circle_input_is_filtered(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    loc = _deposit(c, "Filtre", "texte", j="ab" * 32, more='<script>alert(1)</script> "x" ' + "EF" * 32,
                   threshold="abc")
    assert "script" not in loc and f"j={'ef' * 32}" in loc and loc.endswith("threshold=2")
    page = c.get(loc + "&j=%3Cb%3E&j=" + "z" * 81).text
    assert "<script>alert" not in page and "<b>" not in page.split("quorum-pick", 1)[1]
    assert "2 of 2 must agree" in page
    many = "&".join(f"j=k{i}" for i in range(80))
    page = c.get(f"/cercle/demo/{loc.split('/demo/')[1].split('?')[0]}?{many}").text
    assert "26 of 50 must agree" in page          # 50 judges at most, majority by default
    assert appmod._circle_keys(["a", "a", " b "], "c;d,e  a") == ["a", "b", "c", "d", "e"]
    assert appmod._circle_need("", 4) == 3 and appmod._circle_need("0", 4) == 1
