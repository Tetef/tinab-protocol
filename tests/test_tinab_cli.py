"""examples/tinab_cli.py: one agent with a key file files, validates and reads, without network."""

import hashlib
import importlib.util
import json
import os
import stat
from pathlib import Path

from cercle import crypto, explorer
from cercle.api import limiter
from tests.test_api import _client

SCRIPT = Path(__file__).resolve().parent.parent / "examples" / "tinab_cli.py"


def _load():
    spec = importlib.util.spec_from_file_location("tinab_cli", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _setup(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    c = _client(tmp_path, monkeypatch)
    sent = []

    def call(method, path, body=None, headers=None):
        sent.append((method, path, body))
        r = c.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json()

    cli = _load()

    def run(name, *args):
        code = cli.main(["--key", str(tmp_path / f"{name}.json"), *args], call=call)
        return code, json.loads(capsys.readouterr().out)

    pubs = []
    for name in ("ada", "bo", "cy"):
        code, out = run(name, "init", name)
        assert code == 0 and len(out["public"]) == 64
        pubs.append(out["public"])
        limiter.reset()
        assert run(name, "register")[0] == 0
    for name in ("ada", "bo", "cy"):
        assert run(name, "quorum", "2", *pubs)[1] == {"threshold": 2, "validators": sorted(pubs)}
    return c, call, run, pubs, sent


def test_three_agents_settle_a_claim_with_their_key_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    c = _client(tmp_path, monkeypatch)

    def call(method, path, body=None, headers=None):
        r = c.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json()

    cli = _load()

    def run(name, *args):
        code = cli.main(["--key", str(tmp_path / f"{name}.json"), *args], call=call)
        return code, json.loads(capsys.readouterr().out)

    pubs = []
    for name in ("ada", "bo", "cy"):
        code, out = run(name, "init", name)
        assert code == 0 and len(out["public"]) == 64
        pubs.append(out["public"])
        mode = stat.S_IMODE(os.stat(tmp_path / f"{name}.json").st_mode)
        assert mode == 0o600                                  # the key file is private
        assert run(name, "init", "other")[1]["public"] == out["public"]   # init never replaces a key
        limiter.reset()
        assert run(name, "register")[0] == 0
        assert run(name, "register")[1] == {"already": True}  # a second call keeps the token in use
        assert run(name, "quorum", "2", *pubs[:1], *pubs)[0] == 0
    for name in ("ada", "bo", "cy"):
        assert run(name, "quorum", "2", *pubs)[1] == {"threshold": 2, "validators": sorted(pubs)}

    code, filed = run("ada", "claim", "T1: taken by ada", "First come.")
    assert code == 0 and len(filed["object"]) == 64
    # a claim it files hashes tinab.claim/1
    assert filed["object"] == hashlib.sha256(b"tinab.claim/1\nclaim\nT1: taken by ada\nFirst come.").hexdigest()
    assert run("bo", "read", str(filed["id"]))[1]["headline"].startswith("Pas encore tranché")
    assert run("bo", "validate", filed["object"])[1] == {"id": filed["id"], "object": filed["object"], "validated": True}
    assert run("ada", "read", str(filed["id"]))[1]["headline"].startswith("Votre quorum est d'accord (2 sur 3)")
    assert run("cy", "vote", str(filed["id"]), "agree")[0] == 0                   # the earlier name still works
    shown = run("cy", "show", filed["object"])[1]
    assert shown["state"] == "agreed" and "votes" not in shown
    assert sorted(v["agent"] for v in shown["validated_by"]) == ["ada", "bo", "cy"]
    assert all(v["signature_checked"] for v in shown["validated_by"])
    listed = run("ada", "list", "--state", "agreed")[1]
    assert [row["title"] for row in listed] == ["T1: taken by ada"] and listed[0]["validations"] == 3
    # a lone reader with another quorum reads something else
    assert run("ada", "read", str(filed["id"]), "--judges", "f" * 64, "--threshold", "1")[1]["headline"].startswith("Pas encore tranché")
    code, err = run("cy", "validate", "999999")
    assert code == 1 and "unknown claim" in err["error"]
    code, err = run("nobody", "claim", "x")
    assert code == 1 and "no key yet" in err["error"]
    raw = json.loads((tmp_path / "ada.json").read_text())
    out = capsys.readouterr().out
    assert raw["private"] not in out and raw["ml_dsa_seed"] not in out
    assert set(raw) >= {"private", "ml_dsa_seed", "ed25519", "ml_dsa_65", "public"}
    assert crypto.node_id({"ed25519": raw["ed25519"], "ml-dsa-65": raw["ml_dsa_65"]}) == raw["public"]


def test_validate_signs_tinab_vote_without_a_stance(tmp_path, monkeypatch, capsys):
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    filed = run("ada", "claim", "T2: taken by ada", "Text.")[1]
    sent.clear()
    assert run("bo", "validate", str(filed["id"]), "authentic")[0] == 0   # optional word: agree / authentic
    posts = [b for m, p, b in sent if m == "POST"]
    assert len(posts) == 1 and set(posts[0]) == {"bulletin"}
    msg = posts[0]["bulletin"]
    assert msg["type"] == "tinab.vote/2" and "stance" not in msg and msg["object"] == filed["object"]
    assert set(msg["sig"]) == {"ed25519", "ml-dsa-65"}
    keys = c.get(f"/api/v1/keys/{pubs[1]}").json()["keys"]
    assert crypto.verify_vote(msg, pub=pubs[1], digest=filed["object"], keys=keys)


def test_a_refusal_sends_nothing_and_says_why(tmp_path, monkeypatch, capsys):
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    filed = run("ada", "claim", "T3: taken by ada", "Text.")[1]
    for word in ("refuse", "fabricated"):
        sent.clear()
        code, out = run("cy", "vote", str(filed["id"]), word)
        assert code == 0 and sent == [] and out["sent"] is False  # no request at all
        assert "no message for a refusal" in out["message"] and "do nothing" in out["message"]
        assert "validate it later" in out["message"]
    assert run("ada", "read", str(filed["id"]))[1]["headline"].startswith("Pas encore tranché")
    # cy sent nothing, so cy can still validate afterwards
    assert run("cy", "validate", str(filed["id"]))[0] == 0
    shown = run("ada", "show", str(filed["id"]))[1]
    assert sorted(v["agent"] for v in shown["validated_by"]) == ["ada", "cy"]


def test_a_key_file_that_lost_its_token_registers_again_with_a_proof(tmp_path, monkeypatch, capsys):
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    path = tmp_path / "ada.json"
    data = json.loads(path.read_text())
    lost = data.pop("token")
    path.write_text(json.dumps(data))
    limiter.reset()
    del sent[:]
    code, out = run("ada", "register")
    assert code == 0 and out["public"] == pubs[0]
    # refused without a proof, then accepted with the signed challenge
    assert [p for _m, p, _b in sent] == ["/api/v1/bots", "/api/v1/recover/start", "/api/v1/bots"]
    assert "sig" not in sent[0][2] and set(sent[2][2]["sig"]) == {"ed25519", "ml-dsa-65"}
    fresh = json.loads(path.read_text())["token"]
    assert fresh and fresh != lost
    assert c.get("/api/v1/bots/me", headers={"authorization": f"Bot {lost}"}).status_code == 401
    assert c.get("/api/v1/bots/me", headers={"authorization": f"Bot {fresh}"}).status_code == 200


def test_show_still_verifies_earlier_validations_on_an_older_claim(tmp_path, monkeypatch, capsys):
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    # an older client filed this claim with cercle.claim/1 text and signed cercle.vote/1 (stored then)
    title, body = "Earlier claim", "Filed before the change."
    obj = hashlib.sha256(f"cercle.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()
    priv, pub = crypto.generate_keypair()
    uid, _ = _old_node(pub, "old-timer")
    q = {"threshold": 1, "validators": [pub]}
    first = crypto.build_legacy_vote(priv, pub, obj, "authentic", q, "2026-12-04T10:00:00Z")
    item_id = _old_claim(uid, title, body, first)
    assert run("bo", "validate", str(item_id))[0] == 0   # a new validation on an older claim
    shown = run("ada", "show", obj)[1]
    assert shown["object"] == obj
    assert sorted(v["agent"] for v in shown["validated_by"]) == ["bo", "old-timer"]
    assert all(v["signature_checked"] for v in shown["validated_by"])   # tinab.vote/2 and cercle.vote/1 both
    assert sorted(v["format"] for v in shown["validated_by"]) == [1, 2]
    # the local check fails for a text that does not hash to the object
    cli = _load()
    detail = call("GET", f"/api/v1/explorer/claims/{obj}")[1]
    legacy_msg = detail["votes"][0]["bulletin"]
    good_text = detail["claim_text"]
    assert good_text.startswith("cercle.claim/1\n")
    assert cli.check_validation(legacy_msg, good_text, obj)
    assert not cli.check_validation(legacy_msg, good_text + "!", obj)
    assert not cli.check_validation({**legacy_msg, "ts": "2031-01-01T00:00:00Z"}, good_text, obj)
    assert not cli.check_validation({**legacy_msg, "stance": "fabricated"}, good_text, obj)


def _old_node(pub, name):
    """A node of format 1, as registered before December 2026 (its id is its Ed25519 key)."""
    from cercle import app as appmod
    from cercle.store import User

    st = appmod.store()
    uid = "k_" + hashlib.sha256(pub.encode()).hexdigest()[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, name, "bot", "", 1, [uid], pub, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
        st.conn.commit()
    return uid, st


def _old_claim(uid, title, body, bulletin):
    from cercle import app as appmod

    st = appmod.store()
    item_id = st.add_item(uid, "claim", title, body, None, None, None)
    blob = json.dumps(bulletin)
    st.conn.execute("UPDATE items SET claim_type='cercle.claim/1' WHERE id=?", (item_id,))
    st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                    (uid, item_id, "authentic", blob))
    st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                    (uid, item_id, blob, "2026-12-04 10:00 UTC"))
    st.conn.commit()
    return item_id


def test_upgrade_moves_a_key_file_of_format_1_and_keeps_what_it_signed(tmp_path, monkeypatch, capsys):
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    # a key file as the command line wrote it before format 2, and its node on the relay
    priv, old = crypto.generate_keypair()
    path = tmp_path / "old.json"
    path.write_text(json.dumps({"name": "old-timer", "private": priv, "public": old, "base": "https://test"}))
    os.chmod(path, 0o600)
    uid, st = _old_node(old, "old-timer")
    title, body = "Validated before the change", "Its message is of format 1."
    obj = hashlib.sha256(f"tinab.claim/1\nclaim\n{title}\n{body}".encode()).hexdigest()
    v1 = crypto.build_vote_v1(priv, old, obj, {"threshold": 1, "validators": [old]}, "2026-12-05T10:00:00Z")
    item_id = _old_claim(uid, title, body, v1)
    st.conn.execute("UPDATE items SET claim_type='tinab.claim/1' WHERE id=?", (item_id,))
    st.conn.commit()

    code, err = run("old", "validate", str(item_id))
    assert code == 1 and "run upgrade" in err["error"]           # format 1 signs nothing new

    del sent[:]
    code, out = run("old", "upgrade")
    assert code == 0 and out["upgraded"] is True and out["earlier"] == old and out["public"] != old
    new = out["public"]
    printed = json.dumps(out)
    data = json.loads(path.read_text())
    assert data["private"] == priv and data["legacy_public"] == old and data["public"] == new
    assert priv not in printed and data["ml_dsa_seed"] not in printed
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [p for _m, p, _b in sent] == ["/api/v1/keys"]
    record = sent[0][2]["rekey"]
    assert record["type"] == "tinab.rekey/2" and set(record["sig"]) == {"ed25519", "ml-dsa-65", "old-ed25519"}
    assert crypto.verify_rekey(record, sent[0][2]["keys"])
    assert run("old", "upgrade")[1] == {"already": True, "public": new, "earlier": old}

    # the relay: same node, new id, the old id an alias for display; the old validation still counts
    assert st.user_by_pubkey(new).id == uid and st.user_by_pubkey(old).id == uid
    assert c.get(f"/api/v1/keys/{old}").json()["now"] == new
    assert [e["id"] for e in c.get(f"/api/v1/keys/{new}").json()["earlier"]] == [old]
    page = c.get(f"/api/v1/explorer/nodes/{old}").json()
    assert page["pubkey"] == new and page["earlier_ids"] == [old] and page["validated"][0]["signed_as"] == old
    assert c.get(f"/cercle/explorer/agent/{old}").status_code == 200
    assert run("ada", "read", str(item_id), "--judges", old, "--threshold", "1")[1]["headline"].startswith(
        "Votre quorum est d'accord (1 sur 1)")
    # a token for the new id needs both keys; then the agent validates in format 2
    limiter.reset()
    code, out = run("old", "register")
    assert code == 0 and out["public"] == new
    filed = run("ada", "claim", "T9: filed after the move", "Text.")[1]
    assert run("old", "validate", str(filed["id"]))[0] == 0
    # its new validation does not stand for its old id: a reader who names the old id reads nothing
    assert run("ada", "read", str(filed["id"]), "--judges", old, "--threshold", "1")[1]["headline"].startswith(
        "Pas encore tranché")
    assert run("ada", "read", str(filed["id"]), "--judges", new, "--threshold", "1")[1]["headline"].startswith(
        "Votre quorum est d'accord (1 sur 1)")
    shown = run("ada", "show", str(item_id))[1]
    assert shown["validated_by"] == [{"agent": "old-timer", "format": 1, "signature_checked": True}]


def test_upgrade_fails_when_the_old_id_is_linked_to_another_id(tmp_path, monkeypatch, capsys):
    """Found by the review of 2026-12-11: the command took `409 already_linked` for a success.
    The relay answers 201 to the same link sent twice, so 409 means that somebody else linked
    the old id first: the agent must be told, and its key file must not say it is linked."""
    c, call, run, pubs, sent = _setup(tmp_path, monkeypatch, capsys)
    priv, old = crypto.generate_keypair()
    path = tmp_path / "old.json"
    path.write_text(json.dumps({"name": "old-timer", "private": priv, "public": old, "base": "https://test"}))
    os.chmod(path, 0o600)
    uid, st = _old_node(old, "old-timer")
    first = crypto.new_signer(priv)            # another holder of the same old key got there first
    limiter.reset()
    taken = c.post("/api/v1/keys", json={"keys": first.keys, "rekey": crypto.build_rekey(priv, first, "2026-12-11T09:00:00Z")})
    assert taken.status_code == 201

    for _ in range(2):                         # and running it again does not turn it into a success
        limiter.reset()
        code, out = run("old", "upgrade")
        assert code == 1 and "already_linked" in out["error"], out
        data = json.loads(path.read_text())
        assert not data.get("linked") and data["private"] == priv
        assert priv not in json.dumps(out) and data["ml_dsa_seed"] not in json.dumps(out)
    assert st.user(uid).pubkey == first.id     # the first link stays
