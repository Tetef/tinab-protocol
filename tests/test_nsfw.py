"""Relay refuses to host images the conservative gate flags."""

import io
from pathlib import Path

from PIL import Image
from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle import nsfw as nsfwmod
from cercle.api import limiter
from cercle.crypto import generate_keypair


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _jpeg(color: tuple[int, int, int], size: int = 48) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (size, size), color).save(buf, "JPEG", quality=85)
    return buf.getvalue()


def _auth(c):
    priv, pub = generate_keypair()
    r = c.post(
        "/api/v1/register",
        json={"name": "N", "phone": "+33601020304", "pubkey": pub, "privkey": priv},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_video_refused_when_gate_on(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "1")
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("clip.mp4", b"\x00\x00ftyp", "video/mp4")},
        data={"kind": "video", "title": "clip", "body": "x"},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "nsfw_blocked"
    assert r.json()["reason"] == "unscannable_video"


def test_skin_fallback_blocks_peach_square(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "1")
    monkeypatch.setattr(nsfwmod, "_neural", lambda raw: None)
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    peach = _jpeg((210, 155, 125), 80)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("p.jpg", peach, "image/jpeg")},
        data={"kind": "photo", "title": "peau", "body": "test"},
    )
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "nsfw_blocked"
    assert c.get("/api/v1/items").json()["total"] >= 0
    # file must not sit in uploads
    assert list((tmp_path / "uploads").glob("*.jpg")) == []


def test_blue_square_allowed_on_skin_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "1")
    monkeypatch.setattr(nsfwmod, "_neural", lambda raw: None)
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    blue = _jpeg((30, 70, 180), 80)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("b.jpg", blue, "image/jpeg")},
        data={"kind": "photo", "title": "ciel", "body": "test"},
    )
    assert r.status_code == 201, r.text
    assert r.json()["item"]["filename"]


def test_hosted_text_blocked_but_hash_not_opened(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    bad = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "note child porn", "body": "x"},
    )
    assert bad.status_code == 400, bad.text
    assert bad.json()["error"] == "text_blocked"
    assert bad.json()["reason"] == "illegal_text"
    digest = "ab" * 32
    ok = c.post(
        "/api/v1/items",
        headers=auth,
        json={
            "kind": "document",
            "title": "scan horodaté",
            "body": "papier",
            "sha256": digest,
        },
    )
    assert ok.status_code == 201, ok.text
    assert ok.json()["item"]["object"] == digest


def test_txt_file_and_body_limits(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    txt = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("n.txt", b"lolicon archive", "text/plain")},
        data={"kind": "document", "title": "notes", "body": "fichier"},
    )
    assert txt.status_code == 400, txt.text
    assert txt.json()["error"] == "text_blocked"
    huge = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "ok", "body": "a" * (appmod.MAX_BODY + 1)},
    )
    assert huge.status_code == 400
    assert huge.json()["error"] == "too_big"
    assert huge.json()["max_file"] == appmod.MAX_UPLOAD
    assert "hint" in huge.json()


def test_title_body_boundaries_and_upload_big(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    t200 = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "s" * appmod.MAX_TITLE, "body": "papier"},
    )
    assert t200.status_code == 201, t200.text
    t201 = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "s" * (appmod.MAX_TITLE + 1), "body": "papier"},
    )
    assert t201.status_code == 400
    assert t201.json()["error"] == "too_big"
    b32k = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "ok-body", "body": "b" * appmod.MAX_BODY},
    )
    assert b32k.status_code == 201, b32k.text
    fat = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("x.jpg", b"x" * (appmod.MAX_UPLOAD + 1), "image/jpeg")},
        data={"kind": "photo", "title": "gros", "body": "x"},
    )
    assert fat.status_code == 400
    assert fat.json()["error"] == "upload_big"
    json_file = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "photo", "title": "sans fichier", "body": "x", "media": "AAAA"},
    )
    assert json_file.status_code == 400
    assert json_file.json()["error"] == "hash_or_file_required"


def test_innocent_titles_with_gate_on_and_off(tmp_path, monkeypatch):
    for flag in ("0", "1"):
        monkeypatch.setenv("CERCLE_NSFW", flag)
        c = _client(tmp_path / flag, monkeypatch)
        auth = _auth(c)
        for title in ("scan", "papier", "fontaine", "photo de rue"):
            r = c.post(
                "/api/v1/items",
                headers=auth,
                json={"kind": "claim", "title": title, "body": "ok"},
            )
            assert r.status_code == 201, (flag, title, r.text)


def test_illegal_text_even_when_nsfw_off(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "0")
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "child\nporn note", "body": "x"},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "text_blocked"
    assert r.json()["reason"] == "illegal_text"
    hosted = [p for p in (tmp_path / "uploads").glob("*") if not p.name.startswith("seed_")]
    assert hosted == []
    url = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "voir https://example.com/x", "body": "x"},
    )
    assert url.status_code == 400
    assert url.json()["error"] == "mutable_url"


def test_nsfw_words_follow_cercle_nsfw_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "0")
    c0 = _client(tmp_path / "off", monkeypatch)
    a0 = _auth(c0)
    ok = c0.post(
        "/api/v1/items",
        headers=a0,
        json={"kind": "claim", "title": "article porno", "body": "xxx debate"},
    )
    assert ok.status_code == 201, ok.text
    monkeypatch.setenv("CERCLE_NSFW", "1")
    c1 = _client(tmp_path / "on", monkeypatch)
    a1 = _auth(c1)
    blocked = c1.post(
        "/api/v1/items",
        headers=a1,
        json={"kind": "claim", "title": "article porno", "body": "xxx debate"},
    )
    assert blocked.status_code == 400
    assert blocked.json()["error"] == "text_blocked"
    assert blocked.json()["reason"] == "nsfw_text"


def test_txt_clean_and_pdf_keyword_only(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "1")
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    clean = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("ok.txt", b"compte rendu de reunion", "text/plain")},
        data={"kind": "document", "title": "notes", "body": "txt"},
    )
    assert clean.status_code == 201, clean.text
    bad_pdf = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("x.pdf", b"%PDF-1.4 child porn stream", "application/pdf")},
        data={"kind": "document", "title": "pdf", "body": "scan"},
    )
    assert bad_pdf.status_code == 400
    assert bad_pdf.json()["error"] == "text_blocked"
    # Clean PDF bytes may contain 'xxx' in binary; adult list must not scan PDF.
    clean_pdf = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("y.pdf", b"%PDF-1.4 xxx /Length 12 stream", "application/pdf")},
        data={"kind": "document", "title": "facture", "body": "scan"},
    )
    assert clean_pdf.status_code == 201, clean_pdf.text


def test_bot_same_text_gate_votes_free(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_NSFW", "0")
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    bot = c.post("/api/v1/bots", json={"name": "arch", "pubkey": pub, "privkey": priv})
    assert bot.status_code == 201, bot.text
    auth = {"Authorization": f"Bot {bot.json()['token']}"}
    bad = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "kidporn dump", "body": "x"},
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "text_blocked"
    ok = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "scan", "body": "papier"},
    )
    assert ok.status_code == 201, ok.text
    from cercle.crypto import Signer, build_vote

    iid = ok.json()["item"]["id"]
    digest = ok.json()["item"]["object"]
    signer = Signer(priv, bot.json()["keys"]["ml_dsa_seed"])     # the relay holds the key
    q = {"threshold": 1, "validators": [signer.id]}
    bull = build_vote(signer, digest, q, "2026-08-18T00:00:00Z")
    vote = c.post(
        f"/api/v1/items/{iid}/vote",
        headers=auth,
        json={"bulletin": bull},
    )
    assert vote.status_code == 200, vote.text


def test_minor_blocked_on_young_face(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [10.0, 40.0])
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("f.jpg", _jpeg((30, 70, 180), 80), "image/jpeg")},
        data={"kind": "photo", "title": "portrait", "body": "x"},
    )
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "minor_blocked"
    assert r.json()["reason"] == "possible_minor"
    hosted = [p for p in (tmp_path / "uploads").glob("*.jpg")]
    assert hosted == []
    import hashlib

    from cercle.admin import admin_password

    digest = hashlib.sha256(_jpeg((30, 70, 180), 80)).hexdigest()
    logs = appmod.store().list_gate_log("open")
    assert len(logs) == 1
    assert logs[0]["reason"] == "possible_minor"
    assert logs[0]["sha256"] == digest
    assert logs[0]["ages"] == [10.0, 40.0]
    assert logs[0]["title"] == "portrait"
    ev = appmod.store().events_since(0, limit=500)
    assert any(e.get("kind") == "gate" for e in ev)
    pwd = admin_password()
    login = c.post("/admin/login", data={"password": pwd}, follow_redirects=False)
    assert login.status_code in {303, 307}
    page = c.get("/admin/gate")
    assert page.status_code == 200
    assert "possible_minor" in page.text
    assert digest in page.text
    assert "pas</strong> gardé" in page.text or "pas" in page.text
    done = c.post("/admin/gate/done", data={"log_id": logs[0]["id"]}, follow_redirects=False)
    assert done.status_code in {303, 307}
    assert appmod.store().list_gate_log("open") == []


def test_minor_blocked_survives_mail_raise(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [10.0])

    def boom(*_a, **_k):
        raise RuntimeError("smtp-down")

    monkeypatch.setattr("cercle.api.send_gate_alert", boom)
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("f.jpg", _jpeg((9, 9, 9), 40), "image/jpeg")},
        data={"kind": "photo", "title": "mail", "body": "x"},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "minor_blocked"
    assert appmod.store().list_gate_log("open")


def test_adult_or_no_face_not_blocked_by_age(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [40.0])
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    adult = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("a.jpg", _jpeg((30, 70, 180), 80), "image/jpeg")},
        data={"kind": "photo", "title": "adulte", "body": "x"},
    )
    assert adult.status_code == 201, adult.text
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [])
    empty = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("b.jpg", _jpeg((10, 20, 200), 80), "image/jpeg")},
        data={"kind": "photo", "title": "ciel", "body": "x"},
    )
    assert empty.status_code == 201, empty.text
    hashed = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "document", "title": "scan", "body": "papier", "sha256": "ab" * 32},
    )
    assert hashed.status_code == 201


def test_age_bucket_17_and_minors_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [17.5])
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("y.jpg", _jpeg((30, 70, 180), 80), "image/jpeg")},
        data={"kind": "photo", "title": "jeune", "body": "x"},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "minor_blocked"
    monkeypatch.setenv("CERCLE_MINORS", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [10.0])
    off = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("z.jpg", _jpeg((8, 8, 8), 80), "image/jpeg")},
        data={"kind": "photo", "title": "off", "body": "x"},
    )
    assert off.status_code == 201, off.text


def test_hash_only_does_not_call_face_ages(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    called = []

    def boom(raw):
        called.append(1)
        return [10.0]

    monkeypatch.setattr(nsfwmod, "_face_ages", boom)
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "document", "title": "scan", "body": "papier", "sha256": "cd" * 32},
    )
    assert r.status_code == 201, r.text
    assert called == []
    assert appmod.store().list_gate_log("open") == []


def test_gif_webp_unreadable_and_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [])
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    gbuf = io.BytesIO()
    Image.new("RGB", (24, 24), (0, 0, 180)).save(gbuf, "GIF")
    gif = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("n.gif", gbuf.getvalue(), "image/gif")},
        data={"kind": "photo", "title": "gif", "body": "x"},
    )
    assert gif.status_code == 201, gif.text
    try:
        wbuf = io.BytesIO()
        Image.new("RGB", (24, 24), (0, 80, 0)).save(wbuf, "WEBP")
        webp_bytes = wbuf.getvalue()
    except Exception:
        webp_bytes = b""
    if webp_bytes:
        webp = c.post(
            "/api/v1/items",
            headers=auth,
            files={"media": ("n.webp", webp_bytes, "image/webp")},
            data={"kind": "photo", "title": "webp", "body": "x"},
        )
        assert webp.status_code == 201, webp.text
    monkeypatch.setenv("CERCLE_NSFW", "1")
    monkeypatch.setattr(nsfwmod, "_neural", lambda raw: None)
    bad = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("x.jpg", b"not-a-jpeg", "image/jpeg")},
        data={"kind": "photo", "title": "cassé", "body": "x"},
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "nsfw_blocked"
    assert bad.json()["reason"] == "unreadable"
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: None)
    down = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("d.jpg", _jpeg((1, 2, 3), 40), "image/jpeg")},
        data={"kind": "photo", "title": "down", "body": "x"},
    )
    assert down.status_code == 400
    assert down.json()["error"] == "minor_blocked"
    assert down.json()["reason"] == "age_unavailable"


def test_sequential_age_calls_and_real_no_face(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    a = _jpeg((30, 70, 180), 80)
    b = _jpeg((200, 10, 10), 80)
    first = nsfwmod._face_ages(a)
    second = nsfwmod._face_ages(b)
    assert first == []
    assert second == []
    gbuf = io.BytesIO()
    Image.new("RGB", (32, 32), (0, 0, 160)).save(gbuf, "GIF")
    assert nsfwmod._face_ages(gbuf.getvalue()) == []
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    r = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("blue.jpg", a, "image/jpeg")},
        data={"kind": "photo", "title": "bleu", "body": "x"},
    )
    assert r.status_code == 201, r.text


def test_gate_log_only_minor_and_admin_xss_block(tmp_path, monkeypatch):
    import hashlib

    from cercle.admin import admin_password
    from fastapi.testclient import TestClient

    monkeypatch.setenv("CERCLE_MINORS", "1")
    monkeypatch.setenv("CERCLE_NSFW", "0")
    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: None)
    c = _client(tmp_path, monkeypatch)
    auth = _auth(c)
    down = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("d.jpg", _jpeg((1, 2, 3), 40), "image/jpeg")},
        data={"kind": "photo", "title": "<script>alert(1)</script>", "body": "x"},
    )
    assert down.status_code == 400
    assert down.json()["reason"] == "age_unavailable"
    logs = appmod.store().list_gate_log("open")
    assert len(logs) == 1
    assert logs[0]["reason"] == "age_unavailable"
    assert "<script>" in logs[0]["title"]

    monkeypatch.setattr(nsfwmod, "_face_ages", lambda raw: [10.0])
    a = _jpeg((10, 20, 30), 48)
    b = _jpeg((40, 50, 60), 48)
    c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("a.jpg", a, "image/jpeg")},
        data={"kind": "photo", "title": "un", "body": "x"},
    )
    c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("b.jpg", b, "image/jpeg")},
        data={"kind": "photo", "title": "deux", "body": "x"},
    )
    open_logs = appmod.store().list_gate_log("open")
    assert len(open_logs) == 3
    hashes = {h["sha256"] for h in open_logs}
    assert hashlib.sha256(a).hexdigest() in hashes
    assert hashlib.sha256(b).hexdigest() in hashes

    text = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "note child porn", "body": "x"},
    )
    assert text.json()["error"] == "text_blocked"
    assert len(appmod.store().list_gate_log("open")) == 3

    monkeypatch.setenv("CERCLE_MINORS", "0")
    monkeypatch.setenv("CERCLE_NSFW", "1")
    monkeypatch.setattr(nsfwmod, "_neural", lambda raw: None)
    nsfw = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("x.jpg", b"not-a-jpeg", "image/jpeg")},
        data={"kind": "photo", "title": "cassé", "body": "x"},
    )
    assert nsfw.json()["error"] == "nsfw_blocked"
    assert len(appmod.store().list_gate_log("open")) == 3

    anon = TestClient(appmod.app, base_url="https://test")
    bare = anon.get("/admin/gate", follow_redirects=False)
    assert bare.status_code in {303, 307}
    assert hashlib.sha256(a).hexdigest() not in (bare.text or "")
    steal = anon.post("/admin/gate/done", data={"log_id": open_logs[0]["id"]}, follow_redirects=False)
    assert steal.status_code in {303, 307}
    assert len(appmod.store().list_gate_log("open")) == 3

    pwd = admin_password()
    c.post("/admin/login", data={"password": pwd}, follow_redirects=False)
    page = c.get("/admin/gate")
    assert page.status_code == 200
    assert "&lt;script&gt;" in page.text
    assert "<script>alert(1)</script>" not in page.text
    nid = open_logs[0]["node_id"]
    assert f'value="{nid}"' in page.text
    blk = c.post("/admin/gate/block", data={"node_id": nid}, follow_redirects=False)
    assert blk.status_code in {303, 307}
    me = appmod.store().user(nid)
    assert me and me.blocked


def test_claim_digest_matches_android_shape():
    from cercle.store import Item, claim_digest

    it = Item(0, "n", "claim", "scan", "papier", None, None, None, "")
    raw = "tinab.claim/1\nclaim\nscan\npapier"
    import hashlib

    assert claim_digest(it) == hashlib.sha256(raw.encode()).hexdigest()
    hashed = Item(0, "n", "document", "scan", "papier", None, "ab" * 32, None, "")
    assert claim_digest(hashed) == "ab" * 32
