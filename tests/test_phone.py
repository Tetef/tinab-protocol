"""Phone number helpers (the phone application is withdrawn; the helpers stay)."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.phone import BadPhone, mask_phone, normalize_phone


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_normalize_and_mask():
    assert normalize_phone("06.12.34.56.78") == "+33612345678"
    assert normalize_phone("0033612345678") == "+33612345678"
    assert normalize_phone("+33 (0)6 12 34 56 78") == "+33612345678"
    assert normalize_phone("+1 202 555 0100") == "+12025550100"
    assert mask_phone("+33612345678").endswith("5678")
    try:
        normalize_phone("12")
        raise AssertionError
    except BadPhone:
        pass
