"""Keep the neural gate off in unit tests unless a test turns it on."""

import os

os.environ["CERCLE_NSFW"] = "0"
os.environ["CERCLE_MINORS"] = "0"
os.environ["CERCLE_DEV_OTP"] = "1"

# The suite checks the default public name; tests/test_canonical.py sets another one itself.
from cercle import siteconf  # noqa: E402

siteconf.set_site(siteconf.DEFAULT, [siteconf.DEFAULT])

# Format 2 (tinab.vote/2) needs ML-DSA-65: cryptography >= 48, which bin/vendor-deps puts in vendor/.
# Without it nothing of format 2 can be signed or verified, so the suite runs only the file that
# checks how the relay behaves then (it starts, refuses, says so in /api/v1/health).
from cercle.crypto import MLDSA_AVAILABLE  # noqa: E402

if not MLDSA_AVAILABLE:
    from pathlib import Path as _Path

    collect_ignore = [p.name for p in _Path(__file__).parent.glob("test_*.py") if p.name != "test_without_mldsa.py"]


# --- the withdrawn routes of the phone application -------------------------------------------
# GET /api/v1/ and the schema no longer carry them and each answers 410 (tests/test_withdrawn.py).
# Their code is still in cercle/api.py, and the other test modules still exercise it (and use it to
# make an account): for them, the original routes replace the 410 ones. test_withdrawn.py does not.
import pytest  # noqa: E402



@pytest.fixture(autouse=True)
def _withdrawn_routes_back(request):
    if request.module.__name__ == "test_withdrawn":
        yield
        return
    from cercle import api, app as appmod

    def swap(routes):
        api.router.routes[:] = routes
        getattr(api.router, "_mark_routes_changed", lambda: None)()
        appmod.app.openapi_schema = None

    saved = list(api.router.routes)
    swap([r for r in saved if getattr(r, "endpoint", None) is not api._gone] + list(api._WITHDRAWN_ROUTES))
    try:
        yield
    finally:
        swap(saved)


# --- the caps for all callers together --------------------------------------------------------
# The whole suite writes thousands of times from one process: under the relay's caps a minute and
# an hour (cercle/app.py), it would stop on 429 halfway. tests/test_relay_cap.py checks the caps.
@pytest.fixture(autouse=True)
def _relay_caps_lifted(request, monkeypatch):
    if request.module.__name__ != "test_relay_cap":
        from cercle import app as appmod

        monkeypatch.setattr(appmod, "RELAY_WRITES_PER_MINUTE", 10**9)
        monkeypatch.setattr(appmod, "RELAY_WRITES_PER_HOUR", 10**9)
    yield
