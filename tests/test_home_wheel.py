"""The wheel of the home page is a full circle: tests/wheel_harness.js turns it in Node with a stub page."""

import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "src" / "cercle" / "static" / "home.js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("uses,row", [(73, "43.2"), (73, "36"), (9, "28.8")])
def test_wheel_never_shows_an_end(uses, row):
    done = subprocess.run(
        ["node", str(HERE / "wheel_harness.js"), str(SCRIPT), str(uses), row],
        capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stderr or done.stdout
    assert done.stdout.startswith("ok:")
