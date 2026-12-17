"""Tinab — réseau de confiance. Vote fédéré SCP §§3–5, sans ballot."""

import sys as _sys
from pathlib import Path as _Path

# ML-DSA-65 (format 2 of the signed message) needs cryptography >= 48, newer than the copy of the
# system. bin/vendor-deps installs a pinned one into <repository>/vendor; when that directory
# exists it goes first on the path, before anything here imports cryptography.
_VENDOR = _Path(__file__).resolve().parent.parent.parent / "vendor"
if _VENDOR.is_dir() and str(_VENDOR) not in _sys.path:
    _sys.path.insert(0, str(_VENDOR))

# The one version number: the API, the OpenAPI schema and the MCP server read it (server.json keeps its own).
__version__ = "1.1.0"
__all__ = ["engine", "store"]
