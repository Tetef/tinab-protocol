"""Conservative image gate: nsfwjs, skin fallback, face-age estimate.

nsfwjs scores adult nudity. OpenCV SSD + Levi/Hassner age buckets flag
likely minors (classes through 15–20, cut 21). Neither is a legal proof.
False positives are accepted to avoid hosting the file.
If CERCLE_MINORS is on and the age nets cannot run, the image is refused
(fail-closed). A hash-only deposit is never opened.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

from PIL import Image, UnidentifiedImageError

ROOT = Path(__file__).resolve().parent
WORKER = ROOT / "nsfw_worker" / "classify.js"
MODEL_DIR = ROOT / "nsfw_worker" / "models" / "mobilenet_v2"
AGE_DIR = ROOT / "nsfw_worker" / "models" / "age"
FACE_PROTO = AGE_DIR / "face_deploy.prototxt"
FACE_CAFFE = AGE_DIR / "face_res10.caffemodel"
AGE_PROTO = AGE_DIR / "age_deploy.prototxt"
AGE_CAFFE = AGE_DIR / "age_net.caffemodel"
FACE_CAFFE_URL = (
    "https://raw.githubusercontent.com/opencv/opencv_3rdparty/"
    "dnn_samples_face_detector_20170830/res10_300x300_ssd_iter_140000.caffemodel"
)
AGE_CAFFE_URL = (
    "https://github.com/smahesh29/Gender-and-Age-Detection/raw/master/age_net.caffemodel"
)
# Levi/Hassner buckets. Midpoints; we block anything under AGE_CUT (15–20 included).
AGE_MID = (1.0, 5.0, 10.0, 17.5, 28.5, 40.5, 50.5, 80.0)
AGE_CUT = 21.0
AGE_MEAN = (78.4263377603, 87.7689143744, 114.895847746)

# Low bar: prefer a false block over writing bytes to disk.
PORN_CUT = 0.18
SEXY_CUT = 0.42
SUM_CUT = 0.32
SKIN_CUT = 0.16

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif"}
VIDEO_EXT = {".mp4", ".webm"}

# Unambiguous CSAM / illegal-sexual-of-minors phrases. Not a detector.
ILLEGAL_TEXT = re.compile(
    r"(child[\s._-]*porn|childporn|kinderporn|kidporn|"
    r"pedo(?:phile|porno|porn)|p[eé]doph|"
    r"p[eé]doporn|csam|"
    r"pre-?teen[\s._-]*porn|underage[\s._-]*porn|"
    r"child[\s._-]*sex|sex[\s._-]*with[\s._-]*(?:a[\s._-]+)?(?:child|minor)|"
    r"\bloli(?:con)?\b|\bshota\b|"
    r"mineur(?:e|es)?[\s._-]*(?:nues?|porn|sex))",
    re.I,
)
# Hosted adult dump, same conservative bias as nsfwjs. Hash-only is not scanned.
NSFW_TEXT = re.compile(r"\b(?:porn|porno|hentai|xxx)\b", re.I)

_proc: subprocess.Popen | None = None
_lock = threading.Lock()
_ready = False
_age_lock = threading.Lock()
_face_net = None
_age_net = None


@dataclass
class Verdict:
    blocked: bool
    reason: str
    backend: str
    scores: dict[str, float] = field(default_factory=dict)


def enabled() -> bool:
    return os.environ.get("CERCLE_NSFW", "1") not in {"0", "false", "no"}


def minors_enabled() -> bool:
    return os.environ.get("CERCLE_MINORS", "1") not in {"0", "false", "no"}


def status() -> dict:
    return {
        "enabled": enabled(),
        "backend": "nsfwjs" if _worker_ok() else "skin",
        "text": True,
        "minors": minors_enabled() and _minors_files(),
        "minors_backend": "ssd+age" if _minors_files() else "off",
        "age_cut": AGE_CUT,
        "hint": "nsfwjs + estimateur d’âge visages (seuil 21). Faux positifs acceptés. Pas une preuve légale.",
    }


def inspect_text(text: str, *, nsfw: bool | None = None) -> Verdict:
    """Scan title/body or a .txt we host. Never scans a bare SHA-256."""
    raw = text or ""
    if ILLEGAL_TEXT.search(raw):
        return Verdict(True, "illegal_text", "text")
    if (enabled() if nsfw is None else nsfw) and NSFW_TEXT.search(raw):
        return Verdict(True, "nsfw_text", "text")
    return Verdict(False, "ok", "text")


def _worker_ok() -> bool:
    return WORKER.is_file() and (MODEL_DIR / "model.json").is_file()


def _minors_files() -> bool:
    return (
        FACE_PROTO.is_file()
        and AGE_PROTO.is_file()
        and FACE_CAFFE.is_file()
        and FACE_CAFFE.stat().st_size > 1_000_000
        and AGE_CAFFE.is_file()
        and AGE_CAFFE.stat().st_size > 1_000_000
    )


def inspect_bytes(raw: bytes, filename: str) -> Verdict:
    """Decide whether the relay may store this file."""
    ext = Path(filename or "").suffix.lower()
    if ext == ".jpeg":
        ext = ".jpg"
    if ext == ".txt":
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="replace")
        return inspect_text(text)
    if ext == ".pdf":
        # Keyword hunt in bytes only. Embedded images are not nsfwjs-scanned.
        blob = raw.decode("latin-1", errors="ignore")
        if ILLEGAL_TEXT.search(blob):
            return Verdict(True, "illegal_text", "text")
        if not enabled():
            return Verdict(False, "off", "off")
        return Verdict(False, "skipped", "skip")
    if ext in VIDEO_EXT:
        if not enabled():
            return Verdict(False, "off", "off")
        return Verdict(True, "unscannable_video", "policy")
    if ext in IMAGE_EXT:
        if minors_enabled():
            ages = _face_ages(raw)
            if ages is None:
                return Verdict(True, "age_unavailable", "age")
            young = [a for a in ages if a < AGE_CUT]
            if young:
                return Verdict(
                    True,
                    "possible_minor",
                    "age",
                    {"ages": ages, "cut": AGE_CUT},
                )
        if not enabled():
            return Verdict(False, "off", "off")
        neural = _neural(raw)
        if neural is not None:
            return neural
        return _skin(raw)
    if not enabled():
        return Verdict(False, "off", "off")
    return Verdict(False, "skipped", "skip")


def _start_worker() -> subprocess.Popen | None:
    global _proc, _ready
    if not _worker_ok():
        return None
    if _proc is not None and _proc.poll() is None and _ready:
        return _proc
    _ready = False
    _proc = subprocess.Popen(
        ["node", str(WORKER)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=str(WORKER.parent),
        text=True,
        bufsize=1,
    )
    assert _proc.stdout is not None
    line = _proc.stdout.readline()
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not msg.get("ready"):
        return None
    _ready = True
    return _proc


def _neural(raw: bytes) -> Verdict | None:
    with _lock:
        proc = _start_worker()
        if proc is None or proc.stdin is None or proc.stdout is None:
            return None
        tmp = tempfile.NamedTemporaryFile(suffix=".img", delete=False)
        try:
            tmp.write(raw)
            tmp.close()
            proc.stdin.write(json.dumps({"path": tmp.name}) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
        except BrokenPipeError:
            return None
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not msg.get("ok"):
        return None
    scores = {str(k): float(v) for k, v in (msg.get("scores") or {}).items()}
    porn = scores.get("Porn", 0) + scores.get("Hentai", 0)
    sexy = scores.get("Sexy", 0)
    blocked = porn >= PORN_CUT or sexy >= SEXY_CUT or (porn + sexy) >= SUM_CUT
    return Verdict(blocked, "nsfw" if blocked else "ok", "nsfwjs", scores)


def _skin(raw: bytes) -> Verdict:
    try:
        img = Image.open(io_bytes(raw))
        img = img.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError):
        return Verdict(True, "unreadable", "skin")
    img.thumbnail((160, 160))
    pix = list(img.getdata())
    if not pix:
        return Verdict(True, "unreadable", "skin")
    skin = 0
    for r, g, b in pix:
        y = 0.299 * r + 0.587 * g + 0.114 * b
        cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b
        cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b
        if 80 <= y <= 255 and 77 <= cb <= 127 and 133 <= cr <= 173:
            if r > 60 and g > 30 and r > g and r > b:
                skin += 1
    ratio = skin / len(pix)
    blocked = ratio >= SKIN_CUT
    return Verdict(blocked, "nsfw" if blocked else "ok", "skin", {"skin": round(ratio, 4)})


def io_bytes(raw: bytes):
    import io

    return io.BytesIO(raw)


def _fetch(url: str, dest: Path) -> bool:
    try:
        import urllib.request

        tmp = dest.with_suffix(".part")
        urllib.request.urlretrieve(url, tmp)
        if tmp.stat().st_size < 1_000_000:
            tmp.unlink(missing_ok=True)
            return False
        tmp.replace(dest)
        return True
    except Exception:
        return False


def _ensure_age_weights() -> bool:
    if _minors_files():
        return True
    if not FACE_PROTO.is_file() or not AGE_PROTO.is_file():
        return False
    AGE_DIR.mkdir(parents=True, exist_ok=True)
    if not (FACE_CAFFE.is_file() and FACE_CAFFE.stat().st_size > 1_000_000):
        if not _fetch(FACE_CAFFE_URL, FACE_CAFFE):
            return False
    if not (AGE_CAFFE.is_file() and AGE_CAFFE.stat().st_size > 1_000_000):
        if not _fetch(AGE_CAFFE_URL, AGE_CAFFE):
            return False
    return _minors_files()


def _face_ages(raw: bytes) -> list[float] | None:
    """Estimated ages for detected faces. None = detector unavailable. [] = no face."""
    global _face_net, _age_net
    if not minors_enabled():
        return None
    if not _ensure_age_weights():
        return None
    try:
        import cv2
        import numpy as np
    except ImportError:
        return None
    try:
        img = Image.open(io_bytes(raw))
        img.seek(0)
        img = img.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError, EOFError):
        return []
    try:
        bgr = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
        h, w = bgr.shape[:2]
        if h < 24 or w < 24:
            return []
        blob = cv2.dnn.blobFromImage(
            bgr, 1.0, (300, 300), (104.0, 177.0, 123.0), swapRB=False, crop=False
        )
        with _age_lock:
            if _face_net is None:
                _face_net = cv2.dnn.readNetFromCaffe(str(FACE_PROTO), str(FACE_CAFFE))
            if _age_net is None:
                _age_net = cv2.dnn.readNetFromCaffe(str(AGE_PROTO), str(AGE_CAFFE))
            _face_net.setInput(blob)
            det = _face_net.forward()
            age_net = _age_net
        ages: list[float] = []
        for i in range(int(det.shape[2])):
            conf = float(det[0, 0, i, 2])
            if conf < 0.6:
                continue
            x1 = int(det[0, 0, i, 3] * w)
            y1 = int(det[0, 0, i, 4] * h)
            x2 = int(det[0, 0, i, 5] * w)
            y2 = int(det[0, 0, i, 6] * h)
            fw, fh = x2 - x1, y2 - y1
            pad_w, pad_h = int(fw * 0.2), int(fh * 0.2)
            xa, ya = max(0, x1 - pad_w), max(0, y1 - pad_h)
            xb, yb = min(w, x2 + pad_w), min(h, y2 + pad_h)
            crop = bgr[ya:yb, xa:xb]
            if crop.size == 0:
                continue
            ablob = cv2.dnn.blobFromImage(
                crop, 1.0, (227, 227), AGE_MEAN, swapRB=False, crop=False
            )
            with _age_lock:
                age_net.setInput(ablob)
                out = age_net.forward()
            idx = int(out.argmax())
            if 0 <= idx < len(AGE_MID):
                ages.append(float(AGE_MID[idx]))
        return ages
    except Exception:
        return None
