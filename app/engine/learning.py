"""False-alarm learning: PlantGuard remembers what you told it and stops repeating mistakes.

No neural-network retraining is needed on the PC. Three mechanisms work together:

1. Pattern memory (k-nearest-neighbour)
   Every "False alarm" / "Confirm" stores a signature of that alert: its type,
   zone, position in the image and an appearance descriptor of the region
   (colour histogram + gradient-orientation grid). A new alert is compared to
   the memory of the same type at the same place:
     * it looks like a remembered FALSE alarm and NOT like a confirmed one -> suppressed
       (still saved, status "auto-suppressed", no siren - you can undo it)
     * critical types (fire, man-down, under load, vehicle proximity ...) are never
       silenced completely: they are downgraded to "review" (shown, no siren)
   Confirmed alerts are remembered too, so a real event that resembles an old
   false alarm still gets through - the memory corrects itself in both directions.

2. Learned ignore areas (hot-spots)
   Three or more false alarms of one type at the same spot (a reflective sheet, a
   welding booth, a yellow pillar that looks like a vest) become a learned ignore
   area for that type, matched with a looser appearance threshold.

3. Adaptive sensitivity (per type + zone, see EventManager)
   The more false alarms a rule produces in a zone (and the fewer confirmations),
   the longer the violation must last and the higher the confidence must be.
   Confirmations relax it again. Bounded, so a rule can never be switched off this way.

Everything is stored encrypted (learning.pgl) with the vault key.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import cv2
import numpy as np

from ..security import crypto

KIND = "learning"
# never silenced completely - only downgraded to "review" (visible, no siren)
CRITICAL = {"fire", "smoke", "hot_spot", "man_down", "under_load", "vehicle_proximity", "conveyor_person",
            "no_fire_suit", "no_harness", "sos", "signal_lost", "engine_fault"}
NOT_LEARNABLE = {"signal_lost", "engine_fault"}
# events produced once per occurrence (no continuous finding stream) - no extra hold possible
INSTANT = {"tripwire", "smoking", "engine_fault"}
MAX_SAMPLES = 5000
DESC_LEN = 144 + 128


@dataclass
class Sample:
    id: str
    type: str
    zone_id: str
    box: list                  # normalised x1, y1, x2, y2 (whole frame if the alert has no box)
    desc: list                 # appearance descriptor (L2-normalised)
    label: str                 # "false" | "true"
    ts: float
    event_id: str = ""
    hits: int = 0              # how often it suppressed something
    last_hit: float = 0.0


@dataclass
class Mute:
    type: str
    zone_id: str
    until: float
    reason: str = ""


@dataclass
class Verdict:
    action: str                # "alarm" | "suppress" | "review"
    reason: str = ""
    sample_id: str = ""
    similarity: float = 0.0


# ---------------------------------------------------------------- descriptor

def descriptor(frame: np.ndarray, box_px) -> np.ndarray:
    """272-d appearance signature of the alert region: HSV colour histogram
    (8 hues + 1 'grey' bin x 4 sat x 4 val, square-rooted) + 4x4 grid of 8-bin
    gradient-orientation histograms. Grey pixels (steel, concrete, dust) get
    their own hue bin - their hue is pure noise and would make the same scene
    look different from frame to frame."""
    h, w = frame.shape[:2]
    if box_px is None:
        x1, y1, x2, y2 = 0, 0, w, h
    else:
        bx1, by1, bx2, by2 = box_px
        bw, bh = max(4.0, bx2 - bx1), max(4.0, by2 - by1)
        x1, y1 = int(max(0, bx1 - 0.1 * bw)), int(max(0, by1 - 0.1 * bh))
        x2, y2 = int(min(w, bx2 + 0.1 * bw)), int(min(h, by2 + 0.1 * bh))
        x1, y1 = min(x1, w - 2), min(y1, h - 2)          # box predicted outside the frame
    crop = frame[y1:max(y1 + 2, y2), x1:max(x1 + 2, x2)]
    crop = cv2.resize(crop, (64, 64), interpolation=cv2.INTER_AREA)
    crop = cv2.GaussianBlur(crop, (3, 3), 0)           # sensor / JPEG noise must not change the signature
    hsv = cv2.cvtColor(crop, cv2.COLOR_BGR2HSV)
    hue, sat, val = (hsv[..., i].astype(np.int32) for i in range(3))
    grey = (sat < 50) | (val < 60)                    # hue of grey or dark pixels is noise
    hb = np.where(grey, 8, (hue * 8 // 180).clip(0, 7))
    sb = np.where(grey, 0, sat >> 6)
    idx = (hb * 4 + sb) * 4 + (val >> 6)
    col = np.sqrt(np.bincount(idx.reshape(-1), minlength=144)[:144].astype(np.float32))
    col = col / (np.linalg.norm(col) + 1e-6)
    gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY).astype(np.float32)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag, ang = cv2.cartToPolar(gx, gy, angleInDegrees=True)
    bins = (np.mod(ang, 180.0) / 22.5).astype(np.int32).clip(0, 7)
    grad = np.zeros((4, 4, 8), np.float32)
    for gy_i in range(4):
        for gx_i in range(4):
            sl = (slice(gy_i * 16, gy_i * 16 + 16), slice(gx_i * 16, gx_i * 16 + 16))
            grad[gy_i, gx_i] = np.bincount(bins[sl].reshape(-1), weights=mag[sl].reshape(-1), minlength=8)[:8]
    grad = grad.reshape(-1)
    grad = grad / (np.linalg.norm(grad) + 1e-6)
    d = np.concatenate([col, grad]).astype(np.float32)
    return d / (np.linalg.norm(d) + 1e-6)


def _iou(a, b) -> float:
    x1, y1, x2, y2 = max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])
    inter = max(0.0, x2 - x1) * max(0.0, y2 - y1)
    ua = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - inter
    return inter / ua if ua > 0 else 0.0


def _near(a, b) -> bool:
    """Same place: overlapping boxes or centres within 8 % of the image."""
    if _iou(a, b) >= 0.2:
        return True
    ca = ((a[0] + a[2]) / 2, (a[1] + a[3]) / 2)
    cb = ((b[0] + b[2]) / 2, (b[1] + b[3]) / 2)
    return abs(ca[0] - cb[0]) < 0.08 and abs(ca[1] - cb[1]) < 0.08


def norm_box(box_px, w: int, h: int) -> list:
    if box_px is None:
        return [0.0, 0.0, 1.0, 1.0]
    return [float(box_px[0]) / w, float(box_px[1]) / h, float(box_px[2]) / w, float(box_px[3]) / h]


# ---------------------------------------------------------------- memory

def _set_aside(path: Path):
    """An unreadable file (other vault key, damage) is renamed, never overwritten by the next save."""
    try:
        import os
        os.replace(path, path.with_name(f"{path.name}.unreadable-{int(time.time())}"))
    except OSError:
        pass


class LearningStore:
    def __init__(self, path: Path | None, kek: bytes | None):
        self.path = Path(path) if path else None
        self._kek = kek
        self._lock = threading.RLock()
        self.samples: list[Sample] = []
        self.mutes: list[Mute] = []
        self.load_error: str | None = None
        self.dirty = False
        self.load()

    # ------------------------------------------------------------ persistence
    def load(self):
        if not self.path or not self.path.exists():
            return
        try:
            doc = json.loads(crypto.read_encrypted_file(self.path, self._kek, KIND).decode("utf-8"))
            self.samples = [Sample(**s) for s in doc.get("samples", []) if len(s.get("desc", [])) == DESC_LEN]
            self.mutes = [Mute(**m) for m in doc.get("mutes", []) if m.get("until", 0) > time.time()]
        except Exception as e:
            self.load_error = str(e)
            _set_aside(self.path)

    def save(self):
        if not self.path:
            self.dirty = False
            return
        with self._lock:
            blob = json.dumps({"format": 1, "samples": [asdict(s) for s in self.samples],
                               "mutes": [asdict(m) for m in self.mutes]}).encode("utf-8")
            self.dirty = False
        crypto.write_encrypted_file(self.path, self._kek, blob, KIND)

    # ------------------------------------------------------------ teaching
    def teach(self, etype: str, zone_id: str, frame: np.ndarray, box_px, label: str, event_id: str = "") -> Sample | None:
        """label: 'false' (it was a false alarm) or 'true' (real event)."""
        if etype in NOT_LEARNABLE or frame is None:
            return None
        h, w = frame.shape[:2]
        s = Sample(id=secrets.token_hex(6), type=etype, zone_id=zone_id or "", box=norm_box(box_px, w, h),
                   desc=[round(float(v), 5) for v in descriptor(frame, box_px)], label=label, ts=time.time(),
                   event_id=event_id)
        with self._lock:
            # re-labelling the same event replaces its old sample
            if event_id:
                self.samples = [x for x in self.samples if x.event_id != event_id]
            self.samples.append(s)
            if len(self.samples) > MAX_SAMPLES:          # forget the least useful old false samples first
                self.samples.sort(key=lambda x: (x.label == "true", x.last_hit or x.ts))
                del self.samples[: len(self.samples) - MAX_SAMPLES]
            self.dirty = True
        return s

    def forget(self, ids: set[str]):
        with self._lock:
            self.samples = [s for s in self.samples if s.id not in ids]
            self.dirty = True

    def forget_event(self, event_id: str):
        with self._lock:
            self.samples = [s for s in self.samples if s.event_id != event_id]
            self.dirty = True

    def clear(self):
        with self._lock:
            self.samples = []
            self.mutes = []
            self.dirty = True

    # ------------------------------------------------------------ mutes
    def mute(self, etype: str, zone_id: str, seconds: float, reason: str = ""):
        if etype in CRITICAL:
            seconds = min(seconds, 3600)        # a critical rule can be quietened for 1 h at most
        with self._lock:
            self.mutes = [m for m in self.mutes if not (m.type == etype and m.zone_id == zone_id)]
            self.mutes.append(Mute(etype, zone_id or "", time.time() + seconds, reason))
            self.dirty = True

    def unmute_all(self):
        with self._lock:
            self.mutes = []
            self.dirty = True

    def muted(self, etype: str, zone_id: str, now: float) -> bool:
        with self._lock:
            return any(m.until > now and m.type == etype and (m.zone_id == "" or m.zone_id == (zone_id or ""))
                       for m in self.mutes)

    def active_mutes(self) -> list[Mute]:
        now = time.time()
        with self._lock:
            return [m for m in self.mutes if m.until > now]

    # ------------------------------------------------------------ judging
    def judge(self, etype: str, zone_id: str, frame: np.ndarray | None, box_px, strictness: float = 0.9) -> Verdict:
        """strictness = appearance similarity needed to call it 'the same false alarm' (0.80-0.98)."""
        if frame is None or etype in NOT_LEARNABLE:
            return Verdict("alarm")
        with self._lock:
            cands = [s for s in self.samples if s.type == etype and (s.zone_id == (zone_id or "") or not zone_id)]
        if not cands:
            return Verdict("alarm")
        h, w = frame.shape[:2]
        nb = norm_box(box_px, w, h)
        here = [s for s in cands if _near(s.box, nb)]
        if etype in CRITICAL:                   # a critical "false alarm" is only trusted for 7 days
            here = [s for s in here if time.time() - s.ts < 7 * 86400]
        if not here:
            return Verdict("alarm")
        d = descriptor(frame, box_px)
        sims = np.array([s.desc for s in here], np.float32) @ d
        false_i = [i for i, s in enumerate(here) if s.label == "false"]
        true_i = [i for i, s in enumerate(here) if s.label == "true"]
        best_f = max((float(sims[i]) for i in false_i), default=0.0)
        best_t = max((float(sims[i]) for i in true_i), default=0.0)
        # learned ignore area: 3+ false alarms at this spot -> looser appearance threshold
        thr = strictness
        if len(false_i) >= 3 and len(true_i) == 0:
            thr = max(0.75, strictness - 0.08)
        if etype in CRITICAL:
            thr = max(thr, min(0.97, strictness + 0.04))
        if not false_i or best_f < thr:
            return Verdict("alarm", similarity=best_f)
        if true_i and best_t >= min(thr, best_f) - 0.05:
            # a confirmed REAL event looks just as similar - safety wins, raise the alarm
            return Verdict("alarm", similarity=best_f)
        s = here[max(false_i, key=lambda i: sims[i])]
        with self._lock:
            s.hits += 1
            s.last_hit = time.time()
            self.dirty = True
        action = "review" if etype in CRITICAL else "suppress"
        spot = " (learned ignore area)" if thr < strictness else ""
        return Verdict(action, f"matches a false alarm marked on {time.strftime('%d %b %H:%M', time.localtime(s.ts))}"
                               f"{spot} - similarity {best_f:.0%}", s.id, best_f)

    # ------------------------------------------------------------ overview
    def summary(self) -> list[dict]:
        """One row per (type, zone, label) for the 'Learned patterns' dialog."""
        rows: dict[tuple, dict] = {}
        with self._lock:
            for s in self.samples:
                k = (s.type, s.zone_id, s.label)
                r = rows.setdefault(k, {"type": s.type, "zone_id": s.zone_id, "label": s.label, "count": 0,
                                        "hits": 0, "last": 0.0, "ids": set()})
                r["count"] += 1
                r["hits"] += s.hits
                r["last"] = max(r["last"], s.ts)
                r["ids"].add(s.id)
        return sorted(rows.values(), key=lambda r: (-r["count"], r["type"]))

    def counts(self) -> tuple[int, int]:
        with self._lock:
            f = sum(1 for s in self.samples if s.label == "false")
            return f, len(self.samples) - f


@dataclass
class _Tune:
    extra_hold: float = 0.0
    conf_add: float = 0.0
    fa: int = 0
    tp: int = 0


@dataclass
class AdaptiveTuner:
    """Per (type, zone) sensitivity from the last 30 days of reviewed alerts."""
    db: object
    window_days: int = 30
    _cache: dict = field(default_factory=dict)
    _at: float = 0.0

    def refresh(self, force: bool = False):
        if not force and time.time() - self._at < 300:
            return
        self._at = time.time()
        cache: dict = {}
        try:
            with self.db._lock:
                rows = self.db.db.execute(
                    "SELECT type, zone_id, status, COUNT(*) FROM events WHERE ts >= ? GROUP BY type, zone_id, status",
                    (time.time() - self.window_days * 86400,)).fetchall()
        except Exception:
            rows = []
        for t, z, st, n in rows:
            c = cache.setdefault((t, z or ""), _Tune())
            if st == "false_alarm":
                c.fa += n
            elif st == "ack":
                c.tp += n
        for (t, _z), c in cache.items():
            net = max(0, c.fa - 2 * c.tp)                 # one confirmation outweighs two false alarms
            cap = 3.0 if t in CRITICAL else 8.0
            c.extra_hold = min(cap, 1.0 * net)
            c.conf_add = min(0.10 if t in CRITICAL else 0.20, 0.03 * net)
        self._cache = cache

    def get(self, etype: str, zone_id: str) -> _Tune:
        self.refresh()
        return self._cache.get((etype, zone_id or ""), _Tune())

    def table(self) -> list[tuple]:
        self.refresh()
        return sorted(((t, z, c.fa, c.tp, c.extra_hold, c.conf_add) for (t, z), c in self._cache.items()
                       if c.extra_hold or c.conf_add), key=lambda r: -r[4])
