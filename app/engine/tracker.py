"""Multi-object tracker (ByteTrack-style, written from scratch - MIT-clean).

* constant-velocity prediction of each box
* two-stage association: confident detections first, then low-confidence
  detections are used to keep existing tracks alive (occlusion, dust, glare)
* greedy IoU matching (1 camera, tens of objects - no Hungarian needed)

Every Track keeps a short history of foot points for speed, direction,
dwell and line-crossing rules, plus a free-form `attrs` dict where the PPE,
pose and rule stages store their per-person state.
"""
from __future__ import annotations

import itertools
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from .geometry import foot, iou_matrix

_ids = itertools.count(1)


@dataclass
class Track:
    id: int
    cls: str
    box: tuple
    score: float
    first_seen: float
    last_seen: float
    hits: int = 1
    misses: int = 0
    vel: tuple = (0.0, 0.0, 0.0, 0.0)          # box velocity in px / s
    history: deque = field(default_factory=lambda: deque(maxlen=90))   # (t, fx, fy, box_h)
    attrs: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return self.hits >= 3

    @property
    def height(self) -> float:
        return float(self.box[3] - self.box[1])

    @property
    def foot(self):
        return foot(self.box)

    def speed_px(self, window: float = 1.0) -> tuple[float, float, float]:
        """(speed px/s, vx, vy) of the foot point over the last `window` seconds."""
        if len(self.history) < 2:
            return 0.0, 0.0, 0.0
        t1, x1, y1, _ = self.history[-1]
        old = self.history[0]
        for item in reversed(self.history):
            if t1 - item[0] >= window:
                old = item
                break
        t0, x0, y0, _ = old
        dt = t1 - t0
        if dt <= 1e-3:
            return 0.0, 0.0, 0.0
        vx, vy = (x1 - x0) / dt, (y1 - y0) / dt
        return float(np.hypot(vx, vy)), vx, vy

    def body_speed(self, window: float = 1.0) -> float:
        """Speed in body-heights per second (scale-free 'running' measure)."""
        s, _, _ = self.speed_px(window)
        h = np.median([it[3] for it in list(self.history)[-10:]]) if self.history else self.height
        return float(s / max(h, 1.0))

    def stationary_for(self, now: float, tol_frac: float = 0.15) -> float:
        """Seconds the foot point has stayed within tol_frac * box height."""
        if not self.history:
            return 0.0
        _, xn, yn, hn = self.history[-1]
        tol = max(hn * tol_frac, 6.0)
        since = self.history[-1][0]
        for t, x, y, _h in reversed(self.history):
            if abs(x - xn) > tol or abs(y - yn) > tol:
                break
            since = t
        return max(0.0, now - since) if since <= now else 0.0


class Tracker:
    def __init__(self, high: float = 0.5, low: float = 0.2, iou_gate: float = 0.25, max_age: float = 2.0):
        self.high, self.low, self.iou_gate, self.max_age = high, low, iou_gate, max_age
        self.tracks: list[Track] = []
        self._last_t: float | None = None

    def _predict(self, dt: float):
        for t in self.tracks:
            vx1, vy1, vx2, vy2 = t.vel
            b = t.box
            t.pred = (b[0] + vx1 * dt, b[1] + vy1 * dt, b[2] + vx2 * dt, b[3] + vy2 * dt)

    def _match(self, tracks: list[Track], dets: list, used: set) -> list[tuple[Track, tuple]]:
        if not tracks or not dets:
            return []
        tb = np.array([t.pred for t in tracks], dtype=np.float32)
        db = np.array([d[0] for d in dets], dtype=np.float32)
        m = iou_matrix(tb, db)
        for i, t in enumerate(tracks):            # never match across classes
            for j, d in enumerate(dets):
                if d[2] != t.cls:
                    m[i, j] = 0.0
        pairs = []
        while True:
            i, j = np.unravel_index(int(np.argmax(m)), m.shape)
            if m[i, j] < self.iou_gate:
                break
            pairs.append((tracks[i], dets[j]))
            used.add(id(dets[j]))
            m[i, :] = 0.0
            m[:, j] = 0.0
        return pairs

    def update(self, detections: list, now: float) -> list[Track]:
        """detections: [(box, score, cls)] -> current (alive) tracks."""
        dt = 0.0 if self._last_t is None else max(0.0, now - self._last_t)
        self._last_t = now
        self._predict(dt)
        hi = [d for d in detections if d[1] >= self.high]
        lo = [d for d in detections if self.low <= d[1] < self.high]
        used: set = set()
        matched: set = set()
        for t, d in self._match(self.tracks, hi, used):
            self._apply(t, d, now, dt)
            matched.add(t.id)
        rest = [t for t in self.tracks if t.id not in matched]
        for t, d in self._match(rest, lo, used):
            self._apply(t, d, now, dt)
            matched.add(t.id)
        for t in self.tracks:
            if t.id not in matched:
                t.misses += 1
                t.box = t.pred
        self.tracks = [t for t in self.tracks if now - t.last_seen <= self.max_age]
        for d in hi:
            if id(d) not in used:
                tr = Track(id=next(_ids), cls=d[2], box=tuple(map(float, d[0])), score=float(d[1]),
                           first_seen=now, last_seen=now)
                fx, fy = foot(tr.box)
                tr.history.append((now, fx, fy, tr.height))
                self.tracks.append(tr)
        return [t for t in self.tracks if t.misses == 0 or now - t.last_seen < 0.6]

    @staticmethod
    def _apply(t: Track, d, now: float, dt: float):
        box = tuple(map(float, d[0]))
        if dt > 1e-3:
            nv = tuple((box[k] - t.box[k]) / dt for k in range(4))
            t.vel = tuple(0.6 * t.vel[k] + 0.4 * nv[k] for k in range(4))
        t.box = box
        t.score = float(d[1])
        t.hits += 1
        t.misses = 0
        t.last_seen = now
        fx, fy = foot(box)
        t.history.append((now, fx, fy, box[3] - box[1]))
