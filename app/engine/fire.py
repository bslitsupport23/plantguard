"""Fire, smoke and hot-material detection.

A steel plant is the hardest place for vision fire detection: furnaces,
ladles, tapping, slag and cutting torches glow and flicker all day. The
design therefore is:

  1. candidates   trained fire/smoke model (models/fire.onnx) if bundled,
                  plus a colour + flicker analysis that always runs
  2. exclusion    anything inside a "hot process" zone is ignored
  3. temporal     a fire alarm needs N of the last M analyses to agree
                  (done in rules.py) - single-frame sparks never alarm

"hot_spot" = very bright, saturated, NON-flickering blob outside hot zones:
molten metal / slag spill, glowing billet on the wrong roll table, hot
material dropped on a walkway.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

import cv2
import numpy as np

WORK_W = 320


@dataclass
class FireRegion:
    kind: str             # fire | smoke | hot_spot
    box: tuple            # frame pixels
    score: float
    source: str           # model | basic


class FireAnalyzer:
    def __init__(self):
        self._hist: deque = deque(maxlen=8)          # recent grey frames at work size
        self._shape = None

    def _excluded(self, box_small, mask_small) -> bool:
        if mask_small is None:
            return False
        x1, y1, x2, y2 = [int(v) for v in box_small]
        roi = mask_small[max(0, y1):max(y1 + 1, y2), max(0, x1):max(x1 + 1, x2)]
        return roi.size > 0 and float(np.mean(roi > 0)) > 0.5

    def analyze(self, frame: np.ndarray, exclusion_mask: np.ndarray | None,
                model_dets: list | None = None, smoke: bool = True) -> list[FireRegion]:
        """exclusion_mask: uint8 full-frame mask (255 = expected fire / hot area)."""
        h, w = frame.shape[:2]
        s = WORK_W / float(w)
        small = cv2.resize(frame, (WORK_W, max(1, int(h * s))), interpolation=cv2.INTER_AREA)
        ex_small = None
        if exclusion_mask is not None:
            ex_small = cv2.resize(exclusion_mask, (small.shape[1], small.shape[0]),
                                  interpolation=cv2.INTER_NEAREST)
        gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
        if self._shape != gray.shape:
            self._hist.clear()
            self._shape = gray.shape
        self._hist.append(gray.astype(np.int16))
        out: list[FireRegion] = []

        # ---------------- trained model
        for box, score, cls in model_dets or []:
            c = cls.lower()
            kind = "fire" if c in ("fire", "flame") else ("smoke" if c == "smoke" else None)
            if kind is None or (kind == "smoke" and not smoke):
                continue
            bs = tuple(v * s for v in box)
            if self._excluded(bs, ex_small):
                continue
            out.append(FireRegion(kind, tuple(box), float(score), "model"))

        # ---------------- colour + flicker
        b, g, r = cv2.split(small.astype(np.int16))
        hsv = cv2.cvtColor(small, cv2.COLOR_BGR2HSV)
        sat, val, hue = hsv[..., 1], hsv[..., 2], hsv[..., 0]
        flame = (r > 175) & (r >= g) & (g > b) & ((r - b) > 70) & (sat > 70) & (val > 160)
        hot = (val > 245) & (hue <= 35) & (sat > 60)
        if ex_small is not None:
            keep = ex_small == 0
            flame &= keep
            hot &= keep
        flicker = None
        if len(self._hist) >= 5:
            stack = np.stack(list(self._hist), 0)
            flicker = stack.std(0)
        for mask, kind in ((flame, "fire"), (hot, "hot_spot")):
            m = mask.astype(np.uint8) * 255
            m = cv2.morphologyEx(m, cv2.MORPH_OPEN, np.ones((3, 3), np.uint8))
            n, _lab, stats, _c = cv2.connectedComponentsWithStats(m, connectivity=8)
            for i in range(1, n):
                x, y, bw, bh, area = stats[i]
                if area < 12:
                    continue
                if flicker is None:
                    continue
                fl = float(flicker[y:y + bh, x:x + bw][mask[y:y + bh, x:x + bw]].mean())
                if kind == "fire" and fl < 9.0:          # flames flicker; lamps and sunlit paint do not
                    continue
                if kind == "hot_spot" and (fl > 14.0 or area < 30):
                    continue
                score = min(0.95, 0.45 + area / 2000.0 + (fl / 60.0 if kind == "fire" else 0.1))
                box = (x / s, y / s, (x + bw) / s, (y + bh) / s)
                if any(o.kind == kind and _overlap(o.box, box) for o in out):
                    continue
                out.append(FireRegion(kind, box, score, "basic"))

        # ---------------- smoke (basic): grey, soft, moving, growing - only with no model
        if smoke and model_dets is None and flicker is not None:
            grey = (sat < 40) & (val > 90) & (val < 225)
            moving = flicker > 6.0
            soft = cv2.Laplacian(gray, cv2.CV_16S, ksize=3)
            soft = np.abs(soft) < 12
            cand = grey & moving & soft
            if ex_small is not None:
                cand &= ex_small == 0
            m = cv2.morphologyEx(cand.astype(np.uint8) * 255, cv2.MORPH_CLOSE, np.ones((5, 5), np.uint8))
            n, _lab, stats, _c = cv2.connectedComponentsWithStats(m, connectivity=8)
            total = gray.size
            for i in range(1, n):
                x, y, bw, bh, area = stats[i]
                if area / total < 0.03:
                    continue
                out.append(FireRegion("smoke", (x / s, y / s, (x + bw) / s, (y + bh) / s),
                                      min(0.8, 0.35 + area / total), "basic"))
        return out


def _overlap(a, b) -> bool:
    return not (a[2] < b[0] or b[2] < a[0] or a[3] < b[1] or b[3] < a[1])
