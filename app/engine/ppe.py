"""PPE compliance per tracked person.

Two modes:

  model  - a YOLOX model fine-tuned on PPE classes (models/ppe.onnx). Positive
           classes ("helmet") and negative classes ("no_helmet" / "head") are
           both supported; each detection is assigned to the person whose body
           region it falls into (helmet -> head band, vest -> torso, ...).
  basic  - no PPE model bundled: colour analysis of the head / torso regions.
           Detects hard hats (saturated yellow / orange / red / blue / green or
           white dome) and fluorescent high-vis vests. Good enough to start;
           the trained model is much better in dust, glare and night shifts.

Each item ends up as  True (wearing) / False (not wearing) / None (cannot tell:
person too small, occluded, back-lit). Rules only alarm on False, and only
after it persisted (see rules.py).
"""
from __future__ import annotations

import cv2
import numpy as np

# class name in a PPE model -> (item, wearing?)
CLASS_MAP = {
    "helmet": ("helmet", True), "hardhat": ("helmet", True), "hard_hat": ("helmet", True),
    "no_helmet": ("helmet", False), "no-helmet": ("helmet", False), "head": ("helmet", False),
    "no_hardhat": ("helmet", False), "NO-Hardhat": ("helmet", False), "Hardhat": ("helmet", True),
    "vest": ("vest", True), "safety_vest": ("vest", True), "Safety Vest": ("vest", True),
    "no_vest": ("vest", False), "NO-Safety Vest": ("vest", False),
    "goggles": ("goggles", True), "glasses": ("goggles", True), "no_goggles": ("goggles", False),
    "face_shield": ("face_shield", True), "no_face_shield": ("face_shield", False),
    "gloves": ("gloves", True), "glove": ("gloves", True), "no_gloves": ("gloves", False),
    "hand": ("gloves", False),
    "mask": ("mask", True), "Mask": ("mask", True), "no_mask": ("mask", False), "NO-Mask": ("mask", False),
    "ear_protection": ("ear_protection", True), "earmuffs": ("ear_protection", True),
    "fire_suit": ("fire_suit", True), "aluminized_suit": ("fire_suit", True),
    "harness": ("harness", True), "no_harness": ("harness", False),
    "safety_shoes": ("safety_shoes", True), "shoes": ("safety_shoes", True),
    "no_safety_shoes": ("safety_shoes", False),
}

# item -> vertical band of the person box where it is expected (fraction of height)
REGION = {
    "helmet": (-0.08, 0.22), "goggles": (0.0, 0.2), "face_shield": (0.0, 0.25), "mask": (0.03, 0.24),
    "ear_protection": (0.0, 0.2), "vest": (0.15, 0.65), "fire_suit": (0.1, 1.0), "harness": (0.12, 0.65),
    "gloves": (0.3, 0.85), "safety_shoes": (0.82, 1.05),
}

MIN_PERSON_PX = 70          # smaller than this: PPE cannot be judged reliably


def _assign(person_box, det_box, item) -> float:
    """How well a PPE box fits the expected body region of a person (0..1)."""
    x1, y1, x2, y2 = person_box
    h, w = y2 - y1, x2 - x1
    a, b = REGION.get(item, (0.0, 1.0))
    ry1, ry2 = y1 + a * h, y1 + b * h
    rx1, rx2 = x1 - 0.1 * w, x2 + 0.1 * w
    cx, cy = (det_box[0] + det_box[2]) / 2, (det_box[1] + det_box[3]) / 2
    if not (rx1 <= cx <= rx2 and ry1 <= cy <= ry2):
        return 0.0
    return 1.0 - abs(cx - (x1 + x2) / 2) / max(w, 1.0)


def from_model(persons: list, dets: list) -> dict[int, dict[str, tuple[bool, float]]]:
    """persons: [Track]; dets: [(box, score, cls)] -> {track_id: {item: (wearing, conf)}}"""
    out: dict[int, dict] = {t.id: {} for t in persons}
    for box, score, cls in dets:
        m = CLASS_MAP.get(cls) or CLASS_MAP.get(cls.lower())
        if not m:
            continue
        item, wearing = m
        best, best_fit = None, 0.0
        for t in persons:
            fit = _assign(t.box, box, item)
            if fit > best_fit:
                best, best_fit = t, fit
        if best is None:
            continue
        prev = out[best.id].get(item)
        # a positive detection beats a negative one of similar confidence
        if prev is None or score > prev[1] + (0.1 if prev[0] and not wearing else 0.0):
            out[best.id][item] = (wearing, score)
    return out


# ---------------------------------------------------------------- basic mode

def _hsv(img):
    return cv2.cvtColor(img, cv2.COLOR_BGR2HSV)


def helmet_basic(frame, box) -> tuple[bool | None, float]:
    x1, y1, x2, y2 = [int(v) for v in box]
    x1, y1 = max(0, x1), max(0, y1)                      # predicted boxes may leave the frame
    x2, y2 = min(frame.shape[1], x2), min(frame.shape[0], y2)
    h, w = y2 - y1, x2 - x1
    if h < MIN_PERSON_PX or w < 20:
        return None, 0.0
    hx1, hx2 = x1 + int(w * 0.22), x2 - int(w * 0.22)
    hy1, hy2 = max(0, y1 - int(h * 0.02)), y1 + int(h * 0.11)
    crop = frame[max(0, hy1):hy2, max(0, hx1):hx2]
    if crop.size == 0:
        return None, 0.0
    hsv = _hsv(crop)
    hh, ss, vv = hsv[..., 0], hsv[..., 1], hsv[..., 2]
    coloured = (ss > 110) & (vv > 110) & ~((hh > 0) & (hh < 18) & (ss < 160))   # exclude skin-like hues
    white = (ss < 40) & (vv > 200)
    frac = float(np.mean(coloured | white))
    dark = float(np.mean(vv < 60))                    # black hair, dark caps
    if frac > 0.38:
        return True, min(0.9, 0.5 + frac / 2)
    if frac < 0.12 and dark > 0.25:
        return False, min(0.8, 0.4 + dark / 2)
    return None, 0.0


def vest_basic(frame, box) -> tuple[bool | None, float]:
    x1, y1, x2, y2 = [int(v) for v in box]
    x1, y1 = max(0, x1), max(0, y1)                      # predicted boxes may leave the frame
    x2, y2 = min(frame.shape[1], x2), min(frame.shape[0], y2)
    h, w = y2 - y1, x2 - x1
    if h < MIN_PERSON_PX or w < 20:
        return None, 0.0
    crop = frame[y1 + int(h * 0.2):y1 + int(h * 0.55), x1 + int(w * 0.15):x2 - int(w * 0.15)]
    if crop.size == 0:
        return None, 0.0
    hsv = _hsv(crop)
    hh, ss, vv = hsv[..., 0], hsv[..., 1], hsv[..., 2]
    lime = (hh >= 25) & (hh <= 45) & (ss > 120) & (vv > 140)        # fluorescent yellow-green
    orange = (hh >= 5) & (hh <= 20) & (ss > 150) & (vv > 150)       # fluorescent orange
    reflective = (ss < 35) & (vv > 235)                              # retro-reflective strips
    frac = float(np.mean(lime | orange))
    strips = float(np.mean(reflective))
    if frac > 0.18 or (frac > 0.1 and strips > 0.04):
        return True, min(0.9, 0.5 + frac)
    if frac < 0.04:
        return False, 0.55
    return None, 0.0


def basic(frame, persons) -> dict[int, dict[str, tuple[bool, float]]]:
    out = {}
    for t in persons:
        res = {}
        for item, fn in (("helmet", helmet_basic), ("vest", vest_basic)):
            v, c = fn(frame, t.box)
            if v is not None:
                res[item] = (v, c)
        out[t.id] = res
    return out


BASIC_ITEMS = {"helmet", "vest"}
