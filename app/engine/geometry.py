"""Small geometry helpers. Boxes are (x1, y1, x2, y2) in pixels; polygons are
lists of (x, y) in pixels."""
from __future__ import annotations

import math

import numpy as np


def iou(a, b) -> float:
    x1, y1 = max(a[0], b[0]), max(a[1], b[1])
    x2, y2 = min(a[2], b[2]), min(a[3], b[3])
    inter = max(0.0, x2 - x1) * max(0.0, y2 - y1)
    if inter <= 0:
        return 0.0
    ua = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - inter
    return inter / ua if ua > 0 else 0.0


def iou_matrix(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    if len(a) == 0 or len(b) == 0:
        return np.zeros((len(a), len(b)), dtype=np.float32)
    a = a[:, None, :]
    b = b[None, :, :]
    x1 = np.maximum(a[..., 0], b[..., 0])
    y1 = np.maximum(a[..., 1], b[..., 1])
    x2 = np.minimum(a[..., 2], b[..., 2])
    y2 = np.minimum(a[..., 3], b[..., 3])
    inter = np.clip(x2 - x1, 0, None) * np.clip(y2 - y1, 0, None)
    area_a = (a[..., 2] - a[..., 0]) * (a[..., 3] - a[..., 1])
    area_b = (b[..., 2] - b[..., 0]) * (b[..., 3] - b[..., 1])
    return (inter / np.maximum(area_a + area_b - inter, 1e-6)).astype(np.float32)


def foot(box) -> tuple[float, float]:
    """Ground contact point of a person / vehicle box (bottom centre)."""
    return ((box[0] + box[2]) / 2.0, float(box[3]))


def center(box) -> tuple[float, float]:
    return ((box[0] + box[2]) / 2.0, (box[1] + box[3]) / 2.0)


def point_in_poly(pt, poly) -> bool:
    """Ray casting; poly = [(x, y), ...] with >= 3 points."""
    x, y = pt
    inside = False
    n = len(poly)
    if n < 3:
        return False
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y):
            xint = (xj - xi) * (y - yi) / ((yj - yi) or 1e-9) + xi
            if x < xint:
                inside = not inside
        j = i
    return inside


def box_overlap_poly(box, poly, samples: int = 3) -> bool:
    """True if the box's bottom edge (where a person / vehicle stands) touches
    the polygon - more robust than a single foot point near zone edges."""
    x1, _y1, x2, y2 = box
    for k in range(samples):
        x = x1 + (x2 - x1) * (k + 0.5) / samples
        if point_in_poly((x, y2), poly):
            return True
    return False


def _orient(a, b, c) -> float:
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def segments_cross(p1, p2, q1, q2) -> bool:
    d1, d2 = _orient(q1, q2, p1), _orient(q1, q2, p2)
    d3, d4 = _orient(p1, p2, q1), _orient(p1, p2, q2)
    return (d1 * d2 < 0) and (d3 * d4 < 0)


def side_of_line(pt, a, b) -> int:
    v = _orient(a, b, pt)
    return 1 if v > 0 else (-1 if v < 0 else 0)


def dist(a, b) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


def expand(box, fx: float, fy: float | None = None):
    fy = fx if fy is None else fy
    w, h = box[2] - box[0], box[3] - box[1]
    return (box[0] - w * fx, box[1] - h * fy, box[2] + w * fx, box[3] + h * fy)


def clip_box(box, w: int, h: int):
    return (max(0, int(box[0])), max(0, int(box[1])), min(w, int(box[2])), min(h, int(box[3])))


def poly_mask(shape, polys) -> np.ndarray:
    """uint8 mask (255 inside any polygon) of size shape[:2]."""
    import cv2
    m = np.zeros(shape[:2], dtype=np.uint8)
    for poly in polys:
        if len(poly) >= 3:
            cv2.fillPoly(m, [np.asarray(poly, dtype=np.int32)], 255)
    return m


def angle_deg(vx: float, vy: float) -> float:
    """Image-space direction in degrees: 0 = right, 90 = down."""
    return math.degrees(math.atan2(vy, vx)) % 360.0
