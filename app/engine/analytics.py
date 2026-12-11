"""Pixel analytics that need no neural network.

  * camera health   covered / sprayed, blur, moved, too dark, glare
  * zone motion     non-person motion per zone (crane load moving, machine running)
  * keep-clear      something left in an exit / extinguisher / walkway area
  * equipment spot  the marked item is missing or moved
  * conveyor        belt / roll table stopped
  * emission        haze / opacity rise (dust, fume, steam)
  * thermal         temperature from a grey-scale thermal stream

All on a small grey image (WORK_W wide) at ~2 fps.
"""
from __future__ import annotations

import cv2
import numpy as np

from .geometry import poly_mask

WORK_W = 320


def _small_gray(frame):
    h, w = frame.shape[:2]
    s = WORK_W / float(w)
    small = cv2.resize(frame, (WORK_W, max(1, int(h * s))), interpolation=cv2.INTER_AREA)
    return cv2.cvtColor(small, cv2.COLOR_BGR2GRAY), s


class CameraHealth:
    def __init__(self):
        self.ref = None
        self.sharp_base: list[float] = []
        self.status: dict[str, bool] = {}
        self.values: dict[str, float] = {}
        self._good = 0

    def reset_reference(self):
        self.ref = None
        self.sharp_base.clear()
        self._good = 0

    def update(self, gray: np.ndarray) -> dict[str, bool]:
        if self.ref is not None and self.ref.shape != gray.shape:
            self.reset_reference()        # stream came back with another resolution / aspect ratio
        mean, std = float(gray.mean()), float(gray.std())
        lap = float(cv2.Laplacian(gray, cv2.CV_64F).var())
        glare = float(np.mean(gray > 250))
        st = {"camera_dark": mean < 22, "camera_glare": glare > 0.35,
              "camera_covered": std < 7.0}
        base = float(np.median(self.sharp_base)) if len(self.sharp_base) >= 10 else None
        st["camera_blur"] = bool(base and lap < 0.22 * base and not st["camera_covered"])
        moved = False
        if self.ref is not None and not st["camera_covered"] and not st["camera_dark"]:
            a = np.float32(cv2.GaussianBlur(self.ref, (5, 5), 0))
            b = np.float32(cv2.GaussianBlur(gray, (5, 5), 0))
            (dx, dy), resp = cv2.phaseCorrelate(a, b)
            shift = (dx * dx + dy * dy) ** 0.5
            ea, eb = cv2.Canny(self.ref, 50, 150) > 0, cv2.Canny(gray, 50, 150) > 0
            if ea.any():
                kernel = np.ones((5, 5), np.uint8)
                near = cv2.dilate(eb.astype(np.uint8), kernel) > 0
                edge_keep = float(np.mean(near[ea]))
            else:
                edge_keep = 1.0
            moved = shift > gray.shape[1] * 0.06 or edge_keep < 0.3
            self.values.update(shift=shift, edge_keep=edge_keep)
        st["camera_moved"] = moved
        healthy = not any(st.values())
        if healthy:
            self._good += 1
            self.sharp_base.append(lap)
            self.sharp_base[:] = self.sharp_base[-120:]
            if self.ref is None and self._good >= 6:
                self.ref = gray.copy()
            elif self.ref is not None and self._good % 60 == 0:
                # slow refresh (day / night lighting) - only while the view is healthy
                self.ref = cv2.addWeighted(self.ref, 0.7, gray, 0.3, 0)
        else:
            self._good = 0
        self.values.update(mean=mean, std=std, sharp=lap, glare=glare)
        self.status = st
        return st


class ZoneState:
    __slots__ = ("ref", "motion", "change", "baseline", "opacity", "contrast_ref", "temp_c", "mask_key")

    def __init__(self):
        self.ref = None
        self.motion = 0.0
        self.change = 0.0
        self.baseline = 0.0
        self.opacity = 0.0
        self.contrast_ref = 0.0
        self.temp_c = None
        self.mask_key = None


class SceneAnalytics:
    """Per-zone pixel measurements; the rule engine turns them into events."""

    def __init__(self):
        self.prev = None
        self.zones: dict[str, ZoneState] = {}
        self._masks: dict[str, np.ndarray] = {}
        self.health = CameraHealth()
        self.scale = 1.0

    def _mask(self, z, shape):
        key = (z.id, tuple(map(tuple, z.points)), shape)
        st = self.zones.setdefault(z.id, ZoneState())
        if st.mask_key != key:
            st.mask_key = key
            h, w = shape
            self._masks[z.id] = poly_mask(shape, [[(x * w, y * h) for x, y in z.points]]) > 0
            st.ref = None
            st.baseline = 0.0
            st.contrast_ref = 0.0
        return self._masks[z.id], st

    def update(self, frame, zones, person_boxes, vehicle_boxes):
        gray, s = _small_gray(frame)
        self.scale = s
        self.health.update(gray)
        diff = None
        if self.prev is not None and self.prev.shape == gray.shape:
            diff = cv2.absdiff(gray, self.prev) > 18
        self.prev = gray
        occ = np.zeros(gray.shape, dtype=bool)          # pixels covered by people / vehicles
        for b in list(person_boxes) + list(vehicle_boxes):
            x1, y1, x2, y2 = [int(v * s) for v in b]
            occ[max(0, y1):max(0, y2), max(0, x1):max(0, x2)] = True

        for z in zones:
            if z.is_line or len(z.points) < 3:
                continue
            m, st = self._mask(z, gray.shape)
            if not m.any():
                continue
            area = float(m.sum())
            free = m & ~occ
            if diff is not None:
                st.motion = float((diff & free).sum()) / area
            if z.kind in ("keep_clear", "equipment_spot"):
                occluded = float((m & occ).sum()) / area > 0.15
                if st.ref is None:
                    if not occluded and st.motion < 0.01:
                        st.ref = gray.copy()
                elif not occluded:
                    d = cv2.absdiff(gray, st.ref) > 30
                    st.change = float((d & m).sum()) / area
                    if st.change < 0.05:                       # follow lighting slowly
                        st.ref = cv2.addWeighted(st.ref, 0.97, gray, 0.03, 0)
            elif z.kind == "conveyor":
                if st.motion > 0.01:
                    st.baseline = st.motion if st.baseline == 0 else 0.98 * st.baseline + 0.02 * st.motion
            elif z.kind == "emission":
                vals = gray[m].astype(np.float32)
                contrast = float(vals.std())
                if contrast > st.contrast_ref:
                    st.contrast_ref = contrast
                else:
                    st.contrast_ref = 0.999 * st.contrast_ref + 0.001 * contrast
                st.opacity = 0.0 if st.contrast_ref < 4 else max(0.0, 1.0 - contrast / st.contrast_ref)
            elif z.kind == "thermal":
                vmax = float(np.percentile(gray[m], 99.5))
                tmin, tmax = float(z.param("temp_min_c", 0.0)), float(z.param("temp_max_c", 500.0))
                st.temp_c = tmin + (vmax / 255.0) * (tmax - tmin)
        return self.health.status

    def reset_zone(self, zid: str):
        st = self.zones.get(zid)
        if st:
            st.ref = None
            st.baseline = 0.0
            st.contrast_ref = 0.0

    def state(self, zid: str) -> ZoneState | None:
        return self.zones.get(zid)
