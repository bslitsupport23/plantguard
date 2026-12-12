"""Rule engine: turns detections, tracks and pixel analytics into safety events.

Every rule is "condition held for T seconds" (Persistence) so single-frame
glitches never alarm; EventManager then applies per-rule cooldowns.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from .geometry import box_overlap_poly, dist, expand, foot, iou, segments_cross, side_of_line
from .ppe import ABSENCE_CONF
from .runtime import KP

# type -> (label, default severity, category)
EVENT_TYPES: dict[str, tuple[str, str, str]] = {
    "no_helmet": ("No helmet / hard hat", "high", "PPE"),
    "no_vest": ("No high-vis vest", "medium", "PPE"),
    "no_goggles": ("No safety goggles", "medium", "PPE"),
    "no_face_shield": ("No face shield", "high", "PPE"),
    "no_gloves": ("No safety gloves", "medium", "PPE"),
    "no_mask": ("No mask / respirator", "medium", "PPE"),
    "no_ear_protection": ("No ear protection", "low", "PPE"),
    "no_fire_suit": ("No fire-proximity suit in hot area", "critical", "PPE"),
    "no_harness": ("No safety harness at height", "critical", "PPE"),
    "no_safety_shoes": ("No safety shoes", "low", "PPE"),
    "fire": ("Fire / flame", "critical", "Fire"),
    "smoke": ("Smoke", "high", "Fire"),
    "hot_spot": ("Molten metal / hot material outside hot zone", "critical", "Fire"),
    "emission": ("Abnormal dust / fume / steam emission", "medium", "Fire"),
    "thermal_hotspot": ("Thermal hot-spot above limit", "high", "Fire"),
    "intrusion": ("Restricted-zone intrusion", "high", "Zone"),
    "danger_zone": ("Person in danger zone", "high", "Zone"),
    "under_load": ("Person under suspended load / crane path", "critical", "Zone"),
    "conveyor_person": ("Person on / too close to conveyor", "critical", "Zone"),
    "tripwire": ("Guard rail / barricade crossed", "high", "Zone"),
    "crowding": ("Too many people in area", "medium", "Zone"),
    "lone_worker": ("Lone worker in hazardous area", "medium", "Zone"),
    "loitering": ("Prolonged stay / loitering", "low", "Zone"),
    "man_down": ("Man down / fall", "critical", "Behaviour"),
    "sos": ("SOS - both hands raised", "high", "Behaviour"),
    "phone_use": ("Mobile phone use in restricted area", "medium", "Behaviour"),
    "smoking": ("Smoking in no-smoking area", "high", "Behaviour"),
    "running": ("Running on the shop floor", "low", "Behaviour"),
    "vehicle_proximity": ("Person too close to moving vehicle", "critical", "Vehicle"),
    "vehicle_in_walkway": ("Vehicle in pedestrian walkway", "high", "Vehicle"),
    "person_in_vehicle_lane": ("Pedestrian in vehicle lane", "medium", "Vehicle"),
    "overspeed": ("Vehicle over-speed", "medium", "Vehicle"),
    "wrong_way": ("Vehicle driving the wrong way", "medium", "Vehicle"),
    "illegal_parking": ("Vehicle parked in no-parking / emergency lane", "low", "Vehicle"),
    "obstruction": ("Keep-clear area blocked (exit / extinguisher / walkway / spill)", "medium", "Housekeeping"),
    "equipment_missing": ("Safety equipment missing or moved", "high", "Housekeeping"),
    "abandoned_object": ("Unattended object", "low", "Housekeeping"),
    "conveyor_stopped": ("Conveyor stopped / jammed", "medium", "Process"),
    "camera_covered": ("Camera covered / blocked", "high", "Camera"),
    "camera_blur": ("Camera out of focus / lens dirty", "medium", "Camera"),
    "camera_moved": ("Camera moved / view changed", "high", "Camera"),
    "camera_dark": ("Camera image too dark", "medium", "Camera"),
    "camera_glare": ("Camera blinded by glare", "low", "Camera"),
    "signal_lost": ("Video signal lost", "high", "Camera"),
    "engine_fault": ("AI analysis stopped (software fault)", "high", "Camera"),
}
CATEGORIES = ("PPE", "Fire", "Zone", "Behaviour", "Vehicle", "Housekeeping", "Process", "Camera")
VEHICLES = {"car", "truck", "bus", "motorcycle", "forklift", "loader", "dumper", "tractor", "vehicle"}
OBJECTS = {"backpack", "handbag", "suitcase"}


@dataclass
class Finding:
    type: str
    key: str                      # de-duplication key (type + zone + track)
    box: tuple | None = None
    zone_id: str = ""
    zone_name: str = ""
    track_id: int | None = None
    conf: float = 0.0
    detail: str = ""
    severity: str = ""
    inferred: bool = False        # PPE "missing" inferred from absence (no negative class): no real confidence


@dataclass
class Ctx:
    now: float
    w: int
    h: int
    persons: list
    vehicles: list
    objects: list
    phones: list                  # [(box, score)]
    fire: list                    # [FireRegion]
    health: dict
    signal_ok: bool
    zones: list                   # active zones
    analytics: object
    settings: object
    ppe_checkable: set = field(default_factory=set)
    pose_enabled: bool = False
    fire_fresh: bool = True       # False when the fire analyser did not run on this frame
    degraded: bool = False        # image too blurred / dark / glared / covered to judge details


# image-detail rules that are unreliable on a degraded image (false-alarm guard)
DETAIL_TYPES = {"phone_use", "smoking", "running", "sos"}
STATIC_PERSON_S = 600.0           # a "person" that never moved for 10 min: poster, mannequin, dummy


def is_static_person(t, now: float) -> bool:
    """Never moved since it appeared, for 10 min: a poster, a mannequin, a hanging suit."""
    return not t.attrs.get("moved", True) and now - t.first_seen >= STATIC_PERSON_S


def ppe_judgeable(t, ctx) -> bool:
    """PPE can only be judged on a clearly visible, whole person."""
    x1, y1, x2, y2 = t.box
    if y1 < 4:                                   # head cut off by the image edge
        return False
    if x1 < 2 or x2 > ctx.w - 2:                 # half outside the image
        return False
    for o in ctx.persons:                        # heavily overlapped by another person
        if o is not t and iou(t.box, o.box) > 0.35:
            return False
    if is_static_person(t, ctx.now):
        return False
    return True


class Persistence:
    def __init__(self):
        self._since: dict[str, float] = {}
        self._seen: dict[str, float] = {}

    def held(self, key: str, cond: bool, now: float, seconds: float, gap: float = 5.0) -> bool:
        """True once `cond` has held for `seconds`. A key that was not evaluated for `gap`
        seconds (person left the zone, became unjudgeable ...) starts timing again."""
        if not cond:
            self._since.pop(key, None)
            return False
        last = self._seen.get(key)
        if last is not None and now - last > gap:
            self._since.pop(key, None)
        self._seen[key] = now
        t0 = self._since.setdefault(key, now)
        return now - t0 >= seconds

    def since(self, key: str) -> float | None:
        return self._since.get(key)

    def gc(self, now: float, max_age: float = 30.0):
        for k in [k for k, t in self._seen.items() if now - t > max_age]:
            self._seen.pop(k, None)
            self._since.pop(k, None)


class RuleEngine:
    def __init__(self):
        self.p = Persistence()
        self.fire_votes = deque(maxlen=10)
        self.smoke_votes = deque(maxlen=16)
        self.counters: dict[str, dict[str, int]] = {}     # gate zone id -> {"in": n, "out": n}
        self.occupancy: dict[str, int] = {}
        self._crossed: dict[tuple, float] = {}
        self._gc_at = 0.0
        self._lone_ok: dict[str, float] = {}

    # ================================================================ helpers
    @staticmethod
    def _inside(track, zone, w, h) -> bool:
        return box_overlap_poly(track.box, zone.pixels(w, h))

    def _zones_of(self, track, ctx) -> list:
        return [z for z in ctx.zones if not z.is_line and len(z.points) >= 3 and self._inside(track, z, ctx.w, ctx.h)]

    # ================================================================ main
    def evaluate(self, ctx: Ctx) -> list[Finding]:
        out: list[Finding] = []
        s = ctx.settings
        self.occupancy = {z.id: 0 for z in ctx.zones}
        person_zones = {}
        for t in ctx.persons:
            zs = self._zones_of(t, ctx)
            person_zones[t.id] = zs
            for z in zs:
                self.occupancy[z.id] = self.occupancy.get(z.id, 0) + 1
            t.attrs["zones"] = [z.name for z in zs]

        if s["detect_camera_health"]:
            out += self._camera(ctx)
        if not ctx.signal_ok:
            return out
        if s["detect_ppe"] and not ctx.degraded:
            out += self._ppe(ctx, person_zones)
        if s["detect_fire"] or s["detect_smoke"]:
            out += self._fire(ctx)
        out += self._zones(ctx, person_zones)
        if s["detect_pose"]:          # man-down also works without the pose model (box shape)
            beh = self._behaviour(ctx, person_zones)
            out += [f for f in beh if not (ctx.degraded and f.type in DETAIL_TYPES)]
        if s["detect_vehicles"]:
            out += self._vehicles(ctx)
        if s["detect_housekeeping"] and not ctx.degraded and not (ctx.health or {}).get("camera_moved"):
            out += self._housekeeping(ctx)
        out += self._lines(ctx)
        if ctx.now - self._gc_at > 10:
            self._gc_at = ctx.now
            self.p.gc(ctx.now)
            for k in [k for k, t in self._crossed.items() if ctx.now - t > 30]:
                self._crossed.pop(k, None)
        return out

    # ================================================================ camera
    def _camera(self, ctx):
        out = []
        lost = not ctx.signal_ok
        if self.p.held("signal_lost", lost, ctx.now, 5.0):
            out.append(Finding("signal_lost", "signal_lost", detail="no frames from the camera"))
        if lost:
            return out
        for k, bad in (ctx.health or {}).items():
            if self.p.held(k, bool(bad), ctx.now, 10.0 if k != "camera_moved" else 6.0):
                out.append(Finding(k, k))
        return out

    # ================================================================ PPE
    def _ppe(self, ctx, person_zones):
        out = []
        s = ctx.settings
        glob = [x.strip() for x in str(s["global_ppe"]).split(",") if x.strip()]
        need_s = float(s["violation_confirm_seconds"])
        for t in ctx.persons:
            if not t.confirmed or t.height < 70:
                t.attrs["ppe_status"] = {}       # stale status would keep counting as a violation
                continue
            if not ppe_judgeable(t, ctx):
                t.attrs["ppe_status"] = {}
                continue
            zs = person_zones.get(t.id, [])
            required = set()
            zone = None
            for z in zs:
                if z.required_ppe:
                    required |= set(z.required_ppe)
                    zone = zone or z
            if not zs or not any(z.required_ppe for z in zs):
                if not any(z.kind in ("restricted",) for z in zs):
                    required |= set(glob)
            required &= ctx.ppe_checkable
            obs = t.attrs.get("ppe_obs", {})
            status = {}
            for item in required:
                hist = obs.get(item)
                verdict = None
                if hist:
                    recent = [w for (tt, w, _c) in hist if ctx.now - tt <= 4.0]
                    if len(recent) >= 3:
                        neg = recent.count(False) / len(recent)
                        verdict = False if neg >= 0.7 else (True if neg <= 0.3 else None)
                status[item] = verdict
                key = f"no_{item}:{t.id}"
                if self.p.held(key, verdict is False, ctx.now, need_s):
                    negs = [c for (_t, w, c) in hist if not w]
                    conf = float(np.mean(negs or [0.5]))
                    inferred = bool(negs) and all(abs(c - ABSENCE_CONF) < 1e-9 for c in negs)
                    out.append(Finding(f"no_{item}", key, box=t.box, track_id=t.id,
                                       zone_id=zone.id if zone else "", zone_name=zone.name if zone else "",
                                       conf=conf, severity=zone.severity if zone and zone.severity else "",
                                       inferred=inferred))
            t.attrs["ppe_status"] = status
        return out

    # ================================================================ fire
    def _fire(self, ctx):
        out = []
        s = ctx.settings
        fires = [f for f in ctx.fire if f.kind == "fire"] if s["detect_fire"] else []
        smokes = [f for f in ctx.fire if f.kind == "smoke"] if s["detect_smoke"] else []
        hots = [f for f in ctx.fire if f.kind == "hot_spot"] if s["detect_fire"] else []
        if ctx.fire_fresh:            # one vote per real analysis, not per detector frame
            self.fire_votes.append(bool(fires))
            self.smoke_votes.append(bool(smokes))
        need = int(s["fire_confirm_frames"])
        if fires and sum(self.fire_votes) >= need:
            best = max(fires, key=lambda f: f.score)
            out.append(Finding("fire", "fire", box=best.box, conf=best.score,
                               detail=f"{len(fires)} region(s), {best.source} detector"))
        if smokes and sum(self.smoke_votes) >= max(need, 10):
            best = max(smokes, key=lambda f: f.score)
            out.append(Finding("smoke", "smoke", box=best.box, conf=best.score, detail=best.source))
        if self.p.held("hot_spot", bool(hots), ctx.now, 2.0):
            best = max(hots, key=lambda f: f.score)
            out.append(Finding("hot_spot", "hot_spot", box=best.box, conf=best.score))
        for z in ctx.zones:
            st = ctx.analytics.state(z.id)
            if st is None:
                continue
            if z.kind == "emission":
                if self.p.held(f"em:{z.id}", st.opacity > float(z.param("opacity_threshold", 0.35)),
                               ctx.now, float(z.param("seconds", 20))):
                    out.append(Finding("emission", f"emission:{z.id}", zone_id=z.id, zone_name=z.name,
                                       conf=st.opacity, detail=f"opacity {st.opacity:.0%}"))
            elif z.kind == "thermal" and st.temp_c is not None:
                limit = float(z.param("alarm_c", 120.0))
                if self.p.held(f"th:{z.id}", st.temp_c > limit, ctx.now, float(z.param("seconds", 5))):
                    out.append(Finding("thermal_hotspot", f"thermal:{z.id}", zone_id=z.id, zone_name=z.name,
                                       detail=f"{st.temp_c:.0f} °C (limit {limit:.0f} °C)"))
        return out

    # ================================================================ zones
    def _zones(self, ctx, person_zones):
        out = []
        by_zone: dict[str, list] = {}
        for t in ctx.persons:
            for z in person_zones.get(t.id, []):
                by_zone.setdefault(z.id, []).append(t)
        for z in ctx.zones:
            if z.is_line:
                continue
            people = by_zone.get(z.id, [])
            st = ctx.analytics.state(z.id)
            motion = st.motion if st else 0.0
            sev = z.severity
            for t in people:
                if not t.confirmed:
                    continue
                static = is_static_person(t, ctx.now)
                k = None
                if static and z.kind in ("restricted", "danger", "vehicle_only"):
                    k = None            # never moved in 10 min: dummy / poster, not a person
                elif z.kind == "restricted":
                    k = "intrusion"
                elif z.kind == "danger":
                    if not z.param("only_when_moving", False) or motion > float(z.param("motion_threshold", 0.02)):
                        k = "danger_zone"
                elif z.kind == "crane":
                    if motion > float(z.param("motion_threshold", 0.015)):
                        k = "under_load"
                elif z.kind == "conveyor" and z.param("person_alarm", True):
                    k = "conveyor_person"
                elif z.kind == "vehicle_only":
                    k = "person_in_vehicle_lane"
                if k:
                    key = f"{k}:{z.id}:{t.id}"
                    if self.p.held(key, True, ctx.now, float(z.param("grace_seconds", 1.0))):
                        out.append(Finding(k, key, box=t.box, zone_id=z.id, zone_name=z.name,
                                           track_id=t.id, conf=t.score, severity=sev))
                dwell = float(z.param("dwell_seconds", 0) or 0)
                if dwell > 0 and not static:
                    key = f"loiter:{z.id}:{t.id}"
                    if self.p.held(key, True, ctx.now, dwell):
                        out.append(Finding("loitering", key, box=t.box, zone_id=z.id, zone_name=z.name,
                                           track_id=t.id, detail=f"> {dwell:.0f} s"))
            mx = int(z.param("max_people", 0) or 0)
            n_conf = sum(1 for p in people if p.confirmed)      # a 1-frame flicker is not a person
            if mx > 0 and self.p.held(f"crowd:{z.id}", n_conf > mx, ctx.now, 5.0):
                out.append(Finding("crowding", f"crowd:{z.id}", zone_id=z.id, zone_name=z.name,
                                   detail=f"{n_conf} people (limit {mx})"))
            lone = float(z.param("lone_worker_minutes", 0) or 0)
            if lone > 0:
                n = sum(1 for t in people if t.confirmed)
                lk = f"lone:{z.id}"
                if n == 1:
                    self._lone_ok[lk] = ctx.now
                # tolerate short detection gaps / id switches over a timer of several minutes
                alone = n <= 1 and ctx.now - self._lone_ok.get(lk, -1e9) < 5.0
            if lone > 0 and self.p.held(f"lone:{z.id}", alone, ctx.now, lone * 60):
                out.append(Finding("lone_worker", f"lone:{z.id}", box=people[0].box if people else None,
                                   zone_id=z.id, zone_name=z.name, detail=f"alone > {lone:.0f} min"))
        return out

    # ================================================================ behaviour
    def _behaviour(self, ctx, person_zones):
        out = []
        s = ctx.settings
        down_s = float(s["man_down_seconds"])
        for t in ctx.persons:
            if not t.confirmed:
                continue
            kp = t.attrs.get("kp")
            kp_fresh = kp is not None and ctx.now - t.attrs.get("kp_t", 0) < 2.0
            # ---- man down / fall
            lying = _is_lying(t, kp if kp_fresh else None)
            hist = t.attrs.setdefault("h_hist", deque(maxlen=40))
            hist.append((ctx.now, t.height))
            key = f"down:{t.id}"
            if lying and t.attrs.get("lying_since") is None:
                t.attrs["lying_since"] = ctx.now
                older = [h for (tt, h) in hist if ctx.now - 3.0 <= tt <= ctx.now - 1.0]
                t.attrs["fell"] = bool(older and t.height < 0.6 * max(older))
            elif not lying:
                t.attrs["lying_since"] = None
            # "still right now"; Persistence measures how long (track history is only ~90 frames)
            still = t.stationary_for(ctx.now, 0.25) >= min(2.0, down_s * 0.7)
            if self.p.held(key, lying and still, ctx.now, down_s):
                out.append(Finding("man_down", key, box=t.box, track_id=t.id, conf=t.score,
                                   detail="fall detected, then no movement" if t.attrs.get("fell")
                                   else f"lying still > {down_s:.0f} s"))
            zs = person_zones.get(t.id, [])
            ns_zone = next((z for z in zs if z.kind == "no_smoking"), None)
            if kp_fresh:
                # ---- SOS: both wrists above the head
                sos = _ok(kp, "l_wrist", "r_wrist", "nose") and kp[KP["l_wrist"], 1] < kp[KP["nose"], 1] \
                    and kp[KP["r_wrist"], 1] < kp[KP["nose"], 1]
                if self.p.held(f"sos:{t.id}", bool(sos), ctx.now, 3.0):
                    out.append(Finding("sos", f"sos:{t.id}", box=t.box, track_id=t.id))
            if ns_zone is not None:
                # ---- phone: phone detected near the head / hands, or wrist held at the ear
                phone = any(_phone_on_person(pb, t.box) for pb, _sc in ctx.phones)
                if not phone and kp_fresh:
                    for wr, ear in (("l_wrist", "l_ear"), ("r_wrist", "r_ear"), ("l_wrist", "r_ear"),
                                    ("r_wrist", "l_ear")):
                        if _ok(kp, wr, ear) and dist(kp[KP[wr], :2], kp[KP[ear], :2]) < 0.1 * t.height:
                            phone = True
                if ns_zone.param("phone", True) and self.p.held(f"phone:{t.id}", phone, ctx.now, 4.0):
                    out.append(Finding("phone_use", f"phone:{t.id}", box=t.box, track_id=t.id,
                                       zone_id=ns_zone.id, zone_name=ns_zone.name))
                # ---- smoking: repeated hand-to-mouth gesture
                if kp_fresh and ns_zone.param("smoking", True):
                    near = any(_ok(kp, wr, "nose") and dist(kp[KP[wr], :2], kp[KP["nose"], :2]) < 0.07 * t.height
                               for wr in ("l_wrist", "r_wrist"))
                    g = t.attrs.setdefault("mouth", deque(maxlen=20))
                    if near and (not g or ctx.now - g[-1] > 2.0):
                        g.append(ctx.now)
                    n = sum(1 for x in g if ctx.now - x < 45)
                    if n >= 3:
                        key = f"smoke_g:{t.id}"
                        out.append(Finding("smoking", key, box=t.box, track_id=t.id, zone_id=ns_zone.id,
                                           zone_name=ns_zone.name, detail="repeated hand-to-mouth gesture"))
                        g.clear()
            # ---- running
            if t.height > 80 and len(t.history) > 8:
                if self.p.held(f"run:{t.id}", t.body_speed(1.0) > 1.6, ctx.now, 1.5):
                    out.append(Finding("running", f"run:{t.id}", box=t.box, track_id=t.id))
        return out

    # ================================================================ vehicles
    def _vehicles(self, ctx):
        out = []
        for v in ctx.vehicles:
            if not v.confirmed:
                continue
            sp, vx, vy = v.speed_px(1.0)
            moving = sp > 0.12 * max(v.height, 1.0)
            danger = expand(v.box, 0.35, 0.15)
            for p in ctx.persons:
                if not p.confirmed:
                    continue
                # driver / person in the cabin: inside the vehicle box AND feet clearly above its ground
                # line. A pedestrian walking beside a truck (side view) has the feet on the ground line.
                if _inside_frac(p.box, v.box) > 0.6 and p.box[3] < v.box[3] - 0.15 * max(v.height, 1.0):
                    continue
                fx, fy = foot(p.box)
                near = danger[0] <= fx <= danger[2] and danger[1] <= fy <= danger[3]
                key = f"prox:{v.id}:{p.id}"
                if self.p.held(key, near and moving, ctx.now, 0.4):
                    out.append(Finding("vehicle_proximity", key, box=_union(p.box, v.box), track_id=p.id,
                                       detail=f"{v.cls} #{v.id} moving"))
            for z in ctx.zones:
                if z.is_line or not self._inside(v, z, ctx.w, ctx.h):
                    continue
                if z.kind == "pedestrian_only":
                    key = f"walkway:{z.id}:{v.id}"
                    if self.p.held(key, True, ctx.now, 1.0):
                        out.append(Finding("vehicle_in_walkway", key, box=v.box, zone_id=z.id, zone_name=z.name,
                                           track_id=v.id, detail=v.cls))
                elif z.kind == "no_parking":
                    lim = float(z.param("stationary_seconds", 120))
                    pk = f"park:{z.id}:{v.id}"
                    if self.p.held(pk, v.stationary_for(ctx.now, 0.1) >= 2.0, ctx.now, lim):
                        out.append(Finding("illegal_parking", pk, box=v.box, zone_id=z.id,
                                           zone_name=z.name, track_id=v.id, detail=f"> {lim:.0f} s"))
                elif z.kind == "traffic":
                    mpp = float(z.param("meters_per_pixel", 0.0) or 0.0)
                    if mpp > 0:
                        kmh = sp * mpp * 3.6
                        lim = float(z.param("speed_limit_kmh", 10.0))
                        key = f"speed:{z.id}:{v.id}"
                        if self.p.held(key, kmh > lim, ctx.now, 1.5):
                            out.append(Finding("overspeed", key, box=v.box, zone_id=z.id, zone_name=z.name,
                                               track_id=v.id, detail=f"{kmh:.0f} km/h (limit {lim:.0f})"))
                    ddeg = float(z.param("direction_deg", -1.0))
                    if ddeg >= 0 and moving:
                        ux, uy = math.cos(math.radians(ddeg)), math.sin(math.radians(ddeg))
                        wrong = (vx * ux + vy * uy) < -0.5 * sp
                        key = f"wrong:{z.id}:{v.id}"
                        if self.p.held(key, wrong, ctx.now, 2.0):
                            out.append(Finding("wrong_way", key, box=v.box, zone_id=z.id, zone_name=z.name,
                                               track_id=v.id))
        return out

    # ================================================================ housekeeping / process
    def _housekeeping(self, ctx):
        out = []
        for z in ctx.zones:
            st = ctx.analytics.state(z.id)
            if st is None:
                continue
            if z.kind in ("keep_clear", "equipment_spot"):
                lim = float(z.param("static_minutes", 3.0)) * 60
                frac = float(z.param("change_fraction", 0.25))
                kind = "obstruction" if z.kind == "keep_clear" else "equipment_missing"
                key = f"{kind}:{z.id}"
                if self.p.held(key, st.ref is not None and st.change > frac and st.motion < 0.02, ctx.now, lim):
                    out.append(Finding(kind, key, zone_id=z.id, zone_name=z.name, conf=min(1.0, st.change),
                                       detail=f"{st.change:.0%} of the area changed"))
            elif z.kind == "conveyor":
                lim = float(z.param("stopped_seconds", 30))
                stopped = st.baseline > 0.02 and st.motion < 0.25 * st.baseline
                key = f"conv:{z.id}"
                if self.p.held(key, stopped, ctx.now, lim):
                    out.append(Finding("conveyor_stopped", key, zone_id=z.id, zone_name=z.name,
                                       detail=f"no belt motion for {lim:.0f} s"))
        for o in ctx.objects:
            if not o.confirmed:
                continue
            alone = all(dist(foot(p.box), foot(o.box)) > 3 * max(o.height, 40) for p in ctx.persons)
            if self.p.held(f"obj:{o.id}", o.stationary_for(ctx.now, 0.2) >= 2.0 and alone, ctx.now, 300):
                out.append(Finding("abandoned_object", f"obj:{o.id}", box=o.box, track_id=o.id, detail=o.cls))
        return out

    # ================================================================ lines
    def _lines(self, ctx):
        out = []
        lines = [z for z in ctx.zones if z.is_line and len(z.points) >= 2]
        if not lines:
            return out
        for z in lines:
            a, b = z.pixels(ctx.w, ctx.h)[:2]
            cnt = self.counters.setdefault(z.id, {"in": 0, "out": 0})
            for t in ctx.persons:
                if not t.confirmed:           # a 2-hit flicker track must not trip a line or count
                    continue
                if len(t.history) < 2:
                    continue
                p0, p1 = t.history[-2][1:3], t.history[-1][1:3]
                if not segments_cross(p0, p1, a, b):
                    continue
                if (z.id, t.id) in self._crossed and ctx.now - self._crossed[(z.id, t.id)] < 2.0:
                    continue
                self._crossed[(z.id, t.id)] = ctx.now
                direction = side_of_line(p1, a, b)
                if z.kind == "gate":
                    cnt["in" if direction > 0 else "out"] += 1
                elif z.kind == "tripwire":
                    want = int(z.param("direction", 0) or 0)
                    if want == 0 or want == direction:
                        out.append(Finding("tripwire", f"trip:{z.id}:{t.id}", box=t.box, zone_id=z.id,
                                           zone_name=z.name, track_id=t.id, severity=z.severity))
        return out


# ---------------------------------------------------------------- pose helpers

def _ok(kp, *names, thr: float = 0.3) -> bool:
    return all(kp[KP[n], 2] >= thr for n in names)


def _is_lying(t, kp) -> bool:
    if kp is not None and _ok(kp, "l_shoulder", "r_shoulder", "l_hip", "r_hip"):
        sh = (kp[KP["l_shoulder"], :2] + kp[KP["r_shoulder"], :2]) / 2
        hp = (kp[KP["l_hip"], :2] + kp[KP["r_hip"], :2]) / 2
        dx, dy = float(hp[0] - sh[0]), float(hp[1] - sh[1])
        ang = math.degrees(math.atan2(abs(dx), abs(dy) + 1e-6))     # 0 = upright
        return ang > 60
    w, h = t.box[2] - t.box[0], t.box[3] - t.box[1]
    return w > 1.25 * h


def _phone_on_person(pb, box) -> bool:
    cx, cy = (pb[0] + pb[2]) / 2, (pb[1] + pb[3]) / 2
    x1, y1, x2, y2 = box
    return x1 - 0.1 * (x2 - x1) <= cx <= x2 + 0.1 * (x2 - x1) and y1 <= cy <= y1 + 0.6 * (y2 - y1)


def _inside_frac(inner, outer) -> float:
    x1, y1 = max(inner[0], outer[0]), max(inner[1], outer[1])
    x2, y2 = min(inner[2], outer[2]), min(inner[3], outer[3])
    inter = max(0.0, x2 - x1) * max(0.0, y2 - y1)
    area = max(1e-6, (inner[2] - inner[0]) * (inner[3] - inner[1]))
    return inter / area


def _union(a, b):
    return (min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3]))


def label(etype: str) -> str:
    return EVENT_TYPES.get(etype, (etype, "", ""))[0]


def category(etype: str) -> str:
    return EVENT_TYPES.get(etype, ("", "", "Other"))[2]


def default_severity(etype: str) -> str:
    return EVENT_TYPES.get(etype, ("", "medium", ""))[1]


