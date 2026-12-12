"""The processing pipeline (one thread per camera).

    source.latest() --> scheduler --> detector (persons, vehicles, objects, phones) --> tracker
                                 \--> PPE (model or basic colour analysis) on tracked persons
                                 \--> fire / smoke / hot-spot analyser
                                 \--> pose (RTMPose) on the largest persons
                                 \--> pixel analytics + camera health
                       --> rule engine --> EventManager (evidence, alarm, audit)

Each stage runs at its own rate (Settings: *_fps) so the PC stays responsive.
The newest results are published as an immutable snapshot (`result`) that the
UI reads to draw overlays.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass, field

import cv2
import numpy as np

from . import ppe as ppe_mod
from .analytics import SceneAnalytics
from .fire import FireAnalyzer
from .geometry import poly_mask
from .rules import OBJECTS, VEHICLES, Ctx, RuleEngine
from .runtime import PoseEstimator, Registry, YoloxDetector
from .tracker import Tracker

log = logging.getLogger(__name__)


@dataclass
class TrackView:
    id: int
    cls: str
    box: tuple
    ppe: dict                 # item -> True / False / None
    zones: list
    kp: np.ndarray | None
    violating: bool


@dataclass
class Result:
    ts: float = 0.0
    seq: int = 0
    shape: tuple = (0, 0)
    tracks: list = field(default_factory=list)
    fire: list = field(default_factory=list)
    health: dict = field(default_factory=dict)
    occupancy: dict = field(default_factory=dict)
    counters: dict = field(default_factory=dict)
    timings: dict = field(default_factory=dict)
    fps: float = 0.0
    persons: int = 0
    vehicles: int = 0


DEGRADED_KEYS = ("camera_covered", "camera_blur", "camera_dark", "camera_glare")


def _is_infrared(frame: np.ndarray) -> bool:
    """Night / IR mode: the camera delivers a (near) grey image - colour rules must not run."""
    small = cv2.resize(frame, (64, 36), interpolation=cv2.INTER_AREA)
    sat = cv2.cvtColor(small, cv2.COLOR_BGR2HSV)[..., 1]
    return float(sat.mean()) < 12.0


def _area(b) -> float:
    return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1])


def _inside_frac(inner, outer) -> float:
    x1, y1 = max(inner[0], outer[0]), max(inner[1], outer[1])
    x2, y2 = min(inner[2], outer[2]), min(inner[3], outer[3])
    area = max(1e-6, (inner[2] - inner[0]) * (inner[3] - inner[1]))
    return max(0.0, x2 - x1) * max(0.0, y2 - y1) / area


class HogPersonDetector:
    """Fallback when no detector model is bundled: OpenCV HOG (ships with OpenCV)."""

    def __init__(self):
        self.hog = cv2.HOGDescriptor()
        self.hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())
        self.ms = 0.0

    def __call__(self, bgr, conf=0.3, wanted=None):
        t0 = time.perf_counter()
        h, w = bgr.shape[:2]
        s = 640.0 / w if w > 640 else 1.0
        img = cv2.resize(bgr, (int(w * s), int(h * s))) if s != 1.0 else bgr
        rects, weights = self.hog.detectMultiScale(img, winStride=(8, 8), padding=(8, 8), scale=1.05)
        out = []
        for (x, y, rw, rh), wt in zip(rects, np.array(weights).reshape(-1)):
            score = float(min(0.99, 0.3 + float(wt) / 3.0))
            if score >= conf:
                out.append(((x / s, y / s, (x + rw) / s, (y + rh) / s), score, "person"))
        self.ms = (time.perf_counter() - t0) * 1000
        return out


class Engine(threading.Thread):
    def __init__(self, settings, source, zones, events):
        super().__init__(daemon=True, name="Engine")
        self.s, self.src, self.zones, self.events = settings, source, zones, events
        self._stop_evt = threading.Event()
        self.registry: Registry | None = None
        self.detector = None
        self.ppe_model = None
        self.fire_model = None
        self.pose = None
        self.mode: dict[str, str] = {}
        self.problems: list[str] = []
        self.fault = ""                    # last frame-loop error while detection keeps failing ("" = OK)
        self.tracker = Tracker(high=0.5, low=0.25)
        self.fire = FireAnalyzer()
        self.analytics = SceneAnalytics()
        self.rules = RuleEngine()
        self.result = Result()
        self._last = {"det": 0.0, "ppe": 0.0, "fire": 0.0, "pose": 0.0, "ana": 0.0}
        self._fire_regions: list = []
        self._phones: list = []
        self._seq = -1
        self._ex_key = None
        self._ex_mask = None
        self._loop_times: deque = deque(maxlen=30)
        self.ready = threading.Event()
        self.paused = False
        self.stats_lock = threading.Lock()
        self.observed_person_s = 0.0          # for PPE compliance %
        self.violation_person_s = 0.0
        self.ir_mode = False
        self._reset_req = False

    # ------------------------------------------------------------ models
    def _load_models(self):
        try:
            self.registry = Registry(self.s["inference_device"])
            self.problems = list(self.registry.problems)
        except Exception as e:
            log.exception("model registry failed")
            self.problems = [f"AI runtime unavailable: {e}"]
            self.registry = None
        reg = self.registry

        def load(name, factory):
            if reg is None or not reg.has(name):
                return None
            try:
                return factory(reg, name)
            except Exception as e:
                log.exception("loading %s failed", name)
                self.problems.append(f"{name}: could not load ({e})")
                return None

        self.detector = load("detector", YoloxDetector)
        self.ppe_model = load("ppe", YoloxDetector)
        self.fire_model = load("fire", YoloxDetector)
        self.pose = load("pose", PoseEstimator)
        if self.detector is None:
            self.detector = HogPersonDetector()
            self.mode["detector"] = "basic (OpenCV HOG - people only)"
        else:
            self.mode["detector"] = f"AI ({reg.models['detector'].spec.get('title', 'YOLOX')})"
        self.mode["ppe"] = "AI model" if self.ppe_model else "basic (helmet + vest colour analysis)"
        self.mode["fire"] = ("AI model + colour/flicker" if self.fire_model else "colour / flicker analysis")
        self.mode["pose"] = "AI (RTMPose)" if self.pose else "off (box shape only)"
        self.mode["device"] = ", ".join(reg.providers) if reg else "-"
        self.ready.set()

    def ppe_coverage(self) -> dict[str, str]:
        """item -> "direct" | "absence" | "basic" for every PPE item this build can really check.
        "absence" items are only included while ppe_infer_missing is on - without a negative class
        they could otherwise never raise a "missing" alarm."""
        if self.ppe_model is None:
            return {i: "basic" for i in ppe_mod.BASIC_ITEMS}
        cov = ppe_mod.coverage(self.ppe_model.classes)
        if not self.s["ppe_infer_missing"]:
            cov = {i: k for i, k in cov.items() if k == "direct"}
        return cov

    def ppe_checkable(self) -> set[str]:
        return set(self.ppe_coverage())

    # ------------------------------------------------------------ loop
    def run(self):
        try:
            self._load_models()
        except Exception as e:                 # never end the thread: fallbacks (HOG, colour) still work
            log.exception("model loading failed")
            self.problems = [f"AI models could not be loaded: {e}"]
        fails = 0
        while not self._stop_evt.is_set():
            # the WHOLE loop body is guarded: an exception anywhere would otherwise end the engine
            # thread for good while the Live tab keeps showing video - monitoring would look normal
            try:
                if self.paused:
                    self._stop_evt.wait(0.2)
                    continue
                frame, ts, seq = self.src.latest()
                now = time.time()
                self._clock_guard(now)
                if frame is None or seq == self._seq:
                    if not self.src.signal_ok():
                        self._signal_lost(now)
                    self._stop_evt.wait(0.02)
                    continue
                self._seq = seq
                t0 = time.perf_counter()
                self._step(frame, now, seq)
                fails = 0
                self.fault = ""
                self._loop_times.append(time.perf_counter() - t0)
                period = 1.0 / max(1.0, float(self.s["detector_fps"]))
                self._stop_evt.wait(max(0.0, period - (time.perf_counter() - t0)))
            except Exception as e:
                fails += 1
                log.exception("pipeline step failed (%d in a row)", fails)
                self.fault = f"{type(e).__name__}: {str(e)[:120]}"
                if fails == 20:                # about 10 s of nothing but errors: raise an alarm once
                    self._engine_fault()
                self._stop_evt.wait(0.5)

    def _engine_fault(self):
        try:
            from .rules import Finding
            self.events.submit([Finding("engine_fault", "engine_fault",
                                        detail=f"detection is not running - {self.fault}"[:200])],
                               None, time.time())
        except Exception:
            log.exception("could not raise the engine-fault alarm")

    def _clock_guard(self, now):
        """Wall time is used (events, schedules), so a clock set BACKWARDS would make every
        'now - last' negative: stages stop running, rule timers stall and lost tracks never age out.
        On a backward jump all timing state is reset - detection restarts at once."""
        prev = getattr(self, "_prev_now", None)
        self._prev_now = now
        if prev is None or now >= prev - 1.0:
            return
        log.warning("system clock went back %.0f s - resetting tracker and rule timers", prev - now)
        self._last = dict.fromkeys(self._last, 0.0)
        self.tracker = Tracker(high=0.5, low=0.25)
        self.rules.p = type(self.rules.p)()
        self.rules.fire_votes.clear()
        self.rules.smoke_votes.clear()
        self.rules._gc_at = 0.0               # left in the future, garbage collection would stop
        self.rules._lone_ok.clear()           # left in the future, an empty zone would count as "alone"
        self.rules._crossed.clear()
        self._glare_since = None

    def _signal_lost(self, now):
        if now - self._last.get("lost", 0) < 1.0:
            return
        self._last["lost"] = now
        ctx = Ctx(now=now, w=1, h=1, persons=[], vehicles=[], objects=[], phones=[], fire=[], health={},
                  signal_ok=False, zones=[], analytics=self.analytics, settings=self.s)
        self.events.submit(self.rules.evaluate(ctx), None, now)

    def _due(self, key, fps_key, now) -> bool:
        fps = max(0.1, float(self.s[fps_key]))
        if now - self._last[key] >= 1.0 / fps:
            self._last[key] = now
            return True
        return False

    def _exclusion(self, shape, now=None):
        # a hot-process zone only hides fire while its schedule is active (outside the shift a flame there is real)
        hot = [z for z in self.zones.zones if z.kind == "hot_process" and z.active_now(now)
               and z.param("exclude_fire", True) and len(z.points) >= 3]
        key = (self.zones.version, shape, tuple(z.id for z in hot))
        if key != self._ex_key:
            self._ex_key = key
            h, w = shape[:2]
            self._ex_mask = poly_mask(shape, [z.pixels(w, h) for z in hot]) if hot else None
        return self._ex_mask

    def _step(self, frame, now, seq):
        s = self.s
        if self._reset_req:
            self._do_reset()
        h, w = frame.shape[:2]
        timings = {}
        # ---------------- detection + tracking
        wanted = {"person"} | (VEHICLES if s["detect_vehicles"] else set()) | OBJECTS | {"cell phone"}
        dets = self.detector(frame, conf=0.25, wanted=wanted)
        timings["detector"] = self.detector.ms
        pconf, vconf = float(s["person_conf"]), float(s["vehicle_conf"])
        track_in = []
        self._phones = []
        for box, score, cls in dets:
            if cls == "cell phone":
                if score >= 0.35:
                    self._phones.append((box, score))
                continue
            if cls == "person" and score < pconf * 0.55:
                continue
            if cls in VEHICLES and score < vconf * 0.55:
                continue
            if cls in VEHICLES:
                score = score / max(vconf, 1e-3) * 0.5     # normalise to the tracker's 0.5 threshold
            elif cls == "person":
                score = score / max(pconf, 1e-3) * 0.5
            track_in.append((box, min(score, 1.0), cls))
        tracks = self.tracker.update(track_in, now)
        persons = [t for t in tracks if t.cls == "person"]
        vehicles = [t for t in tracks if t.cls in VEHICLES]
        objects = [t for t in tracks if t.cls in OBJECTS]
        self._mark_movement(persons)
        health = self.analytics.health.status or {}
        degraded = bool(s["quality_gate"]) and any(health.get(k) for k in DEGRADED_KEYS)
        # Fire gate is narrower: a big fire itself saturates the image (glare) and a night fire sits in a
        # dark frame - so "dark" never hides fire, and glare only once it has lasted 10 s (sun / lamp)
        if health.get("camera_glare"):
            self._glare_since = getattr(self, "_glare_since", None) or now
        else:
            self._glare_since = None
        fire_degraded = bool(s["quality_gate"]) and (
            any(health.get(k) for k in ("camera_covered", "camera_blur"))
            or (self._glare_since is not None and now - self._glare_since >= 10.0))

        # ---------------- PPE
        if s["detect_ppe"] and persons and self._due("ppe", "ppe_fps", now):
            t1 = time.perf_counter()
            if self.ppe_model is not None:
                pd = self.ppe_model(frame, conf=float(s["ppe_conf"]))
                absent = [i for i, k in self.ppe_coverage().items() if k == "absence"]
                # an infrared night image hides colours / reflective strips - only direct detections count
                obs = ppe_mod.from_model(persons, pd, () if self.ir_mode else absent, frame.shape)
            else:
                # colour checks are meaningless on an infrared (night, grey) image
                obs = {} if self.ir_mode else ppe_mod.basic(frame, persons)
            for t in persons:
                store = t.attrs.setdefault("ppe_obs", {})
                for item, (wearing, conf) in obs.get(t.id, {}).items():
                    store.setdefault(item, deque(maxlen=24)).append((now, bool(wearing), float(conf)))
            timings["ppe"] = (time.perf_counter() - t1) * 1000

        fire_fresh = False
        # ---------------- fire / smoke / hot spot
        if (s["detect_fire"] or s["detect_smoke"]) and self._due("fire", "fire_fps", now):
            t1 = time.perf_counter()
            md = self.fire_model(frame, conf=float(s["fire_conf"])) if self.fire_model is not None else None
            self._fire_regions = self.fire.analyze(frame, self._exclusion(frame.shape, now), md,
                                                   smoke=bool(s["detect_smoke"]))
            self._fire_regions = self._filter_fire(self._fire_regions, persons, vehicles, fire_degraded)
            fire_fresh = True
            timings["fire"] = (time.perf_counter() - t1) * 1000

        # ---------------- pose
        if self.pose is not None and s["detect_pose"] and persons and self._due("pose", "pose_fps", now):
            t1 = time.perf_counter()
            for t in sorted([p for p in persons if p.confirmed and p.height >= 60],
                            key=lambda p: -p.height)[:6]:
                try:
                    t.attrs["kp"] = self.pose(frame, t.box)
                    t.attrs["kp_t"] = now
                except Exception:
                    log.exception("pose failed")
                    break
            timings["pose"] = (time.perf_counter() - t1) * 1000

        # ---------------- pixel analytics + camera health
        if self._due("ana", "analytics_fps", now):
            t1 = time.perf_counter()
            self.analytics.update(frame, [z for z in self.zones.zones if z.enabled],
                                  [p.box for p in persons], [v.box for v in vehicles])
            self.ir_mode = _is_infrared(frame)
            timings["analytics"] = (time.perf_counter() - t1) * 1000

        # ---------------- rules -> events
        active = [z for z in self.zones.zones if z.active_now(now)]
        ctx = Ctx(now=now, w=w, h=h, persons=persons, vehicles=vehicles, objects=objects, phones=self._phones,
                  fire=self._fire_regions, health=self.analytics.health.status, signal_ok=True, zones=active,
                  analytics=self.analytics, settings=s, ppe_checkable=self.ppe_checkable(),
                  pose_enabled=self.pose is not None and bool(s["detect_pose"]), fire_fresh=fire_fresh,
                  degraded=degraded)
        findings = self.rules.evaluate(ctx)
        violating_ids = {f.track_id for f in findings if f.track_id is not None}
        violating_ids |= {tid for tid, _ in self.events.active_tracks()}
        if findings:
            self.events.submit(findings, frame, now)

        # ---------------- compliance statistics
        dt = 1.0 / max(1.0, float(s["detector_fps"]))
        with self.stats_lock:
            for t in persons:
                if t.confirmed and t.attrs.get("ppe_status"):
                    self.observed_person_s += dt
                    if any(v is False for v in t.attrs["ppe_status"].values()):
                        self.violation_person_s += dt

        # ---------------- publish
        loop = np.mean(self._loop_times) if self._loop_times else 0.0
        self.result = Result(
            ts=now, seq=seq, shape=(h, w),
            tracks=[TrackView(t.id, t.cls, t.box, dict(t.attrs.get("ppe_status", {})), list(t.attrs.get("zones", [])),
                              t.attrs.get("kp") if now - t.attrs.get("kp_t", 0) < 1.5 else None,
                              t.id in violating_ids)
                    for t in tracks if t.confirmed],
            fire=list(self._fire_regions), health=dict(self.analytics.health.status),
            occupancy=dict(self.rules.occupancy), counters={k: dict(v) for k, v in self.rules.counters.items()},
            timings=timings, fps=(1.0 / loop) if loop > 0 else 0.0,
            persons=sum(1 for t in persons if t.confirmed), vehicles=sum(1 for t in vehicles if t.confirmed))

    def _mark_movement(self, persons):
        """Remember where each person first appeared; a track that never moves is a dummy / poster."""
        on = bool(self.s["ignore_static_persons"])
        for t in persons:
            a = t.attrs
            fx, fy = (t.box[0] + t.box[2]) / 2, t.box[3]
            if not on:
                a["moved"] = True
            elif "anchor" not in a:
                a["anchor"] = (fx, fy)
                a["moved"] = False
            elif not a["moved"]:
                ax, ay = a["anchor"]
                tol = 0.5 * max(t.height, 20.0)
                if abs(fx - ax) > tol or abs(fy - ay) > tol:
                    a["moved"] = True

    def _filter_fire(self, regions, persons, vehicles, degraded):
        """Drop colour-only flame / hot-spot regions that are really an orange suit, a beacon
        or a headlight (they sit on a tracked person or vehicle), and all colour-only regions
        on a degraded image (glare looks like flame). Model detections are kept."""
        out = []
        boxes = [t.box for t in persons + vehicles if t.confirmed]
        for r in regions:
            if r.source == "basic" and r.kind in ("fire", "hot_spot"):
                if degraded:
                    continue
                # small colour blob on a worker / vehicle; a big flame (burning person) is kept
                if self.s["fire_ignore_on_people"] and any(
                        _inside_frac(r.box, b) > 0.6 and _area(r.box) < 0.4 * _area(b) for b in boxes):
                    continue
            out.append(r)
        return out

    def take_compliance(self) -> tuple[float, float]:
        with self.stats_lock:
            out = (self.observed_person_s, self.violation_person_s)
            self.observed_person_s = self.violation_person_s = 0.0
        return out

    def reset_scene_reference(self):
        """Called from the UI thread - the reset itself runs on the engine thread (no race)."""
        self._reset_req = True

    def _do_reset(self):
        self._reset_req = False
        self.analytics.health.reset_reference()
        for z in self.zones.zones:
            self.analytics.reset_zone(z.id)

    def stop(self):
        self._stop_evt.set()
