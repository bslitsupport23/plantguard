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

    def ppe_checkable(self) -> set[str]:
        if self.ppe_model is None:
            return set(ppe_mod.BASIC_ITEMS)
        items = set()
        for c in self.ppe_model.classes:
            m = ppe_mod.CLASS_MAP.get(c) or ppe_mod.CLASS_MAP.get(c.lower())
            if m:
                items.add(m[0])
        return items

    # ------------------------------------------------------------ loop
    def run(self):
        self._load_models()
        while not self._stop_evt.is_set():
            if self.paused:
                self._stop_evt.wait(0.2)
                continue
            frame, ts, seq = self.src.latest()
            now = time.time()
            if frame is None or seq == self._seq:
                if not self.src.signal_ok():
                    self._signal_lost(now)
                self._stop_evt.wait(0.02)
                continue
            self._seq = seq
            t0 = time.perf_counter()
            try:
                self._step(frame, now, seq)
            except Exception:
                log.exception("pipeline step failed")
                self._stop_evt.wait(0.5)
            self._loop_times.append(time.perf_counter() - t0)
            period = 1.0 / max(1.0, float(self.s["detector_fps"]))
            self._stop_evt.wait(max(0.0, period - (time.perf_counter() - t0)))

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

    def _exclusion(self, shape):
        hot = [z for z in self.zones.zones if z.kind == "hot_process" and z.enabled
               and z.param("exclude_fire", True) and len(z.points) >= 3]
        key = (self.zones.version, shape)
        if key != self._ex_key:
            self._ex_key = key
            h, w = shape[:2]
            self._ex_mask = poly_mask(shape, [z.pixels(w, h) for z in hot]) if hot else None
        return self._ex_mask

    def _step(self, frame, now, seq):
        s = self.s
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

        # ---------------- PPE
        if s["detect_ppe"] and persons and self._due("ppe", "ppe_fps", now):
            t1 = time.perf_counter()
            if self.ppe_model is not None:
                pd = self.ppe_model(frame, conf=float(s["ppe_conf"]))
                obs = ppe_mod.from_model(persons, pd)
            else:
                obs = ppe_mod.basic(frame, persons)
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
            self._fire_regions = self.fire.analyze(frame, self._exclusion(frame.shape), md,
                                                   smoke=bool(s["detect_smoke"]))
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
            timings["analytics"] = (time.perf_counter() - t1) * 1000

        # ---------------- rules -> events
        active = [z for z in self.zones.zones if z.active_now(now)]
        ctx = Ctx(now=now, w=w, h=h, persons=persons, vehicles=vehicles, objects=objects, phones=self._phones,
                  fire=self._fire_regions, health=self.analytics.health.status, signal_ok=True, zones=active,
                  analytics=self.analytics, settings=s, ppe_checkable=self.ppe_checkable(),
                  pose_enabled=self.pose is not None and bool(s["detect_pose"]), fire_fresh=fire_fresh)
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

    def take_compliance(self) -> tuple[float, float]:
        with self.stats_lock:
            out = (self.observed_person_s, self.violation_person_s)
            self.observed_person_s = self.violation_person_s = 0.0
        return out

    def reset_scene_reference(self):
        self.analytics.health.reset_reference()
        for z in self.zones.zones:
            self.analytics.reset_zone(z.id)

    def stop(self):
        self._stop_evt.set()
