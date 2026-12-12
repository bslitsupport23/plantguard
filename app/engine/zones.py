"""Zones, lines and their rules.

A zone is a polygon (or a 2-point line for tripwires / counting gates) drawn
on the camera image. Coordinates are stored normalised (0..1) so zones keep
working when the stream resolution changes. The zone file is encrypted with
the vault key (it reveals the plant layout).
"""
from __future__ import annotations

import json
import logging
import math
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..security import crypto

log = logging.getLogger(__name__)
KIND_FILE = "zones"

PPE_ITEMS = {
    "helmet": "Helmet / hard hat",
    "vest": "High-vis vest / jacket",
    "goggles": "Safety goggles",
    "face_shield": "Face shield",
    "gloves": "Safety gloves",
    "mask": "Mask / respirator",
    "ear_protection": "Ear muffs / plugs",
    "fire_suit": "Aluminised fire-proximity suit",
    "harness": "Safety harness",
    "safety_shoes": "Safety shoes",
}

# kind -> metadata. "params" are the defaults shown in the zone editor.
KINDS: dict[str, dict] = {
    "work_area": {
        "label": "Work area (PPE + occupancy)", "color": "#3b82f6", "line": False,
        "ppe": ["helmet", "vest"],
        "params": {"max_people": 0, "lone_worker_minutes": 0, "dwell_seconds": 0},
        "help": "Checks PPE for everyone inside. Optional: crowd limit, lone-worker timer, loitering timer."},
    "restricted": {
        "label": "Restricted / no-entry", "color": "#ef4444", "line": False, "ppe": [],
        "params": {"grace_seconds": 1.5},
        "help": "Any person inside raises an intrusion alarm (optionally only in the schedule)."},
    "danger": {
        "label": "Danger zone (machine / hot / moving parts)", "color": "#dc2626", "line": False, "ppe": [],
        "params": {"grace_seconds": 1.0, "only_when_moving": False, "motion_threshold": 0.02},
        "help": "Person too close to moving machinery, rolls, conveyors or hot equipment."},
    "crane": {
        "label": "Crane path / under suspended load", "color": "#f97316", "line": False, "ppe": ["helmet"],
        "params": {"motion_threshold": 0.015, "grace_seconds": 1.0},
        "help": "Person inside while something other than people moves in the zone (load travelling)."},
    "hot_process": {
        "label": "Hot process (furnace, ladle, tapping, cutting)", "color": "#f59e0b", "line": False,
        "ppe": ["helmet", "fire_suit", "face_shield", "gloves"],
        "params": {"exclude_fire": True},
        "help": "Flames and glow here are EXPECTED and never raise a fire alarm. Hot-area PPE is enforced."},
    "height": {
        "label": "Work at height", "color": "#a855f7", "line": False, "ppe": ["helmet", "harness"],
        "params": {},
        "help": "Anyone inside must wear a harness (needs the trained PPE model)."},
    "pedestrian_only": {
        "label": "Pedestrian walkway (no vehicles)", "color": "#22c55e", "line": False, "ppe": [],
        "params": {}, "help": "Forklift / loader / truck inside raises an alarm."},
    "vehicle_only": {
        "label": "Vehicle lane (no pedestrians)", "color": "#eab308", "line": False, "ppe": [],
        "params": {"grace_seconds": 2.0}, "help": "Person walking in the vehicle lane raises an alarm."},
    "traffic": {
        "label": "Traffic control (speed / wrong way)", "color": "#06b6d4", "line": False, "ppe": [],
        "params": {"speed_limit_kmh": 10.0, "meters_per_pixel": 0.0, "direction_deg": -1.0},
        "help": "Vehicle over-speed (set metres-per-pixel by calibrating) and wrong-way driving "
                "(direction: 0 = right, 90 = down, -1 = off)."},
    "no_parking": {
        "label": "No parking / emergency lane", "color": "#fb7185", "line": False, "ppe": [],
        "params": {"stationary_seconds": 120},
        "help": "Vehicle standing still inside for longer than the limit."},
    "keep_clear": {
        "label": "Keep clear (exit, extinguisher, hydrant, walkway)", "color": "#10b981", "line": False,
        "ppe": [], "params": {"static_minutes": 3.0, "change_fraction": 0.25},
        "help": "Material, spill or an object left in the area for longer than the limit."},
    "equipment_spot": {
        "label": "Equipment spot (fire extinguisher, first-aid box)", "color": "#14b8a6", "line": False,
        "ppe": [], "params": {"static_minutes": 2.0, "change_fraction": 0.35},
        "help": "The marked item is missing, moved or covered."},
    "conveyor": {
        "label": "Conveyor / belt / roll table", "color": "#8b5cf6", "line": False, "ppe": [],
        "params": {"stopped_seconds": 30, "person_alarm": True},
        "help": "Conveyor stopped or jammed (motion drops), and person on / too close to the conveyor."},
    "emission": {
        "label": "Emission watch (stack, dust, fume, steam)", "color": "#94a3b8", "line": False, "ppe": [],
        "params": {"opacity_threshold": 0.35, "seconds": 20},
        "help": "Abnormal dust, fume or steam plume makes the area hazy for longer than the limit."},
    "no_smoking": {
        "label": "No smoking / no mobile phone", "color": "#f43f5e", "line": False, "ppe": [],
        "params": {"phone": True, "smoking": True},
        "help": "Phone use or smoking gesture inside (gas, oxygen, coal and fuel areas)."},
    "thermal": {
        "label": "Thermal hot-spot (thermal camera only)", "color": "#ff2d00", "line": False, "ppe": [],
        "params": {"temp_min_c": 0.0, "temp_max_c": 500.0, "alarm_c": 120.0, "seconds": 5},
        "help": "Grey-scale thermal stream: maps pixel level to temperature and alarms above the limit."},
    "tripwire": {
        "label": "Tripwire (guard rail, barricade, fence)", "color": "#e11d48", "line": True, "ppe": [],
        "params": {"direction": 0},
        "help": "Person crossing the line (climbing a guard rail / entering past a barricade). "
                "Direction: 0 = both, 1 / -1 = one side only."},
    "gate": {
        "label": "Counting gate (entry / exit)", "color": "#0ea5e9", "line": True, "ppe": [],
        "params": {}, "help": "Counts people crossing in each direction (muster / occupancy)."},
}

SEVERITY = ("low", "medium", "high", "critical")

# allowed (min, max) per parameter; anything not listed is a count / duration >= 0
PARAM_RANGES = {
    "motion_threshold": (0.0, 1.0), "change_fraction": (0.0, 1.0), "opacity_threshold": (0.0, 1.0),
    "meters_per_pixel": (0.0, 10.0), "direction_deg": (-1.0, 360.0), "direction": (-1, 1),
    "temp_min_c": (-50.0, 2000.0), "temp_max_c": (-50.0, 2000.0), "alarm_c": (-50.0, 2000.0),
    "speed_limit_kmh": (0.0, 200.0),
}
_DEFAULT_RANGE = (0, 100000)


def param_range(key: str):
    return PARAM_RANGES.get(key, _DEFAULT_RANGE)


def clean_params(kind: str, params: dict) -> dict:
    """Coerce every known parameter to the type of its default and clamp it to its range. Unknown
    keys and values that cannot be converted (text, NaN, inf) are dropped, so the default applies.
    One bad value would otherwise raise in the rule engine on every frame and stop ALL detection."""
    defaults = KINDS.get(kind, {}).get("params", {})
    out = {}
    for key, v in dict(params or {}).items():
        key = str(key)
        if key not in defaults:
            continue
        dv = defaults[key]
        if isinstance(dv, bool):
            if isinstance(v, bool):
                out[key] = v
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        try:
            if not math.isfinite(v):          # NaN / inf
                continue
        except OverflowError:                 # an integer too big for a float (10**400 in the file)
            continue
        lo, hi = param_range(key)
        v = min(max(v, lo), hi)
        out[key] = int(round(v)) if isinstance(dv, int) else float(v)
    return out


@dataclass
class Zone:
    id: str
    name: str
    kind: str
    points: list                       # [[x, y], ...] normalised 0..1
    enabled: bool = True
    required_ppe: list = field(default_factory=list)
    params: dict = field(default_factory=dict)
    schedule: str = ""                 # "" = always, else "HH:MM-HH:MM" (may wrap midnight)
    days: str = "Mon,Tue,Wed,Thu,Fri,Sat,Sun"
    severity: str = ""                 # "" = rule default

    @classmethod
    def new(cls, kind: str, points, name: str = "") -> "Zone":
        meta = KINDS[kind]
        return cls(id=secrets.token_hex(4), name=name or meta["label"].split(" (")[0], kind=kind,
                   points=[[float(x), float(y)] for x, y in points],
                   required_ppe=list(meta["ppe"]), params=dict(meta["params"]))

    @property
    def is_line(self) -> bool:
        return KINDS.get(self.kind, {}).get("line", False)

    def param(self, key, default=None):
        if key in self.params:
            return self.params[key]
        return KINDS.get(self.kind, {}).get("params", {}).get(key, default)

    def pixels(self, w: int, h: int) -> list[tuple[float, float]]:
        return [(x * w, y * h) for x, y in self.points]

    def active_now(self, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        lt = time.localtime(now or time.time())
        day = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[lt.tm_wday]
        if self.days and day not in self.days:
            return False
        if not self.schedule:
            return True
        try:
            a, b = self.schedule.split("-")
            ah, am = (int(v) for v in a.strip().split(":"))
            bh, bm = (int(v) for v in b.strip().split(":"))
        except ValueError:
            return True
        cur = lt.tm_hour * 60 + lt.tm_min
        start, end = ah * 60 + am, bh * 60 + bm
        if start == end:                  # "00:00-00:00" / "06:00-06:00" = the whole day
            return True
        return start <= cur < end if start <= end else (cur >= start or cur < end)


def _set_aside(path: Path):
    """An unreadable file (other vault key, damage) is renamed, never overwritten by the next save."""
    try:
        import os
        os.replace(path, path.with_name(f"{path.name}.unreadable-{int(time.time())}"))
    except OSError:
        pass


class ZoneSet:
    """All zones of one camera, persisted encrypted."""

    def __init__(self, path: Path | None, kek: bytes | None):
        self.path = Path(path) if path else None
        self._kek = kek
        self.zones: list[Zone] = []
        self.version = 0
        self.load_error: str | None = None
        self.load()

    def load(self):
        if not self.path or not self.path.exists():
            return
        try:
            doc = json.loads(crypto.read_encrypted_file(self.path, self._kek, KIND_FILE).decode("utf-8"))
            self.zones = self._zones(doc, strict=False)
            self.version += 1
        except Exception as e:
            self.load_error = str(e)
            _set_aside(self.path)

    @staticmethod
    def _zone(d: dict) -> Zone:
        """Dict -> Zone with every field type-checked. One malformed zone (e.g. from an edited JSON
        import) would otherwise raise inside the rule engine on every frame and stop ALL detection."""
        if not isinstance(d, dict) or d.get("kind") not in KINDS:
            raise ValueError("unknown zone kind")
        pts = [[float(p[0]), float(p[1])] for p in (d.get("points") or [])]
        if len(pts) < 2 or any(not (-0.5 <= v <= 1.5) for p in pts for v in p):
            # no text from the file in the message: it is shown in a dialog (rich-text injection)
            raise ValueError("a zone has missing or out-of-range points")
        return Zone(id=str(d.get("id") or secrets.token_hex(4)), name=str(d.get("name", ""))[:80],
                    kind=str(d["kind"]), points=pts, enabled=bool(d.get("enabled", True)),
                    required_ppe=[str(x) for x in (d.get("required_ppe") or []) if str(x) in PPE_ITEMS],
                    params=clean_params(str(d["kind"]), d.get("params") if isinstance(d.get("params"), dict)
                                        else {}),
                    schedule=str(d.get("schedule") or ""),
                    days=str(d.get("days") or "Mon,Tue,Wed,Thu,Fri,Sat,Sun"),
                    severity=str(d.get("severity") or "") if str(d.get("severity") or "") in SEVERITY else "")

    @classmethod
    def _zones(cls, doc, strict: bool) -> list[Zone]:
        out = []
        for i, z in enumerate(doc.get("zones", []) if isinstance(doc, dict) else []):
            try:
                out.append(cls._zone(z))
            except (ValueError, TypeError, IndexError, AttributeError, OverflowError) as e:
                # the message names the zone by position only: exception texts (e.g. float('...')) can
                # carry text from the file, and the message is shown in a dialog
                if strict:
                    raise ValueError(f"zone #{i + 1} in the file is invalid ({type(e).__name__})") from None
                log.error("skipping invalid stored zone #%d: %s", i + 1, type(e).__name__)
        return out

    def save(self):
        self.version += 1
        if not self.path:
            return
        blob = json.dumps({"format": 1, "zones": [asdict(z) for z in self.zones]}).encode("utf-8")
        crypto.write_encrypted_file(self.path, self._kek, blob, KIND_FILE)   # atomic

    def to_json(self) -> str:
        return json.dumps({"format": 1, "zones": [asdict(z) for z in self.zones]}, indent=2)

    def import_json(self, text: str):
        doc = json.loads(text)
        self.zones = self._zones(doc, strict=True)       # a bad import is refused as a whole
        self.save()

    def add(self, z: Zone):
        self.zones.append(z)
        self.save()

    def remove(self, zid: str):
        self.zones = [z for z in self.zones if z.id != zid]
        self.save()

    def get(self, zid: str) -> Zone | None:
        return next((z for z in self.zones if z.id == zid), None)

    def of_kind(self, *kinds) -> list[Zone]:
        return [z for z in self.zones if z.kind in kinds]
