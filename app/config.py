"""Settings (local JSON file, integrity-protected).

settings.json contains no secrets, but changing it could weaken the app
(e.g. disable fire detection, or point the camera at an internet address). It
is therefore signed with an HMAC derived from the vault key: if someone edits
it outside the app, the change is rejected, defaults are used, and the event
is written to the audit log.
"""
from __future__ import annotations

import hmac
import json
import os
import threading
from copy import deepcopy
from pathlib import Path

from .paths import DEFAULT_RECORDINGS_DIR, SETTINGS_FILE
from .security import winapi

DEFAULTS: dict = {
    # ---- Camera source ----
    "source_type": "usb",               # usb | rtsp | file (file = replay a local video, for testing)
    "camera_index": 0,
    "camera_backend": "dshow",          # dshow | msmf | any
    "camera_width": 1280,
    "camera_height": 720,
    "camera_fps": 25,
    "rtsp_url": "",                     # rtsp://user:pass@192.168.1.64:554/Streaming/Channels/101
    "rtsp_transport": "tcp",            # tcp only by default (no inbound UDP needed)
    "require_firewall_for_rtsp": False, # strict mode: refuse the camera until the Security-tab firewall rule matches
    "replay_file": "",
    "camera_name": "Camera 1",
    "low_light_enhance": False,

    # ---- Inference ----
    "inference_device": "auto",         # auto | gpu | cpu
    "detector_fps": 8.0,                # person / vehicle detector
    "ppe_fps": 4.0,
    "fire_fps": 4.0,
    "pose_fps": 4.0,
    "analytics_fps": 2.0,               # pixel analytics: tamper, spill, opacity, conveyor
    "person_conf": 0.45,
    "vehicle_conf": 0.45,
    "ppe_conf": 0.45,
    "ppe_infer_missing": True,          # positive-only PPE classes: "not seen on a clearly visible person" = missing
    "fire_conf": 0.40,

    # ---- Detections (global on/off; per-zone rules live in the zone file) ----
    "detect_ppe": True,
    "detect_fire": True,
    "detect_smoke": True,
    "detect_pose": True,                # man-down, phone use, climbing, hands-up
    "detect_vehicles": True,
    "detect_camera_health": True,
    "detect_housekeeping": True,
    "global_ppe": "helmet,vest",        # PPE required everywhere when no zone says otherwise ("" = none)
    "man_down_seconds": 10,
    "fire_confirm_frames": 6,           # N of last M frames must agree before a fire alarm
    "violation_confirm_seconds": 3.0,   # a PPE violation must persist this long
    "alert_cooldown_seconds": 120,      # same rule + same person / zone: at most one alert per window

    # ---- False-alarm reduction ----
    "learning_enabled": True,           # remember "False alarm" / "Real alarm" feedback and suppress repeats
    "learning_strictness": 0.90,        # appearance similarity needed to call it the same false alarm
    "adaptive_sensitivity": True,       # rules with many false alarms in a zone need longer + surer evidence
    "quality_gate": True,               # no PPE / gesture / housekeeping alarms on a blurred, dark or glared image
    "ignore_static_persons": True,      # a "person" that never moves for 10 min is a poster / dummy
    "fire_ignore_on_people": True,      # colour-only "flame" on a person or vehicle (orange suit, beacon) ignored

    # ---- Evidence ----
    "recordings_dir": str(DEFAULT_RECORDINGS_DIR),
    "save_clips": True,
    "preroll_seconds": 8,
    "postroll_seconds": 7,
    "clip_fps": 10,
    "clip_height": 720,
    "video_crf": 26,
    "blur_faces_in_exports": True,
    "save_retrain_frames": True,        # "False alarm" / "Missed" stores the frame for retraining
    "delete_after_days": 90,
    "max_storage_gb": 50,

    # ---- Alarm outputs (all local) ----
    "alarm_sound": True,
    "alarm_popup": True,
    "notifications": True,
    "relay_type": "none",               # none | serial | modbus
    "relay_serial_port": "COM3",
    "relay_serial_on": "A00101A2",      # hex bytes (common USB relay boards)
    "relay_serial_off": "A00100A1",
    "relay_modbus_host": "",            # private LAN IP of a Modbus-TCP IO module
    "relay_modbus_coil": 0,
    "relay_min_severity": "high",       # low | medium | high | critical
    "relay_seconds": 10,

    # ---- Security ----
    "auto_lock_minutes": 10,            # 0 = never
    "lock_on_hide": True,
    "block_screen_capture": False,      # control rooms often mirror screens; user can enable

    # ---- App ----
    "start_minimized": False,
    "start_with_windows": True,
    "theme": "dark",
    "ui_language": "bilingual",         # en | bilingual (English / हिंदी) - Rajbhasha policy

    # ---- Government / PSU compliance (docs/GOVT-DEPLOYMENT-CHECKLIST.md) ----
    "organisation_name": "SAIL Bokaro Steel Plant",
    "privacy_contact": "",              # grievance officer shown on the printed CCTV notice
    "log_export_dir": "",               # local / USB folder: daily copy of audit + app logs ("" = off)
}

_SECURITY_RELEVANT = {"recordings_dir", "auto_lock_minutes", "lock_on_hide", "block_screen_capture",
                      "log_export_dir",
                      "delete_after_days", "max_storage_gb", "source_type", "rtsp_url", "detect_ppe",
                      "detect_fire", "detect_smoke", "detect_pose", "detect_vehicles", "relay_modbus_host",
                      "global_ppe", "save_clips"}


def recordings_dir_problem(path: str) -> str | None:
    """Recordings must stay on a local fixed disk (never a network share)."""
    if not path:
        return "Choose a folder."
    raw = str(path).strip()
    if raw.startswith(("\\\\", "//")) or "://" in raw:
        return "Network folders are not allowed - recordings must stay on this PC."
    p = os.path.abspath(raw)
    if p.startswith(("\\\\", "//")):
        return "Network folders are not allowed - recordings must stay on this PC."
    try:
        real = os.path.realpath(p)
    except OSError:
        real = p
    if real.startswith(("\\\\", "//")):
        return "That folder links to a network location - not allowed."
    t = winapi.drive_type(real)
    if t == winapi.DRIVE_REMOTE:
        return "Mapped network drives are not allowed - recordings must stay on this PC."
    if t not in (winapi.DRIVE_FIXED,):
        return "Choose a folder on an internal (fixed) drive."
    return None


def network_path_problem(path: str) -> str | None:
    """Exports and imports may use local or USB drives, never a network location (SMB / WebDAV)."""
    raw = str(path).strip()
    if raw.startswith(("\\\\", "//")) or "://" in raw:
        return "Network locations are not allowed - use a local or USB drive."
    try:
        real = os.path.realpath(os.path.abspath(raw))
    except OSError:
        real = raw
    if real.startswith(("\\\\", "//")) or winapi.drive_type(real) == winapi.DRIVE_REMOTE:
        return "Network drives are not allowed - use a local or USB drive."
    return None


_INVALID = object()


def _coerce(key: str, v):
    """A value must have the type of its default. The engine does float(s[...]) / int(s[...]) on every
    frame, so a wrong type (a string from an edited file, NaN, a list) would stop detection."""
    import math
    dv = DEFAULTS.get(key)
    if dv is None:
        return v
    if isinstance(dv, bool):
        if isinstance(v, bool):
            return v
        return bool(v) if isinstance(v, int) and v in (0, 1) else _INVALID
    if isinstance(dv, (int, float)):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return _INVALID
        try:
            if not math.isfinite(v) or abs(v) > 1e12:     # NaN / inf / absurd
                return _INVALID
        except OverflowError:
            return _INVALID
        return v
    if isinstance(dv, str):
        return v if isinstance(v, str) else _INVALID
    return v if isinstance(v, type(dv)) else _INVALID


def _canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class Settings:
    def __init__(self, path: Path = SETTINGS_FILE, mac_fn=None):
        self.path = Path(path)
        self._mac = mac_fn
        self._lock = threading.RLock()
        self._data = deepcopy(DEFAULTS)
        self._listeners = []
        self.tampered = False
        self.rejected_dir: str | None = None
        self.load()

    def load(self):
        with self._lock:
            if not self.path.exists():
                return
            try:
                stored = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.tampered = True
                return
            if not isinstance(stored, dict):
                self.tampered = True
                return
            mac = stored.pop("_mac", None)
            if self._mac is not None:
                if mac is None or not hmac.compare_digest(str(mac), self._mac(_canon(stored))):
                    self.tampered = True
                    return
            for k, v in stored.items():
                if k in DEFAULTS:
                    v = _coerce(k, v)
                    if v is _INVALID:          # keep the default for that one key
                        self.tampered = True
                        continue
                    self._data[k] = v
            problem = recordings_dir_problem(str(self._data["recordings_dir"]))
            if problem:
                self.rejected_dir = str(self._data["recordings_dir"])
                self._data["recordings_dir"] = DEFAULTS["recordings_dir"]
            if self._data.get("log_export_dir") and network_path_problem(str(self._data["log_export_dir"])):
                self._data["log_export_dir"] = ""
                self.tampered = True
            from .security import lan
            if self._data.get("rtsp_url") and lan.rtsp_problem(str(self._data["rtsp_url"])):
                self._data["rtsp_url"] = ""
                self.tampered = True

    def save(self):
        with self._lock:
            body = deepcopy(self._data)
            if self._mac is not None:
                body["_mac"] = self._mac(_canon(self._data))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(body, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
        for cb in list(self._listeners):
            try:
                cb()
            except Exception:
                pass

    def get(self, key, default=None):
        with self._lock:
            return self._data.get(key, DEFAULTS.get(key, default))

    def __getitem__(self, key):
        return self.get(key)

    def update(self, values: dict) -> list[str]:
        """Apply + save. Returns the keys that actually changed."""
        changed = []
        with self._lock:
            if "recordings_dir" in values:
                problem = recordings_dir_problem(str(values["recordings_dir"]))
                if problem:
                    raise ValueError(problem)
            if values.get("rtsp_url"):
                from .security import lan
                problem = lan.rtsp_problem(str(values["rtsp_url"]))
                if problem:
                    raise ValueError(problem)
            if values.get("log_export_dir"):
                problem = network_path_problem(str(values["log_export_dir"]))
                if problem:
                    raise ValueError(f"Log export folder: {problem}")
            if values.get("relay_modbus_host"):
                from .security import lan
                if not lan.is_private_ipv4(str(values["relay_modbus_host"])):
                    raise ValueError("The relay must be a private LAN IP address.")
            for k, v in values.items():
                if k in DEFAULTS and _coerce(k, v) is _INVALID:
                    # keep the current value for that key only - never block saving everything else
                    import logging
                    logging.getLogger(__name__).warning("setting %s: invalid value type %s ignored",
                                                        k, type(v).__name__)
                    continue
                if k in DEFAULTS and self._data.get(k) != v:
                    self._data[k] = v
                    changed.append(k)
        self.save()
        return changed

    @staticmethod
    def security_relevant(keys) -> list[str]:
        return [k for k in keys if k in _SECURITY_RELEVANT]

    def as_dict(self) -> dict:
        with self._lock:
            return deepcopy(self._data)

    def on_change(self, cb):
        self._listeners.append(cb)

    @property
    def recordings_dir(self) -> Path:
        """The evidence folder. If the configured folder cannot be created (deleted drive,
        redirected or missing Videos folder, no permission) fall back to the safe default."""
        p = Path(self.get("recordings_dir"))
        try:
            p.mkdir(parents=True, exist_ok=True)
            return p
        except OSError:
            fallback = Path(DEFAULTS["recordings_dir"])
            if p == fallback:
                raise
            with self._lock:
                self.rejected_dir = str(p)
                self._data["recordings_dir"] = str(fallback)
            self.save()
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback
