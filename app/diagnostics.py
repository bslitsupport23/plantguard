"""One-click support report (zip) for IT.

Contains: version/build, Windows + hardware summary, camera and AI engine state,
protection status, event counts, settings, and the app's own log files.
Never contains: snapshots, clips, zone layout, camera passwords, keys,
the PIN or the audit-log contents.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path

from . import branding, paths
from .security import guard


def _memory_gb() -> float | None:
    if not paths.IS_WINDOWS:
        return None

    class MEMSTAT(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEMSTAT()
    m.dwLength = ctypes.sizeof(MEMSTAT)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        return round(m.ullTotalPhys / 1e9, 1)
    return None


def collect(app) -> dict:
    s = app.s
    frame, _ts, _seq = app.src.latest()
    win = None
    if hasattr(sys, "getwindowsversion"):
        v = sys.getwindowsversion()
        win = f"{v.major}.{v.minor} build {v.build}"
    try:
        free = round(shutil.disk_usage(str(app.evidence.root)).free / 1e9, 1)
    except OSError:
        free = None
    audit = app.audit.verify()
    events = app.db.query(limit=1000000)
    eng = app.engine
    settings = s.as_dict()
    settings.pop("rtsp_url", None)                    # may reveal plant network layout
    settings.pop("relay_modbus_host", None)
    return {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "product": branding.PRODUCT, "publisher": branding.PUBLISHER,
        "version": branding.VERSION, "build": branding.BUILD_NUMBER, "commit": branding.BUILD_COMMIT,
        "frozen": paths.FROZEN, "python": sys.version.split()[0], "windows": win,
        "cpu_count": os.cpu_count(), "ram_gb": _memory_gb(), "evidence_disk_free_gb": free,
        "camera": {"ok": frame is not None, "fps": round(app.src.fps_measured, 1), "type": s["source_type"],
                   "resolution": list(frame.shape[1::-1]) if frame is not None else None,
                   "error": app.src.error, "reconnects": app.src.reconnects},
        "engine": {"mode": eng.mode, "problems": eng.problems, "fps": round(eng.result.fps, 1),
                   "timings_ms": {k: round(v, 1) for k, v in eng.result.timings.items()}},
        "zones": dict(Counter(z.kind for z in app.zones.zones)),
        "encoder": app.ff.encoder, "ffmpeg_verified": app.ff.verify_unchanged(),
        "offline_guard": {"installed": guard.is_installed(), "lan_hosts": len(guard.lan_hosts()),
                          **{k: v for k, v in guard.stats.items()}},
        "audit_log": {"ok": audit.ok, "entries": audit.entries, "message": audit.message},
        "recovery_key_exported": bool(app.vault.get("recovery_exported")),
        "events": {"total": len(events), "by_category": dict(Counter(e.category for e in events)),
                   "by_status": dict(Counter(e.status for e in events))},
        "settings": settings,
    }


def export(app, out_path: Path) -> Path:
    out_path = Path(out_path)
    info = collect(app)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.json", json.dumps(info, indent=2, default=str))
        for log in sorted(paths.LOG_DIR.glob("app.log*")):
            z.write(log, f"logs/{log.name}")
        z.writestr("README.txt",
                   "PlantGuard support report.\n"
                   "Contains logs and system information only - no snapshots, clips, zone layout or keys.\n")
    app.audit.append("support_report_exported")
    return out_path
