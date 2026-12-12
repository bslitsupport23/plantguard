"""Filesystem locations.

The app is shipped as a PyInstaller one-file exe. In that mode `__file__`
points into a temporary extraction folder (_MEIxxxx) that is DELETED when the
app exits, so nothing persistent may ever be written next to the code.

  BUNDLE_DIR  read-only files shipped inside the exe (models, ffmpeg)
  DATA_DIR    per-user persistent state: %LOCALAPPDATA%\\PlantGuard
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "PlantGuard"
APP_VERSION = "2.4.0"
FROZEN = bool(getattr(sys, "frozen", False))
IS_WINDOWS = os.name == "nt"

if FROZEN:
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    BUNDLE_DIR = Path(__file__).resolve().parent.parent


def _local_appdata() -> Path:
    """Ask Windows (Known Folder API) instead of trusting %LOCALAPPDATA%,
    which any process could point at another location."""
    try:
        import ctypes
        import uuid
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                        ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]
        u = uuid.UUID("F1B32785-6FBA-4FCF-9D55-7B8E7F157091")  # FOLDERID_LocalAppData
        g = GUID(u.time_low, u.time_mid, u.time_hi_version,
                 (ctypes.c_ubyte * 8).from_buffer_copy(u.bytes[8:]))
        out = ctypes.c_wchar_p()
        shell32 = ctypes.WinDLL("shell32")
        shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD,
                                                  wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        if shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(out)) == 0:
            path = out.value
            ctypes.windll.ole32.CoTaskMemFree(out)
            return Path(path)
    except Exception:
        pass
    return Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"))


def _data_root() -> Path:
    override = None if FROZEN else os.environ.get("MR_DATA_DIR")  # test-suite only, ignored in the exe
    if override:
        return Path(override)
    if IS_WINDOWS:
        return _local_appdata() / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


DATA_DIR = _data_root()
LOG_DIR = DATA_DIR / "logs"
TMP_DIR = DATA_DIR / "tmp"            # short-lived decrypted files (playback/export staging)
BIN_DIR = DATA_DIR / "bin"            # verified copy of ffmpeg (stable path for firewall rule)
SETTINGS_FILE = DATA_DIR / "settings.json"
KEY_FILE = DATA_DIR / "vault.key"     # master key, DPAPI-protected
STATE_FILE = DATA_DIR / "state.mrs"   # PIN hash, lockout, audit anchor (encrypted)
AUDIT_FILE = DATA_DIR / "audit.log"   # HMAC hash-chained audit log
LIBRARY_FILE = DATA_DIR / "library.mrdb"  # encrypted SQLite image
RUNNING_MARKER = DATA_DIR / ".running"

# the exe only trusts the models bundled inside it: the per-user DATA_DIR is writable by any process of
# this user, so a manifest + hash list dropped there must not be able to replace the bundled ones
MODEL_DIRS = [BUNDLE_DIR / "models"] + ([] if FROZEN else [DATA_DIR / "models"])

# Evidence stays under %LOCALAPPDATA% by default: always a local disk, never redirected to
# OneDrive / a network share (unlike Videos on managed PCs), and already restricted to this user.
DEFAULT_RECORDINGS_DIR = DATA_DIR / "Evidence"
EVENTS_DB = DATA_DIR / "events.pgdb"     # encrypted SQLite image of all safety events
ZONES_FILE = DATA_DIR / "zones.pgz"     # encrypted zone / rule configuration
LEARNING_FILE = DATA_DIR / "learning.pgl"   # encrypted false-alarm memory + mutes
RETRAIN_DIR = DATA_DIR / "retrain"     # encrypted frames flagged for model retraining


def ensure_dirs():
    for d in (DATA_DIR, LOG_DIR, TMP_DIR, BIN_DIR, RETRAIN_DIR):
        d.mkdir(parents=True, exist_ok=True)
