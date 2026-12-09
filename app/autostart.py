"""Start with Windows (HKCU Run key - no admin rights needed).

The registered command adds --tray so the app starts silently in the
notification area at login and begins auto-recording without opening a window.
"""
from __future__ import annotations

import os
import sys

try:
    import winreg
except ImportError:
    winreg = None

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME = "PlantGuard"
TRAY_ARG = "--tray"


def _command() -> str:
    exe = sys.executable
    if getattr(sys, "frozen", False):
        return f'"{exe}" {TRAY_ARG}'
    pyw = exe[:-len("python.exe")] + "pythonw.exe" if exe.lower().endswith("python.exe") else exe
    return f'"{pyw}" "{os.path.abspath(sys.argv[0])}" {TRAY_ARG}'


def current() -> str | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ) as k:
            return winreg.QueryValueEx(k, APP_NAME)[0]
    except OSError:
        return None


def is_enabled() -> bool:
    return bool(current())


def enable():
    """(Re)register - also fixes the entry if the exe was moved."""
    if winreg is None:
        return
    cmd = _command()
    if current() == cmd:
        return
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, cmd)


def disable():
    if winreg is None:
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, APP_NAME)
    except OSError:
        pass


def launched_from_startup() -> bool:
    return TRAY_ARG in sys.argv[1:]
