"""Restrict folders to the current Windows user (+ SYSTEM) using icacls.

Removes inherited permissions so other standard users on the PC cannot list
or read the vault. (Local administrators can always take ownership of files;
encryption is what protects against them.)
"""
from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from . import winapi

log = logging.getLogger(__name__)
ICACLS = winapi.SYSTEM32 / "icacls.exe"


def restrict_to_user(folder: Path) -> bool:
    if not winapi.IS_WINDOWS:
        try:
            Path(folder).chmod(0o700)
            return True
        except OSError:
            return False
    sid = winapi.current_user_sid()
    if not sid:
        log.warning("could not determine user SID - folder ACL not changed")
        return False
    cmd = [str(ICACLS), str(folder), "/inheritance:r",
           "/grant:r", f"*{sid}:(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/q"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=60,
                           creationflags=winapi.CREATE_NO_WINDOW)
    except Exception as e:
        log.warning("icacls failed: %s", e)
        return False
    if r.returncode != 0:
        log.warning("icacls returned %s: %s", r.returncode, (r.stdout + r.stderr).strip()[:200])
        return False
    return True


def is_restricted(folder: Path) -> bool:
    """Best-effort check: no inherited entries and no Users/Everyone grants."""
    if not winapi.IS_WINDOWS:
        try:
            return (Path(folder).stat().st_mode & 0o077) == 0
        except OSError:
            return False
    try:
        r = subprocess.run([str(ICACLS), str(folder)], capture_output=True, text=True, errors="replace", timeout=30,
                           creationflags=winapi.CREATE_NO_WINDOW)
    except Exception:
        return False
    out = r.stdout
    bad = ("(I)", "BUILTIN\\Users", "Everyone", "Authenticated Users", "NT AUTHORITY\\INTERACTIVE")
    return r.returncode == 0 and not any(b in out for b in bad)
