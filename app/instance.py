"""Single instance: a second launch brings the running app to the front.

The running instance owns a mutex and listens on a named event ("Show").
A new launch signals that event and waits for the "Ack" event. If no ack
arrives, the old process is not responding (e.g. stuck while exiting): the
user may end it - but only after checking that the PID really belongs to a
PlantGuard executable.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import paths
from .security import winapi

MUTEX = "PlantGuard.SingleInstance"
SHOW, ACK = "PlantGuard.Show", "PlantGuard.Ack"
PID_FILE = paths.DATA_DIR / ".pid"


class Primary:
    """Held by the running instance."""

    def __init__(self):
        self.show_ev = winapi.create_event(SHOW)
        self.ack_ev = winapi.create_event(ACK)
        try:
            PID_FILE.write_text(str(os.getpid()), encoding="ascii")
        except OSError:
            pass

    def poll(self) -> bool:
        """True (once) when another launch asked us to come to the front."""
        if self.show_ev and winapi.wait_event(self.show_ev, 0):
            winapi.set_event(self.ack_ev)
            return True
        return False

    def release(self):
        try:
            if PID_FILE.exists() and PID_FILE.read_text(encoding="ascii").strip() == str(os.getpid()):
                PID_FILE.unlink()
        except OSError:
            pass


def acquire() -> Primary | None:
    if winapi.acquire_single_instance(MUTEX):
        return Primary()
    return None


def ask_running_instance_to_show(timeout_s: float = 8.0) -> bool:
    show, ack = winapi.open_event(SHOW), winapi.open_event(ACK)
    try:
        if not show or not ack:
            return False
        winapi.set_event(show)
        return winapi.wait_event(ack, int(timeout_s * 1000))
    finally:
        winapi.close_handle(show)
        winapi.close_handle(ack)


def stale_pid() -> int | None:
    """PID of the old instance if it is really a PlantGuard process."""
    try:
        pid = int(PID_FILE.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    if pid == os.getpid():
        return None
    image = winapi.process_image(pid) or ""
    return pid if Path(image).name.lower().startswith("plantguard") else None


def other_instances() -> list[int]:
    """Any other PlantGuard processes (e.g. an older version without the
    show/ack signal). Excludes this process and its one-file bootloader parent."""
    me = {os.getpid(), os.getppid()}
    return [p for p in winapi.find_processes("plantguard") if p not in me]


def end_stale(pid: int) -> bool:
    ok = winapi.terminate(pid)
    time.sleep(1.0)
    return ok


def end_all(pids: list[int]) -> bool:
    results = [winapi.terminate(p) for p in pids]      # try every PID, do not stop at the first failure
    ok = all(results)
    time.sleep(1.5)
    return ok
