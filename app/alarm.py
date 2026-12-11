"""Local alarm outputs - nothing leaves the plant LAN.

  * siren      PC speaker / sound card (winsound), pattern by severity
  * relay      hooter / beacon / tower light through
                 - a USB-serial relay board (pyserial), or
                 - a Modbus-TCP IO module on the LAN (write single coil),
                   whose private IP is in the guard's LAN allow-list
The UI banner and Windows notification are driven from the UI thread.
"""
from __future__ import annotations

import logging
import socket
import struct
import threading
import time

from .events import SEV_RANK
from .security import lan

log = logging.getLogger(__name__)


class Siren:
    def __init__(self):
        self._busy = threading.Lock()
        self.muted_until = 0.0

    def mute(self, seconds: float = 300):
        self.muted_until = time.time() + seconds

    def play(self, severity: str):
        if time.time() < self.muted_until or not self._busy.acquire(blocking=False):
            return
        threading.Thread(target=self._run, args=(severity,), daemon=True, name="Siren").start()

    def _run(self, severity: str):
        try:
            import winsound
            if severity == "critical":
                for _ in range(6):
                    winsound.Beep(1800, 220)
                    winsound.Beep(1100, 220)
            elif severity == "high":
                for _ in range(3):
                    winsound.Beep(1500, 300)
                    time.sleep(0.12)
            else:
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            pass
        finally:
            self._busy.release()


def modbus_write_coil(host: str, coil: int, on: bool, port: int = 502, unit: int = 1, timeout: float = 2.0):
    if not lan.is_private_ipv4(host):
        raise ValueError("relay must be on the plant LAN (private IP)")
    pdu = struct.pack(">BHH", 5, int(coil), 0xFF00 if on else 0x0000)
    mbap = struct.pack(">HHHB", secrets_tid(), 0, len(pdu) + 1, unit)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(mbap + pdu)
        s.recv(64)


_tid = 0


def secrets_tid() -> int:
    global _tid
    _tid = (_tid + 1) & 0xFFFF
    return _tid


class Relay:
    def __init__(self, settings):
        self.s = settings
        self._off_at = 0.0
        self._lock = threading.Lock()
        self.last_error: str | None = None
        self._timer = None

    def _set(self, on: bool):
        kind = self.s["relay_type"]
        if kind == "serial":
            import serial  # pyserial
            data = bytes.fromhex(str(self.s["relay_serial_on" if on else "relay_serial_off"]).replace(" ", ""))
            with serial.Serial(str(self.s["relay_serial_port"]), 9600, timeout=1) as port:
                port.write(data)
        elif kind == "modbus":
            modbus_write_coil(str(self.s["relay_modbus_host"]).strip(), int(self.s["relay_modbus_coil"]), on)

    def pulse(self):
        if self.s["relay_type"] == "none":
            return
        secs = float(self.s["relay_seconds"])

        def work():
            with self._lock:
                try:
                    self._set(True)
                    self.last_error = None
                except Exception as e:
                    self.last_error = str(e)
                    log.warning("relay on failed: %s", e)
                    return
                self._off_at = time.time() + secs
            time.sleep(secs + 0.1)
            with self._lock:
                if time.time() >= self._off_at:
                    try:
                        self._set(False)
                    except Exception as e:
                        self.last_error = str(e)
        threading.Thread(target=work, daemon=True, name="Relay").start()

    def release(self):
        """Switch the hooter / beacon off at exit - a latched relay would sound until power-cycled."""
        if self.s["relay_type"] == "none" or not self._off_at:
            return
        try:
            self._set(False)
        except Exception as e:
            log.warning("relay off at exit failed: %s", e)

    def test(self) -> str:
        if self.s["relay_type"] == "none":
            return "No relay configured - choose USB-serial or Modbus first."
        try:
            self._set(True)
            time.sleep(1.0)
            self._set(False)
            return "Relay switched on and off."
        except Exception as e:
            return f"Relay test failed: {e}"


class AlarmOutputs:
    def __init__(self, settings):
        self.s = settings
        self.siren = Siren()
        self.relay = Relay(settings)

    def on_event(self, e):
        if getattr(e, "status", "new") != "new":      # auto-suppressed / review: silent
            return
        if e.severity == "critical":
            self.siren.muted_until = 0.0          # a NEW critical event always re-arms a silenced siren
        if self.s["alarm_sound"] and e.rank >= SEV_RANK["high"]:
            self.siren.play(e.severity)
        if e.rank >= SEV_RANK.get(str(self.s["relay_min_severity"]), 2):
            self.relay.pulse()
