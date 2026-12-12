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
        self._plock = threading.Lock()
        self._pending: str | None = None
        self.muted_until = 0.0

    def mute(self, seconds: float = 300):
        self.muted_until = time.time() + seconds

    _RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

    def play(self, severity: str):
        if time.time() < self.muted_until:
            return
        if not self._busy.acquire(blocking=False):
            # a pattern is playing: remember a MORE severe one so a critical alarm is never swallowed
            # by a high one that happened to start a moment earlier in the same frame
            with self._plock:
                if self._RANK.get(severity, 0) > self._RANK.get(self._pending or "", -1):
                    self._pending = severity
            return
        threading.Thread(target=self._run, args=(severity,), daemon=True, name="Siren").start()

    def _run(self, severity: str):
        while True:
            self._pattern(severity)
            with self._plock:
                severity, self._pending = self._pending, None
            if not severity or time.time() < self.muted_until:
                break
        self._busy.release()

    def _pattern(self, severity: str):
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


def modbus_write_coil(host: str, coil: int, on: bool, port: int = 502, unit: int = 1, timeout: float = 2.0):
    if not lan.is_private_ipv4(host):
        raise ValueError("relay must be on the plant LAN (private IP)")
    pdu = struct.pack(">BHH", 5, int(coil), 0xFF00 if on else 0x0000)
    mbap = struct.pack(">HHHB", secrets_tid(), 0, len(pdu) + 1, unit)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(mbap + pdu)
        # reply = MBAP(7) + function + ...; 0x85 = exception (illegal coil / address), b"" = closed
        r = b""
        while len(r) < 9:
            part = s.recv(12 - len(r))
            if not part:
                break
            r += part
        if len(r) >= 9 and r[7] == 0x85:
            raise IOError(f"Modbus device refused the command (exception code {r[8]})")
        if len(r) < 8 or r[7] != 5:
            raise IOError("no valid Modbus reply from the relay module")


_tid = 0


def secrets_tid() -> int:
    global _tid
    _tid = (_tid + 1) & 0xFFFF
    return _tid


class Relay:
    def __init__(self, settings):
        self.s = settings
        self._off_at = 0.0
        self._closed = False
        self._lock = threading.Lock()
        self.last_error: str | None = None
        self._timer = None
        # the device that was switched ON: OFF always goes to it, even if the relay settings were changed
        # (or set to "none") while the hooter was sounding - otherwise it would stay latched on
        self._on_cfg: dict | None = None
        self._retrying = False

    _KEYS = ("relay_type", "relay_serial_port", "relay_serial_on", "relay_serial_off",
             "relay_modbus_host", "relay_modbus_coil")

    def _cfg(self) -> dict:
        return {k: self.s[k] for k in self._KEYS}

    @staticmethod
    def _set_cfg(cfg: dict, on: bool):
        kind = cfg["relay_type"]
        if kind == "serial":
            import serial  # pyserial
            data = bytes.fromhex(str(cfg["relay_serial_on" if on else "relay_serial_off"]).replace(" ", ""))
            with serial.Serial(str(cfg["relay_serial_port"]), 9600, timeout=1) as port:
                port.write(data)
        elif kind == "modbus":
            modbus_write_coil(str(cfg["relay_modbus_host"]).strip(), int(cfg["relay_modbus_coil"]), on)

    def _set(self, on: bool):
        if on:
            cfg = self._cfg()
            self._set_cfg(cfg, True)
            self._on_cfg = cfg
        else:
            self._set_cfg(self._on_cfg or self._cfg(), False)
            self._on_cfg = None

    def pulse(self):
        if self.s["relay_type"] == "none":
            return
        secs = float(self.s["relay_seconds"])

        def work():
            with self._lock:
                if self._closed:
                    return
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
                    self._off_with_retry()
        threading.Thread(target=work, daemon=True, name="Relay").start()

    def _off_with_retry(self, tries: int = 3) -> bool:
        """A failed OFF would leave the hooter latched on - retry before giving up."""
        for i in range(tries):
            try:
                self._set(False)
                return True
            except Exception as e:
                self.last_error = str(e)
                log.warning("relay off failed (try %d): %s", i + 1, e)
                time.sleep(1.0)
        self._retry_later()
        return False

    def _retry_later(self):
        """OFF failed (port busy, module rebooting): keep trying every 30 s for up to an hour."""
        if self._retrying or self._closed:
            return
        self._retrying = True

        def work():
            try:
                for _ in range(120):
                    time.sleep(30)
                    with self._lock:
                        if self._on_cfg is None or time.time() < self._off_at:
                            return             # switched off meanwhile, or a new pulse owns the relay
                        try:
                            self._set(False)
                            log.info("relay switched off on a later retry")
                            return
                        except Exception as e:
                            self.last_error = str(e)
                log.error("relay could not be switched off for an hour - check the hooter / beacon")
            finally:
                self._retrying = False
        threading.Thread(target=work, daemon=True, name="RelayOffRetry").start()

    def release(self):
        """Switch the hooter / beacon off at exit - a latched relay would sound until power-cycled."""
        with self._lock:                      # waits for a pulse that is switching on right now
            self._closed = True
            if self._on_cfg is None:           # nothing was switched on (or it is already off)
                return
            self._off_with_retry()

    def test(self) -> str:
        if self.s["relay_type"] == "none":
            return "No relay configured - choose USB-serial or Modbus first."
        with self._lock:                      # never collide with a live alarm pulse on the port
            try:
                self._set(True)
                time.sleep(1.0)
                self._set(False)
                return "Relay switched on and off."
            except Exception as e:
                self._off_with_retry(1)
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
