"""Tamper-evident audit log.

Each line is a JSON record:
    {"seq": 12, "ts": 1765100000.12, "ev": "meeting_exported",
     "d": {...}, "prev": "<mac of line 11>", "mac": "<HMAC-SHA256>"}

mac = HMAC(audit_key, prev_mac || canonical_json(record without "mac")).

* Editing, inserting or removing any line breaks the chain.
* The HMAC key comes from the DPAPI-protected master key, so the chain
  cannot simply be recomputed by someone who edits the file.
* The last (seq, mac) is also stored in the encrypted state store (the
  "anchor"). Deleting lines from the end, or the whole file, is detected at
  the next start and recorded permanently in the log.

Records hold event names, meeting ids and counts only - never transcript
text or recording content.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)
GENESIS = "0" * 64


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass
class AuditReport:
    ok: bool
    entries: int
    message: str
    broken_at: int | None = None


class AuditLog:
    def __init__(self, path: Path, key: bytes, get_anchor, set_anchor):
        self.path = Path(path)
        self._key = key
        self._get_anchor = get_anchor
        self._set_anchor = set_anchor
        self._lock = threading.Lock()
        self._drop_torn_tail()
        self._seq, self._prev = self._read_tail()
        self.startup_warning: str | None = None
        self._check_anchor()

    # ------------------------------------------------------------ internals
    def _mac(self, prev: str, body: dict) -> str:
        return hmac.new(self._key, prev.encode("ascii") + _canon(body), hashlib.sha256).hexdigest()

    def _drop_torn_tail(self):
        """A crash mid-write leaves a last line without newline; the anchor was not advanced for it,
        so removing it is safe - otherwise the next entry would be glued onto it and the chain
        would look tampered for ever."""
        try:
            with open(self.path, "rb+") as f:
                data = f.read()
                if data and not data.endswith(b"\n"):
                    f.truncate(data.rfind(b"\n") + 1)
        except OSError:
            pass

    def _read_tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = (0, GENESIS)
        with open(self.path, "rb") as f:
            for line in f:
                if not line.strip():
                    continue
                try:  # skip a half-written line left by a crash
                    rec = json.loads(line)
                    last = (int(rec["seq"]), str(rec["mac"]))
                except (ValueError, KeyError, TypeError):
                    continue
        return last

    def _check_anchor(self):
        """Full chain + anchor verification at every start; problems are
        recorded permanently in the log itself."""
        r = self.verify()
        if r.ok:
            return
        anchor = self._get_anchor() or {}
        self.startup_warning = "Audit log tampering detected: " + r.message
        log.warning(self.startup_warning)
        self.append("audit_tamper_detected", expected_seq=int(anchor.get("seq", 0)),
                    found_entries=r.entries, detail=r.message[:120])

    # ------------------------------------------------------------ API
    def append(self, event: str, **details):
        with self._lock:
            seq = self._seq + 1
            body = {"seq": seq, "ts": round(time.time(), 3), "ev": event,
                    "d": details, "prev": self._prev}
            mac = self._mac(self._prev, body)
            rec = dict(body, mac=mac)
            line = json.dumps(rec, sort_keys=True, ensure_ascii=True) + "\n"
            with open(self.path, "a", encoding="ascii", newline="\n") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            self._seq, self._prev = seq, mac
            try:
                self._set_anchor({"seq": seq, "mac": mac})
            except Exception:
                log.exception("could not update audit anchor")

    def verify(self) -> AuditReport:
        with self._lock:
            if not self.path.exists():
                anchor = self._get_anchor()
                if anchor and int(anchor["seq"]) > 0:
                    return AuditReport(False, 0, "Audit log file is missing.")
                return AuditReport(True, 0, "Audit log is empty.")
            prev, expected_seq, n = GENESIS, 1, 0
            with open(self.path, "rb") as f:
                for lineno, raw in enumerate(f, start=1):
                    if not raw.strip():
                        continue
                    try:
                        rec = json.loads(raw)
                        if not isinstance(rec, dict):
                            raise ValueError("not an object")
                        mac = rec.pop("mac")
                        if not isinstance(mac, str):
                            raise ValueError("bad mac")
                    except (ValueError, KeyError, TypeError):
                        return AuditReport(False, n, f"Line {lineno} is not a valid record.", lineno)
                    if rec.get("seq") != expected_seq or rec.get("prev") != prev:
                        return AuditReport(False, n, f"Chain broken at line {lineno} "
                                                     "(entry inserted, removed or reordered).", lineno)
                    if not hmac.compare_digest(self._mac(prev, rec), mac):
                        return AuditReport(False, n, f"Line {lineno} was modified.", lineno)
                    prev, expected_seq, n = mac, expected_seq + 1, n + 1
            anchor = self._get_anchor()
            if anchor:
                if n < int(anchor["seq"]):
                    return AuditReport(False, n, f"Log ends at #{n} but #{anchor['seq']} was written "
                                                 "(entries removed from the end).")
                if n == int(anchor["seq"]) and not hmac.compare_digest(prev, anchor["mac"]):
                    return AuditReport(False, n, "Last entry does not match the protected anchor.")
            return AuditReport(True, n, f"All {n} entries verified - no tampering found.")

    def tail(self, count: int = 200) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="ascii", errors="replace").splitlines()
        out = []
        for raw in lines[-count:]:
            try:
                out.append(json.loads(raw))
            except ValueError:
                out.append({"seq": "?", "ts": 0, "ev": "unreadable line", "d": {}})
        return out


class NullAudit:
    """Used before the vault is open (nothing is logged)."""
    startup_warning = None

    def append(self, event: str, **details):
        log.info("audit (not yet open): %s %s", event, details)

    def verify(self):
        return AuditReport(True, 0, "Audit log not opened.")

    def tail(self, count=200):
        return []
