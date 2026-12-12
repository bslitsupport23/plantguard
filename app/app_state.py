"""Wires all services together once the vault is open."""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

from . import compliance, ffmpeg_util
from .alarm import AlarmOutputs
from .config import Settings
from .engine.pipeline import Engine
from .engine.learning import LearningStore
from .engine.zones import ZoneSet
from .events import EventDB, EventManager, EvidenceStore
from .paths import EVENTS_DB, LEARNING_FILE, RETRAIN_DIR, SETTINGS_FILE, TMP_DIR, ZONES_FILE
from .reports import day_key
from .security import acl, crypto, guard, lan, shred
from .sources import VideoSource

log = logging.getLogger(__name__)


class AppState:
    def __init__(self, vault, audit, ff: ffmpeg_util.TrustedFFmpeg):
        self.vault, self.audit, self.ff = vault, audit, ff
        self.notices: list[str] = []
        self._notice_lock = threading.Lock()
        self.s = Settings(SETTINGS_FILE, mac_fn=vault.settings_mac)
        if self.s.tampered:
            audit.append("settings_tampered", action="defaults_restored")
            self.s.save()
        if self.s.rejected_dir:
            audit.append("evidence_dir_rejected", reason="not a local fixed drive")
            self.s.save()
        if not SETTINGS_FILE.exists():
            self.s.save()

        root = self.s.recordings_dir
        if self.s.rejected_dir:
            audit.append("evidence_dir_unavailable", action="using default folder")
            self.notice(f"Evidence folder {self.s.rejected_dir} is not available - using {root} instead.")
        marker = root / ".pgvault"
        ours = marker.exists() or not any(root.iterdir())
        if ours:
            if not marker.exists():
                marker.write_text(f"PlantGuard evidence vault - fingerprint {vault.fingerprint}\n", encoding="ascii")
            acl.restrict_to_user(root)   # only lock down folders that belong to the vault
        self.evidence = EvidenceStore(root, vault.kek)
        self.db = EventDB(EVENTS_DB, vault.kek)
        if self.db.load_error:
            audit.append("event_db_integrity_problem", detail=self.db.load_error[:200])
        self.zones = ZoneSet(ZONES_FILE, vault.kek)
        if self.zones.load_error:
            audit.append("zone_file_integrity_problem", detail=self.zones.load_error[:200])

        self.learning = LearningStore(LEARNING_FILE, vault.kek)
        if self.learning.load_error:
            audit.append("learning_file_integrity_problem", detail=self.learning.load_error[:200])

        self.apply_network_policy()
        self.src = VideoSource(self.s, self.rtsp_credentials())
        self.events = EventManager(self.s, self.db, self.evidence, self.src.ring, ff, audit,
                                   camera_name=str(self.s["camera_name"]), learning=self.learning)
        self.alarms = AlarmOutputs(self.s)
        self.events.listeners.append(self.alarms.on_event)
        self.engine = Engine(self.s, self.src, self.zones, self.events)
        self._stop = threading.Event()
        guard.set_block_callback(self._on_guard_block)
        self._blocked_logged = 0
        self._clock_watch = compliance.ClockWatch()
        self.clock_source: str | None = None
        self._clock_warned = False

    # ------------------------------------------------------------ network policy
    def apply_network_policy(self):
        """Only the configured LAN camera / relay may be reached - nothing else."""
        hosts = lan.allowed_hosts(self.s)
        guard.set_lan_ports(lan.allowed_endpoints(self.s))     # ports first, then hosts (no open window)
        guard.set_lan_hosts(hosts)
        if self.s["source_type"] == "rtsp" and hosts:
            try:
                from .security import firewall
                if not firewall.matches(hosts, lan.allowed_endpoints(self.s)):
                    self.notice("Recommended: enable (or re-apply after changing the camera IP) the Windows Firewall rule in the Security tab. The video decoder "
                                "opens its own network connections; the firewall rule guarantees it can only reach "
                                "the camera.")
            except Exception:
                pass
        if hosts != set(self.vault.get("lan_hosts", []) or []):
            self.vault.set("lan_hosts", sorted(hosts))
            self.audit.append("lan_allow_list", hosts=",".join(sorted(hosts)) or "none")
        return hosts

    def rtsp_credentials(self) -> tuple[str, str] | None:
        c = self.vault.get("rtsp_credentials") or {}
        return (c.get("user", ""), c.get("password", "")) if c.get("user") else None

    def set_rtsp_credentials(self, user: str, password: str):
        self.vault.set("rtsp_credentials", {"user": user, "password": password} if user else {})
        self.audit.append("camera_credentials_changed", set=bool(user))
        self.src.set_credentials(self.rtsp_credentials())

    def restart_source(self):
        self.apply_network_policy()
        self.src.set_credentials(self.rtsp_credentials())
        self.src.restart()
        self.engine.reset_scene_reference()

    # ------------------------------------------------------------ lifecycle
    def start(self):
        shred.wipe_dir_contents(TMP_DIR)
        self.src.start()
        self.engine.start()
        threading.Thread(target=self._maintenance, daemon=True, name="Maintenance").start()

    def _flush_compliance(self):
        obs, vio = self.engine.take_compliance()
        if obs > 0:
            day = day_key(time.time())
            self.db.add_stat(day, "person_seconds", obs)
            self.db.add_stat(day, "violation_seconds", vio)

    def _maintenance(self):
        try:
            self.ff.probe_encoders()
        except Exception:
            pass
        last_ret = 0.0
        last_hourly = 0.0
        self.check_clock_sync()
        while not self._stop.wait(60):
            try:                               # one failure must not end retention for good
                self._flush_compliance()
            except Exception:
                log.exception("compliance flush failed")
            try:
                self._check_clock_jump()
            except Exception:
                log.exception("clock check failed")
            if abs(time.time() - last_ret) > 3600:      # abs: a clock set back must not stop retention
                last_ret = time.time()
                try:
                    self.events.retention()
                except Exception:
                    log.exception("retention failed")
            if time.monotonic() - last_hourly > 3600:
                last_hourly = time.monotonic()
                for job in (self.export_logs_now, self.check_clock_sync):
                    try:
                        job()
                    except Exception:
                        log.exception("%s failed", getattr(job, "__name__", "job"))

    # ------------------------------------------------------------ compliance (CERT-In)
    def _check_clock_jump(self):
        jump = self._clock_watch.check()
        if jump:
            self.audit.append("clock_jump", seconds=round(jump))
            self.notice(f"The PC clock jumped {'forward' if jump > 0 else 'back'} by {abs(jump) / 60:.0f} min. "
                        "Event times around this moment may be wrong - check the time synchronisation.")

    def check_clock_sync(self):
        """CERT-In: clocks must be synchronised (NIC / NPL or an internal server traceable to them)."""
        src = compliance.clock_source()
        self.clock_source = src
        bad = compliance.clock_unsynchronised(src)
        if bad and not self._clock_warned:
            self._clock_warned = True
            self.audit.append("clock_not_synchronised", source=(src or "")[:80])
            self.notice("The PC clock is not synchronised with a time server. Point Windows Time to the plant "
                        "NTP server (synchronised to NIC / NPL) - see the Security tab.")
        elif not bad:
            self._clock_warned = False

    def export_logs_now(self, folder: str | None = None) -> Path | None:
        """Daily copy of audit + app logs to the configured local / USB folder (CERT-In: 180 days)."""
        from .config import network_path_problem
        from .paths import AUDIT_FILE, LOG_DIR
        folder = folder or str(self.s["log_export_dir"] or "")
        if not folder:
            return None
        problem = network_path_problem(folder)
        if problem:
            raise ValueError(problem)
        out = compliance.export_logs(Path(folder), AUDIT_FILE, LOG_DIR)
        if out is not None:
            self.audit.append("logs_exported", folder=str(out)[:200])
        return out

    # ------------------------------------------------------------ operator feedback
    def mark_false_alarm(self, eid: str, comment: str | None = None) -> bool:
        """Operator says: false alarm. Status + retraining frame + the learned memory, so the
        same false alarm (same rule, same place, same look) is auto-suppressed next time."""
        self.events.set_status(eid, "false_alarm", comment)
        try:
            self.save_retrain_frame("false_alarm", eid)
        except Exception:                     # an unreadable raw frame must not block learning
            log.exception("retraining frame for %s could not be saved", eid)
        return self.events.teach(eid, "false")

    def mark_real_alarm(self, eid: str, comment: str | None = None) -> bool:
        """Operator says: this was real (also used to undo a wrong auto-suppression)."""
        self.events.set_status(eid, "ack", comment)
        return self.events.teach(eid, "true")

    # ------------------------------------------------------------ retraining
    def save_retrain_frame(self, reason: str, event_id: str = "") -> bool:
        if not self.s["save_retrain_frames"]:
            return False
        if event_id:
            jpeg = self.evidence.get(event_id, "raw")
        else:
            import cv2
            frame, _ts, _seq = self.src.latest()
            if frame is None:
                return False
            ok, buf = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 92])
            jpeg = buf.tobytes() if ok else None
        if not jpeg:
            return False
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{reason}-{event_id or 'live'}"
        crypto.write_encrypted_file(RETRAIN_DIR / f"{name}.pgv", self.vault.kek, jpeg, "retrain")
        self.audit.append("retrain_frame_saved", reason=reason, event=event_id)
        return True

    def retrain_count(self) -> int:
        return len(list(RETRAIN_DIR.glob("*.pgv")))

    def export_retrain(self, out_dir: Path) -> int:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        n = 0
        for p in sorted(RETRAIN_DIR.glob("*.pgv")):
            try:
                data = crypto.read_encrypted_file(p, self.vault.kek, "retrain")
            except Exception:
                continue
            (out_dir / (p.stem + ".jpg")).write_bytes(data)
            n += 1
        (out_dir / "README.txt").write_text(
            "PlantGuard retraining frames.\nFile name = time - reason (false_alarm / missed) - event id.\n"
            "Label them offline (e.g. CVAT or Label Studio running on this PC) and follow training/README.md.\n",
            encoding="utf-8")
        self.audit.append("retrain_exported", frames=n)
        return n

    # ------------------------------------------------------------ misc
    def _on_guard_block(self, kind: str, detail: str):
        self._blocked_logged += 1
        n = self._blocked_logged
        if n <= 20 or n % 100 == 0:
            self.audit.append("blocked_" + kind, detail=detail[:160], count=n)

    def notice(self, text: str):
        with self._notice_lock:
            self.notices.append(text)

    def pop_notices(self) -> list[str]:
        with self._notice_lock:
            out, self.notices = self.notices, []
            return out

    def shutdown(self):
        log.info("Shutting down")
        self._stop.set()
        for svc in (self.engine, self.src):
            try:
                svc.stop()
            except Exception:
                pass
        try:
            self.engine.join(timeout=5)       # no new events after the final save
        except Exception:
            pass
        try:
            self.alarms.relay.release()
        except Exception:
            pass
        # every step on its own: one failure must not skip the final save or leave decrypted temp files
        for step in (self._flush_compliance, self.events.stop, lambda: shred.wipe_dir_contents(TMP_DIR)):
            try:
                step()
            except Exception:
                log.exception("shutdown step failed")
        self.audit.append("app_exit")
