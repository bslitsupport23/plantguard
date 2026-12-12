"""Tests for the government / PSU compliance helpers (docs/GOVT-DEPLOYMENT-CHECKLIST.md section 7)."""
import hashlib
import json
import secrets
import time
import unittest
from copy import deepcopy
from pathlib import Path

from tests import TMP_ROOT
from app.config import DEFAULTS


def settings(**over):
    s = deepcopy(DEFAULTS)
    s.update(over)
    return s


def event(eid="e1", ts=None, **over):
    from app.events import Event
    d = dict(id=eid, ts=time.time() if ts is None else ts, type="fire", label="Fire / flame", category="Fire",
             severity="critical", zone_id="", zone_name="Converter <bay>", track_id=None, confidence=0.9,
             detail="", box="", has_snap=False, has_clip=False, clip_id="", status="new", comment="",
             acted_at=None, camera="Cam 1")
    d.update(over)
    return Event(**d)


def tmpdir(name: str) -> Path:
    p = Path(TMP_ROOT) / f"{name}-{secrets.token_hex(3)}"
    p.mkdir(parents=True)
    return p


class EvidenceHashTest(unittest.TestCase):
    def test_hashes_and_certificate(self):
        from app import compliance
        d = tmpdir("hash")
        (d / "a.jpg").write_bytes(b"picture")
        got = compliance.file_hashes([d / "a.jpg", d / "missing.mp4"])
        self.assertEqual(got, [("a.jpg", hashlib.sha256(b"picture").hexdigest(), 7)])
        cert = compliance.section63_certificate(event(), got, "Plant X", "9.9.9", "AB-CD")
        self.assertIn("SECTION 63", cert)
        self.assertIn(hashlib.sha256(b"picture").hexdigest(), cert)
        self.assertIn("Plant X", cert)
        self.assertIn("9.9.9", cert)
        self.assertIn("AB-CD", cert)
        self.assertIn("PART B", cert)


class PrivacyNoticeTest(unittest.TestCase):
    def test_bilingual_and_escaped(self):
        from app import compliance
        out = compliance.privacy_notice_html("<img src=//x/y>", "Cam", 30, "Officer & co")
        self.assertNotIn("<img", out)
        self.assertIn("&lt;img", out)
        self.assertIn("Officer &amp; co", out)
        self.assertIn("30 days", out)
        self.assertIn("30 दिन", out)
        self.assertIn("हिंदी", out)
        self.assertIn("fixed by the organisation", compliance.privacy_notice_html("", "", 0, ""))


class LogExportTest(unittest.TestCase):
    def test_copy_with_checksums_once_per_day(self):
        from app import compliance
        src = tmpdir("logsrc")
        (src / "app.log").write_text("hello", encoding="utf-8")
        audit = src / "audit.jsonl"
        audit.write_text('{"e": 1}\n', encoding="utf-8")
        dest = tmpdir("logdst")
        out = compliance.export_logs(dest, audit, src, day="20261212")
        self.assertEqual(out, dest / "PlantGuard-logs-20261212")
        self.assertEqual((out / "app.log").read_text(encoding="utf-8"), "hello")
        sums = (out / "SHA256SUMS.txt").read_text(encoding="ascii")
        self.assertIn(hashlib.sha256(b"hello").hexdigest() + "  app.log", sums)
        self.assertIn("audit.jsonl", sums)
        self.assertIsNone(compliance.export_logs(dest, audit, src, day="20261212"))   # already done today
        self.assertFalse(any(p.name.endswith(".partial") for p in dest.iterdir()))

    def test_network_folder_rejected_in_settings(self):
        from app.config import Settings
        s = Settings(Path(TMP_ROOT) / f"settings-logdir-{secrets.token_hex(3)}.json")
        with self.assertRaises(ValueError):
            s.update({"log_export_dir": "\\\\server\\share\\logs"})
        self.assertEqual(s["log_export_dir"], "")

    def test_network_folder_in_file_is_reset(self):
        from app.config import Settings
        p = Path(TMP_ROOT) / f"settings-logdir-{secrets.token_hex(3)}.json"
        p.write_text(json.dumps({"log_export_dir": "//server/share"}), encoding="utf-8")
        s = Settings(p)
        self.assertEqual(s["log_export_dir"], "")
        self.assertTrue(s.tampered)


class ClockTest(unittest.TestCase):
    def test_jump_detection(self):
        from app.compliance import ClockWatch
        w = ClockWatch(limit_s=120)
        self.assertEqual(w.check(wall=1000.0, mono=50.0), 0.0)        # first call: reference only
        self.assertEqual(w.check(wall=1060.0, mono=110.0), 0.0)       # normal minute
        self.assertAlmostEqual(w.check(wall=1720.0, mono=170.0), 600.0)   # set forward 10 min
        self.assertAlmostEqual(w.check(wall=1180.0, mono=230.0), -600.0)  # and back again

    def test_unsynchronised_sources(self):
        from app.compliance import clock_unsynchronised
        self.assertTrue(clock_unsynchronised("Local CMOS Clock"))
        self.assertTrue(clock_unsynchronised("Free-running System Clock"))
        self.assertFalse(clock_unsynchronised("ntp.plant.local,0x8"))
        self.assertFalse(clock_unsynchronised(None))                 # unknown is not reported as bad


class LegalHoldTest(unittest.TestCase):
    def _mgr(self, **s):
        from app.events import EventDB, EventManager
        mgr = EventManager(settings(save_clips=False, **s), EventDB(None, None), None, None, None, None)
        mgr.stopping = True
        return mgr

    def test_hold_blocks_delete_until_removed(self):
        mgr = self._mgr()
        mgr.db.insert(event("h1"))
        mgr.set_legal_hold("h1", True, "inquiry 12/2026")
        self.assertTrue(mgr.db.get("h1").legal_hold)
        self.assertFalse(mgr.delete("h1"))
        self.assertIsNotNone(mgr.db.get("h1"))
        mgr.set_legal_hold("h1", False)
        self.assertTrue(mgr.delete("h1"))
        self.assertIsNone(mgr.db.get("h1"))

    def test_retention_skips_held_events(self):
        mgr = self._mgr(delete_after_days=1)
        old = time.time() - 5 * 86400
        mgr.db.insert(event("old", ts=old))
        mgr.db.insert(event("held", ts=old))
        mgr.set_legal_hold("held", True)
        self.assertEqual(mgr.retention(), 1)
        self.assertIsNone(mgr.db.get("old"))
        self.assertIsNotNone(mgr.db.get("held"))

    def test_old_database_gets_the_column(self):
        from app.events import KIND_DB, EventDB
        from app.security import crypto
        key = secrets.token_bytes(32)
        p = Path(TMP_ROOT) / f"events-old-{secrets.token_hex(3)}.pgdb"
        old_sql = ("CREATE TABLE events (id TEXT PRIMARY KEY, ts REAL NOT NULL, type TEXT NOT NULL, label TEXT, "
                   "category TEXT, severity TEXT, zone_id TEXT, zone_name TEXT, track_id INTEGER, confidence REAL, "
                   "detail TEXT, box TEXT, has_snap INTEGER DEFAULT 0, has_clip INTEGER DEFAULT 0, clip_id TEXT, "
                   "status TEXT DEFAULT 'new', comment TEXT DEFAULT '', acted_at REAL, camera TEXT DEFAULT '');"
                   "INSERT INTO events (id, ts, type) VALUES ('v22', 1.0, 'fire');")
        crypto.write_encrypted_file(p, key, old_sql.encode("utf-8"), KIND_DB)
        db = EventDB(p, key)
        self.assertIsNone(db.load_error)
        e = db.get("v22")
        self.assertIsNotNone(e)
        self.assertFalse(e.legal_hold)


class BilingualTest(unittest.TestCase):
    def tearDown(self):
        from app import i18n
        i18n.set_mode("bilingual")

    def test_modes(self):
        from app import i18n
        i18n.set_mode("bilingual")
        self.assertEqual(i18n.t("Alerts"), "Alerts / अलर्ट")
        self.assertEqual(i18n.t("Alerts", "\n"), "Alerts\nअलर्ट")
        self.assertEqual(i18n.t("not translated"), "not translated")
        i18n.set_mode("en")
        self.assertEqual(i18n.t("Alerts"), "Alerts")
        i18n.set_mode("anything else")
        self.assertEqual(i18n.mode(), "bilingual")

    def test_every_alarm_type_has_hindi(self):
        from app import i18n
        from app.engine.rules import EVENT_TYPES
        missing = [lbl for lbl, _s, _c in EVENT_TYPES.values() if lbl not in i18n.HI]
        self.assertEqual(missing, [])
        for sev in ("critical", "high", "medium", "low"):
            self.assertIn(sev.capitalize(), i18n.HI)

    def test_alert_status_texts_have_hindi(self):
        from app import i18n
        try:
            from app.ui import alerts_tab       # imports Qt
        except ImportError as e:
            self.skipTest(f"Qt not available: {e}")
        for v in alerts_tab.STATUS_TXT.values():
            self.assertIn(v, i18n.HI)


if __name__ == "__main__":
    unittest.main()
