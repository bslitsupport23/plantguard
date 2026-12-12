"""Regression tests for the third (independent) review round - see docs/SECURITY-REVIEW.md section 6."""
import json
import math
import unittest
from copy import deepcopy
from pathlib import Path

from tests import TMP_ROOT
from app.config import DEFAULTS


def settings(**over):
    s = deepcopy(DEFAULTS)
    s.update(over)
    return s


class ZoneParamTest(unittest.TestCase):
    def test_bad_params_are_dropped_or_clamped(self):
        from app.engine.zones import clean_params
        got = clean_params("work_area", {"max_people": "five", "dwell_seconds": float("nan"),
                                         "lone_worker_minutes": -3, "unknown": 1})
        self.assertEqual(got, {"lone_worker_minutes": 0})          # text / NaN / unknown dropped, -3 clamped
        self.assertEqual(clean_params("work_area", {}), {})
        self.assertEqual(clean_params("no_such_kind", {"max_people": 3}), {})

    def test_fraction_params_stay_between_0_and_1(self):
        from app.engine.zones import KINDS, clean_params
        kind = next(k for k, m in KINDS.items() if "change_fraction" in m["params"])
        self.assertEqual(clean_params(kind, {"change_fraction": 7.0})["change_fraction"], 1.0)

    def test_import_with_text_param_does_not_break_rules(self):
        from app.engine.zones import ZoneSet
        zs = ZoneSet(None, None)
        zs.import_json(json.dumps({"zones": [{"kind": "work_area", "name": "A",
                                               "points": [[0, 0], [1, 0], [1, 1]],
                                               "params": {"max_people": "five"}}]}))
        z = zs.zones[0]
        self.assertNotIn("max_people", z.params)
        self.assertEqual(int(z.param("max_people", 0)), 0)           # default applies, no ValueError

    def test_import_error_never_echoes_file_text(self):
        from app.engine.zones import ZoneSet
        zs = ZoneSet(None, None)
        evil = "<img src=file://host/share/x.png>"
        with self.assertRaises(ValueError) as cm:
            zs.import_json(json.dumps({"zones": [{"kind": "work_area", "name": evil, "points": [[evil, 0]]}]}))
        self.assertNotIn("<img", str(cm.exception))


class EventFilterTest(unittest.TestCase):
    def _mgr(self, **s):
        from app.events import EventDB, EventManager
        mgr = EventManager(settings(save_clips=False, **s), EventDB(None, None), None, None, None, None)
        got = []
        mgr.listeners.append(got.append)
        return mgr, got

    def test_second_man_down_outside_zones_still_alarms(self):
        from app.engine.rules import Finding
        mgr, got = self._mgr(alert_cooldown_seconds=120)
        mgr.submit([Finding("man_down", "man_down:1", track_id=1)], None, 1000.0)
        mgr.submit([Finding("man_down", "man_down:2", track_id=2)], None, 1060.0)    # another worker
        self.assertEqual(len(got), 2)

    def test_non_critical_zone_dedup_unchanged(self):
        from app.engine.rules import Finding
        mgr, got = self._mgr(alert_cooldown_seconds=120)
        mgr.submit([Finding("intrusion", "intrusion:z1:1", zone_id="z1", track_id=1)], None, 1000.0)
        mgr.submit([Finding("intrusion", "intrusion:z1:2", zone_id="z1", track_id=2)], None, 1010.0)
        self.assertEqual(len(got), 1)

    def test_finding_has_inferred_flag(self):
        from app.engine.rules import Finding
        self.assertFalse(Finding("no_vest", "k").inferred)
        self.assertTrue(Finding("no_vest", "k", inferred=True).inferred)


class SettingsTypeTest(unittest.TestCase):
    def test_wrong_type_in_file_keeps_default(self):
        from app.config import Settings
        p = Path(TMP_ROOT) / "settings-types.json"
        p.write_text(json.dumps({"detector_fps": "fast", "alarm_sound": "yes", "camera_name": 5,
                                 "alert_cooldown_seconds": 30}), encoding="utf-8")
        s = Settings(p)
        self.assertEqual(s["detector_fps"], DEFAULTS["detector_fps"])
        self.assertEqual(s["alarm_sound"], DEFAULTS["alarm_sound"])
        self.assertEqual(s["camera_name"], DEFAULTS["camera_name"])
        self.assertEqual(s["alert_cooldown_seconds"], 30)
        self.assertTrue(s.tampered)

    def test_update_ignores_invalid_value_only(self):
        from app.config import Settings
        s = Settings(Path(TMP_ROOT) / "settings-types2.json")
        changed = s.update({"detector_fps": float("nan"), "camera_name": "Gate 3"})
        self.assertEqual(changed, ["camera_name"])
        self.assertFalse(math.isnan(float(s["detector_fps"])))


class FfmpegInputTest(unittest.TestCase):
    def test_input_without_whitelist_is_refused(self):
        from app.ffmpeg_util import LOCAL_ONLY, TrustedFFmpeg
        TrustedFFmpeg._check_inputs(LOCAL_ONLY + ["-f", "image2pipe", "-i", "pipe:0", "out.mp4"])
        TrustedFFmpeg._check_inputs(["-f", "lavfi", "-i", "color=c=black:s=64x64", "-f", "null", "-"])
        with self.assertRaises(RuntimeError):
            TrustedFFmpeg._check_inputs(["-i", "rtsp://8.8.8.8/x", "out.mp4"])
        with self.assertRaises(RuntimeError):     # the whitelist covers only the input right after it
            TrustedFFmpeg._check_inputs(LOCAL_ONLY + ["-i", "pipe:0", "-i", "http://example.com/a"])


class RecoveryKdfTest(unittest.TestCase):
    def test_weakened_kdf_is_refused(self):
        from app.security.vault import Vault, VaultError
        p = Path(TMP_ROOT) / "weak.mrkey"
        p.write_text(json.dumps({"kdf": {"name": "scrypt", "n": 1024, "r": 8, "p": 1, "salt": "00" * 16},
                                 "nonce": "00" * 12, "ciphertext": ""}), encoding="utf-8")
        with self.assertRaises(VaultError):
            Vault.read_recovery(p, "any passphrase at all")


if __name__ == "__main__":
    unittest.main()
