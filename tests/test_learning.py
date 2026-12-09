"""False-alarm reduction: learned memory, adaptive sensitivity, mutes and the image filters."""
import secrets
import time
import unittest
from collections import deque
from pathlib import Path

import numpy as np

from tests import TMP_ROOT
from tests.test_engine import ctx, person, settings
from app.engine.learning import AdaptiveTuner, LearningStore, descriptor
from app.engine.rules import Finding, RuleEngine
from app.engine.zones import Zone

BOX = (200, 100, 300, 300)


def scene(kind: str, noise: float = 0.0, seed: int = 0) -> np.ndarray:
    """Grey background with a striped 'object' in BOX - horizontal grey or vertical orange."""
    img = np.full((480, 640, 3), 90, np.uint8)
    x1, y1, x2, y2 = BOX
    if kind == "grey":
        for y in range(y1, y2):
            img[y, x1:x2] = 200 if (y // 8) % 2 else 40
    else:
        for x in range(x1, x2):
            img[y1:y2, x] = (0, 128, 255) if (x // 8) % 2 else (0, 40, 90)
    if noise:
        rng = np.random.default_rng(seed)
        img = np.clip(img.astype(np.float32) + rng.normal(0, noise, img.shape), 0, 255).astype(np.uint8)
    return img


class DescriptorTest(unittest.TestCase):
    def test_same_scene_similar_different_scene_not(self):
        a = descriptor(scene("grey"), BOX)
        a2 = descriptor(scene("grey", noise=3.0, seed=1), BOX)
        b = descriptor(scene("orange"), BOX)
        self.assertAlmostEqual(float(np.linalg.norm(a)), 1.0, places=4)
        self.assertGreater(float(a @ a2), 0.93)
        self.assertLess(float(a @ b), 0.6)


class MemoryTest(unittest.TestCase):
    def test_false_alarm_is_suppressed_only_when_same_rule_place_and_look(self):
        L = LearningStore(None, None)
        L.teach("no_helmet", "z1", scene("grey"), BOX, "false", "e1")
        v = L.judge("no_helmet", "z1", scene("grey", noise=3.0, seed=2), BOX)
        self.assertEqual(v.action, "suppress")
        self.assertIn("false alarm", v.reason)
        # other look, other place, other rule -> still an alarm
        self.assertEqual(L.judge("no_helmet", "z1", scene("orange"), BOX).action, "alarm")
        self.assertEqual(L.judge("no_helmet", "z1", scene("grey"), (500, 300, 600, 470)).action, "alarm")
        self.assertEqual(L.judge("no_vest", "z1", scene("grey"), BOX).action, "alarm")
        self.assertEqual(L.judge("no_helmet", "z2", scene("grey"), BOX).action, "alarm")

    def test_real_alarm_overrides_false_pattern(self):
        L = LearningStore(None, None)
        L.teach("intrusion", "z1", scene("grey"), BOX, "false", "e1")
        L.teach("intrusion", "z1", scene("grey", noise=2.0, seed=3), BOX, "true", "e2")
        self.assertEqual(L.judge("intrusion", "z1", scene("grey", noise=3.0, seed=4), BOX).action, "alarm")

    def test_relabelling_an_event_replaces_its_sample(self):
        L = LearningStore(None, None)
        L.teach("intrusion", "z1", scene("grey"), BOX, "false", "e1")
        L.teach("intrusion", "z1", scene("grey"), BOX, "true", "e1")
        self.assertEqual(L.counts(), (0, 1))

    def test_critical_rules_are_never_silenced(self):
        L = LearningStore(None, None)
        L.teach("fire", "", scene("orange"), BOX, "false", "e1")
        v = L.judge("fire", "", scene("orange"), BOX)
        self.assertEqual(v.action, "review")
        L.teach("signal_lost", "", scene("grey"), None, "false", "e2")
        self.assertEqual(L.counts(), (1, 0))             # signal loss is never learned

    def test_mutes_expire_and_zone_scope(self):
        L = LearningStore(None, None)
        now = time.time()
        L.mute("no_vest", "z1", 60)
        self.assertTrue(L.muted("no_vest", "z1", now))
        self.assertFalse(L.muted("no_vest", "z2", now))
        self.assertFalse(L.muted("no_helmet", "z1", now))
        self.assertFalse(L.muted("no_vest", "z1", now + 120))
        L.mute("running", "", 60)                         # whole view
        self.assertTrue(L.muted("running", "any-zone", now))

    def test_encrypted_persistence(self):
        key = secrets.token_bytes(32)
        p = Path(TMP_ROOT) / "learning-test.pgl"
        L = LearningStore(p, key)
        L.teach("no_helmet", "zoneX", scene("grey"), BOX, "false", "e1")
        L.mute("running", "", 600)
        L.save()
        self.assertNotIn(b"no_helmet", p.read_bytes())
        again = LearningStore(p, key)
        self.assertIsNone(again.load_error)
        self.assertEqual(again.counts(), (1, 0))
        self.assertEqual(len(again.active_mutes()), 1)
        self.assertEqual(again.judge("no_helmet", "zoneX", scene("grey"), BOX).action, "suppress")


class ManagerTest(unittest.TestCase):
    def _mgr(self, **over):
        from app.events import EventDB, EventManager, EvidenceStore
        key = secrets.token_bytes(32)
        ev = EvidenceStore(Path(TMP_ROOT) / f"evidence-{secrets.token_hex(3)}", key)
        db = EventDB(None, None)
        L = LearningStore(None, None)
        mgr = EventManager(settings(alert_cooldown_seconds=10, save_clips=False, **over), db, ev, None, None, None,
                           learning=L)
        mgr.stopping = True
        return mgr, db, L

    def test_marked_false_alarm_is_auto_suppressed_next_time(self):
        mgr, db, L = self._mgr()
        got = []
        mgr.listeners.append(got.append)
        f = Finding("no_helmet", "no_helmet:7", box=BOX, zone_id="z1", zone_name="Melt shop", track_id=7, conf=0.8)
        mgr.submit([f], scene("grey"), 1000.0)
        self.assertEqual(got[-1].status, "new")
        mgr.set_status(got[-1].id, "false_alarm")
        self.assertTrue(mgr.teach(got[-1].id, "false"))
        mgr.submit([f], scene("grey", noise=3.0, seed=5), 1020.0)
        self.assertEqual(got[-1].status, "suppressed")
        self.assertIn("auto-suppressed", got[-1].detail)
        self.assertEqual(mgr.active_alarms(window=1e12), [])
        # the operator says it was real after all -> similar events alarm again
        self.assertTrue(mgr.teach(got[-1].id, "true"))
        mgr.submit([f], scene("grey", noise=3.0, seed=6), 1200.0)       # suppressed records are throttled 10x
        self.assertEqual(got[-1].status, "new")

    def test_learning_can_be_switched_off(self):
        mgr, db, L = self._mgr(learning_enabled=False)
        L.teach("no_helmet", "z1", scene("grey"), BOX, "false", "x")
        got = []
        mgr.listeners.append(got.append)
        mgr.submit([Finding("no_helmet", "k", box=BOX, zone_id="z1", conf=0.8)], scene("grey"), 1000.0)
        self.assertEqual(got[-1].status, "new")

    def test_mute_blocks_events(self):
        mgr, db, L = self._mgr()
        mgr.mute("running", "", 3600)
        mgr.submit([Finding("running", "run:1", box=BOX)], scene("grey"), time.time())
        self.assertEqual(db.query(since=0), [])

    def test_alarm_outputs_ignore_suppressed(self):
        from app.alarm import AlarmOutputs
        from app.events import Event
        calls = []
        a = AlarmOutputs.__new__(AlarmOutputs)
        a.s = settings(alarm_sound=True, relay_min_severity="low")
        a.siren = type("S", (), {"play": lambda self, sev: calls.append("siren")})()
        a.relay = type("R", (), {"pulse": lambda self: calls.append("relay")})()
        e = Event(id="1", ts=0, type="fire", label="", category="Fire", severity="critical", zone_id="",
                  zone_name="", track_id=None, confidence=0, detail="", box="", has_snap=False, has_clip=False,
                  clip_id="", status="review", comment="", acted_at=None, camera="")
        a.on_event(e)
        self.assertEqual(calls, [])
        e.status = "new"
        a.on_event(e)
        self.assertEqual(calls, ["siren", "relay"])


class AdaptiveTest(unittest.TestCase):
    def _db_with(self, fa: int, tp: int):
        from app.events import Event, EventDB
        db = EventDB(None, None)
        now = time.time()
        for i in range(fa + tp):
            db.insert(Event(id=f"e{i}", ts=now - 3600, type="no_vest", label="", category="PPE", severity="medium",
                            zone_id="z1", zone_name="", track_id=None, confidence=0.5, detail="", box="",
                            has_snap=False, has_clip=False, clip_id="", status="false_alarm" if i < fa else "ack",
                            comment="", acted_at=None, camera=""))
        return db

    def test_many_false_alarms_need_longer_evidence_confirmations_relax(self):
        t = AdaptiveTuner(self._db_with(5, 0))
        self.assertEqual(t.get("no_vest", "z1").extra_hold, 5.0)
        self.assertAlmostEqual(t.get("no_vest", "z1").conf_add, 0.15)
        self.assertEqual(t.get("no_vest", "z2").extra_hold, 0.0)
        t = AdaptiveTuner(self._db_with(5, 2))
        self.assertEqual(t.get("no_vest", "z1").extra_hold, 1.0)
        t = AdaptiveTuner(self._db_with(40, 0))
        self.assertEqual(t.get("no_vest", "z1").extra_hold, 8.0)          # bounded

    def test_manager_applies_extra_hold(self):
        from app.events import EventManager
        db = self._db_with(4, 0)
        mgr = EventManager(settings(alert_cooldown_seconds=10, save_clips=False), db, None, None, None, None)
        mgr.stopping = True
        got = []
        mgr.listeners.append(got.append)
        f = Finding("no_vest", "no_vest:3", zone_id="z1", track_id=3, conf=0.9)
        t = 1000.0
        while t < 1003.5:                                   # 4 s extra hold not reached yet
            mgr.submit([f], None, t)
            t += 0.25
        self.assertEqual(got, [])
        while t < 1005.0:
            mgr.submit([f], None, t)
            t += 0.25
        self.assertEqual(len(got), 1)
        low = Finding("no_vest", "no_vest:4", zone_id="z1", track_id=4, conf=0.5)   # below raised floor
        for k in range(40):
            mgr.submit([low], None, 2000.0 + k * 0.25)
        self.assertEqual(len(got), 1)


class FilterTest(unittest.TestCase):
    def _ppe_ctx(self, p, t, **kw):
        p.attrs["ppe_obs"] = {"helmet": deque([(t - k * 0.25, False, 0.8) for k in range(8)], maxlen=24)}
        return ctx(t, [p] + kw.pop("others", []), s=settings(global_ppe="helmet"), **kw)

    def _run(self, make, seconds=6.0, t0=5000.0):
        r = RuleEngine()
        out, t = [], t0
        while t <= t0 + seconds:
            out += r.evaluate(make(t))
            t += 0.25
        return out

    def test_no_ppe_alarm_on_degraded_image(self):
        p = person(1, (100, 100, 200, 400), 0)
        self.assertFalse([f for f in self._run(lambda t: self._ppe_ctx(p, t, degraded=True))
                          if f.type == "no_helmet"])
        self.assertTrue([f for f in self._run(lambda t: self._ppe_ctx(p, t)) if f.type == "no_helmet"])

    def test_no_ppe_alarm_when_head_cut_off_or_occluded(self):
        p = person(2, (100, 0, 200, 300), 0)                 # head outside the image
        self.assertFalse([f for f in self._run(lambda t: self._ppe_ctx(p, t)) if f.type == "no_helmet"])
        a = person(3, (100, 100, 200, 400), 0)
        b = person(4, (120, 110, 220, 410), 0)               # standing in front of each other
        self.assertFalse([f for f in self._run(lambda t: self._ppe_ctx(a, t, others=[b]))
                          if f.type == "no_helmet" and f.track_id == 3])

    def test_static_dummy_raises_no_intrusion(self):
        z = Zone.new("restricted", [(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)])
        dummy = person(5, (100, 600, 160, 800), 0, moved=False)
        dummy.first_seen = 5000.0 - 3600
        self.assertFalse([f for f in self._run(lambda t: ctx(t, [dummy], zones=[z])) if f.type == "intrusion"])
        worker = person(6, (100, 600, 160, 800), 0, moved=True)
        self.assertTrue([f for f in self._run(lambda t: ctx(t, [worker], zones=[z])) if f.type == "intrusion"])

    def test_infrared_detection_and_flame_on_person_filter(self):
        from app.engine.fire import FireRegion
        from app.engine.pipeline import Engine, _is_infrared
        self.assertTrue(_is_infrared(np.full((240, 320, 3), 120, np.uint8)))
        self.assertFalse(_is_infrared(scene("orange") * 0 + np.array([0, 128, 255], np.uint8)))
        eng = Engine(settings(), None, None, None)
        p = person(7, (100, 100, 200, 400), 0)
        vest = FireRegion("fire", (130, 200, 170, 260), 0.7, "basic")       # orange vest on a worker
        real = FireRegion("fire", (500, 300, 560, 360), 0.7, "basic")
        model = FireRegion("fire", (130, 200, 170, 260), 0.8, "model")
        kept = eng._filter_fire([vest, real, model], [p], [], degraded=False)
        self.assertEqual(kept, [real, model])
        self.assertEqual(eng._filter_fire([vest, real, model], [p], [], degraded=True), [model])


if __name__ == "__main__":
    unittest.main()
