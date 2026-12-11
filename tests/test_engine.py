"""Engine tests on synthetic data: geometry, tracker, zones, every rule family,
LAN policy, events and reports. No camera, GPU or model files needed."""
import subprocess
import sys
import textwrap
import time
import unittest
from collections import deque
from copy import deepcopy
from pathlib import Path

import numpy as np

from tests import TMP_ROOT
from app.config import DEFAULTS
from app.engine import geometry as G
from app.engine.analytics import CameraHealth, SceneAnalytics
from app.engine.fire import FireAnalyzer, FireRegion
from app.engine.rules import Ctx, RuleEngine
from app.engine.runtime import letterbox, nms
from app.engine.tracker import Track, Tracker
from app.engine.zones import Zone, ZoneSet
from app.security import lan


def settings(**over):
    s = deepcopy(DEFAULTS)
    s.update(over)
    return s


def person(tid, box, now, hist=None, **attrs):
    t = Track(id=tid, cls="person", box=box, score=0.9, first_seen=now - 10, last_seen=now, hits=10)
    for (tt, b) in (hist or [(now, box)]):
        fx, fy = G.foot(b)
        t.history.append((tt, fx, fy, b[3] - b[1]))
    t.attrs.update(attrs)
    return t


class _Ana:
    def __init__(self, states=None):
        self._s = states or {}

    def state(self, zid):
        return self._s.get(zid)


def ctx(now, persons=(), vehicles=(), zones=(), fire=(), s=None, **kw):
    return Ctx(now=now, w=1000, h=1000, persons=list(persons), vehicles=list(vehicles), objects=[], phones=[],
               fire=list(fire), health={}, signal_ok=True, zones=list(zones), analytics=kw.pop("ana", _Ana()),
               settings=s or settings(), ppe_checkable={"helmet", "vest"}, **kw)


class GeometryTest(unittest.TestCase):
    def test_point_in_poly_and_box_overlap(self):
        sq = [(0, 0), (10, 0), (10, 10), (0, 10)]
        self.assertTrue(G.point_in_poly((5, 5), sq))
        self.assertFalse(G.point_in_poly((15, 5), sq))
        self.assertTrue(G.box_overlap_poly((8, -20, 14, 5), sq))      # bottom edge touches the zone
        self.assertFalse(G.box_overlap_poly((20, 0, 30, 5), sq))

    def test_segments_and_iou(self):
        self.assertTrue(G.segments_cross((0, 0), (10, 10), (0, 10), (10, 0)))
        self.assertFalse(G.segments_cross((0, 0), (1, 1), (5, 5), (6, 7)))
        self.assertAlmostEqual(G.iou((0, 0, 10, 10), (0, 0, 10, 10)), 1.0)
        self.assertAlmostEqual(G.iou((0, 0, 10, 10), (20, 20, 30, 30)), 0.0)
        m = G.iou_matrix(np.array([[0, 0, 10, 10]], float), np.array([[5, 0, 15, 10]], float))
        self.assertAlmostEqual(float(m[0, 0]), 1 / 3, places=3)


class ZoneTest(unittest.TestCase):
    def test_schedule_wraps_midnight(self):
        z = Zone.new("restricted", [(0, 0), (1, 0), (1, 1)])
        z.schedule = "22:00-06:00"
        t = time.mktime((2026, 12, 9, 23, 30, 0, 0, 0, -1))
        self.assertTrue(z.active_now(t))
        self.assertFalse(z.active_now(time.mktime((2026, 12, 9, 12, 0, 0, 0, 0, -1))))
        z.enabled = False
        self.assertFalse(z.active_now(t))

    def test_encrypted_roundtrip(self):
        import secrets
        key = secrets.token_bytes(32)
        p = Path(TMP_ROOT) / "zones-test.pgz"
        zs = ZoneSet(p, key)
        zs.add(Zone.new("work_area", [(0.1, 0.1), (0.9, 0.1), (0.9, 0.9)], "Melt shop floor"))
        self.assertNotIn(b"Melt shop", p.read_bytes())
        again = ZoneSet(p, key)
        self.assertEqual(again.zones[0].name, "Melt shop floor")
        self.assertEqual(again.zones[0].required_ppe, ["helmet", "vest"])
        wrong = ZoneSet(p, secrets.token_bytes(32))
        self.assertTrue(wrong.load_error)


class TrackerTest(unittest.TestCase):
    def test_ids_stable_while_walking_and_through_short_gap(self):
        tr = Tracker()
        t0 = 1000.0
        ids = set()
        for i in range(30):
            if 12 <= i <= 14:                 # occluded for 3 frames
                tracks = tr.update([], t0 + i * 0.1)
                continue
            x = 100 + i * 5
            tracks = tr.update([((x, 100, x + 60, 260), 0.9, "person"),
                                ((600, 300, 800, 420), 0.8, "truck")], t0 + i * 0.1)
            ids |= {t.id for t in tracks if t.cls == "person"}
        self.assertEqual(len(ids), 1)
        p = next(t for t in tracks if t.cls == "person")
        self.assertTrue(p.confirmed)
        self.assertGreater(p.speed_px(1.0)[0], 30)

    def test_classes_never_merge(self):
        tr = Tracker()
        for i in range(5):
            tracks = tr.update([((100, 100, 200, 300), 0.9, "person"), ((100, 100, 200, 300), 0.9, "car")], 10 + i)
        self.assertEqual(len({t.id for t in tracks}), 2)


class RulesTest(unittest.TestCase):
    def setUp(self):
        self.r = RuleEngine()

    def run_for(self, seconds, make_ctx, step=0.25, t0=5000.0):
        found = []
        t = t0
        while t <= t0 + seconds:
            found += self.r.evaluate(make_ctx(t))
            t += step
        return found

    def test_restricted_intrusion_needs_grace_time(self):
        z = Zone.new("restricted", [(0.0, 0.5), (0.5, 0.5), (0.5, 1.0), (0.0, 1.0)])
        p = person(1, (100, 600, 160, 800), 0)
        f = self.run_for(1.0, lambda t: ctx(t, [p], zones=[z]))
        self.assertFalse([x for x in f if x.type == "intrusion"])
        f = self.run_for(3.0, lambda t: ctx(t, [p], zones=[z]), t0=5001.25)
        self.assertTrue([x for x in f if x.type == "intrusion"])
        outside = person(2, (700, 100, 760, 300), 0)
        f = self.run_for(3.0, lambda t: ctx(t, [outside], zones=[z]), t0=6000)
        self.assertFalse([x for x in f if x.type == "intrusion"])

    def test_ppe_violation_persists_before_alarm(self):
        def obs(now, wearing):
            return {"helmet": deque([(now - k * 0.25, wearing, 0.8) for k in range(8)], maxlen=24)}
        p = person(3, (100, 100, 200, 400), 0)

        def mk(t):
            p.attrs["ppe_obs"] = obs(t, False)
            return ctx(t, [p], s=settings(global_ppe="helmet"))
        f = self.run_for(1.0, mk)
        self.assertFalse([x for x in f if x.type == "no_helmet"])
        f = self.run_for(4.0, mk, t0=5001.25)
        self.assertTrue([x for x in f if x.type == "no_helmet" and x.track_id == 3])

        p2 = person(4, (100, 100, 200, 400), 0)

        def ok(t):
            p2.attrs["ppe_obs"] = obs(t, True)
            return ctx(t, [p2], s=settings(global_ppe="helmet"))
        self.assertFalse([x for x in self.run_for(6.0, ok, t0=7000) if x.type.startswith("no_")])
        self.assertTrue(p2.attrs["ppe_status"]["helmet"])

    def test_zone_ppe_overrides_global(self):
        z = Zone.new("hot_process", [(0, 0), (1, 0), (1, 1), (0, 1)])
        z.required_ppe = ["vest"]
        p = person(5, (100, 100, 200, 400), 0)

        def mk(t):
            p.attrs["ppe_obs"] = {"vest": deque([(t, False, 0.9)] * 6), "helmet": deque([(t, False, 0.9)] * 6)}
            return ctx(t, [p], zones=[z], s=settings(global_ppe="helmet"))
        types = {x.type for x in self.run_for(5.0, mk)}
        self.assertIn("no_vest", types)
        self.assertNotIn("no_helmet", types)

    def test_man_down_after_lying_still(self):
        lying = (100, 500, 400, 600)            # wider than tall
        p = person(6, lying, 0)

        def mk(t):
            p.history.clear()
            for k in range(40):
                fx, fy = G.foot(lying)
                p.history.append((t - 12 + k * 0.3, fx, fy, 100))
            return ctx(t, [p], s=settings(man_down_seconds=5))
        f = self.run_for(7.0, mk)
        self.assertTrue([x for x in f if x.type == "man_down"])

    def test_vehicle_proximity_only_when_moving(self):
        now = 9000.0

        def truck(moving):
            hist = [(now - 1 + k * 0.1, (300 + (k * 20 if moving else 0), 300, 600 + (k * 20 if moving else 0), 500))
                    for k in range(11)]
            v = Track(id=50, cls="truck", box=hist[-1][1], score=0.9, first_seen=0, last_seen=now, hits=10)
            for tt, b in hist:
                fx, fy = G.foot(b)
                v.history.append((tt, fx, fy, b[3] - b[1]))
            return v
        p = person(7, (820, 330, 860, 480), now)
        f = self.run_for(1.0, lambda t: ctx(t, [p], [truck(True)]), t0=now)
        self.assertTrue([x for x in f if x.type == "vehicle_proximity"])
        self.r = RuleEngine()
        f = self.run_for(1.0, lambda t: ctx(t, [p], [truck(False)]), t0=now)
        self.assertFalse([x for x in f if x.type == "vehicle_proximity"])

    def test_tripwire_and_gate_counting(self):
        trip = Zone.new("tripwire", [(0.5, 0.0), (0.5, 1.0)])
        gate = Zone.new("gate", [(0.5, 0.0), (0.5, 1.0)])
        now = 100.0
        p = person(8, (520, 100, 560, 300), now, hist=[(now - 0.2, (440, 100, 480, 300)), (now, (520, 100, 560, 300))])
        f = self.r.evaluate(ctx(now, [p], zones=[trip, gate]))
        self.assertTrue([x for x in f if x.type == "tripwire"])
        c = self.r.counters[gate.id]
        self.assertEqual(c["in"] + c["out"], 1)

    def test_fire_needs_votes(self):
        reg = FireRegion("fire", (10, 10, 50, 50), 0.8, "basic")
        s = settings(fire_confirm_frames=6)
        found = []
        for i in range(5):
            found += self.r.evaluate(ctx(100 + i, fire=[reg], s=s))
        self.assertFalse([x for x in found if x.type == "fire"])
        found += self.r.evaluate(ctx(106, fire=[reg], s=s))
        self.assertTrue([x for x in found if x.type == "fire"])

    def test_crowding_and_vehicle_in_walkway(self):
        z = Zone.new("work_area", [(0, 0), (1, 0), (1, 1), (0, 1)])
        z.params["max_people"] = 2
        walk = Zone.new("pedestrian_only", [(0, 0), (1, 0), (1, 1), (0, 1)])
        ps = [person(20 + i, (100 + i * 100, 100, 160 + i * 100, 300), 0) for i in range(3)]
        v = Track(id=60, cls="forklift", box=(500, 500, 700, 700), score=0.9, first_seen=0, last_seen=0, hits=10)
        f = self.run_for(6.0, lambda t: ctx(t, ps, [v], zones=[z, walk]))
        types = {x.type for x in f}
        self.assertIn("crowding", types)
        self.assertIn("vehicle_in_walkway", types)

    def test_camera_health_and_signal_loss(self):
        def mk(t):
            c = ctx(t)
            c.health = {"camera_covered": True}
            return c
        self.assertTrue([x for x in self.run_for(11.0, mk) if x.type == "camera_covered"])

        def lost(t):
            c = ctx(t)
            c.signal_ok = False
            return c
        self.assertTrue([x for x in self.run_for(6.0, lost, t0=8000) if x.type == "signal_lost"])


class PixelAnalyticsTest(unittest.TestCase):
    def test_covered_camera(self):
        h = CameraHealth()
        st = h.update(np.full((180, 320), 40, np.uint8))
        self.assertTrue(st["camera_covered"])

    def test_flickering_flame_detected_and_excluded(self):
        fa = FireAnalyzer()
        rng = np.random.default_rng(1)
        regions = []
        for i in range(8):
            img = np.full((360, 640, 3), 60, np.uint8)
            v = 255 if i % 2 else 190
            img[150:230, 300:360] = (30, 120 + (v - 150) // 2, v)    # BGR orange that flickers
            regions = fa.analyze(img, None)
        self.assertTrue([r for r in regions if r.kind == "fire"])
        mask = np.zeros((360, 640), np.uint8)
        mask[100:300, 250:420] = 255                                   # hot-process zone
        fa2 = FireAnalyzer()
        for i in range(8):
            img = np.full((360, 640, 3), 60, np.uint8)
            v = 255 if i % 2 else 190
            img[150:230, 300:360] = (30, 120 + (v - 150) // 2, v)
            regions = fa2.analyze(img, mask)
        self.assertFalse([r for r in regions if r.kind == "fire"])

    def test_keep_clear_change_detected(self):
        sa = SceneAnalytics()
        z = Zone.new("keep_clear", [(0.1, 0.1), (0.5, 0.1), (0.5, 0.5), (0.1, 0.5)])
        empty = np.full((360, 640, 3), 90, np.uint8)
        for _ in range(3):
            sa.update(empty, [z], [], [])
        blocked = empty.copy()
        blocked[60:170, 80:300] = 220
        for _ in range(3):
            sa.update(blocked, [z], [], [])
        self.assertGreater(sa.state(z.id).change, 0.3)


class RuntimeHelpersTest(unittest.TestCase):
    def test_letterbox_and_nms(self):
        img = np.zeros((360, 640, 3), np.uint8)
        out, r = letterbox(img, 640)
        self.assertEqual(out.shape, (640, 640, 3))
        self.assertAlmostEqual(r, 1.0)
        self.assertEqual(int(out[500, 10, 0]), 114)
        boxes = np.array([[0, 0, 10, 10], [1, 1, 11, 11], [0, 0, 10, 10]], np.float32)
        keep = nms(boxes, np.array([0.9, 0.8, 0.7], np.float32), np.array([0, 0, 1]))
        self.assertEqual(sorted(keep), [0, 2])                       # different class survives


class LanPolicyTest(unittest.TestCase):
    def test_rtsp_validation(self):
        self.assertEqual(lan.parse_rtsp("rtsp://192.168.1.64:554/Streaming/Channels/101"), ("192.168.1.64", 554))
        self.assertEqual(lan.parse_rtsp("rtsp://10.2.3.4/live")[1], 554)
        for bad in ("rtsp://8.8.8.8/x", "rtsp://camera.local/x", "http://192.168.1.5/x", "rtsp://127.0.0.1/x",
                    "rtsp://0.0.0.0/x", "rtsp://192.168.1.5/x y", "rtsp://172.32.0.1/x", ""):
            self.assertIsNotNone(lan.rtsp_problem(bad), bad)
        self.assertEqual(lan.redact("rtsp://admin:secret@192.168.1.64/x"), "rtsp://***@192.168.1.64/x")

    def test_firewall_complement(self):
        spec = lan.complement_ranges({"192.168.1.64"})
        self.assertEqual(spec, "0.0.0.0-192.168.1.63,192.168.1.65-255.255.255.255")
        from app.security import firewall
        self.assertEqual(firewall.remote_spec(set()), "any")
        with self.assertRaises(ValueError):
            firewall.remote_spec({"8.8.8.8"})

    def test_settings_reject_internet_camera(self):
        from app.config import Settings
        s = Settings(Path(TMP_ROOT) / "settings-lan.json")
        with self.assertRaises(ValueError):
            s.update({"rtsp_url": "rtsp://8.8.8.8/stream"})
        with self.assertRaises(ValueError):
            s.update({"relay_modbus_host": "example.com"})
        s.update({"rtsp_url": "rtsp://192.168.10.20/stream", "source_type": "rtsp"})
        self.assertEqual(lan.allowed_hosts(s), {"192.168.10.20"})

    def test_unusable_evidence_folder_falls_back(self):
        from app.config import DEFAULTS as D, Settings
        s = Settings(Path(TMP_ROOT) / "settings-dir.json")
        blocker = Path(TMP_ROOT) / "not-a-folder"
        blocker.write_text("x")                       # a FILE where the folder should be -> mkdir fails
        s._data["recordings_dir"] = str(blocker / "Evidence")
        got = s.recordings_dir
        self.assertEqual(str(got), D["recordings_dir"])
        self.assertTrue(got.is_dir())
        self.assertEqual(s.rejected_dir, str(blocker / "Evidence"))

    def test_guard_allows_only_lan_camera(self):
        code = textwrap.dedent(r"""
            import sys, socket
            sys.path.insert(0, sys.argv[1])
            from app.security import guard
            guard.install()
            res = {}
            def attempt(name, fn):
                try:
                    fn(); res[name] = "ALLOWED"
                except PermissionError:
                    res[name] = "blocked"
                except Exception as e:
                    res[name] = "neterror"          # allowed by the guard, failed on the network
            attempt("socket_offline", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            guard.set_lan_ports({"192.168.77.77": {554}})          # ports first: a host without ports = closed
            guard.set_lan_hosts({"192.168.77.77", "8.8.8.8"})      # public address must be dropped
            def conn(ip):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                try:
                    s.connect((ip, 554))
                finally:
                    s.close()
            attempt("lan_camera", lambda: conn("192.168.77.77"))
            attempt("internet", lambda: conn("8.8.8.8"))
            attempt("other_lan", lambda: conn("192.168.77.78"))
            attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
            guard.set_lan_ports({"192.168.77.77": {554}})
            def conn_port(ip, port):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                try:
                    s.connect((ip, port))
                finally:
                    s.close()
            attempt("camera_rtsp_port", lambda: conn_port("192.168.77.77", 554))
            attempt("camera_other_port", lambda: conn_port("192.168.77.77", 80))
            attempt("ipv6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
            print(res)
        """)
        root = str(Path(__file__).resolve().parent.parent)
        out = subprocess.run([sys.executable, "-c", code, root], capture_output=True, text=True, timeout=60)
        res = eval(out.stdout.strip().splitlines()[-1])
        self.assertEqual(res["socket_offline"], "blocked")
        self.assertNotEqual(res["lan_camera"], "blocked")
        self.assertNotEqual(res["camera_rtsp_port"], "blocked")
        for k in ("internet", "other_lan", "dns", "ipv6", "camera_other_port"):
            self.assertEqual(res[k], "blocked", k)

    def test_port_allow_list(self):
        self.assertEqual(lan.port_complement({554}), "1-553,555-65535")
        self.assertEqual(lan.port_complement({1, 502}), "2-501,503-65535")
        self.assertEqual(lan.port_complement({65535}), "1-65534")
        s = settings(source_type="rtsp", rtsp_url="rtsp://192.168.1.64:8554/live", rtsp_transport="tcp",
                     relay_type="modbus", relay_modbus_host="192.168.1.50")
        self.assertEqual(lan.allowed_endpoints(s), {"192.168.1.64": {8554}, "192.168.1.50": {502}})
        s["rtsp_transport"] = "udp"                       # RTP over UDP uses negotiated ports
        self.assertIsNone(lan.allowed_endpoints(s)["192.168.1.64"])
        for bad in ("rtsp://evil.com" + chr(0) + "@10.0.0.5/", "rtsp://10.0.0.5/" + chr(0xE9)):
            with self.assertRaises(ValueError):
                lan.parse_rtsp(bad)


class EventsTest(unittest.TestCase):
    def test_dedupe_cooldown_and_db(self):
        from app.engine.rules import Finding
        from app.events import EventDB, EventManager
        db = EventDB(None, None)
        mgr = EventManager(settings(alert_cooldown_seconds=60, save_clips=False), db, None, None, None, None)
        got = []
        mgr.listeners.append(got.append)
        f = Finding("intrusion", "intrusion:z1:5", box=(1, 2, 3, 4), zone_id="z1", zone_name="Furnace", track_id=5)
        mgr.submit([f], None, 1000.0)
        mgr.submit([f], None, 1010.0)                        # inside cooldown
        f2 = Finding("intrusion", "intrusion:z1:9", zone_id="z1", track_id=9)
        mgr.submit([f2], None, 1020.0)                       # same zone + type: zone-level de-dup
        mgr.submit([f], None, 1100.0)                        # after cooldown
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0].severity, "high")
        rows = db.query(since=0)
        self.assertEqual(len(rows), 2)
        mgr.set_status(rows[0].id, "false_alarm", comment="reflection")
        self.assertEqual(db.get(rows[0].id).status, "false_alarm")
        mgr.stopping = True

    def test_encrypted_db_roundtrip(self):
        import secrets
        from app.events import Event, EventDB
        key = secrets.token_bytes(32)
        p = Path(TMP_ROOT) / "events-test.pgdb"
        db = EventDB(p, key)
        db.insert(Event(id="abc", ts=1.0, type="fire", label="Fire / flame", category="Fire", severity="critical",
                        zone_id="", zone_name="Converter bay", track_id=None, confidence=0.9, detail="",
                        box="", has_snap=False, has_clip=False, clip_id="", status="new", comment="",
                        acted_at=None, camera="Cam"))
        db.add_stat("2026-12-09", "person_seconds", 100)
        db.add_stat("2026-12-09", "person_seconds", 50)
        db.save()
        self.assertNotIn(b"Converter bay", p.read_bytes())
        again = EventDB(p, key)
        self.assertEqual(again.get("abc").zone_name, "Converter bay")
        self.assertEqual(again.stats("2026-01-01")["2026-12-09"]["person_seconds"], 150)


class ReportsTest(unittest.TestCase):
    def test_summary_and_exports(self):
        from app import reports
        from app.events import Event

        def ev(i, t, sev, status):
            return Event(id=str(i), ts=1_765_000_000 + i * 3600, type=t, label=t, category="PPE", severity=sev,
                         zone_id="", zone_name="Bay 1", track_id=None, confidence=0.7, detail="", box="",
                         has_snap=False, has_clip=False, clip_id="", status=status, comment="", acted_at=None,
                         camera="Cam 1")
        events = [ev(1, "no_helmet", "high", "ack"), ev(2, "no_helmet", "high", "false_alarm"),
                  ev(3, "no_vest", "medium", "new")]
        s = reports.summarize(events, {"2026-12-09": {"person_seconds": 1000, "violation_seconds": 50}})
        self.assertEqual(s["total"], 3)
        self.assertAlmostEqual(s["ppe_compliance"], 0.95)
        self.assertAlmostEqual(s["alarm_precision"], 0.5)
        self.assertIn("no_helmet", reports.to_csv(events))
        self.assertIn("PPE compliance", reports.to_html("t", "p", s, events))

    def test_csv_neutralises_formulas(self):
        from app import reports
        self.assertEqual(reports._cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(reports._cell("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(reports._cell("-1+2"), "'-1+2")
        self.assertEqual(reports._cell("Bay 1"), "Bay 1")
        self.assertEqual(reports._cell(None), "")


class PpeCoverageTest(unittest.TestCase):
    OLD_GUIDE = ["helmet", "no_helmet", "vest", "no_vest", "goggles", "face_shield", "gloves", "no_gloves", "mask",
                 "ear_protection", "fire_suit", "harness", "safety_shoes", "person"]

    def test_every_zone_item_is_reachable(self):
        from app.engine import ppe
        from app.engine.zones import PPE_ITEMS
        cov = ppe.coverage(self.OLD_GUIDE)
        self.assertEqual(set(cov), set(PPE_ITEMS))          # nothing silently uncheckable
        self.assertEqual(cov["helmet"], "direct")
        self.assertEqual(cov["fire_suit"], "absence")
        full = Path(__file__).resolve().parent.parent / "training" / "ppe_classes.txt"
        names = [c.strip() for c in full.read_text(encoding="utf-8").splitlines() if c.strip()]
        self.assertEqual(names[:len(self.OLD_GUIDE)], self.OLD_GUIDE)   # old label indices unchanged
        self.assertTrue(all(k == "direct" for k in ppe.coverage(names).values()))
        self.assertEqual(set(ppe.coverage(names)), set(PPE_ITEMS))

    def test_absence_inference_only_for_clearly_visible_people(self):
        from app.engine import ppe
        now = time.time()
        near = person(1, (400, 100, 560, 560), now)        # 460 px tall, fully in a 1280x720 frame
        far = person(2, (50, 300, 80, 380), now)            # 80 px - too small to judge
        cut = person(3, (1150, 200, 1279, 719), now)        # touches the right / bottom edge
        dets = [((440, 110, 520, 160), 0.9, "helmet")]
        out = ppe.from_model([near, far, cut], dets, ["fire_suit", "goggles", "safety_shoes"], (720, 1280, 3))
        self.assertEqual(out[1]["helmet"], (True, 0.9))
        self.assertEqual(out[1]["fire_suit"][0], False)
        self.assertEqual(out[1]["goggles"][0], False)
        self.assertEqual(out[2], {})
        self.assertNotIn("safety_shoes", out[3])
        # a positive detection always wins over the inference
        dets.append(((420, 300, 540, 500), 0.8, "fire_suit"))
        out = ppe.from_model([near], dets, ["fire_suit"], (720, 1280, 3))
        self.assertEqual(out[1]["fire_suit"], (True, 0.8))
        # without absence items the old behaviour is unchanged
        self.assertNotIn("fire_suit", ppe.from_model([near], dets[:1], (), (720, 1280, 3))[1])


class HardeningTest(unittest.TestCase):
    def test_manifest_paths_stay_inside_the_model_folder(self):
        from app.engine.runtime import _inside
        d = Path(TMP_ROOT) / "models-x"
        d.mkdir(parents=True, exist_ok=True)
        self.assertIsNotNone(_inside(d, "detector.onnx"))
        for bad in ("../x.onnx", "..\\x.onnx", "C:/Windows/x.onnx", "/etc/x", "//host/share/x.onnx",
                    "a/../../x", "", "."):
            self.assertIsNone(_inside(d, bad), bad)

    def test_shred_never_overwrites_through_a_hard_link(self):
        import os
        from app.security import shred
        d = Path(TMP_ROOT) / "shred-x"
        d.mkdir(parents=True, exist_ok=True)
        victim, link = d / "victim.txt", d / "evidence.pgv"
        for p in (victim, link):
            if p.exists():
                p.unlink()
        victim.write_bytes(b"keep me")
        try:
            os.link(victim, link)
        except OSError:
            self.skipTest("hard links not supported here")
        self.assertTrue(shred.shred_file(link))
        self.assertFalse(link.exists())
        self.assertEqual(victim.read_bytes(), b"keep me")


if __name__ == "__main__":
    unittest.main()
