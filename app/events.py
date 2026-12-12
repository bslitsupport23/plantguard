"""Safety events: de-duplication, evidence and the encrypted event database.

For every new event:
  * snapshot   annotated JPEG (box + label) and the clean frame (for retraining)
  * clip       pre-roll (from the in-memory ring buffer) + post-roll, encoded
               by the trusted ffmpeg straight into an encrypted file - the
               plain video never touches the disk
  * database   in-memory SQLite, persisted only as an encrypted image
  * audit      one line in the hash-chained audit log
  * alarm      callback to the alarm outputs (UI banner, siren, relay)

Evidence files live in <evidence dir>/<random event id>.<part>.pgv - names
reveal nothing about time or type.
"""
from __future__ import annotations

import logging
import os
import secrets
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import cv2
import numpy as np

from .engine.learning import CRITICAL, INSTANT, AdaptiveTuner, LearningStore
from .engine.rules import EVENT_TYPES, Finding, category, default_severity, label
from .ffmpeg_util import LOCAL_ONLY
from .security import crypto, shred

log = logging.getLogger(__name__)
KIND_DB = "events"
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

_COLUMNS = ("id", "ts", "type", "label", "category", "severity", "zone_id", "zone_name", "track_id",
            "confidence", "detail", "box", "has_snap", "has_clip", "clip_id", "status", "comment",
            "acted_at", "camera", "legal_hold")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts REAL NOT NULL, type TEXT NOT NULL, label TEXT, category TEXT, severity TEXT,
    zone_id TEXT, zone_name TEXT, track_id INTEGER, confidence REAL, detail TEXT, box TEXT,
    has_snap INTEGER DEFAULT 0, has_clip INTEGER DEFAULT 0, clip_id TEXT, status TEXT DEFAULT 'new',
    comment TEXT DEFAULT '', acted_at REAL, camera TEXT DEFAULT '', legal_hold INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_ts ON events(ts);
CREATE TABLE IF NOT EXISTS stats (day TEXT, metric TEXT, value REAL, PRIMARY KEY (day, metric));
"""


@dataclass
class Event:
    id: str
    ts: float
    type: str
    label: str
    category: str
    severity: str
    zone_id: str
    zone_name: str
    track_id: int | None
    confidence: float
    detail: str
    box: str
    has_snap: bool
    has_clip: bool
    clip_id: str
    status: str
    comment: str
    acted_at: float | None
    camera: str
    legal_hold: bool = False           # under inquiry: never deleted (retention, storage cap or operator)

    @property
    def stamp(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.ts))

    @property
    def rank(self) -> int:
        return SEV_RANK.get(self.severity, 1)


class EventDB:
    def __init__(self, path: Path | None, kek: bytes | None):
        self.path = Path(path) if path else None
        self._kek = kek
        self._lock = threading.RLock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("PRAGMA temp_store=MEMORY")
        self.load_error: str | None = None
        self.dirty = False
        self._save_lock = threading.Lock()
        self._load()
        self.db.executescript(_SCHEMA)
        # databases written before v2.3 have no legal_hold column
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(events)").fetchall()}
        if "legal_hold" not in cols:
            self.db.execute("ALTER TABLE events ADD COLUMN legal_hold INTEGER DEFAULT 0")

    def _load(self):
        if not self.path:
            return
        for p in (self.path, self.path.with_suffix(".bak")):
            if not p.exists():
                continue
            # OSError (file locked by antivirus, no access) is NOT caught: starting with an empty database
            # would overwrite the real one at the next save - the start-up error message is the safe outcome
            try:
                blob = crypto.read_encrypted_file(p, self._kek, KIND_DB)
            except crypto.IntegrityError as e:
                self.load_error = f"{p.name}: {e}"
                continue
            try:
                if hasattr(self.db, "deserialize") and blob[:16] == b"SQLite format 3\x00":
                    self.db.deserialize(blob)
                else:
                    self.db.executescript(blob.decode("utf-8"))
            except (sqlite3.Error, UnicodeDecodeError, ValueError, MemoryError) as e:
                # decrypts, but is not a valid database: try the backup, then set both aside
                self.load_error = f"{p.name}: not a valid database ({type(e).__name__})"
                self.db = sqlite3.connect(":memory:", check_same_thread=False)   # drop half-loaded data
                self.db.execute("PRAGMA temp_store=MEMORY")
                continue
            self.db.execute("PRAGMA temp_store=MEMORY")
            if p != self.path:
                self.load_error = "event database was damaged - restored the previous copy"
            return
        if self.load_error:
            # unreadable with this key (other vault / damage): keep the files aside, never overwrite them
            ts = int(time.time())
            for p in (self.path, self.path.with_suffix(".bak")):
                if p.exists():
                    try:
                        os.replace(p, p.with_name(f"{p.name}.unreadable-{ts}"))
                    except OSError:
                        pass

    def save(self):
        if not self.path:
            return
        with self._save_lock:                       # saver thread and shutdown never write at once
            with self._lock:
                blob = self.db.serialize() if hasattr(self.db, "serialize") else \
                    "\n".join(self.db.iterdump()).encode("utf-8")
                self.dirty = False
            try:
                if self.path.exists():
                    try:
                        os.replace(self.path, self.path.with_suffix(".bak"))
                    except OSError:
                        pass
                crypto.write_encrypted_file(self.path, self._kek, blob, KIND_DB)
            except Exception:
                self.dirty = True                     # retry on the next save
                raise

    def insert(self, e: Event):
        with self._lock:
            vals = [getattr(e, c) for c in _COLUMNS]
            self.db.execute(f"INSERT OR REPLACE INTO events ({','.join(_COLUMNS)}) VALUES "
                            f"({','.join('?' * len(_COLUMNS))})", vals)
            self.dirty = True

    def update(self, eid: str, **fields):
        if not fields:
            return
        with self._lock:
            cols = ", ".join(f"{k}=?" for k in fields if k in _COLUMNS)
            if not cols:                       # no real column: "SET  WHERE" would be invalid SQL
                return
            self.db.execute(f"UPDATE events SET {cols} WHERE id=?",
                            [v for k, v in fields.items() if k in _COLUMNS] + [eid])
            self.dirty = True

    def delete(self, eid: str):
        with self._lock:
            self.db.execute("DELETE FROM events WHERE id=?", (eid,))
            self.dirty = True

    def _rows(self, where: str = "", params=(), limit: int | None = None) -> list[Event]:
        sql = f"SELECT {', '.join(_COLUMNS)} FROM events {where} ORDER BY ts DESC"
        if limit:
            sql += f" LIMIT {int(limit)}"
        with self._lock:
            rows = self.db.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(zip(_COLUMNS, r))
            d["has_snap"], d["has_clip"] = bool(d["has_snap"]), bool(d["has_clip"])
            d["legal_hold"] = bool(d.get("legal_hold") or 0)
            out.append(Event(**d))
        return out

    def get(self, eid: str) -> Event | None:
        r = self._rows("WHERE id=?", (eid,))
        return r[0] if r else None

    def query(self, since: float = 0.0, until: float | None = None, category: str = "", severity: str = "",
              status: str = "", text: str = "", limit: int = 2000) -> list[Event]:
        cond, params = ["ts >= ?"], [since]
        if until:
            cond.append("ts < ?")
            params.append(until)
        if category:
            cond.append("category = ?")
            params.append(category)
        if severity:
            cond.append("severity = ?")
            params.append(severity)
        if status:
            cond.append("status = ?")
            params.append(status)
        if text:
            cond.append("(label LIKE ? OR zone_name LIKE ? OR comment LIKE ? OR detail LIKE ?)")
            params += [f"%{text}%"] * 4
        return self._rows("WHERE " + " AND ".join(cond), params, limit)

    def older_than(self, ts: float) -> list[Event]:
        return self._rows("WHERE ts < ?", (ts,))

    def add_stat(self, day: str, metric: str, value: float):
        with self._lock:
            self.db.execute("INSERT INTO stats(day, metric, value) VALUES (?,?,?) "
                            "ON CONFLICT(day, metric) DO UPDATE SET value = value + excluded.value",
                            (day, metric, value))
            self.dirty = True

    def stats(self, since_day: str) -> dict[str, dict[str, float]]:
        with self._lock:
            rows = self.db.execute("SELECT day, metric, value FROM stats WHERE day >= ?", (since_day,)).fetchall()
        out: dict[str, dict[str, float]] = {}
        for d, m, v in rows:
            out.setdefault(d, {})[m] = v
        return out


class EvidenceStore:
    def __init__(self, root: Path, kek: bytes):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._kek = kek

    def path(self, eid: str, part: str) -> Path:
        return self.root / f"{eid}.{part}.pgv"

    def put(self, eid: str, part: str, data: bytes):
        crypto.write_encrypted_file(self.path(eid, part), self._kek, data, f"{part}:{eid}")

    def get(self, eid: str, part: str) -> bytes | None:
        p = self.path(eid, part)
        if not p.exists():
            return None
        return crypto.read_encrypted_file(p, self._kek, f"{part}:{eid}")

    def writer(self, eid: str, part: str) -> crypto.EncryptedWriter:
        return crypto.EncryptedWriter(self.path(eid, part), self._kek, f"{part}:{eid}")

    def decrypt_to(self, eid: str, part: str, out: Path, strict: bool = True):
        """Decrypt to a plain file. strict (default): a finished clip must be complete - cutting the
        end of an incident off would otherwise go unnoticed. strict=False only for crash recovery.
        A partial plaintext output is removed on failure."""
        reader = crypto.EncryptedReader(self.path(eid, part), self._kek, f"{part}:{eid}")
        try:
            with open(out, "wb") as f:
                for chunk in reader.chunks(allow_truncated=not strict):
                    f.write(chunk)
        except Exception:
            try:
                shred.shred_file(Path(out))    # partial PLAINTEXT: shred, not just unlink
            except OSError:
                pass
            raise

    def remove(self, eid: str, parts=("snap", "raw", "clip")):
        for part in parts:
            p = self.path(eid, part)
            if p.exists():
                shred.shred_file(p)

    def size_bytes(self) -> int:
        total = 0
        for p in self.root.glob("*.pgv"):
            try:
                total += p.stat().st_size
            except OSError:              # shredded meanwhile
                pass
        return total


SEV_COLOR = {"low": (80, 200, 255), "medium": (0, 200, 255), "high": (0, 120, 255), "critical": (0, 0, 255)}


def annotate(frame: np.ndarray, box, text: str, severity: str) -> np.ndarray:
    img = frame.copy()
    color = SEV_COLOR.get(severity, (0, 0, 255))
    if box:
        x1, y1, x2, y2 = [int(v) for v in box]
        cv2.rectangle(img, (x1, y1), (x2, y2), color, 3)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    cv2.rectangle(img, (0, 0), (img.shape[1], 34), (0, 0, 0), -1)
    cv2.putText(img, f"{stamp}  {text}", (8, 24), cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2, cv2.LINE_AA)
    return img


class _ClipJob(threading.Thread):
    """Pre-roll + post-roll JPEG frames -> ffmpeg (fragmented MP4 on stdout) -> encrypted file."""

    def __init__(self, mgr, eid: str, t_event: float):
        super().__init__(daemon=True, name=f"Clip-{eid[:6]}")
        self.mgr, self.eid, self.t_event = mgr, eid, t_event
        s = mgr.s
        self.t_end = t_event + float(s["postroll_seconds"])
        self.frames = list(mgr.ring.since(t_event - float(s["preroll_seconds"])))
        self._lock = threading.Lock()
        self._done = threading.Event()
        self.cancelled = False            # its event was deleted while recording: shred the clip at the end

    def feed(self, item):
        with self._lock:
            if item[0] <= self.t_end:
                self.frames.append(item)

    def covers(self, t: float) -> bool:
        return not self._done.is_set() and t <= self.t_end - 2.0

    def run(self):
        self.mgr.ring.subscribe(self.feed)
        try:
            while time.time() < self.t_end + 0.5 and not self.mgr.stopping:
                time.sleep(0.2)
        finally:
            self.mgr.ring.unsubscribe(self.feed)
            self._done.set()
        with self._lock:
            frames = sorted({t: j for t, j in self.frames}.items())   # de-dup by timestamp
        if len(frames) < 3 or self.cancelled:
            return
        try:
            ok = self._encode(frames)
        except Exception:
            log.exception("clip encode failed")
            ok = False
        if self.cancelled:                # deleted during encoding: no row refers to this clip any more
            if self.mgr.evidence is not None:
                self.mgr.evidence.remove(self.eid, ("clip",))
            return
        self.mgr._clip_finished(self.eid, ok)

    def _encode(self, frames) -> bool:
        ff = self.mgr.ff
        if ff is None or not ff.ok:
            return False
        # the ring keeps a frame every >= 1/clip_fps s, so the real rate is often lower than clip_fps
        # (25 fps camera -> every 3rd frame = 8.3 fps). Use the measured rate: evidence must play in real time.
        span = frames[-1][0] - frames[0][0]
        fps = (len(frames) - 1) / span if span > 0.5 else float(self.mgr.ring.fps)
        fps = min(max(fps, 1.0), float(self.mgr.ring.fps) * 1.5)
        args = LOCAL_ONLY + ["-f", "image2pipe", "-framerate", f"{fps:g}", "-c:v", "mjpeg", "-i", "pipe:0",
                             "-an", "-c:v", "libx264", "-preset", "veryfast", "-crf", str(int(self.mgr.s["video_crf"])),
                             "-pix_fmt", "yuv420p", "-movflags", "frag_keyframe+empty_moov+default_base_moof",
                             "-f", "mp4", "pipe:1"]
        proc = ff.popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        writer = self.mgr.evidence.writer(self.eid, "clip")

        failed = []

        def pump():
            try:
                for block in iter(lambda: proc.stdout.read(1 << 16), b""):
                    writer.write(block)
            except Exception:
                log.exception("clip pump failed")
                failed.append(True)
                try:
                    proc.kill()                  # nobody reads stdout any more - ffmpeg would block forever
                except OSError:
                    pass
        th = threading.Thread(target=pump, daemon=True)
        th.start()
        try:
            for _t, jpg in frames:
                proc.stdin.write(jpg)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        try:
            code = proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = -1
        th.join(timeout=30)
        if code == 0 and not failed:
            writer.close()
            return True
        writer.abort()
        shred.shred_file(self.mgr.evidence.path(self.eid, "clip"))
        return False


class EventManager:
    def __init__(self, settings, db: EventDB, evidence: EvidenceStore | None, ring, ff, audit,
                 camera_name: str = "", learning: LearningStore | None = None):
        self.s, self.db, self.evidence, self.ring, self.ff, self.audit = settings, db, evidence, ring, ff, audit
        self.camera = camera_name
        self.learning = learning
        self.tuner = AdaptiveTuner(db)
        self._seen: dict[str, tuple[float, float]] = {}
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()
        self._jobs: list[_ClipJob] = []
        self.listeners: list = []          # cb(Event)
        self.recent: list[Event] = []      # newest first, for the live banner
        self.stopping = False
        self._saver = threading.Thread(target=self._save_loop, daemon=True, name="EventSaver")
        self._saver.start()

    # ------------------------------------------------------------ intake
    def submit(self, findings: list[Finding], frame: np.ndarray | None, now: float):
        """Findings -> events, after the false-alarm filters:
        mute -> adaptive hold / confidence -> cooldown -> learned false-alarm memory."""
        cool = float(self.s["alert_cooldown_seconds"])
        learn = self.learning is not None and bool(self.s["learning_enabled"])
        adapt = bool(self.s["adaptive_sensitivity"])
        for f in findings:
            if f.type not in EVENT_TYPES:
                continue
            muted = self.learning is not None and self.learning.muted(f.type, f.zone_id, now)
            if muted and f.type not in CRITICAL:
                continue                        # critical rules are never dropped - see below
            if adapt and f.type not in INSTANT and f.type != "signal_lost":
                tune = self.tuner.get(f.type, f.zone_id)
                if not self._held_extra(f.key, tune.extra_hold, now):
                    continue
                # the confidence gate never applies to critical rules: their fixed / inferred confidences
                # (e.g. an inferred "no harness" = 0.5) would otherwise be silently dropped for 30 days
                # nor to inferred PPE (Finding.inferred - it has no real confidence): the gate would become a
                # hidden mute; the extra hold above still makes them stricter after false alarms
                if tune.conf_add and f.type not in CRITICAL and not f.inferred and 0.0 < f.conf < 1.0 \
                        and f.conf < min(0.95, self._base_conf(f.type) + tune.conf_add):
                    continue
            with self._lock:
                # zone-level de-dup as well, so one person walking around does not generate one alert per
                # tracker id switch. Not for a critical finding outside any zone: "man_down:" would cover the
                # whole view, and a second worker collapsing within the cooldown would get no alarm
                zone_key = (f.zone_id or f.track_id is not None) and not (f.type in CRITICAL and not f.zone_id)
                keys = [f.key] + ([f"{f.type}:{f.zone_id}"] if zone_key else [])
                # suppressed keys are stored up to 9 cooldowns ahead on purpose; anything further in the
                # future means the clock was set back - such an entry must not block alarms for hours
                if any(-10.0 * cool < now - self._last.get(k, -1e9) < cool for k in keys):
                    continue
            status, note = "new", ""
            if learn and frame is not None:
                try:
                    v = self.learning.judge(f.type, f.zone_id, frame, f.box,
                                            float(self.s["learning_strictness"]))
                except Exception:
                    log.exception("false-alarm memory failed")
                    v = None
                if v is not None and v.action != "alarm":
                    status = "suppressed" if v.action == "suppress" else "review"
                    note = v.reason
            if muted:                           # muted critical rule: recorded + listed, no siren
                status, note = "review", "rule muted by operator"
            with self._lock:
                # a suppressed false alarm only silences itself - never another person in the same zone
                # and is recorded at most once per 10 cooldowns (the evidence is only kept for audit)
                if status == "suppressed":
                    self._last[f.key] = now + 9 * cool
                elif status == "review":           # silent: must not hide a real alarm of someone else
                    self._last[f.key] = now
                else:
                    for k in keys:
                        self._last[k] = now
                if len(self._last) > 5000:
                    self._last = {k: t for k, t in self._last.items() if now - t < 10 * cool}
            self._create(f, frame, now, status, note)

    def _held_extra(self, key: str, hold: float, now: float) -> bool:
        """Adaptive hold: the finding must keep repeating for `hold` more seconds."""
        first, last = self._seen.get(key, (now, now))
        if now - last > 3.0 or now < last:          # gap, or the clock was set back
            first = now
        self._seen[key] = (first, now)
        if len(self._seen) > 4000:
            self._seen = {k: v for k, v in self._seen.items() if now - v[1] < 30}
        return hold <= 0 or now - first >= hold

    def _base_conf(self, etype: str) -> float:
        cat = category(etype)
        if cat == "PPE":
            return float(self.s["ppe_conf"])
        if cat == "Fire":
            return float(self.s["fire_conf"])
        return 0.5

    def _create(self, f: Finding, frame, now, status: str = "new", note: str = ""):
        eid = secrets.token_hex(8)
        sev = f.severity or default_severity(f.type)
        lab = label(f.type)
        has_snap = False
        if frame is not None and self.evidence is not None:
            try:
                ann = annotate(frame, f.box, f"{lab}{' - ' + f.zone_name if f.zone_name else ''}", sev)
                ok1, snap = cv2.imencode(".jpg", ann, [cv2.IMWRITE_JPEG_QUALITY, 88])
                ok2, raw = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 92])
                if ok1:
                    self.evidence.put(eid, "snap", snap.tobytes())
                    has_snap = True
                if ok2:
                    self.evidence.put(eid, "raw", raw.tobytes())
            except Exception:
                log.exception("snapshot failed")
        clip_id = ""
        if frame is not None and self.evidence is not None and self.s["save_clips"] and status != "suppressed":
            with self._lock:
                self._jobs = [j for j in self._jobs if j.is_alive()]
                job = next((j for j in self._jobs if j.covers(now)), None)
                if job is None:
                    job = _ClipJob(self, eid, now)
                    self._jobs.append(job)
                    job.start()
                clip_id = job.eid
        box = ",".join(f"{v:.0f}" for v in f.box) if f.box else ""
        detail = f.detail
        if note:
            detail = (detail + " | " if detail else "") + ("auto-suppressed: " if status == "suppressed" else "review: ") + note
        e = Event(id=eid, ts=now, type=f.type, label=lab, category=category(f.type), severity=sev,
                  zone_id=f.zone_id, zone_name=f.zone_name, track_id=f.track_id, confidence=round(f.conf, 3),
                  detail=detail, box=box, has_snap=has_snap, has_clip=False, clip_id=clip_id, status=status,
                  comment="", acted_at=None, camera=self.camera)
        try:
            self.db.insert(e)
        except Exception:
            log.exception("event db insert failed")      # the alarm below must still sound
        with self._lock:
            self.recent.insert(0, e)
            del self.recent[50:]
        log.info("EVENT %s %s %s %s %s", sev.upper(), status, f.type, f.zone_name, detail)
        # siren / relay / UI first: a full disk or a locked audit.log must never silence an alarm
        for cb in list(self.listeners):
            try:
                cb(e)
            except Exception:
                log.exception("event listener failed")
        if self.audit:
            try:
                self.audit.append("safety_event" if status == "new" else "safety_event_" + status, event=eid,
                                  type=f.type, severity=sev, zone=f.zone_id)
            except Exception:
                log.exception("audit append failed for event %s", eid)

    def _clip_finished(self, eid: str, ok: bool):
        if ok:
            self.db.update(eid, has_clip=1)
            with self._lock:
                for e in self.recent:
                    if e.id == eid:
                        e.has_clip = True

    def clip_ready(self, e: Event) -> bool:
        if not e.clip_id:
            return False
        if e.clip_id == e.id:
            fresh = self.db.get(e.id)
            return bool(fresh and fresh.has_clip)
        owner = self.db.get(e.clip_id)
        if owner is not None:
            return bool(owner.has_clip)
        # the event that recorded the shared clip was deleted, the clip file was kept for this one
        return self.evidence is not None and self.evidence.path(e.clip_id, "clip").exists() \
            and not any(j.eid == e.clip_id and j.is_alive() for j in list(self._jobs))

    def active_tracks(self, window: float = 15.0) -> list[tuple[int, str]]:
        now = time.time()
        with self._lock:
            return [(e.track_id, e.type) for e in self.recent
                    if e.track_id is not None and now - e.ts < window and e.status == "new"]

    def active_alarms(self, window: float = 30.0, min_rank: int = 2) -> list[Event]:
        now = time.time()
        with self._lock:
            return [e for e in self.recent if now - e.ts < window and e.status == "new" and e.rank >= min_rank]

    # ------------------------------------------------------------ actions
    def set_status(self, eid: str, status: str, comment: str | None = None):
        fields = {"status": status, "acted_at": time.time()}
        if comment is not None:
            fields["comment"] = comment
        self.db.update(eid, **fields)
        with self._lock:
            for e in self.recent:
                if e.id == eid:
                    e.status = status
        if self.audit:
            self.audit.append("event_" + status, event=eid)
        if status in ("false_alarm", "ack"):
            self.tuner.refresh(force=True)

    def acknowledge_all(self):
        with self._lock:
            ids = [e.id for e in self.recent if e.status == "new"]
        for eid in ids:
            self.set_status(eid, "seen")       # silenced, NOT confirmed as real (precision / tuner untouched)

    def set_legal_hold(self, eid: str, on: bool, note: str = ""):
        """Legal hold: the event and its evidence are kept until the hold is removed (inquiry, accident
        case, RTI request). Retention, the storage cap and the Delete button all skip it."""
        self.db.update(eid, legal_hold=1 if on else 0)
        with self._lock:
            for e in self.recent:
                if e.id == eid:
                    e.legal_hold = bool(on)
        if self.audit:
            self.audit.append("legal_hold_set" if on else "legal_hold_removed", event=eid, note=note[:200])

    def delete(self, eid: str, reason: str = "operator") -> bool:
        ev = self.db.get(eid)
        if ev is not None and ev.legal_hold:
            log.info("event %s is on legal hold - not deleted (%s)", eid, reason)
            return False
        with self._lock:
            self.recent = [e for e in self.recent if e.id != eid]
        if self.evidence:
            # one clip can be shared by several events of the same incident; it is stored under the id of
            # the event that recorded it (clip_id). It is removed together with the LAST event using it,
            # whichever that is - otherwise an orphaned clip would stay on disk forever.
            owner = (getattr(ev, "clip_id", "") or eid) if ev is not None else eid
            with self.db._lock:
                shared = self.db.db.execute("SELECT 1 FROM events WHERE clip_id=? AND id<>? LIMIT 1",
                                            (owner, eid)).fetchone()
            self.evidence.remove(eid, ("snap", "raw"))
            if not shared:
                for j in list(self._jobs):       # still recording: the job shreds the clip when it ends
                    if j.eid == owner and j.is_alive():
                        j.cancelled = True
                self.evidence.remove(owner, ("clip",))
        self.db.delete(eid)
        if self.audit:
            # enough detail that a deleted critical alarm can still be proven to have existed
            self.audit.append("event_deleted", event=eid, reason=reason,
                              type=getattr(ev, "type", ""), severity=getattr(ev, "severity", ""),
                              ts=round(getattr(ev, "ts", 0.0), 1), status=getattr(ev, "status", ""))
        return True

    # ------------------------------------------------------------ learning
    def teach(self, eid: str, label_: str) -> bool:
        """Feed an operator verdict into the false-alarm memory.
        label_: "false" (it was a false alarm) or "true" (it was real)."""
        if self.learning is None or self.evidence is None:
            return False
        e = self.db.get(eid)
        if e is None:
            return False
        try:
            raw = self.evidence.get(eid, "raw") or self.evidence.get(eid, "snap")
        except Exception:
            log.exception("evidence unreadable - cannot learn from %s", eid)
            return False
        if not raw:
            return False
        frame = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
        if frame is None:
            return False
        box = None
        if e.box:
            try:
                box = tuple(float(v) for v in e.box.split(","))
            except ValueError:
                box = None
        s = self.learning.teach(e.type, e.zone_id, frame, box, label_, eid)
        self.tuner.refresh(force=True)
        if self.audit and s is not None:
            self.audit.append("learned_" + ("false_alarm" if label_ == "false" else "real_alarm"), event=eid,
                              type=e.type, zone=e.zone_id)
        return s is not None

    def forget(self, eid: str):
        if self.learning is not None:
            self.learning.forget_event(eid)
            self.tuner.refresh(force=True)

    def mute(self, etype: str, zone_id: str, seconds: float):
        if self.learning is not None:
            self.learning.mute(etype, zone_id, seconds)
            if self.audit:
                eff = min(seconds, 3600) if etype in CRITICAL else seconds     # same cap as LearningStore.mute
                self.audit.append("rule_muted", type=etype, zone=zone_id, minutes=int(eff // 60))

    # ------------------------------------------------------------ housekeeping
    def _save_loop(self):
        while not self.stopping:
            time.sleep(5)
            if self.db.dirty:
                try:
                    self.db.save()
                except Exception:
                    log.exception("event db save failed")
            if self.learning is not None and self.learning.dirty:
                try:
                    self.learning.save()
                except Exception:
                    log.exception("learning store save failed")

    def retention(self):
        """Delete events past the retention period, then oldest first above the storage cap."""
        days = int(self.s["delete_after_days"])
        removed = 0
        if days > 0:
            for e in self.db.older_than(time.time() - days * 86400):
                if self.delete(e.id, reason="retention"):          # False = legal hold
                    removed += 1
        cap = float(self.s["max_storage_gb"]) * 1e9
        if self.evidence and cap > 0:
            old_first = sorted(self.db.older_than(time.time() + 86400), key=lambda x: x.ts)   # all, oldest first
            # count only files that belong to events in the database. Files of an older vault (after
            # "start a new empty vault") or of a set-aside database cannot be deleted here; counting them
            # would make every run shred ALL current evidence and still never get under the cap.
            known = set()
            for e in old_first:
                known.update(self.evidence.path(e.id, p) for p in ("snap", "raw", "clip"))
                known.add(self.evidence.path(e.clip_id or e.id, "clip"))
            size = 0
            for f in known:
                try:
                    size += f.stat().st_size
                except OSError:
                    pass
            other = self.evidence.size_bytes() - size
            if other > cap * 0.5:
                log.warning("%.1f GB of evidence files belong to no event (older vault?) - not counted",
                            other / 1e9)
            if size > cap:
                # oldest first, but critical evidence younger than 30 days only goes when nothing else is left
                young = time.time() - 30 * 86400
                keep = [e for e in old_first if e.severity == "critical" and e.ts > young]
                ordered = [e for e in old_first if not (e.severity == "critical" and e.ts > young)] + keep
                for e in ordered:
                    if size <= cap * 0.9:
                        break
                    if e.legal_hold:
                        continue
                    files = {self.evidence.path(e.id, p) for p in ("snap", "raw", "clip")}
                    files.add(self.evidence.path(e.clip_id or e.id, "clip"))
                    sizes = {f: f.stat().st_size for f in files if f.exists()}
                    if not sizes:
                        continue          # deleting an event without files frees nothing - keep its record
                    self.delete(e.id, reason="storage_cap")
                    # count only what was really removed (a shared clip stays for the other events)
                    size -= sum(n for f, n in sizes.items() if not f.exists())
                    removed += 1
        if removed and self.audit:
            self.audit.append("retention_cleanup", removed=removed)
        return removed

    def stop(self):
        self.stopping = True
        try:
            self._saver.join(timeout=6)
        except RuntimeError:
            pass
        try:
            self.db.save()                       # save first: clips may take a while
        except Exception:
            log.exception("event db save failed")
        deadline = time.time() + 30
        for j in list(self._jobs):
            j.join(timeout=max(0.1, deadline - time.time()))
        try:
            self.db.save()
        except Exception:
            log.exception("final event db save failed")
        if self.learning is not None and self.learning.dirty:
            try:
                self.learning.save()
            except Exception:
                log.exception("final learning save failed")
