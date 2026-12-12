"""Video sources: USB webcam, IP camera over RTSP (LAN only) or a local video
file (replay, for testing and for tuning zones on recorded footage).

A capture thread always keeps only the LATEST frame (no growing queue, so a
slow detector never causes lag), and a small in-memory ring buffer of JPEG
frames provides the pre-roll for evidence clips. Nothing is written to disk.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque

import cv2
import numpy as np

from .security import lan

log = logging.getLogger(__name__)

BACKENDS = {"dshow": cv2.CAP_DSHOW, "msmf": cv2.CAP_MSMF, "any": cv2.CAP_ANY}


def list_cameras(max_index: int = 6, backend: str = "dshow") -> list[int]:
    found = []
    for i in range(max_index):
        cap = cv2.VideoCapture(i, BACKENDS.get(backend, cv2.CAP_ANY))
        if cap.isOpened():
            found.append(i)
        cap.release()
    return found


class LowLightEnhancer:
    """CLAHE on the luminance channel, applied only when the scene is dark."""

    def __init__(self):
        self.clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))

    def __call__(self, frame: np.ndarray) -> np.ndarray:
        small = cv2.resize(frame, (64, 36))
        if float(small.mean()) > 90:
            return frame
        lab = cv2.cvtColor(frame, cv2.COLOR_BGR2LAB)
        l, a, b = cv2.split(lab)
        return cv2.cvtColor(cv2.merge((self.clahe.apply(l), a, b)), cv2.COLOR_LAB2BGR)


class RingBuffer:
    """Last N seconds of frames as JPEG bytes: [(ts, jpeg)]."""

    def __init__(self, seconds: float = 15.0, fps: float = 10.0, height: int = 720):
        self.fps = max(1.0, float(fps))
        self.height = int(height)
        self.seconds = float(seconds)
        self._buf: deque = deque(maxlen=int(self.seconds * self.fps) + 2)
        self._lock = threading.Lock()
        self._last = 0.0
        self._listeners: list = []

    def offer(self, frame: np.ndarray, ts: float):
        if ts - self._last < 1.0 / self.fps:
            return
        self._last = ts
        h, w = frame.shape[:2]
        if h > self.height:
            frame = cv2.resize(frame, (int(w * self.height / h) // 2 * 2, self.height),
                               interpolation=cv2.INTER_AREA)
        elif w % 2 or h % 2:
            frame = frame[: h // 2 * 2, : w // 2 * 2]
        ok, jpg = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 82])
        if not ok:
            return
        item = (ts, jpg.tobytes())
        with self._lock:
            self._buf.append(item)
            listeners = list(self._listeners)
        for cb in listeners:
            try:
                cb(item)
            except Exception:
                log.exception("ring buffer listener failed")

    def since(self, t0: float) -> list[tuple[float, bytes]]:
        with self._lock:
            return [it for it in self._buf if it[0] >= t0]

    def subscribe(self, cb):
        with self._lock:
            self._listeners.append(cb)

    def unsubscribe(self, cb):
        with self._lock:
            if cb in self._listeners:
                self._listeners.remove(cb)


class VideoSource(threading.Thread):
    """Reads frames continuously; `latest()` returns (frame, ts, seq)."""

    def __init__(self, settings, credentials: tuple[str, str] | None = None):
        super().__init__(daemon=True, name="VideoSource")
        self.s = settings
        self._creds = credentials
        self._stop_evt = threading.Event()
        self._restart = threading.Event()
        self._lock = threading.Lock()
        self._frame = None
        self._ts = 0.0
        self.seq = 0
        self.fps_measured = 0.0
        self.error: str | None = None
        self.connected = False
        self.last_frame_at = 0.0
        self.reconnects = 0
        self.description = "-"
        self.ring = RingBuffer(seconds=max(10, int(settings["preroll_seconds"]) + 3),
                               fps=float(settings["clip_fps"]), height=int(settings["clip_height"]))
        self._enhance = LowLightEnhancer()
        self.eof = False

    # ------------------------------------------------------------ open
    def _rtsp_url(self) -> str:
        url = str(self.s["rtsp_url"]).strip()
        lan.parse_rtsp(url)   # raises ValueError for anything that is not a private-LAN rtsp:// URL
        if self.s["require_firewall_for_rtsp"]:
            # FFmpeg's native sockets bypass the in-process guard; only the OS firewall rule fences them in
            from .security import firewall
            if not firewall.matches(lan.allowed_hosts(self.s), lan.allowed_endpoints(self.s)):
                raise ValueError("Strict network mode: apply the Windows Firewall rule in the Security tab "
                                 "(as administrator) before the RTSP camera is opened.")
        if self._creds and self._creds[0] and "@" not in url.split("//", 1)[-1].split("/", 1)[0]:
            from urllib.parse import quote
            user, pw = quote(self._creds[0], safe=""), quote(self._creds[1] or "", safe="")
            scheme, rest = url.split("://", 1)
            url = f"{scheme}://{user}:{pw}@{rest}"
        return url

    def _open(self):
        kind = self.s["source_type"]
        if kind == "rtsp":
            url = self._rtsp_url()
            # LAN-only RTSP: TCP transport (no inbound UDP), short socket timeout,
            # and the FFmpeg demuxer may only use the protocols RTSP needs.
            transport = "tcp" if self.s["rtsp_transport"] != "udp" else "udp"
            os.environ["OPENCV_FFMPEG_CAPTURE_OPTIONS"] = (
                f"rtsp_transport;{transport}|"
                "protocol_whitelist;rtsp,rtp,tcp,udp|allowed_media_types;video|fflags;nobuffer|flags;low_delay")
            params = [getattr(cv2, "CAP_PROP_OPEN_TIMEOUT_MSEC", 53), 8000,
                      getattr(cv2, "CAP_PROP_READ_TIMEOUT_MSEC", 54), 8000]
            try:
                cap = cv2.VideoCapture(url, cv2.CAP_FFMPEG, params)
            except TypeError:                     # very old OpenCV without the params overload
                cap = cv2.VideoCapture(url, cv2.CAP_FFMPEG)
            try:
                cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
            except Exception:
                pass
            self.description = lan.redact(url)
        elif kind == "file":
            path = str(self.s["replay_file"])
            if "://" in path or path.startswith(("\\\\", "//")):
                raise ValueError("Replay must be a local video file.")
            os.environ["OPENCV_FFMPEG_CAPTURE_OPTIONS"] = "protocol_whitelist;file"
            cap = cv2.VideoCapture(path, cv2.CAP_FFMPEG)
            self.description = "REPLAY - NOT LIVE: " + os.path.basename(path)   # never mistaken for the camera
        else:
            idx = int(self.s["camera_index"])
            cap = cv2.VideoCapture(idx, BACKENDS.get(self.s["camera_backend"], cv2.CAP_ANY))
            cap.set(cv2.CAP_PROP_FRAME_WIDTH, int(self.s["camera_width"]))
            cap.set(cv2.CAP_PROP_FRAME_HEIGHT, int(self.s["camera_height"]))
            cap.set(cv2.CAP_PROP_FPS, int(self.s["camera_fps"]))
            self.description = f"USB camera {idx}"
        if not cap.isOpened():
            cap.release()
            raise IOError(f"could not open {self.description}")
        return cap

    # ------------------------------------------------------------ loop
    def run(self):
        backoff = 1.0
        while not self._stop_evt.is_set():
            self._restart.clear()
            try:
                cap = self._open()
            except Exception as e:
                self.error = str(e)
                self.connected = False
                log.warning("video source: %s (retry in %.0fs)", e, backoff)
                self._stop_evt.wait(backoff)
                backoff = min(backoff * 2, 30.0)
                self.reconnects += 1
                continue
            self.error = None
            self.connected = True
            backoff = 1.0
            log.info("video source opened: %s", self.description)
            try:
                self._loop(cap)
            finally:
                cap.release()
                self.connected = False
            if self.s["source_type"] == "file" and self.eof and not self._restart.is_set():
                self._stop_evt.wait(1.0)      # loop the replay file
                self.eof = False

    def _loop(self, cap):
        is_file = self.s["source_type"] == "file"
        file_fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
        failures = 0
        t_last, n = time.monotonic(), 0
        session_start = time.monotonic()      # last_frame_at may still be from the previous connection
        enhance = bool(self.s["low_light_enhance"])
        while not self._stop_evt.is_set() and not self._restart.is_set():
            t0 = time.monotonic()
            ok, frame = cap.read()
            if not ok or frame is None:
                if is_file:
                    self.eof = True
                    return
                failures += 1
                # each blocked read can take the 8 s socket timeout: also reconnect after 10 s without a frame
                if failures > 25 or time.monotonic() - max(self.last_frame_at, session_start) > 10.0:
                    self.error = "video signal lost"
                    log.warning("video source: signal lost - reconnecting")
                    return
                time.sleep(0.04)
                continue
            failures = 0
            if enhance:
                frame = self._enhance(frame)
            ts = time.time()
            with self._lock:
                self._frame, self._ts = frame, ts
                self.seq += 1
            self.last_frame_at = time.monotonic()
            self.ring.offer(frame, ts)
            n += 1
            now = time.monotonic()
            if now - t_last >= 2.0:
                self.fps_measured = n / (now - t_last)
                t_last, n = now, 0
            if is_file:   # play files in real time
                delay = 1.0 / file_fps - (time.monotonic() - t0)
                if delay > 0:
                    time.sleep(delay)

    # ------------------------------------------------------------ api
    def latest(self):
        with self._lock:
            return self._frame, self._ts, self.seq

    def signal_ok(self, max_age: float = 3.0) -> bool:
        return self.connected and (time.monotonic() - self.last_frame_at) < max_age

    def set_credentials(self, creds):
        self._creds = creds

    def restart(self):
        with self._lock:
            self._frame = None
        self._restart.set()

    def stop(self):
        self._stop_evt.set()
        self._restart.set()
