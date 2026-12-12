"""Trusted ffmpeg.

* Only the ffmpeg binary bundled inside the app (from the imageio-ffmpeg
  package) is used - never whatever `ffmpeg` happens to be on PATH, which an
  attacker could replace.
* It is copied to %LOCALAPPDATA%\\PlantGuard\\bin (a stable path, so
  the firewall rule can target it) and its SHA-256 is checked against the
  bundled original on every start.
* Every input is restricted to local protocols (file, pipe) - popen()/run() refuse an
  "-i" without that whitelist (lavfi test sources excepted) - so even
  a malformed argument can never make it open a network URL.
"""
from __future__ import annotations

import glob
import logging
import os
import shutil
import subprocess
import threading
from pathlib import Path

from .paths import BIN_DIR, IS_WINDOWS
from .security import crypto, guard
from .security.winapi import CREATE_NO_WINDOW

log = logging.getLogger(__name__)

LOCAL_ONLY = ["-protocol_whitelist", "file,pipe"]
_HW_ENCODERS = ["h264_nvenc", "h264_qsv", "h264_amf"]


def _bundled_binary() -> Path | None:
    from .paths import FROZEN
    override = None if FROZEN else os.environ.get("MR_FFMPEG")  # test-suite only, ignored in the exe
    if override and Path(override).exists():
        return Path(override)
    try:
        import imageio_ffmpeg
    except Exception:
        return None
    bindir = Path(imageio_ffmpeg.__file__).resolve().parent / "binaries"
    pattern = "ffmpeg*.exe" if IS_WINDOWS else "ffmpeg*"
    cands = [Path(p) for p in glob.glob(str(bindir / pattern))
             if not p.lower().endswith((".md", ".txt"))]
    return max(cands, key=lambda p: p.stat().st_size) if cands else None


class TrustedFFmpeg:
    def __init__(self):
        self.path: Path | None = None
        self.sha256: str | None = None
        self.error: str | None = None
        self.encoder = "libx264"
        self._probe_lock = threading.Lock()
        self._probed = False

    def prepare(self) -> bool:
        src = _bundled_binary()
        if src is None:
            self.error = "ffmpeg is missing from this build"
            log.error(self.error)
            return False
        want = crypto.file_sha256(src)
        BIN_DIR.mkdir(parents=True, exist_ok=True)
        dst = BIN_DIR / ("ffmpeg.exe" if IS_WINDOWS else "ffmpeg")
        try:
            if not dst.exists() or crypto.file_sha256(dst) != want:
                tmp = dst.with_suffix(".new")
                shutil.copyfile(src, tmp)
                os.replace(tmp, dst)
                if not IS_WINDOWS:
                    dst.chmod(0o700)
            if crypto.file_sha256(dst) != want:
                raise OSError("hash mismatch after copy")
        except OSError as e:
            log.warning("could not stage ffmpeg copy (%s) - using bundled path", e)
            dst = src
        self.path, self.sha256 = dst, want
        # hold the file open without write/delete sharing so it cannot be
        # swapped while the app runs, then confirm the hash once more
        from .security import winapi
        self._lock_handle = winapi.lock_file_readonly(dst)
        if crypto.file_sha256(dst) != want:
            self.path, self.error = None, "ffmpeg integrity check failed"
            log.error(self.error)
            return False
        guard.allow_executable(dst)
        log.info("ffmpeg ready: %s (sha256 %s...)", dst.name, want[:16])
        return True

    @property
    def ok(self) -> bool:
        return self.path is not None

    def verify_unchanged(self) -> bool:
        return bool(self.path and self.path.exists() and crypto.file_sha256(self.path) == self.sha256)

    def base(self) -> list[str]:
        if not self.path:
            raise RuntimeError(self.error or "ffmpeg not prepared")
        return [str(self.path), "-hide_banner", "-nostats", "-loglevel", "error"]

    def _check(self):
        # if the file could not be locked (non-Windows), re-hash before every launch
        if getattr(self, "_lock_handle", None) is None and not self.verify_unchanged():
            raise RuntimeError("ffmpeg binary changed on disk - refusing to run it")

    @staticmethod
    def _check_inputs(args: list[str]):
        """Enforce the module promise: every input (-i) is preceded by -protocol_whitelist file,pipe
        (or is the built-in lavfi test source). A future call that forgets it is refused, not run."""
        start = 0
        for i, a in enumerate(args):
            if a != "-i":
                continue
            seg = args[start:i]
            lavfi = any(seg[k] == "-f" and k + 1 < len(seg) and seg[k + 1] == "lavfi" for k in range(len(seg)))
            wl = any(seg[k] == "-protocol_whitelist" and k + 1 < len(seg) and seg[k + 1] == LOCAL_ONLY[1]
                     for k in range(len(seg)))
            if not (lavfi or wl):
                raise RuntimeError("ffmpeg input without the local-only protocol whitelist - refused")
            start = i + 2

    def popen(self, args: list[str], **kw) -> subprocess.Popen:
        self._check()
        self._check_inputs(args)
        return subprocess.Popen(self.base() + args, creationflags=CREATE_NO_WINDOW, **kw)

    def run(self, args: list[str], timeout: float | None = None, **kw) -> subprocess.CompletedProcess:
        self._check()
        self._check_inputs(args)
        return subprocess.run(self.base() + args, capture_output=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW, **kw)

    def probe_encoders(self) -> str:
        """Pick the fastest H.264 encoder that actually works on this PC."""
        with self._probe_lock:
            if self._probed:
                return self.encoder
            self._probed = True
            for enc in _HW_ENCODERS:
                pix = "yuv420p" if enc == "h264_nvenc" else "nv12"
                try:
                    r = self.run(["-f", "lavfi", "-i", "color=c=black:s=640x360:r=30:d=0.5",
                                  "-c:v", enc, "-pix_fmt", pix, "-f", "null", "-"], timeout=20)
                    if r.returncode == 0:
                        self.encoder = enc
                        break
                except Exception:
                    continue
            log.info("Video encoder: %s", self.encoder)
            return self.encoder

    def mark_encoder_broken(self):
        if self.encoder != "libx264":
            log.warning("encoder %s failed at runtime - switching to libx264", self.encoder)
            self.encoder = "libx264"


def video_codec_args(encoder: str, crf: int, fps: int, preset: str = "veryfast") -> list[str]:
    g = str(max(1, int(fps) * 2))
    crf = str(int(crf))
    if encoder == "h264_nvenc":
        return ["-c:v", "h264_nvenc", "-preset", "p4", "-rc", "vbr", "-cq", crf, "-b:v", "0",
                "-g", g, "-pix_fmt", "yuv420p"]
    if encoder == "h264_qsv":
        return ["-c:v", "h264_qsv", "-preset", "medium", "-global_quality", crf, "-g", g, "-pix_fmt", "nv12"]
    if encoder == "h264_amf":
        return ["-c:v", "h264_amf", "-quality", "balanced", "-rc", "cqp",
                "-qp_i", crf, "-qp_p", str(int(crf) + 2), "-g", g, "-pix_fmt", "nv12"]
    return ["-c:v", "libx264", "-preset", preset, "-crf", crf, "-g", g, "-pix_fmt", "yuv420p"]


_ff: TrustedFFmpeg | None = None


def get() -> TrustedFFmpeg:
    global _ff
    if _ff is None:
        _ff = TrustedFFmpeg()
        _ff.prepare()
    return _ff
