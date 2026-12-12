"""In-app player for encrypted evidence clips.

The clip is decrypted into the app's private tmp folder (restricted to
your Windows user), played inside the app, and the temporary copy is shredded
as soon as the window closes (and again at every app start/exit as a safety
net). No external media player ever sees the file.
"""
from __future__ import annotations

import logging
import threading

from PySide6.QtCore import QObject, Qt, QUrl, Signal
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QSlider,
                               QStyle, QVBoxLayout)

from ..security import shred, winapi

log = logging.getLogger(__name__)

try:
    from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer
    from PySide6.QtMultimediaWidgets import QVideoWidget
    HAVE_QTMM = True
except Exception:  # pragma: no cover - build without multimedia plugins
    HAVE_QTMM = False


class _Signals(QObject):
    done = Signal(str)


def _fmt(ms: int) -> str:
    s = max(0, ms // 1000)
    h, m, s = s // 3600, (s % 3600) // 60, s % 60
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def _shred_retry(p):
    """An external player may still hold the decrypted copy open - keep trying until it is gone
    (every 5 s for 10 min, then every minute). The app wipes TMP_DIR at exit and at start as well."""
    import time
    n = 0
    while True:
        try:
            shred.shred_file(p)
        except Exception:
            pass
        if not p.exists():
            return
        n += 1
        time.sleep(5 if n < 120 else 60)


class PlayerDialog(QDialog):
    def __init__(self, app_state, event, clip_id: str, parent=None):
        super().__init__(parent)
        self.app, self.e, self.clip_id = app_state, event, clip_id
        self.setWindowTitle(f"{event.stamp}  {event.label} - PlantGuard evidence")
        self.resize(960, 600)
        import secrets
        from ..paths import TMP_DIR
        TMP_DIR.mkdir(parents=True, exist_ok=True)
        self.tmp = TMP_DIR / f"{secrets.token_hex(8)}.mp4"
        self._sig = _Signals()
        self._sig.done.connect(self._ready)
        self.player = None
        self._external_started = False     # the default player is launched at most once
        self._closed = False
        self._decrypting = True
        self._lock = threading.Lock()

        lay = QVBoxLayout(self)
        self.status = QLabel("Decrypting…")
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.status)
        if HAVE_QTMM:
            self.video = QVideoWidget()
            self.video.setMinimumHeight(360)
            lay.addWidget(self.video, 1)
            ctl = QHBoxLayout()
            st = self.style()
            self.btn = QPushButton()
            self.btn.setIcon(st.standardIcon(QStyle.StandardPixmap.SP_MediaPlay))
            self.btn.setEnabled(False)
            self.btn.clicked.connect(self._toggle)
            self.slider = QSlider(Qt.Orientation.Horizontal)
            self.slider.setEnabled(False)
            self.slider.sliderMoved.connect(lambda v: self.player and self.player.setPosition(v))
            self.time = QLabel("0:00 / 0:00")
            self.vol = QSlider(Qt.Orientation.Horizontal)
            self.vol.setRange(0, 100)
            self.vol.setValue(80)
            self.vol.setMaximumWidth(110)
            ctl.addWidget(self.btn)
            ctl.addWidget(self.slider, 1)
            ctl.addWidget(self.time)
            ctl.addWidget(QLabel("🔊"))
            ctl.addWidget(self.vol)
            lay.addLayout(ctl)

        threading.Thread(target=self._decrypt, daemon=True, name="Decrypt").start()
        app_state.audit.append("evidence_played", event=event.id)

    def showEvent(self, e):
        super().showEvent(e)
        if self.app.s["block_screen_capture"]:
            winapi.exclude_from_capture(int(self.winId()), True)

    def _decrypt(self):
        err = ""
        try:
            self.app.evidence.decrypt_to(self.clip_id, "clip", self.tmp)
        except Exception as e:
            log.exception("decrypt for playback failed")
            err = str(e) or e.__class__.__name__
        with self._lock:
            self._decrypting = False
            closed = self._closed
        if closed:  # window was closed while decrypting - never leave the copy behind
            shred.shred_file(self.tmp)
            return
        self._sig.done.emit(err)

    def _ready(self, error: str):
        if self._closed:
            return
        if error:
            self.status.setText("Could not open this recording.")
            QMessageBox.warning(self, "Playback", f"Could not open this recording:\n{error[:400]}")
            return
        if not HAVE_QTMM:
            import os
            self.status.setText("Opened in your default player. The temporary decrypted copy is "
                                "deleted when you close this window.")
            self._external_started = True
            os.startfile(str(self.tmp))
            return
        self.status.hide()
        self.player = QMediaPlayer(self)
        self.audio = QAudioOutput(self)
        self.audio.setVolume(self.vol.value() / 100)
        self.vol.valueChanged.connect(lambda v: self.audio.setVolume(v / 100))
        self.player.setAudioOutput(self.audio)
        self.player.setVideoOutput(self.video)
        self.player.durationChanged.connect(self._dur)
        self.player.positionChanged.connect(self._pos)
        self.player.playbackStateChanged.connect(self._state)
        self.player.errorOccurred.connect(self._player_error)
        self.player.setSource(QUrl.fromLocalFile(str(self.tmp)))
        self.btn.setEnabled(True)
        self.slider.setEnabled(True)
        self.player.play()

    def _player_error(self, err, text=""):
        # built-in multimedia backend unavailable -> hand the private temp copy to the
        # default player; it is still shredded when this window closes
        import os
        if self._external_started:         # several errors in a row must not open several players
            return
        self._external_started = True
        log.warning("in-app playback failed (%s) - using default player", text)
        self.status.setText("Opened in your default player. The temporary decrypted copy is "
                            "deleted when you close this window.")
        self.status.show()
        try:
            os.startfile(str(self.tmp))
        except Exception as e:
            QMessageBox.warning(self, "Playback", f"Could not play: {e}")

    def _toggle(self):
        if not self.player:
            return
        if self.player.playbackState() == QMediaPlayer.PlaybackState.PlayingState:
            self.player.pause()
        else:
            self.player.play()

    def _state(self, st):
        icon = (QStyle.StandardPixmap.SP_MediaPause if st == QMediaPlayer.PlaybackState.PlayingState
                else QStyle.StandardPixmap.SP_MediaPlay)
        self.btn.setIcon(self.style().standardIcon(icon))

    def _dur(self, d):
        self.slider.setRange(0, int(d))
        self._duration = int(d)

    def _pos(self, p):
        if not self.slider.isSliderDown():
            self.slider.setValue(int(p))
        self.time.setText(f"{_fmt(int(p))} / {_fmt(getattr(self, '_duration', 0))}")

    def done(self, r):
        self._release()
        super().done(r)

    def closeEvent(self, e):
        self._release()
        super().closeEvent(e)

    def _release(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            decrypting = self._decrypting
        if self.player is not None:
            self.player.stop()
            self.player.setSource(QUrl())
            self.player = None
        if not decrypting:
            tmp = self.tmp
            threading.Thread(target=_shred_retry, args=(tmp,), daemon=True, name="ShredTmp").start()
