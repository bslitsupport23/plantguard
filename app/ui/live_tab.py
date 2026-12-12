"""Live view: camera with overlays, active alarms, occupancy and engine status."""
from __future__ import annotations

import time
from html import escape as esc

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QCheckBox, QGroupBox, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
                               QMessageBox, QPushButton, QVBoxLayout, QWidget)

from .. import i18n
from .video import VideoCanvas

SEV_BG = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb"}


class LiveTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        self.canvas = VideoCanvas()
        self._seen_seq = -1

        side = QVBoxLayout()
        box_alarm = QGroupBox("Latest alerts")
        la = QVBoxLayout(box_alarm)
        self.alerts = QListWidget()
        self.alerts.itemDoubleClicked.connect(self._open_alert)
        la.addWidget(self.alerts)
        row = QHBoxLayout()
        b_ack = QPushButton("Acknowledge all")
        b_ack.clicked.connect(self._ack_all)
        b_mute = QPushButton("Silence siren 5 min")
        b_mute.clicked.connect(lambda: (self.app.alarms.siren.mute(300),
                                        self.app.audit.append("siren_muted", minutes=5)))
        row.addWidget(b_ack)
        row.addWidget(b_mute)
        la.addLayout(row)
        side.addWidget(box_alarm, 3)

        box_now = QGroupBox("Now")
        ln = QVBoxLayout(box_now)
        self.lbl_now = QLabel("-")
        self.lbl_now.setWordWrap(True)
        self.lbl_now.setTextFormat(Qt.TextFormat.RichText)
        ln.addWidget(self.lbl_now)
        side.addWidget(box_now, 2)

        box_eng = QGroupBox("Engine")
        le = QVBoxLayout(box_eng)
        self.lbl_engine = QLabel("Loading AI models…")
        self.lbl_engine.setWordWrap(True)
        self.lbl_engine.setTextFormat(Qt.TextFormat.RichText)
        le.addWidget(self.lbl_engine)
        side.addWidget(box_eng, 2)

        tools = QHBoxLayout()
        self.chk_overlay = QCheckBox("Detections")
        self.chk_overlay.setChecked(True)
        self.chk_overlay.toggled.connect(lambda v: setattr(self.canvas, "show_tracks", v))
        self.chk_zones = QCheckBox("Zones")
        self.chk_zones.setChecked(True)
        self.chk_zones.toggled.connect(lambda v: setattr(self.canvas, "show_zones", v))
        b_missed = QPushButton("Missed event…")
        b_missed.setToolTip("Something unsafe is happening but was not detected: save this frame "
                            "(encrypted) so the models can be retrained on it.")
        b_missed.clicked.connect(self._missed)
        b_pause = QPushButton("Pause detection")
        b_pause.setCheckable(True)
        b_pause.toggled.connect(self._pause)
        self.b_pause = b_pause
        tools.addWidget(self.chk_overlay)
        tools.addWidget(self.chk_zones)
        tools.addStretch()
        tools.addWidget(b_missed)
        tools.addWidget(b_pause)

        left = QVBoxLayout()
        left.addWidget(self.canvas, 1)
        left.addLayout(tools)
        lay = QHBoxLayout(self)
        lay.addLayout(left, 3)
        sw = QWidget()
        sw.setLayout(side)
        sw.setMaximumWidth(380)
        lay.addWidget(sw, 1)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(66)
        self._slow = 0

    # ------------------------------------------------------------ refresh
    def _tick(self):
        if not self.isVisible() or self.window().isMinimized():      # no work while minimised
            return
        frame, _ts, seq = self.app.src.latest()
        alarms = self.app.events.active_alarms()
        banner = (f"⚠  {i18n.t(alarms[0].label)}" + (f"  —  {alarms[0].zone_name}" if alarms[0].zone_name else "")
                  + (f"   (+{len(alarms) - 1} more)" if len(alarms) > 1 else "")) if alarms else ""
        if banner != self.canvas.banner:                 # also while the camera is lost
            self.canvas.banner = banner
            self.canvas.update()
        if frame is None or not self.app.src.signal_ok():
            # the source keeps its last frame on signal loss - never show it as if it were live
            msg = (f"Camera not available: {self.app.src.error}" if self.app.src.error
                   else "Connecting to camera…")
            if msg != self.canvas.message or self.canvas.img is not None:
                self.canvas.message = msg
                self.canvas.set_frame(None)
        elif seq != self._seen_seq:
            self._seen_seq = seq
            self.canvas.result = self.app.engine.result
            self.canvas.zones = self.app.zones.zones
            self.canvas.set_frame(frame)
        self._slow += 1
        if self._slow % 8 == 0:
            self._refresh_side()

    def _refresh_side(self):
        ev = self.app.events
        recent = [e for e in ev.recent if e.status != "suppressed"][:30]
        if [self.alerts.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.alerts.count())] != \
                [e.id + e.status for e in recent]:
            self.alerts.clear()
            for e in recent:
                it = QListWidgetItem(f"{time.strftime('%H:%M:%S', time.localtime(e.ts))}  {i18n.t(e.label)}"
                                     + (f" — {e.zone_name}" if e.zone_name else ""))
                it.setData(Qt.ItemDataRole.UserRole, e.id + e.status)
                it.setData(Qt.ItemDataRole.UserRole + 1, e.id)
                if e.status == "new":
                    it.setForeground(QColor("white"))
                    it.setBackground(QColor(SEV_BG.get(e.severity, "#334155")))
                self.alerts.addItem(it)
        r = self.app.engine.result
        names = {z.id: z.name for z in self.app.zones.zones}
        occ = ", ".join(f"{esc(str(names.get(k, k)))}: {v}" for k, v in r.occupancy.items() if v) or "-"
        counters = ", ".join(f"{esc(str(names.get(k, k)))}: in {c['in']} / out {c['out']}" for k, c in r.counters.items()) or "-"
        health = [k.replace("camera_", "") for k, v in r.health.items() if v]
        self.lbl_now.setText(
            f"<b>People:</b> {r.persons} &nbsp; <b>Vehicles:</b> {r.vehicles}<br>"
            f"<b>In zones:</b> {occ}<br><b>Gates:</b> {counters}<br>"
            f"<b>Camera:</b> " + ("<span style='color:#ef4444'>" + esc(", ".join(health)) + "</span>" if health
                                  else "<span style='color:#22c55e'>OK</span>")
            + f" · {self.app.src.fps_measured:.0f} fps · {esc(str(self.app.src.description))}")
        eng = self.app.engine
        if eng.ready.is_set():
            t = " · ".join(f"{k} {v:.0f} ms" for k, v in r.timings.items())
            probs = "".join(f"<br><span style='color:#f59e0b'>⚠ {esc(str(p))}</span>" for p in eng.problems[:4])
            self.lbl_engine.setText(
                f"<b>People/vehicles:</b> {eng.mode.get('detector')}<br><b>PPE:</b> {eng.mode.get('ppe')}<br>"
                f"<b>Fire/smoke:</b> {eng.mode.get('fire')}<br><b>Pose:</b> {eng.mode.get('pose')}<br>"
                f"<b>Device:</b> {eng.mode.get('device')}<br><b>Speed:</b> {r.fps:.1f} analyses/s<br>"
                f"<small>{t}</small>{probs}")

    # ------------------------------------------------------------ actions
    def _ack_all(self):
        self.app.events.acknowledge_all()
        self._refresh_side()

    def _open_alert(self, item):
        eid = item.data(Qt.ItemDataRole.UserRole + 1)
        self.win.show_event(eid)

    def _missed(self):
        if self.app.save_retrain_frame("missed"):
            QMessageBox.information(self, "Missed event",
                                    "Frame saved (encrypted) for retraining. Export it from Settings → "
                                    "Retraining when you collect data for the next model update.")
        else:
            QMessageBox.warning(self, "Missed event", "No frame available, or saving retraining frames is off.")

    def _pause(self, on: bool):
        self.app.engine.paused = on
        self.b_pause.setText("Resume detection" if on else "Pause detection")
        self.app.audit.append("detection_paused" if on else "detection_resumed")
