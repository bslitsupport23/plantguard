"""Zone & rule editor: draw polygons / lines on the camera image and set the
rules, required PPE, schedule and sensitivity of each one."""
from __future__ import annotations

import html
import math

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout, QGridLayout,
                               QGroupBox, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMessageBox, QPushButton, QScrollArea, QSpinBox, QVBoxLayout,
                               QWidget)

from ..config import network_path_problem
from ..engine.zones import KINDS, PPE_ITEMS, SEVERITY, Zone, clean_params, param_range
from .video import VideoCanvas

DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
PARAM_LABELS = {
    "max_people": "Max people (0 = off)", "lone_worker_minutes": "Lone-worker alarm after (min, 0 = off)",
    "dwell_seconds": "Loitering alarm after (s, 0 = off)", "grace_seconds": "Alarm after (s)",
    "only_when_moving": "Only while machine / load moves", "motion_threshold": "Motion threshold (0-1)",
    "exclude_fire": "Ignore flames / glow here (no fire alarm)", "speed_limit_kmh": "Speed limit (km/h)",
    "meters_per_pixel": "Metres per pixel (use Calibrate)", "direction_deg": "Allowed direction (°, -1 = off)",
    "stationary_seconds": "Parked longer than (s)", "static_minutes": "Alarm after (min)",
    "change_fraction": "Changed area (0-1)", "stopped_seconds": "Stopped longer than (s)",
    "person_alarm": "Alarm for a person on / at the conveyor", "opacity_threshold": "Haze / opacity (0-1)",
    "seconds": "Alarm after (s)", "phone": "Detect phone use", "smoking": "Detect smoking gesture",
    "temp_min_c": "Thermal: black = (°C)", "temp_max_c": "Thermal: white = (°C)", "alarm_c": "Alarm above (°C)",
    "direction": "Direction (0 = both, 1 / -1 = one side)",
}


class ZonesTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        self.zs = app_state.zones
        self.canvas = VideoCanvas()
        self.canvas.show_tracks = False
        self.canvas.clicked.connect(self._click)
        self.canvas.double_clicked.connect(lambda *_: self._finish())
        self.drawing_kind: str | None = None
        self.calibrating: list | None = None
        self.frozen = False
        self.cur: Zone | None = None
        self._param_widgets: dict = {}
        self._ppe_boxes: dict = {}

        # ---------------- left: list + new
        left = QVBoxLayout()
        nb = QGroupBox("New zone / line")
        nl = QVBoxLayout(nb)
        self.cb_kind = QComboBox()
        for k, meta in KINDS.items():
            self.cb_kind.addItem(meta["label"], k)
        self.cb_kind.currentIndexChanged.connect(
            lambda: self.lbl_kind_help.setText(KINDS[self.cb_kind.currentData()]["help"]))
        self.lbl_kind_help = QLabel(KINDS[self.cb_kind.currentData()]["help"])
        self.lbl_kind_help.setWordWrap(True)
        self.lbl_kind_help.setStyleSheet("color:#8a94a6;")
        b_draw = QPushButton("Draw on image")
        b_draw.clicked.connect(self._start_draw)
        self.lbl_draw = QLabel("")
        self.lbl_draw.setWordWrap(True)
        nl.addWidget(self.cb_kind)
        nl.addWidget(self.lbl_kind_help)
        nl.addWidget(b_draw)
        nl.addWidget(self.lbl_draw)
        left.addWidget(nb)
        self.list = QListWidget()
        self.list.currentRowChanged.connect(self._pick)
        left.addWidget(QLabel("<b>Zones</b>"))
        left.addWidget(self.list, 1)
        row = QHBoxLayout()
        b_exp = QPushButton("Export…")
        b_exp.clicked.connect(self._export)
        b_imp = QPushButton("Import…")
        b_imp.clicked.connect(self._import)
        row.addWidget(b_exp)
        row.addWidget(b_imp)
        left.addLayout(row)
        self.b_freeze = QPushButton("Freeze image")
        self.b_freeze.setCheckable(True)
        self.b_freeze.toggled.connect(self._freeze)
        b_ref = QPushButton("Re-learn empty scene")
        b_ref.setToolTip("After moving the camera or changing the layout: forget the reference image used by "
                         "keep-clear, equipment, conveyor, emission and camera-moved checks.")
        b_ref.clicked.connect(self._relearn)
        left.addWidget(self.b_freeze)
        left.addWidget(b_ref)
        lw = QWidget()
        lw.setLayout(left)
        lw.setMaximumWidth(330)

        # ---------------- right: properties
        self.props = QWidget()
        self.form = QVBoxLayout(self.props)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.props)
        scroll.setMaximumWidth(380)
        self._build_props()

        lay = QHBoxLayout(self)
        lay.addWidget(lw)
        lay.addWidget(self.canvas, 1)
        lay.addWidget(scroll)
        QShortcut(QKeySequence(Qt.Key.Key_Escape), self, activated=self._cancel)
        QShortcut(QKeySequence(Qt.Key.Key_Return), self, activated=self._finish)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(150)
        self._reload_list()

    # ------------------------------------------------------------ properties UI
    def _build_props(self):
        f = self.form
        self.lbl_title = QLabel("<b>Select or draw a zone</b>")
        self.lbl_title.setWordWrap(True)
        f.addWidget(self.lbl_title)
        g = QGroupBox("General")
        gl = QFormLayout(g)
        self.ed_name = QLineEdit()
        self.chk_en = QCheckBox("Enabled")
        self.ed_sched = QLineEdit()
        self.ed_sched.setPlaceholderText("always  (or e.g. 22:00-06:00)")
        self.cb_sev = QComboBox()
        self.cb_sev.addItem("Rule default", "")
        for s in SEVERITY:
            self.cb_sev.addItem(s.capitalize(), s)
        days = QWidget()
        dl = QHBoxLayout(days)
        dl.setContentsMargins(0, 0, 0, 0)
        self.day_boxes = {}
        for d in DAYS:
            c = QCheckBox(d[:2])
            dl.addWidget(c)
            self.day_boxes[d] = c
        gl.addRow("Name", self.ed_name)
        gl.addRow(self.chk_en)
        gl.addRow("Active hours", self.ed_sched)
        gl.addRow("Days", days)
        gl.addRow("Severity", self.cb_sev)
        f.addWidget(g)
        self.g_ppe = QGroupBox("Required PPE inside")
        pl = QGridLayout(self.g_ppe)
        for i, (k, v) in enumerate(PPE_ITEMS.items()):
            c = QCheckBox(v)
            pl.addWidget(c, i // 1, 0)
            c.toggled.connect(lambda *_: self._ppe_note())
            self._ppe_boxes[k] = c
        self.lbl_ppe_note = QLabel("")
        self.lbl_ppe_note.setWordWrap(True)
        self.lbl_ppe_note.setStyleSheet("color:#f59e0b;")
        pl.addWidget(self.lbl_ppe_note, len(PPE_ITEMS), 0)
        f.addWidget(self.g_ppe)
        self.g_params = QGroupBox("Rule settings")
        self.params_form = QFormLayout(self.g_params)
        f.addWidget(self.g_params)
        row = QHBoxLayout()
        self.b_save = QPushButton("Save zone")
        self.b_save.setDefault(True)
        self.b_save.clicked.connect(self._save)
        self.b_cal = QPushButton("Calibrate…")
        self.b_cal.setToolTip("Click two points on the ground whose real distance you know.")
        self.b_cal.clicked.connect(self._start_cal)
        self.b_del = QPushButton("Delete")
        self.b_del.clicked.connect(self._delete)
        row.addWidget(self.b_save)
        row.addWidget(self.b_cal)
        row.addWidget(self.b_del)
        f.addLayout(row)
        f.addStretch()
        self._enable_props(False)

    def _enable_props(self, on: bool):
        for w in self.props.findChildren(QWidget):
            if w is not self.lbl_title:
                w.setEnabled(on)

    def _fill_params(self, z: Zone):
        while self.params_form.rowCount():
            self.params_form.removeRow(0)
        self._param_widgets = {}
        defaults = KINDS[z.kind]["params"]
        for key, dv in defaults.items():
            v = clean_params(z.kind, z.params).get(key, dv)     # never int("abc") half-way through the form
            lo, hi = param_range(key)
            if isinstance(dv, bool):
                w = QCheckBox()
                w.setChecked(bool(v))
            elif isinstance(dv, int):
                w = QSpinBox()
                w.setRange(int(lo), int(hi))
                w.setValue(int(v))
            else:
                w = QDoubleSpinBox()
                w.setDecimals(4 if key in ("meters_per_pixel", "motion_threshold") else 2)
                w.setRange(float(lo), float(hi))
                w.setSingleStep(0.01 if abs(float(dv)) < 2 else 1.0)
                w.setValue(float(v))
            self.params_form.addRow(PARAM_LABELS.get(key, key), w)
            self._param_widgets[key] = w
        self.g_params.setVisible(bool(defaults))
        self.b_cal.setVisible(z.kind == "traffic")

    # ------------------------------------------------------------ list
    def _reload_list(self, select: str | None = None):
        self.list.blockSignals(True)
        self.list.clear()
        for z in self.zs.zones:
            it = QListWidgetItem(f"{'●' if z.enabled else '○'} {z.name}  ·  {KINDS[z.kind]['label'].split(' (')[0]}")
            it.setData(Qt.ItemDataRole.UserRole, z.id)
            self.list.addItem(it)
        self.list.blockSignals(False)
        if select:
            for i in range(self.list.count()):
                if self.list.item(i).data(Qt.ItemDataRole.UserRole) == select:
                    self.list.setCurrentRow(i)
                    return
        self._pick(-1)

    def _pick(self, row: int):
        z = self.zs.get(self.list.item(row).data(Qt.ItemDataRole.UserRole)) if row >= 0 else None
        self.cur = z
        self.canvas.selected_zone = z
        if z is None:
            self.lbl_title.setText("<b>Select or draw a zone</b>")
            self._enable_props(False)
            return
        self._enable_props(True)
        self.lbl_title.setText(f"<b>{KINDS[z.kind]['label']}</b><br><small>{KINDS[z.kind]['help']}</small>")
        self.ed_name.setText(z.name)
        self.chk_en.setChecked(z.enabled)
        self.ed_sched.setText(z.schedule)
        for d, c in self.day_boxes.items():
            c.setChecked(d in z.days)
        i = self.cb_sev.findData(z.severity)
        self.cb_sev.setCurrentIndex(max(0, i))
        for k, c in self._ppe_boxes.items():
            c.blockSignals(True)
            c.setChecked(k in z.required_ppe)
            c.blockSignals(False)
        self._ppe_note()
        self.g_ppe.setVisible(not z.is_line and z.kind not in ("restricted", "pedestrian_only", "no_parking",
                                                                "keep_clear", "equipment_spot", "emission",
                                                                "thermal", "traffic"))
        self._fill_params(z)

    def _ppe_note(self):
        """Tell the user honestly which ticked PPE items this build can check, and how."""
        eng = self.app.engine
        if not eng.ready.is_set():
            self.lbl_ppe_note.setText("")
            return
        cov = eng.ppe_coverage()
        how = {"direct": "detected directly", "absence": "inferred: alarm when not seen on a clearly "
               "visible person", "basic": "colour analysis (no PPE model)"}
        for k, c in self._ppe_boxes.items():
            c.setToolTip(how.get(cov.get(k), "cannot be checked by this build - never alarms"))
        ticked = [k for k, c in self._ppe_boxes.items() if c.isChecked()]
        never = [PPE_ITEMS[k] for k in ticked if k not in cov]
        inferred = [PPE_ITEMS[k] for k in ticked if cov.get(k) == "absence"]
        lines = []
        if never:
            lines.append("Will NEVER alarm (the PPE model in this build cannot see it"
                         + ("" if eng.ppe_model is None else ", or 'infer missing PPE' is off") + "): "
                         + ", ".join(never))
        if inferred:
            lines.append("Inferred only (model has no 'no_…' class - needs people close to the camera): "
                         + ", ".join(inferred))
        self.lbl_ppe_note.setText("\n".join(lines))

    # ------------------------------------------------------------ drawing
    def _start_draw(self):
        self.drawing_kind = self.cb_kind.currentData()
        self.calibrating = None
        self.canvas.draft = []
        self.canvas.draft_color = KINDS[self.drawing_kind]["color"]
        if KINDS[self.drawing_kind]["line"]:
            self.lbl_draw.setText("Click the two ends of the line.")
        else:
            self.lbl_draw.setText("Click the corners. Double-click or press Enter to finish, Esc to cancel.")
        if not self.frozen:
            self.b_freeze.setChecked(True)

    def _click(self, x, y):
        if self.calibrating is not None:
            self.calibrating.append((x, y))
            self.canvas.draft = list(self.calibrating)
            if len(self.calibrating) == 2:
                self._finish_cal()
            return
        if not self.drawing_kind:
            return
        self.canvas.draft.append((x, y))
        self.canvas.update()
        if KINDS[self.drawing_kind]["line"] and len(self.canvas.draft) == 2:
            self._finish()

    def _finish(self):
        if not self.drawing_kind:
            return
        pts = list(self.canvas.draft)
        need = 2 if KINDS[self.drawing_kind]["line"] else 3
        if len(pts) < need:
            return
        name, ok = QInputDialog.getText(self, "Zone name", "Name:",
                                        text=KINDS[self.drawing_kind]["label"].split(" (")[0])
        if not ok:
            self._cancel()
            return
        z = Zone.new(self.drawing_kind, pts, name.strip())
        self.zs.add(z)
        self.app.audit.append("zone_added", zone=z.id, kind=z.kind)
        self._cancel()
        self._reload_list(select=z.id)

    def _cancel(self):
        self.drawing_kind = None
        self.calibrating = None
        self.canvas.draft = []
        self.lbl_draw.setText("")
        self.canvas.update()

    def _start_cal(self):
        if not self.cur:
            return
        self.drawing_kind = None
        self.calibrating = []
        self.canvas.draft = []
        self.canvas.draft_color = "#ffffff"
        self.lbl_draw.setText("Calibration: click two points on the ground (e.g. ends of a lane marking).")
        if not self.frozen:
            self.b_freeze.setChecked(True)

    def _finish_cal(self):
        (x1, y1), (x2, y2) = self.calibrating
        self._cancel()
        img = self.canvas.img
        if img is None:
            return
        px = math.hypot((x2 - x1) * img.width(), (y2 - y1) * img.height())
        m, ok = QInputDialog.getDouble(self, "Calibrate", "Real distance between the two points (metres):",
                                       5.0, 0.1, 1000.0, 2)
        if ok and px > 5:
            w = self._param_widgets.get("meters_per_pixel")
            if w is not None:
                w.setValue(m / px)
            QMessageBox.information(self, "Calibrate", f"{m / px:.4f} m per pixel. Press 'Save zone' to keep it.")

    # ------------------------------------------------------------ save / delete
    def _save(self):
        z = self.cur
        if not z:
            return
        sched = self.ed_sched.text().strip()
        if sched and sched.lower() != "always":
            try:
                a, b = sched.split("-")
                for part in (a, b):
                    hh, mm = part.strip().split(":")
                    assert 0 <= int(hh) < 24 and 0 <= int(mm) < 60
            except Exception:
                QMessageBox.warning(self, "Active hours", "Use the format HH:MM-HH:MM, e.g. 22:00-06:00.")
                return
        else:
            sched = ""
        z.name = self.ed_name.text().strip() or z.name
        z.enabled = self.chk_en.isChecked()
        z.schedule = sched
        z.days = ",".join(d for d, c in self.day_boxes.items() if c.isChecked())
        z.severity = self.cb_sev.currentData() or ""
        z.required_ppe = [k for k, c in self._ppe_boxes.items() if c.isChecked()]
        for key, w in self._param_widgets.items():
            z.params[key] = w.isChecked() if isinstance(w, QCheckBox) else w.value()
        z.params = clean_params(z.kind, z.params)
        self.zs.save()
        self.app.audit.append("zone_changed", zone=z.id, kind=z.kind)
        self._reload_list(select=z.id)

    def _delete(self):
        z = self.cur
        # escaped: an imported zone name must not inject rich text (<img src=\\host\share>)
        if z and QMessageBox.question(self, "Delete zone", f"<p>Delete '{html.escape(z.name)}'?</p>") \
                == QMessageBox.StandardButton.Yes:
            self.zs.remove(z.id)
            self.app.audit.append("zone_deleted", zone=z.id)
            self._reload_list()

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export zones", "plantguard-zones.json", "JSON (*.json)")
        if not path or self.win.locked:        # the app may have locked while the file dialog was open
            return
        problem = network_path_problem(path)
        if problem:
            QMessageBox.warning(self, "Export", problem)
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.zs.to_json())
        except OSError as e:
            QMessageBox.warning(self, "Export", f"Could not save the zones: {e}")
            return
        self.app.audit.append("zones_exported")
        QMessageBox.information(self, "Export", "Zones saved. Note: this file is NOT encrypted - it shows "
                                                "the plant layout, keep it on approved storage only.")

    def _import(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import zones", "", "JSON (*.json)")
        if not path or self.win.locked:        # the app may have locked while the file dialog was open
            return
        problem = network_path_problem(path)  # reading from a share would open an SMB connection
        if problem:
            QMessageBox.warning(self, "Import", problem)
            return
        if QMessageBox.question(self, "Import zones", "Replace ALL current zones with the imported ones?") \
                != QMessageBox.StandardButton.Yes or self.win.locked:
            return
        try:
            with open(path, encoding="utf-8") as f:
                self.zs.import_json(f.read())
        except Exception as e:
            # escaped: the error text can contain text from the file (rich-text <img src=//host> injection)
            QMessageBox.warning(self, "Import", f"<p>Could not import: {html.escape(str(e))}</p>")
            return
        self.app.audit.append("zones_imported", count=len(self.zs.zones))
        self._reload_list()

    def _relearn(self):
        self.app.engine.reset_scene_reference()
        self.app.audit.append("scene_reference_reset")
        QMessageBox.information(self, "Scene", "The empty-scene reference will be re-learned in a few seconds. "
                                               "Make sure keep-clear and equipment areas are in their normal state.")

    # ------------------------------------------------------------ live image
    def _freeze(self, on: bool):
        self.frozen = on
        self.b_freeze.setText("Unfreeze image" if on else "Freeze image")

    def _tick(self):
        if not self.isVisible():
            return
        self.canvas.zones = self.zs.zones
        self.canvas.result = self.app.engine.result
        if not self.frozen or self.canvas.img is None:
            frame, _ts, _seq = self.app.src.latest()
            if frame is not None:
                self.canvas.set_frame(frame)
                return
        self.canvas.update()
