"""Settings: camera source, detections, evidence, alarm outputs, retraining."""
from __future__ import annotations

from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout, QGroupBox,
                               QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QScrollArea, QSpinBox,
                               QVBoxLayout, QWidget)

from .. import autostart, sources
from ..config import network_path_problem, recordings_dir_problem
from ..engine.zones import PPE_ITEMS
from ..security import lan


def _spin(lo, hi, val, step=1.0, dec=0, suffix=""):
    w = QDoubleSpinBox() if dec else QSpinBox()
    w.setRange(lo, hi)
    if dec:
        w.setDecimals(dec)
        w.setSingleStep(step)
    w.setValue(val if dec else int(val))
    if suffix:
        w.setSuffix(suffix)
    return w


class SettingsTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        s = app_state.s
        body = QWidget()
        lay = QVBoxLayout(body)

        # ---------------- source
        g = QGroupBox("Camera")
        f = QFormLayout(g)
        self.ed_cam_name = QLineEdit(str(s["camera_name"]))
        self.cb_src = QComboBox()
        for k, t in (("usb", "USB webcam"), ("rtsp", "IP camera (RTSP, plant LAN only)"),
                     ("file", "Replay a video file (testing / tuning)")):
            self.cb_src.addItem(t, k)
        self.cb_src.setCurrentIndex(max(0, self.cb_src.findData(s["source_type"])))
        self.cb_src.currentIndexChanged.connect(self._src_vis)
        self.cb_usb = QComboBox()
        self.b_scan = QPushButton("Scan")
        self.b_scan.clicked.connect(self._scan)
        usb_row = QHBoxLayout()
        usb_row.addWidget(self.cb_usb, 1)
        usb_row.addWidget(self.b_scan)
        self.cb_usb.addItem(f"Camera {s['camera_index']}", int(s["camera_index"]))
        self.ed_url = QLineEdit(str(s["rtsp_url"]))
        self.ed_url.setPlaceholderText("rtsp://192.168.1.64:554/Streaming/Channels/101")
        creds = app_state.rtsp_credentials() or ("", "")
        self.ed_user = QLineEdit(creds[0])
        self.ed_pass = QLineEdit(creds[1])
        self.ed_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.cb_transport = QComboBox()
        self.cb_transport.addItems(["tcp", "udp"])
        self.cb_transport.setCurrentText(str(s["rtsp_transport"]))
        self.chk_strict_fw = QCheckBox("Strict network mode: only open the camera while the firewall rule is applied")
        self.chk_strict_fw.setToolTip("The video decoder opens its own network sockets. With this on, PlantGuard "
                                      "refuses to connect until the Security-tab Windows Firewall rule matches the "
                                      "current camera IP / ports (needs administrator once).")
        self.chk_strict_fw.setChecked(bool(s["require_firewall_for_rtsp"]))
        self.ed_file = QLineEdit(str(s["replay_file"]))
        b_file = QPushButton("Browse…")
        b_file.clicked.connect(self._pick_file)
        file_row = QHBoxLayout()
        file_row.addWidget(self.ed_file, 1)
        file_row.addWidget(b_file)
        self.chk_low = QCheckBox("Low-light enhancement")
        self.chk_low.setChecked(bool(s["low_light_enhance"]))
        f.addRow("Camera name", self.ed_cam_name)
        f.addRow("Source", self.cb_src)
        self.row_usb = QWidget()
        self.row_usb.setLayout(usb_row)
        f.addRow("USB camera", self.row_usb)
        f.addRow("RTSP address", self.ed_url)
        f.addRow("User", self.ed_user)
        f.addRow("Password", self.ed_pass)
        f.addRow("Transport", self.cb_transport)
        f.addRow(self.chk_strict_fw)
        self.row_file = QWidget()
        self.row_file.setLayout(file_row)
        f.addRow("Video file", self.row_file)
        f.addRow(self.chk_low)
        note = QLabel("<small>RTSP: only a private LAN IP is accepted (10.x / 172.16-31.x / 192.168.x). The "
                      "password is stored encrypted in the vault, never in settings.json.</small>")
        note.setWordWrap(True)
        f.addRow(note)
        lay.addWidget(g)
        self._src_widgets = {"usb": [self.row_usb], "rtsp": [self.ed_url, self.ed_user, self.ed_pass,
                                                              self.cb_transport, self.chk_strict_fw],
                             "file": [self.row_file]}
        self._form_src = f

        # ---------------- detections
        g = QGroupBox("Detections")
        f = QFormLayout(g)
        self.chk = {}
        for k, t in (("detect_ppe", "PPE compliance (helmet, vest, … per zone)"),
                     ("detect_fire", "Fire / flame and molten-metal hot spots"),
                     ("detect_smoke", "Smoke"),
                     ("detect_pose", "Body pose: man-down / fall, SOS, phone, smoking"),
                     ("detect_vehicles", "Vehicles: proximity, walkway, speed, wrong way, parking"),
                     ("detect_housekeeping", "Housekeeping: blocked exits, missing equipment, conveyor, objects"),
                     ("detect_camera_health", "Camera tamper / blur / moved / signal")):
            c = QCheckBox(t)
            c.setChecked(bool(s[k]))
            f.addRow(c)
            self.chk[k] = c
        ppe_row = QWidget()
        pr = QHBoxLayout(ppe_row)
        pr.setContentsMargins(0, 0, 0, 0)
        self.glob_ppe = {}
        have = {x.strip() for x in str(s["global_ppe"]).split(",")}
        for k in ("helmet", "vest", "goggles", "gloves", "safety_shoes"):
            c = QCheckBox(PPE_ITEMS[k].split(" /")[0])
            c.setChecked(k in have)
            pr.addWidget(c)
            self.glob_ppe[k] = c
        f.addRow("PPE required everywhere", ppe_row)
        self.sp_conf_p = _spin(0.1, 0.95, float(s["person_conf"]), 0.05, 2)
        self.sp_conf_ppe = _spin(0.1, 0.95, float(s["ppe_conf"]), 0.05, 2)
        self.sp_conf_fire = _spin(0.1, 0.95, float(s["fire_conf"]), 0.05, 2)
        self.sp_fire_n = _spin(2, 10, int(s["fire_confirm_frames"]))
        self.sp_viol = _spin(0.5, 30, float(s["violation_confirm_seconds"]), 0.5, 1, " s")
        self.sp_down = _spin(3, 120, int(s["man_down_seconds"]), suffix=" s")
        self.sp_cool = _spin(10, 3600, int(s["alert_cooldown_seconds"]), suffix=" s")
        self.sp_fps = _spin(1, 30, float(s["detector_fps"]), 1, 1, " /s")
        self.cb_dev = QComboBox()
        for k, t in (("auto", "Automatic (GPU if available)"), ("gpu", "GPU"), ("cpu", "CPU only")):
            self.cb_dev.addItem(t, k)
        self.cb_dev.setCurrentIndex(max(0, self.cb_dev.findData(s["inference_device"])))
        f.addRow("Person confidence", self.sp_conf_p)
        f.addRow("PPE confidence", self.sp_conf_ppe)
        self.chk_infer = QCheckBox("Infer missing PPE when the model has no \"no_…\" class for an item")
        self.chk_infer.setToolTip("Example: the model knows 'goggles' but not 'no_goggles'. With this on, a person "
                                  "who is close enough and fully in view, but on whom no goggles are seen for "
                                  "several seconds, raises 'No goggles'. Off: such items cannot alarm at all.")
        self.chk_infer.setChecked(bool(s["ppe_infer_missing"]))
        f.addRow(self.chk_infer)
        f.addRow("Fire confidence", self.sp_conf_fire)
        f.addRow("Fire: frames that must agree (of 10)", self.sp_fire_n)
        f.addRow("PPE violation must last", self.sp_viol)
        f.addRow("Man-down after", self.sp_down)
        f.addRow("Repeat the same alert after", self.sp_cool)
        f.addRow("Analyses per second", self.sp_fps)
        f.addRow("Inference device (restart)", self.cb_dev)
        lay.addWidget(g)

        # ---------------- false-alarm reduction
        g = QGroupBox("False-alarm reduction && learning")
        f = QFormLayout(g)
        self.chk_fa = {}
        for k, t in (("learning_enabled", "Learn from \"False alarm\" / \"Real alarm\" and auto-suppress repeats"),
                     ("adaptive_sensitivity", "Adaptive sensitivity: rules with many false alarms in a zone need "
                                              "longer and surer evidence"),
                     ("quality_gate", "No PPE / gesture / housekeeping alarms while the image is blurred, dark, "
                                      "glared or covered"),
                     ("ignore_static_persons", "Ignore \"persons\" that never move for 10 min (posters, dummies, "
                                               "hanging suits)"),
                     ("fire_ignore_on_people", "Ignore colour-only flame on a person or vehicle (orange suit, "
                                               "beacon, headlight)")):
            c = QCheckBox(t)
            c.setChecked(bool(s[k]))
            f.addRow(c)
            self.chk_fa[k] = c
        self.cb_strict = QComboBox()
        for v, t in ((0.84, "Aggressive - suppress loosely similar alerts"), (0.90, "Balanced (recommended)"),
                     (0.95, "Cautious - suppress only near-identical alerts")):
            self.cb_strict.addItem(t, v)
        cur = float(s["learning_strictness"])
        self.cb_strict.setCurrentIndex(min(range(3), key=lambda i: abs(self.cb_strict.itemData(i) - cur)))
        self.lbl_learn = QLabel("")
        b_learn = QPushButton("Learned patterns, adaptive tuning && mutes…")
        b_learn.clicked.connect(self._learned)
        f.addRow("Suppression", self.cb_strict)
        f.addRow(self.lbl_learn)
        f.addRow(b_learn)
        lay.addWidget(g)

        # ---------------- evidence
        g = QGroupBox("Evidence")
        f = QFormLayout(g)
        self.ed_dir = QLineEdit(str(s["recordings_dir"]))
        b_dir = QPushButton("Browse…")
        b_dir.clicked.connect(self._pick_dir)
        dr = QHBoxLayout()
        dr.addWidget(self.ed_dir, 1)
        dr.addWidget(b_dir)
        drw = QWidget()
        drw.setLayout(dr)
        self.chk_clips = QCheckBox("Save a video clip for every alert (encrypted)")
        self.chk_clips.setChecked(bool(s["save_clips"]))
        self.sp_pre = _spin(2, 30, int(s["preroll_seconds"]), suffix=" s before")
        self.sp_post = _spin(2, 30, int(s["postroll_seconds"]), suffix=" s after")
        self.sp_days = _spin(1, 3650, int(s["delete_after_days"]), suffix=" days")
        self.sp_gb = _spin(1, 10000, float(s["max_storage_gb"]), 5, 0, " GB")
        self.chk_blur = QCheckBox("Blur faces in exported snapshots")
        self.chk_blur.setChecked(bool(s["blur_faces_in_exports"]))
        f.addRow("Folder (local disk)", drw)
        f.addRow(self.chk_clips)
        f.addRow("Clip pre-roll", self.sp_pre)
        f.addRow("Clip post-roll", self.sp_post)
        f.addRow("Keep events for", self.sp_days)
        f.addRow("Max storage", self.sp_gb)
        f.addRow(self.chk_blur)
        lay.addWidget(g)

        # ---------------- alarms
        g = QGroupBox("Alarm outputs (local only)")
        f = QFormLayout(g)
        self.chk_sound = QCheckBox("Siren on this PC for high / critical alerts")
        self.chk_sound.setChecked(bool(s["alarm_sound"]))
        self.chk_popup = QCheckBox("Bring the app to the front for critical alerts")
        self.chk_popup.setChecked(bool(s["alarm_popup"]))
        self.chk_notif = QCheckBox("Windows notifications (contain event type only)")
        self.chk_notif.setChecked(bool(s["notifications"]))
        self.cb_relay = QComboBox()
        for k, t in (("none", "None"), ("serial", "USB-serial relay board"), ("modbus", "Modbus-TCP IO module (LAN)")):
            self.cb_relay.addItem(t, k)
        self.cb_relay.setCurrentIndex(max(0, self.cb_relay.findData(s["relay_type"])))
        self.ed_port = QLineEdit(str(s["relay_serial_port"]))
        self.ed_on = QLineEdit(str(s["relay_serial_on"]))
        self.ed_off = QLineEdit(str(s["relay_serial_off"]))
        self.ed_mb = QLineEdit(str(s["relay_modbus_host"]))
        self.ed_mb.setPlaceholderText("192.168.1.50")
        self.sp_coil = _spin(0, 65535, int(s["relay_modbus_coil"]))
        self.cb_rsev = QComboBox()
        self.cb_rsev.addItems(["low", "medium", "high", "critical"])
        self.cb_rsev.setCurrentText(str(s["relay_min_severity"]))
        self.sp_rsec = _spin(1, 600, int(s["relay_seconds"]), suffix=" s")
        b_test = QPushButton("Test relay")
        b_test.clicked.connect(self._test_relay)
        for w in (self.chk_sound, self.chk_popup, self.chk_notif):
            f.addRow(w)
        f.addRow("Hooter / beacon relay", self.cb_relay)
        f.addRow("Serial port", self.ed_port)
        f.addRow("Serial ON bytes (hex)", self.ed_on)
        f.addRow("Serial OFF bytes (hex)", self.ed_off)
        f.addRow("Modbus IP", self.ed_mb)
        f.addRow("Modbus coil", self.sp_coil)
        f.addRow("Relay from severity", self.cb_rsev)
        f.addRow("Relay on for", self.sp_rsec)
        f.addRow(b_test)
        lay.addWidget(g)

        # ---------------- retraining
        g = QGroupBox("Retraining data")
        f = QFormLayout(g)
        self.chk_retrain = QCheckBox("Keep frames of false alarms and missed events (encrypted)")
        self.chk_retrain.setChecked(bool(s["save_retrain_frames"]))
        self.lbl_retrain = QLabel("")
        b_rex = QPushButton("Export retraining frames…")
        b_rex.clicked.connect(self._export_retrain)
        f.addRow(self.chk_retrain)
        f.addRow(self.lbl_retrain)
        f.addRow(b_rex)
        lay.addWidget(g)

        # ---------------- app
        g = QGroupBox("App")
        f = QFormLayout(g)
        self.chk_auto = QCheckBox("Start with Windows (in the tray, monitoring)")
        self.chk_auto.setChecked(bool(s["start_with_windows"]))
        self.chk_min = QCheckBox("Start minimised")
        self.chk_min.setChecked(bool(s["start_minimized"]))
        self.cb_theme = QComboBox()
        self.cb_theme.addItems(["dark", "light", "system"])
        self.cb_theme.setCurrentText(str(s["theme"]))
        f.addRow(self.chk_auto)
        f.addRow(self.chk_min)
        f.addRow("Theme", self.cb_theme)
        lay.addWidget(g)

        b_save = QPushButton("Save settings")
        b_save.setDefault(True)
        b_save.clicked.connect(self._save)
        lay.addWidget(b_save)
        lay.addStretch()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.addWidget(scroll)
        self._src_vis()

    def showEvent(self, e):
        super().showEvent(e)
        self.lbl_retrain.setText(f"{self.app.retrain_count()} frame(s) stored")
        nf, nt = self.app.learning.counts()
        self.lbl_learn.setText(f"{nf} false-alarm and {nt} real-alarm pattern(s) learned · "
                               f"{len(self.app.learning.active_mutes())} rule(s) muted")

    def _learned(self):
        from .learning_dialog import LearningDialog
        dlg = LearningDialog(self.app, self)
        dlg.exec()
        dlg.deleteLater()
        nf, nt = self.app.learning.counts()
        self.lbl_learn.setText(f"{nf} false-alarm and {nt} real-alarm pattern(s) learned · "
                               f"{len(self.app.learning.active_mutes())} rule(s) muted")

    # ------------------------------------------------------------ helpers
    def _src_vis(self):
        cur = self.cb_src.currentData()
        for k, ws in self._src_widgets.items():
            for w in ws:
                w.setVisible(k == cur)
                lab = self._form_src.labelForField(w)
                if lab:
                    lab.setVisible(k == cur)

    def _scan(self):
        self.cb_usb.clear()
        for i in sources.list_cameras(6, str(self.app.s["camera_backend"])):
            self.cb_usb.addItem(f"Camera {i}", i)
        if not self.cb_usb.count():
            self.cb_usb.addItem("No camera found", None)

    def _pick_file(self):
        p, _ = QFileDialog.getOpenFileName(self, "Video file", "", "Video (*.mp4 *.mkv *.avi *.mov)")
        if p:
            self.ed_file.setText(p)

    def _pick_dir(self):
        p = QFileDialog.getExistingDirectory(self, "Evidence folder", self.ed_dir.text())
        if p:
            self.ed_dir.setText(p)

    def _test_relay(self):
        if not self._save(quiet=True):
            return
        QMessageBox.information(self, "Relay", self.app.alarms.relay.test())

    def _export_retrain(self):
        d = QFileDialog.getExistingDirectory(self, "Export retraining frames to")
        if not d or self.win.locked:          # the app may have locked while the folder dialog was open
            return
        problem = network_path_problem(d)
        if problem:
            QMessageBox.warning(self, "Export", problem)
            return
        if QMessageBox.warning(self, "Export", "The exported frames are NOT encrypted. Continue?",
                               QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) \
                != QMessageBox.StandardButton.Yes or self.win.locked:
            return
        n = self.app.export_retrain(d)
        QMessageBox.information(self, "Export", f"Exported {n} frame(s).")

    # ------------------------------------------------------------ save
    def _save(self, quiet: bool = False):
        s = self.app.s
        src = self.cb_src.currentData()
        url = self.ed_url.text().strip()
        if src == "rtsp":
            problem = lan.rtsp_problem(url)
            if problem:
                QMessageBox.warning(self, "Camera", problem)
                return
            if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
                QMessageBox.warning(self, "Camera", "Enter the user and password in their own fields, not in "
                                                    "the address (they are stored encrypted).")
                return
        mb = self.ed_mb.text().strip()
        if self.cb_relay.currentData() == "modbus" and not lan.is_private_ipv4(mb):
            QMessageBox.warning(self, "Relay", "The Modbus module must have a private LAN IP address.")
            return
        if src == "file" and self.ed_file.text().strip():
            problem = network_path_problem(self.ed_file.text().strip())   # a mapped drive = SMB traffic
            if problem:
                QMessageBox.warning(self, "Video file", problem)
                return
        d = self.ed_dir.text().strip()
        problem = recordings_dir_problem(d)
        if problem:
            QMessageBox.warning(self, "Evidence folder", problem)
            return
        try:
            for part in (self.ed_on.text(), self.ed_off.text()):
                bytes.fromhex(part.replace(" ", ""))
        except ValueError:
            QMessageBox.warning(self, "Relay", "Serial ON / OFF must be hex bytes, e.g. A00101A2.")
            return
        values = {
            "camera_name": self.ed_cam_name.text().strip() or "Camera 1", "source_type": src,
            # "No camera found" carries None: keep the configured index instead of silently saving 0
            "camera_index": int(s["camera_index"] if self.cb_usb.currentData() is None else self.cb_usb.currentData()), "rtsp_url": url if src == "rtsp" else s["rtsp_url"],
            "rtsp_transport": self.cb_transport.currentText(), "replay_file": self.ed_file.text().strip(),
            "require_firewall_for_rtsp": self.chk_strict_fw.isChecked(),
            "low_light_enhance": self.chk_low.isChecked(),
            **{k: c.isChecked() for k, c in self.chk.items()},
            **{k: c.isChecked() for k, c in self.chk_fa.items()},
            "learning_strictness": float(self.cb_strict.currentData()),
            "global_ppe": ",".join(k for k, c in self.glob_ppe.items() if c.isChecked()),
            "person_conf": self.sp_conf_p.value(), "ppe_conf": self.sp_conf_ppe.value(),
            "ppe_infer_missing": self.chk_infer.isChecked(),
            "fire_conf": self.sp_conf_fire.value(), "fire_confirm_frames": self.sp_fire_n.value(),
            "violation_confirm_seconds": self.sp_viol.value(), "man_down_seconds": self.sp_down.value(),
            "alert_cooldown_seconds": self.sp_cool.value(), "detector_fps": self.sp_fps.value(),
            "inference_device": self.cb_dev.currentData(),
            "recordings_dir": d, "save_clips": self.chk_clips.isChecked(), "preroll_seconds": self.sp_pre.value(),
            "postroll_seconds": self.sp_post.value(), "delete_after_days": self.sp_days.value(),
            "max_storage_gb": self.sp_gb.value(), "blur_faces_in_exports": self.chk_blur.isChecked(),
            "alarm_sound": self.chk_sound.isChecked(), "alarm_popup": self.chk_popup.isChecked(),
            "notifications": self.chk_notif.isChecked(), "relay_type": self.cb_relay.currentData(),
            "relay_serial_port": self.ed_port.text().strip(), "relay_serial_on": self.ed_on.text().strip(),
            "relay_serial_off": self.ed_off.text().strip(), "relay_modbus_host": mb,
            "relay_modbus_coil": self.sp_coil.value(), "relay_min_severity": self.cb_rsev.currentText(),
            "relay_seconds": self.sp_rsec.value(), "save_retrain_frames": self.chk_retrain.isChecked(),
            "start_with_windows": self.chk_auto.isChecked(), "start_minimized": self.chk_min.isChecked(),
            "theme": self.cb_theme.currentText(),
        }
        before = {k: s[k] for k in values}
        try:
            changed = s.update(values)
        except ValueError as e:
            QMessageBox.warning(self, "Settings", str(e))
            return
        creds_before = self.app.rtsp_credentials() or ("", "")
        creds_now = (self.ed_user.text().strip(), self.ed_pass.text())
        if src == "rtsp" and creds_now != tuple(creds_before):
            self.app.set_rtsp_credentials(*creds_now)
            changed.append("rtsp_credentials")
        if changed:
            # old -> new values make a weakened setting provable; secrets never go in (URL redacted)
            def show(k, v):
                return lan.redact(str(v)) if k == "rtsp_url" else str(v)[:60]
            diff = "; ".join(f"{k}: {show(k, before[k])} -> {show(k, s[k])}" for k in changed if k in before)
            self.app.audit.append("settings_changed", keys=",".join(changed)[:300], values=diff[:1500])
        src_keys = {"source_type", "camera_index", "rtsp_url", "rtsp_transport", "require_firewall_for_rtsp",
                    "replay_file", "low_light_enhance",
                    "rtsp_credentials", "relay_type", "relay_modbus_host"}
        if src_keys & set(changed):
            self.app.restart_source()
        if "start_with_windows" in changed:
            try:
                autostart.enable() if s["start_with_windows"] else autostart.disable()
            except Exception:
                pass
        if "theme" in changed:
            from PySide6.QtWidgets import QApplication
            from .theme import apply_theme
            apply_theme(QApplication.instance(), s["theme"])
        if not quiet:
            msg = "Saved."
            if {"inference_device", "recordings_dir", "preroll_seconds", "camera_name"} & set(changed):
                msg += " Some changes take effect after restarting the app."
            QMessageBox.information(self, "Settings", msg)
        return True
