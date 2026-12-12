"""Main window: Live / Alerts / Zones / Reports / Settings / Security, PIN lock, tray."""
from __future__ import annotations

import logging
import shutil
import time
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QColor, QIcon, QKeySequence, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (QApplication, QDialog, QFileDialog, QLabel, QMainWindow, QMenu, QMessageBox, QStyle,
                               QSystemTrayIcon)

from .. import branding, i18n
from ..i18n import t
from ..security import winapi
from .alerts_tab import AlertsTab
from .live_tab import LiveTab
from .lock_dialog import UnlockDialog
from .nav import SideNav
from .reports_tab import ReportsTab
from .security_tab import SecurityTab
from .settings_tab import SettingsTab
from .zones_tab import ZonesTab

log = logging.getLogger(__name__)


def _tray_pixmap(alarm: bool, locked: bool = False) -> QPixmap:
    size = 64
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    base = QPixmap(str(branding.ICON_PNG))
    if not base.isNull():
        p.drawPixmap(0, 0, base.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio,
                                       Qt.TransformationMode.SmoothTransformation))
    else:
        p.setBrush(QColor("#f59e0b"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(2, 2, size - 4, size - 4, 12, 12)
    if alarm:
        p.setPen(QColor("white"))
        p.setBrush(QColor("#e02424"))
        p.drawEllipse(34, 34, 28, 28)
    if locked:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#111827"))
        p.drawRoundedRect(2, 36, 24, 26, 5, 5)
        p.setBrush(QColor("#f3f4f6"))
        p.drawRect(7, 46, 14, 11)
        p.setPen(QColor("#f3f4f6"))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(8, 38, 12, 14, 0, 180 * 16)
    p.end()
    return pm


class _ActivityFilter(QObject):
    def __init__(self, win):
        super().__init__()
        self.win = win

    def eventFilter(self, obj, ev):
        if ev.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                         QEvent.Type.MouseMove, QEvent.Type.Wheel):
            self.win.last_activity = time.monotonic()
        return False


class _Sig(QObject):
    event = Signal(object)


class MainWindow(QMainWindow):
    def __init__(self, app_state):
        super().__init__()
        self.app = app_state
        i18n.set_mode(app_state.s["ui_language"])   # before any tab builds its labels
        self._base_title = f"{branding.PRODUCT} - {app_state.s['camera_name']}"
        self.locked = True
        self._unlocking = False
        self._tray_key = None
        self._tray_hint_shown = False
        self._notify_event: str | None = None
        self.last_activity = time.monotonic()
        self._sig = _Sig()
        self._sig.event.connect(self._on_event)
        app_state.events.listeners.append(lambda e: self._sig.event.emit(e))   # engine thread -> UI thread

        self.setWindowTitle(self._base_title)
        self.setWindowIcon(branding.app_icon())
        self.resize(1360, 820)

        self.tabs = SideNav()
        self.live_tab = LiveTab(app_state, self)
        self.alerts_tab = AlertsTab(app_state, self)
        self.zones_tab = ZonesTab(app_state, self)
        self.reports_tab = ReportsTab(app_state, self)
        self.settings_tab = SettingsTab(app_state, self)
        self.security_tab = SecurityTab(app_state, self)
        st = self.style()
        SP = QStyle.StandardPixmap
        nl = "\n"                                   # bilingual: Hindi on a second line in the narrow rail
        self.tabs.addTab(self.live_tab, st.standardIcon(SP.SP_MediaPlay), t("Live", nl))
        self.tabs.addTab(self.alerts_tab, st.standardIcon(SP.SP_MessageBoxWarning), t("Alerts", nl))
        self.tabs.addTab(self.zones_tab, st.standardIcon(SP.SP_FileDialogDetailedView), t("Zones & rules", nl))
        self.tabs.addTab(self.reports_tab, st.standardIcon(SP.SP_FileDialogContentsView), t("Reports", nl))
        self.tabs.addTab(self.settings_tab, st.standardIcon(SP.SP_ComputerIcon), t("Settings", nl))
        shield = st.standardIcon(SP.SP_VistaShield)
        if shield.isNull() or not shield.availableSizes():
            shield = st.standardIcon(SP.SP_DialogApplyButton)
        self.tabs.addTab(self.security_tab, shield, t("Security", nl))
        self.setCentralWidget(self.tabs)
        self.tabs.add_footer_button(t("Help  (F1)", nl), self.show_help, icon=st.standardIcon(SP.SP_DialogHelpButton))
        self.tabs.add_footer_button(t("About", nl), self.show_about, icon=st.standardIcon(SP.SP_MessageBoxInformation))
        self.tabs.add_footer_button(t("Support report…", nl), self.export_support_report,
                                    "Logs + system info for IT - never evidence or keys",
                                    icon=st.standardIcon(SP.SP_FileDialogContentsView))
        self.tabs.add_footer_button(t("Lock  (Ctrl+L)", nl), lambda: self.lock("manual"),
                                    icon=QIcon(_tray_pixmap(False, True)))

        self._setup_statusbar()
        self.tray = None
        self._setup_tray()
        self._setup_shortcuts()
        self._filter = _ActivityFilter(self)
        QApplication.instance().installEventFilter(self._filter)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._update)
        self.timer.start(500)
        self.lock_timer = QTimer(self)
        self.lock_timer.timeout.connect(self._check_idle)
        self.lock_timer.start(10_000)
        self._tick = 0

    # ================================================================= locking
    def lock(self, reason: str = "manual"):
        if self.locked:
            return
        self.locked = True
        for dlg in self.findChildren(QDialog):
            if dlg.isVisible() and not isinstance(dlg, UnlockDialog):
                dlg.reject()
        # privacy cover: while locked the window shows nothing (no live video, no snapshot) - also while
        # it is restored from the taskbar and the PIN prompt is up. Hidden tabs also stop their refresh.
        self.tabs.setVisible(False)
        # without a tray icon a hidden window could never be reopened: minimise instead
        if self.tray is not None:
            self.hide()
        else:
            self.showMinimized()
        self.app.audit.append("app_locked", reason=reason)
        self._refresh_tray()

    def unlock(self, reason: str = "") -> bool:
        if not self.locked:
            return True
        if self._unlocking:
            return False
        self._unlocking = True
        try:
            dlg = UnlockDialog(self.app.vault, self.app.audit, None, reason)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return False
            self.locked = False
            self.tabs.setVisible(True)
            self.last_activity = time.monotonic()
            self._refresh_tray()
            return True
        finally:
            self._unlocking = False

    def show_unlocked(self, reason: str = "") -> bool:
        if not self.unlock(reason):
            return False
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()
        self.apply_capture_block()
        return True

    def _check_idle(self):
        mins = int(self.app.s["auto_lock_minutes"])
        if not self.locked and mins > 0 and time.monotonic() - self.last_activity > mins * 60:
            self.lock("idle")

    def apply_capture_block(self):
        try:
            winapi.exclude_from_capture(int(self.winId()), bool(self.app.s["block_screen_capture"]))
        except Exception:
            pass

    def showEvent(self, e):
        super().showEvent(e)
        if self.locked:
            self.tabs.setVisible(False)
            if self.tray is not None:
                QTimer.singleShot(0, self.hide)
            elif not self.isMinimized():
                QTimer.singleShot(0, self._unlock_or_minimize)
            return
        self.apply_capture_block()

    def _unlock_or_minimize(self):
        """No tray: the locked window lives minimised in the taskbar; restoring it asks for the PIN."""
        if self.unlock("Unlock to open PlantGuard"):
            self.apply_capture_block()
        else:
            self.showMinimized()

    def changeEvent(self, e):
        if e.type() == QEvent.Type.WindowStateChange:
            if self.isMinimized() and self.app.s["lock_on_hide"] and self.tray is not None:
                QTimer.singleShot(0, lambda: self.lock("minimised"))
            elif self.locked and self.tray is None and not self.isMinimized() and self.isVisible():
                QTimer.singleShot(0, self._unlock_or_minimize)
        super().changeEvent(e)

    # ================================================================= status bar
    def _setup_statusbar(self):
        self.sb_cam = QLabel("● Camera —")
        self.sb_eng = QLabel("● AI —")
        self.sb_alerts = QLabel("")
        self.sb_disk = QLabel("● Disk —")
        self.sb_sec = QLabel("🔒 Encrypted · LAN-only")
        self.sb_sec.setStyleSheet("color:#2ecc71;")
        self.sb_sec.setToolTip("Evidence is encrypted with AES-256. The app can only reach the configured "
                               "camera on the plant LAN - no internet.")
        bar = self.statusBar()
        bar.addWidget(self.sb_alerts)
        for w in (self.sb_cam, self.sb_eng, self.sb_disk, self.sb_sec):
            bar.addPermanentWidget(w)

    def _update_statusbar(self):
        src = self.app.src
        ok = src.signal_ok()
        self.sb_cam.setText(f"● Camera {src.fps_measured:.0f} fps" if ok else "● Camera offline")
        self.sb_cam.setStyleSheet("color:#2ecc71;" if ok else "color:#e74c3c;")
        eng = self.app.engine
        if eng.paused:
            self.sb_eng.setText("● AI paused")
            self.sb_eng.setStyleSheet("color:#f39c12;")
        elif getattr(eng, "fault", ""):
            self.sb_eng.setText("● AI FAULT - detection not running")
            self.sb_eng.setToolTip(eng.fault)
            self.sb_eng.setStyleSheet("color:#e74c3c;font-weight:600;")
        elif eng.ready.is_set():
            self.sb_eng.setText(f"● AI {eng.result.fps:.1f}/s")
            self.sb_eng.setStyleSheet("color:#2ecc71;")
        n_new = sum(1 for e in self.app.events.recent if e.status == "new")
        self.sb_alerts.setText(f"⚠ {n_new} new alert(s)" if n_new else "No new alerts")
        self.sb_alerts.setStyleSheet("color:#e74c3c;font-weight:600;" if n_new else "color:#888;")
        if self._tick % 20 == 0:
            try:
                free_gb = shutil.disk_usage(str(self.app.evidence.root)).free / 1e9
                self.sb_disk.setText(f"● Disk {free_gb:.1f} GB free")
                self.sb_disk.setStyleSheet("color:%s;" % ("#e74c3c" if free_gb < 2 else
                                                          "#f39c12" if free_gb < 10 else "#2ecc71"))
            except OSError:
                self.sb_disk.setText("● Disk ?")

    # ================================================================= tray
    def _setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(QIcon(_tray_pixmap(False, True)), self)
        self.tray.setToolTip(branding.PRODUCT)
        menu = QMenu(self)                  # parented + referenced: never garbage-collected
        self._tray_menu = menu
        a_show = QAction(t("Open (PIN)"), self)
        a_show.triggered.connect(lambda: self.show_unlocked())
        a_lock = QAction(t("Lock now"), self)
        a_lock.triggered.connect(lambda: self.lock("manual"))
        a_mute = QAction(t("Silence siren 5 min"), self)
        a_mute.triggered.connect(self._silence_siren)
        a_quit = QAction(t("Quit"), self)
        a_quit.triggered.connect(self._quit_app)
        for a in (a_show, a_lock, a_mute):
            menu.addAction(a)
        menu.addSeparator()
        menu.addAction(a_quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._tray_clicked)
        self.tray.messageClicked.connect(self._notification_clicked)
        self.tray.show()
        self._refresh_tray()

    def _tray_clicked(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            if self.isVisible() and not self.locked:
                self.hide_to_tray()
            else:
                self.show_unlocked()

    def _refresh_tray(self):
        if self.tray is None:
            return
        alarm = bool(self.app.events.active_alarms())
        key = (alarm, self.locked)
        if key == self._tray_key:
            return
        self._tray_key = key
        self.tray.setIcon(QIcon(_tray_pixmap(alarm, self.locked)))
        self.tray.setToolTip(f"{branding.PRODUCT} - " + ("ALARM" if alarm else "monitoring") +
                             (" (locked)" if self.locked else ""))

    def hide_to_tray(self):
        self.hide()
        if self.app.s["lock_on_hide"]:
            self.lock("hidden")

    # ================================================================= events
    def _silence_siren(self):
        self.app.alarms.siren.mute(300)
        self.app.audit.append("siren_silenced", seconds=300, locked=bool(self.locked))

    def _on_event(self, e):
        self._refresh_tray()
        if e.status != "new":                          # auto-suppressed / review: listed, no pop-up
            return
        if self.tray and self.app.s["notifications"] and e.rank >= 1:
            icon = QSystemTrayIcon.MessageIcon.Critical if e.rank >= 2 else QSystemTrayIcon.MessageIcon.Warning
            self._notify_event = e.id
            self.tray.showMessage(f"⚠ {e.label}", f"{e.severity.upper()} · {time.strftime('%H:%M:%S')}\n"
                                                  "Click to review.", icon, 8000)
        if e.severity == "critical" and self.app.s["alarm_popup"] and not self.locked:
            self.show()
            self.raise_()
            self.activateWindow()
            self.tabs.setCurrentWidget(self.live_tab)

    def _notification_clicked(self):
        eid, self._notify_event = self._notify_event, None
        if eid and self.show_unlocked("Unlock to review the alert"):
            self.show_event(eid)

    def show_event(self, eid: str):
        self.tabs.setCurrentWidget(self.alerts_tab)
        self.alerts_tab.show_event(eid)

    # ================================================================= misc
    def show_help(self):
        from .about import HelpDialog
        HelpDialog(self).exec()

    def show_about(self):
        from .about import AboutDialog
        AboutDialog(self.app, self).exec()

    def export_support_report(self):
        from .. import diagnostics
        from ..config import network_path_problem
        name = time.strftime("PlantGuard-support-%Y%m%d-%H%M.zip")
        path, _ = QFileDialog.getSaveFileName(self, "Save support report", str(Path.home() / "Desktop" / name),
                                              "Zip (*.zip)")
        if not path:
            return
        if network_path_problem(path):
            QMessageBox.warning(self, "Support report", network_path_problem(path))
            return
        try:
            diagnostics.export(self.app, Path(path))
            QMessageBox.information(self, "Support report", f"Saved:\n{path}\n\nLogs and system information only - "
                                                            "no evidence, snapshots or keys.")
        except Exception as e:
            QMessageBox.warning(self, "Support report", f"Could not create the report: {e}")

    def _setup_shortcuts(self):
        def sc(keys, fn):
            s = QShortcut(QKeySequence(keys), self)
            s.activated.connect(fn)
        for i in range(6):
            sc(f"Ctrl+{i + 1}", lambda i=i: self.tabs.setCurrentIndex(i))
        sc("Ctrl+L", lambda: self.lock("manual"))
        sc("F1", self.show_help)
        sc("Ctrl+Q", self._quit_app)

    def _update(self):
        self._tick += 1
        if self.isVisible() and not self.locked:
            self._update_statusbar()
        self._refresh_tray()
        if self._tick % 4 == 0:
            for text in self.app.pop_notices():
                if self.tray:
                    self._notify_event = None          # a click on this notice must not open an old alert
                    self.tray.showMessage(branding.PRODUCT, text, QSystemTrayIcon.MessageIcon.Information, 5000)
                else:
                    self.statusBar().showMessage(text, 8000)

    def closeEvent(self, event: QCloseEvent):
        event.ignore()
        if self.tray and self.tray.isVisible():
            self.hide_to_tray()
            if not self._tray_hint_shown:
                self._notify_event = None          # a click on this notice must not open an old alert
                self.tray.showMessage(branding.PRODUCT, "Still monitoring in the tray. Right-click the icon to quit.",
                                      QSystemTrayIcon.MessageIcon.Information, 4000)
                self._tray_hint_shown = True
        else:
            self._quit_app()

    def _quit_app(self):
        if not self.unlock("Unlock to quit"):
            return
        if QMessageBox.question(self, "Quit", "Stop safety monitoring and quit PlantGuard?",
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) \
                != QMessageBox.StandardButton.Yes:
            return
        self.app.audit.append("monitoring_stopped_by_user")
        QApplication.quit()
