"""Alerts & evidence: search, review (acknowledge / false alarm / comment),
snapshot, encrypted clip playback and export."""
from __future__ import annotations

import html
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QPixmap
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QInputDialog, QLabel,
                               QLineEdit, QMessageBox, QPushButton, QSplitter, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from ..config import network_path_problem
from ..engine.rules import CATEGORIES
from ..i18n import t
from .player import PlayerDialog

SEV_COL = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb"}
PERIODS = [("Last 24 hours", 86400), ("Last 7 days", 7 * 86400), ("Last 30 days", 30 * 86400),
           ("Last 90 days", 90 * 86400), ("All", 0)]
STATUS_TXT = {"new": "New", "ack": "Confirmed", "seen": "Acknowledged", "false_alarm": "False alarm", "review": "Check (no siren)",
              "suppressed": "Auto-suppressed (learned)"}
MUTE_CHOICES = [("15 minutes", 900), ("1 hour", 3600), ("4 hours", 4 * 3600), ("Until end of shift (8 h)", 8 * 3600)]
STATUS_FG = {"new": "#f59e0b", "review": "#f59e0b", "suppressed": "#6b7280", "false_alarm": "#6b7280"}


class AlertsTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        self._events = []

        flt = QHBoxLayout()
        self.cb_period = QComboBox()
        for name, _s in PERIODS:
            self.cb_period.addItem(name)
        self.cb_cat = QComboBox()
        self.cb_cat.addItem("All categories", "")
        for c in CATEGORIES:
            self.cb_cat.addItem(c, c)
        self.cb_sev = QComboBox()
        self.cb_sev.addItem("All severities", "")
        for s in ("critical", "high", "medium", "low"):
            self.cb_sev.addItem(t(s.capitalize()), s)
        self.cb_status = QComboBox()
        self.cb_status.addItem("Any status", "")
        for k, v in STATUS_TXT.items():
            self.cb_status.addItem(t(v), k)
        self.ed_search = QLineEdit()
        self.ed_search.setPlaceholderText("Search type, zone, comment…")
        for w in (self.cb_period, self.cb_cat, self.cb_sev, self.cb_status):
            w.currentIndexChanged.connect(self.refresh)
        self.ed_search.returnPressed.connect(self.refresh)
        b_ref = QPushButton(t("Refresh"))
        b_ref.clicked.connect(self.refresh)
        for w in (self.cb_period, self.cb_cat, self.cb_sev, self.cb_status):
            flt.addWidget(w)
        flt.addWidget(self.ed_search, 1)
        flt.addWidget(b_ref)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Time", "Severity", "Event", "Zone", "Detail", "Status"])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._selected)
        self.table.doubleClicked.connect(lambda *_: self._play())

        right = QVBoxLayout()
        self.snap = QLabel("Select an event")
        self.snap.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.snap.setMinimumSize(420, 240)
        self.snap.setStyleSheet("background:#0b0d10;color:#9aa4b2;border-radius:6px;")
        self.info = QLabel("")
        self.info.setWordWrap(True)
        self.info.setTextFormat(Qt.TextFormat.RichText)
        right.addWidget(self.snap, 1)
        right.addWidget(self.info)
        btns = QHBoxLayout()
        self.b_play = QPushButton(t("▶ Play clip"))
        self.b_play.clicked.connect(self._play)
        self.b_ack = QPushButton(t("✓ Real alarm"))
        self.b_ack.setToolTip("Real violation - confirmed by the safety officer. PlantGuard also remembers it, so a "
                              "similar real event is never auto-suppressed (use this to undo a wrong suppression).")
        self.b_ack.clicked.connect(lambda: self._status("ack"))
        self.b_false = QPushButton(t("✗ False alarm"))
        self.b_false.setToolTip("Not a real violation. PlantGuard learns it: the same rule at the same place with the "
                                "same look is auto-suppressed from now on. The frame is also kept for retraining.")
        self.b_false.clicked.connect(lambda: self._status("false_alarm"))
        self.b_mute = QPushButton(t("Mute…"))
        self.b_mute.setToolTip("Temporarily silence this rule in this zone (e.g. during maintenance or hot work)")
        self.b_mute.clicked.connect(self._mute)
        self.b_comment = QPushButton(t("Comment…"))
        self.b_comment.clicked.connect(self._comment)
        self.b_export = QPushButton(t("Export…"))
        self.b_export.clicked.connect(self._export)
        self.b_hold = QPushButton(t("Legal hold…"))
        self.b_hold.setToolTip("Keep this event and its evidence until the hold is removed (inquiry, accident case, "
                               "RTI request). Retention and the storage limit never delete it.")
        self.b_hold.clicked.connect(self._hold)
        self.b_delete = QPushButton(t("Delete"))
        self.b_delete.clicked.connect(self._delete)
        for b in (self.b_play, self.b_ack, self.b_false, self.b_mute, self.b_comment, self.b_export, self.b_hold,
                  self.b_delete):
            btns.addWidget(b)
            b.setEnabled(False)
        right.addLayout(btns)
        rw = QWidget()
        rw.setLayout(right)

        split = QSplitter()
        split.addWidget(self.table)
        split.addWidget(rw)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        lay = QVBoxLayout(self)
        lay.addLayout(flt)
        lay.addWidget(split, 1)
        self._count = QLabel("")
        lay.addWidget(self._count)
        self._last_n = -1
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._auto)
        self.timer.start(3000)

    def showEvent(self, e):
        super().showEvent(e)
        self.refresh()

    def _recent_key(self):
        r = self.app.events.recent              # capped at 50 - compare the newest entry, not the length
        return (r[0].id, r[0].status, r[0].has_clip, len(r)) if r else None

    def _auto(self):
        if self.isVisible() and self._recent_key() != self._last_n:
            self.refresh()

    # ------------------------------------------------------------ list
    def refresh(self):
        self._last_n = self._recent_key()
        secs = PERIODS[self.cb_period.currentIndex()][1]
        since = time.time() - secs if secs else 0.0
        cur = self.current()
        self._events = self.app.db.query(since=since, category=self.cb_cat.currentData() or "",
                                         severity=self.cb_sev.currentData() or "",
                                         status=self.cb_status.currentData() or "",
                                         text=self.ed_search.text().strip())
        self.table.setRowCount(len(self._events))
        for r, e in enumerate(self._events):
            vals = [e.stamp, t(e.severity.capitalize()), t(e.label), e.zone_name or "-", e.detail,
                    t(STATUS_TXT.get(e.status, e.status)) + ("  ⚖ HOLD" if e.legal_hold else "")]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 1:
                    it.setForeground(QColor(SEV_COL.get(e.severity, "#888")))
                if c == 5 and e.status in STATUS_FG:
                    it.setForeground(QColor(STATUS_FG[e.status]))
                elif e.status == "suppressed" and c != 1:
                    it.setForeground(QColor("#6b7280"))      # greyed: kept for audit, no alarm
                self.table.setItem(r, c, it)
        self.table.resizeColumnToContents(0)
        new = sum(1 for e in self._events if e.status in ("new", "review"))
        sup = sum(1 for e in self._events if e.status == "suppressed")
        nf, nt = self.app.learning.counts()
        self._count.setText(f"{len(self._events)} events · {new} not reviewed · {sup} auto-suppressed · "
                            f"learned: {nf} false-alarm pattern(s), {nt} real-alarm pattern(s)")
        # the shown event and the button target must always be the same event: if the selected event
        # left the list (deleted / filtered out), clear the selection instead of keeping a stale row index
        if not (cur and self.select(cur.id)):
            self.table.clearSelection()
        self._selected()

    def current(self):
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return None
        i = rows[0].row()
        return self._events[i] if 0 <= i < len(self._events) else None

    def select(self, eid: str):
        for i, e in enumerate(self._events):
            if e.id == eid:
                self.table.selectRow(i)
                return True
        return False

    def show_event(self, eid: str):
        if not self.select(eid):
            self.cb_period.setCurrentIndex(len(PERIODS) - 1)
            self.cb_cat.setCurrentIndex(0)
            self.cb_sev.setCurrentIndex(0)
            self.cb_status.setCurrentIndex(0)
            self.ed_search.clear()
            self.refresh()
            self.select(eid)

    # ------------------------------------------------------------ detail
    def _selected(self):
        e = self.current()
        for b in (self.b_play, self.b_ack, self.b_false, self.b_mute, self.b_comment, self.b_export, self.b_hold,
                  self.b_delete):
            b.setEnabled(e is not None)
        if e is not None:
            self.b_hold.setText(t("Remove legal hold…" if e.legal_hold else "Legal hold…"))
            self.b_delete.setEnabled(not e.legal_hold)
        if e is None:
            self.snap.setText("Select an event")
            self.info.setText("")
            return
        self.b_play.setEnabled(self.app.events.clip_ready(e))
        data = None
        self.snap.setText("No snapshot for this event")     # clears the previous picture
        if e.has_snap:
            try:
                data = self.app.evidence.get(e.id, "snap")
            except Exception as ex:
                self.snap.setText(f"Snapshot failed verification: {ex}")
        if data:
            pm = QPixmap()
            pm.loadFromData(data, "JPG")
            self.snap.setPixmap(pm.scaled(self.snap.size(), Qt.AspectRatioMode.KeepAspectRatio,
                                          Qt.TransformationMode.SmoothTransformation))
        # every user-controlled text is escaped: an <img src=\\host\share> in a zone name or comment
        # would otherwise make Qt open an SMB connection (NTLM hash leak, traffic outside the allow-list)
        esc = html.escape
        self.info.setText(
            f"<b>{esc(t(e.label))}</b> &nbsp; <span style='color:{SEV_COL.get(e.severity, '#888')}'>"
            f"{esc(e.severity.upper())}</span><br>{esc(e.stamp)} · {esc(e.camera)} · "
            f"{esc(e.zone_name or 'whole view')}<br>"
            f"{esc(e.detail)}{' · confidence %.0f%%' % (e.confidence * 100) if e.confidence else ''}"
            f"{' · person #%s' % e.track_id if e.track_id else ''}<br>"
            f"<b>Status:</b> {esc(t(STATUS_TXT.get(e.status, e.status)))}"
            + ("<br><b style='color:#f59e0b'>⚖ Legal hold - never deleted until the hold is removed</b>"
               if e.legal_hold else "")
            + (f"<br><b>Comment:</b> {esc(e.comment)}" if e.comment else ""))

    def _hold(self):
        e = self.current()
        if not e:
            return
        if e.legal_hold:
            if QMessageBox.question(self, "Legal hold",
                                    "Remove the legal hold? The event can then be deleted by retention or the "
                                    "storage limit.") != QMessageBox.StandardButton.Yes:
                return
            self.app.events.set_legal_hold(e.id, False)
        else:
            note, ok = QInputDialog.getText(self, "Legal hold", "Reference (inquiry / case / RTI number):")
            if not ok or self.win.locked:
                return
            self.app.events.set_legal_hold(e.id, True, note.strip())
        self.refresh()

    def _status(self, status: str):
        e = self.current()
        if not e:
            return
        if status == "false_alarm":
            learned = self.app.mark_false_alarm(e.id)
            if learned:
                self.win.statusBar().showMessage("Learned: this kind of false alarm here will be auto-suppressed.", 6000)
        else:
            learned = self.app.mark_real_alarm(e.id)
            if learned and e.status == "suppressed":
                self.win.statusBar().showMessage("Learned: similar events here will alarm again.", 6000)
        self.refresh()

    def _mute(self):
        e = self.current()
        if not e:
            return
        names = [n for n, _s in MUTE_CHOICES]
        where = e.zone_name or "the whole view"
        # escaped rich text: a zone name from an imported file must not be able to inject <img src=\\host>
        choice, ok = QInputDialog.getItem(self, "Mute rule", f"<p>Silence \"{html.escape(e.label)}\" in "
                                          f"{html.escape(where)} for:</p>", names, 1, False)
        if not ok:
            return
        secs = dict(MUTE_CHOICES)[choice]
        from ..engine.learning import CRITICAL
        if e.type in CRITICAL and secs > 3600:
            secs, choice = 3600, "1 hour (the maximum for a critical rule)"
        self.app.events.mute(e.type, e.zone_id, secs)
        extra = " Critical events still appear as 'Check' while muted." if e.type in CRITICAL else ""
        self.win.statusBar().showMessage(f"{e.label} muted in {where} for {choice}.{extra} Undo: Settings → "
                                         "False-alarm reduction & learning.", 10000)

    def _comment(self):
        e = self.current()
        if not e:
            return
        text, ok = QInputDialog.getMultiLineText(self, "Comment", "Action taken / remarks:", e.comment)
        if ok:
            self.app.events.set_status(e.id, e.status, comment=text.strip())
            self.refresh()

    def _play(self):
        e = self.current()
        if not e or not self.app.events.clip_ready(e):
            return
        dlg = PlayerDialog(self.app, e, e.clip_id, self)
        dlg.exec()
        dlg.deleteLater()

    def _export(self):
        e = self.current()
        if not e:
            return
        if QMessageBox.warning(
                self, "Export evidence",
                "The exported files are NOT encrypted. Only export to an approved USB drive or folder for "
                "an investigation. This export is recorded in the audit log.\n\nContinue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        folder = QFileDialog.getExistingDirectory(self, "Export to folder")
        if not folder or self.win.locked:     # the app may have locked while the folder dialog was open
            return
        problem = network_path_problem(folder)
        if problem:
            QMessageBox.warning(self, "Export", problem)
            return
        base = Path(folder) / f"PlantGuard-{time.strftime('%Y%m%d-%H%M%S', time.localtime(e.ts))}-{e.type}"
        n = 0
        clip_unblurred = False
        hashes: list = []
        try:
            n, clip_unblurred, hashes = self._export_files(e, base)
        except Exception as ex:
            # e.g. a damaged evidence file: say so instead of failing silently (partial clip is removed)
            QMessageBox.warning(self, "Export", f"Export incomplete: {ex}")
            n = -1
        finally:
            # the hashes go into the audit chain too: chain of custody for the section 63 certificate
            self.app.audit.append("evidence_exported", event=e.id, files=max(n, 0), complete=n >= 0,
                                  blurred_snapshot=bool(self.app.s["blur_faces_in_exports"]),
                                  clip_exported_unblurred=clip_unblurred,
                                  sha256={name: digest for name, digest, _size in hashes})
        if n >= 0:
            QMessageBox.information(self, "Export", f"Exported {n} file(s) to {folder}.")

    def _export_files(self, e, base: Path) -> tuple[int, bool, list]:
        from .. import compliance, paths
        n = 0
        written: list[Path] = []
        snap = self.app.evidence.get(e.id, "snap") if e.has_snap else None
        if snap:
            if self.app.s["blur_faces_in_exports"]:
                try:
                    snap = _blur_faces(snap)
                except RuntimeError as ex:
                    QMessageBox.warning(self, "Export", f"Faces could not be blurred: {ex}. The snapshot was "
                                                        "NOT exported (the clip and details still are).")
                    snap = None
            if snap:
                base.with_suffix(".jpg").write_bytes(snap)
                written.append(base.with_suffix(".jpg"))
                n += 1
        clip_unblurred = False
        if self.app.events.clip_ready(e):
            # the video itself cannot be face-blurred here: with blurring on, ask instead of silently
            # exporting identifiable faces, and record the decision in the audit log
            if not self.app.s["blur_faces_in_exports"] or QMessageBox.question(
                    self, "Export clip",
                    "Face blurring is on, but the video clip can only be exported UNBLURRED (faces are "
                    "recognisable).\n\nExport the clip anyway?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
                out = base.with_suffix(".mp4")
                self.app.evidence.decrypt_to(e.clip_id, "clip", out)
                written.append(out)
                n += 1
                clip_unblurred = bool(self.app.s["blur_faces_in_exports"])
        # SHA-256 of every exported media file: needed for a Bharatiya Sakshya Adhiniyam s.63 certificate
        # (only files written by THIS export - an older file with the same name is never included)
        hashes = compliance.file_hashes(written)
        hash_lines = "".join(f"SHA-256 {d}  {name} ({size} bytes)\n" for name, d, size in hashes) or "(none)\n"
        base.with_suffix(".txt").write_text(
            f"PlantGuard safety event\nTime: {e.stamp}\nCamera: {e.camera}\nEvent: {e.label}\n"
            f"Severity: {e.severity}\nZone: {e.zone_name}\nDetail: {e.detail}\nStatus: {e.status}\n"
            f"Comment: {e.comment}\nEvent id: {e.id}\n\nExported files:\n" + hash_lines,
            encoding="utf-8")
        hashes += compliance.file_hashes([base.with_suffix(".txt")])
        cert = Path(str(base) + "-section63-certificate.txt")
        cert.write_text(compliance.section63_certificate(
            e, hashes, str(self.app.s["organisation_name"]), paths.APP_VERSION, self.app.vault.fingerprint),
            encoding="utf-8")
        return n + 2, clip_unblurred, hashes

    def _delete(self):
        e = self.current()
        if not e:
            return
        # name the event in the question: the operator must see exactly what is about to be shredded
        if QMessageBox.question(self, "Delete",
                                f"<p>Securely delete this event and its evidence?</p><p><b>{html.escape(e.label)}"
                                f"</b> · {html.escape(e.stamp)} · {html.escape(e.zone_name or 'whole view')}</p>") \
                == QMessageBox.StandardButton.Yes:
            if not self.app.events.delete(e.id):
                QMessageBox.information(self, "Delete", "This event is on legal hold. Remove the hold first.")
            self.refresh()


def _blur_faces(jpeg: bytes) -> bytes:
    """Blur faces in exported snapshots (YuNet if bundled, else Haar - both offline)."""
    import cv2
    import numpy as np
    img = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        return jpeg
    faces = []
    try:
        from ..engine.runtime import verified_model_file
        yunet = verified_model_file("face_detection_yunet*.onnx")     # hash-checked like every other model
        if yunet is not None:
            det = cv2.FaceDetectorYN.create(str(yunet), "", (img.shape[1], img.shape[0]), 0.6, 0.3, 5000)
            _ok, f = det.detect(img)
            faces = [tuple(int(v) for v in r[:4]) for r in (f if f is not None else [])]
        else:
            casc = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
            faces = list(casc.detectMultiScale(cv2.cvtColor(img, cv2.COLOR_BGR2GRAY), 1.1, 5))
    except Exception as e:
        raise RuntimeError(f"face detector unavailable ({e})") from e
    for (x, y, w, h) in faces:
        x, y = max(0, x), max(0, y)
        roi = img[y:y + h, x:x + w]
        if roi.size:
            img[y:y + h, x:x + w] = cv2.GaussianBlur(roi, (0, 0), max(4, w // 6))
    ok, out = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 90])
    return out.tobytes() if ok else jpeg
