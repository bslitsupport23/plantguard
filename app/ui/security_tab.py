"""Security centre: live status of every protection + security actions."""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QDialog, QFormLayout, QGridLayout, QGroupBox, QHBoxLayout,
                               QFileDialog, QHeaderView, QLabel, QLineEdit, QMessageBox, QProgressBar,
                               QComboBox, QPushButton, QScrollArea,
                               QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from .. import paths
from ..security import acl, firewall, guard
from .lock_dialog import PinSetupDialog, RecoveryExportDialog

GOOD, WARN, BAD = "#2ecc71", "#f39c12", "#e74c3c"


class _Sig(QObject):
    status = Signal(dict)
    verify_progress = Signal(int, int)
    verify_done = Signal(list)
    msg = Signal(str, str)


class SecurityTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        self.sig = _Sig()
        self.sig.status.connect(self._apply_status)
        self.sig.verify_progress.connect(self._verify_progress)
        self.sig.verify_done.connect(self._verify_done)
        self.sig.msg.connect(lambda t, m: QMessageBox.information(self, t, m))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        lay = QVBoxLayout(body)

        # ---------------- status
        box = QGroupBox("Protection status")
        self.grid = QGridLayout(box)
        self.rows: dict[str, tuple[QLabel, QLabel]] = {}
        for i, (key, title) in enumerate([
            ("enc", "Encryption at rest"), ("key", "Key protection"), ("guard", "Offline guard"),
            ("lan", "Network"), ("fw", "Windows Firewall"), ("acl_data", "App data folder"),
            ("acl_vault", "Evidence folder"), ("ffmpeg", "ffmpeg integrity"),
            ("recovery", "Recovery key"), ("audit", "Audit log"), ("capture", "Screen-capture block"),
            ("clock", "Clock sync (CERT-In)"), ("logs", "Log export (CERT-In)"),
        ]):
            dot, text = QLabel("●"), QLabel("checking…")
            text.setWordWrap(True)
            self.grid.addWidget(dot, i, 0, Qt.AlignmentFlag.AlignTop)
            self.grid.addWidget(QLabel(f"<b>{title}</b>"), i, 1, Qt.AlignmentFlag.AlignTop)
            self.grid.addWidget(text, i, 2)
            self.rows[key] = (dot, text)
        self.grid.setColumnStretch(2, 1)
        lay.addWidget(box)

        self.warn_box = QLabel("")
        self.warn_box.setWordWrap(True)
        self.warn_box.setStyleSheet(f"background:{BAD};color:white;padding:8px;border-radius:5px;")
        self.warn_box.hide()
        self.btn_ack = QPushButton("Acknowledge warnings")
        self.btn_ack.hide()
        self.btn_ack.clicked.connect(self._ack)
        lay.addWidget(self.warn_box)
        lay.addWidget(self.btn_ack)

        # ---------------- actions
        act = QGroupBox("Actions")
        al = QGridLayout(act)
        self.btn_fw = QPushButton("Add firewall rule (LAN camera only)…")
        self.btn_fw.clicked.connect(self._toggle_fw)
        b_pin = QPushButton("Change PIN…")
        b_pin.clicked.connect(self._change_pin)
        b_rec = QPushButton("Export recovery key…")
        b_rec.clicked.connect(lambda: RecoveryExportDialog(self.app.vault, self.app.audit, self).exec()
                              and self.refresh())
        b_lock = QPushButton("Lock now  (Ctrl+L)")
        b_lock.clicked.connect(lambda: self.win.lock("manual"))
        b_audit = QPushButton("Verify audit log")
        b_audit.clicked.connect(self._verify_audit)
        self.btn_verify = QPushButton("Verify all evidence")
        self.btn_verify.clicked.connect(self._verify_all)
        b_view = QPushButton("View audit log…")
        b_view.clicked.connect(self._view_audit)
        b_ref = QPushButton("Refresh status")
        b_ref.clicked.connect(self.refresh)
        for i, b in enumerate((b_lock, b_pin, b_rec, self.btn_fw, b_audit,
                               self.btn_verify, b_view, b_ref)):
            al.addWidget(b, i // 2, i % 2)
        self.progress = QProgressBar()
        self.progress.hide()
        self.verify_result = QLabel("")
        self.verify_result.setWordWrap(True)
        al.addWidget(self.progress, 4, 0, 1, 2)
        al.addWidget(self.verify_result, 5, 0, 1, 2)
        lay.addWidget(act)

        # ---------------- lock settings
        ls = QGroupBox("Lock settings")
        fl = QFormLayout(ls)
        self.sp_lock = QSpinBox()
        self.sp_lock.setRange(0, 240)
        self.sp_lock.setSuffix(" min idle  (0 = never)")
        self.sp_lock.setValue(int(self.app.s["auto_lock_minutes"]))
        self.chk_hide = QCheckBox("Lock when the window is closed / minimised to the tray")
        self.chk_hide.setChecked(bool(self.app.s["lock_on_hide"]))
        self.chk_cap = QCheckBox("Hide the app window from screenshots and screen recorders")
        self.chk_cap.setChecked(bool(self.app.s["block_screen_capture"]))
        b_save = QPushButton("Save lock settings")
        b_save.clicked.connect(self._save_lock)
        fl.addRow("Auto-lock after:", self.sp_lock)
        fl.addRow(self.chk_hide)
        fl.addRow(self.chk_cap)
        fl.addRow(b_save)
        lay.addWidget(ls)

        # ---------------- government / PSU compliance (docs/GOVT-DEPLOYMENT-CHECKLIST.md)
        gc = QGroupBox("Government / PSU compliance  ·  सरकारी अनुपालन")
        gf = QFormLayout(gc)
        self.ed_org = QLineEdit(str(self.app.s["organisation_name"]))
        self.ed_contact = QLineEdit(str(self.app.s["privacy_contact"]))
        self.ed_contact.setPlaceholderText("Grievance officer: name, designation, phone / e-mail")
        self.ed_logdir = QLineEdit(str(self.app.s["log_export_dir"]))
        self.ed_logdir.setPlaceholderText("Local or USB folder, e.g. D:\\PlantGuard-logs (empty = off)")
        b_logdir = QPushButton("Browse…")
        b_logdir.clicked.connect(self._pick_logdir)
        row = QHBoxLayout()
        row.addWidget(self.ed_logdir, 1)
        row.addWidget(b_logdir)
        b_gsave = QPushButton("Save")
        b_gsave.clicked.connect(self._save_compliance)
        b_notice = QPushButton("Print CCTV / privacy notice (Hindi + English)…")
        b_notice.clicked.connect(self._privacy_notice)
        b_logs = QPushButton("Export logs now")
        b_logs.clicked.connect(self._export_logs)
        gf.addRow("Organisation:", self.ed_org)
        gf.addRow("Privacy contact:", self.ed_contact)
        gf.addRow("Daily log copy to:", row)
        self.cb_lang = QComboBox()
        self.cb_lang.addItem("English / हिंदी (bilingual - Rajbhasha)", "bilingual")
        self.cb_lang.addItem("English only", "en")
        self.cb_lang.setCurrentIndex(1 if self.app.s["ui_language"] == "en" else 0)
        gf.addRow("Screen language (after restart):", self.cb_lang)
        brow = QHBoxLayout()
        for b in (b_gsave, b_notice, b_logs):
            brow.addWidget(b)
        gf.addRow(brow)
        hint = QLabel("<small>Every evidence export also writes the SHA-256 of each file and a section 63 "
                      "certificate template (Bharatiya Sakshya Adhiniyam, 2023). Use <b>Legal hold</b> in the "
                      "Alerts tab for events under inquiry. Checklist: docs/GOVT-DEPLOYMENT-CHECKLIST.md</small>")
        hint.setWordWrap(True)
        gf.addRow(hint)
        lay.addWidget(gc)

        note = QLabel(
            "<small><b>What this protects against:</b> someone copying the evidence folder, a stolen "
            "or decommissioned disk, other Windows users on this PC, backup/sync tools picking up "
            "evidence, silent edits to evidence or the log, and any network transfer except to the LAN camera."
            "<br><b>What it cannot protect against:</b> malware or a person already running as your "
            "unlocked Windows account, or someone who knows your Windows password and PIN. Keep "
            "Windows updated and lock your PC (Win+L) when away.</small>")
        note.setWordWrap(True)
        lay.addWidget(note)
        lay.addStretch()
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.addWidget(scroll)
        self._fw_active = False
        self._audit_checked = False        # once verified, the result stays instead of the default text

    # ---------------------------------------------------------------- status
    def showEvent(self, e):
        super().showEvent(e)
        self.refresh()

    def refresh(self):
        threading.Thread(target=self._gather, daemon=True, name="SecStatus").start()

    def _gather(self):
        a = self.app
        st = {}
        st["fw"] = firewall.is_active() if paths.IS_WINDOWS else None
        st["acl_data"] = acl.is_restricted(paths.DATA_DIR)
        st["acl_vault"] = acl.is_restricted(a.evidence.root)
        st["ffmpeg"] = a.ff.verify_unchanged()
        self.sig.status.emit(st)

    def _set(self, key, color, text):
        dot, lbl = self.rows[key]
        dot.setStyleSheet(f"color:{color};font-size:14pt;")
        lbl.setText(text)

    def _apply_status(self, st: dict):
        a = self.app
        self._set("enc", GOOD, "AES-256-GCM. Snapshots, clips, the event database, zone layout and retraining "
                                "frames are encrypted; each file is bound to its event.")
        self._set("key", GOOD, f"{a.vault.protector.name}. Fingerprint {a.vault.fingerprint}")
        g = guard.stats
        if guard.is_installed():
            extra = f" Last: {g['last']}" if g["last"] else ""
            self._set("guard", GOOD, f"Active. Blocked {g['network_blocked']} network and "
                                     f"{g['process_blocked']} process attempts this session.{extra}")
        else:
            self._set("guard", BAD, "NOT active")
        hosts = sorted(guard.lan_hosts())
        self._set("lan", GOOD, ("LAN only - the app may connect to: " + ", ".join(hosts) + ". DNS and every "
                                "internet address are blocked.") if hosts else "Fully offline - no network access at all.")
        if st["fw"] is None:
            self._set("fw", WARN, "Only available on Windows.")
        elif not paths.FROZEN:
            self._set("fw", WARN, "Available in the built .exe (not when running from source).")
        elif st["fw"]:
            self._set("fw", GOOD, "Inbound blocked; outbound only to: " + (", ".join(sorted(guard.lan_hosts())) or "nothing") + ".")
        else:
            self._set("fw", WARN, "Not set. Recommended: OS-level block of everything except the LAN camera.")
        self._fw_active = bool(st["fw"])
        self.btn_fw.setText("Remove firewall rule…" if self._fw_active else "Add firewall rule (LAN camera only)…")
        self.btn_fw.setEnabled(paths.IS_WINDOWS and paths.FROZEN)
        self._set("acl_data", GOOD if st["acl_data"] else WARN,
                  "Only your Windows account (and SYSTEM) can open it." if st["acl_data"]
                  else "Other accounts may be able to read it.")
        self._set("acl_vault", GOOD if st["acl_vault"] else WARN,
                  f"{a.evidence.root} - restricted to you." if st["acl_vault"]
                  else f"{a.evidence.root} - not restricted (files are still encrypted).")
        self._set("ffmpeg", GOOD if st["ffmpeg"] else BAD,
                  f"Verified (SHA-256 {(a.ff.sha256 or '')[:16]}…)" if st["ffmpeg"]
                  else "ffmpeg binary changed on disk - restart the app.")
        if a.vault.get("recovery_exported"):
            self._set("recovery", GOOD, "Exported. Keep it offline.")
        else:
            self._set("recovery", WARN, "Not exported yet - without it, a Windows reinstall or password "
                                        "reset makes evidence unrecoverable.")
        self._set("capture", GOOD if a.s["block_screen_capture"] else WARN,
                  "On (Windows 10 2004+)" if a.s["block_screen_capture"] else "Off")
        from .. import compliance
        src = getattr(a, "clock_source", None)
        if src is None:
            self._set("clock", WARN, "Time source unknown (checked hourly). Windows Time must use the plant NTP "
                                     "server synchronised to NIC / NPL.")
        elif compliance.clock_unsynchronised(src):
            self._set("clock", BAD, f"NOT synchronised ({src}). Point Windows Time to the plant NTP server "
                                    "(synchronised to NIC / NPL).")
        else:
            self._set("clock", GOOD, f"Time source: {src}")
        self._set("logs", GOOD if a.s["log_export_dir"] else WARN,
                  f"Daily copy to {a.s['log_export_dir']}" if a.s["log_export_dir"] else
                  "Off. CERT-In asks for 180 days of logs - set a local / USB folder below and archive it.")
        if not self._audit_checked:
            self._set("audit", GOOD, "Hash-chained (HMAC-SHA256). Press 'Verify audit log' to check.")
        warns = list(a.vault.get("warnings", []) or [])
        if a.audit.startup_warning:
            warns.append(a.audit.startup_warning)
        if warns:
            self.warn_box.setText("⚠  " + "\n⚠  ".join(dict.fromkeys(warns)))
            self.warn_box.show()
            self.btn_ack.show()
        else:
            self.warn_box.hide()
            self.btn_ack.hide()

    def _ack(self):
        self.app.vault.set("warnings", [])
        self.app.audit.startup_warning = None
        self.app.audit.append("warnings_acknowledged")
        self.refresh()

    # ---------------------------------------------------------------- actions
    def _change_pin(self):
        dlg = PinSetupDialog(self, vault=self.app.vault, title="Change PIN")
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.pin:
            self.app.vault.set_pin(dlg.pin)
            self.app.audit.append("pin_changed")
            QMessageBox.information(self, "PIN", "PIN changed.")

    def _toggle_fw(self):
        progs = [Path(sys.executable)]
        if self.app.ff.path:
            ffp = Path(self.app.ff.path).resolve()
            # only the bundled, hash-checked encoder gets a firewall rule - never an arbitrary path
            if ffp.is_relative_to(Path(paths.BIN_DIR).resolve()):
                progs.append(ffp)
        if self._fw_active:
            ok, msg = firewall.remove_rules()
            self.app.audit.append("firewall_rules_removed", ok=ok)
        else:
            ok, msg = firewall.add_rules(progs, set(guard.lan_hosts()), guard.lan_ports())
            self.app.audit.append("firewall_rules_added", ok=ok)
        QMessageBox.information(self, "Windows Firewall", msg)
        self.refresh()

    def _verify_audit(self):
        r = self.app.audit.verify()
        self.app.audit.append("audit_verified", ok=r.ok, entries=r.entries)
        self._audit_checked = True
        self._set("audit", GOOD if r.ok else BAD, r.message)

    def _verify_all(self):
        files = sorted(self.app.evidence.root.glob("*.pgv"))
        if not files:
            self.verify_result.setText("No evidence files to verify.")
            return
        self.btn_verify.setEnabled(False)
        self.progress.setRange(0, len(files))
        self.progress.setValue(0)
        self.progress.show()

        def work():
            from ..security import crypto
            bad = []
            kek = self.app.vault.kek
            for i, p in enumerate(files, 1):
                eid, part = p.name.split(".")[0], p.name.split(".")[1] if p.name.count(".") >= 2 else "?"
                if part == "clip" and any(j.eid == eid and j.is_alive() for j in list(self.app.events._jobs)):
                    self.sig.verify_progress.emit(i, len(files))
                    continue                    # still being recorded - it has no final block yet
                try:
                    # strict for every file: a clip whose end was cut off must NOT pass as "unmodified"
                    for _chunk in crypto.EncryptedReader(p, kek, f"{part}:{eid}").chunks(allow_truncated=False):
                        pass
                except crypto.IntegrityError as e:
                    msg = str(e)
                    if "truncated" in msg:
                        msg = "INCOMPLETE - the end is missing (recording interrupted by a crash, or cut off)"
                    bad.append(f"{p.name}: {msg}")
                except Exception as e:
                    bad.append(f"{p.name}: {e}")
                self.sig.verify_progress.emit(i, len(files))
            self.app.audit.append("evidence_verified", total=len(files), failed=len(bad))
            self.sig.verify_done.emit(bad)

        threading.Thread(target=work, daemon=True, name="VerifyAll").start()

    def _verify_progress(self, i, n):
        self.progress.setValue(i)

    def _verify_done(self, bad: list):
        self.progress.hide()
        self.btn_verify.setEnabled(True)
        n = self.progress.maximum()
        if bad:
            self.verify_result.setStyleSheet(f"color:{BAD};")
            self.verify_result.setText(f"{len(bad)} of {n} evidence files FAILED verification:\n" + "\n".join(bad[:20]))
        else:
            self.verify_result.setStyleSheet(f"color:{GOOD};")
            self.verify_result.setText(f"All {n} evidence files verified - unmodified and readable.")

    def _view_audit(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Audit log (latest 300 entries)")
        dlg.resize(820, 520)
        v = QVBoxLayout(dlg)
        t = QTableWidget(0, 4)
        t.setHorizontalHeaderLabels(["#", "Time", "Event", "Details"])
        t.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        rows = list(reversed(self.app.audit.tail(300)))
        t.setRowCount(len(rows))
        for r, rec in enumerate(rows):
            ts = rec.get("ts") or 0
            vals = [str(rec.get("seq", "")), time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
                    rec.get("ev", ""), ", ".join(f"{k}={v}" for k, v in (rec.get("d") or {}).items())]
            for c, val in enumerate(vals):
                t.setItem(r, c, QTableWidgetItem(val))
        t.resizeColumnsToContents()
        v.addWidget(t)
        dlg.exec()

    def _save_lock(self):
        changed = self.app.s.update({"auto_lock_minutes": self.sp_lock.value(),
                                     "lock_on_hide": self.chk_hide.isChecked(),
                                     "block_screen_capture": self.chk_cap.isChecked()})
        if changed:
            self.app.audit.append("settings_changed", keys=",".join(changed))
        self.win.apply_capture_block()
        self.refresh()
        QMessageBox.information(self, "Lock settings", "Saved.")

    # ---------------------------------------------------------------- compliance
    def _pick_logdir(self):
        d = QFileDialog.getExistingDirectory(self, "Daily log copy to", self.ed_logdir.text())
        if d and not self.win.locked:
            self.ed_logdir.setText(d)

    def _save_compliance(self):
        before = {k: self.app.s[k] for k in ("organisation_name", "privacy_contact", "log_export_dir", "ui_language")}
        try:
            changed = self.app.s.update({"organisation_name": self.ed_org.text().strip(),
                                         "privacy_contact": self.ed_contact.text().strip(),
                                         "log_export_dir": self.ed_logdir.text().strip(),
                                         "ui_language": self.cb_lang.currentData() or "bilingual"})
        except ValueError as e:
            QMessageBox.warning(self, "Compliance", str(e))
            return
        if changed:
            diff = "; ".join(f"{k}: {str(before[k])[:60]} -> {str(self.app.s[k])[:60]}" for k in changed)
            self.app.audit.append("settings_changed", keys=",".join(changed), values=diff[:800])
        self.refresh()
        QMessageBox.information(self, "Compliance", "Saved." + (" The new screen language applies after a restart."
                                                                 if "ui_language" in (changed or []) else ""))

    def _privacy_notice(self):
        from PySide6.QtCore import QMarginsF
        from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument
        from .. import compliance
        from ..config import network_path_problem
        path, _ = QFileDialog.getSaveFileName(self, "Save CCTV / privacy notice", "PlantGuard-CCTV-notice.pdf",
                                              "PDF (*.pdf)")
        if not path or self.win.locked:
            return
        problem = network_path_problem(path)
        if problem:
            QMessageBox.warning(self, "Notice", problem)
            return
        s = self.app.s
        doc = QTextDocument()
        doc.setHtml(compliance.privacy_notice_html(str(s["organisation_name"]), str(s["camera_name"]),
                                                   int(s["delete_after_days"]), str(s["privacy_contact"])))
        writer = QPdfWriter(path)
        writer.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
                                         QMarginsF(30, 30, 30, 30)))
        (getattr(doc, "print_", None) or getattr(doc, "print"))(writer)
        self.app.audit.append("privacy_notice_printed")
        QMessageBox.information(self, "Notice", f"Saved {Path(path).name}. Have the wording approved by the law "
                                                "department, then print and display it at every camera area.")

    def _export_logs(self):
        try:
            out = self.app.export_logs_now(self.ed_logdir.text().strip() or None)
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "Logs", f"Could not copy the logs: {e}")
            return
        if out is None and not (self.ed_logdir.text().strip() or self.app.s["log_export_dir"]):
            QMessageBox.information(self, "Logs", "Choose a folder first.")
        elif out is None:
            QMessageBox.information(self, "Logs", "Today's copy already exists.")
        else:
            QMessageBox.information(self, "Logs", f"Logs copied to {out}.")
