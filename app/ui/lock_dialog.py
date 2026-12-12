"""PIN setup / unlock / recovery-key dialogs."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QRegularExpression
from PySide6.QtGui import QRegularExpressionValidator
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
                               QInputDialog, QLabel, QLineEdit, QMessageBox, QPushButton,
                               QVBoxLayout)

from .. import i18n
from ..security.vault import PIN_MAX, PIN_MIN, Vault, VaultError, pin_problem

_ERR = "color:#e74c3c;"
_OK = "color:#2ecc71;"


def _pin_edit(placeholder: str) -> QLineEdit:
    e = QLineEdit()
    e.setEchoMode(QLineEdit.EchoMode.Password)
    e.setMaxLength(PIN_MAX)
    e.setValidator(QRegularExpressionValidator(QRegularExpression(r"\d{0,%d}" % PIN_MAX)))
    e.setPlaceholderText(placeholder)
    e.setMinimumWidth(220)
    e.setAlignment(Qt.AlignmentFlag.AlignCenter)
    e.setStyleSheet("font-size:16pt; letter-spacing:6px; padding:6px;")
    return e


class PinSetupDialog(QDialog):
    """Create or change the PIN. Pass `vault` to require the current PIN first."""

    def __init__(self, parent=None, vault: Vault | None = None, title="Create your PIN",
                 intro: str = "", allow_cancel: bool = True):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        self.vault = vault
        self.pin: str | None = None
        lay = QVBoxLayout(self)
        if intro:
            lbl = QLabel(intro)
            lbl.setWordWrap(True)
            lay.addWidget(lbl)
        form = QFormLayout()
        self.cur = _pin_edit("current PIN") if vault is not None else None
        if self.cur is not None:
            form.addRow("Current PIN:", self.cur)
        self.new = _pin_edit(f"{PIN_MIN}-{PIN_MAX} digits")
        self.confirm = _pin_edit("repeat")
        form.addRow("New PIN:", self.new)
        form.addRow("Confirm:", self.confirm)
        lay.addLayout(form)
        self.msg = QLabel(f"Use {PIN_MIN}-{PIN_MAX} digits. Avoid birthdays and simple patterns.")
        self.msg.setWordWrap(True)
        lay.addWidget(self.msg)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   (QDialogButtonBox.StandardButton.Cancel if allow_cancel
                                    else QDialogButtonBox.StandardButton.NoButton))
        buttons.accepted.connect(self._ok)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
        self._allow_cancel = allow_cancel

    def reject(self):
        if self._allow_cancel:
            super().reject()

    def _ok(self):
        if self.cur is not None:
            ok, why = self.vault.verify_pin(self.cur.text())
            if not ok:
                self.msg.setText(why)
                self.msg.setStyleSheet(_ERR)
                self.cur.clear()
                return
        pin = self.new.text()
        problem = pin_problem(pin)
        if problem:
            self.msg.setText(problem)
            self.msg.setStyleSheet(_ERR)
            return
        if pin != self.confirm.text():
            self.msg.setText("The two PINs do not match.")
            self.msg.setStyleSheet(_ERR)
            return
        self.pin = pin
        self.accept()


class UnlockDialog(QDialog):
    def __init__(self, vault: Vault, audit, parent=None, reason: str = ""):
        super().__init__(parent)
        self.vault, self.audit = vault, audit
        self.setWindowTitle("PlantGuard - locked")
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        self.setModal(True)
        lay = QVBoxLayout(self)
        head = QLabel(i18n.t("🔒  Enter your PIN to unlock"))
        head.setStyleSheet("font-size:13pt; font-weight:600;")
        lay.addWidget(head)
        if reason:
            sub = QLabel(reason)
            sub.setStyleSheet("color:#888;")
            lay.addWidget(sub)
        sub2 = QLabel("Recording continues in the background while the app is locked.")
        sub2.setStyleSheet("color:#888; font-size:9pt;")
        lay.addWidget(sub2)
        self.pin = _pin_edit("PIN")
        self.pin.returnPressed.connect(self._try)
        lay.addWidget(self.pin)
        self.msg = QLabel("")
        self.msg.setWordWrap(True)
        lay.addWidget(self.msg)
        row = QHBoxLayout()
        forgot = QPushButton(i18n.t("Forgot PIN…"))
        forgot.setFlat(True)
        forgot.clicked.connect(self._forgot)
        self.btn = QPushButton(i18n.t("Unlock"))
        self.btn.setDefault(True)
        self.btn.clicked.connect(self._try)
        row.addWidget(forgot)
        row.addStretch()
        row.addWidget(self.btn)
        lay.addLayout(row)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(500)
        self._tick()

    def _tick(self):
        wait = self.vault.lockout_remaining()
        locked = wait > 0
        self.pin.setEnabled(not locked)
        self.btn.setEnabled(not locked)
        if locked:
            self.msg.setText(f"Too many wrong attempts. Try again in {int(wait) + 1} s.")
            self.msg.setStyleSheet(_ERR)
        elif self.msg.text().startswith("Too many"):
            self.msg.setText("")
            self.pin.setFocus()

    def _try(self):
        # Enter fires both returnPressed and the default button: the second call sees an empty field
        # and must not count as another failed attempt (it halved the free attempts)
        if not self.pin.text():
            return
        ok, why = self.vault.verify_pin(self.pin.text())
        self.pin.clear()
        if ok:
            self.audit.append("unlock_ok")
            self.accept()
            return
        self.audit.append("unlock_failed", attempts=self.vault.failed_attempts)
        if self.vault.lockout_remaining() > 0:
            self.audit.append("lockout", seconds=int(self.vault.lockout_remaining()))
        self.msg.setText(why)
        self.msg.setStyleSheet(_ERR)
        self._tick()

    def _forgot(self):
        QMessageBox.information(
            self, "Reset PIN",
            "To reset the PIN you need the recovery key file you exported and its passphrase.\n\n"
            "Without it the PIN cannot be reset - this is what stops someone at your "
            "unlocked PC from simply resetting it.")
        got = ask_recovery_file(self)
        if not got:
            return
        path, phrase = got
        try:
            if not self.vault.matches_recovery(path, phrase):
                QMessageBox.warning(self, "Reset PIN", "That recovery key belongs to a different vault.")
                self.audit.append("pin_reset_failed", reason="wrong_vault")
                return
        except VaultError as e:
            QMessageBox.warning(self, "Reset PIN", str(e))
            self.audit.append("pin_reset_failed", reason="bad_recovery")
            return
        dlg = PinSetupDialog(self, title="Choose a new PIN")
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.pin:
            self.vault.set_pin(dlg.pin)
            self.audit.append("pin_reset_with_recovery_key")
            self.accept()


def ask_recovery_file(parent) -> tuple[Path, str] | None:
    path, _ = QFileDialog.getOpenFileName(parent, "Open recovery key", str(Path.home()),
                                          "Recovery key (*.mrkey);;All files (*)")
    if not path:
        return None
    phrase, ok = QInputDialog.getText(parent, "Recovery passphrase", "Passphrase for this recovery key:",
                                      QLineEdit.EchoMode.Password)
    if not ok or not phrase:
        return None
    return Path(path), phrase


class RecoveryExportDialog(QDialog):
    def __init__(self, vault: Vault, audit, parent=None):
        super().__init__(parent)
        self.vault, self.audit = vault, audit
        self.setWindowTitle("Export recovery key")
        lay = QVBoxLayout(self)
        info = QLabel(
            "<b>Why:</b> your recordings are locked to this Windows account. If Windows is "
            "reinstalled, the account password is reset by an administrator, or you move to a new "
            "PC, the recovery key is the only way to open them again. It also lets you reset a "
            "forgotten PIN.<br><br><b>Store it offline</b> (USB stick in a drawer, or printed) - "
            "not on this PC. Anyone with the file <i>and</i> the passphrase can decrypt your vault.")
        info.setWordWrap(True)
        lay.addWidget(info)
        form = QFormLayout()
        # exporting the master key is more powerful than changing the PIN - it needs the PIN as well
        self.cur_pin = _pin_edit("Current PIN") if vault.has_pin else None
        if self.cur_pin is not None:
            form.addRow("Current PIN:", self.cur_pin)
        self.p1 = QLineEdit()
        self.p1.setEchoMode(QLineEdit.EchoMode.Password)
        self.p2 = QLineEdit()
        self.p2.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Passphrase (12+ chars):", self.p1)
        form.addRow("Repeat:", self.p2)
        lay.addLayout(form)
        self.msg = QLabel(f"Vault fingerprint: {vault.fingerprint}")
        self.msg.setWordWrap(True)
        lay.addWidget(self.msg)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self._save)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def _save(self):
        a, b = self.p1.text(), self.p2.text()
        if self.cur_pin is not None:
            ok, why = self.vault.verify_pin(self.cur_pin.text())
            self.cur_pin.clear()
            if not ok:
                self.audit.append("recovery_export_pin_failed", attempts=self.vault.failed_attempts)
                self.msg.setText(why)
                self.msg.setStyleSheet(_ERR)
                return
        if len(a) < 12:
            self.msg.setText("Passphrase must be at least 12 characters (a short sentence works well).")
            self.msg.setStyleSheet(_ERR)
            return
        if a != b:
            self.msg.setText("Passphrases do not match.")
            self.msg.setStyleSheet(_ERR)
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save recovery key",
                                              str(Path.home() / "PlantGuard-recovery.mrkey"),
                                              "Recovery key (*.mrkey)")
        if not path or not self.isVisible():  # closed by an app lock while the file dialog was open
            return
        from ..config import network_path_problem
        problem = network_path_problem(path)
        if problem:                         # the master key never goes to a network share
            self.msg.setText(problem)
            self.msg.setStyleSheet(_ERR)
            return
        try:
            self.vault.export_recovery(Path(path), a)
        except Exception as e:
            self.msg.setText(f"Could not save: {e}")
            self.msg.setStyleSheet(_ERR)
            return
        self.audit.append("recovery_key_exported")
        QMessageBox.information(self, "Recovery key saved",
                                "Saved. Move the file to offline storage and remember the passphrase.")
        self.accept()


class FirstRunDialog(QDialog):
    CREATE, RESTORE = 1, 2

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("PlantGuard - secure setup")
        self.choice = 0
        lay = QVBoxLayout(self)
        t = QLabel("<h3>Welcome</h3>Everything this app records is encrypted (AES-256) and stays "
                   "on this PC. The app never connects to the internet.<br><br>"
                   "First, create your secure vault and a PIN.")
        t.setWordWrap(True)
        lay.addWidget(t)
        b1 = QPushButton("Create a new secure vault")
        b1.setDefault(True)
        b1.clicked.connect(lambda: self._pick(self.CREATE))
        b2 = QPushButton("Restore from a recovery key…")
        b2.clicked.connect(lambda: self._pick(self.RESTORE))
        lay.addWidget(b1)
        lay.addWidget(b2)

    def _pick(self, c):
        self.choice = c
        self.accept()
