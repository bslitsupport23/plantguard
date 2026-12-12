"""PlantGuard - offline AI safety surveillance for steel plants (Windows)."""
from __future__ import annotations

# 1) The offline guard must be installed before ANY third-party import.
from app.security import guard  # noqa: E402  (stdlib-only module)

guard.install()

import logging  # noqa: E402
import os  # noqa: E402
import logging.handlers  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from app import paths  # noqa: E402

paths.ensure_dirs()
_handler = logging.handlers.RotatingFileHandler(paths.LOG_DIR / "app.log", maxBytes=2_000_000,
                                                backupCount=3, encoding="utf-8")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                    handlers=[_handler] + ([logging.StreamHandler(sys.stdout)] if sys.stdout else []))
log = logging.getLogger("main")


def _fatal(msg: str):
    from PySide6.QtWidgets import QMessageBox
    QMessageBox.critical(None, "PlantGuard", msg)
    logging.shutdown()
    os._exit(1)          # not sys.exit: a half-started engine thread must not keep an invisible process alive


def _evidence_dirs() -> list:
    """Default evidence folder plus the one configured in settings.json (if different)."""
    dirs = [paths.DEFAULT_RECORDINGS_DIR]
    try:
        import json
        d = json.loads(paths.SETTINGS_FILE.read_text(encoding="utf-8")).get("recordings_dir")
        if d and Path(d) != paths.DEFAULT_RECORDINGS_DIR:
            dirs.append(Path(d))
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return dirs


def _existing_data() -> list[str]:
    """Signs of a previous vault on this PC (used to stop a silent 'delete vault.key -> fresh PIN' reset)."""
    found = [p.name for p in (paths.EVENTS_DB, paths.AUDIT_FILE, paths.ZONES_FILE, paths.STATE_FILE) if p.exists()]
    for d in _evidence_dirs():
        try:
            if (d / ".pgvault").exists() or any(d.glob("*.pgv")):
                found.append(str(d))
        except OSError:
            pass
    return found


def _confirm_recovery_matches(got) -> bool:
    """Refuse silently installing a foreign key: if evidence from another
    vault exist on this PC, the recovery key must belong to them."""
    from PySide6.QtWidgets import QMessageBox
    from app.security.vault import Vault
    marker = next((d / ".pgvault" for d in _evidence_dirs() if (d / ".pgvault").exists()), None)
    if marker is None:
        return True
    existing = marker.read_text(encoding="ascii", errors="ignore").split("fingerprint")[-1].strip()
    new = Vault.recovery_fingerprint(*got)
    if not existing or existing == new:
        return True
    return QMessageBox.warning(
        None, "Different vault",
        f"This recovery key (fingerprint {new}) does NOT belong to the evidence already on this PC "
        f"(fingerprint {existing}).\n\nIf you did not create this key yourself, someone may be trying to "
        "make future evidence readable to them. Continue anyway?",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes


def _open_vault(app):
    """Return an open Vault, running first-run / repair flows as needed."""
    from PySide6.QtWidgets import QDialog, QInputDialog, QLineEdit, QMessageBox
    from app.security.vault import KeyUnavailable, StateMissing, Vault, VaultError
    from app.ui.lock_dialog import FirstRunDialog, PinSetupDialog, RecoveryExportDialog, ask_recovery_file

    vault = Vault(paths.KEY_FILE, paths.STATE_FILE)
    created = False

    if not vault.exists():
        dlg = FirstRunDialog()
        if dlg.exec() != QDialog.DialogCode.Accepted or not dlg.choice:
            sys.exit(0)
        if dlg.choice == FirstRunDialog.RESTORE:
            got = ask_recovery_file(None)
            if not got:
                sys.exit(0)
            leftovers = _existing_data()
            try:
                if not _confirm_recovery_matches(got):
                    sys.exit(0)
                vault.restore_from_recovery(*got)
            except VaultError as e:
                _fatal(str(e))
            if leftovers:
                # vault.key was missing while data existed: same permanent warning as the new-vault path,
                # so "delete the key + restore a self-made recovery file" is never silent
                vault.set("warnings", list(vault.get("warnings", []) or []) +
                          [f"The vault was restored from a recovery key (fingerprint {vault.fingerprint}) while "
                           "data from an earlier vault existed (" + ", ".join(leftovers[:6]) + ")."])
        else:
            leftovers = _existing_data()
            if leftovers:
                # vault.key is gone but evidence / audit data are here: deleting the key file must not be a
                # quiet way to get a fresh PIN and an empty history
                text, ok = QInputDialog.getText(
                    None, "Previous PlantGuard data found",
                    "The vault key is missing, but data from an earlier vault exists on this PC:\n"
                    + "\n".join(leftovers[:6]) +
                    "\n\nIf this was not intended, cancel and restore from your recovery key instead.\n"
                    "A new vault cannot read the old evidence. Type NEW VAULT to confirm:",
                    QLineEdit.EchoMode.Normal)
                if not ok or text.strip() != "NEW VAULT":
                    sys.exit(0)
            vault.create()
            created = True
            if leftovers:
                vault.set("warnings", list(vault.get("warnings", []) or []) +
                          ["A new vault was created although data from an earlier vault existed ("
                           + ", ".join(leftovers[:6]) + ")."])
    else:
        try:
            vault.open()
        except KeyUnavailable as e:
            box = QMessageBox(QMessageBox.Icon.Critical, "Vault key unavailable",
                              f"{e}\n\nYour evidence is safe but cannot be opened on this account.")
            b_restore = box.addButton("Restore from recovery key…", QMessageBox.ButtonRole.AcceptRole)
            b_new = box.addButton("Start a new empty vault…", QMessageBox.ButtonRole.DestructiveRole)
            box.addButton("Quit", QMessageBox.ButtonRole.RejectRole)
            box.exec()
            if box.clickedButton() is b_restore:
                got = ask_recovery_file(None)
                if not got:
                    sys.exit(0)
                try:
                    if not _confirm_recovery_matches(got):
                        sys.exit(0)
                    vault.restore_from_recovery(*got)
                except VaultError as err:
                    _fatal(str(err))
            elif box.clickedButton() is b_new:
                text, ok = QInputDialog.getText(
                    None, "Start a new vault",
                    "Existing evidence will stay encrypted and unreadable.\nType NEW VAULT to confirm:",
                    QLineEdit.EchoMode.Normal)
                if not ok or text.strip() != "NEW VAULT":
                    sys.exit(0)
                vault.start_new_vault()
                created = True
            else:
                sys.exit(0)
        except StateMissing:
            box = QMessageBox(QMessageBox.Icon.Warning, "Security state missing",
                              "The file that stores your PIN and lockout state is missing or was modified.\n\n"
                              "For safety, open your recovery key to confirm you own this vault and set a new "
                              "PIN. Without a recovery key you can only start a new, empty vault (the old "
                              "evidence stays encrypted and unreadable) - safety monitoring cannot run until "
                              "one of the two is done.")
            b_rec = box.addButton("Open recovery key…", QMessageBox.ButtonRole.AcceptRole)
            b_new = box.addButton("Start a new empty vault…", QMessageBox.ButtonRole.DestructiveRole)
            box.addButton("Quit", QMessageBox.ButtonRole.RejectRole)
            box.exec()
            if box.clickedButton() is b_rec:
                got = ask_recovery_file(None)
                if not got:
                    sys.exit(0)
                try:
                    if not vault.matches_recovery(*got):
                        _fatal("That recovery key belongs to a different vault.")
                except VaultError as e:
                    _fatal(str(e))
                vault.reset_state_with_master()
            elif box.clickedButton() is b_new:
                text, ok = QInputDialog.getText(
                    None, "Start a new vault",
                    "Existing evidence will stay encrypted and unreadable.\nType NEW VAULT to confirm:",
                    QLineEdit.EchoMode.Normal)
                if not ok or text.strip() != "NEW VAULT":
                    sys.exit(0)
                vault.start_new_vault()
                created = True
                vault.set("warnings", list(vault.get("warnings", []) or []) +
                          ["A new vault was started because the security state of the old one was missing "
                           "or modified."])
            else:
                sys.exit(0)

    if not vault.has_pin:
        dlg = PinSetupDialog(None, title="Create your PIN", allow_cancel=False,
                             intro="This PIN unlocks the app. Safety monitoring keeps running in the background "
                                   "while the app is locked.")
        dlg.exec()
        if not dlg.pin:
            sys.exit(0)
        vault.set_pin(dlg.pin)
    return vault, created


def main():
    from PySide6.QtWidgets import QApplication, QMessageBox
    from app import autostart, ffmpeg_util
    from app.security import acl, winapi
    from app.security.audit import AuditLog
    from app.ui.lock_dialog import RecoveryExportDialog
    from app.ui.theme import apply_theme

    app = QApplication(sys.argv)
    app.setApplicationName(paths.APP_NAME)
    app.setApplicationDisplayName("PlantGuard")
    app.setOrganizationName("SAIL Bokaro Steel Plant")
    app.setApplicationVersion(paths.APP_VERSION)
    app.setQuitOnLastWindowClosed(False)
    apply_theme(app, "dark")
    from app import branding
    from app.ui.about import make_splash, splash_message
    app.setWindowIcon(branding.app_icon())

    # ---- single instance: a second launch brings the running app to the front
    from app import instance
    primary = instance.acquire()
    if primary is None:
        if instance.ask_running_instance_to_show():
            return 0                      # the running app opens itself
        # no answer: an older version (without the signal) or a process stuck while exiting
        pid = instance.stale_pid()
        others = [pid] if pid else instance.other_instances()
        if others and QMessageBox.question(
                None, "PlantGuard",
                "Another PlantGuard (an older version, or one that stopped responding) is still "
                "running in the background.\n\nClose it and start this version?\n\n"
                "(Monitoring pauses for a few seconds - saved evidence stays safe and encrypted.)",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
            instance.end_all(others)
            primary = instance.acquire()
        if primary is None:
            QMessageBox.information(None, "PlantGuard",
                                    "PlantGuard is already running. Look for its icon in the "
                                    "taskbar's hidden icons (^) next to the clock.")
            return 0

    splash = None
    if not autostart.launched_from_startup():
        splash = make_splash()
        splash.show()
        splash_message(splash, "Starting securely...")
        app.processEvents()

    # every helper process (ffmpeg) ends automatically when the app ends - even after a crash
    if not winapi.kill_children_with_me():
        log.warning("could not create job object; helper processes are stopped manually on exit")
    for tool in ("netsh.exe", "icacls.exe", "whoami.exe", "w32tm.exe"):     # w32tm: clock-sync check (read only)
        guard.allow_executable(winapi.SYSTEM32 / tool)
    guard.allow_startfile_dir(paths.TMP_DIR)
    acl.restrict_to_user(paths.DATA_DIR)

    splash_message(splash, "Verifying components...")
    app.processEvents()
    ff = ffmpeg_util.TrustedFFmpeg()
    if not ff.prepare():
        QMessageBox.warning(None, "PlantGuard",
                            "The video encoder is missing from this build - evidence clips are disabled "
                            "(snapshots still work).")

    if splash is not None:            # dialogs may follow - never hide them behind the splash
        splash.close()
    from PySide6.QtCore import QTimer
    holder = {"window": None}

    def _answer_show_requests():
        if not primary.poll():
            return
        w = holder["window"]
        modal = app.activeModalWidget()
        if modal is not None:
            modal.raise_()
            modal.activateWindow()
        elif w is not None:
            w.show_unlocked("PlantGuard is already running - unlock to open it")
    show_timer = QTimer()
    show_timer.timeout.connect(_answer_show_requests)
    show_timer.start(400)
    vault, created = _open_vault(app)
    try:
        audit = AuditLog(paths.AUDIT_FILE, vault.audit_key,
                         get_anchor=lambda: vault.get("anchor"), set_anchor=lambda a: vault.set("anchor", a))
        if audit.startup_warning:
            vault.set("warnings", list(vault.get("warnings", []) or []) + [audit.startup_warning])
        unclean = paths.RUNNING_MARKER.exists()
        paths.RUNNING_MARKER.write_text("1", encoding="ascii")
        audit.append("app_start", version=paths.APP_VERSION, frozen=paths.FROZEN,
                     unclean_previous_exit=unclean, new_vault=created,
                     ffmpeg_sha256=(ff.sha256 or "")[:16])

        from app.app_state import AppState
        from app.ui import MainWindow
        state = AppState(vault, audit, ff)
        apply_theme(app, state.s.get("theme", "system"))
        state.start()
    except Exception as e:
        # the exe has no console: without this a startup error (file locked by antivirus, damaged
        # database...) would end the process silently - no tray icon, no monitoring, no message
        log.exception("startup failed")
        _fatal(f"PlantGuard could not start, so safety monitoring is NOT running.\n\n{type(e).__name__}: "
               f"{str(e)[:300]}\n\nDetails: {paths.LOG_DIR / 'app.log'}")

    try:
        if state.s["start_with_windows"]:
            autostart.enable()
        else:
            autostart.disable()
    except Exception:
        log.exception("autostart update failed")
    from_startup = autostart.launched_from_startup()

    window = MainWindow(state)
    holder["window"] = window
    if created:
        window.locked = False          # PIN was just created
        window.show()
        if QMessageBox.question(window, "Recovery key",
                                "Strongly recommended: export a recovery key now.\n\nWithout it, a Windows "
                                "reinstall or a password reset by an administrator makes your evidence "
                                "permanently unreadable.\n\nExport now?",
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                                ) == QMessageBox.StandardButton.Yes:
            RecoveryExportDialog(vault, audit, window).exec()
    elif from_startup or state.s["start_minimized"]:
        # started at Windows login: stay in the tray, locked, monitoring running
        if window.tray:
            window.tray.showMessage("PlantGuard", "Safety monitoring is running in the background.",
                                    window.tray.MessageIcon.Information, 4000)
        else:                               # no tray yet at login: never run invisible
            window.showMinimized()
    else:
        window.show_unlocked()

    code = app.exec()
    show_timer.stop()
    # Quit from the tray while a clip plays: exec() of the player returns without done(), so release the
    # decrypted copy here - otherwise the media player still holds it when TMP_DIR is wiped
    from app.ui.player import PlayerDialog
    for dlg in window.findChildren(PlayerDialog):
        try:
            dlg._release()
        except Exception:
            log.exception("player release at exit")
    if window.tray:
        window.tray.hide()                 # disappears from the tray immediately
    window.hide()
    import threading

    def _watchdog():                       # never hang on exit: hard stop after 60 s
        import time as _t
        _t.sleep(60)
        log.error("shutdown took too long - forcing exit")
        os._exit(1)
    threading.Thread(target=_watchdog, daemon=True, name="ExitWatchdog").start()
    try:
        state.shutdown()
    except Exception:
        log.exception("shutdown problem")
    try:
        paths.RUNNING_MARKER.unlink()
    except OSError:
        pass
    primary.release()
    log.info("exit")
    return code


if __name__ == "__main__":
    rc = main()
    logging.shutdown()
    # Hard exit: never linger as a window-less process holding the single-instance
    # lock (state.shutdown() has already saved and closed everything).
    os._exit(int(rc or 0))
