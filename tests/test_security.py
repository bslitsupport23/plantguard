import json
import os
import secrets
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests import TMP_ROOT
from app.security import crypto, shred
from app.security.audit import AuditLog
from app.security.vault import StateMissing, Vault, VaultError, pin_problem


def _tmp() -> Path:
    return Path(tempfile.mkdtemp(dir=TMP_ROOT))


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.kek = secrets.token_bytes(32)
        self.d = _tmp()

    def _write(self, data: bytes, kind="video:aaaaaaaaaaaaaaaa", chunk=1000):
        p = self.d / secrets.token_hex(4)
        w = crypto.EncryptedWriter(p, self.kek, kind, chunk_size=chunk)
        for i in range(0, len(data), 777):
            w.write(data[i:i + 777])
        w.close()
        return p

    def test_roundtrip_stream_and_bytes(self):
        data = os.urandom(10_000)
        p = self._write(data)
        self.assertEqual(b"".join(crypto.EncryptedReader(p, self.kek, "video:aaaaaaaaaaaaaaaa").chunks()), data)
        blob = crypto.encrypt_bytes(self.kek, data, "x")
        self.assertEqual(crypto.decrypt_bytes(self.kek, blob, "x"), data)
        self.assertEqual(crypto.decrypt_bytes(self.kek, crypto.encrypt_bytes(self.kek, b"", "x"), "x"), b"")

    def test_ciphertext_has_no_plaintext(self):
        p = self._write(b"TOP-SECRET-" * 500)
        self.assertNotIn(b"TOP-SECRET", p.read_bytes())

    def test_any_modified_byte_is_detected(self):
        p = self._write(os.urandom(5000))
        raw = bytearray(p.read_bytes())
        for pos in (10, len(raw) // 2, len(raw) - 3):
            bad = bytearray(raw)
            bad[pos] ^= 0x01
            p.write_bytes(bytes(bad))
            with self.assertRaises(crypto.IntegrityError):
                b"".join(crypto.EncryptedReader(p, self.kek).chunks())

    def test_truncation_is_detected_but_recoverable(self):
        data = os.urandom(5000)
        p = self._write(data)
        raw = p.read_bytes()
        p.write_bytes(raw[:len(raw) - 1100])  # chop off the final block(s)
        with self.assertRaises(crypto.IntegrityError):
            b"".join(crypto.EncryptedReader(p, self.kek).chunks())
        part = b"".join(crypto.EncryptedReader(p, self.kek).chunks(allow_truncated=True))
        self.assertTrue(data.startswith(part) and 0 < len(part) < len(data))

    def test_files_cannot_be_swapped_between_meetings(self):
        p = self._write(b"meeting A", kind="video:aaaaaaaaaaaaaaaa")
        with self.assertRaises(crypto.IntegrityError):
            b"".join(crypto.EncryptedReader(p, self.kek, "video:bbbbbbbbbbbbbbbb").chunks())

    def test_wrong_key(self):
        p = self._write(b"x" * 100)
        with self.assertRaises(crypto.IntegrityError):
            b"".join(crypto.EncryptedReader(p, secrets.token_bytes(32)).chunks())


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.d = _tmp()
        self.v = Vault(self.d / "vault.key", self.d / "state.mrs")
        self.v.create()

    def test_reopen_gives_same_keys(self):
        v2 = Vault(self.d / "vault.key", self.d / "state.mrs")
        v2.open()
        self.assertEqual(v2.kek, self.v.kek)
        self.assertEqual(v2.fingerprint, self.v.fingerprint)

    def test_master_key_not_stored_in_clear_on_windows(self):
        if os.name != "nt":
            self.skipTest("DPAPI only on Windows")
        self.assertNotIn(self.v._master, (self.d / "vault.key").read_bytes())

    def test_pin_and_lockout(self):
        self.v.set_pin("482915")
        self.assertTrue(self.v.verify_pin("482915")[0])
        for _ in range(5):
            self.assertFalse(self.v.verify_pin("000001")[0])
        self.assertGreater(self.v.lockout_remaining(), 0)
        ok, msg = self.v.verify_pin("482915")      # correct PIN refused while locked out
        self.assertFalse(ok)
        v2 = Vault(self.d / "vault.key", self.d / "state.mrs")
        v2.open()                                   # lockout survives restart
        self.assertGreater(v2.lockout_remaining(), 0)

    def test_weak_pins_rejected(self):
        for bad in ("1234", "111111", "123456", "654321", "12a456"):
            self.assertIsNotNone(pin_problem(bad), bad)
        self.assertIsNone(pin_problem("482915"))

    def test_recovery_roundtrip(self):
        f = self.d / "r.mrkey"
        self.v.export_recovery(f, "correct horse battery")
        self.assertTrue(self.v.matches_recovery(f, "correct horse battery"))
        with self.assertRaises(VaultError):
            self.v.read_recovery(f, "wrong passphrase!!")
        d2 = _tmp()
        v3 = Vault(d2 / "vault.key", d2 / "state.mrs")
        v3.restore_from_recovery(f, "correct horse battery")
        self.assertEqual(v3.kek, self.v.kek)

    def test_state_rollback_is_detected(self):
        import shutil
        self.v.set_pin("482915")
        snap = self.d / "snapshot.mrs"
        shutil.copy(self.d / "state.mrs", snap)            # attacker saves a copy...
        for _ in range(6):
            self.v.verify_pin("000001")                     # ...gets locked out...
        shutil.copy(snap, self.d / "state.mrs")             # ...and restores the old copy
        with self.assertRaises(StateMissing):
            Vault(self.d / "vault.key", self.d / "state.mrs").open()

    def test_deleted_rollback_counter_is_detected(self):
        self.v.set_pin("482915")
        self.v.counter.clear()                              # attacker deletes the registry value
        with self.assertRaises(StateMissing):
            Vault(self.d / "vault.key", self.d / "state.mrs").open()

    def test_test_vaults_use_their_own_counter(self):
        other = Vault(_tmp() / "vault.key", _tmp() / "state.mrs")
        self.assertNotEqual(other.counter.name, self.v.counter.name)
        self.assertNotEqual(self.v.counter.name, "StateGen")

    def test_tampered_state_is_rejected(self):
        self.v.set_pin("482915")
        for p in (self.d / "state.mrs", self.d / "state.bak"):
            if p.exists():
                b = bytearray(p.read_bytes())
                b[-5] ^= 1
                p.write_bytes(bytes(b))
        with self.assertRaises(StateMissing):
            Vault(self.d / "vault.key", self.d / "state.mrs").open()


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.d = _tmp()
        self.anchor = {}
        self.key = secrets.token_bytes(32)
        self.log = self._open()
        for i in range(6):
            self.log.append("event", n=i)

    def _open(self):
        return AuditLog(self.d / "audit.log", self.key, lambda: self.anchor.get("a"),
                        lambda a: self.anchor.__setitem__("a", a))

    def test_clean_log_verifies(self):
        r = self.log.verify()
        self.assertTrue(r.ok, r.message)
        self.assertEqual(r.entries, 6)

    def test_edited_line_detected(self):
        p = self.d / "audit.log"
        lines = p.read_text().splitlines()
        rec = json.loads(lines[2])
        rec["d"]["n"] = 99
        lines[2] = json.dumps(rec, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.log.verify().ok)

    def test_deleted_middle_line_detected(self):
        p = self.d / "audit.log"
        lines = p.read_text().splitlines()
        del lines[3]
        p.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.log.verify().ok)

    def test_truncation_detected_and_recorded(self):
        p = self.d / "audit.log"
        lines = p.read_text().splitlines()
        p.write_text("\n".join(lines[:4]) + "\n")
        self.assertFalse(self.log.verify().ok)
        reopened = self._open()                       # next app start
        self.assertIsNotNone(reopened.startup_warning)
        self.assertEqual(reopened.tail(1)[0]["ev"], "audit_tamper_detected")

    def test_deleted_file_detected(self):
        (self.d / "audit.log").unlink()
        self.assertFalse(self.log.verify().ok)


class ShredTests(unittest.TestCase):
    def test_shred_removes_and_overwrites(self):
        d = _tmp()
        p = d / "secret.bin"
        p.write_bytes(b"SECRET" * 50_000)
        if os.name != "nt":
            fd = os.open(p, os.O_RDONLY)          # keep the inode alive to inspect it
        self.assertTrue(shred.shred_file(p))
        self.assertFalse(p.exists())
        self.assertEqual(list(d.iterdir()), [])
        if os.name != "nt":
            leftover = os.read(fd, 400_000)
            os.close(fd)
            self.assertNotIn(b"SECRET", leftover)


class GuardTests(unittest.TestCase):
    def test_url_open_carveout_is_single_shot(self):
        """guard.allow_one_url_open() permits exactly ONE CreateProcess on the
        current thread. A second call without the carve-out is blocked, and
        clear_url_open_flag() revokes an unused carve-out."""
        code = textwrap.dedent(r"""
            import sys
            sys.path.insert(0, sys.argv[1])
            from app.security import guard
            guard.install()
            if sys.platform != "win32":
                print({"skip": True}); sys.exit(0)
            import _winapi
            def try_create():
                try:
                    _winapi.CreateProcess(
                        None, r"C:\Windows\System32\cmd.exe /c exit",
                        None, None, False, 0, None, None, None)
                    return "ALLOWED"
                except PermissionError:
                    return "blocked"
                except Exception as e:
                    return "error:" + type(e).__name__
            out = {}
            out["without_carveout"] = try_create()
            guard.allow_one_url_open()
            out["with_carveout_first"] = try_create()
            out["with_carveout_second"] = try_create()
            guard.allow_one_url_open()
            guard.clear_url_open_flag()
            out["after_explicit_clear"] = try_create()
            print(out)
        """)
        root = str(Path(__file__).resolve().parent.parent)
        proc = subprocess.run([sys.executable, "-c", code, root],
                              capture_output=True, text=True, timeout=60)
        res = eval(proc.stdout.strip().splitlines()[-1])
        if res.get("skip"):
            self.skipTest("Windows only")
        # Without a carve-out, CreateProcess must be blocked. With a carve-out,
        # the FIRST CreateProcess is allowed (succeeds or fails on its own merits —
        # we only care it is NOT blocked). The next one and one after an explicit
        # clear must be blocked again.
        self.assertEqual(res["without_carveout"], "blocked")
        self.assertNotEqual(res["with_carveout_first"], "blocked",
                            f"first carved-out create was blocked: {res['with_carveout_first']}")
        self.assertEqual(res["with_carveout_second"], "blocked")
        self.assertEqual(res["after_explicit_clear"], "blocked")

    def test_open_url_in_browser_validates_input(self):
        """Non-GitHub URLs, control-chars and oversized strings are rejected
        before anything touches ShellExecute. The function returns False."""
        from app.security import winapi
        if not winapi.IS_WINDOWS:
            self.skipTest("Windows only")
        # Non-string / wrong type
        self.assertFalse(winapi.open_url_in_browser(None))
        self.assertFalse(winapi.open_url_in_browser(123))
        # Non-https / non-github
        self.assertFalse(winapi.open_url_in_browser("http://github.com/x"))
        self.assertFalse(winapi.open_url_in_browser("https://evil.example.com/"))
        self.assertFalse(winapi.open_url_in_browser("javascript:alert(1)"))
        self.assertFalse(winapi.open_url_in_browser("file:///C:/Windows/cmd.exe"))
        # Control chars
        self.assertFalse(winapi.open_url_in_browser("https://github.com/x\r\nfoo"))
        self.assertFalse(winapi.open_url_in_browser("https://github.com/x\x00foo"))
        # Oversized
        self.assertFalse(winapi.open_url_in_browser("https://github.com/" + "a" * 2000))

    def test_network_and_processes_blocked(self):
        code = textwrap.dedent(r"""
            import sys, socket, subprocess, urllib.request
            sys.path.insert(0, sys.argv[1])
            from app.security import guard
            guard.install()
            guard.allow_executable(sys.executable)
            results = {}
            def attempt(name, fn):
                try:
                    fn(); results[name] = "ALLOWED"
                except PermissionError:
                    results[name] = "blocked"
                except Exception as e:
                    results[name] = "error:" + type(e).__name__
            attempt("tcp", lambda: socket.create_connection(("example.com", 80), timeout=2))
            attempt("socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
            attempt("urllib", lambda: urllib.request.urlopen("https://example.com", timeout=2))
            attempt("udp", lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            other = "/bin/echo" if sys.platform != "win32" else r"C:\Windows\System32\cmd.exe"
            attempt("subprocess_other", lambda: subprocess.run([other, "x"], capture_output=True))
            attempt("os_system", lambda: __import__("os").system("echo hi"))
            attempt("startfile_url", lambda: __import__("os").startfile("https://example.com")
                    if sys.platform == "win32" else (_ for _ in ()).throw(PermissionError()))
            import ctypes
            attempt("ctypes_netdll", lambda: ctypes.CDLL("ws2_32" if sys.platform == "win32" else "libcurl.so.4"))
            if sys.platform == "win32":
                import _winapi
                attempt("winapi_createprocess", lambda: _winapi.CreateProcess(
                    None, r"C:\Windows\System32\cmd.exe /c exit", None, None, False, 0, None, None, None))
            else:
                results["winapi_createprocess"] = "blocked"
            attempt("subprocess_allowed", lambda: subprocess.run([sys.executable, "-c", "pass"], check=True))
            results["last_block"] = str(guard.stats["last"])
            results["exe"] = sys.executable
            print(results)
        """)
        root = str(Path(__file__).resolve().parent.parent)
        out = subprocess.run([sys.executable, "-c", code, root], capture_output=True, text=True, timeout=60)
        res = eval(out.stdout.strip().splitlines()[-1])
        for k in ("tcp", "socket", "dns", "urllib", "udp", "subprocess_other", "os_system", "startfile_url",
                  "ctypes_netdll", "winapi_createprocess"):
            self.assertEqual(res[k], "blocked", f"{k}: {res[k]}")
        self.assertEqual(res["subprocess_allowed"], "ALLOWED",
                         f"allowed exe was blocked: last={res.get('last_block')} exe={res.get('exe')}")


if __name__ == "__main__":
    unittest.main()
