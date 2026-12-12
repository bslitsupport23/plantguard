"""Key vault: master key, PIN, lockout and recovery key.

Key hierarchy
    master key (256-bit random)  -- stored in vault.key, encrypted by Windows
                                     DPAPI for the current Windows user
      |- KEK       wraps the per-file data key of every encrypted file
      |- state     encrypts state.mrs (PIN hash, lockout counter, audit anchor)
      |- audit     HMAC key for the hash-chained audit log
      |- settings  HMAC key that detects edits to settings.json
      '- fp        public fingerprint shown in the UI / recovery file

What the PIN is (and is not): the PIN gates the app's UI. The master key has
to be usable without the PIN so that background auto-recording keeps working
while the app is locked. Protection of files at rest comes from AES + DPAPI:
copied files, a stolen disk or another Windows account cannot read them.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from . import crypto, winapi

KEY_MAGIC = b"MRK1"
_DPAPI_ENTROPY = b"PlantGuard/vault/v1"
FREE_ATTEMPTS = 5
MAX_LOCKOUT = 3600
PIN_MIN, PIN_MAX = 6, 12
_SCRYPT = dict(n=2 ** 15, r=8, p=1)


class VaultError(Exception):
    pass


class KeyUnavailable(VaultError):
    """vault.key exists but cannot be decrypted on this Windows account."""


class StateMissing(VaultError):
    """state.mrs was deleted, damaged, or rolled back to an older copy."""


def _counter_name(state_file: Path) -> str:
    """The real app keeps the historic value name; any other vault (tests, a second data
    folder) gets its own, so they never overwrite each other's counter."""
    from ..paths import STATE_FILE
    p = Path(state_file).resolve()
    if str(p).lower() == str(Path(STATE_FILE).resolve()).lower():
        return "StateGen"
    return "StateGen-" + hashlib.sha256(str(p).lower().encode("utf-8")).hexdigest()[:16]


class RollbackCounter:
    """Monotonic generation number kept OUTSIDE the state file (HKCU registry,
    DPAPI-protected and HMAC-bound) so that restoring an old state.mrs - to
    reset the PIN lockout or roll back the audit anchor - is detected."""

    def __init__(self, protector, fallback_file: Path, value_name: str = "StateGen"):
        self.protector = protector
        self.file = fallback_file
        self.name = value_name
        self.key: bytes | None = None

    def _mac(self, gen: int) -> bytes:
        return hmac.new(self.key, b"gen" + gen.to_bytes(8, "big"), hashlib.sha256).digest()

    def _read_raw(self) -> bytes | None:
        if winapi.IS_WINDOWS:
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\PlantGuard") as k:
                    val = winreg.QueryValueEx(k, self.name)[0]
                    return bytes(val) if isinstance(val, (bytes, bytearray)) else None   # wrong type = no counter
            except OSError:
                return None
        return self.file.read_bytes() if self.file.exists() else None

    def _write_raw(self, blob: bytes):
        if winapi.IS_WINDOWS:
            import winreg
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\PlantGuard") as k:
                winreg.SetValueEx(k, self.name, 0, winreg.REG_BINARY, blob)
        else:
            _atomic_write(self.file, blob)

    def get(self) -> int | None:
        raw = self._read_raw()
        if not raw:
            return None
        try:
            data = self.protector.unprotect(raw)
            gen = int.from_bytes(data[:8], "big")
            if not hmac.compare_digest(data[8:], self._mac(gen)):
                return None
            return gen
        except Exception:
            return None

    def set(self, gen: int):
        self._write_raw(self.protector.protect(gen.to_bytes(8, "big") + self._mac(gen)))

    def clear(self):
        """Remove the counter (tests / simulating an attacker deleting the registry value)."""
        if winapi.IS_WINDOWS:
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\PlantGuard", 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, self.name)
            except OSError:
                pass
        elif self.file.exists():
            self.file.unlink()


# ------------------------------------------------------------ protectors

class DPAPIProtector:
    name = "Windows DPAPI (current user)"

    def protect(self, data: bytes) -> bytes:
        return winapi.dpapi_protect(data, _DPAPI_ENTROPY)

    def unprotect(self, data: bytes) -> bytes:
        return winapi.dpapi_unprotect(data, _DPAPI_ENTROPY)


class InsecureTestProtector:
    """Plain storage. ONLY for the automated tests on non-Windows machines."""
    name = "INSECURE test protector"

    def __init__(self):
        if os.environ.get("MR_ALLOW_INSECURE_KEYSTORE") != "1":
            raise VaultError("insecure key storage is disabled")

    def protect(self, data: bytes) -> bytes:
        return data

    def unprotect(self, data: bytes) -> bytes:
        return data


def default_protector():
    if winapi.IS_WINDOWS:
        return DPAPIProtector()
    return InsecureTestProtector()


# ------------------------------------------------------------ helpers

def _scrypt(secret: str, salt: bytes, n=_SCRYPT["n"], r=_SCRYPT["r"], p=_SCRYPT["p"]) -> bytes:
    return hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=256 * 1024 * 1024, dklen=32)


def _atomic_write(path: Path, data: bytes):
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def pin_problem(pin: str) -> str | None:
    """Return a human reason if the PIN is unacceptable, else None."""
    if not pin.isdigit():
        return "PIN must contain digits only."
    if not (PIN_MIN <= len(pin) <= PIN_MAX):
        return f"PIN must be {PIN_MIN}-{PIN_MAX} digits."
    if len(set(pin)) == 1:
        return "PIN cannot be one repeated digit."
    seq = "01234567890123456789"
    if pin in seq or pin in seq[::-1]:
        return "PIN cannot be a simple sequence."
    if pin in ("123123", "121212", "112233", "696969", "101010"):
        return "That PIN is too common."
    return None


def fingerprint_of(master: bytes) -> str:
    fp = hashlib.sha256(crypto.hkdf(master, b"mr/fp/v1")).hexdigest()[:16].upper()
    return "-".join(fp[i:i + 4] for i in range(0, 16, 4))


# ------------------------------------------------------------ vault

class Vault:
    def __init__(self, key_file: Path, state_file: Path, protector=None):
        self.key_file = Path(key_file)
        self.state_file = Path(state_file)
        self.protector = protector or default_protector()
        self._lock = threading.RLock()
        self._master: bytes | None = None
        self._state: dict | None = None
        self.counter = RollbackCounter(self.protector, self.state_file.with_name(".stategen"),
                                       _counter_name(self.state_file))

    # ---- lifecycle
    def exists(self) -> bool:
        return self.key_file.exists()

    def create(self) -> None:
        if self.exists():
            raise VaultError("vault already exists")
        self._install_master(secrets.token_bytes(32))
        self._state = {"created": time.time(), "pin": None, "fails": 0, "lock_until": 0.0,
                       "anchor": None, "recovery_exported": False, "warnings": []}
        self._save_state()

    def _install_master(self, master: bytes):
        blob = KEY_MAGIC + self.protector.protect(master)
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.key_file, blob)
        self._set_master(master)

    def _set_master(self, master: bytes):
        self._master = master
        self.kek = crypto.hkdf(master, b"mr/kek/v1")
        self.state_key = crypto.hkdf(master, b"mr/state/v1")
        self.audit_key = crypto.hkdf(master, b"mr/audit/v1")
        self.settings_key = crypto.hkdf(master, b"mr/settings/v1")
        self.fingerprint = fingerprint_of(master)
        self.counter.key = crypto.hkdf(master, b"mr/rollback/v1")

    def open(self) -> None:
        """Decrypt the master key and load the state store."""
        with self._lock:
            try:
                blob = self.key_file.read_bytes()
            except OSError as e:
                raise VaultError(f"cannot read key file: {e}") from e
            if blob[:4] != KEY_MAGIC:
                raise KeyUnavailable("key file is damaged")
            try:
                master = self.protector.unprotect(blob[4:])
            except OSError as e:
                raise KeyUnavailable(
                    "The vault key cannot be opened with this Windows account "
                    f"(copied from another PC/user, or the Windows password was reset). [{e}]") from e
            if len(master) != 32:
                raise KeyUnavailable("key file is damaged")
            self._set_master(master)
            self._state = self._load_state()

    @property
    def is_open(self) -> bool:
        return self._master is not None

    # ---- state store (encrypted + authenticated with the state key)
    def _load_state(self) -> dict:
        try:
            data = crypto.read_encrypted_file(self.state_file, self.state_key, "state")
            state = json.loads(data.decode("utf-8"))
        except (OSError, crypto.IntegrityError, ValueError):
            raise StateMissing("security state is missing or was tampered with") from None
        expected = self.counter.get()
        if expected is None:
            # the counter was written successfully before (counter_ok) but is gone or invalid now:
            # somebody deleted it to restore an old state.mrs (reset PIN lockout / old PIN)
            if state.get("counter_ok") and int(state.get("gen", 0)) > 1:
                raise StateMissing("security rollback counter was removed - state cannot be trusted")
        elif int(state.get("gen", 0)) < expected:
            raise StateMissing("security state was replaced by an older copy (rollback)")
        return state

    def _save_state(self):
        with self._lock:
            # writes are atomic (temp file + replace), so no backup copy is kept -
            # a stale backup would be a way to roll the lockout counter back
            self._state["gen"] = int(self._state.get("gen", 0)) + 1
            data = json.dumps(self._state, sort_keys=True).encode("utf-8")
            crypto.write_encrypted_file(self.state_file, self.state_key, data, "state")
            try:
                self.counter.set(self._state["gen"])
            except Exception:
                # never enforce a counter that cannot be written - but do not switch rollback
                # protection off silently either: show it once in the Security tab
                msg = "Rollback protection could not update its registry counter (HKCU\\Software\\PlantGuard)."
                warns = list(self._state.get("warnings") or [])
                if msg not in warns:
                    self._state["warnings"] = warns + [msg]
                    data = json.dumps(self._state, sort_keys=True).encode("utf-8")
                    crypto.write_encrypted_file(self.state_file, self.state_key, data, "state")
                return
            if not self._state.get("counter_ok"):
                self._state["counter_ok"] = True
                data = json.dumps(self._state, sort_keys=True).encode("utf-8")
                crypto.write_encrypted_file(self.state_file, self.state_key, data, "state")

    def reset_state_with_master(self):
        """After recovery: rebuild a fresh state store (PIN must be set again)."""
        with self._lock:
            self._state = {"created": time.time(), "pin": None, "fails": 0, "lock_until": 0.0,
                           "anchor": None, "recovery_exported": True,
                           "gen": int(self.counter.get() or 0),
                           "warnings": ["Security state was rebuilt from the recovery key."]}
            self._save_state()

    def get(self, key, default=None):
        with self._lock:
            return (self._state or {}).get(key, default)

    def set(self, key, value):
        with self._lock:
            self._state[key] = value
            self._save_state()

    # ---- PIN
    @property
    def has_pin(self) -> bool:
        return bool(self.get("pin"))

    def set_pin(self, pin: str):
        problem = pin_problem(pin)
        if problem:
            raise VaultError(problem)
        salt = secrets.token_bytes(16)
        rec = {"salt": salt.hex(), "hash": _scrypt(pin, salt).hex(), **_SCRYPT}
        with self._lock:
            self._state["pin"] = rec
            self._state["fails"] = 0
            self._state["lock_until"] = 0.0
            self._save_state()

    def lockout_remaining(self) -> float:
        # clamped: a clock set back must not extend a lockout beyond the maximum
        return max(0.0, min(float(MAX_LOCKOUT), float(self.get("lock_until", 0.0)) - time.time()))

    def verify_pin(self, pin: str) -> tuple[bool, str]:
        with self._lock:
            rec = self._state.get("pin")
            if not rec:
                return False, "No PIN is set."
            wait = self.lockout_remaining()
            if wait > 0:
                return False, f"Locked out. Try again in {int(wait) + 1} s."
            calc = _scrypt(pin, bytes.fromhex(rec["salt"]), rec["n"], rec["r"], rec["p"])
            if hmac.compare_digest(calc.hex(), rec["hash"]):
                self._state["fails"] = 0
                self._state["lock_until"] = 0.0
                self._save_state()
                return True, "ok"
            fails = int(self._state.get("fails", 0)) + 1
            self._state["fails"] = fails
            msg = "Wrong PIN."
            if fails >= FREE_ATTEMPTS:
                delay = min(MAX_LOCKOUT, 30 * 2 ** (fails - FREE_ATTEMPTS))
                self._state["lock_until"] = time.time() + delay
                msg = f"Wrong PIN. Locked for {delay} s."
            else:
                msg = f"Wrong PIN. {FREE_ATTEMPTS - fails} attempt(s) left before lockout."
            self._save_state()
            return False, msg

    @property
    def failed_attempts(self) -> int:
        return int(self.get("fails", 0))

    # ---- recovery key
    def export_recovery(self, path: Path, passphrase: str):
        if len(passphrase) < 12:
            raise VaultError("Recovery passphrase must be at least 12 characters.")
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        k = _scrypt(passphrase, salt, n=2 ** 17, r=8, p=1)
        ct = AESGCM(k).encrypt(nonce, self._master, b"MR-recovery-v1")
        doc = {"format": "PlantGuard recovery key v1", "fingerprint": self.fingerprint,
               "kdf": {"name": "scrypt", "n": 2 ** 17, "r": 8, "p": 1, "salt": salt.hex()},
               "nonce": nonce.hex(), "ciphertext": base64.b64encode(ct).decode("ascii"),
               "created": time.strftime("%Y-%m-%d %H:%M:%S")}
        _atomic_write(Path(path), json.dumps(doc, indent=2).encode("utf-8"))
        self.set("recovery_exported", True)

    @staticmethod
    def read_recovery(path: Path, passphrase: str) -> bytes:
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
            kdf = doc["kdf"]
            # the KDF cost comes from the file: refuse a weakened (or absurd) one instead of trusting it
            if not (2 ** 17 <= int(kdf["n"]) <= 2 ** 18 and int(kdf["r"]) == 8 and 1 <= int(kdf["p"]) <= 4):
                raise ValueError("unsupported key-derivation parameters")
            k = _scrypt(passphrase, bytes.fromhex(kdf["salt"]), kdf["n"], kdf["r"], kdf["p"])
            master = AESGCM(k).decrypt(bytes.fromhex(doc["nonce"]),
                                       base64.b64decode(doc["ciphertext"]), b"MR-recovery-v1")
        except InvalidTag:
            raise VaultError("Wrong passphrase for this recovery file.") from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise VaultError(f"Not a valid recovery file: {e}") from None
        if len(master) != 32:
            raise VaultError("Recovery file is damaged.")
        return master

    @classmethod
    def recovery_fingerprint(cls, path: Path, passphrase: str) -> str:
        return fingerprint_of(cls.read_recovery(path, passphrase))

    def restore_from_recovery(self, path: Path, passphrase: str):
        """Re-install the master key from a recovery file (new PC, reset password, deleted state)."""
        master = self.read_recovery(path, passphrase)
        with self._lock:
            if self.key_file.exists():
                orphan = self.key_file.with_name(f"vault.key.replaced-{int(time.time())}")
                os.replace(self.key_file, orphan)
            self._install_master(master)
            self.reset_state_with_master()

    def matches_recovery(self, path: Path, passphrase: str) -> bool:
        return hmac.compare_digest(self.read_recovery(path, passphrase), self._master)

    def start_new_vault(self):
        """Abandon an unreadable key (old recordings stay unreadable) and create a new one."""
        with self._lock:
            for p in (self.key_file, self.state_file):
                if p.exists():
                    os.replace(p, p.with_name(p.name + f".orphan-{int(time.time())}"))
            self._master = None
            self.create()

    # ---- settings integrity
    def settings_mac(self, payload: bytes) -> str:
        return hmac.new(self.settings_key, payload, hashlib.sha256).hexdigest()
