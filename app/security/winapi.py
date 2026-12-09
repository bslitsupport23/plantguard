"""Thin ctypes wrappers around the Windows APIs we rely on.

Only standard Windows system DLLs are used (crypt32, kernel32, shell32,
user32) - these are serviced by Windows Update, nothing extra is installed.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
from pathlib import Path

IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

if IS_WINDOWS:
    from ctypes import wintypes

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _user32 = ctypes.WinDLL("user32", use_last_error=True)

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetDriveTypeW.restype = wintypes.UINT
    _kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _kernel32.FlushFileBuffers.restype = wintypes.BOOL
    _kernel32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    _kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
    _kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    _kernel32.CreateMutexW.restype = wintypes.HANDLE
    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    _user32.SetWindowDisplayAffinity.restype = wintypes.BOOL

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    _shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    _shell32.ShellExecuteExW.restype = wintypes.BOOL

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _kernel32.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                           wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                           ctypes.POINTER(SECURITY_ATTRIBUTES)]
    _kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
    _kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                      wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    _kernel32.GetSystemDirectoryW.restype = wintypes.UINT
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    def _system_dir() -> Path:
        buf = ctypes.create_unicode_buffer(260)
        n = _kernel32.GetSystemDirectoryW(buf, 260)
        return Path(buf.value) if 0 < n < 260 else Path(r"C:\Windows\System32")

    SYSTEM32 = _system_dir()
else:
    SYSTEM32 = Path("/usr/bin")


CRYPTPROTECT_UI_FORBIDDEN = 0x1
DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_REMOTE = 2, 3, 4
ERROR_ALREADY_EXISTS = 183
ERROR_CANCELLED = 1223


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_protect(data: bytes, entropy: bytes, description: str = "PlantGuard") -> bytes:
    """Encrypt with the current Windows user's DPAPI key."""
    if not IS_WINDOWS:
        raise OSError("DPAPI is only available on Windows")
    in_b, _k1 = _blob(data)
    ent_b, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not _crypt32.CryptProtectData(ctypes.byref(in_b), description, ctypes.byref(ent_b),
                                     None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(out.pbData)


def dpapi_unprotect(data: bytes, entropy: bytes) -> bytes:
    if not IS_WINDOWS:
        raise OSError("DPAPI is only available on Windows")
    in_b, _k1 = _blob(data)
    ent_b, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not _crypt32.CryptUnprotectData(ctypes.byref(in_b), None, ctypes.byref(ent_b),
                                       None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(out.pbData)


def drive_type(path: str) -> int:
    """Windows drive type of the volume holding `path` (0 on non-Windows)."""
    if not IS_WINDOWS:
        return DRIVE_FIXED
    p = os.path.abspath(path)
    if p.startswith("\\\\"):
        return DRIVE_REMOTE
    root = os.path.splitdrive(p)[0] + "\\"
    return int(_kernel32.GetDriveTypeW(root))


def flush_handle(handle: int) -> bool:
    if not IS_WINDOWS:
        return True
    return bool(_kernel32.FlushFileBuffers(handle))


def pipe_client_pid(handle: int) -> int | None:
    if not IS_WINDOWS:
        return None
    pid = wintypes.ULONG(0)
    if _kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
        return int(pid.value)
    return None


_mutex_handle = None


def acquire_single_instance(name: str) -> bool:
    """True if this is the only running instance for the current user session."""
    global _mutex_handle
    if not IS_WINDOWS:
        return True
    h = _kernel32.CreateMutexW(None, False, f"Local\\{name}")
    if not h:
        return True
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        _kernel32.CloseHandle(h)
        return False
    _mutex_handle = h  # keep open for the process lifetime
    return True


def run_elevated(exe: str, params: str, timeout_ms: int = 120_000) -> int:
    """Run a program through a UAC prompt and return its exit code.
    Returns -1223 if the user declined the prompt."""
    if not IS_WINDOWS:
        raise OSError("elevation is only available on Windows")
    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params
    sei.nShow = 0  # SW_HIDE
    if not _shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            return -ERROR_CANCELLED
        raise OSError(err, "ShellExecuteExW failed")
    if not sei.hProcess:
        return -1
    try:
        if _kernel32.WaitForSingleObject(sei.hProcess, timeout_ms) != 0:  # WAIT_OBJECT_0
            return -2  # timed out
        code = wintypes.DWORD(0)
        _kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        _kernel32.CloseHandle(sei.hProcess)


_sid_cache: str | None = None

# Any URL opened via open_url_in_browser MUST start with one of these prefixes.
# This is a tight allow-list so the Updates button can hand a URL off to the
# default browser without widening into a general URL-launcher.
_ALLOWED_URL_PREFIXES = (
    "https://github.com/",
)


def open_url_in_browser(url: str) -> bool:
    """Hand a URL off to the user's default browser via ShellExecute. Returns
    True if the browser was successfully launched.

    The URL must start with an entry in _ALLOWED_URL_PREFIXES. The parent app
    does not itself open any network socket — Windows picks the registered
    browser, which is a separate process. The offline guard requires the
    caller to have called guard.allow_one_url_open() first on the same thread.
    """
    if not IS_WINDOWS:
        return False
    if not isinstance(url, str):
        return False
    if not any(url.startswith(p) for p in _ALLOWED_URL_PREFIXES):
        return False
    # Reject control chars and anything the shell could reinterpret.
    if any(ord(c) < 0x20 for c in url) or len(url) > 1024:
        return False
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = 0
    sei.lpVerb = "open"
    sei.lpFile = url
    sei.nShow = 1  # SW_SHOWNORMAL
    try:
        return bool(_shell32.ShellExecuteExW(ctypes.byref(sei)))
    except OSError:
        return False


def create_private_pipe(name: str, open_mode: int, pipe_mode: int, out_size: int) -> int:
    """CreateNamedPipeW with a protected DACL that grants access ONLY to the
    current user (the default DACL lets Everyone/Anonymous read)."""
    global _sid_cache
    _sid_cache = _sid_cache or current_user_sid()
    who = _sid_cache or "OW"  # OW = owner rights
    sddl = f"D:P(A;;GA;;;{who})"
    sd = ctypes.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
        raise OSError(ctypes.get_last_error(), "security descriptor")
    try:
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
        h = _kernel32.CreateNamedPipeW(name, open_mode, pipe_mode, 1, out_size, 0, 0, ctypes.byref(sa))
        if not h or h == _INVALID_HANDLE:
            raise OSError(ctypes.get_last_error(), "CreateNamedPipeW failed")
        return int(h)
    finally:
        _kernel32.LocalFree(sd)


def lock_file_readonly(path) -> int | None:
    """Open `path` denying write+delete sharing for the life of the process,
    so the file cannot be modified or replaced while the app uses it."""
    if not IS_WINDOWS:
        return None
    GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING = 0x80000000, 0x1, 3
    h = _kernel32.CreateFileW(str(path), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None)
    if not h or h == _INVALID_HANDLE:
        return None
    _held_handles.append(h)
    return int(h)


_held_handles: list = []


def exclude_from_capture(hwnd: int, enable: bool = True) -> bool:
    """Ask Windows to hide this window from screenshots / screen recorders
    (WDA_EXCLUDEFROMCAPTURE, Windows 10 2004+)."""
    if not IS_WINDOWS:
        return False
    WDA_NONE, WDA_EXCLUDEFROMCAPTURE = 0x0, 0x11
    return bool(_user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE if enable else WDA_NONE))


def current_user_sid() -> str | None:
    if not IS_WINDOWS:
        return None
    try:
        out = subprocess.run([str(SYSTEM32 / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
                             capture_output=True, text=True, timeout=10,
                             creationflags=CREATE_NO_WINDOW).stdout.strip()
        # "domain\\user","S-1-5-21-..."
        sid = out.split(",")[-1].strip().strip('"')
        return sid if sid.startswith("S-1-") else None
    except Exception:
        return None


# ---------------------------------------------------------------- single-instance signalling

if IS_WINDOWS:
    _kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _kernel32.CreateEventW.restype = wintypes.HANDLE
    _kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    _kernel32.OpenEventW.restype = wintypes.HANDLE
    _kernel32.SetEvent.argtypes = [wintypes.HANDLE]
    _kernel32.SetEvent.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL
    _kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                     ctypes.POINTER(wintypes.DWORD)]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL


def create_event(name: str):
    """Auto-reset named event (session-local)."""
    if not IS_WINDOWS:
        return None
    return _kernel32.CreateEventW(None, False, False, f"Local\\{name}") or None


def open_event(name: str):
    if not IS_WINDOWS:
        return None
    EVENT_MODIFY_STATE, SYNCHRONIZE = 0x0002, 0x00100000
    return _kernel32.OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, False, f"Local\\{name}") or None


def set_event(h) -> bool:
    return bool(IS_WINDOWS and h and _kernel32.SetEvent(h))


def wait_event(h, timeout_ms: int) -> bool:
    return bool(IS_WINDOWS and h and _kernel32.WaitForSingleObject(h, int(timeout_ms)) == 0)


def close_handle(h):
    if IS_WINDOWS and h:
        _kernel32.CloseHandle(h)


def process_image(pid: int) -> str | None:
    if not IS_WINDOWS:
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wintypes.DWORD(1024)
        if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
        return None
    finally:
        _kernel32.CloseHandle(h)


def terminate(pid: int) -> bool:
    if not IS_WINDOWS:
        return False
    PROCESS_TERMINATE, SYNCHRONIZE = 0x0001, 0x00100000
    h = _kernel32.OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, False, int(pid))
    if not h:
        return False
    try:
        ok = bool(_kernel32.TerminateProcess(h, 1))
        _kernel32.WaitForSingleObject(h, 5000)
        return ok
    finally:
        _kernel32.CloseHandle(h)


def find_processes(name_prefix: str) -> list[int]:
    """PIDs whose executable file name starts with name_prefix (current user can see)."""
    if not IS_WINDOWS:
        return []
    fn = _kernel32.K32EnumProcesses
    fn.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    fn.restype = wintypes.BOOL
    arr = (wintypes.DWORD * 4096)()
    needed = wintypes.DWORD(0)
    if not _kernel32.K32EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
        return []
    out = []
    for pid in arr[: needed.value // ctypes.sizeof(wintypes.DWORD)]:
        if not pid:
            continue
        img = process_image(pid)
        if img and Path(img).name.lower().startswith(name_prefix.lower()):
            out.append(int(pid))
    return out


# ---------------------------------------------------------------- child-process lifetime

_job_handle = None


def kill_children_with_me() -> bool:
    """Put this process in a Job Object with KILL_ON_JOB_CLOSE: every child it
    starts (ffmpeg for recording/playback/transcription) is ended by Windows the
    moment this process exits - normally, by Quit, or by a crash."""
    global _job_handle
    if not IS_WINDOWS or _job_handle:
        return bool(_job_handle)

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount",
                    "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BASIC(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class EXTENDED(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BASIC), ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k = _kernel32
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.SetInformationJobObject.restype = wintypes.BOOL
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.AssignProcessToJobObject.restype = wintypes.BOOL
    k.GetCurrentProcess.restype = wintypes.HANDLE

    job = k.CreateJobObjectW(None, None)
    if not job:
        return False
    info = EXTENDED()
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    JobObjectExtendedLimitInformation = 9
    if not k.SetInformationJobObject(job, JobObjectExtendedLimitInformation, ctypes.byref(info),
                                     ctypes.sizeof(info)):
        k.CloseHandle(job)
        return False
    if not k.AssignProcessToJobObject(job, k.GetCurrentProcess()):
        k.CloseHandle(job)
        return False
    _job_handle = job        # kept open for the life of the process; closing it kills the children
    return True
