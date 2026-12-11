"""In-process network and process guard.

Installed as the very first thing in main.py using a CPython *audit hook*
(sys.addaudithook). Audit hooks cannot be removed once installed, and they
fire for every socket / DNS / subprocess call made by ANY Python code in the
process, including third-party libraries.

Blocked:
  * creating IPv4/IPv6 sockets, connect, bind, sendto, DNS lookups - EXCEPT
    connect/sendto to the literal private IPv4 addresses in the LAN allow-list
    (the configured RTSP camera and optional Modbus relay; see lan.py)
  * urllib requests
  * os.system / exec / spawn
  * subprocess launches of anything except an allow-list
    (the verified ffmpeg copy, and netsh / icacls / whoami from System32)
  * _winapi.CreateProcess (direct or via multiprocessing) outside the allow-list
  * ctypes loading of network DLLs (ws2_32, winhttp, wininet, urlmon, ...)
  * os.startfile on anything except media files in the app's private tmp folder

Limits (stated plainly): this guards Python code and the libraries the app
uses. It is not a sandbox against hostile code already running inside the
process (such code could call native APIs directly), and native code in a DLL
could open a socket without going through Python - that is what the optional
Windows Firewall rule (Security tab) is for.
"""
from __future__ import annotations

import logging
import os
import socket
import sys
import threading

log = logging.getLogger(__name__)

_NET_EVENTS = {
    "socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg",
    "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
    "socket.getnameinfo", "socket.getservbyname", "urllib.Request",
    "ftplib.connect", "http.client.connect", "smtplib.connect",
    "poplib.connect", "imaplib.open", "nntplib.connect", "telnetlib.Telnet.open",
}
_PROC_BLOCK = {"os.system", "os.exec", "os.spawn", "os.posix_spawn", "pty.spawn"}
_INET = {getattr(socket, "AF_INET", 2), getattr(socket, "AF_INET6", 23)}
# DLLs that only exist to talk to the network - never loaded through ctypes
_NET_DLLS = ("ws2_32", "wsock32", "winhttp", "wininet", "urlmon", "mswsock", "dnsapi",
             "iphlpapi", "wsnmp32", "rasapi32", "libcurl", "libssl")

_lan_hosts: frozenset = frozenset()   # private IPv4 literals the app may connect to (camera, relay)
_lan_ports: dict = {}                  # ip -> allowed ports (missing / None = any port)
_installed = False
_allowed_exes: set[str] = set()
_startfile_dirs: set[str] = set()
_MEDIA_EXT = (".mp4", ".mkv", ".m4a", ".wav")
_local = threading.local()
stats = {"network_blocked": 0, "process_blocked": 0, "last": None}
_on_block = None


def _norm(path) -> str:
    try:
        return os.path.normcase(os.path.realpath(os.fspath(path)))
    except Exception:
        return str(path)


_allowed_paths: list[str] = []


def allow_executable(path):
    _allowed_exes.add(_norm(path))
    _allowed_paths.append(os.fspath(path))


def _is_allowed(exe) -> bool:
    """Exact normalised match, or the same file on disk (Windows can spell one
    path many ways: 8.3 short names, junctions, \\?\ prefixes, case)."""
    if exe is None:
        return False
    exe = str(exe).strip().strip('"')
    if _norm(exe) in _allowed_exes:
        return True
    try:
        st = os.stat(exe)
    except OSError:
        return False
    for p in _allowed_paths:
        try:
            if os.path.samestat(st, os.stat(p)):
                return True
        except OSError:
            continue
    return False


def set_lan_hosts(hosts):
    """Replace the LAN allow-list. Only literal private IPv4 addresses are kept."""
    global _lan_hosts
    from . import lan
    _lan_hosts = frozenset(h for h in (hosts or ()) if lan.is_private_ipv4(h))
    log.info("LAN allow-list: %s", ", ".join(sorted(_lan_hosts)) or "(none - fully offline)")


def set_lan_ports(ports: dict):
    """Per-host port allow-list, e.g. {"192.168.1.64": {554}, "192.168.1.50": {502}}."""
    global _lan_ports
    _lan_ports = {str(k): (frozenset(int(p) for p in v) if v is not None else None)
                  for k, v in (ports or {}).items()}


def lan_ports() -> dict:
    return dict(_lan_ports)


def lan_hosts() -> frozenset:
    return _lan_hosts


def _lan_ok(event: str, args) -> bool:
    """True if this network event targets an allow-listed LAN address."""
    if not _lan_hosts:
        return False
    try:
        if event in ("socket.connect", "socket.sendto"):
            addr = args[1]
            if not (isinstance(addr, tuple) and str(addr[0]) in _lan_hosts):
                return False
            allowed = _lan_ports.get(str(addr[0]))
            return allowed is None or (len(addr) > 1 and int(addr[1]) in allowed)
        if event == "socket.getaddrinfo":
            return str(args[0]) in _lan_hosts
    except Exception:
        return False
    return False


def allow_startfile_dir(folder):
    """os.startfile is only permitted for media files inside these folders."""
    _startfile_dirs.add(_norm(folder))


def allow_one_url_open():
    """Allow exactly ONE CreateProcess on the current thread (used to launch the
    default browser with a release URL via ShellExecuteW).

    This widens the guard by one hand-off action that the user explicitly
    initiates. The spawned child (the browser) is a separate process; the
    recorder's own process stays fully offline — it never opens a socket.

    The caller MUST pair this with clear_url_open_flag() in a try/finally so
    the carve-out never leaks past the single intended CreateProcess call."""
    _local.url_open_ok = True


def clear_url_open_flag():
    """Explicitly clear the url_open carve-out on the current thread.
    Safe to call even when the flag is not set."""
    _local.url_open_ok = False


def set_block_callback(cb):
    """cb(kind, detail) is called (outside the hook's recursion) on every block."""
    global _on_block
    _on_block = cb


def _first_arg(args):
    if isinstance(args, (list, tuple)):
        return args[0] if args else None
    if isinstance(args, (str, bytes)):
        s = args.decode() if isinstance(args, bytes) else args
        s = s.strip()
        if s.startswith('"'):
            return s[1:].split('"', 1)[0]
        return s.split(" ", 1)[0]
    return args


def _report(kind: str, detail: str):
    stats["network_blocked" if kind == "network" else "process_blocked"] += 1
    stats["last"] = f"{kind}: {detail}"
    log.warning("BLOCKED %s: %s", kind, detail)
    cb = _on_block
    if cb is not None:
        try:
            cb(kind, detail)
        except Exception:
            pass


def _hook(event: str, args):
    if getattr(_local, "busy", False):
        return
    blocked = None
    if event in _NET_EVENTS:
        if not _lan_ok(event, args):
            blocked = ("network", f"{event} {_short(args)}")
    elif event == "socket.__new__":
        try:
            family = args[1]
        except Exception:
            family = None
        if family == -1:                   # -1 = "default", which CPython turns into AF_INET
            family = getattr(socket, "AF_INET", 2)
        if family in _INET and not (_lan_hosts and family == getattr(socket, "AF_INET", 2)):
            blocked = ("network", "socket() for internet family")
    elif event == "subprocess.Popen":
        exe = args[0] if args and args[0] else _first_arg(args[1] if len(args) > 1 else None)
        if _is_allowed(exe):
            # one-time pass for the _winapi.CreateProcess that subprocess makes next
            _local.popen_ok = True
        else:
            _local.popen_ok = False
            blocked = ("process", f"launch of {exe!r}")
    elif event == "_winapi.CreateProcess":
        # The arguments of this event are not reliable on all Python builds
        # (observed: junk '\x02' strings), so they are not used. A process may
        # only be created right after an allow-listed subprocess.Popen on the
        # same thread, or right after an allow_one_url_open() carve-out (used
        # by the Updates dialog to hand off a URL to the default browser).
        # Direct _winapi / multiprocessing launches have no pass.
        if getattr(_local, "popen_ok", False) or getattr(_local, "url_open_ok", False):
            _local.popen_ok = False
            _local.url_open_ok = False
        else:
            blocked = ("process", "direct CreateProcess (not via an allowed subprocess call)")
    elif event == "ctypes.dlopen":
        name = str(args[0] if args else "").lower()
        if any(d in name for d in _NET_DLLS):
            blocked = ("network", f"ctypes load of {name[:80]}")
    elif event in _PROC_BLOCK:
        blocked = ("process", f"{event} {_short(args)}")
    elif event == "os.startfile":
        target = str(args[0]) if args else ""
        n = _norm(target)
        inside = any(n.startswith(d + os.sep) for d in _startfile_dirs)
        if not (inside and n.lower().endswith(_MEDIA_EXT)):
            blocked = ("process", f"startfile {target[:80]}")
    if blocked:
        _local.busy = True
        try:
            _report(*blocked)
        finally:
            _local.busy = False
        raise PermissionError(f"Blocked by PlantGuard offline guard: {blocked[1]}")


def _short(args) -> str:
    try:
        s = repr(args)
    except Exception:
        s = "?"
    return s[:120]


def install():
    """Install once, before importing third-party libraries."""
    global _installed
    if _installed:
        return
    # Tell ML libraries never to look for downloads.
    for var in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_DATASETS_OFFLINE",
                "HF_HUB_DISABLE_TELEMETRY", "DO_NOT_TRACK"):
        os.environ[var] = "1"
    os.environ.pop("HTTP_PROXY", None)
    os.environ.pop("HTTPS_PROXY", None)
    sys.addaudithook(_hook)
    _installed = True
    log.info("Offline guard installed (network + process allow-list)")


def is_installed() -> bool:
    return _installed
