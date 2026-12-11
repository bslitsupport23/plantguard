"""Windows Firewall rules for PlantGuard and its ffmpeg helper.

  * inbound: everything blocked
  * outbound: everything blocked EXCEPT the allow-listed LAN camera / relay
    addresses (Windows block rules always win over allow rules, so the rule is
    written as "block every remote address except these")

Adding/removing needs one UAC prompt; checking the status does not.
"""
from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from . import lan, winapi
from ..paths import DATA_DIR

_HOSTS_FILE = DATA_DIR / "firewall_hosts.txt"     # which LAN hosts the current rule allows

log = logging.getLogger(__name__)
NETSH = winapi.SYSTEM32 / "netsh.exe"
CMD = winapi.SYSTEM32 / "cmd.exe"
PREFIX = "PlantGuard-Block"
_V6_ALL = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"


def _names(count: int):
    for i in range(count):
        for direction in ("out", "in"):
            yield f"{PREFIX}-{i}-{direction}", i, direction


def rule_status() -> dict[str, bool]:
    """{rule_name: present} - works without admin rights."""
    if not winapi.IS_WINDOWS:
        return {}
    out = {}
    for name, _i, _d in _names(2):
        try:
            r = subprocess.run([str(NETSH), "advfirewall", "firewall", "show", "rule", f"name={name}"],
                               capture_output=True, text=True, timeout=20,
                               creationflags=winapi.CREATE_NO_WINDOW)
            out[name] = r.returncode == 0 and "No rules match" not in r.stdout
        except Exception:
            out[name] = False
    return out


def is_active() -> bool:
    """Active when both rules for the app exe exist (the ffmpeg pair is optional)."""
    st = rule_status()
    return bool(st) and st.get(f"{PREFIX}-0-out", False) and st.get(f"{PREFIX}-0-in", False)


def rule_hosts() -> set[str] | None:
    """The LAN hosts the active rule was created for (None = unknown)."""
    try:
        return {h for h in _HOSTS_FILE.read_text(encoding="ascii").split() if h}
    except OSError:
        return None


def matches(hosts: set[str]) -> bool:
    """Rule active AND created for exactly these hosts (camera IP changed -> stale rule)."""
    return is_active() and rule_hosts() == set(hosts)


def _quote(p: Path) -> str:
    s = str(p)
    if any(c in s for c in '"&|^%<>!'):
        raise ValueError("unsafe characters in program path")
    return f'"{s}"'


def remote_spec(hosts: set[str]) -> str:
    if not hosts:
        return "any"
    for h in hosts:
        if not lan.is_private_ipv4(h):
            raise ValueError(f"not a private IPv4 address: {h}")
    return lan.complement_ranges(set(hosts)) + "," + _V6_ALL


def add_rules(programs: list[Path], lan_hosts: set[str]) -> tuple[bool, str]:
    if not winapi.IS_WINDOWS:
        return False, "Windows only."
    out_remote = remote_spec(set(lan_hosts))
    cmds = []
    for name, i, direction in _names(len(programs)):
        prog = programs[i]
        remote = out_remote if direction == "out" else "any"
        cmds.append(f'{_quote(NETSH)} advfirewall firewall delete rule name="{name}" >nul 2>&1')
        cmds.append(f'{_quote(NETSH)} advfirewall firewall add rule name="{name}" dir={direction} '
                    f'action=block program={_quote(prog)} remoteip={remote} enable=yes profile=any')
    script = " & ".join(cmds)
    code = winapi.run_elevated(str(CMD), f'/s /c "{script}"')
    if code == -winapi.ERROR_CANCELLED:
        return False, "The administrator prompt was cancelled."
    ok = is_active()
    if ok:
        try:
            _HOSTS_FILE.write_text(" ".join(sorted(lan_hosts)), encoding="ascii")
        except OSError:
            pass
    who = ", ".join(sorted(lan_hosts)) or "nothing (fully offline)"
    return ok, (f"Firewall rules are active. The app may only reach: {who}." if ok
                else f"Rules were not created (exit code {code}).")


def remove_rules() -> tuple[bool, str]:
    if not winapi.IS_WINDOWS:
        return False, "Windows only."
    cmds = [f'{_quote(NETSH)} advfirewall firewall delete rule name="{name}" >nul 2>&1'
            for name, _i, _d in _names(2)]
    code = winapi.run_elevated(str(CMD), '/s /c "' + " & ".join(cmds) + '"')
    if code == -winapi.ERROR_CANCELLED:
        return False, "The administrator prompt was cancelled."
    return (not any(rule_status().values())), "Firewall rules removed."
