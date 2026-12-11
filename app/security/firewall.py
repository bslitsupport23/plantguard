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


PORT_PREFIX = "PlantGuard-Ports"


def _port_rule_names():
    """Every possible port-rule name (2 programs x 2 LAN hosts x tcp/udp) - for clean removal."""
    for i in range(2):
        for j in range(2):
            for proto in ("tcp", "udp"):
                yield f"{PORT_PREFIX}-{i}-{j}-{proto}"


def _port_rules(programs: list[Path], ports: dict) -> list[str]:
    """Extra block rules so the camera / relay IP is reachable on its own port(s) only."""
    cmds = []
    hosts = sorted(h for h, p in (ports or {}).items() if p)
    for i, prog in enumerate(programs[:2]):
        for j, host in enumerate(hosts[:2]):
            if not lan.is_private_ipv4(host):
                raise ValueError(f"not a private IPv4 address: {host}")
            allowed = {int(p) for p in ports[host]}
            tcp, udp = f"{PORT_PREFIX}-{i}-{j}-tcp", f"{PORT_PREFIX}-{i}-{j}-udp"
            cmds.append(f'{_quote(NETSH)} advfirewall firewall add rule name="{tcp}" dir=out action=block '
                        f'program={_quote(prog)} remoteip={host} protocol=TCP '
                        f'remoteport={lan.port_complement(allowed)} enable=yes profile=any')
            cmds.append(f'{_quote(NETSH)} advfirewall firewall add rule name="{udp}" dir=out action=block '
                        f'program={_quote(prog)} remoteip={host} protocol=UDP enable=yes profile=any')
    return cmds


def rule_status() -> dict[str, bool]:
    """{rule_name: present} - works without admin rights."""
    if not winapi.IS_WINDOWS:
        return {}
    out = {}
    for name, _i, _d in _names(2):
        try:
            r = subprocess.run([str(NETSH), "advfirewall", "firewall", "show", "rule", f"name={name}"],
                               capture_output=True, text=True, errors="replace", timeout=20,
                               creationflags=winapi.CREATE_NO_WINDOW)
            out[name] = r.returncode == 0 and "No rules match" not in r.stdout
        except Exception:
            out[name] = False
    return out


def is_active() -> bool:
    """Active when both rules for the app exe exist (the ffmpeg pair is optional)."""
    st = rule_status()
    return bool(st) and st.get(f"{PREFIX}-0-out", False) and st.get(f"{PREFIX}-0-in", False)


def _norm_ports(ports: dict | None) -> dict:
    return {str(h): (sorted(int(p) for p in v) if v else None) for h, v in (ports or {}).items()}


def _rule_info() -> dict | None:
    try:
        import json
        return json.loads(_HOSTS_FILE.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None


def rule_hosts() -> set[str] | None:
    """The LAN hosts the active rule was created for (None = unknown)."""
    info = _rule_info()
    return set(info.get("hosts", [])) if isinstance(info, dict) else None


def matches(hosts: set[str], ports: dict | None = None) -> bool:
    """Rule active AND created for exactly these hosts / ports (camera IP changed -> stale rule)."""
    info = _rule_info()
    if not isinstance(info, dict) or set(info.get("hosts", [])) != set(hosts):
        return False
    if ports is not None and info.get("ports") != _norm_ports(ports):
        return False
    return is_active()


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


def add_rules(programs: list[Path], lan_hosts: set[str], lan_ports: dict | None = None) -> tuple[bool, str]:
    if not winapi.IS_WINDOWS:
        return False, "Windows only."
    try:
        out_remote = remote_spec(set(lan_hosts))
        for p in programs:
            _quote(p)                        # raises for unsafe characters in a program path
    except ValueError as e:
        return False, f"Firewall rule not created: {e}"
    cmds = []
    # always remove BOTH program pairs first: a stale ffmpeg rule with old hosts must not survive
    for name, _i, _d in _names(2):
        cmds.append(f'{_quote(NETSH)} advfirewall firewall delete rule name="{name}" >nul 2>&1')
    for name, i, direction in _names(len(programs)):
        prog = programs[i]
        remote = out_remote if direction == "out" else "any"
        cmds.append(f'{_quote(NETSH)} advfirewall firewall add rule name="{name}" dir={direction} '
                    f'action=block program={_quote(prog)} remoteip={remote} enable=yes profile=any')
    for name in _port_rule_names():
        cmds.append(f'{_quote(NETSH)} advfirewall firewall delete rule name="{name}" >nul 2>&1')
    cmds += _port_rules(programs, lan_ports or {})
    script = " & ".join(cmds)
    code = winapi.run_elevated(str(CMD), f'/s /c "{script}"')
    if code == -winapi.ERROR_CANCELLED:
        return False, "The administrator prompt was cancelled."
    st = rule_status()
    # every rule that was requested must exist - a partial result is not "active"
    ok = bool(st) and all(st.get(n, False) for n, _i, _d in _names(len(programs)))
    if ok:
        try:
            import json
            _HOSTS_FILE.write_text(json.dumps({"hosts": sorted(lan_hosts), "ports": _norm_ports(lan_ports)}),
                                   encoding="ascii")
        except OSError:
            pass
    who = ", ".join(sorted(lan_hosts)) or "nothing (fully offline)"
    return ok, (f"Firewall rules are active. The app may only reach: {who}." if ok
                else f"Rules were not created (exit code {code}).")


def remove_rules() -> tuple[bool, str]:
    if not winapi.IS_WINDOWS:
        return False, "Windows only."
    cmds = [f'{_quote(NETSH)} advfirewall firewall delete rule name="{name}" >nul 2>&1'
            for name in [n for n, _i, _d in _names(2)] + list(_port_rule_names())]
    code = winapi.run_elevated(str(CMD), '/s /c "' + " & ".join(cmds) + '"')
    if code == -winapi.ERROR_CANCELLED:
        return False, "The administrator prompt was cancelled."
    return (not any(rule_status().values())), "Firewall rules removed."
