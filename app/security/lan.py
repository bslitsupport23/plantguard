"""LAN-only network policy.

PlantGuard must read an IP camera over RTSP, so - unlike Meeting Recorder -
it cannot block every socket. The policy is instead:

  * a camera / relay address must be a literal private IPv4 address
    (10/8, 172.16/12, 192.168/16) - never a host name (no DNS), never a public
    address, never loopback tricks such as 0.0.0.0
  * only rtsp:// URLs are accepted for cameras
  * the in-process guard lets sockets connect ONLY to those addresses, and the
    optional Windows Firewall rule blocks every other remote address at OS level

stdlib only: imported by the guard before any third-party module.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_private_ipv4(host: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(str(host).strip())
    except (ipaddress.AddressValueError, ValueError):
        return False
    return any(ip in n for n in _PRIVATE)


def parse_rtsp(url: str) -> tuple[str, int]:
    """Return (ip, port) or raise ValueError with a user-readable reason."""
    raw = (url or "").strip()
    if not raw:
        raise ValueError("Enter the camera's RTSP address.")
    # control chars (a NUL would cut the C string FFmpeg receives), non-ASCII, quotes, backslash
    if any(ord(c) <= 0x20 or ord(c) >= 0x7f or c in "\"'<>|\\" for c in raw):
        raise ValueError("The address contains characters that are not allowed.")
    # Python and FFmpeg split URLs differently around '#' and '@' ("rtsp://192.168.1.64#.evil.tld/" is a
    # LAN IP to urlsplit but a DNS name to older FFmpeg). Credentials live in the vault, so neither is needed.
    authority = raw.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    if "#" in raw or "@" in authority:
        raise ValueError("Do not put '#' or user:password@ in the address - enter the user name and "
                         "password in their own fields (they are stored encrypted).")
    parts = urlsplit(raw)
    if parts.scheme.lower() != "rtsp":
        raise ValueError("Only rtsp:// camera addresses are allowed.")
    host = parts.hostname or ""
    if not is_private_ipv4(host):
        raise ValueError("The camera must be on the plant LAN: use its private IP address "
                         "(10.x, 172.16-31.x or 192.168.x) - host names and internet addresses are blocked.")
    try:
        port = parts.port or 554
    except ValueError:
        raise ValueError("Invalid port number.") from None
    return host, int(port)


def rtsp_problem(url: str) -> str | None:
    try:
        parse_rtsp(url)
        return None
    except ValueError as e:
        return str(e)


def redact(url: str) -> str:
    """rtsp://user:pass@ip/... -> rtsp://***@ip/... (for logs and the UI)."""
    try:
        p = urlsplit(url)
        if p.username or p.password:
            host = p.hostname or ""
            port = f":{p.port}" if p.port else ""
            return f"{p.scheme}://***@{host}{port}{p.path}"
    except ValueError:
        return "rtsp://(invalid)"
    return url


def allowed_hosts(settings) -> set[str]:
    """Every remote address the app may talk to, derived from settings."""
    hosts: set[str] = set()
    if settings.get("source_type") == "rtsp":
        try:
            hosts.add(parse_rtsp(settings.get("rtsp_url", ""))[0])
        except ValueError:
            pass
    if settings.get("relay_type") == "modbus":
        h = str(settings.get("relay_modbus_host", "")).strip()
        if is_private_ipv4(h):
            hosts.add(h)
    return hosts


def allowed_endpoints(settings) -> dict[str, set[int] | None]:
    """Allowed ports per LAN host. None = any port: RTSP over UDP negotiates random RTP ports.
    With TCP transport (default) everything runs over the single RTSP port."""
    out: dict[str, set[int] | None] = {}
    if settings.get("source_type") == "rtsp":
        try:
            ip, port = parse_rtsp(settings.get("rtsp_url", ""))
            out[ip] = None if str(settings.get("rtsp_transport", "tcp")) == "udp" else {port}
        except ValueError:
            pass
    if settings.get("relay_type") == "modbus":
        h = str(settings.get("relay_modbus_host", "")).strip()
        if is_private_ipv4(h):
            if h in out:
                out[h] = None if out[h] is None else out[h] | {502}
            else:
                out[h] = {502}
    return out


def port_complement(ports: set[int]) -> str:
    """netsh remoteport ranges covering every TCP port EXCEPT the given ones."""
    ranges, start = [], 1
    for p in sorted(x for x in ports if 1 <= x <= 65535):
        if p > start:
            ranges.append(f"{start}-{p - 1}" if p - 1 > start else str(start))
        start = p + 1
    if start <= 65535:
        ranges.append(f"{start}-65535" if start < 65535 else "65535")
    return ",".join(ranges)


def complement_ranges(hosts: set[str]) -> str:
    """IPv4 ranges covering everything EXCEPT the given hosts, in netsh syntax.
    Used for a firewall block rule (block rules always win over allow rules on
    Windows, so 'block everything except X' must be expressed as ranges)."""
    ips = sorted({int(ipaddress.IPv4Address(h)) for h in hosts})
    ranges = []
    start = 0
    for ip in ips:
        if ip > start:
            ranges.append((start, ip - 1))
        start = ip + 1
    if start <= 0xFFFFFFFF:
        ranges.append((start, 0xFFFFFFFF))
    fmt = lambda n: str(ipaddress.IPv4Address(n))  # noqa: E731
    return ",".join(fmt(a) if a == b else f"{fmt(a)}-{fmt(b)}" for a, b in ranges)
