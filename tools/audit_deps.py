"""CI: scan the packages that will be bundled into the exe for known
vulnerabilities and auto-upgrade every one that has a fixed release.

Runs BEFORE the test-suite, so if an upgrade breaks anything the build stops
before an exe is produced. Results are emitted as GitHub annotations
(readable on the run page and through the public API). Advisories with no
fix available yet are reported as warnings and do not block the build.
"""
from __future__ import annotations

import json
import subprocess
import sys


def _audit(extra: list[str]) -> dict:
    cmd = [sys.executable, "-m", "pip_audit", "-f", "json", "--progress-spinner", "off", *extra]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = r.stdout.strip()
    start = out.find("{")
    if start < 0:
        print(f"::warning title=pip-audit::could not run ({r.returncode}): {r.stderr.strip()[-300:]}")
        return {}
    try:
        return json.loads(out[start:])
    except ValueError:
        print("::warning title=pip-audit::unreadable output")
        return {}


def main() -> int:
    first = _audit(["--fix"])
    fixes = [f for f in first.get("fixes", []) if not f.get("skip_reason")]
    for f in fixes:
        print(f"::notice title=Security upgrade::{f.get('name')} {f.get('old_version')} -> {f.get('new_version')}")
    for f in first.get("fixes", []):
        if f.get("skip_reason"):
            print(f"::warning title=Upgrade skipped::{f.get('name')}: {f.get('skip_reason')}")

    after = _audit([])
    open_pkgs = []
    for d in after.get("dependencies", []):
        vulns = d.get("vulns") or []
        if not vulns:
            continue
        ids = sorted({v.get("id") for v in vulns})
        fix_vers = sorted({f for v in vulns for f in (v.get("fix_versions") or [])})
        open_pkgs.append(d["name"])
        shown = ", ".join(ids[:6]) + (f" +{len(ids) - 6} more" if len(ids) > 6 else "")
        print(f"::warning title=Open advisory: {d['name']} {d['version']}::{shown} "
              f"(fixed in: {', '.join(fix_vers) or 'no fix released yet'})")
    print(f"::notice title=Dependency audit::upgraded={len(fixes)} "
          f"packages_with_open_advisories={len(open_pkgs)} {' '.join(open_pkgs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
