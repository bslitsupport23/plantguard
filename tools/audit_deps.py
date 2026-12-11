"""CI: scan the packages that will be bundled into the exe for known vulnerabilities.

Report only - nothing is upgraded automatically (an unreviewed "security release"
pulled in minutes after publication is itself a supply-chain risk). Fixes are made
by raising the floor in requirements.txt in a reviewed commit.

  * branch builds: advisories are GitHub warnings, the build continues
  * tagged releases (refs/tags/*): any advisory WITH a fixed version, or a failed
    scan, fails the build - no release ships with a known, fixable vulnerability

pip-audit cannot see native code inside wheels (FFmpeg, OpenSSL, Qt, DirectML);
tools/notices.py records those versions with every build.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys


def _audit() -> dict | None:
    cmd = [sys.executable, "-m", "pip_audit", "-f", "json", "--progress-spinner", "off"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = r.stdout.strip()
    start = out.find("{")
    if start < 0:
        print(f"::warning title=pip-audit::could not run ({r.returncode}): {r.stderr.strip()[-300:]}")
        return None
    try:
        return json.loads(out[start:])
    except ValueError:
        print("::warning title=pip-audit::unreadable output")
        return None


def main() -> int:
    release = os.environ.get("GITHUB_REF", "").startswith("refs/tags/")
    res = _audit()
    if res is None:
        return 1 if release else 0
    fixable, unfixed = [], []
    for d in res.get("dependencies", []):
        vulns = d.get("vulns") or []
        if not vulns:
            continue
        ids = sorted({v.get("id") for v in vulns})
        fix_vers = sorted({f for v in vulns for f in (v.get("fix_versions") or [])})
        (fixable if fix_vers else unfixed).append(d["name"])
        shown = ", ".join(ids[:6]) + (f" +{len(ids) - 6} more" if len(ids) > 6 else "")
        level = "error" if (release and fix_vers) else "warning"
        print(f"::{level} title=Advisory: {d['name']} {d['version']}::{shown} "
              f"(fixed in: {', '.join(fix_vers) or 'no fix released yet'})")
    print(f"::notice title=Dependency audit::fixable={len(fixable)} {' '.join(fixable)} | "
          f"no-fix-yet={len(unfixed)} {' '.join(unfixed)}")
    return 1 if (release and fixable) else 0


if __name__ == "__main__":
    sys.exit(main())
