"""CI: write dist/native-components.txt and dist/THIRD-PARTY-NOTICES.txt.

pip-audit only knows PyPI packages. The real attack surface is in native code
bundled inside them (FFmpeg in opencv-python and PySide6, the ffmpeg.exe of
imageio-ffmpeg, OpenSSL in cryptography, DirectML). Their versions are recorded
with every build so they can be checked against CVE feeds by hand.

The notices file carries the licence text of every bundled package plus the
ffmpeg binary's own licence files (the imageio-ffmpeg Windows binary is a GPLv3
build that runs as a separate process - its licence and source offer must ship
with the exe).
"""
from __future__ import annotations

import sys
from importlib import metadata
from pathlib import Path

BUNDLED = ["numpy", "opencv-python", "onnxruntime-directml", "PySide6", "PySide6_Essentials",
           "PySide6_Addons", "shiboken6", "cryptography", "cffi", "imageio-ffmpeg", "pyserial"]


def _try(fn, default="unknown"):
    try:
        return fn()
    except Exception as e:                                  # report, never fail the build
        return f"{default} ({e.__class__.__name__})"


def native_versions() -> list[str]:
    out = []

    def cv2_ffmpeg():
        import cv2
        info = cv2.getBuildInformation()
        lines = [ln.strip() for ln in info.splitlines() if "FFMPEG" in ln.upper() or "avcodec" in ln
                 or "avformat" in ln]
        return f"opencv {cv2.__version__}; " + " | ".join(lines)
    out.append("OpenCV / bundled FFmpeg: " + _try(cv2_ffmpeg))

    def ffmpeg_exe():
        import imageio_ffmpeg
        return f"{imageio_ffmpeg.get_ffmpeg_version()} ({imageio_ffmpeg.get_ffmpeg_exe()})"
    out.append("imageio-ffmpeg ffmpeg.exe: " + _try(ffmpeg_exe))

    def openssl():
        from cryptography.hazmat.backends.openssl import backend
        return backend.openssl_version_text()
    out.append("cryptography OpenSSL: " + _try(openssl))

    def ort():
        import onnxruntime
        return f"{onnxruntime.__version__}; providers {onnxruntime.get_available_providers()}"
    out.append("onnxruntime: " + _try(ort))

    def qt():
        import PySide6
        from PySide6 import QtCore
        root = Path(PySide6.__file__).parent
        ff = sorted(p.name for p in root.glob("av*.dll")) + sorted(p.name for p in root.glob("sw*.dll"))
        return f"PySide6 {PySide6.__version__}, Qt {QtCore.qVersion()}; FFmpeg DLLs: {', '.join(ff) or 'none'}"
    out.append("Qt: " + _try(qt))
    return out


def notices() -> str:
    parts = ["PlantGuard - third-party notices", "=" * 40, ""]
    for name in BUNDLED:
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        md = dist.metadata
        parts.append(f"## {md['Name']} {dist.version}")
        parts.append(f"Licence: {md.get('License-Expression') or md.get('License') or 'see files'}")
        home = md.get("Home-page") or next((v for k, v in md.items() if k == "Project-URL"), "")
        if home:
            parts.append(f"Source: {home}")
        for f in dist.files or []:
            n = f.name.upper()
            if n.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")) and f.suffix.lower() in ("", ".txt", ".md",
                                                                                                    ".rst"):
                try:
                    parts.append(f"--- {f} ---\n" + Path(f.locate()).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
        parts.append("")
    try:
        import imageio_ffmpeg
        bdir = Path(imageio_ffmpeg.__file__).parent / "binaries"
        for p in sorted(bdir.glob("*")):
            if p.suffix.lower() in (".txt", ".md") or "license" in p.name.lower() or "readme" in p.name.lower():
                parts.append(f"## ffmpeg binary: {p.name}\n" + p.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        pass
    parts.append("## ffmpeg.exe (imageio-ffmpeg)\nThe bundled ffmpeg.exe is a GPL-licensed FFmpeg build that runs "
                 "as a separate process. Its corresponding source code is available from https://ffmpeg.org and "
                 "the build provider named in the files above; on request the exact sources are provided.")
    return "\n".join(parts)


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    out.mkdir(parents=True, exist_ok=True)
    nv = native_versions()
    (out / "native-components.txt").write_text("\n".join(nv) + "\n", encoding="utf-8")
    for line in nv:
        print(f"::notice title=Native component::{line[:300]}")
    (out / "THIRD-PARTY-NOTICES.txt").write_text(notices(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
