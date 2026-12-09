"""Build the single-file PlantGuard.exe (run on the build server)."""
from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def have(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


def write_build_info():
    """Stamp version/commit into the app and the exe's Windows file properties."""
    sys.path.insert(0, str(ROOT))
    from app import branding
    commit = os.environ.get("GITHUB_SHA", "dev")
    number = os.environ.get("GITHUB_RUN_NUMBER", "local")
    import datetime
    date = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    (ROOT / "app" / "_build.py").write_text(
        f'BUILD_COMMIT = "{commit}"\nBUILD_DATE = "{date}"\nBUILD_NUMBER = "{number}"\n', encoding="ascii")
    v = [int(x) for x in branding.VERSION.split(".")] + [int(number) if number.isdigit() else 0]
    vt = tuple((v + [0, 0, 0, 0])[:4])
    info = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={vt}, prodvers={vt}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', {branding.PUBLISHER!r}),
      StringStruct('FileDescription', {branding.DESCRIPTION!r}),
      StringStruct('FileVersion', '{".".join(map(str, vt))}'),
      StringStruct('InternalName', 'PlantGuard'),
      StringStruct('LegalCopyright', {branding.COPYRIGHT!r}),
      StringStruct('OriginalFilename', 'PlantGuard.exe'),
      StringStruct('ProductName', {branding.PRODUCT!r}),
      StringStruct('ProductVersion', '{branding.VERSION}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)"""
    out = ROOT / "version_info.txt"   # outside build/, which PyInstaller --clean wipes
    out.write_text(info, encoding="utf-8")
    return out


def main() -> int:
    version_file = write_build_info()
    args = [
        "--clean", "--noconfirm", "--onefile", "--windowed",
        "--name", "PlantGuard",
        "--icon", str(ROOT / "assets" / "app.ico"),
        "--version-file", str(version_file),
        "--add-data", f"{ROOT / 'assets'}{os.pathsep}assets",
        "--hidden-import", "PySide6.QtMultimedia",
        "--hidden-import", "PySide6.QtMultimediaWidgets",
        # never needed, keep the attack surface and size down
        "--exclude-module", "tkinter", "--exclude-module", "matplotlib",
        "--exclude-module", "IPython", "--exclude-module", "pytest",
        "--exclude-module", "PySide6.QtWebEngineCore",
    ]
    for pkg, how in (("imageio_ffmpeg", "--collect-data"), ("onnxruntime", "--collect-binaries"),
                     ("serial", "--hidden-import"), ("cv2", "--collect-data")):
        if have(pkg):
            args += [how, pkg]
        else:
            print(f"[build] note: {pkg} not installed - skipped")
    models = ROOT / "models"
    if models.exists() and any(p.is_file() for p in models.rglob("*")):
        args += ["--add-data", f"{models}{os.pathsep}models"]
        print("[build] bundling offline models")
    else:
        print("[build] WARNING: no models folder - only basic (colour / motion) analytics")
    args.append(str(ROOT / "main.py"))

    shutil.rmtree(ROOT / "dist", ignore_errors=True)
    print("[build] pyinstaller " + " ".join(args))
    import PyInstaller.__main__
    PyInstaller.__main__.run(args)

    exe = ROOT / "dist" / ("PlantGuard.exe" if os.name == "nt" else "PlantGuard")
    if not exe.exists():
        print("[build] ERROR: exe was not produced")
        return 1
    print(f"[build] OK {exe.name} {exe.stat().st_size / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
