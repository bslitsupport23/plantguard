"""Product identity shown in the UI, the exe's file properties and reports."""
from __future__ import annotations

from .paths import APP_VERSION, BUNDLE_DIR

PRODUCT = "PlantGuard"
PUBLISHER = "SAIL Bokaro Steel Plant"
DESCRIPTION = "Offline AI safety surveillance for steel plants"
COPYRIGHT = "© 2026 SAIL Bokaro Steel Plant. Internal use."
VERSION = APP_VERSION

try:  # written by build_app.py on the build server
    from ._build import BUILD_COMMIT, BUILD_DATE, BUILD_NUMBER
except Exception:  # running from source
    BUILD_COMMIT, BUILD_DATE, BUILD_NUMBER = "dev", "", "local"

ICON_PNG = BUNDLE_DIR / "assets" / "app.png"
ICON_ICO = BUNDLE_DIR / "assets" / "app.ico"


def version_line() -> str:
    extra = f" · build {BUILD_NUMBER}" if BUILD_NUMBER != "local" else " · development build"
    commit = f" · {BUILD_COMMIT[:7]}" if BUILD_COMMIT != "dev" else ""
    return f"Version {VERSION}{extra}{commit}"


def app_icon():
    from PySide6.QtGui import QIcon
    return QIcon(str(ICON_PNG)) if ICON_PNG.exists() else QIcon()
