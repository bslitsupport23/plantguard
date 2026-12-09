"""Theme system: Fusion style + light/dark palettes + global QSS.

Usage:
    from app.ui.theme import apply_theme
    apply_theme(app, mode="system")  # "system" | "light" | "dark"
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette, QGuiApplication
from PySide6.QtWidgets import QApplication


_BASE_QSS = """
* { font-size: 10pt; }

QPushButton {
    padding: 6px 14px;
    min-height: 26px;
    border: 1px solid palette(mid);
    border-radius: 5px;
    background: palette(button);
}
QPushButton:hover { background: palette(midlight); }
QPushButton:pressed { background: palette(mid); }
QPushButton:disabled { color: palette(mid); }

QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {
    padding: 5px 7px;
    border: 1px solid palette(mid);
    border-radius: 4px;
    selection-background-color: palette(highlight);
}

QGroupBox {
    font-weight: 600;
    margin-top: 10px;
    border: 1px solid palette(mid);
    border-radius: 6px;
    padding-top: 8px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
}

QTabBar::tab {
    padding: 8px 16px;
    margin-right: 2px;
    border: 1px solid palette(mid);
    border-bottom: none;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
    background: palette(window);
}
QTabBar::tab:selected { background: palette(base); font-weight: 600; }
QTabBar::tab:hover:!selected { background: palette(midlight); }

QListWidget { border: 1px solid palette(mid); border-radius: 5px; }
QListWidget::item { padding: 6px 8px; }
QListWidget::item:selected { background: palette(highlight); color: palette(highlighted-text); }

QTextEdit { border: 1px solid palette(mid); border-radius: 5px; }

QStatusBar { border-top: 1px solid palette(mid); }
QStatusBar QLabel { padding: 0 8px; }

QScrollArea { border: none; }

/* ---- sidebar ---- */
#SideNav { background: palette(base); border-right: 1px solid palette(mid); }
#SideNavTitle { font-size: 11pt; font-weight: 700; }
#SideNavSub { color: #8a94a6; font-size: 8.5pt; }
#SideNavList { border: none; background: transparent; font-size: 10.5pt; }
#SideNavList::item { padding: 6px 10px; border-radius: 8px; margin: 2px 0; }
#SideNavList::item:selected { background: #1e5bd8; color: white; }
#SideNavList::item:hover:!selected { background: palette(midlight); }
#SideNavButton { text-align: left; padding: 6px 10px; border: none; background: transparent; }
#SideNavButton:hover { background: palette(midlight); }

/* ---- cards ---- */
QGroupBox { background: palette(base); }
QPushButton:default { background: #1e5bd8; color: white; border: none; }
"""


def _dark_palette() -> QPalette:
    p = QPalette()
    bg = QColor("#1e2127")
    base = QColor("#171a1f")
    text = QColor("#e8eaed")
    mid = QColor("#3c4049")
    highlight = QColor("#0a84ff")
    p.setColor(QPalette.ColorRole.Window, bg)
    p.setColor(QPalette.ColorRole.WindowText, text)
    p.setColor(QPalette.ColorRole.Base, base)
    p.setColor(QPalette.ColorRole.AlternateBase, bg)
    p.setColor(QPalette.ColorRole.Text, text)
    p.setColor(QPalette.ColorRole.Button, QColor("#2a2e36"))
    p.setColor(QPalette.ColorRole.ButtonText, text)
    p.setColor(QPalette.ColorRole.BrightText, QColor("#ff5555"))
    p.setColor(QPalette.ColorRole.ToolTipBase, base)
    p.setColor(QPalette.ColorRole.ToolTipText, text)
    p.setColor(QPalette.ColorRole.Highlight, highlight)
    p.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    p.setColor(QPalette.ColorRole.Link, QColor("#64b5f6"))
    p.setColor(QPalette.ColorRole.Mid, mid)
    p.setColor(QPalette.ColorRole.Midlight, QColor("#2f3440"))
    p.setColor(QPalette.ColorRole.PlaceholderText, QColor("#888"))
    p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor("#666"))
    p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor("#666"))
    return p


def _light_palette() -> QPalette:
    p = QPalette()
    bg = QColor("#f5f6f8")
    base = QColor("#ffffff")
    text = QColor("#202124")
    mid = QColor("#d0d3d8")
    highlight = QColor("#0a84ff")
    p.setColor(QPalette.ColorRole.Window, bg)
    p.setColor(QPalette.ColorRole.WindowText, text)
    p.setColor(QPalette.ColorRole.Base, base)
    p.setColor(QPalette.ColorRole.AlternateBase, bg)
    p.setColor(QPalette.ColorRole.Text, text)
    p.setColor(QPalette.ColorRole.Button, QColor("#ffffff"))
    p.setColor(QPalette.ColorRole.ButtonText, text)
    p.setColor(QPalette.ColorRole.BrightText, QColor("#c0392b"))
    p.setColor(QPalette.ColorRole.ToolTipBase, base)
    p.setColor(QPalette.ColorRole.ToolTipText, text)
    p.setColor(QPalette.ColorRole.Highlight, highlight)
    p.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    p.setColor(QPalette.ColorRole.Mid, mid)
    p.setColor(QPalette.ColorRole.Midlight, QColor("#ebedf0"))
    return p


def _resolve_mode(mode: str) -> str:
    if mode in ("light", "dark"):
        return mode
    # system: ask Qt if possible, else fall back to light
    try:
        scheme = QGuiApplication.styleHints().colorScheme()
        if scheme == Qt.ColorScheme.Dark:
            return "dark"
    except Exception:
        pass
    return "light"


def apply_theme(app: QApplication, mode: str = "system"):
    """Apply theme to the running QApplication."""
    resolved = _resolve_mode(mode)
    app.setStyle("Fusion")
    app.setPalette(_dark_palette() if resolved == "dark" else _light_palette())
    app.setStyleSheet(_BASE_QSS)
