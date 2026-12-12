"""Sidebar navigation (drop-in for the QTabWidget API the app already uses)."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton, QStackedWidget,
                               QVBoxLayout, QWidget)

from .. import branding


class SideNav(QWidget):
    currentChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.rail = QWidget(objectName="SideNav")
        self.rail.setFixedWidth(220)
        rl = QVBoxLayout(self.rail)
        rl.setContentsMargins(12, 16, 12, 12)

        head = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(QPixmap(str(branding.ICON_PNG)).scaled(40, 40, Qt.AspectRatioMode.KeepAspectRatio,
                                                              Qt.TransformationMode.SmoothTransformation))
        names = QVBoxLayout()
        names.setSpacing(0)
        t = QLabel(branding.PRODUCT, objectName="SideNavTitle")
        t.setWordWrap(True)
        sub = QLabel(branding.PUBLISHER, objectName="SideNavSub")
        sub.setWordWrap(True)
        names.addWidget(t)
        names.addWidget(sub)
        head.addWidget(logo)
        head.addLayout(names, 1)
        rl.addLayout(head)
        rl.addSpacing(14)

        self.list = QListWidget(objectName="SideNavList")
        self.list.setIconSize(QSize(20, 20))
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.list.currentRowChanged.connect(self._row)
        rl.addWidget(self.list, 1)

        self.footer = QVBoxLayout()
        self.footer.setSpacing(4)
        rl.addLayout(self.footer)
        ver = QLabel(branding.version_line(), objectName="SideNavSub")
        ver.setWordWrap(True)
        rl.addWidget(ver)

        self.stack = QStackedWidget()
        root.addWidget(self.rail)
        root.addWidget(self.stack, 1)

    def add_footer_button(self, text: str, slot, tooltip: str = "", icon=None) -> QPushButton:
        b = QPushButton(text, objectName="SideNavButton")
        if icon is not None:
            b.setIcon(icon)
        b.setToolTip(tooltip)
        b.clicked.connect(slot)
        self.footer.addWidget(b)
        return b

    # ---- QTabWidget-compatible API
    def addTab(self, widget, icon, text):
        self.stack.addWidget(widget)
        it = QListWidgetItem(icon, "  " + text.replace("\n", "\n  "))
        it.setSizeHint(QSize(180, 54 if "\n" in text else 42))   # bilingual labels use two lines
        self.list.addItem(it)
        if self.list.count() == 1:
            self.list.setCurrentRow(0)
        return self.stack.count() - 1

    def _row(self, i):
        if i >= 0:
            self.stack.setCurrentIndex(i)
            self.currentChanged.emit(i)

    def setCurrentIndex(self, i):
        self.list.setCurrentRow(i)

    def currentIndex(self):
        return self.stack.currentIndex()

    def setCurrentWidget(self, w):
        self.setCurrentIndex(self.stack.indexOf(w))

    def currentWidget(self):
        return self.stack.currentWidget()

    def indexOf(self, w):
        return self.stack.indexOf(w)
