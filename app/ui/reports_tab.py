"""Safety reports: KPIs, charts and CSV / PDF export - all computed on this PC."""
from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import QMarginsF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPageLayout, QPageSize, QPainter, QPdfWriter, QTextDocument
from PySide6.QtWidgets import (QComboBox, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                               QMessageBox, QPushButton, QScrollArea, QTableWidget, QTableWidgetItem, QVBoxLayout,
                               QWidget)

from .. import reports
from ..config import network_path_problem
from ..engine.rules import CATEGORIES, EVENT_TYPES

PERIODS = [("Today", 0), ("Last 7 days", 7), ("Last 30 days", 30), ("Last 90 days", 90), ("Last 365 days", 365)]
CAT_COL = {"PPE": "#3b82f6", "Fire": "#ef4444", "Zone": "#f97316", "Behaviour": "#a855f7", "Vehicle": "#06b6d4",
           "Housekeeping": "#10b981", "Process": "#8b5cf6", "Camera": "#94a3b8"}


class BarChart(QWidget):
    """Minimal bar chart (no plotting library needed)."""

    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self.title = title
        self.items: list[tuple[str, float, str]] = []      # label, value, colour
        self.fmt = "{:.0f}"
        self.setMinimumHeight(200)

    def set_items(self, items, fmt="{:.0f}"):
        self.items, self.fmt = items, fmt
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = self.rect().adjusted(8, 24, -8, -28)
        p.setPen(self.palette().text().color())
        p.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
        p.drawText(8, 16, self.title)
        if not self.items:
            p.setPen(QColor("#8a94a6"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No data for this period")
            p.end()
            return
        mx = max(v for _l, v, _c in self.items) or 1.0
        n = len(self.items)
        bw = r.width() / n
        p.setFont(QFont("Segoe UI", 8))
        for i, (lab, v, col) in enumerate(self.items):
            h = (r.height() - 14) * (v / mx)
            x = r.x() + i * bw + bw * 0.15
            p.fillRect(QRectF(x, r.bottom() - h, bw * 0.7, h), QColor(col))
            p.setPen(self.palette().text().color())
            if v:
                p.drawText(QRectF(x - 10, r.bottom() - h - 14, bw * 0.7 + 20, 14), Qt.AlignmentFlag.AlignCenter,
                           self.fmt.format(v))
            p.setPen(QColor("#8a94a6"))
            p.drawText(QRectF(r.x() + i * bw, r.bottom() + 4, bw, 20), Qt.AlignmentFlag.AlignCenter, lab)
        p.end()


class ReportsTab(QWidget):
    def __init__(self, app_state, main_window):
        super().__init__()
        self.app, self.win = app_state, main_window
        top = QHBoxLayout()
        self.cb = QComboBox()
        for n, _d in PERIODS:
            self.cb.addItem(n)
        self.cb.setCurrentIndex(1)
        self.cb.currentIndexChanged.connect(self.refresh)
        b_csv = QPushButton("Export CSV…")
        b_csv.clicked.connect(self._csv)
        b_pdf = QPushButton("Export PDF report…")
        b_pdf.clicked.connect(self._pdf)
        top.addWidget(QLabel("Period:"))
        top.addWidget(self.cb)
        top.addStretch()
        top.addWidget(b_csv)
        top.addWidget(b_pdf)

        self.kpi = QGridLayout()
        self.kpi_labels = {}
        for i, (k, t) in enumerate([("total", "Events"), ("critical", "Critical"), ("compliance", "PPE compliance"),
                                    ("open", "Not reviewed"), ("precision", "Confirmed alarms"),
                                    ("suppressed", "Auto-suppressed (learned)"), ("hours", "Person-hours observed")]):
            box = QGroupBox(t)
            bl = QVBoxLayout(box)
            lab = QLabel("-")
            lab.setStyleSheet("font-size:20pt;font-weight:700;")
            lab.setAlignment(Qt.AlignmentFlag.AlignCenter)
            bl.addWidget(lab)
            self.kpi.addWidget(box, 0, i)
            self.kpi_labels[k] = lab

        self.ch_cat = BarChart("Events by category")
        self.ch_hour = BarChart("Events by hour of day")
        self.ch_day = BarChart("PPE compliance by day")
        self.tbl = QTableWidget(0, 3)
        self.tbl.setHorizontalHeaderLabels(["Event type", "Count", "Category"])
        self.tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_zone = QTableWidget(0, 2)
        self.tbl_zone.setHorizontalHeaderLabels(["Zone", "Events"])
        self.tbl_zone.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl_zone.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        body = QWidget()
        bl = QVBoxLayout(body)
        bl.addLayout(self.kpi)
        row = QHBoxLayout()
        row.addWidget(self.ch_cat, 1)
        row.addWidget(self.ch_hour, 2)
        bl.addLayout(row)
        bl.addWidget(self.ch_day)
        row2 = QHBoxLayout()
        row2.addWidget(self.tbl, 2)
        row2.addWidget(self.tbl_zone, 1)
        bl.addLayout(row2)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(body)
        lay = QVBoxLayout(self)
        lay.addLayout(top)
        lay.addWidget(scroll, 1)
        self._events, self._summary = [], None

    def showEvent(self, e):
        super().showEvent(e)
        self.refresh()

    def _since(self) -> float:
        days = PERIODS[self.cb.currentIndex()][1]
        if days == 0:
            lt = time.localtime()
            return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        return time.time() - days * 86400

    def refresh(self):
        since = self._since()
        self._events = self.app.db.query(since=since, limit=200000)
        stats = self.app.db.stats(reports.day_key(since))
        s = reports.summarize(self._events, stats)
        self._summary = s
        L = self.kpi_labels
        L["total"].setText(str(s["total"]))
        L["critical"].setText(str(s["by_severity"].get("critical", 0)))
        L["compliance"].setText(f"{s['ppe_compliance']:.1%}" if s["ppe_compliance"] is not None else "-")
        L["open"].setText(str(s["status"].get("new", 0)))
        L["precision"].setText(f"{s['alarm_precision']:.0%}" if s["alarm_precision"] is not None else "-")
        L["hours"].setText(f"{s['person_hours']:.1f}")
        L["suppressed"].setText(str(s["suppressed"]))
        self.ch_cat.set_items([(c[:6], s["by_category"].get(c, 0), CAT_COL[c]) for c in CATEGORIES])
        self.ch_hour.set_items([(f"{h:02d}", s["by_hour"].get(h, 0), "#3b82f6") for h in range(24)])
        days = sorted(s["daily_compliance"])[-31:]
        self.ch_day.set_items([(d[5:], s["daily_compliance"][d] * 100, "#22c55e") for d in days], "{:.0f}%")
        rows = s["by_type"].most_common()
        self.tbl.setRowCount(len(rows))
        for r, (t, n) in enumerate(rows):
            meta = EVENT_TYPES.get(t, (t, "", ""))
            for c, v in enumerate((meta[0], str(n), meta[2])):
                self.tbl.setItem(r, c, QTableWidgetItem(v))
        zrows = s["by_zone"].most_common()
        self.tbl_zone.setRowCount(len(zrows))
        for r, (z, n) in enumerate(zrows):
            self.tbl_zone.setItem(r, 0, QTableWidgetItem(z))
            self.tbl_zone.setItem(r, 1, QTableWidgetItem(str(n)))

    def _target(self, suffix: str, filt: str) -> Path | None:
        name = f"PlantGuard-report-{time.strftime('%Y%m%d')}{suffix}"
        path, _ = QFileDialog.getSaveFileName(self, "Save report", name, filt)
        if not path or self.win.locked:       # the app may have locked while the file dialog was open
            return None
        problem = network_path_problem(path)
        if problem:
            QMessageBox.warning(self, "Export", problem)
            return None
        return Path(path)

    def _csv(self):
        p = self._target(".csv", "CSV (*.csv)")
        if not p:
            return
        try:
            p.write_text(reports.to_csv(self._events), encoding="utf-8-sig")
        except OSError as e:
            QMessageBox.warning(self, "Export", f"Could not save the report: {e}")
            return
        self.app.audit.append("report_exported", kind="csv", events=len(self._events))
        QMessageBox.information(self, "Report", f"Saved {p.name}.")

    def _pdf(self):
        p = self._target(".pdf", "PDF (*.pdf)")
        if not p:
            return
        period = PERIODS[self.cb.currentIndex()][0]
        html = reports.to_html(f"PlantGuard safety report - {self.app.s['camera_name']}", period,
                               self._summary, self._events)
        writer = QPdfWriter(str(p))
        writer.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
                                         QMarginsF(40, 40, 40, 40)))
        doc = QTextDocument()
        doc.setHtml(html)
        (getattr(doc, "print_", None) or getattr(doc, "print"))(writer)
        self.app.audit.append("report_exported", kind="pdf", events=len(self._events))
        QMessageBox.information(self, "Report", f"Saved {p.name}.")
