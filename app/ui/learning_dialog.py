"""What PlantGuard has learned from operator feedback - review, forget, unmute."""
from __future__ import annotations

import time
from html import escape as esc

from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QHeaderView, QLabel, QMessageBox,
                               QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout)

from ..engine.rules import label


class LearningDialog(QDialog):
    def __init__(self, app_state, parent=None):
        super().__init__(parent)
        self.app = app_state
        self.setWindowTitle("Learned false-alarm patterns")
        self.resize(820, 520)
        lay = QVBoxLayout(self)
        intro = QLabel(
            "Every <b>False alarm</b> you mark teaches PlantGuard what that false alarm looks like and where it "
            "happens. A new alert of the same rule, at the same place, that looks the same is "
            "<b>auto-suppressed</b> (kept in Alerts, greyed, no siren). Critical rules (fire, man-down, under "
            "load, vehicle proximity …) are never silenced - they are only downgraded to <b>Check</b> (no siren). "
            "<b>Real alarm</b> patterns win over false ones, so marking a real event keeps similar events alarming.")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.tbl = QTableWidget(0, 6)
        self.tbl.setHorizontalHeaderLabels(["Rule", "Zone", "Learned as", "Samples", "Suppressed so far", "Last taught"])
        self.tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        lay.addWidget(self.tbl, 1)
        self.lbl_tune = QLabel("")
        self.lbl_tune.setWordWrap(True)
        lay.addWidget(self.lbl_tune)
        self.lbl_mutes = QLabel("")
        self.lbl_mutes.setWordWrap(True)
        lay.addWidget(self.lbl_mutes)
        row = QHBoxLayout()
        b_forget = QPushButton("Forget selected")
        b_forget.clicked.connect(self._forget)
        b_clear = QPushButton("Forget everything…")
        b_clear.clicked.connect(self._clear)
        b_unmute = QPushButton("Remove all mutes")
        b_unmute.clicked.connect(self._unmute)
        for b in (b_forget, b_clear, b_unmute):
            row.addWidget(b)
        row.addStretch()
        lay.addLayout(row)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self._rows = []
        self.refresh()

    def refresh(self):
        L = self.app.learning
        zones = {z.id: z.name for z in self.app.zones.zones}
        self._rows = L.summary()
        self.tbl.setRowCount(len(self._rows))
        for r, row in enumerate(self._rows):
            vals = [label(row["type"]), zones.get(row["zone_id"], row["zone_id"] or "(whole view)"),
                    "False alarm" if row["label"] == "false" else "Real alarm", str(row["count"]),
                    str(row["hits"]) if row["label"] == "false" else "-",
                    time.strftime("%Y-%m-%d %H:%M", time.localtime(row["last"]))]
            for c, v in enumerate(vals):
                self.tbl.setItem(r, c, QTableWidgetItem(v))
        tune = self.app.events.tuner.table()
        if tune:
            parts = [f"{esc(label(t))} / {esc(zones.get(z, z or 'whole view'))}: +{hold:.0f} s hold, +{conf:.2f} confidence "
                     f"({fa} false, {tp} confirmed in 30 days)" for t, z, fa, tp, hold, conf in tune[:8]]
            self.lbl_tune.setText("<b>Adaptive sensitivity</b> (automatic, relaxes again when you confirm real "
                                  "alarms):<br>" + "<br>".join(parts))
        else:
            self.lbl_tune.setText("<b>Adaptive sensitivity:</b> no rule needs extra evidence at the moment.")
        mutes = L.active_mutes()
        if mutes:
            self.lbl_mutes.setText("<b>Muted:</b> " + ", ".join(
                f"{esc(label(m.type))} in {esc(zones.get(m.zone_id, m.zone_id or 'whole view'))} until "
                f"{time.strftime('%H:%M', time.localtime(m.until))}" for m in mutes))
        else:
            self.lbl_mutes.setText("<b>Muted:</b> nothing")

    def _forget(self):
        rows = {i.row() for i in self.tbl.selectionModel().selectedRows()}
        ids = set()
        for r in rows:
            if 0 <= r < len(self._rows):
                ids |= self._rows[r]["ids"]
        if ids:
            self.app.learning.forget(ids)
            self.app.audit.append("learning_forgotten", samples=len(ids))
            self.refresh()

    def _clear(self):
        if QMessageBox.question(self, "Forget everything",
                                "Forget all learned false-alarm and real-alarm patterns and remove all mutes?") \
                == QMessageBox.StandardButton.Yes:
            self.app.learning.clear()
            self.app.audit.append("learning_cleared")
            self.refresh()

    def _unmute(self):
        self.app.learning.unmute_all()
        self.app.audit.append("rules_unmuted")
        self.refresh()
