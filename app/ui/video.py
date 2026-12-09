"""Video canvas with detection overlays (used by Live and Zones tabs)."""
from __future__ import annotations

import cv2
import numpy as np
from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QImage, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import QSizePolicy, QWidget

from ..engine.zones import KINDS, PPE_ITEMS

SKELETON = [(5, 7), (7, 9), (6, 8), (8, 10), (5, 6), (5, 11), (6, 12), (11, 12), (11, 13), (13, 15),
            (12, 14), (14, 16), (0, 5), (0, 6)]
SHORT = {"helmet": "H", "vest": "V", "goggles": "G", "face_shield": "FS", "gloves": "Gl", "mask": "M",
         "ear_protection": "E", "fire_suit": "Suit", "harness": "Hr", "safety_shoes": "Sh"}


def to_qimage(bgr: np.ndarray) -> QImage:
    rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
    h, w = rgb.shape[:2]
    return QImage(rgb.data, w, h, 3 * w, QImage.Format.Format_RGB888).copy()


class VideoCanvas(QWidget):
    clicked = Signal(float, float)        # normalised image coordinates
    double_clicked = Signal(float, float)
    moved = Signal(float, float)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumSize(480, 270)
        self.setMouseTracking(True)
        self.img: QImage | None = None
        self.result = None
        self.zones = []
        self.draft: list = []               # zone being drawn (normalised points)
        self.draft_color = "#ffffff"
        self.selected_zone = None
        self.show_tracks = True
        self.show_zones = True
        self.message = ""
        self.banner = ""
        self._rect = QRectF()

    # ------------------------------------------------------------ data
    def set_frame(self, bgr):
        self.img = to_qimage(bgr) if bgr is not None else None
        self.update()

    def image_rect(self) -> QRectF:
        if self.img is None:
            return QRectF(self.rect())
        iw, ih = self.img.width(), self.img.height()
        s = min(self.width() / iw, self.height() / ih)
        w, h = iw * s, ih * s
        return QRectF((self.width() - w) / 2, (self.height() - h) / 2, w, h)

    def _to_norm(self, pos) -> tuple[float, float] | None:
        r = self._rect
        if r.width() <= 0 or not r.contains(pos):
            return None
        return (pos.x() - r.x()) / r.width(), (pos.y() - r.y()) / r.height()

    # ------------------------------------------------------------ mouse
    def mousePressEvent(self, e):
        p = self._to_norm(e.position())
        if p and e.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(*p)

    def mouseDoubleClickEvent(self, e):
        p = self._to_norm(e.position())
        if p:
            self.double_clicked.emit(*p)

    def mouseMoveEvent(self, e):
        p = self._to_norm(e.position())
        if p:
            self.moved.emit(*p)

    # ------------------------------------------------------------ paint
    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor("#0b0d10"))
        self._rect = r = self.image_rect()
        if self.img is None:
            p.setPen(QColor("#9aa4b2"))
            p.setFont(QFont("Segoe UI", 12))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.message or "Waiting for camera…")
            p.end()
            return
        p.drawImage(r, self.img)
        sx, sy = r.width(), r.height()
        iw, ih = self.img.width(), self.img.height()

        def N(x, y):           # normalised -> widget
            return QPointF(r.x() + x * sx, r.y() + y * sy)

        res = self.result
        rw = res.shape[1] if res and res.shape[1] else iw
        rh = res.shape[0] if res and res.shape[0] else ih

        def P(x, y):           # result pixels -> widget
            return QPointF(r.x() + x / rw * sx, r.y() + y / rh * sy)

        # zones
        if self.show_zones:
            for z in self.zones:
                col = QColor(KINDS.get(z.kind, {}).get("color", "#ffffff"))
                pen = QPen(col, 3 if z is self.selected_zone else 2)
                if not z.enabled:
                    pen.setStyle(Qt.PenStyle.DashLine)
                p.setPen(pen)
                pts = [N(x, y) for x, y in z.points]
                if z.is_line and len(pts) >= 2:
                    p.drawLine(pts[0], pts[1])
                    mid = (pts[0] + pts[1]) / 2
                    text = z.name
                    if res and z.id in res.counters:
                        c = res.counters[z.id]
                        text += f"  in {c['in']} / out {c['out']}"
                    p.drawText(mid + QPointF(6, -6), text)
                elif len(pts) >= 3:
                    fill = QColor(col)
                    fill.setAlpha(45 if z is not self.selected_zone else 80)
                    p.setBrush(QBrush(fill))
                    p.drawPolygon(QPolygonF(pts))
                    p.setBrush(Qt.BrushStyle.NoBrush)
                    occ = res.occupancy.get(z.id) if res else None
                    p.drawText(pts[0] + QPointF(4, 14), z.name + (f"  ({occ})" if occ else ""))
        # draft
        if self.draft:
            p.setPen(QPen(QColor(self.draft_color), 2, Qt.PenStyle.DashLine))
            pts = [N(x, y) for x, y in self.draft]
            for a, b in zip(pts, pts[1:]):
                p.drawLine(a, b)
            p.setBrush(QColor(self.draft_color))
            for q in pts:
                p.drawEllipse(q, 4, 4)
            p.setBrush(Qt.BrushStyle.NoBrush)

        if res is not None and self.show_tracks:
            # fire / smoke / hot spot
            for f in res.fire:
                col = {"fire": "#ff3b30", "smoke": "#a0a0a0", "hot_spot": "#ffcc00"}.get(f.kind, "#ff3b30")
                p.setPen(QPen(QColor(col), 3))
                a, b = P(f.box[0], f.box[1]), P(f.box[2], f.box[3])
                p.drawRect(QRectF(a, b))
                p.drawText(a + QPointF(2, -4), f"{f.kind.upper()} {f.score:.0%}")
            # tracks
            p.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            for t in res.tracks:
                if t.cls == "person":
                    bad = t.violating or any(v is False for v in t.ppe.values())
                    unknown = not t.ppe or any(v is None for v in t.ppe.values())
                    col = QColor("#ff3b30") if bad else (QColor("#ffb020") if unknown else QColor("#22c55e"))
                else:
                    col = QColor("#38bdf8")
                p.setPen(QPen(col, 2))
                a, b = P(t.box[0], t.box[1]), P(t.box[2], t.box[3])
                p.drawRect(QRectF(a, b))
                tag = f"#{t.id}" if t.cls == "person" else f"{t.cls} #{t.id}"
                for item, v in t.ppe.items():
                    tag += f"  {SHORT.get(item, item)}{'✓' if v else ('✗' if v is False else '?')}"
                fm = p.fontMetrics()
                tw = fm.horizontalAdvance(tag) + 8
                p.fillRect(QRectF(a.x(), a.y() - 18, tw, 18), col)
                p.setPen(QColor("black"))
                p.drawText(QPointF(a.x() + 4, a.y() - 5), tag)
                if t.kp is not None:
                    p.setPen(QPen(QColor("#e879f9"), 2))
                    kp = t.kp
                    for i, j in SKELETON:
                        if kp[i, 2] > 0.3 and kp[j, 2] > 0.3:
                            p.drawLine(P(float(kp[i, 0]), float(kp[i, 1])), P(float(kp[j, 0]), float(kp[j, 1])))
        if self.banner:
            p.fillRect(QRectF(r.x(), r.y(), r.width(), 40), QColor(200, 0, 0, 210))
            p.setPen(QColor("white"))
            p.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
            p.drawText(QRectF(r.x(), r.y(), r.width(), 40), Qt.AlignmentFlag.AlignCenter, self.banner)
        p.end()


def ppe_label(item: str) -> str:
    return PPE_ITEMS.get(item, item)
