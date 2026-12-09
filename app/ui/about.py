"""Splash screen, About dialog and built-in user guide."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPixmap
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QSplashScreen, QTextBrowser,
                               QVBoxLayout)

from .. import branding


def make_splash() -> QSplashScreen:
    w, h = 560, 300
    pm = QPixmap(w, h)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    g = QLinearGradient(0, 0, 0, h)
    g.setColorAt(0, QColor("#123f96"))
    g.setColorAt(1, QColor("#061e52"))
    p.fillRect(pm.rect(), g)
    icon = QPixmap(str(branding.ICON_PNG))
    if not icon.isNull():
        p.drawPixmap(36, 70, icon.scaled(128, 128, Qt.AspectRatioMode.KeepAspectRatio,
                                         Qt.TransformationMode.SmoothTransformation))
    p.setPen(QColor("white"))
    f = QFont("Segoe UI", 24, QFont.Weight.Bold)
    p.setFont(f)
    p.drawText(190, 115, branding.PRODUCT)
    p.setFont(QFont("Segoe UI", 11))
    p.setPen(QColor("#c9d8f5"))
    p.drawText(192, 145, branding.PUBLISHER)
    p.drawText(192, 170, branding.version_line())
    p.setPen(QColor("#8fb0e8"))
    p.setFont(QFont("Segoe UI", 9))
    p.drawText(192, 205, "🔒  Encrypted · 100% offline · on-device transcription")
    p.end()
    s = QSplashScreen(pm, Qt.WindowType.WindowStaysOnTopHint)
    s.setFont(QFont("Segoe UI", 9))
    return s


def splash_message(splash, text: str):
    if splash is not None:
        splash.showMessage("   " + text, Qt.AlignmentFlag.AlignBottom | Qt.AlignmentFlag.AlignLeft, QColor("#c9d8f5"))


class AboutDialog(QDialog):
    def __init__(self, app_state, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"About {branding.PRODUCT}")
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(QPixmap(str(branding.ICON_PNG)).scaled(88, 88, Qt.AspectRatioMode.KeepAspectRatio,
                                                            Qt.TransformationMode.SmoothTransformation))
        top.addWidget(ic)
        a = app_state
        eng = a.engine
        txt = QLabel(
            f"<h2 style='margin:0'>{branding.PRODUCT}</h2>"
            f"<div>{branding.PUBLISHER}</div>"
            f"<div style='color:#888'>{branding.version_line()}"
            f"{' · built ' + branding.BUILD_DATE if branding.BUILD_DATE else ''}</div><br>"
            f"<b>Vault fingerprint:</b> {a.vault.fingerprint}<br>"
            f"<b>Detector:</b> {eng.mode.get('detector', '-')} · <b>PPE:</b> {eng.mode.get('ppe', '-')}<br>"
            f"<b>Fire:</b> {eng.mode.get('fire', '-')} · <b>Pose:</b> {eng.mode.get('pose', '-')}<br>"
            f"<b>Inference:</b> {eng.mode.get('device', '-')} · <b>Clip encoder:</b> libx264<br>"
            f"<b>Events stored:</b> {len(a.db.query(limit=1000000))} · <b>Evidence folder:</b> {a.evidence.root}")
        txt.setWordWrap(True)
        txt.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        top.addWidget(txt, 1)
        lay.addLayout(top)
        info = QLabel(
            "<p>AI safety surveillance for steel plants. Every analysis runs on this PC; the only network "
            "connection allowed is to the configured camera on the plant LAN. Evidence is encrypted with AES-256.</p>"
            "<p style='color:#888'>Built with Python, Qt (PySide6, LGPL), OpenCV (Apache-2.0), ONNX Runtime (MIT), "
            "YOLOX (Apache-2.0), RTMPose / MMPose (Apache-2.0), FFmpeg (LGPL), cryptography (Apache-2.0/BSD).<br>"
            f"{branding.COPYRIGHT}</p>")
        info.setWordWrap(True)
        lay.addWidget(info)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(self.reject)
        bb.accepted.connect(self.accept)
        lay.addWidget(bb)


HELP_HTML = """
<h2>PlantGuard - user guide</h2>

<h3>1. How it works</h3>
<p>PlantGuard watches one camera (USB webcam or an IP camera on the plant LAN) and analyses every frame on this PC.
Nothing is sent anywhere. When a rule is broken you get a red banner, a siren (optional), a Windows notification and an
entry in <b>Alerts</b> with an encrypted snapshot and video clip. The app runs in the tray and starts with Windows.</p>

<h3>2. First setup (10 minutes)</h3>
<ol>
<li><b>Settings &rarr; Camera</b>: choose USB or RTSP. For RTSP enter the camera's LAN IP address, user and
password (stored encrypted).</li>
<li><b>Zones &amp; rules</b>: draw the areas of your shop floor. Typical setup for a melt shop camera:
 <ul><li><i>Hot process</i> around the furnace / ladle / tapping area (no false fire alarms there, suit + face shield
 required).</li>
 <li><i>Work area</i> over the floor (helmet + vest).</li>
 <li><i>Crane path</i> under the EOT crane, <i>Danger zone</i> around rolls / conveyors, <i>Vehicle lane</i> and
 <i>Pedestrian walkway</i>, <i>Keep clear</i> on emergency exits and in front of extinguishers.</li></ul></li>
<li><b>Security &rarr; Add firewall rule</b>: Windows then blocks every address except the camera.</li>
<li>Export the <b>recovery key</b> (Security tab) and keep it offline.</li>
</ol>

<h3>3. What is detected</h3>
<ul>
<li><b>PPE</b>: helmet, high-vis vest, goggles, face shield, gloves, mask, ear protection, fire suit, harness, shoes
(per zone). <i>Basic mode</i> (no trained PPE model): helmet + vest by colour analysis.</li>
<li><b>Fire</b>: flame, smoke, molten metal / hot material outside hot zones, dust &amp; fume emission, thermal
hot-spots (thermal camera).</li>
<li><b>Zones</b>: restricted-area intrusion, danger zones, under suspended load, conveyor, guard-rail / barricade
crossing, crowding, lone worker, loitering, entry/exit counting.</li>
<li><b>Behaviour</b>: man-down / fall, SOS (both hands raised), phone use and smoking in no-smoking zones, running.</li>
<li><b>Vehicles</b>: person too close to a moving forklift / truck, vehicle in walkway, pedestrian in vehicle lane,
over-speed (after calibration), wrong way, illegal parking.</li>
<li><b>Housekeeping</b>: blocked exits / extinguishers / walkways (material or spill), missing equipment, unattended
objects, conveyor stopped.</li>
<li><b>Camera</b>: covered, blurred, moved, too dark, glare, signal lost.</li>
</ul>

<h3>4. Reviewing alerts</h3>
<p><b>Real alarm</b> = real violation. <b>False alarm</b> = wrong detection. <b>PlantGuard learns from both</b>:
the next alert of the same rule, at the same place, that looks the same as a marked false alarm is
<b>auto-suppressed</b> (kept greyed in Alerts, no siren, no pop-up). Three false alarms at one spot make it a learned
ignore area for that rule. Critical rules (fire, man-down, under load, vehicle proximity, fire suit, harness) are never
silenced - they are only downgraded to <i>Check</i> (listed, no siren). If a suppression was wrong, open it and press
<b>Real alarm</b>: similar events alarm again. Rules with many false alarms in a zone also automatically need longer
and surer evidence (adaptive sensitivity, up to +8 s). <b>Mute…</b> silences one rule in one zone for a while
(maintenance, hot work). Review or forget everything learned in Settings → <i>False-alarm reduction</i>.
The false-alarm frame is also stored (encrypted) so the models can be retrained. <b>Missed event</b> on the Live tab stores a frame where something was not detected.
Export retraining frames from Settings when collecting data for a model update.</p>

<h3>5. Keyboard shortcuts</h3>
<table cellpadding='3'>
<tr><td><b>Ctrl+1..6</b></td><td>Switch section</td></tr>
<tr><td><b>Ctrl+L</b></td><td>Lock now (monitoring continues)</td></tr>
<tr><td><b>Enter / Esc</b></td><td>Finish / cancel drawing a zone</td></tr>
<tr><td><b>F1</b></td><td>This guide</td></tr>
</table>

<h3>6. Troubleshooting</h3>
<ul>
<li><b>Camera offline</b>: check the LAN cable / IP, user and password; try Transport = tcp.</li>
<li><b>Too many alarms</b>: raise the confidence, increase <i>PPE violation must last</i>, draw hot-process zones over
every glowing area, and <b>mark every false alarm</b> - PlantGuard stops repeating it. Use <i>Mute…</i> during
maintenance.</li>
<li><b>Slow</b>: lower <i>Analyses per second</i>, or use a PC with a GPU.</li>
<li>Anything else: <i>Support report</i> (sidebar) creates a zip with logs only - never evidence or keys.</li>
</ul>
"""


class HelpDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"{branding.PRODUCT} - Help")
        self.resize(760, 680)
        lay = QVBoxLayout(self)
        b = QTextBrowser()
        b.setOpenExternalLinks(False)
        b.setHtml(HELP_HTML)
        lay.addWidget(b)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
