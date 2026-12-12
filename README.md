# PlantGuard 2.3: offline AI safety surveillance for steel plants

PlantGuard is a single Windows `.exe`. It watches a camera (a USB webcam, or an IP CCTV camera on the plant LAN over RTSP) and detects safety violations, fire and hazards in real time. **All analysis runs on the PC.** The only network connection the app may open is to the configured camera's private LAN IP address. There is no cloud, no internet, no DNS and no telemetry. Evidence is encrypted with AES-256.

## What it detects

| Category | Detections |
|---|---|
| **PPE** (each zone can require its own set) | No helmet, no high-vis vest, no goggles, no face shield, no gloves, no mask / respirator, no ear protection, **no aluminised fire suit in hot areas**, **no harness at height**, no safety shoes |
| **Fire & heat** | Flame, smoke, **molten metal / hot material outside the hot zone**, abnormal dust / fume / steam emission, thermal hot-spot (needs a thermal camera) |
| **Zones** | Restricted-area intrusion (can follow a schedule), danger zone (rolls, machines, only while they move), **person under a suspended load / in the crane path**, person on or near a conveyor, crossing a guard rail or barricade, crowding, lone worker, loitering, entry / exit counting |
| **Behaviour** | **Man-down / fall**, SOS (both hands raised), mobile-phone use and smoking in no-smoking areas (gas, oxygen, coal, fuel), running |
| **Vehicles** | **Person too close to a moving forklift / loader / truck**, vehicle in a pedestrian walkway, pedestrian in a vehicle lane, over-speed (after calibration), wrong-way driving, parking in an emergency lane |
| **Housekeeping & process** | Emergency exit, extinguisher or hydrant blocked (by material or a spill), fire extinguisher missing or moved, unattended object, conveyor stopped or jammed |
| **Camera health** | Covered or sprayed, out of focus, moved, too dark, glare, signal lost |

Every alert has an encrypted snapshot, an encrypted clip (8 s before the alert to 7 s after), a severity, and an entry in the tamper-evident audit log. Alerts are raised through local outputs only: a banner on screen, a siren on the PC, a Windows notification, and an optional hooter or beacon relay (USB-serial, or a Modbus-TCP IO module on the LAN).

**Reports:** PPE compliance %, events by category, hour, zone and day, and the share of reviewed alarms that were confirmed. Reports export to CSV and PDF, and are generated on the PC.

## AI models (permissive licences only, no AGPL)

| Model | Bundled | Without it |
|---|---|---|
| YOLOX-s (Apache-2.0): people, vehicles, phones, bags | automatically at build | OpenCV HOG (detects people only) |
| RTMPose-m (Apache-2.0): body keypoints | automatically at build | man-down is judged from the box shape; SOS, phone and smoking gestures are off |
| **PPE** (YOLOX fine-tuned) | when you add `custom_models/ppe.onnx` | **basic mode**: helmet and vest by colour analysis |
| **Fire / smoke** (YOLOX fine-tuned) | when you add `custom_models/fire.onnx` | colour and flicker analysis |


## False-alarm reduction (built in, all local)

PlantGuard learns from the safety officer, without any retraining or internet:

- **Learned false-alarm memory** - every *False alarm* stores a signature of that alert (rule, zone, position, colour + shape of the region). A new alert that matches a remembered false alarm is **auto-suppressed**: kept in Alerts (greyed, auditable), no siren, no pop-up. 3+ false alarms at one spot become a *learned ignore area* for that rule.
- **Real alarms win** - *Real alarm* is remembered too; if a new alert also looks like a confirmed real event it always alarms. Use it to undo a wrong suppression.
- **Critical rules are never silenced** - fire, smoke, molten metal, man-down, under load, vehicle proximity, conveyor, fire suit, harness, SOS are only downgraded to *Check* (listed, no siren).
- **Adaptive sensitivity** - a rule with many false alarms in a zone (last 30 days, minus 2 per confirmation) needs up to 8 s longer and up to +0.20 higher confidence there. It relaxes again when alarms are confirmed.
- **Mute** a rule in one zone for 15 min - 8 h (maintenance, permitted hot work).
- **Built-in filters** - no PPE / gesture / housekeeping alarms on a blurred, dark, glared or covered image; no colour PPE check on a night-IR (grey) image; no PPE verdict when the head is cut off by the image edge or the person is overlapped by another; "persons" that never move for 10 min (posters, dummies, hanging suits) are ignored for PPE and intrusion; colour-only "flame" on a worker or vehicle (orange suit, beacon, headlight) is ignored.
- Everything learned is stored encrypted (`learning.pgl`) and can be reviewed or forgotten in **Settings → False-alarm reduction → Learned patterns**. Every teach / mute is in the audit log.

Accuracy in a steel plant (glow, dust, aluminised suits, night shifts) is best after training on **your own camera frames**. The app collects these for you: marking an alert as a **False alarm**, or using **Missed event** on the Live tab, saves the frame encrypted for retraining. See [training/README.md](training/README.md).

## Hardware

For one camera, a normal i5 / i7 / Ryzen 5 office PC with 8 GB of RAM is enough (about 4–8 analyses per second on the CPU). Any DirectX 12 GPU (NVIDIA, AMD or Intel Arc) is used automatically through DirectML. Nothing needs to be installed.

## Get the exe

1. Push this folder to a GitHub repository.
2. **Actions → Build secure EXE**. The build fetches the models, runs the tests on Windows, and builds `PlantGuard.exe`.
3. Download the artifact: `PlantGuard.exe`, `SHA256SUMS.txt` and `build-dependencies.txt`.

## First run

1. Create the vault PIN, and **export the recovery key** to a USB stick that you keep offline.
2. **Settings → Camera**: choose USB, or RTSP with the camera's LAN IP. The user and password are stored encrypted.
3. **Zones & rules**: draw the zones (see Help, F1).
4. **Security → Add firewall rule**. After that, Windows blocks every address except the camera.

## Development

```
pip install -r requirements.txt
python tools/fetch_models.py        # one-time, needs internet (build server)
python -m unittest discover -s tests -t . -v
python main.py
```

You can test without a camera: in Settings → Source, choose *Replay a video file*.

## Documentation (for code reviewers)

| Read | What it covers |
|---|---|
| [docs/GOVT-DEPLOYMENT-CHECKLIST.md](docs/GOVT-DEPLOYMENT-CHECKLIST.md) | What to ensure before use in an Indian government / PSU office (DPDP, CERT-In, cameras, OSH Code, evidence, Rajbhasha) and the sign-off sheet |
| [docs/TECH-STACK.md](docs/TECH-STACK.md) | Libraries, models, security techniques, build; how the code was reviewed and what that review could not prove |
| [docs/REVIEW-GUIDE.md](docs/REVIEW-GUIDE.md) | Where every function is and what it does; review order, checklists, test plan |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Threads, frame pipeline, event path, startup/shutdown, data on disk |
| [docs/MODULES.md](docs/MODULES.md) | API of each module |
| [docs/DETECTIONS.md](docs/DETECTIONS.md) | Every alarm type: when it fires and its known false triggers |
| [docs/SETTINGS.md](docs/SETTINGS.md) | Every setting and its default |
| [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) | Offline guard, vault, PIN, audit log, firewall |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) | Review rounds: what was found, fixed and left as residual risk |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Run from source, tests, build, training custom models |
