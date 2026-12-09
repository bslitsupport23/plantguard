# PlantGuard 1.0: offline AI safety surveillance for steel plants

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
