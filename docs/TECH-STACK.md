# PlantGuard - what it is built with, and how it was reviewed

This page covers four things:
- every library, model, tool and technique PlantGuard uses;
- why each one was chosen;
- how the code was reviewed;
- what that review could **not** prove.

Read it before [REVIEW-GUIDE.md](REVIEW-GUIDE.md).

> **Hindi summary:** Ye page batata hai software kis cheez se bana hai (libraries, AI models, encryption, build), har cheez kyun li gayi, aur review kaise hua. Neeche "Review ki seema" section zaroor padhein. Static review aur automatic tests se saare bugs nahi pakde ja sakte. Plant mein lagane se pehle field test aur safety officer ka sign-off zaroori hai.

---

## 1. Runtime: what runs on the plant PC

Only `PlantGuard.exe` runs on the plant PC. Nothing is installed there. Python and all libraries are packed inside the exe by PyInstaller.

| Component | Version floor | Licence | What it does in PlantGuard | Where |
|---|---|---|---|---|
| Python | 3.11 | PSF | Language and runtime, bundled in the exe | - |
| PySide6 (Qt 6) | 6.7 | LGPL-3 (dynamically linked) | Whole UI: windows, tray, dialogs, video canvas, in-app clip playback (QtMultimedia), PDF reports (QPdfWriter) | `app/ui/*`, `main.py` |
| opencv-python | 4.9 | Apache-2.0 | Camera capture (USB via DirectShow/MSMF, RTSP via its bundled FFmpeg), image processing, HOG person fallback, Haar or YuNet face blur, JPEG encode | `app/sources.py`, `app/engine/*` |
| numpy | 1.26 | BSD | Arrays for frames and model outputs | engine |
| onnxruntime-directml | 1.17 | MIT | Runs the AI models on any DirectX 12 GPU (NVIDIA, AMD or Intel), or on the CPU | `app/engine/runtime.py` |
| cryptography | 43 | Apache-2.0 / BSD | AES-256-GCM and HKDF-SHA256 for the evidence vault | `app/security/crypto.py` |
| imageio-ffmpeg (ffmpeg.exe) | 0.5.1 | GPLv3 binary, run as a **separate process** | Encodes evidence clips (libx264). The copy is hash-checked before every use | `app/ffmpeg_util.py` |
| pyserial | 3.5 | BSD | Optional USB-serial relay board for hooter or beacon | `app/alarm.py` |
| Python standard library | - | PSF | See the next table | everywhere |

Standard-library modules that matter for review:

| Module | Used for | Where |
|---|---|---|
| `sys.addaudithook` | **Offline guard.** Every socket, DNS lookup, subprocess and `os.startfile` call is checked against an allow-list. Anything not on it is blocked | `app/security/guard.py` |
| `hashlib.scrypt` | PIN hash (n=2^15) and recovery-key passphrase (n=2^17) | `app/security/vault.py` |
| `hmac` | Settings signature, audit-log hash chain, constant-time compares | `config.py`, `security/audit.py` |
| `secrets` | All random keys, nonces and file ids | `security/*` |
| `ctypes` (Win32) | DPAPI (`CryptProtectData`), job object that kills child processes when the app exits, screen-capture block (`SetWindowDisplayAffinity`), elevation via `ShellExecuteW runas` | `app/security/winapi.py` |
| `winreg` | HKCU rollback counter (`StateGen`), autostart Run key | `vault.py`, `autostart.py` |
| `socket` | Modbus-TCP relay on the LAN only, allowed by the guard | `app/alarm.py` |
| `subprocess` | `netsh` (firewall), `icacls` (folder ACL), `whoami`, `ffmpeg.exe`. Each one is an allow-listed absolute path | security, ffmpeg_util |
| `csv`, `html` | Reports. Cells are escaped against formula injection; HTML is escaped everywhere | `app/reports.py` |
| `ipaddress` | RTSP host must be a private LAN IPv4 address | `app/security/lan.py` |

**No network library is used by the app.** There is no `requests`, no `urllib` and no telemetry. `urllib` appears only in `tools/fetch_models.py`, which runs on the GitHub build server and never on the plant PC.

## 2. AI models

All models are bundled in the exe and verified by SHA-256 before they load. The app never downloads anything.

| File | Model | Licence | Detects | Fallback if missing or the hash is wrong |
|---|---|---|---|---|
| `detector.onnx` | YOLOX-s, COCO | Apache-2.0 | Person, vehicles (car, truck, bus, motorcycle; forklift / loader / dumper only with a custom detector), phone, bag | OpenCV HOG person detector |
| `pose.onnx` | RTMPose-m body7, 17 keypoints | Apache-2.0 | Body pose, used for man-down / fall and posture | Box-shape man-down (aspect ratio) |
| `face_detection_yunet_2023mar.onnx` | YuNet (OpenCV Zoo) | MIT | Faces, **only** for blurring exported snapshots | Haar cascade (in OpenCV) |
| `ppe.onnx` *(optional)* | Your fine-tuned YOLOX | Your own (must be permissive) | Helmet, vest, gloves, boots, goggles, fire suit and their "no_" classes | Colour-based PPE heuristics |
| `fire.onnx` *(optional)* | Your fine-tuned YOLOX | Your own | Fire, flame, smoke | Colour + flicker fire, grey-motion smoke |

How they are trained: see [training/README.md](../training/README.md) and the "Add or train a custom model" section in [DEVELOPMENT.md](DEVELOPMENT.md). No AGPL model (for example Ultralytics YOLOv5/v8) is used.

Detection techniques that are not models:
- tracking: ByteTrack-style two-threshold IoU matching with constant-velocity prediction, `app/engine/tracker.py`;
- zones: polygons and lines, point-in-polygon, line-crossing direction, `app/engine/zones.py`;
- camera health checks for covered, blurred, glare and moved views: `app/engine/analytics.py`;
- false-alarm learning: feature buckets per rule, zone and appearance, `app/engine/learning.py`;
- adaptive confidence tuning: `AdaptiveTuner`.

## 3. Security techniques (summary; details in [SECURITY-MODEL.md](SECURITY-MODEL.md))

| Need | Technique |
|---|---|
| Nothing goes online | Python audit hook (`guard.py`) with LAN host and port allow-list, plus an optional Windows Firewall rule pair (`firewall.py`) that blocks native code too. RTSP hosts must be private IPv4 addresses (`lan.py`) |
| Evidence cannot be read if copied | AES-256-GCM streaming format "MRV1". Each file has its own key, wrapped by the master key. Every chunk is authenticated, and truncation and reordering are detected (`crypto.py`) |
| Master key protection | Windows DPAPI (bound to the Windows user) plus an exportable recovery key (scrypt + AES-GCM) |
| App access | PIN (scrypt), growing lockout, idle lock, lock on minimise, screen-capture block |
| Tamper evidence | HMAC hash-chained audit log, anchored in the vault state; HKCU counter against rolling the state file back |
| Secure delete | Header destroyed first (the file becomes undecryptable), then overwritten; links and hard links are never followed (`shred.py`) |
| Folder protection | `icacls` removes inherited access so that only the current user can read the data folder (`acl.py`) |
| Injection | HTML-escape of every user string in rich text; netsh argument validation; CSV formula prefix |

## 4. Build and CI

The build runs only on GitHub Actions (`windows-latest`). The file is `.github/workflows/build.yml`.

1. Actions are pinned to full commit SHAs. The job has read-only permissions, and `persist-credentials: false` is set.
2. `pip install --only-binary=:all:` installs wheels only, so no setup.py code runs.
3. `pip-audit` (`tools/audit_deps.py`) runs. Tagged releases fail on fixable advisories.
4. `tools/fetch_models.py` downloads the models. Each is hash-pinned and its licence is checked.
5. `compileall` and an import smoke test run (PyInstaller silently drops files that do not compile).
6. `tools/run_tests.py` runs the unit tests in `tests/`.
7. `build_app.py` uses PyInstaller to produce a one-file `PlantGuard.exe`.
8. The workflow writes `SHA256SUMS.txt`, `build-dependencies.txt`, `native-components.txt` and `THIRD-PARTY-NOTICES.txt`.
9. A separate release job attaches these files to the GitHub release for `v*` tags. It runs no build code and has write permission only for the release.

## 5. How this code was written and reviewed

The code was written with Claude, an AI assistant, working in this repository. The tools used were:

| Tool | Used for |
|---|---|
| File read and search (ripgrep) | Reading every module and tracing each call between files |
| Exact-string edits | Every code change. A change is never made by regex over many files, because backslashes in Windows paths get corrupted |
| Independent reviewer agents | Each review round started separate reviewers (engine, events/data, UI, security). They were given the code, not the earlier conclusions, so their reading is not biased by the previous one |
| Static checks before every commit | Scan for unbalanced quotes; scan for NUL bytes; check that removed APIs are not still referenced in code, tests or docs |
| GitHub Actions | The **only** place the code is actually compiled, imported and unit-tested |

Review rounds so far:
1. The first functional and security review, recorded in [SECURITY-REVIEW.md](SECURITY-REVIEW.md), sections 1-4.
2. A full self-review of all modules (section 5 of the same file) and the creation of [REVIEW-GUIDE.md](REVIEW-GUIDE.md).
3. A second independent deep review (section 6 of the same file): 4 fresh reviewers and a test-versus-code consistency check.

## 6. Review ki seema - what this review could NOT prove

Please read this before sign-off.

- **No local execution.** The development PC has no Python, so the code was not run there. It was checked by reading and by the CI tests. A green CI run means the modules import and the unit tests pass. It does **not** mean the UI behaves correctly on a real screen.
- **No live camera test.** The CI has no camera. RTSP reconnects, USB unplugging and real lighting (night, IR mode, furnace glare, steam) were not tested.
- **No model accuracy numbers.** The COCO models are general-purpose. PPE and fire accuracy depend on your fine-tuned models and your camera angles. Missed detections and false alarms must be measured on site.
- **No penetration test.** The security design was reviewed from the code. No external tester has attacked a running installation.
- **No hardware test of relays.** The serial and Modbus relay code checks replies, but it was not run against your hooter or beacon board.
- **A safety system needs a human sign-off.** PlantGuard is an *additional* safety layer. It does not replace gas detectors, fire alarms, interlocks, permits or supervisors. The plant's safety officer must approve it after the site acceptance test in [REVIEW-GUIDE.md § Test plan](REVIEW-GUIDE.md).

Recommended site acceptance (minimum):
1. Run for 7 days in "Check (no siren)" mode.
2. For each rule, stage at least 10 real cases (for example a helmet removed, a person in a restricted zone, a smoke pot or flame in a safe test, a person lying down). Record what was detected and what was missed.
3. Count false alarms per shift. Tune the zones and use "False alarm" feedback.
4. Pull the network cable and power off the camera: with camera-health checks on (the default), "Signal lost" must appear within about 10-20 s.
5. Check with `netstat -b`, or with Resource Monitor's Network tab, that PlantGuard.exe has connections only to the camera IP.
6. Restore from the recovery key on a second PC.
