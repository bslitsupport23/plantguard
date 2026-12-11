# Security review - libraries, core logic, build (December 2026)

This review covered three things:

- every third-party library bundled in the exe;
- the core logic: guard, LAN policy, firewall, vault, audit, events, learning, evidence and UI;
- the CI/build pipeline.

It is a static review. The changes are verified by the CI test-suite and build, not by a field test. The design itself is described in [SECURITY-MODEL.md](SECURITY-MODEL.md).

## 1. Libraries (`requirements.txt`)

| Component | What it does here | Main risk | Mitigation now in place |
|---|---|---|---|
| **opencv-python** (bundled FFmpeg libavformat/libavcodec) | RTSP / file decoding, image ops | Parses untrusted network video **in-process**: a malicious stream from a compromised camera could hit an FFmpeg CVE | Only private-LAN `rtsp://` URLs (`lan.parse_rtsp`, which rejects control characters, non-ASCII, quotes and backslash). `protocol_whitelist;rtsp,rtp,tcp,udp`. `allowed_media_types;video` (audio/data tracks are never demuxed). TCP transport by default. The firewall rule limits the decoder to camera IP and ports. Native versions are recorded in every build (`native-components.txt`) for CVE checks |
| **imageio-ffmpeg** (`ffmpeg.exe`, GPLv3 build) | Encrypting clip encoder (separate process) | Binary swap, licence compliance | Bundled binary only, hash-checked against the original and locked read-only while running. Kill-on-close job object. Licence text and source offer ship in `THIRD-PARTY-NOTICES.txt` |
| **onnxruntime-directml** | Model inference | Malicious model files; ETW telemetry on Windows | Models are SHA-256-pinned twice (download in CI, load on the PC). The manifest must be hashed. Manifest paths are confined to the model folder. `ort.disable_telemetry_events()` is called at load |
| **PySide6 / Qt** | UI | RichText labels fetch `<img src=\\host\share>`, which leaks NTLM and opens an SMB connection outside the allow-list | All user/file-controlled text is `html.escape`d in Alerts, Live and Learning. Plain-text widgets are used elsewhere |
| **cryptography** (OpenSSL) | AES-256-GCM for every file | OpenSSL CVEs | Wheels only. pip-audit on every build, and tagged releases fail on fixable advisories. The OpenSSL version is recorded per build |
| **numpy, pyserial, cffi, shiboken6** | Support | Low | Covered by pip-audit |

Build/supply chain:

- GitHub Actions are pinned to commit SHAs.
- The build job has `contents: read` only, and `persist-credentials: false`.
- Installs are wheels only (`--only-binary=:all:`, so no `setup.py` runs).
- PyInstaller and pip-audit versions are pinned.
- A separate release job with write permission runs no build code.
- Model downloads are rejected unless their SHA-256 matches `PINNED`.
- YuNet comes from a fixed opencv_zoo commit.
- A tagged release fails without the detector and pose models.

## 2. Core logic - findings fixed in this round

| ID | Finding | Fix |
|---|---|---|
| H1 | Firewall rule was host-only; the decoder could reach any port on the camera | Port allow-list in the guard and in the firewall (complement-range block rules); `firewall.matches` checks hosts **and** ports |
| H2 | Vault state could be rolled back by deleting the HKCU counter | `counter_ok` flag in the state: a vanished counter after it was once written triggers `StateMissing`. Test vaults use their own counter |
| H3 | FFmpeg sockets are invisible to the Python guard | New **strict network mode** (`require_firewall_for_rtsp`): the camera is not opened until the firewall rule matches |
| H4 | Deleting `vault.key` gave a fresh vault and a fresh PIN silently | If evidence, audit or state data exist, a new vault needs a typed `NEW VAULT`, and a permanent warning is stored in the new vault. The recovery-key check also looks at the custom evidence folder |
| M1 | A hot-process zone hid fire even outside its schedule | Exclusion uses `zone.active_now()` |
| M2 | Muting a critical rule dropped critical alarms; the siren silence was unaudited | Critical events in a muted rule are recorded as "Check". Critical mutes are capped at 1 h, and the UI says so. Siren silence is audited, and a new critical event re-arms it |
| M3 | Deleting events left too little evidence in the audit log; the storage cap could delete fresh critical evidence first | `event_deleted` records reason, type, severity, time and status. The storage cap deletes critical events younger than 30 days last |
| M6 | Models in user-writable `DATA_DIR\models` were trusted by the exe; YuNet was unverified; manifest paths unchecked | The exe trusts only bundled models. YuNet goes through `verified_model_file`. `..`, absolute and drive paths are refused |
| M7 | HTML/UNC injection through zone names, comments, URLs and error texts | `html.escape` everywhere RichText is used |
| M8 | Clip exported unblurred while "blur faces" was on | Explicit confirmation; `clip_exported_unblurred` is audited |
| M10 | A replayed file could be mistaken for the live camera | Source shows `REPLAY - NOT LIVE` |
| L2 | `settings_changed` only listed key names | Old -> new values are logged (URL redacted, no credentials) |
| L3 | Secure delete followed links | Symlinks, junctions and hard links are only unlinked, never overwritten |
| L6 | CSV formula injection (`=HYPERLINK`, `=WEBSERVICE`) | Cells starting with `= + - @ TAB CR` are prefixed with `'` |
| L7 | `socket()` with family -1 bypassed the family check | -1 is treated as AF_INET |
| - | Shared clip orphaned on disk after deletes; storage cap over-counted freed space | The clip is removed with the last event that uses it; only bytes really removed are counted |

## 3. Residual risks (accepted or for later)

1. **In-process FFmpeg parsing** of the camera stream. A decoder CVE plus a compromised camera could mean code execution as the user. Keep opencv-python updated (see `native-components.txt`). A separate decoder process would be the long-term fix.
2. **No hashed lock file.** Versions are pinned, but `pip install --require-hashes` is not used yet. `build-dependencies.txt` records what was built.
3. **DLL search order.** Install the exe in a folder normal users cannot write to (e.g. `C:\Program Files\PlantGuard`), not on the Desktop or in Downloads.
4. **One PIN, no admin/operator split.** Anyone with the PIN can mute, delete, export and change settings. All of it is audited.
5. **Audit log continues after a detected break** (a warning is stored). There is no external log shipping, by design (offline).
6. **Encrypted data files are not anchored in the vault state.** Replacing `events.pgdb` / `zones.pgz` / `learning.pgl` with an older copy of the same vault is not detected (the AEAD stops modification, not rollback).
7. **Strict network mode is off by default.** Turning it on needs administrator rights once, for the firewall rule. Recommended for production.
8. Modbus relay replies are not validated, and the external-player fallback, `settings.json` replay and screen-capture blocking (off by default) remain as documented in SECURITY-MODEL.md.

## 4. Functional findings from the documentation pass (not security)

- *Fixed:* most PPE "missing" rules could not fire. Changes:
  - every item now has a negative class, appended to `training/ppe_classes.txt` so old label indices keep their numbers;
  - for positive-only models, a missing item is inferred when it is not seen on a clearly visible person (`ppe_infer_missing`);
  - the zone editor shows, for each ticked item, whether it is detected directly, inferred, or never checked.
- PPE findings outside any zone share one cooldown key: a second person without a helmet within 120 s of the first gets no separate alert (the first alert is still open).
- `signal_lost` is raised only when `detect_camera_health` is on.
- The hardware-encoder probe is unused (clips always use libx264).
- `APP_VERSION` is still 1.0.0.
- Adding a comment writes an `event_<status>` audit entry.
