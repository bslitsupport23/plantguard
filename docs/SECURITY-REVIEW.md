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
- YOLOX and RTMPose downloads are rejected unless their SHA-256 matches `PINNED`. **YuNet is not hash-pinned yet** (fixed commit only); its hash is printed in the build log.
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
2. **No lock file.** `requirements.txt` has only lower bounds (security floors), so every CI run installs the newest release of each library and its dependencies. `pip install --require-hashes` is not used. `build-dependencies.txt` records exactly what each build contained - compare it between releases.
3. **DLL search order.** Install the exe in a folder normal users cannot write to (e.g. `C:\Program Files\PlantGuard`), not on the Desktop or in Downloads.
4. **One PIN, no admin/operator split.** Anyone with the PIN can mute, delete, export and change settings. All of it is audited.
5. **Audit log continues after a detected break** (a warning is stored). There is no external log shipping, by design (offline).
6. **Encrypted data files are not anchored in the vault state.** Replacing `events.pgdb` / `zones.pgz` / `learning.pgl` with an older copy of the same vault is not detected (the AEAD stops modification, not rollback).
7. **Strict network mode is off by default.** Turning it on needs administrator rights once, for the firewall rule. Recommended for production.
8. The external-player fallback, `settings.json` replay and screen-capture blocking (off by default) remain as documented in SECURITY-MODEL.md.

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

## 5. Full self-review round (v2.2.x) - fixed

A second pass over every module (engine, events/data, UI, security). A file-by-file guide for human reviewers is in [REVIEW-GUIDE.md](REVIEW-GUIDE.md).

**Security**
- `guard`: the one-shot "open a URL" carve-out was removed completely (`allow_one_url_open`, `open_url_in_browser`). A LAN host with no port list is denied (fail-closed).
- `lan.parse_rtsp`: rejects `#` anywhere and `@` in the host part.
- `firewall.add_rules`: validates the remote list, deletes old rule pairs first, and reports success only if every requested rule exists afterwards. The Security tab only adds the bundled ffmpeg (inside `BIN_DIR`) to the rule.
- `vault`: a non-bytes registry value is treated as missing; the lockout timer is capped; a failed rollback-counter update is stored as a warning; a broken recovery file can no longer crash the reader.
- `shred`: after opening, the file identity (inode/device/link count) is compared with the earlier check, so a path swapped for a link is never overwritten.
- `crypto`: with `allow_truncated`, a torn chunk length ends the file instead of raising.
- Recovery-key export needs the current PIN and refuses network paths. A missing security state can start a new empty vault (typed `NEW VAULT`) instead of being a dead end.
- Rich-text escaping added to the zone-delete, mute and event-delete dialogs.

**Detection / events**
- Clock jumping backwards (NTP, manual change) resets tracker, rule timers and fire/smoke votes; cooldowns tolerate it.
- Fire detection is held back while the camera is covered, blurred, or glaring for 10 s or more.
- The confidence gate no longer drops CRITICAL or inferred-PPE findings.
- Vehicle proximity: a person is skipped only when clearly inside (and above the bottom of) the vehicle box.
- Clip fps is measured from the buffer instead of assumed; a clip shared by a deleted event stays playable.
- Event creation: listeners (siren) run even if the database or audit write fails.
- Retention order is oldest first; `size_bytes` tolerates a vanishing file.
- Siren: a higher-severity alarm interrupts a lower one instead of being lost. Modbus replies are checked. The relay retries the OFF command and is safe after close.
- Zone files: bad zones are skipped on load and rejected on import; `start == end` active hours means all day.
- The RTSP source reconnects after 10 s without a frame, not only after 25 failed reads.

**UI**
- Alerts tab: the selected row and the buttons can no longer point at different events; export failures are reported and always audited.
- Locking without a tray icon minimises the window (it used to hide it with no way back).
- Tray menu is parented (no garbage collection). The default player opens only once.
- Zones / CSV exports report errors and success; zone export warns that the file is not encrypted.
- Security tab keeps the audit-verify result instead of overwriting it.

**Still residual** (see section 3 as well): a fall can break the person track; IR switching can still trigger flicker-fire; compliance uses nominal frame time; native file dialogs and long blocking calls on the UI thread; YuNet face-model hash is not pinned in the manifest; camera IPs appear in `app.log`; firewall "Enabled" check only verifies the rules exist (netsh output is localised).

## 6. Third round - independent deep review (v2.3.0)

Four fresh reviewers (engine, events/startup/tests, security/build, UI) read the code without the earlier conclusions. Every finding below was checked against the code before it was fixed. Regression tests: `tests/test_review_round3.py`.

**Found by checking the tests against the code**
- `test_manager_applies_extra_hold` would have failed. The confidence-gate exemption for inferred PPE matched the magic value 0.5, so any finding with a confidence of exactly 0.5 skipped the gate. Now `Finding.inferred` is an explicit flag, set only when every negative observation came from absence inference.

**Detection**
- A second **man-down / vehicle near-miss** outside any zone was blocked for the whole cooldown, because the zone key `man_down:` covered the whole view. Critical findings outside zones now de-duplicate per person only.
- **Zone parameters** are type-checked and clamped (`zones.clean_params`, `PARAM_RANGES`). One text or NaN value in an imported file used to raise on every frame and stop all detection, or silently disable a rule. The editor uses the same ranges (0-1 for fractions, no negative durations).
- **Engine thread can no longer die silently.** The whole frame loop is guarded. After 20 failures in a row an `engine_fault` alarm is raised, and the status bar shows "AI FAULT".
- Clock set back: the rule GC timer, the lone-worker memory, line crossings and the glare timer are reset too.
- Tripwire, counting gate and crowding use confirmed tracks only (as documented).
- RTSP reconnect: a stale "last frame" time from the previous connection no longer causes an instant reconnect loop.

**Events, alarm, startup**
- **Storage cap:** only files of known events are counted. Files of an older vault used to make every hourly run shred *all* current evidence.
- Deleting an event while its clip is still recording: the clip job shreds the file when it finishes, instead of leaving it on disk forever.
- **Relay:** OFF always goes to the device that was switched ON, even if the relay settings were changed meanwhile. A failed OFF is retried every 30 s for an hour.
- **Startup errors** show a message ("safety monitoring is NOT running") instead of the process ending silently. A database that decrypts but is not valid is set aside like a damaged one. A locked file is *not* treated as damaged, because starting empty would overwrite it.
- Shutdown: each step runs on its own. A playing clip is released before the temp folder is wiped. Partial plaintext from a failed export is shredded, not just unlinked.
- Settings are type-checked on load and update (`config._coerce`). A wrong type keeps the default for that key only.
- `APP_VERSION` is now 2.3.0 (it was still 1.0.0).

**Security**
- **Zone import error text** contained the zone name from the file inside an AutoText message box. A name like `<img src=file://host/...>` could make Qt open an SMB/WebDAV connection that no PlantGuard control can block. The message no longer contains file text, and it is escaped.
- "Verify all evidence" now checks clips strictly. A clip whose end was cut off is reported as INCOMPLETE instead of "unmodified".
- `TrustedFFmpeg.popen/run` refuse any input without the local-only protocol whitelist (the docstring promised it; now the code enforces it).
- Recovery files with weakened scrypt parameters are refused.
- Restoring from a recovery key while old data exists now stores the same permanent warning as creating a new vault.
- Zone import and the replay video file refuse network paths (mapped drives and UNC paths).

**UI**
- **Lock privacy cover.** The tabs are hidden while locked. Without a tray icon, the window used to show live video behind the PIN prompt when restored from the taskbar.
- Work that was waiting in a native file dialog when the app locked (export, import, report, recovery-key save) is cancelled, not carried out over the locked window.
- The camera scan no longer saves index 0 when no camera is found. The Live tab does no work while minimised.

**Still residual after this round** (accepted, documented in SECURITY-MODEL.md section "Residual risks")
- DNS lookups by native code are not blocked by the per-program firewall rule. The plant PC should have no DNS server configured.
- Asyncio-based sockets might bypass the Python guard (PlantGuard does not use asyncio).
- Rolling back state, audit log and registry counter together is not detected.
- Model and ffmpeg hashes are checked against files in the same writable unpack folder. Code signing is recommended.
- No dependency lock file; YuNet is not hash-pinned.
- Strict network mode is still off by default, because it needs administrator rights once.
- Security-relevant settings in the Security tab (auto-lock 0, capture block off) need no PIN re-entry. Silencing the siren from the tray works while locked (audited).
- Long blocking calls on the UI thread (UAC/netsh, camera scan, audit verify, a 1 s relay test), and dialogs that are never freed.
- Man-down cannot fire with the HOG fallback (no detector model). This is documented in DETECTIONS.md.
- Clip jobs still encoding 30 s after shutdown starts are killed, so their clip is lost.
