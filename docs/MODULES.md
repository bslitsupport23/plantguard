# Module reference

Each section lists, for one module: its purpose, its key names, its invariants, and what it depends on. Modules listed under "Depends on" are inside `app/` unless they are marked third-party.

---

## `main.py` (entry point)

Wires the startup sequence and the shutdown sequence; see [ARCHITECTURE.md §5](ARCHITECTURE.md#5-startup-and-shutdown).

- `_open_vault(app)`: handles first run (create or restore), `KeyUnavailable` (restore, or start a new vault after the user types `NEW VAULT`), `StateMissing` (recovery key required, then `reset_state_with_master`), and PIN creation.
- `_confirm_recovery_matches(got)`: warns if the recovery key's fingerprint differs from `DEFAULT_RECORDINGS_DIR/.pgvault`.
- `main()`: single instance, splash, job object, ffmpeg, vault, audit, `AppState`, `MainWindow`, event loop, shutdown watchdog.
- Invariant: `guard.install()` is the very first statement, before any third-party import.
- Depends on: `security.guard`, `paths`, `instance`, `autostart`, `ffmpeg_util`, `security.*`, `app_state`, `ui`.

## `build_app.py`

- `write_build_info()`: writes `app/_build.py` (`BUILD_COMMIT`, `BUILD_DATE`, `BUILD_NUMBER` from the `GITHUB_*` env vars) and `version_info.txt` (Windows version resource; the version is `branding.VERSION` plus the run number).
- `main()`: runs PyInstaller with `--onefile --windowed`, adds `assets/` and (if present) `models/`, collects `imageio_ffmpeg` data, the `onnxruntime` binaries, `serial` and `cv2` data, and excludes tkinter, matplotlib, IPython, pytest and QtWebEngine.

---

## `app/paths.py`

Filesystem locations.

- `APP_NAME`, `APP_VERSION`, `FROZEN`, `IS_WINDOWS`.
- `BUNDLE_DIR`: `_MEIPASS` when frozen, otherwise the repository root.
- `DATA_DIR`: from `_local_appdata()` (SHGetKnownFolderPath) plus `PlantGuard`. `MR_DATA_DIR` overrides it only when not frozen.
- File constants: `LOG_DIR`, `TMP_DIR`, `BIN_DIR`, `SETTINGS_FILE`, `KEY_FILE`, `STATE_FILE`, `AUDIT_FILE`, `EVENTS_DB`, `ZONES_FILE`, `LEARNING_FILE`, `RETRAIN_DIR`, `DEFAULT_RECORDINGS_DIR`, `RUNNING_MARKER`, `MODEL_DIRS`. `LIBRARY_FILE` exists but is unused.
- `ensure_dirs()`.
- Invariant: nothing persistent is ever written under `BUNDLE_DIR`, because the one-file extraction dir is deleted at exit.
- Depends on: stdlib only.

## `app/branding.py`

Product name, publisher, `VERSION` (= `APP_VERSION`), `BUILD_*` (from `_build.py`, or `dev`/`local`), `version_line()`, `app_icon()`.

## `app/config.py`

Integrity-protected settings.

- `DEFAULTS`: every setting. See [SETTINGS.md](SETTINGS.md).
- `Settings`: `load()` (checks `_mac`, rejects unknown keys, a bad `recordings_dir` and a bad `rtsp_url`), `save()` (atomic, adds `_mac`, then calls the `on_change` listeners), `get` / `__getitem__`, `update(values)` (validates `recordings_dir`, `rtsp_url` and `relay_modbus_host`; returns the changed keys), `as_dict()`, and the `recordings_dir` property (falls back to the default folder if the configured one cannot be created).
- Flags: `tampered`, `rejected_dir`.
- `recordings_dir_problem(path)`: only a local fixed drive is accepted (no UNC, no `://`, no mapped or remote drive).
- `network_path_problem(path)`: exports may not go to a network location.
- `security_relevant()` and `_SECURITY_RELEVANT` are defined but unused.
- Invariant: settings never contain secrets. The camera credentials live in the vault state.
- Depends on: `paths`, `security.winapi`, `security.lan` (lazy import).

## `app/app_state.py`

`AppState` holds the services and is created once the vault is open.

- `__init__`:
  - creates `Settings` with `vault.settings_mac`, and audits tampering or a rejected folder;
  - writes the evidence folder marker and ACL;
  - creates `EvidenceStore`, `EventDB`, `ZoneSet`, `LearningStore`, `VideoSource`, `EventManager`, `AlarmOutputs` and `Engine`.
- `apply_network_policy()`: pushes `lan.allowed_hosts` and `lan.allowed_endpoints` into the guard; posts a firewall notice; stores `lan_hosts` in the vault and audits changes.
- `rtsp_credentials()` and `set_rtsp_credentials()`: vault key `rtsp_credentials`.
- `restart_source()`: re-applies the network policy, reconnects the source and resets the scene reference.
- `start()`, `shutdown()`, `_maintenance()`, `_flush_compliance()`.
- `mark_false_alarm()`, `mark_real_alarm()`: set the status, save a retraining frame (false alarms only) and teach the learning store.
- `save_retrain_frame()`, `retrain_count()`, `export_retrain()`: the export writes plaintext JPEGs and a README.
- `notice()`, `pop_notices()`, `_on_guard_block()`.
- Depends on: almost every module.

## `app/sources.py`

Video capture.

- `VideoSource(threading.Thread)`:
  - `_open()`: USB (`camera_index`, `camera_backend`, width, height, fps); RTSP (`lan.parse_rtsp`, credentials URL-encoded into the URL, `OPENCV_FFMPEG_CAPTURE_OPTIONS` with `rtsp_transport` and `protocol_whitelist;rtsp,rtp,tcp,udp`, 8 s open and read timeouts); file (`protocol_whitelist;file`, played back in real time and looped).
  - `run()` reconnects with exponential backoff up to 30 s.
  - `_loop()` declares "video signal lost" after 25 consecutive read failures.
  - API: `latest()`, `signal_ok(max_age=3)`, `restart()`, `stop()`, `set_credentials()`.
- `RingBuffer`: last `max(10, preroll+3)` s of JPEG frames at `clip_fps`, scaled to at most `clip_height`. `offer`, `since`, `subscribe`, `unsubscribe`.
- `LowLightEnhancer`: CLAHE on L, applied only when the mean is ≤ 90.
- `list_cameras()`.
- Invariant: only the newest frame is kept (no queue); nothing is written to disk.
- Depends on: `security.lan`, cv2.

## `app/events.py`

Events, evidence and the encrypted database.

- `Event` dataclass: `stamp`, `rank`.
- `SEV_RANK`.
- `EventDB`: in-memory SQLite. `_load` reads the MRV1 `events` file (falls back to `.bak`; unreadable files are renamed `.unreadable-<ts>`); `save` keeps the old copy as `.bak`, then writes atomically. Also `insert`, `update`, `delete`, `get`, `query`, `older_than`, `add_stat`, `stats`.
- `EvidenceStore`: `path`, `put`, `get`, `writer`, `decrypt_to`, `remove` (shred), `size_bytes`. The kind is `"<part>:<eid>"`.
- `annotate()`: draws the box and a header line onto the snapshot.
- `_ClipJob`: collects pre-roll and post-roll frames, then runs `ffmpeg -f image2pipe -c:v mjpeg -i pipe:0 … libx264 … -f mp4 pipe:1` with `LOCAL_ONLY` and pipes the output straight into an `EncryptedWriter`. On failure it calls `abort` and shreds the file.
- `EventManager`:
  - intake: `submit` (filter chain), `_held_extra`, `_base_conf`, `_create`, `_clip_finished`;
  - queries: `clip_ready`, `active_tracks`, `active_alarms`;
  - review: `set_status`, `acknowledge_all` (status `seen`, does not count as a confirmation), `delete(eid, reason)` (keeps a clip still shared by other events; the audit entry `event_deleted` records type, severity, ts, status and reason);
  - learning: `teach`, `forget`, `mute`;
  - housekeeping: `_save_loop`, `retention` (age limit first; then oldest-first until below 90 % of the cap, with critical events younger than 30 days deleted last), `stop`.
  - Muted `CRITICAL` findings are recorded as `review` rather than dropped.
- Invariant: evidence file names contain only the random 16-hex event id. Plain video never touches the disk.
- Depends on: `engine.rules`, `engine.learning`, `ffmpeg_util`, `security.crypto`, `security.shred`.

## `app/alarm.py`

Local alarm outputs.

- `Siren`: winsound patterns (critical: 6 two-tone pairs; high: 3 beeps; otherwise MessageBeep). `mute(seconds)`. Only one pattern plays at a time.
- `modbus_write_coil(host, coil, on, port=502)`: Modbus-TCP function 5 (write single coil). Raises for a non-private IP.
- `Relay`: `pulse()` switches on for `relay_seconds` and then off, unless the pulse was extended. `release()` switches off at exit. `test()`. Serial runs at 9600 baud with the hex bytes from settings.
- `AlarmOutputs.on_event`: ignores any status other than `new`. A critical event resets `Siren.muted_until`.
- Depends on: `events.SEV_RANK`, `security.lan`, pyserial (lazy import).

## `app/reports.py`

- `day_key(ts)`.
- `summarize(events, stats)`: excludes `suppressed` events. Computes counts by type, category, severity, zone, hour and day; `ppe_compliance = 1 − violation_seconds/person_seconds`; `alarm_precision = ack/(ack+false_alarm)`; `daily_compliance`; `person_hours`.
- `to_csv()`, `to_html()` (input to the PDF), `hourly_matrix()`.
- Depends on: `engine.rules`.

## `app/compliance.py`

Helpers for Indian government / PSU use (docs/GOVT-DEPLOYMENT-CHECKLIST.md). No Qt, no network.

- `file_hashes(paths)` -> `[(name, sha256, size)]`; `section63_certificate(e, files, organisation, version, fingerprint)`: plain-text BSA 2023 s.63 certificate **template** (Part A / Part B) with the hashes. Written next to every evidence export by `AlertsTab._export_files`.
- `privacy_notice_html(...)`: bilingual CCTV / DPDP notice; every field is HTML-escaped. Printed to PDF by `SecurityTab._privacy_notice`.
- `export_logs(dest_root, audit_file, log_dir, day)`: copies into `.PlantGuard-logs-<day>.partial`, writes `SHA256SUMS.txt`, renames to `PlantGuard-logs-<day>`; returns `None` if today's copy exists. Never deletes old copies. Called hourly by `AppState._maintenance` (so once a day) and by "Export logs now".
- `clock_source()` runs `%SystemRoot%\System32\w32tm.exe /query /source` (allow-listed in the guard); `clock_unsynchronised()`; `ClockWatch.check()` compares wall-clock and monotonic time (jump > 120 s -> audit `clock_jump` + notice).

## `app/i18n.py`

English / Hindi labels (Rajbhasha). `HI` dict, `set_mode("bilingual" | "en")`, `t(text, sep=" / ")`. Used for navigation, tray, alerts buttons, statuses, severities, alarm names, the live banner and the unlock dialog. Event labels are stored in English; translation is display-only.

## `app/diagnostics.py`

Support zip (`report.json`, `logs/app.log*`, `README.txt`).

- `collect(app)` drops `rtsp_url` and `relay_modbus_host` from the settings.
- `export()` writes the audit entry `support_report_exported`.

## `app/ffmpeg_util.py`

`TrustedFFmpeg`:

- `prepare()`: copies the imageio-ffmpeg binary to `BIN_DIR`, checks its SHA-256, holds it open with `lock_file_readonly`, re-checks it, then calls `guard.allow_executable`.
- `popen`, `run`: prepend `base()` and re-hash before each launch if the file could not be locked.
- `verify_unchanged()`, `probe_encoders()`, `mark_encoder_broken()`.
- Also exports `LOCAL_ONLY = ["-protocol_whitelist", "file,pipe"]` and `video_codec_args()` (unused). `MR_FFMPEG` overrides the binary only when not frozen.

## `app/instance.py`

Single instance.

- `Primary` (owns the events `PlantGuard.Show` and `PlantGuard.Ack` and the `.pid` file): `poll()`, `release()`.
- `acquire()`, `ask_running_instance_to_show()`, `stale_pid()` (checks that the image name starts with "plantguard"), `other_instances()`, `end_all()`, `end_stale()` (unused).

## `app/autostart.py`

HKCU `…\CurrentVersion\Run` value `PlantGuard` = `"<exe>" --tray` (from source: `pythonw main.py --tray`). `enable()`, `disable()`, `current()`, `is_enabled()`, `launched_from_startup()`.

---

## `app/engine/pipeline.py`

- `Engine(threading.Thread)`: `_load_models`, `ppe_coverage`, `ppe_checkable`, `run`, `_signal_lost`, `_due`, `_exclusion` (hot-process zones that are `active_now`), `_step`, `_mark_movement`, `_filter_fire`, `take_compliance`, `reset_scene_reference`, `_do_reset`, `stop`.
- Public attributes: `mode`, `problems`, `result`, `ready`, `paused`, `ir_mode`.
- Helpers: `HogPersonDetector` (fallback: people only, scores mapped to 0.3–0.99), `Result`, `TrackView`, `DEGRADED_KEYS`, `_is_infrared`.
- Invariant: only the engine thread touches the tracker, the rules and the analytics. UI requests go through flags.
- Depends on: `engine.ppe`, `.analytics`, `.fire`, `.geometry`, `.rules`, `.runtime`, `.tracker`.

## `app/engine/runtime.py`

ONNX inference.

- `providers(device)`: CUDA or DirectML plus CPU, or CPU only.
- `find_model_dir()`: the first entry in `MODEL_DIRS` that has `manifest.json`.
- `_hashes()`: parses `MODELS-SHA256.txt`.
- `Registry`: verifies the manifest hash (if one was recorded) and every model file hash. A model with no recorded hash is refused. `session(name)` falls back to CPU.
- `ModelInfo`: spec fields `arch`, `classes` (`"coco"` or a list), `input`, `decoded`, `rgb`, `legacy_norm`, `simcc_split`, `title`, `licence`.
- `YoloxDetector.__call__(bgr, conf, wanted)`: letterbox, grid decode (unless `decoded`), class-aware `nms`. Returns `[(box, score, cls)]`.
- `PoseEstimator.__call__(bgr, box)`: RTMPose SimCC on a crop enlarged 1.25×. Returns a (17,3) array.
- `KP` maps keypoint names to indices. `COCO` lists the class names. `letterbox`, `nms`.

## `app/engine/tracker.py`

- `Track`: fields `confirmed` (hits ≥ 3), `height`, `foot`, `history` (deque of 90 `(t, fx, fy, h)`), `attrs`. Methods `speed_px(window)`, `body_speed(window)` (body heights per second), `stationary_for(now, tol_frac)`.
- `Tracker.update(dets, now)`: constant-velocity prediction; greedy IoU matching on high-score detections first, then low-score ones; never matches across classes; new tracks start only from high-score detections; a track is dropped after `max_age`. Returns the tracks that were seen within the last 0.6 s.
- Invariant: track ids are anonymous and come from a global counter.

## `app/engine/ppe.py`

- `CLASS_MAP` maps model class names to `(item, wearing)`.
- `REGION` gives the vertical band of the body where each item is expected.
- `coverage(classes)` (item -> "direct" or "absence"), `_assign()`, `from_model(persons, dets, absence_items, frame_shape)`: a positive detection beats a negative one unless the negative is more than 0.1 more confident; for absence items, a clearly visible person (`_absence_visible`, `ABSENCE_MIN_PX`) with no positive detection gets (False, `ABSENCE_CONF`).
- `helmet_basic`, `vest_basic`, `basic`: HSV colour rules.
- `BASIC_ITEMS = {"helmet","vest"}`, `MIN_PERSON_PX = 70`.
- Invariant: an item is `False` when a negative class is detected, a negative colour verdict is returned (basic), or, for absence items only, when it is not seen on a clearly visible person. It is never `False` on IR images by inference.

## `app/engine/fire.py`

- `FireRegion(kind, box, score, source)`.
- `FireAnalyzer.analyze(frame, exclusion_mask, model_dets, smoke)`:
  - keeps model `fire`/`flame` and `smoke` detections;
  - basic colour flame needs flicker (std ≥ 9 over the last 5–8 grey frames at 320 px width);
  - basic hot spot: V > 245, H ≤ 35, S > 60, little flicker (≤ 14), area ≥ 30 px;
  - basic smoke runs only when no fire model is loaded: grey, moving, soft, ≥ 3 % of the frame;
  - regions in the exclusion mask are dropped.

## `app/engine/analytics.py`

- `CameraHealth.update(gray)`:
  - dark: mean < 22;
  - glare: more than 35 % of pixels > 250;
  - covered: std < 7;
  - blur: Laplacian variance < 0.22 × the median of the healthy baseline (needs ≥ 10 samples);
  - moved: phase-correlation shift > 6 % of the width, or edge retention < 0.3 against the reference;
  - the reference is learned after 6 healthy frames and blended every 60 healthy frames.
  - `reset_reference()`.
- `ZoneState`: `motion`, `change`, `baseline`, `opacity`, `contrast_ref`, `temp_c`, `ref`.
- `SceneAnalytics.update(frame, zones, person_boxes, vehicle_boxes)`: motion excludes pixels covered by people and vehicles. Then, per zone kind: keep-clear and equipment reference and change; conveyor baseline EMA; emission opacity; thermal 99.5th-percentile temperature. Also `reset_zone()` and `state()`.

## `app/engine/rules.py`

- `EVENT_TYPES` maps each type to `(label, severity, category)`. Also `CATEGORIES`, `VEHICLES`, `OBJECTS`, `DETAIL_TYPES`, `STATIC_PERSON_S = 600`.
- `Finding`, `Ctx`, `Persistence`.
- `RuleEngine.evaluate()` runs the rule groups `_camera`, `_ppe`, `_fire`, `_zones`, `_behaviour`, `_vehicles`, `_housekeeping` and `_lines`.
- Helpers: `is_static_person`, `ppe_judgeable`, `_is_lying`, `_phone_on_person`, `label`, `category`, `default_severity`.
- Exposes `counters` (gate in/out) and `occupancy`.
- See [DETECTIONS.md](DETECTIONS.md).

## `app/engine/zones.py`

- `PPE_ITEMS`; `KINDS` (17 kinds with label, colour, line, default PPE, default params and help text); `SEVERITY`.
- `Zone`: `new()`, `is_line`, `param()` (falls back to the kind default), `pixels()`, `active_now()` (`enabled`, `days`, `schedule` "HH:MM-HH:MM", which may wrap past midnight).
- `ZoneSet`: encrypted `zones` file with `load`, `save` (bumps `version`), `to_json`, `import_json`, `add`, `remove`, `get`, `of_kind`. An unreadable file is set aside.

## `app/engine/learning.py`

- `CRITICAL`, `NOT_LEARNABLE = {"signal_lost"}`, `INSTANT = {"tripwire","smoking"}`, `MAX_SAMPLES = 5000`, `DESC_LEN = 272`.
- `descriptor(frame, box)`.
- `LearningStore`: `teach`, `forget`, `forget_event`, `clear`, `mute` (capped at 1 h for `CRITICAL`), `unmute_all`, `muted`, `active_mutes`, `judge` (for `CRITICAL` types, only false samples younger than 7 days count), `summary`, `counts`, `save`, `load`.
- `AdaptiveTuner`: `refresh`, `get`, `table`.
- `Sample`, `Mute`, `Verdict`.
- When the store is full, false samples that are least recently useful are evicted first.

## `app/engine/geometry.py`

Functions: `iou`, `iou_matrix`, `foot`, `center`, `point_in_poly`, `box_overlap_poly` (3 samples on the bottom edge), `segments_cross`, `side_of_line`, `dist`, `expand`, `clip_box`, `poly_mask`, `angle_deg`.

---

## `app/security/guard.py`

Audit-hook guard; see [SECURITY-MODEL.md](SECURITY-MODEL.md).

- API: `install`, `is_installed`, `set_lan_hosts`, `set_lan_ports`, `lan_hosts`, `lan_ports`, `allow_executable`, `allow_startfile_dir`, `set_block_callback`, `stats`. (The old one-shot URL-open carve-out was removed.)
- Invariant: stdlib only, so it can be imported before any third-party module.

## `app/security/lan.py`

- `is_private_ipv4`, `parse_rtsp` (returns ip and port; default port 554), `rtsp_problem`, `redact`.
- `allowed_hosts(settings)`, `allowed_endpoints(settings)` (no port restriction when the transport is UDP; Modbus uses 502).
- `port_complement`, `complement_ranges` (netsh syntax).

## `app/security/firewall.py`

netsh rules via `winapi.run_elevated(cmd.exe)`.

- `add_rules(programs, lan_hosts, lan_ports)`, `remove_rules()`, `rule_status()`, `is_active()`, `matches()`, `rule_hosts()`, `remote_spec()`, `_port_rules()`.
- Rule name prefixes: `PlantGuard-Block-<i>-{in,out}` and `PlantGuard-Ports-<i>-<j>-{tcp,udp}`.

## `app/security/vault.py`

- `Vault`:
  - lifecycle: `exists`, `create`, `open`, `start_new_vault`, `reset_state_with_master`;
  - state store: `get`, `set`;
  - PIN: `has_pin`, `set_pin`, `verify_pin`, `lockout_remaining`, `failed_attempts`;
  - recovery: `export_recovery`, `read_recovery`, `recovery_fingerprint`, `restore_from_recovery`, `matches_recovery`;
  - `settings_mac`.
  - Keys: `kek`, `state_key`, `audit_key`, `settings_key`, `fingerprint`.
- `RollbackCounter`, `DPAPIProtector`, `InsecureTestProtector` (needs `MR_ALLOW_INSECURE_KEYSTORE=1`).
- `pin_problem`, `fingerprint_of`.
- Exceptions: `VaultError`, `KeyUnavailable`, `StateMissing`.

## `app/security/crypto.py`

MRV1 AEAD container.

- `hkdf`, `EncryptedWriter` (`write`, `close`, `abort`), `EncryptedReader.chunks(allow_truncated)`, `encrypt_bytes`, `decrypt_bytes`, `write_encrypted_file` (atomic), `read_encrypted_file`, `file_sha256`, `IntegrityError`.

## `app/security/audit.py`

- `AuditLog`: `append(event, **details)`, `verify()`, `tail(n)`, `startup_warning`, `_drop_torn_tail`, `_check_anchor`.
- `AuditReport`, `NullAudit`.

## `app/security/acl.py`

`restrict_to_user(folder)` runs icacls: removes inheritance and grants full control to the current user SID and to SYSTEM. On non-Windows it uses chmod 700. `is_restricted(folder)`.

## `app/security/shred.py`

- `shred_file()`: overwrites the first 64 KiB with random bytes, zeroes the rest, fsyncs, renames to a random name and unlinks.
- `shred_tree()`, `wipe_dir_contents()`.

## `app/security/winapi.py`

ctypes wrappers:

- DPAPI: `dpapi_protect`, `dpapi_unprotect`.
- Drives and processes: `drive_type`, `acquire_single_instance`, `run_elevated`, `kill_children_with_me`, `process_image`, `terminate`, `find_processes`, `current_user_sid` (whoami).
- Files and windows: `lock_file_readonly`, `exclude_from_capture` (`WDA_EXCLUDEFROMCAPTURE`).
- Events: `create_event`, `open_event`, `set_event`, `wait_event`, `close_handle`.
- Unused by the app: `create_private_pipe`, `pipe_client_pid`, `flush_handle`.
- Constants: `SYSTEM32`, `CREATE_NO_WINDOW`, `DRIVE_*`, `ERROR_CANCELLED`.

---

## `app/ui/*` (PySide6, UI thread only)

| Module | Main class | Purpose |
|---|---|---|
| `main_window.py` | `MainWindow` | Side navigation with 6 tabs; PIN lock (`lock`, `unlock`, `show_unlocked`, idle auto-lock, lock on minimise or hide); tray icon and menu (open, lock, silence siren for 5 min, quit); status bar; Qt bridge `_Sig.event`; notifications; shortcuts Ctrl+1..6, Ctrl+L, F1, Ctrl+Q; support report |
| `live_tab.py` | `LiveTab` | `VideoCanvas` with overlays, latest alerts (excludes suppressed), *Acknowledge all*, *Silence siren 5 min*, *Missed event…*, *Pause detection*, the "Now" panel and the engine panel |
| `alerts_tab.py` | `AlertsTab` | Filters and search; snapshot; *Play clip*; *Real alarm* / *False alarm* (teach); *Mute…*; *Comment…*; *Export…* (plaintext, optional face blur through YuNet or Haar); *Delete* (shred) |
| `zones_tab.py` | `ZonesTab` | Draw polygons and lines on the live or frozen image; per-zone name, enabled, schedule, days, severity, required PPE and rule params; *Calibrate…* (metres per pixel); JSON export and import; *Re-learn empty scene* |
| `reports_tab.py` | `ReportsTab`, `BarChart` | KPIs and charts; CSV export and PDF export (`QPdfWriter`) |
| `settings_tab.py` | `SettingsTab` | Settings groups Camera, Detections, False-alarm reduction & learning, Evidence, Alarm outputs, Retraining data and App; *Test relay* |
| `security_tab.py` | `SecurityTab` | Protection status, warnings, firewall add and remove, change PIN, recovery export, verify the audit log and all evidence, audit viewer, lock settings |
| `learning_dialog.py` | `LearningDialog` | Learned patterns table, adaptive-tuning table, mutes; forget or clear, unmute |
| `lock_dialog.py` | `PinSetupDialog`, `UnlockDialog`, `RecoveryExportDialog`, `FirstRunDialog`, `ask_recovery_file` | PIN, recovery key and first-run dialogs |
| `player.py` | `PlayerDialog` | Decrypts a clip to `tmp/`, plays it with QtMultimedia (fallback: `os.startfile`, which the guard permits only for media files in `tmp/`), and shreds the copy on close |
| `video.py` | `VideoCanvas` | Frame plus zone, track, PPE tag, skeleton, fire box and banner painting. Signals `clicked`, `double_clicked`, `moved` (normalised coordinates) |
| `about.py` | `AboutDialog`, `HelpDialog`, `make_splash` | About and help (F1) |
| `nav.py` | `SideNav` | Tab-widget replacement with footer buttons |
| `theme.py` | `apply_theme` | dark, light or system palette |

---

## `tools/` and `training/`

| File | Purpose |
|---|---|
| `tools/fetch_models.py` | Build server only. Downloads YOLOX-s COCO → `models/detector.onnx`, RTMPose-m → `pose.onnx` and YuNet; checks each with onnxruntime; copies `custom_models/{ppe,fire,detector}.onnx`+`.json` (licence must not be GPL or AGPL); rejects any download whose SHA-256 differs from `PINNED`; fails a tagged build without detector + pose; writes `manifest.json` and `MODELS-SHA256.txt` |
| `tools/run_tests.py` | Runs unittest discovery and prints `::error` and `::notice` GitHub annotations |
| `tools/audit_deps.py` | Runs pip-audit in report-only mode; nothing is auto-upgraded. Branch builds get warnings. On tag builds (`GITHUB_REF=refs/tags/*`), a fixable advisory or a failed scan fails the build |
| `tools/notices.py` | Writes `dist/native-components.txt` (versions of native code bundled in wheels: FFmpeg, OpenSSL, Qt, DirectML) and `dist/THIRD-PARTY-NOTICES.txt` (package licences, plus the licence of the GPLv3 imageio-ffmpeg `ffmpeg.exe`) |
| `training/prepare_dataset.py` | Converts YOLO-txt labels to the COCO layout (`train2017`, `val2017`, `annotations`) |
| `training/ppe_exp.py` | YOLOX-s experiment (`PG_DATA`, `PG_CLASSES` env vars) |
| `training/make_model_json.py` | Writes `custom_models/<name>.json` (`arch`, `input`, `classes`, `decoded=false`, `licence`) |
| `training/ppe_classes.txt`, `fire_classes.txt` | Class order for labelling |

## `tests/`

| File | Covers |
|---|---|
| `tests/__init__.py` | Sets `MR_DATA_DIR` to a temp folder and `MR_ALLOW_INSECURE_KEYSTORE=1` before `app` is imported |
| `test_engine.py` | Geometry, zone schedule and encryption, tracker, every rule family, pixel analytics, letterbox and NMS, LAN policy and guard (in a subprocess), events (cooldown, encrypted DB), reports |
| `test_learning.py` | Descriptor, memory (suppress, real-alarm override, relabel, critical types, mutes, persistence), manager integration, adaptive tuner, quality, edge, static and IR filters |
| `test_security.py` | MRV1 tamper, truncation and swap; vault (DPAPI, PIN lockout, recovery, rollback counter); audit chain; shred; guard (URL carve-out, network and process blocking in a subprocess) |
