# PlantGuard: guide for a human code reviewer

This guide explains, for every part of the code, **what it does, where it is, and what to check**. Read it next to the code.

- Line numbers are approximate (the code keeps changing). Search for the function name instead (Ctrl+F / `grep -n`).
- **Start with [TECH-STACK](TECH-STACK.md)**. It covers every library, model and tool used, how the code was reviewed, and what that review could not prove.
- The detail documents are in `docs/`: [ARCHITECTURE](ARCHITECTURE.md), [MODULES](MODULES.md), [DETECTIONS](DETECTIONS.md), [SETTINGS](SETTINGS.md), [SECURITY-MODEL](SECURITY-MODEL.md), [SECURITY-REVIEW](SECURITY-REVIEW.md) and [DEVELOPMENT](DEVELOPMENT.md).

> **Hinglish mein short:** code ko yeh 4 hisson mein padhiye, ek-ek din ek hissa:
> 1. **Security** (`app/security/`, `main.py`)
> 2. **AI engine** (`app/engine/`)
> 3. **Events/data** (`app/events.py`, `app/sources.py`, `app/alarm.py`, `app/config.py`)
> 4. **UI** (`app/ui/`)
>
> Har hisse ke neeche "kya check karna hai" ki list hai. Section 5 mein har file ka har function ek line mein samjhaya gaya hai.

---

## 1. Suggested review order (about 4 sessions)

| # | Session | Files | Why this order |
|---|---|---|---|
| 1 | Startup and security | `main.py`, `app/paths.py`, `app/security/guard.py`, `lan.py`, `firewall.py`, `vault.py`, `crypto.py`, `audit.py` | Everything else trusts these. The offline guarantee lives here |
| 2 | Camera to alarm (the safety path) | `app/sources.py`, `app/engine/pipeline.py`, `tracker.py`, `rules.py`, `ppe.py`, `fire.py`, `analytics.py`, `app/events.py`, `app/alarm.py` | A bug here means a **missed alarm**, the worst failure |
| 3 | Learning and false-alarm reduction | `app/engine/learning.py`, the `EventManager.submit` filters in `events.py`, `ui/learning_dialog.py` | Make sure learning can never silence a real critical alarm |
| 4 | UI, reports, build | `app/ui/*`, `app/reports.py`, `build_app.py`, `tools/*`, `.github/workflows/build.yml` | Usability, lock/PIN, exports, supply chain |

---

## 2. The whole flow in 12 steps (where each step lives)

1. **Start.** `main.py: main()` first installs the offline guard (`guard.install`), so it is active before any other import.
2. **Vault.** `main.py: _open_vault()` runs one of these flows:
   - first run: `FirstRunDialog`, then `Vault.create`;
   - restore: `restore_from_recovery`;
   - key unavailable, or state missing.

   Then the PIN is set or checked (`vault.py`).
3. **Audit log.** `AuditLog(...)` (`security/audit.py`) verifies the hash chain and its anchor.
4. **Services.** `AppState.__init__` (`app_state.py`) loads settings (`config.Settings`, HMAC-signed), then evidence (`EvidenceStore`), the DB (`EventDB`), zones (`ZoneSet`), learning (`LearningStore`), the video source, `EventManager`, `AlarmOutputs` and the `Engine`.
5. **Network policy.** `AppState.apply_network_policy()` gives the guard the camera/relay IPs and ports (`lan.allowed_hosts` / `allowed_endpoints`).
6. **Camera.** `VideoSource.run/_loop` (`sources.py`) keeps only the newest frame and feeds the JPEG `RingBuffer`, which holds the pre-roll for clips.
7. **Engine loop.** `Engine.run` then `Engine._step` (`engine/pipeline.py`) does, per frame:
   - detect (`YoloxDetector` or `HogPersonDetector`) and track (`Tracker.update`);
   - PPE (`ppe.from_model` / `ppe.basic`);
   - fire (`FireAnalyzer.analyze`), pose (`PoseEstimator`) and pixel analytics (`SceneAnalytics.update`).
8. **Rules.** `RuleEngine.evaluate` (`engine/rules.py`) returns `Finding`s. Each must persist for some time (`Persistence.held`), so a single frame never alarms.
9. **Filters.** `EventManager.submit` (`events.py`) applies, in order: mute, then adaptive hold/confidence (`AdaptiveTuner`), then cooldown/de-dup, then false-alarm memory (`LearningStore.judge`).
10. **Event.** `EventManager._create` writes the encrypted snapshot/raw frame, starts or joins the encrypted clip (`_ClipJob`), inserts the DB row and writes the audit entry. It then notifies the listeners: the siren/relay (`AlarmOutputs.on_event`) and the UI (`MainWindow._on_event`).
11. **Review.** The operator works in the Alerts tab (`ui/alerts_tab.py`): Real alarm / False alarm (which teaches `learning.py`) / Mute / Comment / Export / Delete. Everything is audited.
12. **Housekeeping.**
    - `AppState._maintenance` runs every minute for stats and every hour for `EventManager.retention`.
    - `_save_loop` saves the DB and the learning store every 5 s.
    - `AppState.shutdown` stops everything in order.

---

## 3. "Where is it?" quick lookup

| I want to check… | File | Function(s) |
|---|---|---|
| Nothing can go to the internet | `security/guard.py` | `_hook`, `_lan_ok`, `install` |
| Only a private LAN camera URL is accepted | `security/lan.py` | `parse_rtsp`, `is_private_ipv4` |
| The OS firewall rule | `security/firewall.py` | `add_rules`, `_port_rules`, `matches`, `is_active` |
| Strict network mode (camera only with the firewall rule) | `sources.py` | `VideoSource._rtsp_url` |
| How evidence is encrypted | `security/crypto.py` | `EncryptedWriter`, `_iter_chunks`, `write_encrypted_file` |
| Where the master key comes from | `security/vault.py` | `Vault.open`, `_set_master`, `DPAPIProtector` |
| PIN and lockout | `security/vault.py` | `set_pin`, `verify_pin`, `lockout_remaining` |
| Rollback protection of the PIN state | `security/vault.py` | `RollbackCounter`, `_load_state`, `_save_state` |
| Audit log tamper detection | `security/audit.py` | `append`, `verify`, `_check_anchor` |
| Secure delete | `security/shred.py` | `shred_file`, `shred_tree` |
| Model files cannot be swapped | `engine/runtime.py` | `Registry.__init__`, `_inside`, `verified_model_file` |
| Model download hashes (build server) | `tools/fetch_models.py` | `PINNED`, `download` |
| Which detection fires when | `engine/rules.py` | `_ppe`, `_fire`, `_zones`, `_behaviour`, `_vehicles`, `_housekeeping`, `_lines` |
| PPE "missing" decision | `engine/ppe.py` | `coverage`, `from_model`, `_absence_visible`; rules: `RuleEngine._ppe` |
| Fire without a model | `engine/fire.py` | `FireAnalyzer.analyze` |
| Hot-process zones hiding furnace flames | `engine/pipeline.py` | `Engine._exclusion` |
| Camera covered / blurred / moved | `engine/analytics.py` | `CameraHealth.update` |
| Man-down | `engine/rules.py` | `_behaviour`, `_is_lying` |
| Cooldown / de-duplication | `events.py` | `EventManager.submit` |
| False-alarm learning | `engine/learning.py` | `descriptor`, `LearningStore.teach`, `judge` |
| Critical alarms can never be silenced | `events.py` `submit` + `engine/learning.py` | `CRITICAL`, `mute` (1 h cap), `judge` (downgrade to review only) |
| Adaptive sensitivity | `engine/learning.py` | `AdaptiveTuner.refresh`, `get` |
| Siren and relay | `alarm.py` | `Siren.play`, `Relay.pulse`, `AlarmOutputs.on_event` |
| Clip recording | `events.py` | `_ClipJob.run`, `_encode`; `ffmpeg_util.TrustedFFmpeg` |
| Retention / storage cap | `events.py` | `EventManager.retention`, `delete` |
| Settings validation and signing | `config.py` | `Settings.load`, `update`, `save` |
| Vault reset protection at startup | `main.py` | `_existing_data`, `_open_vault` |
| Lock, PIN dialog, idle lock | `ui/main_window.py`, `ui/lock_dialog.py` | `lock`, `unlock`, `_check_idle`, `UnlockDialog._try` |
| Exports (unencrypted on purpose) | `ui/alerts_tab.py`, `ui/reports_tab.py`, `ui/settings_tab.py` | `_export`, `_csv`, `_pdf`, `_export_retrain` |
| CI build and supply chain | `.github/workflows/build.yml`, `tools/audit_deps.py`, `tools/notices.py` | - |

---

## 4. What to check in each area (checklist)

### 4.1 Security (`app/security/`, `main.py`)
- [ ] `guard.install()` is called in `main.py` **before** any import that could open a socket.
- [ ] `_hook` blocks every case it should:
  - `socket.connect`, `sendto` and `getaddrinfo` to any non-allow-listed host or port;
  - every `subprocess.Popen` except allow-listed exes (`ffmpeg`, `netsh`, `icacls`, `whoami`);
  - `webbrowser` / `os.startfile` outside the tmp folder.
- [ ] `parse_rtsp` rejects public IPs, host names, credentials in odd places, control characters, `#` fragments.
- [ ] `firewall.add_rules`:
  - every value that reaches the `netsh` command is validated (IPs, ints, quoted paths);
  - a disabled or partial rule is never reported as active.
- [ ] `crypto`: unique nonce per chunk, AAD includes kind and index, the final chunk is flagged (a truncated file is detected), and the DEK is wrapped with the KEK.
- [ ] `vault`:
  - the master key exists only DPAPI-encrypted;
  - the PIN is scrypt-hashed and the lockout grows with each failure;
  - the rollback counter catches an old `state.mrs` copy;
  - recovery export needs a strong passphrase.
- [ ] `audit`: each line is MACed over the previous MAC, and the anchor in vault state catches truncation.
- [ ] `main._open_vault`: no path gives a **fresh PIN plus an empty history** without a typed confirmation.

### 4.2 Engine (`app/engine/`)
- [ ] `_step` never stops all detection when one stage throws (a bad zone, a model error, a resolution change).
- [ ] Every rule needs persistence (`Persistence.held`) and a confirmed track (`t.confirmed`).
- [ ] **Missed alarms** (most important): check what can hide a real fire, man-down, vehicle or PPE alarm:
  - the quality gate;
  - hot-process exclusion;
  - IR mode;
  - the "driver inside vehicle" skip;
  - track breaks when a person falls.
- [ ] YOLOX/RTMPose pre- and post-processing: letterbox scale, grid decoding, NMS, SimCC split.
- [ ] Zone schedules: overnight windows and "00:00-00:00" as the whole day.
- [ ] `ppe.coverage`: every item ticked in a zone can really be checked, or the zone editor says it cannot.

### 4.3 Events, data, alarms
- [ ] `EventManager.submit`:
  - a critical rule is never dropped by mute, learning or the confidence gate (it can only become "review");
  - a failure in audit or evidence still sounds the siren.
- [ ] Cooldown keys: one person's alarm must not hide another person's alarm for too long.
- [ ] Clip sharing:
  - deleting one event never breaks or orphans the clip of another;
  - retention never deletes fresh critical evidence first.
- [ ] `Siren` / `Relay`: a lower-severity pattern never blocks a critical one, and the relay always ends OFF.
- [ ] `Settings.load`: a tampered `settings.json` falls back to defaults and is reported.

### 4.4 UI (`app/ui/`)
- [ ] With the app **locked**, no action that changes data works (silence siren from the tray is allowed by design and audited).
- [ ] Every rich-text label escapes user or file text (`html.escape`). Otherwise `<img src=\\host\share>` opens SMB.
- [ ] The Alerts buttons act on the event that is **shown** (selection stays in sync after a refresh).
- [ ] Every unencrypted export has a warning, refuses network paths and is audited.
- [ ] The recovery-key export asks for the PIN.

### 4.5 Build / CI
- [ ] Actions are pinned by SHA, installs are wheels-only, and model downloads are hash-pinned.
- [ ] The test step and the compile/import check run before the exe is built.
- [ ] The release job is the only one with write permission.

---

## 5. File-by-file function map

### 5.1 Startup

**main.py**: entry point. Installs the guard and logging, enforces a single instance, opens the vault (first-run / restore / repair), creates `AppState` and the window, and shuts down.

| function | what it does |
|---|---|
| `_fatal` | Shows an error box and exits |
| `_evidence_dirs` | Default plus configured evidence folders |
| `_existing_data` | Finds data of an earlier vault (stops a silent "delete vault.key, get a fresh PIN" reset) |
| `_confirm_recovery_matches` | Warns if a recovery key belongs to different evidence |
| `_open_vault` | First-run, restore, key-unavailable and state-missing flows, then PIN setup |
| `main` | Full start sequence, event loop and shutdown |
| `_answer_show_requests` (nested) | A second launch brings the running app to the front |
| `_watchdog` (nested) | Forces exit if shutdown hangs for more than 60 s |

**app/paths.py**: all file locations (bundle vs per-user data).

| function | what it does |
|---|---|
| `_local_appdata` | LocalAppData folder via the Windows API |
| `_data_root` | Data folder (a test override is possible only when not frozen) |
| `ensure_dirs` | Creates the data, log, tmp, bin and retrain folders |
| `MODEL_DIRS` (constant) | Model folders; the exe trusts only the bundled one |

**app/instance.py**: single instance (mutex, "show yourself" event, stale-process cleanup).

| function | what it does |
|---|---|
| `Primary` (`poll` / `release`) | The running instance; answers show requests |
| `acquire` | Takes the mutex; returns None if another instance runs |
| `ask_running_instance_to_show` | Asks the running app to come to the front |
| `stale_pid` / `other_instances` | Finds old or hung PlantGuard processes |
| `end_stale` / `end_all` | Terminates them |

**app/autostart.py**: start with Windows (HKCU Run key, `--tray`).

| function | what it does |
|---|---|
| `_command` | Builds the Run-key command line |
| `current` / `is_enabled` | Reads the current value |
| `enable` / `disable` | Writes or removes it |
| `launched_from_startup` | True when started with `--tray` |

### 5.2 Security (`app/security/`)

**guard.py**: in-process offline guard. A Python audit hook raises `PermissionError` for network, process and DLL events outside the allow-lists.

| function | what it does |
|---|---|
| `_norm` / `_is_allowed` | Path normalisation; is this exe allow-listed |
| `allow_executable` | Adds an exe (ffmpeg, netsh, icacls, whoami) |
| `set_lan_hosts` / `set_lan_ports` / `lan_hosts` / `lan_ports` | Camera/relay allow-list (hosts and ports) |
| `_lan_ok` | Is this connect/sendto/getaddrinfo to an allowed host and port |
| `allow_startfile_dir` | `os.startfile` only for media files in tmp |
| `set_block_callback` / `_report` | Count, log and audit every block |
| `_first_arg` | Program name from a Popen argv or command line |
| `_hook` | **The guard itself**: every policy decision |
| `install` / `is_installed` | Offline env vars, proxy removal, installs the hook once |

**lan.py**: LAN-only policy helpers.

| function | what it does |
|---|---|
| `is_private_ipv4` | Only 10/8, 172.16/12, 192.168/16 literals |
| `parse_rtsp` / `rtsp_problem` | Validates an `rtsp://` URL with a private IP; returns (ip, port) |
| `redact` | Hides user:password in URLs for logs and UI |
| `allowed_hosts` / `allowed_endpoints` | Camera and relay IPs; allowed ports per IP |
| `port_complement` / `complement_ranges` | netsh ranges for "everything except" |

**firewall.py**: Windows Firewall block rules through elevated `netsh`.

| function | what it does |
|---|---|
| `_names` / `_port_rule_names` / `_port_rules` | Rule names and port-restriction commands |
| `rule_status` / `is_active` | Do the rules exist (and are they enabled) |
| `_rule_info` / `rule_hosts` / `matches` | Which hosts and ports the rule was built for; does it match the current camera |
| `_quote` / `remote_spec` | Safe quoting; remote-IP spec |
| `add_rules` / `remove_rules` | One UAC prompt: delete, then add, all rules |

**crypto.py**: MRV1 file format (AES-256-GCM, streaming, per-file key, truncation detection).

| function | what it does |
|---|---|
| `hkdf` | Key derivation |
| `_new_header` / `_parse_header` | Random file key wrapped with the KEK; header with kind |
| `_chunk_nonce` / `_chunk_aad` | Unique nonce and authenticated data per chunk |
| `EncryptedWriter` (`write` / `close` / `abort`) | Streaming encryption with a final marker |
| `EncryptedReader.chunks` / `_iter_chunks` | Decrypt and verify; detects truncation and reordering |
| `encrypt_bytes` / `decrypt_bytes` | In memory |
| `write_encrypted_file` / `read_encrypted_file` | Atomic whole-file write / read |
| `file_sha256` | Hash of a file |

**vault.py**: key vault.

| function | what it does |
|---|---|
| `RollbackCounter` (`get` / `set` / `clear`) | DPAPI+HMAC generation counter in HKCU (detects an old state file) |
| `DPAPIProtector` / `InsecureTestProtector` / `default_protector` | How the master key is protected |
| `pin_problem` | PIN policy |
| `Vault.create` / `open` / `exists` | Create or open the vault |
| `_set_master` | Derives kek, state, audit, settings and counter keys from the master key |
| `_load_state` / `_save_state` | Encrypted state (PIN hash, lockout, anchor, warnings) plus rollback check |
| `set_pin` / `verify_pin` / `lockout_remaining` / `failed_attempts` | PIN and lockout |
| `export_recovery` / `read_recovery` / `restore_from_recovery` / `matches_recovery` | Recovery key |
| `reset_state_with_master` / `start_new_vault` | Repair paths |
| `settings_mac` | HMAC for `settings.json` |

**audit.py**: tamper-evident audit log.

| function | what it does |
|---|---|
| `AuditLog.__init__` | Opens the log, drops a torn last line, checks the anchor |
| `_mac` / `append` | Chained HMAC per line, fsync, anchor update |
| `verify` / `tail` | Full chain check; last N lines for the UI |
| `NullAudit` | No-op before the vault is open |

**acl.py**: `restrict_to_user` (icacls: only you plus SYSTEM) and `is_restricted`.

**shred.py**: secure delete.

| function | what it does |
|---|---|
| `_is_link` | Symlink or reparse point |
| `shred_file` | Overwrites the header and the rest, renames, deletes; a link or hard link is only unlinked |
| `shred_tree` / `wipe_dir_contents` | Whole folders, never following links |

**winapi.py**: ctypes wrappers.

| function | what it does |
|---|---|
| `dpapi_protect` / `dpapi_unprotect` | Windows DPAPI |
| `run_elevated` | UAC "runas", waits |
| `create_private_pipe` / `pipe_client_pid` | Current-user-only named pipe |
| `lock_file_readonly` | Keeps ffmpeg.exe from being replaced while running |
| `exclude_from_capture` | Hides the window from screen capture |
| `current_user_sid` | Current user's SID |
| `acquire_single_instance` / `create_event` / `open_event` / `set_event` / `wait_event` | Instance handling |
| `process_image` / `terminate` / `find_processes` | Process helpers |
| `kill_children_with_me` | Job object: ffmpeg dies with the app |
| `drive_type` / `flush_handle` | Network-drive check; flush |

### 5.3 AI engine (`app/engine/`)

**pipeline.py**: the engine thread.

| function | what it does |
|---|---|
| `Result` / `TrackView` | Snapshot of the latest analysis for the UI |
| `_is_infrared` | Night/IR image detection |
| `HogPersonDetector` | People detector used when no model is bundled |
| `Engine._load_models` | Registry, models, fallbacks, mode texts |
| `Engine.ppe_coverage` / `ppe_checkable` | Which PPE items this build can check (direct / inferred / basic) |
| `Engine.run` | Main loop, paced to `detector_fps` |
| `Engine._clock_guard` | Resets timers if the PC clock goes back |
| `Engine._signal_lost` | Raises signal-lost at most once per second |
| `Engine._due` | Rate limit per stage (PPE, fire, pose, analytics) |
| `Engine._exclusion` | Fire-exclusion mask of the hot-process zones active now |
| `Engine._step` | **One frame**: detect, track, PPE, fire, pose, analytics, rules, events |
| `Engine._mark_movement` | Has a person moved (dummy/poster filter) |
| `Engine._filter_fire` | Drops colour-only "fire" on people, vehicles or degraded images |
| `take_compliance` / `reset_scene_reference` / `stop` | Stats, re-learn, stop |

**runtime.py**: ONNX runtime and models.

| function | what it does |
|---|---|
| `_ort` / `providers` | Loads onnxruntime (telemetry off); GPU or CPU |
| `find_model_dir` / `_hashes` / `_inside` | Model folder, hash list, safe paths |
| `verified_model_file` | Hash-checked extra model file (YuNet) |
| `Registry` (`has` / `session`) | Verifies manifest and model hashes; creates sessions |
| `letterbox` / `_grids` / `nms` | Pre- and post-processing |
| `YoloxDetector.__call__` | Detection |
| `PoseEstimator.__call__` | 17 keypoints per person |

**rules.py**: findings.

| function | what it does |
|---|---|
| `EVENT_TYPES` | Every event type: label, severity, category |
| `Finding` / `Ctx` | One rule hit / everything the rules need for one frame |
| `Persistence.held` / `since` / `gc` | "Condition held for T seconds" timers |
| `is_static_person` / `ppe_judgeable` | Dummy filter; can PPE be judged |
| `RuleEngine.evaluate` | Runs every rule family |
| `_camera` | Signal lost, camera covered / blurred / moved |
| `_ppe` | Required PPE per person, with voting and persistence |
| `_fire` | Fire and smoke voting, hot spots, emission, thermal |
| `_zones` | Intrusion, danger, crane, conveyor, lane, loitering, crowding, lone worker |
| `_behaviour` | Man-down, SOS, phone, smoking, running |
| `_vehicles` | Proximity, walkway, parking, speed, wrong way |
| `_housekeeping` | Obstruction, missing equipment, conveyor stopped, abandoned object |
| `_lines` | Tripwires and gate counting |
| `_is_lying` / `_ok` / `_phone_on_person` / `_inside_frac` / `_union` | Helpers |

**ppe.py**: PPE observations.

| function | what it does |
|---|---|
| `CLASS_MAP` | Model class name to (item, wearing) |
| `coverage` | Per item: "direct" (has a no_ class) or "absence" (inferred) |
| `REGION` / `_assign` | Body band of each item; which person a PPE box belongs to |
| `_absence_visible` / `ABSENCE_MIN_PX` | Is the person big enough and the item's band in the frame |
| `from_model` / `_from_dets` | Model detections (plus inference) into per-person observations |
| `helmet_basic` / `vest_basic` / `basic` | Colour analysis without a model |

**tracker.py**: `Track` (box, speed, history, `stationary_for`), and `Tracker.update` / `_match` / `_predict` / `_apply` (greedy IoU, high and low score association).

**fire.py**: `FireAnalyzer.analyze` (model plus colour plus flicker, exclusion mask) and `FireRegion`.

**analytics.py**: `CameraHealth.update` (covered, blur, dark, glare, moved) and `SceneAnalytics.update` (per-zone motion, change, conveyor, opacity, thermal).

**zones.py**: zones.

| function | what it does |
|---|---|
| `PPE_ITEMS` / `KINDS` | PPE labels; every zone kind with its defaults |
| `Zone.new` / `param` / `pixels` / `active_now` | Create; parameter with default; pixel points; schedule check |
| `ZoneSet.load` / `save` | Encrypted file |
| `ZoneSet._zone` / `_zones` | Validated dict to Zone; a bad zone is skipped on load and the whole import is refused |
| `to_json` / `import_json` / `add` / `remove` / `get` / `of_kind` | Export, import, list |

**learning.py**: false-alarm memory.

| function | what it does |
|---|---|
| `CRITICAL` / `INSTANT` | Types that can never be silenced / that skip the adaptive hold |
| `descriptor` | 272-number "look" of a region (colour plus edges) |
| `LearningStore.teach` / `forget` / `clear` | Store or remove operator verdicts |
| `mute` / `muted` / `active_mutes` / `unmute_all` | Time-limited mutes (critical: at most 1 h, and only downgraded) |
| `judge` | Compares a new alert with learned samples: alarm, suppress or review |
| `summary` / `counts` | For the Learning dialog |
| `AdaptiveTuner.refresh` / `get` / `table` | Extra hold and confidence per rule and zone from 30 days of reviews |

**geometry.py**: `iou`, `iou_matrix`, `foot`, `center`, `point_in_poly`, `box_overlap_poly`, `segments_cross`, `side_of_line`, `dist`, `expand`, `clip_box`, `poly_mask`, `angle_deg`.

### 5.4 Events, data, outputs

**events.py**

| function | what it does |
|---|---|
| `Event` | One event row (`stamp`, `rank`) |
| `EventDB` (`_load` / `save` / `insert` / `update` / `delete` / `get` / `query` / `older_than` / `add_stat` / `stats`) | In-memory SQLite, saved as an encrypted image with a `.bak` |
| `EvidenceStore` (`put` / `get` / `writer` / `decrypt_to` / `remove` / `size_bytes`) | Encrypted evidence files `<id>.<part>.pgv` |
| `annotate` | Box and banner on the snapshot |
| `_ClipJob` (`feed` / `covers` / `run` / `_encode`) | Pre-roll plus post-roll piped through ffmpeg into an encrypted clip |
| `EventManager.submit` | **The filter chain**: mute, then adaptive, then cooldown, then learning |
| `_held_extra` / `_base_conf` | Adaptive extra hold; base confidence |
| `_create` | Evidence, clip, DB row, audit, then siren/relay/UI listeners |
| `_clip_finished` / `clip_ready` | Clip state |
| `set_status` / `acknowledge_all` / `delete` | Operator actions (audited) |
| `teach` / `forget` / `mute` | Learning |
| `_save_loop` / `retention` / `stop` | Housekeeping |

**app_state.py**: `AppState` wires everything.

| function | what it does |
|---|---|
| `apply_network_policy` | Gives the allow-list to the guard; firewall notice |
| `rtsp_credentials` / `set_rtsp_credentials` | Camera password in the vault |
| `restart_source` / `start` / `shutdown` | Lifecycle |
| `_maintenance` / `_flush_compliance` | Per-minute stats, hourly retention |
| `mark_false_alarm` / `mark_real_alarm` | Operator verdict, then learning and a retraining frame |
| `save_retrain_frame` / `retrain_count` / `export_retrain` | Retraining data |
| `_on_guard_block` / `notice` / `pop_notices` | Guard blocks to audit; UI notices |

**sources.py**

| function | what it does |
|---|---|
| `list_cameras` | USB camera indices |
| `LowLightEnhancer` | CLAHE for dark frames |
| `RingBuffer` (`offer` / `since` / `subscribe`) | Last N seconds as JPEG, for pre-roll |
| `VideoSource._rtsp_url` | Validated LAN URL, strict firewall check, credentials |
| `VideoSource._open` / `run` / `_loop` | Opens RTSP, file or USB; reconnects with backoff |
| `latest` / `signal_ok` / `restart` / `stop` | API for the engine and UI |

**alarm.py**: `Siren` (`play`, `mute`), `modbus_write_coil`, `Relay` (`pulse`, `release`, `test`), `AlarmOutputs.on_event` (severity to siren and relay).

**config.py**

| function | what it does |
|---|---|
| `DEFAULTS` | Every setting with its default (the only schema) |
| `recordings_dir_problem` / `network_path_problem` | Folder checks |
| `Settings.load` / `save` / `update` / `get` | HMAC-signed JSON; tamper falls back to defaults |

**ffmpeg_util.py**: `TrustedFFmpeg.prepare` (copy, hash, lock, allow-list), `popen` / `run`, `probe_encoders`, `video_codec_args`.

**reports.py**: `summarize`, `_cell` / `to_csv` (formula-safe), `to_html` (escaped), `hourly_matrix`.

**diagnostics.py**: `collect` / `export`, a support zip without evidence or secrets.

### 5.5 UI (`app/ui/`)

**main_window.py**

| function | what it does |
|---|---|
| `MainWindow.__init__` | Tabs, footer, status bar, tray, shortcuts, timers |
| `lock` / `unlock` / `show_unlocked` / `_check_idle` | PIN lock and idle lock |
| `apply_capture_block` / `showEvent` / `changeEvent` | Screen-capture block; stay hidden while locked |
| `_setup_statusbar` / `_update_statusbar` | Camera / AI / alerts / disk / security labels |
| `_setup_tray` / `_tray_clicked` / `_refresh_tray` / `hide_to_tray` | Tray icon |
| `_silence_siren` | Mutes the siren for 5 min (audited) |
| `_on_event` / `_notification_clicked` / `show_event` | New-alarm pop-up; jump to the event |
| `export_support_report` / `show_help` / `show_about` | Menus |
| `closeEvent` / `_quit_app` | Close goes to the tray; quit needs the PIN |

**live_tab.py**: `_tick` (frames and banner), `_refresh_side` (alert list, Now / Engine boxes, escaped), `_ack_all`, `_open_alert`, `_missed` (save a missed event for retraining), `_pause`.

**alerts_tab.py**

| function | what it does |
|---|---|
| `refresh` / `current` / `select` / `show_event` | Filtered list; keeps the selection in sync |
| `_selected` | Snapshot and details (escaped) |
| `_status` | Real alarm / False alarm, which teaches learning |
| `_mute` / `_comment` / `_play` / `_delete` | Operator actions |
| `_export` / `_blur_faces` | Unencrypted export with warning and face blur |

**zones_tab.py**: `_build_props`, `_fill_params`, `_pick` (load a zone into the form), `_ppe_note` (which PPE can be checked), `_start_draw` / `_click` / `_finish` (drawing), `_start_cal` / `_finish_cal` (metres per pixel), `_save`, `_delete`, `_export` / `_import`, `_relearn`, `_freeze`, `_tick`.

**settings_tab.py**: builds every settings group; `_save` validates, saves, audits old and new values (no secrets) and restarts the source; `_scan`, `_pick_file`, `_pick_dir`, `_test_relay`, `_export_retrain`, `_learned`.

**security_tab.py**: `refresh` / `_gather` / `_apply_status` (protection status in a thread), `_change_pin`, `_toggle_fw`, `_verify_audit`, `_verify_all`, `_view_audit`, `_save_lock`, `_ack`.

**lock_dialog.py**: `PinSetupDialog`, `UnlockDialog` (`_try`, `_tick` lockout countdown, `_forgot`), `ask_recovery_file`, `RecoveryExportDialog`, `FirstRunDialog`.

**Other UI files**

| file | contents |
|---|---|
| `learning_dialog.py` | `refresh` (patterns, tuning, mutes, escaped), `_forget`, `_clear`, `_unmute` |
| `player.py` | `PlayerDialog`: decrypts to a private temp file (`_decrypt`), plays, shreds on close (`_release`, `_shred_retry`) |
| `video.py` | `VideoCanvas.paintEvent`: zones, boxes, PPE tags, skeleton, banner; mouse for drawing |
| `reports_tab.py` | `BarChart`, `refresh`, `_csv`, `_pdf`, `_target` (blocks network paths) |
| `about.py` | Splash, About, Help |
| `nav.py` | `SideNav` sidebar |
| `theme.py` | `apply_theme`, palettes |

### 5.6 Build, tools, training

| file | what it does |
|---|---|
| `build_app.py` | PyInstaller one-file build (`write_build_info`, `main`) |
| `tools/fetch_models.py` | Downloads YOLOX, RTMPose and YuNet (hash-pinned), validates them in onnxruntime, copies custom models, writes manifest and hashes |
| `tools/audit_deps.py` | pip-audit; tagged releases fail on fixable advisories |
| `tools/notices.py` | Native component versions plus licence notices next to the exe |
| `tools/run_tests.py` | Runs `tests/` with GitHub annotations |
| `training/prepare_dataset.py` / `ppe_exp.py` / `make_model_json.py` | Offline custom PPE / fire model training |
| `.github/workflows/build.yml` | Windows build, then a tag-only release job |

---

### 5.7 Added or changed in v2.3.0 (third review round)

Review these first if you already reviewed v2.2. The reasons are in [SECURITY-REVIEW.md section 6](SECURITY-REVIEW.md).

| File | Function / field | What it does | What to check |
|---|---|---|---|
| `app/engine/rules.py` | `Finding.inferred` | True when a PPE "missing" verdict came only from absence inference (no negative class) | Set only in `_ppe` when every negative observation has `ABSENCE_CONF` |
| `app/events.py` | `EventManager.submit` (cooldown keys) | Critical findings outside a zone de-duplicate per person, not for the whole view | A second man-down by another person within the cooldown alarms again |
| `app/engine/zones.py` | `PARAM_RANGES`, `param_range`, `clean_params` | Type-check and clamp zone parameters; drop text, NaN and unknown keys | Used in `ZoneSet._zone` (load/import) and in the zone editor (widget ranges + save) |
| `app/engine/zones.py` | `ZoneSet._zones` | Import errors name the zone by number only | No text from the file reaches a dialog |
| `app/engine/pipeline.py` | `Engine.run`, `_engine_fault`, `fault` | Whole loop guarded; 20 failures in a row raise `engine_fault`; status bar shows AI FAULT | The thread can never end while the app runs |
| `app/engine/pipeline.py` | `_clock_guard` | Also resets `_gc_at`, `_lone_ok`, `_crossed`, `_glare_since` | Clock set back: no false lone-worker alarm |
| `app/engine/rules.py` | `_lines`, crowding in `_zones` | Confirmed tracks only | Flicker tracks do not trip lines or count |
| `app/sources.py` | `_loop` (`session_start`) | 10 s no-frame timeout counts from the new connection | No instant reconnect loop |
| `app/events.py` | `retention` | Storage cap counts only files of known events | Orphaned files of an older vault never cause deletion of current evidence |
| `app/events.py` | `_ClipJob.cancelled`, `delete` | Clip deleted while recording is shredded by the job at the end | No clip left without an event |
| `app/events.py` | `EventDB._load`, `update`, `decrypt_to` | Invalid DB set aside; empty update ignored; partial plaintext shredded | A locked file still stops startup (no silent overwrite) |
| `app/alarm.py` | `Relay._on_cfg`, `_set_cfg`, `_retry_later` | OFF goes to the device that was switched ON; failed OFF retried for 1 h | Change relay settings while the hooter sounds: it still switches off |
| `app/config.py` | `_coerce` | Settings must have the type of their default | A wrong type keeps the default for that key only |
| `app/ffmpeg_util.py` | `TrustedFFmpeg._check_inputs` | Refuses an `-i` without the local-only protocol whitelist | lavfi test source is the only exception |
| `app/security/vault.py` | `read_recovery` | Refuses scrypt parameters other than n 2^17-2^18, r 8, p 1-4 | Old recovery files (n 2^17) still work |
| `main.py` | `main` (startup `try`), `_fatal` | Startup error -> message box, hard exit; PlayerDialogs released after `app.exec()` | No invisible process without monitoring |
| `main.py` | `_open_vault` (restore path) | Restoring while old data exists stores a permanent warning | Shown in the Security tab |
| `app/ui/main_window.py` | `lock`, `unlock`, `showEvent`, `_unlock_or_minimize` | Tabs hidden while locked (privacy cover); no-tray mode minimises instead of hiding | Restore from the taskbar while locked shows only the PIN prompt |
| `app/ui/*_tab.py` | after every `QFileDialog` | `if ... self.win.locked: return` | The app locked during the dialog: nothing is exported or imported |
| `app/ui/security_tab.py` | `_verify_all` | Strict check of every evidence file; clips being recorded are skipped | A cut-off clip shows INCOMPLETE |
| `app/ui/settings_tab.py` | `_scan`, `_save` | "No camera found" keeps the configured index; replay file must not be on a network drive | |
| `app/ui/player.py` | `_shred_retry`, `_external_started` | Temp clip shredded until it is gone; external player opened once | |
| `tests/test_review_round3.py` | - | Regression tests for this round | Runs in CI |

### 5.8 Added in v2.4.0 (government / PSU compliance, GOVT-DEPLOYMENT-CHECKLIST.md section 7)

| File | Function | What to check | Expected |
|---|---|---|---|
| `app/compliance.py` | `file_hashes`, `section63_certificate` | Hashes computed from the files actually written by this export | Same digest as `certutil -hashfile <file> SHA256` |
| `app/compliance.py` | `privacy_notice_html` | Every user field passes `html.escape` | No markup from Settings reaches the QTextDocument |
| `app/compliance.py` | `export_logs` | `.partial` folder + `os.replace`; never deletes; refuses nothing itself | A crash leaves no half folder named as complete |
| `app/compliance.py` | `clock_source`, `ClockWatch` | `w32tm.exe` from System32 only, allow-listed in `main.py`; no window (`CREATE_NO_WINDOW`) | Only reads the time configuration, no network |
| `app/events.py` | `EventDB.__init__`, `set_legal_hold`, `delete`, `retention` | Column migration for old DBs; held events skipped by retention, storage cap and Delete | `delete()` returns False for a held event |
| `app/app_state.py` | `_maintenance`, `export_logs_now`, `check_clock_sync`, `_check_clock_jump` | Each job in its own try/except; network folder refused | One failure does not stop retention |
| `app/config.py` | `load`, `update` | `log_export_dir` on a network path is rejected / reset | Security-relevant key, audited |
| `app/i18n.py` | `t`, `set_mode` | Display only: stored labels, audit and reports stay English | Unknown text returns unchanged |
| `app/ui/alerts_tab.py` | `_export_files`, `_hold` | Certificate written next to the export; hold needs a reference and the app unlocked | Delete disabled while held |
| `app/ui/security_tab.py` | `_save_compliance`, `_privacy_notice`, `_export_logs` | Diff audited; PDF not on a network drive | |
| `tests/test_compliance.py` | - | Tests for all of the above (no Qt except one skip-able check) | Runs in CI |

## 6. How to test what you reviewed

**Automatic (no camera needed)**
- `python tools/run_tests.py` runs on every push in GitHub Actions ("Build secure EXE").
- Locally, with Python 3.11: `python -m unittest discover -s tests -t . -v`.
- `tests/test_engine.py` covers rules, tracker, zones, PPE coverage, LAN policy, reports and hardening.
- `tests/test_security.py` covers the vault, DPAPI, rollback, crypto and audit.
- `tests/test_learning.py` covers the false-alarm memory and the tuner.

**Manual test plan (on the plant PC)**

| # | Do this | Expected |
|---|---|---|
| 1 | Unplug the network cable of the camera | "Signal lost" event within seconds; reconnects by itself |
| 2 | Walk into a restricted zone | Intrusion alarm after the hold time; siren and relay |
| 3 | Stand in a work zone without a helmet | `no_helmet` after about 3 s |
| 4 | Lie down on the floor (with a colleague watching) | `man_down` after `man_down_seconds` |
| 5 | Lighter or flame in view (outside hot zones) | Fire alarm (critical) |
| 6 | Mark an event "False alarm", repeat the same situation | Second event is auto-suppressed (non-critical) or "Check" (critical) |
| 7 | Settings → set the RTSP URL to a public IP | Refused |
| 8 | Security tab → apply the firewall rule, turn on strict mode, restart | Camera opens only while the rule matches |
| 9 | Lock the app (Ctrl+L) | Monitoring continues; nothing can be changed without the PIN |
| 10 | Security tab → Verify audit log / Verify all evidence | All OK |
| 11 | Wrong PIN 5 times | Growing lockout; entries in the audit log |
| 12 | Delete `vault.key` and start | Asks you to type NEW VAULT (old data detected) |

---

## 7. Known limitations

These are listed in [SECURITY-REVIEW.md](SECURITY-REVIEW.md) §3 and §4. The main ones:
- FFmpeg parses the camera stream in-process.
- There is a single PIN, with no admin/operator split.
- Strict network mode is off by default.
- Inferred PPE is weaker than a model with `no_…` classes.
