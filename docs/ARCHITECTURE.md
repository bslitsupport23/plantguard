# PlantGuard architecture

Audience: developers and operators. The doc describes the code as it is in `main.py` and `app/`. Every name it cites (module, class, function, setting) is real.

## 1. Overview

PlantGuard is one Windows process, built as a PyInstaller one-file exe. It reads one camera, runs every analysis locally, and stores all evidence encrypted under `%LOCALAPPDATA%\PlantGuard`. The only network peers it may contact are the configured RTSP camera and an optional Modbus-TCP relay. Both must be literal private IPv4 addresses.

```
                       +-------------------------- PlantGuard.exe (one process) ---------------------------+
                       |                                                                                    |
 USB / RTSP / file --->| VideoSource thread  (app/sources.py)                                               |
   (cv2.VideoCapture)  |   latest frame (lock) ----------------+        RingBuffer (JPEG, ~preroll+3 s)    |
                       |                                       |           |  subscribe(feed)              |
                       |                                       v           v                               |
                       | Engine thread  (app/engine/pipeline.py)          _ClipJob threads (app/events.py) |
                       |   detector -> Tracker -> PPE / fire / pose /       pre+post-roll JPEGs            |
                       |   SceneAnalytics -> RuleEngine -> Findings          -> ffmpeg (pipe) -> MRV1 file |
                       |                                       |                     ^                     |
                       |                                       v                     |                     |
                       |   EventManager.submit()  (filters, learning, evidence, DB, audit) ---+            |
                       |        | listeners (called on the Engine thread)                                  |
                       |        +--> AlarmOutputs.on_event --> Siren / Relay threads (winsound, serial,    |
                       |        |                                Modbus-TCP)                               |
                       |        +--> MainWindow._Sig.event (Qt queued signal) --> UI thread                |
                       |                                                                                    |
                       | EventSaver thread: EventDB.save() / LearningStore.save() every 5 s if dirty       |
                       | Maintenance thread: probe encoders, compliance stats 60 s, retention 1 h          |
                       | Qt UI thread: MainWindow + tabs, QTimers poll Engine.result / VideoSource.latest()|
                       |                                                                                    |
                       | guard (sys.addaudithook): socket / DNS / subprocess / ctypes / startfile policy   |
                       +------------------------------------------------------------------------------------+
                                   |                  |                       |
                     %LOCALAPPDATA%\PlantGuard   HKCU\Software\PlantGuard   Windows Firewall rules
                     (encrypted files, audit.log) (StateGen counter)         (optional, netsh via UAC)
```

## 2. Threads and communication

| Thread (name) | Code | Lifetime | Talks to |
|---|---|---|---|
| Main / Qt UI | `main.main()`, `app/ui/*` | process | Reads `Engine.result`, `VideoSource.latest()`, `EventManager.recent`, `EventDB.query()`, all through QTimers. Writes `Settings`, `ZoneSet`, `Engine.paused`, `Engine.reset_scene_reference()` |
| `VideoSource` | `sources.VideoSource.run` | `AppState.start` to `shutdown` | Stores the newest frame under `_lock` (`latest()` returns `(frame, ts, seq)`). Calls `RingBuffer.offer()`, which runs subscriber callbacks synchronously |
| `Engine` | `pipeline.Engine.run` | same | Polls `src.latest()`. Publishes the immutable `Result` by plain attribute assignment. Calls `EventManager.submit()` |
| `EventSaver` | `EventManager._save_loop` | `EventManager.__init__` to `stop()` | Every 5 s calls `EventDB.save()` if `dirty`, then `LearningStore.save()` if `dirty` |
| `Clip-<eid6>` | `events._ClipJob` | one per incident, about 8 s + 7 s | Gets frames through `ring.subscribe(feed)`. Spawns ffmpeg and an unnamed pump thread that copies ffmpeg stdout into the `EncryptedWriter`. Ends with `EventManager._clip_finished` |
| `Maintenance` | `AppState._maintenance` | `start` to `_stop` | `ff.probe_encoders()` once. Every 60 s `_flush_compliance()` (calls `Engine.take_compliance()` and writes `EventDB.add_stat`). Every hour `EventManager.retention()` |
| `Siren`, `Relay` | `alarm.Siren.play`, `alarm.Relay.pulse` | per alarm | winsound, pyserial, or `modbus_write_coil` |
| `SecStatus`, `VerifyAll` | `ui/security_tab.py` | on demand | Results come back through `SecurityTab._Sig` signals |
| `Decrypt`, `ShredTmp` | `ui/player.py` | per playback | `_Signals.done`; shreds the tmp copy |
| `ExitWatchdog` | `main.main` | after `app.exec()` | `os._exit(1)` if shutdown takes more than 60 s |

Synchronisation:
- `VideoSource._lock` protects the latest frame. `RingBuffer._lock` protects the deque and the listener list.
- `EventDB._lock` (RLock) wraps every SQLite call. The connection is `check_same_thread=False`. `EventDB._save_lock` serialises saves from the saver thread and from shutdown.
- `EventManager._lock` protects `_last` (cooldowns), `_jobs` and `recent` (newest 50 events).
- `LearningStore._lock` protects samples and mutes. `Vault._lock` protects the state store. `AuditLog._lock` serialises appends.
- `Engine.stats_lock` protects the compliance counters.
- Engine-to-UI crossing: `MainWindow.__init__` appends `lambda e: self._sig.event.emit(e)` to `EventManager.listeners`. The Qt signal is queued onto the UI thread (`MainWindow._on_event`).
- UI-to-engine requests are flags handled on the engine thread: `Engine.paused`, `Engine._reset_req`. `ZoneSet.zones` is replaced or mutated by the UI with no lock; the GIL makes this "safe enough".
- `AppState.notices` is a lock-protected queue. `MainWindow._update` pops it every 2 s and shows tray messages.
- The guard's block callback (`AppState._on_guard_block`) writes `blocked_<kind>` audit entries: the first 20, then every 100th.

## 3. Per-frame pipeline (`Engine._step`)

`Engine.run` handles a frame only when `seq` has changed. If there is no new frame and `src.signal_ok()` is false, it calls `_signal_lost()` (rate-limited to 1/s), which evaluates a `Ctx` with `signal_ok=False`. After each step it sleeps for the rest of `1/detector_fps`.

| # | Stage | Rate | Details |
|---|---|---|---|
| 0 | Reset | when requested | `_do_reset()` clears the `CameraHealth` reference and every `ZoneState` |
| 1 | Detector | every step | `YoloxDetector` (`detector` model) or `HogPersonDetector`. Raw threshold 0.25. Wanted classes: `person`, `VEHICLES` (only if `detect_vehicles`), `OBJECTS`, `cell phone` |
| 2 | Pre-filter | every step | Phones with score ≥ 0.35 go to `_phones`. Persons with score < `person_conf*0.55` and vehicles with score < `vehicle_conf*0.55` are dropped. Remaining scores are rescaled so that `*_conf` maps to the tracker's 0.5 threshold |
| 3 | `Tracker.update` | every step | ByteTrack-style. high 0.5, low 0.25, IoU gate 0.25, max_age 2 s. Confirmed after 3 hits |
| 4 | `_mark_movement` | every step | Sets `attrs["anchor"]` and `attrs["moved"]`, used by the static-person filter (`ignore_static_persons`) |
| 5 | Degraded flag | every step | `quality_gate` set and any of `camera_covered/blur/dark/glare` true in `analytics.health.status` |
| 6 | PPE | `ppe_fps` | `ppe.from_model` (model) or `ppe.basic` (colour; skipped while `ir_mode`). Appends `(t, wearing, conf)` to `attrs["ppe_obs"][item]` (deque 24) |
| 7 | Fire / smoke | `fire_fps` | `FireAnalyzer.analyze(frame, exclusion_mask, model_dets, smoke)`. The mask comes from `hot_process` zones that are active now (`Zone.active_now`, so the schedule applies) and have `exclude_fire`. The result goes through `_filter_fire` (person/vehicle and degraded filter) and sets `fire_fresh=True` |
| 8 | Pose | `pose_fps` | `PoseEstimator` on up to 6 of the largest confirmed persons (height ≥ 60 px). Sets `attrs["kp"]` and `attrs["kp_t"]` |
| 9 | Pixel analytics | `analytics_fps` | `SceneAnalytics.update` on enabled zones (camera health, zone motion, change, conveyor baseline, opacity, thermal). Updates `ir_mode = _is_infrared(frame)` |
| 10 | Rules | every step | `RuleEngine.evaluate(Ctx)` on zones where `Zone.active_now()` is true (`enabled`, `days`, `schedule`). Returns `Finding` objects |
| 11 | Events | if findings | `EventManager.submit(findings, frame, now)` (section 6) |
| 12 | Compliance | every step | `observed_person_s` and `violation_person_s` grow by `1/detector_fps` for each confirmed person with a PPE status |
| 13 | Publish | every step | `self.result = Result(...)`: `TrackView` list, fire regions, health, occupancy, gate counters, timings, fps |

`RuleEngine.evaluate` order: occupancy and person-to-zone mapping, then `_camera` (if `detect_camera_health`). If the signal is lost it returns immediately. Otherwise `_ppe` (if `detect_ppe` and not degraded), `_fire` (if `detect_fire` or `detect_smoke`), `_zones` (always), `_behaviour` (if `detect_pose`; `DETAIL_TYPES` dropped when degraded), `_vehicles` (if `detect_vehicles`), `_housekeeping` (if `detect_housekeeping`, not degraded, not `camera_moved`), and `_lines` (always). Per-rule timing uses `Persistence.held(key, cond, now, seconds, gap=5)`. See [DETECTIONS.md](DETECTIONS.md).

## 4. Event path (`EventManager.submit`, then `_create`)

1. Unknown types (not in `EVENT_TYPES`) are dropped.
2. Mute: `LearningStore.muted(type, zone_id, now)` drops the finding. Types in `learning.CRITICAL` are never dropped. A muted critical finding is recorded with status `review` and the note "rule muted by operator", so it appears in the list but triggers no siren.
3. Adaptive tuning applies when `adaptive_sensitivity` is on and the type is not in `INSTANT` and is not `signal_lost`. `AdaptiveTuner.get()` returns `extra_hold` (checked by `_held_extra`) and `conf_add`. A finding with `0 < conf < 1` is dropped if `conf < min(0.95, base + conf_add)`. The base is `ppe_conf` for PPE, `fire_conf` for Fire, otherwise 0.5.
4. Cooldown: the keys are `f.key` plus `"<type>:<zone_id>"` when the finding has a zone or a track. The finding is dropped if any key fired less than `alert_cooldown_seconds` ago.
5. Learned memory: when `learning_enabled` is on and a frame exists, `LearningStore.judge()` returns `alarm`, `suppress` or `review`. This sets the event status to `new`, `suppressed` or `review`. A suppressed event blocks only its own key, for 10 cooldowns. A review event blocks only its own key, for 1 cooldown.
6. `_create`:
   - Writes the annotated `snap` and the clean `raw` JPEG to `EvidenceStore`.
   - Starts or joins a `_ClipJob`: an alert at time t joins any live job with `t <= t_end - 2`, and `clip_id` points at the job owner. This needs `save_clips` and a status other than `suppressed`.
   - Calls `EventDB.insert`.
   - Writes the audit entry: `safety_event` for status `new`, `safety_event_<status>` otherwise.
   - Adds the event to `recent` and calls the listeners.
7. Listeners:
   - `AlarmOutputs.on_event` acts only on status `new`. A new critical event clears `Siren.muted_until`, so a silenced siren re-arms. The siren sounds for high and above when `alarm_sound` is on. The relay pulses when the rank is at least `relay_min_severity`.
   - `MainWindow._on_event` updates the tray. For status `new` it shows a tray notification for medium and above (when `notifications` is on). For critical events it brings the window to the front, if `alarm_popup` is on and the app is unlocked.

## 5. Startup and shutdown

Startup (`main.py`):
1. `guard.install()`. This runs before any third-party import and also sets the HF/telemetry offline env vars and drops the proxy env vars.
2. `paths.ensure_dirs()`, then logging to `logs/app.log` (rotating, 2 MB × 3).
3. `QApplication`, dark theme, icon.
4. Single instance: `instance.acquire()` (mutex `Local\PlantGuard.SingleInstance`). A second launch signals `PlantGuard.Show` and waits up to 8 s for `PlantGuard.Ack`. If there is no ack, it offers `instance.end_all()` on a verified PlantGuard PID.
5. Splash screen, unless the app was launched with `--tray`.
6. `winapi.kill_children_with_me()` (job object with KILL_ON_JOB_CLOSE). Allow-lists netsh, icacls and whoami. `guard.allow_startfile_dir(TMP_DIR)`. `acl.restrict_to_user(DATA_DIR)`.
7. `TrustedFFmpeg.prepare()`: copy to `bin/`, SHA-256 check, read-lock, allow-list.
8. `_open_vault()`: first-run create or restore, key-unavailable restore or new vault, state-missing recovery, and PIN creation.
9. `AuditLog(...)` with its anchor in the vault state. A startup warning goes into the vault `warnings`. Then the `.running` marker (unclean-exit flag) and the `app_start` audit entry.
10. `AppState(vault, audit, ff)`:
    1. `Settings` (HMAC check).
    2. Evidence dir, `.pgvault` marker and ACL.
    3. `EvidenceStore`, `EventDB`, `ZoneSet`, `LearningStore`.
    4. `apply_network_policy()`.
    5. `VideoSource`, then `EventManager` (starts `EventSaver`), then `AlarmOutputs`, then `Engine`.
    6. Guard block callback.
11. `state.start()`: wipe `tmp/`, start `VideoSource`, start `Engine` (models load on the engine thread in `_load_models`; `Engine.ready` is set afterwards), start `Maintenance`.
12. Autostart (HKCU Run key, value `PlantGuard`, with `--tray`) is enabled or disabled from `start_with_windows`.
13. `MainWindow`. If the vault is new, the window opens unlocked and offers a recovery-key export. If launched from startup or with `start_minimized`, the app stays locked in the tray. Otherwise it shows `show_unlocked()` (PIN prompt).

Shutdown (tray *Quit* or Ctrl+Q needs the PIN and a confirmation; it writes audit `monitoring_stopped_by_user`):
1. `app.exec()` returns. The show timer stops, the tray and window hide, and `ExitWatchdog` starts (60 s).
2. `AppState.shutdown()`:
   1. `_stop.set()`, `engine.stop()`, `src.stop()`, then `engine.join(5)`.
   2. `alarms.relay.release()` switches a latched relay off.
   3. `_flush_compliance()`.
   4. `events.stop()`: `stopping=True`, join the saver for up to 6 s, `db.save()`, join clip jobs for up to 30 s in total (they stop waiting for post-roll and encode what they have), `db.save()` again, then save learning.
   5. Wipe `tmp/`, then audit `app_exit`.
3. Remove `.running`, run `primary.release()` (removes `.pid`), `logging.shutdown()`, then `os._exit(rc)`.

## 6. Data on disk

`DATA_DIR` = `%LOCALAPPDATA%\PlantGuard`, resolved through the Known-Folder API. When not frozen, the `MR_DATA_DIR` env var overrides it (tests only). Format "MRV1" is the AEAD container in `security/crypto.py`; the next column gives its *kind* label.

| Path | Format / kind | Key | Written by | Notes |
|---|---|---|---|---|
| `vault.key` | `MRK1` + DPAPI blob (entropy `PlantGuard/vault/v1`) | DPAPI current user | `Vault._install_master` | 32-byte master key |
| `state.mrs` | MRV1 `state`, JSON | `state_key` | `Vault._save_state` (each `Vault.set`, including every audit append through the anchor) | PIN scrypt record, `fails`, `lock_until`, `anchor`, `gen`, `counter_ok`, `warnings`, `lan_hosts`, `rtsp_credentials`, `recovery_exported` |
| HKCU `Software\PlantGuard\StateGen` | REG_BINARY, DPAPI(gen ‖ HMAC) | `mr/rollback/v1` | `RollbackCounter.set` | Anti-rollback for `state.mrs`. Off Windows it is the `.stategen` file |
| `settings.json` | Plain JSON + `_mac` (HMAC-SHA256) | `settings_key` | `Settings.save` | No secrets. A bad MAC means defaults are used, plus audit `settings_tampered` |
| `audit.log` | JSON lines, HMAC chain | `audit_key` | `AuditLog.append` | fsync on every line |
| `events.pgdb` (+ `.bak`) | MRV1 `events`, serialized SQLite | `kek` | `EventDB.save` (EventSaver, shutdown) | Tables `events` and `stats`. The previous copy is kept as `.bak` |
| `zones.pgz` | MRV1 `zones`, JSON `{format, zones}` | `kek` | `ZoneSet.save` (UI) | Normalised polygons |
| `learning.pgl` | MRV1 `learning`, JSON `{format, samples, mutes}` | `kek` | `LearningStore.save` (EventSaver) | Up to 5000 samples |
| `retrain/*.pgv` | MRV1 `retrain`, JPEG | `kek` | `AppState.save_retrain_frame` | Name: `YYYYmmdd-HHMMSS-<reason>-<eid or live>.pgv` |
| `<recordings_dir>/<eid>.snap.pgv` / `.raw.pgv` / `.clip.pgv` | MRV1 `snap:<eid>` / `raw:<eid>` / `clip:<eid>` | `kek` | `EvidenceStore.put`, `_ClipJob` (`EncryptedWriter`) | The default `recordings_dir` is `DATA_DIR\Evidence`. Clips are fragmented MP4 |
| `<recordings_dir>/.pgvault` | Text with the vault fingerprint | none | `AppState.__init__` | Marks a folder that belongs to the vault (then ACL-restricted) |
| `tmp/` | Plain MP4 | none | `PlayerDialog` | Shredded on close and at every start and exit |
| `bin/ffmpeg.exe` | Binary | SHA-256 pinned to the bundled copy | `TrustedFFmpeg.prepare` | Stable path for the firewall rule |
| `logs/app.log*` | Text | none | logging | Camera passwords are redacted (`lan.redact`) |
| `firewall_hosts.txt` | JSON `{hosts, ports}` | none | `firewall.add_rules` | Used only by `firewall.matches()` for a notice |
| `.running`, `.pid` | Text | none | `main.py`, `instance.Primary` | Unclean-exit flag, PID for stale-instance handling |
| `models/` (optional) | ONNX + `manifest.json` + `MODELS-SHA256.txt` | SHA-256 list | build server | Searched after the bundled `models/` (`paths.MODEL_DIRS`) |
| `*.unreadable-<ts>`, `vault.key.replaced-<ts>`, `*.orphan-<ts>` | — | — | loaders, `Vault` | Files that fail to load are set aside, never overwritten |

## 7. False-alarm reduction

| Layer | Where | Setting | Effect |
|---|---|---|---|
| Persistence | `rules.Persistence.held` | per rule (see DETECTIONS) | A condition must hold for T seconds. A key not seen for 5 s restarts its timer |
| Fire voting | `RuleEngine.fire_votes` / `smoke_votes` | `fire_confirm_frames` | `fire` needs N of the last 10 fire analyses. `smoke` needs `max(N,10)` of the last 16 |
| Quality gate | `pipeline.DEGRADED_KEYS`, `rules.DETAIL_TYPES` | `quality_gate` | No PPE, no `phone_use/smoking/running/sos`, no housekeeping, and no colour-only fire or hot spot while the image is covered, blurred, dark or glared |
| IR gate | `pipeline._is_infrared` | always | No basic colour PPE on a grey image (mean saturation < 12) |
| PPE judgeability | `rules.ppe_judgeable` | always | Skips a person whose top is within 4 px of the image edge, whose box is within 2 px of either side, who has IoU > 0.35 with another person, or who is static |
| Static persons | `rules.is_static_person`, `Engine._mark_movement` | `ignore_static_persons` | A track that never moved more than 0.5 × its height in 600 s is ignored for PPE, restricted, danger, vehicle_only and loitering |
| Fire on people | `Engine._filter_fire` | `fire_ignore_on_people` | Drops a basic fire or hot-spot region that is more than 60 % inside a person or vehicle box and smaller than 40 % of that box |
| Hot-process exclusion | `Engine._exclusion`, `FireAnalyzer._excluded` | zone `exclude_fire` | No fire, smoke or hot spot inside `hot_process` zones while the zone's schedule is active |
| Cooldown | `EventManager.submit` | `alert_cooldown_seconds` | At most one event per key (and per type plus zone) per window |
| Mutes | `LearningStore.mute/muted` | Alerts tab, *Mute…* (15 min to 8 h) | Drops findings of that type in that zone. A mute with `zone_id==""` applies to all zones. `CRITICAL` types: the mute is capped at 1 h and only downgrades the event to `review` |
| Learned memory | `LearningStore.judge` | `learning_enabled`, `learning_strictness` | Compares the 272-d `descriptor()` (HSV histogram + gradient grid) with samples of the same type and zone at a nearby place (`_near`: IoU ≥ 0.2 or centres within 8 %). Matching a false sample with similarity ≥ threshold suppresses (`suppress`), or downgrades to `review` for types in `CRITICAL`. A similar *true* sample (≥ min(thr, best_f) − 0.05) wins and the alarm goes through. With ≥ 3 false samples and 0 true ones, the threshold drops to `max(0.75, strictness−0.08)` (learned ignore area). `CRITICAL` raises it to at least `min(0.97, strictness+0.04)`, and only false samples from the last 7 days count for critical types |
| Teaching | `AppState.mark_false_alarm` / `mark_real_alarm` → `EventManager.teach` | Alerts tab buttons | Takes the descriptor from the stored `raw` (or `snap`) frame and box. Re-labelling an event replaces its sample. `signal_lost` is not learnable |
| Adaptive tuner | `learning.AdaptiveTuner` | `adaptive_sensitivity` | Per (type, zone), over the last 30 days: `net = max(0, false_alarm − 2·ack)`. `extra_hold = min(8 s, net)` (3 s for CRITICAL types). `conf_add = min(0.20, 0.03·net)` (0.10 for CRITICAL). Cached for 300 s; forced refresh on review |
