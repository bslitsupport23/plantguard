# Settings reference

This page lists every key of `app/config.py` `DEFAULTS`. Settings are stored in `%LOCALAPPDATA%\PlantGuard\settings.json`, signed with an HMAC (`Vault.settings_mac`). If the file is edited outside the app, the change is rejected, all defaults are restored, and the audit log records `settings_tampered`. Unknown keys are ignored.

`Settings.update()` validates three keys: `recordings_dir` (`recordings_dir_problem`), `rtsp_url` (`lan.rtsp_problem`) and `relay_modbus_host` (`lan.is_private_ipv4`). The Settings tab writes an audit entry `settings_changed` that lists the changed keys and their old -> new values (the RTSP URL redacted, values cut to 60 characters, credentials never). Changing any of `source_type, camera_index, rtsp_url, rtsp_transport, require_firewall_for_rtsp, replay_file, low_light_enhance, relay_type, relay_modbus_host` or the credentials calls `AppState.restart_source()`.

"UI" gives the location in the app. **–** means the setting is not exposed in the UI and keeps its default (the signed file cannot be edited by hand).

## Camera source

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `source_type` | str | `"usb"` | `usb`, `rtsp` or `file` (replay a local video) | `VideoSource._open`, `lan.allowed_hosts/endpoints`, `AppState.apply_network_policy` | Settings → Camera → Source |
| `camera_index` | int | `0` | USB camera index | `VideoSource._open` | Settings → Camera → USB camera (+ *Scan*) |
| `camera_backend` | str | `"dshow"` | `dshow`, `msmf` or `any` (`sources.BACKENDS`) | `VideoSource._open`, `list_cameras` | – |
| `camera_width` | int | `1280` | Requested USB width | `VideoSource._open` | – |
| `camera_height` | int | `720` | Requested USB height | `VideoSource._open` | – |
| `camera_fps` | int | `25` | Requested USB fps | `VideoSource._open` | – |
| `rtsp_url` | str | `""` | `rtsp://<private IPv4>[:port]/path`, without credentials | `VideoSource._rtsp_url`, `lan.*`, firewall policy | Settings → Camera → RTSP address. User and password go in separate fields and are stored in the vault (`rtsp_credentials`) |
| `rtsp_transport` | str | `"tcp"` | `tcp` or `udp`. With `udp` the guard and the firewall allow any port on the camera IP | `VideoSource._open`, `lan.allowed_endpoints` | Settings → Camera → Transport |
| `require_firewall_for_rtsp` | bool | `False` | Strict network mode: the RTSP camera is opened only while the Security-tab firewall rule matches the current camera IP and ports (`firewall.matches`) | `VideoSource._rtsp_url` | Settings → Camera → Strict network mode |
| `replay_file` | str | `""` | Local video path (no URL, no UNC path) | `VideoSource._open` | Settings → Camera → Video file |
| `camera_name` | str | `"Camera 1"` | Display name; stored in each event's `camera` column | `EventManager` (at start), window title, PDF title | Settings → Camera → Camera name (restart needed) |
| `low_light_enhance` | bool | `False` | CLAHE when the mean brightness is ≤ 90 | `VideoSource._loop` | Settings → Camera → Low-light enhancement |

## Inference

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `inference_device` | str | `"auto"` | `auto` (CUDA or DirectML if present), `gpu` or `cpu` | `Registry` / `runtime.providers` (read at engine start) | Settings → Detections → Inference device (restart needed) |
| `detector_fps` | float | `8.0` | Maximum rate of the main loop (detector + rules) | `Engine.run`, compliance `dt` | Settings → Detections → Analyses per second |
| `ppe_fps` | float | `4.0` | PPE stage rate | `Engine._due("ppe")` | – |
| `fire_fps` | float | `4.0` | Fire stage rate (one vote per analysis) | `Engine._due("fire")` | – |
| `pose_fps` | float | `4.0` | Pose stage rate | `Engine._due("pose")` | – |
| `analytics_fps` | float | `2.0` | Pixel analytics and camera health rate | `Engine._due("ana")` | – |
| `person_conf` | float | `0.45` | Person confidence. Detections below `0.55 ×` this value are dropped; the value itself maps to the tracker's 0.5 threshold | `Engine._step` | Settings → Detections → Person confidence |
| `vehicle_conf` | float | `0.45` | Same, for vehicles | `Engine._step` | – |
| `ppe_conf` | float | `0.45` | PPE model threshold; base for adaptive `conf_add` on PPE events | `Engine._step`, `EventManager._base_conf` | Settings → Detections → PPE confidence |
| `ppe_infer_missing` | bool | `True` | For PPE items the model knows only positively (e.g. `goggles` without `no_goggles`), "not seen on a person who is close enough and fully in view" counts as missing. Off: such items cannot alarm | `Engine.ppe_coverage`, `ppe.from_model` | Settings → Detections → Infer missing PPE |
| `fire_conf` | float | `0.40` | Fire model threshold; base for adaptive `conf_add` on Fire events | `Engine._step`, `EventManager._base_conf` | Settings → Detections → Fire confidence |

## Detections

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `detect_ppe` | bool | `True` | PPE stage and PPE rules | `Engine._step`, `RuleEngine.evaluate` | Settings → Detections |
| `detect_fire` | bool | `True` | Fire and hot-spot rules (plus emission and thermal, which live in `_fire`) | same | Settings → Detections |
| `detect_smoke` | bool | `True` | Smoke | same | Settings → Detections |
| `detect_pose` | bool | `True` | Pose stage and all Behaviour rules (also gates man-down without a model) | same | Settings → Detections |
| `detect_vehicles` | bool | `True` | Vehicle classes in the detector and the Vehicle rules | same | Settings → Detections |
| `detect_camera_health` | bool | `True` | Camera rules, **including `signal_lost`** | `RuleEngine.evaluate` | Settings → Detections |
| `detect_housekeeping` | bool | `True` | Keep-clear, equipment, conveyor stopped, abandoned object | `RuleEngine.evaluate` | Settings → Detections |
| `global_ppe` | str (CSV) | `"helmet,vest"` | PPE required wherever no zone sets `required_ppe` (not inside `restricted` zones). `""` = none | `RuleEngine._ppe` | Settings → Detections → PPE required everywhere (only helmet, vest, goggles, gloves and safety_shoes can be ticked) |
| `man_down_seconds` | int | `10` | Lying-still time before `man_down` | `RuleEngine._behaviour` | Settings → Detections → Man-down after |
| `fire_confirm_frames` | int | `6` | N of the last 10 fire analyses (smoke: `max(N,10)` of 16) | `RuleEngine._fire` | Settings → Detections → Fire: frames that must agree |
| `violation_confirm_seconds` | float | `3.0` | PPE violation hold time | `RuleEngine._ppe` | Settings → Detections → PPE violation must last |
| `alert_cooldown_seconds` | int | `120` | Repeat window per key and per type+zone | `EventManager.submit` | Settings → Detections → Repeat the same alert after |

## False-alarm reduction

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `learning_enabled` | bool | `True` | Judge new events against the learned memory. Teaching still works when this is off | `EventManager.submit` | Settings → False-alarm reduction & learning |
| `learning_strictness` | float | `0.90` | Similarity threshold. UI choices: 0.84 aggressive, 0.90 balanced, 0.95 cautious | `LearningStore.judge` | same → Suppression |
| `adaptive_sensitivity` | bool | `True` | Extra hold and confidence from `AdaptiveTuner` | `EventManager.submit` | same |
| `quality_gate` | bool | `True` | Degraded-image gate (see DETECTIONS) | `Engine._step` | same |
| `ignore_static_persons` | bool | `True` | Track `moved` flag; static tracks are ignored after 600 s | `Engine._mark_movement` | same |
| `fire_ignore_on_people` | bool | `True` | Drop colour-only flame or hot spots on persons and vehicles | `Engine._filter_fire` | same |

## Evidence

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `recordings_dir` | str | `DATA_DIR\Evidence` | Evidence folder; local fixed drive only | `Settings.recordings_dir` → `EvidenceStore` (at start) | Settings → Evidence → Folder (restart needed) |
| `save_clips` | bool | `True` | Encode a clip per incident | `EventManager._create` | Settings → Evidence |
| `preroll_seconds` | int | `8` | Seconds before the event; also sizes the `RingBuffer` (`max(10, pre+3)` s) at start | `VideoSource.__init__`, `_ClipJob` | Settings → Evidence → Clip pre-roll (restart needed to grow the buffer) |
| `postroll_seconds` | int | `7` | Seconds after the event | `_ClipJob` | Settings → Evidence → Clip post-roll |
| `clip_fps` | int | `10` | Ring-buffer sampling and clip frame rate | `RingBuffer`, `_ClipJob._encode` | – |
| `clip_height` | int | `720` | Maximum ring-buffer frame height | `RingBuffer.offer` | – |
| `video_crf` | int | `26` | libx264 CRF | `_ClipJob._encode` | – |
| `blur_faces_in_exports` | bool | `True` | Blur faces in exported snapshots (YuNet, else Haar). If blurring fails, the snapshot is not exported | `AlertsTab._export` | Settings → Evidence |
| `save_retrain_frames` | bool | `True` | Store frames for *False alarm* and *Missed event* | `AppState.save_retrain_frame` | Settings → Retraining data |
| `delete_after_days` | int | `90` | Age limit for retention (0 = off) | `EventManager.retention` (hourly) | Settings → Evidence → Keep events for |
| `max_storage_gb` | float | `50` | Evidence size cap; the oldest events are deleted until below 90 % of it | `EventManager.retention` | Settings → Evidence → Max storage |

## Alarm outputs

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `alarm_sound` | bool | `True` | PC siren for high and critical events with status `new` | `AlarmOutputs.on_event` | Settings → Alarm outputs |
| `alarm_popup` | bool | `True` | Bring the window to the front on critical events (only when unlocked) | `MainWindow._on_event` | Settings → Alarm outputs |
| `notifications` | bool | `True` | Tray notification for medium and above | `MainWindow._on_event` | Settings → Alarm outputs |
| `relay_type` | str | `"none"` | `none`, `serial` or `modbus` | `Relay`, `lan.allowed_hosts` | Settings → Alarm outputs → Hooter / beacon relay |
| `relay_serial_port` | str | `"COM3"` | Serial port (9600 baud) | `Relay._set` | Serial port |
| `relay_serial_on` | str (hex) | `"A00101A2"` | Bytes sent to switch on | `Relay._set` | Serial ON bytes |
| `relay_serial_off` | str (hex) | `"A00100A1"` | Bytes sent to switch off | `Relay._set` | Serial OFF bytes |
| `relay_modbus_host` | str | `""` | Private IPv4 of the Modbus-TCP module (port 502, unit 1) | `modbus_write_coil`, guard and firewall allow-list | Modbus IP |
| `relay_modbus_coil` | int | `0` | Coil address | `Relay._set` | Modbus coil |
| `relay_min_severity` | str | `"high"` | Lowest severity that pulses the relay | `AlarmOutputs.on_event` | Relay from severity |
| `relay_seconds` | int | `10` | Pulse length | `Relay.pulse` | Relay on for |

## Security

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `auto_lock_minutes` | int | `10` | Idle auto-lock (0 = never) | `MainWindow._check_idle` | Security → Lock settings |
| `lock_on_hide` | bool | `True` | Lock when the window is minimised or hidden to the tray | `MainWindow.changeEvent`, `hide_to_tray` | Security → Lock settings |
| `block_screen_capture` | bool | `False` | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on the main window and the player | `MainWindow.apply_capture_block`, `PlayerDialog.showEvent` | Security → Lock settings |

## App

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `start_minimized` | bool | `False` | Start locked in the tray | `main.main` | Settings → App |
| `start_with_windows` | bool | `True` | HKCU Run key with `--tray` | `main.main`, `SettingsTab._save` | Settings → App |
| `theme` | str | `"dark"` | `dark`, `light` or `system` | `ui.theme.apply_theme` | Settings → App → Theme |

## Government / PSU compliance (v2.4)

| Key | Type | Default | Meaning | Used in | UI |
|---|---|---|---|---|---|
| `ui_language` | str | `"bilingual"` | `bilingual` (English / हिंदी for navigation, buttons, alarm names, statuses) or `en`. Applied at start | `i18n.set_mode` in `MainWindow.__init__` | Security → Government / PSU compliance |
| `organisation_name` | str | `"SAIL Bokaro Steel Plant"` | Printed on the section 63 certificate and the CCTV notice | `compliance.section63_certificate`, `compliance.privacy_notice_html` | same |
| `privacy_contact` | str | `""` | Grievance officer (DPDP) shown on the CCTV notice | `compliance.privacy_notice_html` | same |
| `log_export_dir` | str | `""` | Local / USB folder for the daily copy of `audit.log` + `logs/` (CERT-In 180 days). `""` = off. Network paths are rejected (security-relevant key, audited) | `AppState.export_logs_now` | same |

## Per-zone parameters (`app/engine/zones.py` `KINDS[kind]["params"]`)

These are not part of `DEFAULTS`. They are stored per zone in `zones.pgz` and edited in **Zones & rules → Rule settings**. `Zone.param(key)` falls back to the kind default and then to the code default.

| Kind | Params (default) |
|---|---|
| `work_area` | `max_people` 0, `lone_worker_minutes` 0, `dwell_seconds` 0 |
| `restricted` | `grace_seconds` 1.5 |
| `danger` | `grace_seconds` 1.0, `only_when_moving` False, `motion_threshold` 0.02 |
| `crane` | `motion_threshold` 0.015, `grace_seconds` 1.0 |
| `hot_process` | `exclude_fire` True |
| `vehicle_only` | `grace_seconds` 2.0 |
| `traffic` | `speed_limit_kmh` 10.0, `meters_per_pixel` 0.0, `direction_deg` -1.0 |
| `no_parking` | `stationary_seconds` 120 |
| `keep_clear` | `static_minutes` 3.0, `change_fraction` 0.25 |
| `equipment_spot` | `static_minutes` 2.0, `change_fraction` 0.35 |
| `conveyor` | `stopped_seconds` 30, `person_alarm` True |
| `emission` | `opacity_threshold` 0.35, `seconds` 20 |
| `no_smoking` | `phone` True, `smoking` True |
| `thermal` | `temp_min_c` 0.0, `temp_max_c` 500.0, `alarm_c` 120.0, `seconds` 5 |
| `tripwire` | `direction` 0 |
| `height`, `pedestrian_only`, `gate` | none |

Every zone also has `enabled`, `required_ppe` (defaults from `KINDS[kind]["ppe"]`), `schedule` (`""` or `HH:MM-HH:MM`), `days` and `severity` (`""` = rule default).
