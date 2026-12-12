# Detections

This page lists every event type in `app/engine/rules.py` `EVENT_TYPES`. "Held T" means `Persistence.held(key, cond, now, T)`: the condition must stay true for T seconds. If a key goes 5 s without being evaluated, its timer restarts. After this step, `EventManager.submit` applies mutes, adaptive tuning, the cooldown (`alert_cooldown_seconds`, default 120 s) and the learned memory (see [ARCHITECTURE.md §7](ARCHITECTURE.md#7-false-alarm-reduction)).

Severity is the default from `EVENT_TYPES`. Unless a row says otherwise, a zone's `severity` field overrides it only for: PPE findings (the first zone with `required_ppe`), intrusion, danger_zone, under_load, conveyor_person, person_in_vehicle_lane and tripwire.

## Common preconditions

- People and vehicles must be confirmed tracks (`Track.confirmed`, ≥ 3 hits). Vehicles are tracked only when `detect_vehicles` is on. Objects (`backpack`, `handbag`, `suitcase`) and phones need the YOLOX `detector` model; the HOG fallback detects people only.
- "In zone" means `geometry.box_overlap_poly`: one of 3 sample points on the box's bottom edge lies inside the polygon. Only zones where `Zone.active_now()` is true count (`enabled`, `days`, `schedule`).
- A "static" person (`is_static_person`) has not moved more than 0.5 × box height since appearing, for ≥ 600 s (`ignore_static_persons`).
- Degraded image (`quality_gate`): camera health reports covered, blur, dark or glare.

## PPE (category PPE, gated by `detect_ppe`; skipped entirely on a degraded image)

Common logic, `RuleEngine._ppe`:

1. Skip the person unless it is confirmed, height ≥ 70 px, and passes `ppe_judgeable`: top ≥ 4 px from the image edge, box ≥ 2 px from either side, IoU ≤ 0.35 with every other person, not static.
2. Required items:
   - the union of `required_ppe` from the zones the person is in;
   - if none of those zones has `required_ppe`, use `global_ppe` instead (unless the person is in a `restricted` zone);
   - intersect the result with `Engine.ppe_checkable()`: `{helmet, vest}` in basic mode; with a model, the items in `Engine.ppe_coverage()` (direct items, plus absence-inferred items while `ppe_infer_missing` is on).
3. Verdict per item: take the observations from the last 4 s (`attrs["ppe_obs"]`, collected at `ppe_fps`). If there are ≥ 3, a negative share ≥ 0.7 gives False and ≤ 0.3 gives True; otherwise None.
4. Alarm when False is held for `violation_confirm_seconds` (3.0). Key `no_<item>:<track>`. `conf` is the mean confidence of the negative observations.

| Type | Label | Sev. | Model / fallback | Limitations and false-alarm causes |
|---|---|---|---|---|
| `no_helmet` | No helmet / hard hat | high | PPE model (`no_helmet`, `head`, `no_hardhat`, `NO-Hardhat`), or basic: `ppe.helmet_basic` (saturated or white top band = helmet; < 12 % coloured and > 25 % dark = no helmet) | Basic mode: dark-coloured helmets, caps, back-lighting and dust. Not run on IR images |
| `no_vest` | No high-vis vest | medium | PPE model (`no_vest`, `NO-Safety Vest`), or basic: `ppe.vest_basic` (fluorescent lime or orange plus reflective strips; < 4 % = no vest) | Basic mode: orange or yellow work wear counts as a vest; a dirty vest under sodium light reads as no vest |
| `no_goggles` | No safety goggles | medium | PPE model (`no_goggles`), or inferred from a positive-only `goggles` class (person ≥ 200 px) | Small object; needs a close camera |
| `no_face_shield` | No face shield | high | PPE model (`no_face_shield`), or inferred (≥ 160 px) | - |
| `no_gloves` | No safety gloves | medium | PPE model (`no_gloves`, `hand`), or inferred (≥ 160 px) | Hands are often occluded, so prefer the negative class |
| `no_mask` | No mask / respirator | medium | PPE model (`no_mask`, `NO-Mask`), or inferred (≥ 180 px) | - |
| `no_ear_protection` | No ear protection | low | PPE model (`no_ear_protection`, `no_earmuffs`), or inferred (≥ 200 px) | Ear plugs are invisible: inferred alarms are only meaningful for ear muffs |
| `no_fire_suit` | No fire-proximity suit in hot area | critical | PPE model (`no_fire_suit`), or inferred (≥ 110 px) | The default `hot_process` zone requires it |
| `no_harness` | No safety harness at height | critical | PPE model (`no_harness`), or inferred (≥ 140 px) | The default `height` zone requires it |
| `no_safety_shoes` | No safety shoes | low | PPE model (`no_safety_shoes`, `no_boots`), or inferred (≥ 140 px, feet inside the frame) | Feet hidden behind objects can look "not seen" |

PPE findings are keyed per track, but the cooldown also uses the key `"<type>:<zone_id>"`. A finding that comes from `global_ppe` has `zone_id=""`, so it is de-duplicated across the whole view: a second person without a helmet within the cooldown raises no new event.

> **How "missing" is decided (`ppe.coverage`, `Engine.ppe_coverage`):**
> - **direct**: the model has a negative class for the item. It is False when that class is detected.
> - **absence**: the model has only a positive class for the item, and `ppe_infer_missing` is on (the default). The observation is False with confidence `ppe.ABSENCE_CONF` (0.5) when all of these hold:
>   - no positive detection is assigned to the person;
>   - the person is at least `ppe.ABSENCE_MIN_PX[item]` tall;
>   - the person's box and the item's body band are fully inside the frame.
>
>   This is not done on IR images. The usual 3-of-4 s and ≥ 70 % voting and the hold time still apply.
> - Items with neither kind of class are not checkable, and the zone editor says that they will never alarm.
>
> The full `training/ppe_classes.txt` now has a negative class for every item, so a model trained on it checks everything directly. Models trained on the older list (helmet, vest and gloves negatives only) use absence for the rest.

## Fire (category Fire, gated by `detect_fire` / `detect_smoke`)

Analysis runs at `fire_fps` through `FireAnalyzer.analyze`. Regions inside `hot_process` zones that are active now (schedule and days apply) and have `exclude_fire` (default True) are dropped. `Engine._filter_fire` then removes:
- basic (colour) fire and hot-spot regions on a degraded image (camera covered or blurred, or glare lasting 10 s or more);
- with `fire_ignore_on_people` on, basic regions that are more than 60 % inside a person or vehicle box and smaller than 40 % of it.

| Type | Label | Sev. | Trigger | Model / fallback | Limitations |
|---|---|---|---|---|---|
| `fire` | Fire / flame | critical | Fire regions present **and** ≥ `fire_confirm_frames` (6) of the last 10 analyses had a fire region. Key `fire`. Zone severity is not applied | `fire` model (classes `fire`/`flame`, ≥ `fire_conf`) plus the always-on colour+flicker check: R > 175, R ≥ G > B, R−B > 70, S > 70, V > 160, flicker std ≥ 9, area ≥ 12 px at 320 px width | Torches, tapping and slag outside hot-process zones; beacons when on-people filtering is off. Needs ≥ 5 frames of history |
| `smoke` | Smoke | high | Smoke regions present and ≥ `max(fire_confirm_frames, 10)` of the last 16 analyses had smoke. Needs `detect_smoke` | `fire` model class `smoke`; basic smoke (grey, moving, low-texture, ≥ 3 % of the frame) runs **only when no fire model is loaded** | Steam, dust and fog. Basic smoke is not filtered by the quality gate |
| `hot_spot` | Molten metal / hot material outside hot zone | critical | Any hot-spot region held for 2 s. Needs `detect_fire` | Colour only: V > 245, H ≤ 35, S > 60, flicker ≤ 14, area ≥ 30 px. The model never produces hot spots | Sunlit metal, lamps and headlights. Draw `hot_process` zones over every normal glow |
| `emission` | Abnormal dust / fume / steam emission | medium | `emission` zone: `ZoneState.opacity` > `opacity_threshold` (0.35), held `seconds` (20). Opacity = 1 − current contrast / peak contrast; 0 while the peak is < 4 | Pixel analytics (`analytics_fps`) | Night and lighting changes lower the contrast. The peak decays slowly (0.999 per update). Evaluated only when fire or smoke detection is on |
| `thermal_hotspot` | Thermal hot-spot above limit | high | `thermal` zone: temperature (99.5th percentile grey mapped linearly to `temp_min_c`..`temp_max_c`) > `alarm_c` (120), held `seconds` (5) | Grey-scale thermal stream only | No radiometric calibration. Wrong on colour cameras or with AGC |

## Zone (category Zone; no global toggle)

| Type | Label | Sev. | Trigger (zone kind, params) | Limitations |
|---|---|---|---|---|
| `intrusion` | Restricted-zone intrusion | high | Confirmed, non-static person in a `restricted` zone, held `grace_seconds` (kind default 1.5; code fallback 1.0). Use `schedule`/`days` for time windows | Detector false positives. Static persons are ignored |
| `danger_zone` | Person in danger zone | high | Person in a `danger` zone; if `only_when_moving`, the zone's non-person motion must be > `motion_threshold` (0.02). Held `grace_seconds` (1.0) | Motion includes lighting flicker and dust |
| `under_load` | Person under suspended load / crane path | critical | Person in a `crane` zone while the zone's non-person motion is > `motion_threshold` (0.015). Held `grace_seconds` (1.0) | Static persons are **not** excluded. Any motion counts as a moving load (e.g. a passing vehicle) |
| `conveyor_person` | Person on / too close to conveyor | critical | Person in a `conveyor` zone with `person_alarm` (True). Held `grace_seconds` (fallback 1.0; not in the kind defaults) | Static persons not excluded |
| `tripwire` | Guard rail / barricade crossed | high | `tripwire` line: the person's foot path (last two history points) crosses the line; at most once per 2 s per (line, track). `direction` 0 = both ways, ±1 = the side reached. No persistence (`INSTANT`) | Id switches and box jitter near the line |
| `crowding` | Too many people in area | medium | More than `max_people` (0 = off) persons in the zone, held 5 s | Only `work_area` exposes the param in the UI |
| `lone_worker` | Lone worker in hazardous area | medium | `lone_worker_minutes` > 0: at most 1 confirmed person, with exactly 1 seen within the last 5 s, held `lone_worker_minutes × 60`. Key `lone:<zone>` | An empty zone for more than 5 s resets the timer |
| `loitering` | Prolonged stay / loitering | low | `dwell_seconds` > 0: a non-static person in the zone for `dwell_seconds`. No zone severity | A track id change restarts the timer |

Gate lines (`gate`) only count in and out (`RuleEngine.counters`); they raise no event.

## Behaviour (category Behaviour, gated by `detect_pose`)

`phone_use`, `smoking`, `running` and `sos` (`DETAIL_TYPES`) are dropped on a degraded image. Keypoints count as fresh when `kp_t` is less than 2 s old.

| Type | Label | Sev. | Trigger | Model / fallback | Limitations |
|---|---|---|---|---|---|
| `man_down` | Man down / fall | critical | `_is_lying` (pose: shoulder-to-hip angle > 60° from vertical; otherwise box width > 1.25 × height - with the YOLOX detector only: HOG boxes have a fixed upright shape, so **without the detector model man-down cannot fire**) **and** still (`stationary_for(now, 0.25)` ≥ min(2 s, 0.7 × `man_down_seconds`)), held `man_down_seconds` (10). The detail says "fall detected" if the height dropped below 60 % of its 1–3 s earlier maximum | Works without the pose model (box shape), but not without the detector model | Crouching or kneeling workers and people lying under machines. A box cut by the image edge looks wide. Needs `detect_pose` on even without a model |
| `sos` | SOS - both hands raised | high | Both wrists above the nose (keypoint score ≥ 0.3), held 3 s | Pose model required | Stretching, reaching up and waving |
| `phone_use` | Mobile phone use in restricted area | medium | Person in a `no_smoking` zone with `phone` (True): a COCO `cell phone` (score ≥ 0.35) whose centre lies within the person box (±10 % width, top 60 %), **or** a wrist within 0.1 × height of an ear. Held 4 s | Detector model; pose for the wrist rule | Radios, hands at the ear or helmet strap |
| `smoking` | Smoking in no-smoking area | high | `no_smoking` zone with `smoking` (True): wrist within 0.07 × height of the nose, counted at most once per 2 s; ≥ 3 counts in 45 s raise the event (`INSTANT`, no persistence) | Pose model required | Drinking, eating, wiping the face |
| `running` | Running on the shop floor | low | Height > 80 px, history > 8 points, `body_speed(1.0)` > 1.6 body heights/s, held 1.5 s. Whole view, no zone | Detector | Camera shake, id switches, perspective near the camera |

## Vehicle (category Vehicle, gated by `detect_vehicles`)

`VEHICLES` = car, truck, bus, motorcycle, forklift, loader, dumper, tractor, vehicle. The COCO model provides only car, truck, bus and motorcycle; a forklift is often seen as a truck or car, or missed.

| Type | Label | Sev. | Trigger | Limitations |
|---|---|---|---|---|
| `vehicle_proximity` | Person too close to moving vehicle | critical | Vehicle moving (foot speed > 0.12 × vehicle height per s) and a person's foot point inside the vehicle box expanded by 35 % horizontally and 15 % vertically; persons more than 60 % inside the vehicle box (the driver) are skipped. Held 0.4 s | 2-D proximity: perspective overlap raises false alarms |
| `vehicle_in_walkway` | Vehicle in pedestrian walkway | high | Vehicle bottom edge in a `pedestrian_only` zone, held 1 s | — |
| `person_in_vehicle_lane` | Pedestrian in vehicle lane | medium | Non-static person in a `vehicle_only` zone, held `grace_seconds` (2.0). This rule is in `_zones`, so it runs even when `detect_vehicles` is off | — |
| `overspeed` | Vehicle over-speed | medium | `traffic` zone with `meters_per_pixel` > 0 (Zones → *Calibrate…*): `speed_px × mpp × 3.6` > `speed_limit_kmh` (10), held 1.5 s | One calibration for the whole image, so perspective makes far vehicles read slower |
| `wrong_way` | Vehicle driving the wrong way | medium | `traffic` zone with `direction_deg` ≥ 0 (0 = right, 90 = down): moving and the velocity's dot product with the allowed direction < −0.5 × speed, held 2 s | Turning vehicles |
| `illegal_parking` | Vehicle parked in no-parking / emergency lane | low | Vehicle in a `no_parking` zone and stationary (≥ 2 s within 10 % of its height), held `stationary_seconds` (120) | The track must survive (tracker `max_age` is 2 s; the persistence gap is 5 s) |

## Housekeeping and process (gated by `detect_housekeeping`; skipped when degraded or when `camera_moved`)

| Type | Label | Sev. | Trigger | Limitations |
|---|---|---|---|---|
| `obstruction` | Keep-clear area blocked | medium | `keep_clear` zone: a reference is learned (zone ≤ 15 % covered by people or vehicles and motion < 0.01); then more than `change_fraction` (0.25) of the zone differs from it by > 30 grey levels while motion < 0.02, held `static_minutes` (3) × 60 s. Category Housekeeping | Lighting changes (the reference follows only while change < 5 %); shadows. Use *Re-learn empty scene* after a layout change |
| `equipment_missing` | Safety equipment missing or moved | high | `equipment_spot` zone: same as above with `change_fraction` 0.35 and `static_minutes` 2 | The reference must be learned while the item is in place |
| `abandoned_object` | Unattended object | low | Backpack, handbag or suitcase track stationary ≥ 2 s and no person's foot within 3 × max(object height, 40 px), held 300 s | Needs the detector model; the object must stay detected for 5 min |
| `conveyor_stopped` | Conveyor stopped / jammed | medium | `conveyor` zone: baseline motion (EMA while motion > 0.01) > 0.02 and current motion < 0.25 × baseline, held `stopped_seconds` (30). Category Process | A planned stop or the end of a shift alarms; the baseline does not decay |

## Camera health (category Camera, gated by `detect_camera_health`)

Values come from `CameraHealth.update` at `analytics_fps`, on a grey image 320 px wide. Each flag must be held 10 s (`camera_moved`: 6 s). Zone severity is not applied.

| Type | Label | Sev. | Condition | Limitations |
|---|---|---|---|---|
| `camera_covered` | Camera covered / blocked | high | Grey std < 7 | Fog or a uniform wall in view |
| `camera_blur` | Camera out of focus / lens dirty | medium | Laplacian variance < 0.22 × the median of up to 120 healthy samples (needs ≥ 10), and not covered | Low-texture scenes, heavy dust |
| `camera_moved` | Camera moved / view changed | high | Reference learned after 6 healthy frames; phase-correlation shift > 6 % of the width, or < 30 % of the reference edges still present (skipped if covered or dark) | Large equipment moving through the view. Reset with *Re-learn empty scene* |
| `camera_dark` | Camera image too dark | medium | Mean < 22 | Night without IR |
| `camera_glare` | Camera blinded by glare | low | More than 35 % of pixels > 250 | Furnace opening in view |
| `signal_lost` | Video signal lost | high | `VideoSource.signal_ok()` false (no frame for 3 s or disconnected), held 5 s. Evaluated by `Engine._signal_lost` | **Only raised if `detect_camera_health` is on.** Not raised while detection is paused. It is in `CRITICAL` (and `NOT_LEARNABLE`), and adaptive tuning skips it |
| `engine_fault` | AI analysis stopped (software fault) | high | 20 frame-loop errors in a row (about 10 s), raised once per error streak by `Engine._engine_fault`. The status bar shows "AI FAULT" with the error as tooltip until a frame is analysed again | Always on. In `CRITICAL`, `INSTANT` and `NOT_LEARNABLE`: never suppressed or tuned. Restart the app; send the support report if it repeats |

## Learning classes

| Set (`app/engine/learning.py`) | Members | Effect |
|---|---|---|
| `CRITICAL` | fire, smoke, hot_spot, man_down, under_load, vehicle_proximity, conveyor_person, no_fire_suit, no_harness, sos, signal_lost, engine_fault | A learned match only downgrades to `review` (listed, no siren), and only false samples from the last 7 days count. A mute lasts at most 1 h and also only downgrades to `review`. A new critical event re-arms a silenced siren. The tuner caps are 3 s and +0.10. Retention under the storage cap deletes critical events younger than 30 days last |
| `INSTANT` | tripwire, smoking, engine_fault | No adaptive extra hold or confidence |
| `NOT_LEARNABLE` | signal_lost, engine_fault | Never taught and never judged |
