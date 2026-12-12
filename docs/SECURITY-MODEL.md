# Security model

This page describes the controls as they are implemented in `app/security/*`, `app/config.py`, `app/ffmpeg_util.py` and `app/engine/runtime.py`. For the user-facing summary, see [../SECURITY.md](../SECURITY.md).

## 1. Assets and threats

| Asset | Threat | Main control |
|---|---|---|
| Evidence (snapshots, clips), event DB, zone layout, learned patterns, retraining frames | Copying of the data folder, stolen or decommissioned disk, other Windows users, backup or sync tools | AES-256-GCM (MRV1), master key under DPAPI, folder ACLs |
| Integrity of evidence and the log | Silent edits, swapping files between events, deletion of log lines | AEAD with a kind label, HMAC hash chain plus an anchor in encrypted state |
| Detection configuration | Editing `settings.json` to disable fire detection or point the camera at the internet | HMAC-signed settings; LAN validation on load and on update |
| Plant network / data exfiltration | A library or code path phoning home, DNS, a hostile URL in the RTSP field | Audit-hook guard, private-IPv4 allow-list, FFmpeg protocol whitelist, optional Windows Firewall |
| UI access at an unattended console | Someone viewing, deleting or exporting evidence | PIN (scrypt) with lockout, auto-lock, lock on hide |
| PIN lockout and audit anchor | Restoring an old `state.mrs` | Rollback counter in HKCU, DPAPI-protected and HMAC-bound |
| Models and ffmpeg | A swapped binary producing wrong results or running code | SHA-256 pinning, read-lock on ffmpeg |

**Out of scope** (the code states these limits itself): malware or a person already running as the unlocked Windows user, and local administrators. Admins can take ownership of files; the encryption still protects the content. The guard is also not a sandbox against native code inside the process. See §11.

## 2. Offline guard (`app/security/guard.py`)

`guard.install()` runs at the top of `main.py`, before any third-party import. It calls `sys.addaudithook(_hook)`; audit hooks cannot be removed. It also sets `HF_HUB_OFFLINE`, `TRANSFORMERS_OFFLINE`, `HF_DATASETS_OFFLINE`, `HF_HUB_DISABLE_TELEMETRY` and `DO_NOT_TRACK` to 1, and removes `HTTP(S)_PROXY`.

| Audit event | Policy |
|---|---|
| `socket.__new__` | AF_INET6 is always blocked. AF_INET is allowed only while the LAN allow-list is non-empty |
| `socket.connect`, `socket.sendto` | Allowed only if the address is an allow-listed IP **and** the port is in `_lan_ports[ip]` (`None` = any port) |
| `socket.getaddrinfo` | Allowed only for a literal allow-listed IP. All other name resolution is blocked |
| `socket.bind`, `sendmsg`, `gethostbyname/addr`, `getnameinfo`, `getservbyname`, `urllib.Request`, `http.client.connect`, ftplib, smtplib, poplib, imaplib, nntplib, telnetlib | Always blocked |
| `subprocess.Popen` | Allowed only for executables registered with `allow_executable`: the verified `bin/ffmpeg.exe`, and `System32\netsh.exe`, `icacls.exe`, `whoami.exe` and `w32tm.exe` (read-only `/query /source` for the clock-sync check). The check is by normalised path or `os.path.samestat`. On success it sets a one-shot `popen_ok` flag for the thread |
| `_winapi.CreateProcess` | Allowed only right after an allowed `Popen` on the same thread. Direct `_winapi` and `multiprocessing` launches are blocked |
| `os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn`, `pty.spawn` | Blocked |
| `ctypes.dlopen` | Blocked for names containing ws2_32, wsock32, winhttp, wininet, urlmon, mswsock, dnsapi, iphlpapi, wsnmp32, rasapi32, libcurl or libssl |
| `os.startfile` | Allowed only for `.mp4`, `.mkv`, `.m4a` or `.wav` files inside `allow_startfile_dir` folders (`TMP_DIR`) |

A block raises `PermissionError`, increments `guard.stats` and calls the block callback. That callback (`AppState._on_guard_block`) writes `blocked_network` or `blocked_process` audit entries: the first 20, then every 100th.

## 3. LAN allow-list (`app/security/lan.py`)

- `parse_rtsp(url)` accepts only `rtsp://` URLs whose host is a literal IPv4 address in 10/8, 172.16/12 or 192.168/16. It rejects control characters, non-ASCII characters and the characters `"'<>|\`. A `#` anywhere, or an `@` inside the host part, is rejected too (these let a URL hide a different real host). The default port is 554.
- `allowed_hosts(settings)` returns the camera IP (when `source_type == "rtsp"`) and the Modbus host (when `relay_type == "modbus"`).
- `allowed_endpoints(settings)` returns, per IP:
  - camera: `{rtsp port}` for TCP; `None` (any port) for `rtsp_transport == "udp"`, because RTP ports are negotiated;
  - Modbus: `{502}`.
- `AppState.apply_network_policy()` pushes both into `guard.set_lan_hosts` and `guard.set_lan_ports`. It runs at start and on every `restart_source()`. Changes are stored in the vault (`lan_hosts`) and audited (`lan_allow_list`).
- Validation also runs on settings load (`Settings.load` clears a bad `rtsp_url` and flags the file as tampered) and on update (`Settings.update` raises `ValueError`).
- Credentials are never part of `rtsp_url`. The Settings tab rejects an `@` in the authority part. They are kept in the vault state (`rtsp_credentials`) and injected URL-encoded only in `VideoSource._rtsp_url`. Logs and the UI show `lan.redact(url)`.
- FFmpeg (OpenCV capture): `OPENCV_FFMPEG_CAPTURE_OPTIONS` sets `protocol_whitelist;rtsp,rtp,tcp,udp` for RTSP and `protocol_whitelist;file` for replay. The clip encoder always gets `-protocol_whitelist file,pipe` (`ffmpeg_util.LOCAL_ONLY`).

## 4. Windows Firewall (`app/security/firewall.py`)

Rules are added and removed from **Security → Add / Remove firewall rule**. This is enabled only in the frozen exe. One UAC prompt runs `cmd.exe /s /c "<netsh … & netsh …>"` through `winapi.run_elevated`.

| Rule name | Program | Dir | Remote IP | Ports |
|---|---|---|---|---|
| `PlantGuard-Block-<i>-out` | `i=0` the exe (`sys.executable`), `i=1` `bin/ffmpeg.exe` | out | `lan.complement_ranges(hosts)` + all IPv6, or `any` when there are no hosts | all |
| `PlantGuard-Block-<i>-in` | same | in | any | all |
| `PlantGuard-Ports-<i>-<j>-tcp` | same, for each of up to 2 port-restricted hosts | out | the host | `lan.port_complement(allowed)` |
| `PlantGuard-Ports-<i>-<j>-udp` | same | out | the host | all UDP |

- The rules are block-only, because Windows block rules override allow rules. "Everything except X" is therefore written as the complement ranges.
- Hosts without a port restriction (UDP transport) get no port rules.
- `firewall_hosts.txt` stores the hosts and ports the rule was built for. `firewall.matches()` compares it with the current policy, and `AppState.apply_network_policy` posts a "re-apply" notice when they differ (for example after the camera IP changed).
- The OpenCV capture runs inside the app process, so the exe rule also covers its native sockets.

## 5. Vault, DPAPI, PIN and recovery (`app/security/vault.py`)

Key hierarchy (all derived with `crypto.hkdf(master, info)`, HKDF-SHA256, no salt):

| Key | HKDF info | Use |
|---|---|---|
| master | — (32 random bytes) | `vault.key` = `b"MRK1"` + `CryptProtectData(master, entropy=b"PlantGuard/vault/v1")` for the current user |
| `kek` | `mr/kek/v1` | Wraps the per-file data key (DEK) of every MRV1 file except `state.mrs` |
| `state_key` | `mr/state/v1` | Wrapping key for `state.mrs` |
| `audit_key` | `mr/audit/v1` | HMAC for the audit chain |
| `settings_key` | `mr/settings/v1` | HMAC for `settings.json` |
| counter key | `mr/rollback/v1` | HMAC for the rollback counter |
| fingerprint | `mr/fp/v1` | SHA-256 → 16 hex characters, shown as `XXXX-XXXX-XXXX-XXXX` |

- **The PIN gates the UI only.** The master key is unlocked by DPAPI at start, so monitoring and recording continue while the app is locked.
  - Rules (`pin_problem`): 6–12 digits; not a single repeated digit; not a sequence; not a common PIN.
  - Storage: scrypt (n=2^15, r=8, p=1) with a 16-byte salt, kept in `state.mrs`.
  - Lockout: 5 free attempts, then `30 × 2^(fails−5)` s, capped at 3600 s (`FREE_ATTEMPTS`, `MAX_LOCKOUT`).
  - Failures and lockouts are audited (`unlock_failed`, `lockout`).
- **Locking:** Ctrl+L, idle `auto_lock_minutes`, and `lock_on_hide`. On lock, open dialogs are rejected and the window is hidden. Quitting requires the PIN.
- **Recovery key** (`export_recovery`): passphrase of at least 12 characters, scrypt (n=2^17, r=8, p=1), AES-GCM of the master key with AAD `b"MR-recovery-v1"`. It is saved as JSON (`*.mrkey`) together with the fingerprint.
  - Restoring re-installs the master key (any old `vault.key` is renamed `vault.key.replaced-<ts>`), rebuilds the state and forces a new PIN.
  - *Forgot PIN* in `UnlockDialog` requires `matches_recovery`.
  - Before restoring on a PC that already holds evidence, `main._confirm_recovery_matches` compares fingerprints with `DEFAULT_RECORDINGS_DIR/.pgvault` and warns if they differ.
- **Key unavailable** (DPAPI fails because of another account, a password reset or a copied file): the user can restore from the recovery key, or type `NEW VAULT` to call `start_new_vault()`, which renames the old files `.orphan-<ts>`.

## 6. Rollback counter (`RollbackCounter`)

- Every `_save_state` increments `state["gen"]`. It writes `HKCU\Software\PlantGuard\StateGen` (REG_BINARY) as `DPAPI(gen(8, big-endian) ‖ HMAC(counter_key, b"gen"‖gen))`. Test vaults use `StateGen-<hash>`; on non-Windows the counter lives in a `.stategen` file.
- `_load_state` raises `StateMissing` in either case:
  - `gen` is lower than the counter (an old copy was restored);
  - the counter is missing or invalid while the state says `counter_ok` and `gen > 1` (the counter was deleted).
- If the counter cannot be written, it is not enforced (`counter_ok` stays False).
- `StateMissing` at start offers two ways out: the recovery key, then `reset_state_with_master()`; or "Start a new empty vault" (typed `NEW VAULT`, old evidence stays unreadable, a warning is stored). Quitting is the third choice.
- Exporting the recovery key needs the current PIN as well, and the file cannot be saved to a network path.

## 7. MRV1 AEAD file format (`app/security/crypto.py`)

All integers are big-endian.

```
header   "MRV1" | version=1 (1) | kind_len (1) | kind (ASCII) | file_id (16) | base_nonce (8) | wrap_nonce (12) | wrapped_dek (48)
         wrapped_dek = AES-256-GCM(kek, wrap_nonce, dek[32], AAD = "MRV1"|ver|kind_len|kind|file_id)
chunks   ct_len (4) | AES-256-GCM(dek, nonce = base_nonce || idx(4), plaintext ≤ 1 MiB, AAD = file_id || idx(8) || final(1))
```

- Every file has its own random DEK. Changing any byte fails authentication.
- The chunk index is in both the nonce and the AAD, so chunks cannot be reordered. The last chunk has `final=1`, so truncation is detected; data after the final chunk is rejected.
- `EncryptedReader.chunks(allow_truncated=True)` is used only for clips (playback, export and verification), so a crash mid-encode stays readable.
- `EncryptedWriter` opens the file with mode `xb` (never overwrites) and advances the chunk index before encrypting (no nonce reuse after a failed write). It emits partial chunks every 3 s and fsyncs every 10 s.
- `write_encrypted_file` is atomic: temp file, fsync, `os.replace`.
- The kind binds a file to its role and, for evidence, to its event. `_parse_header` compares the kind in constant time.

| Kind | File | Key |
|---|---|---|
| `state` | `state.mrs` | `state_key` |
| `events` | `events.pgdb` (+ `.bak`) | `kek` |
| `zones` | `zones.pgz` | `kek` |
| `learning` | `learning.pgl` | `kek` |
| `retrain` | `retrain/*.pgv` | `kek` |
| `snap:<eid>`, `raw:<eid>`, `clip:<eid>` | `<recordings_dir>/<eid>.<part>.pgv` | `kek` |

Unreadable `events`, `zones` and `learning` files are renamed `*.unreadable-<ts>` and never overwritten. *Verify all evidence* (Security tab) decrypts every `*.pgv` in the evidence folder and checks that its kind matches its name.

## 8. Audit log (`app/security/audit.py`)

- Format: one JSON object per line, `{"seq", "ts", "ev", "d", "prev", "mac"}`, where `mac = HMAC-SHA256(audit_key, prev ‖ canonical_json(record without mac))`. The genesis `prev` is 64 zeros. Each line is fsynced.
- **Anchor:** after each append, `{"seq", "mac"}` is stored in the encrypted vault state (`vault.set("anchor")`). `verify()` detects:
  - edited lines;
  - inserted, removed or reordered lines (seq or prev mismatch);
  - truncation (`n < anchor.seq`);
  - a replaced tail (last mac differs from the anchor);
  - a missing file while the anchor seq is above 0.
- **On start:** `_drop_torn_tail()` removes an unterminated last line left by a crash. `_check_anchor()` runs a full verification; on failure it sets `startup_warning` (shown in the Security tab and stored in the vault `warnings`) and appends `audit_tamper_detected`.
- **Content:** event names, ids, counts and settings keys. It never contains images, passwords or the PIN.
- **Viewing:** Security → *View audit log* shows the last 300 entries. *Verify audit log* runs `verify()` and audits the result.

## 9. ACLs and secure delete

- `acl.restrict_to_user(folder)` runs `icacls <folder> /inheritance:r /grant:r *<user SID>:(OI)(CI)F /grant:r *S-1-5-18:(OI)(CI)F /q`. The SID comes from `whoami /user`.
  - It is applied to `DATA_DIR` at every start.
  - It is applied to the evidence folder only when that folder is empty or already carries the `.pgvault` marker, so foreign folders are never re-permissioned.
  - `is_restricted` reports status in the Security tab.
- `shred.shred_file`: overwrites the first 64 KiB with random bytes (this destroys the header with the wrapped DEK, which makes the file unrecoverable even with the master key), zeroes the rest, fsyncs, renames to a random name and unlinks. It is used by event deletion, retention, clip-encode failure and `tmp/` cleanup (`wipe_dir_contents` at start and exit). The code itself notes that on SSDs, wear-levelling may keep old blocks; those blocks are ciphertext. Links are never followed: a symlink, junction or hard-linked file is only unlinked, never overwritten.

## 10. Binary and model integrity

- **ffmpeg** (`TrustedFFmpeg.prepare`):
  - only the imageio-ffmpeg binary bundled in the exe is used, never one from `PATH`;
  - it is copied to `bin/ffmpeg.exe` and SHA-256-compared with the bundled original;
  - it is opened with `FILE_SHARE_READ` only (`winapi.lock_file_readonly`), so it cannot be replaced while the app runs, and re-hashed;
  - if the lock fails, it is re-hashed before every launch (`_check`).
  - All children are in a kill-on-close job object (`kill_children_with_me`).
- **Models** (`runtime.Registry`):
  - `models/MODELS-SHA256.txt` is written by `tools/fetch_models.py` on the build server;
  - `manifest.json` must itself be listed in the hash file and match it, otherwise all models are refused; a manifest `file` entry containing `..`, a drive letter or an absolute path is refused;
  - every model file must have a recorded hash and match it, otherwise that model is refused and the engine falls back (HOG, colour PPE, colour or flicker fire, box-shape man-down).
- **Licences:** custom models with a GPL or AGPL licence string are rejected at build time.
- **Build supply chain** (`build.yml`):
  - CI actions are pinned to commit SHAs;
  - packages are installed as wheels only;
  - pip-audit blocks tagged releases that have fixable advisories;
  - `tools/notices.py` records the versions of bundled native components;
  - releases are published by a separate job that has write permission and runs no build code.
  - The model downloads in `tools/fetch_models.py` are checked against SHA-256 values pinned in that file (`PINNED`); YuNet is fetched from a fixed opencv_zoo commit. A tagged release fails when the detector or pose model is missing.

## 11. What is not protected, and residual risks

- A user or malware running as the same unlocked Windows account: DPAPI decrypts the master key for that account.
- Local administrators can read files they take ownership of and tamper with the binaries. They cannot decrypt files without the user's DPAPI context.
- Native code (DLLs) can open sockets without Python audit events. The firewall rule is the control for that path. It is optional unless *strict network mode* (`require_firewall_for_rtsp`) is on, in which case the RTSP camera is not opened until the rule matches.
- **DNS is not covered by the firewall rule.** Name lookups are made by the Windows DNS Client service (svchost), not by PlantGuard.exe, so the per-program rule cannot block them. PlantGuard itself never resolves names (the camera must be a literal IP and the guard blocks `getaddrinfo`), but native code (for example an FFmpeg RTSP redirect from a compromised camera) could. On the plant PC, configure no DNS server, or block DNS for that PC at the network firewall.
- **Asyncio sockets.** On Windows, asyncio connects through `_overlapped.ConnectEx`, which may not raise the `socket.connect` audit event. PlantGuard does not use asyncio; a library that did could bypass the Python guard. The firewall rule (strict mode) is the control for that.
- **Rollback of state, audit log and counter together.** `state.mrs`, `audit.log` and `HKCU\Software\PlantGuard\StateGen` are all writable by the same Windows user. Restoring all three from one snapshot (shadow copy, File History, `reg export`) is not detected: it resets the PIN lockout and removes newer audit entries. A real fix needs a counter outside the user's control (an HKLM service or TPM).
- **Model and ffmpeg hashes live next to the files.** `MODELS-SHA256.txt` and the bundled ffmpeg are inside the exe's temporary unpack folder (`_MEIPASS`), which the same user can write while the app runs. The check catches corruption, not a deliberate swap by a local attacker with the user's rights. Authenticode signing of the exe and build provenance are recommended.
- These files are not encrypted or authenticated: `settings.json` (signed, not encrypted), `firewall_hosts.txt`, `logs/app.log`, `.pgvault`, and retraining file *names*, which reveal the time and the reason.
- Exports are plaintext by design: evidence (warning dialog, faces optionally blurred), retraining frames (warning dialog), and zones JSON, CSV/PDF reports and the support zip (no warning dialog). All exports refuse network paths (`network_path_problem`) and are audited.
- YuNet (`face_detection_yunet*.onnx`) for export blurring is loaded only through `runtime.verified_model_file`, which requires a matching recorded hash (otherwise the Haar fallback is used).
- `paths.MODEL_DIRS` includes `DATA_DIR\models` only when running from source; the exe trusts only the models bundled inside it.
- Screen capture blocking is off by default (`block_screen_capture`).
- The PIN does not encrypt anything. Anyone with the Windows session can use the vault key through DPAPI outside the app.
