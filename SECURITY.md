# PlantGuard security design

## Network: LAN camera only

| Layer | What it does |
|---|---|
| Settings validation (`app/security/lan.py`) | A camera must be `rtsp://` with a literal private IPv4 address (10/8, 172.16/12, 192.168/16). Host names, public addresses and loopback are rejected, and the relay IP is validated the same way. The settings file is HMAC-signed, so a value edited outside the app is rejected. |
| In-process guard (`app/security/guard.py`) | This is a CPython audit hook installed before any third-party import. `socket.connect` / `sendto` are allowed **only** to the allow-listed LAN IPs. DNS, IPv6, `bind`, urllib/http, other processes, and ctypes loading of network DLLs are all blocked. |
| FFmpeg protocol whitelist | The RTSP reader may only use `rtsp,rtp,tcp,udp` (TCP transport by default). The clip encoder may only use `file,pipe`. |
| Windows Firewall (optional, Security tab) | Inbound traffic is blocked. Outbound traffic is blocked to every remote address **except** the camera and relay IPs. The rule is applied to the exe and to the ffmpeg helper. |

Native code such as OpenCV's FFmpeg can open sockets without going through Python. The URL validation and the firewall rule are the controls for that path.

## Data at rest

* Snapshots, clean frames, clips, the event database, the zone layout and retraining frames are all encrypted with AES-256-GCM. Each file is bound to its event and role, so evidence cannot be swapped between events.
* The master key is protected by Windows DPAPI for the current user. The PIN gates the UI only, and monitoring continues while the app is locked.
* The camera password is stored in the encrypted vault state, never in `settings.json`, and is redacted in logs.
* Clips are encoded straight from memory into an encrypted file, so the plain video never touches the disk.
* Every export (evidence, reports, zones, retraining frames) shows a warning, refuses network paths, and is written to the audit log.
* Deletion and retention use secure shredding: the file header (the wrapped key) is destroyed first, then the file is overwritten.

## Integrity

* Model files must match the SHA-256 hashes recorded at build time (`models/MODELS-SHA256.txt`). A modified model or manifest is refused.
* ffmpeg is hash-verified and locked while it runs.
* The audit log is HMAC hash-chained and anchored in the encrypted state, so edits, deletions and truncation are all detected.

## Privacy

There is no face recognition. Tracking IDs are anonymous and short-lived. Faces can be blurred in exported snapshots, and that option is on by default.

## Limits

These measures do not protect against malware or a person already running as the unlocked Windows account. Windows administrators can always take ownership of files; the encryption is what protects the content.
