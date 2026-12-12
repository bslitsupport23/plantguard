# PlantGuard: checklist before use in an Indian government / PSU office

> **Important:** This is an engineering checklist, **not legal advice**. Laws, rules and their start dates change. Before go-live, the organisation's **CISO**, **legal / law department**, **safety department** and **IT (CERT-In nodal officer)** must each confirm the points below against the current official text.
>
> **Hindi summary:** Sarkari office ya PSU (jaise SAIL) mein lagane se pehle 6 cheezein pakki karni hain:
> 1. **Kanoon:** DPDP Act ke hisaab se camera footage personal data hai. Notice, purpose aur retention tay karna hai.
> 2. **Cyber security:** CERT-In ki guidelines, empanelled auditor se security audit (VAPT), aur incident ki report 6 ghante mein.
> 3. **Camera hardware:** camera STQC/BIS certified hon, aur origin aur procurement ke niyam (GFR, GeM) maane gaye hon.
> 4. **Safety kanoon:** ye software statutory safety system ki jagah nahi le sakta. OSH Code / Factories Act ke niyam waise hi rahenge.
> 5. **Evidence:** footage court ya inquiry mein jaaye to Bharatiya Sakshya Adhiniyam ka certificate chahiye.
> 6. **Office ke niyam:** Rajbhasha (Hindi), RTI, record retention, union / karmchari ko suchna.
>
> Har point ke saath likha hai ki PlantGuard mein abhi kya hai, aur kya baaki hai.

Legend: ✅ the app already supports it · ⚠️ partly / needs configuration · ❌ not in the app, must be done outside it or added.

---

## 1. Data protection: Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025

Video of identifiable workers (faces, body, location, time) is **digital personal data**. The organisation is the **Data Fiduciary**.

| # | What to ensure | PlantGuard today | Action |
|---|---|---|---|
| 1.1 | **Lawful ground.** Workplace safety monitoring usually relies on "legitimate uses" for employment purposes (section 7). Confirm this with the legal department. | - | Legal opinion on record |
| 1.2 | **Notice.** Workers, contractors and visitors must be told what is recorded, why, how long it is kept, and whom to contact. | ⚠️ Security tab prints a bilingual notice (PDF) with retention and grievance officer filled in | Law department approves the wording. CCTV/AI signage at every camera area; a notice in Hindi + English; a clause in contractor and gate-pass terms |
| 1.3 | **Purpose limitation.** Use the footage only for safety. It must not be used for attendance, productivity scoring or discipline unless that is separately decided and notified. | ✅ Only safety rules; no face recognition, no identity | Write the purpose in the SOP |
| 1.4 | **Data minimisation and retention.** Keep data only as long as the purpose needs. | ⚠️ Default retention is 90 days (`delete_after_days`) plus a storage cap. Only event clips are kept, not continuous recording | The organisation fixes the retention period in writing and sets it in Settings |
| 1.5 | **Security safeguards** (reasonable safeguards; the Rules list encryption, access control, logs and backups). | ✅ AES-256-GCM, PIN + lockout, hash-chained audit log, offline guard, secure delete | Keep the recovery key in safe custody (two-person rule) |
| 1.6 | **Breach intimation** to the Data Protection Board and to the affected persons. | ❌ (procedure) | Add PlantGuard to the organisation's breach-response SOP |
| 1.7 | **Rights of data principals:** access, correction, erasure, grievance. | ⚠️ Events can be found and deleted, and deletion is audited | Name a grievance officer; write a procedure for requests about footage |
| 1.8 | **Children / visitors.** Plant floors normally have no minors. If visitor areas are covered, include them in the notice. | - | - |
| 1.9 | **Exports are not encrypted.** | ⚠️ Faces in exported snapshots are blurred (on by default; video clips cannot be blurred and need a separate confirmation); every export is audited | Allow exports only to approved, encrypted USB drives; keep an export register |

The commencement dates of the DPDP Rules are phased. Check which obligations are already in force on your go-live date.

## 2. Cyber security: CERT-In, MeitY and organisational IT policy

| # | What to ensure | PlantGuard today | Action |
|---|---|---|---|
| 2.1 | **CERT-In Directions (28 April 2022):** report cyber incidents within **6 hours**; keep ICT logs for **180 days** within India; **sync clocks** to NTP of NIC / NPL or a server traceable to them. | ⚠️ The app is offline and uses the Windows clock; it warns (and audits) when the clock jumps or is not synchronised. The audit log is permanent. `app.log` rotates, but a daily copy of both goes to `log_export_dir` (local / USB) | Point the plant PC to the internal NTP server (synced to NIC/NPL). Set the log export folder and have IT move the copies to the plant log server for at least 180 days. Add PlantGuard to the incident-reporting SOP |
| 2.2 | **CERT-In "Guidelines on Information Security Practices for Government Entities" (2023)** and the organisation's IT policy: asset inventory, approved software only, patching, endpoint protection, USB control, CISO sign-off. | ⚠️ | Register PlantGuard.exe and the PC as assets. Keep a supported, patched Windows. Get the app added to the approved-software list |
| 2.3 | **Security audit / VAPT by a CERT-In empanelled auditor** before go-live (normally required for government applications). | ❌ No external audit done (see TECH-STACK.md section 6) | Commission the audit. Give the auditor the docs folder and the source |
| 2.4 | **Cyber Crisis Management Plan (CCMP)** of the ministry / CPSE. | - | Add the system to the CCMP |
| 2.5 | **OT / plant network.** Steel-plant networks may fall under critical-infrastructure protection (NCIIPC) and IEC 62443-style zoning. | ✅ Offline by design; LAN camera only; optional OS firewall rule | Put camera + PC on an isolated VLAN with no internet route and **no DNS server** (see SECURITY-MODEL.md, residual risks). Turn on **strict network mode** |
| 2.6 | **Code integrity.** | ⚠️ Builds have SHA-256 sums, pinned CI actions, hash-checked models | Sign the exe with the organisation's code-signing certificate (Authenticode). Install it in `C:\Program Files\PlantGuard` (not writable by normal users) |
| 2.7 | **Supply chain / SBOM.** | ✅ `build-dependencies.txt`, `native-components.txt`, `THIRD-PARTY-NOTICES.txt` with every build | Keep them with the release record. Add a lock file (residual: no hash-pinned lock file) |
| 2.8 | **Encryption policy.** For **classified** information, government policy (MHA NISPG) requires approved crypto and handling. | ⚠️ Standard AES-256-GCM | Do not use PlantGuard for classified areas without a security-cleared approval |

## 3. Camera hardware and procurement

| # | What to ensure | Action |
|---|---|---|
| 3.1 | **CCTV cameras must meet MeitY's "Essential Requirements" for CCTV security and be tested / certified (STQC / BIS Compulsory Registration Order).** This applies to cameras sold in India from 2025. | Buy only cameras with valid certification; keep the certificates on file |
| 3.2 | **Country-of-origin restrictions and security clearance.** Government buyers have restrictions on products from countries sharing a land border with India (GFR Rule 144(xi), DoE order of 23 July 2020) and sensitivities about some CCTV brands. | Check with the procurement cell. Note: the example RTSP path in the app (`/Streaming/Channels/101`) is a common vendor format only - it is **not** a brand recommendation |
| 3.3 | **Procurement rules:** GFR 2017, GeM, Public Procurement (Preference to Make in India) Order. | Follow the normal procurement route for the PC, cameras and relay |
| 3.4 | **Camera hardening:** default passwords changed, firmware up to date, cloud/P2P features **off**, ONVIF / HTTP access restricted, NTP pointed to the internal server. | Plant IT, per camera |
| 3.5 | **CCTV system standard:** IS 16910 (adopted from IEC 62676) for design, installation and operation. | Use it for camera placement and lighting |

## 4. Occupational safety law: what the software may and may not replace

| # | What to ensure |
|---|---|
| 4.1 | PlantGuard is an **additional** safety layer. It does **not** replace any statutory requirement under the **Occupational Safety, Health and Working Conditions Code, 2020** (in force from 21 Nov 2025; it replaces the Factories Act, 1948), the state rules, the **Ministry of Steel safety guidelines for the iron & steel sector**, permits-to-work, gas detectors, fire alarms or interlocks. |
| 4.2 | The safety officer approves it after the site acceptance test (TECH-STACK.md section 6): 7 days in "Check (no siren)" mode, staged cases per rule, false-alarm count per shift. |
| 4.3 | Write an **SOP**: who watches alerts, response time, what to do for each alarm type, and the escalation path when "Signal lost" or "AI FAULT" appears. |
| 4.4 | Record known limits in the SOP: man-down needs the detector model; detection accuracy depends on camera angle and light; the system can miss events. |
| 4.5 | Inform and consult the **safety committee and recognised unions / works committee** before workers are monitored, as the organisation's practice and standing orders require. |

## 5. Evidence and records

| # | What to ensure | PlantGuard today | Action |
|---|---|---|---|
| 5.1 | **Electronic evidence in inquiries and courts:** Bharatiya Sakshya Adhiniyam, 2023, **section 63**. A certificate in the prescribed form, including the **hash** of the electronic record, must accompany it (this replaced section 65B of the Evidence Act). | ⚠️ Every export writes the SHA-256 of each file (in the `.txt` and the audit log) and a section 63 certificate **template** | Legal department checks the template against the prescribed form; the officer in lawful control completes and signs Part A (and an expert Part B where required) |
| 5.2 | **Chain of custody.** | ✅ Hash-chained audit log: who exported what and when | Keep an export register signed by the officer |
| 5.3 | **RTI Act, 2005.** Footage and reports may be requested. Sections 8(1)(g)/(j) (safety, privacy) may apply. | ⚠️ Face blur for snapshots | PIO procedure for footage requests |
| 5.4 | **Record retention.** The organisation's record-retention schedule (Public Records Act, 1993 for government records; internal schedule for CPSEs) and any pending inquiry or accident case. | ⚠️ Automatic deletion after `delete_after_days`; **Legal hold** (Alerts tab) keeps an event from retention, the storage cap and Delete | Put events under inquiry on legal hold the same day, and also export them. Fix the retention period in writing |

## 6. Government office norms

| # | What to ensure | PlantGuard today | Action |
|---|---|---|---|
| 6.1 | **Official Language (Rajbhasha) policy:** software used in central government offices should be **bilingual (Hindi + English)**. | ⚠️ Bilingual (English / हिंदी) navigation, buttons, alarm names and statuses (default); help texts, dialogs and reports are English | Rajbhasha cell checks `app/i18n.py`; decide whether the remaining English-only screens need translation or an exemption |
| 6.2 | **Accessibility (GIGW 3.0 / RPwD Act 2016)** for government digital services. | ⚠️ Standard Qt widgets, keyboard shortcuts, dark and light themes (no screen-reader testing done) | Check with the IT department whether it applies to an internal desktop tool |
| 6.3 | **Use of open-source software.** The Government of India open-source policy prefers OSS; licences must be honoured. | ✅ Permissive / LGPL libraries; the GPL ffmpeg runs as a separate process, and its licence and source offer ship with the exe | Keep THIRD-PARTY-NOTICES.txt with the installation |
| 6.4 | **Ownership, source code and maintenance.** | ⚠️ Private GitHub repository | Decide in writing who owns the code, where the source escrow is kept, who maintains it and patches CVEs, and the support period. Keep a copy of the source and build on the organisation's own systems |
| 6.5 | **AI governance.** India AI Governance Guidelines (MeitY, Nov 2025): human oversight, transparency, accountability. | ✅ Every alarm is reviewed by a person; false-alarm learning is visible and audited; no automated action against workers | State in the SOP that **no disciplinary action is taken on AI output alone** |
| 6.6 | **The code was written with an AI assistant** (TECH-STACK.md section 5). | - | Disclose this to the approving authority. The human code review (REVIEW-GUIDE.md) and the external audit (2.3) are the controls |

## 7. Gaps in the app worth closing before go-live

All six were added in v2.4 (tests: `tests/test_compliance.py`). What is still needed from the organisation is in the right-hand column of each row above.

1. ✅ **Hash of every exported file** (SHA-256) in the export `.txt`, the `evidence_exported` audit entry, and a `-section63-certificate.txt` **template** next to every export. The law department must check it against the form in the Schedule to the Adhiniyam. *(5.1)*
2. ✅ **Bilingual UI** (English / हिंदी) for navigation, tray, alerts buttons, statuses, severities, all alarm names, the live banner and the unlock dialog; switch in Security → Government / PSU compliance. Help texts, dialogs, reports and logs stay in English. The Rajbhasha cell must check the translations (`app/i18n.py`). *(6.1)*
3. ✅ **Printable CCTV / privacy notice** (Hindi + English) as PDF, filled in from organisation, camera, retention and grievance officer. Wording to be approved by the law department. *(1.2)*
4. ✅ **Legal hold** on an event (Alerts tab, with a reference, audited): retention, the storage cap and Delete all skip it. *(5.4)*
5. ✅ **Log export**: once a day `audit.log` + `logs/` are copied to the configured local / USB folder with `SHA256SUMS.txt`; old copies are never deleted by the app. Network folders are refused, so a copy to the plant log server must be done by IT from that folder. *(2.1)*
6. ✅ **Clock check**: warning + audit entry when the clock jumps by more than 2 minutes, and when Windows Time runs from the local CMOS clock (not synchronised). Shown in Security → status. *(2.1)*

## 8. Sign-off sheet (fill in before go-live)

| Area | Responsible | Done / reference | Signature, date |
|---|---|---|---|
| Legal ground, notice, retention (section 1) | Law dept / DPO | | |
| CERT-In logs, NTP, incident SOP (2.1, 2.4) | CISO | | |
| External security audit / VAPT (2.3) | CISO | | |
| Network isolation, strict mode, no DNS (2.5) | Plant IT | | |
| Code signing and installation path (2.6) | IT | | |
| Camera certification and procurement (section 3) | Procurement / IT | | |
| Site acceptance test and SOP (4.2, 4.3) | Safety officer | | |
| Union / safety-committee consultation (4.5) | HR / IR | | |
| Section 63 evidence procedure (5.1) | Law dept | | |
| Rajbhasha compliance (6.1) | Rajbhasha cell | | |
| Code ownership and maintenance (6.4) | Head of department | | |
