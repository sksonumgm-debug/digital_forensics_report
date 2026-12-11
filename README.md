# AI-DFIR: AI-Powered Digital Forensics Investigation System

An educational digital-forensics and incident-response workspace built with Flask, pandas, scikit-learn, Scapy, The Sleuth Kit, SQLite and ReportLab.

## Features
- Create an investigation case and upload CSV, TXT or LOG evidence, PCAP/PCAPNG packet captures, and E01/AFF/DD/RAW/IMG disk images.
- SHA-256 hashes at intake; every item is re-hashed before and after each analysis and before every download, and a mismatch excludes or blocks the item.
- Parse normalised CSV evidence or text logs.
- Rule-based findings for repeated failed logins, port-scan indicators, multi-port probing and unusually large transfers.
- Isolation Forest anomaly scoring with a per-finding explanation (score, threshold and the counterfactual contribution of each feature). The contamination parameter can be set per case (0.01–0.20, default 0.10).
- Analyst labels (true/false positive, true/false negative) with precision, recall and false-positive rate. Labels are kept when a case is re-analysed and the source records are unchanged.
- Event timeline with charts, filters and CSV export; Chart.js is served locally (pinned v4.6.3), so charts work offline.
- Case status, priority, investigator assignment, tags, analyst notes and case activity history.
- Chain-of-custody events for upload, access, transfer, integrity verification, analysis and export; the evidence register and the custody register show the latest verification result for every evidence type.
- Per-case SHA-256 hash-chained audit log. The administrator integrity page names the first broken record, and signed backups anchor each case's latest audit hash outside the database.
- PCAP/PCAPNG analysis in the background job queue: IP flows, DNS queries, uncommon ports, repeated SYN attempts and traffic-volume spikes.
- Read-only disk-image examination with The Sleuth Kit: partition table, file-system details, recursive file listings, and file extraction/recovery with a SHA-256 manifest.
- Optional OpenAI case assistant with citations restricted to records supplied to the model.
- Optional VirusTotal IP/hash enrichment with a 24-hour cache and retrieval timestamps.
- PDF and CSV reports containing findings, evidence hashes, model explanations, network and disk-image summaries, evaluation metrics and custody history; the hash of every export is recorded.
- Authenticated administrator and user accounts, scrypt password hashing, CSRF protection, optional TOTP MFA with recovery codes, sign-in throttling, password reset by e-mail, and private user-owned cases.
- Administrator operations page: integration status, SMTP test message, manual and scheduled encrypted backups, and audit-anchor verification.
- Encrypted S3-compatible backup and restore (AES-256-GCM before upload, HMAC-signed manifest, per-file SHA-256 verification on restore).
- Docker Compose deployment with a Caddy TLS reverse proxy, Waitress and a MinIO object store.

## Requirements
- Python 3.12 (3.10 or newer is supported).
- The Sleuth Kit 4.14 or newer on `PATH` for disk-image analysis (included in the Docker image).

## Run locally
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

For local development, `app.py` uses Flask's development server on `127.0.0.1`; debug mode is disabled unless `AI_DFIR_DEBUG=1`. Do not expose that development server to a network. A production environment requires a unique `AI_DFIR_SECRET` with at least 32 characters; the app starts with Waitress when `AI_DFIR_ENV=production`.

## Tests
```bash
pip install -r requirements-dev.txt
python -m unittest
```
The suite covers authentication and access control, the detection rules and Isolation Forest explanations, the packet-capture parser (including traffic spikes), the disk-image module, report content, the background job queue, encrypted backups, audit-chain tamper detection, password-reset e-mail over SMTP, and the OpenAI and VirusTotal integrations against local protocol-compatible test servers. Disk-image tests that need The Sleuth Kit and mtools are skipped when those tools are not installed.

## Docker deployment

Docker Compose runs three services: a Caddy reverse proxy that terminates TLS, the application under Waitress, and a MinIO object store for encrypted backups. Only the proxy publishes ports (80 and 443); the application is reachable only through it, and the MinIO console is bound to `127.0.0.1:9001`.

Copy `.env.example` to `.env`, then replace the admin and MinIO credential placeholders and generate separate random application, backup-signing and 32-byte backup-encryption keys. Keep `.env` and these keys outside source control and store the backup keys separately from the backup objects.

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
docker compose up --build -d
```

Use a generated long random string for `AI_DFIR_SECRET` and `AI_DFIR_BACKUP_SIGNING_KEY`, and the base64 output of the second command for `AI_DFIR_BACKUP_ENCRYPTION_KEY`. Set `AI_DFIR_DOMAIN` to the server's DNS name; Caddy then obtains and renews a publicly trusted certificate automatically. With the default `localhost` it uses its own internal certificate authority.

The Compose file enables `AI_DFIR_TRUST_PROXY=1` (the app honours `X-Forwarded-For`, `-Proto` and `-Host` from the proxy, so HTTPS is detected and HSTS is sent) and `AI_DFIR_COOKIE_SECURE=1`. Only set `AI_DFIR_TRUST_PROXY` when the application port is reachable exclusively through the reverse proxy. Waitress accepts request bodies up to the 64 GiB image limit and spools uploads to `/app/data/tmp` on the data volume rather than to the small `/tmp` tmpfs.

The data volume holds the active evidence working copy. Encrypt the host disk or volume at rest (for example LUKS or BitLocker), restrict access to the Docker host, and use the retention policy below.

## Encrypted backups

Each backup snapshots the SQLite database (using SQLite's online backup API), the evidence store and the reports. Every file is encrypted with AES-256-GCM on the application server before upload, so the object store never receives plaintext or the key. A manifest listing each file's size and SHA-256, together with the latest audit-chain hash of every case, is HMAC-SHA-256 signed and also encrypted. Restore decrypts into a new directory, verifies the authentication tag, size and SHA-256 of every file, and only then moves the result into place.

Administrators can see integration status, start a backup and review past backups on **Operations & backups** (`/admin/operations`). Set `AI_DFIR_BACKUP_INTERVAL_HOURS` (for example `24`) to schedule backups; a backup runs when the most recent one is older than the interval. **Verify audit log against latest backup** reads the signed manifest from the object store and checks that every anchored audit record still exists unchanged at the same position, which detects a consistently rewritten chain that the in-database check alone cannot detect.

The command-line tool remains available:

```powershell
docker compose exec app python backup_evidence.py create
docker compose exec app python backup_evidence.py list
docker compose exec app python backup_evidence.py restore <backup-id> /app/data/restore-staging
```

Stop the app before copying a verified restore into the live data volume, keep a separate copy of the current data, and test restoration periodically. Without the encryption and signing keys, restore and verification are not possible. Backup encryption protects confidentiality and the signed manifest detects changes, but neither makes the object store immutable; for stronger guarantees use an object store with object locking.

## Retention and deletion policy

The application never deletes evidence, findings, custody events or audit records. Recommended operating policy:
- Keep evidence, reports and audit records for the life of the case plus the retention period required by your institution or jurisdiction; close a case by setting its status to **Closed**.
- Keep daily backups for 30 days and a monthly backup for 12 months; delete expired backups from the object store with its lifecycle rules.
- When the retention period ends, export the PDF and CSV reports, record the final hashes, and remove the case data from the host volume and backups together under a documented, authorised procedure.
- Do not store real case data on a shared demonstration server.

## Accounts and access

Configure the first administrator before starting the app. The administrator is created only when no administrator account exists; restarting the app does not reset an existing password.

```powershell
$env:AI_DFIR_ADMIN_USERNAME = "admin"
$env:AI_DFIR_ADMIN_PASSWORD = "use-a-unique-password-of-at-least-12-characters"
$env:AI_DFIR_SECRET = "replace-with-a-long-random-secret"
python app.py
```

The first admin username must contain 3-32 letters, numbers, underscores, or hyphens; the password must contain at least 12 characters. Users can create user accounts from the sign-in page. The login screen requires selecting the matching account type; users cannot register as administrators. User accounts can access only cases they created, while an administrator can review all cases, including cases created by other users. Existing cases from before account support are visible to administrators and are not assigned to user accounts.

Users can enable TOTP from **Account security** and should securely save the one-time recovery codes. Administrators can disable accounts or clear a user's MFA enrollment from **Manage accounts**. Sign-in throttles after five failed attempts per account/IP combination within 15 minutes. Password-reset e-mail links require SMTP configuration (`AI_DFIR_SMTP_HOST`, `AI_DFIR_SMTP_FROM`, and optional authentication settings); reset links expire after 30 minutes, can only be used once, and reset MFA enrollment. Use a trusted SMTP provider with TLS and send a test message from the operations page after configuring it. If e-mail is not configured, users must contact the administrator for account recovery.

The signed-in username in the top bar links to **My profile** for both users and administrators. Profile changes are stored in the SQLite user account; updating account details requires the current password, and changing the password invalidates other active sessions. Account role and administrator privileges cannot be changed from the self-service profile.

The theme control in the top bar switches between the dark investigator dashboard and the light theme, and remembers the choice in the browser. The evidence register distinguishes a stored hash from a subsequent integrity verification; use **Verify integrity** to compare saved evidence with its current SHA-256.

## Optional external services

The core evidence workflow works without API keys. Configure optional services in the server environment before starting the app:

```powershell
$env:OPENAI_API_KEY = "your-key"
$env:OPENAI_MODEL = "gpt-4o-mini" # optional
$env:VIRUSTOTAL_API_KEY = "your-key"
python app.py
```

`OPENAI_BASE_URL` and `VIRUSTOTAL_BASE_URL` override the API endpoints (default `https://api.openai.com/v1` and `https://www.virustotal.com/api/v3`) for a compatible gateway; the test suite uses them to run both integrations end to end against local test servers.

The assistant sends the question and a bounded summary of selected case records (up to 50 findings of each type, 50 evidence files, 25 disk images, 25 packet captures, and 25 analyst notes) to OpenAI when an investigator submits a question. The model is told to treat evidence as data, must answer in JSON, and any citation that does not refer to a supplied record is discarded. VirusTotal receives only an explicitly requested IP address or SHA-256 hash. Its responses are cached for 24 hours; unavailable or unknown reputation is not treated as a clean result. Review each provider's terms and do not submit data unless authorized.

Case assignees are workflow labels, not account permissions. Account identity is used for audit and chain-of-custody actions. This remains an educational prototype, not a production evidence vault or a validated forensic suite.

## Packet-capture limits

PCAP/PCAPNG intake is limited to 256 MiB, and files that do not start with a PCAP or PCAPNG signature are rejected at upload. Accepted captures are hashed and stored, then analysed by the background job queue, which verifies the hash before and after parsing. Analysis stops after 1,000,000 packets, tracks at most 20,000 distinct flows, and stores at most 5,000 flow summaries, traffic spikes and DNS groups in each category. The case page indicates when results were capped.

## Accepted evidence formats
- CSV with optional columns such as `timestamp`, `source_ip`, `destination_ip`, `event_type`, `username`, `status`, `bytes`, `port`, `message`.
- TXT/LOG: one event per line. The parser extracts a timestamp if it sees an ISO-like date/time and uses keyword heuristics.
- Packet captures: `.pcap`, `.pcapng`, `.cap`.
- Disk images: `.E01` through `.E99` segments, `.AFF`, `.DD`, `.RAW`, and `.IMG`. Select the complete, contiguous E01 segment set together; select only one image set per upload.

For a quick start, use the included `sample_evidence.csv`. `python -m experiments.demo_evidence <dir>` writes the complete demonstration evidence set used in the project report (log file, two packet captures and a partitioned FAT12 disk image containing a deleted file).

## Disk-image analysis setup
Install The Sleuth Kit (`brew install sleuthkit` on macOS, `apt-get install sleuthkit` on Debian/Ubuntu; the Docker image includes it). The directory containing `img_stat`, `img_cat`, `mmls`, `fsstat`, `fls` and `tsk_recover` must be on `PATH`. The installed build must include EWF support for E01 and AFF support for AFF images; support varies by build. The app reports missing tools or unsupported image formats instead of treating an image as analysed.

Upload preserves the supplied image segments and hashes each segment and the concatenated container bytes. Analysis verifies those hashes, reads the partition table and file systems without modifying the evidence, and hashes the decoded logical image stream. The recursive file listings can be downloaded. The separate “Extract & recover files” action invokes `tsk_recover -e`; it may consume substantial time and disk space. A JSON-lines manifest is generated with the size and SHA-256 of each recovered file, and recovered files can be downloaded individually from the case page.

Long-running work (disk-image analysis, recovery and packet-capture analysis) runs in a single in-process background worker. Jobs are stored in the database, resume after a restart, can be cancelled while queued and retried up to three times. This prototype does not acquire directly from physical devices, write to images, or replace a validated forensic workstation.

## Verifying a deployment
`python -m experiments.verify_stack https://<host> --ca <ca.crt> --evidence <dir>` signs in as the configured administrator and exercises the whole workflow over HTTPS: health check, security headers and cookie flags, log, capture and disk-image analysis, integrity verification, report exports, an encrypted backup and audit-anchor verification. `--large-mib N` additionally uploads an N MiB image.

## Safety and forensic limitations
- Use only evidence you are authorized to examine.
- This is a learning prototype, not a validated forensic suite.
- Keep original evidence read-only and work from copies. Do not use this app as a production evidence vault.
- Preserve originals and verify the recorded hashes independently before relying on results.
- SHA-256 supports integrity checking but does not prove authenticity, provenance, or truth.
- Alerts are leads for human review, not proof of malicious activity or criminal conduct.
- ML anomaly detection is unsupervised and can generate false positives and false negatives.
- Evaluation metrics use investigator-provided labels and should only be interpreted against an appropriate labeled test set.
- Do not upload private, sensitive, or real case data to an unsecured demo server.
