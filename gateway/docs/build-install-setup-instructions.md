# Build, Install, and Setup Instructions (`scangate` + `clamd`)

This runbook is written for an operator or automated AI ops agent to cross-compile `scangate`, install and harden ClamAV (`clamd` + `freshclam`), configure secrets safely, supervise `scangate serve` under `systemd`, and run fail-closed verification checks on a Linux server.

---

## Hard Rules (Fail Closed)

1. **No TCP `clamd`:** Keep `TCPSocket` disabled in `clamd.conf`. Use only local Unix domain socket `/run/clamav/clamd.sock` with mode `0660`.
2. **Matching UTC timezone:** Run BOTH `clamd` (`clamav-daemon`) and `scangate` with `TZ=UTC`. ClamAV's `VERSION` reply uses daemon-local time without a timezone offset, so mismatched timezones break the 7-day signature freshness gate.
3. **Zero hardcoded secrets & exact `GATEWAY_QUARANTINE_KEY` rule:** Generate `GATEWAY_API_KEY` (bearer token shared with calling applications such as Node's `MALWARE_SCANNER_TOKEN`) at deploy time into a mode-`0640` env file or inject it from your host/secret manager. `GATEWAY_QUARANTINE_KEY` (32-byte hex AES-256-GCM key) is required **only** for non-loopback `scangate serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true` (loopback retained `serve` uses an ephemeral key; under default zero retention an unset key is allowed, while a set-but-malformed key still fails startup). Never commit secrets to files or git.
4. **Explicit listen addresses:** Set BOTH `GATEWAY_HTTP_ADDR` and `GATEWAY_GRPC_ADDR` (or host/port pairs). `scangate serve` refuses to start without explicit listen addresses.
5. **No plain-HTTP cross-host uploads:** Keep `GATEWAY_HTTP_ADDR=127.0.0.1:5125` on loopback when the calling app is on the same host, or place a TLS reverse proxy (`https://...`) in front of `127.0.0.1:5125` for remote callers.
6. **Default zero uploaded-file retention:** `scangate serve` defaults to `--retain-files=false` (`GATEWAY_RETAIN_FILES=false`), deleting every temp copy immediately after scanning so `GATEWAY_CLEAN_DIR` (`clean/`) and `GATEWAY_QUARANTINE_DIR` (`quarantine/`) stay empty while audit metadata remains logged. Starting `serve` with `GATEWAY_AREA_MODE=area5_cdr` or `--sandbox-url`/`--sandbox-unix-socket` without `--retain-files` / `GATEWAY_RETAIN_FILES=true` fails closed at startup. In zero-retention mode, `CLEAN` for JPEG/PNG means "scanned and inspected" (the re-encoded copy is discarded, so callers keep their original bytes).

---

## File Inventory (`Source -> Target Server Location`)

### 1. Build / Repo Artifacts Copied to the Server

| Artifact | Repo Source / Build Command | Target Server Location | Owner & Mode |
|---|---|---|---|
| **`scangate` Linux binary** | Built from `gateway/`: `GOOS=linux GOARCH=<amd64\|arm64> CGO_ENABLED=0 go -C gateway build -o .runtime/scangate-linux ./cmd/scangate` | `/usr/local/bin/scangate` | `root:root` `0755` |
| **Hardened `clamd` config** | `gateway/config/clamd.conf.example` | Debian/Ubuntu: `/etc/clamav/clamd.conf` (RHEL/Rocky/Alma: `/etc/clamd.d/scan.conf`) | `root:root` `0644` |
| **Canary check script** *(optional)* | `gateway/ops/patching/canary-check.sh` | `/usr/local/bin/scangate-canary-check.sh` | `root:root` `0755` |

### 2. Server-Created Directories & Runtime Files

| Item | Server Path | Owner & Mode | Purpose |
|---|---|---|---|
| **Data & audit dirs** | `/var/lib/scangate/{staging,tmp,clean,quarantine,audit}` | `scangate:scangate` `0750` | Staging root, ephemeral temp dir (deleted right after each scan), `clean` and `quarantine` dirs (stay empty by default under zero-retention `serve`; populated only with `GATEWAY_RETAIN_FILES=true`), SQLite WAL `scans.db` + `scans.jsonl` |
| **Gateway env file** | `/etc/scangate/scangate.env` | `root:scangate` `0640` | Runtime configuration and secrets (`GATEWAY_API_KEY`, plus `GATEWAY_QUARANTINE_KEY` when `GATEWAY_RETAIN_FILES=true` on non-loopback `serve`) |
| **`systemd` service** | `/etc/systemd/system/scangate.service` | `root:root` `0644` | Supervises `/usr/local/bin/scangate serve` |
| **ClamAV Unix socket** | `/run/clamav/clamd.sock` | `clamav:clamav` `0660` | Created at startup by `clamav-daemon` |
| **Virus signature DBs** | `/var/lib/clamav/` | `clamav:clamav` `0755` | Populated live by `freshclam` (`main.cvd`, `daily.cvd`, `bytecode.cvd`) |

---

## Step 1: Build the Static Linux Binary (Build Machine)

Build a single self-contained binary (`CGO_ENABLED=0`; no Go toolchain or C runtime dependencies are needed on the target Linux server):

```bash
# Detect server architecture first (`uname -m`: x86_64 -> amd64, aarch64 -> arm64)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C gateway build -o .runtime/scangate-linux ./cmd/scangate
```

Copy these files to the server staging area before running Steps 2-6:
- `gateway/.runtime/scangate-linux` -> `/usr/local/bin/scangate` (`chmod 0755`)
- `gateway/config/clamd.conf.example` -> `/tmp/clamd.conf.example` (reviewed & installed into `/etc/clamav/clamd.conf` in Step 2)
- `gateway/ops/patching/canary-check.sh` *(optional)* -> `/usr/local/bin/scangate-canary-check.sh` (`chmod 0755`)

*(Remove any temporary staging copy after installing into `/etc/clamav/clamd.conf`.)*

---

## Step 2: Install & Harden ClamAV (`clamd` + `freshclam`) on Server

### 2.1 Install packages
- **Debian / Ubuntu:**
  ```bash
  sudo apt-get update
  sudo apt-get install -y clamav-daemon clamav-freshclam curl openssl
  ```
- **RHEL / Rocky / Alma / Fedora:**
  ```bash
  sudo dnf install -y clamav clamd clamav-update curl openssl
  ```

### 2.2 Install hardened `clamd.conf`
Back up the existing distro `clamd.conf` (e.g., `/etc/clamav/clamd.conf.distro.bak`), copy `clamd.conf.example` to `/etc/clamav/clamd.conf` (or `/etc/clamd.d/scan.conf`), and ensure these directives are set and uncommented:

```ini
User clamav
DatabaseDirectory /var/lib/clamav
LocalSocket /run/clamav/clamd.sock
LocalSocketMode 660
FixStaleSocket yes
EnableShutdownCommand no
FIPSCryptoHashLimits yes
FailIfCvdOlderThan 7
AlertOLE2Macros yes
AlertEncrypted yes
AlertEncryptedArchive yes
AlertEncryptedDoc yes
AlertExceedsMax yes
StreamMaxLength 100M
MaxFileSize 100M
MaxScanSize 250M
MaxRecursion 10
MaxFiles 10000
ReadTimeout 60
CommandReadTimeout 15
IdleTimeout 30
LogTime yes
ExtendedDetectionInfo yes
```
*(Note: On RHEL-family distros, set `User clamscan` if your package uses `clamscan` instead of `clamav`, and make sure any `TCPSocket` / `TCPAddr` line stays disabled/absent.)*

### 2.3 Enforce `TZ=UTC` and Socket Directory on `clamav-daemon`
Create `/etc/systemd/system/clamav-daemon.service.d/override.conf` *(or `clamd@scan.service.d/override.conf` on RHEL-family)*:

```ini
[Service]
Environment="TZ=UTC"
RuntimeDirectory=clamav
RuntimeDirectoryMode=0755
```

### 2.4 Download Signatures & Start ClamAV
```bash
sudo systemctl stop clamav-freshclam || true
sudo TZ=UTC freshclam
sudo systemctl daemon-reload
sudo systemctl enable --now clamav-freshclam clamav-daemon
test -S /run/clamav/clamd.sock
```

---

## Step 3: Create `scangate` User, Directories, and Secrets

```bash
id -u scangate >/dev/null 2>&1 || sudo useradd --system --home /var/lib/scangate --shell /usr/sbin/nologin -G clamav scangate
sudo usermod -a -G clamav scangate
sudo mkdir -p /var/lib/scangate/{staging,tmp,clean,quarantine,audit} /etc/scangate
sudo chown -R scangate:scangate /var/lib/scangate
sudo chmod 0750 /var/lib/scangate /var/lib/scangate/{staging,tmp,clean,quarantine,audit}
```
*(Replace group `clamav` with `clamscan` on RHEL-family distros.)*

Generate the 32-byte random hex API key at setup time (never reuse test keys). Generate `GATEWAY_QUARANTINE_KEY` only if you opt into `GATEWAY_RETAIN_FILES=true` on a non-loopback server:
```bash
AKEY="$(openssl rand -hex 32)"   # GATEWAY_API_KEY (share with caller as MALWARE_SCANNER_TOKEN)
# Only needed if enabling GATEWAY_RETAIN_FILES=true for non-loopback serve:
# QKEY="$(openssl rand -hex 32)" # GATEWAY_QUARANTINE_KEY
```

Write `/etc/scangate/scangate.env` (`sudo chown root:scangate /etc/scangate/scangate.env && sudo chmod 0640 /etc/scangate/scangate.env`):

```ini
TZ=UTC
CLAMD_SOCKET=/run/clamav/clamd.sock
GATEWAY_DATA_DIR=/var/lib/scangate
SCAN_STAGING_ROOT=/var/lib/scangate/staging
GATEWAY_TEMP_DIR=/var/lib/scangate/tmp
GATEWAY_CLEAN_DIR=/var/lib/scangate/clean
GATEWAY_QUARANTINE_DIR=/var/lib/scangate/quarantine
GATEWAY_AUDIT_DB_PATH=/var/lib/scangate/audit/scans.db
GATEWAY_AUDIT_JSONL_PATH=/var/lib/scangate/audit/scans.jsonl
GATEWAY_HTTP_ADDR=127.0.0.1:5125
GATEWAY_GRPC_ADDR=127.0.0.1:5126
GATEWAY_RETAIN_FILES=false
GATEWAY_AREA_MODE=area1_refuse
GATEWAY_API_KEY=<insert AKEY or fetch live from secret store>
# Leave GATEWAY_QUARANTINE_KEY unset under default zero retention (a set-but-malformed key still fails startup).
# For opt-in CDR/download/rescan deployments, enable retention and provide GATEWAY_QUARANTINE_KEY:
# GATEWAY_RETAIN_FILES=true
# GATEWAY_AREA_MODE=area5_cdr
# GATEWAY_QUARANTINE_KEY=<insert QKEY or fetch live from secret store>
```
*(In default zero-retention mode (`GATEWAY_RETAIN_FILES=false`), `GATEWAY_CLEAN_DIR` and `GATEWAY_QUARANTINE_DIR` stay empty and `GATEWAY_AREA_MODE` must remain `area1_refuse`. Opt into `GATEWAY_RETAIN_FILES=true` if you need `area5_cdr`, background sandbox detonation, `GET /api/clean/<ref>` downloads, or stored-clean `rescan`.)*

---

## Step 4: Install & Start `scangate.service`

Write `/etc/systemd/system/scangate.service` (`0644`):

```ini
[Unit]
Description=scangate Upload Malware Gateway
After=network.target clamav-daemon.service
Wants=clamav-daemon.service

[Service]
Type=simple
User=scangate
Group=clamav
EnvironmentFile=/etc/scangate/scangate.env
ExecStart=/usr/local/bin/scangate serve
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/scangate /run/clamav

[Install]
WantedBy=multi-user.target
```

Reload `systemd`, start `scangate`, and verify active state:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now scangate
sudo systemctl is-active --quiet scangate
```

---

## Step 5: Automated Acceptance Verification (Must All Pass)

Load the API token in a subshell on the server and run all checks below. Abort and inspect `journalctl -u scangate -u clamav-daemon -n 100` if any check fails.

### 5.1 Health Check (`GET /v1/health`)
```bash
sudo bash -c '
set -euo pipefail
set -a && source /etc/scangate/scangate.env && set +a
curl -fsS -H "Authorization: Bearer $GATEWAY_API_KEY" http://127.0.0.1:5125/v1/health
echo
'
```
Expected HTTP `200`: `{"status":"ok","signatures_updated":"YYYY-MM-DDTHH:MM:SSZ"}`

### 5.2 Fail-Closed Auth Check (Unauthenticated Must Return `401`)
```bash
CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5125/v1/health)
test "$CODE" = "401"
```

### 5.3 Clean Raw Upload Check (`POST /v1/scan`)
```bash
sudo bash -c '
set -euo pipefail
set -a && source /etc/scangate/scangate.env && set +a
RESP=$(curl -fsS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Authorization: Bearer $GATEWAY_API_KEY" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: smoke-ok.html" \
  --data-binary "<html><body><p>ok</p></body></html>")
echo "$RESP"
echo "$RESP" | grep -q "\"result\":\"clean\""
'
```
*(Under default zero retention, the clean JSON contains `result`, `scan_id`, and `sha256` from `OriginalSHA256`, with `storage_ref` omitted.)*

### 5.4 Wrong-Type Block Check (`POST /v1/scan`)
```bash
sudo bash -c '
set -euo pipefail
set -a && source /etc/scangate/scangate.env && set +a
RESP=$(curl -fsS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Authorization: Bearer $GATEWAY_API_KEY" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: not-allowed.txt" \
  --data-binary "plain text payload is rejected because .txt is not allowlisted")
echo "$RESP"
echo "$RESP" | grep -q "\"result\":\"blocked\""
'
```

### 5.5 Infected Malware Test (Harmless Standard EICAR Fixture)
Copy `testapps/.runtime/fixtures/staging/infected/eicar.docx` (generated via `./testapps/run-tests.sh fixtures` on the build host) to `/tmp/eicar-smoke.docx` during verification, scan it, confirm `"result":"infected"`, then delete `/tmp/eicar-smoke.docx`:

```bash
sudo bash -c '
set -euo pipefail
set -a && source /etc/scangate/scangate.env && set +a
RESP=$(curl -fsS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Authorization: Bearer $GATEWAY_API_KEY" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: eicar-smoke.docx" \
  --data-binary @/tmp/eicar-smoke.docx)
echo "$RESP"
echo "$RESP" | grep -q "\"result\":\"infected\""
rm -f /tmp/eicar-smoke.docx
'
```

### 5.6 Audit Log, Zero-Retention Directory Check & Optional Canary Check
Verify recent scan lines appear in `/var/lib/scangate/audit/scans.jsonl` and confirm zero uploaded files remain on disk in default zero-retention mode:
```bash
sudo tail -n 5 /var/lib/scangate/audit/scans.jsonl
test -z "$(sudo find /var/lib/scangate/clean /var/lib/scangate/quarantine /var/lib/scangate/tmp -type f)"
```
Each JSON line contains `scan_id`, `timestamp`, `tenant`, `input_name`, `file_type`, `original_sha256`, `verdict`, `reason`, `threat_rule`, `duration_ms`, and `storage_ref`/`quarantine_ref` (empty `""` under default zero retention; populated when `GATEWAY_RETAIN_FILES=true`).

If `/usr/local/bin/scangate-canary-check.sh` is installed:
```bash
sudo bash -c '
set -euo pipefail
set -a && source /etc/scangate/scangate.env && set +a
/usr/local/bin/scangate-canary-check.sh \
  --scangate-bin /usr/local/bin/scangate \
  --clamd-socket /run/clamav/clamd.sock \
  --http-url http://127.0.0.1:5125 \
  --token-env GATEWAY_API_KEY
'
```

---

## Step 6: Application Wiring (Node.js Backend)

Configure the Node backend environment variables via its secret manager / `.env`:
- **Same host:**
  - `MALWARE_SCANNER_URL=http://127.0.0.1:5125`
  - `MALWARE_SCANNER_TOKEN=<same secret as GATEWAY_API_KEY>`
  - `MALWARE_SCANNER_TIMEOUT_MS=30000`
- **Dedicated scanner host:** Put Nginx/Caddy/load-balancer TLS (`client_max_body_size 105m;`, `proxy_read_timeout 60s;`) in front of `127.0.0.1:5125` and set `MALWARE_SCANNER_URL=https://<scanner-host>`.
- **Upload gate rule:** Allow the upload **only** when `POST /v1/scan` returns HTTP `200` with `result === "clean"`. Refuse every other result (`"infected"`, `"blocked"`, `"suspect"`, `"error"`) and every HTTP error or timeout.

---

## Companion References

- [API-AND-INTERFACE-GUIDE.md](API-AND-INTERFACE-GUIDE.md) (REST `/v1/scan`, `/v1/health`, `/api/*`, gRPC, CLI contracts)
- [END-USER-API-CLI-GUIDE.md](END-USER-API-CLI-GUIDE.md) (End-user curl, Node `fetch`, CLI, Web Console examples)
- [../ops/patching/PATCH-RUNBOOK.md](../ops/patching/PATCH-RUNBOOK.md) (7-day CVE patching and N-1 rollback SOP)
