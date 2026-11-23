# Area 5 CDR & Background Detonation Sandbox Standard Operating Procedure

Generic, cloud-agnostic operations guide for running Area 5 Content Disarm and Reconstruction (`area5_cdr`), rolling back to Area 1 refusal (`area1_refuse`), operating the host-internal self-hosted detonation sandbox for held `SUSPECT` uploads, verifying Area 5 lab parity, and recovering queued sandbox jobs with `scangate sandbox`.

## 1. Host-Boundary Sandbox Topology & Isolation

- **Zero-egress boundary confinement:** The background detonation sandbox runs on-host or inside a strictly isolated local virtualization/namespace boundary co-located with `scangate`. Zero customer file bytes, SHA-256 hashes, or filenames ever leave the protected host boundary.
- **No cloud-vendor coupling:** Deploy with standard Linux/POSIX services, systemd units, rootless/isolated containers, or local VMs using a local Unix domain socket or loopback HTTP(S) (`127.0.0.1` / `localhost`). Never embed cloud-provider SDKs, external telemetry endpoints, or vendor-specific URLs in `scangate` or the sandbox bridge.
- **Offline guest / namespace isolation:**
  - Run the sandbox detonation environment inside a dedicated network-isolated boundary: an offline Linux network namespace (`ip netns` with no default route), a container with `--network=none` communicating solely over a bind-mounted Unix domain socket directory, or a local VM/nested-virtualization guest with outbound egress dropped (`nftables`/`iptables` default-drop egress policy) and only the host-local control bridge exposed.
  - `HTTPSandboxClient` enforces transport confinement fail-closed: HTTP redirects are rejected, `Proxy` is forced to `nil` (ignoring `HTTP_PROXY`/`HTTPS_PROXY`), response bodies are bounded, and non-loopback URLs are rejected unless `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK=true` is explicitly configured for a private host-boundary subnet.
  - Detonation stream payloads are capped at `100 MiB` (`DefaultStreamMax`), matching `clamd`.
- **Sandbox `standard` REST contract (`HTTPSandboxClient`):**
  - `GET /status`: returns JSON containing required `ready` (`bool`), `engine_version`, `sig_version`, optional RFC3339 `sig_timestamp`, and `detail`. Signatures older than 7 days (`> 7d`) force `ready: false` fail-closed.
  - `POST /detonate`: accepts `application/octet-stream` bytes with sanitized `X-Scan-Filename` header (and optional `X-Api-Key` header when `GATEWAY_SANDBOX_API_KEY` is set) and returns JSON with `verdict` (`CLEAN`, `INFECTED`, `BLOCKED`, `SUSPECT`, `ERROR`), `reason`, `threat_rule`, `engine_version`, `sig_version`, and `detail`.
- **Asynchronous `SUSPECT` lifecycle (`SandboxWorker`):**
  1. During synchronous upload scanning, any file classified as `SUSPECT` (review-mode feeds, `GATEWAY_SUSPECT_PREFIXES`, `GATEWAY_ENGINE2_SUSPECT_PREFIXES`, or `GATEWAY_ENGINE2_REVIEW_ONLY=true`) is encrypted with `AES-256-GCM` into quarantine (`QuarantineRef`), recorded in the audit store, and enqueued as a `pending` `SandboxJob`. The file is never placed in clean storage during initial intake.
  2. `SandboxWorker` polls `SandboxStore` every `GATEWAY_SANDBOX_INTERVAL` (`500ms` default), claims the oldest `pending` job, decrypts `QuarantineRef`, and verifies its SHA-256 digest against `OriginalSHA256`.
  3. Before detonating, `SandboxWorker` queries `GET /status` and aborts fail-closed if `ready` is `false` or signatures are expired.
  4. On `POST /detonate` returning `CLEAN`, `SandboxWorker` runs the decrypted artifact through `inspectAndSanitize` (applying active `GATEWAY_AREA_MODE` CDR or refusal rules) and `deliverCleanAndAudit` (atomically writing clean storage `StorageRef`, `DeliveredSHA256`, and audit record, rolling back the clean object if audit persistence fails) before marking the job `clean`.
  5. On `INFECTED`, `BLOCKED`, `SUSPECT`, or `ERROR`, the artifact remains permanently isolated in encrypted quarantine (`StorageRef` and `DeliveredSHA256` remain empty), and both a terminal audit record and terminal `SandboxJob` status (`malicious`, `blocked`, or `error`) are written.

## 2. Area 5 CDR Rollout & Area 1 Rollback

### Enabling Area 5 CDR (`area5_cdr`)

- Set `GATEWAY_AREA_MODE=area5_cdr` (or pass `--area-mode area5_cdr`) on `scangate serve`, `scangate scan`, `scangate lab-eval`, and any standalone `scangate sandbox process` worker.
- **PDF and DOCX disarm-and-deliver:**
  - **PDF (`RebuildPDF`):** Strips active vectors (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/XFA`, including objects inside `/ObjStm` streams and hex-escaped names), re-serializes clean PDFs within the `100 MiB` bound, and verifies the rebuilt bytes fail-closed with `InspectPDF` before delivery.
  - **DOCX (`RebuildDOCX`):** Strips VBA macros, external template/target relationships, ActiveX controls, OLE embeddings, `altChunk` parts, and DDE fields, rebuilds the OOXML package within the `100 MiB` bound, and verifies the rebuilt archive fail-closed with `InspectDOCX` before delivery.
  - **Images, HTML, Markdown:** Area 1 protections remain active in `area5_cdr`: JPEG and PNG files are decoded within pixel bounds and re-encoded without trailing bytes or metadata, and HTML/Markdown clean objects carry `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` metadata.
- **Fail-closed refusals preserved:** `area5_cdr` still blocks or fails closed on malware (`INFECTED`), encrypted PDFs/OOXML/ZIPs (`encrypted`), files exceeding `100 MiB` (`oversize`), disallowed magic types (`wrong_type`), staging escapes (`path_rejected`), expired signatures (`stale_signatures`), and corrupt or non-verifiable PDF/DOCX files (`unrebuildable`).

### Encrypted Original Quarantine & Dual SHA-256

- Whenever `area5_cdr` strips active content from a PDF or DOCX, `scangate` encrypts and stores the unmodified original file in `quarantine/` using `AES-256-GCM` (`GATEWAY_QUARANTINE_KEY`, 32-byte key with fresh random nonce per object) and populates `QuarantineRef` **before** writing the rebuilt clean copy (`StorageRef`).
- Audit records (`scans.db` SQLite WAL and `scans.jsonl`) store both `OriginalSHA256` (pre-CDR input) and `DeliveredSHA256` (post-CDR clean output), along with `QuarantineRef` and `StorageRef`.
- Quarantine objects are never exposed through clean download endpoints (`HTTP 403` / non-downloadable).

### Immediate Rollback to Area 1 (`area1_refuse`)

- `area1_refuse` is the built-in default when `GATEWAY_AREA_MODE` and `--area-mode` are unset.
- To roll back from Area 5 CDR to Area 1 fail-closed active-content refusal without code changes or schema migrations:
  1. Set `GATEWAY_AREA_MODE="area1_refuse"` (or pass `--area-mode area1_refuse`).
  2. Restart `scangate serve` (and any standalone `scangate sandbox process` worker so cleared `SUSPECT` files are also checked under `area1_refuse`).
  3. Confirm startup and run a smoke check confirming an active-content PDF returns `BLOCKED` (`active_content`) instead of being rebuilt.

## 3. Configuration Reference (`scangate`)

All Area 5 mode and sandbox settings can be supplied via environment variables or CLI flags:

| Environment Variable | CLI Flag | Default | Purpose |
|---|---|---|---|
| `GATEWAY_AREA_MODE` | `--area-mode` | `area1_refuse` | Pipeline enforcement mode (`area1_refuse` or `area5_cdr`) |
| `GATEWAY_SANDBOX_URL` | `--sandbox-url` | empty | Self-hosted sandbox HTTP(S) base URL (loopback required unless override is set) |
| `GATEWAY_SANDBOX_UNIX_SOCKET` | `--sandbox-unix-socket` | empty | Local Unix domain socket path for HTTP-over-Unix sandbox transport |
| `GATEWAY_SANDBOX_NAME` | `--sandbox-name` | `sandbox` | Logical sandbox identifier recorded in audit and job records |
| `GATEWAY_SANDBOX_API_KEY` | `--sandbox-api-key` | empty | Optional sandbox API key; inject from environment or host secret store |
| `GATEWAY_SANDBOX_TIMEOUT` | `--sandbox-timeout` | `30s` | Positive Go duration bounding sandbox `GET /status` and `POST /detonate` calls |
| `GATEWAY_SANDBOX_INTERVAL` | `--sandbox-interval` | `500ms` | Positive Go duration for background `SandboxWorker` queue polling |
| `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK` | `--sandbox-allow-non-loopback` | `false` | Allows non-loopback sandbox URLs inside an isolated private host-boundary subnet |

### Secret Hygiene

- Never hardcode `GATEWAY_SANDBOX_API_KEY`, `GATEWAY_QUARANTINE_KEY`, `GATEWAY_API_KEY`, or `GATEWAY_ENGINE2_API_KEY` in unit files, shell scripts, compose definitions, or SOP examples.
- Fetch secrets from the host secret store (or systemd `EnvironmentFile` / `LoadCredential`) at service startup, and prefer environment variables over `--sandbox-api-key` so secrets do not appear in process command lines.

### Live Area 5 Startup Example

```bash
export CLAMD_SOCKET="/run/clamav/clamd.sock"
export GATEWAY_ENGINE2_UNIX_SOCKET="/run/engine2/scan.sock"
export GATEWAY_REQUIRE_DUAL_ENGINE="true"
export GATEWAY_AREA_MODE="area5_cdr"
export GATEWAY_SANDBOX_UNIX_SOCKET="/run/sandbox/detonate.sock"
export GATEWAY_SANDBOX_NAME="sandbox"
export GATEWAY_SANDBOX_TIMEOUT="30s"
export GATEWAY_SANDBOX_INTERVAL="500ms"
# Fetch GATEWAY_API_KEY, GATEWAY_QUARANTINE_KEY, GATEWAY_ENGINE2_API_KEY,
# and GATEWAY_SANDBOX_API_KEY from the host secret manager before launching scangate.

scangate status --json
scangate serve --http-addr "127.0.0.1:${GATEWAY_HTTP_PORT}" --grpc-addr "127.0.0.1:${GATEWAY_GRPC_PORT}"
```

When the local sandbox listens on loopback TCP instead of a Unix socket, set `GATEWAY_SANDBOX_URL="http://127.0.0.1:<sandbox-port>"` with `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK=false`.

## 4. Health Checks, Lab Verification & Operator Recovery

### Runtime Health & Sandbox Job Inspection

- **Engine readiness (`scangate status --json` / `GET /api/status`):** Verifies primary `clamd` and Engine 2 readiness and `<= 7d` signature freshness before serving or running lab evaluations.
- **Sandbox queue API:** Authenticated callers can inspect queued and completed detonation jobs via `GET /api/sandbox/jobs` (supporting `limit`, `tenant`, `status`) and `GET /api/sandbox/jobs/{id}`, or via gRPC `ListSandboxJobs` and `GetSandboxJob`.

### Area 5 Isolated Lab Benchmark

Run inside the isolated detection lab (`gateway/ops/lab/LAB-SOP.md`) with outbound egress disabled, `SCAN_LAB_ISOLATED=1`, and dual-engine readiness active (Area 5 lab mode fails closed if only one engine is ready):

```bash
SCAN_LAB_ISOLATED=1 scangate lab-eval \
  --lab-dir /var/lib/scan-lab/corpus \
  --manifest /var/lib/scan-lab/manifest.json \
  --out-json /var/lib/scan-lab/reports/quarterly-report.json \
  --out-html /var/lib/scan-lab/reports/quarterly-report.html \
  --area-mode area5_cdr \
  --require-dual-engine \
  --isolated-lab
```

Verify in `quarterly-report.json`:
- `mode` equals `"area5_cdr_sandbox"`.
- `parity_matrix` reflects `15/16` commercial parity features implemented.
- `area4_targets_met` equals `true` (`>= 90%` Day-0 neutralized, `>= 95%` Day-7 detected, `0.0%` clean-set false positives).

### `scangate sandbox` Operator Commands & Backlog Recovery

1. **Inspect queued, failed, or completed `SUSPECT` jobs:**
   ```bash
   scangate sandbox list --data-dir /var/lib/scangate --limit 100 --status pending --json
   scangate sandbox list --data-dir /var/lib/scangate --limit 100 --status error --json
   ```
   Valid `--status` values are `pending`, `running`, `clean`, `malicious`, `blocked`, and `error` (optional `--tenant <tenant>` filter supported).
2. **Drain pending backlog once after sandbox maintenance or recovery:**
   ```bash
   export GATEWAY_AREA_MODE="area5_cdr"
   export GATEWAY_SANDBOX_UNIX_SOCKET="/run/sandbox/detonate.sock"
   # Ensure GATEWAY_QUARANTINE_KEY (and GATEWAY_SANDBOX_API_KEY if configured) are loaded in env.

   scangate sandbox process --once --data-dir /var/lib/scangate --json
   ```
   `scangate sandbox process --once` drains all currently `pending` jobs once, emits a JSON summary (`processed`, `clean`, `malicious`, `blocked`, `errors`, `jobs`), and exits non-zero if any job fails or ends in `error`.
3. **Run continuous standalone worker (when decoupled from `scangate serve`):**
   ```bash
   scangate sandbox process --data-dir /var/lib/scangate --sandbox-interval 500ms
   ```
4. **Incident triage for `error` jobs:** Jobs that fail during sandbox downtime or hash/decryption checks remain safely locked in encrypted quarantine (`QuarantineRef`) with `status=error` and an audit record. Never move quarantined files manually into clean storage; verify sandbox `GET /status` health, inspect the `detail` field from `scangate sandbox list`, and re-submit original uploads cleanly through `scangate` once the sandbox recovers.
