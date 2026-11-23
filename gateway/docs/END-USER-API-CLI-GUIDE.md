# ClamAV Upload-Scan Gateway (`scangate`): End-User Guide for CLI, REST, gRPC & Web

**Who this guide is for:** End users, application developers, QA testers, and platform integrators who want step-by-step instructions and working command/code examples to scan files and directories through `scangate`.  
**Technical spec companion:** [API-AND-INTERFACE-GUIDE.md](API-AND-INTERFACE-GUIDE.md)

---

## 1. Quick Overview: What `scangate` Expects & Returns

Whether you submit a file through the **Web Console**, **REST API**, **gRPC**, or **CLI**, the gateway applies the exact same fail-closed scan rules:

1. **Allowed file types (14 content-verified formats up to `100 MiB`, plus extension-spoof check):**
   - **Supported formats:** `pdf`, `docx`, `xlsx`, `pptx`, `doc`, `xls`, `ppt`, `html`, `markdown`, `txt`, `xml`, `svg`, `jpeg`, `png`.
   - **Extension-spoof rules:** Classification sniffs file bytes (`0`-byte or unallowlisted binary inputs fail closed as `BLOCKED` / `wrong_type` with empty `file_type`). Trailing `.` and spaces are trimmed before checking extensions (`x.pdf.` -> `.pdf`). Explicit non-TXT extensions (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.doc`, `.xls`, `.ppt`, `.jpg`/`.jpeg`, `.png`, `.html`/`.htm`) refuse mismatched byte content (for example `svg` claiming `.html`, `xlsx` claiming `.docx`, or text claiming `.pdf`/`.html`), while non-TXT formats named `.exe`/`.zip`/`.gif`/`.svg` or unnamed (`""`, `"upload"`) still classify by bytes cleanly. Detected `txt` refuses disallowed extensions (`.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.exe`, `.zip`, `.xml`, `.svg`, `.html`, `.htm`, `.md`, `.markdown`). When an extension spoof is refused, `file_type` records the detected byte type (for example `"txt"` for `bad.pdf`).
   - **SVG vs HTML vs XML text classification:** `svg` requires an `<svg` root element (after optional XML decl/PIs/comments/`<!DOCTYPE svg>`); HTML containing an inline `<svg>` classifies as `html`; an HTML fragment whose first element is `<svg>` classifies as `svg` (refused if `.html`/`.htm`); prefixed `<svg:svg>` classifies as `xml`.
2. **Active-content, image & Area 5 CDR safety:**
   - **DOCX:** In default `area1_refuse` mode, blocks macros, ActiveX, OLE embeddings, non-HTTP external relationships, `altChunk`, and DDE. In opt-in `area5_cdr` mode (`--area-mode area5_cdr` / `GATEWAY_AREA_MODE=area5_cdr`, which requires `--retain-files` / `GATEWAY_RETAIN_FILES=true` on `scangate serve`), strips those active components, delivers the cleaned copy, and seals the original in encrypted quarantine (`original_sha256` and `delivered_sha256` both logged).
   - **XLSX / PPTX:** Pure-Go ZIP/XML inspection (not CDR-rebuilt in `area5_cdr`). Types parts via `[Content_Types].xml` `Override`/`Default` XML content types; blocks `vbaProject` relationships or content types under any filename and XLSX `xl/macrosheets/`/`macrosheet` (`macros`); blocks summed XML+`.rels` size `> 100 MiB` (`oversize`, `*_xml_total_size_limit`) and per-entry XML `> 10 MiB`; blocks DDE links/fields, Excel DDE formulas across `<f>`, `<definedName>`, `<formula>`, `<formula1>`, and `<formula2>`, ActiveX, OLE embeddings, `altChunk`, dangerous/non-HTTP(S) `.rels`, and `<!DOCTYPE`/`<!ENTITY` (`active_content`); blocks encrypted containers/entries (`encrypted`) and corrupt ZIP/XML (`unrebuildable`).
   - **DOC / XLS / PPT (OLE2/CFBF):** Pure-Go CFBF container validation paired with `clamd` (`AlertOLE2Macros`, `AlertEncrypted`). Blocks VBA/macro storages (`VBA`, `_VBA_PROJECT_CUR`, `_VBA_PROJECT`, `Macros`), OLE1 native embeddings (`Ole10Native`), encrypted streams (`EncryptionInfo`, `EncryptedPackage`, Word FIB flag, Excel `FILEPASS`, PowerPoint `CurrentUserAtom` encrypted token), and corrupt CFBF containers.
   - **PDF:** In default `area1_refuse` mode, blocks JavaScript (`/JS`, `/JavaScript`), auto-run (`/OpenAction`, `/AA`), `/Launch`, `/EmbeddedFiles`, `/XFA`, encrypted PDFs, and malformed PDFs. In opt-in `area5_cdr` mode (requires `--retain-files` on `scangate serve`), strips active PDF vectors and delivers the cleaned copy while keeping the unmodified original in encrypted quarantine (encrypted, oversize, malware, and corrupt/unrebuildable PDFs still fail closed).
   - **XML:** Requires well-formed single-root valid UTF-8 XML and blocks any `<!DOCTYPE` or `<!ENTITY` declaration (`xml_doctype_entity`), including internal entity declarations.
   - **SVG:** Requires well-formed single `<svg>` root valid UTF-8 XML and blocks `<!DOCTYPE`/`<!ENTITY`, `<script>` (`svg_script_element`), `<foreignObject>`, `on*` event handler attributes, dangerous URI schemes (`javascript:`, `vbscript:`, `data:text/html`) in `href`, `xlink:href`, `src`, `action`, `formaction`, `style`, and animation `to`/`from`/`by`/`values`, plus unsafe CSS in `style` attributes or `<style>` elements.
   - **TXT:** Requires non-empty valid UTF-8 text without NUL bytes or disallowed control bytes (`wrong_type` / `oversize` > `100 MiB`).
   - **JPEG / PNG:** re-encodes pixels (`<= 10,000 px` per side, `<= 40 MP`) to strip metadata/EXIF and trailing bytes. In zero-retention mode (`scangate serve` default), `CLEAN` for JPEG/PNG means "scanned and inspected": the re-encoded copy is discarded, so the caller retains its original image bytes rather than downloading a sanitized copy.
   - **HTML / Markdown / TXT / XML / SVG:** adds `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` safe-download headers.
3. **7-day signature freshness gate:** If `clamd` (or any configured secondary Engine 2 sidecar) is unreachable or virus signatures are more than 7 days old, `GET /api/status` returns HTTP `503` (`ready: false`) while `POST /api/scan` and `POST /api/scan-path` return HTTP `200` with `verdict: "ERROR"`, `reason: "stale_signatures"` (or `"scanner_error"` when an engine is unreachable).
4. **Default zero uploaded-file retention on `scangate serve` (with `--retain-files` opt-in):**
   - By default, `scangate serve` runs with `--retain-files=false` (`GATEWAY_RETAIN_FILES=false`): the temporary upload copy is deleted immediately before returning the verdict, `clean/` and `quarantine/` store zero files for every verdict (`CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, `ERROR`), and audit metadata (`scans.db` + `scans.jsonl`) is still recorded with `original_sha256` and empty `delivered_sha256`, `storage_ref`, and `quarantine_ref`.
   - Pass `--retain-files` (or set `GATEWAY_RETAIN_FILES=true`) to opt into storing clean and quarantined files on disk (required for `area5_cdr`, background sandbox detonation, `GET /api/clean/{key}` downloads, and stored-clean `rescan`). When retention is enabled, only `CLEAN` files are written to `clean/` and `BLOCKED`, `INFECTED`, and `SUSPECT` files are sealed in AES-256-GCM encrypted quarantine. When dual-engine mode is active, `MultiEngine` runs both engines concurrently and combines verdicts fail-closed (`INFECTED > BLOCKED > ERROR > SUSPECT > CLEAN`). When a background sandbox is configured (`--sandbox-url` or `--sandbox-unix-socket`, requires `--retain-files` on `serve`), `SUSPECT` uploads are queued in `sandbox_jobs`, detonated asynchronously out of the live upload path, and released only if cleared (`clean`). *(Note: The Go Engine 2 HTTP/Unix sidecar client, flags, and `ENGINE2-SIDECAR-SOP.md` are complete in `gateway/`; commercial Engine 2 vendor licensing/quotes remain an operational step outside the repository.)*

---

## 2. Starting Local `clamd` & `scangate`

### Step A: Start `clamd` (if not already running)
`scangate` talks to `clamd` over a Unix domain socket (`CLAMD_SOCKET`). It never spawns `clamscan`.
1. Configure `clamd` using the hardened sample at `gateway/config/clamd.conf.example` (local Unix socket only, `EnableShutdownCommand no`, `FailIfCvdOlderThan 7`).
2. Keep `clamd` and `scangate` in the same timezone (`TZ=UTC` recommended) because `clamd`'s `VERSION` reply emits daemon-local time without a timezone offset.
3. If using the local Mac `clamd` runtime under `scantest/.runtime/`, refresh the virus databases if they are older than 7 days so the freshness gate is `ready: true`:
   ```bash
   # Check/update database files with freshclam if older than 7 days
   scantest/.runtime/clamav/bin/freshclam --config-file=scantest/.runtime/freshclam.conf
   ```
   *(You can confirm freshness at any time with `scangate status`.)*

### Step B: Start `scangate serve` (HTTP/Web + gRPC)
From the `gateway/` directory, `./run.sh` automatically looks up the reserved ports (`clamav-gateway-http` = `5125`, `clamav-gateway-grpc` = `5126` via `~/bin/port_registry.py`), builds the binary, and starts both servers on `127.0.0.1` in **default zero-retention mode** (`--retain-files=false`). Export `GATEWAY_RETAIN_FILES=true` before `./run.sh` if you want to retain clean/quarantined files on disk (for example, to use Web Console clean download links, `area5_cdr`, or background sandbox):

```bash
cd gateway
CLAMD_SOCKET=/path/to/clamd.sock ./run.sh
```

Output on startup:
```text
scangate listening http=127.0.0.1:5125 grpc=127.0.0.1:5126
```

To enable automatic background stored-clean re-scanning when virus signatures update or a schedule elapses (applies when `GATEWAY_RETAIN_FILES=true`; a 0-object no-op under default zero retention), set `GATEWAY_RESCAN_INTERVAL` (or pass `--rescan-interval` to `scangate serve`), for example:
```bash
export GATEWAY_RESCAN_INTERVAL="1h"
```

**Binding beyond `127.0.0.1` (non-loopback security rule):**  
If `GATEWAY_HTTP_HOST` or `GATEWAY_GRPC_HOST` is not loopback (for example `0.0.0.0`), `scangate serve` refuses to start unless `GATEWAY_API_KEY` is set. `GATEWAY_QUARANTINE_KEY` is required only for non-loopback `serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true` (loopback retained `serve` uses an ephemeral key; under default zero retention an unset `GATEWAY_QUARANTINE_KEY` is allowed, while a set-but-malformed key still fails startup). `scangate serve` also refuses to start if `GATEWAY_AREA_MODE=area5_cdr` or `--sandbox-url`/`--sandbox-unix-socket` is enabled without `--retain-files` / `GATEWAY_RETAIN_FILES=true`:
```bash
# Default zero-retention non-loopback server (only GATEWAY_API_KEY required):
export GATEWAY_API_KEY="$(openssl rand -hex 32)"
export GATEWAY_HTTP_HOST="0.0.0.0"
export GATEWAY_GRPC_HOST="0.0.0.0"
cd gateway && CLAMD_SOCKET=/path/to/clamd.sock ./run.sh

# Opt-in retained non-loopback server (also requires GATEWAY_QUARANTINE_KEY):
export GATEWAY_RETAIN_FILES="true"
export GATEWAY_QUARANTINE_KEY="$(openssl rand -hex 32)"
```

---

## 3. Using the CLI (`scangate`)

You can run `scangate` directly with `CGO_ENABLED=0 go -C gateway run ./cmd/scangate ...` or build it once with `CGO_ENABLED=0 go -C gateway build -o .runtime/scangate ./cmd/scangate`.

### Check Engine Readiness (`status`)
```bash
# Structured JSON (default)
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate status --json

# Compact human-readable line
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate status --json=false
```
- **Exit `0`:** `clamd` reachable and signatures `<= 7` days old (`ready: true`).
- **Exit `1`:** `clamd` unreachable or signatures `> 7` days old (`ready: false`).
- **Exit `2`:** Invalid CLI arguments or flags.

### Scan Staged Files or Directories (`scan <path>`)
Path scans are confined inside `SCAN_STAGING_ROOT` (defaults to `<data-dir>/staging`, where `data-dir` defaults to `.runtime`). Put or stage files inside `SCAN_STAGING_ROOT`, then pass a path relative to `SCAN_STAGING_ROOT`:

```bash
# Scan a single staged file
SCAN_STAGING_ROOT=/path/to/staging \
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate scan --tenant tenant-alpha reports/q4.pdf

# Scan an entire directory batch (each file gets its own result in batch.results)
SCAN_STAGING_ROOT=/path/to/staging \
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate scan --tenant tenant-alpha incoming-batch/ --json
```

### Scan Direct Bytes from Standard Input (`scan --stdin <filename>`)
```bash
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate scan --stdin upload.pdf --tenant tenant-alpha < ./sample.pdf
```
- `scangate scan` keeps its existing retention default (`--retain-files=true`) unless `--retain-files=false` (or `GATEWAY_RETAIN_FILES=false`) is passed, and never deletes caller-owned source files passed on disk. It always prints the full JSON (or text) findings first, then exits **`0`** only when **every** item has `verdict == "CLEAN"`, **`1`** when any file is `BLOCKED`, `INFECTED`, `SUSPECT`, or `ERROR`, and **`2`** on invalid CLI usage or bad `--tenant` name.

### Re-Scan Stored Clean Objects (`rescan`)
Re-scans clean objects previously released into `--clean-dir` against current `clamd` signatures and moves any newly detected late hits into encrypted quarantine + `incidents` audit records (under default zero-retention `scangate serve`, `--clean-dir` is empty so `rescan` completes with `0` objects scanned when `clamd` is ready):
```bash
# Re-scan all stored clean objects for a tenant
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate rescan --tenant tenant-alpha --json

# Re-scan a specific key prefix with compact text output
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate rescan --prefix scans/tenant-alpha/ --json=false
```
- **Exit `0`:** Re-scan finished with `errors == 0` (even when `late_hits > 0`, which are quarantined and listed in the summary).
- **Exit `1`:** Runtime/config error, stale or unreachable `clamd`, or `errors > 0`.
- **Exit `2`:** Invalid flags, `--prefix`, or `--tenant`.

### List Quarantined Late-Hit Incidents (`incidents`)
Reads the `incidents` SQLite WAL table (`--data-dir` / `--audit-db`) without requiring a live `clamd` socket:
```bash
gateway/.runtime/scangate incidents --tenant tenant-alpha --limit 50 --json
```

### Add a Local False-Positive Allowlist Entry (`false-positive add`)
Appends a verified `<sha256>:<size>:<name>` entry to `scangate-allow.fp` inside your ClamAV signature database directory (`--db-dir`):
```bash
gateway/.runtime/scangate false-positive add \
  --db-dir /path/to/clamav-db \
  --sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --size 4096 \
  --name LocalAllow.BenignSample \
  --json
```
- Idempotent when the exact `<sha256>:<size>:<name>` entry already exists; fails closed if the same `<sha256>:<size>` is already mapped to a different rule label.

### Run Isolated Detection Lab Evaluation (`lab-eval`)
Evaluates either a harmless synthetic smoke corpus or a labeled cohort manifest (`day0`, `day1`, `day7`, `day30`, `clean`) inside an isolated lab environment without releasing evaluated files to clean object storage:

```bash
# Safe anywhere: run the built-in harmless synthetic smoke corpus
CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate lab-eval \
  --synthetic-smoke \
  --out-json ./lab-reports/smoke.json \
  --out-html ./lab-reports/smoke.html

# Isolated lab host only: evaluate a file-backed manifest (requires --isolated-lab or SCAN_LAB_ISOLATED=1)
SCAN_LAB_ISOLATED=1 CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate lab-eval \
  --lab-dir /var/lib/scan-lab/corpus \
  --manifest /var/lib/scan-lab/manifest.json \
  --out-json /var/lib/scan-lab/reports/quarterly-report.json \
  --out-html /var/lib/scan-lab/reports/quarterly-report.html \
  --isolated-lab
```
- **Supported flags:** `--lab-dir`, `--manifest`, `--out-json`, `--out-html`, `--isolated-lab` (or `SCAN_LAB_ISOLATED=1`), `--synthetic-smoke`, `--area-mode` (`area1_refuse` or `area5_cdr`), `--workers`, `--clamd-socket`, `--timeout`, `--suspect-prefixes`, `--engine2-*`, `--require-dual-engine`, `--json=true|false`.
- **Fail-closed safety:** File-backed manifest runs refuse to execute without `--isolated-lab` or `SCAN_LAB_ISOLATED=1`, `--synthetic-smoke` cannot be combined with `--lab-dir` or `--manifest`, and `--area-mode area5_cdr` requires dual-engine readiness (`mode: "area5_cdr_sandbox"`, `15/16` parity).
- **Exit `0`:** Evaluation completed with `0` sample `ERROR` verdicts (even in Area 3 baseline mode when `area4_targets_met` is `false`).
- **Exit `1`:** Missing isolation guard, config/manifest/engine/signature-expiry error, or any sample `ERROR` verdict.
- **Exit `2`:** Invalid CLI flags or conflicting `--synthetic-smoke` arguments.

### Dual-Engine Sidecar & Suspect Review Flags (`--engine2-*`, `--suspect-prefixes`, `--require-dual-engine`)
All engine flags below apply consistently to `scangate status`, `scangate scan`, `scangate rescan`, `scangate lab-eval`, and `scangate serve` (see `gateway/ops/engine2/ENGINE2-SIDECAR-SOP.md` for sidecar deployment, filtered YARA, and burn-in procedures):

| Flag | Environment Variable | Default / Behavior |
|---|---|---|
| `--suspect-prefixes` | `GATEWAY_SUSPECT_PREFIXES` | Comma-separated primary `clamd` rule prefixes routed to `SUSPECT` (for example `YARA.Review.,Review.`) |
| `--engine2-url` | `GATEWAY_ENGINE2_URL` | Self-hosted Engine 2 HTTP(S) sidecar base URL (loopback required by default) |
| `--engine2-unix-socket` | `GATEWAY_ENGINE2_UNIX_SOCKET` | Local Unix domain socket path for HTTP-over-Unix Engine 2 transport |
| `--engine2-name` | `GATEWAY_ENGINE2_NAME` | Logical Engine 2 identifier recorded in `/api/status` and `engine_versions[]` (default `engine2`) |
| `--engine2-dialect` | `GATEWAY_ENGINE2_DIALECT` | Engine 2 REST dialect: `standard` (`GET /status`, `POST /scan`) or `core_v4` (`GET /readyz`, `POST /file`) |
| `--engine2-api-key` | `GATEWAY_ENGINE2_API_KEY` | Optional API key header (`X-Api-Key` / `Apikey`; prefer env var from secret store over CLI flag) |
| `--engine2-timeout` | `GATEWAY_ENGINE2_TIMEOUT` | Positive Go duration bounding Engine 2 HTTP calls (default `30s`) |
| `--engine2-suspect-prefixes` | `GATEWAY_ENGINE2_SUSPECT_PREFIXES` | Comma-separated Engine 2 `threat_rule` prefixes routed to `SUSPECT` |
| `--engine2-review-only` | `GATEWAY_ENGINE2_REVIEW_ONLY` | `false` (`true` routes all Engine 2 non-clean detections to `SUSPECT` quarantine during burn-in) |
| `--engine2-allow-non-loopback` | `GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK` | `false` (`true` permits non-loopback Engine 2 URLs inside an isolated private subnet) |
| `--require-dual-engine` | `GATEWAY_REQUIRE_DUAL_ENGINE` | `false` (`true` fails closed at startup unless `--engine2-url` or `--engine2-unix-socket` is configured) |

Example dual-engine status and server launch:
```bash
export CLAMD_SOCKET=/path/to/clamd.sock
export GATEWAY_ENGINE2_UNIX_SOCKET=/path/to/engine2.sock
export GATEWAY_ENGINE2_DIALECT=standard
export GATEWAY_SUSPECT_PREFIXES="YARA.Review.,Review."
export GATEWAY_REQUIRE_DUAL_ENGINE=true

gateway/.runtime/scangate status --json
gateway/.runtime/scangate serve --http-addr 127.0.0.1:5125 --grpc-addr 127.0.0.1:5126
```

### Area 5 CDR & Background Sandbox Commands (`--area-mode`, `sandbox list`, `sandbox process`)
See `gateway/ops/sandbox/SANDBOX-CDR-SOP.md` for host-boundary sandbox isolation and Area 5 rollout/rollback procedures. On `scangate serve`, both `--area-mode area5_cdr` and background sandbox (`--sandbox-url` / `--sandbox-unix-socket`) require `--retain-files` / `GATEWAY_RETAIN_FILES=true` (starting `serve` without retention exits non-zero fail-closed).

| Flag | Environment Variable | Default / Behavior |
|---|---|---|
| `--retain-files` | `GATEWAY_RETAIN_FILES` | `false` on `scangate serve` (default zero retention; pass `--retain-files` / `GATEWAY_RETAIN_FILES=true` to enable `area5_cdr`, background sandbox, `/api/clean/{key}`, and stored `rescan`); `true` by default on CLI `scangate scan` |
| `--area-mode` | `GATEWAY_AREA_MODE` | `area1_refuse` (default; set `area5_cdr` for PDF/DOCX CDR disarm-and-deliver, requires `--retain-files` on `serve`) |
| `--sandbox-url` | `GATEWAY_SANDBOX_URL` | Self-hosted sandbox HTTP(S) base URL (loopback required unless override is set) |
| `--sandbox-unix-socket` | `GATEWAY_SANDBOX_UNIX_SOCKET` | Local Unix domain socket path for HTTP-over-Unix sandbox transport |
| `--sandbox-name` | `GATEWAY_SANDBOX_NAME` | Logical sandbox identifier recorded in audit and job records (default `sandbox`) |
| `--sandbox-api-key` | `GATEWAY_SANDBOX_API_KEY` | Optional `X-Api-Key` header for sandbox calls (prefer env var over CLI flag) |
| `--sandbox-timeout` | `GATEWAY_SANDBOX_TIMEOUT` | Positive Go duration bounding sandbox `GET /status` and `POST /detonate` calls (`30s`) |
| `--sandbox-interval` | `GATEWAY_SANDBOX_INTERVAL` | Positive Go duration for background `SandboxWorker` queue polling (`500ms`) |
| `--sandbox-allow-non-loopback` | `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK` | `false` (`true` permits non-loopback sandbox URLs inside an isolated private subnet) |

```bash
# Scan a PDF/DOCX with Area 5 CDR enabled
GATEWAY_AREA_MODE=area5_cdr CLAMD_SOCKET=/path/to/clamd.sock \
  gateway/.runtime/scangate scan --area-mode area5_cdr --tenant tenant-alpha reports/active.pdf

# Inspect queued or completed SUSPECT sandbox jobs
gateway/.runtime/scangate sandbox list --data-dir gateway/.runtime --limit 100 --status pending --json

# Drain all currently pending sandbox jobs once and exit
GATEWAY_AREA_MODE=area5_cdr GATEWAY_SANDBOX_UNIX_SOCKET=/path/to/sandbox.sock \
  gateway/.runtime/scangate sandbox process --once --data-dir gateway/.runtime --json
```
- **`sandbox list` exit codes:** `0` on success; `1` on audit store failure; `2` invalid flags, `--limit`, `--tenant`, or `--status` (`pending`, `running`, `clean`, `malicious`, `blocked`, `error`).
- **`sandbox process` exit codes:** `0` on clean drain/shutdown (`errors == 0`); `1` on missing sandbox endpoint, store/config error, or `errors > 0`; `2` invalid usage/flags.

---

## 4. Using the REST HTTP API (`http://127.0.0.1:5125`)

All examples below use loopback (`127.0.0.1:5125`). Whenever `GATEWAY_API_KEY` is set or the server binds non-loopback, add `-H "Authorization: Bearer $GATEWAY_API_KEY"` to every request.

### 1) Check Readiness (`GET /api/status`)
```bash
curl -i http://127.0.0.1:5125/api/status
```
- Returns `200 OK` when ready, or `503 Service Unavailable` when `clamd` (or any configured Engine 2 sidecar) is down or signatures exceed 7 days. When dual-engine mode is active, `StatusResponse` also includes `engines[]` detailing per-engine `name`, `ready`, `engine_version`, `sig_version`, and `freshness_level`.

### 2) Upload and Scan a File Directly (`POST /api/scan`)
```bash
curl -sS -X POST http://127.0.0.1:5125/api/scan \
  -F "tenant=tenant-alpha" \
  -F "file=@./sample.pdf"
```
Example `CLEAN` JSON response (default zero-retention `scangate serve`: `delivered_sha256`, `storage_ref`, and `quarantine_ref` are empty `""`; opt-in `--retain-files` populates `storage_ref` and `delivered_sha256`):
```json
{
  "scan_id": "scan-9d1a...",
  "timestamp": "2026-11-16T05:00:00Z",
  "tenant": "tenant-alpha",
  "input_name": "sample.pdf",
  "file_type": "pdf",
  "size_bytes": 1248,
  "original_sha256": "e3b0c442...",
  "delivered_sha256": "",
  "verdict": "CLEAN",
  "reason": "",
  "threat_rule": "",
  "engine_versions": [{ "engine": "clamd", "version": "ClamAV 1.5.4", "verdict": "CLEAN" }],
  "signature_versions": ["27500"],
  "storage_ref": "",
  "quarantine_ref": "",
  "headers": {},
  "duration_ms": 11,
  "detail": ""
}
```
*(Important: HTTP `200` means the scan request was handled; always check `verdict == "CLEAN"` before treating a file as safe. Blocked, infected, and stale-signature scans on `POST /api/scan` and `POST /api/scan-path` also return HTTP `200` with `verdict: "BLOCKED"`, `"INFECTED"`, or `"ERROR"`, `storage_ref: ""`, and `quarantine_ref: ""` in zero-retention mode or `"quarantine/..."` when `--retain-files` is enabled. Only `GET /api/status` returns HTTP `503` when `clamd` is down or signatures exceed 7 days.)*

### 3) Scan a Staged Server Path or Directory (`POST /api/scan-path`)
```bash
curl -sS -X POST http://127.0.0.1:5125/api/scan-path \
  -H "Content-Type: application/json" \
  -d '{"tenant":"tenant-alpha","path":"incoming/report.pdf"}'
```
- Scans a file or folder inside `SCAN_STAGING_ROOT` and returns a `BatchResult` JSON containing `total`, `clean`, `blocked`, `infected`, `suspect`, `error`, and `results[]` (each item has empty `storage_ref`/`quarantine_ref`/`delivered_sha256` under default zero-retention `serve`; caller-owned source files under `SCAN_STAGING_ROOT` are never deleted).

### 4) List Recent Scan History (`GET /api/scans`)
```bash
curl -sS "http://127.0.0.1:5125/api/scans?limit=20&tenant=tenant-alpha"
```

### 5) Download a Verified Clean File Safely (`GET /api/clean/{key}`, Opt-In `--retain-files` Only)
When `scangate serve` is started with `--retain-files` (`GATEWAY_RETAIN_FILES=true`), use the exact `storage_ref` value from a `CLEAN` result (for example `scans/tenant-alpha/scan-9d1a...`):
```bash
curl -i -o downloaded.pdf "http://127.0.0.1:5125/api/clean/scans/tenant-alpha/scan-9d1a..."
```
- Under default zero-retention `scangate serve`, `clean/` stores zero files so `GET /api/clean/{key}` returns **`404 Not Found`** while keeping the `403 Forbidden` traversal guard active.
- In retained mode, the response includes `Content-Disposition: attachment; filename="..."`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- Attempting to download quarantined objects (`quarantine/...`) or sending traversal tokens (`..`, `.`, `%2e`, `%2f`, `\`, `%5c`) returns **`403 Forbidden`** before HTTP routing canonicalization (`--path-as-is` in `curl` preserves raw dot segments to test this).

### 6) Trigger a Stored-Clean Re-Scan (`POST /api/rescan`)
```bash
# Re-scan all stored clean objects (empty JSON object)
curl -sS -X POST http://127.0.0.1:5125/api/rescan \
  -H "Content-Type: application/json" \
  -d '{}'

# Re-scan a scoped prefix and tenant
curl -sS -X POST http://127.0.0.1:5125/api/rescan \
  -H "Content-Type: application/json" \
  -d '{"prefix":"scans/tenant-alpha/","tenant":"tenant-alpha"}'
```
- Returns `200 OK` with a `RescanSummary` (`scanned`, `clean`, `late_hits`, `errors`, `incidents[]`; completes cleanly with `scanned: 0` under default zero retention), or `503 Service Unavailable` when `clamd` is unreachable or signatures exceed 7 days (`reason: "stale_signatures"`).

### 7) List Late-Hit Quarantine Incidents (`GET /api/incidents`)
```bash
curl -sS "http://127.0.0.1:5125/api/incidents?limit=50&tenant=tenant-alpha"
```
- Returns `200 OK` with `{"incidents":[...],"count":N}`.

### 8) List & Inspect Background Sandbox Jobs (`GET /api/sandbox/jobs`, `GET /api/sandbox/jobs/{id}`)
```bash
# List queued or completed sandbox jobs (optional filters: limit, tenant, status)
curl -sS "http://127.0.0.1:5125/api/sandbox/jobs?limit=50&tenant=tenant-alpha&status=pending"

# Inspect a single sandbox job by job_id
curl -sS "http://127.0.0.1:5125/api/sandbox/jobs/sbx-0123456789abcdef"
```
- `GET /api/sandbox/jobs` returns `200 OK` with `{"jobs":[...],"count":N}` (`status` accepts `pending`, `running`, `clean`, `malicious`, `blocked`, `error`).
- `GET /api/sandbox/jobs/{id}` returns `200 OK` with the `SandboxJob` JSON, `404` if not found, or `400` (`path_rejected`) on invalid/traversal `job_id`.

### 9) Raw-Binary Upload Scan & Lightweight Health Check (`POST /v1/scan`, `GET /v1/health`)
Use `/v1/health` and `/v1/scan` when your application holds an uploaded buffer in memory and wants to stream raw file bytes directly without `multipart/form-data` encoding:

```bash
# Lightweight health check (200 {"status":"ok","signatures_updated":"...Z"} or 503 {"status":"unhealthy",...})
curl -sS http://127.0.0.1:5125/v1/health

# Raw-binary scan with optional X-Filename and X-Tenant headers
curl -sS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: sample.pdf" \
  -H "X-Tenant: tenant-alpha" \
  --data-binary @./sample.pdf
```
*(Add `-H "Authorization: Bearer $GATEWAY_API_KEY"` when `GATEWAY_API_KEY` is configured or when binding outside loopback. `X-Filename` defaults to `"upload"` when omitted or dot-only; `X-Tenant` defaults to `"default"`.)*

Example `clean` response (`200 OK`, default zero-retention `scangate serve`: `storage_ref` omitted, `sha256` is `OriginalSHA256`):
```json
{
  "result": "clean",
  "scan_id": "scan-9d1a...",
  "sha256": "<64-hex>"
}
```
Example `clean` response (`200 OK`, opt-in `--retain-files` / `GATEWAY_RETAIN_FILES=true`: `storage_ref` included, `sha256` is `DeliveredSHA256`):
```json
{
  "result": "clean",
  "scan_id": "scan-9d1a...",
  "storage_ref": "scans/tenant-alpha/scan-9d1a...",
  "sha256": "<64-hex>"
}
```
Example non-clean `blocked` response (`200 OK`, `storage_ref` omitted, with explicit `reason` and `detail`):
```json
{
  "result": "blocked",
  "reason": "active_content",
  "detail": "pdf active content detected: /OpenAction",
  "threat": "pdf_open_action",
  "scan_id": "scan-9d1b..."
}
```
Example non-clean `infected` response (`200 OK`, `threat` names the malware signature found):
```json
{
  "result": "infected",
  "reason": "malware",
  "detail": "clamd detected Win.Test.EICAR_HDB-1",
  "threat": "Win.Test.EICAR_HDB-1",
  "scan_id": "scan-9d1c..."
}
```

**Node `fetch` raw-upload example (fail-closed):**
```javascript
const res = await fetch("http://127.0.0.1:5125/v1/scan", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${process.env.GATEWAY_API_KEY || ""}`,
    "Content-Type": "application/octet-stream",
    "X-Filename": originalFilename,
    "X-Tenant": tenantId,
  },
  body: fileBuffer,
});
if (!res.ok) {
  throw new Error(`Scan service HTTP ${res.status}`);
}
const data = await res.json();
// Fail-closed rule: allow upload ONLY when result === "clean".
// Treat "infected", "blocked", "suspect", "error", or any HTTP error as a refusal.
if (data.result !== "clean") {
  const why = [data.reason, data.detail || data.threat].filter(Boolean).join(": ");
  throw new Error(`Upload refused (${data.result}): ${why || "rejected"}`);
}
// Safe to proceed using data.scan_id and data.sha256 (data.storage_ref is populated only with --retain-files)
```

---

## 5. Using the gRPC Service (`127.0.0.1:5126`)

`scangate` exposes `/scangate.v1.ScanGateway` (`ScanStream`, `ScanPath`, `Status`, `RescanClean`, `ListIncidents`, `ListSandboxJobs`, `GetSandboxJob`) defined in `gateway/proto/scangate.proto` using a JSON `encoding.Codec` (`application/grpc+json`). Every gRPC response aligns 1:1 with Canonical REST (`Status` == `GET /api/status`, `ScanStream` == `POST /api/scan`, `ScanPath` == `POST /api/scan-path`). Under default zero-retention `scangate serve`, `ScanStream` and `ScanPath` return empty `storage_ref`, `quarantine_ref`, and `delivered_sha256` while keeping `original_sha256` and advisory safe `headers` populated.

Example `ScanStream` gRPC results (`BLOCKED` and `INFECTED`, matching `POST /api/scan`; `quarantine_ref` is `""` in zero-retention mode and `"quarantine/..."` with `--retain-files`):
```json
// Blocked (e.g. openaction.pdf, default zero-retention serve)
{ "scan_id": "scan-7a91...", "file_type": "pdf", "verdict": "BLOCKED", "reason": "active_content", "detail": "pdf active content detected: /OpenAction", "storage_ref": "", "quarantine_ref": "" }

// Infected (e.g. eicar.docx, default zero-retention serve)
{ "scan_id": "scan-9b42...", "file_type": "docx", "verdict": "INFECTED", "reason": "malware", "threat_rule": "Eicar-Signature", "detail": "clamd detected Eicar-Signature", "storage_ref": "", "quarantine_ref": "" }
```

### Go Client Quickstart (External Module Wire Client)

Because `gateway/internal/api` is a Go `internal` package inside module `gateway`, external Go modules cannot import it. External callers register a tiny `"json"` `encoding.Codec` once and pass `grpc.CallContentSubtype("json")` on `Invoke` and `NewStream` (full reusable client in `testapps/internal/wire/client.go`):

```go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
)

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (jsonCodec) Unmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func (jsonCodec) Name() string                    { return "json" }

type statusResponse struct {
	Ready         bool   `json:"ready"`
	SigVersion    string `json:"sig_version"`
	SigAgeSeconds int64  `json:"sig_age_seconds"`
}

type scanChunk struct {
	Tenant   string `json:"tenant,omitempty"`
	Filename string `json:"filename,omitempty"`
	Data     []byte `json:"data,omitempty"`
}

type scanResult struct {
	Verdict         string `json:"verdict"`
	Reason          string `json:"reason"`
	StorageRef      string `json:"storage_ref"`
	DeliveredSHA256 string `json:"delivered_sha256"`
}

func main() {
	addr := os.Getenv("GATEWAY_GRPC_ADDR")
	if addr == "" {
		log.Fatal("set GATEWAY_GRPC_ADDR to the demo readiness grpc_addr")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// When auth is enabled, attach bearer token metadata:
	if token := os.Getenv("GATEWAY_API_KEY"); token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}

	var st statusResponse
	if err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/Status", &struct{}{}, &st, grpc.CallContentSubtype("json")); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("ready=%v sig=%s age=%ds\n", st.Ready, st.SigVersion, st.SigAgeSeconds)

	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "ScanStream", ClientStreams: true},
		"/scangate.v1.ScanGateway/ScanStream", grpc.CallContentSubtype("json"))
	if err != nil {
		log.Fatal(err)
	}
	if err := stream.SendMsg(&scanChunk{
		Tenant:   "tenant-alpha",
		Filename: "hello.md",
		Data:     []byte("# Hello\nSafe markdown.\n"),
	}); err != nil {
		log.Fatal(err)
	}
	if err := stream.CloseSend(); err != nil {
		log.Fatal(err)
	}
	var res scanResult
	if err := stream.RecvMsg(&res); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verdict=%s ref=%s sha256=%s\n", res.Verdict, res.StorageRef, res.DeliveredSHA256)
}
```
*(Code inside the `gateway` module itself may use `api.NewGRPCClient(conn)` and `api.WithBearerToken`. Non-Go gRPC clients must use `content-type: application/grpc+json` with JSON-encoded `ScanChunk`, `ScanPathRequest`, `StatusRequest`, `RescanRequest`, `IncidentsRequest`, `SandboxJobsRequest`, and `SandboxJobRequest` payloads and send at least 1 `ScanChunk` with `tenant` + `filename` on `ScanStream`. See [API-AND-INTERFACE-GUIDE.md](API-AND-INTERFACE-GUIDE.md) for `/scangate.v1.ScanGateway/RescanClean`, `/scangate.v1.ScanGateway/ListIncidents`, `/scangate.v1.ScanGateway/ListSandboxJobs`, and `/scangate.v1.ScanGateway/GetSandboxJob`.)*

---

## 6. Using the Web Console (`http://127.0.0.1:5125/`)

1. Start `clamd` and `scangate` (`cd gateway && ./run.sh`; export `GATEWAY_RETAIN_FILES=true` first if you want Web Console clean download links), then open **`http://127.0.0.1:5125/`** in Google Chrome.
2. **Check Status Card:** The top card polls `GET /api/status` automatically and displays:
   - **Engine 1 (`clamd`):** `READY` (green) or `NOT READY` (red), signature version, and age.
   - **Freshness Banner:** Clear warning if signatures exceed 24h/48h, or red block notice if >7 days old or `clamd` is unreachable.
   - **Engine 2 Slot:** Shows `AREA 4 SLOT - pending Area 4 integration`.
3. **Enter Context (optional):** Set **Tenant ID** (`default`, letters/digits/`._-`, no `..`) and **Bearer Token** (if running with `GATEWAY_API_KEY`; stored in memory only, never saved to disk).
4. **Scan a File or Staged Path:**
   - **Tab 1 (`Direct File Upload`):** Drag and drop files or pick them, then click **Upload & Scan Selected Files**.
   - **Tab 2 (`Scan Staged Path`):** Enter a path relative to `SCAN_STAGING_ROOT` and click **Scan Staged Path**.
5. **Inspect Results & Download:**
   - **Latest Scan Findings** displays each file's verdict pill, refusal reason, SHA-256 hash(es), and storage/quarantine reference. In default zero-retention mode, `storage_ref` is empty and the clean download link is hidden; when `GATEWAY_RETAIN_FILES=true` is enabled, `CLEAN` items also show a **`Download Clean File`** link.
   - **Recent Scans** below refreshes automatically from `GET /api/scans`.

---

## 7. Action Guide: What Each Verdict Means for Your App

| Verdict | Meaning | Safe to Store / Serve to Users? | What Happened in Gateway (Default Zero Retention vs `--retain-files`) |
|---|---|---|---|
| `CLEAN` | Passed `clamd` + format inspection + image/CDR sanitization | **Yes** (use `scan_id`, `sha256`, and safe `headers`; use `storage_ref` when `--retain-files` is enabled; for JPEG/PNG in zero-retention mode, `CLEAN` means scanned and inspected and the caller keeps its original bytes) | **Zero retention (default):** temp copy deleted immediately, `clean/` stays empty, audit metadata recorded. **Opt-in `--retain-files`:** stored in Clean ObjectStore + audited (with `area5_cdr`, original also sealed in `quarantine_ref`) |
| `BLOCKED` | Policy refusal (`wrong_type`, `macros`, `active_content`, `encrypted`, `oversize`, `path_rejected`, `unrebuildable`) | **No** | **Zero retention (default):** temp copy deleted, `quarantine/` stays empty, metadata audited. **Opt-in `--retain-files`:** sealed in AES-256-GCM quarantine + audited |
| `INFECTED` | Malware signature match (`malware`, `threat_rule` set) | **No** | **Zero retention (default):** temp copy deleted, `quarantine/` stays empty, metadata audited. **Opt-in `--retain-files`:** sealed in AES-256-GCM quarantine + audited |
| `SUSPECT` | Heuristic, review-feed, or `--engine2-review-only` detection | **No** | **Zero retention (default):** temp copy deleted, `quarantine/` stays empty, metadata audited. **Opt-in `--retain-files` + sandbox:** held in AES-256-GCM quarantine + queued in `sandbox_jobs` for asynchronous `SandboxWorker` detonation (released only if cleared; inspect via `GET /api/sandbox/jobs/{id}`) |
| `ERROR` | Daemon unreachable, `stale_signatures` (>7d), or I/O/audit rollback (`scanner_error`) | **No (fail closed)** | Zero clean objects written (any retained clean write rolled back) |

---

## 8. Internal Signature Mirror & 7-Day Patch Operations

For generic Linux/POSIX hosts running `clamd` + `scangate` behind an internal signature mirror:

1. **Stage and verify CVD updates (`gateway/ops/mirror/mirror-sync.sh`):**
   ```bash
   MIRROR_ROOT=/path/to/mirror ./gateway/ops/mirror/mirror-sync.sh --dry-run
   MIRROR_ROOT=/path/to/mirror ./gateway/ops/mirror/mirror-sync.sh
   ```
   `mirror-sync.sh` stages `cvdupdate` downloads in a temporary directory, verifies that `main.cvd`, `daily.cvd`, `bytecode.cvd`, and their `.sign` companions exist and are non-empty, and atomically promotes them to `<MIRROR_ROOT>/live/`.
2. **Serve the internal `PrivateMirror` (`gateway/ops/mirror/nginx-cvd.conf.example`):** Configure `nginx` to serve `<MIRROR_ROOT>/live/` at `/cvd/` (`GET`/`HEAD` only, `ETag` + `If-Modified-Since`) and point `freshclam.conf` (`FIPSCryptoHashLimits yes`) at `PrivateMirror`.
3. **Follow the 7-day CVE patch runbook (`gateway/ops/patching/PATCH-RUNBOOK.md`):** Documents Day 0-7 patching cadence, N-1 rollback retention, and automated canary gating via `gateway/ops/patching/canary-check.sh`:
   ```bash
   ./gateway/ops/patching/canary-check.sh \
     --scangate-bin "$SCANGATE_BIN" \
     --clamd-socket "$CLAMD_SOCKET" \
     --http-url "http://127.0.0.1:5125" \
     --evidence-out /tmp/canary-evidence.json
   ```

---

## 9. Isolated Detection Lab & Quarterly Benchmark Operations

For generic, cloud-agnostic quarterly malware parity evaluations (`gateway/ops/lab/LAB-SOP.md`, `gateway/docs/schema/lab-report-schema.md`):

1. **Follow the isolation SOP (`gateway/ops/lab/LAB-SOP.md`):** Run live malware benchmarks strictly inside an isolated lab host or network namespace with outbound egress blocked, zero customer/live data, and post-run sample destruction.
2. **Prepare a manifest (`gateway/ops/lab/manifest.example.json`):** Organize samples into relative cohort folders (`day0/`, `day1/`, `day7/`, `day30/`, `clean/`) and validate with `--dry-run` before executing.
3. **Execute the quarterly runner (`gateway/ops/lab/run-quarterly-lab.sh`):** Gates on `scangate status --json` (`ready: true`), runs `scangate lab-eval`, and emits timestamped `quarterly-report-<UTC-stamp>.json` and `.html` reports:
   ```bash
   # Preflight synthetic smoke (safe anywhere)
   ./gateway/ops/lab/run-quarterly-lab.sh \
     --synthetic-smoke \
     --clamd-socket "$CLAMD_SOCKET" \
     --out-dir ./lab-reports \
     --timeout 30s

   # Quarterly isolated evaluation (inside isolated lab host with egress blocked)
   SCAN_LAB_ISOLATED=1 ./gateway/ops/lab/run-quarterly-lab.sh \
     --lab-dir /var/lib/scan-lab/corpus \
     --manifest /var/lib/scan-lab/manifest.json \
     --out-dir /var/lib/scan-lab/reports \
     --clamd-socket "$CLAMD_SOCKET" \
     --isolated-lab
   ```
   *(In Area 3 single-engine baseline mode, `mode` is `"area3_single_engine_baseline"` (`11/16` parity) and `area4_targets_met` remains `false` unless Day-0 neutralized >= 90%, Day-7 detected >= 95%, and clean false positives == 0%. When Engine 2 is configured, `mode` switches to `"area4_dual_engine"` with `13/16` parity (`F-10`, `F-11` implemented); see `gateway/ops/engine2/ENGINE2-SIDECAR-SOP.md` for `--require-dual-engine` benchmark runs. Passing `--area-mode area5_cdr` with dual-engine readiness emits `mode: "area5_cdr_sandbox"` with `15/16` parity (`93.75%`, promoting `F-12` and `F-13`); see `gateway/ops/sandbox/SANDBOX-CDR-SOP.md`.)*

---

## 10. Troubleshooting

- **GET `/api/status` HTTP `503`, `POST /api/scan*` `verdict: "ERROR"` (`reason: "stale_signatures"`), or CLI exit `1`:** Virus DB is >7 days old or `clamd` isn't running. Run `freshclam` or verify `CLAMD_SOCKET` points to the active socket and `TZ` matches `clamd`.
- **HTTP `401 Unauthorized` or gRPC `Unauthenticated`:** `GATEWAY_API_KEY` is active or server is bound non-loopback. Supply `Authorization: Bearer <token>` (or enter token in `#apiToken` in Web Console).
- **HTTP `403` on `/api/clean/...` (`path_rejected`):** URL contains `..`, `.`, `%2e`, `%2f`, `\`, `%5c`, or targets `quarantine/`, `.meta.json`, or `.enc`. Use the exact `storage_ref` returned on `CLEAN`.
- **`BLOCKED` (`path_rejected`) on `scan-path`:** The file path does not exist inside `SCAN_STAGING_ROOT`, traverses above it, is a symlink pointing outside it, or is not a regular file/directory.
