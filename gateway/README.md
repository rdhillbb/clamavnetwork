# ClamAV Upload-Scan Gateway (`scangate`)

Pure-Go (`CGO_ENABLED=0`) document scanning gateway built around unmodified ClamAV `1.5.x` (`clamd`), delivering **15 of 16 (`93.75%`)** commercial upload-scanner features across **CLI**, **gRPC**, **REST HTTP**, and an **Embedded Web Console**. Cloud-agnostic and standalone across Linux and macOS hosts.

- **Gateway Docs TOC:** [gateway/docs/TOC.html](docs/TOC.html)
- **Plain-Language Presentation:** [Scangate-Non-Technical-Presentation.html](../reports/Scangate-Non-Technical-Presentation.html)

---

## 1. Simple Architecture Overview

Every file uploaded by an application or checked from a staging folder passes through one shared pipeline (`gateway/internal/scanner`) before clean delivery:

```text
  [ CLI / REST (:5125) / gRPC (:5126) / Web UI (/) ]
                          |
                          v
   1. Staging Confinement & Content ID Check
      - Canonicalizes path + rejects symlinks / ".."
      - Allows 14 content-verified formats:
        PDF, DOCX, XLSX, PPTX, DOC, XLS, PPT,
        HTML, Markdown, TXT, XML, SVG, JPEG, PNG
      - Enforces extension-spoof check (trims trailing "./ ";
        unnamed & non-TXT .exe/.zip/.gif/.svg classify by bytes)
                          |
                          v
   2. Virus Check (+ Optional Commercial Engine 2)
      - ClamAV clamd (Unix socket) scans bytes live
      - Optional Engine 2 sidecar (HTTP / Unix socket)
      - Refuses uploads if signatures are > 7 days old
                          |
          +---------------+---------------+
          |                               |
          v                               v
   3a. Clean / Wash (CDR)          3b. Hold / Block Vault
   - area1_refuse (default):       - Default zero retention (serve):
     blocks active PDF/DOCX/         temp copy deleted immediately;
     XLSX/PPTX/DOC/XLS/PPT,          clean/ and quarantine/ stay empty
     XML (DOCTYPE/ENTITY),         - Opt-in --retain-files:
     SVG (script/on*/URI), TXT       INFECTED/BLOCKED/SUSPECT sealed
   - area5_cdr (--retain-files):     with AES-256-GCM in quarantine;
     strips PDF/DOCX active          SUSPECT enters sandbox_jobs queue
     vectors & keeps original        for offline detonation
   - Re-encodes JPEG/PNG
   - Safe headers on HTML/MD/TXT/XML/SVG
          |
          v
   4. Verdict + Audit (+ Opt-In Clean Store & Re-Scan)
      - Default serve: returns verdict/findings/original_sha256; zero files kept
      - Opt-in --retain-files: stores clean file + records Delivered SHA-256
      - SQLite WAL (scans, incidents, rescan_state, sandbox_jobs) + JSONL logs
      - Background watcher re-scans stored clean files on new virus updates
```

### Zero Uploaded-File Retention Default (`scangate serve`)

- **Default on `scangate serve` (`--retain-files=false` / `GATEWAY_RETAIN_FILES=false`):** Every temporary upload copy is deleted immediately before returning the verdict. `clean/` and `quarantine/` store zero files for every verdict (`CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, `ERROR`), while audit metadata (`scans.db` + `scans.jsonl`) continues recording `original_sha256`, verdict, reason, and advisory safe `headers` with empty `delivered_sha256`, `storage_ref`, and `quarantine_ref`.
- **JPEG / PNG under zero retention:** `CLEAN` for JPEG/PNG means "scanned and inspected" (the re-encoded copy is discarded, so the caller retains its original image bytes rather than downloading a sanitized copy).
- **Opt-in retention (`--retain-files` / `GATEWAY_RETAIN_FILES=true`):** Required for `area5_cdr`, background sandbox (`--sandbox-url` / `--sandbox-unix-socket`), `GET /api/clean/{key}` downloads, and stored-clean `rescan`. Starting `scangate serve` with `area5_cdr` or a sandbox endpoint without `--retain-files` fails closed at startup. CLI `scangate scan` keeps its existing default (`--retain-files=true`) unless `--retain-files=false` is passed.

### Supported Formats & Active-Content Rules (`14` Types)

- **14 allowed formats:** `pdf`, `docx`, `xlsx`, `pptx`, `doc`, `xls`, `ppt`, `html`, `markdown`, `txt`, `xml`, `svg`, `jpeg`, `png` (`<= 100 MiB` per file).
- **Extension-spoof & classification rules:**
  - Trailing `.` and spaces are trimmed before checking extensions (`x.pdf.` -> `.pdf`).
  - Explicit non-TXT extensions (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.doc`, `.xls`, `.ppt`, `.jpg`/`.jpeg`, `.png`, `.html`/`.htm`) refuse mismatched byte content (for example `svg` claiming `.html` or text claiming `.pdf`/`.html`). Unnamed uploads (`""`, `"upload"`) and non-TXT formats named `.exe`, `.zip`, `.gif`, or `.svg` still classify by bytes cleanly; detected `txt` refuses `.pdf`/`.doc`/`.docx`/`.xls`/`.xlsx`/`.ppt`/`.pptx`/`.jpg`/`.jpeg`/`.png`/`.gif`/`.exe`/`.zip`/`.xml`/`.svg`/`.html`/`.htm`/`.md`/`.markdown`.
  - On extension-spoof `wrong_type`, `file_type` holds the byte-detected type (e.g., `txt` for `bad.pdf`); on 0-byte or binary `wrong_type`, `file_type` is empty.
  - `svg` matches an `<svg` root element (after optional XML decl/PIs/comments/`<!DOCTYPE svg>`); HTML with inline `<svg>` classifies as `html`; an HTML fragment starting with `<svg>` classifies as `svg` (refused if `.html`/`.htm`); prefixed `<svg:svg>` classifies as `xml`.
- **Active-content, macro, XXE, and SVG-script protections:**
  - **OOXML (`xlsx`, `pptx`):** Parts are typed by `[Content_Types].xml` `Override`/`Default`; `vbaProject` relationships or content types under any filename and XLSX macrosheets are blocked (`macros`); summed XML+`.rels` size `> 100 MiB` is blocked (`oversize`, `*_xml_total_size_limit`); DDE links/fields and Excel DDE formulas (`definedName`, `formula`, `formula1`, `formula2`, `f`), ActiveX, OLE embeddings, `<!DOCTYPE`/`<!ENTITY`, and encrypted containers/entries are blocked.
  - **OLE2 (`doc`, `xls`, `ppt`):** Validates CFBF structure alongside `clamd` (`AlertOLE2Macros`, `AlertEncrypted`), blocking VBA/macro storages (`VBA`, `_VBA_PROJECT_CUR`, `Macros`), OLE1 native embeddings (`Ole10Native`), encrypted streams (`EncryptionInfo`, `EncryptedPackage`, Word FIB flag, Excel `FILEPASS`, PowerPoint `CurrentUserAtom` token), and corrupt containers.
  - **XML / SVG / TXT:** XML blocks any `<!DOCTYPE` or `<!ENTITY` (`xml_doctype_entity`, including internal entities); SVG blocks `<!DOCTYPE`/`<!ENTITY`, `<script>` (`svg_script_element`), `<foreignObject>`, `on*` handlers, unsafe CSS, and `javascript:`/`vbscript:`/`data:text/html` URIs in `href`, `xlink:href`, `src`, `action`, `formaction`, `style`, `to`, `from`, `by`, `values`; TXT enforces valid non-empty UTF-8 without NUL or disallowed control bytes.
  - **Safe download headers:** Clean `html`, `markdown`, `txt`, `xml`, and `svg` responses attach `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.

---

## 2. Interfaces (CLI, gRPC, REST HTTP, Web UI)

### Unified CLI (`scangate`)

Build once as a static binary (`gateway/.runtime/scangate`) or run directly with `go -C gateway run ./cmd/scangate`:

| Command | What It Does |
|---|---|
| `scangate status [--json]` | Checks `clamd` health (`zPING`), Engine 2 readiness, and rejects signatures >7 days old |
| `scangate scan [--retain-files=true\|false] [--stdin name] [--area-mode area1_refuse\|area5_cdr] <path>` | Scans a single file, folder, or stdin stream (retains by default; pass `--retain-files=false` for zero retention); exits `0` clean, `1` error/infected/blocked |
| `scangate scan-path <relative-path>` | Scans a staged path safely inside `SCAN_STAGING_ROOT` |
| `scangate serve [--retain-files=false\|true]` | Starts REST HTTP + Web Console (`127.0.0.1:5125`) and gRPC (`127.0.0.1:5126`) in default zero-retention mode (`--retain-files` / `GATEWAY_RETAIN_FILES=true` opts into storage, `area5_cdr`, and sandbox) |
| `scangate rescan [--json]` | Re-scans stored clean files after signature updates; moves late catches to quarantine + `incidents` |
| `scangate incidents [--limit N --tenant T --json]` | Lists late-hit security incidents caught during stored-clean re-scans |
| `scangate sandbox list [--limit N --status S --json]` | Inspects queued or completed background sandbox jobs (`pending`, `running`, `clean`, `malicious`, `blocked`, `error`) |
| `scangate sandbox process [--once --json]` | Processes pending `SUSPECT` sandbox jobs through the configured offline sandbox sidecar |
| `scangate lab-eval [--synthetic-smoke \| --isolated-lab] [--area-mode area5_cdr]` | Runs the isolated detection lab evaluator and writes JSON + offline HTML parity scorecards (`11/16`, `13/16`, `15/16`) |

### REST HTTP API (`http://127.0.0.1:5125`)

Use `Authorization: Bearer $GATEWAY_API_KEY` whenever `GATEWAY_API_KEY` is configured or when binding outside localhost.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Embedded Web Console UI (drag-and-drop file upload, path scan, live status) |
| `/api/status` | `GET` | Readiness (`200` ready, `503` unreachable or >7d stale signatures) and `engines[]` details |
| `/api/scan` | `POST` | Multipart upload scan (`tenant`, `file`), returning structured JSON `ScanResult` (empty `storage_ref`/`quarantine_ref`/`delivered_sha256` under default zero retention) |
| `/api/scan-path` | `POST` | JSON path-pointer scan (`{"tenant":"...","path":"..."}`) inside `SCAN_STAGING_ROOT` (empty storage refs under default zero retention) |
| `/api/scans` | `GET` | Query recent scan audit records (`?limit=100&tenant=...`) |
| `/api/clean/{key}` | `GET` | Download a verified clean file with `attachment` and `nosniff` safety headers (opt-in `--retain-files` only; returns `404` under zero retention with `403` raw traversal guard intact) |
| `/api/rescan` | `POST` | Trigger stored-clean re-scan on demand and report any new incidents (0-object no-op under default zero retention when ready) |
| `/api/incidents` | `GET` | List stored-clean late-hit incidents (`?limit=100&tenant=...`) |
| `/api/sandbox/jobs` | `GET` | List held `SUSPECT` sandbox jobs (`?limit=100&tenant=...&status=...`) |
| `/api/sandbox/jobs/{id}` | `GET` | Fetch full details and terminal disposition of one sandbox job |
| `/v1/health` | `GET` | Lightweight readiness check returning `status` (`ok`/`unhealthy`), UTC `signatures_updated`, and optional `detail` (`200` or `503`) |
| `/v1/scan` | `POST` | Raw-binary upload scan (`X-Filename`, `X-Tenant`, up to `100 MiB`), returning `RawScanResponse` (default zero-retention `"clean"` returns `result`, `scan_id`, `sha256` with `storage_ref` omitted; opt-in `--retain-files` adds `storage_ref`; non-clean adds `reason`, `detail`, `threat`) |

### gRPC Service (`127.0.0.1:5126` - `scangate.v1.ScanGateway`)

Defined in [proto/scangate.proto](proto/scangate.proto) using a built-in JSON `encoding.Codec` (`application/grpc+json`), requiring no CGo or external `protoc` codegen:
- `Status`: runtime & multi-engine signature readiness check
- `ScanStream`: chunked streaming file upload scan (empty `storage_ref`/`quarantine_ref`/`delivered_sha256` under default zero retention)
- `ScanPath`: path-pointer scan for a file or directory under `SCAN_STAGING_ROOT` (empty storage refs under default zero retention)
- `RescanClean`: stored-clean re-scan trigger & summary
- `ListIncidents`: late-hit incident history query
- `ListSandboxJobs` / `GetSandboxJob`: background `SUSPECT` sandbox job status queries

---

## 3. Simple Installation & Setup

### Prerequisites

1. **Go `1.25+`** (pure Go, `CGO_ENABLED=0` static builds work out of the box).
2. **ClamAV `1.5.x` (`clamd` & `freshclam`)** installed locally:
   - macOS (Homebrew): `brew install clamav` (or use existing compiled binaries in `../scantest/.runtime/`).
   - Linux: install your distro's `clamav-daemon` + `clamav-freshclam` packages.
3. **Hardened `clamd` configuration:** Copy and adapt [config/clamd.conf.example](config/clamd.conf.example):
   - Unix socket only (`LocalSocket`, `LocalSocketMode 660`, no `TCPSocket`).
   - `FailIfCvdOlderThan 7`, `AlertOLE2Macros yes`, `AlertEncrypted yes`, `FIPSCryptoHashLimits yes`.
   - Always run `clamd` and `scangate` with `TZ=UTC`.

### Build the Binary

```bash
cd gateway
CGO_ENABLED=0 go build -o .runtime/scangate ./cmd/scangate
```

### Quick Start (Interactive Demo on Mac with Local `clamd`)

From the repository root, start `clamd`, `scangate serve` on ports `5125` (HTTP/Web) and `5126` (gRPC), and open Chrome in one command:

```bash
./testapps/run-tests.sh demo
```

Or run the gateway directly from `gateway/` (`gateway/run.sh` starts `scangate serve` in zero-retention mode unless `GATEWAY_RETAIN_FILES=true` is exported, e.g. for Web Console clean download links):

```bash
export TZ=UTC
export CLAMD_SOCKET="$(pwd)/gateway/.runtime/run/clamd.sock"
cd gateway && ./run.sh
```

---

## 4. How to Use (Copy-Paste Examples)

### Scan a File via CLI

```bash
# Default strict blocking mode (area1_refuse)
TZ=UTC CLAMD_SOCKET="$(pwd)/scantest/.runtime/clamd.sock" \
  gateway/.runtime/scangate scan --json sample.pdf

# Area 5 Clean-and-Rebuild mode (strips PDF/DOCX scripts & keeps original in encrypted quarantine)
TZ=UTC CLAMD_SOCKET="$(pwd)/scantest/.runtime/clamd.sock" \
  gateway/.runtime/scangate scan --area-mode area5_cdr --json active-macros.docx
```

### Scan via REST API

```bash
# Check readiness (full /api/status or lightweight /v1/health with UTC signatures_updated)
curl -sS http://127.0.0.1:5125/api/status
curl -sS http://127.0.0.1:5125/v1/health

# Multipart upload scan (/api/scan)
curl -sS -X POST http://127.0.0.1:5125/api/scan \
  -F "tenant=tenant-alpha" \
  -F "file=@./sample.pdf"

# Raw-binary upload scan (/v1/scan, no multipart encoding)
curl -sS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: sample.pdf" \
  -H "X-Tenant: tenant-alpha" \
  --data-binary @./sample.pdf
```

```javascript
// Node fetch quick start for raw-binary POST /v1/scan (fail-closed)
const res = await fetch("http://127.0.0.1:5125/v1/scan", {
  method: "POST",
  headers: {
    "Content-Type": "application/octet-stream",
    "X-Filename": "sample.pdf",
    "X-Tenant": "tenant-alpha",
  },
  body: fileBuffer,
});
if (!res.ok) throw new Error(`Scan error HTTP ${res.status}`);
const scan = await res.json();
// Allow upload ONLY when result === "clean"; refuse every other verdict or HTTP error
if (scan.result !== "clean") throw new Error(`Refused: ${scan.result} (${scan.threat})`);
```

*(For `/api/scan`, verify `"verdict": "CLEAN"`. For `/v1/scan`, allow the upload ONLY when `"result": "clean"` and refuse every other verdict or HTTP error.)*

### Run Automated Tests

```bash
# Full pure-Go gateway test suite (all 11 packages, offline)
CGO_ENABLED=0 go -C gateway test ./... -count=1

# Doc contract & fixture verification suite
CGO_ENABLED=0 go -C testapps test . -count=1

# Live end-to-end suite (REST, gRPC, CLI, Web, scandir) against local clamd
./testapps/run-tests.sh all
```

---

## 5. Key Configuration Variables & Documentation

Default ports: `5125` HTTP, `5126` gRPC. Never store secrets in files; inject `GATEWAY_API_KEY`, `GATEWAY_QUARANTINE_KEY`, `GATEWAY_ENGINE2_API_KEY`, and `GATEWAY_SANDBOX_API_KEY` from environment variables or a secret store.

| Variable | Purpose | Default |
|---|---|---|
| `CLAMD_SOCKET` | Path to local `clamd` Unix socket | Required for scans (`serve`/`scan`) |
| `GATEWAY_RETAIN_FILES` | Opt-in uploaded-file retention (`--retain-files`; required for `area5_cdr`, background sandbox, `/api/clean/{key}`, stored `rescan`) | `false` on `serve` (`true` on CLI `scan`) |
| `GATEWAY_AREA_MODE` | `area1_refuse` (strict block) or `area5_cdr` (PDF/DOCX rebuild + quarantine original; requires `--retain-files` on `serve`) | `area1_refuse` |
| `SCAN_STAGING_ROOT` | Confined directory allowed for `scan-path` pointers | `<data-dir>/staging` |
| `GATEWAY_DATA_DIR` | Base directory for SQLite WAL DB, JSONL streams, and opt-in clean/quarantine dirs (empty by default on `serve`) | `.runtime` |
| `GATEWAY_API_KEY` | Bearer auth token for REST & gRPC (required outside loopback) | Optional on `127.0.0.1` |
| `GATEWAY_QUARANTINE_KEY` | 32-byte AES-256-GCM key for encrypted quarantine isolation (required only for non-loopback `serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true`; loopback retained `serve` uses an ephemeral key; unset allowed under zero retention, malformed key still fails startup) | Optional in zero retention; required non-loopback with `--retain-files` |
| `GATEWAY_ENGINE2_URL` / `_UNIX_SOCKET` | Optional self-hosted commercial Engine 2 sidecar (`standard` or `core_v4`) | Unset (optional) |
| `GATEWAY_SANDBOX_URL` / `_UNIX_SOCKET` | Optional offline detonation sandbox sidecar for held `SUSPECT` files (requires `--retain-files` on `serve`) | Unset (optional) |

### Full Documentation Links
- **Complete Technical Index (HTML):** [docs/TOC.html](docs/TOC.html)
- **REST / gRPC / CLI Reference:** [docs/API-AND-INTERFACE-GUIDE.md](docs/API-AND-INTERFACE-GUIDE.md)
- **Server Build & Install Runbook:** [docs/build-install-setup-instructions.md](docs/build-install-setup-instructions.md)
- **End-User Operations Guide:** [docs/END-USER-API-CLI-GUIDE.md](docs/END-USER-API-CLI-GUIDE.md)
- **Sample Test Suite Guide:** [../testapps/USER-GUIDE.md](../testapps/USER-GUIDE.md)
- **Audit & Lab Database Schemas:** [docs/schema/audit-schema.md](docs/schema/audit-schema.md), [docs/schema/lab-report-schema.md](docs/schema/lab-report-schema.md)
- **Operations SOPs:** [Patching](ops/patching/PATCH-RUNBOOK.md), [Detection Lab](ops/lab/LAB-SOP.md), [Engine 2 Sidecar](ops/engine2/ENGINE2-SIDECAR-SOP.md), [Sandbox & CDR](ops/sandbox/SANDBOX-CDR-SOP.md)

## 6. Licensing

See [LICENSE](LICENSE) for the license terms of `gateway/` (`scangate`) and the licenses of its dependencies (`Apache-2.0` / `BSD-3-Clause`). Upstream Cisco-Talos ClamAV (`clamd`) remains under GNU General Public License Version 2.
