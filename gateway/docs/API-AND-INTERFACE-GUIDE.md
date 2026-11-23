# ClamAV Upload-Scan Gateway (`scangate`): Technical Interface & AI Agent Integration Guide

**Audience:** AI coding agents, service integrators, and test harness authors interfacing programmatically (REST, gRPC, CLI) or via the embedded Web console (`GET /`) with `gateway/cmd/scangate`.  
**Source of truth:** Verified against the Area 1, Area 2, Area 3, Area 4, Area 5, raw `/v1/*`, extended 14-format, and zero uploaded-file retention implementations in `gateway/` (no unverified fields or endpoints).

---

## 1. Core Concepts & Fail-Closed Guarantees

All four interfaces (`Web`, `REST`, `gRPC`, `CLI`) delegate to one shared core pipeline (`gateway/internal/scanner/Pipeline`). Every scan enforces the same Area 1 controls:

1. **Runtime Signature Freshness Gate:** Checks local `clamd` Unix socket (`PING` + `VERSION`) before scanning:
   - `<= 24h`: `freshness_level: "ok"` (`ready: true`)
   - `> 24h`: `freshness_level: "warn"` (`ready: true`)
   - `> 48h`: `freshness_level: "critical"` (`ready: true`)
   - `> 7d`: `freshness_level: "expired"` (`ready: false` - `GET /api/status` returns HTTP `503`; `POST /api/scan` and `POST /api/scan-path` return HTTP `200` with `verdict: "ERROR"`, `reason: "stale_signatures"`)
   - Daemon unreachable / unparseable version: `freshness_level: "unreachable"` (`ready: false`)
2. **Content-Verified 14-Type Allowlist & Extension-Spoof Guard (`gateway/internal/intake/filetype.go`):** Sniffs file bytes and rejects disguised/spoofed extensions. Only these **14 `FileType` values** are accepted:
   - Core 6: `"pdf"` (`application/pdf`), `"docx"` (`application/vnd.openxmlformats-officedocument.wordprocessingml.document`), `"html"` (`text/html; charset=utf-8`), `"markdown"` (`text/markdown; charset=utf-8`), `"jpeg"` (`image/jpeg`), `"png"` (`image/png`)
   - Extended 8: `"xlsx"` (`application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`), `"pptx"` (`application/vnd.openxmlformats-officedocument.presentationml.presentation`), `"doc"` (`application/msword`), `"xls"` (`application/vnd.ms-excel`), `"ppt"` (`application/vnd.ms-powerpoint`), `"txt"` (`text/plain; charset=utf-8`), `"xml"` (`application/xml; charset=utf-8`), `"svg"` (`image/svg+xml`)
   - **Byte classification order (`ClassifyContent`):** Magic prefixes detect `pdf` (`%PDF-1.x`/`%PDF-2.x`), `jpeg`, `png`, OOXML ZIP (`docx`/`xlsx`/`pptx` via `[Content_Types].xml` single main `<Override>` + non-directory ZIP part check), and OLE2/CFBF (`doc` via `WordDocument`, `xls` via `Workbook`/`Book`, `ppt` via `PowerPoint Document` direct root streams). Non-binary UTF-8 text (optional BOM stripped, no NUL or disallowed control bytes) classifies in order: `svg` (`<svg` root element after optional XML declaration/PIs/comments/`<!DOCTYPE svg>`), `html` (HTML signature tags outside Markdown code blocks/backticks; HTML containing inline `<svg>` classifies as `html`, whereas an HTML fragment whose first element is `<svg>` classifies as `svg` and prefixed `<svg:svg>` classifies as `xml`), `xml` (`<?xml` or well-formed single-root XML), `markdown` (headings/fences/lists/tables/links/emphasis), and `txt` (remaining valid non-empty UTF-8 text).
   - **Extension-spoof guard (`ValidateClaimedExtension`):** Trims whitespace and trailing `.` and spaces (`x.pdf.` normalizes to `.pdf`) before checking the lowercase extension. Unnamed uploads (`""`, `"upload"`) and unmapped extensions (e.g., `.bin`) pass extension checking; explicit non-TXT extensions (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.doc`, `.xls`, `.ppt`, `.jpg`/`.jpeg`, `.png`, `.html`/`.htm`) refuse any mismatched detected byte type (for example `svg` claiming `.html`, `xlsx` claiming `.docx`, or text claiming `.pdf`/`.html`), while non-TXT formats named `.exe`, `.zip`, `.gif`, or `.svg` still classify by bytes cleanly. Detected `txt` refuses disallowed claimed extensions (`.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.exe`, `.zip`, `.xml`, `.svg`, `.html`, `.htm`, `.md`, `.markdown`).
   - **Result `file_type` on `wrong_type`:** When `ClassifyContent` identifies a valid type before `ValidateClaimedExtension` refuses the spoof (e.g., plain text named `bad.pdf`), `ScanResult.FileType` records the detected byte type (`"txt"`); `0`-byte or unallowlisted binary inputs fail closed with `verdict: "BLOCKED"`, `reason: "wrong_type"`, and `file_type: ""`.
3. **Intake Caps & Staging Confinement:**
   - Max single file: `100 MiB` (`104,857,600` bytes). Direct REST multipart allows `+ 1 MiB` envelope overhead (`105,906,176` bytes total body).
   - Directory `ScanPath` batch caps: `500 MiB` total and `100` files max inside `SCAN_STAGING_ROOT`. Rejects `..`, symlinks pointing outside `SCAN_STAGING_ROOT`, and non-regular files (FIFO/socket/device) per item (`verdict: "BLOCKED"`, `reason: "path_rejected"`) without suppressing valid siblings.
4. **Deep Format Checks, Sanitization & Area 5 CDR (`gateway/internal/inspect/`):**
   - **DOCX:** In default `area1_refuse` mode, refuses `vbaProject.bin` macros, ActiveX, OLE embeddings, non-HTTP external relationships, `altChunk`, and DDE (`macros` / `active_content`). In `area5_cdr` mode, `inspect.RebuildDOCX` (`gateway/internal/inspect/docx_cdr.go`) strips those active components, prunes `[Content_Types].xml`, repacks a bounded archive, and verifies the result fail-closed via `InspectDOCX`.
   - **XLSX / PPTX (`InspectXLSX`, `InspectPPTX`):** Pure-Go ZIP/XML inspection (delivered unmodified when clean; not CDR-rebuilt in `area5_cdr`). Types XML parts via `[Content_Types].xml` `Default`/`Override` XML content types (catching disguised filenames such as `sheet1.dat`); blocks `vbaProject` relationships or `application/vnd.ms-office.vbaproject` content types under any filename and XLSX `xl/macrosheets/`/`macrosheet` (`macros`); blocks summed XML+`.rels` declared size `> 100 MiB` (`oversize`, `*_xml_total_size_limit`) and per-entry XML `> 10 MiB` (`*_xml_size_limit`); blocks DDE links/fields (`ddeLink`, `ddeItem`, `fldSimple`/`instrText` `DDE`/`DDEAUTO`), Excel DDE formulas across `<f>`, `<definedName>`, `<formula>`, `<formula1>`, and `<formula2>`, ActiveX (`activeX/`), OLE embeddings (`embeddings/`, `oleObj`/`oleObject`), `altChunk`, dangerous/non-`http`/`https` `.rels`, and `<!DOCTYPE`/`<!ENTITY` (`active_content`); blocks encrypted OOXML CFBF wrappers or ZIP entries (`encrypted`) and corrupt ZIP/XML (`unrebuildable`).
   - **DOC / XLS / PPT (`InspectOLE2`):** Pure-Go CFBF/OLE2 container validation paired with `clamd` (`AlertOLE2Macros`, `AlertEncrypted`). Blocks VBA/macro storages (`VBA`, `_VBA_PROJECT_CUR`, `_VBA_PROJECT`, `Macros`) as `macros`; blocks encrypted streams (`EncryptionInfo`, `EncryptedPackage`, `EncryptedSummary`, `StrongEncryption*`), Word FIB encryption flag (`0x0100`), Excel BIFF `FILEPASS` (`0x002F`), and PowerPoint `CurrentUserAtom` encrypted token (`0xF3D1C4DF`) as `encrypted`; blocks OLE1 native embeddings (`\x01Ole10Native` / `Ole10Native`) as `active_content`; blocks corrupt/truncated/looping CFBF headers, FAT/DIFAT, or directories as `unrebuildable`.
   - **PDF:** In default `area1_refuse` mode, refuses `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/XFA`, compressed object-stream tricks, encrypted PDFs, and malformed PDFs (`active_content` / `encrypted` / `unrebuildable`). In `area5_cdr` mode, `inspect.RebuildPDF` (`gateway/internal/inspect/pdf_cdr.go`) strips those active vectors (including inside `/ObjStm` streams and hex-escaped names), re-serializes within `100 MiB`, and verifies the output fail-closed via `InspectPDF`.
   - **XML (`InspectXML`):** Requires non-empty valid UTF-8 single-root well-formed XML with no NUL or disallowed control bytes; blocks any `<!DOCTYPE` or `<!ENTITY` declaration (`active_content`, `xml_doctype_entity`), including internal entity declarations.
   - **SVG (`InspectSVG`):** Requires non-empty valid UTF-8 well-formed XML with a single `<svg>` root element; blocks `<!DOCTYPE`/`<!ENTITY`, `<script>` (`svg_script_element`), `<foreignObject>` (`svg_foreign_object`), `on*` event handler attributes (`svg_event_handler_attr`), dangerous URIs (`javascript:`, `vbscript:`, `data:text/html`) in `href`, `xlink:href`, `src`, `action`, `formaction`, and SMIL animation `to`/`from`/`by`/`values` (`svg_dangerous_uri`), and unsafe CSS (`expression(...)` or dangerous `url(...)`, including CSS escapes) in `style` attributes or `<style>` elements (`svg_unsafe_css`).
   - **TXT (`InspectTXT`):** Requires non-empty, non-whitespace-only valid UTF-8 without NUL bytes or disallowed control bytes (`< 0x20` other than `\t`, `\n`, `\r`, `\f`, `\v`, or `0x7f`), failing closed as `wrong_type` or `oversize` (`> 100 MiB`).
   - **JPEG / PNG:** Validates dimensions (`<= 10,000 px` per side, `<= 40,000,000` total pixels) and re-encodes to strip EXIF/metadata and trailing payload bytes (updates `delivered_sha256` in retained mode). In zero-retention mode (`scangate serve` default), `CLEAN` for JPEG/PNG means "scanned and inspected": the re-encoded copy is discarded, so the caller retains its original image bytes rather than downloading a sanitized copy.
   - **HTML / Markdown / TXT / XML / SVG:** Attaches safe-download response metadata (`Content-Disposition: attachment; filename="..."`, `X-Content-Type-Options: nosniff`).
5. **Default Zero Uploaded-File Retention, Opt-In Release/Quarantine & Audit Rollback:**
   - **Default on `scangate serve` (`--retain-files=false` / `GATEWAY_RETAIN_FILES=false`):** Every uploaded temp copy in `GATEWAY_TEMP_DIR` is deleted immediately before returning the response. `GATEWAY_CLEAN_DIR` (`clean/`) and `GATEWAY_QUARANTINE_DIR` (`quarantine/`) store zero files for every verdict (`CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, `ERROR`). Audit metadata (`scans.db` + `scans.jsonl`) is still recorded with `original_sha256`, verdict, reason, engine/signature versions, and advisory `headers`, while `delivered_sha256`, `storage_ref`, and `quarantine_ref` remain empty (`""`).
   - **Opt-in retention (`--retain-files` / `GATEWAY_RETAIN_FILES=true`):** Required for `area5_cdr`, background sandbox (`--sandbox-url` / `--sandbox-unix-socket`), `GET /api/clean/{key}` downloads, and stored-clean `rescan`. Clean bytes are written to `clean_dir` **only** when `verdict == "CLEAN"`, and `BLOCKED`, `INFECTED`, and `SUSPECT` files are sealed in AES-256-GCM encrypted quarantine (`quarantine/<tenant>/<scan_id>.enc`). CLI `scangate scan` retains its existing default (`--retain-files=true`) unless `--retain-files=false` (or `GATEWAY_RETAIN_FILES=false`) is passed.
   - When `area5_cdr` is active (requires `--retain-files` on `serve`) and strips active content from a PDF or DOCX, the unmodified original is sealed in encrypted quarantine (`quarantine_ref`) **before** the rebuilt clean copy (`storage_ref`) is written, and the audit record captures both `original_sha256` and `delivered_sha256` (`detail` starts with `"cdr stripped: "` when rules were removed). Malware (`INFECTED`), encrypted (`encrypted`), oversize (`oversize`), disallowed type (`wrong_type`), and corrupt/unverifiable PDF/DOCX (`unrebuildable`) remain refused fail-closed.
   - Every scan persists an audit record (SQLite WAL + append-only JSONL). If audit write fails after writing a clean object (in retained mode), the clean object is deleted immediately and `verdict: "ERROR"` is returned.
6. **Area 2 Stored-Clean Re-Scan, Incident Routing & Allowlisting:**
   - `Pipeline.RescanClean` (`gateway/internal/scanner/rescan.go`) enumerates stored clean objects via `store.CleanLister`, streams each object back through the configured `ScannerEngine` (`clamd` or `MultiEngine`), and on any quarantine-eligible late hit (`BLOCKED`, `INFECTED`, `SUSPECT`) enforces fail-closed ordering: `PutQuarantine` -> `RecordIncident` -> `audit.Record` -> `DeleteClean` (the clean copy is removed only after quarantine, incident, and audit writes all succeed). Under default zero retention (`clean/` empty), `POST /api/rescan`, `scangate rescan`, and `serve --rescan-interval` complete cleanly as a 0-object no-op when the scanner is ready.
   - `store.IncidentStore` (`gateway/internal/store/audit.go`) persists late hits into the `incidents` SQLite WAL table and append-only `incidents.jsonl` (alongside `GATEWAY_AUDIT_JSONL_PATH`), and persists watcher checkpoints (`last_sig_version`, `last_rescan_at`) in `rescan_state`.
   - `engine.WriteFalsePositiveSHA256` (`gateway/internal/engine/fp.go`) atomically maintains `<sha256>:<size>:<name>` allowlist entries in `scangate-allow.fp` inside ClamAV's database directory using `os.OpenRoot` confinement.
7. **Area 4 Dual-Engine Concurrent Fan-Out & Fail-Closed Voting:**
   - `engine.MultiEngine` (`gateway/internal/engine/multi.go`) fans out `Status` and `ScanStream` concurrently across primary `clamd` (`gateway/internal/engine/clamd.go`) and an optional self-hosted secondary HTTP(S) or Unix-socket sidecar (`engine.HTTPEngineClient`, `gateway/internal/engine/http_engine.go`), sharing seekable file descriptors or buffering up to `4 MiB` in memory (spilling to a temporary file up to `100 MiB` `DefaultStreamMax`).
   - **Fail-closed verdict precedence (`CombineReports`):** `INFECTED > BLOCKED > ERROR > SUSPECT > CLEAN`. Only when **every** configured engine returns `CLEAN` does the scan proceed to format inspection/sanitization and clean release.
   - **Fail-closed readiness (`Status`):** Requires **every** configured engine to report `ready: true` and non-expired signatures (`<= 7d`), selecting the worst `freshness_level` (`expired > unreachable > critical > warn > ok`), oldest non-zero `sig_timestamp`, and maximum `sig_age_seconds`.
   - **Cloud-agnostic host-boundary sidecar dialects (`HTTPEngineConfig`):** Supports `standard` (`GET /status`, `POST /scan`, `X-Api-Key` header) and `core_v4` (`GET /readyz`, `POST /file`, `Apikey` header). Enforces `Proxy: nil`, disabled HTTP redirects (`errNoRedirect`), loopback-only base URLs unless `--engine2-allow-non-loopback` is set (or local Unix domain sockets via `--engine2-unix-socket`), `100 MiB` (`DefaultStreamMax`) stream capping, and optional `SUSPECT` routing via `--suspect-prefixes`, `--engine2-suspect-prefixes`, and `--engine2-review-only`.
   - **Vendor procurement boundary:** The Go dual-engine adapter, CLI/API wiring, and `gateway/ops/engine2/ENGINE2-SIDECAR-SOP.md` are complete in `gateway/`; commercial Engine 2 vendor licensing/quotes remain an operational step outside the repository.
8. **Area 5 Asynchronous Background Sandbox Detonation (`gateway/internal/scanner/sandbox_worker.go`):**
   - When `Pipeline` produces `verdict: "SUSPECT"` with `Config.Sandbox` (`store.SandboxStore`) configured, the upload is encrypted into quarantine (`quarantine_ref`), audited, and enqueued as a `pending` `model.SandboxJob` (`sbx-...`) in `sandbox_jobs` / `sandbox_jobs.jsonl` without releasing any bytes to clean storage.
   - `engine.NewHTTPSandboxClient` (`gateway/internal/engine/sandbox.go`) implements `engine.SandboxDetonator` over loopback HTTP(S) or a local Unix socket (`GET /status`, `POST /detonate` with `X-Scan-Filename` and optional `X-Api-Key`), enforcing `Proxy: nil`, disabled redirects, `100 MiB` (`DefaultStreamMax`) cap, and loopback confinement unless `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK=true`.
   - `scanner.SandboxWorker` claims the oldest `pending` job atomically (`ClaimNextSandboxJob`: `pending -> running`), decrypts `quarantine_ref` via `store.QuarantineOpener.OpenQuarantine`, verifies `original_sha256`, checks sandbox `GET /status` (`ready: true` and signatures `<= 7d`), and calls `Detonate`.
   - On `CLEAN`, `SandboxWorker` runs the active `GATEWAY_AREA_MODE` (`area1_refuse` or `area5_cdr`) inspection/sanitization and delivers the clean object + terminal audit record (rolling back clean on audit failure) before marking the job `clean`. Non-clear verdicts keep the payload permanently in encrypted quarantine with terminal job status `malicious` (`INFECTED`), `blocked` (`BLOCKED` or fail-closed `SUSPECT`), or `error` (`ERROR`).

### Canonical Enums (`gateway/internal/model/types.go`)

- **5 Verdicts (`Verdict`):** `"CLEAN"`, `"BLOCKED"`, `"INFECTED"`, `"SUSPECT"`, `"ERROR"`
- **14 File Types (`FileType`):** `"pdf"`, `"docx"`, `"xlsx"`, `"pptx"`, `"doc"`, `"xls"`, `"ppt"`, `"html"`, `"markdown"`, `"txt"`, `"xml"`, `"svg"`, `"jpeg"`, `"png"`
- **10 Non-Clean Reasons (`Reason`, empty `""` when `CLEAN`):**
  `"malware"`, `"macros"`, `"active_content"`, `"encrypted"`, `"oversize"`, `"wrong_type"`, `"stale_signatures"`, `"path_rejected"`, `"unrebuildable"`, `"scanner_error"`
- **6 Sandbox Job Statuses (`SandboxJobStatus`):** `"pending"`, `"running"`, `"clean"`, `"malicious"`, `"blocked"`, `"error"`
- **2 Pipeline Area Modes (`scanner.Config.AreaMode`):** `"area1_refuse"` (default), `"area5_cdr"`

---

## 2. Authentication & Tenant Validation (`gateway/internal/api/auth.go`)

### Bearer Token Rules (`AuthConfig`)
- `RequiresAuth()` is **true** if `GATEWAY_API_KEY` is non-empty **OR** either HTTP/gRPC bind address is non-loopback.
- **Loopback local test mode:** Binding `127.0.0.1` / `localhost` / `::1` with an empty `GATEWAY_API_KEY` allows unauthenticated local testing.
- **Fail-closed startup:** `scangate serve` refuses to start if bound outside loopback while `GATEWAY_API_KEY` is unset/blank. `GATEWAY_QUARANTINE_KEY` is required only for non-loopback `serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true` (loopback retained `serve` uses an ephemeral in-memory key; under zero retention an unset key is allowed even on non-loopback binds, while a set-but-malformed key still fails startup). `scangate serve` also refuses to start if `area5_cdr` or background sandbox (`--sandbox-url` / `--sandbox-unix-socket`) is enabled without `--retain-files` / `GATEWAY_RETAIN_FILES=true`.
- **Credential format:**
  - HTTP REST: header `Authorization: Bearer <token>` (case-insensitive `Bearer ` scheme; verified with SHA-256 constant-time comparison). Missing/wrong returns HTTP `401 Unauthorized` + `WWW-Authenticate: Bearer realm="scangate"`.
  - gRPC: incoming metadata key `authorization` with value `Bearer <token>` (single value). Missing/multiple/wrong returns `codes.Unauthenticated`.

### Tenant Validation (`ValidateTenant`)
- Leading/trailing whitespace is trimmed.
- Must be `1..64` ASCII bytes, starting with `[a-zA-Z0-9]`, containing only `[a-zA-Z0-9._-]`, and never equal to `.` or containing `..`.

---

## 3. Canonical JSON Schemas

### `StatusResponse` (REST `GET /api/status`, gRPC `Status`, CLI `status --json`)
```json
{
  "ready": true,
  "engine_version": "clamd:ClamAV 1.5.4, engine2:Engine2 2.1.0",
  "sig_version": "clamd:27500, engine2:20261117.1",
  "sig_timestamp": "2026-11-16T00:00:00Z",
  "sig_age_seconds": 120,
  "freshness_level": "ok",
  "detail": "clamd=ready(ok): ...; engine2=ready(ok): ...",
  "engines": [
    {
      "name": "clamd",
      "ready": true,
      "engine_version": "ClamAV 1.5.4",
      "sig_version": "27500",
      "freshness_level": "ok",
      "detail": "signatures fresh"
    },
    {
      "name": "engine2",
      "ready": true,
      "engine_version": "Engine2 2.1.0",
      "sig_version": "20261117.1",
      "freshness_level": "ok",
      "detail": "sidecar ready"
    }
  ]
}
```
*(Note: `engines` (`[]EngineStatus`, `omitempty`) is populated when `MultiEngine` / sub-engine statuses are active and omitted in single-engine `clamd`-only mode; `StatusResponse.engines[]` shares identical JSON and protobuf field names across REST, gRPC `scangate.v1.ScanGateway/Status`, and `scangate status --json`.)*

### `ScanResult` (REST `POST /api/scan`, gRPC `ScanStream`, CLI `scan` single/stdin)
Default `scangate serve` zero-retention `CLEAN` result (`delivered_sha256`, `storage_ref`, and `quarantine_ref` are empty `""`; `original_sha256` and advisory safe `headers` remain populated):
```json
{
  "scan_id": "scan-0123456789abcdef",
  "timestamp": "2026-11-16T08:00:00Z",
  "tenant": "tenant-alpha",
  "input_name": "document.pdf",
  "file_type": "pdf",
  "size_bytes": 1024,
  "original_sha256": "<64-hex>",
  "delivered_sha256": "",
  "verdict": "CLEAN",
  "reason": "",
  "threat_rule": "",
  "engine_versions": [
    { "engine": "clamd", "version": "ClamAV 1.5.4", "verdict": "CLEAN" },
    { "engine": "engine2", "version": "Engine2 2.1.0", "verdict": "CLEAN" }
  ],
  "signature_versions": ["27500", "20261117.1"],
  "storage_ref": "",
  "quarantine_ref": "",
  "headers": {},
  "duration_ms": 14,
  "detail": ""
}
```
*(Note: When opt-in retention is enabled via `--retain-files` / `GATEWAY_RETAIN_FILES=true` on `serve`, or by default on CLI `scangate scan`, `CLEAN` results populate `"storage_ref": "scans/tenant-alpha/scan-0123456789abcdef"` and `"delivered_sha256": "<64-hex>"`, and blocked/infected/suspect files populate `"quarantine_ref": "quarantine/tenant-alpha/scan-....enc"`, never downloadable via REST. Under default zero-retention `scangate serve`, `storage_ref`, `quarantine_ref`, and `delivered_sha256` are `""` on every verdict (`CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, `ERROR`) across `POST /api/scan`, `POST /api/scan-path`, gRPC `ScanStream`, and gRPC `ScanPath`. `engine_versions` records each configured engine's `engine`, `version`, and per-engine `verdict`, and `signature_versions` deduplicates active signature versions across all configured engines (`resolveReportVersions` in `gateway/internal/scanner/pipeline.go`). For clean HTML, Markdown, TXT, XML, and SVG, `headers` contains `Content-Disposition` and `X-Content-Type-Options: nosniff`.)*

Non-clean `ScanResult` examples (identical across REST `POST /api/scan`, gRPC `ScanStream`, and CLI `scan`; `quarantine_ref` is `""` in zero-retention `serve` mode and `"quarantine/..."` when `--retain-files` is enabled):
```json
// BLOCKED (e.g. openaction.pdf, default zero-retention serve)
{
  "scan_id": "scan-7a91c0...",
  "tenant": "tenant-alpha",
  "input_name": "openaction.pdf",
  "file_type": "pdf",
  "verdict": "BLOCKED",
  "reason": "active_content",
  "threat_rule": "",
  "storage_ref": "",
  "quarantine_ref": "",
  "detail": "pdf active content detected: /OpenAction"
}

// INFECTED (e.g. eicar.docx, default zero-retention serve)
{
  "scan_id": "scan-9b42e1...",
  "tenant": "tenant-alpha",
  "input_name": "eicar.docx",
  "file_type": "docx",
  "verdict": "INFECTED",
  "reason": "malware",
  "threat_rule": "Eicar-Signature",
  "storage_ref": "",
  "quarantine_ref": "",
  "detail": "clamd detected Eicar-Signature"
}
```

### `BatchResult` (REST `POST /api/scan-path`, gRPC `ScanPath`, CLI `scan <path>`)
```json
{
  "batch_id": "batch-0123456789abcdef",
  "timestamp": "2026-11-16T08:00:00Z",
  "tenant": "tenant-alpha",
  "path": "incoming/",
  "total": 2,
  "clean": 1,
  "blocked": 1,
  "infected": 0,
  "suspect": 0,
  "error": 0,
  "results": [ /* array of ScanResult objects */ ]
}
```

### `ScansResponse` (`GET /api/scans`) & `errorResponse`
```json
{ "scans": [ /* AuditRecord objects */ ], "count": 1 }
```
```json
{ "error": "human-readable message", "reason": "optional Reason code" }
```

### `IncidentRecord` (Area 2 Late-Hit Quarantine Record)
```json
{
  "incident_id": "inc-0123456789abcdef",
  "timestamp": "2026-11-17T03:00:00Z",
  "tenant": "tenant-alpha",
  "storage_ref": "scans/tenant-alpha/scan-0123456789abcdef",
  "quarantine_ref": "quarantine/scans/tenant-alpha/scan-0123456789abcdef.enc",
  "original_sha256": "<64-hex>",
  "prev_sig_version": "27500",
  "new_sig_version": "27501",
  "verdict": "INFECTED",
  "reason": "malware",
  "threat_rule": "Example.Signature.Name",
  "detail": ""
}
```

### `RescanSummary` (REST `POST /api/rescan`, gRPC `RescanClean`, CLI `rescan --json`)
```json
{
  "rescan_id": "rescan-0123456789abcdef",
  "timestamp": "2026-11-17T03:00:00Z",
  "prefix": "scans/tenant-alpha/",
  "tenant": "tenant-alpha",
  "sig_versions": ["27501"],
  "scanned": 12,
  "clean": 11,
  "late_hits": 1,
  "errors": 0,
  "incidents": [ /* array of IncidentRecord objects */ ]
}
```

### `IncidentsResponse` (REST `GET /api/incidents`, gRPC `ListIncidents`, CLI `incidents --json`)
```json
{ "incidents": [ /* IncidentRecord objects */ ], "count": 1 }
```

### Area 2 & Area 5 Store Tables (`gateway/docs/schema/audit-schema.md`)
- **`incidents` table & `incidents.jsonl`:** Stores `incident_id` (PK), `timestamp`, `tenant`, `storage_ref`, `quarantine_ref`, `original_sha256`, `prev_sig_version`, `new_sig_version`, `verdict` (`BLOCKED`, `INFECTED`, `SUSPECT`), `reason`, `threat_rule`, and `detail`. `RecordIncident` writes atomically to SQLite WAL and `incidents.jsonl` in the same directory as `GATEWAY_AUDIT_JSONL_PATH`.
- **`rescan_state` table:** Key/value checkpoint table (`state_key` PK, `state_value`, `updated_at`) used by the `serve` watcher (`last_sig_version`, `last_rescan_at`) via `GetRescanState` / `SetRescanState`.
- **`sandbox_jobs` table & `sandbox_jobs.jsonl`:** Stores `job_id` (PK), `scan_id`, `tenant`, `input_name`, `file_type`, `quarantine_ref`, `storage_ref`, `original_sha256`, `delivered_sha256`, `status` (`pending`, `running`, `clean`, `malicious`, `blocked`, `error`), `verdict`, `reason`, `threat_rule`, `detail`, `created_at`, `updated_at`, and `completed_at`. `EnqueueSandboxJob`, `ClaimNextSandboxJob`, and `CompleteSandboxJob` persist atomically to SQLite WAL and append to `sandbox_jobs.jsonl` in the same directory as `GATEWAY_AUDIT_JSONL_PATH`.

### `SandboxJob` & `SandboxJobsResponse` (REST `GET /api/sandbox/jobs`, `GET /api/sandbox/jobs/{id}`, gRPC `ListSandboxJobs` / `GetSandboxJob`, CLI `sandbox list`)
```json
{
  "job_id": "sbx-0123456789abcdef",
  "scan_id": "scan-0123456789abcdef",
  "tenant": "tenant-alpha",
  "input_name": "review.pdf",
  "file_type": "pdf",
  "quarantine_ref": "quarantine/tenant-alpha/scan-0123456789abcdef.enc",
  "storage_ref": "scans/tenant-alpha/scan-0123456789abcdef",
  "original_sha256": "<64-hex>",
  "delivered_sha256": "<64-hex>",
  "status": "clean",
  "verdict": "CLEAN",
  "reason": "",
  "threat_rule": "",
  "detail": "sandbox job sbx-0123456789abcdef (initial scan scan-0123456789abcdef): cleared by sandbox",
  "created_at": "2026-11-17T14:00:00Z",
  "updated_at": "2026-11-17T14:00:02Z",
  "completed_at": "2026-11-17T14:00:02Z"
}
```
```json
{ "jobs": [ /* SandboxJob objects */ ], "count": 1 }
```

### `RawScanResponse` (REST `POST /v1/scan`)
Default zero-retention `clean` result (`scangate serve` default `--retain-files=false`; `storage_ref` is omitted, `sha256` is `OriginalSHA256`, and `reason`, `detail`, `threat` are omitted):
```json
{
  "result": "clean",
  "scan_id": "scan-0123456789abcdef",
  "sha256": "<64-hex>"
}
```
Opt-in retained `clean` result (when `scangate serve` runs with `--retain-files` / `GATEWAY_RETAIN_FILES=true`; `storage_ref` is included and `sha256` is `DeliveredSHA256`):
```json
{
  "result": "clean",
  "scan_id": "scan-0123456789abcdef",
  "storage_ref": "scans/tenant-alpha/scan-0123456789abcdef",
  "sha256": "<64-hex>"
}
```
Non-clean `infected` result (`reason: "malware"`, `threat` names signature, `storage_ref` omitted):
```json
{
  "result": "infected",
  "reason": "malware",
  "detail": "clamd detected Win.Test.EICAR_HDB-1",
  "threat": "Win.Test.EICAR_HDB-1",
  "scan_id": "scan-0123456789abcdef"
}
```
Non-clean `blocked` result (example `openaction.pdf`: `reason` + `detail` explain why it was blocked):
```json
{
  "result": "blocked",
  "reason": "active_content",
  "detail": "pdf active content detected: /OpenAction",
  "threat": "pdf_open_action",
  "scan_id": "scan-0123456789abcdef"
}
```
*(Field rules matching `gateway/internal/api/http.go`: `result` is always lowercased (`"clean"`, `"infected"`, `"blocked"`, `"suspect"`, `"error"`). `reason` (canonical `Reason` code such as `"malware"`, `"active_content"`, `"macros"`, `"encrypted"`, `"wrong_type"`, `"oversize"`, `"stale_signatures"`, `"scanner_error"`), `detail` (human-readable explanation or matched trigger), and `threat` (populated in priority `ThreatRule`, `Detail`, `Reason`, or fallback `result` label) are omitted on `"clean"` and populated on non-clean results. `scan_id` is included whenever produced by the pipeline. In default zero-retention mode (`--retain-files=false`), `"clean"` returns `result`, `scan_id`, and `sha256` (`OriginalSHA256`) with `storage_ref` omitted. In opt-in retained mode (`--retain-files`), `storage_ref` and `sha256` (`DeliveredSHA256`) are populated ONLY when `verdict == "CLEAN"` and `storage_ref` is non-empty; if a retained clean verdict lacks `storage_ref`, it fails closed as `"error"` with `reason: "scanner_error"`. Callers must allow an upload ONLY when `result === "clean"` and refuse every other result or HTTP error.)*

### `RawHealthResponse` (REST `GET /v1/health`)
Ready (`200 OK`):
```json
{
  "status": "ok",
  "signatures_updated": "2026-11-19T05:00:00Z"
}
```
Unhealthy or expired (`503 Service Unavailable`):
```json
{
  "status": "unhealthy",
  "signatures_updated": "2026-11-10T05:00:00Z",
  "detail": "clamd signatures expired"
}
```
*(Field rules: `status` is `"ok"` or `"unhealthy"`. `signatures_updated` is formatted in UTC RFC3339 (`2006-01-02T15:04:05Z`) from `SigTimestamp` or derived from `SigAge` when ready and `SigTimestamp` is zero; omitted when unavailable/unready with zero timestamp. `detail` is omitted when `"ok"` and populated on `503`.)*

---

## 4. REST HTTP API Reference (`gateway/internal/api/http.go`)

Default loopback reservation via `gateway/run.sh`: host `127.0.0.1`, port `5125` (port registry name `clamav-gateway-http`).

| Method & Path | Request Contract | Success | Error Responses |
|---|---|---|---|
| `GET /api/status` | No body. Bearer header if `RequiresAuth()`. | `200 OK` (`StatusResponse`) when `ready == true` | `503 Service Unavailable` (`StatusResponse` with `ready: false` when unreachable or sig age >7d); `401` invalid auth; `405` wrong method |
| `POST /api/scan` | `Content-Type: multipart/form-data`. Fields: `tenant` (validated string) and `file` (file upload, <= 100 MiB; multipart body <= 101 MiB). | `200 OK` (`ScanResult`; inspect `res.verdict` - non-clean scans return `200` with `BLOCKED`/`INFECTED`/`SUSPECT`/`ERROR` verdict JSON; under default zero-retention `serve`, `storage_ref`, `quarantine_ref`, and `delivered_sha256` are empty `""`) | `400` invalid tenant/multipart/missing `file`; `401` auth; `405` method; `413` body >101 MiB (`reason: "oversize"`); `503` nil pipeline |
| `POST /api/scan-path` | `Content-Type: application/json`, strict decoder (unknown fields & trailing data rejected, max 1 MiB): `{"tenant":"default","path":"rel/file-or-dir"}` | `200 OK` (`BatchResult` with per-file `ScanResult` items; empty `storage_ref`/`quarantine_ref`/`delivered_sha256` under default zero retention) | `400` bad JSON / unknown field / empty path / invalid tenant; `401` auth; `405` method; `413` >1 MiB; `503` nil pipeline |
| `GET /api/scans` | Optional query params: `limit` (`1..1000`, default `100`), `tenant` (validated string). | `200 OK` (`ScansResponse`) | `400` invalid `limit` or `tenant`; `401` auth; `405` method; `500` audit query error; `503` nil audit store |
| `POST /api/rescan` | Optional `Content-Type: application/json` body (max 1 MiB, strict decoder rejecting unknown fields & trailing data): `{"prefix":"scans/tenant-alpha/","tenant":"tenant-alpha"}` (empty body or `{}` scans all stored clean objects). | `200 OK` (`RescanSummary` with `scanned`, `clean`, `late_hits`, `errors`, `incidents[]`; 0-object no-op under zero retention when ready) | `400` bad JSON / unknown field / invalid `prefix` or `tenant`; `401` auth; `405` method; `413` >1 MiB (`oversize`); `500` internal rescan failure; `503` nil pipeline / unconfigured store / unreachable engine (`scanner_error`) or expired signatures (`stale_signatures`) |
| `GET /api/incidents` | Optional query params: `limit` (`1..1000`, default `100`), `tenant` (validated string). | `200 OK` (`IncidentsResponse`) | `400` invalid `limit` or `tenant`; `401` auth; `405` method; `500` incident query error; `503` audit store not configured / missing `IncidentStore` |
| `GET /api/sandbox/jobs` | Optional query params: `limit` (`1..1000`, default `100`), `tenant` (validated string), `status` (`pending`, `running`, `clean`, `malicious`, `blocked`, `error`). | `200 OK` (`SandboxJobsResponse`) | `400` invalid `limit`, `tenant`, or `status`; `401` auth; `405` method; `500` sandbox query error; `503` audit store not configured / missing `SandboxStore` |
| `GET /api/sandbox/jobs/{id}` | `{id}` is `1..128` ASCII chars `[a-zA-Z0-9._-]` starting with `[a-zA-Z0-9]` (no `/`, `.`, `..`, `%2e`, `%2f`, `%5c`). | `200 OK` (`SandboxJob`) | `400` invalid or traversal `job_id` (caught pre-mux by `WrapRawPathGuard` with `reason: "path_rejected"`); `401` auth; `404` job not found; `405` method; `500` query error; `503` audit store not configured / missing `SandboxStore` |
| `GET /api/clean/{key}` | `{key}` is the exact `storage_ref` returned on a retained `CLEAN` scan (requires `--retain-files` / `GATEWAY_RETAIN_FILES=true`). Under default zero retention, returns `404 Not Found` while keeping the `403` traversal guard active. | `200 OK`, raw file bytes, headers: `Content-Type`, `Content-Disposition: attachment; filename="..."`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` | `403 Forbidden` (`reason: "path_rejected"`) caught pre-mux by `WrapRawPathGuard` or key validator for `..`, `.`, `%2e`, `%2f`, `\`, `%5c`, `quarantine/...`, `.meta.json`, `.enc`, symlinks; `404` missing/empty key or zero-retention mode; `401` auth |
| `POST /v1/scan` | Raw binary body bytes (`Content-Type: application/octet-stream`, <= `100 MiB`; `multipart/*` rejected). Optional headers: `X-Filename` (sanitized base name; default `"upload"`), `X-Tenant` (validated; default `"default"`), `Authorization: Bearer <token>` if `RequiresAuth()`. | `200 OK` (`RawScanResponse`: default zero-retention `"clean"` returns `result`, `scan_id`, `sha256` with `storage_ref` omitted; opt-in `--retain-files` `"clean"` also includes `storage_ref`; non-clean `"infected"`/`"blocked"`/`"suspect"`/`"error"` includes `reason`, `detail`, `threat`, `scan_id`, omits `storage_ref` and `sha256`) | `400` `{"error","reason"}` on `multipart/*`, invalid `X-Tenant`, or control chars in `X-Filename`; `401` `{"error":"unauthorized"}` + `WWW-Authenticate`; `405` `Allow: POST` `{"error"}`; `503` `{"error","reason":"scanner_error"}` when pipeline is nil |
| `GET /v1/health` | No body. `Authorization: Bearer <token>` header if `RequiresAuth()`. | `200 OK` (`RawHealthResponse`: `{"status":"ok","signatures_updated":"<UTC RFC3339>"}`) | `503 Service Unavailable` (`RawHealthResponse`: `{"status":"unhealthy","signatures_updated":"...","detail":"..."}`); `401` `{"error":"unauthorized"}` + `WWW-Authenticate`; `405` `Allow: GET` `{"error"}` |

### Raw-Binary Compatibility Endpoints (`/v1/scan`, `/v1/health`)
- **Headers & Limits on `POST /v1/scan`:** Send raw file bytes as the request body (not `multipart/form-data`, which returns `400`). `X-Filename` strips directory paths (`/` and `\`), rejects ASCII control characters (`< 0x20` or `0x7f`) with `400`, and falls back to `"upload"` if empty or dot-only (`.`, `..`, `/`). `X-Tenant` defaults to `"default"` and validates via `ValidateTenant` (`400` on invalid tenant). Oversize bodies (`> 100 MiB`) are bounded by `http.MaxBytesReader` (`MaxFileSize + 1`) and fail closed as HTTP `200` with `"result": "blocked"` and `threat` set to the oversize detail (`oversize: input "<X-Filename>" exceeds max file size of 104857600 bytes`).
- **Auth & Error Format:** Both `/v1/scan` and `/v1/health` are wrapped in `withAuth`, returning `{"error": "...", "reason": "..."}` (`reason` omitted when empty) on `400`, `401`, `405`, and nil-pipeline `503` errors.
- **Fail-Closed Caller Contract:** Callers MUST allow an upload ONLY when `result === "clean"` (and also verify `storage_ref` only when running in opt-in `--retain-files` mode), and must refuse every other verdict (`"infected"`, `"blocked"`, `"suspect"`, `"error"`) or non-`200` HTTP error.

### Turning `storage_ref` into a Download URL (Opt-In `--retain-files` Only)
When `scangate serve` is started with `--retain-files` (`GATEWAY_RETAIN_FILES=true`) and `POST /api/scan` returns `"verdict": "CLEAN"` and `"storage_ref": "scans/tenant-alpha/scan-abc"`, encode each slash-separated segment cleanly:
```text
GET /api/clean/scans/tenant-alpha/scan-abc
```
Never send `%2f` inside segment boundaries (`WrapRawPathGuard` blocks `%2f`, `%2e`, `..`, `.`, `\`, and `%5c` with `403`). Under default zero-retention `scangate serve`, `storage_ref` is empty and `GET /api/clean/...` returns `404 Not Found`.

---

## 5. gRPC Service Reference (`gateway/proto/scangate.proto`, `gateway/internal/api/grpc.go`)

Default loopback reservation via `gateway/run.sh`: host `127.0.0.1`, port `5126` (port registry name `clamav-gateway-grpc`).

- **Service Name:** `scangate.v1.ScanGateway`
- **Transport Serialization:** JSON `encoding.Codec` (`content-subtype: json` -> HTTP/2 `content-type: application/grpc+json`).
  - **Go `internal/` package rule (important for external modules):** Because `gateway/internal/api` lives under Go's `internal/` directory, external Go modules outside `gateway/` cannot import `gateway/internal/api`. Code inside module `gateway` can use `api.NewGRPCClient(conn)` and `api.WithBearerToken(ctx, token)`; external Go modules register a small `"json"` `encoding.Codec` and pass `grpc.CallContentSubtype("json")` on `conn.Invoke` / `conn.NewStream` (reference implementation: `testapps/internal/wire/client.go`).
  - **Non-Go gRPC clients:** Configure the JSON codec / `application/grpc+json` frame payloads matching `ScanChunk`, `ScanPathRequest`, `StatusRequest`, `RescanRequest`, `IncidentsRequest`, `SandboxJobsRequest`, and `SandboxJobRequest`.
- **Max Receive Frame:** `16 MiB` (`maxGRPCMessageBytes`); `ScanStream` enforces the `100 MiB` total file cap inside `Pipeline.ScanBytes`.
- **Auth Metadata:** Attach incoming metadata key `authorization` with value `Bearer <token>` (`metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)`) whenever `RequiresAuth()` is true.

### External Go Wire Setup (`application/grpc+json`)

```go
package externalclient

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc"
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

// Attach bearer token metadata when GATEWAY_API_KEY / non-loopback auth is enabled:
func withBearer(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

// Raw JSON preserves every response field from the Section 3 DTOs.
func Status(ctx context.Context, conn *grpc.ClientConn) (json.RawMessage, error) {
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/Status", &struct{}{}, &response, grpc.CallContentSubtype("json"))
	return response, err
}

func ScanPath(ctx context.Context, conn *grpc.ClientConn, tenant, path string) (json.RawMessage, error) {
	request := struct {
		Tenant string `json:"tenant"`
		Path   string `json:"path"`
	}{Tenant: tenant, Path: path}
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/ScanPath", &request, &response, grpc.CallContentSubtype("json"))
	return response, err
}

// Send ScanChunk structs, CloseSend, then RecvMsg into the ScanResult DTO.
func OpenScanStream(ctx context.Context, conn *grpc.ClientConn) (grpc.ClientStream, error) {
	return conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "ScanStream", ClientStreams: true},
		"/scangate.v1.ScanGateway/ScanStream", grpc.CallContentSubtype("json"))
}

func RescanClean(ctx context.Context, conn *grpc.ClientConn, prefix, tenant string) (json.RawMessage, error) {
	request := struct {
		Prefix string `json:"prefix,omitempty"`
		Tenant string `json:"tenant,omitempty"`
	}{Prefix: prefix, Tenant: tenant}
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/RescanClean", &request, &response, grpc.CallContentSubtype("json"))
	return response, err
}

func ListIncidents(ctx context.Context, conn *grpc.ClientConn, limit int, tenant string) (json.RawMessage, error) {
	request := struct {
		Tenant string `json:"tenant,omitempty"`
		Limit  int    `json:"limit,omitempty"`
	}{Tenant: tenant, Limit: limit}
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/ListIncidents", &request, &response, grpc.CallContentSubtype("json"))
	return response, err
}

func ListSandboxJobs(ctx context.Context, conn *grpc.ClientConn, limit int, tenant, status string) (json.RawMessage, error) {
	request := struct {
		Tenant string `json:"tenant,omitempty"`
		Status string `json:"status,omitempty"`
		Limit  int    `json:"limit,omitempty"`
	}{Tenant: tenant, Status: status, Limit: limit}
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/ListSandboxJobs", &request, &response, grpc.CallContentSubtype("json"))
	return response, err
}

func GetSandboxJob(ctx context.Context, conn *grpc.ClientConn, jobID string) (json.RawMessage, error) {
	request := struct {
		JobID string `json:"job_id"`
	}{JobID: jobID}
	var response json.RawMessage
	err := conn.Invoke(ctx, "/scangate.v1.ScanGateway/GetSandboxJob", &request, &response, grpc.CallContentSubtype("json"))
	return response, err
}
```

### RPC Methods (1:1 Alignment with Canonical REST)
Every RPC returns the exact same JSON result fields as its matching Canonical REST route (`Status` == `GET /api/status`, `ScanStream` == `POST /api/scan`, `ScanPath` == `POST /api/scan-path`, `RescanClean` == `POST /api/rescan`, `ListIncidents` == `GET /api/incidents`, `ListSandboxJobs` == `GET /api/sandbox/jobs`, `GetSandboxJob` == `GET /api/sandbox/jobs/{id}`). Under default zero-retention `scangate serve`, `ScanStream` and `ScanPath` return empty `storage_ref`, `quarantine_ref`, and `delivered_sha256` (while `original_sha256` and advisory safe `headers` stay populated), and `RescanClean` completes as a 0-object no-op when ready:

1. `rpc ScanStream(stream ScanChunk) returns (ScanResponse)` (`model.ScanResult`, aligned 1:1 with `POST /api/scan`)
   - First chunk **must** supply non-empty `tenant` (validated) and `filename` (defaults to `"upload"` if omitted; no NUL bytes), plus initial `data` bytes (`<= 64 KiB` chunks recommended; `data` is base64-encoded in JSON). Even a `0`-byte file sends 1 chunk so metadata reaches the server before `CloseSend()`.
   - Subsequent chunks send `data` bytes (if `tenant` is set on later chunks, it must match the first chunk or fails `codes.InvalidArgument`).
   - Empty stream (`0` chunks) fails with `codes.InvalidArgument`.
   - Local read failure before EOF should cancel the RPC stream context rather than closing cleanly with `CloseSend()`.
2. `rpc ScanPath(ScanPathRequest) returns (BatchScanResponse)` (`model.BatchResult`)
   - Request: `{"tenant": "tenant-alpha", "path": "relative/path"}`. Validates non-empty path & tenant (`codes.InvalidArgument`).
3. `rpc Status(StatusRequest) returns (StatusResponse)`
   - Request: `{}`. Returns `StatusResponse` with `ready: false` when `clamd` is unreachable or >7d stale (`codes.Unavailable` only if the pipeline itself is unconfigured).
4. `rpc RescanClean(RescanRequest) returns (RescanSummary)` (`/scangate.v1.ScanGateway/RescanClean`)
   - Request: `{"prefix": "scans/tenant-alpha/", "tenant": "tenant-alpha"}` (both optional). Returns `RescanSummary`.
   - Errors: `codes.InvalidArgument` invalid `prefix` or `tenant`; `codes.Unavailable` nil pipeline, unconfigured store, unreachable engine, or expired signatures; `codes.Internal` rescan error.
5. `rpc ListIncidents(IncidentsRequest) returns (IncidentsResponse)` (`/scangate.v1.ScanGateway/ListIncidents`)
   - Request: `{"tenant": "tenant-alpha", "limit": 100}` (`limit` `0` defaults to `100`; valid range `1..1000`). Returns `IncidentsResponse`.
   - Errors: `codes.InvalidArgument` invalid `limit` or `tenant`; `codes.Unavailable` audit store unconfigured or missing `IncidentStore`; `codes.Internal` query error.
6. `rpc ListSandboxJobs(SandboxJobsRequest) returns (SandboxJobsResponse)` (`/scangate.v1.ScanGateway/ListSandboxJobs`)
   - Request: `{"tenant": "tenant-alpha", "status": "pending", "limit": 100}` (all optional; `limit` `0` defaults to `100`, valid `1..1000`; `status` in `pending|running|clean|malicious|blocked|error`). Returns `SandboxJobsResponse`.
   - Errors: `codes.InvalidArgument` invalid `limit`, `tenant`, or `status`; `codes.Unavailable` audit store unconfigured or missing `SandboxStore`; `codes.Internal` query error.
7. `rpc GetSandboxJob(SandboxJobRequest) returns (SandboxJob)` (`/scangate.v1.ScanGateway/GetSandboxJob`)
   - Request: `{"job_id": "sbx-0123456789abcdef"}`. Validates `1..128` chars `[a-zA-Z0-9._-]` without traversal tokens. Returns `SandboxJob`.
   - Errors: `codes.InvalidArgument` nil request or invalid `job_id`; `codes.NotFound` job missing; `codes.Unavailable` audit store unconfigured or missing `SandboxStore`; `codes.Internal` query error.

---

## 6. CLI Reference (`gateway/cmd/scangate/main.go`, `gateway/cmd/scangate/rescan.go`, `gateway/cmd/scangate/lab.go`, `gateway/cmd/scangate/sandbox.go`, `gateway/run.sh`)

Never calls `clamscan`; communicates directly with `clamd` over Unix socket and, when Engine 2 is configured, concurrently with the self-hosted Engine 2 sidecar over HTTP(S) or Unix domain socket. All engine flags (`--clamd-socket`, `--timeout`, `--suspect-prefixes`, `--engine2-*`, `--require-dual-engine`) are shared across `status`, `scan`, `rescan`, `lab-eval`, and `serve`, while `--area-mode` applies to `scan`, `rescan`, `lab-eval`, `serve`, and `sandbox process` (and `--sandbox-*` applies to `serve` and `sandbox process`).

### Subcommands
- `scangate status [--json=true|false] [--clamd-socket PATH] [--timeout DUR] [--engine2-* ...] [--require-dual-engine]`
  - Prints JSON `StatusResponse` including `engines[]` in dual-engine mode (or `ready=...` plus `engine_status` lines when `--json=false`).
  - Exit codes: `0` when `ready == true` across all configured engines; `1` when any engine is unreachable, >7d stale, or `--require-dual-engine` lacks an Engine 2 endpoint; `2` bad usage/flags.
- `scangate scan [--retain-files=true|false] [--tenant NAME] [--json=true|false] [runtime flags...] <file-or-dir-path>`
- `scangate scan [--retain-files=true|false] [--tenant NAME] [--json=true|false] [runtime flags...] --stdin <filename>`
  - Retains clean/quarantined outputs by default (`--retain-files=true`); pass `--retain-files=false` (or `GATEWAY_RETAIN_FILES=false`) for zero-retention CLI scans. Never deletes caller-owned source files passed on disk.
  - Prints full `ScanResult` (for `--stdin`) or `BatchResult` (for `<path>`) to `stdout`.
  - Exit codes: `0` only if **every** scanned item has `verdict == "CLEAN"`; `1` if any item is `BLOCKED`/`INFECTED`/`SUSPECT`/`ERROR` (findings are still printed first); `2` bad arguments or invalid tenant.
- `scangate rescan [--prefix PREFIX] [--tenant NAME] [--json=true|false] [runtime flags...]`
  - Re-scans stored clean objects under `--clean-dir` matching optional `--prefix` and `--tenant` through the configured engine (`clamd` or `MultiEngine`), quarantines late hits, writes `incidents` + `incidents.jsonl` + `scans` audit records, and prints `RescanSummary` (or summary + incident lines when `--json=false`).
  - Exit codes: `0` when re-scan completes with `errors == 0`; `1` on config/pipeline/rescan errors or `summary.Errors > 0`; `2` bad flags, invalid `--prefix`, or invalid `--tenant`.
- `scangate incidents [--tenant NAME] [--limit 1..1000] [--json=true|false] [--data-dir DIR] [--audit-db PATH] [--audit-jsonl PATH]`
  - Queries recent late-hit security incidents from SQLite WAL (`incidents` table) without requiring `clamd`.
  - Exit codes: `0` on success; `1` on audit store failure; `2` bad flags, `--limit` outside `1..1000`, or invalid `--tenant`.
- `scangate false-positive add --db-dir <dir> --sha256 <hex> --size <bytes> --name <label> [--json=true|false]`
  - Validates a 64-char SHA-256 hex digest, positive byte size, and rule label, then atomically appends `<sha256>:<size>:<name>` to `scangate-allow.fp` in `--db-dir`.
  - Exit codes: `0` on write or idempotent match; `1` on I/O or conflicting hash+size entry; `2` missing/invalid flags.
- `scangate lab-eval (--synthetic-smoke | --lab-dir DIR --manifest PATH --isolated-lab) [--out-json PATH] [--out-html PATH] [--area-mode area1_refuse|area5_cdr] [--workers N] [engine flags...] [--json=true|false]`
  - Evaluates either a harmless built-in synthetic smoke corpus (`--synthetic-smoke`, cannot be combined with `--lab-dir`/`--manifest`) or an isolated file-backed manifest (`--lab-dir` + `--manifest`, requiring `--isolated-lab` or `SCAN_LAB_ISOLATED=1` fail-closed before reading the manifest).
  - Scans via `lab.Evaluate` with throwaway no-release stores (`labNoReleaseStore`, `labDiscardAudit`), sets `mode: "area5_cdr_sandbox"` and `15/16` `ParityMatrixForArea5()` when `--area-mode area5_cdr` is passed (requires dual-engine readiness), `mode: "area4_dual_engine"` and `13/16` `ParityMatrixForMode(true)` when Engine 2 is configured in `area1_refuse` mode, or `"area3_single_engine_baseline"` / `11/16` otherwise; writes optional atomic `0600` JSON/HTML reports (`--out-json`, `--out-html`), and prints `LabReport` JSON (or summary + cohort lines when `--json=false`).
  - Exit codes: `0` on evaluation completion with `0` sample `ERROR` verdicts; `1` on missing isolation confirmation, engine/signature/manifest/output errors, `--area-mode area5_cdr` without dual-engine readiness, or any sample `ERROR` verdict; `2` bad flags or invalid output/`--workers` arguments.
- `scangate sandbox list [--limit 1..1000] [--tenant NAME] [--status pending|running|clean|malicious|blocked|error] [--json=true|false] [--data-dir DIR] [--audit-db PATH] [--audit-jsonl PATH]`
  - Lists background sandbox detonation jobs from `sandbox_jobs` without requiring `clamd` or a sandbox endpoint.
  - Exit codes: `0` on success; `1` on audit store failure; `2` bad flags, invalid `--limit`, invalid `--tenant`, or invalid `--status`.
- `scangate sandbox process [--once] [--json=true|false] [--sandbox-url URL | --sandbox-unix-socket PATH] [--sandbox-interval DUR] [--area-mode area1_refuse|area5_cdr] [runtime flags...]`
  - Runs `SandboxWorker` against `sandbox_jobs` and the configured `HTTPSandboxClient` endpoint. With `--once`, drains all currently `pending` jobs once and prints `{processed, clean, malicious, blocked, errors, jobs}`; without `--once`, polls continuously every `--sandbox-interval` until `SIGINT`/`SIGTERM`.
  - Exit codes: `0` on clean drain/shutdown (`errors == 0`); `1` on missing sandbox endpoint, store/config error, or `errors > 0`; `2` bad usage/flags.
- `scangate serve [--retain-files=false|true] [--http-addr HOST:PORT] [--grpc-addr HOST:PORT] [--rescan-interval DUR] [--area-mode area1_refuse|area5_cdr] [--sandbox-* ...] [runtime flags...]`
  - Starts HTTP/Web (`NewServerHTTPHandler` with `WrapRawPathGuard` + `web.NewHandler()`) and gRPC (`NewGRPCServerWithAudit`) listeners until `SIGINT`/`SIGTERM`.
  - **Default zero retention (`--retain-files=false` / `GATEWAY_RETAIN_FILES=false`):** Temp upload copies are deleted immediately after scanning; `clean/` and `quarantine/` store zero files while audit metadata remains logged. Pass `--retain-files` or set `GATEWAY_RETAIN_FILES=true` to opt into storing clean/quarantined files (required for `area5_cdr`, background sandbox, `GET /api/clean/{key}` downloads, and stored-clean `rescan`). `gateway/run.sh` starts `scangate serve` in zero-retention mode unless `GATEWAY_RETAIN_FILES=true` is exported (for example, for Web Console clean download links).
  - When `--rescan-interval` (or `GATEWAY_RESCAN_INTERVAL`) is `> 0`, runs the background rescan watcher (polling at `min(interval, 1m)`) which triggers `Pipeline.RescanClean` whenever the active signature version changes or `interval` elapses, persisting `last_sig_version` and `last_rescan_at` in `rescan_state` (a 0-object no-op under zero retention).
  - When `--sandbox-url` or `--sandbox-unix-socket` (`GATEWAY_SANDBOX_URL` / `GATEWAY_SANDBOX_UNIX_SOCKET`) is configured (requires `--retain-files`), runs the background `SandboxWorker` goroutine polling at `--sandbox-interval` (`500ms` default) until shutdown.
  - Exits non-zero immediately without opening listeners if: (1) bound outside loopback without `GATEWAY_API_KEY`; (2) bound outside loopback with `--retain-files` without `GATEWAY_QUARANTINE_KEY` (or with a malformed `GATEWAY_QUARANTINE_KEY` in any mode); (3) `--area-mode area5_cdr` or `--sandbox-url`/`--sandbox-unix-socket` is enabled without `--retain-files` / `GATEWAY_RETAIN_FILES=true`; or (4) `--require-dual-engine` (`GATEWAY_REQUIRE_DUAL_ENGINE=true`) is set without Engine 2 configuration.

### Environment Variables & Runtime Flags

| Environment Variable | Flag | Default / Behavior |
|---|---|---|
| `CLAMD_SOCKET` (or `GATEWAY_CLAMD_SOCKET`) | `--clamd-socket` | **Required** for `scan`, `rescan`, `serve`, `status`, `lab-eval` (`.runtime/run/clamd.sock` in `run.sh`) |
| `GATEWAY_SUSPECT_PREFIXES` | `--suspect-prefixes` | Comma-separated primary `clamd` rule prefixes routed to `SUSPECT` (empty by default) |
| `GATEWAY_ENGINE2_URL` | `--engine2-url` | Optional Engine 2 HTTP(S) sidecar base URL (loopback required unless `--engine2-allow-non-loopback` is set) |
| `GATEWAY_ENGINE2_UNIX_SOCKET` | `--engine2-unix-socket` | Optional Engine 2 HTTP-over-Unix domain socket path |
| `GATEWAY_ENGINE2_NAME` | `--engine2-name` | Engine 2 identifier (default `"engine2"`) |
| `GATEWAY_ENGINE2_DIALECT` | `--engine2-dialect` | Engine 2 REST dialect: `"standard"` (default) or `"core_v4"` |
| `GATEWAY_ENGINE2_API_KEY` | `--engine2-api-key` | Optional API key header (`X-Api-Key` for `standard`, `Apikey` for `core_v4`; prefer env var over flag) |
| `GATEWAY_ENGINE2_TIMEOUT` | `--engine2-timeout` | Positive Go duration for Engine 2 status/scan calls (default `30s`) |
| `GATEWAY_ENGINE2_SUSPECT_PREFIXES` | `--engine2-suspect-prefixes` | Comma-separated Engine 2 `threat_rule` prefixes routed to `SUSPECT` |
| `GATEWAY_ENGINE2_REVIEW_ONLY` | `--engine2-review-only` | `false` (`true` routes all Engine 2 non-clean detections to `SUSPECT` quarantine) |
| `GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK` | `--engine2-allow-non-loopback` | `false` (`true` permits non-loopback Engine 2 URLs inside an isolated private boundary) |
| `GATEWAY_REQUIRE_DUAL_ENGINE` | `--require-dual-engine` | `false` (`true` fails closed unless `--engine2-url` or `--engine2-unix-socket` is configured) |
| `GATEWAY_HTTP_ADDR` / `_HOST` / `_PORT` | `--http-addr` | Host defaults to `127.0.0.1`; `run.sh` resolves port via `port_registry.py get clamav-gateway-http` (`5125`) |
| `GATEWAY_GRPC_ADDR` / `_HOST` / `_PORT` | `--grpc-addr` | Host defaults to `127.0.0.1`; `run.sh` resolves port via `port_registry.py get clamav-gateway-grpc` (`5126`) |
| `GATEWAY_API_KEY` | - | Optional on loopback; **required** on non-loopback `serve` |
| `GATEWAY_RETAIN_FILES` | `--retain-files` | `false` on `scangate serve` (default zero uploaded-file retention; set `true` or pass `--retain-files` to enable `area5_cdr`, background sandbox, `/api/clean/{key}` downloads, and stored `rescan`); `true` by default on CLI `scangate scan` |
| `GATEWAY_QUARANTINE_KEY` | - | 64-char hex, base64, or raw 32 bytes. **Required** only for non-loopback `serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true`; loopback retained `serve` uses an ephemeral CSPRNG key; under zero retention an unset key is allowed, while a set-but-malformed key still fails startup |
| `GATEWAY_DATA_DIR` | `--data-dir` | Base directory (default `.runtime`) for defaults below |
| `SCAN_STAGING_ROOT` | `--staging-root` | `<data-dir>/staging` |
| `GATEWAY_TEMP_DIR` | `--temp-dir` | `<data-dir>/tmp` (ephemeral upload staging, deleted immediately after each scan) |
| `GATEWAY_CLEAN_DIR` | `--clean-dir` | `<data-dir>/clean` (empty by default under zero-retention `serve`; populated only with `--retain-files`) |
| `GATEWAY_QUARANTINE_DIR` | `--quarantine-dir` | `<data-dir>/quarantine` (empty by default under zero-retention `serve`; populated only with `--retain-files`) |
| `GATEWAY_AUDIT_DB_PATH` | `--audit-db` | `<data-dir>/audit/scans.db` |
| `GATEWAY_AUDIT_JSONL_PATH` | `--audit-jsonl` | `<data-dir>/audit/scans.jsonl` |
| `GATEWAY_WORKERS` | `--workers` | `4` (shared by `serve` and `lab-eval`) |
| `GATEWAY_SCAN_TIMEOUT` | `--timeout` | `30s` |
| `GATEWAY_RESCAN_INTERVAL` | `--rescan-interval` | `0` (watcher disabled; non-negative Go duration such as `1h` enables `serve` watcher; 0-object no-op under zero retention) |
| `GATEWAY_AREA_MODE` | `--area-mode` | `"area1_refuse"` (default; `"area5_cdr"` enables pure-Go PDF/DOCX CDR rebuild + encrypted original quarantine and requires `--retain-files` on `serve`) |
| `GATEWAY_SANDBOX_URL` | `--sandbox-url` | Optional self-hosted sandbox HTTP(S) base URL (loopback required unless `--sandbox-allow-non-loopback` is set) |
| `GATEWAY_SANDBOX_UNIX_SOCKET` | `--sandbox-unix-socket` | Optional self-hosted sandbox HTTP-over-Unix domain socket path |
| `GATEWAY_SANDBOX_NAME` | `--sandbox-name` | Logical sandbox identifier (default `"sandbox"`) |
| `GATEWAY_SANDBOX_API_KEY` | `--sandbox-api-key` | Optional `X-Api-Key` header for sandbox calls (prefer env var over flag) |
| `GATEWAY_SANDBOX_TIMEOUT` | `--sandbox-timeout` | Positive Go duration for sandbox `GET /status` and `POST /detonate` calls (default `30s`) |
| `GATEWAY_SANDBOX_INTERVAL` | `--sandbox-interval` | Positive Go duration for `SandboxWorker` queue polling (default `500ms`) |
| `GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK` | `--sandbox-allow-non-loopback` | `false` (`true` permits non-loopback sandbox URLs inside an isolated private boundary) |
| `SCAN_LAB_ISOLATED` | `--isolated-lab` | Unset (set to `1` or pass `--isolated-lab` to authorize file-backed `scangate lab-eval` and `run-quarterly-lab.sh`) |

---

## 7. Web Console Interface Reference (`gateway/internal/web/handler.go`, `page.html`)

For automated browser tests (Playwright/Selenium/Chrome) or human operators visiting `GET http://127.0.0.1:5125/`:

- **Response Headers:** `Content-Type: text/html; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, strict `Content-Security-Policy` allowing only same-origin `connect-src 'self'`. Non-`GET` returns `405`; paths other than `/` (not matching `/api/*`) return `404`.
- **Interactive DOM IDs & Controls:**
  - Auth / Context: `#tenantId` (default `"default"`), `#apiToken` (optional bearer token kept in JS memory only; triggers `Authorization: Bearer ...` on all `fetch()` calls, including authenticated `fetch` + `Blob` downloads when `#apiToken` is filled).
  - Status & Freshness: `#refreshStatusBtn`, `#engine1Pill`, `#engine1Title`, `#engine1Sub`, `#freshnessBanner` (updated from `GET /api/status`; displays HTTP error cleanly if `401` or invalid JSON).
  - Upload Tab (`[data-tab="upload"]`): `#fileInput` (`multiple`), `#uploadBtn` -> iterates files posting `FormData` (`tenant`, `file`) to `POST /api/scan`, renders cards into `#latestResults`.
  - Staged Path Tab (`[data-tab="path"]`): `#stagingPath`, `#runPathBtn` -> sends `POST /api/scan-path` JSON, updates `#batchSummary` and `#latestResults`.
  - Recent Audit History: `#refreshScansBtn`, `#recentScans` -> refreshes from `GET /api/scans`.

---

## 8. Local `clamd` Setup, Private Mirror & 7-Day Patch Notes

1. Configure `clamd` from `gateway/config/clamd.conf.example` (Unix socket only, `FailIfCvdOlderThan 7`, `EnableShutdownCommand no`).
2. Keep `clamd` and `scangate` in the same timezone (`TZ=UTC` recommended) because `zVERSION` emits local daemon `ctime` without timezone offset.
3. Ensure ClamAV virus database files in the daemon's `DatabaseDirectory` are newer than 7 days (e.g., refresh via `freshclam` if older than 7 days); otherwise `scangate` intentionally refuses scans fail-closed (`GET /api/status` returns HTTP `503` with `ready: false`; `POST /api/scan` and `POST /api/scan-path` return HTTP `200` with `verdict: "ERROR"`, `reason: "stale_signatures"`).
4. **Private Signature Mirror & 7-Day Patch Runbook:**
   - `gateway/ops/mirror/mirror-sync.sh` stages `cvdupdate` downloads, fails closed unless `main.cvd`, `daily.cvd`, `bytecode.cvd` and their `.sign` companions are present and non-empty, and promotes atomically into `<MIRROR_ROOT>/live/`.
   - `gateway/ops/mirror/nginx-cvd.conf.example` provides a parameterized `nginx` `PrivateMirror` vhost for serving `/cvd/` (`GET`/`HEAD`, `ETag`, `If-Modified-Since`).
   - `gateway/ops/patching/PATCH-RUNBOOK.md` and `gateway/ops/patching/canary-check.sh` define the generic Linux/POSIX 7-day CVE patching SOP, N-1 rollback procedure, and automated `scangate status --json` + `/api/status` canary evidence gate.

---

## 9. Area 3, Area 4 & Area 5 Isolated Detection Lab & Quarterly Parity Schema

Canonical schema specification: `gateway/docs/schema/lab-report-schema.md` (implemented in `gateway/internal/lab/model.go`, `gateway/internal/lab/runner.go`, and `gateway/internal/lab/render.go`). Sidecar deployment & Area 4 benchmark procedure: `gateway/ops/engine2/ENGINE2-SIDECAR-SOP.md`. Area 5 CDR & background sandbox operations: `gateway/ops/sandbox/SANDBOX-CDR-SOP.md`.

### Isolation & Boundary Guarantees
- **Zero live or customer data:** Lab manifests and sample corpora contain only synthetic benign fixtures, public benign documents, or isolated threat benchmark samples; customer uploads and live secrets are never placed in lab storage.
- **Isolated execution boundary:** File-backed manifests fail closed in both `scangate lab-eval` and `gateway/ops/lab/run-quarterly-lab.sh` unless `--isolated-lab` or `SCAN_LAB_ISOLATED=1` is supplied, and run inside an isolated environment with outbound network egress dropped.
- **Confinement & throwaway stores:** `lab.Evaluate` confines sample reads beneath `LabDir` via `os.OpenRoot`, rejects symlinks, `0`-byte files, and files exceeding `100 MiB`, and wires `scanner.Pipeline` to `labNoReleaseStore` and `labDiscardAudit` so zero evaluated bytes ever enter clean object storage or live audit tables.
- **Cloud-agnostic contract:** Manifests, reports, CLI flags, `gateway/ops/lab/` scripts, and `gateway/ops/engine2/` SOP carry zero cloud-provider SDK bindings or vendor-specific assumptions.

### `Manifest` & `Sample` Input Contract (`lab.LoadManifest`)
- **`Manifest`:** `manifest_version` (non-empty string, e.g. `"1.0"`), `lab_id` (non-empty identifier), and non-empty `samples` (`[]Sample`), bounded to `16 MiB` (`MaxManifestBytes`) with trailing JSON data rejected.
- **`Sample`:**
  - `id`: unique non-empty sample ID (no control characters or duplicates).
  - `rel_path`: relative POSIX path beneath `LabDir`; fail-closed rejection on empty paths, absolute paths, `.` / `..` segments, `//`, backslashes, NUL/control runes, or URL-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`, `%25`).
  - `cohort`: closed `CohortBucket` enum: `"day0"`, `"day1"`, `"day7"`, `"day30"`, `"clean"`.
  - `expected_verdict`: canonical `model.Verdict` (`"CLEAN"`, `"BLOCKED"`, `"INFECTED"`, `"SUSPECT"`, `"ERROR"`).
  - `expected_family` (optional) and `sha256` (optional 64-character hex digest normalized to lowercase and verified against the scanned file digest when present).

### `LabReport`, `CohortStats` & `area4_targets_met` Semantics
- **`LabReport`:** `report_id`, `lab_id`, `generated_at` (UTC `RFC3339Nano`), `mode` (`"area3_single_engine_baseline"`, `"area4_dual_engine"` when `StatusInfo.SubStatuses` has `>= 2` engines, or `"area5_cdr_sandbox"` when `--area-mode area5_cdr` is active with dual-engine readiness), `engine_version`, `sig_version`, `total_samples`, `cohorts` (`[]CohortStats` ordered `day0`, `day1`, `day7`, `day30`, `clean`), `latency_ms` (`min_ms`, `p50_ms`, `p95_ms`, `max_ms`, `mean_ms`), `parity_matrix` (16-item `F-01`..`F-16`: `11/16` in `DefaultParityMatrix()`, `13/16` in `ParityMatrixForMode(true)`, and `15/16` = `93.75%` in `ParityMatrixForArea5()` promoting `F-12` and `F-13` to `implemented`), `area4_targets_met` (`bool`), optional `results` (`[]SampleResult`), and optional `notes`.
- **`CohortStats` counts & normalized `[0.0, 1.0]` rates:**
  - Verdict counts: `total`, `clean`, `blocked`, `infected`, `suspect`, `errors`.
  - `detected_rate`: `infected / total` (`0.0` when `total == 0`) - measures signature/engine malware detection (`INFECTED` only).
  - `neutralized_rate`: `(infected + blocked + suspect) / total` (`0.0` when `total == 0`) - measures total fail-closed threat neutralization across signature and structural/policy blocks.
  - `false_positive_rate`: `(blocked + infected + suspect) / total` on the `clean` cohort (`0.0` on threat cohorts or when `total == 0`).
- **Area 3 vs. Area 4 `area4_targets_met` semantics:**
  - `area4_targets_met` is `true` only when `day0` and `day7` are non-empty, `day0.neutralized_rate >= 0.90`, `day7.detected_rate >= 0.95`, and `clean.false_positive_rate == 0.0`.
  - In Area 3 (`area3_single_engine_baseline`), `scangate lab-eval` records the unmodified single-engine + structural baseline without failing the evaluation run when `area4_targets_met` is `false`. In Area 4 (`area4_dual_engine`), pass `--require-dual-engine` (or `GATEWAY_REQUIRE_DUAL_ENGINE=true`) so `lab-eval` fails closed if Engine 2 is unconfigured and emits `13/16` parity (`81.25%`).
- **Operations & quarterly cadence:** `gateway/ops/lab/LAB-SOP.md`, `gateway/ops/lab/run-quarterly-lab.sh`, `gateway/ops/lab/manifest.example.json`, and `gateway/ops/engine2/ENGINE2-SIDECAR-SOP.md` govern quarterly execution, `scangate status --json` readiness gating, timestamped `quarterly-report-<UTC-stamp>.json` / `.html` output (`lab.RenderHTML`), and post-run sample destruction.
