# ClamAV Upload-Scan Gateway (`scangate`) Test Suite User's Guide

Plain-language guide for running the standalone `testapps/` verification suite, every per-method sample program (`rest/`, `grpc/`, `cli/`, `web/`, `scandir/`, `fixtures/`), and the interactive Chrome Web Console demo against live local `clamd` and `scangate serve`.

Companion technical docs:
- [gateway/docs/API-AND-INTERFACE-GUIDE.md](../gateway/docs/API-AND-INTERFACE-GUIDE.md)
- [gateway/docs/END-USER-API-CLI-GUIDE.md](../gateway/docs/END-USER-API-CLI-GUIDE.md)
- Chrome-viewable HTML version of this guide: [reports/scangate-test-suite-user-guide.html](../reports/scangate-test-suite-user-guide.html)

---

Run the commands below from the repository root. `go -C testapps` changes the sample's working directory; local input/output paths use `"$(pwd)/testapps/..."` so shell expansion keeps them absolute. Use the demo's printed endpoints if you override its ports.

## 1. Prerequisites

1. **Go toolchain (`CGO_ENABLED=0`):** Go 1.25+ (`testapps/go.mod` uses `go 1.25.0`, pure Go, no CGo).
2. **Python 3:** Used by `testapps/run-tests.sh` to check signature database age and call `~/bin/port_registry.py`.
3. **Local ClamAV 1.5.4 runtime (`scantest/.runtime/`):**
   - `clamd` binary at `scantest/.runtime/clamav/sbin/clamd`
   - `freshclam` binary at `scantest/.runtime/clamav/bin/freshclam`
   - CVD certificates at `scantest/.runtime/clamav/etc/certs`
   - Seed signature DB at `scantest/.runtime/db`
4. **Timezone consistency (`TZ=UTC`):** `clamd` reports signature timestamps in `VERSION` without a timezone offset. `run-tests.sh` exports `TZ=UTC` and `CGO_ENABLED=0` automatically. When starting `clamd` or `scangate` manually, export `TZ=UTC`.
5. **Reserved ports (`PORTS.md`):**
   - `clamav-gateway-http` = `5125` (`127.0.0.1:5125`, REST + Web Console)
   - `clamav-gateway-grpc` = `5126` (`127.0.0.1:5126`, gRPC)
   - Automated E2E test suites (`all`, `rest`, `grpc`, `cli`, `web`) bind ephemeral loopback ports (`127.0.0.1:0`) so they never collide with a running demo server.
   - Interactive `demo` mode resolves `5125` and `5126` via `~/bin/port_registry.py`.

### Keeping Virus Signatures Fresh (`freshclam`)

`scangate` refuses to scan when virus signatures are more than 7 days old (`GET /api/status` returns HTTP `503` with `ready: false`, and `POST /api/scan` / `POST /api/scan-path` return HTTP `200` with `verdict: "ERROR"`, `reason: "stale_signatures"`).

`./testapps/run-tests.sh` automatically copies seed DB files into `testapps/.runtime/db/` and runs `freshclam` whenever `daily.cld` / `daily.cvd` is more than 6 days old. To refresh manually:

```bash
TZ=UTC CVD_CERTS_DIR="$(pwd)/scantest/.runtime/clamav/etc/certs" \
  ./scantest/.runtime/clamav/bin/freshclam \
  --config-file=scantest/.runtime/freshclam.conf \
  --datadir=testapps/.runtime/db \
  --cvdcertsdir=scantest/.runtime/clamav/etc/certs \
  --stdout
```

---

## 2. One-Command Test Runner (`./testapps/run-tests.sh`)

Run the entire end-to-end test suite from the repository root:

```bash
./testapps/run-tests.sh all
```

`all` is the default mode (`./testapps/run-tests.sh` is equivalent to `./testapps/run-tests.sh all`). It prints immediate `[run-tests]` progress lines to stderr, refreshes `testapps/.runtime/db/` if needed, exports `TESTAPPS_CLAMD_DB_DIR`, `TZ=UTC`, and `CGO_ENABLED=0`, and runs `go -C testapps test ./... -count=1 -v -p 1` when no extra `go test` arguments are passed. Using `-v -p 1` runs test packages sequentially and streams each test result live instead of buffering silently across parallel packages.

### All Modes

| Mode | Command | What It Does |
|---|---|---|
| `all` | `./testapps/run-tests.sh all` | Refreshes DB if >6d old, streams `[run-tests]` steps and `go test ./... -count=1 -v -p 1` across every E2E package in `testapps/` |
| `rest` | `./testapps/run-tests.sh rest` | Runs REST upload, scan-path, scans, clean-download, auth (`401`), and raw path traversal (`403`) E2E tests |
| `grpc` | `./testapps/run-tests.sh grpc` | Runs gRPC JSON-codec parity, bearer auth (`Unauthenticated`), 0-byte 1-chunk vs empty-stream, and cancel E2E tests |
| `cli` | `./testapps/run-tests.sh cli` | Runs CLI `status` and `scan` E2E tests against live `clamd` (exit codes `0`, `1`, `2`, JSON output) |
| `web` | `./testapps/run-tests.sh web` | Runs Web Console `GET /` security header/CSP checks, zero-external-URL checks, REST parity, and `demo` lifecycle tests |
| `scan-dir` | `./testapps/run-tests.sh scan-dir <dir>` | Compiles `./scandir` into `$RUNTIME_DIR/bin/scandir` (`testapps/.runtime/bin/scandir`) and execs it directly (preserving exit codes `0`/`1`/`2`) to verify REST, gRPC, and CLI parity on `<dir>` |
| `fixtures` | `./testapps/run-tests.sh fixtures` | Generates deterministic test fixtures under `testapps/.runtime/fixtures` and prints the JSON manifest |
| `demo` | `./testapps/run-tests.sh demo` | Starts live `clamd` + `scangate serve` on reserved ports `5125`/`5126`, optionally stages `--docs-dir <dir>` under `staging/custom/`, and opens Chrome to the Web Console |

Live `[run-tests]` streaming output in `all` mode:

```text
[run-tests] Checking ClamAV signature cache in .../testapps/.runtime/db...
[run-tests] ClamAV signature DB is fresh (using .../testapps/.runtime/db).
[run-tests] Compiling scangate + test packages and running full E2E suite (wire, fixtures, harness, cli, grpc, rest, web)...
=== RUN   Test...
...
[run-tests] All testapps suites finished successfully.
```

Extra `go test` arguments can be passed after the suite mode (note: passing custom flags overrides the default `-v -p 1` on `all` or `-v` on single-package modes), for example:

```bash
./testapps/run-tests.sh rest -v
```

### Zero-Retention vs. Retained E2E Suites

`scangate serve` defaults to **zero uploaded-file retention** (`--retain-files=false` / `GATEWAY_RETAIN_FILES=false`): temp upload copies are deleted immediately after scanning, `clean/` and `quarantine/` store zero files for every verdict, audit metadata remains logged with empty `storage_ref`/`quarantine_ref`/`delivered_sha256`, `POST /v1/scan` clean responses return `result`, `scan_id`, and `sha256` (`OriginalSHA256`) with `storage_ref` omitted, `GET /api/clean/{key}` returns `404` (keeping the `403` traversal guard), `POST /api/rescan` is a 0-object no-op, and `CLEAN` for JPEG/PNG means "scanned and inspected" (the re-encoded copy is discarded so the caller keeps its original bytes). `area5_cdr` and background sandbox (`--sandbox-url`/`--sandbox-unix-socket`) fail closed at startup unless `--retain-files` / `GATEWAY_RETAIN_FILES=true` is set, and `GATEWAY_QUARANTINE_KEY` is required only for non-loopback `serve` with `--retain-files` / `GATEWAY_RETAIN_FILES=true` (loopback retained `serve` uses an ephemeral key; under zero retention an unset key is allowed, while a set-but-malformed key still fails startup).

- **Retained E2E suites & interactive `demo`:** Existing clean-download, quarantine, and CDR E2E tests (and `testapps/web/demo`) run with `GATEWAY_RETAIN_FILES=true` set by `testapps/internal/harness` so clean downloads (`Download Clean File`) and encrypted quarantine references can be exercised end-to-end.
- **Dedicated zero-retention E2E tests (`TestRESTZeroRetentionE2E`, `TestGRPCZeroRetentionE2E`, `TestWebZeroRetentionE2E`):** Start `scangate serve` in default zero-retention mode (`harness.Options{ZeroRetention: true}`) and verify REST (`/v1/scan`, `/api/scan`, `/api/scan-path`, `404` on `/api/clean/`), gRPC (`ScanStream`, `ScanPath`), Web Console behavior, and empty `clean/`/`quarantine/`/`tmp/` directories:
  ```bash
  CGO_ENABLED=0 go -C testapps test -run ZeroRetention ./rest ./grpc ./web -count=1
  ```

---

## 3. Generating Deterministic Fixtures (`testapps/fixtures`)

Generate the local test file tree without storing raw EICAR strings or malware in git:

```bash
./testapps/run-tests.sh fixtures
# Or directly:
CGO_ENABLED=0 go -C testapps run ./fixtures --out "$(pwd)/testapps/.runtime/fixtures" --json=true
```

Flags:
- `--out`: target directory (default `.runtime/fixtures` when invoked inside `testapps/`)
- `--json`: print the full `Manifest` JSON (default `true`; `--json=false` prints compact `key=value` paths)

Generated layout under `testapps/.runtime/fixtures/`:
- `staging/clean/`: `clean.pdf`, `clean.docx`, `clean.html`, `clean.md`, `clean.jpg` (with EXIF + trailing EOF bytes), `clean.png` (with `tEXt` chunk + trailing IEND bytes)
- `staging/extended/`: 8 extended clean formats (`clean.xlsx`, `clean.xls`, `clean.doc`, `clean.ppt`, `clean.pptx`, `clean.txt`, `clean.xml`, `clean.svg`)
- `staging/blocked/`: `macros.docx` (`vbaProject.bin`), `dde.docx` (`DDEAUTO`), `js.pdf` (`/JS`), `openaction.pdf` (`/OpenAction`), `wrong_type.pdf` (plain text with `.pdf` extension), `empty.pdf` (0 bytes)
- `staging/blocked_extended/`: `macro.xlsx` (`xl/vbaProject.bin`), `xxe.xml` (`<!DOCTYPE`/`<!ENTITY` declaration), `script.svg` (`<script>` element)
- `staging/infected/eicar.docx`: runtime-assembled valid DOCX ZIP carrying an XOR-unmasked test payload so `ClassifyContent` accepts it as `docx` and live `clamd` flags it `INFECTED` (`malware`)
- `staging/mixed/`: copies of clean, blocked, and infected files plus `escape-link.pdf` (symlink pointing outside `staging/` to test `path_rejected`)
- `outside/outside-clean.pdf`: valid file outside `staging/` (`traversal_rel`: `../outside/outside-clean.pdf`)

### Allowed Formats & Safety Rules Verified by the Suite (14 Types)

- **14 allowed formats:** `pdf`, `docx`, `xlsx`, `pptx`, `doc`, `xls`, `ppt`, `html`, `markdown`, `txt`, `xml`, `svg`, `jpeg`, `png` (`<= 100 MiB` per file).
- **Extension-spoof & classification rules:**
  - Byte classification detects binary magic (`pdf`, `jpeg`, `png`), OOXML `[Content_Types].xml` main types (`docx`, `xlsx`, `pptx`), OLE2/CFBF root streams (`doc`, `xls`, `ppt`), and UTF-8 text (`svg`, `html`, `xml`, `markdown`, `txt`).
  - Trailing `.` and spaces are trimmed before checking extensions (`x.pdf.` -> `.pdf`). Explicit non-TXT extensions (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.doc`, `.xls`, `.ppt`, `.jpg`/`.jpeg`, `.png`, `.html`/`.htm`) refuse mismatched byte content (for example `svg` claiming `.html`, `xlsx` claiming `.docx`, or text claiming `.pdf`/`.html`), while unnamed uploads (`""`, `"upload"`) and non-TXT formats named `.exe`, `.zip`, `.gif`, or `.svg` still classify by bytes cleanly. Detected `txt` refuses disallowed extensions (`.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.exe`, `.zip`, `.xml`, `.svg`, `.html`, `.htm`, `.md`, `.markdown`).
  - When an extension spoof is blocked (`wrong_type`), `file_type` records the byte-detected type (e.g., `txt` for `wrong_type.pdf`); on 0-byte or unallowlisted binary `wrong_type`, `file_type` is empty.
  - `svg` matches a root `<svg` element (after optional XML decl/PIs/comments/`<!DOCTYPE svg>`); HTML containing inline `<svg>` stays `html`; an HTML fragment whose first element is `<svg>` classifies as `svg` (refused if `.html`/`.htm`); prefixed `<svg:svg>` classifies as `xml`.
- **Active-content, macro, XXE, and SVG-script rules:**
  - **OOXML (`xlsx`, `pptx`):** Parts are typed by `[Content_Types].xml` `Override`/`Default`; `vbaProject` relationships or content types under any filename and XLSX macrosheets are blocked (`macros`); summed XML+`.rels` size `> 100 MiB` is blocked (`oversize`, `*_xml_total_size_limit`); DDE links/fields, Excel DDE formulas (`definedName`, `formula`, `formula1`, `formula2`, `f`), ActiveX, OLE embeddings, `<!DOCTYPE`/`<!ENTITY`, and encrypted containers/entries are blocked.
  - **OLE2 (`doc`, `xls`, `ppt`):** Pure-Go CFBF container validation paired with `clamd` (`AlertOLE2Macros`, `AlertEncrypted`) blocks VBA/macro storages (`VBA`, `_VBA_PROJECT_CUR`, `Macros`), OLE1 native embeddings (`Ole10Native`), encrypted streams (`EncryptionInfo`, `EncryptedPackage`, Word FIB flag, Excel `FILEPASS`, PowerPoint `CurrentUserAtom` token), and corrupt CFBF containers.
  - **XML / SVG / TXT:** XML blocks any `<!DOCTYPE` or `<!ENTITY` (`xml_doctype_entity`, including internal entities as in `xxe.xml`); SVG blocks `<!DOCTYPE`/`<!ENTITY`, `<script>` (`svg_script_element`, as in `script.svg`), `<foreignObject>`, `on*` handlers, unsafe CSS, and `javascript:`/`vbscript:`/`data:text/html` URIs in `href`, `xlink:href`, `src`, `action`, `formaction`, `style`, `to`, `from`, `by`, and `values`; TXT enforces non-empty valid UTF-8 with no NUL or disallowed control bytes.
  - **Safe download headers:** Clean `html`, `markdown`, `txt`, `xml`, and `svg` responses attach `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.

---

## 4. Running Every Per-Method Sample Program

Each interface directory contains a standalone runnable Go sample program (`main.go`) that uses only public REST, gRPC (`application/grpc+json`), or CLI contracts (never importing `gateway/internal/`).

### Setup for Standalone REST & gRPC Samples

Start the local stack in one terminal (without opening a browser, or using `./testapps/run-tests.sh demo`):

```bash
CGO_ENABLED=0 go -C testapps run ./web/demo --runtime-dir "$(pwd)/testapps/.runtime/demo"
```

In a second terminal, set the connection variables and generate fixtures:

```bash
export GATEWAY_URL="http://127.0.0.1:$(python3 -B "$HOME/bin/port_registry.py" get clamav-gateway-http --quiet)"
export GATEWAY_GRPC_ADDR="127.0.0.1:$(python3 -B "$HOME/bin/port_registry.py" get clamav-gateway-grpc --quiet)"
# Optional: if demo was started with --auth, export GATEWAY_API_KEY="<ephemeral token from stdout>"
./testapps/run-tests.sh fixtures
```

### 4.1 REST Samples (`testapps/rest/`)

1. **`testapps/rest/status`** (`GET /api/status`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./rest/status --url "$GATEWAY_URL"
   ```
   Flags: `--url` (`GATEWAY_URL`), `--token` (`GATEWAY_API_KEY`), `--timeout` (`15s`). Prints `StatusResponse` JSON; exits `0` when HTTP `200` and `ready: true`, `1` on HTTP `503` / not ready / request failure, `2` on invalid flags.

2. **`testapps/rest/scan`** (`POST /api/scan`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./rest/scan \
     --url "$GATEWAY_URL" \
     --tenant tenant-alpha \
     --file "$(pwd)/testapps/.runtime/fixtures/staging/clean/clean.pdf"
   ```
   Flags: `--url`, `--token`, `--tenant` (default `default`), `--file` (required), `--timeout` (`60s`). Prints `ScanResult` JSON; exits `0` only when `verdict == "CLEAN"`.

3. **`testapps/rest/scan-path`** (`POST /api/scan-path`):
   ```bash
   # Against the demo stack, paths are relative to the demo staging_root printed at startup:
   CGO_ENABLED=0 go -C testapps run ./rest/scan-path \
     --url "$GATEWAY_URL" \
     --tenant tenant-alpha \
     --path clean/clean.pdf
   ```
   Flags: `--url`, `--token`, `--tenant`, `--path` (relative to server `SCAN_STAGING_ROOT`), `--timeout` (`60s`). Prints `BatchResult` JSON; exits `0` only when every item in `results` is `CLEAN`.

4. **`testapps/rest/scans`** (`GET /api/scans`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./rest/scans \
     --url "$GATEWAY_URL" \
     --tenant tenant-alpha \
     --limit 10
   ```
   Flags: `--url`, `--token`, `--tenant` (optional filter), `--limit` (`0..1000`, default `0`), `--timeout` (`15s`).
   Emits `ScansResponse` JSON (`scans` array and `count` integer). Note: passing `--limit 0` (the default) omits the `limit` query parameter so the gateway applies its server default (`100`).

5. **`testapps/rest/clean-download`** (`GET /api/clean/{key}`):
   Use the `storage_ref` returned by a `CLEAN` scan (for example `scans/tenant-alpha/scan-0123...`):
   ```bash
   # Write downloaded bytes to disk and print JSON metadata summary:
   CGO_ENABLED=0 go -C testapps run ./rest/clean-download \
     --url "$GATEWAY_URL" \
     --key "scans/tenant-alpha/scan-0123..." \
     --out /tmp/downloaded-clean.pdf

   # Or omit --out to write raw file bytes directly to stdout:
   CGO_ENABLED=0 go -C testapps run ./rest/clean-download \
     --url "$GATEWAY_URL" \
     --key "scans/tenant-alpha/scan-0123..." > /tmp/downloaded-clean.pdf
   ```
   Flags: `--url`, `--token`, `--key` (required `storage_ref`), `--out` (optional destination path), `--timeout` (`30s`).
   Verifies safe response headers (`Content-Type`, `Content-Disposition: attachment; filename=...`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`). When `--out` is omitted, raw file bytes are written directly to stdout. When `--out` is provided, the file is written to disk (`0640`) and a JSON summary (`key`, `out_path`, `bytes`, `content_type`, `content_disposition`, `x_content_type_options`, `cache_control`) is printed to stdout.

### 4.2 gRPC Samples (`testapps/grpc/`)

All three gRPC samples register a `"json"` `encoding.Codec` and call `/scangate.v1.ScanGateway/*` with `grpc.CallContentSubtype("json")` (`application/grpc+json`), matching `testapps/internal/wire/client.go`.

1. **`testapps/grpc/status`** (`/scangate.v1.ScanGateway/Status`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./grpc/status --addr "$GATEWAY_GRPC_ADDR"
   ```
   Flags: `--addr` (`GATEWAY_GRPC_ADDR`), `--token` (`GATEWAY_API_KEY`), `--timeout` (`15s`).

2. **`testapps/grpc/scan-stream`** (`/scangate.v1.ScanGateway/ScanStream`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./grpc/scan-stream \
     --addr "$GATEWAY_GRPC_ADDR" \
     --tenant tenant-alpha \
     --file "$(pwd)/testapps/.runtime/fixtures/staging/clean/clean.docx"
   ```
   Flags: `--addr`, `--token`, `--tenant`, `--file`, `--timeout` (`60s`). Streams the file in `64 KiB` `ScanChunk` frames and prints `ScanResult` JSON.

3. **`testapps/grpc/scan-path`** (`/scangate.v1.ScanGateway/ScanPath`):
   ```bash
   CGO_ENABLED=0 go -C testapps run ./grpc/scan-path \
     --addr "$GATEWAY_GRPC_ADDR" \
     --tenant tenant-alpha \
     --path clean
   ```
   Flags: `--addr`, `--token`, `--tenant`, `--path`, `--timeout` (`60s`). Prints `BatchResult` JSON.

### 4.3 CLI Samples (`testapps/cli/`)

The CLI samples wrap the `scangate` binary directly (`--scangate` or `SCANGATE_BIN`) against a live `clamd` Unix socket (`--clamd-socket` or `CLAMD_SOCKET`) and preserve `scangate`'s exact exit codes:
- `0`: `CLEAN` / `ready: true`
- `1`: `BLOCKED`, `INFECTED`, `SUSPECT`, `ERROR`, unreachable daemon, or `>7d` stale DB
- `2`: invalid CLI flags or invalid `--tenant`

**Important (`go run` vs compiled binaries):** `go run` wraps non-zero child exit codes (for example, printing `exit status 2` to stderr and exiting with shell status `1`). When checking exact CLI shell exit codes `0`, `1`, and `2`, build the binaries first and run them directly:

```bash
# Build scangate and the three CLI sample binaries
mkdir -p testapps/.runtime/bin
CGO_ENABLED=0 go -C gateway build -o ../testapps/.runtime/bin/scangate ./cmd/scangate
CGO_ENABLED=0 go -C testapps build -o .runtime/bin/cli-status ./cli/status
CGO_ENABLED=0 go -C testapps build -o .runtime/bin/cli-scan-path ./cli/scan-path
CGO_ENABLED=0 go -C testapps build -o .runtime/bin/cli-scan-stdin ./cli/scan-stdin

export SCANGATE_BIN="$(pwd)/testapps/.runtime/bin/scangate"
export CLAMD_SOCKET="/path/to/running/clamd.sock"
```

Run the compiled CLI samples:

1. **`cli-status`** (`scangate status`):
   ```bash
   ./testapps/.runtime/bin/cli-status --json=true; echo "exit=$?"
   # Usage error preserves exact exit=2:
   ./testapps/.runtime/bin/cli-status --unknown-flag; echo "exit=$?"
   ```
   Flags: `--scangate` (`SCANGATE_BIN`), `--clamd-socket` (`CLAMD_SOCKET`), `--json` (`true`).

2. **`cli-scan-path`** (`scangate scan <path>`):
   ```bash
   ./testapps/.runtime/bin/cli-scan-path \
     --staging-root testapps/.runtime/fixtures/staging \
     --data-dir testapps/.runtime/cli-data \
     --tenant tenant-alpha \
     --path clean/clean.pdf; echo "exit=$?"
   ```
   Flags: `--scangate`, `--clamd-socket`, `--staging-root` (`SCAN_STAGING_ROOT`), `--data-dir` (`GATEWAY_DATA_DIR`), `--tenant`, `--path`.

3. **`cli-scan-stdin`** (`scangate scan --stdin <name>`):
   ```bash
   ./testapps/.runtime/bin/cli-scan-stdin \
     --data-dir testapps/.runtime/cli-data \
     --tenant tenant-alpha \
     --file testapps/.runtime/fixtures/staging/clean/clean.png; echo "exit=$?"

   # Or pipe standard input with --name:
   ./testapps/.runtime/bin/cli-scan-stdin \
     --data-dir testapps/.runtime/cli-data \
     --tenant tenant-alpha \
     --name report.md < testapps/.runtime/fixtures/staging/clean/clean.md; echo "exit=$?"
   ```
   Flags: `--scangate`, `--clamd-socket`, `--data-dir`, `--tenant`, `--name`, `--file`.

### 4.4 Web Samples (`testapps/web/`)

1. **`testapps/web/verify`**:
   Verifies `GET /` security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), zero external asset URLs, DOM hooks, `FRESHNESS_BANNERS` states, `GET /api/status`, upload + download SHA-256 parity, optional `POST /api/scan-path`, and `GET /api/scans`.

   ```bash
   # Pass --staging-root for full path-scan parity (path_scan_checked: true, path_scan_ok: true):
   CGO_ENABLED=0 go -C testapps run ./web/verify \
     --url "$GATEWAY_URL" \
     --staging-root "$(pwd)/testapps/.runtime/demo/staging" \
     --tenant web-verify
   ```
   Flags: `--url` (`GATEWAY_URL`), `--token` (`GATEWAY_API_KEY`), `--staging-root` (optional; when omitted, `verify` generates a temporary clean PDF for upload/download and sets `path_scan_checked: false`), `--tenant` (`web-verify`), `--timeout` (`60s`).

2. **`testapps/web/demo`**:
   Starts live `clamd` + `scangate serve`, generates fixtures into `<runtime-dir>/staging`, optionally stages a custom document directory under `<runtime-dir>/staging/custom/` via `--docs-dir <path>`, and prints one JSON readiness line (`url`, `http_addr`, `grpc_addr`, `clamd_socket`, `staging_root`, `auth_enabled`, `custom_docs_count`, `custom_docs_paths`, `sample_paths`, plus transient `bearer_token` when `--auth` is enabled).

   ```bash
   # Via run-tests.sh (automatically passes --open-chrome):
   ./testapps/run-tests.sh demo

   # Stage your own directory alongside built-in fixtures:
   ./testapps/run-tests.sh demo --docs-dir /path/to/your-docs

   # Directly (defaults --open-chrome=false unless you pass --open-chrome):
   CGO_ENABLED=0 go -C testapps run ./web/demo --open-chrome --docs-dir /path/to/your-docs
   ```
   Flags: `--auth` (default `false`), `--open-chrome` (default `false` when run directly; `./run-tests.sh demo` passes `--open-chrome`), `--http-port` (default `-1`, resolves `clamav-gateway-http`), `--grpc-port` (default `-1`, resolves `clamav-gateway-grpc`), `--runtime-dir` (default temp dir removed on exit), `--docs-dir` (optional custom document directory to stage under `<staging_root>/custom`).

   **Fail-closed custom staging reuse rule (`StageCustomDocs`):** `StageCustomDocs` preserves any existing `<staging_root>/custom/` target fail-closed (`already exists`) instead of overwriting it. Because `./testapps/run-tests.sh demo` reuses `--runtime-dir testapps/.runtime/demo`, re-running `./testapps/run-tests.sh demo --docs-dir <dir>` fails closed if `testapps/.runtime/demo/staging/custom` already exists from a previous run. Before repeating `run-tests.sh demo --docs-dir ...` (or reusing an explicit `--runtime-dir`), remove the existing `testapps/.runtime/demo/staging/custom` directory first, or run `go -C testapps run ./web/demo --docs-dir <dir> --open-chrome` with a fresh or omitted `--runtime-dir`.

   **Auth token handoff rule (`--auth`):** When `--auth` is passed, `demo` prints an ephemeral CSPRNG `bearer_token` inside the single JSON readiness line on stdout **only** as a transient operator handoff so you can copy and paste it into `#apiToken` in Chrome. Never redirect `demo` stdout to a file or save the ephemeral token on disk.

### 4.5 Custom Directory Parity Runner (`testapps/scandir`)

`testapps/scandir` walks any non-hidden regular files in a directory deterministically, starts an isolated live `clamd` + `scangate serve` stack via `harness.StartProcess` (ephemeral loopback `:0` ports), scans every file via REST (`POST /api/scan`), gRPC (`ScanStream` over `application/grpc+json`), and CLI (`scangate scan --stdin`), and asserts exact cross-interface parity on `Verdict`, `Reason`, `FileType`, and `OriginalSHA256`.

```bash
# Recommended: compiles $RUNTIME_DIR/bin/scandir and execs it directly (preserves exits 0/1/2):
./testapps/run-tests.sh scan-dir /path/to/your-docs --tenant tenant-alpha

# Emit structured ScanDirReport JSON on stdout after live stderr progress lines:
./testapps/run-tests.sh scan-dir /path/to/your-docs --tenant tenant-alpha --json

# Or build and run the compiled binary directly:
CGO_ENABLED=0 go -C testapps build -o .runtime/bin/scandir ./scandir
./testapps/.runtime/bin/scandir --dir /path/to/your-docs --tenant tenant-alpha --json; echo "exit=$?"
```

Flags (accepted before or after positional `<directory>`):
- `[--dir] <directory>`: required custom directory path (either positional `<dir>` or `--dir <dir>`, never both). Missing, non-directory, symlink, special-file, or empty directories (no non-hidden regular files) are rejected with exit `2`. Hidden files/directories (`.` prefix) are excluded from scanning.
- `--tenant <id>`: tenant identifier (`default` if omitted; validated).
- `--json`: emit structured `ScanDirReport` JSON on stdout after stderr progress lines.
- `--runtime-dir <dir>`: optional runtime/staging root directory (defaults to a temporary directory cleaned on exit). Because `StageCustomDocs` preserves existing `<staging_root>/custom/` targets fail-closed (`already exists`), reusing an explicit `--runtime-dir` fails if `<runtime-dir>/staging/custom` already exists; omit `--runtime-dir`, choose a fresh `--runtime-dir`, or remove `<runtime-dir>/staging/custom` first.

Outputs and exact exit codes (propagated verbatim by `./testapps/run-tests.sh scan-dir`):
- **Stderr progress:** `[ i/N] <VERDICT> <path> parity=OK|MISMATCH` with `  reason=<REASON>` appended only when `reason` is non-empty and not `none` (and no `sha=` prefix). Control bytes in human-output fields are escaped via `strconv.QuoteToGraphic`.
- **Stdout summary / JSON:** `scandir summary: <dir> (tenant=<tenant>)` header, compact tally line (`Total`, `Parity: <matched>/<total> (PASS|FAIL)`, `Clean`, `Blocked`, `Infected`, `Suspect`, `Error`), and a tabwriter-aligned `FILE` / `TYPE` / `VERDICT` / `REASON` / `SHA-256` / `PARITY` table (12-char `SHA-256` prefix, `-` placeholders for empty values or `none` reason, and indented `mismatch:` lines beneath any mismatched file), or full `ScanDirReport` JSON (preserving full 64-char `OriginalSHA256`) when `--json` is passed.

```text
# stderr (live progress):
[1/3] CLEAN     custom/clean.pdf                 parity=OK
[2/3] BLOCKED   custom/macros.docx               parity=OK  reason=macros
[3/3] INFECTED  custom/eicar.com.txt             parity=OK  reason=malware

# stdout (aligned summary table):
scandir summary: /path/to/your-docs (tenant=tenant-alpha)
  Total: 3 | Parity: 3/3 (PASS) | Clean: 1 | Blocked: 1 | Infected: 1 | Suspect: 0 | Error: 0

  FILE                  TYPE  VERDICT   REASON   SHA-256       PARITY
  ----                  ----  -------   ------   -------       ------
  custom/clean.pdf      pdf   CLEAN     -        9f86d081884c  OK
  custom/macros.docx    docx  BLOCKED   macros   2c26b46b68ff  OK
  custom/eicar.com.txt  txt   INFECTED  malware  4d1a3b7c8e90  OK
```

- **Exit `0`:** Full REST/gRPC/CLI parity and zero ERROR verdicts. Parity compares `Verdict`, `Reason`, `FileType`, and `OriginalSHA256` across all files (note: `CLEAN`, `BLOCKED`, and `INFECTED` files still exit `0` when all three interfaces agree).
- **Exit `1`:** Parity mismatch, ERROR verdict, or stack/scan failure.
- **Exit `2`:** Invalid flags, missing/non-dir/symlink/empty directory, or invalid --tenant.

---

## 5. Interactive Chrome `demo` Walkthrough

1. **Launch the demo stack:**
   ```bash
   ./testapps/run-tests.sh demo
   # Stage custom documents under <staging_root>/custom/:
   ./testapps/run-tests.sh demo --docs-dir /path/to/your-docs
   # Or with ephemeral bearer auth enabled:
   ./testapps/run-tests.sh demo --docs-dir /path/to/your-docs --auth
   ```
   On macOS, `--open-chrome` uses AppleScript to open a foreground Google Chrome window at `http://127.0.0.1:5125/`. If you previously ran `run-tests.sh demo --docs-dir ...`, remove `testapps/.runtime/demo/staging/custom` first so `StageCustomDocs` does not reject the existing `staging/custom` target fail-closed (`already exists`).
2. **Set Tenant & Auth (if `--auth` was used):**
   - Enter a tenant such as `tenant-alpha` in **Tenant ID** (`#tenantId`).
   - Leave **Bearer Token** (`#apiToken`) **blank** when running `demo` without `--auth`. If you passed `--auth`, copy the transient `bearer_token` printed in the terminal JSON line and paste it into **Bearer Token** (`#apiToken`). It stays in browser memory only. The initial status request returns `401` until the token is supplied.
3. **Verify Engine 1 Status (`GET /api/status`):**
   Click **Refresh Status** (`#refreshStatusBtn`) after entering the token. Confirm the Engine 1 pill shows `READY` (green), the ClamAV version and signature version are populated, and the Freshness Banner shows signatures are fresh (`ok`).
4. **Direct File Upload (`Direct File Upload` tab):**
   Pick files from your own Mac directory or from the `staging_root` printed in your terminal:
   - `clean/clean.pdf`: returns `CLEAN`, `storage_ref` populated, `original_sha256 == delivered_sha256`.
   - `clean/clean.jpg`: returns `CLEAN`, and `delivered_sha256` differs from `original_sha256` because EXIF metadata and post-EOF bytes were stripped.
   - `blocked/macros.docx`: returns `BLOCKED` with `reason: "macros"` and `quarantine_ref` set (no download link).
   - `infected/eicar.docx`: returns `INFECTED` with `reason: "malware"` and `threat_rule` from live `clamd` (no download link).
5. **Staged Path Batch Scan (`Scan Staged Path` tab):**
   - Enter `mixed` (relative to `staging_root`) and click **Scan Staged Path** to confirm `#batchSummary` reports `8` total (`2` clean, `5` blocked, `1` infected; `escape-link.pdf` is blocked with `path_rejected`) and per-file cards appear in `#latestResults`.
   - When launched with `--docs-dir`, enter `custom` (scans all staged custom documents) or a specific `custom/<relpath>` shown in the terminal stderr hints (for example `custom/report.pdf`) and click **Scan Staged Path**.
6. **Clean Download Check (Retained `demo` Stack):**
   Because `testapps/web/demo` runs with `GATEWAY_RETAIN_FILES=true` set by the harness, click **Download Clean File** on any `CLEAN` result card and confirm the browser downloads the sanitized file as an attachment. (When running standalone `scangate serve` or `gateway/run.sh` without `GATEWAY_RETAIN_FILES=true`, zero-retention mode leaves `storage_ref` empty and hides the download link.)
7. **Quarantine & Audit Check:**
   Click **Refresh Recent Scans** (`#refreshScansBtn`) to verify `#recentScans` lists every `CLEAN`, `BLOCKED`, and `INFECTED` record from `GET /api/scans`, and confirm blocked/infected items have `quarantine_ref` and never expose a download link.
8. **Stop the demo:** Press `Ctrl-C` (`SIGINT`) in the terminal to stop `scangate` and `clamd` cleanly.

---

## 6. Expected Outputs Reference

| Scenario | REST Status & Payload | gRPC Result | CLI Exit & Output |
|---|---|---|---|
| Engine ready (`<=7d`) | `GET /api/status` -> `200`, `ready: true` | `Status` -> `ready: true` | `status` -> exit `0`, `ready: true` |
| Stale DB (`>7d`) or `clamd` down | `GET /api/status` -> `503` (`ready: false`); `POST /api/scan*` -> `200` (`verdict: "ERROR"`, `reason: "stale_signatures"`) | `Status` -> `ready: false`; `Scan*` -> `verdict: "ERROR"`, `reason: "stale_signatures"` | `status` / `scan` -> exit `1` |
| Valid clean upload | `POST /api/scan` -> `200`, `verdict: "CLEAN"` (`storage_ref` empty in default zero-retention `serve`; set with `--retain-files`); `POST /v1/scan` -> `200`, `result: "clean"`, `scan_id`, `sha256` (`storage_ref` omitted in zero-retention mode) | `ScanStream` -> `verdict: "CLEAN"` (`storage_ref` empty in zero retention; set with `--retain-files`) | `scan` -> exit `0`, `verdict: "CLEAN"` |
| Active content / wrong type / 0-byte | `POST /api/scan` -> `200`, `verdict: "BLOCKED"` (`quarantine_ref` empty in zero retention; set with `--retain-files`) | `ScanStream` -> `verdict: "BLOCKED"` | `scan` -> exit `1`, `verdict: "BLOCKED"` |
| Container EICAR (`eicar.docx`) | `POST /api/scan` -> `200`, `verdict: "INFECTED"`, `reason: "malware"`, `threat_rule` set (`quarantine_ref` empty in zero retention) | `ScanStream` -> `verdict: "INFECTED"`, `reason: "malware"` | `scan` -> exit `1`, `verdict: "INFECTED"` |
| Missing/bad auth | `401 Unauthorized` + `WWW-Authenticate: Bearer realm="scangate"` | `codes.Unauthenticated` | N/A (local Unix socket CLI) |
| Traversal on `/api/clean/{key}` | `403 Forbidden` (`reason: "path_rejected"`) pre-mux | N/A | N/A |
| Invalid CLI flags / bad `--tenant` | `400 Bad Request` | `codes.InvalidArgument` | Exit `2` (use compiled binary, not `go run`) |

---

## 7. Troubleshooting

- **HTTP `503` on `/api/status` or `ERROR` (`stale_signatures`) on scan:** Virus signatures are >7 days old or `clamd` is not running. Re-run `./testapps/run-tests.sh` (refreshes DB automatically when >6 days old) or run `freshclam` manually, and confirm `TZ=UTC`.
- **Port already in use (`5125` or `5126`):** Another `scangate` or `demo` instance is running on the reserved `PORTS.md` ports. Stop the other instance (`port_check` helps inspect listeners) or pass `--http-port 0 --grpc-port 0` to `go -C testapps run ./web/demo`.
- **`401 Unauthorized` or gRPC `Unauthenticated`:** Auth is enabled (`GATEWAY_API_KEY` set or non-loopback bind). Pass `--token "$GATEWAY_API_KEY"`, set `Authorization: Bearer ...` / gRPC `authorization` metadata, or paste the transient token into `#apiToken` in the Web UI.
- **`403 path_rejected` on `/api/clean/{key}`:** Use the exact `storage_ref` returned on `CLEAN` without `..`, `.`, `%2e`, `%2f`, `\`, `%5c`, `quarantine/`, `.meta.json`, or `.enc`.
- **`go run` exits `1` when CLI should exit `2`:** `go run` wraps child non-zero exit codes into exit `1`. Build the binary with `CGO_ENABLED=0 go -C testapps build` and execute the compiled binary directly (`./testapps/run-tests.sh scan-dir` compiles `$RUNTIME_DIR/bin/scandir` and execs it automatically).
- **`stage custom docs: target ".../staging/custom" already exists`:** `StageCustomDocs` preserves existing `<staging_root>/custom/` directories fail-closed. When repeating `./testapps/run-tests.sh demo --docs-dir ...` or reusing an explicit `--runtime-dir` in `demo`/`scandir`, remove the old `staging/custom` directory first (for `run-tests.sh demo`, run `rm -rf testapps/.runtime/demo/staging/custom`) or pass a fresh `--runtime-dir`.
- **macOS Unix socket path too long:** macOS limits `sockaddr_un.sun_path` to `104` bytes. If overriding `--runtime-dir` on `demo`, choose a short path so `<runtime-dir>/clamd.sock` stays under 104 bytes.
