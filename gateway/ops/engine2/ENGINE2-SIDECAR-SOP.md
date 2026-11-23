# Engine 2 Self-Hosted Sidecar Standard Operating Procedure

Generic, cloud-agnostic operations guide for deploying a self-hosted secondary scanning engine (`Engine 2`) alongside unmodified `clamd`, configuring filtered YARA and review-mode quarantine routing, enforcing dual-engine mode in live operation, and running Area 4 quarterly detection benchmarks.

## 1. Host-Boundary Topology & Invariants

- **Dual-engine boundary confinement:** Both primary `clamd` (Unix domain socket `660`) and the self-hosted commercial Engine 2 sidecar run inside the protected scanning host or isolated local boundary. Zero customer file bytes, hashes, or filenames leave the host boundary during scans.
- **No cloud-vendor coupling:** Deploy using standard Linux/POSIX processes, systemd units, or containers over local Unix domain sockets or loopback HTTP(S) (`127.0.0.1` / `localhost`). Never embed cloud-specific SDKs, telemetry exporters, or vendor-branded URLs inside `scangate`.
- **Supported Engine 2 interfaces:** `scangate` connects via `HTTPEngineClient` using one of two JSON REST dialects, or via a local loopback/Unix-socket bridge wrapping a local OEM SDK daemon:
  1. **`standard` REST (`GATEWAY_ENGINE2_DIALECT=standard`, default):** Exposes `GET /status` (`ready`, `engine_version`, `sig_version`, optional RFC3339 `sig_timestamp`, `detail`) and `POST /scan` (`application/octet-stream` request body returning `verdict`, `reason`, `threat_rule`, `engine_version`, `sig_version`, `detail`), authenticating with header `X-Api-Key` when configured.
  2. **`core_v4` MetaDefender Core compatible REST (`GATEWAY_ENGINE2_DIALECT=core_v4`):** Exposes `GET /readyz` and `POST /file` (`application/octet-stream` request body), authenticating with header `Apikey` when configured.
  3. **Local OEM SDK bridge:** When running an in-process or local OEM scanning daemon (such as a local Bitdefender OEM SDK daemon), front it on-host with a lightweight local loopback HTTP or Unix-socket worker implementing the `standard` dialect.
- **Transport confinement & fail-closed voting (`MultiEngine`):**
  - `HTTPEngineClient` disables HTTP redirects and forces `Proxy: nil` so `HTTP_PROXY`/`HTTPS_PROXY` cannot route upload streams outside the host boundary.
  - Non-loopback URLs are rejected fail-closed unless `GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK=true` is explicitly enabled; Unix domain sockets or `127.0.0.1` loopback endpoints are preferred.
  - Stream bodies are capped at `100 MiB` (`DefaultStreamMax`) matching `clamd`.
  - Concurrent `MultiEngine` fan-out combines verdicts fail-closed using precedence `INFECTED > BLOCKED > ERROR > SUSPECT > CLEAN` and requires **every** configured engine to report `ready: true` and non-expired signatures (`<= 7 days`) for `/api/status` and `scangate status` readiness.

## 2. Configuration Reference (`scangate`)

All Engine 2 settings are configured identically across `scangate serve`, `scangate scan`, `scangate status`, `scangate rescan`, and `scangate lab-eval` via environment variables or CLI flags:

| Environment Variable | CLI Flag | Default | Purpose |
|---|---|---|---|
| `GATEWAY_ENGINE2_URL` | `--engine2-url` | empty | Sidecar HTTP(S) base URL (loopback required unless non-loopback override is set) |
| `GATEWAY_ENGINE2_UNIX_SOCKET` | `--engine2-unix-socket` | empty | Local Unix domain socket path for HTTP-over-Unix sidecar transport |
| `GATEWAY_ENGINE2_NAME` | `--engine2-name` | `engine2` | Logical engine identifier recorded in audit records and `/api/status` |
| `GATEWAY_ENGINE2_DIALECT` | `--engine2-dialect` | `standard` | REST dialect (`standard` or `core_v4`) |
| `GATEWAY_ENGINE2_API_KEY` | `--engine2-api-key` | empty | Optional sidecar API key; inject from environment or secret store by key name only |
| `GATEWAY_ENGINE2_TIMEOUT` | `--engine2-timeout` | `30s` | Positive Go duration bounding Engine 2 status and scan HTTP calls |
| `GATEWAY_ENGINE2_SUSPECT_PREFIXES` | `--engine2-suspect-prefixes` | empty | Comma-separated Engine 2 `threat_rule` prefixes routed to `SUSPECT` |
| `GATEWAY_ENGINE2_REVIEW_ONLY` | `--engine2-review-only` | `false` | When `true`, routes all Engine 2 non-clean detections (`INFECTED`, `BLOCKED`, `SUSPECT`) to `SUSPECT` |
| `GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK` | `--engine2-allow-non-loopback` | `false` | Allows non-loopback Engine 2 URLs on an isolated private host-boundary subnet |
| `GATEWAY_REQUIRE_DUAL_ENGINE` | `--require-dual-engine` | `false` | Fails closed at startup if neither `GATEWAY_ENGINE2_URL` nor `GATEWAY_ENGINE2_UNIX_SOCKET` is set |
| `GATEWAY_SUSPECT_PREFIXES` | `--suspect-prefixes` | empty | Comma-separated primary `clamd` rule prefixes routed to `SUSPECT` |

### Secret Hygiene

- Never hardcode literal API keys in unit files, shell scripts, compose manifests, or documentation.
- Inject `GATEWAY_ENGINE2_API_KEY` at runtime from the host secret store or systemd `EnvironmentFile` / `LoadCredential` by key name, and prefer the environment variable over `--engine2-api-key` so secrets do not appear in process arguments.

### Live Dual-Engine Startup Example

```bash
export CLAMD_SOCKET="/run/clamav/clamd.sock"
export GATEWAY_ENGINE2_UNIX_SOCKET="/run/engine2/scan.sock"
export GATEWAY_ENGINE2_NAME="engine2"
export GATEWAY_ENGINE2_DIALECT="standard"
export GATEWAY_ENGINE2_TIMEOUT="30s"
export GATEWAY_REQUIRE_DUAL_ENGINE="true"
# Fetch GATEWAY_API_KEY, GATEWAY_QUARANTINE_KEY, and GATEWAY_ENGINE2_API_KEY
# from the host secret manager environment before launching scangate.

scangate status --json
scangate serve --http-addr "127.0.0.1:${GATEWAY_HTTP_PORT}" --grpc-addr "127.0.0.1:${GATEWAY_GRPC_PORT}"
```

When Engine 2 listens on loopback TCP instead of a Unix socket, set `GATEWAY_ENGINE2_URL="http://127.0.0.1:<sidecar-port>"` (with `GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK=false`).

## 3. Filtered YARA & Review-Mode Configuration

### Filtered YARA Rules on Primary `clamd`

- ClamAV's embedded YARA engine does not support external YARA modules or ML/behavioral scoring.
- Only load a strictly filtered static rule set such as **`YARA Forge core`** containing **`<=64` strings per rule** and **no YARA modules**.
- Keep experimental or noisy rule families in review mode by prefixing rule names consistently (for example `YARA.Review.` or `Review.`) and routing those prefixes to `SUSPECT` via `GATEWAY_SUSPECT_PREFIXES` (`--suspect-prefixes`):

```bash
export GATEWAY_SUSPECT_PREFIXES="YARA.Review.,Review."
```

### Engine 2 Review-Mode Burn-In

1. **Prefix-scoped review rules:** Use `GATEWAY_ENGINE2_SUSPECT_PREFIXES` (or `--engine2-suspect-prefixes`) to route experimental heuristic or custom feed rules from Engine 2 to `SUSPECT` quarantine without issuing hard `INFECTED` verdicts:
   ```bash
   export GATEWAY_ENGINE2_SUSPECT_PREFIXES="Engine2.Review.,YARA.Experimental."
   ```
2. **Full-engine shadow/burn-in review mode:** During initial Engine 2 onboarding or major signature/model upgrades, set `GATEWAY_ENGINE2_REVIEW_ONLY=true` (`--engine2-review-only`) so any non-clean Engine 2 verdict (`INFECTED`, `BLOCKED`, `SUSPECT`) is reclassified to `SUSPECT` and isolated in encrypted CUI quarantine rather than released to clean storage or hard-blocked before false-positive tuning completes.
3. **Fail-closed error boundary:** `ERROR` and `CLEAN` replies are never rewritten to `SUSPECT`; scanner outages (`ERROR`) continue to fail closed.
4. Once false-positive rates are verified at `0.0%` on clean corpora, set `GATEWAY_ENGINE2_REVIEW_ONLY=false` so confirmed Engine 2 malware hits emit `INFECTED`.

## 4. Area 4 Dual-Engine Quarterly Benchmark

Run the Area 4 benchmark inside the isolated detection lab (`gateway/ops/lab/LAB-SOP.md`) with outbound egress blocked, `SCAN_LAB_ISOLATED=1`, and dual-engine enforcement active:

1. **Via `gateway/ops/lab/run-quarterly-lab.sh` (environment-driven dual engine):**
   ```bash
   export CLAMD_SOCKET="/run/clamav/clamd.sock"
   export GATEWAY_ENGINE2_UNIX_SOCKET="/run/engine2/scan.sock"
   export GATEWAY_ENGINE2_DIALECT="standard"
   export GATEWAY_REQUIRE_DUAL_ENGINE="true"
   export SCAN_LAB_ISOLATED="1"

   ./gateway/ops/lab/run-quarterly-lab.sh \
     --lab-dir /var/lib/scan-lab/corpus \
     --manifest /var/lib/scan-lab/manifest.json \
     --out-dir /var/lib/scan-lab/reports \
     --timeout 30s \
     --isolated-lab
   ```
   `run-quarterly-lab.sh` gates on `scangate status --json` (which verifies both `clamd` and `engine2` readiness because `GATEWAY_REQUIRE_DUAL_ENGINE=true` is exported) before invoking `scangate lab-eval`.
2. **Direct `scangate lab-eval` CLI invocation:**
   ```bash
   SCAN_LAB_ISOLATED=1 scangate lab-eval \
     --lab-dir /var/lib/scan-lab/corpus \
     --manifest /var/lib/scan-lab/manifest.json \
     --out-json /var/lib/scan-lab/reports/quarterly-report.json \
     --out-html /var/lib/scan-lab/reports/quarterly-report.html \
     --require-dual-engine \
     --isolated-lab
   ```
3. **Verify Area 4 pass criteria in `quarterly-report-<UTC-stamp>.json`:**
   - `mode` equals `"area4_dual_engine"`.
   - `area4_targets_met` equals `true`, satisfying all three thresholds:
     - **Day-0 neutralized rate:** `>= 90%` (`(INFECTED + BLOCKED + SUSPECT) / total`)
     - **Day-7 detected rate:** `>= 95%` (`INFECTED / total`)
     - **Clean-set false-positive rate:** `0.0%` (`0` false detections/blocks across the `clean` cohort)
4. Purge temporary malware samples after exporting the JSON/HTML reports. Ensure live `scangate rescan` cron/daemon jobs also export `GATEWAY_REQUIRE_DUAL_ENGINE="true"` and the Engine 2 endpoint variables so stored clean objects are re-verified across both engines.
