# Audit & State Schema Specification

Status: Canonical schema specification for `gateway/`.  
Last updated: 2026-11-19.

This document defines the relational SQLite WAL tables (`scans`, `incidents`, `rescan_state`, `sandbox_jobs`), PostgreSQL-compatible column mappings, and append-only JSONL audit record schemas before any SQL code is written in `gateway/internal/store/`.

## 1. Storage configuration & secret hygiene

Connection details and encryption keys are supplied exclusively through environment variables at runtime; never store credentials, DSNs with passwords, or key material in source files or this repository.

| Env Key | Purpose | Default / Adapter |
|---|---|---|
| `GATEWAY_AUDIT_DB_PATH` | Filesystem path to the SQLite database file | Local adapter path (Area 1 default) |
| `GATEWAY_AUDIT_JSONL_PATH` | Filesystem path to the append-only JSONL audit log | Local adapter path (Area 1 default) |
| `GATEWAY_DB_DSN` | PostgreSQL connection string when using PostgreSQL backend | Optional; empty selects SQLite WAL |
| `GATEWAY_QUARANTINE_KEY` | 32-byte AES-256-GCM key reference (fetch live from env / secret store) | Required for encrypted quarantine |

### SQLite runtime pragmas

Pure-Go `modernc.org/sqlite` opens the database with:

```sql
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
PRAGMA synchronous=NORMAL;
```

`WAL` mode paired with `busy_timeout=5000` prevents lock contention between concurrent gateway HTTP/gRPC handlers and CLI invocations.

## 2. SQLite WAL DDL (`scans` table)

Every scan attempt (clean, re-encoded, refused, or failed) produces one immutable row in `scans`. Column names and CHECK constraints mirror `gateway/internal/model/types.go`.

```sql
CREATE TABLE IF NOT EXISTS scans (
    scan_id                 TEXT PRIMARY KEY,
    timestamp               TEXT NOT NULL,
    tenant                  TEXT NOT NULL,
    input_name              TEXT NOT NULL,
    file_type               TEXT NOT NULL CHECK (file_type IN ('', 'pdf', 'docx', 'html', 'markdown', 'jpeg', 'png', 'xlsx', 'xls', 'doc', 'ppt', 'pptx', 'txt', 'xml', 'svg')),
    size_bytes              INTEGER NOT NULL CHECK (size_bytes >= 0),
    original_sha256         TEXT NOT NULL DEFAULT '',
    delivered_sha256        TEXT NOT NULL DEFAULT '',
    verdict                 TEXT NOT NULL CHECK (verdict IN ('CLEAN', 'BLOCKED', 'INFECTED', 'SUSPECT', 'ERROR')),
    reason                  TEXT NOT NULL DEFAULT '' CHECK (reason IN (
                                '',
                                'malware',
                                'macros',
                                'active_content',
                                'encrypted',
                                'oversize',
                                'wrong_type',
                                'stale_signatures',
                                'path_rejected',
                                'unrebuildable',
                                'scanner_error'
                            )),
    threat_rule             TEXT NOT NULL DEFAULT '',
    engine_versions_json    TEXT NOT NULL DEFAULT '[]',
    signature_versions_json TEXT NOT NULL DEFAULT '[]',
    storage_ref             TEXT NOT NULL DEFAULT '',
    quarantine_ref          TEXT NOT NULL DEFAULT '',
    headers_json            TEXT NOT NULL DEFAULT '{}',
    duration_ms             INTEGER NOT NULL CHECK (duration_ms >= 0),
    detail                  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scans_timestamp
    ON scans (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_tenant_timestamp
    ON scans (tenant, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_verdict_timestamp
    ON scans (verdict, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_original_sha256
    ON scans (original_sha256);
```

### Column semantics

| Column | Type (SQLite / PG) | Notes |
|---|---|---|
| `scan_id` | `TEXT` / `TEXT` | Unique scan identifier (`PRIMARY KEY`) |
| `timestamp` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` string (e.g., `2026-11-16T01:26:49.123456789Z`) |
| `tenant` | `TEXT` / `TEXT` | Validated tenant identifier |
| `input_name` | `TEXT` / `TEXT` | Uploaded filename or relative staged file name |
| `file_type` | `TEXT` / `TEXT` | Content-detected `model.FileType` (`""` when rejected before classification) |
| `size_bytes` | `INTEGER` / `BIGINT` | Byte length of input (`0` if unreadable prior to staging) |
| `original_sha256` | `TEXT` / `TEXT` | Hex SHA-256 of input bytes when readable, `""` otherwise |
| `delivered_sha256` | `TEXT` / `TEXT` | Hex SHA-256 of delivered clean/re-encoded bytes, `""` when not delivered |
| `verdict` | `TEXT` / `TEXT` | `CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, or `ERROR` |
| `reason` | `TEXT` / `TEXT` | `""` on `CLEAN`; specific refusal/error reason otherwise |
| `threat_rule` | `TEXT` / `TEXT` | Matched ClamAV signature, rule ID, or inspection trigger |
| `engine_versions_json` | `TEXT` / `JSONB` | JSON array of `model.EngineVersion` (`engine`, `version`, optional `verdict`) |
| `signature_versions_json` | `TEXT` / `JSONB` | JSON array of active signature database versions/timestamps |
| `storage_ref` | `TEXT` / `TEXT` | Clean object store key (`""` unless `verdict = 'CLEAN'`) |
| `quarantine_ref` | `TEXT` / `TEXT` | Encrypted quarantine key (`""` unless `BLOCKED`, `INFECTED`, or `SUSPECT`) |
| `headers_json` | `TEXT` / `JSONB` | JSON object of safe-delivery HTTP headers (e.g., `Content-Disposition`, `X-Content-Type-Options`) |
| `duration_ms` | `INTEGER` / `BIGINT` | End-to-end scan wall time in milliseconds |
| `detail` | `TEXT` / `TEXT` | Human-readable diagnostic note (no raw CUI or secrets) |

## 3. PostgreSQL compatibility notes

When migrating from SQLite to PostgreSQL (`GATEWAY_DB_DSN`):

- Replace `INTEGER` with `BIGINT` for `size_bytes` and `duration_ms`.
- `timestamp` may use `TIMESTAMPTZ` (storing UTC) or `TEXT` formatted as `RFC3339Nano`.
- `engine_versions_json`, `signature_versions_json`, and `headers_json` map cleanly to `JSONB` with default `'[]'::jsonb` / `'{}'::jsonb`.
- All SQL statements use parameterized placeholders (`?` / `?1` in SQLite; `$1`..`$N` in PostgreSQL), never string concatenation.

## 4. Append-only JSONL audit stream

Alongside the `scans` table, each audit write appends one single-line UTF-8 JSON object (`\n`-terminated) serialized directly from `model.AuditRecord`:

```json
{
  "scan_id": "scan-01",
  "timestamp": "2026-11-16T01:26:49.123456Z",
  "tenant": "tenant-a",
  "input_name": "contract.pdf",
  "file_type": "pdf",
  "size_bytes": 1024,
  "original_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "delivered_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "verdict": "CLEAN",
  "reason": "",
  "threat_rule": "",
  "engine_versions": [{"engine": "clamd", "version": "1.5.4", "verdict": "CLEAN"}],
  "signature_versions": ["main:62", "daily:27450", "bytecode:335"],
  "storage_ref": "clean/tenant-a/scan-01",
  "quarantine_ref": "",
  "headers": {},
  "duration_ms": 14,
  "detail": ""
}
```

## 5. SQLite WAL DDL (`incidents` and `rescan_state` tables, Area 2)

Area 2 stored-clean re-scanning records late-hit quarantine transitions in `incidents` and persists re-scan cursor/checkpoint state (such as the last seen signature version) in `rescan_state`.

```sql
CREATE TABLE IF NOT EXISTS incidents (
    incident_id      TEXT PRIMARY KEY,
    timestamp        TEXT NOT NULL,
    tenant           TEXT NOT NULL,
    storage_ref      TEXT NOT NULL DEFAULT '',
    quarantine_ref   TEXT NOT NULL DEFAULT '',
    original_sha256  TEXT NOT NULL DEFAULT '',
    prev_sig_version TEXT NOT NULL DEFAULT '',
    new_sig_version  TEXT NOT NULL DEFAULT '',
    verdict          TEXT NOT NULL CHECK (verdict IN ('BLOCKED', 'INFECTED', 'SUSPECT')),
    reason           TEXT NOT NULL DEFAULT '' CHECK (reason IN (
                         '',
                         'malware',
                         'macros',
                         'active_content',
                         'encrypted',
                         'oversize',
                         'wrong_type',
                         'stale_signatures',
                         'path_rejected',
                         'unrebuildable',
                         'scanner_error'
                     )),
    threat_rule      TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_incidents_timestamp
    ON incidents (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_tenant_timestamp
    ON incidents (tenant, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_original_sha256
    ON incidents (original_sha256);

CREATE TABLE IF NOT EXISTS rescan_state (
    state_key   TEXT PRIMARY KEY,
    state_value TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
```

### `incidents` & `rescan_state` column semantics

| Table | Column | Type (SQLite / PG) | Notes |
|---|---|---|---|
| `incidents` | `incident_id` | `TEXT` / `TEXT` | Unique security incident identifier (`PRIMARY KEY`) |
| `incidents` | `timestamp` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` timestamp when the late hit was quarantined |
| `incidents` | `tenant` | `TEXT` / `TEXT` | Validated tenant identifier |
| `incidents` | `storage_ref` | `TEXT` / `TEXT` | Prior clean object store key removed upon quarantine |
| `incidents` | `quarantine_ref` | `TEXT` / `TEXT` | Encrypted quarantine object key holding the late-hit payload |
| `incidents` | `original_sha256` | `TEXT` / `TEXT` | Hex SHA-256 of the re-scanned clean object bytes |
| `incidents` | `prev_sig_version` | `TEXT` / `TEXT` | Prior signature version recorded before the update (empty if unknown) |
| `incidents` | `new_sig_version` | `TEXT` / `TEXT` | Active signature version that flagged the stored object |
| `incidents` | `verdict` | `TEXT` / `TEXT` | Quarantine-eligible verdict: `BLOCKED`, `INFECTED`, or `SUSPECT` |
| `incidents` | `reason` | `TEXT` / `TEXT` | Canonical refusal/detection reason |
| `incidents` | `threat_rule` | `TEXT` / `TEXT` | Matched signature or inspection rule name |
| `incidents` | `detail` | `TEXT` / `TEXT` | Diagnostic summary (no raw document bytes or secrets) |
| `rescan_state` | `state_key` | `TEXT` / `TEXT` | State key (e.g., `last_sig_version`, `last_rescan_at`) (`PRIMARY KEY`) |
| `rescan_state` | `state_value` | `TEXT` / `TEXT` | Opaque string value associated with `state_key` |
| `rescan_state` | `updated_at` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` timestamp of the latest upsert |

### PostgreSQL compatibility & JSONL incident stream

- In PostgreSQL (`GATEWAY_DB_DSN`), `incidents.timestamp` and `rescan_state.updated_at` map to `TIMESTAMPTZ` (or UTC `RFC3339Nano` `TEXT`), and `SetRescanState` uses `INSERT INTO rescan_state ... ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = EXCLUDED.updated_at`.
- Alongside SQLite WAL persistence, `RecordIncident` appends one `\n`-terminated UTF-8 JSON object (`model.IncidentRecord`) to `incidents.jsonl` in the same directory as `GATEWAY_AUDIT_JSONL_PATH`, keeping `scans.jsonl` dedicated strictly to `model.AuditRecord` entries.

## 6. SQLite WAL DDL (`sandbox_jobs` table, Area 5)

Area 5 asynchronous background sandbox detonation tracks held `VerdictSuspect` uploads inside `sandbox_jobs` until a background worker atomically claims each `pending` job (`pending -> running`) and records its terminal disposition (`clean`, `malicious`, `blocked`, or `error`).

```sql
CREATE TABLE IF NOT EXISTS sandbox_jobs (
    job_id           TEXT PRIMARY KEY,
    scan_id          TEXT NOT NULL,
    tenant           TEXT NOT NULL,
    input_name       TEXT NOT NULL,
    file_type        TEXT NOT NULL CHECK (file_type IN ('', 'pdf', 'docx', 'html', 'markdown', 'jpeg', 'png', 'xlsx', 'xls', 'doc', 'ppt', 'pptx', 'txt', 'xml', 'svg')),
    quarantine_ref   TEXT NOT NULL DEFAULT '',
    storage_ref      TEXT NOT NULL DEFAULT '',
    original_sha256  TEXT NOT NULL DEFAULT '',
    delivered_sha256 TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL CHECK (status IN ('pending', 'running', 'clean', 'malicious', 'blocked', 'error')),
    verdict          TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('', 'CLEAN', 'BLOCKED', 'INFECTED', 'SUSPECT', 'ERROR')),
    reason           TEXT NOT NULL DEFAULT '' CHECK (reason IN (
                         '',
                         'malware',
                         'macros',
                         'active_content',
                         'encrypted',
                         'oversize',
                         'wrong_type',
                         'stale_signatures',
                         'path_rejected',
                         'unrebuildable',
                         'scanner_error'
                     )),
    threat_rule      TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    completed_at     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_status_created
    ON sandbox_jobs (status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_tenant_created
    ON sandbox_jobs (tenant, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_scan_id
    ON sandbox_jobs (scan_id);
```

### `sandbox_jobs` column semantics

| Column | Type (SQLite / PG) | Notes |
|---|---|---|
| `job_id` | `TEXT` / `TEXT` | Unique sandbox job identifier (`PRIMARY KEY`) |
| `scan_id` | `TEXT` / `TEXT` | Initial `scans.scan_id` that placed the upload into `SUSPECT` quarantine |
| `tenant` | `TEXT` / `TEXT` | Validated tenant identifier |
| `input_name` | `TEXT` / `TEXT` | Uploaded filename or relative staged file name |
| `file_type` | `TEXT` / `TEXT` | Content-detected `model.FileType` (`""` if unknown) |
| `quarantine_ref` | `TEXT` / `TEXT` | Encrypted quarantine object key holding the held `SUSPECT` bytes |
| `storage_ref` | `TEXT` / `TEXT` | Clean object store key populated only upon terminal `clean` release (`""` otherwise) |
| `original_sha256` | `TEXT` / `TEXT` | Hex SHA-256 of the held original bytes |
| `delivered_sha256` | `TEXT` / `TEXT` | Hex SHA-256 of the delivered clean/rebuilt bytes (`""` until released `clean`) |
| `status` | `TEXT` / `TEXT` | Lifecycle state: `pending`, `running`, `clean`, `malicious`, `blocked`, or `error` |
| `verdict` | `TEXT` / `TEXT` | Terminal scan verdict (`""` while `pending`/`running`, otherwise `CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, or `ERROR`) |
| `reason` | `TEXT` / `TEXT` | Canonical refusal/error reason |
| `threat_rule` | `TEXT` / `TEXT` | Matched sandbox behavioral signature or inspection trigger |
| `detail` | `TEXT` / `TEXT` | Human-readable status summary (no raw document bytes or secrets) |
| `created_at` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` creation timestamp |
| `updated_at` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` timestamp of the latest state transition |
| `completed_at` | `TEXT` / `TIMESTAMPTZ` | UTC `RFC3339Nano` completion timestamp (`""` until terminal state) |

### PostgreSQL compatibility & `sandbox_jobs.jsonl` stream

- In PostgreSQL (`GATEWAY_DB_DSN`), `created_at`, `updated_at`, and `completed_at` map to `TIMESTAMPTZ` (nullable for `completed_at`) or UTC `RFC3339Nano` `TEXT`, and atomic queue claiming uses `SELECT job_id FROM sandbox_jobs WHERE status = 'pending' ORDER BY created_at ASC FOR UPDATE SKIP LOCKED LIMIT 1` inside a transaction before updating `status = 'running'`.
- Alongside SQLite WAL persistence, `EnqueueSandboxJob`, `ClaimNextSandboxJob`, and `CompleteSandboxJob` append one `\n`-terminated UTF-8 JSON object (`model.SandboxJob`) to `sandbox_jobs.jsonl` in the same directory as `GATEWAY_AUDIT_JSONL_PATH`, keeping `scans.jsonl` and `incidents.jsonl` dedicated strictly to their respective record types.
