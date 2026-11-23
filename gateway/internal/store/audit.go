// Package store implements dual-sink audit persistence (SQLite WAL + JSONL)
// and isolated clean/encrypted-quarantine object storage for the gateway.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"gateway/internal/model"
)

const (
	sqliteDriverName         = "sqlite"
	auditDirMode             = 0o750
	auditFileMode            = 0o600
	defaultListLimit         = 100
	maxListLimit             = 1000
	incidentsJSONLFilename   = "incidents.jsonl"
	sandboxJobsJSONLFilename = "sandbox_jobs.jsonl"
)

// fileTypeCheckMarker appears in a scans or sandbox_jobs CREATE statement only when
// its file_type CHECK carries the 14-type allowlist (xlsx was the first type added).
const fileTypeCheckMarker = "'" + string(model.FileTypeXLSX) + "'"

// ErrSandboxJobNotFound indicates that the requested sandbox job_id does not exist.
var ErrSandboxJobNotFound = errors.New("sandbox job not found")

var sqlitePragmas = []string{
	"PRAGMA journal_mode=WAL;",
	"PRAGMA busy_timeout=5000;",
	"PRAGMA foreign_keys=ON;",
	"PRAGMA synchronous=NORMAL;",
}

const scansTableDDL = `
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
`

const scansIndexesDDL = `
CREATE INDEX IF NOT EXISTS idx_scans_timestamp
    ON scans (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_tenant_timestamp
    ON scans (tenant, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_verdict_timestamp
    ON scans (verdict, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_scans_original_sha256
    ON scans (original_sha256);
`

const scansSchemaDDL = scansTableDDL + scansIndexesDDL

const incidentsSchemaDDL = `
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
`

const rescanStateSchemaDDL = `
CREATE TABLE IF NOT EXISTS rescan_state (
    state_key   TEXT PRIMARY KEY,
    state_value TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
`

const sandboxJobsTableDDL = `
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
`

const sandboxJobsIndexesDDL = `
CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_status_created
    ON sandbox_jobs (status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_tenant_created
    ON sandbox_jobs (tenant, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sandbox_jobs_scan_id
    ON sandbox_jobs (scan_id);
`

const sandboxJobsSchemaDDL = sandboxJobsTableDDL + sandboxJobsIndexesDDL

// AuditStore persists immutable per-scan audit records and queries recent entries.
type AuditStore interface {
	Record(ctx context.Context, rec model.AuditRecord) error
	ListRecent(ctx context.Context, limit int, tenant string) ([]model.AuditRecord, error)
	Close() error
}

// IncidentStore persists late-hit quarantine incidents and re-scan state checkpoints.
type IncidentStore interface {
	RecordIncident(ctx context.Context, inc model.IncidentRecord) error
	ListIncidents(ctx context.Context, limit int, tenant string) ([]model.IncidentRecord, error)
	GetRescanState(ctx context.Context, key string) (string, error)
	SetRescanState(ctx context.Context, key, value string) error
}

// SandboxStore persists and claims asynchronous background sandbox jobs for held SUSPECT files.
type SandboxStore interface {
	EnqueueSandboxJob(ctx context.Context, job model.SandboxJob) error
	ClaimNextSandboxJob(ctx context.Context, now time.Time) (*model.SandboxJob, error)
	CompleteSandboxJob(ctx context.Context, job model.SandboxJob) error
	GetSandboxJob(ctx context.Context, jobID string) (model.SandboxJob, error)
	ListSandboxJobs(ctx context.Context, limit int, tenant string, status model.SandboxJobStatus) ([]model.SandboxJob, error)
}

var _ SandboxStore = (*SQLiteAuditStore)(nil)

// SQLiteAuditStore writes each AuditRecord, IncidentRecord, and SandboxJob atomically to a
// SQLite WAL database and append-only UTF-8 JSONL streams.
type SQLiteAuditStore struct {
	mu                   sync.Mutex
	db                   *sql.DB
	jsonlFile            *os.File
	incidentsJSONLFile   *os.File
	sandboxJobsJSONLFile *os.File
	closed               bool
}

// OpenSQLiteAuditStore opens (or initializes) the SQLite WAL database at dbPath
// and the append-only JSONL audit file at jsonlPath.
func OpenSQLiteAuditStore(dbPath, jsonlPath string) (*SQLiteAuditStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("open audit store: dbPath must not be empty")
	}
	if strings.TrimSpace(jsonlPath) == "" {
		return nil, errors.New("open audit store: jsonlPath must not be empty")
	}

	cleanDBPath := filepath.Clean(dbPath)
	cleanJSONLPath := filepath.Clean(jsonlPath)

	if err := os.MkdirAll(filepath.Dir(cleanDBPath), auditDirMode); err != nil {
		return nil, fmt.Errorf("open audit store: create db dir for %q: %w", cleanDBPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(cleanJSONLPath), auditDirMode); err != nil {
		return nil, fmt.Errorf("open audit store: create jsonl dir for %q: %w", cleanJSONLPath, err)
	}

	db, err := sql.Open(sqliteDriverName, cleanDBPath)
	if err != nil {
		return nil, fmt.Errorf("open audit store: open sqlite %q: %w", cleanDBPath, err)
	}
	// Single connection keeps connection-scoped PRAGMAs (busy_timeout, foreign_keys) consistent.
	db.SetMaxOpenConns(1)

	for _, pragma := range sqlitePragmas {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("open audit store: execute %q on %q: %w", pragma, cleanDBPath, err)
		}
	}

	if _, err := db.Exec(scansSchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: initialize scans schema on %q: %w", cleanDBPath, err)
	}
	if _, err := db.Exec(incidentsSchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: initialize incidents schema on %q: %w", cleanDBPath, err)
	}
	if _, err := db.Exec(rescanStateSchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: initialize rescan_state schema on %q: %w", cleanDBPath, err)
	}
	if _, err := db.Exec(sandboxJobsSchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: initialize sandbox_jobs schema on %q: %w", cleanDBPath, err)
	}
	if err := migrateLegacyFileTypeChecks(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: migrate file_type checks on %q: %w", cleanDBPath, err)
	}

	jsonlFile, err := os.OpenFile(cleanJSONLPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFileMode)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: open jsonl %q: %w", cleanJSONLPath, err)
	}

	incidentsJSONLPath := filepath.Join(filepath.Dir(cleanJSONLPath), incidentsJSONLFilename)
	incidentsJSONLFile, err := os.OpenFile(incidentsJSONLPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFileMode)
	if err != nil {
		_ = jsonlFile.Close()
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: open incidents jsonl %q: %w", incidentsJSONLPath, err)
	}

	sandboxJobsJSONLPath := filepath.Join(filepath.Dir(cleanJSONLPath), sandboxJobsJSONLFilename)
	sandboxJobsJSONLFile, err := os.OpenFile(sandboxJobsJSONLPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFileMode)
	if err != nil {
		_ = incidentsJSONLFile.Close()
		_ = jsonlFile.Close()
		_ = db.Close()
		return nil, fmt.Errorf("open audit store: open sandbox jobs jsonl %q: %w", sandboxJobsJSONLPath, err)
	}

	return &SQLiteAuditStore{
		db:                   db,
		jsonlFile:            jsonlFile,
		incidentsJSONLFile:   incidentsJSONLFile,
		sandboxJobsJSONLFile: sandboxJobsJSONLFile,
	}, nil
}

// Record validates rec and persists it atomically to both SQLite WAL and JSONL.
func (s *SQLiteAuditStore) Record(ctx context.Context, rec model.AuditRecord) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("record audit %q: %w", rec.ScanID, err)
	}
	normalized, err := normalizeAndValidateAuditRecord(rec)
	if err != nil {
		return err
	}

	engineJSON, err := json.Marshal(normalized.EngineVersions)
	if err != nil {
		return fmt.Errorf("record audit %q: marshal engine_versions: %w", normalized.ScanID, err)
	}
	sigJSON, err := json.Marshal(normalized.SignatureVersions)
	if err != nil {
		return fmt.Errorf("record audit %q: marshal signature_versions: %w", normalized.ScanID, err)
	}
	headersJSON, err := json.Marshal(normalized.Headers)
	if err != nil {
		return fmt.Errorf("record audit %q: marshal headers: %w", normalized.ScanID, err)
	}
	jsonlLine, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("record audit %q: marshal jsonl record: %w", normalized.ScanID, err)
	}
	jsonlLine = append(jsonlLine, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("record audit %q: audit store is closed", normalized.ScanID)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("record audit %q: begin sqlite tx: %w", normalized.ScanID, err)
	}

	const insertSQL = `
INSERT INTO scans (
    scan_id, timestamp, tenant, input_name, file_type, size_bytes,
    original_sha256, delivered_sha256, verdict, reason, threat_rule,
    engine_versions_json, signature_versions_json, storage_ref,
    quarantine_ref, headers_json, duration_ms, detail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = tx.ExecContext(
		ctx,
		insertSQL,
		normalized.ScanID,
		normalized.Timestamp,
		normalized.Tenant,
		normalized.InputName,
		string(normalized.FileType),
		normalized.SizeBytes,
		normalized.OriginalSHA256,
		normalized.DeliveredSHA256,
		string(normalized.Verdict),
		string(normalized.Reason),
		normalized.ThreatRule,
		string(engineJSON),
		string(sigJSON),
		normalized.StorageRef,
		normalized.QuarantineRef,
		string(headersJSON),
		normalized.DurationMS,
		normalized.Detail,
	)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("record audit %q: insert scans row: %w", normalized.ScanID, err)
	}

	if _, err := s.jsonlFile.Write(jsonlLine); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("record audit %q: write jsonl line: %w", normalized.ScanID, err)
	}
	if err := s.jsonlFile.Sync(); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("record audit %q: sync jsonl file: %w", normalized.ScanID, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("record audit %q: commit sqlite tx: %w", normalized.ScanID, err)
	}
	return nil
}

// ListRecent returns up to limit recent audit records ordered newest-first,
// optionally filtered to a single tenant when tenant is non-empty.
// Removing the UTC suffix for ordering compares fractional and whole seconds chronologically.
func (s *SQLiteAuditStore) ListRecent(ctx context.Context, limit int, tenant string) ([]model.AuditRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list recent audits: %w", err)
	}
	limit, err := normalizeListLimit("list recent audits", limit)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errors.New("list recent audits: audit store is closed")
	}

	const selectAllSQL = `
SELECT
    scan_id, timestamp, tenant, input_name, file_type, size_bytes,
    original_sha256, delivered_sha256, verdict, reason, threat_rule,
    engine_versions_json, signature_versions_json, storage_ref,
    quarantine_ref, headers_json, duration_ms, detail
FROM scans
ORDER BY rtrim(timestamp, 'Z') DESC, rowid DESC
LIMIT ?`

	const selectByTenantSQL = `
SELECT
    scan_id, timestamp, tenant, input_name, file_type, size_bytes,
    original_sha256, delivered_sha256, verdict, reason, threat_rule,
    engine_versions_json, signature_versions_json, storage_ref,
    quarantine_ref, headers_json, duration_ms, detail
FROM scans
WHERE tenant = ?
ORDER BY rtrim(timestamp, 'Z') DESC, rowid DESC
LIMIT ?`

	var rows *sql.Rows
	if tenant != "" {
		rows, err = s.db.QueryContext(ctx, selectByTenantSQL, tenant, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, selectAllSQL, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list recent audits (tenant=%q, limit=%d): %w", tenant, limit, err)
	}
	defer rows.Close()

	records := make([]model.AuditRecord, 0)
	for rows.Next() {
		var (
			rec         model.AuditRecord
			fileType    string
			verdict     string
			reason      string
			engineJSON  string
			sigJSON     string
			headersJSON string
		)
		if err := rows.Scan(
			&rec.ScanID,
			&rec.Timestamp,
			&rec.Tenant,
			&rec.InputName,
			&fileType,
			&rec.SizeBytes,
			&rec.OriginalSHA256,
			&rec.DeliveredSHA256,
			&verdict,
			&reason,
			&rec.ThreatRule,
			&engineJSON,
			&sigJSON,
			&rec.StorageRef,
			&rec.QuarantineRef,
			&headersJSON,
			&rec.DurationMS,
			&rec.Detail,
		); err != nil {
			return nil, fmt.Errorf("list recent audits: scan row: %w", err)
		}
		rec.FileType = model.FileType(fileType)
		rec.Verdict = model.Verdict(verdict)
		rec.Reason = model.Reason(reason)

		if err := json.Unmarshal([]byte(engineJSON), &rec.EngineVersions); err != nil {
			return nil, fmt.Errorf("list recent audits (%q): decode engine_versions_json: %w", rec.ScanID, err)
		}
		if err := json.Unmarshal([]byte(sigJSON), &rec.SignatureVersions); err != nil {
			return nil, fmt.Errorf("list recent audits (%q): decode signature_versions_json: %w", rec.ScanID, err)
		}
		if err := json.Unmarshal([]byte(headersJSON), &rec.Headers); err != nil {
			return nil, fmt.Errorf("list recent audits (%q): decode headers_json: %w", rec.ScanID, err)
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list recent audits: iterate rows: %w", err)
	}
	return records, nil
}

// RecordIncident validates inc and persists it atomically to SQLite WAL and incidents.jsonl.
func (s *SQLiteAuditStore) RecordIncident(ctx context.Context, inc model.IncidentRecord) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("record incident %q: %w", inc.IncidentID, err)
	}
	normalized, err := normalizeAndValidateIncidentRecord(inc)
	if err != nil {
		return err
	}

	jsonlLine, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("record incident %q: marshal jsonl record: %w", normalized.IncidentID, err)
	}
	jsonlLine = append(jsonlLine, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("record incident %q: audit store is closed", normalized.IncidentID)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("record incident %q: begin sqlite tx: %w", normalized.IncidentID, err)
	}

	const insertSQL = `
INSERT INTO incidents (
    incident_id, timestamp, tenant, storage_ref, quarantine_ref,
    original_sha256, prev_sig_version, new_sig_version,
    verdict, reason, threat_rule, detail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = tx.ExecContext(
		ctx,
		insertSQL,
		normalized.IncidentID,
		normalized.Timestamp,
		normalized.Tenant,
		normalized.StorageRef,
		normalized.QuarantineRef,
		normalized.OriginalSHA256,
		normalized.PrevSigVersion,
		normalized.NewSigVersion,
		string(normalized.Verdict),
		string(normalized.Reason),
		normalized.ThreatRule,
		normalized.Detail,
	)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("record incident %q: insert incidents row: %w", normalized.IncidentID, err)
	}

	if s.incidentsJSONLFile != nil {
		if _, err := s.incidentsJSONLFile.Write(jsonlLine); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record incident %q: write jsonl line: %w", normalized.IncidentID, err)
		}
		if err := s.incidentsJSONLFile.Sync(); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record incident %q: sync jsonl file: %w", normalized.IncidentID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("record incident %q: commit sqlite tx: %w", normalized.IncidentID, err)
	}
	return nil
}

// ListIncidents returns up to limit recent incident records ordered newest-first,
// optionally filtered to a single tenant when tenant is non-empty.
func (s *SQLiteAuditStore) ListIncidents(ctx context.Context, limit int, tenant string) ([]model.IncidentRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	limit, err := normalizeListLimit("list incidents", limit)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errors.New("list incidents: audit store is closed")
	}

	const selectAllSQL = `
SELECT
    incident_id, timestamp, tenant, storage_ref, quarantine_ref,
    original_sha256, prev_sig_version, new_sig_version,
    verdict, reason, threat_rule, detail
FROM incidents
ORDER BY rtrim(timestamp, 'Z') DESC, rowid DESC
LIMIT ?`

	const selectByTenantSQL = `
SELECT
    incident_id, timestamp, tenant, storage_ref, quarantine_ref,
    original_sha256, prev_sig_version, new_sig_version,
    verdict, reason, threat_rule, detail
FROM incidents
WHERE tenant = ?
ORDER BY rtrim(timestamp, 'Z') DESC, rowid DESC
LIMIT ?`

	var rows *sql.Rows
	if tenant != "" {
		rows, err = s.db.QueryContext(ctx, selectByTenantSQL, tenant, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, selectAllSQL, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list incidents (tenant=%q, limit=%d): %w", tenant, limit, err)
	}
	defer rows.Close()

	incidents := make([]model.IncidentRecord, 0)
	for rows.Next() {
		var (
			inc     model.IncidentRecord
			verdict string
			reason  string
		)
		if err := rows.Scan(
			&inc.IncidentID,
			&inc.Timestamp,
			&inc.Tenant,
			&inc.StorageRef,
			&inc.QuarantineRef,
			&inc.OriginalSHA256,
			&inc.PrevSigVersion,
			&inc.NewSigVersion,
			&verdict,
			&reason,
			&inc.ThreatRule,
			&inc.Detail,
		); err != nil {
			return nil, fmt.Errorf("list incidents: scan row: %w", err)
		}
		inc.Verdict = model.Verdict(verdict)
		inc.Reason = model.Reason(reason)
		incidents = append(incidents, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list incidents: iterate rows: %w", err)
	}
	return incidents, nil
}

// GetRescanState retrieves the stored value for key from rescan_state,
// returning ("", nil) when key has not been set.
func (s *SQLiteAuditStore) GetRescanState(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("get rescan state %q: %w", key, err)
	}
	if strings.TrimSpace(key) == "" {
		return "", errors.New("get rescan state: key must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return "", fmt.Errorf("get rescan state %q: audit store is closed", key)
	}

	var value string
	err := s.db.QueryRowContext(ctx, "SELECT state_value FROM rescan_state WHERE state_key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get rescan state %q: %w", key, err)
	}
	return value, nil
}

// SetRescanState upserts key and value in rescan_state with a UTC RFC3339Nano timestamp.
func (s *SQLiteAuditStore) SetRescanState(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set rescan state %q: %w", key, err)
	}
	if strings.TrimSpace(key) == "" {
		return errors.New("set rescan state: key must not be empty")
	}

	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("set rescan state %q: audit store is closed", key)
	}

	const upsertSQL = `
INSERT INTO rescan_state (state_key, state_value, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(state_key) DO UPDATE SET
    state_value = excluded.state_value,
    updated_at = excluded.updated_at`

	if _, err := s.db.ExecContext(ctx, upsertSQL, key, value, updatedAt); err != nil {
		return fmt.Errorf("set rescan state %q: %w", key, err)
	}
	return nil
}

// EnqueueSandboxJob validates and inserts a new sandbox job into SQLite WAL and sandbox_jobs.jsonl.
func (s *SQLiteAuditStore) EnqueueSandboxJob(ctx context.Context, job model.SandboxJob) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("enqueue sandbox job %q: %w", job.JobID, err)
	}
	normalized, err := normalizeAndValidateSandboxJob(job)
	if err != nil {
		return err
	}
	jsonlLine, err := marshalJSONLLine(normalized, fmt.Sprintf("enqueue sandbox job %q", normalized.JobID))
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("enqueue sandbox job %q: audit store is closed", normalized.JobID)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("enqueue sandbox job %q: begin sqlite tx: %w", normalized.JobID, err)
	}

	const insertSQL = `
INSERT INTO sandbox_jobs (
    job_id, scan_id, tenant, input_name, file_type,
    quarantine_ref, storage_ref, original_sha256, delivered_sha256,
    status, verdict, reason, threat_rule, detail,
    created_at, updated_at, completed_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = tx.ExecContext(
		ctx,
		insertSQL,
		normalized.JobID,
		normalized.ScanID,
		normalized.Tenant,
		normalized.InputName,
		string(normalized.FileType),
		normalized.QuarantineRef,
		normalized.StorageRef,
		normalized.OriginalSHA256,
		normalized.DeliveredSHA256,
		string(normalized.Status),
		string(normalized.Verdict),
		string(normalized.Reason),
		normalized.ThreatRule,
		normalized.Detail,
		normalized.CreatedAt,
		normalized.UpdatedAt,
		normalized.CompletedAt,
	)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("enqueue sandbox job %q: insert sandbox_jobs row: %w", normalized.JobID, err)
	}

	if err := writeJSONLLine(s.sandboxJobsJSONLFile, jsonlLine, fmt.Sprintf("enqueue sandbox job %q", normalized.JobID)); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("enqueue sandbox job %q: commit sqlite tx: %w", normalized.JobID, err)
	}
	return nil
}

// ClaimNextSandboxJob atomically transitions the oldest pending sandbox job to running
// and returns it, or returns (nil, nil) when no pending jobs exist.
func (s *SQLiteAuditStore) ClaimNextSandboxJob(ctx context.Context, now time.Time) (*model.SandboxJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("claim next sandbox job: %w", err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errors.New("claim next sandbox job: audit store is closed")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("claim next sandbox job: begin sqlite tx: %w", err)
	}

	const selectNextSQL = `
SELECT job_id
FROM sandbox_jobs
WHERE status = ?
ORDER BY rtrim(created_at, 'Z') ASC, rowid ASC
LIMIT 1`

	var jobID string
	err = tx.QueryRowContext(ctx, selectNextSQL, string(model.SandboxJobStatusPending)).Scan(&jobID)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return nil, nil
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("claim next sandbox job: select pending job: %w", err)
	}

	const claimSQL = `
UPDATE sandbox_jobs
SET status = ?, updated_at = ?
WHERE job_id = ? AND status = ?`

	res, err := tx.ExecContext(
		ctx,
		claimSQL,
		string(model.SandboxJobStatusRunning),
		nowStr,
		jobID,
		string(model.SandboxJobStatusPending),
	)
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("claim next sandbox job %q: update status: %w", jobID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("claim next sandbox job %q: check rows affected: %w", jobID, err)
	}
	if affected == 0 {
		_ = tx.Rollback()
		return nil, nil
	}

	claimed, err := querySandboxJobByID(ctx, tx, jobID)
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("claim next sandbox job %q: load claimed row: %w", jobID, err)
	}

	jsonlLine, err := marshalJSONLLine(claimed, fmt.Sprintf("claim sandbox job %q", jobID))
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := writeJSONLLine(s.sandboxJobsJSONLFile, jsonlLine, fmt.Sprintf("claim sandbox job %q", jobID)); err != nil {
		_ = tx.Rollback()
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("claim next sandbox job %q: commit sqlite tx: %w", jobID, err)
	}
	return &claimed, nil
}

// CompleteSandboxJob records a terminal disposition for an existing non-terminal sandbox job
// atomically in SQLite WAL and sandbox_jobs.jsonl.
func (s *SQLiteAuditStore) CompleteSandboxJob(ctx context.Context, job model.SandboxJob) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("complete sandbox job %q: %w", job.JobID, err)
	}
	if strings.TrimSpace(job.JobID) == "" {
		return errors.New("complete sandbox job: job_id must not be empty")
	}
	if !job.Status.IsValid() || !job.Status.IsTerminal() {
		return fmt.Errorf("complete sandbox job %q: invalid terminal status %q", job.JobID, job.Status)
	}
	if job.Verdict != "" && !job.Verdict.IsValid() {
		return fmt.Errorf("complete sandbox job %q: invalid verdict %q", job.JobID, job.Verdict)
	}
	if !job.Reason.IsValid() {
		return fmt.Errorf("complete sandbox job %q: invalid reason %q", job.JobID, job.Reason)
	}

	completedAt, err := normalizeTimestampOrDefault(job.CompletedAt, time.Now().UTC(), "complete sandbox job", job.JobID, "completed_at")
	if err != nil {
		return err
	}
	updatedAt := completedAt
	if strings.TrimSpace(job.UpdatedAt) != "" {
		updatedAt, err = normalizeTimestampOrDefault(job.UpdatedAt, time.Time{}, "complete sandbox job", job.JobID, "updated_at")
		if err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return fmt.Errorf("complete sandbox job %q: audit store is closed", job.JobID)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("complete sandbox job %q: begin sqlite tx: %w", job.JobID, err)
	}

	existing, err := querySandboxJobByID(ctx, tx, job.JobID)
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("complete sandbox job %q: %w", job.JobID, ErrSandboxJobNotFound)
		}
		return fmt.Errorf("complete sandbox job %q: load existing row: %w", job.JobID, err)
	}
	if existing.Status.IsTerminal() {
		_ = tx.Rollback()
		return fmt.Errorf("complete sandbox job %q: already completed with status %q", job.JobID, existing.Status)
	}

	existing.Status = job.Status
	existing.Verdict = job.Verdict
	existing.Reason = job.Reason
	existing.ThreatRule = job.ThreatRule
	existing.StorageRef = job.StorageRef
	existing.DeliveredSHA256 = job.DeliveredSHA256
	existing.Detail = job.Detail
	existing.UpdatedAt = updatedAt
	existing.CompletedAt = completedAt

	const updateSQL = `
UPDATE sandbox_jobs
SET status = ?, verdict = ?, reason = ?, threat_rule = ?,
    storage_ref = ?, delivered_sha256 = ?, detail = ?,
    updated_at = ?, completed_at = ?
WHERE job_id = ?`

	_, err = tx.ExecContext(
		ctx,
		updateSQL,
		string(existing.Status),
		string(existing.Verdict),
		string(existing.Reason),
		existing.ThreatRule,
		existing.StorageRef,
		existing.DeliveredSHA256,
		existing.Detail,
		existing.UpdatedAt,
		existing.CompletedAt,
		existing.JobID,
	)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("complete sandbox job %q: update sandbox_jobs row: %w", existing.JobID, err)
	}

	jsonlLine, err := marshalJSONLLine(existing, fmt.Sprintf("complete sandbox job %q", existing.JobID))
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := writeJSONLLine(s.sandboxJobsJSONLFile, jsonlLine, fmt.Sprintf("complete sandbox job %q", existing.JobID)); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("complete sandbox job %q: commit sqlite tx: %w", existing.JobID, err)
	}
	return nil
}

// GetSandboxJob retrieves a sandbox job by jobID, returning ErrSandboxJobNotFound when missing.
func (s *SQLiteAuditStore) GetSandboxJob(ctx context.Context, jobID string) (model.SandboxJob, error) {
	if err := ctx.Err(); err != nil {
		return model.SandboxJob{}, fmt.Errorf("get sandbox job %q: %w", jobID, err)
	}
	if strings.TrimSpace(jobID) == "" {
		return model.SandboxJob{}, errors.New("get sandbox job: job_id must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return model.SandboxJob{}, fmt.Errorf("get sandbox job %q: audit store is closed", jobID)
	}

	job, err := querySandboxJobByID(ctx, s.db, jobID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.SandboxJob{}, fmt.Errorf("get sandbox job %q: %w", jobID, ErrSandboxJobNotFound)
		}
		return model.SandboxJob{}, fmt.Errorf("get sandbox job %q: %w", jobID, err)
	}
	return job, nil
}

// ListSandboxJobs returns up to limit sandbox jobs ordered newest-first,
// optionally filtered by tenant and/or status when non-empty.
func (s *SQLiteAuditStore) ListSandboxJobs(ctx context.Context, limit int, tenant string, status model.SandboxJobStatus) ([]model.SandboxJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list sandbox jobs: %w", err)
	}
	limit, err := normalizeListLimit("list sandbox jobs", limit)
	if err != nil {
		return nil, err
	}
	if status != "" && !status.IsValid() {
		return nil, fmt.Errorf("list sandbox jobs: invalid status %q", status)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errors.New("list sandbox jobs: audit store is closed")
	}

	const listSQL = `
SELECT
    job_id, scan_id, tenant, input_name, file_type,
    quarantine_ref, storage_ref, original_sha256, delivered_sha256,
    status, verdict, reason, threat_rule, detail,
    created_at, updated_at, completed_at
FROM sandbox_jobs
WHERE (? = '' OR tenant = ?)
  AND (? = '' OR status = ?)
ORDER BY rtrim(created_at, 'Z') DESC, rowid DESC
LIMIT ?`

	rows, err := s.db.QueryContext(ctx, listSQL, tenant, tenant, string(status), string(status), limit)
	if err != nil {
		return nil, fmt.Errorf("list sandbox jobs (tenant=%q, status=%q, limit=%d): %w", tenant, status, limit, err)
	}
	defer rows.Close()

	jobs := make([]model.SandboxJob, 0)
	for rows.Next() {
		job, err := scanSandboxJob(rows)
		if err != nil {
			return nil, fmt.Errorf("list sandbox jobs: scan row: %w", err)
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list sandbox jobs: iterate rows: %w", err)
	}
	return jobs, nil
}

// Close closes the JSONL file handles and the underlying SQLite database.
func (s *SQLiteAuditStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	var errs []error
	if s.jsonlFile != nil {
		if err := s.jsonlFile.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close jsonl file: %w", err))
		}
		s.jsonlFile = nil
	}
	if s.incidentsJSONLFile != nil {
		if err := s.incidentsJSONLFile.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close incidents jsonl file: %w", err))
		}
		s.incidentsJSONLFile = nil
	}
	if s.sandboxJobsJSONLFile != nil {
		if err := s.sandboxJobsJSONLFile.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sandbox jobs jsonl file: %w", err))
		}
		s.sandboxJobsJSONLFile = nil
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sqlite db: %w", err))
		}
		s.db = nil
	}
	return errors.Join(errs...)
}

func normalizeListLimit(op string, limit int) (int, error) {
	if limit < 0 {
		return 0, fmt.Errorf("%s: invalid limit %d", op, limit)
	}
	if limit == 0 {
		return defaultListLimit, nil
	}
	if limit > maxListLimit {
		return maxListLimit, nil
	}
	return limit, nil
}

func normalizeAndValidateAuditRecord(rec model.AuditRecord) (model.AuditRecord, error) {
	if strings.TrimSpace(rec.ScanID) == "" {
		return model.AuditRecord{}, errors.New("record audit: scan_id must not be empty")
	}
	if strings.TrimSpace(rec.Timestamp) == "" {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: timestamp must not be empty", rec.ScanID)
	}
	timestamp, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
	if err != nil {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: invalid RFC3339Nano timestamp %q: %w", rec.ScanID, rec.Timestamp, err)
	}
	rec.Timestamp = timestamp.UTC().Format(time.RFC3339Nano)
	if strings.TrimSpace(rec.Tenant) == "" {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: tenant must not be empty", rec.ScanID)
	}
	if rec.FileType != "" && !rec.FileType.IsValid() {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: invalid file_type %q", rec.ScanID, rec.FileType)
	}
	if !rec.Verdict.IsValid() {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: invalid verdict %q", rec.ScanID, rec.Verdict)
	}
	if !rec.Reason.IsValid() {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: invalid reason %q", rec.ScanID, rec.Reason)
	}
	if rec.SizeBytes < 0 {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: negative size_bytes %d", rec.ScanID, rec.SizeBytes)
	}
	if rec.DurationMS < 0 {
		return model.AuditRecord{}, fmt.Errorf("record audit %q: negative duration_ms %d", rec.ScanID, rec.DurationMS)
	}
	if rec.EngineVersions == nil {
		rec.EngineVersions = []model.EngineVersion{}
	}
	if rec.SignatureVersions == nil {
		rec.SignatureVersions = []string{}
	}
	if rec.Headers == nil {
		rec.Headers = map[string]string{}
	}
	return rec, nil
}

func normalizeAndValidateIncidentRecord(inc model.IncidentRecord) (model.IncidentRecord, error) {
	if strings.TrimSpace(inc.IncidentID) == "" {
		return model.IncidentRecord{}, errors.New("record incident: incident_id must not be empty")
	}
	if strings.TrimSpace(inc.Timestamp) == "" {
		return model.IncidentRecord{}, fmt.Errorf("record incident %q: timestamp must not be empty", inc.IncidentID)
	}
	timestamp, err := time.Parse(time.RFC3339Nano, inc.Timestamp)
	if err != nil {
		return model.IncidentRecord{}, fmt.Errorf("record incident %q: invalid RFC3339Nano timestamp %q: %w", inc.IncidentID, inc.Timestamp, err)
	}
	inc.Timestamp = timestamp.UTC().Format(time.RFC3339Nano)
	if strings.TrimSpace(inc.Tenant) == "" {
		return model.IncidentRecord{}, fmt.Errorf("record incident %q: tenant must not be empty", inc.IncidentID)
	}
	if !inc.Verdict.MayQuarantine() {
		return model.IncidentRecord{}, fmt.Errorf("record incident %q: invalid quarantine verdict %q", inc.IncidentID, inc.Verdict)
	}
	if !inc.Reason.IsValid() {
		return model.IncidentRecord{}, fmt.Errorf("record incident %q: invalid reason %q", inc.IncidentID, inc.Reason)
	}
	return inc, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func querySandboxJobByID(ctx context.Context, q rowQuerier, jobID string) (model.SandboxJob, error) {
	const selectByIDSQL = `
SELECT
    job_id, scan_id, tenant, input_name, file_type,
    quarantine_ref, storage_ref, original_sha256, delivered_sha256,
    status, verdict, reason, threat_rule, detail,
    created_at, updated_at, completed_at
FROM sandbox_jobs
WHERE job_id = ?`

	return scanSandboxJob(q.QueryRowContext(ctx, selectByIDSQL, jobID))
}

func scanSandboxJob(scanner rowScanner) (model.SandboxJob, error) {
	var (
		job      model.SandboxJob
		fileType string
		status   string
		verdict  string
		reason   string
	)
	if err := scanner.Scan(
		&job.JobID,
		&job.ScanID,
		&job.Tenant,
		&job.InputName,
		&fileType,
		&job.QuarantineRef,
		&job.StorageRef,
		&job.OriginalSHA256,
		&job.DeliveredSHA256,
		&status,
		&verdict,
		&reason,
		&job.ThreatRule,
		&job.Detail,
		&job.CreatedAt,
		&job.UpdatedAt,
		&job.CompletedAt,
	); err != nil {
		return model.SandboxJob{}, err
	}
	job.FileType = model.FileType(fileType)
	job.Status = model.SandboxJobStatus(status)
	job.Verdict = model.Verdict(verdict)
	job.Reason = model.Reason(reason)
	return job, nil
}

func normalizeAndValidateSandboxJob(job model.SandboxJob) (model.SandboxJob, error) {
	if strings.TrimSpace(job.JobID) == "" {
		return model.SandboxJob{}, errors.New("enqueue sandbox job: job_id must not be empty")
	}
	if strings.TrimSpace(job.ScanID) == "" {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: scan_id must not be empty", job.JobID)
	}
	if strings.TrimSpace(job.Tenant) == "" {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: tenant must not be empty", job.JobID)
	}
	if job.FileType != "" && !job.FileType.IsValid() {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: invalid file_type %q", job.JobID, job.FileType)
	}
	if job.Status == "" {
		job.Status = model.SandboxJobStatusPending
	}
	if !job.Status.IsValid() {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: invalid status %q", job.JobID, job.Status)
	}
	if job.Verdict != "" && !job.Verdict.IsValid() {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: invalid verdict %q", job.JobID, job.Verdict)
	}
	if !job.Reason.IsValid() {
		return model.SandboxJob{}, fmt.Errorf("enqueue sandbox job %q: invalid reason %q", job.JobID, job.Reason)
	}

	nowUTC := time.Now().UTC()
	createdAt, err := normalizeTimestampOrDefault(job.CreatedAt, nowUTC, "enqueue sandbox job", job.JobID, "created_at")
	if err != nil {
		return model.SandboxJob{}, err
	}
	job.CreatedAt = createdAt

	if strings.TrimSpace(job.UpdatedAt) == "" {
		job.UpdatedAt = job.CreatedAt
	} else {
		updatedAt, err := normalizeTimestampOrDefault(job.UpdatedAt, time.Time{}, "enqueue sandbox job", job.JobID, "updated_at")
		if err != nil {
			return model.SandboxJob{}, err
		}
		job.UpdatedAt = updatedAt
	}

	if strings.TrimSpace(job.CompletedAt) != "" {
		completedAt, err := normalizeTimestampOrDefault(job.CompletedAt, time.Time{}, "enqueue sandbox job", job.JobID, "completed_at")
		if err != nil {
			return model.SandboxJob{}, err
		}
		job.CompletedAt = completedAt
	}
	return job, nil
}

func normalizeTimestampOrDefault(raw string, fallback time.Time, op, id, field string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		if fallback.IsZero() {
			return "", fmt.Errorf("%s %q: %s must not be empty", op, id, field)
		}
		return fallback.UTC().Format(time.RFC3339Nano), nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "", fmt.Errorf("%s %q: invalid RFC3339Nano %s %q: %w", op, id, field, raw, err)
	}
	return parsed.UTC().Format(time.RFC3339Nano), nil
}

func marshalJSONLLine(v any, op string) ([]byte, error) {
	line, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%s: marshal jsonl record: %w", op, err)
	}
	return append(line, '\n'), nil
}

func writeJSONLLine(f *os.File, line []byte, op string) error {
	if f == nil {
		return nil
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("%s: write jsonl line: %w", op, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("%s: sync jsonl file: %w", op, err)
	}
	return nil
}

type fileTypeMigrationSpec struct {
	table      string
	columns    string
	tableDDL   string
	indexesDDL string
}

var legacyFileTypeMigrations = []fileTypeMigrationSpec{
	{
		table:      "scans",
		columns:    "scan_id, timestamp, tenant, input_name, file_type, size_bytes, original_sha256, delivered_sha256, verdict, reason, threat_rule, engine_versions_json, signature_versions_json, storage_ref, quarantine_ref, headers_json, duration_ms, detail",
		tableDDL:   scansTableDDL,
		indexesDDL: scansIndexesDDL,
	},
	{
		table:      "sandbox_jobs",
		columns:    "job_id, scan_id, tenant, input_name, file_type, quarantine_ref, storage_ref, original_sha256, delivered_sha256, status, verdict, reason, threat_rule, detail, created_at, updated_at, completed_at",
		tableDDL:   sandboxJobsTableDDL,
		indexesDDL: sandboxJobsIndexesDDL,
	},
}

// migrateLegacyFileTypeChecks widens legacy 6-type file_type CHECK constraints on
// scans and sandbox_jobs to the 14-type allowlist inside a single transaction.
// Widening is forward-only; rolling back requires deleting or archiving rows with
// the 8 new file types before restoring the legacy 6-type CHECK constraint.
func migrateLegacyFileTypeChecks(db *sql.DB) error {
	var pending []fileTypeMigrationSpec
	for _, spec := range legacyFileTypeMigrations {
		var tableSQL string
		err := db.QueryRow(
			"SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
			spec.table,
		).Scan(&tableSQL)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect %s schema in sqlite_master: %w", spec.table, err)
		}
		if !strings.Contains(tableSQL, fileTypeCheckMarker) {
			pending = append(pending, spec)
		}
	}
	if len(pending) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin file_type check migration tx: %w", err)
	}
	for _, spec := range pending {
		if err := rebuildTableWithUpdatedCheck(tx, spec); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit file_type check migration tx: %w", err)
	}
	return nil
}

func rebuildTableWithUpdatedCheck(tx *sql.Tx, spec fileTypeMigrationSpec) error {
	newTable := spec.table + "_new"
	createNewSQL := strings.Replace(spec.tableDDL, "CREATE TABLE IF NOT EXISTS "+spec.table, "CREATE TABLE "+newTable, 1)
	if createNewSQL == spec.tableDDL {
		return fmt.Errorf("migrate %s: unexpected table DDL header", spec.table)
	}

	if _, err := tx.Exec("DROP TABLE IF EXISTS " + newTable); err != nil {
		return fmt.Errorf("migrate %s: drop stale %s: %w", spec.table, newTable, err)
	}
	if _, err := tx.Exec(createNewSQL); err != nil {
		return fmt.Errorf("migrate %s: create %s: %w", spec.table, newTable, err)
	}
	copySQL := fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM %s", newTable, spec.columns, spec.columns, spec.table)
	if _, err := tx.Exec(copySQL); err != nil {
		return fmt.Errorf("migrate %s: copy rows into %s: %w", spec.table, newTable, err)
	}
	if _, err := tx.Exec("DROP TABLE " + spec.table); err != nil {
		return fmt.Errorf("migrate %s: drop legacy table: %w", spec.table, err)
	}
	if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s RENAME TO %s", newTable, spec.table)); err != nil {
		return fmt.Errorf("migrate %s: rename %s to %s: %w", spec.table, newTable, spec.table, err)
	}
	if _, err := tx.Exec(spec.indexesDDL); err != nil {
		return fmt.Errorf("migrate %s: recreate indexes: %w", spec.table, err)
	}
	return nil
}
