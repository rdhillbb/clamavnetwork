// Package model defines the canonical verdicts, refusal reasons, file types,
// scan requests/results, and audit records shared across all gateway packages.
package model

import "time"

// Verdict represents the final fail-closed disposition of a scanned artifact.
type Verdict string

const (
	VerdictClean    Verdict = "CLEAN"
	VerdictBlocked  Verdict = "BLOCKED"
	VerdictInfected Verdict = "INFECTED"
	VerdictSuspect  Verdict = "SUSPECT"
	VerdictError    Verdict = "ERROR"
)

var validVerdicts = map[Verdict]struct{}{
	VerdictClean:    {},
	VerdictBlocked:  {},
	VerdictInfected: {},
	VerdictSuspect:  {},
	VerdictError:    {},
}

// AllVerdicts returns the canonical ordered list of all five Verdict values.
func AllVerdicts() []Verdict {
	return []Verdict{
		VerdictClean,
		VerdictBlocked,
		VerdictInfected,
		VerdictSuspect,
		VerdictError,
	}
}

// IsValid reports whether v is one of the five canonical Verdict values.
func (v Verdict) IsValid() bool {
	_, ok := validVerdicts[v]
	return ok
}

// MayReleaseClean enforces fail-closed release gating: only VerdictClean may
// enter clean object storage.
func (v Verdict) MayReleaseClean() bool {
	return v == VerdictClean
}

// MayQuarantine reports whether v represents a refused or held disposition
// eligible for encrypted quarantine storage and security incident recording.
func (v Verdict) MayQuarantine() bool {
	return v == VerdictBlocked || v == VerdictInfected || v == VerdictSuspect
}

// Reason identifies why an artifact was refused, held, or failed scanning.
type Reason string

const (
	ReasonNone            Reason = ""
	ReasonMalware         Reason = "malware"
	ReasonMacros          Reason = "macros"
	ReasonActiveContent   Reason = "active_content"
	ReasonEncrypted       Reason = "encrypted"
	ReasonOversize        Reason = "oversize"
	ReasonWrongType       Reason = "wrong_type"
	ReasonStaleSignatures Reason = "stale_signatures"
	ReasonPathRejected    Reason = "path_rejected"
	ReasonUnrebuildable   Reason = "unrebuildable"
	ReasonScannerError    Reason = "scanner_error"
)

var validReasons = map[Reason]struct{}{
	ReasonNone:            {},
	ReasonMalware:         {},
	ReasonMacros:          {},
	ReasonActiveContent:   {},
	ReasonEncrypted:       {},
	ReasonOversize:        {},
	ReasonWrongType:       {},
	ReasonStaleSignatures: {},
	ReasonPathRejected:    {},
	ReasonUnrebuildable:   {},
	ReasonScannerError:    {},
}

// NonCleanReasons returns all 10 distinct non-clean Reason strings.
func NonCleanReasons() []Reason {
	return []Reason{
		ReasonMalware,
		ReasonMacros,
		ReasonActiveContent,
		ReasonEncrypted,
		ReasonOversize,
		ReasonWrongType,
		ReasonStaleSignatures,
		ReasonPathRejected,
		ReasonUnrebuildable,
		ReasonScannerError,
	}
}

// IsValid reports whether r is ReasonNone or one of the 10 canonical refusal reasons.
func (r Reason) IsValid() bool {
	_, ok := validReasons[r]
	return ok
}

// FileType identifies a content-verified upload format in the 14-type allowlist.
type FileType string

const (
	FileTypePDF      FileType = "pdf"
	FileTypeDOCX     FileType = "docx"
	FileTypeHTML     FileType = "html"
	FileTypeMarkdown FileType = "markdown"
	FileTypeJPEG     FileType = "jpeg"
	FileTypePNG      FileType = "png"
	FileTypeXLSX     FileType = "xlsx"
	FileTypeXLS      FileType = "xls"
	FileTypeDOC      FileType = "doc"
	FileTypePPT      FileType = "ppt"
	FileTypePPTX     FileType = "pptx"
	FileTypeTXT      FileType = "txt"
	FileTypeXML      FileType = "xml"
	FileTypeSVG      FileType = "svg"
)

var validFileTypes = map[FileType]struct{}{
	FileTypePDF:      {},
	FileTypeDOCX:     {},
	FileTypeHTML:     {},
	FileTypeMarkdown: {},
	FileTypeJPEG:     {},
	FileTypePNG:      {},
	FileTypeXLSX:     {},
	FileTypeXLS:      {},
	FileTypeDOC:      {},
	FileTypePPT:      {},
	FileTypePPTX:     {},
	FileTypeTXT:      {},
	FileTypeXML:      {},
	FileTypeSVG:      {},
}

// AllowedFileTypes returns the 14 content types accepted by the gateway.
func AllowedFileTypes() []FileType {
	return []FileType{
		FileTypePDF,
		FileTypeDOCX,
		FileTypeHTML,
		FileTypeMarkdown,
		FileTypeJPEG,
		FileTypePNG,
		FileTypeXLSX,
		FileTypeXLS,
		FileTypeDOC,
		FileTypePPT,
		FileTypePPTX,
		FileTypeTXT,
		FileTypeXML,
		FileTypeSVG,
	}
}

// IsValid reports whether ft is in the 14-type allowlist.
func (ft FileType) IsValid() bool {
	_, ok := validFileTypes[ft]
	return ok
}

// EngineVersion records an individual scanning engine's identity, version, and verdict.
type EngineVersion struct {
	Engine  string  `json:"engine"`
	Version string  `json:"version"`
	Verdict Verdict `json:"verdict,omitempty"`
}

// ScanRequest carries caller metadata for direct-byte or path-pointer scan inputs.
type ScanRequest struct {
	Tenant    string `json:"tenant"`
	InputName string `json:"input_name,omitempty"`
	Path      string `json:"path,omitempty"`
}

// ScanResult is the structured findings response returned across CLI, gRPC, REST, and Web.
type ScanResult struct {
	ScanID            string            `json:"scan_id"`
	Timestamp         string            `json:"timestamp"`
	Tenant            string            `json:"tenant"`
	InputName         string            `json:"input_name"`
	FileType          FileType          `json:"file_type"`
	SizeBytes         int64             `json:"size_bytes"`
	OriginalSHA256    string            `json:"original_sha256"`
	DeliveredSHA256   string            `json:"delivered_sha256"`
	Verdict           Verdict           `json:"verdict"`
	Reason            Reason            `json:"reason"`
	ThreatRule        string            `json:"threat_rule"`
	EngineVersions    []EngineVersion   `json:"engine_versions"`
	SignatureVersions []string          `json:"signature_versions"`
	StorageRef        string            `json:"storage_ref"`
	QuarantineRef     string            `json:"quarantine_ref"`
	Headers           map[string]string `json:"headers"`
	DurationMS        int64             `json:"duration_ms"`
	Detail            string            `json:"detail"`
}

// AuditRecord captures the immutable per-scan audit entry persisted to SQLite WAL and JSONL.
type AuditRecord struct {
	ScanID            string            `json:"scan_id"`
	Timestamp         string            `json:"timestamp"`
	Tenant            string            `json:"tenant"`
	InputName         string            `json:"input_name"`
	FileType          FileType          `json:"file_type"`
	SizeBytes         int64             `json:"size_bytes"`
	OriginalSHA256    string            `json:"original_sha256"`
	DeliveredSHA256   string            `json:"delivered_sha256"`
	Verdict           Verdict           `json:"verdict"`
	Reason            Reason            `json:"reason"`
	ThreatRule        string            `json:"threat_rule"`
	EngineVersions    []EngineVersion   `json:"engine_versions"`
	SignatureVersions []string          `json:"signature_versions"`
	StorageRef        string            `json:"storage_ref"`
	QuarantineRef     string            `json:"quarantine_ref"`
	Headers           map[string]string `json:"headers"`
	DurationMS        int64             `json:"duration_ms"`
	Detail            string            `json:"detail"`
}

// ToAuditRecord converts a ScanResult into its corresponding AuditRecord,
// normalizing Timestamp to UTC RFC3339Nano when empty.
func (s ScanResult) ToAuditRecord(now time.Time) AuditRecord {
	ts := s.Timestamp
	if ts == "" {
		ts = now.UTC().Format(time.RFC3339Nano)
	}
	return AuditRecord{
		ScanID:            s.ScanID,
		Timestamp:         ts,
		Tenant:            s.Tenant,
		InputName:         s.InputName,
		FileType:          s.FileType,
		SizeBytes:         s.SizeBytes,
		OriginalSHA256:    s.OriginalSHA256,
		DeliveredSHA256:   s.DeliveredSHA256,
		Verdict:           s.Verdict,
		Reason:            s.Reason,
		ThreatRule:        s.ThreatRule,
		EngineVersions:    s.EngineVersions,
		SignatureVersions: s.SignatureVersions,
		StorageRef:        s.StorageRef,
		QuarantineRef:     s.QuarantineRef,
		Headers:           s.Headers,
		DurationMS:        s.DurationMS,
		Detail:            s.Detail,
	}
}

// BatchResult aggregates independent per-file findings for a staged path or directory scan.
type BatchResult struct {
	BatchID   string       `json:"batch_id"`
	Timestamp string       `json:"timestamp"`
	Tenant    string       `json:"tenant"`
	Path      string       `json:"path"`
	Total     int          `json:"total"`
	Clean     int          `json:"clean"`
	Blocked   int          `json:"blocked"`
	Infected  int          `json:"infected"`
	Suspect   int          `json:"suspect"`
	Error     int          `json:"error"`
	Results   []ScanResult `json:"results"`
}

// CleanMeta holds safe-delivery metadata persisted alongside a clean object.
type CleanMeta struct {
	ContentType string            `json:"content_type,omitempty"`
	Filename    string            `json:"filename,omitempty"`
	SHA256      string            `json:"sha256,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// CleanObjectInfo describes a stored clean object returned by clean object listing.
type CleanObjectInfo struct {
	Key       string    `json:"key"`
	SizeBytes int64     `json:"size_bytes"`
	Meta      CleanMeta `json:"meta"`
}

// IncidentRecord captures a security incident created when a stored clean object
// matches a new signature or rule during re-scanning and is moved to quarantine.
type IncidentRecord struct {
	IncidentID     string  `json:"incident_id"`
	Timestamp      string  `json:"timestamp"`
	Tenant         string  `json:"tenant"`
	StorageRef     string  `json:"storage_ref"`
	QuarantineRef  string  `json:"quarantine_ref"`
	OriginalSHA256 string  `json:"original_sha256"`
	PrevSigVersion string  `json:"prev_sig_version"`
	NewSigVersion  string  `json:"new_sig_version"`
	Verdict        Verdict `json:"verdict"`
	Reason         Reason  `json:"reason"`
	ThreatRule     string  `json:"threat_rule"`
	Detail         string  `json:"detail"`
}

// RescanSummary aggregates the outcome of a stored-clean re-scan pass.
type RescanSummary struct {
	RescanID    string           `json:"rescan_id"`
	Timestamp   string           `json:"timestamp"`
	Prefix      string           `json:"prefix"`
	Tenant      string           `json:"tenant"`
	SigVersions []string         `json:"sig_versions"`
	Scanned     int              `json:"scanned"`
	Clean       int              `json:"clean"`
	LateHits    int              `json:"late_hits"`
	Errors      int              `json:"errors"`
	Incidents   []IncidentRecord `json:"incidents"`
}

// SandboxJobStatus represents the lifecycle state of an asynchronous sandbox detonation job.
type SandboxJobStatus string

const (
	SandboxJobStatusPending   SandboxJobStatus = "pending"
	SandboxJobStatusRunning   SandboxJobStatus = "running"
	SandboxJobStatusClean     SandboxJobStatus = "clean"
	SandboxJobStatusMalicious SandboxJobStatus = "malicious"
	SandboxJobStatusBlocked   SandboxJobStatus = "blocked"
	SandboxJobStatusError     SandboxJobStatus = "error"
)

var validSandboxJobStatuses = map[SandboxJobStatus]struct{}{
	SandboxJobStatusPending:   {},
	SandboxJobStatusRunning:   {},
	SandboxJobStatusClean:     {},
	SandboxJobStatusMalicious: {},
	SandboxJobStatusBlocked:   {},
	SandboxJobStatusError:     {},
}

// AllSandboxJobStatuses returns the canonical ordered list of all six SandboxJobStatus values.
func AllSandboxJobStatuses() []SandboxJobStatus {
	return []SandboxJobStatus{
		SandboxJobStatusPending,
		SandboxJobStatusRunning,
		SandboxJobStatusClean,
		SandboxJobStatusMalicious,
		SandboxJobStatusBlocked,
		SandboxJobStatusError,
	}
}

// IsValid reports whether s is one of the six canonical SandboxJobStatus values.
func (s SandboxJobStatus) IsValid() bool {
	_, ok := validSandboxJobStatuses[s]
	return ok
}

// IsTerminal reports whether s is a completed sandbox job disposition.
func (s SandboxJobStatus) IsTerminal() bool {
	return s == SandboxJobStatusClean ||
		s == SandboxJobStatusMalicious ||
		s == SandboxJobStatusBlocked ||
		s == SandboxJobStatusError
}

// SandboxJob tracks a held SUSPECT upload queued for asynchronous background
// sandbox detonation inside encrypted quarantine until cleared or rejected.
type SandboxJob struct {
	JobID           string           `json:"job_id"`
	ScanID          string           `json:"scan_id"`
	Tenant          string           `json:"tenant"`
	InputName       string           `json:"input_name"`
	FileType        FileType         `json:"file_type"`
	QuarantineRef   string           `json:"quarantine_ref"`
	StorageRef      string           `json:"storage_ref"`
	OriginalSHA256  string           `json:"original_sha256"`
	DeliveredSHA256 string           `json:"delivered_sha256"`
	Status          SandboxJobStatus `json:"status"`
	Verdict         Verdict          `json:"verdict"`
	Reason          Reason           `json:"reason"`
	ThreatRule      string           `json:"threat_rule"`
	Detail          string           `json:"detail"`
	CreatedAt       string           `json:"created_at"`
	UpdatedAt       string           `json:"updated_at"`
	CompletedAt     string           `json:"completed_at"`
}
