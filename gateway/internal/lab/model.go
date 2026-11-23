// Package lab defines isolated detection lab manifest schemas, cohort evaluation
// metrics, and 16-feature commercial parity report models.
package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"gateway/internal/model"
)

const (
	// MaxManifestBytes bounds decoded lab manifest JSON payloads to 16 MiB.
	MaxManifestBytes = 16 << 20

	// EvalModeBaseline identifies single-engine Area 3 baseline lab evaluations.
	EvalModeBaseline = "area3_single_engine_baseline"
	// EvalModeDualEngine identifies dual-engine Area 4 lab evaluations.
	EvalModeDualEngine = "area4_dual_engine"
	// EvalModeArea5CDR identifies dual-engine Area 5 CDR and background sandbox lab evaluations.
	EvalModeArea5CDR = "area5_cdr_sandbox"

	featureIDF12      = "F-12"
	featureIDF13      = "F-13"
	sha256HexLength   = 64
	currentDirSegment = "."
	parentDirSegment  = ".."
	asciiSpaceMin     = 0x20
	asciiDEL          = 0x7f
)

var encodedTraversalTokens = []string{
	"%2e",
	"%2f",
	"%5c",
	"%00",
	"%25",
}

// CohortBucket identifies an evaluation cohort bucket for aged malware or clean baselines.
type CohortBucket string

const (
	CohortDay0  CohortBucket = "day0"
	CohortDay1  CohortBucket = "day1"
	CohortDay7  CohortBucket = "day7"
	CohortDay30 CohortBucket = "day30"
	CohortClean CohortBucket = "clean"
)

var validCohortBuckets = map[CohortBucket]struct{}{
	CohortDay0:  {},
	CohortDay1:  {},
	CohortDay7:  {},
	CohortDay30: {},
	CohortClean: {},
}

// AllCohortBuckets returns the canonical ordered slice of the five CohortBucket values.
func AllCohortBuckets() []CohortBucket {
	return []CohortBucket{
		CohortDay0,
		CohortDay1,
		CohortDay7,
		CohortDay30,
		CohortClean,
	}
}

// IsValid reports whether c is one of the five canonical CohortBucket values.
func (c CohortBucket) IsValid() bool {
	_, ok := validCohortBuckets[c]
	return ok
}

// ParityStatus classifies implementation readiness for a commercial parity feature.
type ParityStatus string

const (
	ParityImplemented ParityStatus = "implemented"
	ParityPartial     ParityStatus = "partial"
	ParityPlanned     ParityStatus = "planned"
	ParityDeferred    ParityStatus = "deferred"
)

var validParityStatuses = map[ParityStatus]struct{}{
	ParityImplemented: {},
	ParityPartial:     {},
	ParityPlanned:     {},
	ParityDeferred:    {},
}

// IsValid reports whether s is one of the canonical ParityStatus values.
func (s ParityStatus) IsValid() bool {
	_, ok := validParityStatuses[s]
	return ok
}

// Sample describes one labeled evaluation artifact confined beneath LabDir.
type Sample struct {
	ID              string        `json:"id"`
	RelPath         string        `json:"rel_path"`
	Cohort          CohortBucket  `json:"cohort"`
	ExpectedVerdict model.Verdict `json:"expected_verdict"`
	ExpectedFamily  string        `json:"expected_family,omitempty"`
	SHA256          string        `json:"sha256,omitempty"`
}

// Manifest defines the input corpus for an isolated quarterly lab evaluation run.
type Manifest struct {
	ManifestVersion string   `json:"manifest_version"`
	LabID           string   `json:"lab_id"`
	Samples         []Sample `json:"samples"`
}

// CohortStats aggregates verdict counts and normalized [0.0, 1.0] rates for one cohort.
type CohortStats struct {
	Cohort            CohortBucket `json:"cohort"`
	Total             int          `json:"total"`
	Clean             int          `json:"clean"`
	Blocked           int          `json:"blocked"`
	Infected          int          `json:"infected"`
	Suspect           int          `json:"suspect"`
	Errors            int          `json:"errors"`
	DetectedRate      float64      `json:"detected_rate"`
	NeutralizedRate   float64      `json:"neutralized_rate"`
	FalsePositiveRate float64      `json:"false_positive_rate"`
}

// LatencyStats summarizes per-sample scan durations in milliseconds.
type LatencyStats struct {
	MinMS  int64   `json:"min_ms"`
	P50MS  int64   `json:"p50_ms"`
	P95MS  int64   `json:"p95_ms"`
	MaxMS  int64   `json:"max_ms"`
	MeanMS float64 `json:"mean_ms"`
}

// FeatureParityItem records the status of one feature in the 16-feature parity matrix.
type FeatureParityItem struct {
	FeatureID string       `json:"feature_id"`
	Name      string       `json:"name"`
	Area      string       `json:"area"`
	Status    ParityStatus `json:"status"`
	Detail    string       `json:"detail"`
}

// SampleResult records the scan outcome for a single manifest sample.
type SampleResult struct {
	SampleID        string        `json:"sample_id"`
	RelPath         string        `json:"rel_path"`
	Cohort          CohortBucket  `json:"cohort"`
	ExpectedVerdict model.Verdict `json:"expected_verdict"`
	ActualVerdict   model.Verdict `json:"actual_verdict"`
	Reason          model.Reason  `json:"reason"`
	ThreatRule      string        `json:"threat_rule,omitempty"`
	OriginalSHA256  string        `json:"original_sha256,omitempty"`
	DurationMS      int64         `json:"duration_ms"`
	ErrorDetail     string        `json:"error_detail,omitempty"`
}

// LabReport holds the full quarterly isolated-lab evaluation output.
type LabReport struct {
	ReportID        string              `json:"report_id"`
	LabID           string              `json:"lab_id"`
	GeneratedAt     string              `json:"generated_at"`
	Mode            string              `json:"mode"`
	EngineVersion   string              `json:"engine_version"`
	SigVersion      string              `json:"sig_version"`
	TotalSamples    int                 `json:"total_samples"`
	Cohorts         []CohortStats       `json:"cohorts"`
	LatencyMS       LatencyStats        `json:"latency_ms"`
	ParityMatrix    []FeatureParityItem `json:"parity_matrix"`
	Area4TargetsMet bool                `json:"area4_targets_met"`
	Results         []SampleResult      `json:"results,omitempty"`
	Notes           []string            `json:"notes,omitempty"`
}

// DefaultParityMatrix returns a fresh copy of the canonical 16-feature commercial
// parity baseline covering Areas 1 through 3 alongside planned Area 4/5 slots.
func DefaultParityMatrix() []FeatureParityItem {
	return []FeatureParityItem{
		{
			FeatureID: "F-01",
			Name:      "Detects known malware",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Primary signature scanning via unmodified clamd over Unix socket",
		},
		{
			FeatureID: "F-02",
			Name:      "Scan API for uploads",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "CLI, gRPC, REST, and Web interfaces backed by shared scanner pipeline",
		},
		{
			FeatureID: "F-03",
			Name:      "Runs inside protected boundary",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Zero file content or metadata leaves the boundary during scanning",
		},
		{
			FeatureID: "F-04",
			Name:      "Opens archives and document containers",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Bounded container inspection for DOCX/ZIP XML and nested streams",
		},
		{
			FeatureID: "F-05",
			Name:      "Policy blocks: macros, scripts, locked files, oversize",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Fail-closed refusal for macros, PDF/DOCX active content, encrypted, and oversize inputs",
		},
		{
			FeatureID: "F-06",
			Name:      "Checks the real file type",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Content-verified 6-type allowlist (PDF, DOCX, HTML, Markdown, JPEG, PNG)",
		},
		{
			FeatureID: "F-07",
			Name:      "Audit log with a reason for each block",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Immutable SQLite WAL and JSONL audit log with dual SHA-256 and mapped reason",
		},
		{
			FeatureID: "F-08",
			Name:      "Health and signature-age monitoring",
			Area:      "Area 1",
			Status:    ParityImplemented,
			Detail:    "Runtime zVERSION freshness check with 24h warn, 48h critical, and >7d block",
		},
		{
			FeatureID: "F-09",
			Name:      "Private or offline updates",
			Area:      "Area 2",
			Status:    ParityImplemented,
			Detail:    "Internal mirror sync with signed .sign verification and freshness alerts",
		},
		{
			FeatureID: "F-10",
			Name:      "Several scanning engines",
			Area:      "Area 4",
			Status:    ParityPlanned,
			Detail:    "Pluggable ScannerEngine interface ready; second commercial engine scheduled for Area 4",
		},
		{
			FeatureID: "F-11",
			Name:      "Detection beyond signatures (ML, behavior rules)",
			Area:      "Area 4",
			Status:    ParityPartial,
			Detail:    "Area 3 baseline includes static heuristics and structural checks; ML and behavioral analysis arrive in Area 4/5",
		},
		{
			FeatureID: "F-12",
			Name:      "File rebuilding (CDR): deliver a cleaned copy",
			Area:      "Area 5",
			Status:    ParityPartial,
			Detail:    "JPEG/PNG re-encoding implemented in Area 1; PDF/DOCX CDR scheduled for Area 5",
		},
		{
			FeatureID: "F-13",
			Name:      "Sandbox: open file in safe machine and watch it",
			Area:      "Area 5",
			Status:    ParityPlanned,
			Detail:    "Self-hosted background detonation sandbox for SUSPECT files scheduled for Area 5",
		},
		{
			FeatureID: "F-14",
			Name:      "Re-scan of stored files after updates",
			Area:      "Area 2",
			Status:    ParityImplemented,
			Detail:    "Stored-clean RescanClean pass, late-hit quarantine incidents, and .fp allowlisting",
		},
		{
			FeatureID: "F-15",
			Name:      "Compliance and benchmark evidence",
			Area:      "Area 2 / Area 3",
			Status:    ParityImplemented,
			Detail:    "7-day patch runbook, canary verification, audit trail, and quarterly isolated lab baseline",
		},
		{
			FeatureID: "F-16",
			Name:      "Sensitive-data check (DLP)",
			Area:      "Out of scope (v1)",
			Status:    ParityDeferred,
			Detail:    "Deferred from v1 scope per operator decision",
		},
	}
}

// ParityMatrixForMode returns a fresh copy of the 16-feature commercial parity
// matrix for either single-engine baseline (Area 3: 11/16) or dual-engine
// evaluation (Area 4: 13/16, promoting F-10 and F-11 to implemented).
func ParityMatrixForMode(dualEngine bool) []FeatureParityItem {
	matrix := DefaultParityMatrix()
	if !dualEngine {
		return matrix
	}
	for i := range matrix {
		switch matrix[i].FeatureID {
		case "F-10":
			matrix[i].Status = ParityImplemented
			matrix[i].Detail = "MultiEngine fans out scans concurrently across primary clamd and secondary ScannerEngine sidecar with fail-closed verdict precedence"
		case "F-11":
			matrix[i].Status = ParityImplemented
			matrix[i].Detail = "Area 4 pairs primary signatures/heuristics with secondary Engine 2 ML and behavioral detection"
		}
	}
	return matrix
}

// ParityMatrixForArea5 returns a fresh copy of the 16-feature commercial parity
// matrix for Area 5 evaluations (15/16 implemented = 93.75%, promoting F-12 and
// F-13 to implemented while leaving F-16 deferred).
func ParityMatrixForArea5() []FeatureParityItem {
	matrix := ParityMatrixForMode(true)
	for i := range matrix {
		switch matrix[i].FeatureID {
		case featureIDF12:
			matrix[i].Status = ParityImplemented
			matrix[i].Detail = "Pure-Go PDF/DOCX CDR rebuilds active documents into clean copies with originals quarantined, alongside JPEG/PNG re-encoding"
		case featureIDF13:
			matrix[i].Status = ParityImplemented
			matrix[i].Detail = "Self-hosted background sandbox worker quarantines and detonates SUSPECT files asynchronously without blocking live uploads"
		}
	}
	return matrix
}

// LoadManifest reads, decodes, and fail-closed validates a lab evaluation manifest.
func LoadManifest(r io.Reader) (Manifest, error) {
	if r == nil {
		return Manifest{}, errors.New("load manifest: nil reader")
	}

	limited := io.LimitReader(r, MaxManifestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Manifest{}, fmt.Errorf("load manifest: read input: %w", err)
	}
	if len(raw) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("load manifest: input exceeds max size of %d bytes", MaxManifestBytes)
	}

	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("load manifest: decode json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Manifest{}, errors.New("load manifest: unexpected trailing JSON data")
	}

	if err := validateManifestHeader(&m); err != nil {
		return Manifest{}, err
	}

	seenIDs := make(map[string]struct{}, len(m.Samples))
	for i := range m.Samples {
		if err := validateAndNormalizeSample(i, &m.Samples[i], seenIDs); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}

func validateManifestHeader(m *Manifest) error {
	m.ManifestVersion = strings.TrimSpace(m.ManifestVersion)
	if m.ManifestVersion == "" {
		return errors.New("load manifest: manifest_version is required")
	}
	m.LabID = strings.TrimSpace(m.LabID)
	if m.LabID == "" {
		return errors.New("load manifest: lab_id is required")
	}
	if len(m.Samples) == 0 {
		return errors.New("load manifest: samples must be non-empty")
	}
	return nil
}

func validateAndNormalizeSample(index int, s *Sample, seenIDs map[string]struct{}) error {
	if strings.TrimSpace(s.ID) == "" || hasControlRune(s.ID) {
		return fmt.Errorf("load manifest: sample[%d] invalid empty or control id %q", index, s.ID)
	}
	if _, dup := seenIDs[s.ID]; dup {
		return fmt.Errorf("load manifest: sample[%d] duplicate id %q", index, s.ID)
	}
	seenIDs[s.ID] = struct{}{}

	if err := validateManifestRelPath(s.RelPath); err != nil {
		return fmt.Errorf("load manifest: sample[%d] id %q rel_path %q: %w", index, s.ID, s.RelPath, err)
	}
	if !s.Cohort.IsValid() {
		return fmt.Errorf("load manifest: sample[%d] id %q invalid cohort %q", index, s.ID, s.Cohort)
	}
	if !s.ExpectedVerdict.IsValid() {
		return fmt.Errorf("load manifest: sample[%d] id %q invalid expected_verdict %q", index, s.ID, s.ExpectedVerdict)
	}
	if s.SHA256 != "" {
		normalized, err := normalizeSHA256Hex(s.SHA256)
		if err != nil {
			return fmt.Errorf("load manifest: sample[%d] id %q invalid sha256: %w", index, s.ID, err)
		}
		s.SHA256 = normalized
	}
	return nil
}

func validateManifestRelPath(rel string) error {
	if strings.TrimSpace(rel) == "" {
		return errors.New("path is empty")
	}
	if hasControlRune(rel) {
		return errors.New("path contains NUL or control character")
	}
	if strings.ContainsRune(rel, '\\') {
		return errors.New("backslash is not permitted")
	}
	if hasEncodedTraversal(rel) {
		return errors.New("encoded traversal sequence is not permitted")
	}
	if err := checkPlainRelSegments(rel); err != nil {
		return err
	}
	if unescaped, err := url.PathUnescape(rel); err == nil && unescaped != rel {
		if hasControlRune(unescaped) || strings.ContainsRune(unescaped, '\\') {
			return errors.New("unescaped path contains unsafe character")
		}
		if err := checkPlainRelSegments(unescaped); err != nil {
			return fmt.Errorf("unescaped path: %w", err)
		}
	}
	return nil
}

func checkPlainRelSegments(rel string) error {
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || hasDrivePrefix(rel) {
		return errors.New("absolute paths are not permitted")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == currentDirSegment || seg == parentDirSegment {
			return fmt.Errorf("unsafe path segment %q", seg)
		}
	}
	return nil
}

func hasEncodedTraversal(rel string) bool {
	lower := strings.ToLower(rel)
	for _, tok := range encodedTraversalTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func hasDrivePrefix(rel string) bool {
	if len(rel) < 2 || rel[1] != ':' {
		return false
	}
	c := rel[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < asciiSpaceMin || r == asciiDEL {
			return true
		}
	}
	return false
}

func normalizeSHA256Hex(raw string) (string, error) {
	if len(raw) != sha256HexLength {
		return "", fmt.Errorf("must be %d hex characters, got %d", sha256HexLength, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return "", fmt.Errorf("non-hex character at index %d", i)
		}
	}
	return strings.ToLower(raw), nil
}
