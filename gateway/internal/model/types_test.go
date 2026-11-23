package model_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gateway/internal/model"
)

func TestVerdictAllowList(t *testing.T) {
	expected := []model.Verdict{
		model.VerdictClean,
		model.VerdictBlocked,
		model.VerdictInfected,
		model.VerdictSuspect,
		model.VerdictError,
	}
	wantStrings := map[model.Verdict]string{
		model.VerdictClean:    "CLEAN",
		model.VerdictBlocked:  "BLOCKED",
		model.VerdictInfected: "INFECTED",
		model.VerdictSuspect:  "SUSPECT",
		model.VerdictError:    "ERROR",
	}

	got := model.AllVerdicts()
	if len(got) != len(expected) {
		t.Fatalf("AllVerdicts() len = %d, want %d", len(got), len(expected))
	}

	seen := make(map[model.Verdict]bool, len(got))
	for _, v := range got {
		if string(v) != wantStrings[v] {
			t.Errorf("verdict %q != expected string %q", v, wantStrings[v])
		}
		if !v.IsValid() {
			t.Errorf("verdict %q.IsValid() = false, want true", v)
		}
		wantRelease := v == model.VerdictClean
		if v.MayReleaseClean() != wantRelease {
			t.Errorf("verdict %q.MayReleaseClean() = %v, want %v", v, v.MayReleaseClean(), wantRelease)
		}
		seen[v] = true
	}
	for _, v := range expected {
		if !seen[v] {
			t.Errorf("missing verdict %q in AllVerdicts()", v)
		}
	}

	invalidCases := []model.Verdict{"", "clean", "OK", "ALLOW", "QUARANTINED"}
	for _, bad := range invalidCases {
		if bad.IsValid() {
			t.Errorf("invalid verdict %q.IsValid() = true, want false", bad)
		}
		if bad.MayReleaseClean() {
			t.Errorf("invalid verdict %q.MayReleaseClean() = true, want false (fail-closed)", bad)
		}
	}
}

func TestNonCleanReasons(t *testing.T) {
	wantReasons := []model.Reason{
		model.ReasonMalware,
		model.ReasonMacros,
		model.ReasonActiveContent,
		model.ReasonEncrypted,
		model.ReasonOversize,
		model.ReasonWrongType,
		model.ReasonStaleSignatures,
		model.ReasonPathRejected,
		model.ReasonUnrebuildable,
		model.ReasonScannerError,
	}
	wantReasonStrings := []string{
		"malware",
		"macros",
		"active_content",
		"encrypted",
		"oversize",
		"wrong_type",
		"stale_signatures",
		"path_rejected",
		"unrebuildable",
		"scanner_error",
	}

	gotReasons := model.NonCleanReasons()
	if len(gotReasons) != 10 {
		t.Fatalf("NonCleanReasons() len = %d, want 10", len(gotReasons))
	}

	seenReasons := make(map[model.Reason]bool, len(gotReasons))
	for i, r := range gotReasons {
		if r != wantReasons[i] {
			t.Errorf("NonCleanReasons()[%d] = %q, want %q", i, r, wantReasons[i])
		}
		if string(r) != wantReasonStrings[i] {
			t.Errorf("NonCleanReasons()[%d] string = %q, want %q", i, string(r), wantReasonStrings[i])
		}
		if !r.IsValid() {
			t.Errorf("reason %q.IsValid() = false, want true", r)
		}
		if seenReasons[r] {
			t.Errorf("duplicate reason %q", r)
		}
		seenReasons[r] = true
	}

	if model.ReasonMacros == model.ReasonMalware {
		t.Fatalf("ReasonMacros must remain distinct from ReasonMalware")
	}
	if model.ReasonActiveContent == model.ReasonMalware {
		t.Fatalf("ReasonActiveContent must remain distinct from ReasonMalware")
	}
	if !model.ReasonNone.IsValid() {
		t.Errorf("ReasonNone.IsValid() = false, want true")
	}
	if model.Reason("unknown").IsValid() {
		t.Errorf("Reason(\"unknown\").IsValid() = true, want false")
	}
}

func TestAllowedFileTypesAndVerdicts(t *testing.T) {
	wantTypes := []model.FileType{
		model.FileTypePDF,
		model.FileTypeDOCX,
		model.FileTypeHTML,
		model.FileTypeMarkdown,
		model.FileTypeJPEG,
		model.FileTypePNG,
		model.FileTypeXLSX,
		model.FileTypeXLS,
		model.FileTypeDOC,
		model.FileTypePPT,
		model.FileTypePPTX,
		model.FileTypeTXT,
		model.FileTypeXML,
		model.FileTypeSVG,
	}
	wantTypeStrings := []string{
		"pdf", "docx", "html", "markdown", "jpeg", "png",
		"xlsx", "xls", "doc", "ppt", "pptx", "txt", "xml", "svg",
	}

	gotTypes := model.AllowedFileTypes()
	if len(gotTypes) != 14 {
		t.Fatalf("AllowedFileTypes() len = %d, want 14", len(gotTypes))
	}
	seenTypes := make(map[model.FileType]bool, len(gotTypes))
	for i, ft := range gotTypes {
		if ft != wantTypes[i] || string(ft) != wantTypeStrings[i] {
			t.Errorf("AllowedFileTypes()[%d] = %q, want %q", i, ft, wantTypeStrings[i])
		}
		if !ft.IsValid() {
			t.Errorf("FileType %q.IsValid() = false, want true", ft)
		}
		if seenTypes[ft] {
			t.Errorf("duplicate FileType %q in AllowedFileTypes()", ft)
		}
		seenTypes[ft] = true
	}
	for _, disallowed := range []model.FileType{"", "zip", "exe", "rtf", "csv"} {
		if disallowed.IsValid() {
			t.Errorf("disallowed FileType %q.IsValid() = true, want false", disallowed)
		}
	}

	gotVerdicts := model.AllVerdicts()
	if len(gotVerdicts) != 5 {
		t.Fatalf("AllVerdicts() len = %d, want 5", len(gotVerdicts))
	}
	for _, v := range gotVerdicts {
		if !v.IsValid() {
			t.Errorf("verdict %q.IsValid() = false, want true", v)
		}
		if v.MayReleaseClean() != (v == model.VerdictClean) {
			t.Errorf("verdict %q.MayReleaseClean() = %v", v, v.MayReleaseClean())
		}
		wantQuarantine := v == model.VerdictBlocked || v == model.VerdictInfected || v == model.VerdictSuspect
		if v.MayQuarantine() != wantQuarantine {
			t.Errorf("verdict %q.MayQuarantine() = %v, want %v", v, v.MayQuarantine(), wantQuarantine)
		}
	}
}

func TestAuditRecordJSONRoundTrip(t *testing.T) {
	fixedTime := time.Date(2026, 11, 16, 1, 26, 49, 123456789, time.UTC)
	sr := model.ScanResult{
		ScanID:          "scan-20261116-0001",
		Timestamp:       fixedTime.Format(time.RFC3339Nano),
		Tenant:          "acme-contractor-1",
		InputName:       "proposal.docx",
		FileType:        model.FileTypeDOCX,
		SizeBytes:       24576,
		OriginalSHA256:  strings.Repeat("a", 64),
		DeliveredSHA256: "",
		Verdict:         model.VerdictBlocked,
		Reason:          model.ReasonMacros,
		ThreatRule:      "DOCX.vbaProject.bin",
		EngineVersions: []model.EngineVersion{
			{Engine: "clamd", Version: "1.5.4", Verdict: model.VerdictClean},
			{Engine: "docx-inspect", Version: "1.0.0", Verdict: model.VerdictBlocked},
		},
		SignatureVersions: []string{"main:62", "daily:27450", "bytecode:335"},
		StorageRef:        "",
		QuarantineRef:     "quarantine/acme-contractor-1/scan-20261116-0001.enc",
		Headers: map[string]string{
			"X-Content-Type-Options": "nosniff",
		},
		DurationMS: 18,
		Detail:     "refused DOCX carrying vbaProject.bin macros",
	}

	rec := sr.ToAuditRecord(fixedTime)
	if want := model.AuditRecord(sr); !reflect.DeepEqual(rec, want) {
		t.Errorf("audit conversion lost source fields:\n got: %+v\nwant: %+v", rec, want)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("json.Marshal(AuditRecord) failed: %v", err)
	}

	// Verify all required JSON field names are emitted.
	var asMap map[string]any
	if err := json.Unmarshal(raw, &asMap); err != nil {
		t.Fatalf("json.Unmarshal(map) failed: %v", err)
	}
	requiredKeys := []string{
		"scan_id",
		"timestamp",
		"tenant",
		"input_name",
		"file_type",
		"size_bytes",
		"original_sha256",
		"delivered_sha256",
		"verdict",
		"reason",
		"threat_rule",
		"engine_versions",
		"signature_versions",
		"storage_ref",
		"quarantine_ref",
		"headers",
		"duration_ms",
		"detail",
	}
	for _, k := range requiredKeys {
		if _, ok := asMap[k]; !ok {
			t.Errorf("AuditRecord JSON missing key %q", k)
		}
	}

	var decoded model.AuditRecord
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(AuditRecord) failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, rec) {
		t.Errorf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded, rec)
	}

	// Re-encoding changes the delivered hash; an empty or original hash must not pass.
	clean := sr
	clean.Verdict = model.VerdictClean
	clean.Reason = model.ReasonNone
	clean.DeliveredSHA256 = strings.Repeat("b", 64)
	clean.StorageRef = "clean/acme-contractor-1/scan-20261116-0001"
	clean.QuarantineRef = ""
	cleanRaw, err := json.Marshal(clean.ToAuditRecord(fixedTime))
	if err != nil {
		t.Fatalf("json.Marshal(clean AuditRecord) failed: %v", err)
	}
	var cleanDecoded model.AuditRecord
	if err := json.Unmarshal(cleanRaw, &cleanDecoded); err != nil {
		t.Fatalf("json.Unmarshal(clean AuditRecord) failed: %v", err)
	}
	if want := model.AuditRecord(clean); !reflect.DeepEqual(cleanDecoded, want) {
		t.Errorf("clean audit conversion/round-trip lost source fields:\n got: %+v\nwant: %+v", cleanDecoded, want)
	}

	// Verify ToAuditRecord fills empty Timestamp in UTC RFC3339Nano and preserves BatchResult JSON.
	emptyTS := model.ScanResult{ScanID: "scan-empty-ts", Verdict: model.VerdictClean}
	filled := emptyTS.ToAuditRecord(fixedTime.Add(2 * time.Second))
	parsedTS, err := time.Parse(time.RFC3339Nano, filled.Timestamp)
	if err != nil {
		t.Fatalf("auto-populated timestamp %q not valid RFC3339Nano: %v", filled.Timestamp, err)
	}
	if parsedTS.Location() != time.UTC && !strings.HasSuffix(filled.Timestamp, "Z") {
		t.Errorf("timestamp %q not UTC Z format", filled.Timestamp)
	}

	batch := model.BatchResult{
		BatchID:   "batch-1",
		Timestamp: fixedTime.Format(time.RFC3339Nano),
		Tenant:    "acme-contractor-1",
		Path:      "/staged/dir",
		Total:     1,
		Blocked:   1,
		Results:   []model.ScanResult{sr},
	}
	batchRaw, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("json.Marshal(BatchResult) failed: %v", err)
	}
	var batchDecoded model.BatchResult
	if err := json.Unmarshal(batchRaw, &batchDecoded); err != nil {
		t.Fatalf("json.Unmarshal(BatchResult) failed: %v", err)
	}
	if !reflect.DeepEqual(batchDecoded, batch) {
		t.Errorf("BatchResult round-trip mismatch:\n got: %+v\nwant: %+v", batchDecoded, batch)
	}
}

func TestSchemaDocMarkers(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "docs", "schema", "audit-schema.md")
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("failed to read schema specification %s: %v", schemaPath, err)
	}
	content := string(data)

	requiredMarkers := []string{
		"CREATE TABLE IF NOT EXISTS scans",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"scan_id",
		"timestamp",
		"tenant",
		"input_name",
		"file_type",
		"size_bytes",
		"original_sha256",
		"delivered_sha256",
		"verdict",
		"reason",
		"threat_rule",
		"engine_versions_json",
		"signature_versions_json",
		"storage_ref",
		"quarantine_ref",
		"headers_json",
		"duration_ms",
		"detail",
		"idx_scans_timestamp",
		"idx_scans_tenant_timestamp",
		"GATEWAY_DB_DSN",
		"PostgreSQL",
		"JSONL",
	}
	for _, marker := range requiredMarkers {
		if !strings.Contains(content, marker) {
			t.Errorf("audit-schema.md missing required marker %q", marker)
		}
	}

	// Ensure all canonical verdict, non-clean reason, and file_type values appear in the DDL/spec.
	for _, v := range model.AllVerdicts() {
		if !strings.Contains(content, "'"+string(v)+"'") {
			t.Errorf("audit-schema.md missing verdict CHECK value %q", v)
		}
	}
	for _, r := range model.NonCleanReasons() {
		if !strings.Contains(content, "'"+string(r)+"'") {
			t.Errorf("audit-schema.md missing reason CHECK value %q", r)
		}
	}
	for _, ft := range model.AllowedFileTypes() {
		if !strings.Contains(content, "'"+string(ft)+"'") {
			t.Errorf("audit-schema.md missing file_type CHECK value %q", ft)
		}
	}
}
