package lab_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gateway/internal/lab"
	"gateway/internal/model"
)

// Split literals keep static source greps free of vendor tokens while enforcing the cloud-agnostic rule.
var forbiddenVendorPattern = regexp.MustCompile(
	`(?i)\b(` +
		`o` + `ci|` +
		`ora` + `cle|` +
		`a` + `ws|` +
		`van` + `guard|` +
		`cm` + `mc` +
		`)\b`,
)

func TestManifestValidationAndDefaults(t *testing.T) {
	wantBuckets := []lab.CohortBucket{
		lab.CohortDay0,
		lab.CohortDay1,
		lab.CohortDay7,
		lab.CohortDay30,
		lab.CohortClean,
	}
	gotBuckets := lab.AllCohortBuckets()
	if len(gotBuckets) != len(wantBuckets) {
		t.Fatalf("AllCohortBuckets() len = %d, want %d", len(gotBuckets), len(wantBuckets))
	}
	for i, b := range wantBuckets {
		if gotBuckets[i] != b {
			t.Errorf("AllCohortBuckets()[%d] = %q, want %q", i, gotBuckets[i], b)
		}
		if !b.IsValid() {
			t.Errorf("bucket %q.IsValid() = false, want true", b)
		}
	}
	for _, invalid := range []lab.CohortBucket{"", "day2", "DAY0", "unknown"} {
		if invalid.IsValid() {
			t.Errorf("invalid bucket %q.IsValid() = true, want false", invalid)
		}
	}

	upperHex := strings.Repeat("A", 64)
	manifestJSON := `{
		"manifest_version": "1.0",
		"lab_id": "lab-2026-q4-smoke",
		"samples": [
			{"id": "s-0", "rel_path": "day0/sample-0.pdf", "cohort": "day0", "expected_verdict": "INFECTED", "expected_family": "Test.PDF.A", "sha256": "` + upperHex + `"},
			{"id": "s-1", "rel_path": "day1/sample-1.docx", "cohort": "day1", "expected_verdict": "BLOCKED", "expected_family": "Policy.Macros"},
			{"id": "s-7", "rel_path": "day7/sample-7.html", "cohort": "day7", "expected_verdict": "INFECTED"},
			{"id": "s-30", "rel_path": "day30/sample-30.png", "cohort": "day30", "expected_verdict": "SUSPECT"},
			{"id": "s-clean", "rel_path": "clean/doc-1.pdf", "cohort": "clean", "expected_verdict": "CLEAN"}
		]
	}`

	manifest, err := lab.LoadManifest(strings.NewReader(manifestJSON))
	if err != nil {
		t.Fatalf("LoadManifest(valid) returned unexpected error: %v", err)
	}
	if manifest.ManifestVersion != "1.0" || manifest.LabID != "lab-2026-q4-smoke" {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	if len(manifest.Samples) != 5 {
		t.Fatalf("len(Samples) = %d, want 5", len(manifest.Samples))
	}
	if manifest.Samples[0].SHA256 != strings.ToLower(upperHex) {
		t.Errorf("SHA256 = %q, want lowercase %q", manifest.Samples[0].SHA256, strings.ToLower(upperHex))
	}
	if manifest.Samples[1].ExpectedVerdict != model.VerdictBlocked || manifest.Samples[4].Cohort != lab.CohortClean {
		t.Errorf("unexpected parsed sample fields: s1=%+v s4=%+v", manifest.Samples[1], manifest.Samples[4])
	}

	matrix := lab.DefaultParityMatrix()
	if len(matrix) != 16 {
		t.Fatalf("DefaultParityMatrix() len = %d, want 16", len(matrix))
	}
	seenIDs := make(map[string]bool, len(matrix))
	statusCounts := make(map[lab.ParityStatus]int)
	for _, item := range matrix {
		if item.FeatureID == "" || item.Name == "" || item.Area == "" || item.Detail == "" {
			t.Errorf("parity item has empty field: %+v", item)
		}
		if !item.Status.IsValid() {
			t.Errorf("parity item %s has invalid status %q", item.FeatureID, item.Status)
		}
		if seenIDs[item.FeatureID] {
			t.Errorf("duplicate FeatureID %q", item.FeatureID)
		}
		seenIDs[item.FeatureID] = true
		statusCounts[item.Status]++
	}
	if statusCounts[lab.ParityImplemented] != 11 ||
		statusCounts[lab.ParityPartial] != 2 ||
		statusCounts[lab.ParityPlanned] != 2 ||
		statusCounts[lab.ParityDeferred] != 1 {
		t.Errorf("unexpected parity status counts: %+v", statusCounts)
	}

	report := lab.LabReport{
		ReportID:      "rep-1",
		LabID:         manifest.LabID,
		GeneratedAt:   "2026-11-17T07:00:00Z",
		Mode:          "area3_single_engine_baseline",
		EngineVersion: "clamd 1.5.4",
		SigVersion:    "daily:27450",
		TotalSamples:  5,
		Cohorts: []lab.CohortStats{
			{
				Cohort:            lab.CohortDay0,
				Total:             1,
				Infected:          1,
				DetectedRate:      1.0,
				NeutralizedRate:   1.0,
				FalsePositiveRate: 0.0,
			},
		},
		LatencyMS: lab.LatencyStats{
			MinMS:  2,
			P50MS:  4,
			P95MS:  9,
			MaxMS:  9,
			MeanMS: 5.0,
		},
		ParityMatrix:    matrix,
		Area4TargetsMet: false,
		Results: []lab.SampleResult{
			{
				SampleID:        "s-0",
				RelPath:         "day0/sample-0.pdf",
				Cohort:          lab.CohortDay0,
				ExpectedVerdict: model.VerdictInfected,
				ActualVerdict:   model.VerdictInfected,
				Reason:          model.ReasonMalware,
				DurationMS:      4,
			},
		},
		Notes: []string{"Area 3 baseline"},
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal LabReport: %v", err)
	}
	rawJSON := string(encoded)
	for _, wantKey := range []string{
		`"report_id"`,
		`"generated_at"`,
		`"mode"`,
		`"engine_version"`,
		`"sig_version"`,
		`"cohorts"`,
		`"latency_ms"`,
		`"parity_matrix"`,
		`"area4_targets_met"`,
		`"detected_rate"`,
		`"neutralized_rate"`,
		`"false_positive_rate"`,
		`"notes"`,
	} {
		if !strings.Contains(rawJSON, wantKey) {
			t.Errorf("marshaled LabReport missing JSON key %s", wantKey)
		}
	}

	schemaPath := filepath.Join("..", "..", "docs", "schema", "lab-report-schema.md")
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read %s: %v", schemaPath, err)
	}
	schemaText := string(schemaBytes)
	for _, requiredToken := range []string{
		"manifest_version",
		"lab_id",
		"samples",
		"report_id",
		"generated_at",
		"mode",
		"engine_version",
		"sig_version",
		"cohorts",
		"latency_ms",
		"parity_matrix",
		"area4_targets_met",
		"notes",
		"day0",
		"day1",
		"day7",
		"day30",
		"clean",
		"detected_rate",
		"neutralized_rate",
		"false_positive_rate",
		"16-feature",
	} {
		if !strings.Contains(schemaText, requiredToken) {
			t.Errorf("schema doc %s missing required token %q", schemaPath, requiredToken)
		}
	}

	for _, inspectedPath := range []string{schemaPath, "model.go"} {
		content, err := os.ReadFile(inspectedPath)
		if err != nil {
			t.Fatalf("read %s: %v", inspectedPath, err)
		}
		if match := forbiddenVendorPattern.FindString(string(content)); match != "" {
			t.Errorf("%s contains forbidden vendor keyword %q", inspectedPath, match)
		}
	}
}

func TestLoadManifestRejectsUnsafeInputs(t *testing.T) {
	if _, err := lab.LoadManifest(nil); err == nil {
		t.Fatal("LoadManifest(nil) succeeded, want error")
	}

	validSHA := strings.Repeat("a", 64)
	makeManifest := func(samplesJSON string) string {
		return `{"manifest_version":"1.0","lab_id":"lab-neg","samples":` + samplesJSON + `}`
	}

	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "invalid json syntax",
			input: `{"manifest_version":`,
		},
		{
			name:  "trailing json garbage",
			input: makeManifest(`[{"id":"s1","rel_path":"clean/a.pdf","cohort":"clean","expected_verdict":"CLEAN"}]`) + `{"extra":true}`,
		},
		{
			name:  "missing manifest_version",
			input: `{"manifest_version":"  ","lab_id":"lab-neg","samples":[{"id":"s1","rel_path":"clean/a.pdf","cohort":"clean","expected_verdict":"CLEAN"}]}`,
		},
		{
			name:  "missing lab_id",
			input: `{"manifest_version":"1.0","lab_id":"","samples":[{"id":"s1","rel_path":"clean/a.pdf","cohort":"clean","expected_verdict":"CLEAN"}]}`,
		},
		{
			name:  "empty samples list",
			input: makeManifest(`[]`),
		},
		{
			name:  "empty sample id",
			input: makeManifest(`[{"id":"   ","rel_path":"clean/a.pdf","cohort":"clean","expected_verdict":"CLEAN"}]`),
		},
		{
			name:  "duplicate sample id",
			input: makeManifest(`[{"id":"dup","rel_path":"clean/a.pdf","cohort":"clean","expected_verdict":"CLEAN"},{"id":"dup","rel_path":"clean/b.pdf","cohort":"clean","expected_verdict":"CLEAN"}]`),
		},
		{
			name:  "empty rel_path",
			input: makeManifest(`[{"id":"s1","rel_path":"","cohort":"clean","expected_verdict":"CLEAN"}]`),
		},
		{
			name:  "absolute posix path",
			input: makeManifest(`[{"id":"s1","rel_path":"/etc/passwd","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "drive prefix path",
			input: makeManifest(`[{"id":"s1","rel_path":"C:/samples/a.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "parent directory traversal prefix",
			input: makeManifest(`[{"id":"s1","rel_path":"../outside.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "nested parent traversal",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/../../outside.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "dot segment",
			input: makeManifest(`[{"id":"s1","rel_path":"./day0/a.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "empty path segment",
			input: makeManifest(`[{"id":"s1","rel_path":"day0//a.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "backslash separator",
			input: makeManifest(`[{"id":"s1","rel_path":"day0\\a.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "nul byte in rel_path",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a\u0000.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "url encoded traversal",
			input: makeManifest(`[{"id":"s1","rel_path":"%2e%2e/outside.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "url encoded uppercase traversal",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/%2E%2E/outside.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "double encoded traversal",
			input: makeManifest(`[{"id":"s1","rel_path":"%252e%252e/outside.pdf","cohort":"day0","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "unknown cohort bucket",
			input: makeManifest(`[{"id":"s1","rel_path":"day2/a.pdf","cohort":"day2","expected_verdict":"INFECTED"}]`),
		},
		{
			name:  "empty expected_verdict",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a.pdf","cohort":"day0","expected_verdict":""}]`),
		},
		{
			name:  "invalid expected_verdict",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a.pdf","cohort":"day0","expected_verdict":"ALLOW"}]`),
		},
		{
			name:  "malformed sha256 too short",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a.pdf","cohort":"day0","expected_verdict":"INFECTED","sha256":"abcd"}]`),
		},
		{
			name:  "malformed sha256 non hex",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a.pdf","cohort":"day0","expected_verdict":"INFECTED","sha256":"` + validSHA[:63] + `g"}]`),
		},
		{
			name:  "malformed sha256 whitespace",
			input: makeManifest(`[{"id":"s1","rel_path":"day0/a.pdf","cohort":"day0","expected_verdict":"INFECTED","sha256":"   "}]`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := lab.LoadManifest(strings.NewReader(tc.input)); err == nil {
				t.Fatalf("LoadManifest(%s) unexpectedly succeeded: %+v", tc.name, got)
			}
		})
	}
}
