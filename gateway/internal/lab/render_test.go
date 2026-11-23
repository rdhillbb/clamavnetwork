package lab_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gateway/internal/lab"
	"gateway/internal/model"
)

var externalURLPattern = regexp.MustCompile(`(?i)(https?://|//cdn)`)

func TestRenderHTMLSelfContainedAndEscaped(t *testing.T) {
	report := lab.LabReport{
		ReportID:      "report-20261117T070000Z",
		LabID:         `lab-xss-<script>alert("id")</script>`,
		GeneratedAt:   "2026-11-17T07:00:00Z",
		Mode:          "area3_single_engine_baseline",
		EngineVersion: "clamd 1.5.4",
		SigVersion:    "daily:27600",
		TotalSamples:  5,
		Cohorts: []lab.CohortStats{
			{Cohort: lab.CohortDay0, Total: 2, Blocked: 1, Infected: 1, DetectedRate: 0.50, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay1, Total: 1, Infected: 1, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay7, Total: 1, Infected: 1, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay30, Total: 1, Suspect: 1, DetectedRate: 0.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortClean, Total: 2, Clean: 2, FalsePositiveRate: 0.00},
		},
		LatencyMS: lab.LatencyStats{
			MinMS:  2,
			P50MS:  5,
			P95MS:  18,
			MaxMS:  24,
			MeanMS: 7.40,
		},
		ParityMatrix:    lab.DefaultParityMatrix(),
		Area4TargetsMet: false,
		Results: []lab.SampleResult{
			{
				SampleID:        `sample-<img src=x onerror=alert(1)>`,
				RelPath:         "day0/xss.pdf",
				Cohort:          lab.CohortDay0,
				ExpectedVerdict: model.VerdictInfected,
				ActualVerdict:   model.VerdictInfected,
				Reason:          model.ReasonMalware,
				ThreatRule:      `<b>Test.Rule</b>`,
				DurationMS:      5,
			},
		},
		Notes: []string{
			`Area 3 baseline note <script>alert("note")</script>`,
		},
	}

	raw, err := lab.RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() returned unexpected error: %v", err)
	}
	html := string(raw)

	for _, required := range []string{
		"<!DOCTYPE html>",
		`<html lang="en" data-theme="light">`,
		"<style>",
		`id="theme-toggle"`,
		`<svg class="cohort-chart"`,
		"<rect ",
		"16-Feature Commercial Parity Matrix",
		"Latency Summary (ms)",
		"100.0%",
		"50.0%",
		"7.40",
		"Baseline Only",
		"</html>",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("rendered HTML missing required fragment %q", required)
		}
	}

	for _, bucket := range lab.AllCohortBuckets() {
		if !strings.Contains(html, string(bucket)) {
			t.Errorf("rendered HTML missing cohort bucket %q", bucket)
		}
	}

	for _, item := range lab.DefaultParityMatrix() {
		if !strings.Contains(html, item.FeatureID) {
			t.Errorf("rendered HTML missing parity feature %q", item.FeatureID)
		}
	}

	// Verify untrusted strings are escaped and raw HTML/script payloads do not survive.
	for _, unescaped := range []string{
		`<script>alert("id")</script>`,
		`<script>alert("note")</script>`,
		`<img src=x onerror=alert(1)>`,
		`<b>Test.Rule</b>`,
	} {
		if strings.Contains(html, unescaped) {
			t.Errorf("rendered HTML leaked unescaped payload %q", unescaped)
		}
	}
	for _, escaped := range []string{
		`&lt;script&gt;alert`,
		`&lt;img src=x`,
		`&lt;b&gt;Test.Rule&lt;/b&gt;`,
	} {
		if !strings.Contains(html, escaped) {
			t.Errorf("rendered HTML missing expected escaped sequence %q", escaped)
		}
	}

	// Self-contained offline invariant: zero external URLs.
	if match := externalURLPattern.FindString(html); match != "" {
		t.Errorf("rendered HTML contains forbidden external URL %q", match)
	}

	// Typography invariant: zero em dashes.
	for _, emDash := range []string{"\u2014", "&mdash;", "&#8212;", "&#x2014;"} {
		if strings.Contains(strings.ToLower(html), strings.ToLower(emDash)) {
			t.Errorf("rendered HTML contains forbidden em dash %q", emDash)
		}
	}

	// Cloud-agnostic invariant: zero vendor tokens in rendered output or source files.
	if match := forbiddenVendorPattern.FindString(html); match != "" {
		t.Errorf("rendered HTML contains forbidden vendor keyword %q", match)
	}
	for _, srcFile := range []string{"runner.go", "render.go"} {
		src, err := os.ReadFile(srcFile)
		if err != nil {
			t.Fatalf("read %s: %v", srcFile, err)
		}
		if match := forbiddenVendorPattern.FindString(string(src)); match != "" {
			t.Errorf("%s contains forbidden vendor keyword %q", srcFile, match)
		}
	}
}

func TestRenderHTMLDualEngineArea4(t *testing.T) {
	matrix := lab.ParityMatrixForMode(true)
	report := lab.LabReport{
		ReportID:      "report-20261117T100000Z",
		LabID:         "lab-2026-q4-area4",
		GeneratedAt:   "2026-11-17T10:00:00Z",
		Mode:          lab.EvalModeDualEngine,
		EngineVersion: "multi clamd:1.5.4, engine2-ml:2.1.0",
		SigVersion:    "clamd:27600, engine2-ml:ml-20261117",
		TotalSamples:  6,
		Cohorts: []lab.CohortStats{
			{Cohort: lab.CohortDay0, Total: 2, Infected: 2, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay7, Total: 2, Infected: 2, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortClean, Total: 2, Clean: 2, FalsePositiveRate: 0.00},
		},
		LatencyMS: lab.LatencyStats{
			MinMS:  2,
			P50MS:  4,
			P95MS:  8,
			MaxMS:  9,
			MeanMS: 4.50,
		},
		ParityMatrix:    matrix,
		Area4TargetsMet: true,
		Notes: []string{
			"Evaluated via isolated throwaway stores; zero sample bytes retained in clean object storage.",
			"Area 4 dual-engine evaluation satisfies detection thresholds (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) on this corpus.",
		},
	}

	raw, err := lab.RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML(dual) returned unexpected error: %v", err)
	}
	html := string(raw)

	for _, required := range []string{
		lab.EvalModeDualEngine,
		"multi clamd:1.5.4, engine2-ml:2.1.0",
		"13 / 16",
		"Targets Met",
		"badge-ok",
		"100.0%",
		"0.0%",
		"F-10",
		"F-11",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("dual-engine rendered HTML missing required fragment %q", required)
		}
	}

	if strings.Contains(html, "11 / 16") || strings.Contains(html, "Baseline Only") {
		t.Errorf("dual-engine rendered HTML unexpectedly shows baseline parity or status label")
	}

	if match := externalURLPattern.FindString(html); match != "" {
		t.Errorf("dual-engine rendered HTML contains forbidden external URL %q", match)
	}
	for _, emDash := range []string{"\u2014", "&mdash;", "&#8212;", "&#x2014;"} {
		if strings.Contains(strings.ToLower(html), strings.ToLower(emDash)) {
			t.Errorf("dual-engine rendered HTML contains forbidden em dash %q", emDash)
		}
	}
	if match := forbiddenVendorPattern.FindString(html); match != "" {
		t.Errorf("dual-engine rendered HTML contains forbidden vendor keyword %q", match)
	}
}

func TestRenderHTMLArea5Report(t *testing.T) {
	matrix := lab.ParityMatrixForArea5()
	report := lab.LabReport{
		ReportID:      "report-20261117T120000Z",
		LabID:         "lab-2026-q4-area5",
		GeneratedAt:   "2026-11-17T12:00:00Z",
		Mode:          lab.EvalModeArea5CDR,
		EngineVersion: "multi clamd:1.5.4, engine2-ml:2.1.0",
		SigVersion:    "clamd:27600, engine2-ml:ml-20261117",
		TotalSamples:  7,
		Cohorts: []lab.CohortStats{
			{Cohort: lab.CohortDay0, Total: 2, Infected: 2, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay7, Total: 2, Infected: 2, DetectedRate: 1.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortDay30, Total: 1, Suspect: 1, DetectedRate: 0.00, NeutralizedRate: 1.00},
			{Cohort: lab.CohortClean, Total: 2, Clean: 2, FalsePositiveRate: 0.00},
		},
		LatencyMS: lab.LatencyStats{
			MinMS:  2,
			P50MS:  5,
			P95MS:  10,
			MaxMS:  12,
			MeanMS: 6.00,
		},
		ParityMatrix:    matrix,
		Area4TargetsMet: true,
		Notes: []string{
			"Evaluated via isolated throwaway stores; zero sample bytes retained in clean object storage.",
			"Area 5 CDR + dual-engine evaluation satisfies detection thresholds (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) on this corpus.",
		},
	}

	raw, err := lab.RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML(area5) returned unexpected error: %v", err)
	}
	html := string(raw)

	for _, required := range []string{
		lab.EvalModeArea5CDR,
		"15 / 16",
		"Targets Met",
		"badge-ok",
		"F-12",
		"F-13",
		"F-16",
		"deferred",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("area5 rendered HTML missing required fragment %q", required)
		}
	}

	for _, forbidden := range []string{"11 / 16", "13 / 16", "Baseline Only"} {
		if strings.Contains(html, forbidden) {
			t.Errorf("area5 rendered HTML unexpectedly contains %q", forbidden)
		}
	}

	if match := externalURLPattern.FindString(html); match != "" {
		t.Errorf("area5 rendered HTML contains forbidden external URL %q", match)
	}
	for _, emDash := range []string{"\u2014", "&mdash;", "&#8212;", "&#x2014;"} {
		if strings.Contains(strings.ToLower(html), strings.ToLower(emDash)) {
			t.Errorf("area5 rendered HTML contains forbidden em dash %q", emDash)
		}
	}
	if match := forbiddenVendorPattern.FindString(html); match != "" {
		t.Errorf("area5 rendered HTML contains forbidden vendor keyword %q", match)
	}
}
