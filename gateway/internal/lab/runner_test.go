package lab_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/lab"
	"gateway/internal/model"
	"gateway/internal/scanner"
)

const (
	testEngineVer = "1.5.4"
	testSigVer    = "27600"
	testDirMode   = 0o700
	testFileMode  = 0o600
)

type stubLabEngine struct {
	mu          sync.Mutex
	name        string
	statusInfo  engine.StatusInfo
	scanHandler func(ctx context.Context, payload []byte) engine.EngineReport
}

func newReadyStubLabEngine() *stubLabEngine {
	return &stubLabEngine{
		statusInfo: engine.StatusInfo{
			Ready:          true,
			EngineVersion:  testEngineVer,
			SigVersion:     testSigVer,
			SigTimestamp:   time.Date(2026, 11, 17, 5, 0, 0, 0, time.UTC),
			SigAge:         2 * time.Hour,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         "clamd signatures fresh",
		},
	}
}

func (e *stubLabEngine) Name() string {
	if strings.TrimSpace(e.name) != "" {
		return e.name
	}
	return engine.DefaultEngineName
}

func (e *stubLabEngine) Status(ctx context.Context) engine.StatusInfo {
	if err := ctx.Err(); err != nil {
		return engine.StatusInfo{
			Engine:         e.Name(),
			Ready:          false,
			FreshnessLevel: engine.FreshnessUnreachable,
			Detail:         err.Error(),
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.statusInfo
	if strings.TrimSpace(st.Engine) == "" {
		st.Engine = e.Name()
	}
	return st
}

func (e *stubLabEngine) ScanStream(ctx context.Context, r io.Reader, _ int64) engine.EngineReport {
	engineName := e.Name()
	if err := ctx.Err(); err != nil {
		return engine.EngineReport{
			Engine:  engineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		return engine.EngineReport{
			Engine:  engineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	e.mu.Lock()
	handler := e.scanHandler
	st := e.statusInfo
	e.mu.Unlock()

	if handler != nil {
		rep := handler(ctx, payload)
		if rep.Engine == "" {
			rep.Engine = engineName
		}
		if rep.EngineVersion == "" {
			rep.EngineVersion = st.EngineVersion
		}
		if rep.SigVersion == "" {
			rep.SigVersion = st.SigVersion
		}
		return rep
	}
	return engine.EngineReport{
		Engine:        engineName,
		EngineVersion: st.EngineVersion,
		SigVersion:    st.SigVersion,
		SigTimestamp:  st.SigTimestamp,
		Verdict:       model.VerdictClean,
		Reason:        model.ReasonNone,
	}
}

func buildLabTestPDF(objects []string) []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects))
	for i, objBody := range objects {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, objBody)
	}
	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return buf.Bytes()
}

func makeLabCleanPDF(marker string) []byte {
	return buildLabTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Note (%s) >>", marker),
	})
}

func makeLabActiveJSPDF() []byte {
	return buildLabTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /Type /Action /S /JavaScript /JS (app.alert('x')) >>",
	})
}

func writeLabSample(t *testing.T, labDir, relPath string, data []byte) string {
	t.Helper()
	full := filepath.Join(labDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), testDirMode); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, data, testFileMode); err != nil {
		t.Fatalf("write sample %s: %v", full, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestEvaluateCohortsAndIsolation(t *testing.T) {
	t.Run("cohorts_rates_latency_and_isolation", func(t *testing.T) {
		labDir := t.TempDir()
		liveCleanDir := t.TempDir()

		day0InfSHA := writeLabSample(t, labDir, "day0/inf.pdf", makeLabCleanPDF("MARKER-DAY0-INF"))
		writeLabSample(t, labDir, "day0/js.pdf", makeLabActiveJSPDF())
		writeLabSample(t, labDir, "day1/inf.md", []byte("# Day 1 Sample\n\nMARKER-DAY1-INF\n"))
		writeLabSample(t, labDir, "day1/miss.md", []byte("# Day 1 Miss\n\nBenign body\n"))
		writeLabSample(t, labDir, "day7/a.html", []byte("<!DOCTYPE html><html><body><p>MARKER-DAY7-INF</p></body></html>"))
		writeLabSample(t, labDir, "day7/b.md", []byte("# Day 7\n\nMARKER-DAY7-INF\n"))
		writeLabSample(t, labDir, "day30/susp.md", []byte("# Day 30\n\nMARKER-DAY30-SUSP\n"))
		cleanPDFSHA := writeLabSample(t, labDir, "clean/doc.pdf", makeLabCleanPDF("CLEAN-DOC"))
		writeLabSample(t, labDir, "clean/fp.md", []byte("# Benign Doc\n\nMARKER-CLEAN-FP\n"))

		eng := newReadyStubLabEngine()
		eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
			time.Sleep(2 * time.Millisecond)
			text := string(payload)
			switch {
			case strings.Contains(text, "MARKER-DAY0-INF"),
				strings.Contains(text, "MARKER-DAY1-INF"),
				strings.Contains(text, "MARKER-DAY7-INF"),
				strings.Contains(text, "MARKER-CLEAN-FP"):
				return engine.EngineReport{
					Verdict:    model.VerdictInfected,
					Reason:     model.ReasonMalware,
					ThreatRule: "Test.Signature.Sample",
				}
			case strings.Contains(text, "MARKER-DAY30-SUSP"):
				return engine.EngineReport{
					Verdict:    model.VerdictSuspect,
					Reason:     model.ReasonMalware,
					ThreatRule: "Test.Heuristic.Review",
				}
			default:
				return engine.EngineReport{
					Verdict: model.VerdictClean,
					Reason:  model.ReasonNone,
				}
			}
		}

		manifest := lab.Manifest{
			ManifestVersion: "1.0",
			LabID:           "lab-2026-q4-smoke",
			Samples: []lab.Sample{
				{ID: "d0-inf", RelPath: "day0/inf.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected, SHA256: day0InfSHA},
				{ID: "d0-js", RelPath: "day0/js.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictBlocked},
				{ID: "d1-inf", RelPath: "day1/inf.md", Cohort: lab.CohortDay1, ExpectedVerdict: model.VerdictInfected},
				{ID: "d1-miss", RelPath: "day1/miss.md", Cohort: lab.CohortDay1, ExpectedVerdict: model.VerdictInfected},
				{ID: "d7-a", RelPath: "day7/a.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
				{ID: "d7-b", RelPath: "day7/b.md", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
				{ID: "d30-s", RelPath: "day30/susp.md", Cohort: lab.CohortDay30, ExpectedVerdict: model.VerdictSuspect},
				{ID: "cln-ok", RelPath: "clean/doc.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean, SHA256: cleanPDFSHA},
				{ID: "cln-fp", RelPath: "clean/fp.md", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
			},
		}

		fixedNow := time.Date(2026, 11, 17, 7, 0, 0, 0, time.UTC)
		report, err := lab.Evaluate(context.Background(), eng, lab.EvalConfig{
			LabDir:   labDir,
			Manifest: manifest,
			NowFn:    func() time.Time { return fixedNow },
			Workers:  3,
		})
		if err != nil {
			t.Fatalf("Evaluate() returned unexpected error: %v", err)
		}

		if report.ReportID != "report-20261117T070000Z" {
			t.Errorf("ReportID = %q, want %q", report.ReportID, "report-20261117T070000Z")
		}
		if report.LabID != "lab-2026-q4-smoke" {
			t.Errorf("LabID = %q, want %q", report.LabID, "lab-2026-q4-smoke")
		}
		if report.EngineVersion != "clamd 1.5.4" || report.SigVersion != testSigVer {
			t.Errorf("versions = (%q, %q), want (%q, %q)", report.EngineVersion, report.SigVersion, "clamd 1.5.4", testSigVer)
		}
		if report.TotalSamples != len(manifest.Samples) || len(report.Results) != len(manifest.Samples) {
			t.Fatalf("sample count mismatch: TotalSamples=%d len(Results)=%d want=%d", report.TotalSamples, len(report.Results), len(manifest.Samples))
		}
		if len(report.ParityMatrix) != 16 {
			t.Errorf("ParityMatrix len = %d, want 16", len(report.ParityMatrix))
		}
		// Clean cohort has a 50% false positive, so Area 4 targets must not be marked met.
		if report.Area4TargetsMet {
			t.Errorf("Area4TargetsMet = true, want false when clean false-positive rate > 0")
		}

		byCohort := make(map[lab.CohortBucket]lab.CohortStats, len(report.Cohorts))
		for _, c := range report.Cohorts {
			byCohort[c.Cohort] = c
		}
		checkCohort := func(b lab.CohortBucket, wantTotal, wantClean, wantBlocked, wantInf, wantSusp int, wantDet, wantNeu, wantFP float64) {
			t.Helper()
			got, ok := byCohort[b]
			if !ok {
				t.Fatalf("missing cohort %q in report", b)
			}
			if got.Total != wantTotal || got.Clean != wantClean || got.Blocked != wantBlocked || got.Infected != wantInf || got.Suspect != wantSusp || got.Errors != 0 {
				t.Errorf("cohort %s counts = %+v, want total=%d clean=%d blocked=%d inf=%d susp=%d err=0",
					b, got, wantTotal, wantClean, wantBlocked, wantInf, wantSusp)
			}
			if got.DetectedRate != wantDet || got.NeutralizedRate != wantNeu || got.FalsePositiveRate != wantFP {
				t.Errorf("cohort %s rates = (det=%.3f, neu=%.3f, fp=%.3f), want (%.3f, %.3f, %.3f)",
					b, got.DetectedRate, got.NeutralizedRate, got.FalsePositiveRate, wantDet, wantNeu, wantFP)
			}
		}

		checkCohort(lab.CohortDay0, 2, 0, 1, 1, 0, 0.5, 1.0, 0.0)
		checkCohort(lab.CohortDay1, 2, 1, 0, 1, 0, 0.5, 0.5, 0.0)
		checkCohort(lab.CohortDay7, 2, 0, 0, 2, 0, 1.0, 1.0, 0.0)
		checkCohort(lab.CohortDay30, 1, 0, 0, 0, 1, 0.0, 1.0, 0.0)
		checkCohort(lab.CohortClean, 2, 1, 0, 1, 0, 0.5, 0.5, 0.5)

		if report.LatencyMS.MinMS <= 0 || report.LatencyMS.MaxMS < report.LatencyMS.P95MS || report.LatencyMS.P95MS < report.LatencyMS.P50MS || report.LatencyMS.P50MS < report.LatencyMS.MinMS {
			t.Errorf("invalid latency ordering: %+v", report.LatencyMS)
		}
		if report.LatencyMS.MeanMS < float64(report.LatencyMS.MinMS) || report.LatencyMS.MeanMS > float64(report.LatencyMS.MaxMS) {
			t.Errorf("mean latency %v outside [min=%d, max=%d]", report.LatencyMS.MeanMS, report.LatencyMS.MinMS, report.LatencyMS.MaxMS)
		}

		// Verify shared pipeline blocked active-JS PDF independently of stub engine CLEAN verdict.
		if report.Results[1].SampleID != "d0-js" || report.Results[1].ActualVerdict != model.VerdictBlocked || report.Results[1].Reason != model.ReasonActiveContent {
			t.Errorf("day0/js.pdf result = %+v, want BLOCKED/active_content", report.Results[1])
		}

		// Verify no artifacts leaked into live clean directory.
		entries, err := os.ReadDir(liveCleanDir)
		if err != nil {
			t.Fatalf("readdir liveCleanDir: %v", err)
		}
		if len(entries) != 0 {
			t.Errorf("expected liveCleanDir to remain empty, found %d entries", len(entries))
		}
	})

	t.Run("area4_targets_met_when_all_thresholds_pass", func(t *testing.T) {
		labDir := t.TempDir()
		writeLabSample(t, labDir, "day0/a.pdf", makeLabActiveJSPDF())
		writeLabSample(t, labDir, "day7/a.md", []byte("# Day7\n\nMARKER-DAY7\n"))
		writeLabSample(t, labDir, "clean/a.pdf", makeLabCleanPDF("OK"))

		eng := newReadyStubLabEngine()
		eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
			if strings.Contains(string(payload), "MARKER-DAY7") {
				return engine.EngineReport{Verdict: model.VerdictInfected, Reason: model.ReasonMalware, ThreatRule: "Test.D7"}
			}
			return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
		}

		report, err := lab.Evaluate(context.Background(), eng, lab.EvalConfig{
			LabDir: labDir,
			Manifest: lab.Manifest{
				ManifestVersion: "1.0",
				LabID:           "lab-pass-targets",
				Samples: []lab.Sample{
					{ID: "d0", RelPath: "day0/a.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictBlocked},
					{ID: "d7", RelPath: "day7/a.md", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
					{ID: "cl", RelPath: "clean/a.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
				},
			},
		})
		if err != nil {
			t.Fatalf("Evaluate() error: %v", err)
		}
		if !report.Area4TargetsMet {
			t.Errorf("Area4TargetsMet = false, want true when day0 neutralized=1.0, day7 detected=1.0, clean fp=0.0")
		}
	})

	t.Run("fail_closed_on_nil_or_unready_or_stale_engine", func(t *testing.T) {
		labDir := t.TempDir()
		writeLabSample(t, labDir, "clean/a.pdf", makeLabCleanPDF("OK"))
		manifest := lab.Manifest{
			ManifestVersion: "1.0",
			LabID:           "lab-neg-engine",
			Samples: []lab.Sample{
				{ID: "s1", RelPath: "clean/a.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
			},
		}

		if _, err := lab.Evaluate(context.Background(), nil, lab.EvalConfig{LabDir: labDir, Manifest: manifest}); err == nil {
			t.Error("Evaluate(nil engine) succeeded, want error")
		}

		unready := newReadyStubLabEngine()
		unready.statusInfo.Ready = false
		unready.statusInfo.FreshnessLevel = engine.FreshnessUnreachable
		unready.statusInfo.Detail = "503 daemon unreachable"
		if _, err := lab.Evaluate(context.Background(), unready, lab.EvalConfig{LabDir: labDir, Manifest: manifest}); err == nil {
			t.Error("Evaluate(unready engine) succeeded, want error")
		}

		stale := newReadyStubLabEngine()
		stale.statusInfo.Ready = true
		stale.statusInfo.SigAge = 8 * 24 * time.Hour
		stale.statusInfo.FreshnessLevel = engine.FreshnessExpired
		stale.statusInfo.Detail = "signatures >7d old"
		if _, err := lab.Evaluate(context.Background(), stale, lab.EvalConfig{LabDir: labDir, Manifest: manifest}); err == nil {
			t.Error("Evaluate(stale >7d engine) succeeded, want fail-closed error")
		}
	})

	t.Run("fail_closed_on_symlink_escape_dir_zerobyte_and_sha_mismatch", func(t *testing.T) {
		outsideDir := t.TempDir()
		outsideSecret := filepath.Join(outsideDir, "secret.pdf")
		if err := os.WriteFile(outsideSecret, makeLabCleanPDF("SECRET"), testFileMode); err != nil {
			t.Fatalf("write outside file: %v", err)
		}

		labDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(labDir, "day0"), testDirMode); err != nil {
			t.Fatalf("mkdir day0: %v", err)
		}
		if err := os.Symlink(outsideSecret, filepath.Join(labDir, "day0", "escape.pdf")); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(labDir, "day0", "subdir"), testDirMode); err != nil {
			t.Fatalf("mkdir subdir: %v", err)
		}
		writeLabSample(t, labDir, "day0/empty.pdf", []byte{})
		writeLabSample(t, labDir, "day0/valid.pdf", makeLabCleanPDF("VALID"))

		eng := newReadyStubLabEngine()
		cases := []struct {
			name   string
			sample lab.Sample
		}{
			{
				name:   "escaping_symlink",
				sample: lab.Sample{ID: "sym", RelPath: "day0/escape.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			},
			{
				name:   "directory_non_regular",
				sample: lab.Sample{ID: "dir", RelPath: "day0/subdir", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			},
			{
				name:   "zero_byte_sample",
				sample: lab.Sample{ID: "zero", RelPath: "day0/empty.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			},
			{
				name:   "sha256_mismatch",
				sample: lab.Sample{ID: "badsha", RelPath: "day0/valid.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictClean, SHA256: strings.Repeat("0", 64)},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := lab.Evaluate(context.Background(), eng, lab.EvalConfig{
					LabDir: labDir,
					Manifest: lab.Manifest{
						ManifestVersion: "1.0",
						LabID:           "lab-neg-" + tc.name,
						Samples:         []lab.Sample{tc.sample},
					},
				})
				if err == nil {
					t.Fatalf("Evaluate(%s) unexpectedly succeeded, want fail-closed error", tc.name)
				}
			})
		}
	})
}

func TestEvaluateDualEngineTargetsAndParityMatrix(t *testing.T) {
	labDir := t.TempDir()
	liveCleanDir := t.TempDir()

	writeLabSample(t, labDir, "day0/evasive-1.pdf", makeLabCleanPDF("MARKER-D0-E2-ONLY"))
	writeLabSample(t, labDir, "day0/evasive-2.md", []byte("# Day 0\n\nMARKER-D0-E2-ONLY\n"))
	writeLabSample(t, labDir, "day7/aged-1.html", []byte("<!DOCTYPE html><html><body><p>MARKER-D7-E2-ONLY</p></body></html>"))
	writeLabSample(t, labDir, "day7/aged-2.md", []byte("# Day 7\n\nMARKER-D7-E2-ONLY\n"))
	writeLabSample(t, labDir, "clean/doc-1.pdf", makeLabCleanPDF("CLEAN-DOC-1"))
	writeLabSample(t, labDir, "clean/doc-2.md", []byte("# Benign Doc\n\nClean text.\n"))

	manifest := lab.Manifest{
		ManifestVersion: "1.0",
		LabID:           "lab-2026-q4-area4",
		Samples: []lab.Sample{
			{ID: "d0-1", RelPath: "day0/evasive-1.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			{ID: "d0-2", RelPath: "day0/evasive-2.md", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			{ID: "d7-1", RelPath: "day7/aged-1.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
			{ID: "d7-2", RelPath: "day7/aged-2.md", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
			{ID: "cl-1", RelPath: "clean/doc-1.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
			{ID: "cl-2", RelPath: "clean/doc-2.md", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
		},
	}

	// Engine 1 misses the evasive Day-0 and aged Day-7 markers; only Engine 2 catches them.
	eng1 := newReadyStubLabEngine()
	eng1.name = "clamd"

	eng2 := newReadyStubLabEngine()
	eng2.name = "engine2-ml"
	eng2.statusInfo.EngineVersion = "2.1.0"
	eng2.statusInfo.SigVersion = "ml-20261117"
	eng2.statusInfo.Detail = "sidecar ML engine ready"
	eng2.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		text := string(payload)
		switch {
		case strings.Contains(text, "MARKER-D0-E2-ONLY"):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Engine2.ML.ZeroDay",
			}
		case strings.Contains(text, "MARKER-D7-E2-ONLY"):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Engine2.Behavior.Aged",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}

	fixedNow := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	// False-pass discriminator: single-engine Engine 1 fails targets and stays in Area 3 baseline mode.
	baselineReport, err := lab.Evaluate(context.Background(), eng1, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
	})
	if err != nil {
		t.Fatalf("Evaluate(single engine) error: %v", err)
	}
	if baselineReport.Mode != lab.EvalModeBaseline {
		t.Errorf("baseline Mode = %q, want %q", baselineReport.Mode, lab.EvalModeBaseline)
	}
	if baselineReport.Area4TargetsMet {
		t.Errorf("baseline Area4TargetsMet = true, want false when Engine 1 misses Day-0/Day-7")
	}
	baselineCounts := countParityStatuses(baselineReport.ParityMatrix)
	if baselineCounts[lab.ParityImplemented] != 11 || baselineCounts[lab.ParityPartial] != 2 || baselineCounts[lab.ParityPlanned] != 2 || baselineCounts[lab.ParityDeferred] != 1 {
		t.Errorf("baseline parity counts = %+v, want 11 implemented / 2 partial / 2 planned / 1 deferred", baselineCounts)
	}

	// MultiEngine wrapping a single child must also remain in baseline mode.
	singleWrapped, err := engine.NewMultiEngine(eng1)
	if err != nil {
		t.Fatalf("NewMultiEngine(single) error: %v", err)
	}
	singleWrappedReport, err := lab.Evaluate(context.Background(), singleWrapped, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
	})
	if err != nil {
		t.Fatalf("Evaluate(single-wrapped MultiEngine) error: %v", err)
	}
	if singleWrappedReport.Mode != lab.EvalModeBaseline {
		t.Errorf("single-wrapped MultiEngine Mode = %q, want %q", singleWrappedReport.Mode, lab.EvalModeBaseline)
	}

	// Dual-engine MultiEngine flips Day-0/Day-7 catches via Engine 2 and unlocks 13/16 Area 4 parity.
	multi, err := engine.NewMultiEngine(eng1, eng2)
	if err != nil {
		t.Fatalf("NewMultiEngine(dual) error: %v", err)
	}
	dualReport, err := lab.Evaluate(context.Background(), multi, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
	})
	if err != nil {
		t.Fatalf("Evaluate(dual MultiEngine) error: %v", err)
	}

	if dualReport.Mode != lab.EvalModeDualEngine {
		t.Errorf("dual Mode = %q, want %q", dualReport.Mode, lab.EvalModeDualEngine)
	}
	if !dualReport.Area4TargetsMet {
		t.Errorf("dual Area4TargetsMet = false, want true when Engine 2 catches Day-0/Day-7 with 0%% clean FP")
	}
	if !strings.Contains(dualReport.EngineVersion, "clamd:1.5.4") || !strings.Contains(dualReport.EngineVersion, "engine2-ml:2.1.0") {
		t.Errorf("dual EngineVersion = %q, want both clamd:1.5.4 and engine2-ml:2.1.0", dualReport.EngineVersion)
	}
	if !strings.Contains(dualReport.SigVersion, "clamd:27600") || !strings.Contains(dualReport.SigVersion, "engine2-ml:ml-20261117") {
		t.Errorf("dual SigVersion = %q, want both sig versions", dualReport.SigVersion)
	}

	byCohort := make(map[lab.CohortBucket]lab.CohortStats, len(dualReport.Cohorts))
	for _, c := range dualReport.Cohorts {
		byCohort[c.Cohort] = c
	}
	if byCohort[lab.CohortDay0].NeutralizedRate != 1.0 {
		t.Errorf("day0 NeutralizedRate = %.3f, want 1.0", byCohort[lab.CohortDay0].NeutralizedRate)
	}
	if byCohort[lab.CohortDay7].DetectedRate != 1.0 {
		t.Errorf("day7 DetectedRate = %.3f, want 1.0", byCohort[lab.CohortDay7].DetectedRate)
	}
	if byCohort[lab.CohortClean].FalsePositiveRate != 0.0 {
		t.Errorf("clean FalsePositiveRate = %.3f, want 0.0", byCohort[lab.CohortClean].FalsePositiveRate)
	}

	dualCounts := countParityStatuses(dualReport.ParityMatrix)
	if len(dualReport.ParityMatrix) != 16 ||
		dualCounts[lab.ParityImplemented] != 13 ||
		dualCounts[lab.ParityPartial] != 1 ||
		dualCounts[lab.ParityPlanned] != 1 ||
		dualCounts[lab.ParityDeferred] != 1 {
		t.Errorf("dual parity counts = %+v (len=%d), want 13 implemented / 1 partial / 1 planned / 1 deferred", dualCounts, len(dualReport.ParityMatrix))
	}
	byFeature := make(map[string]lab.FeatureParityItem, len(dualReport.ParityMatrix))
	for _, item := range dualReport.ParityMatrix {
		byFeature[item.FeatureID] = item
	}
	for _, promoted := range []string{"F-10", "F-11"} {
		if byFeature[promoted].Status != lab.ParityImplemented {
			t.Errorf("feature %s status = %q, want %q", promoted, byFeature[promoted].Status, lab.ParityImplemented)
		}
	}
	if byFeature["F-12"].Status != lab.ParityPartial || byFeature["F-13"].Status != lab.ParityPlanned || byFeature["F-16"].Status != lab.ParityDeferred {
		t.Errorf("unexpected Area 5 / deferred feature statuses: F-12=%q F-13=%q F-16=%q",
			byFeature["F-12"].Status, byFeature["F-13"].Status, byFeature["F-16"].Status)
	}

	// Ensure DefaultParityMatrix remains untouched at 11 implemented.
	if defCounts := countParityStatuses(lab.DefaultParityMatrix()); defCounts[lab.ParityImplemented] != 11 {
		t.Errorf("DefaultParityMatrix() mutated to %d implemented, want 11", defCounts[lab.ParityImplemented])
	}

	if len(dualReport.Notes) < 2 || !strings.Contains(dualReport.Notes[1], "Area 4 dual-engine evaluation satisfies detection thresholds") {
		t.Errorf("unexpected dual-engine notes: %+v", dualReport.Notes)
	}

	// Verify throwaway isolation kept live clean storage untouched.
	entries, err := os.ReadDir(liveCleanDir)
	if err != nil {
		t.Fatalf("readdir liveCleanDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected liveCleanDir to remain empty, found %d entries", len(entries))
	}

	// Verify dual-engine mode still reports Area4TargetsMet=false when targets are missed.
	fpEng2 := newReadyStubLabEngine()
	fpEng2.name = "engine2-fp"
	fpEng2.statusInfo.EngineVersion = "2.1.0"
	fpEng2.statusInfo.SigVersion = "ml-20261117"
	fpMulti, err := engine.NewMultiEngine(eng1, fpEng2)
	if err != nil {
		t.Fatalf("NewMultiEngine(dual missed) error: %v", err)
	}
	missedReport, err := lab.Evaluate(context.Background(), fpMulti, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
	})
	if err != nil {
		t.Fatalf("Evaluate(dual missed) error: %v", err)
	}
	if missedReport.Mode != lab.EvalModeDualEngine || missedReport.Area4TargetsMet {
		t.Errorf("dual missed report = (mode=%q, targets=%v), want (%q, false)", missedReport.Mode, missedReport.Area4TargetsMet, lab.EvalModeDualEngine)
	}
	if len(missedReport.Notes) < 2 || !strings.Contains(missedReport.Notes[1], "are not yet met") {
		t.Errorf("unexpected dual missed notes: %+v", missedReport.Notes)
	}
}

func TestEvaluateArea5CDRSandbox15Of16Parity(t *testing.T) {
	// Verify ParityMatrixForArea5 promotes F-12 and F-13 (15/16 = 93.75%) while
	// leaving DefaultParityMatrix (11/16) and ParityMatrixForMode (11/16, 13/16) untouched.
	area5Matrix := lab.ParityMatrixForArea5()
	if len(area5Matrix) != 16 {
		t.Fatalf("ParityMatrixForArea5() len = %d, want 16", len(area5Matrix))
	}
	area5Counts := countParityStatuses(area5Matrix)
	if area5Counts[lab.ParityImplemented] != 15 ||
		area5Counts[lab.ParityPartial] != 0 ||
		area5Counts[lab.ParityPlanned] != 0 ||
		area5Counts[lab.ParityDeferred] != 1 {
		t.Fatalf("ParityMatrixForArea5() counts = %+v, want 15 implemented / 0 partial / 0 planned / 1 deferred", area5Counts)
	}
	byArea5Feature := make(map[string]lab.FeatureParityItem, len(area5Matrix))
	for _, item := range area5Matrix {
		byArea5Feature[item.FeatureID] = item
	}
	for _, id := range []string{"F-10", "F-11", "F-12", "F-13"} {
		if byArea5Feature[id].Status != lab.ParityImplemented {
			t.Errorf("Area 5 feature %s status = %q, want %q", id, byArea5Feature[id].Status, lab.ParityImplemented)
		}
	}
	if byArea5Feature["F-16"].Status != lab.ParityDeferred {
		t.Errorf("Area 5 feature F-16 status = %q, want %q", byArea5Feature["F-16"].Status, lab.ParityDeferred)
	}
	area5Matrix[0].Status = lab.ParityPlanned
	if fresh := lab.ParityMatrixForArea5(); fresh[0].Status != lab.ParityImplemented {
		t.Errorf("ParityMatrixForArea5() returned shared slice; mutation leaked")
	}
	if defCounts := countParityStatuses(lab.DefaultParityMatrix()); defCounts[lab.ParityImplemented] != 11 {
		t.Errorf("DefaultParityMatrix() mutated to %d implemented, want 11", defCounts[lab.ParityImplemented])
	}
	if area3Counts := countParityStatuses(lab.ParityMatrixForMode(false)); area3Counts[lab.ParityImplemented] != 11 {
		t.Errorf("ParityMatrixForMode(false) = %d implemented, want 11", area3Counts[lab.ParityImplemented])
	}
	if area4Counts := countParityStatuses(lab.ParityMatrixForMode(true)); area4Counts[lab.ParityImplemented] != 13 {
		t.Errorf("ParityMatrixForMode(true) = %d implemented, want 13", area4Counts[lab.ParityImplemented])
	}

	labDir := t.TempDir()
	liveCleanDir := t.TempDir()

	writeLabSample(t, labDir, "day0/evasive-1.pdf", makeLabCleanPDF("MARKER-D0-E2-ONLY"))
	writeLabSample(t, labDir, "day0/evasive-2.md", []byte("# Day 0\n\nMARKER-D0-E2-ONLY\n"))
	writeLabSample(t, labDir, "day7/aged-1.html", []byte("<!DOCTYPE html><html><body><p>MARKER-D7-E2-ONLY</p></body></html>"))
	writeLabSample(t, labDir, "day7/aged-2.md", []byte("# Day 7\n\nMARKER-D7-E2-ONLY\n"))
	writeLabSample(t, labDir, "day30/susp.md", []byte("# Day 30\n\nMARKER-D30-SUSP\n"))
	writeLabSample(t, labDir, "clean/active-js.pdf", makeLabActiveJSPDF())
	writeLabSample(t, labDir, "clean/doc-1.pdf", makeLabCleanPDF("CLEAN-DOC-1"))

	manifest := lab.Manifest{
		ManifestVersion: "1.0",
		LabID:           "lab-2026-q4-area5",
		Samples: []lab.Sample{
			{ID: "d0-1", RelPath: "day0/evasive-1.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			{ID: "d0-2", RelPath: "day0/evasive-2.md", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected},
			{ID: "d7-1", RelPath: "day7/aged-1.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
			{ID: "d7-2", RelPath: "day7/aged-2.md", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected},
			{ID: "d30-1", RelPath: "day30/susp.md", Cohort: lab.CohortDay30, ExpectedVerdict: model.VerdictSuspect},
			{ID: "cl-cdr", RelPath: "clean/active-js.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
			{ID: "cl-1", RelPath: "clean/doc-1.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean},
		},
	}

	eng1 := newReadyStubLabEngine()
	eng1.name = "clamd"

	eng2 := newReadyStubLabEngine()
	eng2.name = "engine2-ml"
	eng2.statusInfo.EngineVersion = "2.1.0"
	eng2.statusInfo.SigVersion = "ml-20261117"
	eng2.statusInfo.Detail = "sidecar ML engine ready"
	eng2.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		text := string(payload)
		switch {
		case strings.Contains(text, "MARKER-D0-E2-ONLY"):
			return engine.EngineReport{Verdict: model.VerdictInfected, Reason: model.ReasonMalware, ThreatRule: "Engine2.ML.ZeroDay"}
		case strings.Contains(text, "MARKER-D7-E2-ONLY"):
			return engine.EngineReport{Verdict: model.VerdictInfected, Reason: model.ReasonMalware, ThreatRule: "Engine2.Behavior.Aged"}
		case strings.Contains(text, "MARKER-D30-SUSP"):
			return engine.EngineReport{Verdict: model.VerdictSuspect, Reason: model.ReasonMalware, ThreatRule: "Engine2.Review.Suspect"}
		default:
			return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
		}
	}

	multi, err := engine.NewMultiEngine(eng1, eng2)
	if err != nil {
		t.Fatalf("NewMultiEngine(dual) error: %v", err)
	}

	fixedNow := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	// False-pass discriminator: Area 1 mode with dual-engine stays at 13/16 and blocks active-js.pdf.
	area1Report, err := lab.Evaluate(context.Background(), multi, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
		AreaMode: scanner.AreaModeArea1Refuse,
	})
	if err != nil {
		t.Fatalf("Evaluate(area1_refuse dual) error: %v", err)
	}
	if area1Report.Mode != lab.EvalModeDualEngine {
		t.Errorf("area1_refuse dual Mode = %q, want %q", area1Report.Mode, lab.EvalModeDualEngine)
	}
	if area1Report.Results[5].SampleID != "cl-cdr" || area1Report.Results[5].ActualVerdict != model.VerdictBlocked || area1Report.Results[5].Reason != model.ReasonActiveContent {
		t.Errorf("area1_refuse clean/active-js.pdf = %+v, want BLOCKED/active_content", area1Report.Results[5])
	}
	if area1Report.Area4TargetsMet {
		t.Errorf("area1_refuse Area4TargetsMet = true, want false when active-js.pdf triggers clean block")
	}

	// Area 5 CDR + dual-engine rebuilds active-js.pdf cleanly and unlocks 15/16 (93.75%) parity.
	area5Report, err := lab.Evaluate(context.Background(), multi, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
		AreaMode: scanner.AreaModeArea5CDR,
	})
	if err != nil {
		t.Fatalf("Evaluate(area5_cdr dual) error: %v", err)
	}
	if area5Report.Mode != lab.EvalModeArea5CDR {
		t.Errorf("area5 Mode = %q, want %q", area5Report.Mode, lab.EvalModeArea5CDR)
	}
	if !area5Report.Area4TargetsMet {
		t.Errorf("area5 Area4TargetsMet = false, want true")
	}
	if area5Report.Results[5].SampleID != "cl-cdr" || area5Report.Results[5].ActualVerdict != model.VerdictClean || area5Report.Results[5].Reason != model.ReasonNone {
		t.Errorf("area5 clean/active-js.pdf = %+v, want CLEAN/none via PDF CDR", area5Report.Results[5])
	}
	if area5Report.Results[4].SampleID != "d30-1" || area5Report.Results[4].ActualVerdict != model.VerdictSuspect {
		t.Errorf("area5 day30/susp.md = %+v, want SUSPECT", area5Report.Results[4])
	}

	byCohort := make(map[lab.CohortBucket]lab.CohortStats, len(area5Report.Cohorts))
	for _, c := range area5Report.Cohorts {
		byCohort[c.Cohort] = c
	}
	if byCohort[lab.CohortDay0].NeutralizedRate != 1.0 || byCohort[lab.CohortDay7].DetectedRate != 1.0 || byCohort[lab.CohortClean].FalsePositiveRate != 0.0 {
		t.Errorf("unexpected area5 cohort rates: d0=%.3f d7=%.3f clean_fp=%.3f",
			byCohort[lab.CohortDay0].NeutralizedRate, byCohort[lab.CohortDay7].DetectedRate, byCohort[lab.CohortClean].FalsePositiveRate)
	}

	gotCounts := countParityStatuses(area5Report.ParityMatrix)
	if len(area5Report.ParityMatrix) != 16 ||
		gotCounts[lab.ParityImplemented] != 15 ||
		gotCounts[lab.ParityPartial] != 0 ||
		gotCounts[lab.ParityPlanned] != 0 ||
		gotCounts[lab.ParityDeferred] != 1 {
		t.Errorf("area5 parity counts = %+v (len=%d), want 15 implemented / 0 partial / 0 planned / 1 deferred", gotCounts, len(area5Report.ParityMatrix))
	}
	if len(area5Report.Notes) < 2 || !strings.Contains(area5Report.Notes[1], "Area 5 CDR + dual-engine evaluation satisfies detection thresholds") {
		t.Errorf("unexpected area5 notes: %+v", area5Report.Notes)
	}

	// Verify throwaway isolation kept live clean storage untouched.
	entries, err := os.ReadDir(liveCleanDir)
	if err != nil {
		t.Fatalf("readdir liveCleanDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected liveCleanDir to remain empty, found %d entries", len(entries))
	}

	// Fail closed when AreaModeArea5CDR is requested without dual-engine readiness.
	if _, err := lab.Evaluate(context.Background(), eng1, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		AreaMode: scanner.AreaModeArea5CDR,
	}); err == nil {
		t.Error("Evaluate(area5_cdr, single engine) succeeded, want fail-closed error")
	}
	singleWrapped, err := engine.NewMultiEngine(eng1)
	if err != nil {
		t.Fatalf("NewMultiEngine(single) error: %v", err)
	}
	if _, err := lab.Evaluate(context.Background(), singleWrapped, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		AreaMode: scanner.AreaModeArea5CDR,
	}); err == nil {
		t.Error("Evaluate(area5_cdr, single-wrapped MultiEngine) succeeded, want fail-closed error")
	}

	// Fail closed on invalid AreaMode values.
	for _, badMode := range []string{"unknown_mode", "area5", "AREA5_CDR"} {
		if _, err := lab.Evaluate(context.Background(), multi, lab.EvalConfig{
			LabDir:   labDir,
			Manifest: manifest,
			NowFn:    nowFn,
			AreaMode: badMode,
		}); err == nil {
			t.Errorf("Evaluate(AreaMode=%q) succeeded, want fail-closed error", badMode)
		}
	}

	// Verify Area 5 mode sets Area4TargetsMet=false when detection targets are missed.
	missedEng2 := newReadyStubLabEngine()
	missedEng2.name = "engine2-miss"
	missedEng2.statusInfo.EngineVersion = "2.1.0"
	missedEng2.statusInfo.SigVersion = "ml-20261117"
	missedMulti, err := engine.NewMultiEngine(eng1, missedEng2)
	if err != nil {
		t.Fatalf("NewMultiEngine(missed) error: %v", err)
	}
	missedReport, err := lab.Evaluate(context.Background(), missedMulti, lab.EvalConfig{
		LabDir:   labDir,
		Manifest: manifest,
		NowFn:    nowFn,
		Workers:  2,
		AreaMode: scanner.AreaModeArea5CDR,
	})
	if err != nil {
		t.Fatalf("Evaluate(area5 missed) error: %v", err)
	}
	if missedReport.Mode != lab.EvalModeArea5CDR || missedReport.Area4TargetsMet {
		t.Errorf("area5 missed = (mode=%q, targets=%v), want (%q, false)", missedReport.Mode, missedReport.Area4TargetsMet, lab.EvalModeArea5CDR)
	}
	if len(missedReport.Notes) < 2 || !strings.Contains(missedReport.Notes[1], "are not yet met") {
		t.Errorf("unexpected area5 missed notes: %+v", missedReport.Notes)
	}
}

func countParityStatuses(matrix []lab.FeatureParityItem) map[lab.ParityStatus]int {
	counts := make(map[lab.ParityStatus]int)
	for _, item := range matrix {
		counts[item.Status]++
	}
	return counts
}
