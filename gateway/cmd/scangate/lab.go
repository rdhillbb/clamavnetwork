package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gateway/internal/lab"
	"gateway/internal/model"
	"gateway/internal/scanner"
)

const (
	subcmdLabEval = "lab-eval"

	envLabIsolated   = "SCAN_LAB_ISOLATED"
	labIsolatedValue = "1"

	syntheticSmokeTempPattern     = "scangate-synthetic-smoke-*"
	syntheticSmokeLabID           = "synthetic-smoke"
	syntheticSmokeManifestVersion = "1"

	labOutputDirPerm     = 0o700
	labOutputFilePerm    = 0o600
	labAtomicTempPattern = ".scangate-lab-out-*"
)

type syntheticFixture struct {
	sample lab.Sample
	data   []byte
}

func runLabEval(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	fs := flag.NewFlagSet(subcmdLabEval, flag.ContinueOnError)
	fs.SetOutput(stderr)

	labDirFlag := fs.String("lab-dir", "", "path to isolated lab corpus directory")
	manifestFlag := fs.String("manifest", "", "path to lab evaluation manifest JSON file")
	outJSONFlag := fs.String("out-json", "", "optional output path for JSON lab report")
	outHTMLFlag := fs.String("out-html", "", "optional output path for self-contained HTML lab report")
	isolatedFlag := fs.Bool("isolated-lab", false, "confirm execution inside an isolated lab environment")
	syntheticFlag := fs.Bool("synthetic-smoke", false, "run harmless synthetic clean and structural active-content smoke corpus")
	engCfg := engineConfig{}
	bindEngineFlags(fs, &engCfg)
	areaModeFlag := fs.String("area-mode", "", "pipeline area enforcement mode (area1_refuse or area5_cdr)")
	workersFlag := fs.Int("workers", 0, "worker count for lab sample evaluation")
	jsonOut := fs.Bool("json", true, "emit structured JSON report to stdout")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	outJSON, err := validateOptionalOutputPath(fs, "out-json", *outJSONFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitUsage
	}
	outHTML, err := validateOptionalOutputPath(fs, "out-html", *outHTMLFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitUsage
	}

	labDir := strings.TrimSpace(*labDirFlag)
	manifestPath := strings.TrimSpace(*manifestFlag)

	if *syntheticFlag {
		if labDir != "" || manifestPath != "" {
			_, _ = fmt.Fprintln(stderr, "scangate lab-eval: --synthetic-smoke cannot be combined with --lab-dir or --manifest")
			return exitUsage
		}
	} else {
		if labDir == "" || manifestPath == "" {
			_, _ = fmt.Fprintln(stderr, "scangate lab-eval: provide --synthetic-smoke or both --lab-dir and --manifest")
			return exitUsage
		}
		// Fail closed on any file-backed run before reading the manifest or scanning samples.
		if !isLabIsolated(fs, *isolatedFlag, getenv) {
			_, _ = fmt.Fprintf(stderr, "scangate lab-eval: refusing file-backed manifest without --isolated-lab or %s=%s\n", envLabIsolated, labIsolatedValue)
			return exitFail
		}
	}

	workers, err := resolveLabWorkers(*workersFlag, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitUsage
	}
	if err := resolveEngineConfig(fs, &engCfg, getenv, true); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}
	areaMode, err := resolveAreaMode(fs, *areaModeFlag, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}
	eng, err := buildScannerEngine(engCfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}

	resolvedDir, manifest, cleanup, err := prepareLabInput(*syntheticFlag, labDir, manifestPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}
	defer cleanup()

	report, err := lab.Evaluate(context.Background(), eng, lab.EvalConfig{
		LabDir:   resolvedDir,
		Manifest: manifest,
		Workers:  workers,
		AreaMode: areaMode,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}

	if err := writeLabReportOutputs(report, outJSON, outHTML); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: %v\n", err)
		return exitFail
	}
	if err := emitLabReport(stdout, report, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: write output: %v\n", err)
		return exitFail
	}

	if errCount := reportSampleErrorCount(report); errCount > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate lab-eval: completed with %d sample evaluation error(s)\n", errCount)
		return exitFail
	}
	return exitOK
}

func isLabIsolated(fs *flag.FlagSet, flagVal bool, getenv func(string) string) bool {
	if hasVisitedFlag(fs, "isolated-lab") {
		return flagVal
	}
	return flagVal || strings.TrimSpace(getenv(envLabIsolated)) == labIsolatedValue
}

func validateOptionalOutputPath(fs *flag.FlagSet, flagName, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if hasVisitedFlag(fs, flagName) && trimmed == "" {
		return "", fmt.Errorf("--%s must not be empty", flagName)
	}
	return trimmed, nil
}

func resolveLabWorkers(flagVal int, getenv func(string) string) (int, error) {
	if flagVal < 0 {
		return 0, fmt.Errorf("invalid --workers %d: must be positive integer", flagVal)
	}
	if flagVal > 0 {
		return flagVal, nil
	}
	if raw := strings.TrimSpace(getenv(envWorkers)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return 0, fmt.Errorf("invalid %s %q: must be positive integer", envWorkers, raw)
		}
		return parsed, nil
	}
	return scanner.DefaultWorkers, nil
}

func prepareLabInput(syntheticSmoke bool, labDir, manifestPath string) (string, lab.Manifest, func(), error) {
	if syntheticSmoke {
		return buildSyntheticSmokeCorpus()
	}

	f, err := os.Open(manifestPath)
	if err != nil {
		return "", lab.Manifest{}, nil, fmt.Errorf("open manifest %q: %w", manifestPath, err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return "", lab.Manifest{}, nil, fmt.Errorf("stat manifest %q: %w", manifestPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", lab.Manifest{}, nil, fmt.Errorf("manifest %q is not a regular file", manifestPath)
	}

	manifest, err := lab.LoadManifest(f)
	if err != nil {
		return "", lab.Manifest{}, nil, fmt.Errorf("load manifest %q: %w", manifestPath, err)
	}
	return labDir, manifest, func() {}, nil
}

func buildSyntheticSmokeCorpus() (string, lab.Manifest, func(), error) {
	smokeDir, err := os.MkdirTemp("", syntheticSmokeTempPattern)
	if err != nil {
		return "", lab.Manifest{}, nil, fmt.Errorf("create synthetic smoke dir: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(smokeDir)
	}

	activeDOCX, err := buildSyntheticSmokeDOCX()
	if err != nil {
		cleanup()
		return "", lab.Manifest{}, nil, fmt.Errorf("build synthetic smoke docx: %w", err)
	}

	fixtures := []syntheticFixture{
		{
			sample: lab.Sample{
				ID:              "smoke-clean-html",
				RelPath:         "clean/smoke.html",
				Cohort:          lab.CohortClean,
				ExpectedVerdict: model.VerdictClean,
			},
			data: []byte("<!doctype html><html><head><title>Synthetic Smoke</title></head><body><p>Harmless synthetic smoke HTML document.</p></body></html>"),
		},
		{
			sample: lab.Sample{
				ID:              "smoke-clean-markdown",
				RelPath:         "clean/smoke.md",
				Cohort:          lab.CohortClean,
				ExpectedVerdict: model.VerdictClean,
			},
			data: []byte("# Synthetic Smoke\n\nHarmless synthetic smoke Markdown document.\n"),
		},
		{
			sample: lab.Sample{
				ID:              "smoke-clean-pdf",
				RelPath:         "clean/smoke.pdf",
				Cohort:          lab.CohortClean,
				ExpectedVerdict: model.VerdictClean,
			},
			data: buildSyntheticSmokePDF([]string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
			}),
		},
		{
			sample: lab.Sample{
				ID:              "smoke-day0-pdf-js",
				RelPath:         "day0/smoke-active.pdf",
				Cohort:          lab.CohortDay0,
				ExpectedVerdict: model.VerdictBlocked,
			},
			data: buildSyntheticSmokePDF([]string{
				"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /Type /Action /S /JavaScript /JS (app.alert('synthetic-smoke')) >>",
			}),
		},
		{
			sample: lab.Sample{
				ID:              "smoke-day0-docx-macro",
				RelPath:         "day0/smoke-macro.docx",
				Cohort:          lab.CohortDay0,
				ExpectedVerdict: model.VerdictBlocked,
			},
			data: activeDOCX,
		},
	}

	samples := make([]lab.Sample, 0, len(fixtures))
	for _, fx := range fixtures {
		dst := filepath.Join(smokeDir, filepath.FromSlash(fx.sample.RelPath))
		if err := os.MkdirAll(filepath.Dir(dst), labOutputDirPerm); err != nil {
			cleanup()
			return "", lab.Manifest{}, nil, fmt.Errorf("mkdir synthetic smoke dir %q: %w", filepath.Dir(dst), err)
		}
		if err := os.WriteFile(dst, fx.data, labOutputFilePerm); err != nil {
			cleanup()
			return "", lab.Manifest{}, nil, fmt.Errorf("write synthetic smoke fixture %q: %w", fx.sample.RelPath, err)
		}
		samples = append(samples, fx.sample)
	}

	return smokeDir, lab.Manifest{
		ManifestVersion: syntheticSmokeManifestVersion,
		LabID:           syntheticSmokeLabID,
		Samples:         samples,
	}, cleanup, nil
}

func buildSyntheticSmokePDF(objects []string) []byte {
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

func buildSyntheticSmokeDOCX() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	entries := []struct {
		name string
		data []byte
	}{
		{
			name: "[Content_Types].xml",
			data: []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
				`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
				`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
				`</Types>`),
		},
		{
			name: "word/document.xml",
			data: []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
				`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Synthetic smoke DOCX</w:t></w:r></w:p></w:body></w:document>`),
		},
		{
			name: "word/vbaProject.bin",
			data: []byte("synthetic-vba-macro-marker"),
		},
	}

	for _, entry := range entries {
		w, err := zw.Create(entry.name)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("create zip entry %q: %w", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("write zip entry %q: %w", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close zip: %w", err)
	}
	return buf.Bytes(), nil
}

func writeLabReportOutputs(report lab.LabReport, outJSON, outHTML string) error {
	if outJSON != "" {
		rawJSON, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("encode json report: %w", err)
		}
		rawJSON = append(rawJSON, '\n')
		if err := writeFileAtomic(outJSON, rawJSON); err != nil {
			return fmt.Errorf("write json report %q: %w", outJSON, err)
		}
	}
	if outHTML != "" {
		htmlBytes, err := lab.RenderHTML(report)
		if err != nil {
			return fmt.Errorf("render html report: %w", err)
		}
		if err := writeFileAtomic(outHTML, htmlBytes); err != nil {
			return fmt.Errorf("write html report %q: %w", outHTML, err)
		}
	}
	return nil
}

func writeFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, labOutputDirPerm); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, labAtomicTempPattern)
	if err != nil {
		return fmt.Errorf("create temp output in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp output %q: %w", tmpPath, err)
	}
	if err := tmp.Chmod(labOutputFilePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp output %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp output %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp output to %q: %w", targetPath, err)
	}
	keepTmp = true
	return nil
}

func emitLabReport(w io.Writer, report lab.LabReport, jsonOut bool) error {
	if jsonOut {
		return writeJSONOutput(w, report)
	}
	if _, err := fmt.Fprintf(w, "report=%s lab_id=%q mode=%s total=%d area4_targets_met=%t engine=%q sig=%q p50_ms=%d p95_ms=%d\n",
		report.ReportID, report.LabID, report.Mode, report.TotalSamples, report.Area4TargetsMet,
		report.EngineVersion, report.SigVersion, report.LatencyMS.P50MS, report.LatencyMS.P95MS); err != nil {
		return err
	}
	for _, c := range report.Cohorts {
		if _, err := fmt.Fprintf(w, "cohort=%s total=%d clean=%d blocked=%d infected=%d suspect=%d errors=%d detected=%.4f neutralized=%.4f fp=%.4f\n",
			c.Cohort, c.Total, c.Clean, c.Blocked, c.Infected, c.Suspect, c.Errors,
			c.DetectedRate, c.NeutralizedRate, c.FalsePositiveRate); err != nil {
			return err
		}
	}
	return nil
}

func reportSampleErrorCount(report lab.LabReport) int {
	errCount := 0
	for _, r := range report.Results {
		if r.ActualVerdict == model.VerdictError {
			errCount++
		}
	}
	if errCount > 0 {
		return errCount
	}
	for _, c := range report.Cohorts {
		errCount += c.Errors
	}
	return errCount
}
