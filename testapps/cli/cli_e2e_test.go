package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"testapps/internal/fixtures"
	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	testTenant               = "tenant-cli"
	testSampleTimeout        = 30 * time.Second
	exitCodeSuccess          = 0
	exitCodeFailure          = 1
	exitCodeUsage            = 2
	cleanSubdir              = "clean"
	cleanCleanCount          = 6
	extendedCleanCount       = 8
	mixedBatchTotal          = 8
	mixedBatchClean          = 2
	mixedBatchBlocked        = 5
	mixedBatchInfected       = 1
	clamdEngineName          = "clamd"
	cleanStoragePrefix       = "scans/" + testTenant + "/"
	quarantinePrefix         = "quarantine/scans/" + testTenant + "/"
	quarantineSuffix         = ".enc"
	headerContentDisposition = "Content-Disposition"
	headerContentTypeOptions = "X-Content-Type-Options"
	attachmentPrefix         = "attachment; filename="
	headerNosniff            = "nosniff"
)

type sampleBinaries struct {
	status    string
	scanPath  string
	scanStdin string
}

func buildAllSamples(t *testing.T) sampleBinaries {
	t.Helper()
	binDir := t.TempDir()
	return sampleBinaries{
		status:    buildSampleBinary(t, binDir, "cli-status", "./status"),
		scanPath:  buildSampleBinary(t, binDir, "cli-scan-path", "./scan-path"),
		scanStdin: buildSampleBinary(t, binDir, "cli-scan-stdin", "./scan-stdin"),
	}
}

func buildSampleBinary(t *testing.T, outDir, name, pkg string) string {
	t.Helper()
	outPath := filepath.Join(outDir, name)
	cmd := exec.Command("go", "build", "-o", outPath, pkg)
	cmd.Env = withEnv(os.Environ(), map[string]string{"CGO_ENABLED": "0"})
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build sample %s (%s): %v\n%s", name, pkg, err, strings.TrimSpace(string(out)))
	}
	return outPath
}

func runCLI(t *testing.T, binPath string, stdin io.Reader, extraEnv map[string]string, args ...string) (int, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testSampleTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	envOverrides := map[string]string{
		"TZ":                       "UTC",
		"CLAMD_SOCKET":             "",
		"GATEWAY_CLAMD_SOCKET":     "",
		"SCAN_STAGING_ROOT":        "",
		"GATEWAY_DATA_DIR":         "",
		"GATEWAY_TEMP_DIR":         "",
		"GATEWAY_CLEAN_DIR":        "",
		"GATEWAY_QUARANTINE_DIR":   "",
		"GATEWAY_AUDIT_DB_PATH":    "",
		"GATEWAY_AUDIT_JSONL_PATH": "",
		"SCANGATE_BIN":             "",
	}
	for k, v := range extraEnv {
		envOverrides[k] = v
	}
	cmd.Env = withEnv(os.Environ(), envOverrides)
	if stdin != nil {
		cmd.Stdin = stdin
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return exitCodeSuccess, stdout.Bytes(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.Bytes(), stderr.String()
	}
	t.Fatalf("run %s %v: %v (stderr=%q)", binPath, args, err, stderr.String())
	return -1, nil, ""
}

func withEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, replaced := overrides[k]; replaced {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		if v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func requiresAttachmentDownloadHeaders(ft wire.FileType) bool {
	switch ft {
	case wire.FileTypeHTML, wire.FileTypeMarkdown, wire.FileTypeTXT, wire.FileTypeXML, wire.FileTypeSVG:
		return true
	default:
		return false
	}
}

func assertCleanResult(t *testing.T, label, dataDir string, ft wire.FileType, res wire.ScanResult) {
	t.Helper()
	if res.Verdict != wire.VerdictClean || res.Reason != wire.ReasonNone {
		t.Fatalf("%s verdict=%q reason=%q, want CLEAN/none", label, res.Verdict, res.Reason)
	}
	if res.Tenant != testTenant {
		t.Fatalf("%s tenant=%q, want %q", label, res.Tenant, testTenant)
	}
	if res.FileType != ft {
		t.Fatalf("%s file_type=%q, want %q", label, res.FileType, ft)
	}
	if res.SizeBytes <= 0 || res.OriginalSHA256 == "" || res.DeliveredSHA256 == "" {
		t.Fatalf("%s missing size/hashes: %+v", label, res)
	}
	if len(res.EngineVersions) == 0 || res.EngineVersions[0].Engine != clamdEngineName || res.EngineVersions[0].Version == "" {
		t.Fatalf("%s engine_versions=%+v, want clamd entry", label, res.EngineVersions)
	}
	if len(res.SignatureVersions) == 0 || res.SignatureVersions[0] == "" {
		t.Fatalf("%s signature_versions=%v, want non-empty", label, res.SignatureVersions)
	}
	if !strings.HasPrefix(res.StorageRef, cleanStoragePrefix) || res.QuarantineRef != "" {
		t.Fatalf("%s refs invalid: storage=%q quarantine=%q", label, res.StorageRef, res.QuarantineRef)
	}
	if (ft == wire.FileTypeJPEG || ft == wire.FileTypePNG) && res.DeliveredSHA256 == res.OriginalSHA256 {
		t.Fatalf("%s expected image re-encode to change sha256 (%s)", label, res.OriginalSHA256)
	}
	if requiresAttachmentDownloadHeaders(ft) {
		if !strings.HasPrefix(res.Headers[headerContentDisposition], attachmentPrefix) || res.Headers[headerContentTypeOptions] != headerNosniff {
			t.Fatalf("%s missing safe download headers: %+v", label, res.Headers)
		}
	}

	cleanPath := filepath.Join(dataDir, cleanSubdir, filepath.FromSlash(res.StorageRef))
	releasedBytes, err := os.ReadFile(cleanPath)
	if err != nil {
		t.Fatalf("%s read released clean file %q: %v", label, cleanPath, err)
	}
	sum := sha256.Sum256(releasedBytes)
	if gotSHA := hex.EncodeToString(sum[:]); gotSHA != res.DeliveredSHA256 {
		t.Fatalf("%s released sha256=%s != delivered_sha256=%s", label, gotSHA, res.DeliveredSHA256)
	}
}

func assertNonCleanResult(t *testing.T, label, dataDir string, res wire.ScanResult, wantVerdict wire.Verdict, wantReason wire.Reason) {
	t.Helper()
	if res.Verdict != wantVerdict || res.Reason != wantReason {
		t.Fatalf("%s verdict=%q reason=%q, want %q/%q", label, res.Verdict, res.Reason, wantVerdict, wantReason)
	}
	if res.StorageRef != "" {
		t.Fatalf("%s non-clean item must have empty storage_ref, got %q", label, res.StorageRef)
	}
	if wantVerdict == wire.VerdictInfected && res.ThreatRule == "" {
		t.Fatalf("%s INFECTED result missing threat_rule", label)
	}
	if wantReason != wire.ReasonPathRejected {
		if !strings.HasPrefix(res.QuarantineRef, quarantinePrefix) || !strings.HasSuffix(res.QuarantineRef, quarantineSuffix) {
			t.Fatalf("%s quarantine_ref=%q invalid", label, res.QuarantineRef)
		}
		qPath := filepath.Join(dataDir, filepath.FromSlash(res.QuarantineRef))
		if _, err := os.Stat(qPath); err != nil {
			t.Fatalf("%s expected quarantine blob at %q: %v", label, qPath, err)
		}
	}
	unexpectedClean := filepath.Join(dataDir, cleanSubdir, "scans", testTenant, res.ScanID)
	if _, err := os.Stat(unexpectedClean); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s non-clean file unexpectedly present at %q (err=%v)", label, unexpectedClean, err)
	}
}

func TestCLISampleProgramsAndExitCodes(t *testing.T) {
	samples := buildAllSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})
	cliDataDir := t.TempDir()

	t.Run("StatusSample_LiveClamdReadyAndTextMode", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, samples.status, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--json=true",
		)
		if code != exitCodeSuccess {
			t.Fatalf("status sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil {
			t.Fatalf("decode status json: %v\n%s", err, string(stdout))
		}
		if !st.Ready || st.EngineVersion == "" || st.SigVersion == "" ||
			st.FreshnessLevel == wire.FreshnessExpired || st.FreshnessLevel == wire.FreshnessUnreachable ||
			st.SigAgeSeconds < 0 {
			t.Fatalf("unexpected status response: %+v", st)
		}

		textCode, textOut, textErr := runCLI(t, samples.status, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--json=false",
		)
		if textCode != exitCodeSuccess {
			t.Fatalf("status --json=false exit=%d, want 0 (stderr=%q)", textCode, textErr)
		}
		textStr := string(textOut)
		if !strings.Contains(textStr, "ready=true") || !strings.Contains(textStr, st.EngineVersion) {
			t.Fatalf("status --json=false output = %q, want ready=true and engine %q", textStr, st.EngineVersion)
		}
	})

	t.Run("ScanStdinSample_CleanAllTypesAndPipedStdin", func(t *testing.T) {
		for _, ft := range wire.AllowedFileTypes() {
			ft := ft
			t.Run(string(ft), func(t *testing.T) {
				code, stdout, stderr := runCLI(t, samples.scanStdin, nil, nil,
					"--scangate", stack.ScangateBin,
					"--clamd-socket", stack.ClamdSocket,
					"--data-dir", cliDataDir,
					"--tenant", testTenant,
					"--file", stack.Fixtures.Clean[ft],
				)
				if code != exitCodeSuccess {
					t.Fatalf("scan-stdin %s exit=%d, want 0 (stderr=%q stdout=%q)", ft, code, stderr, string(stdout))
				}
				var res wire.ScanResult
				if err := json.Unmarshal(stdout, &res); err != nil {
					t.Fatalf("decode scan-stdin %s json: %v\n%s", ft, err, string(stdout))
				}
				assertCleanResult(t, "scan-stdin/"+string(ft), cliDataDir, ft, res)
			})
		}

		pdfBytes, err := os.ReadFile(stack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil {
			t.Fatalf("read clean pdf fixture: %v", err)
		}
		code, stdout, stderr := runCLI(t, samples.scanStdin, bytes.NewReader(pdfBytes), nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--data-dir", cliDataDir,
			"--tenant", testTenant,
			"--name", "piped-report.pdf",
		)
		if code != exitCodeSuccess {
			t.Fatalf("scan-stdin piped exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var pipedRes wire.ScanResult
		if err := json.Unmarshal(stdout, &pipedRes); err != nil {
			t.Fatalf("decode piped scan-stdin json: %v\n%s", err, string(stdout))
		}
		if pipedRes.InputName != "piped-report.pdf" {
			t.Fatalf("piped input_name=%q, want piped-report.pdf", pipedRes.InputName)
		}
		assertCleanResult(t, "scan-stdin/piped", cliDataDir, wire.FileTypePDF, pipedRes)
	})

	t.Run("ScanStdinSample_ExtendedFileTypes", func(t *testing.T) {
		extTypes := wire.ExtendedFileTypes()
		if len(extTypes) != extendedCleanCount {
			t.Fatalf("extended type count=%d, want %d", len(extTypes), extendedCleanCount)
		}
		for _, ft := range extTypes {
			ft := ft
			t.Run(string(ft), func(t *testing.T) {
				path := stack.Fixtures.ExtendedClean[ft]
				if path == "" {
					t.Fatalf("missing ExtendedClean fixture for %s", ft)
				}
				origBytes, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read extended fixture %q: %v", path, err)
				}
				origSum := sha256.Sum256(origBytes)
				wantOrigSHA := hex.EncodeToString(origSum[:])

				code, stdout, stderr := runCLI(t, samples.scanStdin, nil, nil,
					"--scangate", stack.ScangateBin,
					"--clamd-socket", stack.ClamdSocket,
					"--data-dir", cliDataDir,
					"--tenant", testTenant,
					"--file", path,
				)
				if code != exitCodeSuccess {
					t.Fatalf("scan-stdin extended %s exit=%d, want 0 (stderr=%q stdout=%q)", ft, code, stderr, string(stdout))
				}
				var res wire.ScanResult
				if err := json.Unmarshal(stdout, &res); err != nil {
					t.Fatalf("decode scan-stdin extended %s json: %v\n%s", ft, err, string(stdout))
				}
				if res.OriginalSHA256 != wantOrigSHA || res.DeliveredSHA256 != wantOrigSHA {
					t.Fatalf("scan-stdin extended %s sha256 mismatch: orig=%q delivered=%q want=%q", ft, res.OriginalSHA256, res.DeliveredSHA256, wantOrigSHA)
				}
				assertCleanResult(t, "scan-stdin/extended/"+string(ft), cliDataDir, ft, res)
			})
		}
	})

	t.Run("ScanStdinSample_BlockedAndInfectedExit1WithJSON", func(t *testing.T) {
		// Live clamd classifies DDEDOCX as INFECTED/malware; macros/active_content/wrong_type
		// test cases use MacrosDOCX, JSPDF, OpenActionPDF, WrongTypePDF, and EmptyPDF.
		nonCleanCases := []struct {
			name        string
			path        string
			wantVerdict wire.Verdict
			wantReason  wire.Reason
		}{
			{"eicar_docx", stack.Fixtures.EicarDOCX, wire.VerdictInfected, wire.ReasonMalware},
			{"macros_docx", stack.Fixtures.Blocked.MacrosDOCX, wire.VerdictBlocked, wire.ReasonMacros},
			{"js_pdf", stack.Fixtures.Blocked.JSPDF, wire.VerdictBlocked, wire.ReasonActiveContent},
			{"openaction_pdf", stack.Fixtures.Blocked.OpenActionPDF, wire.VerdictBlocked, wire.ReasonActiveContent},
			{"wrong_type_pdf", stack.Fixtures.Blocked.WrongTypePDF, wire.VerdictBlocked, wire.ReasonWrongType},
			{"empty_pdf", stack.Fixtures.Blocked.EmptyPDF, wire.VerdictBlocked, wire.ReasonWrongType},
		}
		for _, tc := range nonCleanCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runCLI(t, samples.scanStdin, nil, nil,
					"--scangate", stack.ScangateBin,
					"--clamd-socket", stack.ClamdSocket,
					"--data-dir", cliDataDir,
					"--tenant", testTenant,
					"--file", tc.path,
				)
				if code != exitCodeFailure {
					t.Fatalf("scan-stdin %s exit=%d, want 1 (stderr=%q stdout=%q)", tc.name, code, stderr, string(stdout))
				}
				var res wire.ScanResult
				if err := json.Unmarshal(stdout, &res); err != nil {
					t.Fatalf("decode non-clean json for %s: %v\n%s", tc.name, err, string(stdout))
				}
				assertNonCleanResult(t, "scan-stdin/"+tc.name, cliDataDir, res, tc.wantVerdict, tc.wantReason)
			})
		}
	})

	t.Run("ScanPathSample_CleanDirMixedBatchAndPathRejected", func(t *testing.T) {
		singleCode, singleOut, singleErr := runCLI(t, samples.scanPath, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--staging-root", stack.StagingRoot,
			"--data-dir", cliDataDir,
			"--tenant", testTenant,
			"--path", stack.Fixtures.CleanRel[wire.FileTypePDF],
		)
		if singleCode != exitCodeSuccess {
			t.Fatalf("scan-path single clean exit=%d, want 0 (stderr=%q stdout=%q)", singleCode, singleErr, string(singleOut))
		}
		var singleBatch wire.BatchResult
		if err := json.Unmarshal(singleOut, &singleBatch); err != nil {
			t.Fatalf("decode single clean batch: %v\n%s", err, string(singleOut))
		}
		if singleBatch.Total != 1 || singleBatch.Clean != 1 || len(singleBatch.Results) != 1 {
			t.Fatalf("single clean batch = %+v, want total=1 clean=1", singleBatch)
		}
		assertCleanResult(t, "scan-path/single", cliDataDir, wire.FileTypePDF, singleBatch.Results[0])

		cleanDirCode, cleanDirOut, cleanDirErr := runCLI(t, samples.scanPath, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--staging-root", stack.StagingRoot,
			"--data-dir", cliDataDir,
			"--tenant", testTenant,
			"--path", cleanSubdir,
		)
		if cleanDirCode != exitCodeSuccess {
			t.Fatalf("scan-path clean dir exit=%d, want 0 (stderr=%q stdout=%q)", cleanDirCode, cleanDirErr, string(cleanDirOut))
		}
		var cleanBatch wire.BatchResult
		if err := json.Unmarshal(cleanDirOut, &cleanBatch); err != nil {
			t.Fatalf("decode clean dir batch: %v\n%s", err, string(cleanDirOut))
		}
		if cleanBatch.Total != cleanCleanCount || cleanBatch.Clean != cleanCleanCount || cleanBatch.Blocked != 0 || cleanBatch.Infected != 0 || len(cleanBatch.Results) != cleanCleanCount {
			t.Fatalf("clean dir batch = %+v, want total=%d clean=%d", cleanBatch, cleanCleanCount, cleanCleanCount)
		}
		for _, item := range cleanBatch.Results {
			if item.Verdict != wire.VerdictClean || item.StorageRef == "" {
				t.Fatalf("clean dir item not CLEAN: %+v", item)
			}
		}

		mixedCode, mixedOut, mixedErr := runCLI(t, samples.scanPath, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--staging-root", stack.StagingRoot,
			"--data-dir", cliDataDir,
			"--tenant", testTenant,
			"--path", stack.Fixtures.MixedBatchRel,
		)
		if mixedCode != exitCodeFailure {
			t.Fatalf("scan-path mixed exit=%d, want 1 (stderr=%q stdout=%q)", mixedCode, mixedErr, string(mixedOut))
		}
		var mixedBatch wire.BatchResult
		if err := json.Unmarshal(mixedOut, &mixedBatch); err != nil {
			t.Fatalf("decode mixed batch: %v\n%s", err, string(mixedOut))
		}
		if mixedBatch.Total != mixedBatchTotal || mixedBatch.Clean != mixedBatchClean ||
			mixedBatch.Blocked != mixedBatchBlocked || mixedBatch.Infected != mixedBatchInfected ||
			mixedBatch.Suspect != 0 || mixedBatch.Error != 0 || len(mixedBatch.Results) != mixedBatchTotal {
			t.Fatalf("mixed batch counts = %+v, want total=%d clean=%d blocked=%d infected=%d",
				mixedBatch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
		}

		byBase := make(map[string]wire.ScanResult, len(mixedBatch.Results))
		for _, item := range mixedBatch.Results {
			byBase[filepath.Base(item.InputName)] = item
		}
		expectedMixed := []struct {
			name        string
			verdict     wire.Verdict
			reason      wire.Reason
			fileType    wire.FileType
			expectClean bool
		}{
			{"clean.pdf", wire.VerdictClean, wire.ReasonNone, wire.FileTypePDF, true},
			{"clean.md", wire.VerdictClean, wire.ReasonNone, wire.FileTypeMarkdown, true},
			{"macros.docx", wire.VerdictBlocked, wire.ReasonMacros, "", false},
			{"js.pdf", wire.VerdictBlocked, wire.ReasonActiveContent, "", false},
			{"wrong_type.pdf", wire.VerdictBlocked, wire.ReasonWrongType, "", false},
			{"empty.pdf", wire.VerdictBlocked, wire.ReasonWrongType, "", false},
			{"escape-link.pdf", wire.VerdictBlocked, wire.ReasonPathRejected, "", false},
			{"eicar.docx", wire.VerdictInfected, wire.ReasonMalware, "", false},
		}
		for _, exp := range expectedMixed {
			item, ok := byBase[exp.name]
			if !ok {
				t.Fatalf("mixed batch missing item %q (got keys=%v)", exp.name, byBase)
			}
			if exp.expectClean {
				assertCleanResult(t, "mixed/"+exp.name, cliDataDir, exp.fileType, item)
			} else {
				assertNonCleanResult(t, "mixed/"+exp.name, cliDataDir, item, exp.verdict, exp.reason)
			}
		}

		travCode, travOut, travErr := runCLI(t, samples.scanPath, nil, nil,
			"--scangate", stack.ScangateBin,
			"--clamd-socket", stack.ClamdSocket,
			"--staging-root", stack.StagingRoot,
			"--data-dir", cliDataDir,
			"--tenant", testTenant,
			"--path", stack.Fixtures.TraversalRel,
		)
		if travCode != exitCodeFailure {
			t.Fatalf("scan-path traversal exit=%d, want 1 (stderr=%q stdout=%q)", travCode, travErr, string(travOut))
		}
		var travBatch wire.BatchResult
		if err := json.Unmarshal(travOut, &travBatch); err != nil {
			t.Fatalf("decode traversal batch: %v\n%s", err, string(travOut))
		}
		if travBatch.Total != 1 || travBatch.Blocked != 1 || len(travBatch.Results) != 1 {
			t.Fatalf("traversal batch = %+v, want total=1 blocked=1", travBatch)
		}
		assertNonCleanResult(t, "scan-path/traversal", cliDataDir, travBatch.Results[0], wire.VerdictBlocked, wire.ReasonPathRejected)
	})

	t.Run("DirectScangateCLI_EnvFallback", func(t *testing.T) {
		env := map[string]string{
			"CLAMD_SOCKET":      stack.ClamdSocket,
			"SCAN_STAGING_ROOT": stack.StagingRoot,
			"GATEWAY_DATA_DIR":  cliDataDir,
		}
		code, stdout, stderr := runCLI(t, stack.ScangateBin, nil, env, "status")
		if code != exitCodeSuccess {
			t.Fatalf("direct scangate status exit=%d, want 0 (stderr=%q)", code, stderr)
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil || !st.Ready {
			t.Fatalf("direct scangate status = (%+v, %v), want ready=true", st, err)
		}

		pdfBytes, err := os.ReadFile(stack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil {
			t.Fatalf("read clean pdf: %v", err)
		}
		code, stdout, stderr = runCLI(t, stack.ScangateBin, bytes.NewReader(pdfBytes), env, "scan", "--tenant", testTenant, "--stdin", "direct.pdf")
		if code != exitCodeSuccess {
			t.Fatalf("direct scangate scan --stdin exit=%d, want 0 (stderr=%q)", code, stderr)
		}
		var res wire.ScanResult
		if err := json.Unmarshal(stdout, &res); err != nil {
			t.Fatalf("decode direct scangate scan result: %v\n%s", err, string(stdout))
		}
		assertCleanResult(t, "direct/stdin", cliDataDir, wire.FileTypePDF, res)
	})
}

func TestCLIUsageAndStaleStatusErrors(t *testing.T) {
	samples := buildAllSamples(t)
	scangateBin, err := harness.BuildScangate(t.TempDir())
	if err != nil {
		t.Fatalf("build scangate: %v", err)
	}
	manifest, err := fixtures.GenerateAll(t.TempDir())
	if err != nil {
		t.Fatalf("generate fixtures: %v", err)
	}

	t.Run("StaleClamdSocket_StatusAndScanRefusal", func(t *testing.T) {
		staleSock := harness.StartStaleClamdSocket(t)
		staleDataDir := t.TempDir()

		code, stdout, stderr := runCLI(t, samples.status, nil, nil,
			"--scangate", scangateBin,
			"--clamd-socket", staleSock,
		)
		if code != exitCodeFailure {
			t.Fatalf("stale status sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil {
			t.Fatalf("decode stale status json: %v\n%s", err, string(stdout))
		}
		if st.Ready || st.FreshnessLevel != wire.FreshnessExpired {
			t.Fatalf("stale status = %+v, want ready=false freshness=expired", st)
		}

		code, stdout, stderr = runCLI(t, samples.scanStdin, nil, nil,
			"--scangate", scangateBin,
			"--clamd-socket", staleSock,
			"--data-dir", staleDataDir,
			"--tenant", testTenant,
			"--file", manifest.Clean[wire.FileTypePDF],
		)
		if code != exitCodeFailure {
			t.Fatalf("stale scan-stdin exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var stdinRes wire.ScanResult
		if err := json.Unmarshal(stdout, &stdinRes); err != nil {
			t.Fatalf("decode stale scan-stdin json: %v\n%s", err, string(stdout))
		}
		if stdinRes.Verdict != wire.VerdictError || stdinRes.Reason != wire.ReasonStaleSignatures || stdinRes.StorageRef != "" {
			t.Fatalf("stale scan-stdin = %+v, want ERROR/stale_signatures", stdinRes)
		}

		code, stdout, stderr = runCLI(t, samples.scanPath, nil, nil,
			"--scangate", scangateBin,
			"--clamd-socket", staleSock,
			"--staging-root", manifest.StagingRoot,
			"--data-dir", staleDataDir,
			"--tenant", testTenant,
			"--path", manifest.CleanRel[wire.FileTypePDF],
		)
		if code != exitCodeFailure {
			t.Fatalf("stale scan-path exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var batch wire.BatchResult
		if err := json.Unmarshal(stdout, &batch); err != nil {
			t.Fatalf("decode stale scan-path json: %v\n%s", err, string(stdout))
		}
		if batch.Total != 1 || batch.Error != 1 || batch.Clean != 0 || len(batch.Results) != 1 {
			t.Fatalf("stale batch = %+v, want total=1 error=1", batch)
		}
		if batch.Results[0].Verdict != wire.VerdictError || batch.Results[0].Reason != wire.ReasonStaleSignatures {
			t.Fatalf("stale batch item = %+v, want ERROR/stale_signatures", batch.Results[0])
		}

		entries, err := os.ReadDir(filepath.Join(staleDataDir, cleanSubdir))
		if err != nil {
			t.Fatalf("read stale clean dir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected 0 clean entries under stale run, got %d", len(entries))
		}
	})

	t.Run("UnreachableClamdSocket_StatusAndScanExit1", func(t *testing.T) {
		missingSock := filepath.Join(t.TempDir(), "missing-clamd.sock")
		unreachDataDir := t.TempDir()

		code, stdout, stderr := runCLI(t, samples.status, nil, nil,
			"--scangate", scangateBin,
			"--clamd-socket", missingSock,
		)
		if code != exitCodeFailure {
			t.Fatalf("unreachable status exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil {
			t.Fatalf("decode unreachable status json: %v\n%s", err, string(stdout))
		}
		if st.Ready || st.FreshnessLevel != wire.FreshnessUnreachable {
			t.Fatalf("unreachable status = %+v, want ready=false freshness=unreachable", st)
		}

		code, stdout, stderr = runCLI(t, samples.scanStdin, nil, nil,
			"--scangate", scangateBin,
			"--clamd-socket", missingSock,
			"--data-dir", unreachDataDir,
			"--tenant", testTenant,
			"--file", manifest.Clean[wire.FileTypePDF],
		)
		if code != exitCodeFailure {
			t.Fatalf("unreachable scan-stdin exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var res wire.ScanResult
		if err := json.Unmarshal(stdout, &res); err != nil {
			t.Fatalf("decode unreachable scan-stdin json: %v\n%s", err, string(stdout))
		}
		if res.Verdict != wire.VerdictError || res.Reason != wire.ReasonScannerError || res.StorageRef != "" {
			t.Fatalf("unreachable scan-stdin = %+v, want ERROR/scanner_error", res)
		}
	})

	t.Run("UsageErrorsAndInvalidTenantExit2", func(t *testing.T) {
		cases := []struct {
			name string
			bin  string
			args []string
		}{
			{"scangate_no_args", scangateBin, nil},
			{"scangate_unknown_subcommand", scangateBin, []string{"bogus"}},
			{"scangate_status_unknown_flag", scangateBin, []string{"status", "--no-such-flag"}},
			{"scangate_status_positional_arg", scangateBin, []string{"status", "extra"}},
			{"scangate_scan_missing_target", scangateBin, []string{"scan"}},
			{"scangate_scan_empty_stdin_name", scangateBin, []string{"scan", "--stdin", "  "}},
			{"scangate_scan_stdin_and_path", scangateBin, []string{"scan", "--stdin", "a.pdf", "extra.pdf"}},
			{"scangate_scan_invalid_tenant_traversal", scangateBin, []string{"scan", "--tenant", "../bad", "--stdin", "a.pdf"}},
			{"scangate_scan_invalid_tenant_leading_dot", scangateBin, []string{"scan", "--tenant", ".bad", "--stdin", "a.pdf"}},
			{"scangate_scan_invalid_tenant_slash", scangateBin, []string{"scan", "--tenant", "bad/tenant", "--stdin", "a.pdf"}},
			{"sample_status_unknown_flag", samples.status, []string{"--unknown-flag"}},
			{"sample_status_positional_arg", samples.status, []string{"extra"}},
			{"sample_scan_path_missing_path", samples.scanPath, []string{"--scangate", scangateBin}},
			{"sample_scan_path_invalid_tenant", samples.scanPath, []string{"--scangate", scangateBin, "--tenant", "../bad", "--path", "clean/clean.pdf"}},
			{"sample_scan_path_positional_arg", samples.scanPath, []string{"--scangate", scangateBin, "--path", "clean/clean.pdf", "extra"}},
			{"sample_scan_stdin_missing_name", samples.scanStdin, []string{"--scangate", scangateBin}},
			{"sample_scan_stdin_dir_as_file", samples.scanStdin, []string{"--scangate", scangateBin, "--file", manifest.MixedBatchDir}},
			{"sample_scan_stdin_invalid_tenant", samples.scanStdin, []string{"--scangate", scangateBin, "--tenant", "bad/tenant", "--name", "a.pdf"}},
			{"sample_scan_stdin_positional_arg", samples.scanStdin, []string{"--scangate", scangateBin, "--name", "a.pdf", "extra"}},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				code, _, _ := runCLI(t, tc.bin, nil, nil, tc.args...)
				if code != exitCodeUsage {
					t.Fatalf("%s exit=%d, want %d", tc.name, code, exitCodeUsage)
				}
			})
		}
	})
}
