package main

import (
	"bufio"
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
	"sync"
	"syscall"
	"testing"
	"time"

	"testapps/internal/fixtures"
	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	testTenantParity          = "tenant-scandir"
	testTenantInFlight        = "tenant-inflight"
	testSubdirMode            = 0o750
	testFileMode              = 0o640
	testFIFOMode              = 0o600
	testUnreadableMode        = 0o000
	testCommandTimeout        = 90 * time.Second
	testPipeLineTimeout       = 60 * time.Second
	testLineBufCap            = 16
	secondScanIndex           = 1
	expectedMinMismatchFields = 2
	expectedMixedCount        = 6
	expectedCleanCount        = 3
	expectedBlockedCnt        = 2
	expectedInfectedCnt       = 1
	customDirSubdir           = "custom"
	stagingDirSubdir          = "staging"
)

func buildScandirBinary(t *testing.T) string {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "scandir")
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Env = withEnvOverrides(os.Environ(), map[string]string{"CGO_ENABLED": "0"})
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build scandir binary: %v\n%s", err, strings.TrimSpace(string(out)))
	}
	return outPath
}

func runCompiledScandir(t *testing.T, binPath string, args ...string) (int, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = withEnvOverrides(os.Environ(), map[string]string{
		"TZ":                       "UTC",
		"CLAMD_SOCKET":             "",
		"GATEWAY_CLAMD_SOCKET":     "",
		"GATEWAY_DATA_DIR":         "",
		"GATEWAY_TEMP_DIR":         "",
		"GATEWAY_CLEAN_DIR":        "",
		"GATEWAY_QUARANTINE_DIR":   "",
		"GATEWAY_QUARANTINE_KEY":   "",
		"GATEWAY_AUDIT_DB_PATH":    "",
		"GATEWAY_AUDIT_JSONL_PATH": "",
		"SCAN_STAGING_ROOT":        "",
	})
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

func withEnvOverrides(base []string, overrides map[string]string) []string {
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

func copyFixtureFile(t *testing.T, srcPath, dstPath string) string {
	t.Helper()
	data, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read fixture %q: %v", srcPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), testSubdirMode); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(dstPath), err)
	}
	if err := os.WriteFile(dstPath, data, testFileMode); err != nil {
		t.Fatalf("write %q: %v", dstPath, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestScanDirParityAndErrors(t *testing.T) {
	scandirBin := buildScandirBinary(t)
	fx, err := fixtures.GenerateAll(t.TempDir())
	if err != nil {
		t.Fatalf("generate fixtures: %v", err)
	}

	t.Run("LiveParityMixedCleanBlockedInfectedAndNestedDocs", func(t *testing.T) {
		docsDir := t.TempDir()
		expected := []struct {
			relPath  string
			verdict  wire.Verdict
			reason   wire.Reason
			fileType wire.FileType
			sha256   string
		}{
			{
				relPath:  "custom/01-clean.pdf",
				verdict:  wire.VerdictClean,
				reason:   wire.ReasonNone,
				fileType: wire.FileTypePDF,
				sha256:   copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(docsDir, "01-clean.pdf")),
			},
			{
				relPath:  "custom/02-clean.jpg",
				verdict:  wire.VerdictClean,
				reason:   wire.ReasonNone,
				fileType: wire.FileTypeJPEG,
				sha256:   copyFixtureFile(t, fx.Clean[wire.FileTypeJPEG], filepath.Join(docsDir, "02-clean.jpg")),
			},
			{
				relPath:  "custom/03-macros.docx",
				verdict:  wire.VerdictBlocked,
				reason:   wire.ReasonMacros,
				fileType: wire.FileTypeDOCX,
				sha256:   copyFixtureFile(t, fx.Blocked.MacrosDOCX, filepath.Join(docsDir, "03-macros.docx")),
			},
			{
				relPath:  "custom/04-js.pdf",
				verdict:  wire.VerdictBlocked,
				reason:   wire.ReasonActiveContent,
				fileType: wire.FileTypePDF,
				sha256:   copyFixtureFile(t, fx.Blocked.JSPDF, filepath.Join(docsDir, "04-js.pdf")),
			},
			{
				relPath:  "custom/05-eicar.docx",
				verdict:  wire.VerdictInfected,
				reason:   wire.ReasonMalware,
				fileType: wire.FileTypeDOCX,
				sha256:   copyFixtureFile(t, fx.EicarDOCX, filepath.Join(docsDir, "05-eicar.docx")),
			},
			{
				relPath:  "custom/nested/06-clean.md",
				verdict:  wire.VerdictClean,
				reason:   wire.ReasonNone,
				fileType: wire.FileTypeMarkdown,
				sha256:   copyFixtureFile(t, fx.Clean[wire.FileTypeMarkdown], filepath.Join(docsDir, "nested", "06-clean.md")),
			},
		}
		if err := os.WriteFile(filepath.Join(docsDir, ".hidden-ignored.txt"), []byte("ignored hidden file"), testFileMode); err != nil {
			t.Fatalf("write hidden file: %v", err)
		}

		code, stdout, stderr := runCompiledScandir(t, scandirBin,
			"--dir", docsDir,
			"--tenant", testTenantParity,
			"--json",
		)
		if code != exitCodeSuccess {
			t.Fatalf("scandir exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}

		var report ScanDirReport
		if err := json.Unmarshal(stdout, &report); err != nil {
			t.Fatalf("decode ScanDirReport json: %v\nstdout=%s", err, string(stdout))
		}
		if report.Tenant != testTenantParity || report.Dir == "" {
			t.Fatalf("unexpected report header: %+v", report)
		}
		if report.Total != expectedMixedCount || report.Matched != expectedMixedCount || report.Mismatched != 0 ||
			report.Clean != expectedCleanCount || report.Blocked != expectedBlockedCnt ||
			report.Infected != expectedInfectedCnt || report.Suspect != 0 || report.Error != 0 ||
			!report.AllParityOK || report.ExitCode != exitCodeSuccess {
			t.Fatalf("unexpected report counts: %+v", report)
		}
		if len(report.Files) != len(expected) {
			t.Fatalf("report files count=%d, want %d", len(report.Files), len(expected))
		}

		wantProgress := []string{
			"[1/6] CLEAN     custom/01-clean.pdf              parity=OK",
			"[2/6] CLEAN     custom/02-clean.jpg              parity=OK",
			"[3/6] BLOCKED   custom/03-macros.docx            parity=OK  reason=macros",
			"[4/6] BLOCKED   custom/04-js.pdf                 parity=OK  reason=active_content",
			"[5/6] INFECTED  custom/05-eicar.docx             parity=OK  reason=malware",
			"[6/6] CLEAN     custom/nested/06-clean.md        parity=OK",
		}
		if strings.Contains(stderr, "sha=") {
			t.Fatalf("stderr unexpectedly contains sha= token:\n%s", stderr)
		}
		for idx, exp := range expected {
			got := report.Files[idx]
			if got.Path != exp.relPath || !got.Parity || len(got.MismatchDetails) != 0 {
				t.Fatalf("file[%d] path/parity=%+v, want %q parity=true", idx, got, exp.relPath)
			}
			if got.Verdict != exp.verdict || got.Reason != exp.reason || got.FileType != exp.fileType || got.OriginalSHA256 != exp.sha256 {
				t.Fatalf("file[%d] (%s) = (%s/%s/%s/%s), want (%s/%s/%s/%s)",
					idx, exp.relPath, got.Verdict, got.Reason, got.FileType, got.OriginalSHA256,
					exp.verdict, exp.reason, exp.fileType, exp.sha256)
			}
			for _, iface := range []InterfaceSummary{got.REST, got.GRPC, got.CLI} {
				if iface.Error != "" || iface.Verdict != exp.verdict || iface.Reason != exp.reason ||
					iface.FileType != exp.fileType || iface.OriginalSHA256 != exp.sha256 {
					t.Fatalf("file[%d] (%s) interface summary mismatch: %+v", idx, exp.relPath, iface)
				}
			}

			expPrefix := wantProgress[idx]
			if !strings.Contains(stderr, expPrefix) {
				t.Fatalf("stderr missing progress line %q\nfull stderr:\n%s", expPrefix, stderr)
			}
		}
	})

	t.Run("CausalInFlightProgressObservedBeforeScan2Completes", func(t *testing.T) {
		docsDir := t.TempDir()
		sha1 := copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(docsDir, "01-first.pdf"))
		copyFixtureFile(t, fx.Clean[wire.FileTypeMarkdown], filepath.Join(docsDir, "02-second.md"))

		pr, pw := io.Pipe()
		defer func() { _ = pr.Close() }()

		scan2Entered := make(chan struct{})
		releaseScan2 := make(chan struct{})
		var scan2Once sync.Once

		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()

		deps := defaultScanDeps()
		baseScan := deps.scanFile
		deps.scanFile = func(sctx context.Context, stack *harness.ProcessStack, cliDataDir, tenant, rel, fullPath string, index, total int) interfaceResults {
			if index == secondScanIndex {
				scan2Once.Do(func() { close(scan2Entered) })
				select {
				case <-releaseScan2:
				case <-sctx.Done():
					return interfaceResults{restErr: sctx.Err(), grpcErr: sctx.Err(), cliErr: sctx.Err()}
				}
			}
			return baseScan(sctx, stack, cliDataDir, tenant, rel, fullPath, index, total)
		}

		lineCh := make(chan string, testLineBufCap)
		scanDone := make(chan error, 1)
		go func() {
			scanner := bufio.NewScanner(pr)
			for scanner.Scan() {
				lineCh <- scanner.Text()
			}
			close(lineCh)
			scanDone <- scanner.Err()
		}()

		var stdout bytes.Buffer
		runDone := make(chan int, 1)
		go func() {
			defer func() { _ = pw.Close() }()
			runDone <- run(ctx, []string{docsDir, "--tenant", testTenantInFlight}, &stdout, pw, deps)
		}()

		select {
		case <-scan2Entered:
		case code := <-runDone:
			t.Fatalf("run exited early (%d) before entering scan 2", code)
		case <-time.After(testPipeLineTimeout):
			t.Fatal("timed out waiting for scan 2 to enter in-flight hook")
		}

		// Scan 2 is blocked on releaseScan2; [1/2] must already be flushed to stderr.
		var sawFirst bool
		deadline := time.NewTimer(testPipeLineTimeout)
		defer deadline.Stop()
		for !sawFirst {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("stderr pipe closed before [1/2] line arrived")
				}
				wantLine := "[1/2] CLEAN     custom/01-first.pdf              parity=OK"
				if line == wantLine {
					sawFirst = true
				}
			case <-deadline.C:
				t.Fatal("timed out waiting for [1/2] stderr line while scan 2 was gated")
			}
		}

		select {
		case code := <-runDone:
			t.Fatalf("run completed (%d) while scan 2 was still gated", code)
		default:
		}

		close(releaseScan2)

		var sawSecond bool
		wantSecond := "[2/2] CLEAN     custom/02-second.md              parity=OK"
		for line := range lineCh {
			if line == wantSecond {
				sawSecond = true
			}
		}
		if err := <-scanDone; err != nil {
			t.Fatalf("read stderr pipe: %v", err)
		}

		var exitCode int
		select {
		case exitCode = <-runDone:
		case <-time.After(testPipeLineTimeout):
			t.Fatal("timed out waiting for run to complete after releasing scan 2")
		}
		if exitCode != exitCodeSuccess {
			t.Fatalf("in-flight run exit=%d, want 0 (stdout=%q)", exitCode, stdout.String())
		}
		if !sawSecond {
			t.Fatal("did not observe [2/2] progress line on stderr")
		}
		summary := stdout.String()
		if !strings.Contains(summary, "scandir summary: "+docsDir+" (tenant="+testTenantInFlight+")") ||
			!strings.Contains(summary, "  Total: 2 | Parity: 2/2 (PASS) | Clean: 2 | Blocked: 0 | Infected: 0 | Suspect: 0 | Error: 0") ||
			!strings.Contains(summary, "  FILE") ||
			!strings.Contains(summary, "custom/01-first.pdf") ||
			!strings.Contains(summary, sha1[:shortSHALength]) ||
			!strings.Contains(summary, "custom/02-second.md") {
			t.Fatalf("unexpected human summary output:\n%s", summary)
		}
	})

	t.Run("InvalidUsageTenantAndDirectoryInputsExit2", func(t *testing.T) {
		validDir := t.TempDir()
		copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(validDir, "ok.pdf"))
		outsideFile := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(outsideFile, []byte("outside target"), testFileMode); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name  string
			setup func(t *testing.T) []string
		}{
			{
				name:  "no_args",
				setup: func(t *testing.T) []string { return nil },
			},
			{
				name:  "unknown_flag",
				setup: func(t *testing.T) []string { return []string{"--no-such-flag", validDir} },
			},
			{
				name:  "both_dir_flag_and_positional",
				setup: func(t *testing.T) []string { return []string{"--dir", validDir, validDir} },
			},
			{
				name:  "extra_positional_arg",
				setup: func(t *testing.T) []string { return []string{validDir, validDir} },
			},
			{
				name:  "empty_dir_flag",
				setup: func(t *testing.T) []string { return []string{"--dir", "   "} },
			},
			{
				name:  "empty_dir_flag_with_positional",
				setup: func(t *testing.T) []string { return []string{"--dir", "", validDir} },
			},
			{
				name:  "whitespace_dir_flag_with_positional",
				setup: func(t *testing.T) []string { return []string{validDir, "--dir", "   "} },
			},
			{
				name:  "invalid_tenant_traversal",
				setup: func(t *testing.T) []string { return []string{"--dir", validDir, "--tenant", "../bad"} },
			},
			{
				name:  "invalid_tenant_leading_dot",
				setup: func(t *testing.T) []string { return []string{"--dir", validDir, "--tenant", ".bad"} },
			},
			{
				name:  "invalid_tenant_slash",
				setup: func(t *testing.T) []string { return []string{"--dir", validDir, "--tenant", "bad/tenant"} },
			},
			{
				name: "missing_dir",
				setup: func(t *testing.T) []string {
					return []string{filepath.Join(t.TempDir(), "does-not-exist")}
				},
			},
			{
				name: "regular_file_instead_of_dir",
				setup: func(t *testing.T) []string {
					return []string{outsideFile}
				},
			},
			{
				name: "symlink_root_dir",
				setup: func(t *testing.T) []string {
					linkRoot := filepath.Join(t.TempDir(), "link-root")
					if err := os.Symlink(validDir, linkRoot); err != nil {
						t.Fatal(err)
					}
					return []string{linkRoot}
				},
			},
			{
				name: "empty_dir",
				setup: func(t *testing.T) []string {
					return []string{t.TempDir()}
				},
			},
			{
				name: "hidden_only_dir",
				setup: func(t *testing.T) []string {
					dir := t.TempDir()
					if err := os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("hidden"), testFileMode); err != nil {
						t.Fatal(err)
					}
					return []string{dir}
				},
			},
			{
				name: "symlink_escape_inside_dir",
				setup: func(t *testing.T) []string {
					dir := t.TempDir()
					copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(dir, "01-valid.pdf"))
					if err := os.Symlink(outsideFile, filepath.Join(dir, "02-escape.pdf")); err != nil {
						t.Fatal(err)
					}
					return []string{dir}
				},
			},
			{
				name: "symlink_escape_inside_hidden_dir",
				setup: func(t *testing.T) []string {
					dir := t.TempDir()
					copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(dir, "01-valid.pdf"))
					hiddenDir := filepath.Join(dir, ".git")
					if err := os.Mkdir(hiddenDir, testSubdirMode); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outsideFile, filepath.Join(hiddenDir, "escape")); err != nil {
						t.Fatal(err)
					}
					return []string{dir}
				},
			},
			{
				name: "fifo_special_file_inside_dir",
				setup: func(t *testing.T) []string {
					dir := t.TempDir()
					copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(dir, "01-valid.pdf"))
					if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), testFIFOMode); err != nil {
						t.Fatal(err)
					}
					return []string{dir}
				},
			},
			{
				name: "unreadable_file_inside_dir",
				setup: func(t *testing.T) []string {
					if os.Geteuid() == 0 {
						t.Skip("root bypasses DAC file permissions")
					}
					dir := t.TempDir()
					locked := filepath.Join(dir, "locked.pdf")
					copyFixtureFile(t, fx.Clean[wire.FileTypePDF], locked)
					if err := os.Chmod(locked, testUnreadableMode); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(locked, testFileMode) })
					return []string{dir}
				},
			},
			{
				name: "unreadable_dir",
				setup: func(t *testing.T) []string {
					if os.Geteuid() == 0 {
						t.Skip("root bypasses DAC directory permissions")
					}
					dir := t.TempDir()
					copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(dir, "ok.pdf"))
					if err := os.Chmod(dir, testUnreadableMode); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(dir, testSubdirMode) })
					return []string{dir}
				},
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				args := tc.setup(t)
				code, _, stderr := runCompiledScandir(t, scandirBin, args...)
				if code != exitCodeUsage {
					t.Fatalf("%s exit=%d, want %d (stderr=%q)", tc.name, code, exitCodeUsage, stderr)
				}
				if strings.TrimSpace(stderr) == "" {
					t.Fatalf("%s expected diagnostic message on stderr", tc.name)
				}
			})
		}
	})

	t.Run("SimulatedMismatchErrorVerdictAndExistingRuntimeExit1", func(t *testing.T) {
		docsDir := t.TempDir()
		docSHA := copyFixtureFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(docsDir, "sample.pdf"))

		stagedHarnessStack := func(t *testing.T) func(context.Context, harness.ProcessConfig) (*harness.ProcessStack, error) {
			return func(_ context.Context, cfg harness.ProcessConfig) (*harness.ProcessStack, error) {
				stagingRoot := filepath.Join(t.TempDir(), stagingDirSubdir)
				paths, stageErr := harness.StageCustomDocs(cfg.CustomDocsDir, stagingRoot)
				if stageErr != nil {
					return nil, stageErr
				}
				return &harness.ProcessStack{
					StagingRoot:     stagingRoot,
					CustomDocsPaths: paths,
				}, nil
			}
		}

		t.Run("parity_mismatch_returns_exit_1", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			deps := scanDeps{
				startProcess: stagedHarnessStack(t),
				scanFile: func(_ context.Context, _ *harness.ProcessStack, _, _, _, _ string, _, _ int) interfaceResults {
					clean := wire.ScanResult{
						Verdict:        wire.VerdictClean,
						Reason:         wire.ReasonNone,
						FileType:       wire.FileTypePDF,
						OriginalSHA256: docSHA,
					}
					blocked := wire.ScanResult{
						Verdict:        wire.VerdictBlocked,
						Reason:         wire.ReasonActiveContent,
						FileType:       wire.FileTypePDF,
						OriginalSHA256: docSHA,
					}
					return interfaceResults{rest: clean, grpc: blocked, cli: clean}
				},
			}

			code := run(context.Background(), []string{"--dir", docsDir, "--json"}, &stdout, &stderr, deps)
			if code != exitCodeFailure {
				t.Fatalf("mismatch exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
			}
			if !strings.Contains(stderr.String(), "parity=MISMATCH") {
				t.Fatalf("stderr missing parity=MISMATCH: %q", stderr.String())
			}
			var report ScanDirReport
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode mismatch json: %v\n%s", err, stdout.String())
			}
			if report.Mismatched != 1 || report.Matched != 0 || report.AllParityOK || report.ExitCode != exitCodeFailure {
				t.Fatalf("unexpected mismatch report: %+v", report)
			}
			if len(report.Files) != 1 || report.Files[0].Parity || len(report.Files[0].MismatchDetails) < expectedMinMismatchFields {
				t.Fatalf("unexpected mismatch file details: %+v", report.Files)
			}
		})

		t.Run("error_verdict_even_with_interface_agreement_returns_exit_1", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			deps := scanDeps{
				startProcess: stagedHarnessStack(t),
				scanFile: func(_ context.Context, _ *harness.ProcessStack, _, _, _, _ string, _, _ int) interfaceResults {
					errRes := wire.ScanResult{
						Verdict:        wire.VerdictError,
						Reason:         wire.ReasonScannerError,
						FileType:       wire.FileTypePDF,
						OriginalSHA256: docSHA,
					}
					return interfaceResults{rest: errRes, grpc: errRes, cli: errRes}
				},
			}

			code := run(context.Background(), []string{"--dir", docsDir, "--json"}, &stdout, &stderr, deps)
			if code != exitCodeFailure {
				t.Fatalf("ERROR verdict exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
			}
			var report ScanDirReport
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode error verdict json: %v\n%s", err, stdout.String())
			}
			if report.Error != 1 || report.ExitCode != exitCodeFailure || report.Matched != 1 {
				t.Fatalf("unexpected error verdict report: %+v", report)
			}
		})

		t.Run("interface_exec_error_returns_exit_1", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			deps := scanDeps{
				startProcess: stagedHarnessStack(t),
				scanFile: func(_ context.Context, _ *harness.ProcessStack, _, _, _, _ string, _, _ int) interfaceResults {
					clean := wire.ScanResult{
						Verdict:        wire.VerdictClean,
						Reason:         wire.ReasonNone,
						FileType:       wire.FileTypePDF,
						OriginalSHA256: docSHA,
					}
					return interfaceResults{
						rest:   clean,
						grpc:   clean,
						cliErr: errors.New("simulated cli scan failure"),
					}
				},
			}

			code := run(context.Background(), []string{"--dir", docsDir, "--json"}, &stdout, &stderr, deps)
			if code != exitCodeFailure {
				t.Fatalf("interface error exit=%d, want 1 (stderr=%q)", code, stderr.String())
			}
			var report ScanDirReport
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode interface error json: %v\n%s", err, stdout.String())
			}
			if report.Mismatched != 1 || report.AllParityOK || report.Files[0].CLI.Error == "" {
				t.Fatalf("unexpected interface error report: %+v", report)
			}
		})

		t.Run("explicit_runtime_dir_with_existing_custom_fails_cleanly_exit_1", func(t *testing.T) {
			runtimeDir := t.TempDir()
			existingCustom := filepath.Join(runtimeDir, stagingDirSubdir, customDirSubdir)
			if err := os.MkdirAll(existingCustom, testSubdirMode); err != nil {
				t.Fatal(err)
			}
			sentinelFile := filepath.Join(existingCustom, "existing.md")
			sentinelBytes := []byte("preserve existing staged file\n")
			if err := os.WriteFile(sentinelFile, sentinelBytes, testFileMode); err != nil {
				t.Fatal(err)
			}

			code, _, stderr := runCompiledScandir(t, scandirBin,
				"--dir", docsDir,
				"--runtime-dir", runtimeDir,
			)
			if code != exitCodeFailure {
				t.Fatalf("existing runtime custom dir exit=%d, want 1 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, "already exists") {
				t.Fatalf("expected explicit already-exists error on stderr, got: %q", stderr)
			}
			afterBytes, err := os.ReadFile(sentinelFile)
			if err != nil || !bytes.Equal(afterBytes, sentinelBytes) {
				t.Fatalf("existing staged file was altered or removed (err=%v)", err)
			}
		})
	})
}

func TestFormatProgressLine(t *testing.T) {
	cases := []struct {
		name  string
		idx   int
		total int
		entry FileParityReport
		want  string
	}{
		{
			name:  "clean_double_digit_total_right_aligned_index",
			idx:   0,
			total: 11,
			entry: FileParityReport{
				Path:    "custom/w3c-dummy.pdf",
				Verdict: wire.VerdictClean,
				Reason:  wire.ReasonNone,
				Parity:  true,
			},
			want: "[ 1/11] CLEAN     custom/w3c-dummy.pdf             parity=OK",
		},
		{
			name:  "explicit_none_reason_omitted",
			idx:   10,
			total: 11,
			entry: FileParityReport{
				Path:    "custom/sample.png",
				Verdict: wire.VerdictClean,
				Reason:  wire.Reason(emptyReasonDisplay),
				Parity:  true,
			},
			want: "[11/11] CLEAN     custom/sample.png                parity=OK",
		},
		{
			name:  "blocked_macros_includes_reason",
			idx:   2,
			total: 6,
			entry: FileParityReport{
				Path:    "custom/macros.docx",
				Verdict: wire.VerdictBlocked,
				Reason:  wire.ReasonMacros,
				Parity:  true,
			},
			want: "[3/6] BLOCKED   custom/macros.docx               parity=OK  reason=macros",
		},
		{
			name:  "infected_malware_includes_reason",
			idx:   3,
			total: 6,
			entry: FileParityReport{
				Path:    "custom/eicar.com.txt",
				Verdict: wire.VerdictInfected,
				Reason:  wire.ReasonMalware,
				Parity:  true,
			},
			want: "[4/6] INFECTED  custom/eicar.com.txt             parity=OK  reason=malware",
		},
		{
			name:  "suspect_mismatch_long_path_preserved",
			idx:   0,
			total: 2,
			entry: FileParityReport{
				Path:    "custom/nested/very-long-document-name-exceeding-32.pdf",
				Verdict: wire.VerdictSuspect,
				Reason:  wire.ReasonActiveContent,
				Parity:  false,
			},
			want: "[1/2] SUSPECT   custom/nested/very-long-document-name-exceeding-32.pdf parity=MISMATCH  reason=active_content",
		},
		{
			name:  "empty_verdict_defaults_to_error",
			idx:   1,
			total: 2,
			entry: FileParityReport{
				Path:   "custom/broken.bin",
				Reason: wire.ReasonScannerError,
				Parity: false,
			},
			want: "[2/2] ERROR     custom/broken.bin                parity=MISMATCH  reason=scanner_error",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := formatProgressLine(tc.idx, tc.total, tc.entry)
			if got != tc.want {
				t.Fatalf("formatProgressLine(%d, %d) =\n  %q\nwant:\n  %q", tc.idx, tc.total, got, tc.want)
			}
			if strings.Contains(got, "sha=") {
				t.Fatalf("progress line must not contain sha=: %q", got)
			}
		})
	}
}

func TestWriteSummary(t *testing.T) {
	fullSHA := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	otherSHA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	sampleReport := ScanDirReport{
		Dir:         "/tmp/docs",
		Tenant:      "tenant-a",
		Total:       3,
		Matched:     2,
		Mismatched:  1,
		Clean:       1,
		Blocked:     1,
		Infected:    0,
		Suspect:     0,
		Error:       1,
		ExitCode:    exitCodeFailure,
		AllParityOK: false,
		Files: []FileParityReport{
			{
				Path:           "custom/a.pdf",
				Name:           "a.pdf",
				Parity:         true,
				Verdict:        wire.VerdictClean,
				Reason:         wire.ReasonNone,
				FileType:       wire.FileTypePDF,
				OriginalSHA256: fullSHA,
			},
			{
				Path:            "custom/b.bin",
				Name:            "b.bin",
				Parity:          false,
				MismatchDetails: []string{"verdict: rest=ERROR grpc=BLOCKED cli=BLOCKED", "reason: rest=\"scanner_error\" grpc=\"wrong_type\" cli=\"wrong_type\""},
				Verdict:         wire.VerdictError,
				Reason:          wire.ReasonScannerError,
				FileType:        "",
				OriginalSHA256:  "",
			},
			{
				Path:           "custom/nested/long-document-name.docx",
				Name:           "long-document-name.docx",
				Parity:         true,
				Verdict:        wire.VerdictBlocked,
				Reason:         wire.ReasonMacros,
				FileType:       wire.FileTypeDOCX,
				OriginalSHA256: otherSHA,
			},
		},
	}

	t.Run("human_table_alignment_placeholders_and_mismatch_rows", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeSummary(&buf, sampleReport, false); err != nil {
			t.Fatalf("writeSummary human error: %v", err)
		}
		out := buf.String()
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		wantLines := []string{
			"scandir summary: /tmp/docs (tenant=tenant-a)",
			"  Total: 3 | Parity: 2/3 (FAIL) | Clean: 1 | Blocked: 1 | Infected: 0 | Suspect: 0 | Error: 1",
			"",
			"  FILE                                   TYPE  VERDICT  REASON         SHA-256       PARITY",
			"  ----                                   ----  -------  ------         -------       ------",
			"  custom/a.pdf                           pdf   CLEAN    -              abcdef012345  OK",
			"  custom/b.bin                           -     ERROR    scanner_error  -             MISMATCH",
			"      mismatch: verdict: rest=ERROR grpc=BLOCKED cli=BLOCKED",
			`      mismatch: reason: rest="scanner_error" grpc="wrong_type" cli="wrong_type"`,
			"  custom/nested/long-document-name.docx  docx  BLOCKED  macros         0123456789ab  OK",
		}
		if len(lines) != len(wantLines) {
			t.Fatalf("human summary line count=%d, want %d\ngot:\n%s", len(lines), len(wantLines), out)
		}
		for i := range wantLines {
			if lines[i] != wantLines[i] {
				t.Fatalf("line[%d] =\n  %q\nwant:\n  %q\nfull output:\n%s", i, lines[i], wantLines[i], out)
			}
		}

		// Verify header and data rows share exact column start offsets even across mismatch lines.
		header := lines[3]
		lastRow := lines[9]
		for _, col := range []struct {
			hdr string
			val string
		}{
			{"FILE", "custom/nested/long-document-name.docx"},
			{"TYPE", "docx"},
			{"VERDICT", "BLOCKED"},
			{"REASON", "macros"},
			{"SHA-256", "0123456789ab"},
			{"PARITY", "OK"},
		} {
			hdrIdx := strings.Index(header, col.hdr)
			if hdrIdx < 0 || hdrIdx >= len(lastRow) || !strings.HasPrefix(lastRow[hdrIdx:], col.val) {
				t.Fatalf("column %s misaligned after mismatch row: header offset=%d, row=%q\n%s", col.hdr, hdrIdx, lastRow, out)
			}
		}
	})

	t.Run("human_pass_status_when_all_parity_ok", func(t *testing.T) {
		passReport := ScanDirReport{
			Dir:         "/tmp/pass",
			Tenant:      defaultTenant,
			Total:       1,
			Matched:     1,
			Clean:       1,
			AllParityOK: true,
			Files: []FileParityReport{
				{
					Path:           "custom/ok.pdf",
					Parity:         true,
					Verdict:        wire.VerdictClean,
					Reason:         wire.Reason(emptyReasonDisplay),
					FileType:       wire.FileTypePDF,
					OriginalSHA256: fullSHA,
				},
			},
		}
		var buf bytes.Buffer
		if err := writeSummary(&buf, passReport, false); err != nil {
			t.Fatalf("writeSummary pass error: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "  Total: 1 | Parity: 1/1 (PASS) | Clean: 1 | Blocked: 0 | Infected: 0 | Suspect: 0 | Error: 0") {
			t.Fatalf("missing PASS tally line:\n%s", out)
		}
		if !strings.Contains(out, "abcdef012345") || strings.Contains(out, fullSHA) {
			t.Fatalf("expected 12-char SHA prefix without full 64-char hash in human table:\n%s", out)
		}
		if !strings.Contains(out, "  custom/ok.pdf  pdf   CLEAN    -       abcdef012345  OK") {
			t.Fatalf("expected '-' placeholder for none reason:\n%s", out)
		}
	})

	t.Run("json_preserves_full_64_char_sha256", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeSummary(&buf, sampleReport, true); err != nil {
			t.Fatalf("writeSummary json error: %v", err)
		}
		var decoded ScanDirReport
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("decode json summary: %v\n%s", err, buf.String())
		}
		if decoded.Files[0].OriginalSHA256 != fullSHA || decoded.Files[2].OriginalSHA256 != otherSHA {
			t.Fatalf("json summary truncated OriginalSHA256: %+v", decoded.Files)
		}
		if decoded.ExitCode != exitCodeFailure || decoded.AllParityOK || len(decoded.Files[1].MismatchDetails) != 2 {
			t.Fatalf("json summary altered fields: %+v", decoded)
		}
	})
}

func TestHumanOutputEscapesControlCharacters(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"newline", "custom/first\nfile.pdf", `"custom/first\nfile.pdf"`},
		{"tab", "custom/first\tfile.pdf", `"custom/first\tfile.pdf"`},
		{"carriage_return", "custom/first\rfile.pdf", `"custom/first\rfile.pdf"`},
		{"form_feed", "custom/first\ffile.pdf", `"custom/first\ffile.pdf"`},
		{"vertical_tab", "custom/first\vfile.pdf", `"custom/first\vfile.pdf"`},
		{"terminal_escape", "custom/first\x1b[2Jfile.pdf", `"custom/first\x1b[2Jfile.pdf"`},
		{"tabwriter_escape", "custom/first\xfffile.pdf", `"custom/first\xfffile.pdf"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := FileParityReport{
				Path: tc.path, Verdict: wire.VerdictBlocked, Reason: wire.ReasonMacros,
				FileType: wire.FileTypePDF, MismatchDetails: []string{"first\nsecond"},
			}
			progress := formatProgressLine(0, 2, entry)
			if strings.ContainsAny(progress, "\n\t\r\f\v\x1b\xff") || !strings.Contains(progress, tc.want) ||
				!strings.HasSuffix(progress, "parity=MISMATCH  reason=macros") {
				t.Fatalf("unsafe or incomplete progress: %q", progress)
			}
			report := ScanDirReport{
				Dir: "docs\nroot", Tenant: defaultTenant, Total: 2, Matched: 1, Mismatched: 1,
				Files: []FileParityReport{entry, {
					Path: "custom/last.pdf", Verdict: wire.VerdictClean, FileType: wire.FileTypePDF, Parity: true,
				}},
			}
			var human bytes.Buffer
			if err := writeSummary(&human, report, false); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSuffix(human.String(), "\n"), "\n")
			if len(lines) != 8 || !strings.Contains(lines[0], `"docs\nroot"`) ||
				!strings.HasPrefix(lines[5], "  "+tc.want) ||
				lines[6] != `      mismatch: "first\nsecond"` ||
				!strings.HasPrefix(lines[7], "  custom/last.pdf") || !strings.HasSuffix(lines[7], "OK") {
				t.Fatalf("lost or misassociated summary rows: %q", human.String())
			}
			typeColumn := strings.Index(lines[3], "TYPE")
			for _, row := range []string{lines[5], lines[7]} {
				if typeColumn < 0 || typeColumn >= len(row) || !strings.HasPrefix(row[typeColumn:], "pdf") {
					t.Fatalf("misaligned type column: %q", human.String())
				}
			}
			var jsonOutput bytes.Buffer
			if err := writeSummary(&jsonOutput, report, true); err != nil {
				t.Fatal(err)
			}
			var decoded ScanDirReport
			if err := json.Unmarshal(jsonOutput.Bytes(), &decoded); err != nil {
				t.Fatal(err)
			}
			wantJSONPath := tc.path
			if tc.name == "tabwriter_escape" {
				// encoding/json replaces invalid UTF-8, independently of human formatting.
				wantJSONPath = "custom/first\ufffdfile.pdf"
			}
			if len(decoded.Files) != 2 || decoded.Dir != report.Dir || decoded.Files[0].Path != wantJSONPath ||
				len(decoded.Files[0].MismatchDetails) != 1 || decoded.Files[0].MismatchDetails[0] != entry.MismatchDetails[0] {
				t.Fatalf("human escaping changed JSON: %+v", decoded)
			}
		})
	}
}
