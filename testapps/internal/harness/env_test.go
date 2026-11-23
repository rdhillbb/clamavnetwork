package harness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"testapps/internal/fixtures"
	"testapps/internal/wire"
)

const (
	testRPCTimeout        = 15 * time.Second
	testSocketMaxBytes    = 104
	testAPIKeyBytes       = 24
	staleExpectedMinAge   = int64(7 * 24 * 3600)
	staleTestTenant       = "tenant-stale"
	expectedStaleFilename = "clean.pdf"
	childModeEnv          = "SCANGATE_HARNESS_CHILD_MODE"
	childReadyLine        = "ready\n"
	childFailureExitCode  = 23
	testCleanSubdir       = "clean"
	testStagingSubdir     = "staging"
	testCustomTempPrefix  = ".custom-"
	testCustomTenant      = "tenant-custom"
	testCustomSrcFileMode = 0o644
	testCustomDirMode     = 0o755
	testFIFOMode          = 0o600
	testUnreadableMode    = 0o000
)

var reservedServicePorts = []string{"5125", "5126", "6500"}

func generateTestAPIKey(t *testing.T) string {
	t.Helper()
	buf := make([]byte, testAPIKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate CSPRNG API key: %v", err)
	}
	return hex.EncodeToString(buf)
}

func assertLoopbackDynamicAddr(t *testing.T, label, addr string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s addr %q invalid host:port: %v", label, addr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("%s addr %q host = %q, want 127.0.0.1", label, addr, host)
	}
	if port == "" || port == "0" {
		t.Fatalf("%s addr %q port is unset", label, addr)
	}
	if slices.Contains(reservedServicePorts, port) {
		t.Fatalf("%s addr %q used hardcoded service port %s", label, addr, port)
	}
}

func TestHarnessStartsLiveClamdAndScangate(t *testing.T) {
	builtDir := t.TempDir()
	builtBin, err := BuildScangate(builtDir)
	if err != nil {
		t.Fatalf("BuildScangate: %v", err)
	}
	info, err := os.Stat(builtBin)
	if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("compiled scangate binary %q missing or not executable (err=%v)", builtBin, err)
	}

	stack := StartStack(t, Options{
		RequireFreshClamd: true,
	})

	if len(stack.ClamdSocket) == 0 || len(stack.ClamdSocket) >= testSocketMaxBytes {
		t.Fatalf("ClamdSocket %q length %d must be in (0, %d)", stack.ClamdSocket, len(stack.ClamdSocket), testSocketMaxBytes)
	}
	if _, err := os.Stat(stack.ClamdSocket); err != nil {
		t.Fatalf("stat live clamd socket %q: %v", stack.ClamdSocket, err)
	}
	assertLoopbackDynamicAddr(t, "HTTP", stack.HTTPAddr)
	assertLoopbackDynamicAddr(t, "gRPC", stack.GRPCAddr)
	if stack.StagingRoot == "" || stack.Fixtures.Clean[wire.FileTypePDF] == "" {
		t.Fatalf("expected generated fixtures and StagingRoot, got staging=%q pdf=%q", stack.StagingRoot, stack.Fixtures.Clean[wire.FileTypePDF])
	}

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	restStatus, code, err := stack.REST.Status(ctx)
	if err != nil {
		t.Fatalf("REST.Status: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("REST.Status HTTP code = %d, want %d", code, http.StatusOK)
	}
	if !restStatus.Ready {
		t.Fatalf("REST.Status ready = false, want true (detail=%q)", restStatus.Detail)
	}
	if restStatus.EngineVersion == "" || restStatus.SigVersion == "" {
		t.Fatalf("REST.Status missing version fields: %+v", restStatus)
	}
	if restStatus.FreshnessLevel == wire.FreshnessExpired || restStatus.FreshnessLevel == wire.FreshnessUnreachable {
		t.Fatalf("REST.Status freshness_level = %q, want fresh level", restStatus.FreshnessLevel)
	}

	grpcStatus, err := stack.GRPC.Status(ctx)
	if err != nil {
		t.Fatalf("GRPC.Status: %v", err)
	}
	if !grpcStatus.Ready {
		t.Fatalf("GRPC.Status ready = false, want true (detail=%q)", grpcStatus.Detail)
	}
	if grpcStatus.EngineVersion != restStatus.EngineVersion || grpcStatus.SigVersion != restStatus.SigVersion {
		t.Fatalf("REST/gRPC version mismatch: rest=%+v grpc=%+v", restStatus, grpcStatus)
	}

	// Verify runtime CSPRNG GATEWAY_API_KEY enforcement on a second stack instance.
	apiKey := generateTestAPIKey(t)
	authStack := StartStack(t, Options{
		APIKey:            apiKey,
		RequireFreshClamd: true,
	})
	assertLoopbackDynamicAddr(t, "auth HTTP", authStack.HTTPAddr)
	assertLoopbackDynamicAddr(t, "auth gRPC", authStack.GRPCAddr)
	cancel()
	ctx, cancel = context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	unauthREST := &wire.RESTClient{BaseURL: "http://" + authStack.HTTPAddr}
	if _, _, err := unauthREST.Status(ctx); err == nil {
		t.Fatal("expected unauthenticated REST.Status to fail against APIKey-protected server")
	} else {
		var apiErr *wire.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated REST.Status error = %v, want HTTP 401", err)
		}
	}
	if _, err := authStack.GRPC.Status(ctx); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated GRPC.Status code = %s (%v), want Unauthenticated", status.Code(err), err)
	}

	authRESTStatus, authCode, err := authStack.REST.Status(ctx)
	if err != nil || authCode != http.StatusOK || !authRESTStatus.Ready {
		t.Fatalf("authenticated REST.Status failed: code=%d ready=%t err=%v", authCode, authRESTStatus.Ready, err)
	}
	authGRPCStatus, err := authStack.GRPC.Status(wire.WithBearerToken(ctx, apiKey))
	if err != nil || !authGRPCStatus.Ready {
		t.Fatalf("authenticated GRPC.Status failed: ready=%t err=%v", authGRPCStatus.Ready, err)
	}

	// Fresh TCP dials distinguish closed listeners from an expired RPC context.
	assertListenerState(t, "tcp", stack.HTTPAddr, true)
	assertListenerState(t, "tcp", stack.GRPCAddr, true)
	assertListenerState(t, "unix", stack.ClamdSocket, true)
	if err := stack.Close(); err != nil {
		t.Fatalf("stack.Close(): %v", err)
	}
	assertListenerState(t, "tcp", stack.HTTPAddr, false)
	assertListenerState(t, "tcp", stack.GRPCAddr, false)
	assertListenerState(t, "unix", stack.ClamdSocket, false)
	if _, err := os.Stat(stack.ClamdSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket remains after Close: %v", err)
	}
	if !stack.clamdCmd.ProcessState.Exited() || !stack.scangateCmd.ProcessState.Exited() {
		t.Fatal("Close did not reap both child processes")
	}
	if err := stack.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestHarnessStaleClamdRefusal(t *testing.T) {
	staleSock := StartStaleClamdSocket(t)
	if len(staleSock) == 0 || len(staleSock) >= testSocketMaxBytes {
		t.Fatalf("stale socket %q length %d must be in (0, %d)", staleSock, len(staleSock), testSocketMaxBytes)
	}

	stack := StartStack(t, Options{
		ClamdSocket:   staleSock,
		SkipReadyWait: true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	st, code, err := stack.REST.Status(ctx)
	if err != nil {
		t.Fatalf("REST.Status against stale clamd probe: %v", err)
	}
	if code != http.StatusServiceUnavailable {
		t.Fatalf("REST.Status HTTP code = %d, want %d", code, http.StatusServiceUnavailable)
	}
	if st.Ready {
		t.Fatalf("REST.Status ready = true, want false for expired signatures")
	}
	if st.FreshnessLevel != wire.FreshnessExpired {
		t.Fatalf("REST.Status freshness_level = %q, want %q", st.FreshnessLevel, wire.FreshnessExpired)
	}
	if st.SigAgeSeconds <= staleExpectedMinAge {
		t.Fatalf("REST.Status sig_age_seconds = %d, want > %d", st.SigAgeSeconds, staleExpectedMinAge)
	}

	gst, err := stack.GRPC.Status(ctx)
	if err != nil {
		t.Fatalf("GRPC.Status against stale clamd probe: %v", err)
	}
	if gst.Ready || gst.FreshnessLevel != wire.FreshnessExpired {
		t.Fatalf("GRPC.Status = %+v, want ready=false freshness_level=%q", gst, wire.FreshnessExpired)
	}

	cleanDir := filepath.Join(stack.Fixtures.RootDir, gatewayDataSubdir, testCleanSubdir)
	assertNoCleanObjects(t, cleanDir)
	cleanPDFPath := stack.Fixtures.Clean[wire.FileTypePDF]
	f, err := os.Open(cleanPDFPath)
	if err != nil {
		t.Fatalf("open clean PDF fixture %q: %v", cleanPDFPath, err)
	}
	defer func() { _ = f.Close() }()

	scanRes, err := stack.REST.ScanFile(ctx, staleTestTenant, expectedStaleFilename, f)
	if err != nil {
		t.Fatalf("REST.ScanFile against stale clamd probe: %v", err)
	}
	if scanRes.Verdict != wire.VerdictError {
		t.Fatalf("scan verdict = %q, want %q (detail=%q)", scanRes.Verdict, wire.VerdictError, scanRes.Detail)
	}
	if scanRes.Reason != wire.ReasonStaleSignatures {
		t.Fatalf("scan reason = %q, want %q", scanRes.Reason, wire.ReasonStaleSignatures)
	}
	if scanRes.StorageRef != "" {
		t.Fatalf("scan storage_ref = %q, want empty on stale_signatures refusal", scanRes.StorageRef)
	}
	assertNoCleanObjects(t, cleanDir)
}

func assertListenerState(t *testing.T, network, addr string, wantOpen bool) {
	t.Helper()
	conn, err := net.DialTimeout(network, addr, socketDialTimeout)
	if err == nil {
		if closeErr := conn.Close(); closeErr != nil {
			t.Fatalf("close probe: %v", closeErr)
		}
	}
	if (err == nil) != wantOpen {
		t.Fatalf("listener %s %q open=%t, want %t: %v", network, addr, err == nil, wantOpen, err)
	}
	if !wantOpen && !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected refused/missing listener, got %v", err)
	}
}

func assertNoCleanObjects(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read clean store %q: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("clean store %q contains objects: %v", dir, entries)
	}
}

func TestHarnessRejectsNonLoopbackBinds(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:0", ":0", "127.0.0.1:bad", "127.0.0.1:65536"} {
		for _, grpc := range []bool{false, true} {
			cfg := ProcessConfig{HTTPAddr: addr}
			if grpc {
				cfg = ProcessConfig{GRPCAddr: addr}
			}
			stack, err := StartProcess(context.Background(), cfg)
			if stack != nil {
				_ = stack.Close()
				t.Fatal("invalid bind started stack")
			}
			if err == nil || !strings.Contains(err.Error(), "address:") {
				t.Fatalf("bind %q: want address validation error, got %v", addr, err)
			}
		}
	}
	for _, addr := range []string{"", "127.0.0.1:0", "[::1]:0", "localhost:0"} {
		if err := validateLoopbackBind(addr); err != nil {
			t.Fatalf("valid bind %q: %v", addr, err)
		}
	}
}

func TestHarnessChildProcess(t *testing.T) {
	mode := os.Getenv(childModeEnv)
	if mode == "" {
		return
	}
	if mode == "crash" {
		os.Exit(childFailureExitCode)
	}
	if mode == "clean" {
		os.Exit(0)
	}
	if mode == "stubborn" {
		signal.Ignore(syscall.SIGTERM)
	}
	if _, err := os.Stdout.WriteString(childReadyLine); err != nil {
		os.Exit(childFailureExitCode)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestHarnessReportsShutdownFailures(t *testing.T) {
	for _, mode := range []string{"clean", "crash", "term", "stubborn"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHarnessChildProcess$")
			cmd.Env = setEnvOverrides(os.Environ(), map[string]string{childModeEnv: mode})
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			done := make(chan error, 1)
			if mode == "clean" || mode == "crash" {
				// Reap first so the pre-shutdown exit case is forced, not scheduler-dependent.
				done <- cmd.Wait()
			} else {
				line, err := bufio.NewReader(stdout).ReadString('\n')
				if err != nil || line != childReadyLine {
					t.Fatalf("child readiness %q: %v", line, err)
				}
				go func() { done <- cmd.Wait() }()
			}
			err = stopChildProcess(mode, cmd, done)
			switch mode {
			case "clean", "term":
				if err != nil {
					t.Fatalf("normal shutdown: %v", err)
				}
			case "crash":
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != childFailureExitCode {
					t.Fatalf("expected child exit error, got %v", err)
				}
			case "stubborn":
				if err == nil || !strings.Contains(err.Error(), "forced kill") {
					t.Fatalf("expected forced-kill error, got %v", err)
				}
			}
			if cmd.ProcessState == nil {
				t.Fatal("child was not reaped")
			}
		})
	}
}

func TestCustomDocsStaging(t *testing.T) {
	t.Run("ValidNestedAndLivePathScan", func(t *testing.T) {
		customDir := t.TempDir()
		expectedContents := map[string][]byte{
			"custom/z-root.md":           []byte("# Root Custom Doc\n\nSafe markdown root document.\n"),
			"custom/a-sub/deep/doc.html": []byte("<!DOCTYPE html><html><head><title>Custom</title></head><body><p>Nested safe HTML.</p></body></html>\n"),
			"custom/b-sub/note.md":       []byte("# Sub Note\n\nNested safe markdown.\n"),
		}
		// Write files out of lexicographic order to prove output sorting is explicit.
		for _, rel := range []string{"z-root.md", "b-sub/note.md", "a-sub/deep/doc.html"} {
			srcPath := filepath.Join(customDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(srcPath), testCustomDirMode); err != nil {
				t.Fatalf("mkdir %q: %v", srcPath, err)
			}
			if err := os.WriteFile(srcPath, expectedContents["custom/"+rel], testCustomSrcFileMode); err != nil {
				t.Fatalf("write %q: %v", srcPath, err)
			}
		}
		if err := os.WriteFile(filepath.Join(customDir, ".DS_Store"), []byte("hidden-meta"), testCustomSrcFileMode); err != nil {
			t.Fatalf("write hidden file: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(customDir, ".git"), testCustomDirMode); err != nil {
			t.Fatalf("mkdir hidden dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(customDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), testCustomSrcFileMode); err != nil {
			t.Fatalf("write .git/HEAD: %v", err)
		}

		runtimeDir := t.TempDir()
		stack, err := StartProcess(context.Background(), ProcessConfig{
			RuntimeDir:        runtimeDir,
			CustomDocsDir:     customDir,
			RequireFreshClamd: true,
		})
		if err != nil {
			t.Fatalf("StartProcess with CustomDocsDir: %v", err)
		}
		t.Cleanup(func() {
			if cerr := stack.Close(); cerr != nil {
				t.Errorf("close custom docs stack: %v", cerr)
			}
		})

		assertLoopbackDynamicAddr(t, "HTTP", stack.HTTPAddr)
		assertLoopbackDynamicAddr(t, "gRPC", stack.GRPCAddr)

		wantPaths := []string{
			"custom/a-sub/deep/doc.html",
			"custom/b-sub/note.md",
			"custom/z-root.md",
		}
		if !slices.Equal(stack.CustomDocsPaths, wantPaths) {
			t.Fatalf("CustomDocsPaths = %v, want %v", stack.CustomDocsPaths, wantPaths)
		}

		for _, rel := range wantPaths {
			stagedPath := filepath.Join(stack.StagingRoot, filepath.FromSlash(rel))
			info, statErr := os.Lstat(stagedPath)
			if statErr != nil {
				t.Fatalf("stat staged custom file %q: %v", stagedPath, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				t.Fatalf("staged file %q mode %s, want regular file", stagedPath, info.Mode())
			}
			if info.Mode().Perm() != filePerm {
				t.Fatalf("staged file %q perm = %#o, want %#o", stagedPath, info.Mode().Perm(), filePerm)
			}
			gotBytes, readErr := os.ReadFile(stagedPath)
			if readErr != nil {
				t.Fatalf("read staged custom file %q: %v", stagedPath, readErr)
			}
			if !bytes.Equal(gotBytes, expectedContents[rel]) {
				t.Fatalf("staged file %q content mismatch", stagedPath)
			}
		}

		for _, hiddenRel := range []string{"custom/.DS_Store", "custom/.git"} {
			if _, statErr := os.Lstat(filepath.Join(stack.StagingRoot, filepath.FromSlash(hiddenRel))); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("hidden entry %q must not be staged (err=%v)", hiddenRel, statErr)
			}
		}

		cleanPDF, err := os.ReadFile(stack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil || len(cleanPDF) == 0 {
			t.Fatalf("built-in clean.pdf missing or empty: len=%d err=%v", len(cleanPDF), err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		singleBatch, err := stack.REST.ScanPath(ctx, testCustomTenant, stack.CustomDocsPaths[0])
		if err != nil {
			t.Fatalf("REST.ScanPath(%q): %v", stack.CustomDocsPaths[0], err)
		}
		if singleBatch.Total != 1 || singleBatch.Clean != 1 || len(singleBatch.Results) != 1 || singleBatch.Results[0].Verdict != wire.VerdictClean {
			t.Fatalf("REST.ScanPath(%q) = %+v, want 1 CLEAN result", stack.CustomDocsPaths[0], singleBatch)
		}

		dirBatch, err := stack.GRPC.ScanPath(ctx, testCustomTenant, customStagingSubdir)
		if err != nil {
			t.Fatalf("GRPC.ScanPath(%q): %v", customStagingSubdir, err)
		}
		if dirBatch.Total != len(wantPaths) || dirBatch.Clean != len(wantPaths) || len(dirBatch.Results) != len(wantPaths) {
			t.Fatalf("GRPC.ScanPath(%q) = %+v, want %d CLEAN results", customStagingSubdir, dirBatch, len(wantPaths))
		}
		for i, res := range dirBatch.Results {
			if res.Verdict != wire.VerdictClean {
				t.Fatalf("GRPC.ScanPath result[%d] verdict = %q (reason=%q), want CLEAN", i, res.Verdict, res.Reason)
			}
		}
	})

	t.Run("EmptyCustomDocsDirLeavesNoCustomDir", func(t *testing.T) {
		stack := StartStack(t, Options{
			RequireFreshClamd: true,
		})
		if len(stack.CustomDocsPaths) != 0 {
			t.Fatalf("CustomDocsPaths = %v, want empty when CustomDocsDir is unset", stack.CustomDocsPaths)
		}
		customDir := filepath.Join(stack.StagingRoot, customStagingSubdir)
		if _, err := os.Lstat(customDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q to not exist when CustomDocsDir is empty, got err=%v", customDir, err)
		}
		cleanPDF, err := os.ReadFile(stack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil || len(cleanPDF) == 0 {
			t.Fatalf("built-in clean.pdf missing when CustomDocsDir is empty: len=%d err=%v", len(cleanPDF), err)
		}
	})

	t.Run("RejectsInvalidInputsBeforeStagingCustomDir", func(t *testing.T) {
		manifest, err := fixtures.GenerateAll(t.TempDir())
		if err != nil {
			t.Fatalf("GenerateAll: %v", err)
		}
		origCleanPDF, err := os.ReadFile(manifest.Clean[wire.FileTypePDF])
		if err != nil {
			t.Fatalf("read clean.pdf: %v", err)
		}
		outsideTarget := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(outsideTarget, []byte("outside secret"), testCustomSrcFileMode); err != nil {
			t.Fatalf("write outside target: %v", err)
		}

		cases := []struct {
			name  string
			setup func(t *testing.T) string
		}{
			{
				name: "missing_dir",
				setup: func(t *testing.T) string {
					return filepath.Join(t.TempDir(), "missing")
				},
			},
			{
				name: "file_not_dir",
				setup: func(t *testing.T) string {
					p := filepath.Join(t.TempDir(), "doc.md")
					if err := os.WriteFile(p, []byte("plain file"), testCustomSrcFileMode); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
			{
				name: "empty_dir",
				setup: func(t *testing.T) string {
					return t.TempDir()
				},
			},
			{
				name: "hidden_only_dir",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					if err := os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("meta"), testCustomSrcFileMode); err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(filepath.Join(dir, ".git"), testCustomDirMode); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[core]"), testCustomSrcFileMode); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_escaping_symlink",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					writeValidSibling(t, dir)
					if err := os.Symlink(outsideTarget, filepath.Join(dir, "zz-escape.md")); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_intra_root_symlink",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					valid := writeValidSibling(t, dir)
					if err := os.Symlink(valid, filepath.Join(dir, "zz-intra.md")); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_broken_symlink",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					writeValidSibling(t, dir)
					if err := os.Symlink(filepath.Join(dir, "nonexistent.md"), filepath.Join(dir, "zz-broken.md")); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_hidden_symlink",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					valid := writeValidSibling(t, dir)
					if err := os.Symlink(valid, filepath.Join(dir, ".hidden-link")); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_fifo_special_file",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					writeValidSibling(t, dir)
					if err := syscall.Mkfifo(filepath.Join(dir, "zz-pipe"), testFIFOMode); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_symlink_inside_hidden_directory",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					writeValidSibling(t, dir)
					hidden := filepath.Join(dir, ".git")
					if err := os.Mkdir(hidden, testCustomDirMode); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outsideTarget, filepath.Join(hidden, "escape")); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "valid_plus_fifo_inside_hidden_directory",
				setup: func(t *testing.T) string {
					dir := t.TempDir()
					writeValidSibling(t, dir)
					hidden := filepath.Join(dir, ".git")
					if err := os.Mkdir(hidden, testCustomDirMode); err != nil {
						t.Fatal(err)
					}
					if err := syscall.Mkfifo(filepath.Join(hidden, "pipe"), testFIFOMode); err != nil {
						t.Fatal(err)
					}
					return dir
				},
			},
			{
				name: "symlink_root_dir",
				setup: func(t *testing.T) string {
					realDir := t.TempDir()
					writeValidSibling(t, realDir)
					linkDir := filepath.Join(t.TempDir(), "link-root")
					if err := os.Symlink(realDir, linkDir); err != nil {
						t.Fatal(err)
					}
					return linkDir
				},
			},
			{
				name: "valid_plus_unreadable_file",
				setup: func(t *testing.T) string {
					if os.Geteuid() == 0 {
						t.Skip("root bypasses DAC read permissions")
					}
					dir := t.TempDir()
					writeValidSibling(t, dir)
					unreadable := filepath.Join(dir, "zz-secret.md")
					if err := os.WriteFile(unreadable, []byte("locked"), testCustomSrcFileMode); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(unreadable, testUnreadableMode); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(unreadable, testCustomSrcFileMode) })
					return dir
				},
			},
			{
				name: "unreadable_dir",
				setup: func(t *testing.T) string {
					if os.Geteuid() == 0 {
						t.Skip("root bypasses DAC directory permissions")
					}
					dir := t.TempDir()
					writeValidSibling(t, dir)
					if err := os.Chmod(dir, testUnreadableMode); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(dir, testCustomDirMode) })
					return dir
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				badDir := tc.setup(t)
				paths, err := StageCustomDocs(badDir, manifest.StagingRoot)
				if err == nil {
					t.Fatalf("StageCustomDocs(%q) unexpectedly succeeded with paths=%v", badDir, paths)
				}
				if paths != nil {
					t.Fatalf("StageCustomDocs(%q) returned non-nil paths %v alongside error %v", badDir, paths, err)
				}
				customTarget := filepath.Join(manifest.StagingRoot, customStagingSubdir)
				if _, statErr := os.Lstat(customTarget); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("custom dir %q must not exist on failure (statErr=%v)", customTarget, statErr)
				}
				stagingEntries, readDirErr := os.ReadDir(manifest.StagingRoot)
				if readDirErr != nil {
					t.Fatalf("read staging root %q: %v", manifest.StagingRoot, readDirErr)
				}
				for _, entry := range stagingEntries {
					if strings.HasPrefix(entry.Name(), testCustomTempPrefix) {
						t.Fatalf("leftover staging temp entry %q in %q", entry.Name(), manifest.StagingRoot)
					}
				}
				gotCleanPDF, readErr := os.ReadFile(manifest.Clean[wire.FileTypePDF])
				if readErr != nil || !bytes.Equal(gotCleanPDF, origCleanPDF) {
					t.Fatalf("built-in clean.pdf altered or unreadable after failed staging (err=%v)", readErr)
				}
			})
		}

		t.Run("StartProcessRejectsSymlinkEscapeAndLeavesNoCustomDir", func(t *testing.T) {
			badDir := t.TempDir()
			writeValidSibling(t, badDir)
			if err := os.Symlink(outsideTarget, filepath.Join(badDir, "zz-escape.md")); err != nil {
				t.Fatal(err)
			}
			rtDir := t.TempDir()
			stack, err := StartProcess(context.Background(), ProcessConfig{
				RuntimeDir:    rtDir,
				CustomDocsDir: badDir,
			})
			if err == nil {
				if stack != nil {
					_ = stack.Close()
				}
				t.Fatal("StartProcess unexpectedly succeeded with escaping symlink CustomDocsDir")
			}
			customTarget := filepath.Join(rtDir, testStagingSubdir, customStagingSubdir)
			if _, statErr := os.Lstat(customTarget); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("StartProcess failure must leave %q absent (err=%v)", customTarget, statErr)
			}
			gotCleanPDF, readErr := os.ReadFile(filepath.Join(rtDir, testStagingSubdir, testCleanSubdir, expectedStaleFilename))
			if readErr != nil || !bytes.Equal(gotCleanPDF, origCleanPDF) {
				t.Fatalf("built-in clean.pdf missing or modified on StartProcess failure (err=%v)", readErr)
			}
		})
	})
}

func writeValidSibling(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "00-valid.md")
	if err := os.WriteFile(p, []byte("# Valid Doc\n\nOrdered before invalid entry.\n"), testCustomSrcFileMode); err != nil {
		t.Fatalf("write valid sibling %q: %v", p, err)
	}
	return p
}

func TestCustomDocsStagingSourceChanges(t *testing.T) {
	for _, mutation := range []string{"symlink", "fifo", "parent_symlink", "replacement", "missing"} {
		t.Run(mutation, func(t *testing.T) {
			source := t.TempDir()
			writeValidSibling(t, source)
			subdir := filepath.Join(source, "zz-sub")
			if err := os.Mkdir(subdir, testCustomDirMode); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(subdir, "doc.md")
			if err := os.WriteFile(victim, []byte("# Original"), testCustomSrcFileMode); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(source)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			entries, err := collectCustomDocEntries(root)
			if err != nil || len(entries) != 2 {
				t.Fatalf("validate source: entries=%v err=%v", entries, err)
			}
			outside := t.TempDir()
			outsideFile := filepath.Join(outside, "doc.md")
			outsideBytes := []byte("# Outside protected file")
			if err := os.WriteFile(outsideFile, outsideBytes, testCustomSrcFileMode); err != nil {
				t.Fatal(err)
			}
			// Force the change between validation and copying; no timing lottery.
			if mutation == "parent_symlink" {
				if err := os.Rename(subdir, filepath.Join(source, "saved-sub")); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(outside, subdir)
			} else {
				if err := os.Rename(victim, filepath.Join(subdir, "saved.md")); err != nil {
					t.Fatal(err)
				}
				switch mutation {
				case "symlink":
					err = os.Symlink(outsideFile, victim)
				case "fifo":
					err = syscall.Mkfifo(victim, testFIFOMode)
				case "replacement":
					err = os.WriteFile(victim, []byte("# Replacement"), testCustomSrcFileMode)
				case "missing":
					// The original was moved away; leave its path absent.
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := fixtures.GenerateAll(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cleanBefore, err := os.ReadFile(manifest.Clean[wire.FileTypePDF])
			if err != nil {
				t.Fatal(err)
			}
			paths, err := commitStagedCustomDocs(root, manifest.StagingRoot, entries)
			if err == nil || paths != nil {
				t.Fatalf("changed source accepted: paths=%v err=%v", paths, err)
			}
			if _, err := os.Lstat(filepath.Join(manifest.StagingRoot, customStagingSubdir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("custom target survived failure: %v", err)
			}
			staged, err := os.ReadDir(manifest.StagingRoot)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range staged {
				if strings.HasPrefix(entry.Name(), testCustomTempPrefix) {
					t.Fatalf("partial staging left behind: %s", entry.Name())
				}
			}
			cleanAfter, err := os.ReadFile(manifest.Clean[wire.FileTypePDF])
			if err != nil || !bytes.Equal(cleanBefore, cleanAfter) {
				t.Fatalf("built-in changed: %v", err)
			}
			outsideAfter, err := os.ReadFile(outsideFile)
			if err != nil || !bytes.Equal(outsideBytes, outsideAfter) {
				t.Fatalf("outside source changed: %v", err)
			}
		})
	}
}

func TestCustomDocsStagingPreservesExistingTarget(t *testing.T) {
	source, staging := t.TempDir(), t.TempDir()
	writeValidSibling(t, source)
	paths, err := StageCustomDocs(source, staging)
	if err != nil || len(paths) != 1 {
		t.Fatalf("first staging: paths=%v err=%v", paths, err)
	}
	target := filepath.Join(staging, filepath.FromSlash(paths[0]))
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "00-valid.md"), []byte("# New content"), testCustomSrcFileMode); err != nil {
		t.Fatal(err)
	}
	paths, err = StageCustomDocs(source, staging)
	if err == nil || paths != nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing target must be preserved: paths=%v err=%v", paths, err)
	}
	after, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("existing target changed: %v", err)
	}
	entries, err := os.ReadDir(staging)
	if err != nil || len(entries) != 1 || entries[0].Name() != customStagingSubdir {
		t.Fatalf("unexpected partial or backup state: entries=%v err=%v", entries, err)
	}
}

func TestScangateRetainEnv(t *testing.T) {
	qKey := generateTestAPIKey(t)
	apiKey := generateTestAPIKey(t)
	baseEnv := []string{
		"PATH=/usr/bin",
		"GATEWAY_RETAIN_FILES=ambient-value",
		"GATEWAY_QUARANTINE_KEY=ambient-qkey",
	}

	t.Run("RetainedDefaultForExistingSuites", func(t *testing.T) {
		overrides := scangateServeEnvOverrides(
			ProcessConfig{APIKey: apiKey, ZeroRetention: false},
			"/tmp/clamd.sock",
			defaultLoopbackBind,
			defaultLoopbackBind,
			"/tmp/data",
			"/tmp/staging",
			qKey,
		)
		if overrides["GATEWAY_RETAIN_FILES"] != "true" {
			t.Fatalf("GATEWAY_RETAIN_FILES = %q, want %q", overrides["GATEWAY_RETAIN_FILES"], "true")
		}
		if overrides["GATEWAY_QUARANTINE_KEY"] != qKey {
			t.Fatalf("GATEWAY_QUARANTINE_KEY = %q, want generated key", overrides["GATEWAY_QUARANTINE_KEY"])
		}
		if overrides["GATEWAY_API_KEY"] != apiKey {
			t.Fatalf("GATEWAY_API_KEY = %q, want configured API key", overrides["GATEWAY_API_KEY"])
		}

		merged := setEnvOverrides(baseEnv, overrides)
		if !slices.Contains(merged, "GATEWAY_RETAIN_FILES=true") {
			t.Fatalf("merged env missing GATEWAY_RETAIN_FILES=true: %v", merged)
		}
		if !slices.Contains(merged, "GATEWAY_QUARANTINE_KEY="+qKey) {
			t.Fatalf("merged env missing generated GATEWAY_QUARANTINE_KEY")
		}
		if slices.Contains(merged, "GATEWAY_RETAIN_FILES=ambient-value") {
			t.Fatalf("merged env leaked ambient GATEWAY_RETAIN_FILES")
		}
	})

	t.Run("ZeroRetentionStripsRetainAndQuarantineKey", func(t *testing.T) {
		overrides := scangateServeEnvOverrides(
			ProcessConfig{APIKey: apiKey, ZeroRetention: true},
			"/tmp/clamd.sock",
			defaultLoopbackBind,
			defaultLoopbackBind,
			"/tmp/data",
			"/tmp/staging",
			qKey,
		)
		if overrides["GATEWAY_RETAIN_FILES"] != "" {
			t.Fatalf("GATEWAY_RETAIN_FILES = %q, want empty in zero-retention mode", overrides["GATEWAY_RETAIN_FILES"])
		}
		if overrides["GATEWAY_QUARANTINE_KEY"] != "" {
			t.Fatalf("GATEWAY_QUARANTINE_KEY = %q, want empty in zero-retention mode", overrides["GATEWAY_QUARANTINE_KEY"])
		}

		merged := setEnvOverrides(baseEnv, overrides)
		for _, entry := range merged {
			if strings.HasPrefix(entry, "GATEWAY_RETAIN_FILES=") {
				t.Fatalf("zero-retention merged env must not contain GATEWAY_RETAIN_FILES: %q", entry)
			}
			if strings.HasPrefix(entry, "GATEWAY_QUARANTINE_KEY=") {
				t.Fatalf("zero-retention merged env must not contain GATEWAY_QUARANTINE_KEY: %q", entry)
			}
		}
		if !slices.Contains(merged, "GATEWAY_API_KEY="+apiKey) {
			t.Fatalf("zero-retention merged env missing GATEWAY_API_KEY")
		}
	})
}

func TestKillScangateThenClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), clamdStartTimeout+scangateStartTimeout)
	defer cancel()
	stack, err := StartProcess(ctx, ProcessConfig{
		RuntimeDir:    t.TempDir(),
		APIKey:        generateTestAPIKey(t),
		ZeroRetention: true,
	})
	if err != nil {
		t.Fatalf("start process stack: %v", err)
	}
	t.Cleanup(func() {
		if err := stack.Close(); err != nil {
			t.Errorf("close process stack: %v", err)
		}
	})
	scangateCmd, clamdCmd := stack.scangateCmd, stack.clamdCmd
	if scangateCmd == nil || clamdCmd == nil {
		t.Fatalf("stack children scangate=%v clamd=%v, want both harness-started", scangateCmd, clamdCmd)
	}
	assertListenerState(t, "tcp", stack.HTTPAddr, true)

	if err := stack.KillScangate(); err != nil {
		t.Fatalf("KillScangate: %v", err)
	}
	if scangateCmd.ProcessState == nil {
		t.Fatal("KillScangate did not reap scangate")
	}
	status, ok := scangateCmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("scangate wait status = %v, want killed by SIGKILL", scangateCmd.ProcessState)
	}
	// ProcessState belongs to clamd's waiter goroutine until Close receives its result.
	if err := clamdCmd.Process.Signal(syscall.Signal(0)); err != nil || !pingClamdSocket(stack.ClamdSocket) {
		t.Fatalf("clamd stopped by KillScangate (signal 0: %v), want it still answering PING", err)
	}
	assertListenerState(t, "tcp", stack.HTTPAddr, false)
	assertListenerState(t, "tcp", stack.GRPCAddr, false)
	if err := stack.KillScangate(); err != nil {
		t.Fatalf("second KillScangate: %v, want nil", err)
	}

	if err := stack.Close(); err != nil {
		t.Fatalf("Close after KillScangate: %v, want nil", err)
	}
	if clamdCmd.ProcessState == nil {
		t.Fatal("Close did not stop and reap clamd")
	}
	if pingClamdSocket(stack.ClamdSocket) {
		t.Fatalf("clamd socket %q still answers after Close", stack.ClamdSocket)
	}
	if err := stack.KillScangate(); err != nil {
		t.Fatalf("KillScangate after Close: %v, want nil", err)
	}
}

const (
	stderrMarker         = "scratch_recovery: helper child stderr marker"
	helperExitCode       = 7
	helperStderrDelay    = "0.3"
	helperScriptName     = "stdout-first-helper.sh"
	helperScriptFileMode = 0o700
)

func TestStartProcessStderrAfterStdoutEOF(t *testing.T) {
	t.Run("ControlledWait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			listen := make(chan [2]string, 1)
			stdout := make(chan error, 1)
			done := make(chan error, 1)
			var output syncBuffer
			result := make(chan error, 1)
			go func() {
				_, err := awaitScangateListener(context.Background(), scangateStartup{
					listen: listen,
					stdout: stdout,
					done:   done,
					output: &output,
				}, scangateStartTimeout)
				result <- err
			}()

			stdout <- io.EOF
			synctest.Wait()
			select {
			case err := <-result:
				t.Fatalf("startup wait returned at stdout EOF before child exit and stderr drain: %v", err)
			default:
			}

			if _, err := output.Write([]byte(stderrMarker + "\n")); err != nil {
				t.Fatalf("write simulated stderr: %v", err)
			}
			exitErr := errors.New("simulated exit status 1")
			done <- exitErr
			err := <-result
			if err == nil || !strings.Contains(err.Error(), stderrMarker) {
				t.Fatalf("startup error = %v, want it to contain %q", err, stderrMarker)
			}
			select {
			case got := <-done:
				if got != exitErr {
					t.Fatalf("re-queued wait result = %v, want %v", got, exitErr)
				}
			default:
				t.Fatal("wait result was not re-queued for Close")
			}
		})
	})

	t.Run("HelperChild", func(t *testing.T) {
		binDir := t.TempDir()
		script := filepath.Join(binDir, helperScriptName)
		body := fmt.Sprintf("#!/bin/sh\nexec 1>&-\nsleep %s\necho '%s' >&2\nexit %d\n", helperStderrDelay, stderrMarker, helperExitCode)
		if err := os.WriteFile(script, []byte(body), helperScriptFileMode); err != nil {
			t.Fatalf("write helper script: %v", err)
		}
		stack := &ProcessStack{
			ScangateBin: script,
			StagingRoot: t.TempDir(),
			ClamdSocket: filepath.Join(binDir, clamdSocketFilename),
		}
		runtimeDir := t.TempDir()
		t.Cleanup(func() {
			// The launch waiter reaps the child even if a broken readiness wait
			// consumes its result and leaves Close with nothing to receive.
			if cmd := stack.scangateCmd; cmd != nil {
				if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
					t.Errorf("kill helper child during cleanup: %v", err)
				}
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), scangateStartTimeout)
		defer cancel()
		err := stack.launchScangate(ctx, runtimeDir, ProcessConfig{ZeroRetention: true})
		if err == nil || !strings.Contains(err.Error(), stderrMarker) {
			t.Fatalf("launch error = %v, want it to contain helper stderr %q", err, stderrMarker)
		}
		select {
		case waitErr := <-stack.scangateDone:
			stack.scangateDone <- waitErr
			var exitErr *exec.ExitError
			if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != helperExitCode {
				t.Fatalf("helper wait result = %v, want exit code %d", waitErr, helperExitCode)
			}
		default:
			t.Fatal("helper wait result was not kept for Close")
		}
		closeErr := stack.Close()
		if closeErr == nil || !strings.Contains(closeErr.Error(), "exited before shutdown") {
			t.Fatalf("Close = %v, want the helper's early exit reported", closeErr)
		}
	})
}
