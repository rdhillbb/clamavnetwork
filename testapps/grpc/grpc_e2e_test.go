package grpc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	testTenant              = "tenant-grpc"
	otherTenant             = "tenant-grpc-other"
	cancelTenant            = "tenant-grpc-cancel"
	zeroRetentionTenant     = "tenant-grpc-zr"
	testRPCTimeout          = 30 * time.Second
	stagingPollInterval     = 10 * time.Millisecond
	gatewayDataSubdir       = "gateway-data"
	gatewayTempSubdir       = "tmp"
	gatewayCleanSubdir      = "clean"
	gatewayQuarantineSubdir = "quarantine"
	auditDBRelPath          = "audit/scans.db"
	testSampleTimeout       = 30 * time.Second
	testAPIKeyBytes         = 24
	multiChunkSize          = 1024
	cleanDirRel             = "clean"
	cleanCleanCount         = 6
	extendedCleanCount      = 8
	mixedBatchTotal         = 8
	mixedBatchClean         = 2
	mixedBatchBlocked       = 5
	mixedBatchInfected      = 1
	clamdEngineName         = "clamd"
	cleanStoragePrefix      = "scans/" + testTenant + "/"
	quarantinePrefix        = "quarantine/scans/" + testTenant + "/"
	quarantineSuffix        = ".enc"
	headerContentDispos     = "Content-Disposition"
	headerNoSniff           = "X-Content-Type-Options"
	attachmentPrefix        = "attachment; filename="
	noSniffValue            = "nosniff"
	exitCodeSuccess         = 0
	exitCodeFailure         = 1
	exitCodeUsage           = 2
)

type sampleBinaries struct {
	status     string
	scanStream string
	scanPath   string
}

func buildAllSamples(t *testing.T) sampleBinaries {
	t.Helper()
	binDir := t.TempDir()
	return sampleBinaries{
		status:     buildSampleBinary(t, binDir, "grpc-status", "./status"),
		scanStream: buildSampleBinary(t, binDir, "grpc-scan-stream", "./scan-stream"),
		scanPath:   buildSampleBinary(t, binDir, "grpc-scan-path", "./scan-path"),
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

func runSample(t *testing.T, binPath string, extraEnv map[string]string, args ...string) (int, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testSampleTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	envOverrides := map[string]string{
		"GATEWAY_GRPC_ADDR": "",
		"GATEWAY_API_KEY":   "",
	}
	for k, v := range extraEnv {
		envOverrides[k] = v
	}
	cmd.Env = withEnv(os.Environ(), envOverrides)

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
	t.Fatalf("run sample %s %v: %v (stderr=%q)", binPath, args, err, stderr.String())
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

func generateRandomToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, testAPIKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate random token: %v", err)
	}
	return hex.EncodeToString(buf)
}

func scanRESTFile(t *testing.T, ctx context.Context, client *wire.RESTClient, tenant, path string) wire.ScanResult {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open fixture %q: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	res, err := client.ScanFile(ctx, tenant, filepath.Base(path), f)
	if err != nil {
		t.Fatalf("REST.ScanFile(%q): %v", path, err)
	}
	return res
}

func scanGRPCFile(t *testing.T, ctx context.Context, client *wire.GRPCClient, tenant, path string, chunkSize int) wire.ScanResult {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open fixture %q: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	res, err := client.ScanStream(ctx, tenant, filepath.Base(path), f, chunkSize)
	if err != nil {
		t.Fatalf("GRPC.ScanStream(%q): %v", path, err)
	}
	return res
}

func requiresAttachmentDownloadHeaders(ft wire.FileType) bool {
	switch ft {
	case wire.FileTypeHTML, wire.FileTypeMarkdown, wire.FileTypeTXT, wire.FileTypeXML, wire.FileTypeSVG:
		return true
	default:
		return false
	}
}

func verifyCleanStreamParity(t *testing.T, ctx context.Context, stack *harness.ProcessStack, prefix string, ft wire.FileType, path string) {
	t.Helper()
	origBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s read fixture %q: %v", prefix, path, err)
	}
	origSum := sha256.Sum256(origBytes)
	wantOrigSHA := hex.EncodeToString(origSum[:])

	restRes := scanRESTFile(t, ctx, stack.REST, testTenant, path)
	grpcRes := scanGRPCFile(t, ctx, stack.GRPC, testTenant, path, multiChunkSize)
	if grpcRes.Verdict != wire.VerdictClean || grpcRes.Reason != wire.ReasonNone {
		t.Fatalf("%s %s verdict=%q reason=%q, want CLEAN", prefix, ft, grpcRes.Verdict, grpcRes.Reason)
	}
	if grpcRes.FileType != ft {
		t.Fatalf("%s %s file_type=%q, want %q", prefix, ft, grpcRes.FileType, ft)
	}
	if grpcRes.OriginalSHA256 != wantOrigSHA {
		t.Fatalf("%s %s original_sha256=%q, want %q", prefix, ft, grpcRes.OriginalSHA256, wantOrigSHA)
	}
	if len(grpcRes.EngineVersions) == 0 || grpcRes.EngineVersions[0].Engine != clamdEngineName {
		t.Fatalf("%s %s engine_versions=%+v, want clamd", prefix, ft, grpcRes.EngineVersions)
	}
	if len(grpcRes.SignatureVersions) == 0 || grpcRes.SignatureVersions[0] == "" {
		t.Fatalf("%s %s signature_versions=%v, want non-empty", prefix, ft, grpcRes.SignatureVersions)
	}
	assertScanResultParity(t, prefix+"_"+string(ft), restRes, grpcRes)

	if requiresAttachmentDownloadHeaders(ft) {
		if !strings.HasPrefix(grpcRes.Headers[headerContentDispos], attachmentPrefix) || grpcRes.Headers[headerNoSniff] != noSniffValue {
			t.Fatalf("%s %s missing safe download headers: %+v", prefix, ft, grpcRes.Headers)
		}
	}

	delivered, _, err := stack.REST.DownloadClean(ctx, grpcRes.StorageRef)
	if err != nil {
		t.Fatalf("DownloadClean(%s): %v", grpcRes.StorageRef, err)
	}
	sum := sha256.Sum256(delivered)
	if hex.EncodeToString(sum[:]) != grpcRes.DeliveredSHA256 {
		t.Fatalf("%s %s downloaded sha256 != delivered_sha256", prefix, ft)
	}
	if ft == wire.FileTypeJPEG || ft == wire.FileTypePNG {
		if grpcRes.DeliveredSHA256 == grpcRes.OriginalSHA256 {
			t.Fatalf("%s %s delivered_sha256 == original_sha256, expected image re-encode", prefix, ft)
		}
	} else if grpcRes.DeliveredSHA256 != wantOrigSHA {
		t.Fatalf("%s %s delivered_sha256=%q != original_sha256=%q", prefix, ft, grpcRes.DeliveredSHA256, wantOrigSHA)
	}
}

func assertScanResultParity(t *testing.T, label string, restRes, grpcRes wire.ScanResult) {
	t.Helper()
	if grpcRes.Verdict != restRes.Verdict {
		t.Fatalf("%s verdict mismatch: grpc=%q rest=%q", label, grpcRes.Verdict, restRes.Verdict)
	}
	if grpcRes.Reason != restRes.Reason {
		t.Fatalf("%s reason mismatch: grpc=%q rest=%q", label, grpcRes.Reason, restRes.Reason)
	}
	if grpcRes.FileType != restRes.FileType {
		t.Fatalf("%s file_type mismatch: grpc=%q rest=%q", label, grpcRes.FileType, restRes.FileType)
	}
	if grpcRes.SizeBytes != restRes.SizeBytes {
		t.Fatalf("%s size_bytes mismatch: grpc=%d rest=%d", label, grpcRes.SizeBytes, restRes.SizeBytes)
	}
	if grpcRes.OriginalSHA256 != restRes.OriginalSHA256 {
		t.Fatalf("%s original_sha256 mismatch: grpc=%q rest=%q", label, grpcRes.OriginalSHA256, restRes.OriginalSHA256)
	}
	if grpcRes.DeliveredSHA256 != restRes.DeliveredSHA256 {
		t.Fatalf("%s delivered_sha256 mismatch: grpc=%q rest=%q", label, grpcRes.DeliveredSHA256, restRes.DeliveredSHA256)
	}
	if grpcRes.ThreatRule != restRes.ThreatRule {
		t.Fatalf("%s threat_rule mismatch: grpc=%q rest=%q", label, grpcRes.ThreatRule, restRes.ThreatRule)
	}
	if !reflect.DeepEqual(grpcRes.EngineVersions, restRes.EngineVersions) {
		t.Fatalf("%s engine_versions mismatch: grpc=%+v rest=%+v", label, grpcRes.EngineVersions, restRes.EngineVersions)
	}
	if !reflect.DeepEqual(grpcRes.SignatureVersions, restRes.SignatureVersions) {
		t.Fatalf("%s signature_versions mismatch: grpc=%v rest=%v", label, grpcRes.SignatureVersions, restRes.SignatureVersions)
	}
	if !reflect.DeepEqual(grpcRes.Headers, restRes.Headers) {
		t.Fatalf("%s headers mismatch: grpc=%v rest=%v", label, grpcRes.Headers, restRes.Headers)
	}
	if grpcRes.Verdict == wire.VerdictClean {
		if !strings.HasPrefix(grpcRes.StorageRef, cleanStoragePrefix) || grpcRes.QuarantineRef != "" {
			t.Fatalf("%s CLEAN refs invalid: storage=%q quarantine=%q", label, grpcRes.StorageRef, grpcRes.QuarantineRef)
		}
	} else {
		if grpcRes.StorageRef != "" || (grpcRes.QuarantineRef == "") != (restRes.QuarantineRef == "") {
			t.Fatalf("%s non-clean refs mismatch: grpc=(storage=%q quarantine=%q) rest=(storage=%q quarantine=%q)", label, grpcRes.StorageRef, grpcRes.QuarantineRef, restRes.StorageRef, restRes.QuarantineRef)
		}
		if grpcRes.Reason != wire.ReasonPathRejected && (!strings.HasPrefix(grpcRes.QuarantineRef, quarantinePrefix) || !strings.HasSuffix(grpcRes.QuarantineRef, quarantineSuffix)) {
			t.Fatalf("%s quarantined refs invalid: storage=%q quarantine=%q", label, grpcRes.StorageRef, grpcRes.QuarantineRef)
		}
	}
}

func TestGRPCSampleProgramsAndStreamParity(t *testing.T) {
	samples := buildAllSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})

	t.Run("SamplePrograms_LoopbackAuthAndStale", func(t *testing.T) {
		code, stdout, stderr := runSample(t, samples.status, nil, "--addr", stack.GRPCAddr)
		if code != exitCodeSuccess {
			t.Fatalf("status sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil {
			t.Fatalf("decode status sample stdout: %v\n%s", err, string(stdout))
		}
		if !st.Ready || st.EngineVersion == "" || st.SigVersion == "" || st.FreshnessLevel == wire.FreshnessExpired {
			t.Fatalf("status sample response = %+v, want ready with versions", st)
		}

		// Bad flag usage returns exit code 2 without dialing.
		badCode, _, _ := runSample(t, samples.status, nil, "--addr", "not-a-host-port")
		if badCode != exitCodeUsage {
			t.Fatalf("status invalid --addr exit=%d, want %d", badCode, exitCodeUsage)
		}

		code, stdout, stderr = runSample(t, samples.scanStream, nil,
			"--addr", stack.GRPCAddr,
			"--tenant", testTenant,
			"--file", stack.Fixtures.Clean[wire.FileTypePDF],
		)
		if code != exitCodeSuccess {
			t.Fatalf("scan-stream clean sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var cleanRes wire.ScanResult
		if err := json.Unmarshal(stdout, &cleanRes); err != nil {
			t.Fatalf("decode scan-stream clean stdout: %v\n%s", err, string(stdout))
		}
		if cleanRes.Verdict != wire.VerdictClean || cleanRes.Reason != wire.ReasonNone || cleanRes.StorageRef == "" || cleanRes.QuarantineRef != "" {
			t.Fatalf("scan-stream clean result = %+v, want CLEAN with storage_ref", cleanRes)
		}

		code, stdout, stderr = runSample(t, samples.scanStream, nil,
			"--addr", stack.GRPCAddr,
			"--tenant", testTenant,
			"--file", stack.Fixtures.Blocked.MacrosDOCX,
		)
		if code != exitCodeFailure {
			t.Fatalf("scan-stream macros sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var blockedRes wire.ScanResult
		if err := json.Unmarshal(stdout, &blockedRes); err != nil {
			t.Fatalf("decode scan-stream macros stdout: %v\n%s", err, string(stdout))
		}
		if blockedRes.Verdict != wire.VerdictBlocked || blockedRes.Reason != wire.ReasonMacros || blockedRes.StorageRef != "" || blockedRes.QuarantineRef == "" {
			t.Fatalf("scan-stream macros result = %+v, want BLOCKED/macros", blockedRes)
		}

		code, stdout, stderr = runSample(t, samples.scanStream, nil,
			"--addr", stack.GRPCAddr,
			"--tenant", testTenant,
			"--file", stack.Fixtures.EicarDOCX,
		)
		if code != exitCodeFailure {
			t.Fatalf("scan-stream eicar sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var infectedRes wire.ScanResult
		if err := json.Unmarshal(stdout, &infectedRes); err != nil {
			t.Fatalf("decode scan-stream eicar stdout: %v\n%s", err, string(stdout))
		}
		if infectedRes.Verdict != wire.VerdictInfected || infectedRes.Reason != wire.ReasonMalware || infectedRes.ThreatRule == "" || infectedRes.StorageRef != "" {
			t.Fatalf("scan-stream eicar result = %+v, want INFECTED/malware", infectedRes)
		}

		code, stdout, stderr = runSample(t, samples.scanPath, nil,
			"--addr", stack.GRPCAddr,
			"--tenant", testTenant,
			"--path", cleanDirRel,
		)
		if code != exitCodeSuccess {
			t.Fatalf("scan-path clean sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var cleanBatch wire.BatchResult
		if err := json.Unmarshal(stdout, &cleanBatch); err != nil {
			t.Fatalf("decode scan-path clean stdout: %v\n%s", err, string(stdout))
		}
		if cleanBatch.Total != cleanCleanCount || cleanBatch.Clean != cleanCleanCount || cleanBatch.Blocked != 0 || cleanBatch.Infected != 0 {
			t.Fatalf("scan-path clean batch = %+v, want total=%d clean=%d", cleanBatch, cleanCleanCount, cleanCleanCount)
		}

		code, stdout, stderr = runSample(t, samples.scanPath, nil,
			"--addr", stack.GRPCAddr,
			"--tenant", testTenant,
			"--path", stack.Fixtures.MixedBatchRel,
		)
		if code != exitCodeFailure {
			t.Fatalf("scan-path mixed sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var mixedBatch wire.BatchResult
		if err := json.Unmarshal(stdout, &mixedBatch); err != nil {
			t.Fatalf("decode scan-path mixed stdout: %v\n%s", err, string(stdout))
		}
		if mixedBatch.Total != mixedBatchTotal || mixedBatch.Clean != mixedBatchClean || mixedBatch.Blocked != mixedBatchBlocked || mixedBatch.Infected != mixedBatchInfected {
			t.Fatalf("scan-path mixed batch = %+v, want total=%d clean=%d blocked=%d infected=%d", mixedBatch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
		}

		staleSock := harness.StartStaleClamdSocket(t)
		staleStack := harness.StartStack(t, harness.Options{
			ClamdSocket:   staleSock,
			SkipReadyWait: true,
		})
		code, stdout, stderr = runSample(t, samples.status, map[string]string{
			"GATEWAY_GRPC_ADDR": staleStack.GRPCAddr,
		})
		if code != exitCodeFailure {
			t.Fatalf("stale status sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var staleStatus wire.StatusResponse
		if err := json.Unmarshal(stdout, &staleStatus); err != nil {
			t.Fatalf("decode stale status stdout: %v\n%s", err, string(stdout))
		}
		if staleStatus.Ready || staleStatus.FreshnessLevel != wire.FreshnessExpired {
			t.Fatalf("stale status sample = %+v, want ready=false freshness=expired", staleStatus)
		}

		apiKey := generateRandomToken(t)
		authStack := harness.StartStack(t, harness.Options{
			APIKey:            apiKey,
			RequireFreshClamd: true,
		})
		if code, _, _ := runSample(t, samples.status, map[string]string{"GATEWAY_GRPC_ADDR": authStack.GRPCAddr}); code != exitCodeFailure {
			t.Fatalf("unauthenticated status sample exit=%d, want 1", code)
		}
		authEnv := map[string]string{
			"GATEWAY_GRPC_ADDR": authStack.GRPCAddr,
			"GATEWAY_API_KEY":   apiKey,
		}
		if code, _, stderr := runSample(t, samples.status, authEnv); code != exitCodeSuccess {
			t.Fatalf("authenticated status sample exit=%d, want 0 (stderr=%q)", code, stderr)
		}
		if code, _, stderr := runSample(t, samples.scanStream, authEnv, "--tenant", testTenant, "--file", authStack.Fixtures.Clean[wire.FileTypePDF]); code != exitCodeSuccess {
			t.Fatalf("authenticated scan-stream sample exit=%d, want 0 (stderr=%q)", code, stderr)
		}
		if code, _, stderr := runSample(t, samples.scanPath, authEnv, "--tenant", testTenant, "--path", cleanDirRel); code != exitCodeSuccess {
			t.Fatalf("authenticated scan-path sample exit=%d, want 0 (stderr=%q)", code, stderr)
		}
	})

	t.Run("RESTvsGRPC_StatusAndScanStreamParity", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		restStatus, restCode, err := stack.REST.Status(ctx)
		if err != nil || restCode != http.StatusOK {
			t.Fatalf("REST.Status = (%d, %v), want 200", restCode, err)
		}
		grpcStatus, err := stack.GRPC.Status(ctx)
		if err != nil {
			t.Fatalf("GRPC.Status: %v", err)
		}
		if grpcStatus.Ready != restStatus.Ready || grpcStatus.EngineVersion != restStatus.EngineVersion ||
			grpcStatus.SigVersion != restStatus.SigVersion || grpcStatus.FreshnessLevel != restStatus.FreshnessLevel {
			t.Fatalf("Status mismatch: grpc=%+v rest=%+v", grpcStatus, restStatus)
		}

		for _, ft := range wire.AllowedFileTypes() {
			ft := ft
			t.Run("clean_"+string(ft), func(t *testing.T) {
				verifyCleanStreamParity(t, ctx, stack, "clean", ft, stack.Fixtures.Clean[ft])
			})
		}

		// Live clamd classifies DDEDOCX as INFECTED/malware, so BLOCKED parity uses
		// MacrosDOCX, JSPDF, OpenActionPDF, WrongTypePDF, and 0-byte EmptyPDF.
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
			{"empty_0byte_1chunk", stack.Fixtures.Blocked.EmptyPDF, wire.VerdictBlocked, wire.ReasonWrongType},
		}

		for _, tc := range nonCleanCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				restRes := scanRESTFile(t, ctx, stack.REST, testTenant, tc.path)
				grpcRes := scanGRPCFile(t, ctx, stack.GRPC, testTenant, tc.path, wire.DefaultGRPCChunkSize)
				if grpcRes.Verdict != tc.wantVerdict || grpcRes.Reason != tc.wantReason {
					t.Fatalf("%s verdict=%q reason=%q, want %q/%q", tc.name, grpcRes.Verdict, grpcRes.Reason, tc.wantVerdict, tc.wantReason)
				}
				if tc.wantVerdict == wire.VerdictInfected && grpcRes.ThreatRule == "" {
					t.Fatalf("%s expected non-empty threat_rule", tc.name)
				}
				assertScanResultParity(t, tc.name, restRes, grpcRes)

				relPath, err := filepath.Rel(stack.StagingRoot, tc.path)
				if err != nil {
					t.Fatalf("relative fixture path: %v", err)
				}
				restBatch, err := stack.REST.ScanPath(ctx, testTenant, relPath)
				if err != nil {
					t.Fatalf("REST ScanPath(%s): %v", tc.name, err)
				}
				grpcBatch, err := stack.GRPC.ScanPath(ctx, testTenant, relPath)
				if err != nil {
					t.Fatalf("gRPC ScanPath(%s): %v", tc.name, err)
				}
				if len(restBatch.Results) != 1 || len(grpcBatch.Results) != 1 {
					t.Fatalf("%s single-file ScanPath must return one result per transport", tc.name)
				}
				assertScanResultParity(t, tc.name+"/path", restBatch.Results[0], grpcBatch.Results[0])
				assertScanResultParity(t, tc.name+"/stream-vs-path", grpcRes, grpcBatch.Results[0])
			})
		}
	})

	t.Run("RESTvsGRPC_ExtendedFileTypesParity", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		extTypes := wire.ExtendedFileTypes()
		if len(extTypes) != extendedCleanCount {
			t.Fatalf("extended type count=%d, want %d", len(extTypes), extendedCleanCount)
		}
		for _, ft := range extTypes {
			ft := ft
			t.Run("clean_"+string(ft), func(t *testing.T) {
				path := stack.Fixtures.ExtendedClean[ft]
				if path == "" {
					t.Fatalf("missing ExtendedClean fixture for %s", ft)
				}
				verifyCleanStreamParity(t, ctx, stack, "extended", ft, path)
			})
		}
	})

	t.Run("RESTvsGRPC_ScanPathParity", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		for _, tc := range []struct {
			name string
			path string
		}{
			{"clean_dir", cleanDirRel},
			{"mixed_batch", stack.Fixtures.MixedBatchRel},
			{"traversal_outside", stack.Fixtures.TraversalRel},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				restBatch, err := stack.REST.ScanPath(ctx, testTenant, tc.path)
				if err != nil {
					t.Fatalf("REST.ScanPath(%q): %v", tc.path, err)
				}
				grpcBatch, err := stack.GRPC.ScanPath(ctx, testTenant, tc.path)
				if err != nil {
					t.Fatalf("GRPC.ScanPath(%q): %v", tc.path, err)
				}
				if grpcBatch.Tenant != restBatch.Tenant || grpcBatch.Path != restBatch.Path ||
					grpcBatch.Total != restBatch.Total || grpcBatch.Clean != restBatch.Clean ||
					grpcBatch.Blocked != restBatch.Blocked || grpcBatch.Infected != restBatch.Infected ||
					grpcBatch.Suspect != restBatch.Suspect || grpcBatch.Error != restBatch.Error {
					t.Fatalf("%s batch summary mismatch: grpc=%+v rest=%+v", tc.name, grpcBatch, restBatch)
				}
				if len(grpcBatch.Results) != len(restBatch.Results) {
					t.Fatalf("%s results len mismatch: grpc=%d rest=%d", tc.name, len(grpcBatch.Results), len(restBatch.Results))
				}

				restByName := make(map[string]wire.ScanResult, len(restBatch.Results))
				for _, item := range restBatch.Results {
					restByName[item.InputName] = item
				}
				for _, grpcItem := range grpcBatch.Results {
					restItem, ok := restByName[grpcItem.InputName]
					if !ok {
						t.Fatalf("%s gRPC item %q missing from REST results", tc.name, grpcItem.InputName)
					}
					assertScanResultParity(t, tc.name+"/"+grpcItem.InputName, restItem, grpcItem)
				}
			})
		}
	})
}

func TestGRPCAuthErrorsAndCancel(t *testing.T) {
	apiKey := generateRandomToken(t)
	wrongKey := generateRandomToken(t)
	runtimeDir := t.TempDir()
	authStack, err := harness.StartProcess(context.Background(), harness.ProcessConfig{
		RuntimeDir:        runtimeDir,
		APIKey:            apiKey,
		RequireFreshClamd: true,
	})
	if err != nil {
		t.Fatalf("start authenticated stack: %v", err)
	}
	t.Cleanup(func() {
		if err := authStack.Close(); err != nil {
			t.Errorf("close authenticated stack: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()
	authCtx := wire.WithBearerToken(ctx, apiKey)

	rawConn, err := grpc.NewClient(authStack.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial raw gRPC client %q: %v", authStack.GRPCAddr, err)
	}
	t.Cleanup(func() {
		if cerr := rawConn.Close(); cerr != nil {
			t.Errorf("close raw gRPC client: %v", cerr)
		}
	})

	// Satisfy valid-state prerequisites before testing negative auth/stream rejections.
	st, err := authStack.GRPC.Status(authCtx)
	if err != nil || !st.Ready {
		t.Fatalf("authorized Status = (%+v, %v), want ready=true", st, err)
	}
	cleanRes := scanGRPCFile(t, authCtx, authStack.GRPC, testTenant, authStack.Fixtures.Clean[wire.FileTypePDF], wire.DefaultGRPCChunkSize)
	if cleanRes.Verdict != wire.VerdictClean || cleanRes.StorageRef == "" {
		t.Fatalf("authorized ScanStream = %+v, want CLEAN", cleanRes)
	}
	batchRes, err := authStack.GRPC.ScanPath(authCtx, testTenant, authStack.Fixtures.CleanRel[wire.FileTypePDF])
	if err != nil || batchRes.Total != 1 || batchRes.Clean != 1 {
		t.Fatalf("authorized ScanPath = (%+v, %v), want 1 CLEAN", batchRes, err)
	}
	beforeScans, err := authStack.REST.ListScans(ctx, 0, testTenant)
	if err != nil || beforeScans.Count == 0 {
		t.Fatalf("snapshot authorized audit state: count=%d err=%v", beforeScans.Count, err)
	}

	t.Run("MissingAndWrongBearer_Unauthenticated", func(t *testing.T) {
		cleanPDFBytes, err := os.ReadFile(authStack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil {
			t.Fatalf("read clean pdf: %v", err)
		}

		badContexts := []struct {
			name string
			ctx  context.Context
		}{
			{"missing_token", ctx},
			{"wrong_token", wire.WithBearerToken(ctx, wrongKey)},
		}
		for _, bc := range badContexts {
			bc := bc
			t.Run(bc.name, func(t *testing.T) {
				if _, err := authStack.GRPC.Status(bc.ctx); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("%s Status code = %v (%v), want Unauthenticated", bc.name, status.Code(err), err)
				}
				if _, err := authStack.GRPC.ScanPath(bc.ctx, testTenant, authStack.Fixtures.CleanRel[wire.FileTypePDF]); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("%s ScanPath code = %v (%v), want Unauthenticated", bc.name, status.Code(err), err)
				}
				if _, err := authStack.GRPC.ScanStream(bc.ctx, testTenant, "clean.pdf", bytes.NewReader(cleanPDFBytes), wire.DefaultGRPCChunkSize); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("%s ScanStream code = %v (%v), want Unauthenticated", bc.name, status.Code(err), err)
				}
				afterScans, err := authStack.REST.ListScans(ctx, 0, testTenant)
				if err != nil || !reflect.DeepEqual(beforeScans, afterScans) {
					t.Fatalf("%s altered protected audit state: err=%v", bc.name, err)
				}
			})
		}
	})

	t.Run("EmptyStreamAndInvalidArguments", func(t *testing.T) {
		streamDesc := &grpc.StreamDesc{StreamName: "ScanStream", ClientStreams: true}
		emptyStream, err := rawConn.NewStream(authCtx, streamDesc, wire.GRPCMethodScanStream, grpc.CallContentSubtype(wire.JSONCodecName))
		if err != nil {
			t.Fatalf("open empty ScanStream: %v", err)
		}
		if err := emptyStream.CloseSend(); err != nil {
			t.Fatalf("close empty ScanStream: %v", err)
		}
		var emptyResp wire.ScanResult
		if err := emptyStream.RecvMsg(&emptyResp); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("empty 0-chunk ScanStream code = %v (%v), want InvalidArgument", status.Code(err), err)
		}

		// Conflicting tenant on subsequent chunk must fail with InvalidArgument.
		conflictStream, err := rawConn.NewStream(authCtx, streamDesc, wire.GRPCMethodScanStream, grpc.CallContentSubtype(wire.JSONCodecName))
		if err != nil {
			t.Fatalf("open conflicting-tenant ScanStream: %v", err)
		}
		if err := conflictStream.SendMsg(&wire.ScanChunk{Tenant: testTenant, Filename: "a.html", Data: []byte("<html/>")}); err != nil {
			t.Fatalf("send first chunk: %v", err)
		}
		if err := conflictStream.SendMsg(&wire.ScanChunk{Tenant: otherTenant, Data: []byte("more")}); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("send second conflicting chunk: %v", err)
		}
		_ = conflictStream.CloseSend()
		var conflictResp wire.ScanResult
		if err := conflictStream.RecvMsg(&conflictResp); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("conflicting tenant ScanStream code = %v (%v), want InvalidArgument", status.Code(err), err)
		}

		if _, err := authStack.GRPC.ScanPath(authCtx, testTenant, "   "); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("empty ScanPath code = %v (%v), want InvalidArgument", status.Code(err), err)
		}
		if _, err := authStack.GRPC.ScanPath(authCtx, "../bad", authStack.Fixtures.CleanRel[wire.FileTypePDF]); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid tenant ScanPath code = %v (%v), want InvalidArgument", status.Code(err), err)
		}
	})

	t.Run("ReaderFailure_CancelsStream_PeerAndLive", func(t *testing.T) {
		cleanHTMLBytes, err := os.ReadFile(authStack.Fixtures.Clean[wire.FileTypeHTML])
		if err != nil {
			t.Fatalf("read clean html fixture: %v", err)
		}

		// Instrumented peer proves wire.GRPCClient.ScanStream cancels the child RPC
		// (server observes codes.Canceled, not EOF) while returning the reader error.
		peer := &cancelObservingPeer{
			expectedToken:      apiKey,
			firstChunkReceived: make(chan struct{}),
			cancelObserved:     make(chan error, 1),
		}
		peerClient := startCancelObservingPeer(t, peer)

		readErr := errors.New("simulated local upload read error")
		peerReader := &interruptAfterFirstChunkReader{
			ctx:                authCtx,
			firstChunkReceived: peer.firstChunkReceived,
			initial:            cleanHTMLBytes,
			failure:            readErr,
		}
		_, err = peerClient.ScanStream(authCtx, cancelTenant, "partial.html", peerReader, wire.DefaultGRPCChunkSize)
		if !errors.Is(err, readErr) {
			t.Fatalf("peer ScanStream error = %v, want underlying %v", err, readErr)
		}
		if authCtx.Err() != nil {
			t.Fatalf("ScanStream canceled caller context: %v", authCtx.Err())
		}
		select {
		case srvErr := <-peer.cancelObserved:
			if status.Code(srvErr) != codes.Canceled {
				t.Fatalf("instrumented peer observed code %v (%v), want Canceled", status.Code(srvErr), srvErr)
			}
		case <-time.After(testRPCTimeout):
			t.Fatal("timed out waiting for instrumented peer to observe stream cancellation")
		}

		// False-pass discriminator: the same HTML bytes produce CLEAN when read cleanly.
		controlRes, err := authStack.GRPC.ScanStream(authCtx, testTenant, "control.html", bytes.NewReader(cleanHTMLBytes), wire.DefaultGRPCChunkSize)
		if err != nil || controlRes.Verdict != wire.VerdictClean || controlRes.StorageRef == "" {
			t.Fatalf("control HTML ScanStream = (%+v, %v), want CLEAN", controlRes, err)
		}

		// Live scangate serve must release zero CLEAN objects for the canceled unique tenant.
		beforeCancel, err := authStack.REST.ListScans(ctx, 0, cancelTenant)
		if err != nil || beforeCancel.Count != 0 {
			t.Fatalf("pre-cancel audit count for %s = %d (err=%v), want 0", cancelTenant, beforeCancel.Count, err)
		}
		// Observe staged bytes before injecting failure: SendMsg alone only queues
		// data locally and can cancel before the live handler ever receives it.
		tempDir := filepath.Join(runtimeDir, gatewayDataSubdir, gatewayTempSubdir)
		var stagedPath string
		liveReader := &interruptAfterFirstChunkReader{
			ctx:     authCtx,
			initial: cleanHTMLBytes,
			failure: readErr,
			beforeFailure: func() error {
				ticker := time.NewTicker(stagingPollInterval)
				defer ticker.Stop()
				for {
					entries, err := os.ReadDir(tempDir)
					if err != nil {
						return err
					}
					for _, entry := range entries {
						path := filepath.Join(tempDir, entry.Name())
						data, err := os.ReadFile(path)
						if err != nil {
							return err
						}
						if bytes.Equal(data, cleanHTMLBytes) {
							stagedPath = path
							return nil
						}
					}
					select {
					case <-authCtx.Done():
						return authCtx.Err()
					case <-ticker.C:
					}
				}
			},
		}
		_, err = authStack.GRPC.ScanStream(authCtx, cancelTenant, "canceled.html", liveReader, wire.DefaultGRPCChunkSize)
		if !errors.Is(err, readErr) {
			t.Fatalf("live ScanStream error = %v, want underlying %v", err, readErr)
		}
		if authCtx.Err() != nil {
			t.Fatalf("live ScanStream canceled caller context: %v", authCtx.Err())
		}

		// Removal is an observable completion condition, not an elapsed-time guess.
		ticker := time.NewTicker(stagingPollInterval)
		defer ticker.Stop()
		for {
			_, err := os.Stat(stagedPath)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				t.Fatalf("stat canceled staging file: %v", err)
			}
			select {
			case <-authCtx.Done():
				t.Fatalf("canceled staging file was not removed: %v", authCtx.Err())
			case <-ticker.C:
			}
		}

		afterCancel, err := authStack.REST.ListScans(ctx, 0, cancelTenant)
		if err != nil {
			t.Fatalf("ListScans after live cancel: %v", err)
		}
		for _, rec := range afterCancel.Scans {
			if rec.Verdict == wire.VerdictClean || rec.StorageRef != "" {
				t.Fatalf("live canceled upload released CLEAN entry for %s: %+v", cancelTenant, rec)
			}
		}

		// Confirm the live gRPC server stays healthy after handling a canceled stream.
		afterStatus, err := authStack.GRPC.Status(authCtx)
		if err != nil || !afterStatus.Ready {
			t.Fatalf("post-cancel Status = (%+v, %v), want ready=true", afterStatus, err)
		}

		// Drain the live process before inspecting durable objects: canceled audit
		// writes may be absent even if a defective server wrote a clean object.
		if err := authStack.Close(); err != nil {
			t.Fatalf("drain stack after cancellation: %v", err)
		}
		cleanRoot := filepath.Join(runtimeDir, gatewayDataSubdir, gatewayCleanSubdir)
		if _, err := os.Stat(filepath.Join(cleanRoot, filepath.FromSlash(controlRes.StorageRef))); err != nil {
			t.Fatalf("positive-control clean object missing: %v", err)
		}
		canceledObjects := filepath.Join(cleanRoot, "scans", cancelTenant)
		entries, err := os.ReadDir(canceledObjects)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inspect canceled tenant clean objects: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("canceled tenant has %d durable clean entries", len(entries))
		}
	})
}

type interruptAfterFirstChunkReader struct {
	ctx                context.Context
	firstChunkReceived <-chan struct{}
	initial            []byte
	failure            error
	beforeFailure      func() error
}

func (r *interruptAfterFirstChunkReader) Read(dst []byte) (int, error) {
	if len(r.initial) > 0 {
		n := copy(dst, r.initial)
		r.initial = r.initial[n:]
		return n, nil
	}
	if r.beforeFailure != nil {
		if err := r.beforeFailure(); err != nil {
			return 0, err
		}
	}
	if r.firstChunkReceived != nil {
		select {
		case <-r.firstChunkReceived:
			return 0, r.failure
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		}
	}
	return 0, r.failure
}

type peerJSONCodec struct{}

func (peerJSONCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (peerJSONCodec) Unmarshal(d []byte, v any) error { return json.Unmarshal(d, v) }
func (peerJSONCodec) Name() string                    { return wire.JSONCodecName }

type peerScanGatewayServer interface {
	ScanStream(grpc.ServerStream) error
}

type cancelObservingPeer struct {
	expectedToken      string
	firstChunkReceived chan struct{}
	firstChunkOnce     sync.Once
	cancelObserved     chan error
}

func (p *cancelObservingPeer) ScanStream(stream grpc.ServerStream) error {
	for {
		var chunk wire.ScanChunk
		err := stream.RecvMsg(&chunk)
		if errors.Is(err, io.EOF) {
			return status.Error(codes.Internal, "unexpected clean EOF on canceled stream")
		}
		if err != nil {
			select {
			case p.cancelObserved <- err:
			default:
			}
			return err
		}
		p.firstChunkOnce.Do(func() { close(p.firstChunkReceived) })
	}
}

func startCancelObservingPeer(t *testing.T, impl *cancelObservingPeer) *wire.GRPCClient {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen peer tcp: %v", err)
	}

	srv := grpc.NewServer(
		grpc.ForceServerCodec(peerJSONCodec{}),
		grpc.StreamInterceptor(func(s any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			md, ok := metadata.FromIncomingContext(ss.Context())
			if !ok {
				return status.Error(codes.Unauthenticated, "missing metadata")
			}
			vals := md.Get(wire.GRPCAuthMetadataKey)
			if len(vals) != 1 || vals[0] != wire.BearerScheme+" "+impl.expectedToken {
				return status.Error(codes.Unauthenticated, "invalid bearer token")
			}
			return handler(s, ss)
		}),
	)
	desc := grpc.ServiceDesc{
		ServiceName: wire.GRPCServiceName,
		HandlerType: (*peerScanGatewayServer)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName: "ScanStream",
				Handler: func(s any, stream grpc.ServerStream) error {
					return s.(peerScanGatewayServer).ScanStream(stream)
				},
				ClientStreams: true,
			},
		},
	}
	srv.RegisterService(&desc, impl)

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		srv.Stop()
		_ = lis.Close()
		<-serveErr
		t.Fatalf("dial peer gRPC: %v", err)
	}

	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
		if err := <-serveErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("peer gRPC server exit: %v", err)
		}
	})

	return wire.NewGRPCClient(conn)
}

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q for sha256: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func assertNoRegularFilesInDir(t *testing.T, dirPath string) {
	t.Helper()
	if _, err := os.Stat(dirPath); errors.Is(err, os.ErrNotExist) {
		return
	} else if err != nil {
		t.Fatalf("stat %q: %v", dirPath, err)
	}
	var found []string
	err := filepath.WalkDir(dirPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			rel, relErr := filepath.Rel(dirPath, path)
			if relErr != nil {
				found = append(found, path)
			} else {
				found = append(found, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %q: %v", dirPath, err)
	}
	if len(found) != 0 {
		t.Fatalf("expected 0 files in %q, found %d: %v", dirPath, len(found), found)
	}
}

func TestGRPCZeroRetentionE2E(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	dataDir := filepath.Join(filepath.Dir(stack.StagingRoot), gatewayDataSubdir)
	// Confirm dataDir points at the live scangate instance before asserting empty storage dirs.
	if _, err := os.Stat(filepath.Join(dataDir, auditDBRelPath)); err != nil {
		t.Fatalf("live audit database missing under %q: %v", dataDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	recorded := make(map[string]struct {
		verdict wire.Verdict
		reason  wire.Reason
		sha256  string
	})

	t.Run("ScanStream_CleanBlockedInfected", func(t *testing.T) {
		cases := []struct {
			name        string
			path        string
			wantVerdict wire.Verdict
			wantReason  wire.Reason
			wantThreat  bool
			wantDetail  bool
		}{
			{name: "clean_pdf", path: stack.Fixtures.Clean[wire.FileTypePDF], wantVerdict: wire.VerdictClean, wantReason: wire.ReasonNone},
			{name: "macros_docx", path: stack.Fixtures.Blocked.MacrosDOCX, wantVerdict: wire.VerdictBlocked, wantReason: wire.ReasonMacros, wantDetail: true},
			{name: "eicar_docx", path: stack.Fixtures.EicarDOCX, wantVerdict: wire.VerdictInfected, wantReason: wire.ReasonMalware, wantThreat: true, wantDetail: true},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				wantSHA := fileSHA256Hex(t, tc.path)
				res := scanGRPCFile(t, ctx, stack.GRPC, zeroRetentionTenant, tc.path, multiChunkSize)
				if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason || res.ScanID == "" {
					t.Fatalf("%s = %+v, want verdict=%q reason=%q with scan_id", tc.name, res, tc.wantVerdict, tc.wantReason)
				}
				if res.OriginalSHA256 != wantSHA {
					t.Fatalf("%s original_sha256=%q, want %q", tc.name, res.OriginalSHA256, wantSHA)
				}
				if res.StorageRef != "" || res.QuarantineRef != "" || res.DeliveredSHA256 != "" {
					t.Fatalf("%s expected empty storage_ref/quarantine_ref/delivered_sha256, got %+v", tc.name, res)
				}
				if tc.wantThreat && res.ThreatRule == "" {
					t.Fatalf("%s expected non-empty threat_rule", tc.name)
				}
				if tc.wantDetail && strings.TrimSpace(res.Detail) == "" {
					t.Fatalf("%s expected non-empty detail", tc.name)
				}
				if len(res.EngineVersions) == 0 || res.EngineVersions[0].Engine != clamdEngineName {
					t.Fatalf("%s engine_versions=%+v, want clamd", tc.name, res.EngineVersions)
				}
				if len(res.SignatureVersions) == 0 || res.SignatureVersions[0] == "" {
					t.Fatalf("%s signature_versions=%v, want non-empty", tc.name, res.SignatureVersions)
				}
				recorded[res.ScanID] = struct {
					verdict wire.Verdict
					reason  wire.Reason
					sha256  string
				}{verdict: res.Verdict, reason: res.Reason, sha256: wantSHA}
			})
		}
	})

	t.Run("ScanPath_CleanBlockedInfected", func(t *testing.T) {
		mixedDir := filepath.Join(stack.StagingRoot, filepath.FromSlash(stack.Fixtures.MixedBatchRel))
		sourceNames := []string{"clean.pdf", "macros.docx", "eicar.docx"}
		beforeSHA := make(map[string]string, len(sourceNames))
		for _, name := range sourceNames {
			beforeSHA[name] = fileSHA256Hex(t, filepath.Join(mixedDir, name))
		}

		batch, err := stack.GRPC.ScanPath(ctx, zeroRetentionTenant, stack.Fixtures.MixedBatchRel)
		if err != nil {
			t.Fatalf("GRPC.ScanPath(%q): %v", stack.Fixtures.MixedBatchRel, err)
		}
		if batch.Total != mixedBatchTotal || batch.Clean != mixedBatchClean || batch.Blocked != mixedBatchBlocked || batch.Infected != mixedBatchInfected || batch.Suspect != 0 || batch.Error != 0 {
			t.Fatalf("zero-retention gRPC scan-path batch = %+v, want total=%d clean=%d blocked=%d infected=%d", batch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
		}
		for _, item := range batch.Results {
			if item.StorageRef != "" || item.QuarantineRef != "" || item.DeliveredSHA256 != "" {
				t.Fatalf("gRPC scan-path item %q retained refs/hash: storage=%q quarantine=%q delivered=%q", item.InputName, item.StorageRef, item.QuarantineRef, item.DeliveredSHA256)
			}
			if item.Reason != wire.ReasonPathRejected && item.OriginalSHA256 == "" {
				t.Fatalf("gRPC scan-path item %q missing original_sha256", item.InputName)
			}
		}
		for _, name := range sourceNames {
			afterSHA := fileSHA256Hex(t, filepath.Join(mixedDir, name))
			if afterSHA != beforeSHA[name] {
				t.Fatalf("caller source file %q changed after gRPC ScanPath: got %q want %q", name, afterSHA, beforeSHA[name])
			}
		}
	})

	t.Run("AuditMetadataAndZeroFilesOnDisk", func(t *testing.T) {
		scans, err := stack.REST.ListScans(ctx, 0, zeroRetentionTenant)
		if err != nil {
			t.Fatalf("ListScans(%q): %v", zeroRetentionTenant, err)
		}
		byID := make(map[string]wire.AuditRecord, len(scans.Scans))
		for _, rec := range scans.Scans {
			byID[rec.ScanID] = rec
			if rec.StorageRef != "" || rec.QuarantineRef != "" || rec.DeliveredSHA256 != "" {
				t.Fatalf("audit record %s has non-empty storage/quarantine/delivered: %+v", rec.ScanID, rec)
			}
		}
		for id, want := range recorded {
			rec, ok := byID[id]
			if !ok {
				t.Fatalf("audit log missing gRPC scan_id %q for tenant %q", id, zeroRetentionTenant)
			}
			if rec.Verdict != want.verdict || rec.Reason != want.reason || rec.OriginalSHA256 != want.sha256 {
				t.Fatalf("audit record %q = (%q,%q,%q), want (%q,%q,%q)", id, rec.Verdict, rec.Reason, rec.OriginalSHA256, want.verdict, want.reason, want.sha256)
			}
		}

		for _, subdir := range []string{gatewayCleanSubdir, gatewayQuarantineSubdir, gatewayTempSubdir} {
			assertNoRegularFilesInDir(t, filepath.Join(dataDir, subdir))
		}
	})
}
