package rest_test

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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	testTenant              = "tenant-rest"
	zeroRetentionTenant     = "tenant-rest-zr"
	testRPCTimeout          = 30 * time.Second
	testOversizeTimeout     = 60 * time.Second
	testSampleTimeout       = 30 * time.Second
	testAPIKeyBytes         = 24
	headerContentType       = "Content-Type"
	headerContentDispos     = "Content-Disposition"
	headerNoSniff           = "X-Content-Type-Options"
	headerWWWAuthenticate   = "WWW-Authenticate"
	headerAllow             = "Allow"
	headerRawFilename       = "X-Filename"
	headerRawTenant         = "X-Tenant"
	apiPathRawScan          = "/v1/scan"
	contentTypeJSON         = "application/json; charset=utf-8"
	contentTypeOctetStream  = "application/octet-stream"
	noSniffValue            = "nosniff"
	bearerChallenge         = `Bearer realm="scangate"`
	attachmentPrefix        = "attachment; filename="
	rawResultClean          = "clean"
	rawResultBlocked        = "blocked"
	rawResultInfected       = "infected"
	rawFieldStorageRef      = "storage_ref"
	cleanStoragePrefix      = "scans/" + testTenant + "/"
	quarantinePrefix        = "quarantine/scans/" + testTenant + "/"
	quarantineSuffix        = ".enc"
	clamdEngineName         = "clamd"
	cleanDirRel             = "clean"
	gatewayDataSubdir       = "gateway-data"
	gatewayCleanSubdir      = "clean"
	gatewayQuarantineSubdir = "quarantine"
	gatewayTempSubdir       = "tmp"
	auditDBRelPath          = "audit/scans.db"
	zeroRetCleanKeyPrefix   = "scans/" + zeroRetentionTenant + "/"
	missingZeroRetCleanKey  = zeroRetCleanKeyPrefix + "not-stored"
	traversalCleanKey       = "../outside.pdf"
	cleanCleanCount         = 6
	extendedCleanCount      = 8
	mixedBatchTotal         = 8
	mixedBatchClean         = 2
	mixedBatchBlocked       = 5
	mixedBatchInfected      = 1
	oversizeMultipartBytes  = 102 << 20
	oversizeJSONPadBytes    = (1 << 20) + 1024
	exitCodeSuccess         = 0
	exitCodeFailure         = 1
)

type sampleBinaries struct {
	status   string
	scan     string
	scanPath string
}

func buildAllSamples(t *testing.T) sampleBinaries {
	t.Helper()
	binDir := t.TempDir()
	return sampleBinaries{
		status:   buildSampleBinary(t, binDir, "rest-status", "./status"),
		scan:     buildSampleBinary(t, binDir, "rest-scan", "./scan"),
		scanPath: buildSampleBinary(t, binDir, "rest-scan-path", "./scan-path"),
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
	// Clear inherited GATEWAY_URL/GATEWAY_API_KEY so ambient shell settings never mask sample tests.
	envOverrides := map[string]string{
		"GATEWAY_URL":     "",
		"GATEWAY_API_KEY": "",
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

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q for sha256: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func scanFixtureFile(t *testing.T, ctx context.Context, client *wire.RESTClient, tenant, path string) wire.ScanResult {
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

func TestRESTScanSampleProgramsAndVerdicts(t *testing.T) {
	samples := buildAllSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})
	baseURL := "http://" + stack.HTTPAddr

	t.Run("SamplePrograms_UnauthLoopback", func(t *testing.T) {
		code, stdout, stderr := runSample(t, samples.status, nil, "--url", baseURL)
		if code != exitCodeSuccess {
			t.Fatalf("status sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var st wire.StatusResponse
		if err := json.Unmarshal(stdout, &st); err != nil {
			t.Fatalf("decode status sample stdout: %v\n%s", err, string(stdout))
		}
		if !st.Ready || st.EngineVersion == "" || st.SigVersion == "" {
			t.Fatalf("status sample response = %+v, want ready with versions", st)
		}

		code, stdout, stderr = runSample(t, samples.scan, nil,
			"--url", baseURL,
			"--tenant", testTenant,
			"--file", stack.Fixtures.Clean[wire.FileTypePDF],
		)
		if code != exitCodeSuccess {
			t.Fatalf("scan clean sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var cleanRes wire.ScanResult
		if err := json.Unmarshal(stdout, &cleanRes); err != nil {
			t.Fatalf("decode scan clean stdout: %v\n%s", err, string(stdout))
		}
		if cleanRes.Verdict != wire.VerdictClean || cleanRes.Reason != wire.ReasonNone || cleanRes.StorageRef == "" || cleanRes.QuarantineRef != "" {
			t.Fatalf("scan clean sample result = %+v, want CLEAN with storage_ref", cleanRes)
		}

		code, stdout, stderr = runSample(t, samples.scan, nil,
			"--url", baseURL,
			"--tenant", testTenant,
			"--file", stack.Fixtures.Blocked.MacrosDOCX,
		)
		if code != exitCodeFailure {
			t.Fatalf("scan macros sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var blockedRes wire.ScanResult
		if err := json.Unmarshal(stdout, &blockedRes); err != nil {
			t.Fatalf("decode scan macros stdout: %v\n%s", err, string(stdout))
		}
		if blockedRes.Verdict != wire.VerdictBlocked || blockedRes.Reason != wire.ReasonMacros || blockedRes.StorageRef != "" || blockedRes.QuarantineRef == "" {
			t.Fatalf("scan macros sample result = %+v, want BLOCKED macros with quarantine_ref", blockedRes)
		}

		code, stdout, stderr = runSample(t, samples.scan, nil,
			"--url", baseURL,
			"--tenant", testTenant,
			"--file", stack.Fixtures.EicarDOCX,
		)
		if code != exitCodeFailure {
			t.Fatalf("scan eicar sample exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var infectedRes wire.ScanResult
		if err := json.Unmarshal(stdout, &infectedRes); err != nil {
			t.Fatalf("decode scan eicar stdout: %v\n%s", err, string(stdout))
		}
		if infectedRes.Verdict != wire.VerdictInfected || infectedRes.Reason != wire.ReasonMalware || infectedRes.ThreatRule == "" || infectedRes.StorageRef != "" {
			t.Fatalf("scan eicar sample result = %+v, want INFECTED malware with threat_rule", infectedRes)
		}

		code, stdout, stderr = runSample(t, samples.scanPath, nil,
			"--url", baseURL,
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
			"--url", baseURL,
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
			"GATEWAY_URL": "http://" + staleStack.HTTPAddr,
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
	})

	t.Run("POSTScan_CleanTypesAndSanitization", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		fileTypes := wire.AllowedFileTypes()
		if len(fileTypes) != cleanCleanCount {
			t.Fatalf("clean type count=%d, want %d", len(fileTypes), cleanCleanCount)
		}
		for _, ft := range fileTypes {
			ft := ft
			t.Run(string(ft), func(t *testing.T) {
				path := stack.Fixtures.Clean[ft]
				wantOrigSHA := fileSHA256Hex(t, path)

				res := scanFixtureFile(t, ctx, stack.REST, testTenant, path)
				if res.Verdict != wire.VerdictClean || res.Reason != wire.ReasonNone {
					t.Fatalf("clean %s verdict=%q reason=%q detail=%q, want CLEAN", ft, res.Verdict, res.Reason, res.Detail)
				}
				if res.FileType != ft {
					t.Fatalf("clean %s file_type=%q, want %q", ft, res.FileType, ft)
				}
				if res.Tenant != testTenant || res.ScanID == "" {
					t.Fatalf("clean %s unexpected tenant/scan_id: %+v", ft, res)
				}
				if res.OriginalSHA256 != wantOrigSHA {
					t.Fatalf("clean %s original_sha256=%q, want %q", ft, res.OriginalSHA256, wantOrigSHA)
				}
				if res.DeliveredSHA256 == "" {
					t.Fatalf("clean %s delivered_sha256 is empty", ft)
				}
				if !strings.HasPrefix(res.StorageRef, cleanStoragePrefix) {
					t.Fatalf("clean %s storage_ref=%q, want prefix %q", ft, res.StorageRef, cleanStoragePrefix)
				}
				if res.QuarantineRef != "" {
					t.Fatalf("clean %s quarantine_ref=%q, want empty", ft, res.QuarantineRef)
				}
				if len(res.EngineVersions) == 0 || res.EngineVersions[0].Engine != clamdEngineName || res.EngineVersions[0].Verdict != wire.VerdictClean {
					t.Fatalf("clean %s engine_versions=%+v, want clamd CLEAN", ft, res.EngineVersions)
				}
				if len(res.SignatureVersions) == 0 || res.SignatureVersions[0] == "" {
					t.Fatalf("clean %s signature_versions=%v, want non-empty", ft, res.SignatureVersions)
				}

				// Hash the released bytes so a fabricated, merely different hash cannot pass.
				delivered, _, err := stack.REST.DownloadClean(ctx, res.StorageRef)
				if err != nil {
					t.Fatalf("download clean %s for hash verification: %v", ft, err)
				}
				deliveredSum := sha256.Sum256(delivered)
				if res.DeliveredSHA256 != hex.EncodeToString(deliveredSum[:]) {
					t.Fatalf("clean %s delivered_sha256 does not match released bytes", ft)
				}

				switch ft {
				case wire.FileTypeJPEG, wire.FileTypePNG:
					if res.DeliveredSHA256 == res.OriginalSHA256 {
						t.Fatalf("clean %s delivered_sha256 == original_sha256 (%s), expected image re-encode to strip metadata/trailing bytes", ft, res.DeliveredSHA256)
					}
				case wire.FileTypeHTML, wire.FileTypeMarkdown:
					if res.DeliveredSHA256 != res.OriginalSHA256 {
						t.Fatalf("clean %s delivered_sha256=%q != original_sha256=%q", ft, res.DeliveredSHA256, res.OriginalSHA256)
					}
					if !strings.HasPrefix(res.Headers[headerContentDispos], attachmentPrefix) {
						t.Fatalf("clean %s Content-Disposition=%q, want prefix %q", ft, res.Headers[headerContentDispos], attachmentPrefix)
					}
					if res.Headers[headerNoSniff] != noSniffValue {
						t.Fatalf("clean %s X-Content-Type-Options=%q, want %q", ft, res.Headers[headerNoSniff], noSniffValue)
					}
				default:
					if res.DeliveredSHA256 != res.OriginalSHA256 {
						t.Fatalf("clean %s delivered_sha256=%q != original_sha256=%q", ft, res.DeliveredSHA256, res.OriginalSHA256)
					}
				}
			})
		}
	})

	t.Run("POSTScan_BlockedAndInfectedVerdicts", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		cases := []struct {
			name           string
			path           string
			wantVerdict    wire.Verdict
			wantReason     wire.Reason
			wantThreatRule bool
		}{
			{
				name:           "eicar_docx",
				path:           stack.Fixtures.EicarDOCX,
				wantVerdict:    wire.VerdictInfected,
				wantReason:     wire.ReasonMalware,
				wantThreatRule: true,
			},
			{
				name:        "macros_docx",
				path:        stack.Fixtures.Blocked.MacrosDOCX,
				wantVerdict: wire.VerdictBlocked,
				wantReason:  wire.ReasonMacros,
			},
			// DDEDOCX is omitted here because live clamd matches its DDEAUTO cmd.exe
			// string as INFECTED/malware before Go's active-content inspector runs.
			{
				name:        "js_pdf",
				path:        stack.Fixtures.Blocked.JSPDF,
				wantVerdict: wire.VerdictBlocked,
				wantReason:  wire.ReasonActiveContent,
			},
			{
				name:        "openaction_pdf",
				path:        stack.Fixtures.Blocked.OpenActionPDF,
				wantVerdict: wire.VerdictBlocked,
				wantReason:  wire.ReasonActiveContent,
			},
			{
				name:        "wrong_type_pdf",
				path:        stack.Fixtures.Blocked.WrongTypePDF,
				wantVerdict: wire.VerdictBlocked,
				wantReason:  wire.ReasonWrongType,
			},
			{
				name:        "empty_pdf",
				path:        stack.Fixtures.Blocked.EmptyPDF,
				wantVerdict: wire.VerdictBlocked,
				wantReason:  wire.ReasonWrongType,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				wantOrigSHA := fileSHA256Hex(t, tc.path)
				res := scanFixtureFile(t, ctx, stack.REST, testTenant, tc.path)
				if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
					t.Fatalf("%s verdict=%q reason=%q detail=%q, want %q/%q", tc.name, res.Verdict, res.Reason, res.Detail, tc.wantVerdict, tc.wantReason)
				}
				if res.OriginalSHA256 != wantOrigSHA {
					t.Fatalf("%s original_sha256=%q, want %q", tc.name, res.OriginalSHA256, wantOrigSHA)
				}
				if res.StorageRef != "" {
					t.Fatalf("%s storage_ref=%q, want empty", tc.name, res.StorageRef)
				}
				if !strings.HasPrefix(res.QuarantineRef, quarantinePrefix) || !strings.HasSuffix(res.QuarantineRef, quarantineSuffix) {
					t.Fatalf("%s quarantine_ref=%q, want prefix %q and suffix %q", tc.name, res.QuarantineRef, quarantinePrefix, quarantineSuffix)
				}
				if tc.wantThreatRule && res.ThreatRule == "" {
					t.Fatalf("%s expected non-empty threat_rule", tc.name)
				}
			})
		}
	})

	t.Run("ExtendedFileTypesCleanAndV1Raw", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		extTypes := wire.ExtendedFileTypes()
		if len(extTypes) != extendedCleanCount {
			t.Fatalf("extended type count=%d, want %d", len(extTypes), extendedCleanCount)
		}

		rawClient := &http.Client{Timeout: testRPCTimeout}
		for _, ft := range extTypes {
			ft := ft
			t.Run("clean_"+string(ft), func(t *testing.T) {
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

				res := scanFixtureFile(t, ctx, stack.REST, testTenant, path)
				if res.Verdict != wire.VerdictClean || res.Reason != wire.ReasonNone {
					t.Fatalf("extended %s /api/scan verdict=%q reason=%q detail=%q, want CLEAN", ft, res.Verdict, res.Reason, res.Detail)
				}
				if res.FileType != ft || res.Tenant != testTenant || res.ScanID == "" {
					t.Fatalf("extended %s /api/scan metadata mismatch: %+v", ft, res)
				}
				if res.OriginalSHA256 != wantOrigSHA || res.DeliveredSHA256 != wantOrigSHA {
					t.Fatalf("extended %s sha256 mismatch: orig=%q delivered=%q want=%q", ft, res.OriginalSHA256, res.DeliveredSHA256, wantOrigSHA)
				}
				if !strings.HasPrefix(res.StorageRef, cleanStoragePrefix) || res.QuarantineRef != "" {
					t.Fatalf("extended %s refs invalid: storage=%q quarantine=%q", ft, res.StorageRef, res.QuarantineRef)
				}
				if len(res.EngineVersions) == 0 || res.EngineVersions[0].Engine != clamdEngineName || res.EngineVersions[0].Verdict != wire.VerdictClean {
					t.Fatalf("extended %s engine_versions=%+v, want clamd CLEAN", ft, res.EngineVersions)
				}
				if len(res.SignatureVersions) == 0 || res.SignatureVersions[0] == "" {
					t.Fatalf("extended %s signature_versions=%v, want non-empty", ft, res.SignatureVersions)
				}
				if requiresAttachmentDownloadHeaders(ft) {
					assertSafeDownloadHeaderMap(t, string(ft)+"/ScanResult", res.Headers)
				}
				assertCleanDownloadAndHeaders(t, ctx, stack.REST, string(ft)+"/api_scan", ft, res.StorageRef, origBytes, wantOrigSHA)

				rawRes := scanV1Raw(t, ctx, rawClient, baseURL, stack.APIKey, testTenant, path)
				if rawRes.Result != rawResultClean || rawRes.Reason != wire.ReasonNone || rawRes.Detail != "" || rawRes.Threat != "" || rawRes.ScanID == "" {
					t.Fatalf("extended %s /v1/scan = %+v, want clean without reason/detail/threat", ft, rawRes)
				}
				if !strings.HasPrefix(rawRes.StorageRef, cleanStoragePrefix) {
					t.Fatalf("extended %s /v1/scan storage_ref=%q, want prefix %q", ft, rawRes.StorageRef, cleanStoragePrefix)
				}
				if rawRes.SHA256 != wantOrigSHA {
					t.Fatalf("extended %s /v1/scan sha256=%q, want %q", ft, rawRes.SHA256, wantOrigSHA)
				}
				assertCleanDownloadAndHeaders(t, ctx, stack.REST, string(ft)+"/v1_scan", ft, rawRes.StorageRef, origBytes, wantOrigSHA)
			})
		}

		blockedCases := []struct {
			name       string
			path       string
			wantReason wire.Reason
			wantRule   string
		}{
			{name: "macro_xlsx", path: stack.Fixtures.ExtendedBlocked.MacroXLSX, wantReason: wire.ReasonMacros, wantRule: "xlsx_vba_macros"},
			{name: "xxe_xml", path: stack.Fixtures.ExtendedBlocked.XXEXML, wantReason: wire.ReasonActiveContent, wantRule: "xml_doctype_entity"},
			{name: "script_svg", path: stack.Fixtures.ExtendedBlocked.ScriptSVG, wantReason: wire.ReasonActiveContent, wantRule: "svg_script_element"},
		}
		for _, tc := range blockedCases {
			tc := tc
			t.Run("blocked_"+tc.name, func(t *testing.T) {
				if tc.path == "" {
					t.Fatalf("missing ExtendedBlocked fixture for %s", tc.name)
				}
				wantOrigSHA := fileSHA256Hex(t, tc.path)

				res := scanFixtureFile(t, ctx, stack.REST, testTenant, tc.path)
				if res.Verdict != wire.VerdictBlocked || res.Reason != tc.wantReason || res.Reason == wire.ReasonMalware {
					t.Fatalf("%s /api/scan verdict=%q reason=%q detail=%q, want BLOCKED/%q", tc.name, res.Verdict, res.Reason, res.Detail, tc.wantReason)
				}
				if res.ThreatRule != tc.wantRule {
					t.Fatalf("%s /api/scan threat_rule=%q, want inspection rule %q", tc.name, res.ThreatRule, tc.wantRule)
				}
				if res.OriginalSHA256 != wantOrigSHA {
					t.Fatalf("%s /api/scan original_sha256=%q, want %q", tc.name, res.OriginalSHA256, wantOrigSHA)
				}
				if res.StorageRef != "" {
					t.Fatalf("%s /api/scan storage_ref=%q, want empty", tc.name, res.StorageRef)
				}
				if !strings.HasPrefix(res.QuarantineRef, quarantinePrefix) || !strings.HasSuffix(res.QuarantineRef, quarantineSuffix) {
					t.Fatalf("%s /api/scan quarantine_ref=%q, want prefix %q and suffix %q", tc.name, res.QuarantineRef, quarantinePrefix, quarantineSuffix)
				}

				rawRes := scanV1Raw(t, ctx, rawClient, baseURL, stack.APIKey, testTenant, tc.path)
				if rawRes.Result != rawResultBlocked || rawRes.Reason != tc.wantReason || rawRes.Detail == "" || rawRes.StorageRef != "" || rawRes.Threat == "" || rawRes.ScanID == "" {
					t.Fatalf("%s /v1/scan = %+v, want result=blocked, reason=%q, non-empty detail/threat, empty storage_ref", tc.name, rawRes, tc.wantReason)
				}
				if rawRes.Threat != tc.wantRule {
					t.Fatalf("%s /v1/scan threat=%q, want inspection rule %q", tc.name, rawRes.Threat, tc.wantRule)
				}
			})
		}
	})
}

func TestRESTScanPathBatchAndAuthEnforcement(t *testing.T) {
	samples := buildAllSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})
	apiKey := generateRandomToken(t)
	wrongKey := generateRandomToken(t)
	authStack := harness.StartStack(t, harness.Options{
		APIKey:            apiKey,
		RequireFreshClamd: true,
	})

	t.Run("ScanPath_MixedBatchAndTraversalIsolation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		batch, err := stack.REST.ScanPath(ctx, testTenant, stack.Fixtures.MixedBatchRel)
		if err != nil {
			t.Fatalf("REST.ScanPath(mixed): %v", err)
		}
		if batch.Total != mixedBatchTotal || batch.Clean != mixedBatchClean || batch.Blocked != mixedBatchBlocked || batch.Infected != mixedBatchInfected || batch.Suspect != 0 || batch.Error != 0 {
			t.Fatalf("mixed batch counts = %+v, want total=%d clean=%d blocked=%d infected=%d", batch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
		}
		if len(batch.Results) != mixedBatchTotal {
			t.Fatalf("len(mixed.Results) = %d, want %d", len(batch.Results), mixedBatchTotal)
		}

		byBase := make(map[string]wire.ScanResult, len(batch.Results))
		for _, item := range batch.Results {
			byBase[filepath.Base(item.InputName)] = item
		}

		expectedSiblings := map[string]struct {
			verdict wire.Verdict
			reason  wire.Reason
		}{
			"clean.pdf":       {wire.VerdictClean, wire.ReasonNone},
			"clean.md":        {wire.VerdictClean, wire.ReasonNone},
			"macros.docx":     {wire.VerdictBlocked, wire.ReasonMacros},
			"js.pdf":          {wire.VerdictBlocked, wire.ReasonActiveContent},
			"wrong_type.pdf":  {wire.VerdictBlocked, wire.ReasonWrongType},
			"empty.pdf":       {wire.VerdictBlocked, wire.ReasonWrongType},
			"eicar.docx":      {wire.VerdictInfected, wire.ReasonMalware},
			"escape-link.pdf": {wire.VerdictBlocked, wire.ReasonPathRejected},
		}
		for name, want := range expectedSiblings {
			got, ok := byBase[name]
			if !ok {
				t.Fatalf("mixed batch missing sibling %q (got keys=%v)", name, mapKeys(byBase))
			}
			if got.Verdict != want.verdict || got.Reason != want.reason {
				t.Fatalf("mixed sibling %q verdict=%q reason=%q, want %q/%q", name, got.Verdict, got.Reason, want.verdict, want.reason)
			}
			if want.verdict == wire.VerdictClean {
				if !strings.HasPrefix(got.StorageRef, cleanStoragePrefix) || got.QuarantineRef != "" {
					t.Fatalf("clean sibling %q refs invalid: storage=%q quarantine=%q", name, got.StorageRef, got.QuarantineRef)
				}
			} else if got.StorageRef != "" {
				t.Fatalf("non-clean sibling %q has storage_ref=%q, want empty", name, got.StorageRef)
			}
		}

		travBatch, err := stack.REST.ScanPath(ctx, testTenant, stack.Fixtures.TraversalRel)
		if err != nil {
			t.Fatalf("REST.ScanPath(traversal): %v", err)
		}
		if travBatch.Total != 1 || travBatch.Blocked != 1 || travBatch.Clean != 0 || len(travBatch.Results) != 1 {
			t.Fatalf("traversal batch = %+v, want 1 BLOCKED result", travBatch)
		}
		if travBatch.Results[0].Verdict != wire.VerdictBlocked || travBatch.Results[0].Reason != wire.ReasonPathRejected || travBatch.Results[0].StorageRef != "" {
			t.Fatalf("traversal result = %+v, want BLOCKED path_rejected with empty storage_ref", travBatch.Results[0])
		}
	})

	t.Run("Auth_BearerEnforcementAndSamplePrograms", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
		defer cancel()

		authURL := "http://" + authStack.HTTPAddr
		st, code, err := authStack.REST.Status(ctx)
		if err != nil || code != http.StatusOK || !st.Ready {
			t.Fatalf("authorized Status code=%d ready=%t err=%v", code, st.Ready, err)
		}
		scanRes := scanFixtureFile(t, ctx, authStack.REST, testTenant, authStack.Fixtures.Clean[wire.FileTypePDF])
		if scanRes.Verdict != wire.VerdictClean {
			t.Fatalf("authorized ScanFile verdict=%q, want CLEAN", scanRes.Verdict)
		}
		batchRes, err := authStack.REST.ScanPath(ctx, testTenant, authStack.Fixtures.CleanRel[wire.FileTypePDF])
		if err != nil || batchRes.Total != 1 || batchRes.Clean != 1 {
			t.Fatalf("authorized ScanPath batch=%+v err=%v, want 1 CLEAN", batchRes, err)
		}

		before, err := authStack.REST.ListScans(ctx, 0, testTenant)
		if err != nil || before.Count == 0 {
			t.Fatalf("read established auth audit state: count=%d err=%v", before.Count, err)
		}
		badClients := []struct {
			name   string
			client *wire.RESTClient
		}{
			{name: "missing_token", client: &wire.RESTClient{BaseURL: authURL}},
			{name: "wrong_token", client: &wire.RESTClient{BaseURL: authURL, BearerToken: wrongKey}},
		}
		for _, bc := range badClients {
			bc := bc
			t.Run(bc.name, func(t *testing.T) {
				if _, _, err := bc.client.Status(ctx); !isUnauthorizedError(err) {
					t.Fatalf("%s Status err = %v, want 401 with WWW-Authenticate", bc.name, err)
				}
				f, err := os.Open(authStack.Fixtures.Clean[wire.FileTypePDF])
				if err != nil {
					t.Fatalf("open clean pdf: %v", err)
				}
				_, scanErr := bc.client.ScanFile(ctx, testTenant, "clean.pdf", f)
				_ = f.Close()
				if !isUnauthorizedError(scanErr) {
					t.Fatalf("%s ScanFile err = %v, want 401 with WWW-Authenticate", bc.name, scanErr)
				}
				if _, err := bc.client.ScanPath(ctx, testTenant, authStack.Fixtures.CleanRel[wire.FileTypePDF]); !isUnauthorizedError(err) {
					t.Fatalf("%s ScanPath err = %v, want 401 with WWW-Authenticate", bc.name, err)
				}
				after, err := authStack.REST.ListScans(ctx, 0, testTenant)
				if err != nil || !reflect.DeepEqual(before, after) {
					t.Fatalf("%s changed protected audit state: err=%v", bc.name, err)
				}
				delivered, _, err := authStack.REST.DownloadClean(ctx, scanRes.StorageRef)
				if err != nil {
					t.Fatalf("%s damaged existing clean object: %v", bc.name, err)
				}
				sum := sha256.Sum256(delivered)
				if hex.EncodeToString(sum[:]) != scanRes.DeliveredSHA256 {
					t.Fatalf("%s changed existing clean bytes", bc.name)
				}

			})
		}

		exitCode, _, _ := runSample(t, samples.status, map[string]string{"GATEWAY_URL": authURL})
		if exitCode != exitCodeFailure {
			t.Fatalf("unauthenticated status sample exit=%d, want 1", exitCode)
		}
		exitCode, stdout, stderr := runSample(t, samples.status, map[string]string{
			"GATEWAY_URL":     authURL,
			"GATEWAY_API_KEY": apiKey,
		})
		if exitCode != exitCodeSuccess {
			t.Fatalf("authenticated status sample exit=%d, want 0 (stderr=%q stdout=%q)", exitCode, stderr, string(stdout))
		}
		exitCode, stdout, stderr = runSample(t, samples.scan, map[string]string{
			"GATEWAY_URL":     authURL,
			"GATEWAY_API_KEY": apiKey,
		}, "--tenant", testTenant, "--file", authStack.Fixtures.Clean[wire.FileTypePDF])
		if exitCode != exitCodeSuccess {
			t.Fatalf("authenticated scan sample exit=%d, want 0 (stderr=%q stdout=%q)", exitCode, stderr, string(stdout))
		}
	})

	t.Run("Validation_400_405_413", func(t *testing.T) {
		for name, testStack := range map[string]*harness.ProcessStack{"loopback": stack, "authenticated": authStack} {
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), testOversizeTimeout)
				defer cancel()

				for _, badTenant := range []string{"", "../bad", "-leading"} {
					f, err := os.Open(testStack.Fixtures.Clean[wire.FileTypePDF])
					if err != nil {
						t.Fatalf("open clean pdf: %v", err)
					}
					_, scanErr := testStack.REST.ScanFile(ctx, badTenant, "clean.pdf", f)
					_ = f.Close()
					assertAPIErrorCode(t, scanErr, http.StatusBadRequest, wire.ReasonNone, "scan invalid tenant "+badTenant)

					_, pathErr := testStack.REST.ScanPath(ctx, badTenant, testStack.Fixtures.CleanRel[wire.FileTypePDF])
					assertAPIErrorCode(t, pathErr, http.StatusBadRequest, wire.ReasonNone, "scan-path invalid tenant "+badTenant)
				}

				_, emptyPathErr := testStack.REST.ScanPath(ctx, testTenant, "   ")
				assertAPIErrorCode(t, emptyPathErr, http.StatusBadRequest, wire.ReasonPathRejected, "scan-path empty path")

				rawClient := &http.Client{Timeout: testRPCTimeout}
				baseURL := "http://" + testStack.HTTPAddr
				unknownJSON := `{"tenant":"` + testTenant + `","path":"` + testStack.Fixtures.CleanRel[wire.FileTypePDF] + `","unexpected_field":true}`
				statusCode, _, body := doRawRequest(t, ctx, rawClient, testStack.APIKey, http.MethodPost, baseURL+wire.APIPathScanPath, contentTypeJSON, strings.NewReader(unknownJSON))
				if statusCode != http.StatusBadRequest {
					t.Fatalf("unknown JSON field status=%d, want 400 (body=%q)", statusCode, string(body))
				}

				methodCases := []struct {
					method    string
					path      string
					wantAllow string
				}{
					{http.MethodPost, wire.APIPathStatus, http.MethodGet},
					{http.MethodGet, wire.APIPathScan, http.MethodPost},
					{http.MethodGet, wire.APIPathScanPath, http.MethodPost},
				}
				for _, mc := range methodCases {
					code, hdr, respBody := doRawRequest(t, ctx, rawClient, testStack.APIKey, mc.method, baseURL+mc.path, "", nil)
					if code != http.StatusMethodNotAllowed {
						t.Fatalf("%s %s status=%d, want 405 (body=%q)", mc.method, mc.path, code, string(respBody))
					}
					if gotAllow := hdr.Get(headerAllow); gotAllow != mc.wantAllow {
						t.Fatalf("%s %s Allow=%q, want %q", mc.method, mc.path, gotAllow, mc.wantAllow)
					}
				}

				oversizeJSON := `{"tenant":"` + testTenant + `","path":"` + strings.Repeat("a", oversizeJSONPadBytes) + `"}`
				code, _, body := doRawRequest(t, ctx, rawClient, testStack.APIKey, http.MethodPost, baseURL+wire.APIPathScanPath, contentTypeJSON, strings.NewReader(oversizeJSON))
				if code != http.StatusRequestEntityTooLarge {
					t.Fatalf("oversize scan-path JSON status=%d, want 413 (body=%q)", code, string(body))
				}
				var errPayload wire.ErrorResponse
				if err := json.Unmarshal(body, &errPayload); err != nil {
					t.Fatalf("decode 413 scan-path error JSON: %v (body=%q)", err, string(body))
				}
				if errPayload.Reason != wire.ReasonOversize {
					t.Fatalf("oversize scan-path reason=%q, want %q", errPayload.Reason, wire.ReasonOversize)
				}

				_, oversizeErr := testStack.REST.ScanFile(ctx, testTenant, "oversize.pdf", io.LimitReader(zeroReader{}, oversizeMultipartBytes))
				assertAPIErrorCode(t, oversizeErr, http.StatusRequestEntityTooLarge, wire.ReasonOversize, "scan multipart >101 MiB")
			})
		}

	})
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func doRawRequest(t *testing.T, ctx context.Context, client *http.Client, token, method, targetURL, contentType string, body io.Reader) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		t.Fatalf("build raw request %s %s: %v", method, targetURL, err)
	}
	if token != "" {
		req.Header.Set(wire.HeaderAuthorization, wire.BearerScheme+" "+token)
	}
	if contentType != "" {
		req.Header.Set(headerContentType, contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("execute raw request %s %s: %v", method, targetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read raw response %s %s: %v", method, targetURL, err)
	}
	return resp.StatusCode, resp.Header.Clone(), respBody
}

func isUnauthorizedError(err error) bool {
	var apiErr *wire.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusUnauthorized && apiErr.Header.Get(headerWWWAuthenticate) == bearerChallenge
}

func assertAPIErrorCode(t *testing.T, err error, wantStatus int, wantReason wire.Reason, label string) {
	t.Helper()
	var apiErr *wire.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("%s error = %v, want *wire.APIError (HTTP %d)", label, err, wantStatus)
	}
	if apiErr.StatusCode != wantStatus {
		t.Fatalf("%s status=%d, want %d (msg=%q)", label, apiErr.StatusCode, wantStatus, apiErr.ErrorMsg)
	}
	if wantReason != wire.ReasonNone && apiErr.Reason != wantReason {
		t.Fatalf("%s reason=%q, want %q", label, apiErr.Reason, wantReason)
	}
}

func mapKeys(m map[string]wire.ScanResult) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

type rawScanResponse struct {
	Result     string      `json:"result"`
	Reason     wire.Reason `json:"reason,omitempty"`
	Detail     string      `json:"detail,omitempty"`
	Threat     string      `json:"threat,omitempty"`
	ScanID     string      `json:"scan_id,omitempty"`
	StorageRef string      `json:"storage_ref,omitempty"`
	SHA256     string      `json:"sha256,omitempty"`
}

func requiresAttachmentDownloadHeaders(ft wire.FileType) bool {
	switch ft {
	case wire.FileTypeHTML, wire.FileTypeMarkdown, wire.FileTypeTXT, wire.FileTypeXML, wire.FileTypeSVG:
		return true
	default:
		return false
	}
}

func assertSafeDownloadHeaderMap(t *testing.T, label string, headers map[string]string) {
	t.Helper()
	if !strings.HasPrefix(headers[headerContentDispos], attachmentPrefix) {
		t.Fatalf("%s Content-Disposition=%q, want prefix %q", label, headers[headerContentDispos], attachmentPrefix)
	}
	if headers[headerNoSniff] != noSniffValue {
		t.Fatalf("%s X-Content-Type-Options=%q, want %q", label, headers[headerNoSniff], noSniffValue)
	}
}

func assertCleanDownloadAndHeaders(t *testing.T, ctx context.Context, client *wire.RESTClient, label string, ft wire.FileType, storageRef string, wantBytes []byte, wantSHA string) {
	t.Helper()
	delivered, dlHdr, err := client.DownloadClean(ctx, storageRef)
	if err != nil {
		t.Fatalf("%s download clean %q: %v", label, storageRef, err)
	}
	if !bytes.Equal(delivered, wantBytes) {
		t.Fatalf("%s downloaded bytes (%d) differ from uploaded bytes (%d)", label, len(delivered), len(wantBytes))
	}
	sum := sha256.Sum256(delivered)
	if gotSHA := hex.EncodeToString(sum[:]); gotSHA != wantSHA {
		t.Fatalf("%s downloaded sha256=%q, want %q", label, gotSHA, wantSHA)
	}
	if requiresAttachmentDownloadHeaders(ft) {
		if !strings.HasPrefix(dlHdr.Get(headerContentDispos), attachmentPrefix) {
			t.Fatalf("%s download Content-Disposition=%q, want prefix %q", label, dlHdr.Get(headerContentDispos), attachmentPrefix)
		}
		if dlHdr.Get(headerNoSniff) != noSniffValue {
			t.Fatalf("%s download X-Content-Type-Options=%q, want %q", label, dlHdr.Get(headerNoSniff), noSniffValue)
		}
	}
}

func scanV1Raw(t *testing.T, ctx context.Context, client *http.Client, baseURL, token, tenant, path string) rawScanResponse {
	t.Helper()
	out, _ := scanV1RawWithMap(t, ctx, client, baseURL, token, tenant, path)
	return out
}

func scanV1RawWithMap(t *testing.T, ctx context.Context, client *http.Client, baseURL, token, tenant, path string) (rawScanResponse, map[string]any) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open raw fixture %q: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+apiPathRawScan, f)
	if err != nil {
		t.Fatalf("build POST %s request for %q: %v", apiPathRawScan, path, err)
	}
	if token != "" {
		req.Header.Set(wire.HeaderAuthorization, wire.BearerScheme+" "+token)
	}
	req.Header.Set(headerContentType, contentTypeOctetStream)
	req.Header.Set(headerRawFilename, filepath.Base(path))
	req.Header.Set(headerRawTenant, tenant)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("execute POST %s for %q: %v", apiPathRawScan, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read POST %s response for %q: %v", apiPathRawScan, path, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status=%d for %q, want 200 (body=%q)", apiPathRawScan, resp.StatusCode, path, string(body))
	}

	var out rawScanResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode POST %s response for %q: %v (body=%q)", apiPathRawScan, path, err, string(body))
	}
	var rawMap map[string]any
	if err := json.Unmarshal(body, &rawMap); err != nil {
		t.Fatalf("decode POST %s map for %q: %v (body=%q)", apiPathRawScan, path, err, string(body))
	}
	return out, rawMap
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

func TestRESTZeroRetentionE2E(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	baseURL := "http://" + stack.HTTPAddr
	dataDir := filepath.Join(filepath.Dir(stack.StagingRoot), gatewayDataSubdir)
	// Confirm dataDir points at the live scangate instance before asserting empty storage dirs.
	if _, err := os.Stat(filepath.Join(dataDir, auditDBRelPath)); err != nil {
		t.Fatalf("live audit database missing under %q: %v", dataDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()
	rawClient := &http.Client{Timeout: testRPCTimeout}

	recordedIDs := make(map[string]wire.Verdict)

	t.Run("V1RawScan_CleanBlockedInfected", func(t *testing.T) {
		pdfPath := stack.Fixtures.Clean[wire.FileTypePDF]
		wantPDFSHA := fileSHA256Hex(t, pdfPath)
		cleanRaw, cleanMap := scanV1RawWithMap(t, ctx, rawClient, baseURL, stack.APIKey, zeroRetentionTenant, pdfPath)
		if cleanRaw.Result != rawResultClean || cleanRaw.ScanID == "" || cleanRaw.SHA256 != wantPDFSHA {
			t.Fatalf("v1 clean = %+v, want result=%q scan_id!=empty sha256=%q", cleanRaw, rawResultClean, wantPDFSHA)
		}
		if cleanRaw.Reason != wire.ReasonNone || cleanRaw.Detail != "" || cleanRaw.Threat != "" || cleanRaw.StorageRef != "" {
			t.Fatalf("v1 clean unexpected fields: %+v", cleanRaw)
		}
		if _, hasKey := cleanMap[rawFieldStorageRef]; hasKey {
			t.Fatalf("v1 clean JSON must omit %q key, got map=%v", rawFieldStorageRef, cleanMap)
		}
		recordedIDs[cleanRaw.ScanID] = wire.VerdictClean

		blockedRaw, blockedMap := scanV1RawWithMap(t, ctx, rawClient, baseURL, stack.APIKey, zeroRetentionTenant, stack.Fixtures.Blocked.MacrosDOCX)
		if blockedRaw.Result != rawResultBlocked || blockedRaw.Reason != wire.ReasonMacros || blockedRaw.Detail == "" || blockedRaw.Threat == "" || blockedRaw.ScanID == "" {
			t.Fatalf("v1 blocked = %+v, want result=%q reason=%q with detail/threat/scan_id", blockedRaw, rawResultBlocked, wire.ReasonMacros)
		}
		if _, hasKey := blockedMap[rawFieldStorageRef]; hasKey {
			t.Fatalf("v1 blocked JSON must omit %q key, got map=%v", rawFieldStorageRef, blockedMap)
		}
		recordedIDs[blockedRaw.ScanID] = wire.VerdictBlocked

		infectedRaw, infectedMap := scanV1RawWithMap(t, ctx, rawClient, baseURL, stack.APIKey, zeroRetentionTenant, stack.Fixtures.EicarDOCX)
		if infectedRaw.Result != rawResultInfected || infectedRaw.Reason != wire.ReasonMalware || infectedRaw.Detail == "" || infectedRaw.Threat == "" || infectedRaw.ScanID == "" {
			t.Fatalf("v1 infected = %+v, want result=%q reason=%q with detail/threat/scan_id", infectedRaw, rawResultInfected, wire.ReasonMalware)
		}
		if _, hasKey := infectedMap[rawFieldStorageRef]; hasKey {
			t.Fatalf("v1 infected JSON must omit %q key, got map=%v", rawFieldStorageRef, infectedMap)
		}
		recordedIDs[infectedRaw.ScanID] = wire.VerdictInfected
	})

	t.Run("APIScan_CleanBlockedInfected", func(t *testing.T) {
		cases := []struct {
			name        string
			path        string
			wantVerdict wire.Verdict
			wantReason  wire.Reason
			wantThreat  bool
			wantHeaders bool
		}{
			{name: "clean_pdf", path: stack.Fixtures.Clean[wire.FileTypePDF], wantVerdict: wire.VerdictClean, wantReason: wire.ReasonNone},
			{name: "clean_html", path: stack.Fixtures.Clean[wire.FileTypeHTML], wantVerdict: wire.VerdictClean, wantReason: wire.ReasonNone, wantHeaders: true},
			{name: "macros_docx", path: stack.Fixtures.Blocked.MacrosDOCX, wantVerdict: wire.VerdictBlocked, wantReason: wire.ReasonMacros},
			{name: "eicar_docx", path: stack.Fixtures.EicarDOCX, wantVerdict: wire.VerdictInfected, wantReason: wire.ReasonMalware, wantThreat: true},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				wantSHA := fileSHA256Hex(t, tc.path)
				res := scanFixtureFile(t, ctx, stack.REST, zeroRetentionTenant, tc.path)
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
				if tc.wantHeaders {
					assertSafeDownloadHeaderMap(t, tc.name, res.Headers)
				}
				recordedIDs[res.ScanID] = res.Verdict
			})
		}
	})

	t.Run("APIScanPath_PreservesSourceFiles", func(t *testing.T) {
		mixedDir := filepath.Join(stack.StagingRoot, filepath.FromSlash(stack.Fixtures.MixedBatchRel))
		sourceNames := []string{"clean.pdf", "macros.docx", "eicar.docx"}
		beforeSHA := make(map[string]string, len(sourceNames))
		for _, name := range sourceNames {
			beforeSHA[name] = fileSHA256Hex(t, filepath.Join(mixedDir, name))
		}

		batch, err := stack.REST.ScanPath(ctx, zeroRetentionTenant, stack.Fixtures.MixedBatchRel)
		if err != nil {
			t.Fatalf("REST.ScanPath(%q): %v", stack.Fixtures.MixedBatchRel, err)
		}
		if batch.Total != mixedBatchTotal || batch.Clean != mixedBatchClean || batch.Blocked != mixedBatchBlocked || batch.Infected != mixedBatchInfected || batch.Suspect != 0 || batch.Error != 0 {
			t.Fatalf("zero-retention scan-path batch = %+v, want total=%d clean=%d blocked=%d infected=%d", batch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
		}
		for _, item := range batch.Results {
			if item.StorageRef != "" || item.QuarantineRef != "" || item.DeliveredSHA256 != "" {
				t.Fatalf("scan-path item %q retained refs/hash: storage=%q quarantine=%q delivered=%q", item.InputName, item.StorageRef, item.QuarantineRef, item.DeliveredSHA256)
			}
		}
		for _, name := range sourceNames {
			afterSHA := fileSHA256Hex(t, filepath.Join(mixedDir, name))
			if afterSHA != beforeSHA[name] {
				t.Fatalf("caller source file %q changed after ScanPath: got %q want %q", name, afterSHA, beforeSHA[name])
			}
		}
	})

	t.Run("CleanDownload404AndAuditMetadata", func(t *testing.T) {
		code, _, body, err := stack.REST.RawGetCleanPath(ctx, missingZeroRetCleanKey)
		if err != nil {
			t.Fatalf("RawGetCleanPath(%q): %v", missingZeroRetCleanKey, err)
		}
		if code != http.StatusNotFound {
			t.Fatalf("GET /api/clean/%s status=%d, want 404 (body=%q)", missingZeroRetCleanKey, code, string(body))
		}
		// A made-up key 404s in retained mode too; the key a retained serve would
		// have written for each CLEAN scan (scans/<tenant>/<scan_id>) is the discriminator.
		cleanIDs := 0
		for id, verdict := range recordedIDs {
			if verdict != wire.VerdictClean {
				continue
			}
			cleanIDs++
			retainedKey := zeroRetCleanKeyPrefix + id
			keyCode, _, keyBody, keyErr := stack.REST.RawGetCleanPath(ctx, retainedKey)
			if keyErr != nil {
				t.Fatalf("RawGetCleanPath(%q): %v", retainedKey, keyErr)
			}
			if keyCode != http.StatusNotFound {
				t.Fatalf("GET /api/clean/%s status=%d, want 404 (body=%q)", retainedKey, keyCode, string(keyBody))
			}
		}
		if cleanIDs == 0 {
			t.Fatalf("no CLEAN scan_id recorded to probe /api/clean with")
		}
		travCode, _, travBody, err := stack.REST.RawGetCleanPath(ctx, traversalCleanKey)
		if err != nil {
			t.Fatalf("RawGetCleanPath(%q): %v", traversalCleanKey, err)
		}
		if travCode != http.StatusForbidden {
			t.Fatalf("GET /api/clean/%s status=%d, want 403 (body=%q)", traversalCleanKey, travCode, string(travBody))
		}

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
		for id, wantVerdict := range recordedIDs {
			rec, ok := byID[id]
			if !ok {
				t.Fatalf("audit log missing scan_id %q for tenant %q", id, zeroRetentionTenant)
			}
			if rec.Verdict != wantVerdict {
				t.Fatalf("audit record %q verdict=%q, want %q", id, rec.Verdict, wantVerdict)
			}
		}
	})

	t.Run("ZeroFilesOnDisk", func(t *testing.T) {
		for _, subdir := range []string{gatewayCleanSubdir, gatewayQuarantineSubdir, gatewayTempSubdir} {
			assertNoRegularFilesInDir(t, filepath.Join(dataDir, subdir))
		}
	})
}
