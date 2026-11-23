package wire_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"testapps/internal/wire"
)

const (
	testTenantAlpha   = "tenant-alpha"
	testScanTimeout   = 10 * time.Second
	testChunkSize     = 512
	testMultiChunkLen = 1800
)

func TestWireConstantsAndSchemaParity(t *testing.T) {
	wantVerdicts := []wire.Verdict{"CLEAN", "BLOCKED", "INFECTED", "SUSPECT", "ERROR"}
	if got := wire.AllVerdicts(); !reflect.DeepEqual(got, wantVerdicts) {
		t.Fatalf("AllVerdicts() = %v, want %v", got, wantVerdicts)
	}
	for _, v := range wantVerdicts {
		if !v.IsValid() {
			t.Fatalf("verdict %q unexpectedly invalid", v)
		}
		if v.MayReleaseClean() != (v == wire.VerdictClean) {
			t.Fatalf("verdict %q MayReleaseClean() = %v, want %v", v, v.MayReleaseClean(), v == wire.VerdictClean)
		}
	}
	if wire.Verdict("UNKNOWN").IsValid() {
		t.Fatal("unknown verdict reported valid")
	}

	wantReasons := []wire.Reason{
		"malware", "macros", "active_content", "encrypted", "oversize",
		"wrong_type", "stale_signatures", "path_rejected", "unrebuildable", "scanner_error",
	}
	if got := wire.NonCleanReasons(); !reflect.DeepEqual(got, wantReasons) {
		t.Fatalf("NonCleanReasons() = %v, want %v", got, wantReasons)
	}
	if !wire.ReasonNone.IsValid() {
		t.Fatal("ReasonNone unexpectedly invalid")
	}
	for _, r := range wantReasons {
		if !r.IsValid() {
			t.Fatalf("reason %q unexpectedly invalid", r)
		}
	}
	if wire.Reason("bogus_reason").IsValid() {
		t.Fatal("unknown reason reported valid")
	}

	wantFileTypes := []wire.FileType{"pdf", "docx", "html", "markdown", "jpeg", "png"}
	if got := wire.AllowedFileTypes(); !reflect.DeepEqual(got, wantFileTypes) {
		t.Fatalf("AllowedFileTypes() = %v, want %v", got, wantFileTypes)
	}
	wantExtendedTypes := []wire.FileType{"xlsx", "xls", "doc", "ppt", "pptx", "txt", "xml", "svg"}
	if got := wire.ExtendedFileTypes(); !reflect.DeepEqual(got, wantExtendedTypes) {
		t.Fatalf("ExtendedFileTypes() = %v, want %v", got, wantExtendedTypes)
	}
	wantAllTypes := append(append([]wire.FileType{}, wantFileTypes...), wantExtendedTypes...)
	if got := wire.AllFileTypes(); !reflect.DeepEqual(got, wantAllTypes) {
		t.Fatalf("AllFileTypes() = %v, want %v", got, wantAllTypes)
	}
	for _, ft := range wantAllTypes {
		if !ft.IsValid() {
			t.Fatalf("file type %q unexpectedly invalid", ft)
		}
	}
	if wire.FileType("exe").IsValid() || wire.FileType("").IsValid() {
		t.Fatal("disallowed file type reported valid")
	}

	validTenants := []string{"default", "tenant-alpha", "a1.b_c-9", "  trimmed-tenant  ", strings.Repeat("a", 64)}
	for _, tenant := range validTenants {
		if err := wire.ValidateTenant(tenant); err != nil {
			t.Fatalf("ValidateTenant(%q) unexpected error: %v", tenant, err)
		}
	}
	invalidTenants := []string{"", "   ", strings.Repeat("a", 65), ".", "..", "a..b", "-leading", ".leading", "bad/tenant", "bad tenant"}
	for _, tenant := range invalidTenants {
		if err := wire.ValidateTenant(tenant); err == nil {
			t.Fatalf("ValidateTenant(%q) succeeded, want error", tenant)
		}
	}

	// Verify exact JSON schema tags documented in gateway/docs/API-AND-INTERFACE-GUIDE.md.
	assertJSONRoundTripKeys(t, "StatusResponse",
		`{"ready":true,"engine_version":"ClamAV 1.5.4","sig_version":"27500","sig_timestamp":"2026-11-16T00:00:00Z","sig_age_seconds":120,"freshness_level":"ok","detail":""}`,
		&wire.StatusResponse{},
		[]string{"ready", "engine_version", "sig_version", "sig_timestamp", "sig_age_seconds", "freshness_level", "detail"},
	)

	assertJSONRoundTripKeys(t, "ScanResult",
		`{"scan_id":"scan-1","timestamp":"2026-11-16T08:00:00Z","tenant":"tenant-alpha","input_name":"doc.pdf","file_type":"pdf","size_bytes":1024,"original_sha256":"aaa","delivered_sha256":"aaa","verdict":"CLEAN","reason":"","threat_rule":"","engine_versions":[{"engine":"clamd","version":"ClamAV 1.5.4","verdict":"CLEAN"}],"signature_versions":["27500"],"storage_ref":"scans/tenant-alpha/scan-1","quarantine_ref":"","headers":{},"duration_ms":14,"detail":""}`,
		&wire.ScanResult{},
		[]string{"scan_id", "timestamp", "tenant", "input_name", "file_type", "size_bytes", "original_sha256", "delivered_sha256", "verdict", "reason", "threat_rule", "engine_versions", "signature_versions", "storage_ref", "quarantine_ref", "headers", "duration_ms", "detail"},
	)

	assertJSONRoundTripKeys(t, "BatchResult",
		`{"batch_id":"batch-1","timestamp":"2026-11-16T08:00:00Z","tenant":"tenant-alpha","path":"incoming/","total":1,"clean":1,"blocked":0,"infected":0,"suspect":0,"error":0,"results":[]}`,
		&wire.BatchResult{},
		[]string{"batch_id", "timestamp", "tenant", "path", "total", "clean", "blocked", "infected", "suspect", "error", "results"},
	)

	assertJSONRoundTripKeys(t, "AuditRecord",
		`{"scan_id":"scan-1","timestamp":"2026-11-16T08:00:00Z","tenant":"tenant-alpha","input_name":"doc.pdf","file_type":"pdf","size_bytes":1024,"original_sha256":"aaa","delivered_sha256":"aaa","verdict":"CLEAN","reason":"","threat_rule":"","engine_versions":[{"engine":"clamd","version":"ClamAV 1.5.4","verdict":"CLEAN"}],"signature_versions":["27500"],"storage_ref":"scans/tenant-alpha/scan-1","quarantine_ref":"","headers":{},"duration_ms":14,"detail":""}`,
		&wire.AuditRecord{},
		[]string{"scan_id", "timestamp", "tenant", "input_name", "file_type", "size_bytes", "original_sha256", "delivered_sha256", "verdict", "reason", "threat_rule", "engine_versions", "signature_versions", "storage_ref", "quarantine_ref", "headers", "duration_ms", "detail"},
	)

	assertJSONRoundTripKeys(t, "ScansResponse",
		`{"scans":[],"count":0}`,
		&wire.ScansResponse{},
		[]string{"scans", "count"},
	)

	assertJSONRoundTripKeys(t, "ErrorResponse",
		`{"error":"unauthorized","reason":"path_rejected"}`,
		&wire.ErrorResponse{},
		[]string{"error", "reason"},
	)

	assertJSONRoundTripKeys(t, "ScanChunk",
		`{"tenant":"tenant-alpha","filename":"doc.pdf","data":"AQID"}`,
		&wire.ScanChunk{},
		[]string{"tenant", "filename", "data"},
	)

	assertJSONRoundTripKeys(t, "ScanPathRequest",
		`{"tenant":"tenant-alpha","path":"incoming/"}`,
		&wire.ScanPathRequest{},
		[]string{"tenant", "path"},
	)

	assertJSONRoundTripKeys(t, "EngineVersion",
		`{"engine":"clamd","version":"ClamAV 1.5.4","verdict":"CLEAN"}`,
		&wire.EngineVersion{}, []string{"engine", "version", "verdict"})
	assertJSONRoundTripKeys(t, "StatusRequest", `{}`, &wire.StatusRequest{}, nil)

	// AST check: testapps Go sources must never import gateway/ or gateway/internal/.
	moduleRoot := filepath.Clean(filepath.Join("..", ".."))
	fset := token.NewFileSet()
	checkedFiles := 0
	err := filepath.WalkDir(moduleRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || filepath.Ext(path) != ".go" {
			return nil
		}
		checkedFiles++
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "gateway" || strings.HasPrefix(importPath, "gateway/") || strings.Contains(importPath, "gateway/internal") {
				t.Errorf("%s imports forbidden gateway package %q", path, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("AST walk %s: %v", moduleRoot, err)
	}
	if checkedFiles < 2 {
		t.Fatalf("AST walk checked %d Go files, want at least 2", checkedFiles)
	}
}

func assertJSONRoundTripKeys(t *testing.T, name, sampleJSON string, target any, wantKeys []string) {
	t.Helper()
	if err := json.Unmarshal([]byte(sampleJSON), target); err != nil {
		t.Fatalf("%s unmarshal failed: %v", name, err)
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		t.Fatalf("%s marshal failed: %v", name, err)
	}
	var gotMap map[string]any
	if err := json.Unmarshal(encoded, &gotMap); err != nil {
		t.Fatalf("%s decode map failed: %v", name, err)
	}
	var wantMap map[string]any
	if err := json.Unmarshal([]byte(sampleJSON), &wantMap); err != nil {
		t.Fatalf("%s decode expected JSON: %v", name, err)
	}
	if !reflect.DeepEqual(gotMap, wantMap) {
		t.Fatalf("%s roundtrip = %s, want %s", name, encoded, sampleJSON)
	}
	for _, k := range wantKeys {
		if _, ok := gotMap[k]; !ok {
			t.Fatalf("%s missing JSON key %q in %s", name, k, string(encoded))
		}
	}
	if len(gotMap) != len(wantKeys) {
		t.Fatalf("%s JSON key count = %d, want %d (%s)", name, len(gotMap), len(wantKeys), string(encoded))
	}
}

func TestRESTClientProtocolAndRawPathPreservation(t *testing.T) {
	testBearerToken := rand.Text()
	type capturedRequest struct {
		Method     string
		RequestURI string
		AuthHeader string
		Query      string
	}

	var mu sync.Mutex
	var captured []capturedRequest
	statusReady := true
	requireAuth := true
	cleanPayload := []byte("<!doctype html><html><body>clean</body></html>")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		captured = append(captured, capturedRequest{
			Method:     r.Method,
			RequestURI: r.RequestURI,
			AuthHeader: r.Header.Get(wire.HeaderAuthorization),
			Query:      r.URL.RawQuery,
		})
		isReady := statusReady
		authEnabled := requireAuth
		mu.Unlock()

		if authEnabled && r.Header.Get("Authorization") != "Bearer "+testBearerToken {
			w.Header().Set("WWW-Authenticate", `Bearer realm="scangate"`)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Error: "unauthorized"})
			return
		}

		wantMethod := http.MethodGet
		if r.URL.Path == "/api/scan" || r.URL.Path == "/api/scan-path" {
			wantMethod = http.MethodPost
		}
		if r.Method != wantMethod {
			t.Errorf("%s method = %s, want %s", r.URL.Path, r.Method, wantMethod)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// Simulate pre-mux WrapRawPathGuard inspection on raw RequestURI.
		if strings.HasPrefix(r.RequestURI, wire.APIPathCleanPrefix) {
			suffix := strings.TrimPrefix(r.RequestURI, wire.APIPathCleanPrefix)
			lower := strings.ToLower(suffix)
			if strings.Contains(suffix, "..") || strings.Contains(suffix, "/./") || strings.HasPrefix(suffix, "./") ||
				strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(wire.ErrorResponse{
					Error:  "clean object key contains forbidden path traversal",
					Reason: wire.ReasonPathRejected,
				})
				return
			}
			if suffix == "redirect-trap" {
				w.Header().Set("Location", wire.APIPathCleanPrefix+"scans/alpha/clean-1")
				w.WriteHeader(http.StatusFound)
				return
			}
			if suffix == "scans/alpha/clean-1" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Content-Disposition", `attachment; filename="clean.html"`)
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(cleanPayload)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}

		switch r.URL.Path {
		case "/api/status":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if !isReady {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(wire.StatusResponse{
					Ready:          false,
					EngineVersion:  "ClamAV 1.5.4",
					SigVersion:     "27500",
					SigAgeSeconds:  700000,
					FreshnessLevel: wire.FreshnessExpired,
					Detail:         "signatures older than 7 days",
				})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(wire.StatusResponse{
				Ready:          true,
				EngineVersion:  "ClamAV 1.5.4",
				SigVersion:     "27500",
				SigTimestamp:   "2026-11-16T00:00:00Z",
				SigAgeSeconds:  60,
				FreshnessLevel: wire.FreshnessOK,
			})
		case "/api/scan":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tenant := r.FormValue("tenant")
			file, header, err := r.FormFile("file")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = file.Close() }()
			raw, _ := io.ReadAll(file)
			if header.Filename == "oversize.html" {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_ = json.NewEncoder(w).Encode(wire.ErrorResponse{
					Error:  "multipart upload exceeds maximum body limit",
					Reason: wire.ReasonOversize,
				})
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(wire.ScanResult{
				ScanID:     "scan-1",
				Tenant:     tenant,
				InputName:  header.Filename,
				FileType:   wire.FileTypeHTML,
				SizeBytes:  int64(len(raw)),
				Verdict:    wire.VerdictClean,
				StorageRef: "scans/alpha/clean-1",
			})
		case "/api/scan-path":
			var req wire.ScanPathRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(wire.BatchResult{
				BatchID: "batch-1",
				Tenant:  req.Tenant,
				Path:    req.Path,
				Total:   1,
				Clean:   1,
				Results: []wire.ScanResult{{
					ScanID:    "scan-2",
					Tenant:    req.Tenant,
					InputName: req.Path,
					Verdict:   wire.VerdictClean,
				}},
			})
		case "/api/scans":
			if r.URL.Query().Get("limit") != "25" {
				t.Errorf("list limit = %q, want 25", r.URL.Query().Get("limit"))
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(wire.ScansResponse{
				Count: 1,
				Scans: []wire.AuditRecord{{
					ScanID:  "scan-1",
					Tenant:  r.URL.Query().Get("tenant"),
					Verdict: wire.VerdictClean,
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), testScanTimeout)
	defer cancel()

	unauthClient := &wire.RESTClient{BaseURL: srv.URL}
	if _, code, err := unauthClient.Status(ctx); err == nil || code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Status = (%d, %v), want 401 error", code, err)
	} else {
		var apiErr *wire.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("unexpected 401 APIError: %+v", err)
		}
	}

	client := &wire.RESTClient{
		BaseURL:     srv.URL,
		BearerToken: testBearerToken,
	}

	stReady, code, err := client.Status(ctx)
	if err != nil || code != http.StatusOK || !stReady.Ready || stReady.FreshnessLevel != wire.FreshnessOK {
		t.Fatalf("Status ready = (%+v, %d, %v), want 200 ready", stReady, code, err)
	}

	mu.Lock()
	statusReady = false
	mu.Unlock()
	stStale, code, err := client.Status(ctx)
	if err != nil || code != http.StatusServiceUnavailable || stStale.Ready || stStale.FreshnessLevel != wire.FreshnessExpired {
		t.Fatalf("Status stale = (%+v, %d, %v), want 503 expired", stStale, code, err)
	}

	scanRes, err := client.ScanFile(ctx, testTenantAlpha, "doc.html", bytes.NewReader(cleanPayload))
	if err != nil || scanRes.Verdict != wire.VerdictClean || scanRes.SizeBytes != int64(len(cleanPayload)) || scanRes.Tenant != testTenantAlpha || scanRes.InputName != "doc.html" || scanRes.StorageRef != "scans/alpha/clean-1" {
		t.Fatalf("ScanFile = (%+v, %v), want CLEAN", scanRes, err)
	}

	if _, err := client.ScanFile(ctx, testTenantAlpha, "oversize.html", bytes.NewReader(cleanPayload)); err == nil {
		t.Fatal("ScanFile oversize succeeded, want 413 APIError")
	} else {
		var apiErr *wire.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusRequestEntityTooLarge || apiErr.Reason != wire.ReasonOversize {
			t.Fatalf("ScanFile oversize err = %v, want 413 oversize", err)
		}
	}

	batch, err := client.ScanPath(ctx, testTenantAlpha, "incoming/")
	if err != nil || batch.Total != 1 || batch.Clean != 1 || batch.Path != "incoming/" || batch.Tenant != testTenantAlpha {
		t.Fatalf("ScanPath = (%+v, %v), want 1 clean", batch, err)
	}

	scansResp, err := client.ListScans(ctx, 25, testTenantAlpha)
	if err != nil || scansResp.Count != 1 || len(scansResp.Scans) != 1 || scansResp.Scans[0].Tenant != testTenantAlpha {
		t.Fatalf("ListScans = (%+v, %v), want 1 record for %s", scansResp, err, testTenantAlpha)
	}

	// False-pass discriminator: valid DownloadClean and RawGetCleanPath return 200 before traversal checks.
	downloaded, dlHeaders, err := client.DownloadClean(ctx, "scans/alpha/clean-1")
	if err != nil || !bytes.Equal(downloaded, cleanPayload) || dlHeaders.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("DownloadClean = (len=%d, hdr=%v, err=%v), want 200 clean payload", len(downloaded), dlHeaders, err)
	}

	rawOKCode, _, rawOKBody, err := client.RawGetCleanPath(ctx, "scans/alpha/clean-1")
	if err != nil || rawOKCode != http.StatusOK || !bytes.Equal(rawOKBody, cleanPayload) {
		t.Fatalf("RawGetCleanPath valid = (%d, len=%d, err=%v), want 200", rawOKCode, len(rawOKBody), err)
	}

	// Redirects must remain disabled in RawGetCleanPath.
	redirCode, redirHeaders, _, err := client.RawGetCleanPath(ctx, "redirect-trap")
	if err != nil || redirCode != http.StatusFound || redirHeaders.Get("Location") == "" {
		t.Fatalf("RawGetCleanPath redirect = (%d, loc=%q, err=%v), want 302 without following", redirCode, redirHeaders.Get("Location"), err)
	}

	traversalSuffixes := []string{
		"discard/../scans/alpha/clean-1",
		"./scans/alpha/clean-1",
		"..",
		"discard/%2e%2e/scans/alpha/clean-1",
		"scans%2falpha%2fclean-1",
		"..%5cscans/alpha/clean-1",
	}
	for _, suffix := range traversalSuffixes {
		wantURI := wire.APIPathCleanPrefix + suffix
		code, _, body, err := client.RawGetCleanPath(ctx, suffix)
		if err != nil {
			t.Fatalf("RawGetCleanPath(%q) err: %v", suffix, err)
		}
		if code != http.StatusForbidden {
			t.Fatalf("RawGetCleanPath(%q) status = %d, want 403 (body=%s)", suffix, code, string(body))
		}
		mu.Lock()
		last := captured[len(captured)-1]
		mu.Unlock()
		if last.RequestURI != wantURI {
			t.Fatalf("RawGetCleanPath(%q) wire RequestURI = %q, want uncanonicalized %q", suffix, last.RequestURI, wantURI)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRESTScanFileReadFailure(t *testing.T) {
	readErr := errors.New("source read failed")
	for _, tc := range []struct {
		name          string
		reader        io.Reader
		status        int
		wantReadError bool
	}{
		{"valid source", strings.NewReader("valid payload"), http.StatusOK, false},
		{"failed source with success response", iotest.ErrReader(readErr), http.StatusOK, true},
		{"failed source with refusal", iotest.ErrReader(readErr), http.StatusRequestEntityTooLarge, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				_, bodyErr := io.Copy(io.Discard, req.Body)
				if tc.wantReadError && !errors.Is(bodyErr, readErr) {
					t.Fatalf("request body error = %v, want source read error", bodyErr)
				}
				payload := `{"verdict":"CLEAN","scan_id":"complete"}`
				if tc.status != http.StatusOK {
					payload = `{"error":"too large","reason":"oversize"}`
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(payload))}, nil
			})
			// The injected transport consumes the multipart body and returns a response
			// even on read failure, forcing the response/upload completion race outcome.
			client := &wire.RESTClient{BaseURL: "http://example.invalid", HTTPClient: &http.Client{Transport: transport}}
			res, err := client.ScanFile(context.Background(), testTenantAlpha, "input.html", tc.reader)
			if tc.wantReadError {
				if !errors.Is(err, readErr) || res.Verdict == wire.VerdictClean {
					t.Fatalf("ScanFile = (%+v, %v), want source read failure", res, err)
				}
			} else if tc.status != http.StatusOK {
				var apiErr *wire.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status || apiErr.Reason != wire.ReasonOversize {
					t.Fatalf("ScanFile error = %v, want oversize refusal", err)
				}
			} else if err != nil || res.ScanID != "complete" || res.Verdict != wire.VerdictClean {
				t.Fatalf("ScanFile = (%+v, %v), want complete clean result", res, err)
			}
		})
	}
}

type testJSONCodec struct{}

func (testJSONCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (testJSONCodec) Unmarshal(d []byte, v any) error { return json.Unmarshal(d, v) }
func (testJSONCodec) Name() string                    { return "json" }

type testScanGatewayServer interface {
	ScanStream(grpc.ServerStream) error
	ScanPath(context.Context, *wire.ScanPathRequest) (*wire.BatchResult, error)
	Status(context.Context, *wire.StatusRequest) (*wire.StatusResponse, error)
}

type mockGatewayImpl struct {
	mu                 sync.Mutex
	observedCT         []string
	observedAuth       []string
	receivedChunks     []wire.ScanChunk
	cancelObserved     chan error
	firstChunkReceived chan struct{}
	firstChunkOnce     sync.Once
}

func (m *mockGatewayImpl) recordIncomingMeta(ctx context.Context) {
	md, _ := metadata.FromIncomingContext(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if vals := md.Get("content-type"); len(vals) > 0 {
		m.observedCT = append(m.observedCT, vals[0])
	}
	if vals := md.Get("authorization"); len(vals) > 0 {
		m.observedAuth = append(m.observedAuth, vals[0])
	}
}

func (m *mockGatewayImpl) Status(ctx context.Context, _ *wire.StatusRequest) (*wire.StatusResponse, error) {
	m.recordIncomingMeta(ctx)
	return &wire.StatusResponse{
		Ready:          true,
		EngineVersion:  "ClamAV 1.5.4",
		SigVersion:     "27500",
		SigAgeSeconds:  42,
		FreshnessLevel: wire.FreshnessOK,
	}, nil
}

func (m *mockGatewayImpl) ScanPath(ctx context.Context, req *wire.ScanPathRequest) (*wire.BatchResult, error) {
	m.recordIncomingMeta(ctx)
	return &wire.BatchResult{
		BatchID: "batch-grpc-1",
		Tenant:  req.Tenant,
		Path:    req.Path,
		Total:   1,
		Clean:   1,
	}, nil
}

func (m *mockGatewayImpl) ScanStream(stream grpc.ServerStream) error {
	m.recordIncomingMeta(stream.Context())
	var chunks []wire.ScanChunk
	var totalBytes []byte
	for {
		var chunk wire.ScanChunk
		err := stream.RecvMsg(&chunk)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if m.cancelObserved != nil {
				m.cancelObserved <- err
			}
			return err
		}
		chunks = append(chunks, chunk)
		totalBytes = append(totalBytes, chunk.Data...)
		if m.firstChunkReceived != nil {
			m.firstChunkOnce.Do(func() { close(m.firstChunkReceived) })
		}
	}

	m.mu.Lock()
	m.receivedChunks = append([]wire.ScanChunk(nil), chunks...)
	m.mu.Unlock()

	if len(chunks) == 0 {
		return status.Error(codes.InvalidArgument, "empty stream")
	}
	return stream.SendMsg(&wire.ScanResult{
		ScanID:    "scan-grpc-1",
		Tenant:    chunks[0].Tenant,
		InputName: chunks[0].Filename,
		SizeBytes: int64(len(totalBytes)),
		Verdict:   wire.VerdictClean,
	})
}

func startLoopbackGRPCServer(t *testing.T, impl testScanGatewayServer, expectedToken string) (*wire.GRPCClient, *grpc.ClientConn) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}

	checkAuth := func(ctx context.Context) error {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return status.Error(codes.Unauthenticated, "missing metadata")
		}
		vals := md.Get("authorization")
		if len(vals) != 1 || vals[0] != "Bearer "+expectedToken {
			return status.Error(codes.Unauthenticated, "invalid bearer token")
		}
		return nil
	}

	srv := grpc.NewServer(
		grpc.ForceServerCodec(testJSONCodec{}),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if err := checkAuth(ctx); err != nil {
				return nil, err
			}
			return handler(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if err := checkAuth(ss.Context()); err != nil {
				return err
			}
			return handler(srv, ss)
		}),
	)

	desc := grpc.ServiceDesc{
		ServiceName: "scangate.v1.ScanGateway",
		HandlerType: (*testScanGatewayServer)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "ScanPath",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(wire.ScanPathRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return s.(testScanGatewayServer).ScanPath(ctx, in)
					}
					return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: s, FullMethod: wire.GRPCMethodScanPath}, func(ctx context.Context, req any) (any, error) {
						return s.(testScanGatewayServer).ScanPath(ctx, req.(*wire.ScanPathRequest))
					})
				},
			},
			{
				MethodName: "Status",
				Handler: func(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(wire.StatusRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return s.(testScanGatewayServer).Status(ctx, in)
					}
					return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: s, FullMethod: wire.GRPCMethodStatus}, func(ctx context.Context, req any) (any, error) {
						return s.(testScanGatewayServer).Status(ctx, req.(*wire.StatusRequest))
					})
				},
			},
		},
		Streams: []grpc.StreamDesc{
			{
				StreamName: "ScanStream",
				Handler: func(s any, stream grpc.ServerStream) error {
					return s.(testScanGatewayServer).ScanStream(stream)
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
		t.Fatalf("grpc.NewClient: %v", err)
	}

	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
		if err := <-serveErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("grpc server exit error: %v", err)
		}
	})

	return wire.NewGRPCClient(conn), conn
}

type failingAfterFirstRead struct {
	ctx                context.Context
	firstChunkReceived <-chan struct{}
	initial            []byte
	err                error
}

func (r *failingAfterFirstRead) Read(dst []byte) (int, error) {
	if len(r.initial) > 0 {
		n := copy(dst, r.initial)
		r.initial = r.initial[n:]
		return n, nil
	}
	select {
	case <-r.firstChunkReceived:
		return 0, r.err
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	}
}

func TestGRPCWireClientJSONCodecAndAuth(t *testing.T) {
	testBearerToken := rand.Text()
	codec := encoding.GetCodec("json")
	if codec == nil || codec.Name() != wire.JSONCodecName {
		t.Fatalf("registered json codec = %v, want non-nil named %q", codec, wire.JSONCodecName)
	}

	impl := &mockGatewayImpl{}
	client, _ := startLoopbackGRPCServer(t, impl, testBearerToken)

	ctx, cancel := context.WithTimeout(context.Background(), testScanTimeout)
	defer cancel()

	// Missing and wrong bearer metadata must fail with Unauthenticated.
	if _, err := client.Status(ctx); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated Status code = %v, want Unauthenticated", status.Code(err))
	}
	if _, err := client.Status(wire.WithBearerToken(ctx, "wrong-token")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong-token Status code = %v, want Unauthenticated", status.Code(err))
	}
	if _, err := client.ScanPath(ctx, testTenantAlpha, "incoming/"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated ScanPath code = %v, want Unauthenticated", status.Code(err))
	}
	if _, err := client.ScanStream(ctx, testTenantAlpha, "a.html", bytes.NewReader([]byte("hi")), testChunkSize); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated ScanStream code = %v, want Unauthenticated", status.Code(err))
	}

	authCtx := wire.WithBearerToken(ctx, testBearerToken)

	st, err := client.Status(authCtx)
	if err != nil || !st.Ready || st.FreshnessLevel != wire.FreshnessOK {
		t.Fatalf("Status = (%+v, %v), want ready ok", st, err)
	}

	batch, err := client.ScanPath(authCtx, testTenantAlpha, "incoming/")
	if err != nil || batch.Total != 1 || batch.Clean != 1 || batch.Tenant != testTenantAlpha {
		t.Fatalf("ScanPath = (%+v, %v), want 1 clean", batch, err)
	}

	// Multi-chunk stream verifies chunking and reassembled byte count.
	payload := bytes.Repeat([]byte("A"), testMultiChunkLen)
	streamRes, err := client.ScanStream(authCtx, testTenantAlpha, "multi.html", bytes.NewReader(payload), testChunkSize)
	if err != nil || streamRes.Verdict != wire.VerdictClean || streamRes.SizeBytes != int64(len(payload)) {
		t.Fatalf("multi-chunk ScanStream = (%+v, %v), want CLEAN size %d", streamRes, err, len(payload))
	}
	impl.mu.Lock()
	chunkCount := len(impl.receivedChunks)
	chunks := append([]wire.ScanChunk(nil), impl.receivedChunks...)
	firstChunk := impl.receivedChunks[0]
	observedCT := append([]string(nil), impl.observedCT...)
	observedAuth := append([]string(nil), impl.observedAuth...)
	impl.mu.Unlock()
	if chunkCount < 4 || firstChunk.Tenant != testTenantAlpha || firstChunk.Filename != "multi.html" {
		t.Fatalf("unexpected server chunks count=%d first=%+v", chunkCount, firstChunk)
	}
	var received []byte
	for i, chunk := range chunks {
		if len(chunk.Data) > testChunkSize {
			t.Fatalf("chunk %d exceeds requested size", i)
		}
		if i > 0 && (chunk.Tenant != "" || chunk.Filename != "") {
			t.Fatalf("chunk %d repeats initial metadata", i)
		}
		received = append(received, chunk.Data...)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("streamed bytes differ from source payload")
	}
	if len(observedCT) != len(observedAuth) || len(observedCT) != 3 {
		t.Fatalf("metadata observations: content-type=%d auth=%d, want 3 each", len(observedCT), len(observedAuth))
	}
	for _, ct := range observedCT {
		if ct != "application/grpc+json" {
			t.Fatalf("observed content-type = %q, want application/grpc+json", ct)
		}
	}
	for _, authVal := range observedAuth {
		if authVal != wire.BearerScheme+" "+testBearerToken {
			t.Fatal("observed auth metadata does not match the generated Bearer token")
		}
	}

	// 0-byte upload must still send 1 metadata chunk before CloseSend.
	zeroRes, err := client.ScanStream(authCtx, testTenantAlpha, "empty.txt", bytes.NewReader(nil), testChunkSize)
	if err != nil || zeroRes.SizeBytes != 0 || zeroRes.InputName != "empty.txt" {
		t.Fatalf("0-byte ScanStream = (%+v, %v), want 0-byte single-chunk result", zeroRes, err)
	}
	impl.mu.Lock()
	zeroChunkCount := len(impl.receivedChunks)
	impl.mu.Unlock()
	if zeroChunkCount != 1 {
		t.Fatalf("0-byte upload sent %d chunks, want 1", zeroChunkCount)
	}

	// Non-EOF reader failure must cancel the child RPC context (server sees Canceled,
	// not EOF) while returning the caller's underlying error and leaving caller ctx intact.
	abortImpl := &mockGatewayImpl{
		firstChunkReceived: make(chan struct{}),
		cancelObserved:     make(chan error, 1),
	}
	abortClient, _ := startLoopbackGRPCServer(t, abortImpl, testBearerToken)
	readErr := errors.New("underlying disk read failure")
	badReader := &failingAfterFirstRead{
		ctx:                authCtx,
		firstChunkReceived: abortImpl.firstChunkReceived,
		initial:            []byte("partial-data"),
		err:                readErr,
	}
	_, err = abortClient.ScanStream(authCtx, testTenantAlpha, "broken.html", badReader, testChunkSize)
	if !errors.Is(err, readErr) {
		t.Fatalf("ScanStream reader error = %v, want underlying %v", err, readErr)
	}
	if authCtx.Err() != nil {
		t.Fatalf("ScanStream canceled caller context: %v", authCtx.Err())
	}
	select {
	case srvErr := <-abortImpl.cancelObserved:
		if status.Code(srvErr) != codes.Canceled {
			t.Fatalf("server stream error code = %v (%v), want Canceled", status.Code(srvErr), srvErr)
		}
	case <-time.After(testScanTimeout):
		t.Fatal("timed out waiting for server stream cancellation after reader failure")
	}
}
