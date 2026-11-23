package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"gateway/internal/api"
	"gateway/internal/engine"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	testEngineVersion      = "1.5.4"
	testSigVersion         = "27600"
	testTenantA            = "tenant-alpha"
	testTenantB            = "tenant-beta"
	testKeyBytes           = 32
	testDirPerm            = 0o700
	testFilePerm           = 0o600
	eightDaysAge           = 8 * 24 * time.Hour
	twoHoursAge            = 2 * time.Hour
	dualEngine2Name        = "sidecar-av"
	dualEngine2Version     = "2.4.1"
	dualEngine2SigVersion  = "20261117.1"
	dualEngine2DetectToken = "DUAL-ENGINE2-ONLY-THREAT"
	dualEngine2ThreatRule  = "Sidecar.Malware.Test-1"
	dualEngine2DetailOK    = "sidecar signatures fresh"
	dualEngine2DetailDown  = "sidecar socket unreachable"
	dualEngine2DetailExp   = "sidecar signatures expired"
)

// Zero-retention REST fixtures. The zr* budget constants mirror the legacy
// ParseMultipartForm(8 MiB) accounting in mime/multipart ReadForm and http.go limits.
const (
	zrBoundary           = "----scangateZeroRetention5c1d"
	zrContentType        = "multipart/form-data; boundary=" + zrBoundary
	zrMultipartMaxMemory = 8 << 20
	zrMultipartBodyLimit = intake.MaxFileSize + 1<<20
	zrValueReserve       = 10 << 20
	zrMapEntryOverhead   = 200
	zrFileHeaderSize     = 100
	zrMIMEHeaderBase     = 400
	zrDefaultMaxParts    = 1000
	zrDefaultMaxHeaders  = 10000
	zrSpillPayloadSize   = 9 << 20
	zrSmallFileSize      = 64 << 10
	zrOverLimitExtra     = 1 << 20
	zrReadOnlyDirPerm    = 0o500
	zrRequestIDPrefix    = "req-"
	zrStageTempCleanup   = "temp_cleanup"
	zrPadHeader          = "X-Pad: v"
	zrFileFieldHeaders   = 2 // Content-Disposition and Content-Type written for every file part.
	zrInvalidTenant      = "bad tenant!"
	zrLargeFileName      = "large.txt"
	zrAuditListLimit     = 1000
)

type apiTestEnv struct {
	stagingRoot   string
	tempDir       string
	cleanDir      string
	quarantineDir string
	audit         *store.SQLiteAuditStore
	objects       *store.LocalObjectStore
}

func newAPITestEnv(t *testing.T) *apiTestEnv {
	t.Helper()
	base := t.TempDir()
	stagingRoot := filepath.Join(base, "staging")
	tempDir := filepath.Join(base, "tmp")
	cleanDir := filepath.Join(base, "clean")
	quarantineDir := filepath.Join(base, "quarantine")
	dbPath := filepath.Join(base, "audit", "scans.db")
	jsonlPath := filepath.Join(base, "audit", "scans.jsonl")

	for _, dir := range []string{stagingRoot, tempDir} {
		if err := os.MkdirAll(dir, testDirPerm); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	qKey := randomBytes(t, testKeyBytes)
	objects, err := store.NewLocalObjectStore(cleanDir, quarantineDir, qKey)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	audit, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	t.Cleanup(func() {
		_ = audit.Close()
	})

	return &apiTestEnv{
		stagingRoot:   stagingRoot,
		tempDir:       tempDir,
		cleanDir:      cleanDir,
		quarantineDir: quarantineDir,
		audit:         audit,
		objects:       objects,
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		t.Fatalf("read random bytes: %v", err)
	}
	return buf
}

func randomToken(t *testing.T) string {
	t.Helper()
	return hex.EncodeToString(randomBytes(t, testKeyBytes))
}

type stubEngine struct {
	mu            sync.RWMutex
	name          string
	statusInfo    engine.StatusInfo
	detectToken   []byte
	detectVerdict model.Verdict
	threatRule    string
}

func newReadyStubEngine() *stubEngine {
	return &stubEngine{
		statusInfo: engine.StatusInfo{
			Ready:          true,
			EngineVersion:  testEngineVersion,
			SigVersion:     testSigVersion,
			SigTimestamp:   time.Now().UTC().Add(-twoHoursAge),
			SigAge:         twoHoursAge,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         "clamd signatures fresh",
		},
	}
}

func newDualEngineFixture(t *testing.T) (*stubEngine, *stubEngine, *engine.MultiEngine) {
	t.Helper()
	eng1 := newReadyStubEngine()
	eng2 := &stubEngine{
		name: dualEngine2Name,
		statusInfo: engine.StatusInfo{
			Engine:         dualEngine2Name,
			Ready:          true,
			EngineVersion:  dualEngine2Version,
			SigVersion:     dualEngine2SigVersion,
			SigTimestamp:   time.Now().UTC().Add(-twoHoursAge),
			SigAge:         twoHoursAge,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         dualEngine2DetailOK,
		},
		detectToken: []byte(dualEngine2DetectToken),
		threatRule:  dualEngine2ThreatRule,
	}
	multi, err := engine.NewMultiEngine(eng1, eng2)
	if err != nil {
		t.Fatalf("NewMultiEngine: %v", err)
	}
	return eng1, eng2, multi
}

func (e *stubEngine) SetStatus(st engine.StatusInfo) {
	e.mu.Lock()
	e.statusInfo = st
	e.mu.Unlock()
}

func (e *stubEngine) UpgradeSignature(sigVersion, detectToken, threatRule string) {
	e.mu.Lock()
	e.statusInfo.Ready = true
	e.statusInfo.SigVersion = sigVersion
	e.statusInfo.SigTimestamp = time.Now().UTC()
	e.statusInfo.SigAge = 0
	e.statusInfo.FreshnessLevel = engine.FreshnessOK
	e.statusInfo.Detail = "clamd signatures fresh"
	e.detectToken = []byte(detectToken)
	e.threatRule = threatRule
	e.mu.Unlock()
}

func (e *stubEngine) Name() string {
	if e.name != "" {
		return e.name
	}
	return engine.DefaultEngineName
}

func (e *stubEngine) Status(ctx context.Context) engine.StatusInfo {
	if err := ctx.Err(); err != nil {
		return engine.StatusInfo{
			Ready:          false,
			FreshnessLevel: engine.FreshnessUnreachable,
			Detail:         err.Error(),
		}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.statusInfo
}

func (e *stubEngine) ScanStream(ctx context.Context, r io.Reader, _ int64) engine.EngineReport {
	engName := e.Name()
	if err := ctx.Err(); err != nil {
		return engine.EngineReport{
			Engine:  engName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		return engine.EngineReport{
			Engine:  engName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	e.mu.RLock()
	st := e.statusInfo
	detectToken := e.detectToken
	detectVerdict := e.detectVerdict
	threatRule := e.threatRule
	e.mu.RUnlock()

	if len(detectToken) > 0 && bytes.Contains(payload, detectToken) {
		verdict := detectVerdict
		if verdict == "" {
			verdict = model.VerdictInfected
		}
		return engine.EngineReport{
			Engine:        engName,
			EngineVersion: st.EngineVersion,
			SigVersion:    st.SigVersion,
			Verdict:       verdict,
			Reason:        model.ReasonMalware,
			ThreatRule:    threatRule,
			Detail:        "malware signature matched",
		}
	}
	if bytes.Contains(payload, []byte("EICAR-TEST-SIGNATURE")) {
		return engine.EngineReport{
			Engine:        engName,
			EngineVersion: st.EngineVersion,
			SigVersion:    st.SigVersion,
			Verdict:       model.VerdictInfected,
			Reason:        model.ReasonMalware,
			ThreatRule:    "Win.Test.EICAR_HDB-1",
			Detail:        "malware signature matched",
		}
	}
	return engine.EngineReport{
		Engine:        engName,
		EngineVersion: st.EngineVersion,
		SigVersion:    st.SigVersion,
		Verdict:       model.VerdictClean,
		Reason:        model.ReasonNone,
	}
}

func startFakeClamd(t *testing.T, sigTime time.Time) string {
	t.Helper()
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "clamd.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	versionLine := fmt.Sprintf("ClamAV %s/%s/%s", testEngineVersion, testSigVersion, sigTime.Local().Format(time.ANSIC))

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeClamdConn(conn, versionLine)
		}
	}()
	return sockPath
}

func handleFakeClamdConn(conn net.Conn, versionLine string) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	cmd, err := br.ReadString(0)
	if err != nil {
		return
	}
	cmd = strings.TrimRight(cmd, "\x00")
	switch cmd {
	case "zPING":
		_, _ = conn.Write([]byte("PONG\x00"))
	case "zVERSION":
		_, _ = conn.Write([]byte(versionLine + "\x00"))
	case "zINSTREAM":
		for {
			var lenBuf [4]byte
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			chunkLen := binary.BigEndian.Uint32(lenBuf[:])
			if chunkLen == 0 {
				break
			}
			if _, err := io.CopyN(io.Discard, br, int64(chunkLen)); err != nil {
				return
			}
		}
		_, _ = conn.Write([]byte("stream: OK\x00"))
	}
}

func newTestPipeline(env *apiTestEnv, eng engine.ScannerEngine) *scanner.Pipeline {
	return scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea1Refuse,
	})
}

func buildMultipartUploadRequest(t *testing.T, targetURL, tenant, fieldName, filename string, content []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	boundary := "----scangateBoundary7f3a"
	if tenant != "" {
		fmt.Fprintf(&body, "--%s\r\nContent-Disposition: form-data; name=\"tenant\"\r\n\r\n%s\r\n", boundary, tenant)
	}
	if fieldName != "" {
		fmt.Fprintf(&body, "--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, fieldName, filename)
		body.Write(content)
		body.WriteString("\r\n")
	}
	fmt.Fprintf(&body, "--%s--\r\n", boundary)

	req, err := http.NewRequest(http.MethodPost, targetURL, &body)
	if err != nil {
		t.Fatalf("NewRequest multipart: %v", err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	return req
}

func makeActiveContentPDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
}

func makeHTMLDoc(title string) []byte {
	return []byte(fmt.Sprintf("<!doctype html><html><head><title>%s</title></head><body><p>Hello CUI</p></body></html>", title))
}

func makeMarkdownDoc(title string) []byte {
	return []byte(fmt.Sprintf("# %s\n\n- Verified document\n", title))
}

func TestHTTPStatusReadinessAnd503(t *testing.T) {
	env := newAPITestEnv(t)
	now := time.Now().UTC()
	sigTime := now.Add(-twoHoursAge)
	sockPath := startFakeClamd(t, sigTime)

	currentNow := now
	clamd := engine.NewClamdClient(sockPath, engine.WithClock(func() time.Time { return currentNow }))
	p := newTestPipeline(env, clamd)

	mux := http.NewServeMux()
	api.RegisterHTTPRoutes(mux, p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"})
	srv := httptest.NewServer(api.WrapRawPathGuard(mux))
	defer srv.Close()

	// 1. Ready clamd with fresh signatures returns 200.
	resp, err := srv.Client().Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status ready: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ready status code = %d, want 200", resp.StatusCode)
	}
	rawReady, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read ready status body: %v", err)
	}
	if bytes.Contains(rawReady, []byte(`"engines"`)) {
		t.Fatalf("single-engine status JSON must omit engines field, got %s", rawReady)
	}
	var statusOK api.StatusResponse
	if err := json.Unmarshal(rawReady, &statusOK); err != nil {
		t.Fatalf("decode ready status: %v", err)
	}
	if !statusOK.Ready || statusOK.FreshnessLevel != engine.FreshnessOK {
		t.Fatalf("unexpected ready status payload: %+v", statusOK)
	}
	if statusOK.EngineVersion != testEngineVersion || statusOK.SigVersion != testSigVersion {
		t.Fatalf("unexpected versions in status payload: %+v", statusOK)
	}

	// 2. Clock jumps >7 days past signature timestamp -> 503 expired.
	currentNow = sigTime.Add(eightDaysAge)
	respStale, err := srv.Client().Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status stale: %v", err)
	}
	defer func() { _ = respStale.Body.Close() }()
	if respStale.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stale status code = %d, want 503", respStale.StatusCode)
	}
	var statusStale api.StatusResponse
	if err := json.NewDecoder(respStale.Body).Decode(&statusStale); err != nil {
		t.Fatalf("decode stale status: %v", err)
	}
	if statusStale.Ready || statusStale.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("unexpected stale status payload: %+v", statusStale)
	}

	// 3. Unreachable socket returns 503 unreachable.
	unreachableClient := engine.NewClamdClient(filepath.Join(t.TempDir(), "missing.sock"))
	unreachableMux := http.NewServeMux()
	api.RegisterHTTPRoutes(unreachableMux, newTestPipeline(env, unreachableClient), env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"})
	unreachableSrv := httptest.NewServer(unreachableMux)
	defer unreachableSrv.Close()

	respDown, err := unreachableSrv.Client().Get(unreachableSrv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status unreachable: %v", err)
	}
	defer func() { _ = respDown.Body.Close() }()
	if respDown.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unreachable status code = %d, want 503", respDown.StatusCode)
	}
	var statusDown api.StatusResponse
	if err := json.NewDecoder(respDown.Body).Decode(&statusDown); err != nil {
		t.Fatalf("decode unreachable status: %v", err)
	}
	if statusDown.Ready || statusDown.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("unexpected unreachable status payload: %+v", statusDown)
	}
}

func TestHTTPScanUploadAndPathFindings(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)

	mux := http.NewServeMux()
	api.RegisterHTTPRoutes(mux, p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"})
	srv := httptest.NewServer(api.WrapRawPathGuard(mux))
	defer srv.Close()

	// 1. Submit identical clean HTML file via multipart upload and staged path pointer.
	htmlBytes := makeHTMLDoc("Parity Check")
	stagedRel := filepath.Join("batch", "doc.html")
	stagedFull := filepath.Join(env.stagingRoot, stagedRel)
	if err := os.MkdirAll(filepath.Dir(stagedFull), testDirPerm); err != nil {
		t.Fatalf("mkdir staged dir: %v", err)
	}
	if err := os.WriteFile(stagedFull, htmlBytes, testFilePerm); err != nil {
		t.Fatalf("write staged html: %v", err)
	}

	uploadReq := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantA, "file", "doc.html", htmlBytes)
	uploadResp, err := srv.Client().Do(uploadReq)
	if err != nil {
		t.Fatalf("POST /api/scan: %v", err)
	}
	defer func() { _ = uploadResp.Body.Close() }()
	if uploadResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/scan status = %d, want 200", uploadResp.StatusCode)
	}
	var uploadResult model.ScanResult
	if err := json.NewDecoder(uploadResp.Body).Decode(&uploadResult); err != nil {
		t.Fatalf("decode /api/scan result: %v", err)
	}

	pathBody, err := json.Marshal(model.ScanRequest{Tenant: testTenantA, Path: stagedRel})
	if err != nil {
		t.Fatalf("marshal scan-path req: %v", err)
	}
	pathResp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", bytes.NewReader(pathBody))
	if err != nil {
		t.Fatalf("POST /api/scan-path: %v", err)
	}
	defer func() { _ = pathResp.Body.Close() }()
	if pathResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/scan-path status = %d, want 200", pathResp.StatusCode)
	}
	var batchResult model.BatchResult
	if err := json.NewDecoder(pathResp.Body).Decode(&batchResult); err != nil {
		t.Fatalf("decode /api/scan-path result: %v", err)
	}
	if batchResult.Total != 1 || batchResult.Clean != 1 || len(batchResult.Results) != 1 {
		t.Fatalf("unexpected batch result: %+v", batchResult)
	}
	pathResult := batchResult.Results[0]

	if uploadResult.Verdict != model.VerdictClean || pathResult.Verdict != model.VerdictClean {
		t.Fatalf("verdicts upload=%s path=%s, want CLEAN", uploadResult.Verdict, pathResult.Verdict)
	}
	if uploadResult.Reason != model.ReasonNone || pathResult.Reason != model.ReasonNone {
		t.Fatalf("reasons upload=%q path=%q, want empty", uploadResult.Reason, pathResult.Reason)
	}
	if uploadResult.FileType != model.FileTypeHTML || pathResult.FileType != model.FileTypeHTML {
		t.Fatalf("file types upload=%s path=%s, want html", uploadResult.FileType, pathResult.FileType)
	}
	if uploadResult.OriginalSHA256 == "" || uploadResult.OriginalSHA256 != pathResult.OriginalSHA256 {
		t.Fatalf("original sha mismatch: upload=%q path=%q", uploadResult.OriginalSHA256, pathResult.OriginalSHA256)
	}
	if uploadResult.DeliveredSHA256 == "" || uploadResult.DeliveredSHA256 != pathResult.DeliveredSHA256 {
		t.Fatalf("delivered sha mismatch: upload=%q path=%q", uploadResult.DeliveredSHA256, pathResult.DeliveredSHA256)
	}
	if len(uploadResult.EngineVersions) != 1 || len(pathResult.EngineVersions) != 1 ||
		uploadResult.EngineVersions[0] != pathResult.EngineVersions[0] {
		t.Fatalf("engine versions mismatch: upload=%+v path=%+v", uploadResult.EngineVersions, pathResult.EngineVersions)
	}
	if len(uploadResult.SignatureVersions) != 1 || len(pathResult.SignatureVersions) != 1 ||
		uploadResult.SignatureVersions[0] != pathResult.SignatureVersions[0] {
		t.Fatalf("signature versions mismatch: upload=%+v path=%+v", uploadResult.SignatureVersions, pathResult.SignatureVersions)
	}

	// 2. Exact 100 MiB file succeeds identically via upload and path, while 100 MiB + 1 byte is blocked as oversize.
	maxHTMLPrefix := []byte("<!doctype html><html><body>")
	maxHTML := make([]byte, intake.MaxFileSize)
	copy(maxHTML, maxHTMLPrefix)
	for i := len(maxHTMLPrefix); i < len(maxHTML); i++ {
		maxHTML[i] = ' '
	}
	maxRel := filepath.Join("batch", "exact-100mib.html")
	if err := os.WriteFile(filepath.Join(env.stagingRoot, maxRel), maxHTML, testFilePerm); err != nil {
		t.Fatalf("write 100 MiB staged file: %v", err)
	}

	maxUploadReq := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantA, "file", "exact-100mib.html", maxHTML)
	maxUploadResp, err := srv.Client().Do(maxUploadReq)
	if err != nil {
		t.Fatalf("POST /api/scan 100 MiB: %v", err)
	}
	defer func() { _ = maxUploadResp.Body.Close() }()
	if maxUploadResp.StatusCode != http.StatusOK {
		t.Fatalf("100 MiB upload HTTP status = %d, want 200", maxUploadResp.StatusCode)
	}
	var maxUploadRes model.ScanResult
	if err := json.NewDecoder(maxUploadResp.Body).Decode(&maxUploadRes); err != nil {
		t.Fatalf("decode 100 MiB upload result: %v", err)
	}
	if maxUploadRes.Verdict != model.VerdictClean || maxUploadRes.SizeBytes != intake.MaxFileSize {
		t.Fatalf("100 MiB upload verdict=%s size=%d, want CLEAN/%d", maxUploadRes.Verdict, maxUploadRes.SizeBytes, intake.MaxFileSize)
	}

	maxPathBody, _ := json.Marshal(model.ScanRequest{Tenant: testTenantA, Path: maxRel})
	maxPathResp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", bytes.NewReader(maxPathBody))
	if err != nil {
		t.Fatalf("POST /api/scan-path 100 MiB: %v", err)
	}
	defer func() { _ = maxPathResp.Body.Close() }()
	var maxBatchRes model.BatchResult
	if err := json.NewDecoder(maxPathResp.Body).Decode(&maxBatchRes); err != nil {
		t.Fatalf("decode 100 MiB path result: %v", err)
	}
	if maxBatchRes.Clean != 1 || maxBatchRes.Results[0].OriginalSHA256 != maxUploadRes.OriginalSHA256 {
		t.Fatalf("100 MiB path result mismatch: %+v", maxBatchRes)
	}

	overOneByte := make([]byte, intake.MaxFileSize+1)
	copy(overOneByte, maxHTMLPrefix)
	for i := len(maxHTMLPrefix); i < len(overOneByte); i++ {
		overOneByte[i] = ' '
	}
	overReq := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantA, "file", "over-100mib.html", overOneByte)
	overResp, err := srv.Client().Do(overReq)
	if err != nil {
		t.Fatalf("POST /api/scan 100 MiB+1: %v", err)
	}
	defer func() { _ = overResp.Body.Close() }()
	if overResp.StatusCode != http.StatusOK {
		t.Fatalf("100 MiB+1 upload HTTP status = %d, want 200 with BLOCKED ScanResult", overResp.StatusCode)
	}
	var overRes model.ScanResult
	if err := json.NewDecoder(overResp.Body).Decode(&overRes); err != nil {
		t.Fatalf("decode oversize ScanResult: %v", err)
	}
	if overRes.Verdict != model.VerdictBlocked || overRes.Reason != model.ReasonOversize {
		t.Fatalf("100 MiB+1 verdict=%s reason=%s, want BLOCKED/oversize", overRes.Verdict, overRes.Reason)
	}

	// 3. Path traversal and active-content findings are persisted and returned via /api/scan-path and /api/scans.
	traversalBody, _ := json.Marshal(model.ScanRequest{Tenant: testTenantB, Path: "../outside/secret.pdf"})
	traversalResp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", bytes.NewReader(traversalBody))
	if err != nil {
		t.Fatalf("POST /api/scan-path traversal: %v", err)
	}
	defer func() { _ = traversalResp.Body.Close() }()
	var traversalBatch model.BatchResult
	if err := json.NewDecoder(traversalResp.Body).Decode(&traversalBatch); err != nil {
		t.Fatalf("decode traversal batch: %v", err)
	}
	if traversalBatch.Blocked != 1 || len(traversalBatch.Results) != 1 ||
		traversalBatch.Results[0].Reason != model.ReasonPathRejected {
		t.Fatalf("expected path_rejected blocked result, got %+v", traversalBatch)
	}

	activeReq := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantB, "file", "js.pdf", makeActiveContentPDF())
	activeResp, err := srv.Client().Do(activeReq)
	if err != nil {
		t.Fatalf("POST /api/scan active pdf: %v", err)
	}
	defer func() { _ = activeResp.Body.Close() }()
	var activeRes model.ScanResult
	if err := json.NewDecoder(activeResp.Body).Decode(&activeRes); err != nil {
		t.Fatalf("decode active pdf result: %v", err)
	}
	if activeRes.Verdict != model.VerdictBlocked || activeRes.Reason != model.ReasonActiveContent || activeRes.QuarantineRef == "" {
		t.Fatalf("expected BLOCKED/active_content with QuarantineRef, got %+v", activeRes)
	}

	scansResp, err := srv.Client().Get(srv.URL + "/api/scans?tenant=" + testTenantB + "&limit=10")
	if err != nil {
		t.Fatalf("GET /api/scans: %v", err)
	}
	defer func() { _ = scansResp.Body.Close() }()
	if scansResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/scans status = %d, want 200", scansResp.StatusCode)
	}
	var scansList api.ScansResponse
	if err := json.NewDecoder(scansResp.Body).Decode(&scansList); err != nil {
		t.Fatalf("decode /api/scans: %v", err)
	}
	if scansList.Count != 2 || len(scansList.Scans) != 2 {
		t.Fatalf("expected 2 tenant-beta audit records, got %+v", scansList)
	}
	for _, rec := range scansList.Scans {
		if rec.Tenant != testTenantB {
			t.Fatalf("tenant filter leaked record for %q", rec.Tenant)
		}
	}

	// 4. Invalid request inputs return 400.
	badJSONResp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", strings.NewReader(`{"tenant":"tenant-alpha","path":"batch/doc.html","unknown":1}`))
	if err != nil {
		t.Fatalf("POST /api/scan-path unknown field: %v", err)
	}
	defer func() { _ = badJSONResp.Body.Close() }()
	if badJSONResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown JSON field status = %d, want 400", badJSONResp.StatusCode)
	}
}

func TestHTTPCleanDownloadHeadersAndQuarantineDenied(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)

	mux := http.NewServeMux()
	api.RegisterHTTPRoutes(mux, p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"})
	srv := httptest.NewServer(api.WrapRawPathGuard(mux))
	defer srv.Close()

	// Create valid clean HTML, clean Markdown, and quarantined infected objects first.
	htmlBytes := makeHTMLDoc("Report")
	mdBytes := makeMarkdownDoc("Notes")
	infectedBytes := []byte("<!doctype html><html><body>EICAR-TEST-SIGNATURE</body></html>")

	htmlRes := p.ScanBytes(context.Background(), testTenantA, "report.html", bytes.NewReader(htmlBytes))
	mdRes := p.ScanBytes(context.Background(), testTenantA, "notes.md", bytes.NewReader(mdBytes))
	infRes := p.ScanBytes(context.Background(), testTenantA, "evil.html", bytes.NewReader(infectedBytes))

	if htmlRes.Verdict != model.VerdictClean || htmlRes.StorageRef == "" {
		t.Fatalf("setup clean html failed: %+v", htmlRes)
	}
	if mdRes.Verdict != model.VerdictClean || mdRes.StorageRef == "" {
		t.Fatalf("setup clean md failed: %+v", mdRes)
	}
	if infRes.Verdict != model.VerdictInfected || infRes.QuarantineRef == "" || infRes.StorageRef != "" {
		t.Fatalf("setup infected quarantine failed: %+v", infRes)
	}

	for _, tc := range []struct {
		name     string
		ref      string
		wantBody []byte
		wantName string
	}{
		{name: "html", ref: htmlRes.StorageRef, wantBody: htmlBytes, wantName: "report.html"},
		{name: "markdown", ref: mdRes.StorageRef, wantBody: mdBytes, wantName: "notes.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := srv.Client().Get(srv.URL + "/api/clean/" + tc.ref)
			if err != nil {
				t.Fatalf("GET /api/clean/%s: %v", tc.ref, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("clean download status = %d, want 200", resp.StatusCode)
			}
			cd := resp.Header.Get("Content-Disposition")
			if !strings.HasPrefix(cd, "attachment; filename=") || !strings.Contains(cd, tc.wantName) {
				t.Fatalf("Content-Disposition = %q, want attachment with %q", cd, tc.wantName)
			}
			if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			gotBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read download body: %v", err)
			}
			if !bytes.Equal(gotBody, tc.wantBody) {
				t.Fatalf("downloaded bytes mismatch: got %q, want %q", gotBody, tc.wantBody)
			}
		})
	}

	// Refuse quarantine keys, reserved sidecar/encrypted suffixes, missing keys, and traversal attempts.
	deniedPaths := []struct {
		name      string
		path      string
		wantCodes []int
	}{
		{name: "quarantine_ref", path: "/api/clean/" + infRes.QuarantineRef, wantCodes: []int{http.StatusForbidden}},
		{name: "meta_sidecar", path: "/api/clean/" + htmlRes.StorageRef + ".meta.json", wantCodes: []int{http.StatusForbidden}},
		{name: "enc_suffix", path: "/api/clean/scans/" + testTenantA + "/item.enc", wantCodes: []int{http.StatusForbidden}},
		{name: "backslash_traversal", path: "/api/clean/..%5cquarantine%5citem", wantCodes: []int{http.StatusForbidden}},
		{name: "dotdot_traversal", path: "/api/clean/scans/../../quarantine/item", wantCodes: []int{http.StatusForbidden, http.StatusNotFound}},
		{name: "dotdot_existing_clean", path: "/api/clean/discard/../" + htmlRes.StorageRef, wantCodes: []int{http.StatusForbidden, http.StatusNotFound}},
		{name: "missing_clean_key", path: "/api/clean/scans/" + testTenantA + "/does-not-exist", wantCodes: []int{http.StatusNotFound}},
	}

	for _, tc := range deniedPaths {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := srv.Client().Get(srv.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)

			matched := false
			for _, code := range tc.wantCodes {
				if resp.StatusCode == code {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("GET %s status = %d, want one of %v (body=%s)", tc.path, resp.StatusCode, tc.wantCodes, body)
			}
			if bytes.Contains(body, []byte("EICAR-TEST-SIGNATURE")) {
				t.Fatalf("quarantine payload leaked on %s", tc.path)
			}
		})
	}
}

func TestHTTPWhitespaceAPIKeyFailsClosed(t *testing.T) {
	cfg := api.AuthConfig{BindAddr: "127.0.0.1:0", APIKey: " \t\n "}
	if !cfg.RequiresAuth() {
		t.Error("a configured nonempty APIKey must require authentication")
	}
	if err := cfg.Validate(); err == nil {
		t.Error("whitespace-only APIKey must fail configuration validation")
	}
	if err := api.ValidateBearerToken("", cfg); err == nil {
		t.Error("whitespace-only APIKey must not admit a missing bearer token")
	}
	env := newAPITestEnv(t)
	mux := http.NewServeMux()
	api.RegisterHTTPRoutes(mux, newTestPipeline(env, newReadyStubEngine()), env.audit, env.objects, cfg)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("whitespace-only APIKey status = %d, want 401", rec.Code)
	}
}

func TestHTTPBearerAuthLoopbackVsRemote(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)
	runtimeAPIKey := randomToken(t)

	// Stage a real file so authenticated POST /api/scan-path exercises full state.
	stagedRel := "auth-check.html"
	if err := os.WriteFile(filepath.Join(env.stagingRoot, stagedRel), makeHTMLDoc("Auth"), testFilePerm); err != nil {
		t.Fatalf("write staged file: %v", err)
	}

	// 1. Fail-closed startup validation when non-loopback listener omits APIKey.
	badCfg := api.AuthConfig{BindAddr: "0.0.0.0:8443", APIKey: ""}
	if !badCfg.RequiresAuth() {
		t.Fatal("non-loopback BindAddr must report RequiresAuth()=true")
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Validate() error for non-loopback BindAddr without APIKey")
	}
	if err := api.ValidateBearerToken("Bearer any-token", badCfg); err == nil {
		t.Fatal("expected ValidateBearerToken to fail closed when non-loopback APIKey is empty")
	}

	noKeyRemoteMux := http.NewServeMux()
	api.RegisterHTTPRoutes(noKeyRemoteMux, p, env.audit, env.objects, badCfg)
	reqNoKey := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqNoKey.Header.Set(api.HeaderAuthorization, "Bearer any-token")
	recNoKey := httptest.NewRecorder()
	noKeyRemoteMux.ServeHTTP(recNoKey, reqNoKey)
	if recNoKey.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback empty-key status = %d, want 401", recNoKey.Code)
	}

	// 2. Non-loopback listener with configured runtime APIKey enforces bearer auth across routes.
	remoteCfg := api.AuthConfig{BindAddr: "0.0.0.0:8443", APIKey: runtimeAPIKey}
	remoteMux := http.NewServeMux()
	api.RegisterHTTPRoutes(remoteMux, p, env.audit, env.objects, remoteCfg)
	remoteSrv := httptest.NewServer(remoteMux)
	defer remoteSrv.Close()

	for _, tc := range []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{name: "missing_token", authHeader: "", wantStatus: http.StatusUnauthorized},
		{name: "wrong_token", authHeader: "Bearer " + randomToken(t), wantStatus: http.StatusUnauthorized},
		{name: "wrong_scheme", authHeader: "Basic " + runtimeAPIKey, wantStatus: http.StatusUnauthorized},
		{name: "valid_token", authHeader: "Bearer " + runtimeAPIKey, wantStatus: http.StatusOK},
	} {
		t.Run("remote_status_"+tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, remoteSrv.URL+"/api/status", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if tc.authHeader != "" {
				req.Header.Set(api.HeaderAuthorization, tc.authHeader)
			}
			resp, err := remoteSrv.Client().Do(req)
			if err != nil {
				t.Fatalf("Do /api/status: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("remote /api/status (%s) = %d, want %d", tc.name, resp.StatusCode, tc.wantStatus)
			}
		})
	}

	// Mutating endpoints must deny unauthenticated remote callers and succeed with valid Bearer token.
	unauthScanReq := buildMultipartUploadRequest(t, remoteSrv.URL+"/api/scan", testTenantA, "file", "doc.html", makeHTMLDoc("Denied"))
	unauthScanResp, err := remoteSrv.Client().Do(unauthScanReq)
	if err != nil {
		t.Fatalf("unauth POST /api/scan: %v", err)
	}
	defer func() { _ = unauthScanResp.Body.Close() }()
	if unauthScanResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth remote POST /api/scan = %d, want 401", unauthScanResp.StatusCode)
	}

	authPathBody, _ := json.Marshal(model.ScanRequest{Tenant: testTenantA, Path: stagedRel})
	authPathReq, _ := http.NewRequest(http.MethodPost, remoteSrv.URL+"/api/scan-path", bytes.NewReader(authPathBody))
	authPathReq.Header.Set("Content-Type", "application/json")
	authPathReq.Header.Set(api.HeaderAuthorization, "Bearer "+runtimeAPIKey)
	authPathResp, err := remoteSrv.Client().Do(authPathReq)
	if err != nil {
		t.Fatalf("auth POST /api/scan-path: %v", err)
	}
	defer func() { _ = authPathResp.Body.Close() }()
	if authPathResp.StatusCode != http.StatusOK {
		t.Fatalf("auth remote POST /api/scan-path = %d, want 200", authPathResp.StatusCode)
	}
	var authBatch model.BatchResult
	if err := json.NewDecoder(authPathResp.Body).Decode(&authBatch); err != nil {
		t.Fatalf("decode auth remote batch: %v", err)
	}
	if authBatch.Clean != 1 {
		t.Fatalf("expected 1 clean result on authorized remote scan-path, got %+v", authBatch)
	}

	// 3. Loopback test mode (127.0.0.1:0 without APIKey) accepts valid tenants without token and rejects invalid tenants.
	loopbackCfg := api.AuthConfig{BindAddr: "127.0.0.1:0", APIKey: ""}
	if loopbackCfg.RequiresAuth() {
		t.Fatal("loopback BindAddr without APIKey must report RequiresAuth()=false")
	}
	loopbackMux := http.NewServeMux()
	api.RegisterHTTPRoutes(loopbackMux, p, env.audit, env.objects, loopbackCfg)
	loopbackSrv := httptest.NewServer(loopbackMux)
	defer loopbackSrv.Close()

	loopbackUpload := buildMultipartUploadRequest(t, loopbackSrv.URL+"/api/scan", testTenantA, "file", "local.html", makeHTMLDoc("Loopback"))
	loopbackResp, err := loopbackSrv.Client().Do(loopbackUpload)
	if err != nil {
		t.Fatalf("loopback POST /api/scan: %v", err)
	}
	defer func() { _ = loopbackResp.Body.Close() }()
	if loopbackResp.StatusCode != http.StatusOK {
		t.Fatalf("loopback POST /api/scan = %d, want 200", loopbackResp.StatusCode)
	}

	badTenantUpload := buildMultipartUploadRequest(t, loopbackSrv.URL+"/api/scan", "../evil", "file", "local.html", makeHTMLDoc("BadTenant"))
	badTenantResp, err := loopbackSrv.Client().Do(badTenantUpload)
	if err != nil {
		t.Fatalf("bad tenant POST /api/scan: %v", err)
	}
	defer func() { _ = badTenantResp.Body.Close() }()
	if badTenantResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad tenant POST /api/scan = %d, want 400", badTenantResp.StatusCode)
	}

	// 4. Loopback listener WITH configured APIKey requires bearer token.
	loopbackWithKeyCfg := api.AuthConfig{BindAddr: "127.0.0.1:0", APIKey: runtimeAPIKey}
	if !loopbackWithKeyCfg.RequiresAuth() {
		t.Fatal("loopback BindAddr with APIKey must report RequiresAuth()=true")
	}
	loopbackKeyMux := http.NewServeMux()
	api.RegisterHTTPRoutes(loopbackKeyMux, p, env.audit, env.objects, loopbackWithKeyCfg)
	recNoAuth := httptest.NewRecorder()
	loopbackKeyMux.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("loopback with APIKey missing token = %d, want 401", recNoAuth.Code)
	}
	reqWithAuth := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqWithAuth.Header.Set(api.HeaderAuthorization, "Bearer "+runtimeAPIKey)
	recWithAuth := httptest.NewRecorder()
	loopbackKeyMux.ServeHTTP(recWithAuth, reqWithAuth)
	if recWithAuth.Code != http.StatusOK {
		t.Fatalf("loopback with APIKey valid token = %d, want 200", recWithAuth.Code)
	}

	// 5. Root path "/" remains unregistered for the Web console.
	rootResp, err := loopbackSrv.Client().Get(loopbackSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer func() { _ = rootResp.Body.Close() }()
	if rootResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET / status = %d, want 404 (reserved for the Web console)", rootResp.StatusCode)
	}
}

func TestHTTPNewHTTPHandlerAndRawPathGuard(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)
	cfg := api.AuthConfig{BindAddr: "127.0.0.1:0"}

	htmlBytes := makeHTMLDoc("GuardCheck")
	cleanRes := p.ScanBytes(context.Background(), testTenantA, "guard.html", bytes.NewReader(htmlBytes))
	if cleanRes.Verdict != model.VerdictClean || cleanRes.StorageRef == "" {
		t.Fatalf("setup clean object failed: %+v", cleanRes)
	}

	// 1. NewHTTPHandler with nil attach leaves "/" returning 404 and serves clean object over /api/clean/.
	nilAttachHandler := api.NewHTTPHandler(p, env.audit, env.objects, cfg, nil)
	nilAttachSrv := httptest.NewServer(nilAttachHandler)
	defer nilAttachSrv.Close()

	rootResp, err := nilAttachSrv.Client().Get(nilAttachSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET / (nil attach): %v", err)
	}
	defer func() { _ = rootResp.Body.Close() }()
	if rootResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET / (nil attach) status = %d, want 404", rootResp.StatusCode)
	}

	// 2. NewHTTPHandler with attach callback mounts "/" and guards /api/clean/ pre-mux.
	attachedHandler := api.NewHTTPHandler(p, env.audit, env.objects, cfg, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("web-console-stub"))
		})
	})
	srv := httptest.NewServer(attachedHandler)
	defer srv.Close()

	attachedRootResp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET / (attached): %v", err)
	}
	defer func() { _ = attachedRootResp.Body.Close() }()
	if attachedRootResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / (attached) status = %d, want 200", attachedRootResp.StatusCode)
	}

	// False-pass discriminator: the real clean object downloads 200 before traversal checks.
	okResp, err := srv.Client().Get(srv.URL + "/api/clean/" + cleanRes.StorageRef)
	if err != nil {
		t.Fatalf("GET clean object: %v", err)
	}
	defer func() { _ = okResp.Body.Close() }()
	okBody, _ := io.ReadAll(okResp.Body)
	if okResp.StatusCode != http.StatusOK || !bytes.Equal(okBody, htmlBytes) {
		t.Fatalf("baseline clean download failed: status=%d len=%d", okResp.StatusCode, len(okBody))
	}

	// Empty and missing clean keys return 404 (not blocked by guard with 403).
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "empty_key", path: "/api/clean/"},
		{name: "missing_key", path: "/api/clean/scans/" + testTenantA + "/does-not-exist"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := srv.Client().Get(srv.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("GET %s status = %d, want 404", tc.path, resp.StatusCode)
			}
		})
	}

	// All traversal encodings and dot-segments targeting /api/clean/ must return 403 pre-mux.
	encodedSlashRef := strings.ReplaceAll(cleanRes.StorageRef, "/", "%2f")
	encodedSlashUpperRef := strings.ReplaceAll(cleanRes.StorageRef, "/", "%2F")
	wireCases := []struct {
		name string
		path string
	}{
		{name: "dotdot_existing_clean", path: "/api/clean/discard/../" + cleanRes.StorageRef},
		{name: "single_dot_segment", path: "/api/clean/./" + cleanRes.StorageRef},
		{name: "dotdot_terminal", path: "/api/clean/.."},
		{name: "prefix_dotdot_into_clean", path: "/foo/../api/clean/" + cleanRes.StorageRef},
		{name: "encoded_dotdot_lower", path: "/api/clean/discard/%2e%2e/" + cleanRes.StorageRef},
		{name: "encoded_dotdot_upper", path: "/api/clean/discard/%2E%2E/" + cleanRes.StorageRef},
		{name: "encoded_single_dot", path: "/api/clean/%2e/" + cleanRes.StorageRef},
		{name: "encoded_slash_lower", path: "/api/clean/" + encodedSlashRef},
		{name: "encoded_slash_upper", path: "/api/clean/" + encodedSlashUpperRef},
		{name: "encoded_backslash_lower", path: "/api/clean/..%5c" + cleanRes.StorageRef},
		{name: "encoded_backslash_upper", path: "/api/clean/..%5C" + cleanRes.StorageRef},
	}

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, tc := range wireCases {
		t.Run("wire_"+tc.name, func(t *testing.T) {
			resp, err := noRedirectClient.Get(srv.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("GET %s status = %d, want 403 (body=%s)", tc.path, resp.StatusCode, body)
			}
			if bytes.Contains(body, htmlBytes) {
				t.Fatalf("clean object body leaked on %s", tc.path)
			}
		})
	}

	// Direct handler checks for raw backslash and URL-only/nil-RequestURI inputs.
	directCases := []struct {
		name       string
		req        *http.Request
		wantStatus int
	}{
		{
			name:       "raw_backslash_request_uri",
			req:        httptest.NewRequest(http.MethodGet, `/api/clean/scans\`+testTenantA+`\item`, nil),
			wantStatus: http.StatusForbidden,
		},
		{
			name: "url_path_dotdot_without_request_uri",
			req: &http.Request{
				Method: http.MethodGet,
				URL:    &url.URL{Path: "/api/clean/discard/../" + cleanRes.StorageRef},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "url_rawpath_encoded_slash_without_request_uri",
			req: &http.Request{
				Method: http.MethodGet,
				URL:    &url.URL{Path: "/api/clean/" + cleanRes.StorageRef, RawPath: "/api/clean/" + encodedSlashRef},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "non_clean_query_dotdot_allowed",
			req:        httptest.NewRequest(http.MethodGet, "/api/status?next=../clean", nil),
			wantStatus: http.StatusOK,
		},
	}
	for _, tc := range directCases {
		t.Run("direct_"+tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			attachedHandler.ServeHTTP(rec, tc.req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("direct %s status = %d, want %d (body=%s)", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// Nil next handler safety: guard still blocks traversal with 403 and falls back to 404.
	nilNext := api.WrapRawPathGuard(nil)
	recBlocked := httptest.NewRecorder()
	nilNext.ServeHTTP(recBlocked, httptest.NewRequest(http.MethodGet, "/api/clean/discard/../item", nil))
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("WrapRawPathGuard(nil) traversal status = %d, want 403", recBlocked.Code)
	}
	recPass := httptest.NewRecorder()
	nilNext.ServeHTTP(recPass, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recPass.Code != http.StatusNotFound {
		t.Fatalf("WrapRawPathGuard(nil) pass-through status = %d, want 404", recPass.Code)
	}
}

func doAuthHTTPRequest(t *testing.T, client *http.Client, method, targetURL, token, body string) (int, []byte, http.Header) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, targetURL, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(api.HeaderAuthorization, "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, targetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll %s %s: %v", method, targetURL, err)
	}
	return resp.StatusCode, raw, resp.Header
}

func TestHTTPRescanAndIncidents(t *testing.T) {
	const (
		lateHitMarker   = "LATE-HIT-SIG-V2"
		upgradedSigVer  = "27605"
		lateHitRuleName = "Win.Test.LateHit-1"
	)

	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)
	apiKey := randomToken(t)
	authCfg := api.AuthConfig{BindAddr: "0.0.0.0:8443", APIKey: apiKey}

	if err := env.audit.SetRescanState(context.Background(), "last_sig_version", testSigVersion); err != nil {
		t.Fatalf("SetRescanState: %v", err)
	}

	srv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, authCfg, nil))
	defer srv.Close()

	// 1. Seed valid clean objects in both tenants before running negative-path checks.
	safeAlpha := makeHTMLDoc("Safe Alpha")
	lateAlpha := makeHTMLDoc("Alpha " + lateHitMarker)
	lateBeta := makeHTMLDoc("Beta " + lateHitMarker)

	resSafeA := p.ScanBytes(context.Background(), testTenantA, "safe-a.html", bytes.NewReader(safeAlpha))
	resLateA := p.ScanBytes(context.Background(), testTenantA, "late-a.html", bytes.NewReader(lateAlpha))
	resLateB := p.ScanBytes(context.Background(), testTenantB, "late-b.html", bytes.NewReader(lateBeta))
	for _, r := range []model.ScanResult{resSafeA, resLateA, resLateB} {
		if r.Verdict != model.VerdictClean || r.StorageRef == "" {
			t.Fatalf("seed clean upload failed: %+v", r)
		}
	}

	// 2. Enforce bearer auth (401) and method checks (405) on both new endpoints.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		token  string
		want   int
	}{
		{name: "rescan_missing_auth", method: http.MethodPost, path: "/api/rescan", token: "", want: http.StatusUnauthorized},
		{name: "rescan_wrong_auth", method: http.MethodPost, path: "/api/rescan", token: randomToken(t), want: http.StatusUnauthorized},
		{name: "incidents_missing_auth", method: http.MethodGet, path: "/api/incidents", token: "", want: http.StatusUnauthorized},
		{name: "incidents_wrong_auth", method: http.MethodGet, path: "/api/incidents", token: randomToken(t), want: http.StatusUnauthorized},
		{name: "rescan_wrong_method", method: http.MethodGet, path: "/api/rescan", token: apiKey, want: http.StatusMethodNotAllowed},
		{name: "incidents_wrong_method", method: http.MethodPost, path: "/api/incidents", token: apiKey, want: http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, hdr := doAuthHTTPRequest(t, srv.Client(), tc.method, srv.URL+tc.path, tc.token, "")
			if code != tc.want {
				t.Fatalf("%s %s status = %d, want %d", tc.method, tc.path, code, tc.want)
			}
			if tc.want == http.StatusUnauthorized && hdr.Get("WWW-Authenticate") == "" {
				t.Fatalf("401 response missing WWW-Authenticate header")
			}
		})
	}

	// 3. Empty incidents query returns 200 with non-nil [] array and count 0.
	code, rawEmptyInc, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/incidents", apiKey, "")
	if code != http.StatusOK {
		t.Fatalf("empty GET /api/incidents status = %d, want 200 (body=%s)", code, rawEmptyInc)
	}
	if !bytes.Contains(rawEmptyInc, []byte(`"incidents":[]`)) {
		t.Fatalf("expected non-nil empty incidents array in JSON, got %s", rawEmptyInc)
	}

	// 4. Reject invalid tenants, prefixes, JSON bodies, and limits with 400.
	badRescanBodies := []struct {
		name string
		body string
	}{
		{name: "invalid_tenant_traversal", body: `{"tenant":"../bad"}`},
		{name: "invalid_tenant_slash", body: `{"tenant":"bad/tenant"}`},
		{name: "invalid_tenant_blank", body: `{"tenant":"   "}`},
		{name: "invalid_prefix_traversal", body: `{"prefix":"../escape"}`},
		{name: "invalid_prefix_abs", body: `{"prefix":"/scans/alpha"}`},
		{name: "invalid_prefix_quarantine", body: `{"prefix":"quarantine/item"}`},
		{name: "invalid_prefix_enc", body: `{"prefix":"scans/item.enc"}`},
		{name: "invalid_prefix_meta", body: `{"prefix":"scans/item.meta.json"}`},
		{name: "invalid_prefix_blank", body: `{"prefix":"   "}`},
		{name: "unknown_json_field", body: `{"tenant":"tenant-alpha","extra":1}`},
		{name: "malformed_json", body: `{"tenant":`},
		{name: "trailing_json", body: `{}{}`},
	}
	for _, tc := range badRescanBodies {
		t.Run("bad_rescan_"+tc.name, func(t *testing.T) {
			gotCode, gotBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", apiKey, tc.body)
			if gotCode != http.StatusBadRequest {
				t.Fatalf("POST /api/rescan %s status = %d, want 400 (body=%s)", tc.name, gotCode, gotBody)
			}
		})
	}

	badIncidentQueries := []string{
		"/api/incidents?tenant=../bad",
		"/api/incidents?tenant=bad/tenant",
		"/api/incidents?limit=0",
		"/api/incidents?limit=-5",
		"/api/incidents?limit=abc",
		"/api/incidents?limit=1001",
	}
	for _, qPath := range badIncidentQueries {
		t.Run("bad_incidents_"+qPath, func(t *testing.T) {
			gotCode, gotBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+qPath, apiKey, "")
			if gotCode != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400 (body=%s)", qPath, gotCode, gotBody)
			}
		})
	}

	// 5. Fail closed with 503 on stale or unreachable scanner, leaving clean objects untouched.
	eng.SetStatus(engine.StatusInfo{
		Ready:          false,
		EngineVersion:  testEngineVersion,
		SigVersion:     testSigVersion,
		SigTimestamp:   time.Now().UTC().Add(-eightDaysAge),
		SigAge:         eightDaysAge,
		FreshnessLevel: engine.FreshnessExpired,
		Detail:         "clamd signatures expired",
	})
	staleCode, staleBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", apiKey, "{}")
	if staleCode != http.StatusServiceUnavailable {
		t.Fatalf("stale POST /api/rescan status = %d, want 503 (body=%s)", staleCode, staleBody)
	}
	if !bytes.Contains(staleBody, []byte(string(model.ReasonStaleSignatures))) {
		t.Fatalf("stale POST /api/rescan body = %s, want reason %q", staleBody, model.ReasonStaleSignatures)
	}

	eng.SetStatus(engine.StatusInfo{
		Ready:          false,
		FreshnessLevel: engine.FreshnessUnreachable,
		Detail:         "clamd socket unreachable",
	})
	unreachCode, unreachBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", apiKey, "{}")
	if unreachCode != http.StatusServiceUnavailable {
		t.Fatalf("unreachable POST /api/rescan status = %d, want 503 (body=%s)", unreachCode, unreachBody)
	}

	// Verify nil pipeline/audit fail closed with 503.
	nilSrv := httptest.NewServer(api.NewHTTPHandler(nil, nil, nil, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer nilSrv.Close()
	if c, _, _ := doAuthHTTPRequest(t, nilSrv.Client(), http.MethodPost, nilSrv.URL+"/api/rescan", "", "{}"); c != http.StatusServiceUnavailable {
		t.Fatalf("nil pipeline POST /api/rescan status = %d, want 503", c)
	}
	if c, _, _ := doAuthHTTPRequest(t, nilSrv.Client(), http.MethodGet, nilSrv.URL+"/api/incidents", "", ""); c != http.StatusServiceUnavailable {
		t.Fatalf("nil audit GET /api/incidents status = %d, want 503", c)
	}

	// Protected clean object must still exist and remain downloadable after 503 denials.
	if dlCode, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/clean/"+resLateA.StorageRef, apiKey, ""); dlCode != http.StatusOK {
		t.Fatalf("late-a clean object missing after 503 rescan: status=%d", dlCode)
	}

	// 6. Upgrade signature -> scoped tenant-alpha rescan removes late-a, quarantines it, and records incident.
	eng.UpgradeSignature(upgradedSigVer, lateHitMarker, lateHitRuleName)
	alphaCode, alphaBody, _ := doAuthHTTPRequest(
		t,
		srv.Client(),
		http.MethodPost,
		srv.URL+"/api/rescan",
		apiKey,
		fmt.Sprintf(`{"prefix":"scans/%s/","tenant":%q}`, testTenantA, testTenantA),
	)
	if alphaCode != http.StatusOK {
		t.Fatalf("alpha POST /api/rescan status = %d, want 200 (body=%s)", alphaCode, alphaBody)
	}
	var alphaSummary model.RescanSummary
	if err := json.Unmarshal(alphaBody, &alphaSummary); err != nil {
		t.Fatalf("decode alpha rescan summary: %v", err)
	}
	if alphaSummary.Scanned != 2 || alphaSummary.Clean != 1 || alphaSummary.LateHits != 1 || alphaSummary.Errors != 0 || len(alphaSummary.Incidents) != 1 {
		t.Fatalf("unexpected alpha rescan summary: %+v", alphaSummary)
	}
	if len(alphaSummary.SigVersions) != 1 || alphaSummary.SigVersions[0] != upgradedSigVer {
		t.Fatalf("alpha SigVersions = %+v, want [%s]", alphaSummary.SigVersions, upgradedSigVer)
	}
	incA := alphaSummary.Incidents[0]
	if incA.Tenant != testTenantA || incA.StorageRef != resLateA.StorageRef || incA.QuarantineRef == "" ||
		incA.PrevSigVersion != testSigVersion || incA.NewSigVersion != upgradedSigVer ||
		incA.Verdict != model.VerdictInfected || incA.Reason != model.ReasonMalware || incA.ThreatRule != lateHitRuleName {
		t.Fatalf("unexpected incident A record: %+v", incA)
	}

	// Clean copy of late-a is removed (404), quarantine ref is blocked on /api/clean/ (403), safe-a and late-b stay intact (200).
	if c, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/clean/"+resLateA.StorageRef, apiKey, ""); c != http.StatusNotFound {
		t.Fatalf("late-a clean download after rescan = %d, want 404", c)
	}
	if c, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/clean/"+incA.QuarantineRef, apiKey, ""); c != http.StatusForbidden {
		t.Fatalf("late-a quarantine download = %d, want 403", c)
	}
	if c, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/clean/"+resSafeA.StorageRef, apiKey, ""); c != http.StatusOK {
		t.Fatalf("safe-a download = %d, want 200", c)
	}
	if c, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/clean/"+resLateB.StorageRef, apiKey, ""); c != http.StatusOK {
		t.Fatalf("late-b download before global rescan = %d, want 200", c)
	}

	// 7. GET /api/incidents respects tenant isolation and returns exact incident JSON.
	incAlphaCode, incAlphaBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/incidents?tenant="+testTenantA+"&limit=10", apiKey, "")
	if incAlphaCode != http.StatusOK {
		t.Fatalf("GET /api/incidents alpha status = %d, want 200", incAlphaCode)
	}
	var incAlphaResp api.IncidentsResponse
	if err := json.Unmarshal(incAlphaBody, &incAlphaResp); err != nil {
		t.Fatalf("decode alpha incidents: %v", err)
	}
	if incAlphaResp.Count != 1 || len(incAlphaResp.Incidents) != 1 || incAlphaResp.Incidents[0] != incA {
		t.Fatalf("alpha incidents mismatch: got=%+v want=%+v", incAlphaResp, incA)
	}

	incBetaCode, incBetaBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/incidents?tenant="+testTenantB, apiKey, "")
	if incBetaCode != http.StatusOK {
		t.Fatalf("GET /api/incidents beta status = %d, want 200", incBetaCode)
	}
	var incBetaResp api.IncidentsResponse
	if err := json.Unmarshal(incBetaBody, &incBetaResp); err != nil {
		t.Fatalf("decode beta incidents: %v", err)
	}
	if incBetaResp.Count != 0 || len(incBetaResp.Incidents) != 0 {
		t.Fatalf("expected 0 beta incidents before global rescan, got %+v", incBetaResp)
	}

	// 8. Empty-body POST /api/rescan scans remaining objects (safe-a + late-b) and quarantines late-b.
	allCode, allBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", apiKey, "")
	if allCode != http.StatusOK {
		t.Fatalf("empty-body POST /api/rescan status = %d, want 200 (body=%s)", allCode, allBody)
	}
	var allSummary model.RescanSummary
	if err := json.Unmarshal(allBody, &allSummary); err != nil {
		t.Fatalf("decode all rescan summary: %v", err)
	}
	if allSummary.Scanned != 2 || allSummary.Clean != 1 || allSummary.LateHits != 1 || len(allSummary.Incidents) != 1 ||
		allSummary.Incidents[0].Tenant != testTenantB {
		t.Fatalf("unexpected empty-body rescan summary: %+v", allSummary)
	}

	_, allIncBody, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/incidents", apiKey, "")
	var allIncResp api.IncidentsResponse
	if err := json.Unmarshal(allIncBody, &allIncResp); err != nil {
		t.Fatalf("decode all incidents: %v", err)
	}
	if allIncResp.Count != 2 || len(allIncResp.Incidents) != 2 {
		t.Fatalf("expected 2 total incidents after global rescan, got %+v", allIncResp)
	}
}

func TestHTTPDualEngineStatusAndScan(t *testing.T) {
	env := newAPITestEnv(t)
	_, eng2, multi := newDualEngineFixture(t)
	p := newTestPipeline(env, multi)

	srv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srv.Close()

	getStatus := func(wantCode int) api.StatusResponse {
		t.Helper()
		resp, err := srv.Client().Get(srv.URL + "/api/status")
		if err != nil {
			t.Fatalf("GET /api/status: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read /api/status body: %v", err)
		}
		if resp.StatusCode != wantCode {
			t.Fatalf("GET /api/status code = %d, want %d (body=%s)", resp.StatusCode, wantCode, raw)
		}
		var out api.StatusResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode /api/status: %v", err)
		}
		return out
	}

	// 1. Both engines healthy: 200 OK with populated 2-element engines[].
	stReady := getStatus(http.StatusOK)
	if !stReady.Ready || stReady.FreshnessLevel != engine.FreshnessOK {
		t.Fatalf("ready status = %+v, want Ready=true/ok", stReady)
	}
	wantEnginesReady := []api.EngineStatus{
		{
			Name:           engine.DefaultEngineName,
			Ready:          true,
			EngineVersion:  testEngineVersion,
			SigVersion:     testSigVersion,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         "clamd signatures fresh",
		},
		{
			Name:           dualEngine2Name,
			Ready:          true,
			EngineVersion:  dualEngine2Version,
			SigVersion:     dualEngine2SigVersion,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         dualEngine2DetailOK,
		},
	}
	if !reflect.DeepEqual(stReady.Engines, wantEnginesReady) {
		t.Fatalf("ready engines mismatch:\ngot:  %+v\nwant: %+v", stReady.Engines, wantEnginesReady)
	}

	// 2. Degrading Engine 2 to unreachable returns 503 with Engine 1 ready and Engine 2 not ready.
	eng2.SetStatus(engine.StatusInfo{
		Engine:         dualEngine2Name,
		Ready:          false,
		EngineVersion:  dualEngine2Version,
		SigVersion:     dualEngine2SigVersion,
		FreshnessLevel: engine.FreshnessUnreachable,
		Detail:         dualEngine2DetailDown,
	})
	stDown := getStatus(http.StatusServiceUnavailable)
	if stDown.Ready || stDown.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("degraded status = %+v, want Ready=false/unreachable", stDown)
	}
	if len(stDown.Engines) != 2 || !stDown.Engines[0].Ready || stDown.Engines[1].Ready ||
		stDown.Engines[1].FreshnessLevel != engine.FreshnessUnreachable || stDown.Engines[1].Detail != dualEngine2DetailDown {
		t.Fatalf("unexpected degraded engines[]: %+v", stDown.Engines)
	}

	// 3. Expired Engine 2 (>7d) returns 503 expired while Engine 1 stays ready.
	eng2.SetStatus(engine.StatusInfo{
		Engine:         dualEngine2Name,
		Ready:          true,
		EngineVersion:  dualEngine2Version,
		SigVersion:     dualEngine2SigVersion,
		SigTimestamp:   time.Now().UTC().Add(-eightDaysAge),
		SigAge:         eightDaysAge,
		FreshnessLevel: engine.FreshnessExpired,
		Detail:         dualEngine2DetailExp,
	})
	stExp := getStatus(http.StatusServiceUnavailable)
	if stExp.Ready || stExp.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("expired status = %+v, want Ready=false/expired", stExp)
	}
	if len(stExp.Engines) != 2 || !stExp.Engines[0].Ready || stExp.Engines[1].Ready ||
		stExp.Engines[1].FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("unexpected expired engines[]: %+v", stExp.Engines)
	}

	// 4. Restore Engine 2 readiness and verify REST /api/scan + /api/scan-path return matching 2-engine EngineVersions.
	eng2.SetStatus(engine.StatusInfo{
		Engine:         dualEngine2Name,
		Ready:          true,
		EngineVersion:  dualEngine2Version,
		SigVersion:     dualEngine2SigVersion,
		SigTimestamp:   time.Now().UTC().Add(-twoHoursAge),
		SigAge:         twoHoursAge,
		FreshnessLevel: engine.FreshnessOK,
		Detail:         dualEngine2DetailOK,
	})
	if stRestored := getStatus(http.StatusOK); !stRestored.Ready {
		t.Fatalf("restored status not ready: %+v", stRestored)
	}

	cleanHTML := makeHTMLDoc("Dual Clean")
	threatHTML := makeHTMLDoc("Dual Threat " + dualEngine2DetectToken)
	stagedDir := filepath.Join(env.stagingRoot, "dual")
	if err := os.MkdirAll(stagedDir, testDirPerm); err != nil {
		t.Fatalf("mkdir dual staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "clean.html"), cleanHTML, testFilePerm); err != nil {
		t.Fatalf("write dual clean.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "threat.html"), threatHTML, testFilePerm); err != nil {
		t.Fatalf("write dual threat.html: %v", err)
	}

	scanUpload := func(filename string, content []byte) model.ScanResult {
		t.Helper()
		req := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantA, "file", filename, content)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST /api/scan %s: %v", filename, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/scan %s status = %d, want 200", filename, resp.StatusCode)
		}
		var out model.ScanResult
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode /api/scan %s: %v", filename, err)
		}
		return out
	}

	scanPath := func(relPath string) model.ScanResult {
		t.Helper()
		body, _ := json.Marshal(model.ScanRequest{Tenant: testTenantA, Path: relPath})
		resp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST /api/scan-path %s: %v", relPath, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/scan-path %s status = %d, want 200", relPath, resp.StatusCode)
		}
		var batch model.BatchResult
		if err := json.NewDecoder(resp.Body).Decode(&batch); err != nil {
			t.Fatalf("decode /api/scan-path %s: %v", relPath, err)
		}
		if len(batch.Results) != 1 {
			t.Fatalf("POST /api/scan-path %s results len = %d, want 1", relPath, len(batch.Results))
		}
		return batch.Results[0]
	}

	uploadClean := scanUpload("clean.html", cleanHTML)
	pathClean := scanPath(filepath.Join("dual", "clean.html"))
	wantCleanVersions := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: dualEngine2Name, Version: dualEngine2Version, Verdict: model.VerdictClean},
	}
	if uploadClean.Verdict != model.VerdictClean || pathClean.Verdict != model.VerdictClean {
		t.Fatalf("dual clean verdicts upload=%s path=%s, want CLEAN", uploadClean.Verdict, pathClean.Verdict)
	}
	if !reflect.DeepEqual(uploadClean.EngineVersions, wantCleanVersions) || !reflect.DeepEqual(pathClean.EngineVersions, wantCleanVersions) {
		t.Fatalf("dual clean EngineVersions mismatch: upload=%+v path=%+v want=%+v", uploadClean.EngineVersions, pathClean.EngineVersions, wantCleanVersions)
	}

	uploadThreat := scanUpload("threat.html", threatHTML)
	pathThreat := scanPath(filepath.Join("dual", "threat.html"))
	wantThreatVersions := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: dualEngine2Name, Version: dualEngine2Version, Verdict: model.VerdictInfected},
	}
	if uploadThreat.Verdict != model.VerdictInfected || uploadThreat.Reason != model.ReasonMalware || uploadThreat.ThreatRule != dualEngine2ThreatRule {
		t.Fatalf("dual threat upload = %+v, want INFECTED/malware/%s", uploadThreat, dualEngine2ThreatRule)
	}
	if pathThreat.Verdict != model.VerdictInfected || pathThreat.Reason != model.ReasonMalware || pathThreat.ThreatRule != dualEngine2ThreatRule {
		t.Fatalf("dual threat path = %+v, want INFECTED/malware/%s", pathThreat, dualEngine2ThreatRule)
	}
	if !reflect.DeepEqual(uploadThreat.EngineVersions, wantThreatVersions) || !reflect.DeepEqual(pathThreat.EngineVersions, wantThreatVersions) {
		t.Fatalf("dual threat EngineVersions mismatch: upload=%+v path=%+v want=%+v", uploadThreat.EngineVersions, pathThreat.EngineVersions, wantThreatVersions)
	}
}

type auditOnlyStubStore struct{}

func (auditOnlyStubStore) Record(context.Context, model.AuditRecord) error { return nil }
func (auditOnlyStubStore) ListRecent(context.Context, int, string) ([]model.AuditRecord, error) {
	return nil, nil
}
func (auditOnlyStubStore) Close() error { return nil }

func seedSandboxJobsForAPITest(t *testing.T, s store.SandboxStore) map[string]model.SandboxJob {
	t.Helper()
	ctx := context.Background()
	baseTime := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

	mustEnqueue := func(job model.SandboxJob) {
		t.Helper()
		if err := s.EnqueueSandboxJob(ctx, job); err != nil {
			t.Fatalf("EnqueueSandboxJob(%s): %v", job.JobID, err)
		}
	}
	mustClaim := func(wantID string, ts time.Time) {
		t.Helper()
		claimed, err := s.ClaimNextSandboxJob(ctx, ts)
		if err != nil {
			t.Fatalf("ClaimNextSandboxJob(%s): %v", wantID, err)
		}
		if claimed == nil || claimed.JobID != wantID {
			t.Fatalf("ClaimNextSandboxJob got %+v, want %s", claimed, wantID)
		}
	}
	mustComplete := func(job model.SandboxJob) {
		t.Helper()
		if err := s.CompleteSandboxJob(ctx, job); err != nil {
			t.Fatalf("CompleteSandboxJob(%s): %v", job.JobID, err)
		}
	}

	mustEnqueue(model.SandboxJob{
		JobID:          "sbx-alpha-clean",
		ScanID:         "scan-alpha-1",
		Tenant:         testTenantA,
		InputName:      "report.pdf",
		FileType:       model.FileTypePDF,
		QuarantineRef:  "quarantine/tenant-alpha/scan-alpha-1",
		OriginalSHA256: strings.Repeat("a", 64),
		Status:         model.SandboxJobStatusPending,
		Verdict:        model.VerdictSuspect,
		Detail:         "queued for sandbox",
		CreatedAt:      baseTime.Format(time.RFC3339Nano),
		UpdatedAt:      baseTime.Format(time.RFC3339Nano),
	})
	mustClaim("sbx-alpha-clean", baseTime.Add(5*time.Second))
	mustComplete(model.SandboxJob{
		JobID:           "sbx-alpha-clean",
		Status:          model.SandboxJobStatusClean,
		Verdict:         model.VerdictClean,
		Reason:          model.ReasonNone,
		StorageRef:      "scans/tenant-alpha/scan-alpha-1/report.pdf",
		DeliveredSHA256: strings.Repeat("b", 64),
		Detail:          "cleared by sandbox",
		UpdatedAt:       baseTime.Add(10 * time.Second).Format(time.RFC3339Nano),
		CompletedAt:     baseTime.Add(10 * time.Second).Format(time.RFC3339Nano),
	})

	t2 := baseTime.Add(time.Minute)
	mustEnqueue(model.SandboxJob{
		JobID:          "sbx-beta-malicious",
		ScanID:         "scan-beta-1",
		Tenant:         testTenantB,
		InputName:      "invoice.docx",
		FileType:       model.FileTypeDOCX,
		QuarantineRef:  "quarantine/tenant-beta/scan-beta-1",
		OriginalSHA256: strings.Repeat("c", 64),
		Status:         model.SandboxJobStatusPending,
		Verdict:        model.VerdictSuspect,
		Detail:         "queued for sandbox",
		CreatedAt:      t2.Format(time.RFC3339Nano),
		UpdatedAt:      t2.Format(time.RFC3339Nano),
	})
	mustClaim("sbx-beta-malicious", t2.Add(5*time.Second))
	mustComplete(model.SandboxJob{
		JobID:       "sbx-beta-malicious",
		Status:      model.SandboxJobStatusMalicious,
		Verdict:     model.VerdictInfected,
		Reason:      model.ReasonMalware,
		ThreatRule:  "Sandbox.Behavior.Dropper",
		Detail:      "spawned child process",
		UpdatedAt:   t2.Add(15 * time.Second).Format(time.RFC3339Nano),
		CompletedAt: t2.Add(15 * time.Second).Format(time.RFC3339Nano),
	})

	t3 := baseTime.Add(2 * time.Minute)
	mustEnqueue(model.SandboxJob{
		JobID:          "sbx-beta-running",
		ScanID:         "scan-beta-2",
		Tenant:         testTenantB,
		InputName:      "macro.docx",
		FileType:       model.FileTypeDOCX,
		QuarantineRef:  "quarantine/tenant-beta/scan-beta-2",
		OriginalSHA256: strings.Repeat("d", 64),
		Status:         model.SandboxJobStatusPending,
		Verdict:        model.VerdictSuspect,
		Detail:         "queued for sandbox",
		CreatedAt:      t3.Format(time.RFC3339Nano),
		UpdatedAt:      t3.Format(time.RFC3339Nano),
	})
	mustClaim("sbx-beta-running", t3.Add(5*time.Second))

	t4 := baseTime.Add(3 * time.Minute)
	mustEnqueue(model.SandboxJob{
		JobID:          "sbx-alpha-pending",
		ScanID:         "scan-alpha-2",
		Tenant:         testTenantA,
		InputName:      "pending.pdf",
		FileType:       model.FileTypePDF,
		QuarantineRef:  "quarantine/tenant-alpha/scan-alpha-2",
		OriginalSHA256: strings.Repeat("e", 64),
		Status:         model.SandboxJobStatusPending,
		Verdict:        model.VerdictSuspect,
		Detail:         "queued for sandbox",
		CreatedAt:      t4.Format(time.RFC3339Nano),
		UpdatedAt:      t4.Format(time.RFC3339Nano),
	})

	all, err := s.ListSandboxJobs(ctx, 10, "", "")
	if err != nil {
		t.Fatalf("ListSandboxJobs seed verify: %v", err)
	}
	byID := make(map[string]model.SandboxJob, len(all))
	for _, j := range all {
		byID[j.JobID] = j
	}
	return byID
}

func TestHTTPSandboxEndpointsAndGuard(t *testing.T) {
	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	apiKey := randomToken(t)
	authCfg := api.AuthConfig{BindAddr: "0.0.0.0:8443", APIKey: apiKey}

	srv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, authCfg, nil))
	defer srv.Close()

	// 1. Empty store returns 200 with non-nil [] jobs array and count 0.
	code, emptyRaw, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/sandbox/jobs", apiKey, "")
	if code != http.StatusOK {
		t.Fatalf("empty GET /api/sandbox/jobs status = %d, want 200 (body=%s)", code, emptyRaw)
	}
	if !bytes.Contains(emptyRaw, []byte(`"jobs":[]`)) {
		t.Fatalf("expected non-nil empty jobs array, got %s", emptyRaw)
	}

	// 2. Seed jobs across tenants/statuses and verify filtered list + individual get.
	seeded := seedSandboxJobsForAPITest(t, env.audit)

	listCode, listRaw, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/sandbox/jobs?tenant="+testTenantA+"&status=clean&limit=5", apiKey, "")
	if listCode != http.StatusOK {
		t.Fatalf("filtered GET /api/sandbox/jobs status = %d, want 200 (body=%s)", listCode, listRaw)
	}
	var listResp api.SandboxJobsResponse
	if err := json.Unmarshal(listRaw, &listResp); err != nil {
		t.Fatalf("decode filtered sandbox jobs: %v", err)
	}
	if listResp.Count != 1 || len(listResp.Jobs) != 1 || !reflect.DeepEqual(listResp.Jobs[0], seeded["sbx-alpha-clean"]) {
		t.Fatalf("filtered sandbox jobs mismatch: got=%+v want=%+v", listResp, seeded["sbx-alpha-clean"])
	}

	getCode, getRaw, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/api/sandbox/jobs/sbx-beta-malicious", apiKey, "")
	if getCode != http.StatusOK {
		t.Fatalf("GET /api/sandbox/jobs/{id} status = %d, want 200 (body=%s)", getCode, getRaw)
	}
	var gotJob model.SandboxJob
	if err := json.Unmarshal(getRaw, &gotJob); err != nil {
		t.Fatalf("decode sandbox job: %v", err)
	}
	if !reflect.DeepEqual(gotJob, seeded["sbx-beta-malicious"]) {
		t.Fatalf("GET sandbox job mismatch:\ngot:  %+v\nwant: %+v", gotJob, seeded["sbx-beta-malicious"])
	}

	// 3. Raw path traversal under /api/sandbox/jobs/ fails closed pre-mux with 400 (no 301 redirect).
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	traversalPaths := []string{
		"/api/sandbox/jobs/..",
		"/api/sandbox/jobs/discard/../sbx-alpha-clean",
		"/api/sandbox/jobs/%2e%2e",
		"/api/sandbox/jobs/sbx%2falpha",
		"/api/sandbox/jobs/..%5csbx-alpha-clean",
		"/foo/../api/sandbox/jobs/sbx-alpha-clean",
	}
	for _, tp := range traversalPaths {
		req, err := http.NewRequest(http.MethodGet, srv.URL+tp, nil)
		if err != nil {
			t.Fatalf("NewRequest %s: %v", tp, err)
		}
		req.Header.Set(api.HeaderAuthorization, "Bearer "+apiKey)
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s: %v", tp, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400 (body=%s)", tp, resp.StatusCode, raw)
		}
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildRawTestPDF(objects []string) []byte {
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

func makeRawTestCleanPDF() []byte {
	return buildRawTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
	})
}

func makeRawTestActiveJSPDF() []byte {
	return buildRawTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /Type /Action /S /JavaScript /JS (app.alert('x')) >>",
	})
}

func makeRawTestPNGWithTrailing(t *testing.T, trailing []byte) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := 0; y < 4; y++ {
		for x := 0; x < 4; x++ {
			img.Set(x, y, color.RGBA{R: 20, G: 80, B: 160, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	buf.Write(trailing)
	return buf.Bytes()
}

func postRawScan(t *testing.T, client *http.Client, url string, body []byte, headers map[string]string) (int, []byte, api.RawScanResponse) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(http.MethodPost, url, r)
	if err != nil {
		t.Fatalf("NewRequest POST %s: %v", url, err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll POST %s: %v", url, err)
	}
	var decoded api.RawScanResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode RawScanResponse (%s): %v", raw, err)
		}
	}
	return resp.StatusCode, raw, decoded
}

func TestHTTPRawV1Endpoints(t *testing.T) {
	const (
		suspectToken = "SUSPECT-HEURISTIC-TOKEN"
		suspectRule  = "Heuristic.Suspicious.Payload"
	)

	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	eng.detectToken = []byte(suspectToken)
	eng.detectVerdict = model.VerdictSuspect
	eng.threatRule = suspectRule

	pRefuse := newTestPipeline(env, eng)
	srvRefuse := httptest.NewServer(api.NewHTTPHandler(pRefuse, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srvRefuse.Close()

	// 1. Clean HTML with X-Filename and X-Tenant returns "clean", omits "threat", persists audit, and is downloadable.
	htmlBytes := makeHTMLDoc("Raw Scan")
	code, rawJSON, cleanRes := postRawScan(t, srvRefuse.Client(), srvRefuse.URL+"/v1/scan", htmlBytes, map[string]string{
		"X-Filename": `C:\Uploads\docs\report.html`,
		"X-Tenant":   testTenantA,
	})
	if code != http.StatusOK {
		t.Fatalf("clean POST /v1/scan status = %d, want 200 (body=%s)", code, rawJSON)
	}
	if cleanRes.Result != "clean" || cleanRes.Reason != model.ReasonNone || cleanRes.Detail != "" || cleanRes.Threat != "" || cleanRes.ScanID == "" || cleanRes.StorageRef == "" || cleanRes.SHA256 != sha256HexBytes(htmlBytes) {
		t.Fatalf("unexpected clean RawScanResponse: %+v", cleanRes)
	}
	if bytes.Contains(rawJSON, []byte(`"threat"`)) || bytes.Contains(rawJSON, []byte(`"reason"`)) || bytes.Contains(rawJSON, []byte(`"detail"`)) {
		t.Fatalf("clean response must omit threat, reason, and detail fields, got %s", rawJSON)
	}

	dlResp, err := srvRefuse.Client().Get(srvRefuse.URL + "/api/clean/" + cleanRes.StorageRef)
	if err != nil {
		t.Fatalf("GET /api/clean/%s: %v", cleanRes.StorageRef, err)
	}
	dlBody, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBody, htmlBytes) {
		t.Fatalf("clean download status=%d mismatch len=%d", dlResp.StatusCode, len(dlBody))
	}

	// 2. Omitted headers and dot-only X-Filename default to tenant="default" and filename="upload".
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{name: "no_headers", headers: nil},
		{name: "dotdot_filename", headers: map[string]string{"X-Filename": "..", "X-Tenant": "  "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mdBytes := makeMarkdownDoc("Default " + tc.name)
			c, _, res := postRawScan(t, srvRefuse.Client(), srvRefuse.URL+"/v1/scan", mdBytes, tc.headers)
			if c != http.StatusOK || res.Result != "clean" || res.StorageRef == "" {
				t.Fatalf("%s POST /v1/scan = (%d, %+v)", tc.name, c, res)
			}
			recs, err := env.audit.ListRecent(context.Background(), 1, "default")
			if err != nil || len(recs) == 0 {
				t.Fatalf("ListRecent default tenant failed: recs=%+v err=%v", recs, err)
			}
			if recs[0].ScanID != res.ScanID || recs[0].InputName != "upload" || recs[0].Tenant != "default" {
				t.Fatalf("unexpected default audit record: %+v", recs[0])
			}
		})
	}

	// 3. Clean PDF and PNG sanitization in Area 5 CDR mode.
	envCDR := newAPITestEnv(t)
	pCDR := scanner.NewPipeline(newReadyStubEngine(), envCDR.audit, envCDR.objects, scanner.Config{
		StagingRoot: envCDR.stagingRoot,
		TempDir:     envCDR.tempDir,
		AreaMode:    scanner.AreaModeArea5CDR,
	})
	srvCDR := httptest.NewServer(api.NewHTTPHandler(pCDR, envCDR.audit, envCDR.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srvCDR.Close()

	cleanPDF := makeRawTestCleanPDF()
	c, _, pdfRes := postRawScan(t, srvCDR.Client(), srvCDR.URL+"/v1/scan", cleanPDF, map[string]string{
		"X-Filename": "clean.pdf",
		"X-Tenant":   testTenantA,
	})
	if c != http.StatusOK || pdfRes.Result != "clean" || pdfRes.StorageRef == "" || pdfRes.SHA256 != sha256HexBytes(cleanPDF) {
		t.Fatalf("clean PDF CDR = (%d, %+v)", c, pdfRes)
	}

	activePDF := makeRawTestActiveJSPDF()
	c, _, cdrPDFRes := postRawScan(t, srvCDR.Client(), srvCDR.URL+"/v1/scan", activePDF, map[string]string{
		"X-Filename": "active.pdf",
		"X-Tenant":   testTenantA,
	})
	if c != http.StatusOK || cdrPDFRes.Result != "clean" || cdrPDFRes.StorageRef == "" || cdrPDFRes.SHA256 == "" || cdrPDFRes.SHA256 == sha256HexBytes(activePDF) {
		t.Fatalf("active PDF in CDR mode should rebuild clean with new SHA256, got (%d, %+v)", c, cdrPDFRes)
	}

	dirtyPNG := makeRawTestPNGWithTrailing(t, []byte("trailing-metadata-payload"))
	c, _, pngRes := postRawScan(t, srvCDR.Client(), srvCDR.URL+"/v1/scan", dirtyPNG, map[string]string{
		"X-Filename": "photo.png",
		"X-Tenant":   testTenantA,
	})
	if c != http.StatusOK || pngRes.Result != "clean" || pngRes.StorageRef == "" || pngRes.SHA256 == "" || pngRes.SHA256 == sha256HexBytes(dirtyPNG) {
		t.Fatalf("PNG sanitization should rebuild clean with new SHA256, got (%d, %+v)", c, pngRes)
	}

	// 4. Non-clean dispositions must never emit "clean" or non-empty "storage_ref".
	oversizeBytes := make([]byte, intake.MaxFileSize+1)
	copy(oversizeBytes, []byte("<!doctype html><html><body>"))
	for i := len("<!doctype html><html><body>"); i < len(oversizeBytes); i++ {
		oversizeBytes[i] = 'a'
	}

	nonCleanCases := []struct {
		name       string
		filename   string
		payload    []byte
		wantResult string
		wantReason model.Reason
		wantThreat string
	}{
		{
			name:       "infected_eicar",
			filename:   "eicar.html",
			payload:    []byte("<!doctype html><html><body>EICAR-TEST-SIGNATURE</body></html>"),
			wantResult: "infected",
			wantReason: model.ReasonMalware,
			wantThreat: "Win.Test.EICAR_HDB-1",
		},
		{
			name:       "blocked_active_pdf",
			filename:   "active.pdf",
			payload:    activePDF,
			wantResult: "blocked",
			wantReason: model.ReasonActiveContent,
		},
		{
			name:       "blocked_wrong_type",
			filename:   "script.exe",
			payload:    []byte("MZ\x90\x00\x03\x00\x00\x00plain-executable"),
			wantResult: "blocked",
			wantReason: model.ReasonWrongType,
		},
		{
			name:       "blocked_zero_byte",
			filename:   "empty.pdf",
			payload:    []byte{},
			wantResult: "blocked",
			wantReason: model.ReasonWrongType,
		},
		{
			name:       "blocked_oversize",
			filename:   "huge.html",
			payload:    oversizeBytes,
			wantResult: "blocked",
			wantReason: model.ReasonOversize,
		},
		{
			name:       "suspect_heuristic",
			filename:   "suspect.html",
			payload:    []byte("<!doctype html><html><body>" + suspectToken + "</body></html>"),
			wantResult: "suspect",
			wantThreat: suspectRule,
		},
	}

	for _, tc := range nonCleanCases {
		t.Run(tc.name, func(t *testing.T) {
			statusCode, bodyBytes, res := postRawScan(t, srvRefuse.Client(), srvRefuse.URL+"/v1/scan", tc.payload, map[string]string{
				"X-Filename": tc.filename,
				"X-Tenant":   testTenantB,
			})
			if statusCode != http.StatusOK {
				t.Fatalf("%s status = %d, want 200 (body=%s)", tc.name, statusCode, bodyBytes)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("%s result = %q, want %q (body=%s)", tc.name, res.Result, tc.wantResult, bodyBytes)
			}
			if tc.wantReason != model.ReasonNone && res.Reason != tc.wantReason {
				t.Fatalf("%s reason = %q, want %q (body=%s)", tc.name, res.Reason, tc.wantReason, bodyBytes)
			}
			if res.Detail == "" && tc.wantReason != model.ReasonNone && tc.wantReason != model.ReasonMalware {
				t.Fatalf("%s expected non-empty detail, got %s", tc.name, bodyBytes)
			}
			if res.Threat == "" || (tc.wantThreat != "" && res.Threat != tc.wantThreat) {
				t.Fatalf("%s threat = %q, want non-empty (%q)", tc.name, res.Threat, tc.wantThreat)
			}
			if res.StorageRef != "" || res.SHA256 != "" || bytes.Contains(bodyBytes, []byte(`"storage_ref"`)) {
				t.Fatalf("%s must omit storage_ref and sha256, got %s", tc.name, bodyBytes)
			}
			if res.ScanID == "" {
				t.Fatalf("%s expected non-empty scan_id", tc.name)
			}
		})
	}

	// 5. Stale signatures (>7d) fail closed with result="error", empty storage_ref.
	eng.SetStatus(engine.StatusInfo{
		Ready:          false,
		EngineVersion:  testEngineVersion,
		SigVersion:     testSigVersion,
		SigTimestamp:   time.Now().UTC().Add(-eightDaysAge),
		SigAge:         eightDaysAge,
		FreshnessLevel: engine.FreshnessExpired,
		Detail:         "clamd signatures expired",
	})
	errCode, errRaw, errRes := postRawScan(t, srvRefuse.Client(), srvRefuse.URL+"/v1/scan", htmlBytes, map[string]string{
		"X-Filename": "stale.html",
		"X-Tenant":   testTenantB,
	})
	if errCode != http.StatusOK {
		t.Fatalf("stale scan HTTP status = %d, want 200", errCode)
	}
	if errRes.Result != "error" || errRes.Reason != model.ReasonStaleSignatures || errRes.Detail == "" || errRes.Threat == "" || errRes.StorageRef != "" || bytes.Contains(errRaw, []byte(`"storage_ref"`)) {
		t.Fatalf("stale scan must fail closed as error with reason stale_signatures and without storage_ref, got %s", errRaw)
	}
}

func TestHTTPRawV1Health(t *testing.T) {
	env := newAPITestEnv(t)
	now := time.Now().UTC()
	sigTime := now.Add(-twoHoursAge).Truncate(time.Second)
	sockPath := startFakeClamd(t, sigTime)

	currentNow := now
	clamd := engine.NewClamdClient(sockPath, engine.WithClock(func() time.Time { return currentNow }))
	p := newTestPipeline(env, clamd)
	srv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srv.Close()

	// 1. Ready engine returns 200 {"status":"ok","signatures_updated":"...Z"} and omits detail.
	resp, err := srv.Client().Get(srv.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health ready: %v", err)
	}
	rawReady, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ready /v1/health status = %d, want 200 (body=%s)", resp.StatusCode, rawReady)
	}
	if bytes.Contains(rawReady, []byte(`"detail"`)) {
		t.Fatalf("ready /v1/health must omit detail, got %s", rawReady)
	}
	var hReady api.RawHealthResponse
	if err := json.Unmarshal(rawReady, &hReady); err != nil {
		t.Fatalf("decode ready /v1/health: %v", err)
	}
	if hReady.Status != "ok" || !strings.HasSuffix(hReady.SignaturesUpdated, "Z") {
		t.Fatalf("unexpected ready /v1/health payload: %+v", hReady)
	}
	if _, err := time.Parse(time.RFC3339, hReady.SignaturesUpdated); err != nil {
		t.Fatalf("signatures_updated %q not valid RFC3339: %v", hReady.SignaturesUpdated, err)
	}

	// 2. Ready engine with zero SigTimestamp falls back to valid UTC RFC3339 timestamp.
	zeroTSStub := &stubEngine{
		statusInfo: engine.StatusInfo{
			Ready:          true,
			EngineVersion:  testEngineVersion,
			SigVersion:     testSigVersion,
			FreshnessLevel: engine.FreshnessOK,
		},
	}
	zeroTSSrv := httptest.NewServer(api.NewHTTPHandler(newTestPipeline(env, zeroTSStub), env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer zeroTSSrv.Close()
	zResp, err := zeroTSSrv.Client().Get(zeroTSSrv.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health zero-ts: %v", err)
	}
	var hz api.RawHealthResponse
	_ = json.NewDecoder(zResp.Body).Decode(&hz)
	_ = zResp.Body.Close()
	if zResp.StatusCode != http.StatusOK || hz.Status != "ok" || !strings.HasSuffix(hz.SignaturesUpdated, "Z") {
		t.Fatalf("unexpected zero-ts /v1/health: code=%d body=%+v", zResp.StatusCode, hz)
	}
	if _, err := time.Parse(time.RFC3339, hz.SignaturesUpdated); err != nil {
		t.Fatalf("zero-ts signatures_updated %q not valid RFC3339: %v", hz.SignaturesUpdated, err)
	}

	// 3. Stale signatures (>7d) return 503 unhealthy with signatures_updated and detail.
	currentNow = sigTime.Add(eightDaysAge)
	staleResp, err := srv.Client().Get(srv.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health stale: %v", err)
	}
	var hStale api.RawHealthResponse
	_ = json.NewDecoder(staleResp.Body).Decode(&hStale)
	_ = staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusServiceUnavailable || hStale.Status != "unhealthy" || hStale.Detail == "" || hStale.SignaturesUpdated == "" {
		t.Fatalf("unexpected stale /v1/health: code=%d body=%+v", staleResp.StatusCode, hStale)
	}

	// 4. Unreachable engine returns 503 unhealthy.
	downClient := engine.NewClamdClient(filepath.Join(t.TempDir(), "missing.sock"))
	downSrv := httptest.NewServer(api.NewHTTPHandler(newTestPipeline(env, downClient), env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer downSrv.Close()
	downResp, err := downSrv.Client().Get(downSrv.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health down: %v", err)
	}
	var hDown api.RawHealthResponse
	_ = json.NewDecoder(downResp.Body).Decode(&hDown)
	_ = downResp.Body.Close()
	if downResp.StatusCode != http.StatusServiceUnavailable || hDown.Status != "unhealthy" || hDown.Detail == "" {
		t.Fatalf("unexpected down /v1/health: code=%d body=%+v", downResp.StatusCode, hDown)
	}

	// 5. Nil pipeline returns 503 unhealthy.
	nilSrv := httptest.NewServer(api.NewHTTPHandler(nil, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer nilSrv.Close()
	nilResp, err := nilSrv.Client().Get(nilSrv.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health nil pipeline: %v", err)
	}
	var hNil api.RawHealthResponse
	_ = json.NewDecoder(nilResp.Body).Decode(&hNil)
	_ = nilResp.Body.Close()
	if nilResp.StatusCode != http.StatusServiceUnavailable || hNil.Status != "unhealthy" || hNil.Detail == "" {
		t.Fatalf("unexpected nil-pipeline /v1/health: code=%d body=%+v", nilResp.StatusCode, hNil)
	}
}

func TestHTTPRawV1AuthAndErrors(t *testing.T) {
	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	apiKey := randomToken(t)
	handler := api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{
		BindAddr: "0.0.0.0:8443",
		APIKey:   apiKey,
	}, nil)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// 1. Valid bearer token baseline succeeds on both /v1/health and /v1/scan (false-pass discriminator).
	okHealthCode, _, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodGet, srv.URL+"/v1/health", apiKey, "")
	if okHealthCode != http.StatusOK {
		t.Fatalf("authorized GET /v1/health = %d, want 200", okHealthCode)
	}
	okScanCode, _, okScanRes := postRawScan(t, srv.Client(), srv.URL+"/v1/scan", makeHTMLDoc("Auth OK"), map[string]string{
		api.HeaderAuthorization: "Bearer " + apiKey,
		"X-Filename":            "auth.html",
		"X-Tenant":              testTenantA,
	})
	if okScanCode != http.StatusOK || okScanRes.Result != "clean" {
		t.Fatalf("authorized POST /v1/scan = (%d, %+v), want 200 clean", okScanCode, okScanRes)
	}

	// 2. Bearer auth failures (401 with WWW-Authenticate) and wrong methods (405 with Allow).
	for _, tc := range []struct {
		name      string
		method    string
		path      string
		token     string
		wantCode  int
		wantAllow string
	}{
		{name: "scan_missing_auth", method: http.MethodPost, path: "/v1/scan", token: "", wantCode: http.StatusUnauthorized},
		{name: "scan_wrong_auth", method: http.MethodPost, path: "/v1/scan", token: randomToken(t), wantCode: http.StatusUnauthorized},
		{name: "health_missing_auth", method: http.MethodGet, path: "/v1/health", token: "", wantCode: http.StatusUnauthorized},
		{name: "health_wrong_auth", method: http.MethodGet, path: "/v1/health", token: randomToken(t), wantCode: http.StatusUnauthorized},
		{name: "scan_wrong_method", method: http.MethodGet, path: "/v1/scan", token: apiKey, wantCode: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
		{name: "health_wrong_method", method: http.MethodPost, path: "/v1/health", token: apiKey, wantCode: http.StatusMethodNotAllowed, wantAllow: http.MethodGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, hdr := doAuthHTTPRequest(t, srv.Client(), tc.method, srv.URL+tc.path, tc.token, "")
			if code != tc.wantCode {
				t.Fatalf("%s status = %d, want %d", tc.name, code, tc.wantCode)
			}
			if tc.wantCode == http.StatusUnauthorized && hdr.Get("WWW-Authenticate") == "" {
				t.Fatalf("%s missing WWW-Authenticate header", tc.name)
			}
			if tc.wantAllow != "" && hdr.Get("Allow") != tc.wantAllow {
				t.Fatalf("%s Allow header = %q, want %q", tc.name, hdr.Get("Allow"), tc.wantAllow)
			}
		})
	}

	// 3. Input validation errors return 400 and do not create audit records.
	beforeRecs, err := env.audit.ListRecent(context.Background(), 100, "")
	if err != nil {
		t.Fatalf("ListRecent before validation checks: %v", err)
	}

	badInputCases := []struct {
		name        string
		contentType string
		tenant      string
		filename    string
		body        io.Reader
	}{
		{
			name:        "multipart_rejected",
			contentType: "multipart/form-data; boundary=----boundary123",
			tenant:      testTenantA,
			filename:    "doc.html",
			body:        bytes.NewReader(makeHTMLDoc("Multipart")),
		},
		{
			name:        "bad_tenant_traversal",
			contentType: "application/octet-stream",
			tenant:      "../evil",
			filename:    "doc.html",
			body:        bytes.NewReader(makeHTMLDoc("BadTenant")),
		},
		{
			name:        "bad_tenant_slash",
			contentType: "application/octet-stream",
			tenant:      "bad/tenant",
			filename:    "doc.html",
			body:        bytes.NewReader(makeHTMLDoc("BadTenantSlash")),
		},
		{
			name:        "bad_filename_nul",
			contentType: "application/octet-stream",
			tenant:      testTenantA,
			filename:    "bad\x00name.html",
			body:        bytes.NewReader(makeHTMLDoc("BadFileNul")),
		},
		{
			name:        "bad_filename_ctrl",
			contentType: "application/octet-stream",
			tenant:      testTenantA,
			filename:    "bad\nname.html",
			body:        bytes.NewReader(makeHTMLDoc("BadFileCtrl")),
		},
		{
			name:        "bad_filename_del",
			contentType: "application/octet-stream",
			tenant:      testTenantA,
			filename:    "bad\x7fname.html",
			body:        bytes.NewReader(makeHTMLDoc("BadFileDel")),
		},
	}

	for _, tc := range badInputCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/scan", tc.body)
			req.Header.Set(api.HeaderAuthorization, "Bearer "+apiKey)
			req.Header.Set("Content-Type", tc.contentType)
			req.Header.Set("X-Tenant", tc.tenant)
			req.Header.Set("X-Filename", tc.filename)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	afterRecs, err := env.audit.ListRecent(context.Background(), 100, "")
	if err != nil {
		t.Fatalf("ListRecent after validation checks: %v", err)
	}
	if len(afterRecs) != len(beforeRecs) {
		t.Fatalf("400 validation errors must not persist audit records: before=%d after=%d", len(beforeRecs), len(afterRecs))
	}

	// 4. Nil pipeline on POST /v1/scan fails closed with 503.
	nilHandler := api.NewHTTPHandler(nil, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil)
	nilRec := httptest.NewRecorder()
	nilHandler.ServeHTTP(nilRec, httptest.NewRequest(http.MethodPost, "/v1/scan", bytes.NewReader(makeHTMLDoc("NilPipeline"))))
	if nilRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil pipeline POST /v1/scan status = %d, want 503 (body=%s)", nilRec.Code, nilRec.Body.String())
	}
}

type emptyStorageRefObjectStore struct {
	store.ObjectStore
}

func (s emptyStorageRefObjectStore) PutClean(context.Context, string, []byte, store.CleanMeta) (string, error) {
	return "", nil
}

func assertNoFilesInDir(t *testing.T, dir string) {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if !d.IsDir() {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	if len(found) > 0 {
		t.Fatalf("expected zero files under %s, found %v", dir, found)
	}
}

func assertExactJSONKeys(t *testing.T, raw []byte, wantKeys ...string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal raw JSON (%s): %v", raw, err)
	}
	want := make(map[string]struct{}, len(wantKeys))
	for _, k := range wantKeys {
		want[k] = struct{}{}
		if _, ok := obj[k]; !ok {
			t.Fatalf("JSON missing expected key %q: %s", k, raw)
		}
	}
	for k := range obj {
		if _, ok := want[k]; !ok {
			t.Fatalf("JSON contains unexpected key %q: %s", k, raw)
		}
	}
	return obj
}

func TestHTTPZeroRetentionRawV1AndRetainedGuard(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	pZero := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
	})
	srvZero := httptest.NewServer(api.NewHTTPHandler(pZero, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srvZero.Close()

	// 1. Clean POST /v1/scan under ZeroRetention: true returns exact keys {result, scan_id, sha256}.
	cleanHTML := makeHTMLDoc("Zero Retention Raw")
	code, rawJSON, cleanRes := postRawScan(t, srvZero.Client(), srvZero.URL+"/v1/scan", cleanHTML, map[string]string{
		"X-Filename": "report.html",
		"X-Tenant":   testTenantA,
	})
	if code != http.StatusOK {
		t.Fatalf("zero-retention clean POST /v1/scan status = %d, want 200 (body=%s)", code, rawJSON)
	}
	assertExactJSONKeys(t, rawJSON, "result", "scan_id", "sha256")
	if cleanRes.Result != "clean" || cleanRes.ScanID == "" || cleanRes.SHA256 != sha256HexBytes(cleanHTML) {
		t.Fatalf("unexpected zero-retention clean RawScanResponse: %+v", cleanRes)
	}
	if cleanRes.StorageRef != "" || cleanRes.Reason != model.ReasonNone || cleanRes.Detail != "" || cleanRes.Threat != "" {
		t.Fatalf("zero-retention clean response must leave storage_ref/reason/detail/threat empty: %+v", cleanRes)
	}

	// 2. Non-clean POST /v1/scan under ZeroRetention: true emits {result, reason, detail, threat, scan_id}.
	nonCleanCases := []struct {
		name       string
		filename   string
		payload    []byte
		wantResult string
		wantReason model.Reason
		wantThreat string
	}{
		{
			name:       "blocked_active_pdf",
			filename:   "active.pdf",
			payload:    makeRawTestActiveJSPDF(),
			wantResult: "blocked",
			wantReason: model.ReasonActiveContent,
		},
		{
			name:       "infected_eicar",
			filename:   "eicar.html",
			payload:    []byte("<!doctype html><html><body>EICAR-TEST-SIGNATURE</body></html>"),
			wantResult: "infected",
			wantReason: model.ReasonMalware,
			wantThreat: "Win.Test.EICAR_HDB-1",
		},
	}
	for _, tc := range nonCleanCases {
		t.Run(tc.name, func(t *testing.T) {
			c, raw, res := postRawScan(t, srvZero.Client(), srvZero.URL+"/v1/scan", tc.payload, map[string]string{
				"X-Filename": tc.filename,
				"X-Tenant":   testTenantA,
			})
			if c != http.StatusOK {
				t.Fatalf("%s status = %d, want 200 (body=%s)", tc.name, c, raw)
			}
			assertExactJSONKeys(t, raw, "result", "reason", "detail", "threat", "scan_id")
			if res.Result != tc.wantResult || res.Reason != tc.wantReason || res.Detail == "" || res.Threat == "" || res.ScanID == "" {
				t.Fatalf("%s unexpected response: %+v (body=%s)", tc.name, res, raw)
			}
			if tc.wantThreat != "" && res.Threat != tc.wantThreat {
				t.Fatalf("%s threat = %q, want %q", tc.name, res.Threat, tc.wantThreat)
			}
		})
	}

	assertNoFilesInDir(t, env.cleanDir)
	assertNoFilesInDir(t, env.quarantineDir)
	assertNoFilesInDir(t, env.tempDir)

	// 3. Retained mode (ZeroRetention: false) still fails closed if StorageRef is empty.
	envRetained := newAPITestEnv(t)
	brokenObjects := emptyStorageRefObjectStore{ObjectStore: envRetained.objects}
	pBrokenRetained := scanner.NewPipeline(newReadyStubEngine(), envRetained.audit, brokenObjects, scanner.Config{
		StagingRoot:   envRetained.stagingRoot,
		TempDir:       envRetained.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: false,
	})
	srvBrokenRetained := httptest.NewServer(api.NewHTTPHandler(pBrokenRetained, envRetained.audit, brokenObjects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srvBrokenRetained.Close()

	retainedCode, retainedRaw, retainedRes := postRawScan(t, srvBrokenRetained.Client(), srvBrokenRetained.URL+"/v1/scan", cleanHTML, map[string]string{
		"X-Filename": "report.html",
		"X-Tenant":   testTenantA,
	})
	if retainedCode != http.StatusOK {
		t.Fatalf("retained missing storage_ref status = %d, want 200 (body=%s)", retainedCode, retainedRaw)
	}
	assertExactJSONKeys(t, retainedRaw, "result", "reason", "detail", "threat", "scan_id")
	if retainedRes.Result != "error" || retainedRes.Reason != model.ReasonScannerError || retainedRes.Detail != "clean disposition missing storage reference" || retainedRes.StorageRef != "" || retainedRes.SHA256 != "" {
		t.Fatalf("retained missing storage_ref must fail closed, got %+v (body=%s)", retainedRes, retainedRaw)
	}

	// False-pass discriminator: retained mode with working object store returns clean + storage_ref.
	pHealthyRetained := newTestPipeline(envRetained, newReadyStubEngine())
	srvHealthyRetained := httptest.NewServer(api.NewHTTPHandler(pHealthyRetained, envRetained.audit, envRetained.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srvHealthyRetained.Close()

	okCode, okRaw, okRes := postRawScan(t, srvHealthyRetained.Client(), srvHealthyRetained.URL+"/v1/scan", cleanHTML, map[string]string{
		"X-Filename": "report.html",
		"X-Tenant":   testTenantA,
	})
	if okCode != http.StatusOK || okRes.Result != "clean" || okRes.StorageRef == "" || okRes.SHA256 != sha256HexBytes(cleanHTML) {
		t.Fatalf("healthy retained POST /v1/scan = (%d, %+v, %s), want clean with storage_ref", okCode, okRes, okRaw)
	}
}

func TestHTTPZeroRetentionAPIEndpoints(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
	})
	srv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srv.Close()

	cleanBytes := makeHTMLDoc("Zero Retention Upload")
	blockedBytes := makeRawTestActiveJSPDF()
	infectedBytes := []byte("<!doctype html><html><body>EICAR-TEST-SIGNATURE</body></html>")

	// 1. POST /api/scan covers CLEAN, BLOCKED, INFECTED with original_sha256 and empty storage/quarantine/delivered fields.
	uploadCases := []struct {
		name        string
		filename    string
		payload     []byte
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{name: "clean", filename: "clean.html", payload: cleanBytes, wantVerdict: model.VerdictClean, wantReason: model.ReasonNone},
		{name: "blocked", filename: "active.pdf", payload: blockedBytes, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "infected", filename: "eicar.html", payload: infectedBytes, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
	}
	for _, tc := range uploadCases {
		t.Run("api_scan_"+tc.name, func(t *testing.T) {
			req := buildMultipartUploadRequest(t, srv.URL+"/api/scan", testTenantA, "file", tc.filename, tc.payload)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("POST /api/scan %s: %v", tc.name, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("POST /api/scan %s status = %d, want 200", tc.name, resp.StatusCode)
			}
			var res model.ScanResult
			if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
				t.Fatalf("decode /api/scan %s: %v", tc.name, err)
			}
			if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
				t.Fatalf("POST /api/scan %s verdict=%s reason=%s, want %s/%s", tc.name, res.Verdict, res.Reason, tc.wantVerdict, tc.wantReason)
			}
			if res.OriginalSHA256 != sha256HexBytes(tc.payload) {
				t.Fatalf("POST /api/scan %s original_sha256 = %q, want %q", tc.name, res.OriginalSHA256, sha256HexBytes(tc.payload))
			}
			if res.StorageRef != "" || res.QuarantineRef != "" || res.DeliveredSHA256 != "" {
				t.Fatalf("POST /api/scan %s must have empty storage_ref/quarantine_ref/delivered_sha256, got %+v", tc.name, res)
			}
		})
	}

	// 2. POST /api/scan-path covers CLEAN, BLOCKED, INFECTED in a staged batch.
	batchDir := filepath.Join(env.stagingRoot, "zr-batch")
	if err := os.MkdirAll(batchDir, testDirPerm); err != nil {
		t.Fatalf("mkdir batch dir: %v", err)
	}
	stagedFiles := map[string][]byte{
		"a-clean.html":    cleanBytes,
		"b-blocked.pdf":   blockedBytes,
		"c-infected.html": infectedBytes,
	}
	for name, content := range stagedFiles {
		if err := os.WriteFile(filepath.Join(batchDir, name), content, testFilePerm); err != nil {
			t.Fatalf("write staged %s: %v", name, err)
		}
	}

	pathBody, err := json.Marshal(model.ScanRequest{Tenant: testTenantA, Path: "zr-batch"})
	if err != nil {
		t.Fatalf("marshal scan-path req: %v", err)
	}
	pathResp, err := srv.Client().Post(srv.URL+"/api/scan-path", "application/json", bytes.NewReader(pathBody))
	if err != nil {
		t.Fatalf("POST /api/scan-path: %v", err)
	}
	defer func() { _ = pathResp.Body.Close() }()
	if pathResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/scan-path status = %d, want 200", pathResp.StatusCode)
	}
	var batch model.BatchResult
	if err := json.NewDecoder(pathResp.Body).Decode(&batch); err != nil {
		t.Fatalf("decode /api/scan-path: %v", err)
	}
	if batch.Total != 3 || batch.Clean != 1 || batch.Blocked != 1 || batch.Infected != 1 || len(batch.Results) != 3 {
		t.Fatalf("unexpected zero-retention batch result: %+v", batch)
	}
	for _, r := range batch.Results {
		wantBytes := stagedFiles[filepath.Base(r.InputName)]
		if r.OriginalSHA256 != sha256HexBytes(wantBytes) {
			t.Fatalf("scan-path %s original_sha256 = %q, want %q", r.InputName, r.OriginalSHA256, sha256HexBytes(wantBytes))
		}
		if r.StorageRef != "" || r.QuarantineRef != "" || r.DeliveredSHA256 != "" {
			t.Fatalf("scan-path %s must have empty storage_ref/quarantine_ref/delivered_sha256, got %+v", r.InputName, r)
		}
	}

	// 3. GET /api/scans records metadata for all 6 scans with empty storage/quarantine/delivered fields.
	scansResp, err := srv.Client().Get(srv.URL + "/api/scans?tenant=" + testTenantA + "&limit=20")
	if err != nil {
		t.Fatalf("GET /api/scans: %v", err)
	}
	defer func() { _ = scansResp.Body.Close() }()
	if scansResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/scans status = %d, want 200", scansResp.StatusCode)
	}
	var scansList api.ScansResponse
	if err := json.NewDecoder(scansResp.Body).Decode(&scansList); err != nil {
		t.Fatalf("decode /api/scans: %v", err)
	}
	if scansList.Count != 6 || len(scansList.Scans) != 6 {
		t.Fatalf("GET /api/scans count = %d (len=%d), want 6", scansList.Count, len(scansList.Scans))
	}
	for _, rec := range scansList.Scans {
		if rec.OriginalSHA256 == "" || rec.StorageRef != "" || rec.QuarantineRef != "" || rec.DeliveredSHA256 != "" {
			t.Fatalf("unexpected zero-retention audit record: %+v", rec)
		}
	}

	// 4. GET /api/clean/<ref> returns 404 on missing keys and 403 on path traversal.
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	missingResp, err := noRedirectClient.Get(srv.URL + "/api/clean/scans/" + testTenantA + "/nonexistent")
	if err != nil {
		t.Fatalf("GET /api/clean missing: %v", err)
	}
	_ = missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/clean missing status = %d, want 404", missingResp.StatusCode)
	}
	for _, tp := range []string{"/api/clean/..%5cquarantine%5citem", "/api/clean/scans/../../quarantine/item"} {
		travResp, err := noRedirectClient.Get(srv.URL + tp)
		if err != nil {
			t.Fatalf("GET %s: %v", tp, err)
		}
		_ = travResp.Body.Close()
		if travResp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403", tp, travResp.StatusCode)
		}
	}

	// 5. POST /api/rescan succeeds with 0 scanned objects.
	rescanResp, err := srv.Client().Post(srv.URL+"/api/rescan", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/rescan: %v", err)
	}
	defer func() { _ = rescanResp.Body.Close() }()
	if rescanResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/rescan status = %d, want 200", rescanResp.StatusCode)
	}
	var rescanSummary model.RescanSummary
	if err := json.NewDecoder(rescanResp.Body).Decode(&rescanSummary); err != nil {
		t.Fatalf("decode /api/rescan: %v", err)
	}
	if rescanSummary.Scanned != 0 || rescanSummary.Clean != 0 || rescanSummary.LateHits != 0 || rescanSummary.Errors != 0 {
		t.Fatalf("zero-retention POST /api/rescan = %+v, want all zero counts", rescanSummary)
	}

	assertNoFilesInDir(t, env.cleanDir)
	assertNoFilesInDir(t, env.quarantineDir)
	assertNoFilesInDir(t, env.tempDir)
}

// zrPart is one multipart part; an empty name writes an unnamed form-data part.
type zrPart struct {
	name     string
	filename string
	headers  []string
	body     io.Reader
}

func zrValue(name, value string) zrPart {
	return zrPart{name: name, body: strings.NewReader(value)}
}

func zrFile(name, filename string, content []byte, extraHeaders ...string) zrPart {
	return zrPart{name: name, filename: filename, headers: extraHeaders, body: bytes.NewReader(content)}
}

func zrUnnamed() zrPart {
	return zrPart{body: strings.NewReader("ignored")}
}

func zrPadHeaders(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = zrPadHeader
	}
	return out
}

func zrPartHeader(p zrPart) string {
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "--%s\r\n", zrBoundary)
	switch {
	case p.name == "":
		hdr.WriteString("Content-Disposition: form-data\r\n")
	case p.filename == "":
		fmt.Fprintf(&hdr, "Content-Disposition: form-data; name=%q\r\n", p.name)
	default:
		fmt.Fprintf(&hdr, "Content-Disposition: form-data; name=%q; filename=%q\r\nContent-Type: application/octet-stream\r\n", p.name, p.filename)
	}
	for _, h := range p.headers {
		hdr.WriteString(h + "\r\n")
	}
	hdr.WriteString("\r\n")
	return hdr.String()
}

// zrMultipartReader streams parts; closing=false omits the final boundary (malformed tail).
func zrMultipartReader(parts []zrPart, closing bool) io.Reader {
	readers := make([]io.Reader, 0, len(parts)*3+1)
	for _, p := range parts {
		readers = append(readers, strings.NewReader(zrPartHeader(p)), p.body, strings.NewReader("\r\n"))
	}
	if closing {
		readers = append(readers, strings.NewReader("--"+zrBoundary+"--\r\n"))
	}
	return io.MultiReader(readers...)
}

func zrMultipartBytes(t *testing.T, parts []zrPart) []byte {
	t.Helper()
	body, err := io.ReadAll(zrMultipartReader(parts, true))
	if err != nil {
		t.Fatalf("build multipart fixture: %v", err)
	}
	return body
}

type zrRepeatReader byte

func (r zrRepeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func zrLargeCleanText(size int) []byte {
	line := "zero retention clean upload line\n"
	return []byte(strings.Repeat(line, size/len(line)+1)[:size])
}

// zrCommitWriter runs onCommit once, when the handler commits the response status.
type zrCommitWriter struct {
	*httptest.ResponseRecorder
	onCommit  func()
	committed bool
}

func (w *zrCommitWriter) WriteHeader(code int) {
	if !w.committed {
		w.committed = true
		if w.onCommit != nil {
			w.onCommit()
		}
	}
	w.ResponseRecorder.WriteHeader(code)
}

func (w *zrCommitWriter) Write(b []byte) (int, error) {
	if !w.committed {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseRecorder.Write(b)
}

func zrServe(h http.Handler, req *http.Request, onCommit func()) *zrCommitWriter {
	w := &zrCommitWriter{ResponseRecorder: httptest.NewRecorder(), onCommit: onCommit}
	h.ServeHTTP(w, req)
	return w
}

func zrScanRequest(target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(http.MethodPost, target, body)
	req.Header.Set("Content-Type", zrContentType)
	return req
}

// zrFiles lists regular files under dir; a missing dir has none.
func zrFiles(dir string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if !d.IsDir() {
			found = append(found, p)
		}
		return nil
	})
	return found, err
}

// zrDirsEmptyAtCommit returns an onCommit probe that records leftovers in each dir.
func zrDirsEmptyAtCommit(dirs ...string) (func(), *[]string) {
	var leftovers []string
	return func() {
		for _, dir := range dirs {
			files, err := zrFiles(dir)
			if err != nil {
				leftovers = append(leftovers, fmt.Sprintf("walk %s: %v", dir, err))
			}
			leftovers = append(leftovers, files...)
		}
	}, &leftovers
}

func zrRestoreDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, testDirPerm); err != nil {
		t.Fatalf("restore %s permissions: %v", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatalf("remove leftover %s: %v", e.Name(), err)
		}
	}
}

// zrProbeEngine records what the pipeline temp folder and TMPDIR hold while the engine scans.
type zrProbeEngine struct {
	*stubEngine
	tempDir    string
	spillDir   string
	beforeScan func()

	mu          sync.Mutex
	calls       int
	tempCounts  []int
	spillCounts []int
}

func (e *zrProbeEngine) ScanStream(ctx context.Context, r io.Reader, size int64) engine.EngineReport {
	tempFiles, tempErr := zrFiles(e.tempDir)
	spillFiles, spillErr := zrFiles(e.spillDir)
	tempCount, spillCount := len(tempFiles), len(spillFiles)
	if tempErr != nil {
		tempCount = -1
	}
	if spillErr != nil {
		spillCount = -1
	}
	e.mu.Lock()
	e.calls++
	e.tempCounts = append(e.tempCounts, tempCount)
	e.spillCounts = append(e.spillCounts, spillCount)
	hook := e.beforeScan
	e.mu.Unlock()
	if hook != nil {
		hook()
	}
	return e.stubEngine.ScanStream(ctx, r, size)
}

func (e *zrProbeEngine) reset() {
	e.mu.Lock()
	e.calls = 0
	e.tempCounts = nil
	e.spillCounts = nil
	e.mu.Unlock()
}

func (e *zrProbeEngine) snapshot() (int, []int, []int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls, append([]int(nil), e.tempCounts...), append([]int(nil), e.spillCounts...)
}

func newZeroRetentionPipeline(env *apiTestEnv, eng engine.ScannerEngine, objects store.ObjectStore) *scanner.Pipeline {
	return scanner.NewPipeline(eng, env.audit, objects, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
	})
}

// zrLogCapture collects JSON slog records; the handler may log from another goroutine.
type zrLogCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *zrLogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *zrLogCapture) records(t *testing.T) []map[string]any {
	t.Helper()
	c.mu.Lock()
	raw := c.buf.String()
	c.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode slog record %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func (c *zrLogCapture) reset() {
	c.mu.Lock()
	c.buf.Reset()
	c.mu.Unlock()
}

func zrCaptureSlog(t *testing.T) *zrLogCapture {
	t.Helper()
	c := &zrLogCapture{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(c, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return c
}

func zrCleanupRecords(t *testing.T, c *zrLogCapture) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, rec := range c.records(t) {
		if rec["stage"] == zrStageTempCleanup {
			out = append(out, rec)
		}
	}
	return out
}

func zrAuditRecords(t *testing.T, env *apiTestEnv) []model.AuditRecord {
	t.Helper()
	recs, err := env.audit.ListRecent(context.Background(), zrAuditListLimit, "")
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	return recs
}

func zrAuditFor(t *testing.T, env *apiTestEnv, scanID string) model.AuditRecord {
	t.Helper()
	for _, rec := range zrAuditRecords(t, env) {
		if rec.ScanID == scanID {
			return rec
		}
	}
	t.Fatalf("no audit record for scan %q", scanID)
	return model.AuditRecord{}
}

func zrDecodeScanResult(t *testing.T, w *zrCommitWriter) model.ScanResult {
	t.Helper()
	var res model.ScanResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode ScanResult (%s): %v", w.Body.String(), err)
	}
	return res
}

func zrSpillDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "process-tmp")
	if err := os.MkdirAll(dir, testDirPerm); err != nil {
		t.Fatalf("mkdir TMPDIR: %v", err)
	}
	t.Setenv("TMPDIR", dir)
	return dir
}

func TestScanUploadZeroRetentionSingleTrackedCopy(t *testing.T) {
	env := newAPITestEnv(t)
	spillDir := zrSpillDir(t)
	eng := &zrProbeEngine{stubEngine: newReadyStubEngine(), tempDir: env.tempDir, spillDir: spillDir}
	p := newZeroRetentionPipeline(env, eng, env.objects)
	h := api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil)

	payload := zrLargeCleanText(zrSpillPayloadSize)
	wantSHA := sha256HexBytes(payload)

	assertSingleCopy := func(t *testing.T, leftovers []string) {
		t.Helper()
		if len(leftovers) != 0 {
			t.Fatalf("files present when the handler called WriteHeader: %v", leftovers)
		}
		calls, tempCounts, spillCounts := eng.snapshot()
		if calls != 1 || len(tempCounts) != 1 || tempCounts[0] != 1 || spillCounts[0] != 0 {
			t.Fatalf("engine saw calls=%d temp=%v TMPDIR=%v, want one scan of one staged file and no spill", calls, tempCounts, spillCounts)
		}
	}

	multipartCases := []struct {
		name  string
		parts []zrPart
	}{
		{name: "file_before_tenant", parts: []zrPart{zrFile("file", zrLargeFileName, payload), zrValue("tenant", testTenantA)}},
		{name: "tenant_before_file", parts: []zrPart{zrValue("tenant", testTenantA), zrFile("file", zrLargeFileName, payload)}},
	}
	for _, tc := range multipartCases {
		t.Run(tc.name, func(t *testing.T) {
			eng.reset()
			probe, leftovers := zrDirsEmptyAtCommit(spillDir, env.tempDir)
			w := zrServe(h, zrScanRequest("/api/scan", zrMultipartReader(tc.parts, true)), probe)
			if w.Code != http.StatusOK {
				t.Fatalf("POST /api/scan status = %d, want 200 (body=%s)", w.Code, w.Body.String())
			}
			assertSingleCopy(t, *leftovers)
			res := zrDecodeScanResult(t, w)
			if res.Verdict != model.VerdictClean || res.OriginalSHA256 != wantSHA || res.Tenant != testTenantA {
				t.Fatalf("POST /api/scan result = %+v, want CLEAN for %s", res, wantSHA)
			}
			rec := zrAuditFor(t, env, res.ScanID)
			if rec.Verdict != res.Verdict || rec.Reason != res.Reason || rec.OriginalSHA256 != res.OriginalSHA256 {
				t.Fatalf("audit %+v disagrees with verdict %+v", rec, res)
			}
		})
	}

	t.Run("raw_v1_scan", func(t *testing.T) {
		eng.reset()
		probe, leftovers := zrDirsEmptyAtCommit(spillDir, env.tempDir)
		req := httptest.NewRequest(http.MethodPost, "/v1/scan", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Filename", zrLargeFileName)
		req.Header.Set("X-Tenant", testTenantA)
		w := zrServe(h, req, probe)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /v1/scan status = %d, want 200 (body=%s)", w.Code, w.Body.String())
		}
		assertSingleCopy(t, *leftovers)
		var raw api.RawScanResponse
		if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode RawScanResponse: %v", err)
		}
		if raw.Result != "clean" || raw.SHA256 != wantSHA || raw.ScanID == "" {
			t.Fatalf("POST /v1/scan = %+v, want clean", raw)
		}
		if rec := zrAuditFor(t, env, raw.ScanID); rec.Verdict != model.VerdictClean {
			t.Fatalf("raw scan audit verdict = %s, want CLEAN", rec.Verdict)
		}
	})

	t.Run("unwritable_tmpdir", func(t *testing.T) {
		eng.reset()
		if err := os.Chmod(spillDir, zrReadOnlyDirPerm); err != nil {
			t.Fatalf("chmod TMPDIR: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(spillDir, testDirPerm) })
		probe, leftovers := zrDirsEmptyAtCommit(spillDir, env.tempDir)
		parts := []zrPart{zrFile("file", zrLargeFileName, payload), zrValue("tenant", testTenantA)}
		w := zrServe(h, zrScanRequest("/api/scan", zrMultipartReader(parts, true)), probe)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /api/scan with unwritable TMPDIR status = %d, want 200 (body=%s)", w.Code, w.Body.String())
		}
		assertSingleCopy(t, *leftovers)
		res := zrDecodeScanResult(t, w)
		if res.Verdict != model.VerdictClean {
			t.Fatalf("POST /api/scan with unwritable TMPDIR verdict = %s (%s), want CLEAN", res.Verdict, res.Detail)
		}
		if rec := zrAuditFor(t, env, res.ScanID); rec.Verdict != model.VerdictClean {
			t.Fatalf("audit verdict = %s, want CLEAN", rec.Verdict)
		}
	})
}

func TestRESTReleaseFailureIsErrorVerdict(t *testing.T) {
	env := newAPITestEnv(t)
	t.Cleanup(func() { _ = os.Chmod(env.tempDir, testDirPerm) })
	logs := zrCaptureSlog(t)
	eng := &zrProbeEngine{stubEngine: newReadyStubEngine(), tempDir: env.tempDir, spillDir: t.TempDir()}
	p := newZeroRetentionPipeline(env, eng, env.objects)
	h := api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil)
	clean := makeHTMLDoc("Release Failure")

	forceReleaseFailure := func(t *testing.T) {
		t.Helper()
		eng.beforeScan = func() {
			if err := os.Chmod(env.tempDir, zrReadOnlyDirPerm); err != nil {
				t.Errorf("force release failure: %v", err)
			}
		}
	}

	assertCleanupLog := func(t *testing.T, scanID string) {
		t.Helper()
		for _, rec := range zrCleanupRecords(t, logs) {
			if rec["scan_id"] == scanID && rec["level"] == slog.LevelError.String() {
				return
			}
		}
		t.Fatalf("no ERROR slog record with stage=%s and scan_id=%s: %v", zrStageTempCleanup, scanID, logs.records(t))
	}

	t.Run("api_scan", func(t *testing.T) {
		logs.reset()
		t.Cleanup(func() { zrRestoreDir(t, env.tempDir) })
		forceReleaseFailure(t)
		parts := []zrPart{zrValue("tenant", testTenantA), zrFile("file", "clean.html", clean)}
		w := zrServe(h, zrScanRequest("/api/scan", zrMultipartReader(parts, true)), nil)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /api/scan status = %d, want 200 (body=%s)", w.Code, w.Body.String())
		}
		res := zrDecodeScanResult(t, w)
		if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError {
			t.Fatalf("POST /api/scan = %s/%s, want ERROR/scanner_error", res.Verdict, res.Reason)
		}
		if rec := zrAuditFor(t, env, res.ScanID); rec.Verdict != model.VerdictError || rec.Reason != model.ReasonScannerError {
			t.Fatalf("audit = %s/%s, want ERROR/scanner_error", rec.Verdict, rec.Reason)
		}
		assertCleanupLog(t, res.ScanID)
	})

	t.Run("raw_v1_scan", func(t *testing.T) {
		logs.reset()
		t.Cleanup(func() { zrRestoreDir(t, env.tempDir) })
		forceReleaseFailure(t)
		req := httptest.NewRequest(http.MethodPost, "/v1/scan", bytes.NewReader(clean))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Filename", "clean.html")
		req.Header.Set("X-Tenant", testTenantA)
		w := zrServe(h, req, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /v1/scan status = %d, want 200 (body=%s)", w.Code, w.Body.String())
		}
		var raw api.RawScanResponse
		if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode RawScanResponse: %v", err)
		}
		if raw.Result != "error" || raw.Reason != model.ReasonScannerError || raw.ScanID == "" {
			t.Fatalf("POST /v1/scan = %+v, want result=error reason=scanner_error", raw)
		}
		if rec := zrAuditFor(t, env, raw.ScanID); rec.Verdict != model.VerdictError || rec.Reason != model.ReasonScannerError {
			t.Fatalf("audit = %s/%s, want ERROR/scanner_error", rec.Verdict, rec.Reason)
		}
		assertCleanupLog(t, raw.ScanID)
	})
}

// Staging and multipart reads run on the same goroutine. Before yielding the
// tenant part, require the staged copy and make its directory read-only.
type zrGateReader struct {
	head, tail io.Reader
	tempDir    string
	gated      bool
	stagedPath string
	gateErr    error
}

func (g *zrGateReader) Read(p []byte) (int, error) {
	if !g.gated {
		n, err := g.head.Read(p)
		if err != io.EOF {
			return n, err
		}
		if n > 0 {
			return n, nil
		}
		g.gated = true
		files, err := zrFiles(g.tempDir)
		if err != nil {
			g.gateErr = err
		} else if len(files) != 1 {
			g.gateErr = fmt.Errorf("staged copies before tenant part = %v, want one", files)
		} else {
			g.stagedPath = files[0]
			g.gateErr = os.Chmod(g.tempDir, zrReadOnlyDirPerm)
		}
	}
	return g.tail.Read(p)
}

func TestScanUploadRejectedRequestsReleaseCopy(t *testing.T) {
	env := newAPITestEnv(t)
	t.Cleanup(func() { _ = os.Chmod(env.tempDir, testDirPerm) })
	spillDir := zrSpillDir(t)
	logs := zrCaptureSlog(t)
	eng := &zrProbeEngine{stubEngine: newReadyStubEngine(), tempDir: env.tempDir, spillDir: spillDir}
	p := newZeroRetentionPipeline(env, eng, env.objects)
	h := api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil)
	clean := makeHTMLDoc("Rejected")
	small := zrLargeCleanText(zrSmallFileSize)

	cases := []struct {
		name       string
		body       func() io.Reader
		wantCode   int
		wantReason model.Reason
	}{
		{
			name: "invalid_tenant_after_file",
			body: func() io.Reader {
				return zrMultipartReader([]zrPart{zrFile("file", "clean.html", clean), zrValue("tenant", zrInvalidTenant)}, true)
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "missing_file",
			body: func() io.Reader {
				return zrMultipartReader([]zrPart{zrValue("tenant", testTenantA)}, true)
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "malformed_tail",
			body: func() io.Reader {
				return zrMultipartReader([]zrPart{zrValue("tenant", testTenantA), zrFile("file", zrLargeFileName, small)}, false)
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "file_over_body_limit",
			body: func() io.Reader {
				big := zrPart{name: "file", filename: zrLargeFileName, body: io.LimitReader(zrRepeatReader('a'), zrMultipartBodyLimit+zrOverLimitExtra)}
				return zrMultipartReader([]zrPart{zrValue("tenant", testTenantA), big}, true)
			},
			wantCode:   http.StatusRequestEntityTooLarge,
			wantReason: model.ReasonOversize,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng.reset()
			before := len(zrAuditRecords(t, env))
			probe, leftovers := zrDirsEmptyAtCommit(spillDir, env.tempDir)
			w := zrServe(h, zrScanRequest("/api/scan", tc.body()), probe)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantCode, w.Body.String())
			}
			if len(*leftovers) != 0 {
				t.Fatalf("copies present at response commit: %v", *leftovers)
			}
			keys := []string{"error"}
			if tc.wantReason != model.ReasonNone {
				keys = append(keys, "reason")
			}
			obj := assertExactJSONKeys(t, w.Body.Bytes(), keys...)
			if got, _ := obj["reason"].(string); model.Reason(got) != tc.wantReason {
				t.Fatalf("reason = %q, want %q", got, tc.wantReason)
			}
			if calls, _, _ := eng.snapshot(); calls != 0 {
				t.Fatalf("rejected request reached the engine %d times", calls)
			}
			if after := len(zrAuditRecords(t, env)); after != before {
				t.Fatalf("rejected request wrote %d audit records, want none", after-before)
			}
		})
	}

	t.Run("release_failure_logged_before_400", func(t *testing.T) {
		before := len(zrAuditRecords(t, env))
		var requestIDs []string
		for i := 0; i < 2; i++ {
			logs.reset()
			eng.reset()
			head := strings.NewReader(zrPartHeader(zrFile("file", zrLargeFileName, nil)) + string(small) + "\r\n")
			tail := zrMultipartReader([]zrPart{zrValue("tenant", zrInvalidTenant)}, true)
			gate := &zrGateReader{head: head, tail: tail, tempDir: env.tempDir}
			var atCommit []map[string]any
			w := zrServe(h, zrScanRequest("/api/scan", gate), func() { atCommit = zrCleanupRecords(t, logs) })
			if gate.gateErr != nil {
				t.Fatalf("gate reader: %v", gate.gateErr)
			}
			zrRestoreDir(t, env.tempDir)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", w.Code, w.Body.String())
			}
			if len(atCommit) != 1 {
				t.Fatalf("cleanup records at response commit = %v, want exactly one", atCommit)
			}
			rec := atCommit[0]
			reqID, _ := rec["request_id"].(string)
			if rec["level"] != slog.LevelError.String() || rec["path"] != gate.stagedPath || !strings.HasPrefix(reqID, zrRequestIDPrefix) || len(reqID) <= len(zrRequestIDPrefix) {
				t.Fatalf("cleanup record = %v, want ERROR with path %q and a request_id", rec, gate.stagedPath)
			}
			if _, hasScanID := rec["scan_id"]; hasScanID {
				t.Fatalf("pre-verdict cleanup record carries a scan_id: %v", rec)
			}
			if calls, _, _ := eng.snapshot(); calls != 0 {
				t.Fatalf("rejected request reached the engine %d times", calls)
			}
			requestIDs = append(requestIDs, reqID)
		}
		if requestIDs[0] == requestIDs[1] {
			t.Fatalf("request IDs repeat across requests: %v", requestIDs)
		}
		if after := len(zrAuditRecords(t, env)); after != before {
			t.Fatalf("rejected requests wrote %d audit records, want none", after-before)
		}
	})
}

// zrLegacyOutcome is what the retained-mode handler logic decides with ParseMultipartForm(8 MiB).
type zrLegacyOutcome struct {
	code    int
	tenant  string
	fileSHA string
}

func zrLegacyParse(t *testing.T, target string, body []byte) zrLegacyOutcome {
	t.Helper()
	req := zrScanRequest(target, bytes.NewReader(body))
	req.Body = http.MaxBytesReader(httptest.NewRecorder(), req.Body, zrMultipartBodyLimit)
	err := req.ParseMultipartForm(zrMultipartMaxMemory)
	defer func() {
		if req.MultipartForm != nil {
			_ = req.MultipartForm.RemoveAll()
		}
	}()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return zrLegacyOutcome{code: http.StatusRequestEntityTooLarge}
		}
		return zrLegacyOutcome{code: http.StatusBadRequest}
	}
	tenant, err := api.ValidateTenant(req.FormValue("tenant"))
	if err != nil {
		return zrLegacyOutcome{code: http.StatusBadRequest}
	}
	f, _, err := req.FormFile("file")
	if err != nil {
		return zrLegacyOutcome{code: http.StatusBadRequest}
	}
	defer func() { _ = f.Close() }()
	content, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read legacy form file: %v", err)
	}
	return zrLegacyOutcome{code: http.StatusOK, tenant: tenant, fileSHA: sha256HexBytes(content)}
}

// zrMIMEHeaderSize mirrors mime/multipart mimeHeaderSize for a file part written by zrPartHeader.
func zrMIMEHeaderSize(name, filename string) int64 {
	disposition := fmt.Sprintf("form-data; name=%q; filename=%q", name, filename)
	size := int64(zrMIMEHeaderBase)
	size += int64(len("Content-Disposition")) + zrMapEntryOverhead + int64(len(disposition))
	size += int64(len("Content-Type")) + zrMapEntryOverhead + int64(len("application/octet-stream"))
	return size
}

// zrValueBudgetParts returns tenant, an in-memory file and a "note" value of exactly the
// remaining ReadForm memory budget plus extra bytes.
func zrValueBudgetParts(file []byte, extra int64) []zrPart {
	const fileName, noteName = "file", "note"
	const fileNameValue = "budget.html"
	remaining := int64(zrMultipartMaxMemory + zrValueReserve)
	remaining -= int64(len("tenant")) + zrMapEntryOverhead + int64(len(testTenantA))
	remaining -= int64(len(fileName)) + zrMapEntryOverhead
	remaining -= zrMIMEHeaderSize(fileName, fileNameValue) + zrMapEntryOverhead + zrFileHeaderSize
	remaining -= int64(len(file))
	remaining -= int64(len(noteName)) + zrMapEntryOverhead
	note := strings.Repeat("n", int(remaining+extra))
	return []zrPart{zrValue("tenant", testTenantA), zrFile(fileName, fileNameValue, file), zrValue(noteName, note)}
}

// zrLargeHeaderParts starts with an ignored part whose header ReadForm charges at the
// full form memory budget plus extra. That is above the 10 MiB cap of the public part
// iterators. ReadForm charges an ignored part's header but not its body.
func zrLargeHeaderParts(file []byte, extra int64) []zrPart {
	const padKey, disposition, dispositionValue = "X-Pad", "Content-Disposition", "form-data"
	padLen := int64(zrMultipartMaxMemory + zrValueReserve)
	padLen -= int64(len(disposition)) + zrMapEntryOverhead + int64(len(dispositionValue))
	padLen -= int64(len(padKey)) + zrMapEntryOverhead
	pad := zrPart{headers: []string{padKey + ": " + strings.Repeat("a", int(padLen+extra))}, body: strings.NewReader("ignored")}
	return []zrPart{pad, zrValue("tenant", testTenantA), zrFile("file", "large-header.html", file)}
}

// zrHeaderLineParts leaves zrSmallFileSize of the form memory budget, then adds an
// ignored part whose header value starts with spaces. ReadForm does not charge the
// spaces, but the raw header line must still fit the remaining budget.
func zrHeaderLineParts(file []byte, spaces int) []zrPart {
	parts := zrValueBudgetParts(file, -zrSmallFileSize)
	line := "X-Pad:" + strings.Repeat(" ", spaces) + "v"
	return append(parts, zrPart{headers: []string{line}, body: strings.NewReader("ignored")})
}

func zrPartsWithFillers(total int, lateUnnamed bool, file []byte) []zrPart {
	parts := []zrPart{zrValue("tenant", testTenantA), zrFile("file", "clean.html", file)}
	fillers := total - len(parts)
	if lateUnnamed {
		fillers--
	}
	for i := 0; i < fillers; i++ {
		parts = append(parts, zrValue("filler", "x"))
	}
	if lateUnnamed {
		parts = append(parts, zrUnnamed())
	}
	return parts
}

func zrHeaderBudgetParts(firstExtra, secondExtra int, lateUnnamed bool, file []byte) []zrPart {
	parts := []zrPart{
		zrValue("tenant", testTenantA),
		zrFile("file", "clean.html", file, zrPadHeaders(firstExtra)...),
		zrFile("attachment", "notes.html", file, zrPadHeaders(secondExtra)...),
	}
	if lateUnnamed {
		parts = append(parts, zrUnnamed())
	}
	return parts
}

func TestScanUploadMultipartLimitParity(t *testing.T) {
	env := newAPITestEnv(t)
	spillDir := zrSpillDir(t)
	eng := &zrProbeEngine{stubEngine: newReadyStubEngine(), tempDir: env.tempDir, spillDir: spillDir}
	p := newZeroRetentionPipeline(env, eng, env.objects)
	h := api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil)
	fileA := makeHTMLDoc("Parity A")
	fileB := makeHTMLDoc("Parity B")

	const reducedParts = 4
	const reducedHeaders = 12
	// GODEBUG "value#pattern" selectors (internal/bisect grammar); "q" keeps bisect
	// reports off stderr. "0" and "1" select call stacks by the low hash bit.
	const (
		selectorQuietNo     = "#qn"
		selectorQuietNotYes = "#q!y"
		selectorQuietYes    = "#qy"
		selectorEmpty       = "#"
		selectorInvalid     = "#qz"
		selectorLowBitZero  = "#q0"
		selectorLowBitOne   = "#q1"
	)
	reducedPartsDebug := fmt.Sprintf("multipartmaxparts=%d", reducedParts)
	reducedHeadersDebug := fmt.Sprintf("multipartmaxheaders=%d", reducedHeaders)
	// Each file part also carries zrFileFieldHeaders headers; split the remaining budget over two files.
	defaultFirst := zrDefaultMaxHeaders/2 - zrFileFieldHeaders
	defaultSecond := zrDefaultMaxHeaders - zrDefaultMaxHeaders/2 - zrFileFieldHeaders
	reducedFirst := reducedHeaders/2 - zrFileFieldHeaders
	reducedSecond := reducedHeaders - reducedHeaders/2 - zrFileFieldHeaders
	const quotedPrintableHeader = "Content-Transfer-Encoding: quoted-printable"
	var encoded bytes.Buffer
	qp := quotedprintable.NewWriter(&encoded)
	qp.Binary = true
	if _, err := qp.Write(fileA); err != nil {
		t.Fatalf("encode quoted-printable file: %v", err)
	}
	if err := qp.Close(); err != nil {
		t.Fatalf("finish quoted-printable file: %v", err)
	}
	encodedFile := zrFile("file", "clean.html", encoded.Bytes(), quotedPrintableHeader)
	encodedAttachment := zrFile("attachment", "notes.html", encoded.Bytes(), quotedPrintableHeader)
	attachment := zrFile("attachment", "notes.html", fileB)
	encodedHeaderBudget := fmt.Sprintf("multipartmaxheaders=%d", 2*zrFileFieldHeaders)
	ignoredWithBadEncoding := zrPart{headers: []string{quotedPrintableHeader}, body: strings.NewReader("\x00")}
	ignoredWithUnreadBody := zrPart{
		headers: []string{quotedPrintableHeader},
		body:    strings.NewReader("\x00\r\n" + strings.Repeat("x\r\n", zrSmallFileSize)),
	}

	cases := []struct {
		name     string
		godebug  string
		query    string
		parts    []zrPart
		wantCode int
	}{
		{name: "parts_default_at_limit_late_unnamed", parts: zrPartsWithFillers(zrDefaultMaxParts, true, fileA), wantCode: http.StatusOK},
		{name: "parts_default_past_limit_late_unnamed", parts: zrPartsWithFillers(zrDefaultMaxParts+1, true, fileA), wantCode: http.StatusBadRequest},
		{name: "parts_reduced_at_limit_late_unnamed", godebug: reducedPartsDebug, parts: zrPartsWithFillers(reducedParts, true, fileA), wantCode: http.StatusOK},
		{name: "parts_reduced_past_limit_late_unnamed", godebug: reducedPartsDebug, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusBadRequest},
		{name: "parts_reduced_past_limit_named", godebug: reducedPartsDebug, parts: zrPartsWithFillers(reducedParts+1, false, fileA), wantCode: http.StatusBadRequest},
		{name: "headers_default_at_limit", parts: zrHeaderBudgetParts(defaultFirst, defaultSecond, false, fileA), wantCode: http.StatusOK},
		{name: "headers_default_past_limit", parts: zrHeaderBudgetParts(defaultFirst, defaultSecond+1, false, fileA), wantCode: http.StatusBadRequest},
		{name: "headers_reduced_at_limit", godebug: reducedHeadersDebug, parts: zrHeaderBudgetParts(reducedFirst, reducedSecond, false, fileA), wantCode: http.StatusOK},
		{name: "headers_reduced_past_limit", godebug: reducedHeadersDebug, parts: zrHeaderBudgetParts(reducedFirst, reducedSecond+1, false, fileA), wantCode: http.StatusBadRequest},
		{name: "headers_reduced_spent_then_late_unnamed", godebug: reducedHeadersDebug, parts: zrHeaderBudgetParts(reducedFirst, reducedSecond, true, fileA), wantCode: http.StatusBadRequest},
		{name: "value_at_memory_budget", parts: zrValueBudgetParts(fileA, 0), wantCode: http.StatusOK},
		{name: "value_over_memory_budget", parts: zrValueBudgetParts(fileA, 1), wantCode: http.StatusBadRequest},
		{name: "header_over_iterator_cap_at_memory_budget", parts: zrLargeHeaderParts(fileA, 0), wantCode: http.StatusOK},
		{name: "header_over_memory_budget", parts: zrLargeHeaderParts(fileA, 1), wantCode: http.StatusBadRequest},
		{name: "header_line_spaces_within_remaining_budget", parts: zrHeaderLineParts(fileA, zrSmallFileSize/2), wantCode: http.StatusOK},
		{name: "header_line_spaces_over_remaining_budget", parts: zrHeaderLineParts(fileA, 2*zrSmallFileSize), wantCode: http.StatusBadRequest},
		{name: "parts_selector_quiet_no_skips_override", godebug: reducedPartsDebug + selectorQuietNo, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusOK},
		{name: "parts_selector_quiet_not_yes_skips_override", godebug: reducedPartsDebug + selectorQuietNotYes, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusOK},
		{name: "parts_selector_quiet_yes_applies_override", godebug: reducedPartsDebug + selectorQuietYes, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusBadRequest},
		{name: "parts_selector_empty_applies_override", godebug: reducedPartsDebug + selectorEmpty, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusBadRequest},
		{name: "parts_selector_invalid_applies_override", godebug: reducedPartsDebug + selectorInvalid, parts: zrPartsWithFillers(reducedParts+1, true, fileA), wantCode: http.StatusBadRequest},
		{name: "headers_selector_quiet_no_skips_override", godebug: reducedHeadersDebug + selectorQuietNo, parts: zrHeaderBudgetParts(reducedFirst, reducedSecond+1, false, fileA), wantCode: http.StatusOK},
		{
			name:     "quoted_printable_decoded_and_header_not_charged_to_next_part",
			godebug:  encodedHeaderBudget,
			parts:    []zrPart{zrValue("tenant", testTenantA), encodedFile, attachment},
			wantCode: http.StatusOK,
		},
		{
			name:     "quoted_printable_header_counts_against_remaining_budget_before_decoding",
			godebug:  encodedHeaderBudget,
			parts:    []zrPart{zrValue("tenant", testTenantA), zrFile("file", "clean.html", fileA), encodedAttachment},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "ignored_encoding_error_at_boundary",
			parts:    []zrPart{zrValue("tenant", testTenantA), zrFile("file", "clean.html", fileA), ignoredWithBadEncoding},
			wantCode: http.StatusOK,
		},
		{
			name:     "ignored_encoding_error_before_boundary",
			parts:    []zrPart{zrValue("tenant", testTenantA), zrFile("file", "clean.html", fileA), ignoredWithUnreadBody},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "query_tenant_and_first_file_win",
			query:    "?tenant=" + testTenantB,
			parts:    []zrPart{zrValue("tenant", testTenantA), zrFile("file", "a.html", fileA), zrFile("file", "b.html", fileB)},
			wantCode: http.StatusOK,
		},
		{
			name:     "first_form_tenant_wins",
			parts:    []zrPart{zrFile("file", "b.html", fileB), zrValue("tenant", testTenantA), zrValue("tenant", zrInvalidTenant)},
			wantCode: http.StatusOK,
		},
		{
			name:     "invalid_query_escape",
			query:    "?tenant=%zz",
			parts:    []zrPart{zrValue("tenant", testTenantA), zrFile("file", "a.html", fileA)},
			wantCode: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GODEBUG", tc.godebug)
			body := zrMultipartBytes(t, tc.parts)
			target := "/api/scan" + tc.query
			legacy := zrLegacyParse(t, target, body)
			if legacy.code != tc.wantCode {
				t.Fatalf("legacy ParseMultipartForm status = %d, want %d (fixture does not sit on the limit)", legacy.code, tc.wantCode)
			}

			eng.reset()
			before := len(zrAuditRecords(t, env))
			probe, leftovers := zrDirsEmptyAtCommit(spillDir, env.tempDir)
			w := zrServe(h, zrScanRequest(target, bytes.NewReader(body)), probe)
			if w.Code != legacy.code {
				t.Fatalf("zero-retention status = %d, legacy = %d (body=%s)", w.Code, legacy.code, w.Body.String())
			}
			if len(*leftovers) != 0 {
				t.Fatalf("copies present at response commit: %v", *leftovers)
			}
			if legacy.code != http.StatusOK {
				if calls, _, _ := eng.snapshot(); calls != 0 {
					t.Fatalf("rejected request reached the engine %d times", calls)
				}
				if after := len(zrAuditRecords(t, env)); after != before {
					t.Fatalf("rejected request wrote %d audit records", after-before)
				}
				return
			}
			res := zrDecodeScanResult(t, w)
			if res.Verdict != model.VerdictClean || res.Tenant != legacy.tenant || res.OriginalSHA256 != legacy.fileSHA {
				t.Fatalf("zero-retention result = %+v, want CLEAN tenant=%s sha=%s", res, legacy.tenant, legacy.fileSHA)
			}
		})
	}

	// A stack-dependent selector applies on exactly one of the two low-bit branches,
	// for ParseMultipartForm and for the streamed form alike.
	t.Run("parts_stack_selector_applies_on_one_branch", func(t *testing.T) {
		const target = "/api/scan"
		body := zrMultipartBytes(t, zrPartsWithFillers(reducedParts+1, true, fileA))
		var legacyRejected, streamedRejected []string
		for _, selector := range []string{selectorLowBitZero, selectorLowBitOne} {
			t.Setenv("GODEBUG", reducedPartsDebug+selector)
			if zrLegacyParse(t, target, body).code == http.StatusBadRequest {
				legacyRejected = append(legacyRejected, selector)
			}
			w := zrServe(h, zrScanRequest(target, bytes.NewReader(body)), nil)
			switch w.Code {
			case http.StatusBadRequest:
				streamedRejected = append(streamedRejected, selector)
			case http.StatusOK:
			default:
				t.Fatalf("selector %s: zero-retention status = %d (body=%s)", selector, w.Code, w.Body.String())
			}
		}
		if len(legacyRejected) != 1 || len(streamedRejected) != 1 {
			t.Fatalf("override applied for legacy %v and streamed %v, want exactly one selector each", legacyRejected, streamedRejected)
		}
	})
}

func TestScanUploadMultipartStackSelectorParity(t *testing.T) {
	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	auth := api.AuthConfig{BindAddr: "127.0.0.1:0"}
	handlers := []http.Handler{
		api.NewHTTPHandler(newTestPipeline(env, eng), env.audit, env.objects, auth, nil),
		api.NewHTTPHandler(newZeroRetentionPipeline(env, eng, env.objects), env.audit, env.objects, auth, nil),
	}
	content := makeHTMLDoc("Stack selector parity")
	const (
		target          = "/api/scan"
		reducedParts    = 4
		reducedHeaders  = 12
		selectorBits    = 4
		selectorChoices = 1 << selectorBits
	)
	cases := []struct {
		name    string
		setting string
		parts   []zrPart
	}{
		{
			name:    "parts",
			setting: fmt.Sprintf("multipartmaxparts=%d", reducedParts),
			parts:   zrPartsWithFillers(reducedParts+1, true, content),
		},
		{
			name:    "headers",
			setting: fmt.Sprintf("multipartmaxheaders=%d", reducedHeaders),
			parts:   zrHeaderBudgetParts(reducedHeaders/2-zrFileFieldHeaders, reducedHeaders/2-zrFileFieldHeaders+1, false, content),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := zrMultipartBytes(t, tc.parts)
			rejections := 0
			for bits := 0; bits < selectorChoices; bits++ {
				selector := fmt.Sprintf("#q%0*b", selectorBits, bits)
				t.Setenv("GODEBUG", tc.setting+selector)
				var codes [2]int
				for mode, handler := range handlers {
					// Both modes enter the handler from the same call stack.
					codes[mode] = zrServe(handler, zrScanRequest(target, bytes.NewReader(body)), nil).Code
				}
				if codes[0] != codes[1] {
					t.Errorf("selector %s: retained status = %d, zero-retention status = %d", selector, codes[0], codes[1])
				}
				switch codes[0] {
				case http.StatusBadRequest:
					rejections++
				case http.StatusOK:
				default:
					t.Errorf("selector %s: unexpected retained status %d", selector, codes[0])
				}
			}
			if rejections != 1 {
				t.Errorf("retained mode rejected on %d selectors, want exactly one", rejections)
			}
		})
	}
}

// zrOpenCleanSpy counts OpenClean calls and delegates everything to the wrapped store.
type zrOpenCleanSpy struct {
	store.ObjectStore
	mu    sync.Mutex
	opens int
}

func (s *zrOpenCleanSpy) OpenClean(ctx context.Context, key string) (io.ReadCloser, store.CleanMeta, error) {
	s.mu.Lock()
	s.opens++
	s.mu.Unlock()
	return s.ObjectStore.OpenClean(ctx, key)
}

func (s *zrOpenCleanSpy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opens
}

func TestCleanDownloadZeroRetention404(t *testing.T) {
	env := newAPITestEnv(t)
	token := randomToken(t)
	auth := api.AuthConfig{BindAddr: "127.0.0.1:0", APIKey: token}
	retained := newTestPipeline(env, newReadyStubEngine())
	content := makeHTMLDoc("Retained Object")
	res := retained.ScanBytes(context.Background(), testTenantA, "retained.html", bytes.NewReader(content))
	if res.Verdict != model.VerdictClean || res.StorageRef == "" {
		t.Fatalf("setup retained clean object: %+v", res)
	}
	target := filepath.Join(env.cleanDir, filepath.FromSlash(res.StorageRef))
	linkKey := "scans/" + testTenantA + "/linked-object"
	link := filepath.Join(env.cleanDir, filepath.FromSlash(linkKey))
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink object: %v", err)
	}
	if err := os.Symlink(target+".meta.json", link+".meta.json"); err != nil {
		t.Fatalf("symlink metadata: %v", err)
	}

	noRedirect := func(srv *httptest.Server) *http.Client {
		c := srv.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return c
	}

	zeroSpy := &zrOpenCleanSpy{ObjectStore: env.objects}
	zeroSrv := httptest.NewServer(api.NewHTTPHandler(newZeroRetentionPipeline(env, newReadyStubEngine(), zeroSpy), env.audit, zeroSpy, auth, nil))
	defer zeroSrv.Close()
	zeroClient := noRedirect(zeroSrv)

	zeroCases := []struct {
		name     string
		path     string
		token    string
		wantCode int
	}{
		{name: "existing_clean_key", path: "/api/clean/" + res.StorageRef, token: token, wantCode: http.StatusNotFound},
		{name: "symlinked_key", path: "/api/clean/" + linkKey, token: token, wantCode: http.StatusNotFound},
		{name: "no_token", path: "/api/clean/" + res.StorageRef, wantCode: http.StatusUnauthorized},
		{name: "encoded_traversal", path: "/api/clean/..%5cquarantine%5citem", token: token, wantCode: http.StatusForbidden},
		{name: "quarantine_key", path: "/api/clean/quarantine/item", token: token, wantCode: http.StatusForbidden},
	}
	for _, tc := range zeroCases {
		t.Run("zero_retention_"+tc.name, func(t *testing.T) {
			code, body, _ := doAuthHTTPRequest(t, zeroClient, http.MethodGet, zeroSrv.URL+tc.path, tc.token, "")
			if code != tc.wantCode {
				t.Fatalf("GET %s status = %d, want %d (body=%s)", tc.path, code, tc.wantCode, body)
			}
			if bytes.Contains(body, content) {
				t.Fatalf("GET %s leaked the retained object bytes", tc.path)
			}
			if code == http.StatusNotFound {
				obj := assertExactJSONKeys(t, body, "error")
				if message, ok := obj["error"].(string); !ok || message == "" {
					t.Fatalf("GET %s 404 has an empty error message", tc.path)
				}
			}
			if n := zeroSpy.count(); n != 0 {
				t.Fatalf("zero retention called OpenClean %d times", n)
			}
		})
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("retained object must be preserved: %v", err)
	}

	withoutStore := api.NewHTTPHandler(newZeroRetentionPipeline(env, newReadyStubEngine(), nil), env.audit, nil, auth, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/clean/"+res.StorageRef, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if w := zrServe(withoutStore, req, nil); w.Code != http.StatusNotFound {
		t.Fatalf("zero-retention download without a store = %d, want 404", w.Code)
	}

	retainedSpy := &zrOpenCleanSpy{ObjectStore: env.objects}
	retainedSrv := httptest.NewServer(api.NewHTTPHandler(newTestPipeline(env, newReadyStubEngine()), env.audit, retainedSpy, auth, nil))
	defer retainedSrv.Close()
	retainedClient := noRedirect(retainedSrv)

	code, body, _ := doAuthHTTPRequest(t, retainedClient, http.MethodGet, retainedSrv.URL+"/api/clean/"+res.StorageRef, token, "")
	if code != http.StatusOK || !bytes.Equal(body, content) {
		t.Fatalf("retained download = %d (%q), want 200 with the stored bytes", code, body)
	}
	code, body, _ = doAuthHTTPRequest(t, retainedClient, http.MethodGet, retainedSrv.URL+"/api/clean/"+linkKey, token, "")
	if code != http.StatusForbidden {
		t.Fatalf("retained symlinked download = %d (%s), want 403", code, body)
	}
	if n := retainedSpy.count(); n != 2 {
		t.Fatalf("retained mode OpenClean calls = %d, want 2", n)
	}
}

func TestRESTRescanZeroRetentionZeroSummary(t *testing.T) {
	env := newAPITestEnv(t)
	retained := newTestPipeline(env, newReadyStubEngine())
	res := retained.ScanBytes(context.Background(), testTenantA, "stored.html", bytes.NewReader(makeHTMLDoc("Stored")))
	if res.Verdict != model.VerdictClean || res.StorageRef == "" {
		t.Fatalf("setup retained clean object: %+v", res)
	}
	stored := filepath.Join(env.cleanDir, filepath.FromSlash(res.StorageRef))

	eng := newReadyStubEngine()
	srv := httptest.NewServer(api.NewHTTPHandler(newZeroRetentionPipeline(env, eng, env.objects), env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer srv.Close()

	code, body, _ := doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", "", "{}")
	if code != http.StatusOK {
		t.Fatalf("POST /api/rescan status = %d, want 200 (body=%s)", code, body)
	}
	var summary model.RescanSummary
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatalf("decode RescanSummary: %v", err)
	}
	if summary.Scanned != 0 || summary.Clean != 0 || summary.LateHits != 0 || summary.Errors != 0 || summary.Incidents == nil || len(summary.Incidents) != 0 {
		t.Fatalf("zero-retention rescan = %+v (body=%s), want zero counts and an empty incident list", summary, body)
	}
	if _, err := os.Stat(stored); err != nil {
		t.Fatalf("stored clean object must be preserved: %v", err)
	}

	code, body, _ = doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", "", `{"unknown_field":true}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/rescan with unknown field = %d (%s), want 400", code, body)
	}

	eng.SetStatus(engine.StatusInfo{Ready: false, FreshnessLevel: engine.FreshnessUnreachable, Detail: "clamd unreachable"})
	code, body, _ = doAuthHTTPRequest(t, srv.Client(), http.MethodPost, srv.URL+"/api/rescan", "", "{}")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/rescan with scanner not ready = %d (%s), want 503", code, body)
	}
}
