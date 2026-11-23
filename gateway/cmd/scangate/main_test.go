package main

import (
	"archive/zip"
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
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"gateway/internal/api"
	"gateway/internal/engine"
	"gateway/internal/inspect"
	"gateway/internal/intake"
	"gateway/internal/lab"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
	"gateway/internal/web"
)

const (
	testEngineVersion      = "1.5.4"
	testSigVersion         = "27600"
	testEICARRule          = "Win.Test.EICAR_HDB-1"
	testTenant             = "tenant-alpha"
	testDirPerm            = 0o700
	testFilePerm           = 0o600
	maxUnixSocketPathBytes = 80
	twoHoursAge            = 2 * time.Hour
	nineDaysAge            = 9 * 24 * time.Hour
	serveStartupTimeout    = 5 * time.Second
	rapidShutdownTimeout   = 3 * time.Second
	rapidHTTPBurstCount    = 6
	testWatcherInterval    = 25 * time.Millisecond
	testWatcherPollTimeout = 5 * time.Second
	testWatcherPollStep    = 20 * time.Millisecond
	testTenantBeta         = "tenant-beta"
	testUpgradedSigVersion = "27605"
	testWatcherSigVersion  = "27606"
	testLateRule           = "Doc.LateSig.Test-1"
	testWatcherLateRule    = "Doc.Watcher.Late-1"
	testScheduledLateRule  = "Doc.Scheduled.Late-1"
	testFPSize             = 1234
	testFPName             = "Doc.FalsePositive.2026"
)

const (
	testScratchLoopbackAddr  = defaultLoopbackHost + ":0"
	scratchSeedName          = "abandoned-upload.bin"
	scratchInFlightName      = "in-flight-upload.bin"
	scratchStuckName         = "stuck-at-shutdown.bin"
	scratchSiblingName       = "unrelated-sibling.txt"
	scratchReadOnlyPerm      = 0o500
	listeningLinePrefix      = "scangate listening"
	scratchRecoveryStageText = "scratch_recovery"
	scratchBusyText          = "busy"
	scratchCloseFailureText  = "close service scratch"
	listenHTTPFailureText    = "listen HTTP"
	watcherTestInterval      = time.Hour
	watcherLegacyKey         = "scans/" + testTenant + "/legacy-retained.html"
	objOpListClean           = "ListClean"
	objOpOpenClean           = "OpenClean"
	objOpPutClean            = "PutClean"
	objOpPutQuarantine       = "PutQuarantine"
	objOpDeleteClean         = "DeleteClean"
	objOpOpenQuarantine      = "OpenQuarantine"
)

type cliTestEnv struct {
	root          string
	stagingRoot   string
	tempDir       string
	cleanDir      string
	quarantineDir string
	auditDB       string
	auditJSONL    string
	qKeyHex       string
}

func newCLITestEnv(t *testing.T) *cliTestEnv {
	t.Helper()
	base := t.TempDir()
	env := &cliTestEnv{
		root:          base,
		stagingRoot:   filepath.Join(base, "staging"),
		tempDir:       filepath.Join(base, "tmp"),
		cleanDir:      filepath.Join(base, "clean"),
		quarantineDir: filepath.Join(base, "quarantine"),
		auditDB:       filepath.Join(base, "audit", "scans.db"),
		auditJSONL:    filepath.Join(base, "audit", "scans.jsonl"),
		qKeyHex:       randomHexKey(t, quarantineKeyBytes),
	}
	for _, dir := range []string{env.stagingRoot, env.tempDir, env.cleanDir, env.quarantineDir} {
		if err := os.MkdirAll(dir, testDirPerm); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	return env
}

func (e *cliTestEnv) getenv(sockPath string, extra map[string]string) func(string) string {
	vals := map[string]string{
		envClamdSocket:    sockPath,
		envStagingRoot:    e.stagingRoot,
		envTempDir:        e.tempDir,
		envCleanDir:       e.cleanDir,
		envQuarantineDir:  e.quarantineDir,
		envAuditDBPath:    e.auditDB,
		envAuditJSONLPath: e.auditJSONL,
		envQuarantineKey:  e.qKeyHex,
	}
	for k, v := range extra {
		if v == "" {
			delete(vals, k)
		} else {
			vals[k] = v
		}
	}
	return func(key string) string {
		return vals[key]
	}
}

func randomHexKey(t *testing.T, nBytes int) string {
	t.Helper()
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		t.Fatalf("rand bytes: %v", err)
	}
	return hex.EncodeToString(buf)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type mockClamdServer struct {
	socketPath    string
	listener      net.Listener
	wg            sync.WaitGroup
	mu            sync.RWMutex
	sigTime       time.Time
	sigVersion    string
	lateHitToken  []byte
	lateHitRule   string
	instreamCalls atomic.Int32
}

func startMockClamd(t *testing.T, sigTime time.Time) *mockClamdServer {
	t.Helper()
	sockPath := newShortSocketPath(t)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}

	srv := &mockClamdServer{
		socketPath: sockPath,
		listener:   ln,
		sigTime:    sigTime,
		sigVersion: testSigVersion,
	}
	srv.wg.Add(1)
	go srv.serve()

	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

func (s *mockClamdServer) setSigTime(ts time.Time) {
	s.mu.Lock()
	s.sigTime = ts
	s.mu.Unlock()
}

func (s *mockClamdServer) setSigVersion(ver string) {
	s.mu.Lock()
	s.sigVersion = ver
	s.mu.Unlock()
}

func (s *mockClamdServer) setLateHit(token, rule string) {
	s.mu.Lock()
	s.lateHitToken = []byte(token)
	s.lateHitRule = rule
	s.mu.Unlock()
}

func (s *mockClamdServer) setSigAndLateHit(ver, token, rule string) {
	s.mu.Lock()
	s.sigVersion = ver
	s.lateHitToken = []byte(token)
	s.lateHitRule = rule
	s.mu.Unlock()
}

func (s *mockClamdServer) versionReply() string {
	s.mu.RLock()
	sigTime := s.sigTime
	sigVer := s.sigVersion
	s.mu.RUnlock()
	if sigVer == "" {
		sigVer = testSigVersion
	}
	return fmt.Sprintf("ClamAV %s/%s/%s", testEngineVersion, sigVer, sigTime.Local().Format(time.ANSIC))
}

func (s *mockClamdServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *mockClamdServer) handleConn(conn net.Conn) {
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
		_, _ = conn.Write([]byte(s.versionReply() + "\x00"))
	case "zINSTREAM":
		s.instreamCalls.Add(1)
		var payload bytes.Buffer
		for {
			var lenBuf [4]byte
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			chunkLen := binary.BigEndian.Uint32(lenBuf[:])
			if chunkLen == 0 {
				break
			}
			if _, err := io.CopyN(&payload, br, int64(chunkLen)); err != nil {
				return
			}
		}
		if bytes.Contains(payload.Bytes(), []byte("EICAR-TEST-SIGNATURE")) {
			_, _ = conn.Write([]byte("stream: " + testEICARRule + " FOUND\x00"))
			return
		}
		s.mu.RLock()
		lateToken := s.lateHitToken
		lateRule := s.lateHitRule
		s.mu.RUnlock()
		if len(lateToken) > 0 && bytes.Contains(payload.Bytes(), lateToken) {
			_, _ = conn.Write([]byte("stream: " + lateRule + " FOUND\x00"))
			return
		}
		_, _ = conn.Write([]byte("stream: OK\x00"))
	}
}

func newShortSocketPath(t *testing.T) string {
	t.Helper()
	// Keep the socket in t.TempDir while using a relative name below macOS's
	// sockaddr_un limit. Cleanup closes the listener before restoring cwd.
	t.Chdir(t.TempDir())
	sockPath := "c.sock"
	if len(sockPath) > maxUnixSocketPathBytes {
		t.Fatalf("socket path %q exceeds %d-byte limit (%d bytes)", sockPath, maxUnixSocketPathBytes, len(sockPath))
	}
	return sockPath
}

func makeHTMLDoc(title string) []byte {
	return []byte(fmt.Sprintf("<!doctype html><html><head><title>%s</title></head><body><p>CUI payload</p></body></html>", title))
}

func makeActiveContentPDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), testDirPerm); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, testFilePerm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestCLIScanAndStatus(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	getenv := env.getenv(clamd.socketPath, map[string]string{"PATH": ""})

	// 1. status --json succeeds when clamd is reachable and signatures are fresh.
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"status", "--json"}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("status fresh exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var stReady api.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &stReady); err != nil {
		t.Fatalf("decode status ready JSON: %v (raw=%s)", err, out.String())
	}
	if !stReady.Ready || stReady.FreshnessLevel != engine.FreshnessOK || stReady.EngineVersion != testEngineVersion || stReady.SigVersion != testSigVersion {
		t.Fatalf("unexpected ready status: %+v", stReady)
	}

	// 2. scan --stdin with clean HTML exits 0 and emits full ScanResult JSON.
	cleanHTML := makeHTMLDoc("CLI Clean")
	wantCleanSHA := sha256Hex(cleanHTML)
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "clean.html", "--tenant", testTenant, "--json"}, bytes.NewReader(cleanHTML), &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("scan --stdin clean exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	var cleanRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &cleanRes); err != nil {
		t.Fatalf("decode clean ScanResult: %v (raw=%s)", err, out.String())
	}
	if cleanRes.Verdict != model.VerdictClean || cleanRes.Reason != model.ReasonNone {
		t.Fatalf("clean verdict/reason = %s/%q, want CLEAN/empty", cleanRes.Verdict, cleanRes.Reason)
	}
	if cleanRes.OriginalSHA256 != wantCleanSHA || cleanRes.DeliveredSHA256 != wantCleanSHA || cleanRes.StorageRef == "" {
		t.Fatalf("unexpected clean hashes/ref: %+v", cleanRes)
	}
	if len(cleanRes.EngineVersions) == 0 || cleanRes.EngineVersions[0].Engine != engine.DefaultEngineName || len(cleanRes.SignatureVersions) == 0 {
		t.Fatalf("missing engine/signature versions: %+v", cleanRes)
	}
	if clamd.instreamCalls.Load() < 1 {
		t.Fatalf("expected clamd zINSTREAM call, got %d", clamd.instreamCalls.Load())
	}

	// 3. scan --stdin with EICAR payload prints INFECTED/malware JSON before exiting 1.
	eicarHTML := []byte("<!doctype html><html><body>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-TEST-SIGNATURE!$H+H*</body></html>")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "eicar.html", "--tenant", testTenant, "--json"}, bytes.NewReader(eicarHTML), &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("scan --stdin eicar exit = 0, want non-zero")
	}
	var infectedRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &infectedRes); err != nil {
		t.Fatalf("decode infected ScanResult: %v (raw=%s)", err, out.String())
	}
	if infectedRes.Verdict != model.VerdictInfected || infectedRes.Reason != model.ReasonMalware || infectedRes.ThreatRule != testEICARRule {
		t.Fatalf("unexpected infected findings: %+v", infectedRes)
	}
	if infectedRes.StorageRef != "" || infectedRes.QuarantineRef == "" {
		t.Fatalf("infected file routing mismatch: storage=%q quarantine=%q", infectedRes.StorageRef, infectedRes.QuarantineRef)
	}

	// 4. scan --stdin with active-content PDF prints BLOCKED/active_content JSON before exiting 1.
	activePDF := makeActiveContentPDF()
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "active.pdf", "--tenant", testTenant, "--json"}, bytes.NewReader(activePDF), &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("scan --stdin active.pdf exit = 0, want non-zero")
	}
	var blockedRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &blockedRes); err != nil {
		t.Fatalf("decode blocked ScanResult: %v (raw=%s)", err, out.String())
	}
	if blockedRes.Verdict != model.VerdictBlocked || blockedRes.Reason != model.ReasonActiveContent || blockedRes.QuarantineRef == "" || blockedRes.StorageRef != "" {
		t.Fatalf("unexpected blocked PDF findings: %+v", blockedRes)
	}

	// 5. scan <path> (flags after positional path) for a clean staged file exits 0 with BatchResult.
	writeFile(t, filepath.Join(env.stagingRoot, "single", "ok.html"), cleanHTML)
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "single/ok.html", "--json", "--tenant", testTenant}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("scan single staged file exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	var singleBatch model.BatchResult
	if err := json.Unmarshal(out.Bytes(), &singleBatch); err != nil {
		t.Fatalf("decode single BatchResult: %v (raw=%s)", err, out.String())
	}
	if singleBatch.Total != 1 || singleBatch.Clean != 1 || len(singleBatch.Results) != 1 || singleBatch.Results[0].OriginalSHA256 != wantCleanSHA {
		t.Fatalf("unexpected single batch result: %+v", singleBatch)
	}

	// 6. scan <dir> containing clean + infected + blocked exits 1 and outputs all 3 findings.
	batchDir := filepath.Join(env.stagingRoot, "mix")
	writeFile(t, filepath.Join(batchDir, "a-clean.html"), cleanHTML)
	writeFile(t, filepath.Join(batchDir, "b-eicar.html"), eicarHTML)
	writeFile(t, filepath.Join(batchDir, "c-active.pdf"), activePDF)
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "mix", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("scan mixed dir exit = 0, want non-zero")
	}
	var mixBatch model.BatchResult
	if err := json.Unmarshal(out.Bytes(), &mixBatch); err != nil {
		t.Fatalf("decode mix BatchResult: %v (raw=%s)", err, out.String())
	}
	if mixBatch.Total != 3 || mixBatch.Clean != 1 || mixBatch.Infected != 1 || mixBatch.Blocked != 1 {
		t.Fatalf("unexpected mixed batch counts: %+v", mixBatch)
	}

	// 7. Path traversal outside staging root returns BLOCKED/path_rejected and non-zero exit.
	escapePath := filepath.Join(env.root, "escape.html")
	writeFile(t, escapePath, cleanHTML)
	callsBeforeEscape := clamd.instreamCalls.Load()
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "../escape.html", "--tenant", testTenant}, nil, &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("scan path traversal exit = 0, want non-zero")
	}
	var escapeBatch model.BatchResult
	if err := json.Unmarshal(out.Bytes(), &escapeBatch); err != nil {
		t.Fatalf("decode escape BatchResult: %v (raw=%s)", err, out.String())
	}
	if escapeBatch.Blocked != 1 || len(escapeBatch.Results) != 1 || escapeBatch.Results[0].Reason != model.ReasonPathRejected {
		t.Fatalf("unexpected escape result: %+v", escapeBatch)
	}
	if clamd.instreamCalls.Load() != callsBeforeEscape || escapeBatch.Results[0].StorageRef != "" || escapeBatch.Results[0].QuarantineRef != "" {
		t.Fatalf("rejected path reached scanner or object storage: %+v", escapeBatch)
	}
	escapeBytes, err := os.ReadFile(escapePath)
	if err != nil || !bytes.Equal(escapeBytes, cleanHTML) {
		t.Fatalf("rejected path changed protected input: bytes=%q err=%v", escapeBytes, err)
	}

	// 8. Stale signatures (>7d) cause status and scan to fail closed with non-zero exit.
	clamd.setSigTime(now.Add(-nineDaysAge))
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"status", "--json"}, nil, &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("status stale exit = 0, want non-zero")
	}
	var stExpired api.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &stExpired); err != nil {
		t.Fatalf("decode stale status JSON: %v (raw=%s)", err, out.String())
	}
	if stExpired.Ready || stExpired.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("unexpected stale status: %+v", stExpired)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "stale.html", "--tenant", testTenant}, bytes.NewReader(cleanHTML), &out, &errBuf, getenv)
	if code == exitOK {
		t.Fatalf("scan stale exit = 0, want non-zero")
	}
	var staleRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &staleRes); err != nil {
		t.Fatalf("decode stale ScanResult: %v (raw=%s)", err, out.String())
	}
	if staleRes.Verdict != model.VerdictError || staleRes.Reason != model.ReasonStaleSignatures {
		t.Fatalf("unexpected stale scan result: %+v", staleRes)
	}

	// 9. Unreachable clamd socket makes status exit non-zero with unreachable freshness.
	out.Reset()
	errBuf.Reset()
	badGetenv := env.getenv(filepath.Join(env.root, "missing.sock"), nil)
	code = runCLI([]string{"status", "--json"}, nil, &out, &errBuf, badGetenv)
	if code == exitOK {
		t.Fatalf("status unreachable exit = 0, want non-zero")
	}
	var stDown api.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &stDown); err != nil {
		t.Fatalf("decode unreachable status JSON: %v (raw=%s)", err, out.String())
	}
	if stDown.Ready || stDown.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("unexpected unreachable status: %+v", stDown)
	}
}

type failedStatusOutput struct{}

func (failedStatusOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStatusOutputFailure(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	getenv := env.getenv(clamd.socketPath, nil)
	for _, jsonFlag := range []string{"--json=false", "--json=true"} {
		t.Run(jsonFlag, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := runCLI([]string{"status", jsonFlag}, nil, &out, &errBuf, getenv); code != exitOK || out.Len() == 0 {
				t.Fatalf("healthy output baseline: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
			}
			errBuf.Reset()
			if code := runCLI([]string{"status", jsonFlag}, nil, failedStatusOutput{}, &errBuf, getenv); code != exitFail || !strings.Contains(errBuf.String(), io.ErrClosedPipe.Error()) {
				t.Fatalf("failed output: code=%d stderr=%q", code, errBuf.String())
			}
		})
	}
}

func TestServeConfigAndNonLoopbackGuard(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))

	// 1. Refuse non-loopback HTTP bind when GATEWAY_API_KEY is unset.
	var out, errBuf bytes.Buffer
	noKeyGetenv := env.getenv(clamd.socketPath, map[string]string{envAPIKey: ""})
	code := runCLI([]string{"serve", "--http-addr", "0.0.0.0:0", "--grpc-addr", "127.0.0.1:0"}, nil, &out, &errBuf, noKeyGetenv)
	if code == exitOK || !strings.Contains(errBuf.String(), envAPIKey) {
		t.Fatalf("non-loopback HTTP without key: code=%d stderr=%q", code, errBuf.String())
	}

	// 2. Refuse non-loopback gRPC bind when GATEWAY_API_KEY is unset.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "0.0.0.0:0"}, nil, &out, &errBuf, noKeyGetenv)
	if code == exitOK || !strings.Contains(errBuf.String(), envAPIKey) {
		t.Fatalf("non-loopback gRPC without key: code=%d stderr=%q", code, errBuf.String())
	}

	// 2b. Retained mode does not relax the API key rule: refuse non-loopback
	// --retain-files bind when GATEWAY_API_KEY is unset.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"serve", "--retain-files", "--http-addr", "0.0.0.0:0", "--grpc-addr", "127.0.0.1:0"}, nil, &out, &errBuf, noKeyGetenv)
	if code == exitOK || !strings.Contains(errBuf.String(), envAPIKey) {
		t.Fatalf("non-loopback retained-mode without API key: code=%d stderr=%q", code, errBuf.String())
	}

	// 3. Refuse non-loopback retained-mode bind when GATEWAY_QUARANTINE_KEY is unset.
	out.Reset()
	errBuf.Reset()
	noQKeyGetenv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        randomHexKey(t, quarantineKeyBytes),
		envQuarantineKey: "",
	})
	code = runCLI([]string{"serve", "--retain-files", "--http-addr", "0.0.0.0:0", "--grpc-addr", "127.0.0.1:0"}, nil, &out, &errBuf, noQKeyGetenv)
	if code == exitOK || !strings.Contains(errBuf.String(), envQuarantineKey) {
		t.Fatalf("non-loopback without quarantine key: code=%d stderr=%q", code, errBuf.String())
	}

	// 4. Refuse serve when no HTTP/gRPC ports are configured (no hardcoded port fallback).
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"serve"}, nil, &out, &errBuf, noKeyGetenv)
	if code == exitOK || !strings.Contains(errBuf.String(), "port") {
		t.Fatalf("missing port config should fail closed: code=%d stderr=%q", code, errBuf.String())
	}

	// 5. Loopback serve on :0 with unset API/quarantine keys and opt-in retention starts HTTP + gRPC,
	// serves the embedded Web console at GET / (while returning 404 on unknown
	// non-root paths), enforces WrapRawPathGuard pre-mux on /api/clean/,
	// and stops cleanly on context cancel.
	localGetenv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        "",
		envQuarantineKey: "",
		envRetainFiles:   "true",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"}, &serveOut, &serveErr, localGetenv, func(httpAddr, grpcAddr string) {
			readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
		})
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("serve exited early with code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	noRedirectClient := &http.Client{
		Timeout: serveStartupTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Live serve mounts web.NewHandler() at GET / with offline HTML + security headers.
	rootResp, err := noRedirectClient.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(rootResp.Body)
	_ = rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rootResp.StatusCode)
	}
	if ct := rootResp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("GET / Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if nosniff := rootResp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("GET / X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if !bytes.Contains(rootBody, []byte("<h1>Document Scan Gate</h1>")) || !bytes.Contains(rootBody, []byte("/api/scan-path")) {
		t.Fatalf("GET / did not serve embedded Web console HTML")
	}

	unknownResp, err := noRedirectClient.Get(baseURL + "/unknown-web-route")
	if err != nil {
		t.Fatalf("GET /unknown-web-route: %v", err)
	}
	_ = unknownResp.Body.Close()
	if unknownResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /unknown-web-route status = %d, want 404", unknownResp.StatusCode)
	}

	// GET /api/status returns 200 ready.
	stResp, err := noRedirectClient.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var stPayload api.StatusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&stPayload); err != nil {
		_ = stResp.Body.Close()
		t.Fatalf("decode /api/status: %v", err)
	}
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !stPayload.Ready {
		t.Fatalf("live /api/status = %d %+v, want 200 ready", stResp.StatusCode, stPayload)
	}

	// Upload a clean HTML doc over HTTP POST /api/scan, verify 200 clean download,
	// then verify raw traversal /api/clean/discard/../<ref> returns 403 (not 301/200).
	cleanDoc := makeHTMLDoc("Live Serve Guard")
	uploadReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "report.html", cleanDoc)
	uploadResp, err := noRedirectClient.Do(uploadReq)
	if err != nil {
		t.Fatalf("POST /api/scan: %v", err)
	}
	var uploadRes model.ScanResult
	if err := json.NewDecoder(uploadResp.Body).Decode(&uploadRes); err != nil {
		_ = uploadResp.Body.Close()
		t.Fatalf("decode /api/scan: %v", err)
	}
	_ = uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK || uploadRes.Verdict != model.VerdictClean || uploadRes.StorageRef == "" {
		t.Fatalf("live POST /api/scan failed: status=%d res=%+v", uploadResp.StatusCode, uploadRes)
	}

	okDownload, err := noRedirectClient.Get(baseURL + "/api/clean/" + uploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET clean object: %v", err)
	}
	okBytes, _ := io.ReadAll(okDownload.Body)
	_ = okDownload.Body.Close()
	if okDownload.StatusCode != http.StatusOK || !bytes.Equal(okBytes, cleanDoc) {
		t.Fatalf("baseline clean download failed: status=%d len=%d", okDownload.StatusCode, len(okBytes))
	}

	traversalResp, err := noRedirectClient.Get(baseURL + "/api/clean/discard/../" + uploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET traversal clean object: %v", err)
	}
	traversalBody, _ := io.ReadAll(traversalResp.Body)
	_ = traversalResp.Body.Close()
	if traversalResp.StatusCode != http.StatusForbidden {
		t.Fatalf("live /api/clean/discard/../ status = %d, want 403 (body=%s)", traversalResp.StatusCode, traversalBody)
	}
	if bytes.Contains(traversalBody, cleanDoc) {
		t.Fatalf("traversal response leaked clean file contents")
	}

	// Verify live gRPC listener responds on Status RPC.
	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient(%s): %v", addrs.grpcAddr, err)
	}
	grpcClient := api.NewGRPCClient(conn)
	grpcCtx, grpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	grpcStatus, err := grpcClient.Status(grpcCtx)
	grpcCancel()
	_ = conn.Close()
	if err != nil || !grpcStatus.Ready {
		t.Fatalf("live gRPC Status = %+v, err=%v", grpcStatus, err)
	}

	cancel()
	select {
	case exitCode := <-doneCh:
		if exitCode != exitOK {
			t.Fatalf("serve shutdown exit = %d, want 0 (stderr=%s)", exitCode, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve graceful shutdown")
	}

	// 6. Direct NewHTTPMux/NewServerHTTPHandler leaves "/" unregistered (404) when
	// webHandler is nil, and mounts "/" with WrapRawPathGuard when non-nil.
	qKeyBytes, err := hex.DecodeString(env.qKeyHex)
	if err != nil {
		t.Fatalf("decode qKeyHex: %v", err)
	}
	objects, err := store.NewLocalObjectStore(env.cleanDir, env.quarantineDir, qKeyBytes)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	audit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	defer func() { _ = audit.Close() }()

	eng := engine.NewClamdClient(clamd.socketPath)
	pipeline := scanner.NewPipeline(eng, audit, objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea1Refuse,
	})

	nilWebSrv := httptest.NewServer(NewServerHTTPHandler(pipeline, audit, objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer nilWebSrv.Close()

	nilRootResp, err := noRedirectClient.Get(nilWebSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET / with nil webHandler: %v", err)
	}
	_ = nilRootResp.Body.Close()
	if nilRootResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET / with nil webHandler = %d, want 404", nilRootResp.StatusCode)
	}

	guardedSrv := httptest.NewServer(NewServerHTTPHandler(pipeline, audit, objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, web.NewHandler()))
	defer guardedSrv.Close()

	webResp, err := noRedirectClient.Get(guardedSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET / with web.NewHandler: %v", err)
	}
	webBody, _ := io.ReadAll(webResp.Body)
	_ = webResp.Body.Close()
	if webResp.StatusCode != http.StatusOK || !bytes.Contains(webBody, []byte("<h1>Document Scan Gate</h1>")) {
		t.Fatalf("GET / with web.NewHandler = %d, want 200 embedded console", webResp.StatusCode)
	}

	guardedTraversal, err := noRedirectClient.Get(guardedSrv.URL + "/api/clean/discard/../" + uploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET guarded traversal: %v", err)
	}
	_ = guardedTraversal.Body.Close()
	if guardedTraversal.StatusCode != http.StatusForbidden {
		t.Fatalf("NewServerHTTPHandler traversal status = %d, want 403", guardedTraversal.StatusCode)
	}
}

func TestServeMuxWebAndAPIParity(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))

	qKeyBytes, err := hex.DecodeString(env.qKeyHex)
	if err != nil {
		t.Fatalf("decode qKeyHex: %v", err)
	}
	objects, err := store.NewLocalObjectStore(env.cleanDir, env.quarantineDir, qKeyBytes)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	audit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	defer func() { _ = audit.Close() }()

	eng := engine.NewClamdClient(clamd.socketPath)
	pipeline := scanner.NewPipeline(eng, audit, objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea1Refuse,
	})

	srv := httptest.NewServer(NewServerHTTPHandler(pipeline, audit, objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, web.NewHandler()))
	defer srv.Close()

	client := &http.Client{
		Timeout: serveStartupTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. GET / serves the embedded self-contained Web console.
	rootResp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, err := io.ReadAll(rootResp.Body)
	_ = rootResp.Body.Close()
	if err != nil {
		t.Fatalf("read GET / body: %v", err)
	}
	if rootResp.StatusCode != http.StatusOK || rootResp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("GET / = %d ct=%q, want 200 text/html; charset=utf-8", rootResp.StatusCode, rootResp.Header.Get("Content-Type"))
	}
	for _, hook := range []string{"/api/status", "/api/scan", "/api/scan-path", "/api/scans", "/api/clean/"} {
		if !bytes.Contains(rootBody, []byte(hook)) {
			t.Fatalf("GET / HTML missing API hook %q", hook)
		}
	}

	// 2. GET /api/status reports ready engine & signature metadata.
	stResp, err := client.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var status api.StatusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&status); err != nil {
		_ = stResp.Body.Close()
		t.Fatalf("decode /api/status: %v", err)
	}
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !status.Ready || status.EngineVersion != testEngineVersion || status.SigVersion != testSigVersion {
		t.Fatalf("GET /api/status = %d %+v, want 200 ready", stResp.StatusCode, status)
	}

	// 3. POST /api/scan uploads a clean HTML document and returns structured findings + downloadable clean object.
	cleanDoc := makeHTMLDoc("UI-then-API Direct Upload")
	wantCleanSHA := sha256Hex(cleanDoc)
	uploadReq := buildMultipartUpload(t, srv.URL+"/api/scan", testTenant, "direct.html", cleanDoc)
	uploadResp, err := client.Do(uploadReq)
	if err != nil {
		t.Fatalf("POST /api/scan: %v", err)
	}
	var uploadRes model.ScanResult
	if err := json.NewDecoder(uploadResp.Body).Decode(&uploadRes); err != nil {
		_ = uploadResp.Body.Close()
		t.Fatalf("decode /api/scan: %v", err)
	}
	_ = uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK || uploadRes.Verdict != model.VerdictClean || uploadRes.OriginalSHA256 != wantCleanSHA || uploadRes.DeliveredSHA256 != wantCleanSHA || uploadRes.StorageRef == "" {
		t.Fatalf("POST /api/scan = %d %+v, want CLEAN with matching dual hashes", uploadResp.StatusCode, uploadRes)
	}

	cleanResp, err := client.Get(srv.URL + "/api/clean/" + uploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET /api/clean/%s: %v", uploadRes.StorageRef, err)
	}
	cleanBytes, err := io.ReadAll(cleanResp.Body)
	_ = cleanResp.Body.Close()
	if err != nil {
		t.Fatalf("read clean download: %v", err)
	}
	if cleanResp.StatusCode != http.StatusOK || !bytes.Equal(cleanBytes, cleanDoc) {
		t.Fatalf("GET /api/clean/%s = %d len=%d, want 200 exact bytes", uploadRes.StorageRef, cleanResp.StatusCode, len(cleanBytes))
	}
	if disp := cleanResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment;") {
		t.Fatalf("clean download Content-Disposition = %q, want attachment", disp)
	}
	if nosniff := cleanResp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("clean download X-Content-Type-Options = %q, want nosniff", nosniff)
	}

	// 4. POST /api/scan-path scans a staged directory with clean + active-content PDF.
	stagedDir := filepath.Join(env.stagingRoot, "parity-batch")
	writeFile(t, filepath.Join(stagedDir, "ok.html"), cleanDoc)
	writeFile(t, filepath.Join(stagedDir, "active.pdf"), makeActiveContentPDF())

	pathBody := fmt.Sprintf(`{"tenant":%q,"path":"parity-batch"}`, testTenant)
	pathResp, err := client.Post(srv.URL+"/api/scan-path", "application/json", strings.NewReader(pathBody))
	if err != nil {
		t.Fatalf("POST /api/scan-path: %v", err)
	}
	var batch model.BatchResult
	if err := json.NewDecoder(pathResp.Body).Decode(&batch); err != nil {
		_ = pathResp.Body.Close()
		t.Fatalf("decode /api/scan-path: %v", err)
	}
	_ = pathResp.Body.Close()
	if pathResp.StatusCode != http.StatusOK || batch.Total != 2 || batch.Clean != 1 || batch.Blocked != 1 {
		t.Fatalf("POST /api/scan-path = %d %+v, want Total=2 Clean=1 Blocked=1", pathResp.StatusCode, batch)
	}

	// 5. GET /api/scans lists audit records created by both /api/scan and /api/scan-path.
	scansResp, err := client.Get(srv.URL + "/api/scans?limit=10")
	if err != nil {
		t.Fatalf("GET /api/scans: %v", err)
	}
	var scansPayload api.ScansResponse
	if err := json.NewDecoder(scansResp.Body).Decode(&scansPayload); err != nil {
		_ = scansResp.Body.Close()
		t.Fatalf("decode /api/scans: %v", err)
	}
	_ = scansResp.Body.Close()
	if scansResp.StatusCode != http.StatusOK || scansPayload.Count < 3 || len(scansPayload.Scans) < 3 {
		t.Fatalf("GET /api/scans = %d %+v, want Count >= 3", scansResp.StatusCode, scansPayload)
	}

	// 6. Pre-mux traversal guard stays active alongside web.NewHandler().
	traversalResp, err := client.Get(srv.URL + "/api/clean/discard/../" + uploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET /api/clean traversal: %v", err)
	}
	traversalBody, _ := io.ReadAll(traversalResp.Body)
	_ = traversalResp.Body.Close()
	if traversalResp.StatusCode != http.StatusForbidden || bytes.Contains(traversalBody, cleanDoc) {
		t.Fatalf("GET traversal = %d, want 403 without leaking clean bytes", traversalResp.StatusCode)
	}
}

func TestServeRapidHTTPAndGRPCShutdown(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	localGetenv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        "",
		envQuarantineKey: "",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"}, &serveOut, &serveErr, localGetenv, func(httpAddr, grpcAddr string) {
			readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
		})
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("serve exited early with code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	client := &http.Client{
		Timeout: serveStartupTimeout,
	}

	// Exercise rapid HTTP requests leaving pooled keep-alive connections open,
	// plus an idle pre-opened TCP connection (simulating http.Transport speculative
	// dial / health-probe connection in http.StateNew) and an active gRPC client.
	for i := 0; i < rapidHTTPBurstCount; i++ {
		stResp, err := client.Get(baseURL + "/api/status")
		if err != nil {
			t.Fatalf("GET /api/status #%d: %v", i, err)
		}
		var stPayload api.StatusResponse
		if err := json.NewDecoder(stResp.Body).Decode(&stPayload); err != nil {
			_ = stResp.Body.Close()
			t.Fatalf("decode /api/status #%d: %v", i, err)
		}
		_ = stResp.Body.Close()
		if stResp.StatusCode != http.StatusOK || !stPayload.Ready {
			t.Fatalf("GET /api/status #%d = %d %+v, want 200 ready", i, stResp.StatusCode, stPayload)
		}
	}

	idleConn, err := net.DialTimeout("tcp", addrs.httpAddr, serveStartupTimeout)
	if err != nil {
		t.Fatalf("dial idle HTTP TCP conn: %v", err)
	}
	defer func() { _ = idleConn.Close() }()

	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient(%s): %v", addrs.grpcAddr, err)
	}
	defer func() { _ = conn.Close() }()

	grpcClient := api.NewGRPCClient(conn)
	grpcCtx, grpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	grpcStatus, err := grpcClient.Status(grpcCtx)
	grpcCancel()
	if err != nil || !grpcStatus.Ready {
		t.Fatalf("live gRPC Status = %+v, err=%v", grpcStatus, err)
	}

	cancel()
	select {
	case exitCode := <-doneCh:
		if exitCode != exitOK {
			t.Fatalf("serve shutdown exit = %d, want 0 (stderr=%s)", exitCode, serveErr.String())
		}
	case <-time.After(rapidShutdownTimeout):
		t.Fatalf("timed out waiting for rapid serve graceful shutdown after %s", rapidShutdownTimeout)
	}
}

func buildMultipartUpload(t *testing.T, targetURL, tenant, filename string, content []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	boundary := "----scangateCliTestBoundary"
	fmt.Fprintf(&body, "--%s\r\nContent-Disposition: form-data; name=\"tenant\"\r\n\r\n%s\r\n", boundary, tenant)
	fmt.Fprintf(&body, "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, filename)
	body.Write(content)
	body.WriteString("\r\n")
	fmt.Fprintf(&body, "--%s--\r\n", boundary)

	req, err := http.NewRequest(http.MethodPost, targetURL, &body)
	if err != nil {
		t.Fatalf("NewRequest multipart: %v", err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	return req
}

func scanCleanViaCLI(t *testing.T, getenv func(string) string, tenant, filename string, data []byte) model.ScanResult {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"scan", "--stdin", filename, "--tenant", tenant, "--json"}, bytes.NewReader(data), &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("seed scan %s (%s) exit=%d stderr=%s stdout=%s", filename, tenant, code, errBuf.String(), out.String())
	}
	var res model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode seed scan %s: %v (raw=%s)", filename, err, out.String())
	}
	if res.Verdict != model.VerdictClean || res.StorageRef == "" {
		t.Fatalf("seed scan %s not clean: %+v", filename, res)
	}
	return res
}

func TestCLIRescanIncidentsAndFalsePositive(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	getenv := env.getenv(clamd.socketPath, map[string]string{"PATH": ""})

	// 1. Seed initial clean documents for two tenants under baseline signature version.
	alphaClean := makeHTMLDoc("Alpha Stays Clean")
	alphaLate := []byte("<!doctype html><html><body>LATE-SIG-MARKER alpha</body></html>")
	betaLate := []byte("<!doctype html><html><body>LATE-SIG-MARKER beta</body></html>")

	alphaCleanRes := scanCleanViaCLI(t, getenv, testTenant, "alpha-ok.html", alphaClean)
	alphaLateRes := scanCleanViaCLI(t, getenv, testTenant, "alpha-late.html", alphaLate)
	betaLateRes := scanCleanViaCLI(t, getenv, testTenantBeta, "beta-late.html", betaLate)

	// Seed last_sig_version in audit store to verify PrevSigVersion tracking on CLI rescan.
	seedAudit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("open seed audit store: %v", err)
	}
	if err := seedAudit.SetRescanState(context.Background(), rescanStateLastSigKey, testSigVersion); err != nil {
		_ = seedAudit.Close()
		t.Fatalf("seed last_sig_version: %v", err)
	}
	_ = seedAudit.Close()

	// 2. Verify initial incidents list is empty without requiring clamd socket.
	noClamdGetenv := env.getenv("", nil)
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"incidents", "--json"}, nil, &out, &errBuf, noClamdGetenv)
	if code != exitOK {
		t.Fatalf("initial incidents exit=%d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var emptyIncidents api.IncidentsResponse
	if err := json.Unmarshal(out.Bytes(), &emptyIncidents); err != nil {
		t.Fatalf("decode initial incidents: %v (raw=%s)", err, out.String())
	}
	if emptyIncidents.Count != 0 || len(emptyIncidents.Incidents) != 0 {
		t.Fatalf("initial incidents = %+v, want empty", emptyIncidents)
	}

	// 3. Upgrade signatures so LATE-SIG-MARKER triggers, then rescan only tenant-alpha.
	clamd.setSigVersion(testUpgradedSigVersion)
	clamd.setLateHit("LATE-SIG-MARKER", testLateRule)

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"rescan", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("rescan tenant-alpha exit=%d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	var alphaSummary model.RescanSummary
	if err := json.Unmarshal(out.Bytes(), &alphaSummary); err != nil {
		t.Fatalf("decode alpha RescanSummary: %v (raw=%s)", err, out.String())
	}
	if alphaSummary.Scanned != 2 || alphaSummary.Clean != 1 || alphaSummary.LateHits != 1 || alphaSummary.Errors != 0 {
		t.Fatalf("unexpected alpha rescan summary: %+v", alphaSummary)
	}
	if len(alphaSummary.Incidents) != 1 {
		t.Fatalf("alpha incidents len = %d, want 1 (%+v)", len(alphaSummary.Incidents), alphaSummary.Incidents)
	}
	alphaInc := alphaSummary.Incidents[0]
	if alphaInc.Tenant != testTenant || alphaInc.StorageRef != alphaLateRes.StorageRef || alphaInc.QuarantineRef == "" {
		t.Fatalf("unexpected alpha incident refs: %+v", alphaInc)
	}
	if alphaInc.PrevSigVersion != testSigVersion || alphaInc.NewSigVersion != testUpgradedSigVersion || alphaInc.ThreatRule != testLateRule {
		t.Fatalf("unexpected alpha incident sig/rule: %+v", alphaInc)
	}

	// Clean copy of alpha-late removed; alpha-ok and beta-late remain intact in clean storage.
	if _, err := os.Stat(filepath.Join(env.cleanDir, filepath.FromSlash(alphaLateRes.StorageRef))); !os.IsNotExist(err) {
		t.Fatalf("alpha late-hit clean copy still present: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(env.cleanDir, filepath.FromSlash(alphaCleanRes.StorageRef))); err != nil {
		t.Fatalf("alpha clean object missing after rescan: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.cleanDir, filepath.FromSlash(betaLateRes.StorageRef))); err != nil {
		t.Fatalf("beta object unexpectedly modified during alpha rescan: %v", err)
	}

	// 4. Rescan tenant-beta using --prefix and key-value output (--json=false).
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"rescan", "--prefix", "scans/" + testTenantBeta + "/", "--json=false"}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("rescan beta kv exit=%d, want 0 (stderr=%s)", code, errBuf.String())
	}
	kvRescan := out.String()
	for _, wantSubstr := range []string{"rescan=", "scanned=1", "late_hits=1", "incident=", `tenant="tenant-beta"`, testLateRule} {
		if !strings.Contains(kvRescan, wantSubstr) {
			t.Fatalf("rescan kv output missing %q: %s", wantSubstr, kvRescan)
		}
	}

	// 5. Query incidents with tenant filter (JSON) and limit + key-value mode.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"incidents", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, noClamdGetenv)
	if code != exitOK {
		t.Fatalf("incidents tenant-alpha exit=%d stderr=%s", code, errBuf.String())
	}
	var alphaIncidents api.IncidentsResponse
	if err := json.Unmarshal(out.Bytes(), &alphaIncidents); err != nil {
		t.Fatalf("decode alpha incidents: %v", err)
	}
	if alphaIncidents.Count != 1 || len(alphaIncidents.Incidents) != 1 || alphaIncidents.Incidents[0].Tenant != testTenant {
		t.Fatalf("filtered incidents = %+v, want 1 alpha incident", alphaIncidents)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"incidents", "--limit", "1", "--json=false"}, nil, &out, &errBuf, noClamdGetenv)
	if code != exitOK {
		t.Fatalf("incidents kv exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "count=1\n") || !strings.Contains(out.String(), "incident=") {
		t.Fatalf("unexpected incidents kv output: %s", out.String())
	}

	// 6. Negative-path validation and stale-signature fail-closed checks preserve remaining clean objects.
	invalidCalls := [][]string{
		{"rescan", "--tenant", "../bad"},
		{"rescan", "--prefix", "../escape"},
		{"rescan", "--prefix", "quarantine/x"},
		{"incidents", "--limit", "0"},
		{"incidents", "--limit", "1001"},
		{"incidents", "--tenant", "../bad"},
	}
	for _, args := range invalidCalls {
		out.Reset()
		errBuf.Reset()
		if got := runCLI(args, nil, &out, &errBuf, getenv); got == exitOK {
			t.Fatalf("runCLI(%v) = 0, want non-zero validation failure", args)
		}
	}

	clamd.setSigTime(now.Add(-nineDaysAge))
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"rescan", "--json"}, nil, &out, &errBuf, getenv)
	if code != exitFail {
		t.Fatalf("stale rescan exit=%d, want 1 (stderr=%s)", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(env.cleanDir, filepath.FromSlash(alphaCleanRes.StorageRef))); err != nil {
		t.Fatalf("stale rescan deleted clean object: %v", err)
	}

	// 7. false-positive add creates scangate-allow.fp and rejects invalid arguments.
	fpDBDir := filepath.Join(env.root, "clamdb")
	if err := os.MkdirAll(fpDBDir, testDirPerm); err != nil {
		t.Fatalf("mkdir fpDBDir: %v", err)
	}
	sampleDigest := strings.ToUpper(sha256Hex([]byte("false-positive-sample")))
	wantLower := strings.ToLower(sampleDigest)

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"false-positive", "add",
		"--db-dir", fpDBDir,
		"--sha256", sampleDigest,
		"--size", fmt.Sprintf("%d", testFPSize),
		"--name", testFPName,
		"--json",
	}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("false-positive add exit=%d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var fpOut falsePositiveAddResult
	if err := json.Unmarshal(out.Bytes(), &fpOut); err != nil {
		t.Fatalf("decode false-positive output: %v (raw=%s)", err, out.String())
	}
	wantFPPath := filepath.Join(fpDBDir, "scangate-allow.fp")
	wantEntry := fmt.Sprintf("%s:%d:%s", wantLower, testFPSize, testFPName)
	if fpOut.Path != wantFPPath || fpOut.Entry != wantEntry {
		t.Fatalf("unexpected false-positive JSON: %+v", fpOut)
	}
	fpBytes, err := os.ReadFile(wantFPPath)
	if err != nil {
		t.Fatalf("read %s: %v", wantFPPath, err)
	}
	if string(fpBytes) != wantEntry+"\n" {
		t.Fatalf("scangate-allow.fp = %q, want %q", string(fpBytes), wantEntry+"\n")
	}

	// Key-value false-positive add output and invalid inputs.
	secondDigest := sha256Hex([]byte("false-positive-second"))
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"false-positive", "add",
		"--db-dir", fpDBDir,
		"--sha256", secondDigest,
		"--size", "42",
		"--name", "Doc.FP.Second",
		"--json=false",
	}, nil, &out, &errBuf, getenv)
	if code != exitOK || !strings.Contains(out.String(), "path="+wantFPPath) || !strings.Contains(out.String(), "entry="+secondDigest+":42:Doc.FP.Second") {
		t.Fatalf("false-positive kv failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	badFPCalls := [][]string{
		{"false-positive"},
		{"false-positive", "delete"},
		{"false-positive", "add", "--sha256", wantLower, "--size", "10", "--name", testFPName},
		{"false-positive", "add", "--db-dir", fpDBDir, "--sha256", "not-hex", "--size", "10", "--name", testFPName},
		{"false-positive", "add", "--db-dir", fpDBDir, "--sha256", wantLower, "--size", "0", "--name", testFPName},
		{"false-positive", "add", "--db-dir", fpDBDir, "--sha256", wantLower, "--size", "10", "--name", "bad:rule"},
	}
	for _, args := range badFPCalls {
		out.Reset()
		errBuf.Reset()
		if got := runCLI(args, nil, &out, &errBuf, getenv); got == exitOK {
			t.Fatalf("runCLI(%v) = 0, want non-zero failure", args)
		}
	}
}

func TestServeRescanWatcherAndGRPCIncidents(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))

	// 1. Negative/invalid GATEWAY_RESCAN_INTERVAL fails closed at startup; 0 disables watcher.
	for _, badInterval := range []string{"-5s", "not-a-duration"} {
		var out, errBuf bytes.Buffer
		badGetenv := env.getenv(clamd.socketPath, map[string]string{envRescanInterval: badInterval})
		code := runServeContext(context.Background(), []string{"--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"}, &out, &errBuf, badGetenv, nil)
		if code != exitFail || !strings.Contains(errBuf.String(), envRescanInterval) {
			t.Fatalf("bad %s=%q: code=%d stderr=%q", envRescanInterval, badInterval, code, errBuf.String())
		}
	}

	// Direct disabled watcher guard check: interval <= 0 never invokes clamd.
	callsBefore := clamd.instreamCalls.Load()
	noopStop := startRescanWatcher(context.Background(), nil, nil, 0, nil)
	noopStop()
	if clamd.instreamCalls.Load() != callsBefore {
		t.Fatalf("disabled watcher altered clamd calls")
	}

	// Seed baseline signature version so watcher detects the bump from 27600 -> 27606.
	seedAudit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("open seed audit store: %v", err)
	}
	if err := seedAudit.SetRescanState(context.Background(), rescanStateLastSigKey, testSigVersion); err != nil {
		_ = seedAudit.Close()
		t.Fatalf("seed last_sig_version: %v", err)
	}
	if err := seedAudit.SetRescanState(context.Background(), rescanStateLastRunKey, now.Format(time.RFC3339Nano)); err != nil {
		_ = seedAudit.Close()
		t.Fatalf("seed last_rescan_at: %v", err)
	}
	_ = seedAudit.Close()

	// 2. Start serve with positive --rescan-interval and live NewGRPCServerWithAudit.
	localGetenv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        "",
		envQuarantineKey: "",
		envRetainFiles:   "true",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(
			ctx,
			[]string{
				"--http-addr", "127.0.0.1:0",
				"--grpc-addr", "127.0.0.1:0",
				"--rescan-interval", testWatcherInterval.String(),
			},
			&serveOut,
			&serveErr,
			localGetenv,
			func(httpAddr, grpcAddr string) {
				readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
			},
		)
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("serve exited early with code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	httpClient := &http.Client{Timeout: serveStartupTimeout}

	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient(%s): %v", addrs.grpcAddr, err)
	}
	defer func() { _ = conn.Close() }()
	grpcClient := api.NewGRPCClient(conn)

	// Upload a clean HTML document containing WATCHER-LATE-MARKER under sig 27600.
	watcherDoc := []byte("<!doctype html><html><body>WATCHER-LATE-MARKER payload</body></html>")
	uploadReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "watcher-doc.html", watcherDoc)
	uploadResp, err := httpClient.Do(uploadReq)
	if err != nil {
		t.Fatalf("POST /api/scan: %v", err)
	}
	var uploadRes model.ScanResult
	if err := json.NewDecoder(uploadResp.Body).Decode(&uploadRes); err != nil {
		_ = uploadResp.Body.Close()
		t.Fatalf("decode /api/scan: %v", err)
	}
	_ = uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK || uploadRes.Verdict != model.VerdictClean || uploadRes.StorageRef == "" {
		t.Fatalf("upload failed: status=%d res=%+v", uploadResp.StatusCode, uploadRes)
	}

	// Verify live gRPC ListIncidents initially returns 0 incidents.
	listCtx, listCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	initialInc, err := grpcClient.ListIncidents(listCtx, 10, "")
	listCancel()
	if err != nil {
		t.Fatalf("initial gRPC ListIncidents failed: %v", err)
	}
	if initialInc.Count != 0 {
		t.Fatalf("initial gRPC ListIncidents count = %d, want 0", initialInc.Count)
	}

	// 3. Atomically bump mock SigVersion to 27606 and arm late-hit rule; wait for watcher to quarantine it.
	clamd.setSigAndLateHit(testWatcherSigVersion, "WATCHER-LATE-MARKER", testWatcherLateRule)

	waitForIncidentCount := func(wantCount int) api.IncidentsResponse {
		deadline := time.Now().Add(testWatcherPollTimeout)
		for time.Now().Before(deadline) {
			rpcCtx, rpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
			resp, err := grpcClient.ListIncidents(rpcCtx, 20, "")
			rpcCancel()
			if err == nil && resp.Count >= wantCount {
				return resp
			}
			time.Sleep(testWatcherPollStep)
		}
		t.Fatalf("timed out waiting for %d watcher incident(s)", wantCount)
		return api.IncidentsResponse{}
	}

	incResp := waitForIncidentCount(1)
	inc := incResp.Incidents[0]
	if inc.Tenant != testTenant || inc.StorageRef != uploadRes.StorageRef || inc.QuarantineRef == "" {
		t.Fatalf("watcher incident refs mismatch: %+v", inc)
	}
	if inc.PrevSigVersion != testSigVersion || inc.NewSigVersion != testWatcherSigVersion || inc.ThreatRule != testWatcherLateRule {
		t.Fatalf("watcher incident sig/rule mismatch: %+v", inc)
	}

	// Clean download must return 404 once the watcher pass finishes deleting the compromised clean copy.
	waitForClean404 := func(storageRef string) {
		deadline := time.Now().Add(testWatcherPollTimeout)
		for time.Now().Before(deadline) {
			dlResp, err := httpClient.Get(baseURL + "/api/clean/" + storageRef)
			if err != nil {
				t.Fatalf("GET /api/clean after watcher quarantine: %v", err)
			}
			_ = dlResp.Body.Close()
			if dlResp.StatusCode == http.StatusNotFound {
				return
			}
			time.Sleep(testWatcherPollStep)
		}
		t.Fatalf("timed out waiting for GET /api/clean/%s to return 404", storageRef)
	}
	waitForClean404(uploadRes.StorageRef)

	// 4. Upload a second doc and trigger a scheduled periodic rescan without changing SigVersion.
	scheduledDoc := []byte("<!doctype html><html><body>SCHEDULED-LATE-MARKER payload</body></html>")
	schedReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "scheduled-doc.html", scheduledDoc)
	schedResp, err := httpClient.Do(schedReq)
	if err != nil {
		t.Fatalf("POST /api/scan scheduledDoc: %v", err)
	}
	var schedRes model.ScanResult
	if err := json.NewDecoder(schedResp.Body).Decode(&schedRes); err != nil {
		_ = schedResp.Body.Close()
		t.Fatalf("decode scheduled /api/scan: %v", err)
	}
	_ = schedResp.Body.Close()
	if schedResp.StatusCode != http.StatusOK || schedRes.Verdict != model.VerdictClean {
		t.Fatalf("scheduledDoc upload failed: status=%d res=%+v", schedResp.StatusCode, schedRes)
	}

	clamd.setLateHit("SCHEDULED-LATE-MARKER", testScheduledLateRule)
	incResp2 := waitForIncidentCount(2)
	if incResp2.Incidents[0].ThreatRule != testScheduledLateRule && incResp2.Incidents[1].ThreatRule != testScheduledLateRule {
		t.Fatalf("expected scheduled late hit %q in incidents: %+v", testScheduledLateRule, incResp2.Incidents)
	}
	waitForClean404(schedRes.StorageRef)

	// Cancel serve context and confirm clean shutdown, then verify persisted last_sig_version.
	cancel()
	select {
	case exitCode := <-doneCh:
		if exitCode != exitOK {
			t.Fatalf("serve shutdown exit = %d, want 0 (stderr=%s)", exitCode, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve graceful shutdown")
	}

	checkAudit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("reopen audit store: %v", err)
	}
	defer func() { _ = checkAudit.Close() }()
	gotSig, err := checkAudit.GetRescanState(context.Background(), rescanStateLastSigKey)
	if err != nil {
		t.Fatalf("GetRescanState(%q): %v", rescanStateLastSigKey, err)
	}
	if gotSig != testWatcherSigVersion {
		t.Fatalf("persisted %s = %q, want %q", rescanStateLastSigKey, gotSig, testWatcherSigVersion)
	}
}

func makeLabTestDOCX(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := []struct {
		name string
		data []byte
	}{
		{
			name: "[Content_Types].xml",
			data: []byte(`<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`),
		},
		{
			name: "word/document.xml",
			data: []byte(`<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Lab fixture</w:t></w:r></w:p></w:body></w:document>`),
		},
		{
			name: "word/vbaProject.bin",
			data: []byte("dummy-vba-macro-fixture"),
		},
	}
	for _, entry := range entries {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatalf("write zip entry %s: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func findCohortStats(t *testing.T, cohorts []lab.CohortStats, bucket lab.CohortBucket) lab.CohortStats {
	t.Helper()
	for _, c := range cohorts {
		if c.Cohort == bucket {
			return c
		}
	}
	t.Fatalf("missing cohort %q in report cohorts: %+v", bucket, cohorts)
	return lab.CohortStats{}
}

func TestCLILabEvalIsolationAndReports(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	clamd.setLateHit("LAB-DAY7-KNOWN-MARKER", "Test.Lab.Day7-1")
	getenv := env.getenv(clamd.socketPath, map[string]string{"PATH": ""})

	// Build a valid disk corpus + manifest before testing isolation refusal.
	labDir := filepath.Join(env.root, "isolated-lab")
	day0DOCX := makeLabTestDOCX(t)
	day0PDF := makeActiveContentPDF()
	day7HTML := []byte("<!doctype html><html><body><p>LAB-DAY7-KNOWN-MARKER</p></body></html>")
	cleanMD := []byte("# Clean Lab Doc\n\nHarmless markdown baseline.\n")

	writeFile(t, filepath.Join(labDir, "day0", "macro.docx"), day0DOCX)
	writeFile(t, filepath.Join(labDir, "day0", "active.pdf"), day0PDF)
	writeFile(t, filepath.Join(labDir, "day7", "known.html"), day7HTML)
	writeFile(t, filepath.Join(labDir, "clean", "ok.md"), cleanMD)

	manifest := lab.Manifest{
		ManifestVersion: "1",
		LabID:           "q4-isolated-lab",
		Samples: []lab.Sample{
			{ID: "d0-docx", RelPath: "day0/macro.docx", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictBlocked, SHA256: sha256Hex(day0DOCX)},
			{ID: "d0-pdf", RelPath: "day0/active.pdf", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictBlocked, SHA256: sha256Hex(day0PDF)},
			{ID: "d7-html", RelPath: "day7/known.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected, SHA256: sha256Hex(day7HTML)},
			{ID: "clean-md", RelPath: "clean/ok.md", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean, SHA256: sha256Hex(cleanMD)},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manifestPath := filepath.Join(env.root, "lab-manifest.json")
	writeFile(t, manifestPath, manifestBytes)

	// 1. Refuse file-backed manifest without --isolated-lab or SCAN_LAB_ISOLATED=1.
	refusedJSON := filepath.Join(env.root, "reports", "refused.json")
	refusedHTML := filepath.Join(env.root, "reports", "refused.html")
	callsBeforeRefusal := clamd.instreamCalls.Load()
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
		"--out-json", refusedJSON,
		"--out-html", refusedHTML,
	}, nil, &out, &errBuf, getenv)
	if code == exitOK || !strings.Contains(errBuf.String(), "--isolated-lab") || !strings.Contains(errBuf.String(), envLabIsolated) {
		t.Fatalf("unisolated manifest run: code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	if clamd.instreamCalls.Load() != callsBeforeRefusal {
		t.Fatalf("unisolated manifest run invoked clamd (%d -> %d)", callsBeforeRefusal, clamd.instreamCalls.Load())
	}
	for _, p := range []string{refusedJSON, refusedHTML} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("refused run should not create %s (stat err=%v)", p, err)
		}
	}

	// Explicit --isolated-lab=false overrides SCAN_LAB_ISOLATED=1 fail-closed.
	out.Reset()
	errBuf.Reset()
	isoEnv := env.getenv(clamd.socketPath, map[string]string{envLabIsolated: "1"})
	code = runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
		"--isolated-lab=false",
	}, nil, &out, &errBuf, isoEnv)
	if code == exitOK {
		t.Fatalf("--isolated-lab=false with %s=1 succeeded, want non-zero refusal", envLabIsolated)
	}

	// 2. --synthetic-smoke generates JSON + self-contained HTML reports without --isolated-lab.
	smokeJSON := filepath.Join(env.root, "reports", "smoke.json")
	smokeHTML := filepath.Join(env.root, "reports", "smoke.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--synthetic-smoke",
		"--out-json", smokeJSON,
		"--out-html", smokeHTML,
	}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("synthetic-smoke failed: code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	var smokeStdoutReport lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &smokeStdoutReport); err != nil {
		t.Fatalf("decode smoke stdout JSON: %v (raw=%s)", err, out.String())
	}
	smokeFileBytes, err := os.ReadFile(smokeJSON)
	if err != nil {
		t.Fatalf("read smoke JSON %s: %v", smokeJSON, err)
	}
	var smokeFileReport lab.LabReport
	if err := json.Unmarshal(smokeFileBytes, &smokeFileReport); err != nil {
		t.Fatalf("decode smoke file JSON: %v", err)
	}
	if smokeFileReport.TotalSamples != 5 || smokeFileReport.LabID != syntheticSmokeLabID || smokeFileReport.SigVersion != testSigVersion {
		t.Fatalf("unexpected smoke report summary: %+v", smokeFileReport)
	}
	if smokeFileReport.ReportID != smokeStdoutReport.ReportID || len(smokeFileReport.ParityMatrix) != 16 {
		t.Fatalf("smoke stdout/file mismatch or bad parity len=%d", len(smokeFileReport.ParityMatrix))
	}
	smokeClean := findCohortStats(t, smokeFileReport.Cohorts, lab.CohortClean)
	smokeDay0 := findCohortStats(t, smokeFileReport.Cohorts, lab.CohortDay0)
	if smokeClean.Total != 3 || smokeClean.Clean != 3 || smokeClean.FalsePositiveRate != 0.0 {
		t.Fatalf("unexpected smoke clean cohort: %+v", smokeClean)
	}
	if smokeDay0.Total != 2 || smokeDay0.Blocked != 2 || smokeDay0.NeutralizedRate != 1.0 {
		t.Fatalf("unexpected smoke day0 cohort: %+v", smokeDay0)
	}
	smokeHTMLBytes, err := os.ReadFile(smokeHTML)
	if err != nil {
		t.Fatalf("read smoke HTML %s: %v", smokeHTML, err)
	}
	smokeHTMLStr := string(smokeHTMLBytes)
	for _, wantSubstr := range []string{"<!DOCTYPE html>", syntheticSmokeLabID, "16-Feature Commercial Parity Matrix", "<svg"} {
		if !strings.Contains(smokeHTMLStr, wantSubstr) {
			t.Fatalf("smoke HTML missing %q", wantSubstr)
		}
	}

	// Text mode (--json=false) emits summary and cohort lines.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"lab-eval", "--synthetic-smoke", "--json=false"}, nil, &out, &errBuf, getenv)
	if code != exitOK || !strings.Contains(out.String(), `lab_id="synthetic-smoke"`) || !strings.Contains(out.String(), "cohort=day0") {
		t.Fatalf("synthetic-smoke --json=false failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	// 3. Isolated manifest execution via --isolated-lab and via SCAN_LAB_ISOLATED=1.
	isoJSON := filepath.Join(env.root, "reports", "isolated.json")
	isoHTML := filepath.Join(env.root, "reports", "isolated.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
		"--isolated-lab",
		"--workers", "2",
		"--out-json", isoJSON,
		"--out-html", isoHTML,
	}, nil, &out, &errBuf, getenv)
	if code != exitOK {
		t.Fatalf("isolated manifest run failed: code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	var isoReport lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &isoReport); err != nil {
		t.Fatalf("decode isolated report JSON: %v", err)
	}
	if isoReport.TotalSamples != 4 || isoReport.LabID != "q4-isolated-lab" || !isoReport.Area4TargetsMet {
		t.Fatalf("unexpected isolated report: %+v", isoReport)
	}
	isoDay0 := findCohortStats(t, isoReport.Cohorts, lab.CohortDay0)
	isoDay7 := findCohortStats(t, isoReport.Cohorts, lab.CohortDay7)
	isoClean := findCohortStats(t, isoReport.Cohorts, lab.CohortClean)
	if isoDay0.Blocked != 2 || isoDay0.NeutralizedRate != 1.0 || isoDay7.Infected != 1 || isoDay7.DetectedRate != 1.0 || isoClean.Clean != 1 || isoClean.FalsePositiveRate != 0.0 {
		t.Fatalf("unexpected isolated cohorts: day0=%+v day7=%+v clean=%+v", isoDay0, isoDay7, isoClean)
	}
	if _, err := os.Stat(isoJSON); err != nil {
		t.Fatalf("expected isolated JSON report %s: %v", isoJSON, err)
	}
	if _, err := os.Stat(isoHTML); err != nil {
		t.Fatalf("expected isolated HTML report %s: %v", isoHTML, err)
	}

	// Same manifest authorized via SCAN_LAB_ISOLATED=1 environment variable.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
	}, nil, &out, &errBuf, isoEnv)
	if code != exitOK {
		t.Fatalf("SCAN_LAB_ISOLATED=1 run failed: code=%d stderr=%q", code, errBuf.String())
	}

	// 4. Stale signatures (>7d) and unreachable clamd fail closed with non-zero exit.
	clamd.setSigTime(now.Add(-nineDaysAge))
	staleJSON := filepath.Join(env.root, "reports", "stale.json")
	staleHTML := filepath.Join(env.root, "reports", "stale.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--synthetic-smoke",
		"--out-json", staleJSON,
		"--out-html", staleHTML,
	}, nil, &out, &errBuf, getenv)
	if code != exitFail || !strings.Contains(errBuf.String(), "expired") {
		t.Fatalf("stale clamd lab-eval: code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	for _, p := range []string{staleJSON, staleHTML} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("stale run should not write %s (stat err=%v)", p, err)
		}
	}

	// Unreachable clamd socket fails closed with exitFail.
	out.Reset()
	errBuf.Reset()
	downEnv := env.getenv(filepath.Join(env.root, "missing-clamd.sock"), nil)
	code = runCLI([]string{"lab-eval", "--synthetic-smoke"}, nil, &out, &errBuf, downEnv)
	if code != exitFail || !strings.Contains(errBuf.String(), "unreachable") {
		t.Fatalf("unreachable clamd lab-eval: code=%d stderr=%q", code, errBuf.String())
	}

	// Invalid flag combinations fail usage.
	for _, badArgs := range [][]string{
		{"lab-eval"},
		{"lab-eval", "--synthetic-smoke", "--manifest", manifestPath},
		{"lab-eval", "--lab-dir", labDir, "--isolated-lab"},
	} {
		out.Reset()
		errBuf.Reset()
		if got := runCLI(badArgs, nil, &out, &errBuf, getenv); got != exitUsage {
			t.Fatalf("runCLI(%v) = %d, want exitUsage (%d)", badArgs, got, exitUsage)
		}
	}
}

const (
	testEngine2Version = "2.9.0-ml"
	testEngine2SigVer  = "ml-20261117"
	testEngine2Rule    = "Engine2.ML.Behavior-1"
	testEngine2Late    = "Engine2.Late.Cloudless-1"
	testSuspectRule    = "YARA.Review.Doc-1"
)

type mockEngine2Hit struct {
	token   []byte
	verdict model.Verdict
	reason  model.Reason
	rule    string
}

type mockEngine2Server struct {
	srv           *httptest.Server
	mu            sync.RWMutex
	ready         bool
	engineVersion string
	sigVersion    string
	sigTimestamp  time.Time
	expectedKey   string
	dialect       string
	hits          []mockEngine2Hit
	seenKeys      []string
	statusCalls   atomic.Int32
	scanCalls     atomic.Int32
}

func startMockEngine2(t *testing.T, expectedKey string, dialect string, sigTS time.Time) *mockEngine2Server {
	t.Helper()
	m := &mockEngine2Server{
		ready:         true,
		engineVersion: testEngine2Version,
		sigVersion:    testEngine2SigVer,
		sigTimestamp:  sigTS,
		expectedKey:   expectedKey,
		dialect:       dialect,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockEngine2Server) setReady(ready bool) {
	m.mu.Lock()
	m.ready = ready
	m.mu.Unlock()
}

func (m *mockEngine2Server) addHit(token string, verdict model.Verdict, reason model.Reason, rule string) {
	m.mu.Lock()
	m.hits = append(m.hits, mockEngine2Hit{
		token:   []byte(token),
		verdict: verdict,
		reason:  reason,
		rule:    rule,
	})
	m.mu.Unlock()
}

func (m *mockEngine2Server) setHits(hits ...mockEngine2Hit) {
	m.mu.Lock()
	m.hits = append([]mockEngine2Hit(nil), hits...)
	m.mu.Unlock()
}

func (m *mockEngine2Server) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.expectedKey == "" {
		return true
	}
	headerName := "X-Api-Key"
	if m.dialect == engine.DialectCoreV4 {
		headerName = "Apikey"
	}
	got := r.Header.Get(headerName)
	m.seenKeys = append(m.seenKeys, got)
	return got == m.expectedKey
}

func (m *mockEngine2Server) handle(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	m.mu.RLock()
	ready := m.ready
	engVer := m.engineVersion
	sigVer := m.sigVersion
	sigTS := m.sigTimestamp
	dialect := m.dialect
	hits := append([]mockEngine2Hit(nil), m.hits...)
	m.mu.RUnlock()

	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/status" || r.URL.Path == "/readyz"):
		m.statusCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if dialect == engine.DialectCoreV4 {
			statusText := "ready"
			if !ready {
				statusText = "not_ready"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ready":            ready,
				"status":           statusText,
				"engine_version":   engVer,
				"database_version": sigVer,
				"detail":           "core_v4 sidecar",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ready":          ready,
			"engine_version": engVer,
			"sig_version":    sigVer,
			"sig_timestamp":  sigTS.UTC().Format(time.RFC3339Nano),
			"detail":         "standard sidecar",
		})

	case r.Method == http.MethodPost && (r.URL.Path == "/scan" || r.URL.Path == "/file"):
		m.scanCalls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		verdict := model.VerdictClean
		reason := model.ReasonNone
		rule := ""
		detail := "clean"
		for _, h := range hits {
			if len(h.token) > 0 && bytes.Contains(body, h.token) {
				verdict = h.verdict
				reason = h.reason
				rule = h.rule
				detail = "matched " + h.rule
				break
			}
		}

		w.Header().Set("Content-Type", "application/json")
		if dialect == engine.DialectCoreV4 {
			scanAll := "No Threat Detected"
			switch verdict {
			case model.VerdictInfected:
				scanAll = "Infected"
			case model.VerdictSuspect:
				scanAll = "Suspicious"
			case model.VerdictBlocked:
				scanAll = "Blocked"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"engine_version": engVer,
				"sig_version":    sigVer,
				"scan_results": map[string]any{
					"scan_all_result_a": scanAll,
					"threat_found":      rule,
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"verdict":        string(verdict),
			"reason":         string(reason),
			"threat_rule":    rule,
			"engine_version": engVer,
			"sig_version":    sigVer,
			"detail":         detail,
		})

	default:
		http.NotFound(w, r)
	}
}

func assertNoSecretLeak(t *testing.T, secret string, outputs ...string) {
	t.Helper()
	if secret == "" {
		return
	}
	for i, out := range outputs {
		if strings.Contains(out, secret) {
			t.Fatalf("secret leaked in output #%d", i)
		}
	}
}

func TestCLIDualEngineStatusScanAndRequireGuard(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	apiKey := randomHexKey(t, 16)
	eng2 := startMockEngine2(t, apiKey, engine.DialectStandard, now.Add(-twoHoursAge))
	eng2.addHit("ENG2-ONLY-THREAT", model.VerdictInfected, model.ReasonMalware, testEngine2Rule)

	dualEnv := env.getenv(clamd.socketPath, map[string]string{
		"PATH":               "",
		envEngine2URL:        eng2.srv.URL,
		envEngine2APIKey:     apiKey,
		envEngine2Timeout:    "5s",
		envRequireDualEngine: "true",
		envSuspectPrefixes:   "YARA.Review.",
	})

	// 1. status --json returns combined Ready=true and both entries in Engines[].
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"status", "--json"}, nil, &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("dual status exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
	var st api.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("decode dual status: %v", err)
	}
	if !st.Ready || st.FreshnessLevel != engine.FreshnessOK || len(st.Engines) != 2 {
		t.Fatalf("unexpected dual status: %+v", st)
	}
	if st.Engines[0].Name != engine.DefaultEngineName || !st.Engines[0].Ready ||
		st.Engines[1].Name != defaultEngine2Name || !st.Engines[1].Ready ||
		st.Engines[1].EngineVersion != testEngine2Version || st.Engines[1].SigVersion != testEngine2SigVer {
		t.Fatalf("unexpected sub-engine statuses: %+v", st.Engines)
	}

	// Text status (--json=false) includes both engine summary lines without leaking secrets.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"status", "--json=false"}, nil, &out, &errBuf, dualEnv)
	if code != exitOK || !strings.Contains(out.String(), `name="clamd"`) || !strings.Contains(out.String(), `name="engine2"`) {
		t.Fatalf("dual status --json=false: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())

	// 2. scan --stdin clean passes through both engines and records both EngineVersions.
	cleanDoc := makeHTMLDoc("Dual Clean")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "dual-clean.html", "--tenant", testTenant, "--json"}, bytes.NewReader(cleanDoc), &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("dual scan clean exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
	var cleanRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &cleanRes); err != nil {
		t.Fatalf("decode dual clean result: %v", err)
	}
	if cleanRes.Verdict != model.VerdictClean || len(cleanRes.EngineVersions) != 2 || cleanRes.StorageRef == "" {
		t.Fatalf("unexpected dual clean result: %+v", cleanRes)
	}
	if cleanRes.EngineVersions[0].Engine != engine.DefaultEngineName || cleanRes.EngineVersions[0].Verdict != model.VerdictClean ||
		cleanRes.EngineVersions[1].Engine != defaultEngine2Name || cleanRes.EngineVersions[1].Verdict != model.VerdictClean {
		t.Fatalf("unexpected dual clean EngineVersions: %+v", cleanRes.EngineVersions)
	}
	if eng2.scanCalls.Load() < 1 {
		t.Fatalf("expected Engine 2 scan call, got %d", eng2.scanCalls.Load())
	}

	// 3. Engine 2 catches threat missed by clamd -> combined INFECTED/malware and quarantined.
	eng2ThreatDoc := []byte("<!doctype html><html><body>ENG2-ONLY-THREAT payload</body></html>")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "eng2-threat.html", "--tenant", testTenant, "--json"}, bytes.NewReader(eng2ThreatDoc), &out, &errBuf, dualEnv)
	if code != exitFail {
		t.Fatalf("dual scan eng2-threat exit = %d, want 1", code)
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
	var threatRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &threatRes); err != nil {
		t.Fatalf("decode dual threat result: %v", err)
	}
	if threatRes.Verdict != model.VerdictInfected || threatRes.Reason != model.ReasonMalware || threatRes.ThreatRule != testEngine2Rule ||
		threatRes.StorageRef != "" || threatRes.QuarantineRef == "" || len(threatRes.EngineVersions) != 2 {
		t.Fatalf("unexpected dual threat result: %+v", threatRes)
	}
	if threatRes.EngineVersions[0].Verdict != model.VerdictClean || threatRes.EngineVersions[1].Verdict != model.VerdictInfected {
		t.Fatalf("expected clamd=CLEAN + engine2=INFECTED, got %+v", threatRes.EngineVersions)
	}

	// 4. --engine2-review-only routes Engine 2 hit to SUSPECT (quarantined, not clean).
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "eng2-review.html", "--tenant", testTenant, "--engine2-review-only", "--json"}, bytes.NewReader(eng2ThreatDoc), &out, &errBuf, dualEnv)
	if code != exitFail {
		t.Fatalf("dual scan review-only exit = %d, want 1", code)
	}
	var reviewRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &reviewRes); err != nil {
		t.Fatalf("decode review-only result: %v", err)
	}
	if reviewRes.Verdict != model.VerdictSuspect || reviewRes.QuarantineRef == "" || reviewRes.StorageRef != "" {
		t.Fatalf("expected SUSPECT quarantine for review-only Engine 2, got %+v", reviewRes)
	}

	// 5. Primary clamd --suspect-prefixes routes matching clamd rule to SUSPECT.
	clamd.setLateHit("YARA-REVIEW-DOC", testSuspectRule)
	yaraDoc := []byte("<!doctype html><html><body>YARA-REVIEW-DOC payload</body></html>")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--stdin", "yara-suspect.html", "--tenant", testTenant, "--json"}, bytes.NewReader(yaraDoc), &out, &errBuf, dualEnv)
	clamd.setLateHit("", "")
	if code != exitFail {
		t.Fatalf("clamd suspect-prefixes exit = %d, want 1", code)
	}
	var suspectRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &suspectRes); err != nil {
		t.Fatalf("decode suspect result: %v", err)
	}
	if suspectRes.Verdict != model.VerdictSuspect || suspectRes.ThreatRule != testSuspectRule || suspectRes.QuarantineRef == "" || suspectRes.StorageRef != "" {
		t.Fatalf("expected SUSPECT routing for %s, got %+v", testSuspectRule, suspectRes)
	}

	// 6. Unready Engine 2 fails closed across status and scan.
	eng2.setReady(false)
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"status", "--json"}, nil, &out, &errBuf, dualEnv)
	if code != exitFail {
		t.Fatalf("unready Engine 2 status exit = %d, want 1", code)
	}
	var stUnready api.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &stUnready); err != nil {
		t.Fatalf("decode unready dual status: %v", err)
	}
	if stUnready.Ready || len(stUnready.Engines) != 2 || stUnready.Engines[1].Ready {
		t.Fatalf("expected unready Engine 2 in status, got %+v", stUnready)
	}
	eng2.setReady(true)

	// 7. --require-dual-engine without Engine 2 fails closed with exit 1 across all 5 subcommands.
	noEng2Env := env.getenv(clamd.socketPath, map[string]string{
		"PATH":               "",
		envEngine2APIKey:     apiKey,
		envRequireDualEngine: "1",
	})
	// Build a valid manifest/lab dir so lab-eval only fails on missing Engine 2.
	labDir := filepath.Join(env.root, "guard-lab")
	writeFile(t, filepath.Join(labDir, "clean", "ok.html"), cleanDoc)
	manifestPath := filepath.Join(env.root, "guard-manifest.json")
	writeFile(t, manifestPath, []byte(`{"manifest_version":"1","lab_id":"guard","samples":[{"id":"c1","rel_path":"clean/ok.html","cohort":"clean","expected_verdict":"CLEAN"}]}`))

	guardCalls := [][]string{
		{"status", "--json"},
		{"scan", "--stdin", "guard.html", "--tenant", testTenant},
		{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"},
		{"rescan", "--tenant", testTenant},
		{"lab-eval", "--lab-dir", labDir, "--manifest", manifestPath, "--isolated-lab"},
	}
	callsBeforeGuard := clamd.instreamCalls.Load()
	for _, cmdArgs := range guardCalls {
		out.Reset()
		errBuf.Reset()
		got := runCLI(cmdArgs, bytes.NewReader(cleanDoc), &out, &errBuf, noEng2Env)
		if got != exitFail {
			t.Fatalf("runCLI(%v) without Engine 2 = %d, want %d (stderr=%q)", cmdArgs, got, exitFail, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), envRequireDualEngine) {
			t.Fatalf("runCLI(%v) stderr missing %s: %q", cmdArgs, envRequireDualEngine, errBuf.String())
		}
		assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
	}
	if clamd.instreamCalls.Load() != callsBeforeGuard {
		t.Fatalf("require-dual-engine guard invoked clamd (%d -> %d)", callsBeforeGuard, clamd.instreamCalls.Load())
	}

	// 8. Invalid env/flag configs fail closed (non-loopback URL, invalid dialect, invalid bool/duration).
	badConfigs := []map[string]string{
		{envEngine2URL: "http://example.com:8080", envEngine2APIKey: apiKey},
		{envEngine2URL: eng2.srv.URL, envEngine2Dialect: "bogus", envEngine2APIKey: apiKey},
		{envRequireDualEngine: "maybe", envEngine2APIKey: apiKey},
		{envEngine2ReviewOnly: "notabool", envEngine2APIKey: apiKey},
		{envEngine2Timeout: "-1s", envEngine2APIKey: apiKey},
	}
	for i, extra := range badConfigs {
		out.Reset()
		errBuf.Reset()
		badEnv := env.getenv(clamd.socketPath, extra)
		if got := runCLI([]string{"status", "--json"}, nil, &out, &errBuf, badEnv); got != exitFail {
			t.Fatalf("badConfig #%d exit = %d, want %d (stderr=%q)", i, got, exitFail, errBuf.String())
		}
		assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
	}

	// Audit JSONL must never contain API key.
	auditBytes, err := os.ReadFile(env.auditJSONL)
	if err != nil {
		t.Fatalf("read audit JSONL: %v", err)
	}
	assertNoSecretLeak(t, apiKey, string(auditBytes))
}

func TestServeDualEngineEndToEnd(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	apiKey := randomHexKey(t, 16)
	eng2 := startMockEngine2(t, apiKey, engine.DialectCoreV4, now.Add(-twoHoursAge))
	eng2.addHit("SERVE-ENG2-THREAT", model.VerdictInfected, model.ReasonMalware, testEngine2Rule)

	// Capture slog output to ensure Engine 2 API key is never logged.
	var slogBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	defer slog.SetDefault(origLogger)

	serveEnv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:            "",
		envQuarantineKey:     "",
		envRetainFiles:       "true",
		envEngine2URL:        eng2.srv.URL,
		envEngine2Name:       "core-v4-sidecar",
		envEngine2Dialect:    engine.DialectCoreV4,
		envEngine2APIKey:     apiKey,
		envRequireDualEngine: "true",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"}, &serveOut, &serveErr, serveEnv, func(httpAddr, grpcAddr string) {
			readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
		})
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("dual serve exited early with code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for dual serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	httpClient := &http.Client{Timeout: serveStartupTimeout}

	// 1. CLI status --json, REST GET /api/status, and gRPC Status all match with 2 engines.
	var cliOut, cliErr bytes.Buffer
	if code := runCLI([]string{"status", "--json"}, nil, &cliOut, &cliErr, serveEnv); code != exitOK {
		t.Fatalf("CLI dual status exit=%d stderr=%s", code, cliErr.String())
	}
	var cliStatus api.StatusResponse
	if err := json.Unmarshal(cliOut.Bytes(), &cliStatus); err != nil {
		t.Fatalf("decode CLI status: %v", err)
	}

	restStResp, err := httpClient.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var restStatus api.StatusResponse
	if err := json.NewDecoder(restStResp.Body).Decode(&restStatus); err != nil {
		_ = restStResp.Body.Close()
		t.Fatalf("decode REST /api/status: %v", err)
	}
	_ = restStResp.Body.Close()

	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	grpcClient := api.NewGRPCClient(conn)
	grpcCtx, grpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	grpcStatus, err := grpcClient.Status(grpcCtx)
	grpcCancel()
	if err != nil {
		_ = conn.Close()
		t.Fatalf("gRPC Status: %v", err)
	}

	for label, st := range map[string]api.StatusResponse{"cli": cliStatus, "rest": restStatus, "grpc": grpcStatus} {
		if !st.Ready || len(st.Engines) != 2 || st.Engines[0].Name != engine.DefaultEngineName || st.Engines[1].Name != "core-v4-sidecar" {
			t.Fatalf("%s status mismatch: %+v", label, st)
		}
	}

	// 2. REST POST /api/scan clean + Engine 2 threat catch, and gRPC ScanBytes clean.
	cleanDoc := makeHTMLDoc("Dual Serve Clean")
	upReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "serve-clean.html", cleanDoc)
	upResp, err := httpClient.Do(upReq)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("POST /api/scan clean: %v", err)
	}
	var upClean model.ScanResult
	if err := json.NewDecoder(upResp.Body).Decode(&upClean); err != nil {
		_ = upResp.Body.Close()
		_ = conn.Close()
		t.Fatalf("decode clean upload: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || upClean.Verdict != model.VerdictClean || len(upClean.EngineVersions) != 2 || upClean.StorageRef == "" {
		_ = conn.Close()
		t.Fatalf("unexpected REST dual clean result: status=%d res=%+v", upResp.StatusCode, upClean)
	}

	threatDoc := []byte("<!doctype html><html><body>SERVE-ENG2-THREAT payload</body></html>")
	thReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "serve-threat.html", threatDoc)
	thResp, err := httpClient.Do(thReq)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("POST /api/scan threat: %v", err)
	}
	var upThreat model.ScanResult
	if err := json.NewDecoder(thResp.Body).Decode(&upThreat); err != nil {
		_ = thResp.Body.Close()
		_ = conn.Close()
		t.Fatalf("decode threat upload: %v", err)
	}
	_ = thResp.Body.Close()
	if upThreat.Verdict != model.VerdictInfected || upThreat.ThreatRule != testEngine2Rule || upThreat.QuarantineRef == "" || len(upThreat.EngineVersions) != 2 {
		_ = conn.Close()
		t.Fatalf("unexpected REST dual threat result: %+v", upThreat)
	}

	grpcScanCtx, grpcScanCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	grpcClean, err := grpcClient.ScanBytes(grpcScanCtx, testTenant, "grpc-clean.html", bytes.NewReader(cleanDoc))
	grpcScanCancel()
	_ = conn.Close()
	if err != nil || grpcClean.Verdict != model.VerdictClean || len(grpcClean.EngineVersions) != 2 {
		t.Fatalf("gRPC ScanBytes dual clean failed: err=%v res=%+v", err, grpcClean)
	}

	cancel()
	select {
	case exitCode := <-doneCh:
		if exitCode != exitOK {
			t.Fatalf("dual serve shutdown exit = %d, want 0 (stderr=%s)", exitCode, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for dual serve shutdown")
	}

	auditBytes, err := os.ReadFile(env.auditJSONL)
	if err != nil {
		t.Fatalf("read audit JSONL: %v", err)
	}
	assertNoSecretLeak(t, apiKey, serveOut.String(), serveErr.String(), slogBuf.String(), cliOut.String(), cliErr.String(), string(auditBytes))

	// Confirm core_v4 Apikey header actually reached Engine 2.
	eng2.mu.RLock()
	seenKeys := append([]string(nil), eng2.seenKeys...)
	eng2.mu.RUnlock()
	if len(seenKeys) == 0 || seenKeys[0] != apiKey {
		t.Fatalf("expected Engine 2 to receive API key header, got %d requests", len(seenKeys))
	}
}

func TestCLIDualEngineRescanAndLabEval(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	apiKey := randomHexKey(t, 16)
	eng2 := startMockEngine2(t, apiKey, engine.DialectStandard, now.Add(-twoHoursAge))

	dualEnv := env.getenv(clamd.socketPath, map[string]string{
		"PATH":               "",
		envEngine2URL:        eng2.srv.URL,
		envEngine2APIKey:     apiKey,
		envRequireDualEngine: "1",
	})

	// 1. Seed a clean object under dual engines, then trigger an Engine 2-only late hit via rescan.
	cleanDoc := makeHTMLDoc("Rescan Stays Clean")
	lateDoc := []byte("<!doctype html><html><body>ENG2-LATE-MARKER payload</body></html>")
	_ = scanCleanViaCLI(t, dualEnv, testTenant, "stay-clean.html", cleanDoc)
	lateSeed := scanCleanViaCLI(t, dualEnv, testTenant, "late-hit.html", lateDoc)

	eng2.addHit("ENG2-LATE-MARKER", model.VerdictInfected, model.ReasonMalware, testEngine2Late)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"rescan", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("dual rescan exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())

	var summary model.RescanSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode dual RescanSummary: %v", err)
	}
	if summary.Scanned != 2 || summary.Clean != 1 || summary.LateHits != 1 || summary.Errors != 0 || len(summary.Incidents) != 1 {
		t.Fatalf("unexpected dual rescan summary: %+v", summary)
	}
	inc := summary.Incidents[0]
	if inc.StorageRef != lateSeed.StorageRef || inc.QuarantineRef == "" || inc.ThreatRule != testEngine2Late {
		t.Fatalf("unexpected dual rescan incident: %+v", inc)
	}
	if _, err := os.Stat(filepath.Join(env.cleanDir, filepath.FromSlash(lateSeed.StorageRef))); !os.IsNotExist(err) {
		t.Fatalf("late-hit clean copy should be deleted, stat err=%v", err)
	}

	// 2. Dual-engine lab-eval produces area4_dual_engine report, 13/16 parity, and area4_targets_met=true.
	eng2.setHits(
		mockEngine2Hit{token: []byte("DAY0-ENG2-NOVEL"), verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Engine2.Day0.Novel-1"},
		mockEngine2Hit{token: []byte("DAY7-ENG2-KNOWN"), verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Engine2.Day7.Known-1"},
	)

	labDir := filepath.Join(env.root, "area4-lab")
	day0Novel := []byte("<!doctype html><html><body>DAY0-ENG2-NOVEL</body></html>")
	day7Known := []byte("<!doctype html><html><body>DAY7-ENG2-KNOWN</body></html>")
	cleanBase := makeHTMLDoc("Area4 Lab Clean")

	writeFile(t, filepath.Join(labDir, "day0", "novel.html"), day0Novel)
	writeFile(t, filepath.Join(labDir, "day7", "known.html"), day7Known)
	writeFile(t, filepath.Join(labDir, "clean", "ok.html"), cleanBase)

	manifest := lab.Manifest{
		ManifestVersion: "1",
		LabID:           "area4-dual-lab",
		Samples: []lab.Sample{
			{ID: "d0", RelPath: "day0/novel.html", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected, SHA256: sha256Hex(day0Novel)},
			{ID: "d7", RelPath: "day7/known.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected, SHA256: sha256Hex(day7Known)},
			{ID: "cl", RelPath: "clean/ok.html", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean, SHA256: sha256Hex(cleanBase)},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal lab manifest: %v", err)
	}
	manifestPath := filepath.Join(env.root, "area4-manifest.json")
	writeFile(t, manifestPath, manifestBytes)

	outJSON := filepath.Join(env.root, "reports", "area4.json")
	outHTML := filepath.Join(env.root, "reports", "area4.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
		"--isolated-lab",
		"--out-json", outJSON,
		"--out-html", outHTML,
	}, nil, &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("dual lab-eval exit = %d, want 0 (stderr=%s, stdout=%s)", code, errBuf.String(), out.String())
	}

	var report lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode dual LabReport: %v", err)
	}
	if report.Mode != lab.EvalModeDualEngine || !report.Area4TargetsMet || report.TotalSamples != 3 {
		t.Fatalf("unexpected dual lab report: mode=%q targets=%v total=%d", report.Mode, report.Area4TargetsMet, report.TotalSamples)
	}
	implementedCount := 0
	for _, item := range report.ParityMatrix {
		if item.Status == lab.ParityImplemented {
			implementedCount++
		}
	}
	if implementedCount != 13 {
		t.Fatalf("dual parity implemented count = %d, want 13", implementedCount)
	}

	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read dual HTML report: %v", err)
	}
	jsonBytes, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("read dual JSON report: %v", err)
	}
	if !strings.Contains(string(htmlBytes), lab.EvalModeDualEngine) || !strings.Contains(string(htmlBytes), "13 / 16") {
		t.Fatalf("dual HTML report missing %s or 13 / 16", lab.EvalModeDualEngine)
	}
	auditBytes, err := os.ReadFile(env.auditJSONL)
	if err != nil {
		t.Fatalf("read audit JSONL: %v", err)
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String(), string(htmlBytes), string(jsonBytes), string(auditBytes))

	// 3. --synthetic-smoke also runs cleanly in dual-engine mode.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"lab-eval", "--synthetic-smoke"}, nil, &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("dual synthetic-smoke exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var smokeReport lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &smokeReport); err != nil {
		t.Fatalf("decode dual synthetic-smoke report: %v", err)
	}
	if smokeReport.Mode != lab.EvalModeDualEngine {
		t.Fatalf("dual synthetic-smoke mode = %q, want %q", smokeReport.Mode, lab.EvalModeDualEngine)
	}
}

type mockSandboxServer struct {
	srv           *httptest.Server
	mu            sync.RWMutex
	ready         bool
	sigTimestamp  time.Time
	expectedKey   string
	maliciousTok  []byte
	blockedTok    []byte
	seenKeys      []string
	statusCalls   atomic.Int32
	detonateCalls atomic.Int32
}

func startMockSandbox(t *testing.T, expectedKey string, sigTS time.Time) *mockSandboxServer {
	t.Helper()
	m := &mockSandboxServer{
		ready:        true,
		sigTimestamp: sigTS,
		expectedKey:  expectedKey,
		maliciousTok: []byte("SANDBOX-EVIL-PAYLOAD"),
		blockedTok:   []byte("SANDBOX-BLOCK-PAYLOAD"),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockSandboxServer) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	expectedKey := m.expectedKey
	if expectedKey != "" {
		got := r.Header.Get("X-Api-Key")
		m.seenKeys = append(m.seenKeys, got)
		if got != expectedKey {
			m.mu.Unlock()
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	ready := m.ready
	sigTS := m.sigTimestamp
	malTok := append([]byte(nil), m.maliciousTok...)
	blkTok := append([]byte(nil), m.blockedTok...)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/status":
		m.statusCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ready":          ready,
			"engine_version": "sbx-1.0",
			"sig_version":    "20261117.1",
			"sig_timestamp":  sigTS.UTC().Format(time.RFC3339Nano),
			"detail":         "sandbox ready",
		})
	case r.Method == http.MethodPost && r.URL.Path == "/detonate":
		m.detonateCalls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		verdict := model.VerdictClean
		reason := model.ReasonNone
		rule := ""
		detail := "detonation clean"
		switch {
		case len(malTok) > 0 && bytes.Contains(body, malTok):
			verdict = model.VerdictInfected
			reason = model.ReasonMalware
			rule = "Sandbox.Behavior.Dropper"
			detail = "sandbox observed malicious dropper"
		case len(blkTok) > 0 && bytes.Contains(body, blkTok):
			verdict = model.VerdictBlocked
			reason = model.ReasonActiveContent
			rule = "Sandbox.Policy.Blocked"
			detail = "sandbox policy blocked payload"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"verdict":        string(verdict),
			"reason":         string(reason),
			"threat_rule":    rule,
			"engine_version": "sbx-1.0",
			"sig_version":    "20261117.1",
			"detail":         detail,
		})
	default:
		http.NotFound(w, r)
	}
}

func verifyCleanPDFBytes(t *testing.T, pdfBytes []byte) {
	t.Helper()
	tmpPath := filepath.Join(t.TempDir(), "verified.pdf")
	writeFile(t, tmpPath, pdfBytes)
	finding, err := inspect.InspectPDF(tmpPath)
	if err != nil {
		t.Fatalf("InspectPDF rebuilt output failed: %v", err)
	}
	if finding.Blocked {
		t.Fatalf("rebuilt PDF still has active content: %+v", finding)
	}
}

func makeValidActivePDF(marker string) []byte {
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /Type /Action /S /JavaScript /JS (app.alert(1)) >>",
	}
	if marker != "" {
		objs = append(objs, fmt.Sprintf("<< /Subject (%s) >>", marker))
	}
	return buildSyntheticSmokePDF(objs)
}

func TestCLIServeArea5CDRAndSandboxWorker(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	sandboxKey := randomHexKey(t, 16)
	sbx := startMockSandbox(t, sandboxKey, now.Add(-twoHoursAge))

	var slogBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	defer slog.SetDefault(origLogger)

	// 1. Default GATEWAY_AREA_MODE remains area1_refuse (active PDF is BLOCKED).
	activePDF := makeValidActivePDF("")
	defaultEnv := env.getenv(clamd.socketPath, map[string]string{
		"PATH":             "",
		envSuspectPrefixes: "YARA.Review.",
	})
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"scan", "--stdin", "default-active.pdf", "--tenant", testTenant, "--json"}, bytes.NewReader(activePDF), &out, &errBuf, defaultEnv)
	if code != exitFail {
		t.Fatalf("default scan active PDF exit = %d, want 1 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var defaultRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &defaultRes); err != nil {
		t.Fatalf("decode default active PDF ScanResult: %v", err)
	}
	if defaultRes.Verdict != model.VerdictBlocked || defaultRes.Reason != model.ReasonActiveContent || defaultRes.StorageRef != "" || defaultRes.QuarantineRef == "" {
		t.Fatalf("default area mode did not refuse active PDF: %+v", defaultRes)
	}

	// 2. scangate scan --area-mode area5_cdr strips active PDF cleanly and quarantines original.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "--area-mode", scanner.AreaModeArea5CDR, "--stdin", "cdr-active.pdf", "--tenant", testTenant, "--json"}, bytes.NewReader(activePDF), &out, &errBuf, defaultEnv)
	if code != exitOK {
		t.Fatalf("area5_cdr scan active PDF exit = %d, want 0 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var cdrScanRes model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &cdrScanRes); err != nil {
		t.Fatalf("decode area5_cdr ScanResult: %v", err)
	}
	if cdrScanRes.Verdict != model.VerdictClean || cdrScanRes.StorageRef == "" || cdrScanRes.QuarantineRef == "" {
		t.Fatalf("unexpected area5_cdr ScanResult: %+v", cdrScanRes)
	}
	if cdrScanRes.OriginalSHA256 != sha256Hex(activePDF) || cdrScanRes.DeliveredSHA256 == "" || cdrScanRes.DeliveredSHA256 == cdrScanRes.OriginalSHA256 {
		t.Fatalf("area5_cdr hash mismatch: orig=%s delivered=%s", cdrScanRes.OriginalSHA256, cdrScanRes.DeliveredSHA256)
	}
	cdrDiskBytes, err := os.ReadFile(filepath.Join(env.cleanDir, filepath.FromSlash(cdrScanRes.StorageRef)))
	if err != nil {
		t.Fatalf("read clean CDR PDF from disk: %v", err)
	}
	verifyCleanPDFBytes(t, cdrDiskBytes)

	// 3. Start scangate serve with GATEWAY_AREA_MODE=area5_cdr and background SandboxWorker.
	serveEnv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:          "",
		envRetainFiles:     "true",
		envAreaMode:        scanner.AreaModeArea5CDR,
		envSuspectPrefixes: "YARA.Review.",
		envSandboxURL:      sbx.srv.URL,
		envSandboxAPIKey:   sandboxKey,
		envSandboxTimeout:  "5s",
		envSandboxInterval: "25ms",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"}, &serveOut, &serveErr, serveEnv, func(httpAddr, grpcAddr string) {
			readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
		})
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case exitCode := <-doneCh:
		t.Fatalf("area5 serve exited early with code=%d stderr=%s", exitCode, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for area5 serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	httpClient := &http.Client{Timeout: serveStartupTimeout}

	// Upload active PDF over REST -> CDR cleans and delivers it immediately.
	cdrReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "upload-active.pdf", activePDF)
	cdrResp, err := httpClient.Do(cdrReq)
	if err != nil {
		t.Fatalf("POST /api/scan active PDF: %v", err)
	}
	var cdrUploadRes model.ScanResult
	if err := json.NewDecoder(cdrResp.Body).Decode(&cdrUploadRes); err != nil {
		_ = cdrResp.Body.Close()
		t.Fatalf("decode CDR upload ScanResult: %v", err)
	}
	_ = cdrResp.Body.Close()
	if cdrResp.StatusCode != http.StatusOK || cdrUploadRes.Verdict != model.VerdictClean || cdrUploadRes.StorageRef == "" || cdrUploadRes.QuarantineRef == "" {
		t.Fatalf("unexpected REST area5_cdr result: status=%d res=%+v", cdrResp.StatusCode, cdrUploadRes)
	}
	dlResp, err := httpClient.Get(baseURL + "/api/clean/" + cdrUploadRes.StorageRef)
	if err != nil {
		t.Fatalf("GET clean CDR PDF: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET clean CDR PDF status = %d, want 200", dlResp.StatusCode)
	}
	verifyCleanPDFBytes(t, dlBytes)

	// Upload a SUSPECT active PDF -> held as SUSPECT until background SandboxWorker clears + CDR-rebuilds it.
	suspectActivePDF := makeValidActivePDF("SUSPECT-ACTIVE-CLEAR")
	clamd.setLateHit("SUSPECT-ACTIVE-CLEAR", "YARA.Review.SuspectActive")

	susClearReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "suspect-active.pdf", suspectActivePDF)
	susClearResp, err := httpClient.Do(susClearReq)
	if err != nil {
		t.Fatalf("POST /api/scan suspect-active.pdf: %v", err)
	}
	var susClearRes model.ScanResult
	if err := json.NewDecoder(susClearResp.Body).Decode(&susClearRes); err != nil {
		_ = susClearResp.Body.Close()
		t.Fatalf("decode suspect-active result: %v", err)
	}
	_ = susClearResp.Body.Close()
	if susClearRes.Verdict != model.VerdictSuspect || susClearRes.QuarantineRef == "" || susClearRes.StorageRef != "" || susClearRes.DeliveredSHA256 != "" {
		t.Fatalf("expected held SUSPECT response, got %+v", susClearRes)
	}

	waitForJobByScanID := func(scanID string, wantStatus model.SandboxJobStatus) model.SandboxJob {
		deadline := time.Now().Add(testWatcherPollTimeout)
		for time.Now().Before(deadline) {
			resp, err := httpClient.Get(baseURL + "/api/sandbox/jobs?tenant=" + testTenant)
			if err == nil {
				var jobsPayload api.SandboxJobsResponse
				decErr := json.NewDecoder(resp.Body).Decode(&jobsPayload)
				_ = resp.Body.Close()
				if decErr == nil {
					for _, j := range jobsPayload.Jobs {
						if j.ScanID == scanID && j.Status == wantStatus {
							return j
						}
					}
				}
			}
			time.Sleep(testWatcherPollStep)
		}
		t.Fatalf("timed out waiting for sandbox job for scan %s to reach %s", scanID, wantStatus)
		return model.SandboxJob{}
	}

	clearedJob := waitForJobByScanID(susClearRes.ScanID, model.SandboxJobStatusClean)
	if clearedJob.Verdict != model.VerdictClean || clearedJob.StorageRef == "" || clearedJob.DeliveredSHA256 == "" || clearedJob.DeliveredSHA256 == clearedJob.OriginalSHA256 {
		t.Fatalf("cleared sandbox job invalid: %+v", clearedJob)
	}
	sbxDLResp, err := httpClient.Get(baseURL + "/api/clean/" + clearedJob.StorageRef)
	if err != nil {
		t.Fatalf("GET sandbox-cleared clean PDF: %v", err)
	}
	sbxDLBytes, _ := io.ReadAll(sbxDLResp.Body)
	_ = sbxDLResp.Body.Close()
	if sbxDLResp.StatusCode != http.StatusOK {
		t.Fatalf("GET sandbox-cleared PDF status = %d, want 200", sbxDLResp.StatusCode)
	}
	verifyCleanPDFBytes(t, sbxDLBytes)

	// Upload a second SUSPECT file that the sandbox detonates as malicious -> held permanently in quarantine.
	suspectEvilHTML := []byte("<!doctype html><html><body>SUSPECT-EVIL-TRIGGER SANDBOX-EVIL-PAYLOAD</body></html>")
	clamd.setLateHit("SUSPECT-EVIL-TRIGGER", "YARA.Review.SuspectEvil")

	susEvilReq := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, "suspect-evil.html", suspectEvilHTML)
	susEvilResp, err := httpClient.Do(susEvilReq)
	if err != nil {
		t.Fatalf("POST /api/scan suspect-evil.html: %v", err)
	}
	var susEvilRes model.ScanResult
	if err := json.NewDecoder(susEvilResp.Body).Decode(&susEvilRes); err != nil {
		_ = susEvilResp.Body.Close()
		t.Fatalf("decode suspect-evil result: %v", err)
	}
	_ = susEvilResp.Body.Close()
	if susEvilRes.Verdict != model.VerdictSuspect || susEvilRes.QuarantineRef == "" || susEvilRes.StorageRef != "" {
		t.Fatalf("expected held SUSPECT for evil sample, got %+v", susEvilRes)
	}

	evilJob := waitForJobByScanID(susEvilRes.ScanID, model.SandboxJobStatusMalicious)
	if evilJob.Verdict != model.VerdictInfected || evilJob.ThreatRule != "Sandbox.Behavior.Dropper" || evilJob.StorageRef != "" || evilJob.QuarantineRef == "" {
		t.Fatalf("malicious sandbox job mismatch: %+v", evilJob)
	}

	// Verify gRPC ListSandboxJobs also sees both processed jobs.
	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	grpcClient := api.NewGRPCClient(conn)
	grpcCtx, grpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	grpcJobs, err := grpcClient.ListSandboxJobs(grpcCtx, 20, testTenant, "")
	grpcCancel()
	_ = conn.Close()
	if err != nil || grpcJobs.Count != 2 {
		t.Fatalf("gRPC ListSandboxJobs = %+v, err=%v; want Count=2", grpcJobs, err)
	}

	cancel()
	select {
	case exitCode := <-doneCh:
		if exitCode != exitOK {
			t.Fatalf("area5 serve shutdown exit = %d, want 0 (stderr=%s)", exitCode, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for area5 serve shutdown")
	}

	auditBytes, err := os.ReadFile(env.auditJSONL)
	if err != nil {
		t.Fatalf("read audit JSONL: %v", err)
	}
	sbxJSONLBytes, err := os.ReadFile(filepath.Join(filepath.Dir(env.auditJSONL), "sandbox_jobs.jsonl"))
	if err != nil {
		t.Fatalf("read sandbox_jobs.jsonl: %v", err)
	}
	for _, secret := range []string{sandboxKey, env.qKeyHex} {
		assertNoSecretLeak(t, secret, serveOut.String(), serveErr.String(), slogBuf.String(), out.String(), errBuf.String(), string(auditBytes), string(sbxJSONLBytes))
	}
}

func TestCLISandboxSubcommandsAndBoundary(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	sandboxKey := randomHexKey(t, 16)
	sbx := startMockSandbox(t, sandboxKey, now.Add(-twoHoursAge))

	var slogBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	defer slog.SetDefault(origLogger)

	// 1. Fail-closed boundary and argument validation checks (with valid clamd/keys so only target check fails).
	baseServeEnv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey: randomHexKey(t, 16),
	})
	badCalls := []struct {
		name  string
		args  []string
		extra map[string]string
	}{
		{
			name: "serve_non_loopback_sandbox_refused",
			args: []string{"serve", "--retain-files", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0", "--sandbox-url", "http://example.com:9090", "--sandbox-api-key", sandboxKey},
		},
		{
			name: "process_missing_endpoint",
			args: []string{"sandbox", "process", "--once"},
		},
		{
			name: "process_non_loopback_sandbox_refused",
			args: []string{"sandbox", "process", "--once", "--sandbox-url", "http://example.com:9090", "--sandbox-api-key", sandboxKey},
		},
		{
			name: "process_bad_timeout",
			args: []string{"sandbox", "process", "--once", "--sandbox-url", sbx.srv.URL, "--sandbox-timeout", "-1s"},
		},
		{
			name:  "process_bad_allow_non_loopback_env",
			args:  []string{"sandbox", "process", "--once", "--sandbox-url", sbx.srv.URL},
			extra: map[string]string{envSandboxAllowNonLoop: "maybe", envSandboxAPIKey: sandboxKey},
		},
		{
			name: "sandbox_no_action",
			args: []string{"sandbox"},
		},
		{
			name: "sandbox_unknown_action",
			args: []string{"sandbox", "purge"},
		},
		{
			name: "sandbox_list_limit_zero",
			args: []string{"sandbox", "list", "--limit", "0"},
		},
		{
			name: "sandbox_list_limit_over_max",
			args: []string{"sandbox", "list", "--limit", "1001"},
		},
		{
			name: "sandbox_list_invalid_status",
			args: []string{"sandbox", "list", "--status", "bogus"},
		},
		{
			name: "sandbox_list_uppercase_status",
			args: []string{"sandbox", "list", "--status", "PENDING"},
		},
		{
			name: "sandbox_list_invalid_tenant",
			args: []string{"sandbox", "list", "--tenant", "../bad"},
		},
	}

	for _, tc := range badCalls {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			callEnv := baseServeEnv
			if len(tc.extra) > 0 {
				callEnv = env.getenv(clamd.socketPath, tc.extra)
			}
			if got := runCLI(tc.args, nil, &out, &errBuf, callEnv); got == exitOK {
				t.Fatalf("runCLI(%v) = 0, want non-zero failure", tc.args)
			}
			assertNoSecretLeak(t, sandboxKey, out.String(), errBuf.String(), slogBuf.String())
			assertNoSecretLeak(t, env.qKeyHex, out.String(), errBuf.String(), slogBuf.String())
		})
	}

	// 2. Seed two SUSPECT jobs via scangate scan (with Config.Sandbox wired), list pending, then process --once.
	scanEnv := env.getenv(clamd.socketPath, map[string]string{
		"PATH":             "",
		envAreaMode:        scanner.AreaModeArea5CDR,
		envSuspectPrefixes: "YARA.Review.",
	})
	activeSuspectPDF := makeValidActivePDF("SUSPECT-CLI-CLEAR")
	clamd.setLateHit("SUSPECT-CLI-CLEAR", "YARA.Review.CLIClear")
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"scan", "--stdin", "cli-clear.pdf", "--tenant", testTenant, "--json"}, bytes.NewReader(activeSuspectPDF), &out, &errBuf, scanEnv); code != exitFail {
		t.Fatalf("seed suspect PDF exit = %d, want 1 (stderr=%s)", code, errBuf.String())
	}

	evilSuspectHTML := []byte("<!doctype html><html><body>SUSPECT-CLI-EVIL SANDBOX-EVIL-PAYLOAD</body></html>")
	clamd.setLateHit("SUSPECT-CLI-EVIL", "YARA.Review.CLIEvil")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"scan", "--stdin", "cli-evil.html", "--tenant", testTenant, "--json"}, bytes.NewReader(evilSuspectHTML), &out, &errBuf, scanEnv); code != exitFail {
		t.Fatalf("seed suspect evil HTML exit = %d, want 1 (stderr=%s)", code, errBuf.String())
	}

	// List pending jobs without requiring clamd socket.
	noClamdEnv := env.getenv("", map[string]string{
		"PATH":           "",
		envAreaMode:      scanner.AreaModeArea5CDR,
		envSandboxAPIKey: sandboxKey,
	})
	out.Reset()
	errBuf.Reset()
	code := runCLI([]string{"sandbox", "list", "--status", "pending", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, noClamdEnv)
	if code != exitOK {
		t.Fatalf("sandbox list pending exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var pendingList api.SandboxJobsResponse
	if err := json.Unmarshal(out.Bytes(), &pendingList); err != nil {
		t.Fatalf("decode sandbox list pending: %v", err)
	}
	if pendingList.Count != 2 || len(pendingList.Jobs) != 2 {
		t.Fatalf("pending sandbox jobs = %+v, want Count=2", pendingList)
	}

	// Process pending jobs once via scangate sandbox process --once --json (also without clamd socket).
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"sandbox", "process",
		"--once",
		"--sandbox-url", sbx.srv.URL,
		"--json",
	}, nil, &out, &errBuf, noClamdEnv)
	if code != exitOK {
		t.Fatalf("sandbox process --once exit = %d, want 0 (stderr=%s stdout=%s)", code, errBuf.String(), out.String())
	}
	assertNoSecretLeak(t, sandboxKey, out.String(), errBuf.String())
	assertNoSecretLeak(t, env.qKeyHex, out.String(), errBuf.String())

	var procSummary sandboxProcessSummary
	if err := json.Unmarshal(out.Bytes(), &procSummary); err != nil {
		t.Fatalf("decode sandboxProcessSummary: %v (raw=%s)", err, out.String())
	}
	if procSummary.Processed != 2 || procSummary.Clean != 1 || procSummary.Malicious != 1 || procSummary.Blocked != 0 || procSummary.Errors != 0 || len(procSummary.Jobs) != 2 {
		t.Fatalf("unexpected sandbox process summary: %+v", procSummary)
	}
	for _, job := range procSummary.Jobs {
		switch job.InputName {
		case "cli-clear.pdf":
			if job.Status != model.SandboxJobStatusClean || job.StorageRef == "" || job.DeliveredSHA256 == job.OriginalSHA256 {
				t.Fatalf("cleared job invalid: %+v", job)
			}
			diskBytes, readErr := os.ReadFile(filepath.Join(env.cleanDir, filepath.FromSlash(job.StorageRef)))
			if readErr != nil {
				t.Fatalf("read clean CDR PDF %s: %v", job.StorageRef, readErr)
			}
			verifyCleanPDFBytes(t, diskBytes)
		case "cli-evil.html":
			if job.Status != model.SandboxJobStatusMalicious || job.StorageRef != "" || job.QuarantineRef == "" {
				t.Fatalf("malicious job invalid: %+v", job)
			}
		default:
			t.Fatalf("unexpected job input %q", job.InputName)
		}
	}

	// Verify sandbox list --status clean --json=false emits summary line.
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"sandbox", "list", "--status", "clean", "--json=false"}, nil, &out, &errBuf, noClamdEnv)
	if code != exitOK || !strings.Contains(out.String(), "count=1\n") || !strings.Contains(out.String(), "status=clean") {
		t.Fatalf("sandbox list clean kv failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	// 3. Unreachable sandbox during process --once fails closed (exitFail) and marks job error.
	clamd.setLateHit("SUSPECT-CLI-DOWN", "YARA.Review.CLIDown")
	downHTML := []byte("<!doctype html><html><body>SUSPECT-CLI-DOWN</body></html>")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"scan", "--stdin", "cli-down.html", "--tenant", testTenant, "--json"}, bytes.NewReader(downHTML), &out, &errBuf, scanEnv); code != exitFail {
		t.Fatalf("seed down suspect exit = %d, want 1", code)
	}
	sbx.srv.Close()
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"sandbox", "process", "--once", "--sandbox-url", sbx.srv.URL, "--json"}, nil, &out, &errBuf, noClamdEnv)
	if code != exitFail {
		t.Fatalf("unreachable sandbox process --once exit = %d, want 1 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var errSummary sandboxProcessSummary
	if err := json.Unmarshal(out.Bytes(), &errSummary); err != nil {
		t.Fatalf("decode error sandboxProcessSummary: %v (raw=%s)", err, out.String())
	}
	if errSummary.Processed != 1 || errSummary.Errors != 1 {
		t.Fatalf("unexpected unreachable sandbox summary: %+v", errSummary)
	}

	auditBytes, err := os.ReadFile(env.auditJSONL)
	if err != nil {
		t.Fatalf("read audit JSONL: %v", err)
	}
	assertNoSecretLeak(t, sandboxKey, slogBuf.String(), string(auditBytes))
	assertNoSecretLeak(t, env.qKeyHex, slogBuf.String(), string(auditBytes))
}

func TestCLILabEvalArea5Mode(t *testing.T) {
	env := newCLITestEnv(t)
	now := time.Now().UTC()
	clamd := startMockClamd(t, now.Add(-twoHoursAge))
	apiKey := randomHexKey(t, 16)
	eng2 := startMockEngine2(t, apiKey, engine.DialectStandard, now.Add(-twoHoursAge))
	eng2.setHits(
		mockEngine2Hit{token: []byte("AREA5-DAY0-NOVEL"), verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Engine2.Area5.Day0-1"},
		mockEngine2Hit{token: []byte("AREA5-DAY7-KNOWN"), verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Engine2.Area5.Day7-1"},
	)

	// 1. Single-engine lab-eval --area-mode area5_cdr fails closed without writing outputs.
	singleEnv := env.getenv(clamd.socketPath, map[string]string{"PATH": ""})
	singleJSON := filepath.Join(env.root, "reports", "single-area5.json")
	singleHTML := filepath.Join(env.root, "reports", "single-area5.html")
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"lab-eval",
		"--synthetic-smoke",
		"--area-mode", scanner.AreaModeArea5CDR,
		"--out-json", singleJSON,
		"--out-html", singleHTML,
	}, nil, &out, &errBuf, singleEnv)
	if code != exitFail || !strings.Contains(errBuf.String(), "dual-engine") {
		t.Fatalf("single-engine area5_cdr lab-eval: code=%d stderr=%q", code, errBuf.String())
	}
	for _, p := range []string{singleJSON, singleHTML} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("failed single-engine area5 run should not create %s (err=%v)", p, err)
		}
	}

	// 2. Unsupported --area-mode / GATEWAY_AREA_MODE fails closed.
	dualEnv := env.getenv(clamd.socketPath, map[string]string{
		"PATH":               "",
		envEngine2URL:        eng2.srv.URL,
		envEngine2APIKey:     apiKey,
		envRequireDualEngine: "1",
	})
	out.Reset()
	errBuf.Reset()
	if got := runCLI([]string{"lab-eval", "--synthetic-smoke", "--area-mode", "bogus_mode"}, nil, &out, &errBuf, dualEnv); got != exitFail {
		t.Fatalf("invalid --area-mode exit = %d, want 1", got)
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())

	// 3. Dual-engine isolated lab-eval --area-mode area5_cdr emits 15/16 parity and disarms active PDF cleanly.
	labDir := filepath.Join(env.root, "area5-lab")
	day0Novel := []byte("<!doctype html><html><body>AREA5-DAY0-NOVEL</body></html>")
	day7Known := []byte("<!doctype html><html><body>AREA5-DAY7-KNOWN</body></html>")
	cleanHTML := makeHTMLDoc("Area5 Lab Clean")
	activeCleanPDF := makeValidActivePDF("")

	writeFile(t, filepath.Join(labDir, "day0", "novel.html"), day0Novel)
	writeFile(t, filepath.Join(labDir, "day7", "known.html"), day7Known)
	writeFile(t, filepath.Join(labDir, "clean", "ok.html"), cleanHTML)
	writeFile(t, filepath.Join(labDir, "clean", "active-cdr.pdf"), activeCleanPDF)

	manifest := lab.Manifest{
		ManifestVersion: "1",
		LabID:           "area5-cdr-lab",
		Samples: []lab.Sample{
			{ID: "d0", RelPath: "day0/novel.html", Cohort: lab.CohortDay0, ExpectedVerdict: model.VerdictInfected, SHA256: sha256Hex(day0Novel)},
			{ID: "d7", RelPath: "day7/known.html", Cohort: lab.CohortDay7, ExpectedVerdict: model.VerdictInfected, SHA256: sha256Hex(day7Known)},
			{ID: "cl-html", RelPath: "clean/ok.html", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean, SHA256: sha256Hex(cleanHTML)},
			{ID: "cl-pdf", RelPath: "clean/active-cdr.pdf", Cohort: lab.CohortClean, ExpectedVerdict: model.VerdictClean, SHA256: sha256Hex(activeCleanPDF)},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal area5 manifest: %v", err)
	}
	manifestPath := filepath.Join(env.root, "area5-manifest.json")
	writeFile(t, manifestPath, manifestBytes)

	outJSON := filepath.Join(env.root, "reports", "area5.json")
	outHTML := filepath.Join(env.root, "reports", "area5.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"lab-eval",
		"--lab-dir", labDir,
		"--manifest", manifestPath,
		"--isolated-lab",
		"--area-mode", scanner.AreaModeArea5CDR,
		"--out-json", outJSON,
		"--out-html", outHTML,
	}, nil, &out, &errBuf, dualEnv)
	if code != exitOK {
		t.Fatalf("area5 lab-eval exit = %d, want 0 (stderr=%s stdout=%s)", code, errBuf.String(), out.String())
	}

	var report lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode area5 LabReport: %v", err)
	}
	if report.Mode != lab.EvalModeArea5CDR || !report.Area4TargetsMet || report.TotalSamples != 4 {
		t.Fatalf("unexpected area5 report: mode=%q targets=%v total=%d", report.Mode, report.Area4TargetsMet, report.TotalSamples)
	}
	implementedCount := 0
	for _, item := range report.ParityMatrix {
		if item.Status == lab.ParityImplemented {
			implementedCount++
		}
	}
	if implementedCount != 15 {
		t.Fatalf("area5 parity implemented count = %d, want 15", implementedCount)
	}
	for _, res := range report.Results {
		if res.SampleID == "cl-pdf" && res.ActualVerdict != model.VerdictClean {
			t.Fatalf("area5 CDR active PDF sample verdict = %s, want CLEAN (%+v)", res.ActualVerdict, res)
		}
	}

	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read area5 HTML report: %v", err)
	}
	jsonBytes, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("read area5 JSON report: %v", err)
	}
	if !strings.Contains(string(htmlBytes), lab.EvalModeArea5CDR) || !strings.Contains(string(htmlBytes), "15 / 16") {
		t.Fatalf("area5 HTML report missing %s or 15 / 16", lab.EvalModeArea5CDR)
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String(), string(htmlBytes), string(jsonBytes))

	// 4. GATEWAY_AREA_MODE=area5_cdr env var also activates Area 5 mode in lab-eval.
	area5Env := env.getenv(clamd.socketPath, map[string]string{
		"PATH":               "",
		envEngine2URL:        eng2.srv.URL,
		envEngine2APIKey:     apiKey,
		envRequireDualEngine: "1",
		envAreaMode:          scanner.AreaModeArea5CDR,
	})
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"lab-eval", "--synthetic-smoke"}, nil, &out, &errBuf, area5Env)
	if code != exitOK {
		t.Fatalf("env area5 synthetic-smoke exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var envReport lab.LabReport
	if err := json.Unmarshal(out.Bytes(), &envReport); err != nil {
		t.Fatalf("decode env area5 synthetic-smoke report: %v", err)
	}
	if envReport.Mode != lab.EvalModeArea5CDR {
		t.Fatalf("env area5 mode = %q, want %q", envReport.Mode, lab.EvalModeArea5CDR)
	}
	assertNoSecretLeak(t, apiKey, out.String(), errBuf.String())
}

func assertDirEmpty(t *testing.T, label, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s dir %q: %v", label, dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("%s dir %q not empty: %v", label, dir, names)
	}
}

func TestServeZeroRetentionDefaultsAndGuards(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	apiKey := randomHexKey(t, quarantineKeyBytes)

	// 1. Invalid GATEWAY_RETAIN_FILES fails closed on both serve and scan.
	badBoolEnv := env.getenv(clamd.socketPath, map[string]string{
		envRetainFiles: "not-a-bool",
	})
	for _, cmdArgs := range [][]string{
		{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"},
		{"scan", "--stdin", "doc.html"},
	} {
		var out, errBuf bytes.Buffer
		code := runCLI(cmdArgs, bytes.NewReader(makeHTMLDoc("Bad Bool")), &out, &errBuf, badBoolEnv)
		if code != exitFail || !strings.Contains(errBuf.String(), envRetainFiles) {
			t.Fatalf("runCLI(%v) with bad %s: code=%d stderr=%q", cmdArgs, envRetainFiles, code, errBuf.String())
		}
	}

	// 2. Startup guards reject area5_cdr and sandbox endpoints under zero retention.
	guardCases := []struct {
		name       string
		args       []string
		extraEnv   map[string]string
		wantSubstr string
	}{
		{
			name:       "serve_area5_cdr_flag",
			args:       []string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0", "--area-mode", scanner.AreaModeArea5CDR},
			wantSubstr: scanner.AreaModeArea5CDR,
		},
		{
			name:       "serve_area5_cdr_env",
			args:       []string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"},
			extraEnv:   map[string]string{envAreaMode: scanner.AreaModeArea5CDR},
			wantSubstr: scanner.AreaModeArea5CDR,
		},
		{
			name:       "scan_zero_retention_area5_cdr",
			args:       []string{"scan", "--retain-files=false", "--area-mode", scanner.AreaModeArea5CDR, "--stdin", "active.pdf"},
			wantSubstr: scanner.AreaModeArea5CDR,
		},
		{
			name:       "serve_sandbox_url_flag",
			args:       []string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0", "--sandbox-url", "http://127.0.0.1:9999"},
			wantSubstr: "sandbox",
		},
		{
			name:       "serve_sandbox_unix_socket_flag",
			args:       []string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0", "--sandbox-unix-socket", filepath.Join(env.root, "sbx.sock")},
			wantSubstr: "sandbox",
		},
		{
			name:       "serve_sandbox_url_env",
			args:       []string{"serve", "--http-addr", "127.0.0.1:0", "--grpc-addr", "127.0.0.1:0"},
			extraEnv:   map[string]string{envSandboxURL: "http://127.0.0.1:9999"},
			wantSubstr: "sandbox",
		},
	}
	for _, tc := range guardCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			g := env.getenv(clamd.socketPath, tc.extraEnv)
			code := runCLI(tc.args, bytes.NewReader(makeActiveContentPDF()), &out, &errBuf, g)
			if code != exitFail {
				t.Fatalf("%s exit = %d, want %d (stderr=%q)", tc.name, code, exitFail, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantSubstr) || !strings.Contains(errBuf.String(), envRetainFiles) {
				t.Fatalf("%s stderr = %q, want substrings %q and %q", tc.name, errBuf.String(), tc.wantSubstr, envRetainFiles)
			}
		})
	}

	// 3. Non-loopback zero-retention serve requires GATEWAY_API_KEY, does NOT require
	// GATEWAY_QUARANTINE_KEY, and omits the loopback local-test-mode quarantine key warning.
	var slogBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	defer slog.SetDefault(origLogger)

	nonLoopZeroEnv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        apiKey,
		envQuarantineKey: "",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", "0.0.0.0:0", "--grpc-addr", "127.0.0.1:0"}, &serveOut, &serveErr, nonLoopZeroEnv, func(httpAddr, grpcAddr string) {
			readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
		})
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("non-loopback zero-retention serve exited early: code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for non-loopback zero-retention serve")
	}

	_, port, err := net.SplitHostPort(addrs.httpAddr)
	if err != nil {
		t.Fatalf("split bound HTTP addr %q: %v", addrs.httpAddr, err)
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/api/status", nil)
	if err != nil {
		t.Fatalf("new status request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	httpClient := &http.Client{Timeout: serveStartupTimeout}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/status on non-loopback zero-retention serve: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /api/status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Fatalf("non-loopback zero-retention shutdown exit = %d, want 0 (stderr=%s)", code, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for non-loopback zero-retention shutdown")
	}
	if strings.Contains(slogBuf.String(), "ephemeral in-memory quarantine encryption key") {
		t.Fatalf("zero-retention serve logged local-test-mode quarantine key warning: %s", slogBuf.String())
	}
	assertNoSecretLeak(t, apiKey, serveOut.String(), serveErr.String(), slogBuf.String())

	// 4. CLI scan preserves retention by default and honors --retain-files=false without deleting source files.
	scanEnv := newCLITestEnv(t)
	cleanDoc := makeHTMLDoc("CLI Retention Check")
	wantSHA := sha256Hex(cleanDoc)
	stagedPath := filepath.Join(scanEnv.stagingRoot, "keep-me.html")
	writeFile(t, stagedPath, cleanDoc)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"scan", "--retain-files=false", "keep-me.html", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, scanEnv.getenv(clamd.socketPath, nil))
	if code != exitOK {
		t.Fatalf("cli scan --retain-files=false exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var zeroBatch model.BatchResult
	if err := json.Unmarshal(out.Bytes(), &zeroBatch); err != nil {
		t.Fatalf("decode zero-retention CLI batch: %v", err)
	}
	if zeroBatch.Clean != 1 || len(zeroBatch.Results) != 1 {
		t.Fatalf("unexpected zero-retention CLI batch: %+v", zeroBatch)
	}
	if zeroBatch.Results[0].OriginalSHA256 != wantSHA || zeroBatch.Results[0].DeliveredSHA256 != "" || zeroBatch.Results[0].StorageRef != "" {
		t.Fatalf("zero-retention CLI result retained ref/hash: %+v", zeroBatch.Results[0])
	}
	assertDirEmpty(t, "cli-zero clean", scanEnv.cleanDir)
	assertDirEmpty(t, "cli-zero quarantine", scanEnv.quarantineDir)
	assertDirEmpty(t, "cli-zero tmp", scanEnv.tempDir)
	gotSource, err := os.ReadFile(stagedPath)
	if err != nil || !bytes.Equal(gotSource, cleanDoc) {
		t.Fatalf("caller source file altered by zero-retention scan: err=%v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"scan", "keep-me.html", "--tenant", testTenant, "--json"}, nil, &out, &errBuf, scanEnv.getenv(clamd.socketPath, nil))
	if code != exitOK {
		t.Fatalf("default cli scan exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var retainedBatch model.BatchResult
	if err := json.Unmarshal(out.Bytes(), &retainedBatch); err != nil {
		t.Fatalf("decode default retained CLI batch: %v", err)
	}
	if retainedBatch.Clean != 1 || len(retainedBatch.Results) != 1 || retainedBatch.Results[0].StorageRef == "" || retainedBatch.Results[0].DeliveredSHA256 != wantSHA {
		t.Fatalf("default CLI scan must keep retaining files: %+v", retainedBatch)
	}
}

func TestServeZeroRetentionEndToEnd(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))

	cleanDoc := makeHTMLDoc("Zero Retention E2E")
	wantCleanSHA := sha256Hex(cleanDoc)
	eicarDoc := []byte("<!doctype html><html><body>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-TEST-SIGNATURE!$H+H*</body></html>")
	activePDF := makeActiveContentPDF()
	stagedCleanPath := filepath.Join(env.stagingRoot, "staged-clean.html")
	writeFile(t, stagedCleanPath, cleanDoc)

	// Start default scangate serve (no --retain-files, no GATEWAY_RETAIN_FILES, no GATEWAY_QUARANTINE_KEY)
	// with --rescan-interval enabled to prove the periodic watcher runs cleanly as a no-op.
	zeroEnv := env.getenv(clamd.socketPath, map[string]string{
		envAPIKey:        "",
		envQuarantineKey: "",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type readyAddrs struct {
		httpAddr string
		grpcAddr string
	}
	readyCh := make(chan readyAddrs, 1)
	doneCh := make(chan int, 1)
	var serveOut, serveErr bytes.Buffer
	go func() {
		doneCh <- runServeContext(
			ctx,
			[]string{
				"--http-addr", "127.0.0.1:0",
				"--grpc-addr", "127.0.0.1:0",
				"--rescan-interval", testWatcherInterval.String(),
			},
			&serveOut,
			&serveErr,
			zeroEnv,
			func(httpAddr, grpcAddr string) {
				readyCh <- readyAddrs{httpAddr: httpAddr, grpcAddr: grpcAddr}
			},
		)
	}()

	var addrs readyAddrs
	select {
	case addrs = <-readyCh:
	case code := <-doneCh:
		t.Fatalf("default zero-retention serve exited early: code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for zero-retention serve listeners")
	}

	baseURL := "http://" + addrs.httpAddr
	client := &http.Client{
		Timeout: serveStartupTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. REST POST /v1/scan: clean returns result=clean with sha256=OriginalSHA256 and omitted storage_ref;
	// infected and blocked return findings without writing disk objects.
	rawCleanReq, err := http.NewRequest(http.MethodPost, baseURL+"/v1/scan", bytes.NewReader(cleanDoc))
	if err != nil {
		t.Fatalf("new /v1/scan clean request: %v", err)
	}
	rawCleanReq.Header.Set("X-Filename", "clean.html")
	rawCleanResp, err := client.Do(rawCleanReq)
	if err != nil {
		t.Fatalf("POST /v1/scan clean: %v", err)
	}
	rawCleanBody, _ := io.ReadAll(rawCleanResp.Body)
	_ = rawCleanResp.Body.Close()
	if rawCleanResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/scan clean status = %d, want 200 (body=%s)", rawCleanResp.StatusCode, rawCleanBody)
	}
	var rawCleanMap map[string]any
	if err := json.Unmarshal(rawCleanBody, &rawCleanMap); err != nil {
		t.Fatalf("decode /v1/scan clean JSON: %v", err)
	}
	if rawCleanMap["result"] != "clean" || rawCleanMap["sha256"] != wantCleanSHA || rawCleanMap["scan_id"] == "" {
		t.Fatalf("unexpected /v1/scan clean response: %+v", rawCleanMap)
	}
	if _, hasStorageRef := rawCleanMap["storage_ref"]; hasStorageRef {
		t.Fatalf("/v1/scan clean must omit storage_ref in zero-retention mode: %+v", rawCleanMap)
	}

	rawEicarReq, err := http.NewRequest(http.MethodPost, baseURL+"/v1/scan", bytes.NewReader(eicarDoc))
	if err != nil {
		t.Fatalf("new /v1/scan eicar request: %v", err)
	}
	rawEicarReq.Header.Set("X-Filename", "eicar.html")
	rawEicarResp, err := client.Do(rawEicarReq)
	if err != nil {
		t.Fatalf("POST /v1/scan eicar: %v", err)
	}
	var rawEicar api.RawScanResponse
	if err := json.NewDecoder(rawEicarResp.Body).Decode(&rawEicar); err != nil {
		_ = rawEicarResp.Body.Close()
		t.Fatalf("decode /v1/scan eicar: %v", err)
	}
	_ = rawEicarResp.Body.Close()
	if rawEicarResp.StatusCode != http.StatusOK || rawEicar.Result != "infected" || rawEicar.Threat != testEICARRule || rawEicar.Reason != model.ReasonMalware {
		t.Fatalf("unexpected /v1/scan eicar response: status=%d res=%+v", rawEicarResp.StatusCode, rawEicar)
	}

	rawBlockedReq, err := http.NewRequest(http.MethodPost, baseURL+"/v1/scan", bytes.NewReader(activePDF))
	if err != nil {
		t.Fatalf("new /v1/scan blocked request: %v", err)
	}
	rawBlockedReq.Header.Set("X-Filename", "active.pdf")
	rawBlockedResp, err := client.Do(rawBlockedReq)
	if err != nil {
		t.Fatalf("POST /v1/scan blocked: %v", err)
	}
	var rawBlocked api.RawScanResponse
	if err := json.NewDecoder(rawBlockedResp.Body).Decode(&rawBlocked); err != nil {
		_ = rawBlockedResp.Body.Close()
		t.Fatalf("decode /v1/scan blocked: %v", err)
	}
	_ = rawBlockedResp.Body.Close()
	if rawBlockedResp.StatusCode != http.StatusOK || rawBlocked.Result != "blocked" || rawBlocked.Reason != model.ReasonActiveContent {
		t.Fatalf("unexpected /v1/scan blocked response: status=%d res=%+v", rawBlockedResp.StatusCode, rawBlocked)
	}

	// 2. REST POST /api/scan (clean, infected, blocked) returns empty storage_ref, quarantine_ref, delivered_sha256.
	for _, tc := range []struct {
		name        string
		data        []byte
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{name: "api-clean.html", data: cleanDoc, wantVerdict: model.VerdictClean, wantReason: model.ReasonNone},
		{name: "api-eicar.html", data: eicarDoc, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "api-active.pdf", data: activePDF, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
	} {
		req := buildMultipartUpload(t, baseURL+"/api/scan", testTenant, tc.name, tc.data)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /api/scan %s: %v", tc.name, err)
		}
		var res model.ScanResult
		if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode /api/scan %s: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
			t.Fatalf("POST /api/scan %s = %d %+v, want 200 %s/%s", tc.name, resp.StatusCode, res, tc.wantVerdict, tc.wantReason)
		}
		if res.OriginalSHA256 != sha256Hex(tc.data) || res.DeliveredSHA256 != "" || res.StorageRef != "" || res.QuarantineRef != "" {
			t.Fatalf("POST /api/scan %s retained refs/delivered hash: %+v", tc.name, res)
		}
	}

	// 3. REST POST /api/scan-path returns CLEAN with empty refs and leaves staged source file intact.
	pathBody := strings.NewReader(`{"tenant":"` + testTenant + `","path":"staged-clean.html"}`)
	pathResp, err := client.Post(baseURL+"/api/scan-path", "application/json", pathBody)
	if err != nil {
		t.Fatalf("POST /api/scan-path: %v", err)
	}
	var pathBatch model.BatchResult
	if err := json.NewDecoder(pathResp.Body).Decode(&pathBatch); err != nil {
		_ = pathResp.Body.Close()
		t.Fatalf("decode /api/scan-path: %v", err)
	}
	_ = pathResp.Body.Close()
	if pathResp.StatusCode != http.StatusOK || pathBatch.Clean != 1 || len(pathBatch.Results) != 1 {
		t.Fatalf("POST /api/scan-path = %d %+v, want 200 1 CLEAN", pathResp.StatusCode, pathBatch)
	}
	if pathBatch.Results[0].OriginalSHA256 != wantCleanSHA || pathBatch.Results[0].DeliveredSHA256 != "" || pathBatch.Results[0].StorageRef != "" {
		t.Fatalf("POST /api/scan-path retained refs: %+v", pathBatch.Results[0])
	}

	// 4. GET /api/clean/<ref> returns 404 Not Found and raw traversal still returns 403 Forbidden.
	cleanGetResp, err := client.Get(baseURL + "/api/clean/scans/" + testTenant + "/nonexistent.html")
	if err != nil {
		t.Fatalf("GET /api/clean: %v", err)
	}
	_ = cleanGetResp.Body.Close()
	if cleanGetResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/clean/<ref> status = %d, want 404", cleanGetResp.StatusCode)
	}
	travResp, err := client.Get(baseURL + "/api/clean/discard/../secret.html")
	if err != nil {
		t.Fatalf("GET /api/clean traversal: %v", err)
	}
	_ = travResp.Body.Close()
	if travResp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /api/clean traversal status = %d, want 403", travResp.StatusCode)
	}

	// 5. POST /api/rescan succeeds with 0 objects scanned.
	rescanResp, err := client.Post(baseURL+"/api/rescan", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/rescan: %v", err)
	}
	var rescanSummary model.RescanSummary
	if err := json.NewDecoder(rescanResp.Body).Decode(&rescanSummary); err != nil {
		_ = rescanResp.Body.Close()
		t.Fatalf("decode /api/rescan: %v", err)
	}
	_ = rescanResp.Body.Close()
	if rescanResp.StatusCode != http.StatusOK || rescanSummary.Scanned != 0 || rescanSummary.LateHits != 0 || rescanSummary.Errors != 0 {
		t.Fatalf("POST /api/rescan = %d %+v, want 200 with 0 scanned", rescanResp.StatusCode, rescanSummary)
	}

	// 6. gRPC ScanStream (via ScanBytes) and ScanPath return verdicts with empty storage/quarantine refs.
	conn, err := grpc.NewClient(addrs.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()
	grpcClient := api.NewGRPCClient(conn)
	grpcCtx, grpcCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	defer grpcCancel()

	streamClean, err := grpcClient.ScanBytes(grpcCtx, testTenant, "grpc-clean.html", bytes.NewReader(cleanDoc))
	if err != nil {
		t.Fatalf("gRPC ScanStream clean: %v", err)
	}
	if streamClean.Verdict != model.VerdictClean || streamClean.OriginalSHA256 != wantCleanSHA || streamClean.DeliveredSHA256 != "" || streamClean.StorageRef != "" || streamClean.QuarantineRef != "" {
		t.Fatalf("unexpected gRPC ScanStream clean result: %+v", streamClean)
	}

	streamInf, err := grpcClient.ScanBytes(grpcCtx, testTenant, "grpc-eicar.html", bytes.NewReader(eicarDoc))
	if err != nil {
		t.Fatalf("gRPC ScanStream infected: %v", err)
	}
	if streamInf.Verdict != model.VerdictInfected || streamInf.Reason != model.ReasonMalware || streamInf.StorageRef != "" || streamInf.QuarantineRef != "" {
		t.Fatalf("unexpected gRPC ScanStream infected result: %+v", streamInf)
	}

	grpcPathBatch, err := grpcClient.ScanPath(grpcCtx, testTenant, "staged-clean.html")
	if err != nil {
		t.Fatalf("gRPC ScanPath: %v", err)
	}
	if grpcPathBatch.Clean != 1 || len(grpcPathBatch.Results) != 1 || grpcPathBatch.Results[0].StorageRef != "" || grpcPathBatch.Results[0].DeliveredSHA256 != "" {
		t.Fatalf("unexpected gRPC ScanPath result: %+v", grpcPathBatch)
	}

	// 7. Audit metadata rows exist for zero-retention scans while disk dirs stay empty.
	scansResp, err := client.Get(baseURL + "/api/scans?limit=20")
	if err != nil {
		t.Fatalf("GET /api/scans: %v", err)
	}
	var scansPayload api.ScansResponse
	if err := json.NewDecoder(scansResp.Body).Decode(&scansPayload); err != nil {
		_ = scansResp.Body.Close()
		t.Fatalf("decode /api/scans: %v", err)
	}
	_ = scansResp.Body.Close()
	if scansResp.StatusCode != http.StatusOK || scansPayload.Count < 10 || len(scansPayload.Scans) < 10 {
		t.Fatalf("GET /api/scans = %d count=%d len=%d, want 200 with >=10 audit rows", scansResp.StatusCode, scansPayload.Count, len(scansPayload.Scans))
	}
	for _, row := range scansPayload.Scans {
		if row.ScanID == "" || row.OriginalSHA256 == "" || row.StorageRef != "" || row.QuarantineRef != "" || row.DeliveredSHA256 != "" {
			t.Fatalf("audit row violated zero-retention invariant: %+v", row)
		}
	}

	// Allow at least one rescan-interval watcher tick before clean shutdown.
	time.Sleep(testWatcherInterval * 2)
	cancel()
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Fatalf("zero-retention serve shutdown exit = %d, want 0 (stderr=%s)", code, serveErr.String())
		}
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for zero-retention serve shutdown")
	}

	// 8. CLI scangate rescan succeeds with 0 objects scanned.
	var rescanOut, rescanErr bytes.Buffer
	rescanCode := runCLI([]string{"rescan", "--json"}, nil, &rescanOut, &rescanErr, zeroEnv)
	if rescanCode != exitOK {
		t.Fatalf("cli scangate rescan exit = %d, want 0 (stderr=%s)", rescanCode, rescanErr.String())
	}
	var cliRescanSummary model.RescanSummary
	if err := json.Unmarshal(rescanOut.Bytes(), &cliRescanSummary); err != nil {
		t.Fatalf("decode cli rescan JSON: %v", err)
	}
	if cliRescanSummary.Scanned != 0 || cliRescanSummary.LateHits != 0 || cliRescanSummary.Errors != 0 {
		t.Fatalf("unexpected cli rescan summary: %+v", cliRescanSummary)
	}

	// 9. clean/, quarantine/, and tmp/ must all be completely empty, while caller's staged file remains intact.
	assertDirEmpty(t, "clean", env.cleanDir)
	assertDirEmpty(t, "quarantine", env.quarantineDir)
	assertDirEmpty(t, "tmp", env.tempDir)
	gotStaged, err := os.ReadFile(stagedCleanPath)
	if err != nil || !bytes.Equal(gotStaged, cleanDoc) {
		t.Fatalf("staged source file altered or deleted: err=%v", err)
	}
}

var scratchSiblingData = []byte("unrelated temp file owned by another tool")

// zeroRetentionServeEnv returns a loopback zero-retention serve environment (no retain flag or env).
func zeroRetentionServeEnv(env *cliTestEnv, clamdSocket string) func(string) string {
	return env.getenv(clamdSocket, map[string]string{
		envAPIKey:        "",
		envQuarantineKey: "",
	})
}

// seedScratchFile writes one file into <tempDir>/serve-scratch, standing in for a copy that a
// forced exit (or a live owner) left there, and returns its path.
func seedScratchFile(t *testing.T, tempDir, name string) string {
	t.Helper()
	path := filepath.Join(tempDir, intake.ServiceScratchDirName, name)
	writeFile(t, path, []byte("upload bytes in "+name))
	return path
}

func pathAbsent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// makeScratchReadOnly makes the scratch folder unwritable so removing its entries fails, and
// restores it before t.TempDir cleanup runs.
func makeScratchReadOnly(t *testing.T, scratchDir string) {
	t.Helper()
	if err := os.Chmod(scratchDir, scratchReadOnlyPerm); err != nil {
		t.Fatalf("make scratch read-only: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(scratchDir, testDirPerm); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("restore scratch permissions: %v", err)
		}
	})
}

// assertTmpHoldsOnlySibling checks that tmp/ holds exactly the test's sibling file, unchanged.
func assertTmpHoldsOnlySibling(t *testing.T, tempDir string) {
	t.Helper()
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatalf("read tmp dir %q: %v", tempDir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != scratchSiblingName {
		t.Fatalf("tmp dir %q entries = %v, want only %q", tempDir, names, scratchSiblingName)
	}
	got, err := os.ReadFile(filepath.Join(tempDir, scratchSiblingName))
	if err != nil || !bytes.Equal(got, scratchSiblingData) {
		t.Fatalf("tmp sibling file changed: err=%v content=%q", err, got)
	}
}

// listeningLineProbe is a serve stdout that runs onListening when the listening line is written.
type listeningLineProbe struct {
	onListening func()
}

func (p *listeningLineProbe) Write(b []byte) (int, error) {
	if p.onListening != nil && bytes.Contains(b, []byte(listeningLinePrefix)) {
		p.onListening()
		p.onListening = nil
	}
	return len(b), nil
}

// startTestServe runs serve on loopback ports and waits for readiness.
func startTestServe(t *testing.T, ctx context.Context, stdout io.Writer, getenv func(string) string) (string, <-chan int, *bytes.Buffer) {
	t.Helper()
	readyCh := make(chan string, 1)
	doneCh := make(chan int, 1)
	serveErr := &bytes.Buffer{}
	go func() {
		doneCh <- runServeContext(ctx, []string{"--http-addr", testScratchLoopbackAddr, "--grpc-addr", testScratchLoopbackAddr}, stdout, serveErr, getenv, func(httpAddr, _ string) {
			readyCh <- httpAddr
		})
	}()
	select {
	case httpAddr := <-readyCh:
		return httpAddr, doneCh, serveErr
	case code := <-doneCh:
		t.Fatalf("serve exited before readiness: code=%d stderr=%s", code, serveErr.String())
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve readiness")
	}
	return "", nil, nil
}

// stopTestServe cancels a running serve and returns its exit code.
func stopTestServe(t *testing.T, cancel context.CancelFunc, done <-chan int) int {
	t.Helper()
	cancel()
	select {
	case code := <-done:
		return code
	case <-time.After(serveStartupTimeout):
		t.Fatalf("timed out waiting for serve shutdown")
	}
	return exitFail
}

func TestServeZeroRetentionRecoversScratchBeforeListen(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	zeroEnv := zeroRetentionServeEnv(env, clamd.socketPath)
	seeded := seedScratchFile(t, env.tempDir, scratchSeedName)

	// The test holds the HTTP address, so the first bind fails and startup stops at that bind.
	heldHTTP, err := net.Listen("tcp", testScratchLoopbackAddr)
	if err != nil {
		t.Fatalf("hold HTTP address: %v", err)
	}
	defer func() { _ = heldHTTP.Close() }()
	heldAddr := heldHTTP.Addr().String()

	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(gate) }) }
		defer release()

		var acquireEntered, acquireOK atomic.Bool
		var listenCalls atomic.Int32
		var firstBindSawAcquired, firstBindSawCopyGone bool
		startup := serveStartup{
			acquireScratch: func(tempDir string) (*intake.ServiceScratch, error) {
				acquireEntered.Store(true)
				<-gate
				s, err := intake.AcquireServiceScratch(tempDir)
				acquireOK.Store(err == nil)
				return s, err
			},
			listen: func(network, address string) (net.Listener, error) {
				if listenCalls.Add(1) == 1 {
					firstBindSawAcquired = acquireOK.Load()
					firstBindSawCopyGone = pathAbsent(seeded)
				}
				return net.Listen(network, address)
			},
		}

		var out, errBuf bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- runServeWithStartup(context.Background(), []string{"--http-addr", heldAddr, "--grpc-addr", testScratchLoopbackAddr}, &out, &errBuf, zeroEnv, nil, startup)
		}()

		// With recovery held, serve must be parked inside acquire with no bind attempted.
		synctest.Wait()
		if !acquireEntered.Load() {
			t.Errorf("serve did not enter scratch acquire before binding")
		}
		if n := listenCalls.Load(); n != 0 {
			t.Errorf("%d bind attempt(s) while scratch recovery was held, want 0", n)
		}
		if pathAbsent(seeded) {
			t.Errorf("seeded copy %q removed before recovery was released", seeded)
		}

		release()
		code := <-done
		if code != exitFail {
			t.Errorf("serve exit = %d, want %d (stderr=%q)", code, exitFail, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), listenHTTPFailureText) {
			t.Errorf("stderr = %q, want the HTTP listen failure", errBuf.String())
		}
		if n := listenCalls.Load(); n != 1 {
			t.Errorf("bind attempts = %d, want 1 (the failing HTTP bind)", n)
		}
		if !firstBindSawAcquired {
			t.Errorf("first bind ran before scratch acquire completed successfully")
		}
		if !firstBindSawCopyGone {
			t.Errorf("first bind saw the abandoned copy %q still present", seeded)
		}
		if strings.Contains(out.String(), listeningLinePrefix) {
			t.Errorf("serve printed its listening line after a failed bind: %q", out.String())
		}
	})

	// The failed startup released the scratch lock, so a new acquire succeeds.
	s, err := intake.AcquireServiceScratch(env.tempDir)
	if err != nil {
		t.Fatalf("acquire after failed startup: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close scratch after failed startup: %v", err)
	}

	// A normal start has the copy gone when the listening line is written, and a clean
	// shutdown leaves only the unrelated sibling in tmp/.
	seeded = seedScratchFile(t, env.tempDir, scratchSeedName)
	writeFile(t, filepath.Join(env.tempDir, scratchSiblingName), scratchSiblingData)
	var listeningSeen, copyGoneAtListening atomic.Bool
	probe := &listeningLineProbe{onListening: func() {
		listeningSeen.Store(true)
		copyGoneAtListening.Store(pathAbsent(seeded))
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, done, serveErr := startTestServe(t, ctx, probe, zeroEnv)
	if code := stopTestServe(t, cancel, done); code != exitOK {
		t.Fatalf("normal zero-retention serve exit = %d, want 0 (stderr=%s)", code, serveErr.String())
	}
	if !listeningSeen.Load() {
		t.Fatalf("normal zero-retention serve never wrote its listening line")
	}
	if !copyGoneAtListening.Load() {
		t.Fatalf("abandoned copy %q still present when the listening line was written", seeded)
	}
	assertTmpHoldsOnlySibling(t, env.tempDir)
}

func TestServeZeroRetentionRecoveryFailureStops(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the read-only folder permission that forces the recovery failure")
	}
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	stuck := seedScratchFile(t, env.tempDir, scratchSeedName)
	makeScratchReadOnly(t, filepath.Dir(stuck))

	var listenCalls atomic.Int32
	startup := defaultServeStartup()
	startup.listen = func(network, address string) (net.Listener, error) {
		listenCalls.Add(1)
		return net.Listen(network, address)
	}
	// Bounded so a serve that wrongly starts exits and fails the test instead of hanging it.
	failCtx, failCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	defer failCancel()
	var out, errBuf bytes.Buffer
	code := runServeWithStartup(failCtx, []string{"--http-addr", testScratchLoopbackAddr, "--grpc-addr", testScratchLoopbackAddr}, &out, &errBuf, zeroRetentionServeEnv(env, clamd.socketPath), nil, startup)

	if code != exitFail {
		t.Fatalf("serve exit = %d, want %d (stderr=%q)", code, exitFail, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), scratchRecoveryStageText) || !strings.Contains(errBuf.String(), stuck) {
		t.Fatalf("stderr = %q, want %q and the failing path %q", errBuf.String(), scratchRecoveryStageText, stuck)
	}
	if n := listenCalls.Load(); n != 0 {
		t.Fatalf("bind attempts after recovery failure = %d, want 0", n)
	}
	if strings.Contains(out.String(), listeningLinePrefix) {
		t.Fatalf("serve printed its listening line after recovery failure: %q", out.String())
	}
}

func TestServeZeroRetentionRefusesScratchWithProtectedData(t *testing.T) {
	const protectedBytes = "existing data owned outside the scratch lifecycle"
	for _, tc := range []struct {
		name, envKey string
		asFile       bool
		useAlias     bool
	}{
		{name: "clean-store", envKey: envCleanDir},
		{name: "quarantine-store-alias", envKey: envQuarantineDir, useAlias: true},
		{name: "staging-root", envKey: envStagingRoot},
		{name: "audit-database", envKey: envAuditDBPath, asFile: true},
		{name: "audit-log", envKey: envAuditJSONLPath, asFile: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCLITestEnv(t)
			clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
			scratchDir := filepath.Join(env.tempDir, intake.ServiceScratchDirName)
			protectedPath := filepath.Join(scratchDir, tc.name)
			protectedFile := protectedPath
			if !tc.asFile {
				protectedFile = filepath.Join(protectedPath, "existing.bin")
			}
			writeFile(t, protectedFile, []byte(protectedBytes))

			configuredPath := protectedPath
			if tc.useAlias {
				configuredPath = filepath.Join(env.root, "store-link")
				if err := os.Symlink(protectedPath, configuredPath); err != nil {
					t.Fatalf("symlink configured store %q: %v", configuredPath, err)
				}
			}
			getenv := env.getenv(clamd.socketPath, map[string]string{tc.envKey: configuredPath})
			ctx, cancel := context.WithTimeout(context.Background(), serveStartupTimeout)
			defer cancel()
			startup := defaultServeStartup()
			startup.acquireScratch = func(dir string) (*intake.ServiceScratch, error) {
				t.Errorf("started scratch recovery with %s inside %q", tc.envKey, scratchDir)
				return intake.AcquireServiceScratch(dir)
			}
			startup.listen = func(network, address string) (net.Listener, error) {
				t.Errorf("attempted bind with %s inside %q", tc.envKey, scratchDir)
				return net.Listen(network, address)
			}
			var out, errBuf bytes.Buffer
			code := runServeWithStartup(ctx, []string{"--http-addr", testScratchLoopbackAddr, "--grpc-addr", testScratchLoopbackAddr}, &out, &errBuf, getenv, nil, startup)
			if code != exitFail || !strings.Contains(errBuf.String(), scratchRecoveryStageText) ||
				!strings.Contains(errBuf.String(), tc.envKey) || !strings.Contains(errBuf.String(), scratchDir) ||
				strings.Contains(out.String(), listeningLinePrefix) {
				t.Errorf("serve with %s inside scratch: exit=%d stdout=%q stderr=%q", tc.envKey, code, out.String(), errBuf.String())
			}
			if got, err := os.ReadFile(protectedFile); err != nil || string(got) != protectedBytes {
				t.Errorf("protected file %q changed: bytes=%q err=%v", protectedFile, got, err)
			}
		})
	}
}

func TestServeZeroRetentionScratchBusy(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	zeroEnv := zeroRetentionServeEnv(env, clamd.socketPath)
	writeFile(t, filepath.Join(env.tempDir, scratchSiblingName), scratchSiblingData)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpAddr, done, firstErr := startTestServe(t, ctx, io.Discard, zeroEnv)
	inFlight := seedScratchFile(t, env.tempDir, scratchInFlightName)

	// Bounded so a second serve that wrongly starts exits and fails the test instead of hanging it.
	secondCtx, secondCancel := context.WithTimeout(context.Background(), serveStartupTimeout)
	defer secondCancel()
	var out, errBuf bytes.Buffer
	code := runServeContext(secondCtx, []string{"--http-addr", testScratchLoopbackAddr, "--grpc-addr", testScratchLoopbackAddr}, &out, &errBuf, zeroEnv, nil)
	scratchDir := filepath.Join(env.tempDir, intake.ServiceScratchDirName)
	if code != exitFail {
		t.Fatalf("second serve exit = %d, want %d (stderr=%q)", code, exitFail, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), scratchDir) || !strings.Contains(errBuf.String(), scratchBusyText) {
		t.Fatalf("second serve stderr = %q, want the busy scratch folder %q", errBuf.String(), scratchDir)
	}
	if strings.Contains(out.String(), listeningLinePrefix) {
		t.Fatalf("second serve printed its listening line: %q", out.String())
	}
	got, err := os.ReadFile(inFlight)
	if err != nil || !bytes.Equal(got, []byte("upload bytes in "+scratchInFlightName)) {
		t.Fatalf("second serve touched the first owner's in-flight copy: err=%v content=%q", err, got)
	}

	client := &http.Client{Timeout: serveStartupTimeout}
	resp, err := client.Get("http://" + httpAddr + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status on first serve: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first serve GET /api/status = %d, want 200", resp.StatusCode)
	}

	if code := stopTestServe(t, cancel, done); code != exitOK {
		t.Fatalf("first serve exit = %d, want 0 (stderr=%s)", code, firstErr.String())
	}
	assertTmpHoldsOnlySibling(t, env.tempDir)
}

func TestServeZeroRetentionScratchCloseFailureReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the read-only folder permission that forces the close failure")
	}
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, done, serveErr := startTestServe(t, ctx, io.Discard, zeroRetentionServeEnv(env, clamd.socketPath))
	stuck := seedScratchFile(t, env.tempDir, scratchStuckName)
	makeScratchReadOnly(t, filepath.Dir(stuck))

	if code := stopTestServe(t, cancel, done); code != exitFail {
		t.Fatalf("serve exit after scratch close failure = %d, want %d", code, exitFail)
	}
	if !strings.Contains(serveErr.String(), scratchCloseFailureText) || !strings.Contains(serveErr.String(), stuck) {
		t.Fatalf("stderr = %q, want %q naming %q", serveErr.String(), scratchCloseFailureText, stuck)
	}
}

// objectOpSpy wraps a LocalObjectStore and records every object operation.
type objectOpSpy struct {
	inner *store.LocalObjectStore
	mu    sync.Mutex
	ops   []string
}

func (s *objectOpSpy) record(op string) {
	s.mu.Lock()
	s.ops = append(s.ops, op)
	s.mu.Unlock()
}

func (s *objectOpSpy) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ops...)
}

func (s *objectOpSpy) PutClean(ctx context.Context, key string, data []byte, meta store.CleanMeta) (string, error) {
	s.record(objOpPutClean)
	return s.inner.PutClean(ctx, key, data, meta)
}

func (s *objectOpSpy) PutQuarantine(ctx context.Context, key string, data []byte) (string, error) {
	s.record(objOpPutQuarantine)
	return s.inner.PutQuarantine(ctx, key, data)
}

func (s *objectOpSpy) DeleteClean(ctx context.Context, key string) error {
	s.record(objOpDeleteClean)
	return s.inner.DeleteClean(ctx, key)
}

func (s *objectOpSpy) OpenClean(ctx context.Context, key string) (io.ReadCloser, store.CleanMeta, error) {
	s.record(objOpOpenClean)
	return s.inner.OpenClean(ctx, key)
}

func (s *objectOpSpy) ListClean(ctx context.Context, prefix string) ([]model.CleanObjectInfo, error) {
	s.record(objOpListClean)
	return s.inner.ListClean(ctx, prefix)
}

func (s *objectOpSpy) OpenQuarantine(ctx context.Context, key string) ([]byte, error) {
	s.record(objOpOpenQuarantine)
	return s.inner.OpenQuarantine(ctx, key)
}

// snapshotFiles maps every regular file under dirs to its bytes.
func snapshotFiles(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] = string(data)
			return nil
		})
		if err != nil {
			t.Fatalf("snapshot %q: %v", dir, err)
		}
	}
	return files
}

func TestRescanWatcherZeroRetentionNoObjectWork(t *testing.T) {
	env := newCLITestEnv(t)
	clamd := startMockClamd(t, time.Now().UTC().Add(-twoHoursAge))
	ctx := context.Background()

	qKey, err := hex.DecodeString(env.qKeyHex)
	if err != nil {
		t.Fatalf("decode qKeyHex: %v", err)
	}
	objects, err := store.NewLocalObjectStore(env.cleanDir, env.quarantineDir, qKey)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	legacy := makeHTMLDoc("Legacy Retained Object")
	legacyMeta := store.CleanMeta{ContentType: "text/html; charset=utf-8", Filename: "legacy-retained.html", SHA256: sha256Hex(legacy)}
	if _, err := objects.PutClean(ctx, watcherLegacyKey, legacy, legacyMeta); err != nil {
		t.Fatalf("seed legacy clean object: %v", err)
	}
	before := snapshotFiles(t, env.cleanDir, env.quarantineDir)
	if len(before) != 2 {
		t.Fatalf("seeded store files = %d, want the object and its metadata", len(before))
	}

	audit, err := store.OpenSQLiteAuditStore(env.auditDB, env.auditJSONL)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	defer func() { _ = audit.Close() }()

	spy := &objectOpSpy{inner: objects}
	eng := engine.NewClamdClient(clamd.socketPath)
	zeroPipeline := scanner.NewPipeline(eng, audit, spy, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
	})
	st := zeroPipeline.Status(ctx)
	if !st.Ready || st.SigVersion == "" {
		t.Fatalf("zero-retention pipeline not ready: %+v", st)
	}

	fixedNow := time.Date(2026, time.November, 21, 9, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	dueLastRun := fixedNow.Add(-2 * watcherTestInterval).Format(time.RFC3339Nano)
	if err := audit.SetRescanState(ctx, rescanStateLastSigKey, st.SigVersion); err != nil {
		t.Fatalf("seed matching signature: %v", err)
	}
	if err := audit.SetRescanState(ctx, rescanStateLastRunKey, dueLastRun); err != nil {
		t.Fatalf("seed due last run: %v", err)
	}

	runRescanWatcherTick(ctx, zeroPipeline, audit, watcherTestInterval, nowFn)

	if ops := spy.recorded(); len(ops) != 0 {
		t.Fatalf("zero-retention watcher pass made object operations %v, want none", ops)
	}
	after := snapshotFiles(t, env.cleanDir, env.quarantineDir)
	if !maps.Equal(before, after) {
		t.Fatalf("zero-retention watcher pass changed stored files: before=%v after=%v", before, after)
	}
	lastRun, err := audit.GetRescanState(ctx, rescanStateLastRunKey)
	if err != nil || lastRun != fixedNow.Format(time.RFC3339Nano) {
		t.Fatalf("last run = %q (err=%v), want the fixed time %q", lastRun, err, fixedNow.Format(time.RFC3339Nano))
	}
	lastSig, err := audit.GetRescanState(ctx, rescanStateLastSigKey)
	if err != nil || lastSig != st.SigVersion {
		t.Fatalf("last signature = %q (err=%v), want %q", lastSig, err, st.SigVersion)
	}

	// Control: the same spy records the listing of a retained pass, so zero above is not a blind spy.
	retainedPipeline := scanner.NewPipeline(eng, audit, spy, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea1Refuse,
	})
	if err := audit.SetRescanState(ctx, rescanStateLastRunKey, dueLastRun); err != nil {
		t.Fatalf("reseed due last run: %v", err)
	}
	runRescanWatcherTick(ctx, retainedPipeline, audit, watcherTestInterval, nowFn)
	if ops := spy.recorded(); !slices.Contains(ops, objOpListClean) {
		t.Fatalf("retained control pass object operations = %v, want %s", ops, objOpListClean)
	}
}
