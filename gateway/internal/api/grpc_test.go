package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"gateway/internal/api"
	"gateway/internal/engine"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	grpcTestTimeout          = 15 * time.Second
	grpcMultiChunkMultiplier = 3
	grpcStreamChunkProbeSize = 64 * 1024
	grpcNonLoopbackBindAddr  = "0.0.0.0:9090"
	grpcLoopbackBindAddr     = "127.0.0.1:0"
	grpcExpectedEICARRule    = "Win.Test.EICAR_HDB-1"
	grpcTestBufferSize       = 1 << 20
	grpcJSONSubtype          = "json" // Content subtype of the JSON codec registered by package api.
	grpcPollInterval         = 5 * time.Millisecond
	grpcUnrelatedScratch     = "unrelated-scratch.txt"
	grpcUnrelatedContents    = "operator scratch, not owned by a request"
)

func startTestGRPCClient(t *testing.T, p *scanner.Pipeline, auth api.AuthConfig) *api.GRPCClient {
	t.Helper()
	return dialTestGRPCServer(t, api.NewGRPCServer(p, auth))
}

func startTestGRPCClientWithAudit(t *testing.T, p *scanner.Pipeline, audit store.AuditStore, auth api.AuthConfig) *api.GRPCClient {
	t.Helper()
	return dialTestGRPCServer(t, api.NewGRPCServerWithAudit(p, audit, auth))
}

func dialTestGRPCServer(t *testing.T, srv *grpc.Server) *api.GRPCClient {
	t.Helper()
	lis, err := net.Listen("tcp", grpcLoopbackBindAddr)
	if err != nil {
		t.Fatalf("listen loopback grpc: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(lis)
	}()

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
		if err := <-serveErr; err != nil && err != grpc.ErrServerStopped {
			t.Errorf("grpc server exit error: %v", err)
		}
	})

	return api.NewGRPCClient(conn)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type repeatByteReader struct {
	b         byte
	remaining int64
}

func (r *repeatByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	if r.remaining == 0 {
		return n, io.EOF
	}
	return n, nil
}

func TestGRPCScanStreamFindings(t *testing.T) {
	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	client := startTestGRPCClient(t, p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})

	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	// 1. Multi-chunk clean HTML upload exercises streaming > 64 KiB across ScanStream.
	cleanBase := makeHTMLDoc("gRPC Clean Multi-Chunk")
	padding := bytes.Repeat([]byte(" "), grpcStreamChunkProbeSize*grpcMultiChunkMultiplier)
	cleanHTML := append(cleanBase, padding...)
	wantCleanSHA := sha256Hex(cleanHTML)

	cleanRes, err := client.ScanBytes(ctx, testTenantA, "report.html", bytes.NewReader(cleanHTML))
	if err != nil {
		t.Fatalf("ScanBytes clean HTML: %v", err)
	}
	if cleanRes.Verdict != model.VerdictClean || cleanRes.Reason != model.ReasonNone {
		t.Fatalf("clean verdict/reason = %s/%q, want CLEAN/empty (detail=%q)", cleanRes.Verdict, cleanRes.Reason, cleanRes.Detail)
	}
	if cleanRes.FileType != model.FileTypeHTML {
		t.Fatalf("clean FileType = %s, want html", cleanRes.FileType)
	}
	if cleanRes.SizeBytes != int64(len(cleanHTML)) {
		t.Fatalf("clean SizeBytes = %d, want %d", cleanRes.SizeBytes, len(cleanHTML))
	}
	if cleanRes.OriginalSHA256 != wantCleanSHA || cleanRes.DeliveredSHA256 != wantCleanSHA {
		t.Fatalf("clean hashes orig=%s deliv=%s, want %s", cleanRes.OriginalSHA256, cleanRes.DeliveredSHA256, wantCleanSHA)
	}
	if cleanRes.StorageRef == "" || cleanRes.QuarantineRef != "" {
		t.Fatalf("clean refs storage=%q quarantine=%q, want non-empty storage and empty quarantine", cleanRes.StorageRef, cleanRes.QuarantineRef)
	}
	if len(cleanRes.EngineVersions) != 1 || cleanRes.EngineVersions[0].Version != testEngineVersion {
		t.Fatalf("clean EngineVersions = %+v, want version %s", cleanRes.EngineVersions, testEngineVersion)
	}
	if len(cleanRes.SignatureVersions) != 1 || cleanRes.SignatureVersions[0] != testSigVersion {
		t.Fatalf("clean SignatureVersions = %+v, want [%s]", cleanRes.SignatureVersions, testSigVersion)
	}
	if !strings.Contains(cleanRes.Headers["Content-Disposition"], "attachment;") || cleanRes.Headers["X-Content-Type-Options"] != "nosniff" {
		t.Fatalf("unexpected clean HTML headers: %+v", cleanRes.Headers)
	}

	// 2. Active-content PDF is blocked and quarantined with original SHA-256 preserved.
	activePDF := makeActiveContentPDF()
	wantPDFSHA := sha256Hex(activePDF)
	blockedRes, err := client.ScanBytes(ctx, testTenantA, "active.pdf", bytes.NewReader(activePDF))
	if err != nil {
		t.Fatalf("ScanBytes active PDF: %v", err)
	}
	if blockedRes.Verdict != model.VerdictBlocked || blockedRes.Reason != model.ReasonActiveContent {
		t.Fatalf("active PDF verdict/reason = %s/%s, want BLOCKED/active_content", blockedRes.Verdict, blockedRes.Reason)
	}
	if blockedRes.OriginalSHA256 != wantPDFSHA || blockedRes.DeliveredSHA256 != "" {
		t.Fatalf("active PDF hashes orig=%s deliv=%q, want %s and empty", blockedRes.OriginalSHA256, blockedRes.DeliveredSHA256, wantPDFSHA)
	}
	if blockedRes.StorageRef != "" || blockedRes.QuarantineRef == "" {
		t.Fatalf("active PDF refs storage=%q quarantine=%q, want empty storage and non-empty quarantine", blockedRes.StorageRef, blockedRes.QuarantineRef)
	}
	if blockedRes.ThreatRule == "" {
		t.Fatal("active PDF ThreatRule is empty, want rule identifier")
	}

	// 3. Infected Markdown (EICAR) is flagged INFECTED / malware and quarantined.
	eicarMD := []byte("# Security Test\n\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-TEST-SIGNATURE!$H+H*\n")
	wantEicarSHA := sha256Hex(eicarMD)
	infectedRes, err := client.ScanBytes(ctx, testTenantA, "eicar.md", bytes.NewReader(eicarMD))
	if err != nil {
		t.Fatalf("ScanBytes infected Markdown: %v", err)
	}
	if infectedRes.Verdict != model.VerdictInfected || infectedRes.Reason != model.ReasonMalware {
		t.Fatalf("infected verdict/reason = %s/%s, want INFECTED/malware", infectedRes.Verdict, infectedRes.Reason)
	}
	if infectedRes.ThreatRule != grpcExpectedEICARRule {
		t.Fatalf("infected ThreatRule = %q, want %q", infectedRes.ThreatRule, grpcExpectedEICARRule)
	}
	if infectedRes.OriginalSHA256 != wantEicarSHA || infectedRes.DeliveredSHA256 != "" || infectedRes.StorageRef != "" || infectedRes.QuarantineRef == "" {
		t.Fatalf("unexpected infected hashes/refs: %+v", infectedRes)
	}

	// 4. Unsupported 0-byte upload fails closed with BLOCKED / wrong_type.
	emptyRes, err := client.ScanBytes(ctx, testTenantA, "empty.txt", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("ScanBytes 0-byte: %v", err)
	}
	if emptyRes.Verdict != model.VerdictBlocked || emptyRes.Reason != model.ReasonWrongType {
		t.Fatalf("0-byte verdict/reason = %s/%s, want BLOCKED/wrong_type", emptyRes.Verdict, emptyRes.Reason)
	}

	// 5. Stream exceeding 100 MiB cap fails closed with BLOCKED / oversize.
	htmlHead := []byte("<!doctype html><html><body>")
	oversizeReader := io.MultiReader(
		bytes.NewReader(htmlHead),
		&repeatByteReader{b: ' ', remaining: int64(intake.MaxFileSize+1) - int64(len(htmlHead))},
	)
	oversizeRes, err := client.ScanBytes(ctx, testTenantA, "too-large.html", oversizeReader)
	if err != nil {
		t.Fatalf("ScanBytes oversize: %v", err)
	}
	if oversizeRes.Verdict != model.VerdictBlocked || oversizeRes.Reason != model.ReasonOversize {
		t.Fatalf("oversize verdict/reason = %s/%s, want BLOCKED/oversize", oversizeRes.Verdict, oversizeRes.Reason)
	}

	// 6. Verify all 5 scans landed in the shared audit log.
	records, err := env.audit.ListRecent(ctx, 10, testTenantA)
	if err != nil {
		t.Fatalf("audit ListRecent: %v", err)
	}
	if len(records) != 5 {
		t.Fatalf("audit record count = %d, want 5", len(records))
	}

	// 7. Invalid tenant is rejected at the gRPC boundary with InvalidArgument.
	if _, err := client.ScanBytes(ctx, "../bad", "clean.html", bytes.NewReader(cleanBase)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid tenant ScanBytes code = %v, want InvalidArgument (err=%v)", status.Code(err), err)
	}
}

func TestGRPCScanPathPointer(t *testing.T) {
	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	client := startTestGRPCClient(t, p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})

	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	// Stage clean HTML, active-content PDF, and infected Markdown inside stagingRoot/batch.
	batchDir := filepath.Join(env.stagingRoot, "batch")
	if err := os.MkdirAll(batchDir, testDirPerm); err != nil {
		t.Fatalf("mkdir staged batch: %v", err)
	}
	cleanBytes := makeHTMLDoc("Staged Clean")
	activeBytes := makeActiveContentPDF()
	infectedBytes := []byte("# Staged EICAR\n\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-TEST-SIGNATURE!$H+H*\n")

	if err := os.WriteFile(filepath.Join(batchDir, "01-clean.html"), cleanBytes, testFilePerm); err != nil {
		t.Fatalf("write clean staged file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(batchDir, "02-active.pdf"), activeBytes, testFilePerm); err != nil {
		t.Fatalf("write active staged file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(batchDir, "03-eicar.md"), infectedBytes, testFilePerm); err != nil {
		t.Fatalf("write infected staged file: %v", err)
	}

	// Create an outside symlink inside a dedicated folder to verify staging confinement.
	outsideTarget := filepath.Join(t.TempDir(), "outside.html")
	if err := os.WriteFile(outsideTarget, cleanBytes, testFilePerm); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	symlinkPath := filepath.Join(env.stagingRoot, "escape-link.html")
	if err := os.Symlink(outsideTarget, symlinkPath); err != nil {
		t.Fatalf("create outside symlink: %v", err)
	}

	batch, err := client.ScanPath(ctx, testTenantA, "batch")
	if err != nil {
		t.Fatalf("ScanPath batch: %v", err)
	}
	if batch.Total != 3 || batch.Clean != 1 || batch.Blocked != 1 || batch.Infected != 1 || len(batch.Results) != 3 {
		t.Fatalf("unexpected batch tally: %+v", batch)
	}

	byName := make(map[string]model.ScanResult, len(batch.Results))
	for _, r := range batch.Results {
		byName[filepath.Base(r.InputName)] = r
	}
	if got := byName["01-clean.html"]; got.Verdict != model.VerdictClean || got.OriginalSHA256 != sha256Hex(cleanBytes) || got.StorageRef == "" {
		t.Fatalf("clean staged result mismatch: %+v", got)
	}
	if got := byName["02-active.pdf"]; got.Verdict != model.VerdictBlocked || got.Reason != model.ReasonActiveContent || got.QuarantineRef == "" {
		t.Fatalf("active staged result mismatch: %+v", got)
	}
	if got := byName["03-eicar.md"]; got.Verdict != model.VerdictInfected || got.Reason != model.ReasonMalware || got.QuarantineRef == "" {
		t.Fatalf("infected staged result mismatch: %+v", got)
	}

	// Verify single-file ScanPath matches ScanBytes findings identically.
	streamRes, err := client.ScanBytes(ctx, testTenantA, "01-clean.html", bytes.NewReader(cleanBytes))
	if err != nil {
		t.Fatalf("ScanBytes parity check: %v", err)
	}
	singleBatch, err := client.ScanPath(ctx, testTenantA, filepath.Join("batch", "01-clean.html"))
	if err != nil {
		t.Fatalf("ScanPath single file parity check: %v", err)
	}
	if singleBatch.Total != 1 || len(singleBatch.Results) != 1 {
		t.Fatalf("single ScanPath unexpected count: %+v", singleBatch)
	}
	pathRes := singleBatch.Results[0]
	if streamRes.Verdict != pathRes.Verdict || streamRes.Reason != pathRes.Reason ||
		streamRes.OriginalSHA256 != pathRes.OriginalSHA256 || streamRes.DeliveredSHA256 != pathRes.DeliveredSHA256 ||
		streamRes.FileType != pathRes.FileType {
		t.Fatalf("stream vs path parity mismatch: stream=%+v path=%+v", streamRes, pathRes)
	}

	// Parent traversal pointer "../" fails closed with BLOCKED / path_rejected, matching REST.
	traversalBatch, err := client.ScanPath(ctx, testTenantA, "../escape.txt")
	if err != nil {
		t.Fatalf("ScanPath traversal returned rpc err: %v", err)
	}
	if traversalBatch.Total != 1 || traversalBatch.Blocked != 1 || len(traversalBatch.Results) != 1 {
		t.Fatalf("traversal batch unexpected tally: %+v", traversalBatch)
	}
	if traversalBatch.Results[0].Verdict != model.VerdictBlocked || traversalBatch.Results[0].Reason != model.ReasonPathRejected {
		t.Fatalf("traversal result = %s/%s, want BLOCKED/path_rejected", traversalBatch.Results[0].Verdict, traversalBatch.Results[0].Reason)
	}

	// Outside symlink inside stagingRoot is rejected with BLOCKED / path_rejected.
	symlinkBatch, err := client.ScanPath(ctx, testTenantA, "escape-link.html")
	if err != nil {
		t.Fatalf("ScanPath symlink returned rpc err: %v", err)
	}
	if symlinkBatch.Total != 1 || symlinkBatch.Blocked != 1 || symlinkBatch.Results[0].Reason != model.ReasonPathRejected {
		t.Fatalf("symlink result = %+v, want BLOCKED/path_rejected", symlinkBatch)
	}

	// Empty path and invalid tenant are rejected with InvalidArgument.
	if _, err := client.ScanPath(ctx, testTenantA, "   "); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty ScanPath code = %v, want InvalidArgument", status.Code(err))
	}
	if _, err := client.ScanPath(ctx, "bad/tenant", "batch"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid tenant ScanPath code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestGRPCStatusAndBearerAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	// 1. Status reflects live clamd freshness and drops to Ready=false when >7 days stale.
	env := newAPITestEnv(t)
	now := time.Now().UTC()
	sigTime := now.Add(-twoHoursAge)
	sockPath := startFakeClamd(t, sigTime)

	currentNow := now
	clamd := engine.NewClamdClient(sockPath, engine.WithClock(func() time.Time { return currentNow }))
	p := newTestPipeline(env, clamd)
	statusClient := startTestGRPCClient(t, p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})

	stReady, err := statusClient.Status(ctx)
	if err != nil {
		t.Fatalf("Status ready: %v", err)
	}
	if !stReady.Ready || stReady.FreshnessLevel != engine.FreshnessOK ||
		stReady.EngineVersion != testEngineVersion || stReady.SigVersion != testSigVersion {
		t.Fatalf("unexpected ready gRPC status: %+v", stReady)
	}

	currentNow = sigTime.Add(eightDaysAge)
	stStale, err := statusClient.Status(ctx)
	if err != nil {
		t.Fatalf("Status stale: %v", err)
	}
	if stStale.Ready || stStale.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("unexpected stale gRPC status: %+v", stStale)
	}
	if stStale.SigAgeSeconds < int64(engine.FreshnessExpiryAge/time.Second) {
		t.Fatalf("stale SigAgeSeconds = %d, want >= %d", stStale.SigAgeSeconds, int64(engine.FreshnessExpiryAge/time.Second))
	}

	staleScanRes, err := statusClient.ScanBytes(ctx, testTenantA, "doc.html", bytes.NewReader(makeHTMLDoc("Stale Check")))
	if err != nil {
		t.Fatalf("ScanBytes while stale: %v", err)
	}
	if staleScanRes.Verdict != model.VerdictError || staleScanRes.Reason != model.ReasonStaleSignatures {
		t.Fatalf("stale ScanBytes verdict/reason = %s/%s, want ERROR/stale_signatures", staleScanRes.Verdict, staleScanRes.Reason)
	}

	// Unreachable clamd socket reports Ready=false and FreshnessUnreachable.
	unreachableClient := engine.NewClamdClient(filepath.Join(t.TempDir(), "missing.sock"))
	downClient := startTestGRPCClient(t, newTestPipeline(env, unreachableClient), api.AuthConfig{BindAddr: grpcLoopbackBindAddr})
	stDown, err := downClient.Status(ctx)
	if err != nil {
		t.Fatalf("Status unreachable: %v", err)
	}
	if stDown.Ready || stDown.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("unexpected unreachable status: %+v", stDown)
	}

	// 2. Non-loopback listener enforces bearer auth on both unary and stream RPCs.
	stagedDoc := makeHTMLDoc("Authorized Doc")
	if err := os.WriteFile(filepath.Join(env.stagingRoot, "auth-check.html"), stagedDoc, testFilePerm); err != nil {
		t.Fatalf("write staged auth-check file: %v", err)
	}

	apiKey := randomToken(t)
	remoteClient := startTestGRPCClient(t, newTestPipeline(env, newReadyStubEngine()), api.AuthConfig{
		BindAddr: grpcNonLoopbackBindAddr,
		APIKey:   apiKey,
	})

	if _, err := remoteClient.Status(ctx); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated Status code = %v, want Unauthenticated", status.Code(err))
	}
	if _, err := remoteClient.ScanPath(ctx, testTenantA, "auth-check.html"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated ScanPath code = %v, want Unauthenticated", status.Code(err))
	}
	if _, err := remoteClient.ScanBytes(ctx, testTenantA, "auth-check.html", bytes.NewReader(stagedDoc)); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated ScanBytes code = %v, want Unauthenticated", status.Code(err))
	}

	badCtx := api.WithBearerToken(ctx, randomToken(t))
	if _, err := remoteClient.Status(badCtx); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong-token Status code = %v, want Unauthenticated", status.Code(err))
	}

	authCtx := api.WithBearerToken(ctx, apiKey)
	authedStatus, err := remoteClient.Status(authCtx)
	if err != nil || !authedStatus.Ready {
		t.Fatalf("authorized Status failed: st=%+v err=%v", authedStatus, err)
	}
	authedBatch, err := remoteClient.ScanPath(authCtx, testTenantA, "auth-check.html")
	if err != nil || authedBatch.Clean != 1 {
		t.Fatalf("authorized ScanPath failed: batch=%+v err=%v", authedBatch, err)
	}
	authedStream, err := remoteClient.ScanBytes(authCtx, testTenantA, "auth-check.html", bytes.NewReader(stagedDoc))
	if err != nil || authedStream.Verdict != model.VerdictClean {
		t.Fatalf("authorized ScanBytes failed: res=%+v err=%v", authedStream, err)
	}

	// 3. Non-loopback listener with empty or whitespace APIKey fails closed with Unauthenticated.
	emptyKeyClient := startTestGRPCClient(t, newTestPipeline(env, newReadyStubEngine()), api.AuthConfig{
		BindAddr: grpcNonLoopbackBindAddr,
		APIKey:   "   ",
	})
	if _, err := emptyKeyClient.Status(api.WithBearerToken(ctx, "   ")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("whitespace-key Status code = %v, want Unauthenticated", status.Code(err))
	}
}

// This peer distinguishes an aborted upload from an orderly end of input.
// The reader waits for the first chunk to arrive so cancellation cannot pass
// merely because the RPC never reached the server.
type uploadTerminationPeer struct {
	api.ScanGatewayServer
	received chan struct{}
	ended    chan error
}

func (p *uploadTerminationPeer) ScanStream(stream api.ScanGatewayScanStreamServer) error {
	if _, err := stream.Recv(); err != nil {
		p.ended <- err
		return err
	}
	close(p.received)
	for {
		if _, err := stream.Recv(); err != nil {
			p.ended <- err
			return err
		}
	}
}

type interruptedUploadReader struct {
	ctx      context.Context
	received <-chan struct{}
	failure  error
	data     []byte
}

func (r *interruptedUploadReader) Read(dst []byte) (int, error) {
	if len(r.data) != 0 {
		n := copy(dst, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	select {
	case <-r.received:
		return 0, r.failure
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	}
}

func TestGRPCScanBytesReaderFailureCancelsRPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()
	peer := &uploadTerminationPeer{received: make(chan struct{}), ended: make(chan error, 1)}
	lis := bufconn.Listen(grpcTestBufferSize)
	srv := grpc.NewServer()
	srv.RegisterService(&api.ScanGatewayServiceDesc, peer)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
		if err := <-serveErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("serve upload termination peer: %v", err)
		}
	})
	conn, err := grpc.NewClient("passthrough:///"+t.Name(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatalf("connect upload termination peer: %v", err)
	}
	defer conn.Close()
	readErr := errors.New("upload source failed")
	reader := &interruptedUploadReader{ctx: ctx, received: peer.received, failure: readErr, data: makeHTMLDoc("Partial upload")}
	_, err = api.NewGRPCClient(conn).ScanBytes(ctx, testTenantA, "partial.html", reader)
	if !errors.Is(err, readErr) {
		t.Fatalf("ScanBytes error = %v, want original reader error", err)
	}
	select {
	case err := <-peer.ended:
		if status.Code(err) != codes.Canceled {
			t.Fatalf("server termination = %v, want Canceled (not successful EOF)", err)
		}
	case <-ctx.Done():
		t.Fatalf("server stream remained active after reader failure: %v", ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("ScanBytes canceled caller context: %v", err)
	}
}

func TestGRPCRescanAndIncidents(t *testing.T) {
	const (
		lateHitMarker   = "GRPC-LATE-HIT-SIG-V2"
		upgradedSigVer  = "27605"
		lateHitRuleName = "Win.Test.GRPCLateHit-1"
	)

	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	env := newAPITestEnv(t)
	eng := newReadyStubEngine()
	p := newTestPipeline(env, eng)
	apiKey := randomToken(t)
	authCfg := api.AuthConfig{BindAddr: grpcNonLoopbackBindAddr, APIKey: apiKey}

	if err := env.audit.SetRescanState(ctx, "last_sig_version", testSigVersion); err != nil {
		t.Fatalf("SetRescanState: %v", err)
	}

	client := startTestGRPCClientWithAudit(t, p, env.audit, authCfg)
	authCtx := api.WithBearerToken(ctx, apiKey)

	// 1. Seed valid clean objects across two tenants.
	safeAlpha, err := client.ScanBytes(authCtx, testTenantA, "safe-a.html", bytes.NewReader(makeHTMLDoc("Safe Alpha")))
	if err != nil || safeAlpha.Verdict != model.VerdictClean {
		t.Fatalf("seed safeAlpha failed: res=%+v err=%v", safeAlpha, err)
	}
	lateAlpha, err := client.ScanBytes(authCtx, testTenantA, "late-a.html", bytes.NewReader(makeHTMLDoc("Alpha "+lateHitMarker)))
	if err != nil || lateAlpha.Verdict != model.VerdictClean {
		t.Fatalf("seed lateAlpha failed: res=%+v err=%v", lateAlpha, err)
	}
	lateBeta, err := client.ScanBytes(authCtx, testTenantB, "late-b.html", bytes.NewReader(makeHTMLDoc("Beta "+lateHitMarker)))
	if err != nil || lateBeta.Verdict != model.VerdictClean {
		t.Fatalf("seed lateBeta failed: res=%+v err=%v", lateBeta, err)
	}

	// 2. Enforce bearer metadata auth on RescanClean and ListIncidents.
	badCtx := api.WithBearerToken(ctx, randomToken(t))
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{name: "rescan_missing_auth", call: func() error { _, e := client.RescanClean(ctx, "", ""); return e }},
		{name: "rescan_wrong_auth", call: func() error { _, e := client.RescanClean(badCtx, "", ""); return e }},
		{name: "incidents_missing_auth", call: func() error { _, e := client.ListIncidents(ctx, 10, ""); return e }},
		{name: "incidents_wrong_auth", call: func() error { _, e := client.ListIncidents(badCtx, 10, ""); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("%s code = %v, want Unauthenticated (err=%v)", tc.name, status.Code(err), err)
			}
		})
	}

	// NewGRPCServer without explicit audit fails closed on ListIncidents with Unavailable.
	noAuditClient := startTestGRPCClient(t, p, authCfg)
	if _, err := noAuditClient.ListIncidents(authCtx, 10, ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("ListIncidents without audit code = %v, want Unavailable", status.Code(err))
	}

	// 3. Reject invalid tenants, prefixes, and limits with InvalidArgument.
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{name: "rescan_bad_tenant", call: func() error { _, e := client.RescanClean(authCtx, "", "../bad"); return e }},
		{name: "rescan_blank_tenant", call: func() error { _, e := client.RescanClean(authCtx, "", "   "); return e }},
		{name: "rescan_bad_prefix_traversal", call: func() error { _, e := client.RescanClean(authCtx, "../escape", ""); return e }},
		{name: "rescan_bad_prefix_quarantine", call: func() error { _, e := client.RescanClean(authCtx, "quarantine/x", ""); return e }},
		{name: "rescan_bad_prefix_enc", call: func() error { _, e := client.RescanClean(authCtx, "scans/item.enc", ""); return e }},
		{name: "incidents_bad_tenant", call: func() error { _, e := client.ListIncidents(authCtx, 10, "bad/tenant"); return e }},
		{name: "incidents_negative_limit", call: func() error { _, e := client.ListIncidents(authCtx, -1, ""); return e }},
		{name: "incidents_over_limit", call: func() error { _, e := client.ListIncidents(authCtx, 1001, ""); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("%s code = %v, want InvalidArgument (err=%v)", tc.name, status.Code(err), err)
			}
		})
	}

	// Empty ListIncidents returns count 0 and non-nil empty slice.
	emptyInc, err := client.ListIncidents(authCtx, 0, "")
	if err != nil {
		t.Fatalf("empty ListIncidents: %v", err)
	}
	if emptyInc.Count != 0 || emptyInc.Incidents == nil || len(emptyInc.Incidents) != 0 {
		t.Fatalf("unexpected empty ListIncidents: %+v", emptyInc)
	}

	// 4. Stale and unreachable scanner states fail closed with Unavailable.
	eng.SetStatus(engine.StatusInfo{
		Ready:          false,
		EngineVersion:  testEngineVersion,
		SigVersion:     testSigVersion,
		SigTimestamp:   time.Now().UTC().Add(-eightDaysAge),
		SigAge:         eightDaysAge,
		FreshnessLevel: engine.FreshnessExpired,
		Detail:         "clamd signatures expired",
	})
	if _, err := client.RescanClean(authCtx, "", ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("stale RescanClean code = %v, want Unavailable (err=%v)", status.Code(err), err)
	}

	eng.SetStatus(engine.StatusInfo{
		Ready:          false,
		FreshnessLevel: engine.FreshnessUnreachable,
		Detail:         "clamd socket unreachable",
	})
	if _, err := client.RescanClean(authCtx, "", ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("unreachable RescanClean code = %v, want Unavailable (err=%v)", status.Code(err), err)
	}

	// 5. Upgrade signature and run scoped gRPC RescanClean for tenant-alpha.
	eng.UpgradeSignature(upgradedSigVer, lateHitMarker, lateHitRuleName)
	alphaSummary, err := client.RescanClean(authCtx, "scans/"+testTenantA+"/", testTenantA)
	if err != nil {
		t.Fatalf("gRPC RescanClean alpha: %v", err)
	}
	if alphaSummary.Scanned != 2 || alphaSummary.Clean != 1 || alphaSummary.LateHits != 1 || alphaSummary.Errors != 0 || len(alphaSummary.Incidents) != 1 {
		t.Fatalf("unexpected gRPC alpha summary: %+v", alphaSummary)
	}
	if len(alphaSummary.SigVersions) != 1 || alphaSummary.SigVersions[0] != upgradedSigVer {
		t.Fatalf("gRPC alpha SigVersions = %+v, want [%s]", alphaSummary.SigVersions, upgradedSigVer)
	}

	grpcIncResp, err := client.ListIncidents(authCtx, 10, testTenantA)
	if err != nil {
		t.Fatalf("gRPC ListIncidents alpha: %v", err)
	}
	if grpcIncResp.Count != 1 || len(grpcIncResp.Incidents) != 1 {
		t.Fatalf("unexpected gRPC alpha incidents: %+v", grpcIncResp)
	}
	if !reflect.DeepEqual(grpcIncResp.Incidents[0], alphaSummary.Incidents[0]) {
		t.Fatalf("gRPC ListIncidents vs RescanSummary mismatch:\ngot:  %+v\nwant: %+v", grpcIncResp.Incidents[0], alphaSummary.Incidents[0])
	}

	// 6. Verify REST and gRPC parity on IncidentsResponse and RescanSummary over the same stores.
	httpSrv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, authCfg, nil))
	defer httpSrv.Close()

	httpIncCode, httpIncBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/incidents?tenant="+testTenantA+"&limit=10", apiKey, "")
	if httpIncCode != http.StatusOK {
		t.Fatalf("REST GET /api/incidents status = %d, want 200", httpIncCode)
	}
	var restIncResp api.IncidentsResponse
	if err := json.Unmarshal(httpIncBody, &restIncResp); err != nil {
		t.Fatalf("decode REST incidents: %v", err)
	}
	if !reflect.DeepEqual(grpcIncResp, restIncResp) {
		t.Fatalf("gRPC vs REST IncidentsResponse mismatch:\ngRPC: %+v\nREST: %+v", grpcIncResp, restIncResp)
	}

	httpBetaCode, httpBetaBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/api/rescan", apiKey, `{"tenant":"`+testTenantB+`"}`)
	if httpBetaCode != http.StatusOK {
		t.Fatalf("REST POST /api/rescan beta status = %d, want 200 (body=%s)", httpBetaCode, httpBetaBody)
	}
	var restBetaSummary model.RescanSummary
	if err := json.Unmarshal(httpBetaBody, &restBetaSummary); err != nil {
		t.Fatalf("decode REST beta summary: %v", err)
	}
	if restBetaSummary.Scanned != 1 || restBetaSummary.LateHits != 1 || len(restBetaSummary.Incidents) != 1 ||
		restBetaSummary.Incidents[0].StorageRef != lateBeta.StorageRef || restBetaSummary.Incidents[0].NewSigVersion != upgradedSigVer {
		t.Fatalf("unexpected REST beta rescan summary: %+v", restBetaSummary)
	}

	// Both gRPC and REST ListIncidents return the same 2 total incidents across tenants.
	grpcAllInc, err := client.ListIncidents(authCtx, 10, "")
	if err != nil {
		t.Fatalf("gRPC ListIncidents all: %v", err)
	}
	_, httpAllBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/incidents?limit=10", apiKey, "")
	var restAllInc api.IncidentsResponse
	if err := json.Unmarshal(httpAllBody, &restAllInc); err != nil {
		t.Fatalf("decode REST all incidents: %v", err)
	}
	if grpcAllInc.Count != 2 || !reflect.DeepEqual(grpcAllInc, restAllInc) {
		t.Fatalf("gRPC vs REST all incidents parity mismatch:\ngRPC: %+v\nREST: %+v", grpcAllInc, restAllInc)
	}
}

func TestGRPCDualEngineStatusAndScan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	env := newAPITestEnv(t)
	eng1, eng2, multi := newDualEngineFixture(t)
	p := newTestPipeline(env, multi)

	client := startTestGRPCClient(t, p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})
	httpSrv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, api.AuthConfig{BindAddr: "127.0.0.1:0"}, nil))
	defer httpSrv.Close()

	// Single-engine gRPC Status omits Engines.
	singleClient := startTestGRPCClient(t, newTestPipeline(env, eng1), api.AuthConfig{BindAddr: grpcLoopbackBindAddr})
	singleSt, err := singleClient.Status(ctx)
	if err != nil {
		t.Fatalf("single-engine gRPC Status: %v", err)
	}
	if len(singleSt.Engines) != 0 {
		t.Fatalf("single-engine gRPC Status.Engines = %+v, want empty", singleSt.Engines)
	}

	// 1. Dual-engine gRPC Status matches REST /api/status exactly.
	grpcSt, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("dual-engine gRPC Status: %v", err)
	}
	restResp, err := httpSrv.Client().Get(httpSrv.URL + "/api/status")
	if err != nil {
		t.Fatalf("REST GET /api/status: %v", err)
	}
	defer func() { _ = restResp.Body.Close() }()
	var restSt api.StatusResponse
	if err := json.NewDecoder(restResp.Body).Decode(&restSt); err != nil {
		t.Fatalf("decode REST status: %v", err)
	}
	if !grpcSt.Ready || len(grpcSt.Engines) != 2 || !reflect.DeepEqual(grpcSt.Engines, restSt.Engines) ||
		grpcSt.EngineVersion != restSt.EngineVersion || grpcSt.SigVersion != restSt.SigVersion ||
		grpcSt.FreshnessLevel != restSt.FreshnessLevel {
		t.Fatalf("gRPC vs REST dual status mismatch:\ngRPC: %+v\nREST: %+v", grpcSt, restSt)
	}

	// 2. Degraded sub-engine surfaces Ready=false in gRPC Status and fails closed on ScanBytes.
	eng2.SetStatus(engine.StatusInfo{
		Engine:         dualEngine2Name,
		Ready:          false,
		EngineVersion:  dualEngine2Version,
		SigVersion:     dualEngine2SigVersion,
		FreshnessLevel: engine.FreshnessUnreachable,
		Detail:         dualEngine2DetailDown,
	})
	downSt, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("degraded gRPC Status: %v", err)
	}
	if downSt.Ready || downSt.FreshnessLevel != engine.FreshnessUnreachable ||
		len(downSt.Engines) != 2 || !downSt.Engines[0].Ready || downSt.Engines[1].Ready ||
		downSt.Engines[1].FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("unexpected degraded gRPC status: %+v", downSt)
	}
	downScan, err := client.ScanBytes(ctx, testTenantA, "doc.html", bytes.NewReader(makeHTMLDoc("Down")))
	if err != nil {
		t.Fatalf("ScanBytes while Engine 2 down: %v", err)
	}
	if downScan.Verdict != model.VerdictError || downScan.Reason != model.ReasonScannerError {
		t.Fatalf("degraded ScanBytes verdict/reason = %s/%s, want ERROR/scanner_error", downScan.Verdict, downScan.Reason)
	}

	// 3. Restore Engine 2 and verify matching 2-engine EngineVersions across gRPC ScanStream/ScanPath and REST.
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

	cleanHTML := makeHTMLDoc("gRPC Dual Clean")
	threatHTML := makeHTMLDoc("gRPC Dual Threat " + dualEngine2DetectToken)
	stagedDir := filepath.Join(env.stagingRoot, "grpc-dual")
	if err := os.MkdirAll(stagedDir, testDirPerm); err != nil {
		t.Fatalf("mkdir grpc-dual staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "clean.html"), cleanHTML, testFilePerm); err != nil {
		t.Fatalf("write grpc-dual clean.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "threat.html"), threatHTML, testFilePerm); err != nil {
		t.Fatalf("write grpc-dual threat.html: %v", err)
	}

	grpcCleanStream, err := client.ScanBytes(ctx, testTenantA, "clean.html", bytes.NewReader(cleanHTML))
	if err != nil {
		t.Fatalf("gRPC ScanBytes clean: %v", err)
	}
	grpcCleanBatch, err := client.ScanPath(ctx, testTenantA, filepath.Join("grpc-dual", "clean.html"))
	if err != nil || len(grpcCleanBatch.Results) != 1 {
		t.Fatalf("gRPC ScanPath clean failed: batch=%+v err=%v", grpcCleanBatch, err)
	}
	grpcThreatStream, err := client.ScanBytes(ctx, testTenantA, "threat.html", bytes.NewReader(threatHTML))
	if err != nil {
		t.Fatalf("gRPC ScanBytes threat: %v", err)
	}
	grpcThreatBatch, err := client.ScanPath(ctx, testTenantA, filepath.Join("grpc-dual", "threat.html"))
	if err != nil || len(grpcThreatBatch.Results) != 1 {
		t.Fatalf("gRPC ScanPath threat failed: batch=%+v err=%v", grpcThreatBatch, err)
	}

	restUploadReq := buildMultipartUploadRequest(t, httpSrv.URL+"/api/scan", testTenantA, "file", "threat.html", threatHTML)
	restUploadResp, err := httpSrv.Client().Do(restUploadReq)
	if err != nil {
		t.Fatalf("REST POST /api/scan threat: %v", err)
	}
	defer func() { _ = restUploadResp.Body.Close() }()
	var restThreat model.ScanResult
	if err := json.NewDecoder(restUploadResp.Body).Decode(&restThreat); err != nil {
		t.Fatalf("decode REST threat: %v", err)
	}

	wantCleanVersions := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: dualEngine2Name, Version: dualEngine2Version, Verdict: model.VerdictClean},
	}
	wantThreatVersions := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: dualEngine2Name, Version: dualEngine2Version, Verdict: model.VerdictInfected},
	}

	if grpcCleanStream.Verdict != model.VerdictClean || grpcCleanBatch.Results[0].Verdict != model.VerdictClean {
		t.Fatalf("gRPC dual clean verdicts stream=%s path=%s, want CLEAN", grpcCleanStream.Verdict, grpcCleanBatch.Results[0].Verdict)
	}
	if !reflect.DeepEqual(grpcCleanStream.EngineVersions, wantCleanVersions) ||
		!reflect.DeepEqual(grpcCleanBatch.Results[0].EngineVersions, wantCleanVersions) {
		t.Fatalf("gRPC dual clean EngineVersions mismatch: stream=%+v path=%+v", grpcCleanStream.EngineVersions, grpcCleanBatch.Results[0].EngineVersions)
	}
	if grpcThreatStream.Verdict != model.VerdictInfected || grpcThreatBatch.Results[0].Verdict != model.VerdictInfected ||
		grpcThreatStream.ThreatRule != dualEngine2ThreatRule {
		t.Fatalf("gRPC dual threat mismatch: stream=%+v path=%+v", grpcThreatStream, grpcThreatBatch.Results[0])
	}
	if !reflect.DeepEqual(grpcThreatStream.EngineVersions, wantThreatVersions) ||
		!reflect.DeepEqual(grpcThreatBatch.Results[0].EngineVersions, wantThreatVersions) ||
		!reflect.DeepEqual(grpcThreatStream.EngineVersions, restThreat.EngineVersions) {
		t.Fatalf("gRPC vs REST dual threat EngineVersions mismatch: stream=%+v path=%+v rest=%+v",
			grpcThreatStream.EngineVersions, grpcThreatBatch.Results[0].EngineVersions, restThreat.EngineVersions)
	}
}

func TestHTTPAndGRPCSandboxEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	apiKey := randomToken(t)
	authCfg := api.AuthConfig{BindAddr: grpcNonLoopbackBindAddr, APIKey: apiKey}

	grpcClient := startTestGRPCClientWithAudit(t, p, env.audit, authCfg)
	httpSrv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, authCfg, nil))
	defer httpSrv.Close()

	authCtx := api.WithBearerToken(ctx, apiKey)

	// 1. Empty store returns empty list/count 0 identically on REST and gRPC.
	emptyGRPC, err := grpcClient.ListSandboxJobs(authCtx, 0, "", "")
	if err != nil {
		t.Fatalf("empty gRPC ListSandboxJobs: %v", err)
	}
	emptyCode, emptyHTTPBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/sandbox/jobs", apiKey, "")
	if emptyCode != http.StatusOK {
		t.Fatalf("empty GET /api/sandbox/jobs status = %d, want 200", emptyCode)
	}
	var emptyREST api.SandboxJobsResponse
	if err := json.Unmarshal(emptyHTTPBody, &emptyREST); err != nil {
		t.Fatalf("decode empty REST sandbox jobs: %v", err)
	}
	if emptyGRPC.Count != 0 || len(emptyGRPC.Jobs) != 0 || !reflect.DeepEqual(emptyGRPC, emptyREST) {
		t.Fatalf("empty sandbox jobs mismatch: gRPC=%+v REST=%+v", emptyGRPC, emptyREST)
	}

	// 2. Seed jobs across tenants and statuses, then verify REST/gRPC list filters and individual gets.
	seeded := seedSandboxJobsForAPITest(t, env.audit)

	filterCases := []struct {
		name      string
		limit     int
		tenant    string
		status    model.SandboxJobStatus
		wantIDs   []string
		queryTail string
	}{
		{
			name:      "all_jobs_newest_first",
			limit:     10,
			wantIDs:   []string{"sbx-alpha-pending", "sbx-beta-running", "sbx-beta-malicious", "sbx-alpha-clean"},
			queryTail: "?limit=10",
		},
		{
			name:      "limit_applied",
			limit:     2,
			wantIDs:   []string{"sbx-alpha-pending", "sbx-beta-running"},
			queryTail: "?limit=2",
		},
		{
			name:      "tenant_alpha_all",
			limit:     10,
			tenant:    testTenantA,
			wantIDs:   []string{"sbx-alpha-pending", "sbx-alpha-clean"},
			queryTail: fmt.Sprintf("?tenant=%s&limit=10", testTenantA),
		},
		{
			name:      "tenant_beta_malicious",
			limit:     10,
			tenant:    testTenantB,
			status:    model.SandboxJobStatusMalicious,
			wantIDs:   []string{"sbx-beta-malicious"},
			queryTail: fmt.Sprintf("?tenant=%s&status=malicious&limit=10", testTenantB),
		},
		{
			name:      "status_running",
			limit:     10,
			status:    model.SandboxJobStatusRunning,
			wantIDs:   []string{"sbx-beta-running"},
			queryTail: "?status=running&limit=10",
		},
		{
			name:      "status_pending",
			limit:     10,
			status:    model.SandboxJobStatusPending,
			wantIDs:   []string{"sbx-alpha-pending"},
			queryTail: "?status=pending&limit=10",
		},
	}

	for _, tc := range filterCases {
		t.Run(tc.name, func(t *testing.T) {
			grpcResp, err := grpcClient.ListSandboxJobs(authCtx, tc.limit, tc.tenant, tc.status)
			if err != nil {
				t.Fatalf("gRPC ListSandboxJobs(%s): %v", tc.name, err)
			}
			httpCode, httpBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/sandbox/jobs"+tc.queryTail, apiKey, "")
			if httpCode != http.StatusOK {
				t.Fatalf("REST GET /api/sandbox/jobs%s status = %d, want 200 (body=%s)", tc.queryTail, httpCode, httpBody)
			}
			var restResp api.SandboxJobsResponse
			if err := json.Unmarshal(httpBody, &restResp); err != nil {
				t.Fatalf("decode REST sandbox jobs (%s): %v", tc.name, err)
			}
			if !reflect.DeepEqual(grpcResp, restResp) {
				t.Fatalf("gRPC vs REST mismatch (%s):\ngRPC: %+v\nREST: %+v", tc.name, grpcResp, restResp)
			}
			if grpcResp.Count != len(tc.wantIDs) || len(grpcResp.Jobs) != len(tc.wantIDs) {
				t.Fatalf("count mismatch (%s): got=%d/%d want=%d", tc.name, grpcResp.Count, len(grpcResp.Jobs), len(tc.wantIDs))
			}
			for i, wantID := range tc.wantIDs {
				if grpcResp.Jobs[i].JobID != wantID || !reflect.DeepEqual(grpcResp.Jobs[i], seeded[wantID]) {
					t.Fatalf("job[%d] mismatch (%s): got=%+v want=%+v", i, tc.name, grpcResp.Jobs[i], seeded[wantID])
				}
			}
		})
	}

	// 3. Individual GetSandboxJob / GET /api/sandbox/jobs/{id} parity across statuses.
	for _, jobID := range []string{"sbx-alpha-clean", "sbx-beta-malicious", "sbx-beta-running", "sbx-alpha-pending"} {
		grpcJob, err := grpcClient.GetSandboxJob(authCtx, jobID)
		if err != nil {
			t.Fatalf("gRPC GetSandboxJob(%s): %v", jobID, err)
		}
		httpCode, httpBody, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/sandbox/jobs/"+jobID, apiKey, "")
		if httpCode != http.StatusOK {
			t.Fatalf("REST GET /api/sandbox/jobs/%s status = %d, want 200 (body=%s)", jobID, httpCode, httpBody)
		}
		var restJob model.SandboxJob
		if err := json.Unmarshal(httpBody, &restJob); err != nil {
			t.Fatalf("decode REST job %s: %v", jobID, err)
		}
		if !reflect.DeepEqual(grpcJob, seeded[jobID]) || !reflect.DeepEqual(restJob, seeded[jobID]) {
			t.Fatalf("GetSandboxJob(%s) parity mismatch:\ngRPC: %+v\nREST: %+v\nwant: %+v", jobID, grpcJob, restJob, seeded[jobID])
		}
	}
}

func TestHTTPAndGRPCSandboxValidationAndFailClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	env := newAPITestEnv(t)
	p := newTestPipeline(env, newReadyStubEngine())
	apiKey := randomToken(t)
	authCfg := api.AuthConfig{BindAddr: grpcNonLoopbackBindAddr, APIKey: apiKey}

	seeded := seedSandboxJobsForAPITest(t, env.audit)
	validJobID := seeded["sbx-alpha-clean"].JobID

	grpcClient := startTestGRPCClientWithAudit(t, p, env.audit, authCfg)
	httpSrv := httptest.NewServer(api.NewHTTPHandler(p, env.audit, env.objects, authCfg, nil))
	defer httpSrv.Close()

	authCtx := api.WithBearerToken(ctx, apiKey)

	// Baseline false-pass discriminator: valid calls succeed before negative checks.
	if got, err := grpcClient.GetSandboxJob(authCtx, validJobID); err != nil || got.JobID != validJobID {
		t.Fatalf("baseline gRPC GetSandboxJob failed: got=%+v err=%v", got, err)
	}
	if baseCode, _, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/sandbox/jobs/"+validJobID, apiKey, ""); baseCode != http.StatusOK {
		t.Fatalf("baseline REST GET job status = %d, want 200", baseCode)
	}

	// 1. Bearer auth enforcement on REST (401 + WWW-Authenticate) and gRPC (Unauthenticated).
	for _, tc := range []struct {
		name  string
		path  string
		token string
	}{
		{name: "list_missing_token", path: "/api/sandbox/jobs", token: ""},
		{name: "list_wrong_token", path: "/api/sandbox/jobs", token: randomToken(t)},
		{name: "get_missing_token", path: "/api/sandbox/jobs/" + validJobID, token: ""},
		{name: "get_wrong_token", path: "/api/sandbox/jobs/" + validJobID, token: randomToken(t)},
	} {
		t.Run("rest_auth_"+tc.name, func(t *testing.T) {
			code, _, hdr := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+tc.path, tc.token, "")
			if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") == "" {
				t.Fatalf("REST auth %s: status=%d www-auth=%q, want 401 with challenge", tc.name, code, hdr.Get("WWW-Authenticate"))
			}
		})
	}
	for _, badCtx := range []context.Context{ctx, api.WithBearerToken(ctx, randomToken(t))} {
		if _, err := grpcClient.ListSandboxJobs(badCtx, 10, "", ""); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unauthenticated gRPC ListSandboxJobs code = %v, want Unauthenticated", status.Code(err))
		}
		if _, err := grpcClient.GetSandboxJob(badCtx, validJobID); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unauthenticated gRPC GetSandboxJob code = %v, want Unauthenticated", status.Code(err))
		}
	}

	// Wrong HTTP methods return 405 Method Not Allowed.
	for _, path := range []string{"/api/sandbox/jobs", "/api/sandbox/jobs/" + validJobID} {
		code, _, hdr := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+path, apiKey, "{}")
		if code != http.StatusMethodNotAllowed || hdr.Get("Allow") != http.MethodGet {
			t.Fatalf("POST %s status=%d allow=%q, want 405/GET", path, code, hdr.Get("Allow"))
		}
	}

	// 2. Missing SandboxStore (nil audit or AuditStore without SandboxStore) fails closed with 503 / Unavailable.
	for _, storeCase := range []struct {
		name  string
		audit store.AuditStore
	}{
		{name: "nil_audit", audit: nil},
		{name: "audit_without_sandbox_store", audit: auditOnlyStubStore{}},
	} {
		t.Run(storeCase.name, func(t *testing.T) {
			loopCfg := api.AuthConfig{BindAddr: grpcLoopbackBindAddr}
			noSbxHTTP := httptest.NewServer(api.NewHTTPHandler(p, storeCase.audit, env.objects, loopCfg, nil))
			defer noSbxHTTP.Close()
			noSbxGRPC := startTestGRPCClientWithAudit(t, p, storeCase.audit, loopCfg)

			if c, _, _ := doAuthHTTPRequest(t, noSbxHTTP.Client(), http.MethodGet, noSbxHTTP.URL+"/api/sandbox/jobs", "", ""); c != http.StatusServiceUnavailable {
				t.Fatalf("REST list without SandboxStore status = %d, want 503", c)
			}
			if c, _, _ := doAuthHTTPRequest(t, noSbxHTTP.Client(), http.MethodGet, noSbxHTTP.URL+"/api/sandbox/jobs/"+validJobID, "", ""); c != http.StatusServiceUnavailable {
				t.Fatalf("REST get without SandboxStore status = %d, want 503", c)
			}
			if _, err := noSbxGRPC.ListSandboxJobs(ctx, 10, "", ""); status.Code(err) != codes.Unavailable {
				t.Fatalf("gRPC list without SandboxStore code = %v, want Unavailable", status.Code(err))
			}
			if _, err := noSbxGRPC.GetSandboxJob(ctx, validJobID); status.Code(err) != codes.Unavailable {
				t.Fatalf("gRPC get without SandboxStore code = %v, want Unavailable", status.Code(err))
			}
		})
	}

	// 3. Invalid limit, tenant, and status filters return 400 / InvalidArgument.
	badHTTPQueries := []string{
		"/api/sandbox/jobs?limit=0",
		"/api/sandbox/jobs?limit=-1",
		"/api/sandbox/jobs?limit=1001",
		"/api/sandbox/jobs?limit=abc",
		"/api/sandbox/jobs?tenant=../bad",
		"/api/sandbox/jobs?tenant=bad/tenant",
		"/api/sandbox/jobs?tenant=%20",
		"/api/sandbox/jobs?status=bogus",
		"/api/sandbox/jobs?status=PENDING",
		"/api/sandbox/jobs?status=%20",
	}
	for _, q := range badHTTPQueries {
		t.Run("bad_rest_query_"+q, func(t *testing.T) {
			code, body, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+q, apiKey, "")
			if code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400 (body=%s)", q, code, body)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		limit  int
		tenant string
		status model.SandboxJobStatus
	}{
		{name: "negative_limit", limit: -1},
		{name: "over_max_limit", limit: 1001},
		{name: "traversal_tenant", tenant: "../bad"},
		{name: "blank_tenant", tenant: "   "},
		{name: "unknown_status", status: model.SandboxJobStatus("bogus")},
		{name: "uppercase_status", status: model.SandboxJobStatus("PENDING")},
		{name: "blank_status", status: model.SandboxJobStatus("   ")},
	} {
		t.Run("bad_grpc_list_"+tc.name, func(t *testing.T) {
			if _, err := grpcClient.ListSandboxJobs(authCtx, tc.limit, tc.tenant, tc.status); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("gRPC ListSandboxJobs(%s) code = %v, want InvalidArgument (err=%v)", tc.name, status.Code(err), err)
			}
		})
	}

	// 4. Malformed job_id / traversal returns 400 / InvalidArgument; unknown job_id returns 404 / NotFound.
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	badHTTPIDs := []string{
		"/api/sandbox/jobs/",
		"/api/sandbox/jobs/..",
		"/api/sandbox/jobs/.",
		"/api/sandbox/jobs/discard/../sbx-alpha-clean",
		"/api/sandbox/jobs/%2e%2e",
		"/api/sandbox/jobs/sbx%2f1",
		"/api/sandbox/jobs/a/b",
		"/api/sandbox/jobs/bad!id",
	}
	for _, pth := range badHTTPIDs {
		t.Run("bad_rest_id_"+pth, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, httpSrv.URL+pth, nil)
			if err != nil {
				t.Fatalf("NewRequest %s: %v", pth, err)
			}
			req.Header.Set(api.HeaderAuthorization, "Bearer "+apiKey)
			resp, err := noRedirectClient.Do(req)
			if err != nil {
				t.Fatalf("Do %s: %v", pth, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400 (body=%s)", pth, resp.StatusCode, body)
			}
		})
	}
	for _, badID := range []string{"", "   ", "..", ".", "../secret", "a/b", "bad!id", "%2e%2e", "sbx\\1"} {
		t.Run("bad_grpc_id_"+badID, func(t *testing.T) {
			if _, err := grpcClient.GetSandboxJob(authCtx, badID); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("gRPC GetSandboxJob(%q) code = %v, want InvalidArgument (err=%v)", badID, status.Code(err), err)
			}
		})
	}

	missingID := "sbx-does-not-exist"
	if code, body, _ := doAuthHTTPRequest(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/api/sandbox/jobs/"+missingID, apiKey, ""); code != http.StatusNotFound {
		t.Fatalf("GET missing job status = %d, want 404 (body=%s)", code, body)
	}
	if _, err := grpcClient.GetSandboxJob(authCtx, missingID); status.Code(err) != codes.NotFound {
		t.Fatalf("gRPC GetSandboxJob(missing) code = %v, want NotFound (err=%v)", status.Code(err), err)
	}
}

// dialBufconnGRPC serves srv in process over bufconn and returns a client connection.
func dialBufconnGRPC(t *testing.T, srv *grpc.Server) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(grpcTestBufferSize)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		if err := <-serveErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("bufconn grpc server exit error: %v", err)
		}
	})
	conn, err := grpc.NewClient("passthrough:///"+t.Name(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatalf("connect bufconn grpc: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close bufconn grpc client: %v", err)
		}
	})
	return conn
}

// grpcPoll calls cond until it reports done or the test timeout passes.
func grpcPoll(t *testing.T, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(grpcTestTimeout)
	for {
		done, state := cond()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s: %s", what, state)
		}
		time.Sleep(grpcPollInterval)
	}
}

// grpcTreeBytes maps every file under dir to its contents.
func grpcTreeBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files, err := zrFiles(dir)
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	out := make(map[string][]byte, len(files))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		out[f] = data
	}
	return out
}

func TestGRPCReleaseFailureIsErrorVerdict(t *testing.T) {
	env := newAPITestEnv(t)
	t.Cleanup(func() { zrRestoreDir(t, env.tempDir) })
	logs := zrCaptureSlog(t)
	eng := &zrProbeEngine{stubEngine: newReadyStubEngine(), tempDir: env.tempDir, spillDir: t.TempDir()}
	eng.beforeScan = func() {
		if err := os.Chmod(env.tempDir, zrReadOnlyDirPerm); err != nil {
			t.Errorf("force release failure: %v", err)
		}
	}
	p := newZeroRetentionPipeline(env, eng, env.objects)
	client := api.NewGRPCClient(dialBufconnGRPC(t, api.NewGRPCServer(p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})))

	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()
	res, err := client.ScanBytes(ctx, testTenantA, "clean.html", bytes.NewReader(makeHTMLDoc("gRPC Release Failure")))
	if err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	calls, tempCounts, _ := eng.snapshot()
	if calls != 1 || len(tempCounts) != 1 || tempCounts[0] != 1 {
		t.Fatalf("engine saw calls=%d temp=%v, want one scan of one staged copy", calls, tempCounts)
	}
	if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError || res.ScanID == "" {
		t.Fatalf("ScanStream = %s/%s (scan_id=%q detail=%q), want ERROR/scanner_error", res.Verdict, res.Reason, res.ScanID, res.Detail)
	}
	if rec := zrAuditFor(t, env, res.ScanID); rec.Verdict != model.VerdictError || rec.Reason != model.ReasonScannerError {
		t.Fatalf("audit = %s/%s, want ERROR/scanner_error", rec.Verdict, rec.Reason)
	}
	for _, rec := range zrCleanupRecords(t, logs) {
		if rec["scan_id"] == res.ScanID && rec["level"] == slog.LevelError.String() {
			return
		}
	}
	t.Fatalf("no ERROR slog record with stage=%s and scan_id=%s: %v", zrStageTempCleanup, res.ScanID, logs.records(t))
}

func TestGRPCCancelledStreamReleasesCopy(t *testing.T) {
	env := newAPITestEnv(t)
	unrelated := filepath.Join(env.tempDir, grpcUnrelatedScratch)
	if err := os.WriteFile(unrelated, []byte(grpcUnrelatedContents), testFilePerm); err != nil {
		t.Fatalf("write unrelated scratch: %v", err)
	}
	p := newZeroRetentionPipeline(env, newReadyStubEngine(), env.objects)
	conn := dialBufconnGRPC(t, api.NewGRPCServer(p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr}))

	seen := map[string]bool{}
	for _, rec := range zrAuditRecords(t, env) {
		seen[rec.ScanID] = true
	}

	streamCtx, cancelStream := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancelStream()
	desc := &api.ScanGatewayServiceDesc.Streams[0]
	method := "/" + api.ScanGatewayServiceDesc.ServiceName + "/" + desc.StreamName
	stream, err := conn.NewStream(streamCtx, desc, method, grpc.CallContentSubtype(grpcJSONSubtype))
	if err != nil {
		t.Fatalf("open ScanStream: %v", err)
	}
	first := makeHTMLDoc("gRPC Cancelled Stream")
	if err := stream.SendMsg(&api.ScanChunk{Tenant: testTenantA, Filename: "cancel.html", Data: first}); err != nil {
		t.Fatalf("send first chunk: %v", err)
	}

	// Keep the send side open so the handler waits for the next chunk while staging.
	var copyPath string
	grpcPoll(t, "the first chunk to be staged", func() (bool, string) {
		files, err := zrFiles(env.tempDir)
		if err != nil {
			return false, err.Error()
		}
		for _, f := range files {
			if f == unrelated {
				continue
			}
			data, err := os.ReadFile(f)
			if err != nil {
				return false, fmt.Sprintf("read staged copy %s: %v", f, err)
			}
			if bytes.Equal(data, first) {
				copyPath = f
				return true, ""
			}
		}
		return false, fmt.Sprintf("temp folder holds %v", files)
	})
	cancelStream()
	var resp model.ScanResult
	if err := stream.RecvMsg(&resp); status.Code(err) != codes.Canceled {
		t.Fatalf("cancelled ScanStream = %v (resp=%+v), want Canceled", err, resp)
	}

	var added []model.AuditRecord
	grpcPoll(t, "the cancelled request's audit record and copy removal", func() (bool, string) {
		added = added[:0]
		for _, rec := range zrAuditRecords(t, env) {
			if !seen[rec.ScanID] {
				added = append(added, rec)
			}
		}
		_, statErr := os.Stat(copyPath)
		return len(added) == 1 && errors.Is(statErr, os.ErrNotExist), fmt.Sprintf("audit added %d, copy stat %v", len(added), statErr)
	})
	if added[0].Verdict != model.VerdictError || added[0].Reason != model.ReasonScannerError || added[0].Tenant != testTenantA {
		t.Fatalf("cancelled request audit = %s/%s tenant %q, want ERROR/scanner_error for %s", added[0].Verdict, added[0].Reason, added[0].Tenant, testTenantA)
	}
	files, err := zrFiles(env.tempDir)
	if err != nil {
		t.Fatalf("walk temp folder: %v", err)
	}
	if len(files) != 1 || files[0] != unrelated {
		t.Fatalf("temp folder after cancel = %v, want only %s", files, unrelated)
	}
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != grpcUnrelatedContents {
		t.Fatalf("unrelated scratch = %q (err=%v), want it preserved", data, err)
	}
}

func TestGRPCRescanZeroRetentionZeroSummary(t *testing.T) {
	env := newAPITestEnv(t)
	retained := newTestPipeline(env, newReadyStubEngine())
	seed := retained.ScanBytes(context.Background(), testTenantA, "stored.html", bytes.NewReader(makeHTMLDoc("gRPC Stored")))
	if seed.Verdict != model.VerdictClean || seed.StorageRef == "" {
		t.Fatalf("setup retained clean object: %+v", seed)
	}
	cleanBefore := grpcTreeBytes(t, env.cleanDir)
	quarantineBefore := grpcTreeBytes(t, env.quarantineDir)
	if _, ok := cleanBefore[filepath.Join(env.cleanDir, filepath.FromSlash(seed.StorageRef))]; !ok {
		t.Fatalf("stored object %s missing from clean store %v", seed.StorageRef, cleanBefore)
	}
	assertStoresUnchanged := func(t *testing.T) {
		t.Helper()
		if after := grpcTreeBytes(t, env.cleanDir); !reflect.DeepEqual(after, cleanBefore) {
			t.Fatalf("clean store changed: before %d files, after %d files", len(cleanBefore), len(after))
		}
		if after := grpcTreeBytes(t, env.quarantineDir); !reflect.DeepEqual(after, quarantineBefore) {
			t.Fatalf("quarantine store changed: before %d files, after %d files", len(quarantineBefore), len(after))
		}
	}

	eng := newReadyStubEngine()
	p := newZeroRetentionPipeline(env, eng, env.objects)
	client := api.NewGRPCClient(dialBufconnGRPC(t, api.NewGRPCServer(p, api.AuthConfig{BindAddr: grpcLoopbackBindAddr})))
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestTimeout)
	defer cancel()

	summary, err := client.RescanClean(ctx, "", "")
	if err != nil {
		t.Fatalf("RescanClean: %v", err)
	}
	if summary.Scanned != 0 || summary.Clean != 0 || summary.LateHits != 0 || summary.Errors != 0 || summary.Incidents == nil || len(summary.Incidents) != 0 {
		t.Fatalf("zero-retention RescanClean = %+v, want zero counts and an empty incident list", summary)
	}
	assertStoresUnchanged(t)

	eng.SetStatus(engine.StatusInfo{Ready: false, FreshnessLevel: engine.FreshnessUnreachable, Detail: "clamd unreachable"})
	if _, err := client.RescanClean(ctx, "", ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("RescanClean with scanner not ready code = %v, want Unavailable (err=%v)", status.Code(err), err)
	}
	assertStoresUnchanged(t)
}
