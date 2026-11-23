package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	orderTestTenant     = "tenant-alpha"
	orderTestEngineVer  = "1.5.4"
	orderTestSigVer     = "27600"
	orderTestSigAge     = 2 * time.Hour
	orderTestKeyBytes   = 32
	orderTestDirPerm    = 0o700
	orderTestFilename   = "order.html"
	orderTestFirstSplit = 16
)

// orderTestEngine is a ready engine that records how many files the temp folder holds while it scans.
type orderTestEngine struct {
	tempDir string

	mu         sync.Mutex
	tempCounts []int
}

func (e *orderTestEngine) Name() string { return engine.DefaultEngineName }

func (e *orderTestEngine) Status(context.Context) engine.StatusInfo {
	return engine.StatusInfo{
		Ready:          true,
		EngineVersion:  orderTestEngineVer,
		SigVersion:     orderTestSigVer,
		SigTimestamp:   time.Now().UTC().Add(-orderTestSigAge),
		SigAge:         orderTestSigAge,
		FreshnessLevel: engine.FreshnessOK,
	}
}

func (e *orderTestEngine) ScanStream(_ context.Context, r io.Reader, _ int64) engine.EngineReport {
	entries, err := os.ReadDir(e.tempDir)
	if err != nil {
		return engine.EngineReport{
			Engine: e.Name(), Verdict: model.VerdictError, Reason: model.ReasonScannerError,
			Detail: fmt.Sprintf("inspect staged copy: %v", err),
		}
	}
	e.mu.Lock()
	e.tempCounts = append(e.tempCounts, len(entries))
	e.mu.Unlock()
	if _, err := io.Copy(io.Discard, r); err != nil {
		return engine.EngineReport{Engine: e.Name(), Verdict: model.VerdictError, Reason: model.ReasonScannerError, Detail: err.Error()}
	}
	return engine.EngineReport{
		Engine:        e.Name(),
		EngineVersion: orderTestEngineVer,
		SigVersion:    orderTestSigVer,
		Verdict:       model.VerdictClean,
		Reason:        model.ReasonNone,
	}
}

// sendOrderStream is a ScanStream server stream whose SendAndClose lists the temp folder.
type sendOrderStream struct {
	grpc.ServerStream
	ctx     context.Context
	chunks  []*ScanChunk
	tempDir string

	sendCalls     int
	entriesAtSend []os.DirEntry
	readErr       error
	result        model.ScanResult
}

func (s *sendOrderStream) Context() context.Context { return s.ctx }

func (s *sendOrderStream) Recv() (*ScanChunk, error) {
	if len(s.chunks) == 0 {
		return nil, io.EOF
	}
	chunk := s.chunks[0]
	s.chunks = s.chunks[1:]
	return chunk, nil
}

func (s *sendOrderStream) SendAndClose(res *model.ScanResult) error {
	s.sendCalls++
	s.entriesAtSend, s.readErr = os.ReadDir(s.tempDir)
	s.result = *res
	return nil
}

func TestGRPCScanStreamReleasesBeforeSendAndClose(t *testing.T) {
	base := t.TempDir()
	tempDir := filepath.Join(base, "tmp")
	stagingRoot := filepath.Join(base, "staging")
	for _, dir := range []string{tempDir, stagingRoot} {
		if err := os.MkdirAll(dir, orderTestDirPerm); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	key := make([]byte, orderTestKeyBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("quarantine key: %v", err)
	}
	objects, err := store.NewLocalObjectStore(filepath.Join(base, "clean"), filepath.Join(base, "quarantine"), key)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	audit, err := store.OpenSQLiteAuditStore(filepath.Join(base, "audit", "scans.db"), filepath.Join(base, "audit", "scans.jsonl"))
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	t.Cleanup(func() {
		if err := audit.Close(); err != nil {
			t.Errorf("close scan audit store: %v", err)
		}
	})

	eng := &orderTestEngine{tempDir: tempDir}
	p := scanner.NewPipeline(eng, audit, objects, scanner.Config{
		StagingRoot:   stagingRoot,
		TempDir:       tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
	})
	srv := &grpcServer{pipeline: p, audit: audit}

	doc := []byte("<!doctype html><html><head><title>Order</title></head><body><p>Hello CUI</p></body></html>")
	stream := &sendOrderStream{
		ctx:     context.Background(),
		tempDir: tempDir,
		chunks: []*ScanChunk{
			{Tenant: orderTestTenant, Filename: orderTestFilename, Data: doc[:orderTestFirstSplit]},
			{Data: doc[orderTestFirstSplit:]},
		},
	}
	if err := srv.ScanStream(stream); err != nil {
		t.Fatalf("ScanStream: %v", err)
	}
	if stream.sendCalls != 1 {
		t.Fatalf("SendAndClose calls = %d, want 1", stream.sendCalls)
	}
	if stream.result.Verdict != model.VerdictClean || stream.result.Tenant != orderTestTenant {
		t.Fatalf("SendAndClose result = %s/%s tenant %q (detail=%q), want CLEAN for %s", stream.result.Verdict, stream.result.Reason, stream.result.Tenant, stream.result.Detail, orderTestTenant)
	}
	eng.mu.Lock()
	tempCounts := append([]int(nil), eng.tempCounts...)
	eng.mu.Unlock()
	if len(tempCounts) != 1 || tempCounts[0] != 1 {
		t.Fatalf("engine saw temp folder counts %v, want one scan with one staged copy", tempCounts)
	}
	if stream.readErr != nil || len(stream.entriesAtSend) != 0 {
		t.Fatalf("temp folder at SendAndClose = %v (err=%v), want empty", stream.entriesAtSend, stream.readErr)
	}
}
