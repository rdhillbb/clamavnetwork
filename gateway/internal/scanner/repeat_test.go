package scanner_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	concurrentWorkers  = 4
	barrierWaitTimeout = 5 * time.Second
	expectedBatchTotal = 7
	expectedBatchClean = 4
	expectedBatchBlock = 3
)

type failingAuditStore struct {
	inner      store.AuditStore
	failErr    error
	failActive atomic.Bool
	calls      atomic.Int64
	onRecord   func()
}

func (f *failingAuditStore) Record(ctx context.Context, rec model.AuditRecord) error {
	f.calls.Add(1)
	if f.onRecord != nil {
		f.onRecord()
	}
	if f.failActive.Load() {
		return f.failErr
	}
	return f.inner.Record(ctx, rec)
}

func (f *failingAuditStore) ListRecent(ctx context.Context, limit int, tenant string) ([]model.AuditRecord, error) {
	return f.inner.ListRecent(ctx, limit, tenant)
}

func (f *failingAuditStore) Close() error {
	return f.inner.Close()
}

type trackingObjectStore struct {
	inner store.ObjectStore

	mu          sync.Mutex
	putCleanRef []string
	deletedRef  []string
}

func (s *trackingObjectStore) PutClean(ctx context.Context, key string, data []byte, meta store.CleanMeta) (string, error) {
	ref, err := s.inner.PutClean(ctx, key, data, meta)
	if err == nil {
		s.mu.Lock()
		s.putCleanRef = append(s.putCleanRef, ref)
		s.mu.Unlock()
	}
	return ref, err
}

func (s *trackingObjectStore) PutQuarantine(ctx context.Context, key string, data []byte) (string, error) {
	return s.inner.PutQuarantine(ctx, key, data)
}

func (s *trackingObjectStore) DeleteClean(ctx context.Context, key string) error {
	err := s.inner.DeleteClean(ctx, key)
	if err == nil {
		s.mu.Lock()
		s.deletedRef = append(s.deletedRef, key)
		s.mu.Unlock()
	}
	return err
}

func (s *trackingObjectStore) OpenClean(ctx context.Context, key string) (io.ReadCloser, store.CleanMeta, error) {
	return s.inner.OpenClean(ctx, key)
}

func countFilesRecursive(t *testing.T, root string) int {
	t.Helper()
	count := 0
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			count++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%q): %v", root, err)
	}
	return count
}

func TestPipelineAuditFailureRollsBackCleanObject(t *testing.T) {
	env := newTestEnv(t)
	eng := newReadyStubEngine()

	auditWrap := &failingAuditStore{
		inner:   env.audit,
		failErr: errors.New("injected sqlite disk full"),
	}
	auditWrap.failActive.Store(true)
	objWrap := &trackingObjectStore{inner: env.objects}

	p := scanner.NewPipeline(eng, auditWrap, objWrap, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	pdfBytes := makeCleanPDF()
	res := p.ScanBytes(context.Background(), testTenantA, "rollback.pdf", bytes.NewReader(pdfBytes))
	if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError {
		t.Fatalf("Verdict/Reason = (%s, %s), want (ERROR, scanner_error), detail=%s", res.Verdict, res.Reason, res.Detail)
	}
	if res.StorageRef != "" || res.DeliveredSHA256 != "" {
		t.Fatalf("audit failure must not return clean ref or delivered hash: %+v", res)
	}
	if !strings.Contains(res.Detail, "rolled back") {
		t.Fatalf("Detail = %q, expected rollback confirmation", res.Detail)
	}

	objWrap.mu.Lock()
	putCount := len(objWrap.putCleanRef)
	delCount := len(objWrap.deletedRef)
	var rolledBackKey, deletedKey string
	if putCount > 0 {
		rolledBackKey = objWrap.putCleanRef[0]
	}
	if delCount > 0 {
		deletedKey = objWrap.deletedRef[0]
	}
	objWrap.mu.Unlock()

	if putCount != 1 || delCount != 1 || rolledBackKey != deletedKey {
		t.Fatalf("expected 1 PutClean and matching DeleteClean rollback, put=%d del=%d", putCount, delCount)
	}
	if _, _, err := env.objects.OpenClean(context.Background(), rolledBackKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenClean(%q) after rollback err = %v, want os.ErrNotExist", rolledBackKey, err)
	}
	if got := countFilesRecursive(t, env.cleanDir); got != 0 {
		t.Fatalf("cleanDir file count after audit failure = %d, want 0", got)
	}

	// Cancel context during audit write failure and verify rollback still deletes clean object.
	ctx, cancel := context.WithCancel(context.Background())
	auditWrap.onRecord = cancel
	resCancelled := p.ScanBytes(ctx, testTenantA, "rollback-ctx.pdf", bytes.NewReader(pdfBytes))
	auditWrap.onRecord = nil
	if resCancelled.Verdict != model.VerdictError {
		t.Fatalf("cancelled audit failure Verdict = %s, want ERROR", resCancelled.Verdict)
	}
	if got := countFilesRecursive(t, env.cleanDir); got != 0 {
		t.Fatalf("cleanDir file count after cancelled audit rollback = %d, want 0", got)
	}

	// False-pass discriminator: re-enabling audit persistence succeeds and stores clean object.
	auditWrap.failActive.Store(false)
	okRes := p.ScanBytes(context.Background(), testTenantA, "ok.pdf", bytes.NewReader(pdfBytes))
	if okRes.Verdict != model.VerdictClean || okRes.StorageRef == "" {
		t.Fatalf("expected CLEAN after restoring audit store, got %+v", okRes)
	}
	rc, _, err := env.objects.OpenClean(context.Background(), okRes.StorageRef)
	if err != nil {
		t.Fatalf("OpenClean(%q) after restore: %v", okRes.StorageRef, err)
	}
	_ = rc.Close()

	if entries, err := os.ReadDir(env.tempDir); err != nil || len(entries) != 0 {
		t.Fatalf("tempDir not empty after scans: entries=%v err=%v", entries, err)
	}
}

func TestPipelineConcurrentDirectoryAndTempCleanup(t *testing.T) {
	env := newTestEnv(t)
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE-CUI-DO-NOT-READ"), testFilePerm); err != nil {
		t.Fatalf("write outsideSecret: %v", err)
	}

	batchDir := filepath.Join(env.stagingRoot, "batch-1")
	if err := os.MkdirAll(batchDir, testDirPerm); err != nil {
		t.Fatalf("mkdir batchDir: %v", err)
	}

	cleanPDF := makeCleanPDF()
	cleanDOCX := makeTestDOCX(t, nil)
	dirtyJPEG := makeJPEGWithEXIFAndTrailing(t, []byte("Exif\x00\x00TAG"), []byte("EOF-JUNK"))
	cleanMD := []byte("# Batch Notes\n\n- Verified item\n")
	wrongPDF := []byte("plain text file masquerading as a PDF")
	activePDF := makeActiveJSPDF()

	fixtures := map[string][]byte{
		"01-clean.pdf":  cleanPDF,
		"02-clean.docx": cleanDOCX,
		"03-clean.jpg":  dirtyJPEG,
		"04-clean.md":   cleanMD,
		"05-wrong.pdf":  wrongPDF,
		"06-active.pdf": activePDF,
	}
	for name, data := range fixtures {
		if err := os.WriteFile(filepath.Join(batchDir, name), data, testFilePerm); err != nil {
			t.Fatalf("write fixture %s: %v", name, err)
		}
	}
	if err := os.Symlink(outsideSecret, filepath.Join(batchDir, "07-escape-link")); err != nil {
		t.Fatalf("create outside symlink: %v", err)
	}

	// Deterministic 4-worker concurrency barrier proving parallel ScanStream execution without sleeps.
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	release := make(chan struct{})

	eng := newReadyStubEngine()
	eng.scanHandler = func(ctx context.Context, _ []byte) engine.EngineReport {
		if arrived.Add(1) == concurrentWorkers {
			close(allArrived)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return engine.EngineReport{
				Verdict: model.VerdictError,
				Reason:  model.ReasonScannerError,
				Detail:  ctx.Err().Error(),
			}
		}
		return engine.EngineReport{
			Verdict: model.VerdictClean,
			Reason:  model.ReasonNone,
		}
	}

	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		Workers:     concurrentWorkers,
	})

	ctx, cancel := context.WithTimeout(context.Background(), barrierWaitTimeout)
	defer cancel()

	var batch model.BatchResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		batch = p.ScanPath(ctx, testTenantA, batchDir)
	}()

	select {
	case <-allArrived:
		close(release)
	case <-time.After(barrierWaitTimeout):
		close(release)
		t.Fatalf("timed out waiting for %d concurrent ScanPath workers at barrier (arrived=%d)", concurrentWorkers, arrived.Load())
	}
	<-done

	if batch.Total != expectedBatchTotal || batch.Clean != expectedBatchClean || batch.Blocked != expectedBatchBlock ||
		batch.Infected != 0 || batch.Suspect != 0 || batch.Error != 0 {
		t.Fatalf("unexpected batch tallies: %+v", batch)
	}

	byName := make(map[string]model.ScanResult, len(batch.Results))
	for _, r := range batch.Results {
		byName[filepath.Base(r.InputName)] = r
	}

	for _, cleanName := range []string{"01-clean.pdf", "02-clean.docx", "03-clean.jpg", "04-clean.md"} {
		r, ok := byName[cleanName]
		if !ok {
			t.Fatalf("missing result for %s", cleanName)
		}
		if r.Verdict != model.VerdictClean || r.StorageRef == "" || r.DeliveredSHA256 == "" {
			t.Fatalf("%s expected CLEAN with StorageRef, got %+v", cleanName, r)
		}
		rc, meta, err := env.objects.OpenClean(context.Background(), r.StorageRef)
		if err != nil {
			t.Fatalf("OpenClean(%s): %v", cleanName, err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		if sha256Hex(data) != r.DeliveredSHA256 {
			t.Fatalf("%s delivered SHA mismatch", cleanName)
		}
		if cleanName == "04-clean.md" {
			if !strings.HasPrefix(meta.Headers["Content-Disposition"], "attachment;") || meta.Headers["X-Content-Type-Options"] != "nosniff" {
				t.Fatalf("04-clean.md missing safe headers: %+v", meta.Headers)
			}
		}
	}

	if r := byName["05-wrong.pdf"]; r.Verdict != model.VerdictBlocked || r.Reason != model.ReasonWrongType || r.QuarantineRef == "" || r.StorageRef != "" {
		t.Fatalf("05-wrong.pdf = %+v, want BLOCKED/wrong_type in quarantine", r)
	}
	if r := byName["06-active.pdf"]; r.Verdict != model.VerdictBlocked || r.Reason != model.ReasonActiveContent || r.QuarantineRef == "" || r.StorageRef != "" {
		t.Fatalf("06-active.pdf = %+v, want BLOCKED/active_content in quarantine", r)
	}
	if r := byName["07-escape-link"]; r.Verdict != model.VerdictBlocked || r.Reason != model.ReasonPathRejected || r.StorageRef != "" {
		t.Fatalf("07-escape-link = %+v, want BLOCKED/path_rejected", r)
	}

	// Verify direct parent traversal escapes fail closed.
	escapeBatch := p.ScanPath(context.Background(), testTenantA, filepath.Join("..", "outside", "secret.txt"))
	if escapeBatch.Total != 1 || escapeBatch.Blocked != 1 || escapeBatch.Results[0].Reason != model.ReasonPathRejected {
		t.Fatalf("escapeBatch = %+v, want 1 BLOCKED/path_rejected", escapeBatch)
	}

	// Verify zero leftover temp files in TempDir after ScanPath completes.
	leftovers, err := os.ReadDir(env.tempDir)
	if err != nil {
		t.Fatalf("ReadDir(tempDir): %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected 0 leftover temp files in %q, found %d", env.tempDir, len(leftovers))
	}
}
