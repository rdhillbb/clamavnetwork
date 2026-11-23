package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/store"
)

const (
	finalizeTenant        = "tenant-finalize"
	finalizeInfectedRule  = "Win.Test.Finalize-1"
	finalizeInfectedMark  = "FINALIZE-INFECTED-MARKER"
	finalizeQuarantineLen = 32
	finalizeDirPerm       = 0o700
	finalizeFilePerm      = 0o600
	// finalizeLockedPerm makes a folder read-only so removing a copy inside it fails for an unprivileged user.
	finalizeLockedPerm = 0o500
	finalizeLogMsg     = "staged temp file cleanup failed"
)

var errInjectedRelease = errors.New("injected release failure")

// finalizeEngine is ready, reads the whole stream, runs onScan before returning, and reports
// INFECTED when the payload holds finalizeInfectedMark.
type finalizeEngine struct {
	onScan   func(ctx context.Context)
	notReady bool
}

func (finalizeEngine) Name() string { return engine.DefaultEngineName }

func (e finalizeEngine) Status(context.Context) engine.StatusInfo {
	if e.notReady {
		return engine.StatusInfo{FreshnessLevel: engine.FreshnessUnreachable, Detail: "engine unavailable"}
	}
	return engine.StatusInfo{
		Ready:          true,
		EngineVersion:  "1.5.4",
		SigVersion:     "27000",
		SigAge:         time.Hour,
		FreshnessLevel: engine.FreshnessOK,
	}
}

func (e finalizeEngine) ScanStream(ctx context.Context, r io.Reader, _ int64) engine.EngineReport {
	payload, err := io.ReadAll(r)
	if err != nil {
		return engine.EngineReport{Verdict: model.VerdictError, Reason: model.ReasonScannerError, Detail: err.Error()}
	}
	if e.onScan != nil {
		e.onScan(ctx)
	}
	if bytes.Contains(payload, []byte(finalizeInfectedMark)) {
		return engine.EngineReport{Verdict: model.VerdictInfected, Reason: model.ReasonMalware, ThreatRule: finalizeInfectedRule, Detail: "signature matched"}
	}
	return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
}

type auditRow struct {
	rec         model.AuditRecord
	copyPresent bool
	seq         int64
}

// finalizeAudit is a concurrency-safe audit fake. Like the SQLite store it rejects a cancelled
// context; at each write it records whether copyPresent reports the scan's temp copy on disk.
type finalizeAudit struct {
	copyPresent func(model.AuditRecord) bool
	seq         *atomic.Int64
	mu          sync.Mutex
	rows        []auditRow
}

func (a *finalizeAudit) Record(ctx context.Context, rec model.AuditRecord) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("record audit %q: %w", rec.ScanID, err)
	}
	row := auditRow{rec: rec, copyPresent: a.copyPresent(rec)}
	if a.seq != nil {
		row.seq = a.seq.Add(1)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, row)
	return nil
}

func (a *finalizeAudit) ListRecent(context.Context, int, string) ([]model.AuditRecord, error) {
	return nil, nil
}

func (a *finalizeAudit) Close() error { return nil }

func (a *finalizeAudit) rowsFor(scanID string) []auditRow {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []auditRow
	for _, r := range a.rows {
		if r.rec.ScanID == scanID {
			out = append(out, r)
		}
	}
	return out
}

type finalizeEnv struct {
	stagingRoot string
	tempDir     string
	objects     *store.LocalObjectStore
}

func newFinalizeEnv(t *testing.T) finalizeEnv {
	t.Helper()
	base := t.TempDir()
	env := finalizeEnv{stagingRoot: filepath.Join(base, "staging"), tempDir: filepath.Join(base, "tmp")}
	for _, dir := range []string{env.stagingRoot, env.tempDir} {
		if err := os.MkdirAll(dir, finalizeDirPerm); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	objects, err := store.NewLocalObjectStore(filepath.Join(base, "clean"), filepath.Join(base, "quarantine"), make([]byte, finalizeQuarantineLen))
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	env.objects = objects
	return env
}

func (e finalizeEnv) pipeline(eng engine.ScannerEngine, audit store.AuditStore, zero bool) *Pipeline {
	return NewPipeline(eng, audit, e.objects, Config{StagingRoot: e.stagingRoot, TempDir: e.tempDir, ZeroRetention: zero})
}

// tempDirHoldsCopy is a copyPresent callback for single-upload scans: any entry in dir is the scan's copy.
func tempDirHoldsCopy(dir string) func(model.AuditRecord) bool {
	return func(model.AuditRecord) bool {
		entries, err := os.ReadDir(dir)
		return err != nil || len(entries) > 0
	}
}

func countEntries(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	return len(entries)
}

func requireUnprivileged(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Fatal("permission case needs an unprivileged user: root ignores the read-only temp folder")
	}
}

func lockTempDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, finalizeLockedPerm); err != nil {
		t.Errorf("lock %s: %v", dir, err)
		return
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, finalizeDirPerm); err != nil {
			t.Errorf("restore permissions on %s: %v", dir, err)
		}
	})
}

// lockOnRead locks dir on its first Read: the staged copy exists then, so its later removal fails.
type lockOnRead struct {
	t    *testing.T
	dir  string
	r    io.Reader
	once sync.Once
}

func (l *lockOnRead) Read(p []byte) (int, error) {
	l.once.Do(func() { lockTempDir(l.t, l.dir) })
	return l.r.Read(p)
}

type zeroBytes struct{}

func (zeroBytes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func oversizeReader() io.Reader { return io.LimitReader(zeroBytes{}, intake.MaxFileSize+1) }

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureSlog routes the default logger to a JSON buffer for the rest of the test.
func captureSlog(t *testing.T) *lockedBuffer {
	t.Helper()
	prev := slog.Default()
	buf := &lockedBuffer{}
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func cleanupLogs(t *testing.T, buf *lockedBuffer, scanID string) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(buf.String()))
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("decode log line %q: %v", sc.Text(), err)
		}
		if rec["msg"] == finalizeLogMsg && rec["scan_id"] == scanID {
			out = append(out, rec)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read cleanup logs: %v", err)
	}
	return out
}

func requireCleanupLog(t *testing.T, buf *lockedBuffer, scanID string) map[string]any {
	t.Helper()
	logs := cleanupLogs(t, buf, scanID)
	if len(logs) != 1 {
		t.Fatalf("cleanup logs for %s = %v, want exactly one; all logs:\n%s", scanID, logs, buf.String())
	}
	if logs[0]["level"] != slog.LevelError.String() || logs[0]["stage"] != stageTempCleanup {
		t.Fatalf("cleanup log = %v, want level ERROR and stage %q", logs[0], stageTempCleanup)
	}
	return logs[0]
}

func requireOneMatchingRow(t *testing.T, audit *finalizeAudit, res model.ScanResult) auditRow {
	t.Helper()
	rows := audit.rowsFor(res.ScanID)
	if len(rows) != 1 {
		t.Fatalf("audit rows for %s (%s) = %d, want 1", res.ScanID, res.InputName, len(rows))
	}
	if want := res.ToAuditRecord(time.Now()); !reflect.DeepEqual(rows[0].rec, want) {
		t.Fatalf("audit row differs from result:\n got=%+v\nwant=%+v", rows[0].rec, want)
	}
	return rows[0]
}

func TestZeroRetentionReleasesBeforeAudit(t *testing.T) {
	cases := []struct {
		name        string
		filename    string
		data        string
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{"clean", "note.txt", "plain clean text\n", model.VerdictClean, model.ReasonNone},
		{"blocked", "note.pdf", "plain text claiming to be a pdf\n", model.VerdictBlocked, model.ReasonWrongType},
		{"infected", "note.txt", "text with " + finalizeInfectedMark + "\n", model.VerdictInfected, model.ReasonMalware},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFinalizeEnv(t)
			audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
			p := env.pipeline(finalizeEngine{}, audit, true)

			res := p.ScanBytes(context.Background(), finalizeTenant, tc.filename, strings.NewReader(tc.data))
			if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
				t.Fatalf("verdict = (%s, %s, %q), want (%s, %s)", res.Verdict, res.Reason, res.Detail, tc.wantVerdict, tc.wantReason)
			}
			if row := requireOneMatchingRow(t, audit, res); row.copyPresent {
				t.Fatal("temp copy still present when the final audit record was written")
			}
			if n := countEntries(t, env.tempDir); n != 0 {
				t.Fatalf("temp entries after return = %d, want 0", n)
			}
		})
	}

	// False-pass discriminator: retained mode keeps its order, so the same check sees the copy.
	t.Run("retained_order_unchanged", func(t *testing.T) {
		env := newFinalizeEnv(t)
		audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
		p := env.pipeline(finalizeEngine{}, audit, false)
		res := p.ScanBytes(context.Background(), finalizeTenant, "note.txt", strings.NewReader("plain clean text\n"))
		if res.Verdict != model.VerdictClean {
			t.Fatalf("retained verdict = (%s, %s, %q), want CLEAN", res.Verdict, res.Reason, res.Detail)
		}
		if row := requireOneMatchingRow(t, audit, res); !row.copyPresent {
			t.Fatal("retained mode: temp copy absent at audit time, want the existing audit-then-cleanup order")
		}
		if n := countEntries(t, env.tempDir); n != 0 {
			t.Fatalf("retained temp entries after return = %d, want 0", n)
		}
	})
}

func TestZeroRetentionReleaseFailureIsError(t *testing.T) {
	requireUnprivileged(t)
	const privateMarker = "private marker 7f3a9c"
	const payload = "clean text with a " + privateMarker + "\n"
	logs := captureSlog(t)
	env := newFinalizeEnv(t)
	audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
	eng := finalizeEngine{onScan: func(context.Context) { lockTempDir(t, env.tempDir) }}
	p := env.pipeline(eng, audit, true)

	res := p.ScanBytes(context.Background(), finalizeTenant, "note.txt", strings.NewReader(payload))
	if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError {
		t.Fatalf("verdict = (%s, %s, %q), want (ERROR, scanner_error)", res.Verdict, res.Reason, res.Detail)
	}
	if len(res.Headers) != 0 {
		t.Fatalf("headers = %v, want none on ERROR", res.Headers)
	}
	row := requireOneMatchingRow(t, audit, res)
	if row.rec.Verdict != model.VerdictError || row.rec.Reason != model.ReasonScannerError {
		t.Fatalf("audit verdict = (%s, %s), want final (ERROR, scanner_error)", row.rec.Verdict, row.rec.Reason)
	}
	if !row.copyPresent {
		t.Fatal("failed copy was missing at its audit write")
	}
	// The removal really failed: the copy is still there.
	if n := countEntries(t, env.tempDir); n != 1 {
		t.Fatalf("temp entries = %d, want the 1 copy whose removal failed", n)
	}
	entry := requireCleanupLog(t, logs, res.ScanID)
	if errText, _ := entry["error"].(string); !strings.Contains(errText, env.tempDir) || !strings.Contains(errText, os.ErrPermission.Error()) {
		t.Fatalf("cleanup log error = %q, want the temp path and the permission cause", errText)
	}
	if strings.Contains(logs.String(), privateMarker) {
		t.Fatalf("log output carries file bytes:\n%s", logs.String())
	}
}

func TestScanBytesReleasesCopyDuringEnginePanic(t *testing.T) {
	const enginePanic = "engine panicked"
	for _, zero := range []bool{true, false} {
		t.Run(fmt.Sprintf("zero_retention_%t", zero), func(t *testing.T) {
			env := newFinalizeEnv(t)
			audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
			eng := finalizeEngine{onScan: func(context.Context) {
				if n := countEntries(t, env.tempDir); n != 1 {
					t.Errorf("temp entries before panic = %d, want 1", n)
				}
				panic(enginePanic)
			}}
			p := env.pipeline(eng, audit, zero)

			func() {
				defer func() {
					if got := recover(); got != enginePanic {
						t.Errorf("recovered value = %v, want %q", got, enginePanic)
					}
				}()
				p.ScanBytes(context.Background(), finalizeTenant, "note.txt", strings.NewReader("plain clean text\n"))
			}()
			if n := countEntries(t, env.tempDir); n != 0 {
				t.Fatalf("temp entries after engine panic = %d, want 0", n)
			}
		})
	}
}

func TestZeroRetentionCancelledContextStillFinalizes(t *testing.T) {
	env := newFinalizeEnv(t)
	audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := finalizeEngine{onScan: func(context.Context) { cancel() }}
	p := env.pipeline(eng, audit, true)

	res := p.ScanBytes(ctx, finalizeTenant, "note.txt", strings.NewReader("plain clean text\n"))
	if ctx.Err() == nil {
		t.Fatal("engine did not cancel the caller context")
	}
	if res.Verdict != model.VerdictClean {
		t.Fatalf("verdict = (%s, %s, %q), want CLEAN written with a live audit context", res.Verdict, res.Reason, res.Detail)
	}
	if row := requireOneMatchingRow(t, audit, res); row.copyPresent {
		t.Fatal("temp copy still present when the final audit record was written")
	}
	if n := countEntries(t, env.tempDir); n != 0 {
		t.Fatalf("temp entries after cancelled scan = %d, want 0", n)
	}
}

// batchHook makes one release fail, either during staging or during scan
// finalization. Siblings use their real cleanup callbacks.
type batchHook struct {
	failRel      string
	stagingFail  bool
	seq          atomic.Int64
	copies       map[string]string // RelPath -> TempPath, written before workers start
	mu           sync.Mutex
	firstRelease map[string]int64
}

func (h *batchHook) install(t *testing.T) {
	t.Helper()
	h.copies = map[string]string{}
	h.firstRelease = map[string]int64{}
	prev := stageFromPath
	t.Cleanup(func() { stageFromPath = prev })
	stageFromPath = func(root, raw, tempDir string) ([]intake.StagedFile, []intake.PathFailure, error) {
		staged, failures, err := prev(root, raw, tempDir)
		accepted := staged[:0]
		for _, item := range staged {
			rel, realCleanup := item.RelPath, item.Cleanup
			h.copies[rel] = item.TempPath
			item.Cleanup = func() error {
				h.noteRelease(rel)
				if rel == h.failRel {
					return intake.ErrCleanupFailed{Path: h.copies[rel], Err: errInjectedRelease}
				}
				return realCleanup()
			}
			if h.stagingFail && rel == h.failRel {
				// Simulate staging rejecting this item and attempting to remove its partial copy.
				cause := item.Cleanup()
				failures = append(failures, intake.PathFailure{
					Path:   rel,
					Reason: model.ReasonPathRejected,
					Err:    fmt.Errorf("%w: %w", intake.ErrPathRejected{Path: rel, Detail: "staging failed"}, cause),
				})
				continue
			}
			accepted = append(accepted, item)
		}
		return accepted, failures, err
	}
}

func (h *batchHook) noteRelease(rel string) {
	n := h.seq.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, seen := h.firstRelease[rel]; !seen {
		h.firstRelease[rel] = n
	}
}

func (h *batchHook) released(rel string) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.firstRelease[rel]
	return n, ok
}

// copyPresent keys each audit row to that item's own copy.
func (h *batchHook) copyPresent(t *testing.T) func(model.AuditRecord) bool {
	return func(rec model.AuditRecord) bool {
		tempPath, ok := h.copies[rec.InputName]
		if !ok {
			t.Errorf("audit for %s has no tracked copy", rec.InputName)
			return false
		}
		_, err := os.Lstat(tempPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat tracked copy for %s: %v", rec.InputName, err)
		}
		return err == nil
	}
}

func writeBatchSources(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, finalizeDirPerm); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), finalizeFilePerm); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func requireSourcesIntact(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Fatalf("caller source %s changed: %q, %v", name, got, err)
		}
	}
}

func TestZeroRetentionBatchPerItemFinalize(t *testing.T) {
	sources := map[string]string{
		"a.txt": "first clean text\n",
		"b.txt": "second clean text\n",
		"c.txt": "third clean text\n",
	}

	t.Run("one_release_fails", func(t *testing.T) {
		env := newFinalizeEnv(t)
		hook := &batchHook{failRel: "batch/b.txt"}
		hook.install(t)
		audit := &finalizeAudit{copyPresent: hook.copyPresent(t), seq: &hook.seq}
		p := env.pipeline(finalizeEngine{}, audit, true)
		batchDir := filepath.Join(env.stagingRoot, "batch")
		writeBatchSources(t, batchDir, sources)

		batch := p.ScanPath(context.Background(), finalizeTenant, "batch")
		if batch.Total != 3 || batch.Clean != 2 || batch.Error != 1 || batch.Blocked != 0 {
			t.Fatalf("tally = %+v, want Total=3 Clean=2 Error=1", batch)
		}
		for _, res := range batch.Results {
			row := requireOneMatchingRow(t, audit, res)
			first, ok := hook.released(res.InputName)
			if !ok || first >= row.seq {
				t.Fatalf("%s: release attempt seq %d (attempted=%v) not before audit seq %d", res.InputName, first, ok, row.seq)
			}
			_, statErr := os.Lstat(hook.copies[res.InputName])
			if res.InputName == hook.failRel {
				if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError {
					t.Fatalf("failed item = (%s, %s, %q), want (ERROR, scanner_error)", res.Verdict, res.Reason, res.Detail)
				}
				if !row.copyPresent || statErr != nil {
					t.Fatalf("failed item copy: present at audit=%v, stat after=%v; want still present", row.copyPresent, statErr)
				}
				continue
			}
			if res.Verdict != model.VerdictClean {
				t.Fatalf("sibling %s = (%s, %s, %q), want CLEAN", res.InputName, res.Verdict, res.Reason, res.Detail)
			}
			if row.copyPresent || !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("sibling %s copy: present at audit=%v, stat after=%v; want gone", res.InputName, row.copyPresent, statErr)
			}
		}
		requireSourcesIntact(t, batchDir, sources)
	})

	sources["d.txt"] = "fourth clean text\n"

	for _, mode := range []struct {
		name        string
		zero        bool
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{"staging_cleanup_failure_zero", true, model.VerdictError, model.ReasonScannerError},
		// Retained routing is unchanged: the same failure stays BLOCKED.
		{"staging_cleanup_failure_retained", false, model.VerdictBlocked, model.ReasonPathRejected},
	} {
		t.Run(mode.name, func(t *testing.T) {
			logs := captureSlog(t)
			env := newFinalizeEnv(t)
			hook := &batchHook{failRel: "batch/d.txt", stagingFail: true}
			hook.install(t)
			audit := &finalizeAudit{copyPresent: hook.copyPresent(t), seq: &hook.seq}
			p := env.pipeline(finalizeEngine{}, audit, mode.zero)
			batchDir := filepath.Join(env.stagingRoot, "batch")
			writeBatchSources(t, batchDir, sources)

			batch := p.ScanPath(context.Background(), finalizeTenant, "batch")
			wantErrors, wantBlocked := 0, 0
			if mode.zero {
				wantErrors = 1
			} else {
				wantBlocked = 1
			}
			if batch.Total != 4 || batch.Clean != 3 || batch.Error != wantErrors || batch.Blocked != wantBlocked {
				t.Fatalf("tally = %+v, want Total=4 Clean=3 Error=%d Blocked=%d", batch, wantErrors, wantBlocked)
			}
			for _, res := range batch.Results {
				row := requireOneMatchingRow(t, audit, res)
				if res.InputName == hook.failRel {
					if res.Verdict != mode.wantVerdict || res.Reason != mode.wantReason {
						t.Fatalf("failure item = (%s, %s, %q), want (%s, %s)", res.Verdict, res.Reason, res.Detail, mode.wantVerdict, mode.wantReason)
					}
					first, attempted := hook.released(res.InputName)
					if !attempted || first >= row.seq || !row.copyPresent {
						t.Fatalf("staging failure: release seq=%d (attempted=%v), audit seq=%d, copy present=%v; want attempted before audit and copy present",
							first, attempted, row.seq, row.copyPresent)
					}
					if mode.zero {
						entry := requireCleanupLog(t, logs, res.ScanID)
						causeText := (intake.ErrCleanupFailed{Path: hook.copies[res.InputName], Err: errInjectedRelease}).Error()
						if entry["error"] != causeText {
							t.Fatalf("cleanup log error = %v, want only the typed cause %q (no upload name or staging detail)", entry["error"], causeText)
						}
					}
					continue
				}
				if res.Verdict != model.VerdictClean {
					t.Fatalf("sibling %s = (%s, %s, %q), want CLEAN", res.InputName, res.Verdict, res.Reason, res.Detail)
				}
				if mode.zero {
					first, attempted := hook.released(res.InputName)
					if !attempted || first >= row.seq || row.copyPresent {
						t.Fatalf("sibling %s: release seq=%d (attempted=%v), audit seq=%d, copy present=%v; want released before audit",
							res.InputName, first, attempted, row.seq, row.copyPresent)
					}
				}
			}
			for rel, tempPath := range hook.copies {
				if rel == hook.failRel {
					if _, err := os.Lstat(tempPath); err != nil {
						t.Fatalf("failed copy %s missing after return: %v", rel, err)
					}
					continue
				}
				if _, err := os.Lstat(tempPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("sibling copy %s left behind: %v", rel, err)
				}
			}
			requireSourcesIntact(t, batchDir, sources)
		})
	}
}

func TestStagedUploadSingleTrackedCopy(t *testing.T) {
	t.Run("nil_reader_precedes_readiness", func(t *testing.T) {
		env := newFinalizeEnv(t)
		audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
		p := env.pipeline(finalizeEngine{notReady: true}, audit, true)
		ctx := context.Background()
		direct := p.ScanBytes(ctx, finalizeTenant, "note.txt", nil)
		staged := p.ScanStagedUpload(ctx, finalizeTenant, p.StageUpload("note.txt", nil))
		for _, res := range []model.ScanResult{direct, staged} {
			if res.Verdict != model.VerdictError || res.Reason != model.ReasonScannerError ||
				res.Detail != "scan input reader is nil" {
				t.Fatalf("nil-reader verdict = (%s, %s, %q), want nil-reader scanner error", res.Verdict, res.Reason, res.Detail)
			}
			if row := requireOneMatchingRow(t, audit, res); row.copyPresent {
				t.Fatal("nil reader created a temp copy")
			}
		}
	})

	t.Run("matches_scan_bytes", func(t *testing.T) {
		inputs := []struct{ name, filename, data string }{
			{"clean", "note.txt", "plain clean text\n"},
			{"blocked", "note.pdf", "plain text claiming to be a pdf\n"},
			{"infected", "note.txt", "text with " + finalizeInfectedMark + "\n"},
		}
		for _, zero := range []bool{true, false} {
			for _, in := range inputs {
				t.Run(fmt.Sprintf("%s_zero_%v", in.name, zero), func(t *testing.T) {
					env := newFinalizeEnv(t)
					audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
					p := env.pipeline(finalizeEngine{}, audit, zero)
					want := p.ScanBytes(context.Background(), finalizeTenant, in.filename, strings.NewReader(in.data))

					u := p.StageUpload(in.filename, strings.NewReader(in.data))
					if n := countEntries(t, env.tempDir); n != 1 {
						t.Fatalf("temp entries after StageUpload = %d, want exactly 1", n)
					}
					p.eng = finalizeEngine{onScan: func(context.Context) {
						if n := countEntries(t, env.tempDir); n != 1 {
							t.Errorf("temp entries during ScanStagedUpload = %d, want 1", n)
						}
						if _, err := os.Lstat(u.file.TempPath); err != nil {
							t.Errorf("tracked copy is not present during ScanStagedUpload: %v", err)
						}
					}}
					got := p.ScanStagedUpload(context.Background(), finalizeTenant, u)
					if n := countEntries(t, env.tempDir); n != 0 {
						t.Fatalf("temp entries after ScanStagedUpload = %d, want 0", n)
					}
					if got.Verdict != want.Verdict || got.Reason != want.Reason || got.FileType != want.FileType ||
						got.InputName != want.InputName || got.SizeBytes != want.SizeBytes || got.OriginalSHA256 != want.OriginalSHA256 ||
						got.ThreatRule != want.ThreatRule || !reflect.DeepEqual(got.Headers, want.Headers) {
						t.Fatalf("ScanStagedUpload = %+v\nScanBytes = %+v", got, want)
					}
					requireOneMatchingRow(t, audit, got)
				})
			}
		}
	})

	t.Run("oversize_blocked", func(t *testing.T) {
		env := newFinalizeEnv(t)
		audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
		p := env.pipeline(finalizeEngine{}, audit, true)
		want := p.ScanBytes(context.Background(), finalizeTenant, "big.pdf", oversizeReader())
		got := p.ScanStagedUpload(context.Background(), finalizeTenant, p.StageUpload("big.pdf", oversizeReader()))
		for _, res := range []model.ScanResult{want, got} {
			if res.Verdict != model.VerdictBlocked || res.Reason != model.ReasonOversize {
				t.Fatalf("oversize = (%s, %s, %q), want (BLOCKED, oversize)", res.Verdict, res.Reason, res.Detail)
			}
			requireOneMatchingRow(t, audit, res)
		}
		if n := countEntries(t, env.tempDir); n != 0 {
			t.Fatalf("temp entries after oversize = %d, want 0", n)
		}
	})

	for _, mode := range []struct {
		name        string
		zero        bool
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{"oversize_cleanup_failure_zero", true, model.VerdictError, model.ReasonScannerError},
		{"oversize_cleanup_failure_retained", false, model.VerdictBlocked, model.ReasonOversize},
	} {
		t.Run(mode.name, func(t *testing.T) {
			requireUnprivileged(t)
			logs := captureSlog(t)
			env := newFinalizeEnv(t)
			audit := &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}
			p := env.pipeline(finalizeEngine{}, audit, mode.zero)

			u := p.StageUpload("big.pdf", &lockOnRead{t: t, dir: env.tempDir, r: oversizeReader()})
			res := p.ScanStagedUpload(context.Background(), finalizeTenant, u)
			if res.Verdict != mode.wantVerdict || res.Reason != mode.wantReason {
				t.Fatalf("verdict = (%s, %s, %q), want (%s, %s)", res.Verdict, res.Reason, res.Detail, mode.wantVerdict, mode.wantReason)
			}
			requireOneMatchingRow(t, audit, res)
			if n := countEntries(t, env.tempDir); n != 1 {
				t.Fatalf("temp entries = %d, want the 1 partial copy whose removal failed", n)
			}
			if mode.zero {
				entry := requireCleanupLog(t, logs, res.ScanID)
				if errText, _ := entry["error"].(string); strings.Contains(errText, "big.pdf") || !strings.Contains(errText, env.tempDir) {
					t.Fatalf("cleanup log error = %q, want the temp path without the upload name", errText)
				}
			}
		})
	}

	t.Run("release_unscanned", func(t *testing.T) {
		env := newFinalizeEnv(t)
		p := env.pipeline(finalizeEngine{}, &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}, true)
		u := p.StageUpload("note.txt", strings.NewReader("plain clean text\n"))
		if n := countEntries(t, env.tempDir); n != 1 {
			t.Fatalf("temp entries after StageUpload = %d, want 1", n)
		}
		for i := 0; i < 2; i++ {
			if err := u.Release(); err != nil {
				t.Fatalf("Release call %d = %v, want nil", i+1, err)
			}
		}
		if n := countEntries(t, env.tempDir); n != 0 {
			t.Fatalf("temp entries after Release = %d, want 0", n)
		}
	})

	t.Run("release_returns_kept_cleanup_failure", func(t *testing.T) {
		requireUnprivileged(t)
		env := newFinalizeEnv(t)
		p := env.pipeline(finalizeEngine{}, &finalizeAudit{copyPresent: tempDirHoldsCopy(env.tempDir)}, true)
		readErr := errors.New("client reset the upload stream")
		src := &lockOnRead{t: t, dir: env.tempDir, r: io.MultiReader(strings.NewReader("partial"), failingRead{readErr})}
		u := p.StageUpload("note.txt", src)

		err := u.Release()
		var cause intake.ErrCleanupFailed
		if !errors.As(err, &cause) || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Release = %v, want the kept ErrCleanupFailed with its permission cause", err)
		}
		if strings.Contains(err.Error(), readErr.Error()) || strings.Contains(err.Error(), "note.txt") {
			t.Fatalf("Release = %q, want only the typed cleanup cause", err)
		}
		if n := countEntries(t, env.tempDir); n != 1 {
			t.Fatalf("temp entries = %d, want the 1 partial copy whose removal failed", n)
		}
	})
}

type failingRead struct{ err error }

func (r failingRead) Read([]byte) (int, error) { return 0, r.err }
