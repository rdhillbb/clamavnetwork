package scanner_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/inspect"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	testSandboxName       = "local-sandbox"
	testSandboxVersion    = "sbx-1.0"
	testSandboxSigVersion = "20261117.1"
	concurrentJobGroups   = 3
	sandboxWorkerThreads  = 4
	testRunPollInterval   = 20 * time.Millisecond
	testWaitPollInterval  = 10 * time.Millisecond
	testRunWaitTimeout    = 3 * time.Second
	testCancelWaitTimeout = 2 * time.Second
)

type stubSandboxDetonator struct {
	mu      sync.Mutex
	name    string
	status  engine.StatusInfo
	handler func(ctx context.Context, filename string, payload []byte) engine.EngineReport

	statusCalls   atomic.Int64
	detonateCalls atomic.Int64
	seenFiles     map[string]int
}

func newReadyStubSandbox() *stubSandboxDetonator {
	return &stubSandboxDetonator{
		name: testSandboxName,
		status: engine.StatusInfo{
			Engine:         testSandboxName,
			Ready:          true,
			EngineVersion:  testSandboxVersion,
			SigVersion:     testSandboxSigVersion,
			SigTimestamp:   time.Now().UTC().Add(-time.Hour),
			SigAge:         time.Hour,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         "sandbox ready",
		},
		seenFiles: make(map[string]int),
	}
}

func (s *stubSandboxDetonator) Name() string {
	return s.name
}

func (s *stubSandboxDetonator) Status(ctx context.Context) engine.StatusInfo {
	s.statusCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return engine.StatusInfo{
			Engine:         s.name,
			Ready:          false,
			FreshnessLevel: engine.FreshnessUnreachable,
			Detail:         err.Error(),
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *stubSandboxDetonator) Detonate(ctx context.Context, filename string, r io.Reader, _ int64) engine.EngineReport {
	s.detonateCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return engine.EngineReport{
			Engine:  s.name,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		return engine.EngineReport{
			Engine:  s.name,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}

	s.mu.Lock()
	s.seenFiles[filename]++
	handler := s.handler
	st := s.status
	s.mu.Unlock()

	if handler != nil {
		rep := handler(ctx, filename, payload)
		if rep.Engine == "" {
			rep.Engine = s.name
		}
		if rep.EngineVersion == "" {
			rep.EngineVersion = st.EngineVersion
		}
		if rep.SigVersion == "" {
			rep.SigVersion = st.SigVersion
		}
		return rep
	}

	return engine.EngineReport{
		Engine:        s.name,
		EngineVersion: st.EngineVersion,
		SigVersion:    st.SigVersion,
		Verdict:       model.VerdictClean,
		Reason:        model.ReasonNone,
	}
}

func TestSandboxWorkerConcurrentHoldAndRelease(t *testing.T) {
	env := newTestEnv(t)
	eng := newReadyStubEngine()
	suspectMarker := []byte("SUSPECT-REVIEW-FEED")
	eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		if bytes.Contains(payload, suspectMarker) {
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: "YARA.Review.HoldForSandbox",
				Detail:     "review feed matched",
			}
		}
		return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
	}

	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea5CDR,
		Sandbox:     env.audit,
	})

	maliciousMarker := []byte("SANDBOX-DETONATION-EVIL")
	errorMarker := []byte("SANDBOX-DETONATION-CRASH")
	blockedMarker := []byte("SANDBOX-DETONATION-BLOCK")

	type submittedItem struct {
		filename   string
		data       []byte
		scanResult model.ScanResult
		wantStatus model.SandboxJobStatus
		wantCDR    bool
	}

	var items []submittedItem
	for i := 0; i < concurrentJobGroups; i++ {
		cleanSuspectPDF := append(makeCleanPDF(), []byte(fmt.Sprintf("\n%% %s-%d\n", suspectMarker, i))...)
		activeSuspectPDF := append(makeActiveJSPDF(), []byte(fmt.Sprintf("\n%% %s-active-%d\n", suspectMarker, i))...)
		malSuspectPDF := append(makeCleanPDF(), append(suspectMarker, maliciousMarker...)...)
		errSuspectHTML := append([]byte("<!DOCTYPE html><html><body>"), append(suspectMarker, append(errorMarker, []byte("</body></html>")...)...)...)
		blkSuspectMD := append([]byte("# Blocked\n"), append(suspectMarker, blockedMarker...)...)

		items = append(items,
			submittedItem{
				filename:   fmt.Sprintf("clean-%d.pdf", i),
				data:       cleanSuspectPDF,
				wantStatus: model.SandboxJobStatusClean,
			},
			submittedItem{
				filename:   fmt.Sprintf("active-cdr-%d.pdf", i),
				data:       activeSuspectPDF,
				wantStatus: model.SandboxJobStatusClean,
				wantCDR:    true,
			},
			submittedItem{
				filename:   fmt.Sprintf("malicious-%d.pdf", i),
				data:       malSuspectPDF,
				wantStatus: model.SandboxJobStatusMalicious,
			},
			submittedItem{
				filename:   fmt.Sprintf("error-%d.html", i),
				data:       errSuspectHTML,
				wantStatus: model.SandboxJobStatusError,
			},
			submittedItem{
				filename:   fmt.Sprintf("blocked-%d.md", i),
				data:       blkSuspectMD,
				wantStatus: model.SandboxJobStatusBlocked,
			},
		)
	}

	for idx := range items {
		res := p.ScanBytes(context.Background(), testTenantA, items[idx].filename, bytes.NewReader(items[idx].data))
		if res.Verdict != model.VerdictSuspect || res.QuarantineRef == "" || res.StorageRef != "" || res.DeliveredSHA256 != "" {
			t.Fatalf("initial suspect upload %s = %+v, want held SUSPECT with quarantine only", items[idx].filename, res)
		}
		items[idx].scanResult = res
	}

	// Clean storage must remain completely empty while all jobs wait pending in quarantine.
	if countFilesRecursive(t, env.cleanDir) != 0 {
		t.Fatalf("cleanDir must be empty while suspect jobs are pending")
	}
	pendingJobs, err := env.audit.ListSandboxJobs(context.Background(), 100, testTenantA, model.SandboxJobStatusPending)
	if err != nil {
		t.Fatalf("ListSandboxJobs(pending): %v", err)
	}
	if len(pendingJobs) != len(items) {
		t.Fatalf("pending sandbox jobs = %d, want %d", len(pendingJobs), len(items))
	}

	sbx := newReadyStubSandbox()
	sbx.handler = func(_ context.Context, _ string, payload []byte) engine.EngineReport {
		switch {
		case bytes.Contains(payload, maliciousMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Behavioral.Trojan.Dropper",
				Detail:     "sandbox observed malicious payload execution",
			}
		case bytes.Contains(payload, errorMarker):
			return engine.EngineReport{
				Verdict: model.VerdictError,
				Reason:  model.ReasonScannerError,
				Detail:  "sandbox guest VM timeout",
			}
		case bytes.Contains(payload, blockedMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictBlocked,
				Reason:     model.ReasonActiveContent,
				ThreatRule: "Sandbox.Policy.Blocked",
				Detail:     "sandbox policy refused artifact",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}

	// Run concurrent SandboxWorker instances sharing the same store and object store under -race.
	var wg sync.WaitGroup
	workerErrs := make(chan error, sandboxWorkerThreads)
	startGate := make(chan struct{})
	for wIdx := 0; wIdx < sandboxWorkerThreads; wIdx++ {
		worker, err := scanner.NewSandboxWorker(env.objects, env.audit, sbx, scanner.AreaModeArea5CDR, env.tempDir)
		if err != nil {
			t.Fatalf("NewSandboxWorker(%d): %v", wIdx, err)
		}
		wg.Add(1)
		go func(wk *scanner.SandboxWorker) {
			defer wg.Done()
			<-startGate
			for {
				processed, procErr := wk.ProcessNext(context.Background())
				if procErr != nil {
					workerErrs <- procErr
					return
				}
				if !processed {
					return
				}
			}
		}(worker)
	}
	close(startGate)
	wg.Wait()
	close(workerErrs)

	for procErr := range workerErrs {
		t.Fatalf("concurrent SandboxWorker.ProcessNext error: %v", procErr)
	}

	if got := sbx.detonateCalls.Load(); got != int64(len(items)) {
		t.Fatalf("detonateCalls = %d, want %d (exactly one detonation per job)", got, len(items))
	}
	sbx.mu.Lock()
	for _, item := range items {
		if c := sbx.seenFiles[item.filename]; c != 1 {
			sbx.mu.Unlock()
			t.Fatalf("file %q detonated %d times, want 1", item.filename, c)
		}
	}
	sbx.mu.Unlock()

	allJobs, err := env.audit.ListSandboxJobs(context.Background(), 100, testTenantA, "")
	if err != nil {
		t.Fatalf("ListSandboxJobs(all): %v", err)
	}
	if len(allJobs) != len(items) {
		t.Fatalf("total sandbox jobs = %d, want %d", len(allJobs), len(items))
	}
	jobByScanID := make(map[string]model.SandboxJob, len(allJobs))
	for _, j := range allJobs {
		jobByScanID[j.ScanID] = j
	}

	expectedCleanFiles := 0
	for _, item := range items {
		job, ok := jobByScanID[item.scanResult.ScanID]
		if !ok {
			t.Fatalf("missing sandbox job for scan %s", item.scanResult.ScanID)
		}
		if job.Status != item.wantStatus {
			t.Fatalf("job %s (%s) status = %s, want %s (detail=%q)", job.JobID, item.filename, job.Status, item.wantStatus, job.Detail)
		}
		if job.CompletedAt == "" {
			t.Fatalf("job %s missing CompletedAt", job.JobID)
		}

		// Quarantined original always stays encrypted in quarantine for traceability.
		qBytes, qErr := env.objects.OpenQuarantine(context.Background(), job.QuarantineRef)
		if qErr != nil || !bytes.Equal(qBytes, item.data) {
			t.Fatalf("OpenQuarantine(%s) mismatch: err=%v", item.filename, qErr)
		}

		if item.wantStatus == model.SandboxJobStatusClean {
			expectedCleanFiles += 2 // object + .meta.json sidecar
			if job.Verdict != model.VerdictClean || job.StorageRef == "" || job.DeliveredSHA256 == "" {
				t.Fatalf("cleared job %s invalid: %+v", item.filename, job)
			}
			rc, meta, openErr := env.objects.OpenClean(context.Background(), job.StorageRef)
			if openErr != nil {
				t.Fatalf("OpenClean(%s): %v", item.filename, openErr)
			}
			delivered, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil || sha256Hex(delivered) != job.DeliveredSHA256 || meta.SHA256 != job.DeliveredSHA256 {
				t.Fatalf("clean object %s digest mismatch: err=%v meta=%+v", item.filename, readErr, meta)
			}
			if item.wantCDR {
				if job.DeliveredSHA256 == job.OriginalSHA256 {
					t.Fatalf("active-content cleared PDF %s must be CDR-rebuilt with distinct DeliveredSHA256", item.filename)
				}
				verifyPath := filepath.Join(t.TempDir(), item.filename)
				if err := os.WriteFile(verifyPath, delivered, testFilePerm); err != nil {
					t.Fatalf("write verified pdf: %v", err)
				}
				if fnd, err := inspect.InspectPDF(verifyPath); err != nil || fnd.Blocked {
					t.Fatalf("cleared CDR PDF %s failed InspectPDF: finding=%+v err=%v", item.filename, fnd, err)
				}
			}
		} else {
			if job.StorageRef != "" || job.DeliveredSHA256 != "" || job.Verdict == model.VerdictClean {
				t.Fatalf("non-clear job %s leaked clean storage or verdict: %+v", item.filename, job)
			}
		}
	}

	if gotCleanFiles := countFilesRecursive(t, env.cleanDir); gotCleanFiles != expectedCleanFiles {
		t.Fatalf("cleanDir file count = %d, want %d", gotCleanFiles, expectedCleanFiles)
	}

	records, err := env.audit.ListRecent(context.Background(), 100, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	if len(records) != len(items)*2 {
		t.Fatalf("audit record count = %d, want %d (initial SUSPECT + terminal sandbox)", len(records), len(items)*2)
	}
}

func TestSandboxWorkerFailClosedCases(t *testing.T) {
	t.Run("constructor_validates_dependencies_and_area_mode", func(t *testing.T) {
		env := newTestEnv(t)
		sbx := newReadyStubSandbox()
		noOpener := &trackingObjectStore{inner: env.objects}
		noSandboxAudit := &failingAuditStore{inner: env.audit}

		cases := []struct {
			name      string
			objects   store.ObjectStore
			audit     store.AuditStore
			detonator engine.SandboxDetonator
			areaMode  string
		}{
			{name: "nil_objects", objects: nil, audit: env.audit, detonator: sbx, areaMode: scanner.AreaModeArea5CDR},
			{name: "no_quarantine_opener", objects: noOpener, audit: env.audit, detonator: sbx, areaMode: scanner.AreaModeArea5CDR},
			{name: "nil_audit", objects: env.objects, audit: nil, detonator: sbx, areaMode: scanner.AreaModeArea5CDR},
			{name: "no_sandbox_store", objects: env.objects, audit: noSandboxAudit, detonator: sbx, areaMode: scanner.AreaModeArea5CDR},
			{name: "nil_detonator", objects: env.objects, audit: env.audit, detonator: nil, areaMode: scanner.AreaModeArea5CDR},
			{name: "invalid_area_mode", objects: env.objects, audit: env.audit, detonator: sbx, areaMode: "invalid_mode"},
		}
		for _, tc := range cases {
			if _, err := scanner.NewSandboxWorker(tc.objects, tc.audit, tc.detonator, tc.areaMode, env.tempDir); err == nil {
				t.Fatalf("NewSandboxWorker(%s) succeeded, want error", tc.name)
			}
		}
	})

	t.Run("area1_refuse_blocks_active_pdf_even_when_sandbox_clears", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{Verdict: model.VerdictSuspect, Reason: model.ReasonMalware, ThreatRule: "Review.Rule"}
		}
		p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea1Refuse,
			Sandbox:  env.audit,
		})
		res := p.ScanBytes(context.Background(), testTenantA, "active-suspect.pdf", bytes.NewReader(makeActiveJSPDF()))
		if res.Verdict != model.VerdictSuspect {
			t.Fatalf("Verdict = %s, want SUSPECT", res.Verdict)
		}

		sbx := newReadyStubSandbox()
		worker, err := scanner.NewSandboxWorker(env.objects, env.audit, sbx, scanner.AreaModeArea1Refuse, env.tempDir)
		if err != nil {
			t.Fatalf("NewSandboxWorker: %v", err)
		}
		processed, err := worker.ProcessNext(context.Background())
		if err != nil || !processed {
			t.Fatalf("ProcessNext = (%v, %v), want (true, nil)", processed, err)
		}
		if countFilesRecursive(t, env.cleanDir) != 0 {
			t.Fatalf("area1_refuse must not release active PDF after sandbox clear")
		}
		jobs, err := env.audit.ListSandboxJobs(context.Background(), 10, testTenantA, "")
		if err != nil || len(jobs) != 1 || jobs[0].Status != model.SandboxJobStatusBlocked || jobs[0].Reason != model.ReasonActiveContent {
			t.Fatalf("jobs = %+v, err=%v; want blocked/active_content", jobs, err)
		}
	})

	t.Run("unready_expired_and_suspect_sandbox_fail_closed", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{Verdict: model.VerdictSuspect, Reason: model.ReasonMalware, ThreatRule: "Review.Rule"}
		}
		p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea5CDR,
			Sandbox:  env.audit,
		})
		_ = p.ScanBytes(context.Background(), testTenantA, "expired.pdf", bytes.NewReader(makeCleanPDF()))
		_ = p.ScanBytes(context.Background(), testTenantA, "still-suspect.pdf", bytes.NewReader(makeCleanPDF()))

		sbx := newReadyStubSandbox()
		sbx.mu.Lock()
		sbx.status.SigAge = engine.FreshnessExpiryAge + time.Hour
		sbx.status.FreshnessLevel = engine.FreshnessExpired
		sbx.status.Detail = "sandbox signatures >7d old"
		sbx.mu.Unlock()

		worker, err := scanner.NewSandboxWorker(env.objects, env.audit, sbx, scanner.AreaModeArea5CDR, env.tempDir)
		if err != nil {
			t.Fatalf("NewSandboxWorker: %v", err)
		}

		// Job 1 fails closed on expired sandbox status without invoking Detonate.
		processed, err := worker.ProcessNext(context.Background())
		if err != nil || !processed || sbx.detonateCalls.Load() != 0 {
			t.Fatalf("expired status ProcessNext = (%v, %v, detonate=%d), want (true, nil, 0)", processed, err, sbx.detonateCalls.Load())
		}

		// Job 2 fails closed when sandbox returns SUSPECT.
		sbx.mu.Lock()
		sbx.status.SigAge = time.Hour
		sbx.status.FreshnessLevel = engine.FreshnessOK
		sbx.status.Detail = "ready"
		sbx.handler = func(_ context.Context, _ string, _ []byte) engine.EngineReport {
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: "Sandbox.Ambiguous",
			}
		}
		sbx.mu.Unlock()

		processed, err = worker.ProcessNext(context.Background())
		if err != nil || !processed {
			t.Fatalf("suspect reply ProcessNext = (%v, %v), want (true, nil)", processed, err)
		}
		if countFilesRecursive(t, env.cleanDir) != 0 {
			t.Fatalf("cleanDir must remain empty on expired/suspect sandbox outcomes")
		}
	})

	t.Run("missing_quarantine_and_audit_rollback_fail_closed_and_run_cancels", func(t *testing.T) {
		env := newTestEnv(t)
		sbx := newReadyStubSandbox()
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if err := env.audit.EnqueueSandboxJob(context.Background(), model.SandboxJob{
			JobID:          "sbx-missing-blob",
			ScanID:         "scan-missing-blob",
			Tenant:         testTenantA,
			InputName:      "ghost.pdf",
			FileType:       model.FileTypePDF,
			QuarantineRef:  "quarantine/scans/tenant-alpha/does-not-exist.enc",
			OriginalSHA256: sha256Hex(makeCleanPDF()),
			Status:         model.SandboxJobStatusPending,
			Verdict:        model.VerdictSuspect,
			Reason:         model.ReasonMalware,
			CreatedAt:      now,
			UpdatedAt:      now,
		}); err != nil {
			t.Fatalf("EnqueueSandboxJob: %v", err)
		}

		worker, err := scanner.NewSandboxWorker(env.objects, env.audit, sbx, scanner.AreaModeArea5CDR, env.tempDir)
		if err != nil {
			t.Fatalf("NewSandboxWorker: %v", err)
		}
		processed, err := worker.ProcessNext(context.Background())
		if !processed || err == nil {
			t.Fatalf("missing quarantine ProcessNext = (%v, %v), want (true, non-nil err)", processed, err)
		}
		job, getErr := env.audit.GetSandboxJob(context.Background(), "sbx-missing-blob")
		if getErr != nil || job.Status != model.SandboxJobStatusError {
			t.Fatalf("missing blob job = %+v, err=%v; want status=error", job, getErr)
		}

		// Test Run() draining a valid job and exiting cleanly when ctx is cancelled.
		eng := newReadyStubEngine()
		eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{Verdict: model.VerdictSuspect, Reason: model.ReasonMalware}
		}
		p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea5CDR,
			Sandbox:  env.audit,
		})
		res := p.ScanBytes(context.Background(), testTenantA, "run-loop.pdf", bytes.NewReader(makeCleanPDF()))
		if res.Verdict != model.VerdictSuspect {
			t.Fatalf("Verdict = %s, want SUSPECT", res.Verdict)
		}

		runCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			worker.Run(runCtx, testRunPollInterval)
		}()

		deadline := time.Now().Add(testRunWaitTimeout)
		for time.Now().Before(deadline) {
			jobs, err := env.audit.ListSandboxJobs(context.Background(), 10, testTenantA, model.SandboxJobStatusClean)
			if err == nil && len(jobs) == 1 && jobs[0].ScanID == res.ScanID {
				break
			}
			time.Sleep(testWaitPollInterval)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(testCancelWaitTimeout):
			t.Fatal("SandboxWorker.Run did not exit promptly after context cancellation")
		}

		jobs, err := env.audit.ListSandboxJobs(context.Background(), 10, testTenantA, model.SandboxJobStatusClean)
		if err != nil || len(jobs) != 1 || jobs[0].StorageRef == "" {
			t.Fatalf("Run did not clear queued job: jobs=%+v err=%v", jobs, err)
		}

		// Verify audit failure during CLEAN release rolls back PutClean.
		eng2 := newReadyStubEngine()
		eng2.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{Verdict: model.VerdictSuspect, Reason: model.ReasonMalware}
		}
		p2 := scanner.NewPipeline(eng2, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea5CDR,
			Sandbox:  env.audit,
		})
		res2 := p2.ScanBytes(context.Background(), testTenantB, "rollback.pdf", bytes.NewReader(makeCleanPDF()))
		if res2.Verdict != model.VerdictSuspect {
			t.Fatalf("Verdict = %s, want SUSPECT", res2.Verdict)
		}

		auditFailWrap := &sandboxAuditRecordFailWrapper{
			SQLiteAuditStore: env.audit,
			failErr:          errors.New("injected audit write failure"),
		}
		workerFailAudit, err := scanner.NewSandboxWorker(env.objects, auditFailWrap, sbx, scanner.AreaModeArea5CDR, env.tempDir)
		if err != nil {
			t.Fatalf("NewSandboxWorker(auditFailWrap): %v", err)
		}
		processed, err = workerFailAudit.ProcessNext(context.Background())
		if !processed || err == nil {
			t.Fatalf("audit failure ProcessNext = (%v, %v), want (true, error)", processed, err)
		}
		if objs, listErr := env.objects.ListClean(context.Background(), "scans/"+testTenantB+"/"); listErr != nil || len(objs) != 0 {
			t.Fatalf("tenant-beta clean objects after audit rollback = %+v, err=%v; want 0", objs, listErr)
		}
	})
}

type sandboxAuditRecordFailWrapper struct {
	*store.SQLiteAuditStore
	failErr error
}

func (w *sandboxAuditRecordFailWrapper) Record(_ context.Context, _ model.AuditRecord) error {
	return w.failErr
}

func TestSandboxWorkerExtendedFormatsAndSpoofGuard(t *testing.T) {
	env := newTestEnv(t)
	eng := newReadyStubEngine()
	eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
		return engine.EngineReport{
			Verdict:    model.VerdictSuspect,
			Reason:     model.ReasonMalware,
			ThreatRule: "YARA.Review.HoldExtended",
		}
	}

	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		TempDir:  env.tempDir,
		AreaMode: scanner.AreaModeArea5CDR,
		Sandbox:  env.audit,
	})

	cleanTXT := []byte("Sandbox cleared plain text report.\n")
	cleanXML := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<doc><ok>true</ok></doc>\n")
	cleanSVG := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"><rect width=\"16\" height=\"16\"/></svg>")
	cleanXLSX := makeTestXLSX(t, nil)
	cleanDOC := makeTestDOC()
	macroXLSX := makeTestXLSX(t, map[string][]byte{"xl/vbaProject.bin": []byte("vba-macro")})
	scriptSVG := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>")
	xxeXML := []byte("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>")

	pipelineCases := []struct {
		filename       string
		data           []byte
		wantStatus     model.SandboxJobStatus
		wantReason     model.Reason
		wantMIME       string
		wantSafeHeader bool
	}{
		{
			filename:       "notes.txt",
			data:           cleanTXT,
			wantStatus:     model.SandboxJobStatusClean,
			wantMIME:       "text/plain; charset=utf-8",
			wantSafeHeader: true,
		},
		{
			filename:       "config.xml",
			data:           cleanXML,
			wantStatus:     model.SandboxJobStatusClean,
			wantMIME:       "application/xml; charset=utf-8",
			wantSafeHeader: true,
		},
		{
			filename:       "logo.svg",
			data:           cleanSVG,
			wantStatus:     model.SandboxJobStatusClean,
			wantMIME:       "image/svg+xml",
			wantSafeHeader: true,
		},
		{
			filename:   "budget.xlsx",
			data:       cleanXLSX,
			wantStatus: model.SandboxJobStatusClean,
			wantMIME:   "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		},
		{
			filename:   "memo.doc",
			data:       cleanDOC,
			wantStatus: model.SandboxJobStatusClean,
			wantMIME:   "application/msword",
		},
		{
			filename:   "macro.xlsx",
			data:       macroXLSX,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonMacros,
		},
		{
			filename:   "script.svg",
			data:       scriptSVG,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonActiveContent,
		},
		{
			filename:   "xxe.xml",
			data:       xxeXML,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonActiveContent,
		},
	}

	scanToCase := make(map[string]int, len(pipelineCases))
	for i, tc := range pipelineCases {
		res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
		if res.Verdict != model.VerdictSuspect || res.QuarantineRef == "" {
			t.Fatalf("ScanBytes(%s) = %+v, want SUSPECT in quarantine", tc.filename, res)
		}
		scanToCase[res.ScanID] = i
	}

	// Enqueue spoofed-extension and unnamed jobs directly so SandboxWorker exercises
	// ValidateClaimedExtension and unnamed safe-header release on its own release path.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	directCases := []struct {
		jobID          string
		scanID         string
		inputName      string
		fileType       model.FileType
		data           []byte
		wantStatus     model.SandboxJobStatus
		wantReason     model.Reason
		wantMIME       string
		wantSafeHeader bool
	}{
		{
			jobID:      "sbx-spoof-pdf",
			scanID:     "scan-spoof-pdf",
			inputName:  "bad.pdf",
			fileType:   model.FileTypeTXT,
			data:       cleanTXT,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonWrongType,
		},
		{
			jobID:      "sbx-spoof-docx",
			scanID:     "scan-spoof-docx",
			inputName:  "sheet.docx",
			fileType:   model.FileTypeXLSX,
			data:       cleanXLSX,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonWrongType,
		},
		{
			jobID:      "sbx-spoof-html",
			scanID:     "scan-spoof-html",
			inputName:  "graphic.html",
			fileType:   model.FileTypeSVG,
			data:       cleanSVG,
			wantStatus: model.SandboxJobStatusBlocked,
			wantReason: model.ReasonWrongType,
		},
		{
			jobID:          "sbx-unnamed-svg",
			scanID:         "scan-unnamed-svg",
			inputName:      "",
			fileType:       model.FileTypeSVG,
			data:           cleanSVG,
			wantStatus:     model.SandboxJobStatusClean,
			wantMIME:       "image/svg+xml",
			wantSafeHeader: true,
		},
	}

	for _, dc := range directCases {
		qRef, err := env.objects.PutQuarantine(context.Background(), "scans/"+testTenantA+"/"+dc.scanID, dc.data)
		if err != nil {
			t.Fatalf("PutQuarantine(%s): %v", dc.jobID, err)
		}
		if err := env.audit.EnqueueSandboxJob(context.Background(), model.SandboxJob{
			JobID:          dc.jobID,
			ScanID:         dc.scanID,
			Tenant:         testTenantA,
			InputName:      dc.inputName,
			FileType:       dc.fileType,
			QuarantineRef:  qRef,
			OriginalSHA256: sha256Hex(dc.data),
			Status:         model.SandboxJobStatusPending,
			Verdict:        model.VerdictSuspect,
			Reason:         model.ReasonMalware,
			CreatedAt:      now,
			UpdatedAt:      now,
		}); err != nil {
			t.Fatalf("EnqueueSandboxJob(%s): %v", dc.jobID, err)
		}
	}

	sbx := newReadyStubSandbox()
	worker, err := scanner.NewSandboxWorker(env.objects, env.audit, sbx, scanner.AreaModeArea5CDR, env.tempDir)
	if err != nil {
		t.Fatalf("NewSandboxWorker: %v", err)
	}
	for {
		processed, procErr := worker.ProcessNext(context.Background())
		if procErr != nil {
			t.Fatalf("ProcessNext: %v", procErr)
		}
		if !processed {
			break
		}
	}

	allJobs, err := env.audit.ListSandboxJobs(context.Background(), 100, testTenantA, "")
	if err != nil {
		t.Fatalf("ListSandboxJobs: %v", err)
	}
	wantJobCount := len(pipelineCases) + len(directCases)
	if len(allJobs) != wantJobCount {
		t.Fatalf("job count = %d, want %d", len(allJobs), wantJobCount)
	}

	byScanID := make(map[string]model.SandboxJob, len(allJobs))
	for _, j := range allJobs {
		byScanID[j.ScanID] = j
	}

	expectedCleanObjects := 0
	verifyReleasedClean := func(name string, job model.SandboxJob, wantData []byte, wantMIME string, wantSafeHeader bool, wantFilename string) {
		t.Helper()
		expectedCleanObjects++
		if job.Status != model.SandboxJobStatusClean || job.Verdict != model.VerdictClean || job.StorageRef == "" {
			t.Fatalf("%s job = %+v, want clean with StorageRef", name, job)
		}
		rc, meta, openErr := env.objects.OpenClean(context.Background(), job.StorageRef)
		if openErr != nil {
			t.Fatalf("OpenClean(%s): %v", name, openErr)
		}
		got, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil || !bytes.Equal(got, wantData) {
			t.Fatalf("clean payload mismatch for %s: err=%v", name, readErr)
		}
		if meta.ContentType != wantMIME {
			t.Fatalf("%s ContentType = %q, want %q", name, meta.ContentType, wantMIME)
		}
		if wantSafeHeader {
			wantDisp := fmt.Sprintf("attachment; filename=%q", wantFilename)
			if meta.Headers["Content-Disposition"] != wantDisp || meta.Headers["X-Content-Type-Options"] != "nosniff" {
				t.Fatalf("%s Headers = %+v, want attachment (%q) + nosniff", name, meta.Headers, wantDisp)
			}
		}
	}

	for scanID, idx := range scanToCase {
		tc := pipelineCases[idx]
		job, ok := byScanID[scanID]
		if !ok {
			t.Fatalf("missing job for %s (%s)", tc.filename, scanID)
		}
		if tc.wantStatus == model.SandboxJobStatusClean {
			verifyReleasedClean(tc.filename, job, tc.data, tc.wantMIME, tc.wantSafeHeader, tc.filename)
			continue
		}
		if job.Status != tc.wantStatus || job.Reason != tc.wantReason || job.StorageRef != "" || job.DeliveredSHA256 != "" {
			t.Fatalf("%s job = %+v, want (%s, %s) with empty clean refs", tc.filename, job, tc.wantStatus, tc.wantReason)
		}
	}

	for _, dc := range directCases {
		job, ok := byScanID[dc.scanID]
		if !ok {
			t.Fatalf("missing direct job %s", dc.jobID)
		}
		if dc.wantStatus == model.SandboxJobStatusClean {
			verifyReleasedClean(dc.jobID, job, dc.data, dc.wantMIME, dc.wantSafeHeader, "artifact."+string(dc.fileType))
			continue
		}
		if job.Status != dc.wantStatus || job.Reason != dc.wantReason || job.StorageRef != "" || job.DeliveredSHA256 != "" {
			t.Fatalf("%s job = %+v, want (%s, %s) with empty clean refs", dc.jobID, job, dc.wantStatus, dc.wantReason)
		}
	}

	if gotFiles := countFilesRecursive(t, env.cleanDir); gotFiles != expectedCleanObjects*2 {
		t.Fatalf("cleanDir file count = %d, want %d (data + .meta.json per cleared job)", gotFiles, expectedCleanObjects*2)
	}
}
