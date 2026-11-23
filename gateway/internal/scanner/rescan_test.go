package scanner_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	rescanPrevSigVersion = "27600"
	rescanNewSigVersion  = "27605"
	boundedErrorTestObjs = 20
	zeroRetentionObjKey  = "scans/" + testTenantA + "/legacy-clean.md"

	rescanOpPutClean       = "PutClean"
	rescanOpPutQuarantine  = "PutQuarantine"
	rescanOpDeleteClean    = "DeleteClean"
	rescanOpOpenClean      = "OpenClean"
	rescanOpOpenQuarantine = "OpenQuarantine"
	rescanOpListClean      = "ListClean"
)

// rescanSpyObjectStore records every object-store call so zero-retention tests
// can prove that no retained object was listed, read, written, moved or deleted.
type rescanSpyObjectStore struct {
	inner *store.LocalObjectStore

	mu    sync.Mutex
	calls map[string]int
}

func newRescanSpyObjectStore(inner *store.LocalObjectStore) *rescanSpyObjectStore {
	return &rescanSpyObjectStore{inner: inner, calls: map[string]int{}}
}

func (s *rescanSpyObjectStore) record(op string) {
	s.mu.Lock()
	s.calls[op]++
	s.mu.Unlock()
}

func (s *rescanSpyObjectStore) snapshot() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.calls))
	for op, n := range s.calls {
		out[op] = n
	}
	return out
}

func (s *rescanSpyObjectStore) PutClean(ctx context.Context, key string, data []byte, meta store.CleanMeta) (string, error) {
	s.record(rescanOpPutClean)
	return s.inner.PutClean(ctx, key, data, meta)
}

func (s *rescanSpyObjectStore) PutQuarantine(ctx context.Context, key string, data []byte) (string, error) {
	s.record(rescanOpPutQuarantine)
	return s.inner.PutQuarantine(ctx, key, data)
}

func (s *rescanSpyObjectStore) DeleteClean(ctx context.Context, key string) error {
	s.record(rescanOpDeleteClean)
	return s.inner.DeleteClean(ctx, key)
}

func (s *rescanSpyObjectStore) OpenClean(ctx context.Context, key string) (io.ReadCloser, store.CleanMeta, error) {
	s.record(rescanOpOpenClean)
	return s.inner.OpenClean(ctx, key)
}

func (s *rescanSpyObjectStore) OpenQuarantine(ctx context.Context, key string) ([]byte, error) {
	s.record(rescanOpOpenQuarantine)
	return s.inner.OpenQuarantine(ctx, key)
}

func (s *rescanSpyObjectStore) ListClean(ctx context.Context, prefix string) ([]model.CleanObjectInfo, error) {
	s.record(rescanOpListClean)
	return s.inner.ListClean(ctx, prefix)
}

// snapshotStoreFiles maps every regular file under dir (relative path) to its bytes.
func snapshotStoreFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %q: %v", dir, err)
	}
	return files
}

// seedZeroRetentionLegacyObject stores one harmless clean object (and its metadata
// sidecar) directly in the clean store, as a retained run would have left it.
func seedZeroRetentionLegacyObject(t *testing.T, env *testEnv) {
	t.Helper()
	data := []byte("# Legacy retained document\n\nStored before zero retention was enabled.\n")
	meta := store.CleanMeta{
		ContentType: "text/markdown; charset=utf-8",
		Filename:    "legacy-clean.md",
		SHA256:      sha256Hex(data),
	}
	if _, err := env.objects.PutClean(context.Background(), zeroRetentionObjKey, data, meta); err != nil {
		t.Fatalf("PutClean(%s): %v", zeroRetentionObjKey, err)
	}
}

func newRescanTestPipeline(eng *stubEngine, env *testEnv, objects store.ObjectStore, zeroRetention bool) *scanner.Pipeline {
	return scanner.NewPipeline(eng, env.audit, objects, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		ZeroRetention: zeroRetention,
	})
}

type rescanTestObjectStore struct {
	inner             *store.LocalObjectStore
	failPutQuarantine bool
	failDeleteClean   bool

	mu          sync.Mutex
	deleteCalls int
}

func (s *rescanTestObjectStore) PutClean(ctx context.Context, key string, data []byte, meta store.CleanMeta) (string, error) {
	return s.inner.PutClean(ctx, key, data, meta)
}

func (s *rescanTestObjectStore) PutQuarantine(ctx context.Context, key string, data []byte) (string, error) {
	if s.failPutQuarantine {
		return "", errors.New("injected quarantine write failure")
	}
	return s.inner.PutQuarantine(ctx, key, data)
}

func (s *rescanTestObjectStore) DeleteClean(ctx context.Context, key string) error {
	s.mu.Lock()
	s.deleteCalls++
	s.mu.Unlock()
	if s.failDeleteClean {
		return errors.New("injected clean delete failure")
	}
	return s.inner.DeleteClean(ctx, key)
}

func (s *rescanTestObjectStore) OpenClean(ctx context.Context, key string) (io.ReadCloser, store.CleanMeta, error) {
	return s.inner.OpenClean(ctx, key)
}

func (s *rescanTestObjectStore) ListClean(ctx context.Context, prefix string) ([]model.CleanObjectInfo, error) {
	return s.inner.ListClean(ctx, prefix)
}

type rescanTestAuditStore struct {
	inner              *store.SQLiteAuditStore
	failRecordAudit    bool
	failRecordIncident bool
	failGetRescanState bool
}

func (s *rescanTestAuditStore) Record(ctx context.Context, rec model.AuditRecord) error {
	if s.failRecordAudit {
		return errors.New("injected audit record failure")
	}
	return s.inner.Record(ctx, rec)
}

func (s *rescanTestAuditStore) ListRecent(ctx context.Context, limit int, tenant string) ([]model.AuditRecord, error) {
	return s.inner.ListRecent(ctx, limit, tenant)
}

func (s *rescanTestAuditStore) Close() error {
	return s.inner.Close()
}

func (s *rescanTestAuditStore) RecordIncident(ctx context.Context, inc model.IncidentRecord) error {
	if s.failRecordIncident {
		return errors.New("injected incident record failure")
	}
	return s.inner.RecordIncident(ctx, inc)
}

func (s *rescanTestAuditStore) ListIncidents(ctx context.Context, limit int, tenant string) ([]model.IncidentRecord, error) {
	return s.inner.ListIncidents(ctx, limit, tenant)
}

func (s *rescanTestAuditStore) GetRescanState(ctx context.Context, key string) (string, error) {
	if s.failGetRescanState {
		return "", errors.New("injected rescan state read failure")
	}
	return s.inner.GetRescanState(ctx, key)
}

func (s *rescanTestAuditStore) SetRescanState(ctx context.Context, key, value string) error {
	return s.inner.SetRescanState(ctx, key, value)
}

func TestPipelineRescanCleanLateHitQuarantines(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	eng := newReadyStubEngine()
	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	if err := env.audit.SetRescanState(ctx, "last_sig_version", rescanPrevSigVersion); err != nil {
		t.Fatalf("SetRescanState: %v", err)
	}

	mdMalware := []byte("# LATE_MALWARE_MARKER\n\nPreviously clean markdown document.\n")
	mdBlocked := []byte("# LATE_BLOCKED_MARKER\n\nPreviously clean markdown document.\n")
	mdSuspect := []byte("# LATE_SUSPECT_MARKER\n\nPreviously clean markdown document.\n")
	pdfClean := makeCleanPDF()

	alphaMalware := p.ScanBytes(ctx, testTenantA, "alpha-malware.md", bytes.NewReader(mdMalware))
	alphaBlocked := p.ScanBytes(ctx, testTenantA, "alpha-blocked.md", bytes.NewReader(mdBlocked))
	alphaSuspect := p.ScanBytes(ctx, testTenantA, "alpha-suspect.md", bytes.NewReader(mdSuspect))
	alphaClean := p.ScanBytes(ctx, testTenantA, "alpha-clean.pdf", bytes.NewReader(pdfClean))
	betaMalware := p.ScanBytes(ctx, testTenantB, "beta-malware.md", bytes.NewReader(mdMalware))

	for _, res := range []model.ScanResult{alphaMalware, alphaBlocked, alphaSuspect, alphaClean, betaMalware} {
		if res.Verdict != model.VerdictClean || res.StorageRef == "" {
			t.Fatalf("initial ScanBytes(%s) = %+v, want CLEAN with StorageRef", res.InputName, res)
		}
	}

	// Simulate signature update to 27605 flagging three stored clean artifacts.
	eng.mu.Lock()
	eng.statusInfo.SigVersion = rescanNewSigVersion
	eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		switch {
		case bytes.Contains(payload, []byte("LATE_MALWARE_MARKER")):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Sig.Late.Malware",
				Detail:     "late malware signature match",
			}
		case bytes.Contains(payload, []byte("LATE_BLOCKED_MARKER")):
			return engine.EngineReport{
				Verdict:    model.VerdictBlocked,
				Reason:     model.ReasonActiveContent,
				ThreatRule: "Rule.Late.Active",
				Detail:     "late active-content match",
			}
		case bytes.Contains(payload, []byte("LATE_SUSPECT_MARKER")):
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: "Suspect.Late.Heuristic",
				Detail:     "late suspect heuristic match",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}
	eng.mu.Unlock()

	summary, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("RescanClean(%s) failed: %v", testTenantA, err)
	}
	if summary.RescanID == "" || summary.Timestamp == "" {
		t.Fatalf("summary missing ID or timestamp: %+v", summary)
	}
	if summary.Scanned != 4 || summary.Clean != 1 || summary.LateHits != 3 || summary.Errors != 0 {
		t.Fatalf("unexpected RescanSummary counts: %+v, want Scanned=4 Clean=1 LateHits=3 Errors=0", summary)
	}
	if len(summary.SigVersions) != 1 || summary.SigVersions[0] != rescanNewSigVersion {
		t.Fatalf("summary.SigVersions = %v, want [%s]", summary.SigVersions, rescanNewSigVersion)
	}
	if len(summary.Incidents) != 3 {
		t.Fatalf("len(summary.Incidents) = %d, want 3", len(summary.Incidents))
	}

	// All 3 late hits in tenant-alpha must be removed from clean storage and decryptable in quarantine.
	expectedByRef := map[string]struct {
		payload []byte
		verdict model.Verdict
		reason  model.Reason
		rule    string
	}{
		alphaMalware.StorageRef: {payload: mdMalware, verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Sig.Late.Malware"},
		alphaBlocked.StorageRef: {payload: mdBlocked, verdict: model.VerdictBlocked, reason: model.ReasonActiveContent, rule: "Rule.Late.Active"},
		alphaSuspect.StorageRef: {payload: mdSuspect, verdict: model.VerdictSuspect, reason: model.ReasonMalware, rule: "Suspect.Late.Heuristic"},
	}

	seenRefs := make(map[string]bool)
	for _, inc := range summary.Incidents {
		exp, ok := expectedByRef[inc.StorageRef]
		if !ok {
			t.Fatalf("unexpected incident StorageRef %q", inc.StorageRef)
		}
		seenRefs[inc.StorageRef] = true
		if inc.Tenant != testTenantA {
			t.Errorf("incident Tenant = %q, want %q", inc.Tenant, testTenantA)
		}
		if inc.PrevSigVersion != rescanPrevSigVersion || inc.NewSigVersion != rescanNewSigVersion {
			t.Errorf("incident sig versions = (%q, %q), want (%q, %q)", inc.PrevSigVersion, inc.NewSigVersion, rescanPrevSigVersion, rescanNewSigVersion)
		}
		if inc.Verdict != exp.verdict || inc.Reason != exp.reason || inc.ThreatRule != exp.rule {
			t.Errorf("incident classification = (%s, %s, %s), want (%s, %s, %s)", inc.Verdict, inc.Reason, inc.ThreatRule, exp.verdict, exp.reason, exp.rule)
		}
		if inc.OriginalSHA256 != sha256Hex(exp.payload) {
			t.Errorf("incident SHA256 = %q, want %q", inc.OriginalSHA256, sha256Hex(exp.payload))
		}
		if rc, _, err := env.objects.OpenClean(ctx, inc.StorageRef); !errors.Is(err, os.ErrNotExist) {
			if rc != nil {
				_ = rc.Close()
			}
			t.Errorf("OpenClean(%q) after rescan quarantine = %v, want os.ErrNotExist", inc.StorageRef, err)
		}
		qBytes, err := env.objects.OpenQuarantine(ctx, inc.QuarantineRef)
		if err != nil {
			t.Fatalf("OpenQuarantine(%q) failed: %v", inc.QuarantineRef, err)
		}
		if !bytes.Equal(qBytes, exp.payload) {
			t.Errorf("quarantined bytes mismatch for %q", inc.StorageRef)
		}
	}
	if len(seenRefs) != 3 {
		t.Fatalf("expected 3 unique quarantined refs, got %d", len(seenRefs))
	}

	// Clean sibling in tenant-alpha and unscoped tenant-beta object must remain readable in clean storage.
	for _, keepRef := range []string{alphaClean.StorageRef, betaMalware.StorageRef} {
		rc, _, err := env.objects.OpenClean(ctx, keepRef)
		if err != nil {
			t.Fatalf("OpenClean(%q) failed: %v", keepRef, err)
		}
		_ = rc.Close()
	}

	persistedIncidents, err := env.audit.ListIncidents(ctx, 10, testTenantA)
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	if len(persistedIncidents) != 3 {
		t.Fatalf("persisted incidents = %d, want 3", len(persistedIncidents))
	}

	audits, err := env.audit.ListRecent(ctx, 20, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	// 4 initial clean scans + 3 rescan late-hit audit entries.
	if len(audits) != 7 {
		t.Fatalf("audit count for %s = %d, want 7", testTenantA, len(audits))
	}
	lateAuditMatches := 0
	for _, a := range audits {
		if a.QuarantineRef != "" && a.StorageRef == "" && a.DeliveredSHA256 == "" && strings.HasPrefix(a.Detail, "rescan late hit for ") {
			lateAuditMatches++
		}
	}
	if lateAuditMatches != 3 {
		t.Fatalf("rescan late-hit audit records = %d, want 3", lateAuditMatches)
	}

	// Prefix-scoped rescan targets tenant-beta's object cleanly.
	betaSummary, err := p.RescanClean(ctx, scanner.RescanOptions{Prefix: "scans/" + testTenantB + "/"})
	if err != nil {
		t.Fatalf("RescanClean(prefix=%s) failed: %v", testTenantB, err)
	}
	if betaSummary.Scanned != 1 || betaSummary.LateHits != 1 || betaSummary.Clean != 0 || betaSummary.Errors != 0 {
		t.Fatalf("betaSummary = %+v, want Scanned=1 LateHits=1 Clean=0 Errors=0", betaSummary)
	}
	if rc, _, err := env.objects.OpenClean(ctx, betaMalware.StorageRef); !errors.Is(err, os.ErrNotExist) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("beta object still in clean storage after prefix rescan: err=%v", err)
	}
}

func TestPipelineRescanCleanFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("stale_and_unreachable_scanner", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			StagingRoot: env.stagingRoot,
			TempDir:     env.tempDir,
		})

		cleanDoc := makeCleanPDF()
		res := p.ScanBytes(ctx, testTenantA, "doc.pdf", bytes.NewReader(cleanDoc))
		if res.Verdict != model.VerdictClean {
			t.Fatalf("initial ScanBytes = %+v, want CLEAN", res)
		}

		// >7d expired signatures must fail closed before scanning.
		eng.mu.Lock()
		eng.statusInfo.SigAge = engine.FreshnessExpiryAge + time.Hour
		eng.statusInfo.Detail = "signatures 8d old"
		eng.mu.Unlock()
		beforeCalls := eng.scanCalls.Load()

		_, err := p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || !strings.Contains(err.Error(), string(model.ReasonStaleSignatures)) {
			t.Fatalf("stale RescanClean error = %v, want %q", err, model.ReasonStaleSignatures)
		}
		if eng.scanCalls.Load() != beforeCalls {
			t.Fatalf("stale RescanClean invoked ScanStream despite expired signatures")
		}

		// Unreachable scanner must also fail closed.
		eng.mu.Lock()
		eng.statusInfo.Ready = false
		eng.statusInfo.SigAge = time.Hour
		eng.statusInfo.FreshnessLevel = engine.FreshnessUnreachable
		eng.statusInfo.Detail = "clamd socket down"
		eng.mu.Unlock()

		_, err = p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || !strings.Contains(err.Error(), string(model.ReasonScannerError)) {
			t.Fatalf("unreachable RescanClean error = %v, want %q", err, model.ReasonScannerError)
		}
		if eng.scanCalls.Load() != beforeCalls {
			t.Fatalf("unreachable RescanClean invoked ScanStream")
		}

		rc, _, err := env.objects.OpenClean(ctx, res.StorageRef)
		if err != nil {
			t.Fatalf("clean object lost on scanner not-ready: %v", err)
		}
		_ = rc.Close()
	})

	t.Run("quarantine_incident_audit_and_delete_failures_preserve_clean", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		objWrap := &rescanTestObjectStore{inner: env.objects}
		auditWrap := &rescanTestAuditStore{inner: env.audit}
		p := scanner.NewPipeline(eng, auditWrap, objWrap, scanner.Config{
			StagingRoot: env.stagingRoot,
			TempDir:     env.tempDir,
		})

		doc := makeCleanPDF()
		res := p.ScanBytes(ctx, testTenantA, "fail-closed.pdf", bytes.NewReader(doc))
		if res.Verdict != model.VerdictClean {
			t.Fatalf("initial ScanBytes = %+v, want CLEAN", res)
		}

		eng.mu.Lock()
		eng.statusInfo.SigVersion = rescanNewSigVersion
		eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Sig.FailClosed.Test",
				Detail:     "late hit during failure test",
			}
		}
		eng.mu.Unlock()

		assertCleanPreserved := func(stage string) {
			t.Helper()
			rc, _, err := env.objects.OpenClean(ctx, res.StorageRef)
			if err != nil {
				t.Fatalf("%s: clean object must be preserved, OpenClean err=%v", stage, err)
			}
			_ = rc.Close()
		}

		// 1. Quarantine write failure must stop before incident/audit/delete.
		objWrap.failPutQuarantine = true
		sum, err := p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || sum.Errors != 1 || sum.LateHits != 0 {
			t.Fatalf("quarantine failure: sum=%+v err=%v", sum, err)
		}
		assertCleanPreserved("quarantine_fail")
		objWrap.failPutQuarantine = false

		// 2. Incident write failure must preserve clean object (DeleteClean not called).
		auditWrap.failRecordIncident = true
		sum, err = p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || sum.Errors != 1 || sum.LateHits != 0 {
			t.Fatalf("incident failure: sum=%+v err=%v", sum, err)
		}
		assertCleanPreserved("incident_fail")
		auditWrap.failRecordIncident = false

		// 3. Audit write failure must preserve clean object (DeleteClean not called).
		auditWrap.failRecordAudit = true
		sum, err = p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || sum.Errors != 1 || sum.LateHits != 0 {
			t.Fatalf("audit failure: sum=%+v err=%v", sum, err)
		}
		assertCleanPreserved("audit_fail")
		auditWrap.failRecordAudit = false

		objWrap.mu.Lock()
		delCallsBeforeDeleteErr := objWrap.deleteCalls
		objWrap.mu.Unlock()
		if delCallsBeforeDeleteErr != 0 {
			t.Fatalf("DeleteClean called %d times before quarantine/incident/audit all succeeded", delCallsBeforeDeleteErr)
		}

		// 4. Clean delete failure must still surface an error instead of silently claiming success.
		objWrap.failDeleteClean = true
		sum, err = p.RescanClean(ctx, scanner.RescanOptions{})
		if err == nil || sum.Errors != 1 || sum.LateHits != 0 {
			t.Fatalf("delete failure: sum=%+v err=%v", sum, err)
		}
		assertCleanPreserved("delete_fail")
		objWrap.failDeleteClean = false

		// False-pass discriminator: clearing all injected failures completes the rescan cleanly.
		sum, err = p.RescanClean(ctx, scanner.RescanOptions{})
		if err != nil {
			t.Fatalf("recovery RescanClean failed: %v", err)
		}
		if sum.Scanned != 1 || sum.LateHits != 1 || sum.Errors != 0 {
			t.Fatalf("recovery summary = %+v, want Scanned=1 LateHits=1 Errors=0", sum)
		}
		if rc, _, err := env.objects.OpenClean(ctx, res.StorageRef); !errors.Is(err, os.ErrNotExist) {
			if rc != nil {
				_ = rc.Close()
			}
			t.Fatalf("clean object still present after recovery rescan: err=%v", err)
		}
	})

	t.Run("bounded_error_aggregation_and_validation", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			StagingRoot: env.stagingRoot,
			TempDir:     env.tempDir,
		})

		for i := 0; i < boundedErrorTestObjs; i++ {
			key := fmt.Sprintf("scans/%s/err-%02d", testTenantA, i)
			data := []byte("clean-bytes-that-fail-rescan")
			meta := store.CleanMeta{
				ContentType: "text/markdown; charset=utf-8",
				Filename:    fmt.Sprintf("doc-%02d.md", i),
				SHA256:      sha256Hex(data),
			}
			if _, err := env.objects.PutClean(ctx, key, data, meta); err != nil {
				t.Fatalf("PutClean(%s): %v", key, err)
			}
		}

		eng.mu.Lock()
		eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{
				Verdict: model.VerdictError,
				Reason:  model.ReasonScannerError,
				Detail:  "injected engine failure",
			}
		}
		eng.mu.Unlock()

		sum, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
		if err == nil {
			t.Fatal("expected bounded aggregation error, got nil")
		}
		if sum.Scanned != boundedErrorTestObjs || sum.Errors != boundedErrorTestObjs || sum.Clean != 0 || sum.LateHits != 0 {
			t.Fatalf("bounded error summary = %+v, want Scanned=%d Errors=%d", sum, boundedErrorTestObjs, boundedErrorTestObjs)
		}
		if !strings.Contains(err.Error(), "20 error(s)") || !strings.Contains(err.Error(), "4 more rescan errors") {
			t.Fatalf("bounded error message = %q, want 20 error(s) and bounded overflow suffix", err.Error())
		}

		if _, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: "   "}); err == nil {
			t.Error("RescanClean accepted whitespace-only tenant filter")
		}
		if _, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: "../escape"}); err == nil {
			t.Error("RescanClean accepted traversal tenant filter")
		}
		var nilPipeline *scanner.Pipeline
		if _, err := nilPipeline.RescanClean(ctx, scanner.RescanOptions{}); err == nil {
			t.Error("nil Pipeline.RescanClean succeeded, want error")
		}
	})
}

func TestRescanCleanDualEngineLateHit(t *testing.T) {
	const (
		engine2Name       = "engine2"
		engine2Version    = "2.5.0"
		engine2PrevSig    = "20261116.1"
		engine2NewSig     = "20261117.2"
		engine2LateRule   = "ZeroDay.E2.LateHit"
		latePayloadMarker = "E2_LATE_HIT_PAYLOAD"
	)

	ctx := context.Background()
	env := newTestEnv(t)
	clamdStub := newNamedStubEngine(engine.DefaultEngineName, testEngineVersion, rescanPrevSigVersion)
	engine2Stub := newNamedStubEngine(engine2Name, engine2Version, engine2PrevSig)
	multi, err := engine.NewMultiEngine(clamdStub, engine2Stub)
	if err != nil {
		t.Fatalf("NewMultiEngine: %v", err)
	}
	p := scanner.NewPipeline(multi, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	if err := env.audit.SetRescanState(ctx, "last_sig_version", rescanPrevSigVersion); err != nil {
		t.Fatalf("SetRescanState: %v", err)
	}

	hitDoc := []byte("# " + latePayloadMarker + "\n\nPreviously clean doc.\n")
	cleanDoc := makeCleanPDF()

	hitRes := p.ScanBytes(ctx, testTenantA, "e2-late.md", bytes.NewReader(hitDoc))
	cleanRes := p.ScanBytes(ctx, testTenantA, "still-clean.pdf", bytes.NewReader(cleanDoc))
	for _, res := range []model.ScanResult{hitRes, cleanRes} {
		if res.Verdict != model.VerdictClean || res.StorageRef == "" {
			t.Fatalf("initial ScanBytes(%s) = %+v, want CLEAN with StorageRef", res.InputName, res)
		}
	}

	// Engine 2 updates signatures (overlapping clamd's sig + new Engine 2 sig) and catches hitDoc
	// while clamd still reports CLEAN.
	engine2Stub.mu.Lock()
	engine2Stub.statusInfo.SigVersion = rescanPrevSigVersion + ", " + engine2NewSig
	engine2Stub.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		if bytes.Contains(payload, []byte(latePayloadMarker)) {
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: engine2LateRule,
				Detail:     "engine2 late hit on updated signatures",
			}
		}
		return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
	}
	engine2Stub.mu.Unlock()

	summary, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("RescanClean dual-engine failed: %v", err)
	}
	if summary.Scanned != 2 || summary.Clean != 1 || summary.LateHits != 1 || summary.Errors != 0 {
		t.Fatalf("summary counts = %+v, want Scanned=2 Clean=1 LateHits=1 Errors=0", summary)
	}
	wantSigs := []string{rescanPrevSigVersion, engine2NewSig}
	if !reflect.DeepEqual(summary.SigVersions, wantSigs) {
		t.Fatalf("summary.SigVersions = %+v, want %+v", summary.SigVersions, wantSigs)
	}
	if len(summary.Incidents) != 1 {
		t.Fatalf("len(summary.Incidents) = %d, want 1", len(summary.Incidents))
	}

	inc := summary.Incidents[0]
	if inc.StorageRef != hitRes.StorageRef || inc.Verdict != model.VerdictInfected || inc.ThreatRule != engine2LateRule {
		t.Fatalf("incident = %+v, want StorageRef=%q INFECTED/%s", inc, hitRes.StorageRef, engine2LateRule)
	}
	if inc.NewSigVersion != rescanPrevSigVersion+", "+engine2NewSig {
		t.Fatalf("incident.NewSigVersion = %q, want %q", inc.NewSigVersion, rescanPrevSigVersion+", "+engine2NewSig)
	}

	// Clean copy deleted; quarantine holds original payload.
	if rc, _, err := env.objects.OpenClean(ctx, hitRes.StorageRef); !errors.Is(err, os.ErrNotExist) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("OpenClean(%q) after dual rescan = %v, want os.ErrNotExist", hitRes.StorageRef, err)
	}
	qBytes, err := env.objects.OpenQuarantine(ctx, inc.QuarantineRef)
	if err != nil || !bytes.Equal(qBytes, hitDoc) {
		t.Fatalf("OpenQuarantine(%q) mismatch: err=%v", inc.QuarantineRef, err)
	}

	// Clean sibling remains readable.
	rc, _, err := env.objects.OpenClean(ctx, cleanRes.StorageRef)
	if err != nil {
		t.Fatalf("OpenClean(%q) clean sibling failed: %v", cleanRes.StorageRef, err)
	}
	_ = rc.Close()

	// Verify late-hit audit record includes both engines' verdicts and deduplicated signatures.
	audits, err := env.audit.ListRecent(ctx, 10, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	var lateAudit *model.AuditRecord
	for i := range audits {
		if audits[i].QuarantineRef == inc.QuarantineRef {
			lateAudit = &audits[i]
			break
		}
	}
	if lateAudit == nil {
		t.Fatalf("missing late-hit audit record for QuarantineRef=%q", inc.QuarantineRef)
	}
	wantEngines := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: engine2Name, Version: engine2Version, Verdict: model.VerdictInfected},
	}
	if !reflect.DeepEqual(lateAudit.EngineVersions, wantEngines) {
		t.Fatalf("late-hit audit EngineVersions = %+v, want %+v", lateAudit.EngineVersions, wantEngines)
	}
	if !reflect.DeepEqual(lateAudit.SignatureVersions, wantSigs) {
		t.Fatalf("late-hit audit SignatureVersions = %+v, want %+v", lateAudit.SignatureVersions, wantSigs)
	}

	// Sub-engine >7d expiry during subsequent RescanClean fails closed before scanning cleanRes.
	engine2Stub.mu.Lock()
	engine2Stub.statusInfo.SigAge = engine.FreshnessExpiryAge + time.Hour
	engine2Stub.mu.Unlock()
	beforeCalls := engine2Stub.scanCalls.Load()
	if _, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA}); err == nil || !strings.Contains(err.Error(), string(model.ReasonStaleSignatures)) {
		t.Fatalf("expired sub-engine RescanClean error = %v, want %q", err, model.ReasonStaleSignatures)
	}
	if engine2Stub.scanCalls.Load() != beforeCalls {
		t.Fatalf("expired sub-engine RescanClean invoked ScanStream")
	}
}

func TestRescanCleanZeroRetentionNoObjectWork(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	seedZeroRetentionLegacyObject(t, env)
	if _, err := env.objects.PutQuarantine(ctx, "legacy-quarantined.md", []byte("previously quarantined fixture")); err != nil {
		t.Fatalf("seed quarantine store: %v", err)
	}
	cleanBefore := snapshotStoreFiles(t, env.cleanDir)
	quarantineBefore := snapshotStoreFiles(t, env.quarantineDir)
	if len(quarantineBefore) == 0 {
		t.Fatal("seeded object missing from quarantine store snapshot")
	}
	if _, ok := cleanBefore[zeroRetentionObjKey]; !ok {
		t.Fatalf("seeded object %q missing from clean store snapshot %v", zeroRetentionObjKey, cleanBefore)
	}
	if _, ok := cleanBefore[zeroRetentionObjKey+".meta.json"]; !ok {
		t.Fatalf("seeded metadata for %q missing from clean store snapshot", zeroRetentionObjKey)
	}

	// The engine flags every payload, so any object read would surface as a late hit.
	eng := newReadyStubEngine()
	eng.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
		return engine.EngineReport{
			Verdict:    model.VerdictInfected,
			Reason:     model.ReasonMalware,
			ThreatRule: "Sig.ZeroRetention.LateHit",
			Detail:     "late hit that zero retention must never reach",
		}
	}
	spy := newRescanSpyObjectStore(env.objects)
	p := newRescanTestPipeline(eng, env, spy, true)

	summary, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("zero-retention RescanClean failed: %v", err)
	}
	if summary.RescanID == "" || summary.Timestamp == "" || summary.Tenant != testTenantA {
		t.Fatalf("summary identity = %+v, want RescanID, Timestamp and Tenant=%q", summary, testTenantA)
	}
	if summary.Scanned != 0 || summary.Clean != 0 || summary.LateHits != 0 || summary.Errors != 0 {
		t.Fatalf("summary counts = %+v, want all zero", summary)
	}
	if summary.Incidents == nil || len(summary.Incidents) != 0 {
		t.Fatalf("summary.Incidents = %#v, want empty non-nil slice", summary.Incidents)
	}
	if !reflect.DeepEqual(summary.SigVersions, []string{testSigVersion}) {
		t.Fatalf("summary.SigVersions = %v, want [%s] from status", summary.SigVersions, testSigVersion)
	}
	if calls := spy.snapshot(); len(calls) != 0 {
		t.Fatalf("zero-retention RescanClean made object-store calls %v, want none", calls)
	}
	if n := eng.scanCalls.Load(); n != 0 {
		t.Fatalf("zero-retention RescanClean invoked ScanStream %d times, want 0", n)
	}
	if !reflect.DeepEqual(snapshotStoreFiles(t, env.cleanDir), cleanBefore) {
		t.Fatal("clean store object or metadata changed during zero-retention RescanClean")
	}
	if !reflect.DeepEqual(snapshotStoreFiles(t, env.quarantineDir), quarantineBefore) {
		t.Fatal("quarantine store changed during zero-retention RescanClean")
	}
	incidents, err := env.audit.ListIncidents(ctx, 10, "")
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	if len(incidents) != 0 {
		t.Fatalf("persisted incidents = %d, want 0", len(incidents))
	}

	// False-pass discriminator: the same spy, store and engine under a retained
	// pipeline do list, open, quarantine and delete the object, so the spy sees real work.
	retained := newRescanTestPipeline(eng, env, spy, false)
	retainedSummary, err := retained.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("retained RescanClean failed: %v", err)
	}
	if retainedSummary.Scanned != 1 || retainedSummary.LateHits != 1 {
		t.Fatalf("retained summary = %+v, want Scanned=1 LateHits=1", retainedSummary)
	}
	calls := spy.snapshot()
	for _, op := range []string{rescanOpListClean, rescanOpOpenClean, rescanOpPutQuarantine, rescanOpDeleteClean} {
		if calls[op] == 0 {
			t.Fatalf("retained RescanClean spy calls = %v, want %s recorded", calls, op)
		}
	}
}

func TestRescanCleanZeroRetentionKeepsValidation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	seedZeroRetentionLegacyObject(t, env)
	cleanBefore := snapshotStoreFiles(t, env.cleanDir)
	eng := newReadyStubEngine()
	spy := newRescanSpyObjectStore(env.objects)
	p := newRescanTestPipeline(eng, env, spy, true)

	// Ready scanner and valid stored state: only the tenant filter is wrong.
	for _, tc := range []struct {
		tenant  string
		wantErr string
	}{
		{tenant: "   ", wantErr: "tenant filter must not be whitespace-only"},
		{tenant: "../escape", wantErr: "invalid tenant filter"},
	} {
		if _, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: tc.tenant}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("zero-retention RescanClean(tenant=%q) error = %v, want %q", tc.tenant, err, tc.wantErr)
		}
	}

	// Valid tenant on a scanner that is not ready: only readiness is wrong.
	eng.mu.Lock()
	eng.statusInfo.Ready = false
	eng.statusInfo.FreshnessLevel = engine.FreshnessUnreachable
	eng.statusInfo.Detail = "clamd socket down"
	eng.mu.Unlock()
	_, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err == nil || !strings.Contains(err.Error(), "scanner not ready") || !strings.Contains(err.Error(), string(model.ReasonScannerError)) {
		t.Fatalf("zero-retention not-ready RescanClean error = %v, want scanner not ready (%s)", err, model.ReasonScannerError)
	}

	// Discriminator: the same valid tenant on a ready scanner succeeds with a zero-object summary.
	eng.mu.Lock()
	eng.statusInfo.Ready = true
	eng.statusInfo.FreshnessLevel = engine.FreshnessOK
	eng.statusInfo.Detail = "clamd signatures fresh"
	eng.mu.Unlock()
	summary, err := p.RescanClean(ctx, scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("zero-retention ready RescanClean failed: %v", err)
	}
	if summary.Scanned != 0 || summary.Errors != 0 || len(summary.Incidents) != 0 {
		t.Fatalf("zero-retention ready summary = %+v, want zero objects", summary)
	}

	if calls := spy.snapshot(); len(calls) != 0 {
		t.Fatalf("zero-retention RescanClean made object-store calls %v, want none", calls)
	}
	if !reflect.DeepEqual(snapshotStoreFiles(t, env.cleanDir), cleanBefore) {
		t.Fatal("clean store changed during zero-retention validation checks")
	}
}
