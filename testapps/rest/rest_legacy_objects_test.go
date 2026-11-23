package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	legacyTenant       = "tenant-rest-legacy"
	apiPathRescan      = "/api/rescan"
	legacyCleanObjects = 1
	missingRescanCount = -1
)

// rescanSummary mirrors the JSON fields of the service's re-scan summary that the
// zero-object check reads.
type rescanSummary struct {
	Scanned   int               `json:"scanned"`
	Clean     int               `json:"clean"`
	LateHits  int               `json:"late_hits"`
	Errors    int               `json:"errors"`
	Incidents []json.RawMessage `json:"incidents"`
}

type storedFile struct {
	data []byte
	info fs.FileInfo
}

// snapshotStore returns every regular file under dir by relative path and fails when the
// store is empty, so an unchanged comparison never passes against an empty store.
func snapshotStore(t *testing.T, dir string) map[string]storedFile {
	t.Helper()
	files := make(map[string]storedFile)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || !d.Type().IsRegular() {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[rel] = storedFile{data: data, info: info}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot store %q: %v", dir, err)
	}
	if len(files) == 0 {
		t.Fatalf("store %q holds no files to compare", dir)
	}
	return files
}

func postRescan(t *testing.T, ctx context.Context, stack *harness.ProcessStack, tenant string) rescanSummary {
	t.Helper()
	body, err := json.Marshal(map[string]string{"tenant": tenant})
	if err != nil {
		t.Fatalf("encode rescan request: %v", err)
	}
	client := &http.Client{Timeout: testRPCTimeout}
	code, _, respBody := doRawRequest(t, ctx, client, stack.APIKey, http.MethodPost, "http://"+stack.HTTPAddr+apiPathRescan, contentTypeJSON, bytes.NewReader(body))
	if code != http.StatusOK {
		t.Fatalf("POST %s status=%d, want 200 (body=%q)", apiPathRescan, code, respBody)
	}
	// Decode over sentinels so omitted or null counts cannot look like zero.
	out := rescanSummary{Scanned: missingRescanCount, Clean: missingRescanCount, LateHits: missingRescanCount, Errors: missingRescanCount}
	if err := json.Unmarshal(respBody, &out); err != nil {
		t.Fatalf("decode POST %s response: %v (body=%q)", apiPathRescan, err, respBody)
	}
	return out
}

func TestRESTLegacyObjectsZeroRetention(t *testing.T) {
	runtimeDir := t.TempDir()
	cfg := harness.ProcessConfig{
		RuntimeDir:        runtimeDir,
		APIKey:            generateRandomToken(t),
		RequireFreshClamd: true,
	}
	retained := startRestartStack(t, cfg)
	dataDir := filepath.Join(runtimeDir, gatewayDataSubdir)
	ctx, cancelRetained := context.WithTimeout(t.Context(), testRPCTimeout)
	defer cancelRetained()

	cleanPath := retained.Fixtures.Clean[wire.FileTypePDF]
	clean := scanFixtureFile(t, ctx, retained.REST, legacyTenant, cleanPath)
	if clean.Verdict != wire.VerdictClean || clean.StorageRef == "" {
		t.Fatalf("retained clean scan = verdict %q storage_ref %q, want CLEAN with storage_ref", clean.Verdict, clean.StorageRef)
	}
	blocked := scanFixtureFile(t, ctx, retained.REST, legacyTenant, retained.Fixtures.Blocked.MacrosDOCX)
	if blocked.Verdict != wire.VerdictBlocked || blocked.QuarantineRef == "" {
		t.Fatalf("retained blocked scan = verdict %q quarantine_ref %q, want BLOCKED with quarantine_ref", blocked.Verdict, blocked.QuarantineRef)
	}
	wantPDF, err := os.ReadFile(cleanPath)
	if err != nil {
		t.Fatalf("read clean fixture: %v", err)
	}
	// Retained mode serves and re-scans the same object; the zero-retention results below
	// differ only because of the mode.
	delivered, _, err := retained.REST.DownloadClean(ctx, clean.StorageRef)
	if err != nil || !bytes.Equal(delivered, wantPDF) {
		t.Fatalf("retained download %q: %d bytes err=%v, want the %d fixture bytes", clean.StorageRef, len(delivered), err, len(wantPDF))
	}
	if got := postRescan(t, ctx, retained, legacyTenant); got.Scanned != legacyCleanObjects || got.Clean != legacyCleanObjects {
		t.Fatalf("retained rescan = %+v, want scanned=clean=%d", got, legacyCleanObjects)
	}
	auditBefore, err := retained.REST.ListScans(ctx, 0, legacyTenant)
	if err != nil {
		t.Fatalf("ListScans before restart: %v", err)
	}
	for _, scan := range []wire.ScanResult{clean, blocked} {
		if scan.ScanID == "" || !slices.ContainsFunc(auditBefore.Scans, func(record wire.AuditRecord) bool {
			return record.ScanID == scan.ScanID && record.Verdict == scan.Verdict &&
				record.StorageRef == scan.StorageRef && record.QuarantineRef == scan.QuarantineRef
		}) {
			t.Fatalf("missing retained audit record for scan %q with verdict %q and its storage references", scan.ScanID, scan.Verdict)
		}
	}
	if err := retained.KillScangate(); err != nil {
		t.Fatalf("KillScangate: %v", err)
	}
	cleanBefore := snapshotStore(t, filepath.Join(dataDir, gatewayCleanSubdir))
	quarantineBefore := snapshotStore(t, filepath.Join(dataDir, gatewayQuarantineSubdir))

	cfg.ClamdSocket = retained.ClamdSocket
	cfg.ZeroRetention = true
	zero := startRestartStack(t, cfg)
	ctx, cancelZero := context.WithTimeout(t.Context(), testRPCTimeout)
	defer cancelZero()

	code, _, body, err := zero.REST.RawGetCleanPath(ctx, clean.StorageRef)
	if err != nil {
		t.Fatalf("RawGetCleanPath(%q): %v", clean.StorageRef, err)
	}
	if code != http.StatusNotFound || bytes.Contains(body, wantPDF) {
		t.Fatalf("zero-retention GET /api/clean/%s status=%d (%d bytes), want 404 without the object", clean.StorageRef, code, len(body))
	}
	if got := postRescan(t, ctx, zero, legacyTenant); got.Scanned != 0 || got.Clean != 0 || got.LateHits != 0 || got.Errors != 0 || len(got.Incidents) != 0 {
		t.Fatalf("zero-retention rescan = %+v, want zero counts and no incidents", got)
	}
	auditAfter, err := zero.REST.ListScans(ctx, 0, legacyTenant)
	if err != nil {
		t.Fatalf("ListScans after restart: %v", err)
	}
	if auditBefore.Count == 0 || !reflect.DeepEqual(auditAfter, auditBefore) {
		t.Fatalf("audit records changed across the zero-retention restart:\nbefore=%+v\nafter=%+v", auditBefore, auditAfter)
	}
	for label, want := range map[string]map[string]storedFile{gatewayCleanSubdir: cleanBefore, gatewayQuarantineSubdir: quarantineBefore} {
		got := snapshotStore(t, filepath.Join(dataDir, label))
		if len(got) != len(want) {
			t.Fatalf("%s store changed in zero-retention mode: before %v, after %v", label, storeNames(want), storeNames(got))
		}
		for name, before := range want {
			after, ok := got[name]
			if !ok || !bytes.Equal(after.data, before.data) || !os.SameFile(after.info, before.info) ||
				after.info.Mode() != before.info.Mode() || !after.info.ModTime().Equal(before.info.ModTime()) {
				t.Fatalf("%s object %q was removed, replaced or modified in zero-retention mode", label, name)
			}
		}
	}
}

func storeNames(files map[string]storedFile) string {
	return strings.Join(slices.Sorted(maps.Keys(files)), ",")
}
