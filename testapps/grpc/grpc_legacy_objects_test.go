package grpc_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	legacyTenant          = "tenant-grpc-legacy"
	grpcMethodRescanClean = "/" + wire.GRPCServiceName + "/RescanClean"
	legacyCleanObjects    = 1
	legacyStartupTimeout  = 120 * time.Second
	missingRescanCount    = -1
)

// rescanRequest and rescanSummary mirror the JSON fields of the service's RescanClean
// request and summary that the zero-object check uses.
type rescanRequest struct {
	Tenant string `json:"tenant,omitempty"`
}

type rescanSummary struct {
	Scanned   int               `json:"scanned"`
	Clean     int               `json:"clean"`
	LateHits  int               `json:"late_hits"`
	Errors    int               `json:"errors"`
	Incidents []json.RawMessage `json:"incidents"`
}

func startLegacyStack(t *testing.T, cfg harness.ProcessConfig) *harness.ProcessStack {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), legacyStartupTimeout)
	defer cancel()
	stack, err := harness.StartProcess(ctx, cfg)
	if err != nil {
		t.Fatalf("start process stack on %q: %v", cfg.RuntimeDir, err)
	}
	// Cleanups run in reverse, so a restarted stack closes before the stack that owns clamd.
	t.Cleanup(func() {
		if err := stack.Close(); err != nil {
			t.Errorf("close process stack on %q: %v", cfg.RuntimeDir, err)
		}
	})
	return stack
}

// snapshotFiles returns every regular file under dir by relative path and fails when the
// store is empty, so a byte-identical comparison never passes against an empty store.
func snapshotFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || !d.Type().IsRegular() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[rel] = data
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

func rescanCleanGRPC(t *testing.T, ctx context.Context, stack *harness.ProcessStack, tenant string) rescanSummary {
	t.Helper()
	conn, err := grpc.NewClient(stack.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial grpc %q: %v", stack.GRPCAddr, err)
	}
	defer func() { _ = conn.Close() }()
	// Decode over sentinels so omitted or null counts cannot look like zero.
	out := rescanSummary{Scanned: missingRescanCount, Clean: missingRescanCount, LateHits: missingRescanCount, Errors: missingRescanCount}
	err = conn.Invoke(wire.WithBearerToken(ctx, stack.APIKey), grpcMethodRescanClean, &rescanRequest{Tenant: tenant}, &out, grpc.CallContentSubtype(wire.JSONCodecName))
	if err != nil {
		t.Fatalf("invoke %s: %v", grpcMethodRescanClean, err)
	}
	return out
}

func TestGRPCLegacyObjectsZeroRetention(t *testing.T) {
	runtimeDir := t.TempDir()
	cfg := harness.ProcessConfig{
		RuntimeDir:        runtimeDir,
		APIKey:            generateRandomToken(t),
		RequireFreshClamd: true,
	}
	retained := startLegacyStack(t, cfg)
	dataDir := filepath.Join(runtimeDir, gatewayDataSubdir)
	ctx, cancelRetained := context.WithTimeout(t.Context(), testRPCTimeout)
	defer cancelRetained()
	authCtx := wire.WithBearerToken(ctx, cfg.APIKey)

	cleanPath := retained.Fixtures.Clean[wire.FileTypePDF]
	clean := scanGRPCFile(t, authCtx, retained.GRPC, legacyTenant, cleanPath, multiChunkSize)
	if clean.Verdict != wire.VerdictClean || clean.StorageRef == "" {
		t.Fatalf("retained clean scan = verdict %q storage_ref %q, want CLEAN with storage_ref", clean.Verdict, clean.StorageRef)
	}
	blocked := scanGRPCFile(t, authCtx, retained.GRPC, legacyTenant, retained.Fixtures.Blocked.MacrosDOCX, multiChunkSize)
	if blocked.Verdict != wire.VerdictBlocked || blocked.QuarantineRef == "" {
		t.Fatalf("retained blocked scan = verdict %q quarantine_ref %q, want BLOCKED with quarantine_ref", blocked.Verdict, blocked.QuarantineRef)
	}
	// Retained mode re-scans the same object; the zero-retention result below differs
	// only because of the mode.
	if got := rescanCleanGRPC(t, ctx, retained, legacyTenant); got.Scanned != legacyCleanObjects || got.Clean != legacyCleanObjects {
		t.Fatalf("retained RescanClean = %+v, want scanned=clean=%d", got, legacyCleanObjects)
	}
	if err := retained.KillScangate(); err != nil {
		t.Fatalf("KillScangate: %v", err)
	}
	cleanBefore := snapshotFiles(t, filepath.Join(dataDir, gatewayCleanSubdir))
	quarantineBefore := snapshotFiles(t, filepath.Join(dataDir, gatewayQuarantineSubdir))

	cfg.ClamdSocket = retained.ClamdSocket
	cfg.ZeroRetention = true
	zero := startLegacyStack(t, cfg)
	ctx, cancelZero := context.WithTimeout(t.Context(), testRPCTimeout)
	defer cancelZero()

	got := rescanCleanGRPC(t, ctx, zero, legacyTenant)
	if got.Scanned != 0 || got.Clean != 0 || got.LateHits != 0 || got.Errors != 0 || len(got.Incidents) != 0 {
		t.Fatalf("zero-retention RescanClean = %+v, want zero counts and no incidents", got)
	}
	for label, want := range map[string]map[string][]byte{gatewayCleanSubdir: cleanBefore, gatewayQuarantineSubdir: quarantineBefore} {
		after := snapshotFiles(t, filepath.Join(dataDir, label))
		if !reflect.DeepEqual(after, want) {
			t.Fatalf("%s store not byte-identical after zero-retention RescanClean: before %s, after %s",
				label, strings.Join(slices.Sorted(maps.Keys(want)), ","), strings.Join(slices.Sorted(maps.Keys(after)), ","))
		}
	}
}
