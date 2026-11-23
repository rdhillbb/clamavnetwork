package rest_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	restartTenant         = "tenant-rest-restart"
	restartUploadFilename = "interrupted-upload.txt"
	restartUploadLabel    = "rest interrupted upload first bytes"
	// restartPrefixBytes is sent; restartDeclaredBytes is declared, so the service keeps
	// waiting for the rest of the body while the copy sits in scratch.
	restartPrefixBytes   = 4 << 10
	restartDeclaredBytes = 64 << 10

	abandonedScratchName = "abandoned-before-restart.txt"
	abandonedScratchBody = "abandoned scratch copy that recovery cannot remove\n"
	abandonedScratchPerm = 0o600
	readOnlyScratchMode  = 0o500
	restoredScratchMode  = 0o700

	scratchRecoveryStage    = "scratch_recovery"
	scangateListeningPrefix = "scangate listening "
	restartStartupTimeout   = 120 * time.Second
)

// startRestartStack starts a stack on cfg.RuntimeDir; t.Cleanup closes it in reverse order,
// so a restarted stack closes before the earlier stack that owns clamd.
func startRestartStack(t *testing.T, cfg harness.ProcessConfig) *harness.ProcessStack {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), restartStartupTimeout)
	defer cancel()
	stack, err := harness.StartProcess(ctx, cfg)
	if err != nil {
		t.Fatalf("start process stack on %q: %v", cfg.RuntimeDir, err)
	}
	t.Cleanup(func() {
		if err := stack.Close(); err != nil {
			t.Errorf("close process stack on %q: %v", cfg.RuntimeDir, err)
		}
	})
	return stack
}

func startHeldRawUpload(t *testing.T, stack *harness.ProcessStack, prefix []byte) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", stack.HTTPAddr, cancelDialTimeout)
	if err != nil {
		t.Fatalf("dial %s for held upload: %v", stack.HTTPAddr, err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close held upload connection: %v", err)
		}
	})
	if err := conn.SetWriteDeadline(time.Now().Add(cancelDialTimeout)); err != nil {
		t.Fatalf("set held upload write deadline: %v", err)
	}
	// Keep the socket open with bytes still owed under Content-Length. The test
	// can then observe the peer disconnect without cancelling the request itself.
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n%s: %s\r\n%s: %s\r\n%s: %s\r\n%s: %s %s\r\n\r\n",
		http.MethodPost, apiPathRawScan, stack.HTTPAddr, restartDeclaredBytes,
		headerContentType, contentTypeOctetStream, headerRawFilename, restartUploadFilename,
		headerRawTenant, restartTenant, wire.HeaderAuthorization, wire.BearerScheme, stack.APIKey); err != nil {
		t.Fatalf("send held upload headers: %v", err)
	}
	if _, err := conn.Write(prefix); err != nil {
		t.Fatalf("send first %d upload bytes: %v", len(prefix), err)
	}
	return conn
}

func assertPeerClosedWithoutResponse(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(cancelDialTimeout)); err != nil {
		t.Fatalf("set held upload read deadline: %v", err)
	}
	var firstByte [1]byte
	if _, err := io.ReadFull(conn, firstByte[:]); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("held upload after kill: read err=%v, want peer closure without a response", err)
	}
}

func TestRESTRestartRecoveryRemovesAbandonedCopy(t *testing.T) {
	runtimeDir := t.TempDir()
	cfg := harness.ProcessConfig{
		RuntimeDir:        runtimeDir,
		APIKey:            generateRandomToken(t),
		RequireFreshClamd: true,
		ZeroRetention:     true,
	}
	first := startRestartStack(t, cfg)
	scratchDir := serveScratchDir(t, first)

	prefix := textChunk(t, restartUploadLabel, restartPrefixBytes)
	upload := startHeldRawUpload(t, first, prefix)
	copyPath := waitForScratchCopy(t, scratchDir, prefix, stagedCopyAppearWait)
	if err := first.KillScangate(); err != nil {
		t.Fatalf("KillScangate: %v", err)
	}
	assertPeerClosedWithoutResponse(t, upload)

	survived, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatalf("abandoned copy %q after kill: %v", copyPath, err)
	}
	if !bytes.Equal(survived, prefix) {
		t.Fatalf("abandoned copy %q holds %d bytes after kill, want the %d uploaded bytes", copyPath, len(survived), len(prefix))
	}

	cfg.ClamdSocket = first.ClamdSocket
	second := startRestartStack(t, cfg)
	if got := serveScratchDir(t, second); got != scratchDir {
		t.Fatalf("restarted scratch folder = %q, want reused %q", got, scratchDir)
	}
	if _, err := os.Stat(copyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned copy %q at readiness: stat err=%v, want not exist", copyPath, err)
	}
	if path, err := findScratchCopy(scratchDir, prefix); err != nil || path != "" {
		t.Fatalf("scratch copy with the uploaded bytes at readiness: path=%q err=%v, want none", path, err)
	}
}

func TestRESTRestartRecoveryFailureStopsStartup(t *testing.T) {
	runtimeDir := t.TempDir()
	cfg := harness.ProcessConfig{
		RuntimeDir:        runtimeDir,
		APIKey:            generateRandomToken(t),
		RequireFreshClamd: true,
		ZeroRetention:     true,
	}
	first := startRestartStack(t, cfg)
	scratchDir := serveScratchDir(t, first)
	if err := first.KillScangate(); err != nil {
		t.Fatalf("KillScangate: %v", err)
	}

	leftover := filepath.Join(scratchDir, abandonedScratchName)
	if err := os.WriteFile(leftover, []byte(abandonedScratchBody), abandonedScratchPerm); err != nil {
		t.Fatalf("write abandoned scratch file: %v", err)
	}
	if err := os.Chmod(scratchDir, readOnlyScratchMode); err != nil {
		t.Fatalf("make scratch %q read-only: %v", scratchDir, err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(scratchDir, restoredScratchMode); err != nil {
			t.Errorf("restore scratch %q mode: %v", scratchDir, err)
		}
	})

	cfg.ClamdSocket = first.ClamdSocket
	// The first service bound both ports simultaneously, so the two probes
	// target distinct endpoints already used by this test.
	cfg.HTTPAddr = first.HTTPAddr
	cfg.GRPCAddr = first.GRPCAddr
	ctx, cancel := context.WithTimeout(context.Background(), restartStartupTimeout)
	defer cancel()
	second, err := harness.StartProcess(ctx, cfg)
	if second != nil {
		t.Fatalf("restart over a read-only scratch returned a running stack (close: %v)", second.Close())
	}
	if err == nil || !strings.Contains(err.Error(), scratchRecoveryStage) || !strings.Contains(err.Error(), abandonedScratchName) {
		t.Fatalf("restart error = %v, want %q naming %q", err, scratchRecoveryStage, abandonedScratchName)
	}
	if strings.Contains(err.Error(), scangateListeningPrefix) {
		t.Fatalf("restart reached the listening line before failing: %v", err)
	}
	for _, addr := range []string{cfg.HTTPAddr, cfg.GRPCAddr} {
		assertEndpointRefused(t, addr)
	}
	if data, err := os.ReadFile(leftover); err != nil || string(data) != abandonedScratchBody {
		t.Fatalf("abandoned scratch file after failed recovery: %q err=%v, want it unchanged", data, err)
	}
}

func assertEndpointRefused(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, cancelDialTimeout)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("endpoint %s answered after failed startup", addr)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("endpoint %s probe error = %v, want connection refused", addr, err)
	}
}
