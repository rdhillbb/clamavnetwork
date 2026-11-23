package grpc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	scratchCleanupTenant = "tenant-grpc-scratch"
	cancelCleanupTenant  = "tenant-grpc-cancel-cleanup"

	// serveScratchSubdir is the service-owned scratch folder under the serve temp folder.
	serveScratchSubdir = "serve-scratch"

	// Each chunk fits one ScanStream message, so the first chunk staged is exactly these bytes.
	cancelChunkBytes      = 4 << 10
	cancelledFilename     = "cancelled-upload.txt"
	heldFilename          = "held-upload.txt"
	cancelledFirstLabel   = "grpc cancelled upload first chunk"
	cancelledRestLabel    = "grpc cancelled upload unsent chunk"
	heldFirstLabel        = "grpc held upload first chunk"
	heldLastLabel         = "grpc held upload last chunk"
	unrelatedScratchName  = "unrelated-scratch-file.txt"
	unrelatedScratchBody  = "unrelated scratch content that cancel cleanup must not touch\n"
	unrelatedScratchPerm  = 0o600
	stagedCopyAppearWait  = 30 * time.Second
	cancelCleanupBoundMax = 10 * time.Second
)

// serveScratchDir returns the live scratch folder and fails unless it exists while the
// service runs, so an empty-folder check never passes against a missing folder.
func serveScratchDir(t *testing.T, stack *harness.ProcessStack) string {
	t.Helper()
	dir := filepath.Join(filepath.Dir(stack.StagingRoot), gatewayDataSubdir, gatewayTempSubdir, serveScratchSubdir)
	assertScratchDirExists(t, dir)
	return dir
}

func assertScratchDirExists(t *testing.T, dir string) {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("live serve scratch folder %q: %v", dir, err)
	}
	if !info.IsDir() {
		t.Fatalf("live serve scratch %q is not a directory (mode %s)", dir, info.Mode())
	}
}

func assertAuditVerdict(t *testing.T, ctx context.Context, client *wire.RESTClient, tenant, scanID string, want wire.Verdict) {
	t.Helper()
	scans, err := client.ListScans(ctx, 0, tenant)
	if err != nil {
		t.Fatalf("ListScans(%q): %v", tenant, err)
	}
	for _, rec := range scans.Scans {
		if rec.ScanID == scanID {
			if rec.Verdict != want {
				t.Fatalf("audit record %q verdict=%q, want %q", scanID, rec.Verdict, want)
			}
			return
		}
	}
	t.Fatalf("audit log for tenant %q has no scan_id %q", tenant, scanID)
}

// textChunk returns size bytes of valid text that start with label and a random token,
// so the bytes are distinct from every other upload in the test.
func textChunk(t *testing.T, label string, size int) []byte {
	t.Helper()
	line := []byte(label + " " + generateRandomToken(t) + "\n")
	return bytes.Repeat(line, size/len(line)+1)[:size]
}

// scratchCopies maps each wanted byte string's key to the regular file in dir whose content
// equals it. Matching the bytes, not file presence, matters: staging creates the file
// before writing the first chunk.
func scratchCopies(dir string, want map[string][]byte) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	found := make(map[string]string, len(want))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for key, wantBytes := range want {
			if bytes.Equal(data, wantBytes) {
				found[key] = path
			}
		}
	}
	return found, nil
}

// gatedChunkReader returns its chunks in order. Before every chunk after the first it waits
// for release, so the upload stays open with only its first chunk sent until then; a
// cancelled ctx makes the wait return ctx.Err().
type gatedChunkReader struct {
	ctx     context.Context
	release <-chan struct{}
	chunks  [][]byte
	sent    int
	pending []byte
}

func (r *gatedChunkReader) Read(dst []byte) (int, error) {
	if len(r.pending) == 0 {
		if r.sent == len(r.chunks) {
			return 0, io.EOF
		}
		if r.sent > 0 {
			select {
			case <-r.release:
			case <-r.ctx.Done():
				return 0, r.ctx.Err()
			}
		}
		r.pending = r.chunks[r.sent]
		r.sent++
	}
	n := copy(dst, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

type streamOutcome struct {
	res wire.ScanResult
	err error
}

func TestGRPCScratchCleanupAtResponse(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	scratchDir := serveScratchDir(t, stack)

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	cases := []struct {
		name        string
		path        string
		wantVerdict wire.Verdict
	}{
		{name: "clean_pdf", path: stack.Fixtures.Clean[wire.FileTypePDF], wantVerdict: wire.VerdictClean},
		{name: "macros_docx", path: stack.Fixtures.Blocked.MacrosDOCX, wantVerdict: wire.VerdictBlocked},
		{name: "eicar_docx", path: stack.Fixtures.EicarDOCX, wantVerdict: wire.VerdictInfected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scanGRPCFile(t, ctx, stack.GRPC, scratchCleanupTenant, tc.path, multiChunkSize)
			assertNoRegularFilesInDir(t, scratchDir)
			assertScratchDirExists(t, scratchDir)
			if res.Verdict != tc.wantVerdict || res.ScanID == "" {
				t.Fatalf("ScanStream %s = %+v, want verdict=%q with scan_id", tc.name, res, tc.wantVerdict)
			}
			assertAuditVerdict(t, ctx, stack.REST, scratchCleanupTenant, res.ScanID, res.Verdict)
		})
	}
}

func TestGRPCCancelCleanup(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	scratchDir := serveScratchDir(t, stack)

	unrelatedPath := filepath.Join(scratchDir, unrelatedScratchName)
	if err := os.WriteFile(unrelatedPath, []byte(unrelatedScratchBody), unrelatedScratchPerm); err != nil {
		t.Fatalf("write unrelated scratch file: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	cancelledFirst := textChunk(t, cancelledFirstLabel, cancelChunkBytes)
	heldFirst := textChunk(t, heldFirstLabel, cancelChunkBytes)
	heldLast := textChunk(t, heldLastLabel, cancelChunkBytes)
	heldPayload := append(append([]byte(nil), heldFirst...), heldLast...)
	heldSum := sha256.Sum256(heldPayload)

	// The cancelled upload's release never fires; cancelling its context ends it.
	cancelledCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()
	neverRelease := make(chan struct{})
	cancelledReader := &gatedChunkReader{
		ctx:     cancelledCtx,
		release: neverRelease,
		chunks:  [][]byte{cancelledFirst, textChunk(t, cancelledRestLabel, cancelChunkBytes)},
	}
	releaseHeld := make(chan struct{})
	heldReleased := false
	defer func() {
		if !heldReleased {
			close(releaseHeld)
		}
	}()
	heldReader := &gatedChunkReader{
		ctx:     ctx,
		release: releaseHeld,
		chunks:  [][]byte{heldFirst, heldLast},
	}

	cancelledDone := make(chan streamOutcome, 1)
	heldDone := make(chan streamOutcome, 1)
	go func() {
		res, err := stack.GRPC.ScanStream(cancelledCtx, cancelCleanupTenant, cancelledFilename, cancelledReader, wire.DefaultGRPCChunkSize)
		cancelledDone <- streamOutcome{res: res, err: err}
	}()
	go func() {
		res, err := stack.GRPC.ScanStream(ctx, cancelCleanupTenant, heldFilename, heldReader, wire.DefaultGRPCChunkSize)
		heldDone <- streamOutcome{res: res, err: err}
	}()

	const cancelledKey, heldKey = "cancelled", "held"
	want := map[string][]byte{cancelledKey: cancelledFirst, heldKey: heldFirst}
	var copies map[string]string
	appearDeadline := time.Now().Add(stagedCopyAppearWait)
	for {
		var err error
		copies, err = scratchCopies(scratchDir, want)
		if err != nil {
			t.Fatalf("inspect scratch %q: %v", scratchDir, err)
		}
		if len(copies) == len(want) {
			break
		}
		if time.Now().After(appearDeadline) {
			t.Fatalf("both staged first chunks not seen in %q within %s (found %v)", scratchDir, stagedCopyAppearWait, copies)
		}
		time.Sleep(stagingPollInterval)
	}
	cancelledPath, heldPath := copies[cancelledKey], copies[heldKey]

	// Both observations must fit within one deadline measured from cancellation.
	removeDeadline := time.Now().Add(cancelCleanupBoundMax)
	cancelUpload()
	select {
	case out := <-cancelledDone:
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("cancelled ScanStream = (%+v, %v), want context.Canceled", out.res, out.err)
		}
	case <-time.After(time.Until(removeDeadline)):
		t.Fatalf("cancelled ScanStream did not return within %s", cancelCleanupBoundMax)
	}

	for {
		_, err := os.Stat(cancelledPath)
		if time.Now().After(removeDeadline) {
			t.Fatalf("did not observe removal of cancelled staged copy %q within %s of cancelling", cancelledPath, cancelCleanupBoundMax)
		}
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			t.Fatalf("stat cancelled staged copy: %v", err)
		}
		time.Sleep(stagingPollInterval)
	}
	heldData, err := os.ReadFile(heldPath)
	if err != nil {
		t.Fatalf("held upload's staged copy after cancel cleanup: %v", err)
	}
	if !bytes.Equal(heldData, heldFirst) {
		t.Fatalf("held upload's staged copy has %d bytes after cancel cleanup, want its %d-byte first chunk", len(heldData), len(heldFirst))
	}
	unrelatedData, err := os.ReadFile(unrelatedPath)
	if err != nil {
		t.Fatalf("unrelated scratch file after cancel cleanup: %v", err)
	}
	if string(unrelatedData) != unrelatedScratchBody {
		t.Fatalf("unrelated scratch file content changed: %q", string(unrelatedData))
	}

	heldReleased = true
	close(releaseHeld)
	var held streamOutcome
	select {
	case held = <-heldDone:
	case <-ctx.Done():
		t.Fatalf("held ScanStream did not return: %v", ctx.Err())
	}
	if held.err != nil {
		t.Fatalf("held ScanStream: %v", held.err)
	}
	if held.res.Verdict != wire.VerdictClean || held.res.ScanID == "" || held.res.OriginalSHA256 != hex.EncodeToString(heldSum[:]) {
		t.Fatalf("held ScanStream = %+v, want CLEAN with scan_id and original_sha256 of both chunks", held.res)
	}
	assertAuditVerdict(t, ctx, stack.REST, cancelCleanupTenant, held.res.ScanID, held.res.Verdict)
}
