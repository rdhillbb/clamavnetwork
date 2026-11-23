package rest_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	scratchCleanupTenant = "tenant-rest-scratch"
	cancelCleanupTenant  = "tenant-rest-cancel"

	// serveScratchSubdir is the service-owned scratch folder under the serve temp folder.
	serveScratchSubdir = "serve-scratch"

	// multipartSpillPayloadBytes is 9 MiB: above the 8 MiB in-memory multipart size,
	// so a parser that spills file parts to disk would do so for this payload.
	multipartSpillPayloadBytes = 9 << 20
	multipartSpillFilename     = "spill-payload.txt"
	multipartSpillLine         = "scangate multipart scratch cleanup line\n"

	// cancelPrefixBytes is the part of the cancelled upload actually sent; the declared
	// Content-Length is larger, so the service keeps waiting for the rest.
	cancelPrefixBytes      = 4 << 10
	cancelDeclaredBytes    = 64 << 10
	cancelUploadFilename   = "cancelled-upload.txt"
	cancelPrefixLabel      = "rest cancelled upload first bytes"
	unrelatedScratchName   = "unrelated-scratch-file.txt"
	unrelatedScratchBody   = "unrelated scratch content that cancel cleanup must not touch\n"
	unrelatedScratchPerm   = 0o600
	cancelDialTimeout      = 5 * time.Second
	stagedCopyAppearWait   = 30 * time.Second
	cancelCleanupBoundWait = 10 * time.Second
	scratchPollEvery       = 10 * time.Millisecond
)

// rawResultVerdicts maps the POST /v1/scan result labels to the audit verdicts.
var rawResultVerdicts = map[string]wire.Verdict{
	rawResultClean:    wire.VerdictClean,
	rawResultBlocked:  wire.VerdictBlocked,
	rawResultInfected: wire.VerdictInfected,
}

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

// findScratchCopy returns the path of the regular file in dir whose content equals want.
// Matching the bytes, not file presence, matters: staging creates the file before writing.
func findScratchCopy(dir string, want []byte) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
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
			return "", err
		}
		if bytes.Equal(data, want) {
			return path, nil
		}
	}
	return "", nil
}

func waitForScratchCopy(t *testing.T, dir string, want []byte, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		path, err := findScratchCopy(dir, want)
		if err != nil {
			t.Fatalf("inspect scratch %q: %v", dir, err)
		}
		if path != "" {
			return path
		}
		if time.Now().After(deadline) {
			t.Fatalf("no staged copy with the expected %d bytes appeared in %q within %s", len(want), dir, timeout)
		}
		time.Sleep(scratchPollEvery)
	}
}

func waitForPathRemoved(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_, err := os.Stat(path)
		if time.Now().After(deadline) {
			t.Fatalf("did not observe removal of staged copy %q within %s of closing the connection", path, timeout)
		}
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			t.Fatalf("stat staged copy %q: %v", path, err)
		}
		time.Sleep(scratchPollEvery)
	}
}

func TestRESTScratchCleanupAtResponse(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	scratchDir := serveScratchDir(t, stack)
	baseURL := "http://" + stack.HTTPAddr

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()
	rawClient := &http.Client{Timeout: testRPCTimeout}

	t.Run("V1RawScan", func(t *testing.T) {
		cases := []struct {
			name       string
			path       string
			wantResult string
		}{
			{name: "clean_pdf", path: stack.Fixtures.Clean[wire.FileTypePDF], wantResult: rawResultClean},
			{name: "eicar_docx", path: stack.Fixtures.EicarDOCX, wantResult: rawResultInfected},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := scanV1Raw(t, ctx, rawClient, baseURL, stack.APIKey, scratchCleanupTenant, tc.path)
				assertNoRegularFilesInDir(t, scratchDir)
				assertScratchDirExists(t, scratchDir)
				if res.Result != tc.wantResult || res.ScanID == "" {
					t.Fatalf("v1 %s = %+v, want result=%q with scan_id", tc.name, res, tc.wantResult)
				}
				assertAuditVerdict(t, ctx, stack.REST, scratchCleanupTenant, res.ScanID, rawResultVerdicts[res.Result])
			})
		}
	})

	t.Run("APIScanMultipart9MiB", func(t *testing.T) {
		payload := bytes.Repeat([]byte(multipartSpillLine), multipartSpillPayloadBytes/len(multipartSpillLine)+1)[:multipartSpillPayloadBytes]
		res, err := stack.REST.ScanFile(ctx, scratchCleanupTenant, multipartSpillFilename, bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("REST.ScanFile(%q, %d bytes): %v", multipartSpillFilename, len(payload), err)
		}
		assertNoRegularFilesInDir(t, scratchDir)
		assertScratchDirExists(t, scratchDir)
		if res.Verdict != wire.VerdictClean || res.ScanID == "" || res.SizeBytes != multipartSpillPayloadBytes {
			t.Fatalf("multipart 9 MiB = verdict %q scan_id %q size %d (reason %q detail %q), want CLEAN with scan_id and size %d",
				res.Verdict, res.ScanID, res.SizeBytes, res.Reason, res.Detail, multipartSpillPayloadBytes)
		}
		assertAuditVerdict(t, ctx, stack.REST, scratchCleanupTenant, res.ScanID, res.Verdict)
	})
}

func TestRESTCancelCleanup(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	scratchDir := serveScratchDir(t, stack)

	unrelatedPath := filepath.Join(scratchDir, unrelatedScratchName)
	if err := os.WriteFile(unrelatedPath, []byte(unrelatedScratchBody), unrelatedScratchPerm); err != nil {
		t.Fatalf("write unrelated scratch file: %v", err)
	}
	unrelatedBefore, err := os.Stat(unrelatedPath)
	if err != nil {
		t.Fatalf("stat unrelated scratch file: %v", err)
	}

	prefix := textChunk(t, cancelPrefixLabel, cancelPrefixBytes)
	conn, err := net.DialTimeout("tcp", stack.HTTPAddr, cancelDialTimeout)
	if err != nil {
		t.Fatalf("dial %s: %v", stack.HTTPAddr, err)
	}
	connClosed := false
	defer func() {
		if !connClosed {
			_ = conn.Close()
		}
	}()

	var head bytes.Buffer
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\n", http.MethodPost, apiPathRawScan)
	fmt.Fprintf(&head, "Host: %s\r\n", stack.HTTPAddr)
	fmt.Fprintf(&head, "%s: %s\r\n", headerContentType, contentTypeOctetStream)
	fmt.Fprintf(&head, "Content-Length: %d\r\n", cancelDeclaredBytes)
	fmt.Fprintf(&head, "%s: %s\r\n", headerRawFilename, cancelUploadFilename)
	fmt.Fprintf(&head, "%s: %s\r\n", headerRawTenant, cancelCleanupTenant)
	if stack.APIKey != "" {
		fmt.Fprintf(&head, "%s: %s %s\r\n", wire.HeaderAuthorization, wire.BearerScheme, stack.APIKey)
	}
	head.WriteString("\r\n")
	head.Write(prefix)
	if _, err := conn.Write(head.Bytes()); err != nil {
		t.Fatalf("write partial raw upload: %v", err)
	}

	stagedPath := waitForScratchCopy(t, scratchDir, prefix, stagedCopyAppearWait)
	if stagedPath == unrelatedPath {
		t.Fatalf("staged copy matched the unrelated scratch file %q", unrelatedPath)
	}

	connClosed = true
	if err := conn.Close(); err != nil {
		t.Fatalf("close upload connection: %v", err)
	}
	waitForPathRemoved(t, stagedPath, cancelCleanupBoundWait)

	unrelatedAfter, err := os.Stat(unrelatedPath)
	if err != nil {
		t.Fatalf("unrelated scratch file after cancel cleanup: %v", err)
	}
	if !os.SameFile(unrelatedBefore, unrelatedAfter) || !unrelatedAfter.ModTime().Equal(unrelatedBefore.ModTime()) {
		t.Fatalf("unrelated scratch file was replaced or modified by cancel cleanup")
	}
	data, err := os.ReadFile(unrelatedPath)
	if err != nil {
		t.Fatalf("read unrelated scratch file: %v", err)
	}
	if string(data) != unrelatedScratchBody {
		t.Fatalf("unrelated scratch file content changed: %q", string(data))
	}
}
