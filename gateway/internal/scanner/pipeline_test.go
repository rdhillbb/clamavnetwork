package scanner_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	pdfmodel "github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"

	"gateway/internal/engine"
	"gateway/internal/inspect"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	testEngineVersion = "1.5.4"
	testSigVersion    = "27600"
	testTenantA       = "tenant-alpha"
	testTenantB       = "tenant-beta"
	testQuarantineLen = 32
	testFilePerm      = 0o600
	testDirPerm       = 0o700
	maxSocketPathLen  = 100
)

type testEnv struct {
	stagingRoot   string
	tempDir       string
	cleanDir      string
	quarantineDir string
	jsonlPath     string
	audit         *store.SQLiteAuditStore
	objects       *store.LocalObjectStore
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	base := t.TempDir()
	stagingRoot := filepath.Join(base, "staging")
	tempDir := filepath.Join(base, "tmp")
	cleanDir := filepath.Join(base, "clean")
	quarantineDir := filepath.Join(base, "quarantine")
	dbPath := filepath.Join(base, "audit", "scans.db")
	jsonlPath := filepath.Join(base, "audit", "scans.jsonl")

	for _, dir := range []string{stagingRoot, tempDir} {
		if err := os.MkdirAll(dir, testDirPerm); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	key := make([]byte, testQuarantineLen)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("generate quarantine key: %v", err)
	}

	objects, err := store.NewLocalObjectStore(cleanDir, quarantineDir, key)
	if err != nil {
		t.Fatalf("NewLocalObjectStore: %v", err)
	}
	audit, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore: %v", err)
	}
	t.Cleanup(func() {
		_ = audit.Close()
	})

	return &testEnv{
		stagingRoot:   stagingRoot,
		tempDir:       tempDir,
		cleanDir:      cleanDir,
		quarantineDir: quarantineDir,
		jsonlPath:     jsonlPath,
		audit:         audit,
		objects:       objects,
	}
}

type stubEngine struct {
	mu          sync.Mutex
	statusInfo  engine.StatusInfo
	scanHandler func(ctx context.Context, payload []byte) engine.EngineReport
	scanCalls   atomic.Int64
}

func newReadyStubEngine() *stubEngine {
	return &stubEngine{
		statusInfo: engine.StatusInfo{
			Ready:          true,
			EngineVersion:  testEngineVersion,
			SigVersion:     testSigVersion,
			SigTimestamp:   time.Now().UTC().Add(-2 * time.Hour),
			SigAge:         2 * time.Hour,
			FreshnessLevel: engine.FreshnessOK,
			Detail:         "clamd signatures fresh",
		},
	}
}

func (e *stubEngine) Name() string {
	return engine.DefaultEngineName
}

func (e *stubEngine) Status(ctx context.Context) engine.StatusInfo {
	if err := ctx.Err(); err != nil {
		return engine.StatusInfo{
			Ready:          false,
			FreshnessLevel: engine.FreshnessUnreachable,
			Detail:         err.Error(),
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statusInfo
}

func (e *stubEngine) ScanStream(ctx context.Context, r io.Reader, _ int64) engine.EngineReport {
	e.scanCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return engine.EngineReport{
			Engine:  engine.DefaultEngineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		return engine.EngineReport{
			Engine:  engine.DefaultEngineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  err.Error(),
		}
	}

	e.mu.Lock()
	handler := e.scanHandler
	st := e.statusInfo
	e.mu.Unlock()

	if handler != nil {
		rep := handler(ctx, payload)
		if rep.Engine == "" {
			rep.Engine = engine.DefaultEngineName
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
		Engine:        engine.DefaultEngineName,
		EngineVersion: st.EngineVersion,
		SigVersion:    st.SigVersion,
		SigTimestamp:  st.SigTimestamp,
		Verdict:       model.VerdictClean,
		Reason:        model.ReasonNone,
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildTestPDF(objects []string) []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects))
	for i, objBody := range objects {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, objBody)
	}
	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return buf.Bytes()
}

func makeCleanPDF() []byte {
	return buildTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
	})
}

func makeActiveJSPDF() []byte {
	return buildTestPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		"<< /Type /Action /S /JavaScript /JS (app.alert('x')) >>",
	})
}

func makeTestDOCX(t *testing.T, extraEntries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	entries := map[string][]byte{
		"[Content_Types].xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
			`</Types>`),
		"word/document.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello CUI</w:t></w:r></w:p></w:body></w:document>`),
	}
	for k, v := range extraEntries {
		entries[k] = v
	}
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func makeSampleImage(width, height int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 37), G: uint8(y * 53), B: 140, A: 255})
		}
	}
	return img
}

func makeJPEGWithEXIFAndTrailing(t *testing.T, marker, trailing []byte) []byte {
	t.Helper()
	var base bytes.Buffer
	if err := jpeg.Encode(&base, makeSampleImage(8, 8), &jpeg.Options{Quality: 95}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	raw := base.Bytes()
	app1Len := len(marker) + 2
	var out bytes.Buffer
	out.Write(raw[:2])
	out.Write([]byte{0xFF, 0xE1, byte(app1Len >> 8), byte(app1Len)})
	out.Write(marker)
	out.Write(raw[2:])
	out.Write(trailing)
	return out.Bytes()
}

func makePNGWithTrailing(t *testing.T, trailing []byte) []byte {
	t.Helper()
	var base bytes.Buffer
	if err := png.Encode(&base, makeSampleImage(8, 8)); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	raw := base.Bytes()
	out := make([]byte, 0, len(raw)+len(trailing))
	out = append(out, raw...)
	out = append(out, trailing...)
	return out
}

func makeEncryptedPDF(t *testing.T, plainPDF []byte) []byte {
	t.Helper()
	api.DisableConfigDir()
	conf := pdfmodel.NewDefaultConfiguration()
	conf.UserPW = rand.Text()
	conf.OwnerPW = rand.Text()
	var out bytes.Buffer
	if err := api.Encrypt(bytes.NewReader(plainPDF), &out, conf); err != nil {
		t.Fatalf("api.Encrypt: %v", err)
	}
	return out.Bytes()
}

func TestPipelineVerdictsRoutingAndAudit(t *testing.T) {
	env := newTestEnv(t)
	wantAudit := make(map[string]model.AuditRecord)
	objects := &trackingObjectStore{inner: env.objects}
	eng := newReadyStubEngine()

	malwareMarker := []byte("EICAR-TEST-MARKER")
	suspectMarker := []byte("SUSPECT-YARA-MARKER")
	eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		switch {
		case bytes.Contains(payload, malwareMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Win.Test.EICAR_HDB-1",
				Detail:     "malware signature matched",
			}
		case bytes.Contains(payload, suspectMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: "YARA.Review.SuspiciousDoc",
				Detail:     "review-mode rule matched",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}

	p := scanner.NewPipeline(eng, env.audit, objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	cleanPDF := makeCleanPDF()
	cleanDOCX := makeTestDOCX(t, nil)
	cleanHTML := []byte("<!DOCTYPE html><html><body><p>Report</p></body></html>")
	cleanMD := []byte("# Security Policy\n\n- Keep logs\n")
	exifMarker := []byte("Exif\x00\x00CAMERA-GPS-SECRET")
	trailingEOF := []byte("TRAILING-PAYLOAD-AFTER-EOF")
	dirtyJPEG := makeJPEGWithEXIFAndTrailing(t, exifMarker, trailingEOF)
	dirtyPNG := makePNGWithTrailing(t, trailingEOF)

	cleanCases := []struct {
		name           string
		filename       string
		data           []byte
		wantType       model.FileType
		wantReencoded  bool
		wantSafeHeader bool
	}{
		{
			name:     "pdf_clean",
			filename: "contract.pdf",
			data:     cleanPDF,
			wantType: model.FileTypePDF,
		},
		{
			name:     "docx_clean",
			filename: "policy.docx",
			data:     cleanDOCX,
			wantType: model.FileTypeDOCX,
		},
		{
			name:           "html_clean_attachment_headers",
			filename:       "summary.html",
			data:           cleanHTML,
			wantType:       model.FileTypeHTML,
			wantSafeHeader: true,
		},
		{
			name:           "markdown_clean_attachment_headers",
			filename:       "notes.md",
			data:           cleanMD,
			wantType:       model.FileTypeMarkdown,
			wantSafeHeader: true,
		},
		{
			name:          "jpeg_reencoded_strips_exif_and_trailing",
			filename:      "photo.jpg",
			data:          dirtyJPEG,
			wantType:      model.FileTypeJPEG,
			wantReencoded: true,
		},
		{
			name:          "png_reencoded_strips_trailing",
			filename:      "diagram.png",
			data:          dirtyPNG,
			wantType:      model.FileTypePNG,
			wantReencoded: true,
		},
	}

	for _, tc := range cleanCases {
		t.Run(tc.name, func(t *testing.T) {
			res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
			wantAudit[res.ScanID] = res.ToAuditRecord(time.Now())
			if res.Verdict != model.VerdictClean {
				t.Fatalf("Verdict = %s (reason=%s detail=%s), want CLEAN", res.Verdict, res.Reason, res.Detail)
			}
			if res.Reason != model.ReasonNone {
				t.Fatalf("Reason = %q, want empty", res.Reason)
			}
			if res.FileType != tc.wantType {
				t.Fatalf("FileType = %q, want %q", res.FileType, tc.wantType)
			}
			if res.OriginalSHA256 != sha256Hex(tc.data) {
				t.Fatalf("OriginalSHA256 = %q, want %q", res.OriginalSHA256, sha256Hex(tc.data))
			}
			if res.StorageRef == "" || res.QuarantineRef != "" {
				t.Fatalf("unexpected refs: StorageRef=%q QuarantineRef=%q", res.StorageRef, res.QuarantineRef)
			}

			rc, meta, err := env.objects.OpenClean(context.Background(), res.StorageRef)
			if err != nil {
				t.Fatalf("OpenClean(%q): %v", res.StorageRef, err)
			}
			delivered, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("read clean object: %v", err)
			}
			if sha256Hex(delivered) != res.DeliveredSHA256 {
				t.Fatalf("delivered SHA mismatch: store=%s result=%s", sha256Hex(delivered), res.DeliveredSHA256)
			}
			if meta.SHA256 != res.DeliveredSHA256 {
				t.Fatalf("CleanMeta.SHA256 = %q, want %q", meta.SHA256, res.DeliveredSHA256)
			}

			if tc.wantReencoded {
				if res.DeliveredSHA256 == res.OriginalSHA256 {
					t.Fatalf("expected re-encoded image to have new DeliveredSHA256")
				}
				if bytes.Contains(delivered, exifMarker) || bytes.Contains(delivered, trailingEOF) {
					t.Fatalf("delivered image retained stripped EXIF or trailing payload")
				}
			} else if res.DeliveredSHA256 != res.OriginalSHA256 {
				t.Fatalf("DeliveredSHA256 = %q, want OriginalSHA256 %q", res.DeliveredSHA256, res.OriginalSHA256)
			}

			if tc.wantSafeHeader {
				if !strings.HasPrefix(res.Headers["Content-Disposition"], "attachment;") {
					t.Fatalf("Content-Disposition = %q, want attachment", res.Headers["Content-Disposition"])
				}
				if res.Headers["X-Content-Type-Options"] != "nosniff" {
					t.Fatalf("X-Content-Type-Options = %q, want nosniff", res.Headers["X-Content-Type-Options"])
				}
				if meta.Headers["Content-Disposition"] != res.Headers["Content-Disposition"] || meta.Headers["X-Content-Type-Options"] != "nosniff" {
					t.Fatalf("CleanMeta.Headers mismatch: %+v", meta.Headers)
				}
			}
		})
	}

	encryptedPDF := makeEncryptedPDF(t, cleanPDF)
	macroDOCX := makeTestDOCX(t, map[string][]byte{"word/vbaProject.bin": []byte("vba-macro-bytes")})
	ddeDOCX := makeTestDOCX(t, map[string][]byte{
		"word/document.xml": []byte(`<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:fldSimple w:instr="DDEAUTO calc.exe"/></w:p></w:body></w:document>`),
	})
	infectedPDF := append(makeCleanPDF(), malwareMarker...)
	suspectHTML := append([]byte("<!DOCTYPE html><html><body>"), append(suspectMarker, []byte("</body></html>")...)...)

	refusalCases := []struct {
		name        string
		filename    string
		data        []byte
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{
			name:        "pdf_active_content_js",
			filename:    "active.pdf",
			data:        makeActiveJSPDF(),
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "pdf_encrypted",
			filename:    "locked.pdf",
			data:        encryptedPDF,
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:        "docx_macros",
			filename:    "macros.docx",
			data:        macroDOCX,
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonMacros,
		},
		{
			name:        "docx_dde_active_content",
			filename:    "dde.docx",
			data:        ddeDOCX,
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "wrong_type_plain_text_renamed_pdf",
			filename:    "disguised.pdf",
			data:        []byte("just plain text pretending to be a PDF"),
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "infected_malware",
			filename:    "eicar.pdf",
			data:        infectedPDF,
			wantVerdict: model.VerdictInfected,
			wantReason:  model.ReasonMalware,
		},
		{
			name:        "suspect_review_rule",
			filename:    "suspect.html",
			data:        suspectHTML,
			wantVerdict: model.VerdictSuspect,
			wantReason:  model.ReasonMalware,
		},
	}

	for _, tc := range refusalCases {
		t.Run(tc.name, func(t *testing.T) {
			res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
			wantAudit[res.ScanID] = res.ToAuditRecord(time.Now())
			if res.Verdict != tc.wantVerdict {
				t.Fatalf("Verdict = %s, want %s (reason=%s detail=%s)", res.Verdict, tc.wantVerdict, res.Reason, res.Detail)
			}
			if res.Reason != tc.wantReason {
				t.Fatalf("Reason = %q, want %q (detail=%s)", res.Reason, tc.wantReason, res.Detail)
			}
			if res.StorageRef != "" || res.DeliveredSHA256 != "" {
				t.Fatalf("refused file must not be written to clean storage: StorageRef=%q DeliveredSHA256=%q", res.StorageRef, res.DeliveredSHA256)
			}
			if res.OriginalSHA256 != sha256Hex(tc.data) {
				t.Fatalf("refused original hash = %q, want %q", res.OriginalSHA256, sha256Hex(tc.data))
			}
			objects.mu.Lock()
			cleanWrites := len(objects.putCleanRef)
			objects.mu.Unlock()
			if cleanWrites != len(cleanCases) {
				t.Fatalf("refused file reached PutClean: writes=%d want=%d", cleanWrites, len(cleanCases))
			}
			if res.QuarantineRef == "" {
				t.Fatalf("expected QuarantineRef for %s", tc.wantVerdict)
			}
			if _, _, err := env.objects.OpenClean(context.Background(), res.QuarantineRef); err == nil {
				t.Fatalf("OpenClean succeeded for quarantine ref %q", res.QuarantineRef)
			}
			qBytes, err := env.objects.OpenQuarantine(context.Background(), res.QuarantineRef)
			if err != nil {
				t.Fatalf("OpenQuarantine(%q): %v", res.QuarantineRef, err)
			}
			if !bytes.Equal(qBytes, tc.data) {
				t.Fatalf("quarantined bytes do not match original upload")
			}
		})
	}

	records, err := env.audit.ListRecent(context.Background(), 100, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	wantTotal := len(cleanCases) + len(refusalCases)
	if len(records) != wantTotal {
		t.Fatalf("audit record count = %d, want %d", len(records), wantTotal)
	}
	for _, rec := range records {
		if want, ok := wantAudit[rec.ScanID]; !ok || !reflect.DeepEqual(rec, want) {
			t.Fatalf("audit record mismatch: got %+v want %+v", rec, want)
		}
		if rec.OriginalSHA256 == "" {
			t.Fatalf("audit record %s missing OriginalSHA256", rec.ScanID)
		}
		if rec.Verdict == model.VerdictClean && (rec.DeliveredSHA256 == "" || rec.StorageRef == "") {
			t.Fatalf("clean audit record %s missing DeliveredSHA256 or StorageRef", rec.ScanID)
		}
		if rec.Verdict != model.VerdictClean && (rec.DeliveredSHA256 != "" || rec.StorageRef != "") {
			t.Fatalf("non-clean audit record %s leaked StorageRef/DeliveredSHA256", rec.ScanID)
		}
	}
}

type failingRoundTripper struct {
	calls atomic.Int64
}

func (f *failingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls.Add(1)
	return nil, fmt.Errorf("unexpected outbound HTTP request to %s", req.URL.String())
}

type mockClamdDaemon struct {
	sockPath string
	ln       net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	verReply string
}

func startMockClamd(t *testing.T, verReply string) *mockClamdDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "sc")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	sockPath := filepath.Join(dir, "d.sock")
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	if len(sockPath) > maxSocketPathLen {
		t.Fatalf("unix socket path too long (%d bytes): %q", len(sockPath), sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix %q: %v", sockPath, err)
	}
	d := &mockClamdDaemon{sockPath: sockPath, ln: ln, verReply: verReply}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.wg.Add(1)
			go func(conn net.Conn) {
				defer d.wg.Done()
				defer conn.Close()
				d.handle(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		d.wg.Wait()
	})
	return d
}

func (d *mockClamdDaemon) handle(conn net.Conn) {
	br := bufio.NewReader(conn)
	cmd, err := br.ReadString(0)
	if err != nil {
		return
	}
	cmd = strings.TrimSuffix(cmd, "\x00")
	switch cmd {
	case "zPING":
		_, _ = conn.Write([]byte("PONG\x00"))
	case "zVERSION":
		d.mu.Lock()
		rep := d.verReply
		d.mu.Unlock()
		_, _ = conn.Write([]byte(rep + "\x00"))
	case "zINSTREAM":
		for {
			var lenBuf [4]byte
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(lenBuf[:])
			if n == 0 {
				break
			}
			if _, err := io.CopyN(io.Discard, br, int64(n)); err != nil {
				return
			}
		}
		_, _ = conn.Write([]byte("stream: OK\x00"))
	}
}

func TestPipelineStaleSignaturesAndOfflineScan(t *testing.T) {
	rt := &failingRoundTripper{}
	origTransport := http.DefaultTransport
	http.DefaultTransport = rt
	defer func() { http.DefaultTransport = origTransport }()

	env := newTestEnv(t)
	sigTime := time.Date(2026, 11, 1, 12, 0, 0, 0, time.Local)
	verReply := fmt.Sprintf("ClamAV %s/%s/%s", testEngineVersion, testSigVersion, sigTime.Format(time.ANSIC))
	daemon := startMockClamd(t, verReply)

	var clockMu sync.Mutex
	currentNow := sigTime.Add(23 * time.Hour)
	client := engine.NewClamdClient(daemon.sockPath, engine.WithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentNow
	}))

	p := scanner.NewPipeline(client, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	// Fresh at 23h -> Ready=true and clean HTML with external script URL does not trigger outbound HTTP.
	stFresh := p.Status(context.Background())
	if !stFresh.Ready || stFresh.FreshnessLevel != engine.FreshnessOK {
		t.Fatalf("fresh status = %+v, want Ready=true FreshnessOK", stFresh)
	}
	htmlExternalRef := []byte(`<!DOCTYPE html><html><head><script src="https://example.invalid/app.js"></script></head><body>ok</body></html>`)
	cleanRes := p.ScanBytes(context.Background(), testTenantB, "offline.html", bytes.NewReader(htmlExternalRef))
	if cleanRes.Verdict != model.VerdictClean {
		t.Fatalf("fresh scan Verdict = %s (reason=%s detail=%s), want CLEAN", cleanRes.Verdict, cleanRes.Reason, cleanRes.Detail)
	}

	// Step clock to 8 days old (>7d runtime expiry).
	clockMu.Lock()
	currentNow = sigTime.Add(8 * 24 * time.Hour)
	clockMu.Unlock()

	stExpired := p.Status(context.Background())
	if stExpired.Ready || stExpired.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("8d status = %+v, want Ready=false FreshnessExpired", stExpired)
	}

	pdfPath := filepath.Join(env.stagingRoot, "queued.pdf")
	if err := os.WriteFile(pdfPath, makeCleanPDF(), testFilePerm); err != nil {
		t.Fatalf("write staged pdf: %v", err)
	}

	staleBytesRes := p.ScanBytes(context.Background(), testTenantB, "blocked.pdf", bytes.NewReader(makeCleanPDF()))
	if staleBytesRes.Verdict != model.VerdictError || staleBytesRes.Reason != model.ReasonStaleSignatures {
		t.Fatalf("stale ScanBytes = (%s, %s, %q), want (ERROR, stale_signatures)", staleBytesRes.Verdict, staleBytesRes.Reason, staleBytesRes.Detail)
	}
	if staleBytesRes.StorageRef != "" || staleBytesRes.DeliveredSHA256 != "" {
		t.Fatalf("stale ScanBytes must not write clean storage: %+v", staleBytesRes)
	}

	staleBatch := p.ScanPath(context.Background(), testTenantB, pdfPath)
	if staleBatch.Total != 1 || staleBatch.Error != 1 || staleBatch.Clean != 0 {
		t.Fatalf("stale ScanPath tallies = %+v, want Total=1 Error=1 Clean=0", staleBatch)
	}
	if staleBatch.Results[0].Verdict != model.VerdictError || staleBatch.Results[0].Reason != model.ReasonStaleSignatures {
		t.Fatalf("stale ScanPath result = %+v, want ERROR/stale_signatures", staleBatch.Results[0])
	}
	if staleBatch.Results[0].OriginalSHA256 != sha256Hex(makeCleanPDF()) {
		t.Fatalf("stale ScanPath OriginalSHA256 mismatch")
	}

	// Verify only the initial fresh clean object exists in cleanDir (no stale clean writes).
	cleanEntries, err := os.ReadDir(filepath.Join(env.cleanDir, "scans", testTenantB))
	if err != nil {
		t.Fatalf("ReadDir clean tenant: %v", err)
	}
	// Each clean object has 1 file + 1 .meta.json sidecar = 2 entries.
	if len(cleanEntries) != 2 {
		t.Fatalf("clean tenant entries = %d, want 2 (1 object + 1 meta)", len(cleanEntries))
	}
	if rt.calls.Load() != 0 {
		t.Fatalf("detected %d outbound HTTP calls during offline scan", rt.calls.Load())
	}

	records, err := env.audit.ListRecent(context.Background(), 10, testTenantB)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("audit records = %d, want 3 (1 clean + 2 stale refusals)", len(records))
	}
}

// Staging can outlast the freshness window; the engine interface must not have
// to duplicate the pipeline's readiness guard for the guard to hold.
type expiryDuringRead struct {
	io.Reader
	eng *stubEngine
}

func (r *expiryDuringRead) Read(b []byte) (int, error) {
	r.eng.mu.Lock()
	r.eng.statusInfo.SigAge = engine.FreshnessExpiryAge + time.Hour
	r.eng.mu.Unlock()
	return r.Reader.Read(b)
}

func TestPipelineExpiryDuringStaging(t *testing.T) {
	env := newTestEnv(t)
	eng := newReadyStubEngine()
	objects := &trackingObjectStore{inner: env.objects}
	p := scanner.NewPipeline(eng, env.audit, objects, scanner.Config{TempDir: env.tempDir})
	data := makeCleanPDF()
	res := p.ScanBytes(context.Background(), testTenantA, "expiry.pdf", &expiryDuringRead{Reader: bytes.NewReader(data), eng: eng})
	if res.Verdict != model.VerdictError || res.Reason != model.ReasonStaleSignatures {
		t.Fatalf("expiry during staging: got %+v, want ERROR/stale_signatures", res)
	}
	if eng.scanCalls.Load() != 0 || len(objects.putCleanRef) != 0 || countFilesRecursive(t, env.cleanDir) != 0 {
		t.Fatal("expired upload reached scanning or clean storage")
	}
	records, err := env.audit.ListRecent(context.Background(), 1, testTenantA)
	if err != nil || len(records) != 1 || records[0].OriginalSHA256 != sha256Hex(data) || records[0].Reason != model.ReasonStaleSignatures {
		t.Fatalf("expired scan audit: %+v, err=%v", records, err)
	}
	if entries, err := os.ReadDir(env.tempDir); err != nil || len(entries) != 0 {
		t.Fatalf("expired scan leaked staging: %v, err=%v", entries, err)
	}
}

type namedStubEngine struct {
	name string
	*stubEngine
}

func newNamedStubEngine(name, engVer, sigVer string) *namedStubEngine {
	st := newReadyStubEngine()
	st.statusInfo.Engine = name
	st.statusInfo.EngineVersion = engVer
	st.statusInfo.SigVersion = sigVer
	st.statusInfo.Detail = name + " signatures fresh"
	return &namedStubEngine{name: name, stubEngine: st}
}

func (e *namedStubEngine) Name() string {
	return e.name
}

func (e *namedStubEngine) Status(ctx context.Context) engine.StatusInfo {
	st := e.stubEngine.Status(ctx)
	st.Engine = e.name
	return st
}

func (e *namedStubEngine) ScanStream(ctx context.Context, r io.Reader, size int64) engine.EngineReport {
	rep := e.stubEngine.ScanStream(ctx, r, size)
	rep.Engine = e.name
	return rep
}

type rawCompositeStubEngine struct {
	name   string
	status engine.StatusInfo
	report engine.EngineReport
	calls  atomic.Int64
}

func (r *rawCompositeStubEngine) Name() string {
	return r.name
}

func (r *rawCompositeStubEngine) Status(_ context.Context) engine.StatusInfo {
	return r.status
}

func (r *rawCompositeStubEngine) ScanStream(_ context.Context, _ io.Reader, _ int64) engine.EngineReport {
	r.calls.Add(1)
	return r.report
}

func TestPipelineDualEngineAuditAndQuarantine(t *testing.T) {
	const (
		engine2Name    = "engine2"
		engine2Version = "2.5.0"
		engine2SigVer  = "27600, 20261117.1"
	)

	env := newTestEnv(t)
	objects := &trackingObjectStore{inner: env.objects}
	clamdStub := newNamedStubEngine(engine.DefaultEngineName, testEngineVersion, testSigVersion)
	engine2Stub := newNamedStubEngine(engine2Name, engine2Version, engine2SigVer)

	e2InfectedMarker := []byte("ENGINE2-INFECTED-MARKER")
	e2SuspectMarker := []byte("ENGINE2-SUSPECT-MARKER")
	engine2Stub.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		switch {
		case bytes.Contains(payload, e2InfectedMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Trojan.Commercial.E2",
				Detail:     "engine2 malware detection",
			}
		case bytes.Contains(payload, e2SuspectMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: "Heuristic.E2.Suspect",
				Detail:     "engine2 suspect heuristic",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}

	multi, err := engine.NewMultiEngine(clamdStub, engine2Stub)
	if err != nil {
		t.Fatalf("NewMultiEngine: %v", err)
	}
	p := scanner.NewPipeline(multi, env.audit, objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})

	wantSigs := []string{testSigVersion, "20261117.1"}

	// 1. Clean ScanBytes persists both EngineVersions (CLEAN, CLEAN) and deduplicated signatures.
	cleanPDF := makeCleanPDF()
	cleanRes := p.ScanBytes(context.Background(), testTenantA, "dual-clean.pdf", bytes.NewReader(cleanPDF))
	if cleanRes.Verdict != model.VerdictClean || cleanRes.StorageRef == "" || cleanRes.QuarantineRef != "" {
		t.Fatalf("dual clean ScanBytes = %+v, want CLEAN with StorageRef", cleanRes)
	}
	wantCleanEngines := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: engine2Name, Version: engine2Version, Verdict: model.VerdictClean},
	}
	if !reflect.DeepEqual(cleanRes.EngineVersions, wantCleanEngines) {
		t.Fatalf("clean EngineVersions = %+v, want %+v", cleanRes.EngineVersions, wantCleanEngines)
	}
	if !reflect.DeepEqual(cleanRes.SignatureVersions, wantSigs) {
		t.Fatalf("clean SignatureVersions = %+v, want %+v", cleanRes.SignatureVersions, wantSigs)
	}

	// 2. Engine-2-caught ScanBytes (clamd CLEAN, engine2 INFECTED) routes to quarantine and persists both verdicts.
	infectedPDF := append(makeCleanPDF(), e2InfectedMarker...)
	infRes := p.ScanBytes(context.Background(), testTenantA, "dual-e2-hit.pdf", bytes.NewReader(infectedPDF))
	if infRes.Verdict != model.VerdictInfected || infRes.Reason != model.ReasonMalware || infRes.ThreatRule != "Trojan.Commercial.E2" {
		t.Fatalf("dual infected ScanBytes = %+v, want INFECTED/malware/Trojan.Commercial.E2", infRes)
	}
	if infRes.StorageRef != "" || infRes.DeliveredSHA256 != "" || infRes.QuarantineRef == "" {
		t.Fatalf("dual infected routing mismatch: %+v", infRes)
	}
	wantInfEngines := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: engine2Name, Version: engine2Version, Verdict: model.VerdictInfected},
	}
	if !reflect.DeepEqual(infRes.EngineVersions, wantInfEngines) {
		t.Fatalf("infected EngineVersions = %+v, want %+v", infRes.EngineVersions, wantInfEngines)
	}
	if !reflect.DeepEqual(infRes.SignatureVersions, wantSigs) {
		t.Fatalf("infected SignatureVersions = %+v, want %+v", infRes.SignatureVersions, wantSigs)
	}
	qBytes, err := env.objects.OpenQuarantine(context.Background(), infRes.QuarantineRef)
	if err != nil || !bytes.Equal(qBytes, infectedPDF) {
		t.Fatalf("OpenQuarantine(%q) mismatch: err=%v len=%d", infRes.QuarantineRef, err, len(qBytes))
	}

	// 3. ScanPath batch processes clean + Engine-2 suspect/infected siblings with per-engine audit records.
	batchDir := filepath.Join(env.stagingRoot, "dual-batch")
	if err := os.MkdirAll(batchDir, testDirPerm); err != nil {
		t.Fatalf("mkdir batchDir: %v", err)
	}
	suspectMD := append([]byte("# Batch Doc\n"), e2SuspectMarker...)
	if err := os.WriteFile(filepath.Join(batchDir, "01-clean.pdf"), cleanPDF, testFilePerm); err != nil {
		t.Fatalf("write clean batch file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(batchDir, "02-suspect.md"), suspectMD, testFilePerm); err != nil {
		t.Fatalf("write suspect batch file: %v", err)
	}
	batch := p.ScanPath(context.Background(), testTenantA, batchDir)
	if batch.Total != 2 || batch.Clean != 1 || batch.Suspect != 1 || batch.Error != 0 {
		t.Fatalf("dual ScanPath tallies = %+v, want Total=2 Clean=1 Suspect=1", batch)
	}
	wantSuspectEngines := []model.EngineVersion{
		{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
		{Engine: engine2Name, Version: engine2Version, Verdict: model.VerdictSuspect},
	}
	if !reflect.DeepEqual(batch.Results[1].EngineVersions, wantSuspectEngines) {
		t.Fatalf("batch suspect EngineVersions = %+v, want %+v", batch.Results[1].EngineVersions, wantSuspectEngines)
	}
	if batch.Results[1].QuarantineRef == "" || batch.Results[1].StorageRef != "" {
		t.Fatalf("batch suspect must quarantine without clean write: %+v", batch.Results[1])
	}

	// Verify persisted SQLite/JSONL audit rows carry both engines and deduplicated signatures.
	records, err := env.audit.ListRecent(context.Background(), 10, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("audit record count = %d, want 4", len(records))
	}
	byID := make(map[string]model.AuditRecord, len(records))
	for _, rec := range records {
		byID[rec.ScanID] = rec
	}
	for _, expected := range []model.ScanResult{cleanRes, infRes, batch.Results[0], batch.Results[1]} {
		rec, ok := byID[expected.ScanID]
		if !ok {
			t.Fatalf("missing persisted audit record for %s", expected.ScanID)
		}
		if !reflect.DeepEqual(rec.EngineVersions, expected.EngineVersions) {
			t.Fatalf("persisted EngineVersions(%s) = %+v, want %+v", expected.ScanID, rec.EngineVersions, expected.EngineVersions)
		}
		if !reflect.DeepEqual(rec.SignatureVersions, expected.SignatureVersions) {
			t.Fatalf("persisted SignatureVersions(%s) = %+v, want %+v", expected.ScanID, rec.SignatureVersions, expected.SignatureVersions)
		}
	}
}

func TestPipelineDualEngineStatusFailClosed(t *testing.T) {
	const (
		engine2Name    = "engine2"
		engine2Version = "2.5.0"
		engine2SigVer  = "20261117.1"
	)

	t.Run("sub_engine_over_7d_expired_fails_closed", func(t *testing.T) {
		env := newTestEnv(t)
		objects := &trackingObjectStore{inner: env.objects}
		// Even if an engine wrapper erroneously marks composite Ready=true, Pipeline.Status
		// must fail closed to FreshnessExpired when any sub-status exceeds FreshnessExpiryAge.
		raw := &rawCompositeStubEngine{
			name: engine.MultiEngineName,
			status: engine.StatusInfo{
				Engine:         engine.MultiEngineName,
				Ready:          true,
				FreshnessLevel: engine.FreshnessOK,
				SubStatuses: []engine.StatusInfo{
					{
						Engine:         engine.DefaultEngineName,
						Ready:          true,
						EngineVersion:  testEngineVersion,
						SigVersion:     testSigVersion,
						SigAge:         time.Hour,
						FreshnessLevel: engine.FreshnessOK,
					},
					{
						Engine:         engine2Name,
						Ready:          true,
						EngineVersion:  engine2Version,
						SigVersion:     engine2SigVer,
						SigAge:         engine.FreshnessExpiryAge + time.Hour,
						FreshnessLevel: engine.FreshnessOK,
					},
				},
			},
		}
		p := scanner.NewPipeline(raw, env.audit, objects, scanner.Config{TempDir: env.tempDir})

		st := p.Status(context.Background())
		if st.Ready || st.FreshnessLevel != engine.FreshnessExpired {
			t.Fatalf("Status(expired sub) = %+v, want Ready=false FreshnessExpired", st)
		}
		if len(st.SubStatuses) != 2 || st.SubStatuses[1].Ready || st.SubStatuses[1].FreshnessLevel != engine.FreshnessExpired {
			t.Fatalf("SubStatuses[1] = %+v, want Ready=false FreshnessExpired", st.SubStatuses)
		}

		res := p.ScanBytes(context.Background(), testTenantA, "expired-sub.pdf", bytes.NewReader(makeCleanPDF()))
		if res.Verdict != model.VerdictError || res.Reason != model.ReasonStaleSignatures {
			t.Fatalf("ScanBytes(expired sub) = (%s, %s), want (ERROR, stale_signatures)", res.Verdict, res.Reason)
		}
		if raw.calls.Load() != 0 || len(objects.putCleanRef) != 0 {
			t.Fatalf("expired sub-engine invoked ScanStream (%d) or wrote clean storage (%d)", raw.calls.Load(), len(objects.putCleanRef))
		}
		if len(res.EngineVersions) != 2 || res.EngineVersions[0].Engine != engine.DefaultEngineName || res.EngineVersions[1].Engine != engine2Name {
			t.Fatalf("expired EngineVersions = %+v, want both clamd and engine2", res.EngineVersions)
		}
		if !reflect.DeepEqual(res.SignatureVersions, []string{testSigVersion, engine2SigVer}) {
			t.Fatalf("expired SignatureVersions = %+v, want [%s %s]", res.SignatureVersions, testSigVersion, engine2SigVer)
		}
	})

	t.Run("sub_engine_unreachable_and_mid_scan_error_fail_closed", func(t *testing.T) {
		env := newTestEnv(t)
		objects := &trackingObjectStore{inner: env.objects}
		clamdStub := newNamedStubEngine(engine.DefaultEngineName, testEngineVersion, testSigVersion)
		engine2Stub := newNamedStubEngine(engine2Name, engine2Version, engine2SigVer)
		multi, err := engine.NewMultiEngine(clamdStub, engine2Stub)
		if err != nil {
			t.Fatalf("NewMultiEngine: %v", err)
		}
		p := scanner.NewPipeline(multi, env.audit, objects, scanner.Config{TempDir: env.tempDir})

		// Sub-engine unready on Status -> fail closed with ReasonScannerError.
		engine2Stub.mu.Lock()
		engine2Stub.statusInfo.Ready = false
		engine2Stub.statusInfo.FreshnessLevel = engine.FreshnessUnreachable
		engine2Stub.statusInfo.Detail = "engine2 sidecar connection refused"
		engine2Stub.mu.Unlock()

		stDown := p.Status(context.Background())
		if stDown.Ready || stDown.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("Status(engine2 down) = %+v, want Ready=false FreshnessUnreachable", stDown)
		}
		resDown := p.ScanBytes(context.Background(), testTenantA, "down-sub.pdf", bytes.NewReader(makeCleanPDF()))
		if resDown.Verdict != model.VerdictError || resDown.Reason != model.ReasonScannerError {
			t.Fatalf("ScanBytes(engine2 down) = (%s, %s), want (ERROR, scanner_error)", resDown.Verdict, resDown.Reason)
		}
		if len(objects.putCleanRef) != 0 {
			t.Fatalf("unready sub-engine wrote clean object")
		}

		// Sub-engine ready on Status, but fails mid-scan (clamd CLEAN + engine2 ERROR) -> ERROR > CLEAN.
		engine2Stub.mu.Lock()
		engine2Stub.statusInfo.Ready = true
		engine2Stub.statusInfo.FreshnessLevel = engine.FreshnessOK
		engine2Stub.statusInfo.Detail = "ready"
		engine2Stub.scanHandler = func(_ context.Context, _ []byte) engine.EngineReport {
			return engine.EngineReport{
				Verdict: model.VerdictError,
				Reason:  model.ReasonScannerError,
				Detail:  "engine2 scan timeout",
			}
		}
		engine2Stub.mu.Unlock()

		resErr := p.ScanBytes(context.Background(), testTenantA, "mid-err.pdf", bytes.NewReader(makeCleanPDF()))
		if resErr.Verdict != model.VerdictError || resErr.Reason != model.ReasonScannerError {
			t.Fatalf("ScanBytes(mid-scan err) = (%s, %s), want (ERROR, scanner_error)", resErr.Verdict, resErr.Reason)
		}
		if resErr.StorageRef != "" || resErr.QuarantineRef != "" || len(objects.putCleanRef) != 0 {
			t.Fatalf("mid-scan error must not store clean or quarantine object: %+v", resErr)
		}
		wantErrEngines := []model.EngineVersion{
			{Engine: engine.DefaultEngineName, Version: testEngineVersion, Verdict: model.VerdictClean},
			{Engine: engine2Name, Version: engine2Version, Verdict: model.VerdictError},
		}
		if !reflect.DeepEqual(resErr.EngineVersions, wantErrEngines) {
			t.Fatalf("mid-scan error EngineVersions = %+v, want %+v", resErr.EngineVersions, wantErrEngines)
		}
	})
}

type failingPutQuarantineStore struct {
	store.ObjectStore
	failErr error
}

func (f *failingPutQuarantineStore) PutQuarantine(_ context.Context, _ string, _ []byte) (string, error) {
	return "", f.failErr
}

func TestPipelineArea5CDRRebuildAndDualHashes(t *testing.T) {
	t.Run("strips_active_pdf_and_docx_quarantines_original_and_preserves_area1_rules", func(t *testing.T) {
		env := newTestEnv(t)
		objects := &trackingObjectStore{inner: env.objects}
		eng := newReadyStubEngine()
		malwareMarker := []byte("EICAR-CDR-MARKER")
		eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
			if bytes.Contains(payload, malwareMarker) {
				return engine.EngineReport{
					Verdict:    model.VerdictInfected,
					Reason:     model.ReasonMalware,
					ThreatRule: "Win.Test.EICAR_CDR",
					Detail:     "malware detected before cdr",
				}
			}
			return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
		}

		p := scanner.NewPipeline(eng, env.audit, objects, scanner.Config{
			StagingRoot: env.stagingRoot,
			TempDir:     env.tempDir,
			AreaMode:    scanner.AreaModeArea5CDR,
		})

		activePDF := makeActiveJSPDF()
		macroDOCX := makeTestDOCX(t, map[string][]byte{
			"word/vbaProject.bin": []byte("vba-macro-bytes"),
		})
		ddeDOCX := makeTestDOCX(t, map[string][]byte{
			"word/document.xml": []byte(`<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:fldSimple w:instr="DDEAUTO calc.exe"/><w:r><w:t>Safe body</w:t></w:r></w:p></w:body></w:document>`),
		})
		cleanPDF := makeCleanPDF()
		cleanDOCX := makeTestDOCX(t, nil)
		exifMarker := []byte("Exif\x00\x00CAMERA-GPS")
		trailingEOF := []byte("TRAILING-DATA")
		dirtyJPEG := makeJPEGWithEXIFAndTrailing(t, exifMarker, trailingEOF)
		cleanHTML := []byte("<!DOCTYPE html><html><body><p>Area5</p></body></html>")

		// 1. Active PDF is rebuilt clean, original quarantined, dual hashes distinct.
		pdfRes := p.ScanBytes(context.Background(), testTenantA, "active.pdf", bytes.NewReader(activePDF))
		if pdfRes.Verdict != model.VerdictClean || pdfRes.Reason != model.ReasonNone {
			t.Fatalf("active pdf in area5_cdr = (%s, %s, %q), want CLEAN", pdfRes.Verdict, pdfRes.Reason, pdfRes.Detail)
		}
		if pdfRes.OriginalSHA256 != sha256Hex(activePDF) {
			t.Fatalf("active pdf OriginalSHA256 = %q, want %q", pdfRes.OriginalSHA256, sha256Hex(activePDF))
		}
		if pdfRes.DeliveredSHA256 == "" || pdfRes.DeliveredSHA256 == pdfRes.OriginalSHA256 {
			t.Fatalf("active pdf DeliveredSHA256 = %q, must be non-empty and differ from OriginalSHA256 %q", pdfRes.DeliveredSHA256, pdfRes.OriginalSHA256)
		}
		if pdfRes.StorageRef == "" || pdfRes.QuarantineRef == "" {
			t.Fatalf("active pdf refs = (storage=%q, quarantine=%q), want both non-empty", pdfRes.StorageRef, pdfRes.QuarantineRef)
		}
		qPDF, err := env.objects.OpenQuarantine(context.Background(), pdfRes.QuarantineRef)
		if err != nil || !bytes.Equal(qPDF, activePDF) {
			t.Fatalf("OpenQuarantine(%q) mismatch: err=%v len=%d", pdfRes.QuarantineRef, err, len(qPDF))
		}
		rcPDF, metaPDF, err := env.objects.OpenClean(context.Background(), pdfRes.StorageRef)
		if err != nil {
			t.Fatalf("OpenClean(%q): %v", pdfRes.StorageRef, err)
		}
		cleanPDFBytes, err := io.ReadAll(rcPDF)
		_ = rcPDF.Close()
		if err != nil || sha256Hex(cleanPDFBytes) != pdfRes.DeliveredSHA256 || metaPDF.SHA256 != pdfRes.DeliveredSHA256 {
			t.Fatalf("rebuilt clean PDF digest mismatch: err=%v meta=%+v", err, metaPDF)
		}
		verifyPDFPath := filepath.Join(t.TempDir(), "verified.pdf")
		if err := os.WriteFile(verifyPDFPath, cleanPDFBytes, testFilePerm); err != nil {
			t.Fatalf("write verified pdf: %v", err)
		}
		if fnd, err := inspect.InspectPDF(verifyPDFPath); err != nil || fnd.Blocked {
			t.Fatalf("post-CDR InspectPDF failed: finding=%+v err=%v", fnd, err)
		}

		// 2. Macro DOCX & DDE DOCX are rebuilt clean, originals quarantined, dual hashes distinct.
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{name: "macros.docx", data: macroDOCX},
			{name: "dde.docx", data: ddeDOCX},
		} {
			docxRes := p.ScanBytes(context.Background(), testTenantA, tc.name, bytes.NewReader(tc.data))
			if docxRes.Verdict != model.VerdictClean || docxRes.Reason != model.ReasonNone {
				t.Fatalf("%s in area5_cdr = (%s, %s, %q), want CLEAN", tc.name, docxRes.Verdict, docxRes.Reason, docxRes.Detail)
			}
			if docxRes.OriginalSHA256 != sha256Hex(tc.data) || docxRes.DeliveredSHA256 == "" || docxRes.DeliveredSHA256 == docxRes.OriginalSHA256 {
				t.Fatalf("%s hashes invalid: orig=%q delivered=%q", tc.name, docxRes.OriginalSHA256, docxRes.DeliveredSHA256)
			}
			if docxRes.StorageRef == "" || docxRes.QuarantineRef == "" {
				t.Fatalf("%s missing StorageRef (%q) or QuarantineRef (%q)", tc.name, docxRes.StorageRef, docxRes.QuarantineRef)
			}
			qDOCX, err := env.objects.OpenQuarantine(context.Background(), docxRes.QuarantineRef)
			if err != nil || !bytes.Equal(qDOCX, tc.data) {
				t.Fatalf("OpenQuarantine(%s) mismatch: err=%v", tc.name, err)
			}
			rcDOCX, _, err := env.objects.OpenClean(context.Background(), docxRes.StorageRef)
			if err != nil {
				t.Fatalf("OpenClean(%s): %v", tc.name, err)
			}
			cleanDOCXBytes, err := io.ReadAll(rcDOCX)
			_ = rcDOCX.Close()
			if err != nil || sha256Hex(cleanDOCXBytes) != docxRes.DeliveredSHA256 {
				t.Fatalf("rebuilt %s digest mismatch: err=%v", tc.name, err)
			}
			verifyDOCXPath := filepath.Join(t.TempDir(), "verified-"+tc.name)
			if err := os.WriteFile(verifyDOCXPath, cleanDOCXBytes, testFilePerm); err != nil {
				t.Fatalf("write verified docx: %v", err)
			}
			if fnd, err := inspect.InspectDOCX(verifyDOCXPath); err != nil || fnd.Blocked {
				t.Fatalf("post-CDR InspectDOCX(%s) failed: finding=%+v err=%v", tc.name, fnd, err)
			}
		}

		// 3. Already-clean PDF & DOCX deliver without quarantine and keep identical SHA-256.
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{name: "clean.pdf", data: cleanPDF},
			{name: "clean.docx", data: cleanDOCX},
		} {
			res := p.ScanBytes(context.Background(), testTenantA, tc.name, bytes.NewReader(tc.data))
			if res.Verdict != model.VerdictClean || res.QuarantineRef != "" || res.StorageRef == "" || res.DeliveredSHA256 != res.OriginalSHA256 {
				t.Fatalf("already-clean %s = %+v, want CLEAN with no quarantine and matching hashes", tc.name, res)
			}
		}

		// 4. Area 1 image re-encoding and HTML safe-attachment headers remain preserved in area5_cdr.
		imgRes := p.ScanBytes(context.Background(), testTenantA, "photo.jpg", bytes.NewReader(dirtyJPEG))
		if imgRes.Verdict != model.VerdictClean || imgRes.DeliveredSHA256 == imgRes.OriginalSHA256 || imgRes.QuarantineRef != "" {
			t.Fatalf("image in area5_cdr = %+v, want re-encoded CLEAN", imgRes)
		}
		htmlRes := p.ScanBytes(context.Background(), testTenantA, "report.html", bytes.NewReader(cleanHTML))
		if htmlRes.Verdict != model.VerdictClean || !strings.HasPrefix(htmlRes.Headers["Content-Disposition"], "attachment;") || htmlRes.Headers["X-Content-Type-Options"] != "nosniff" {
			t.Fatalf("html in area5_cdr = %+v, want CLEAN with attachment/nosniff headers", htmlRes)
		}

		// 5. Encrypted, unrebuildable, wrong_type, and malware files still fail closed in quarantine.
		corruptDOCX := makeTestDOCX(t, map[string][]byte{
			"word/document.xml": []byte(`<?xml version="1.0"?><w:document><unclosed`),
		})
		corruptPDF := []byte("%PDF-1.4\nnot-a-valid-xref-pdf\n%%EOF\n")
		failCases := []struct {
			name        string
			data        []byte
			wantVerdict model.Verdict
			wantReason  model.Reason
		}{
			{name: "locked.pdf", data: makeEncryptedPDF(t, cleanPDF), wantVerdict: model.VerdictBlocked, wantReason: model.ReasonEncrypted},
			{name: "corrupt.pdf", data: corruptPDF, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonUnrebuildable},
			{name: "corrupt.docx", data: corruptDOCX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonUnrebuildable},
			{name: "bad.pdf", data: []byte("plain text"), wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
			{name: "infected.pdf", data: append(makeCleanPDF(), malwareMarker...), wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		}
		for _, tc := range failCases {
			res := p.ScanBytes(context.Background(), testTenantA, tc.name, bytes.NewReader(tc.data))
			if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason || res.StorageRef != "" || res.DeliveredSHA256 != "" || res.QuarantineRef == "" {
				t.Fatalf("fail-closed %s = %+v, want (%s, %s) quarantined with empty clean refs", tc.name, res, tc.wantVerdict, tc.wantReason)
			}
		}

		// Verify audit records hold dual hashes for rebuilt files and empty delivered hashes for blocked files.
		records, err := env.audit.ListRecent(context.Background(), 50, testTenantA)
		if err != nil {
			t.Fatalf("ListRecent: %v", err)
		}
		if len(records) != 12 {
			t.Fatalf("audit count = %d, want 12", len(records))
		}
		byID := make(map[string]model.AuditRecord, len(records))
		for _, rec := range records {
			byID[rec.ScanID] = rec
		}
		if rec := byID[pdfRes.ScanID]; rec.OriginalSHA256 != pdfRes.OriginalSHA256 || rec.DeliveredSHA256 != pdfRes.DeliveredSHA256 || rec.QuarantineRef != pdfRes.QuarantineRef || rec.StorageRef != pdfRes.StorageRef {
			t.Fatalf("persisted CDR PDF audit record mismatch: %+v vs %+v", rec, pdfRes)
		}
	})

	t.Run("fails_closed_on_quarantine_failure_audit_rollback_and_invalid_mode", func(t *testing.T) {
		env := newTestEnv(t)
		eng := newReadyStubEngine()
		activePDF := makeActiveJSPDF()

		// Quarantine failure before PutClean leaves clean storage empty.
		qFailObj := &failingPutQuarantineStore{
			ObjectStore: env.objects,
			failErr:     errors.New("quarantine disk full"),
		}
		pQFail := scanner.NewPipeline(eng, env.audit, qFailObj, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea5CDR,
		})
		resQFail := pQFail.ScanBytes(context.Background(), testTenantA, "active.pdf", bytes.NewReader(activePDF))
		if resQFail.Verdict != model.VerdictError || resQFail.Reason != model.ReasonScannerError || resQFail.StorageRef != "" {
			t.Fatalf("quarantine failure = %+v, want ERROR without clean write", resQFail)
		}
		if countFilesRecursive(t, env.cleanDir) != 0 {
			t.Fatalf("cleanDir must remain empty when CDR quarantine fails")
		}

		// Audit failure after PutQuarantine + PutClean rolls back the clean rebuilt object.
		auditFail := &failingAuditStore{
			inner:   env.audit,
			failErr: errors.New("audit insert failed"),
		}
		auditFail.failActive.Store(true)
		pAuditFail := scanner.NewPipeline(eng, auditFail, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea5CDR,
		})
		resAuditFail := pAuditFail.ScanBytes(context.Background(), testTenantA, "active.pdf", bytes.NewReader(activePDF))
		if resAuditFail.Verdict != model.VerdictError || resAuditFail.Reason != model.ReasonScannerError || resAuditFail.StorageRef != "" || resAuditFail.DeliveredSHA256 != "" {
			t.Fatalf("audit failure = %+v, want ERROR with cleared clean refs", resAuditFail)
		}
		if countFilesRecursive(t, env.cleanDir) != 0 {
			t.Fatalf("cleanDir must be rolled back on audit failure")
		}

		// Area 1 mode still refuses active PDF (behavior unchanged).
		pArea1 := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: scanner.AreaModeArea1Refuse,
		})
		resArea1 := pArea1.ScanBytes(context.Background(), testTenantA, "active.pdf", bytes.NewReader(activePDF))
		if resArea1.Verdict != model.VerdictBlocked || resArea1.Reason != model.ReasonActiveContent || resArea1.StorageRef != "" {
			t.Fatalf("area1_refuse active.pdf = %+v, want BLOCKED/active_content", resArea1)
		}

		// Unknown AreaMode fails closed.
		pBadMode := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
			TempDir:  env.tempDir,
			AreaMode: "unknown_mode",
		})
		resBadMode := pBadMode.ScanBytes(context.Background(), testTenantA, "active.pdf", bytes.NewReader(activePDF))
		if resBadMode.Verdict != model.VerdictError || resBadMode.Reason != model.ReasonScannerError {
			t.Fatalf("unknown area mode = %+v, want ERROR/scanner_error", resBadMode)
		}
	})
}

const (
	testCFBFLittleEndian   uint16 = 0xFFFE
	testCFBFVersion3       uint16 = 3
	testCFBFShiftV3        uint16 = 9
	testCFBFSectorSizeV3          = 1 << testCFBFShiftV3
	testCFBFMiniShift      uint16 = 6
	testCFBFMiniCutoff     uint32 = 4096
	testCFBFHeaderDifatCnt        = 109
	testCFBFDirEntrySize          = 128
	testCFBFTailFreeSect   uint32 = 0xFFFFFFFF
	testCFBFEndOfChain     uint32 = 0xFFFFFFFE
	testCFBFFatSect        uint32 = 0xFFFFFFFD
	testCFBFNoStream       uint32 = 0xFFFFFFFF
	testCFBFObjStorage     byte   = 1
	testCFBFObjStream      byte   = 2
	testCFBFObjRoot        byte   = 5
	testCFBFWordMagic      uint16 = 0xA5EC
	testCFBFWordFlagsOff          = 0x0A
	testCFBFWordEncrypted  uint16 = 0x0100
	testCFBFExcelBOF       uint16 = 0x0809
	testCFBFExcelFilePass  uint16 = 0x002F
	testCFBFExcelEOF       uint16 = 0x000A
	testCFBFStreamMinSize         = 4096
	testCFBFDirNameLenOff         = 0x40
	testCFBFDirObjTypeOff         = 0x42
	testCFBFDirLeftOff            = 0x44
	testCFBFDirRightOff           = 0x48
	testCFBFDirChildOff           = 0x4C
	testCFBFDirStartOff           = 0x74
	testCFBFDirSizeOff            = 0x78
	testCFBFHdrVersionOff         = 0x1A
	testCFBFHdrOrderOff           = 0x1C
	testCFBFHdrShiftOff           = 0x1E
	testCFBFHdrMiniShOff          = 0x20
	testCFBFHdrFatCntOff          = 0x2C
	testCFBFHdrDirStartOff        = 0x30
	testCFBFHdrCutoffOff          = 0x38
	testCFBFHdrMiniFatOff         = 0x3C
	testCFBFHdrDifatStart         = 0x44
	testCFBFHdrDifatOff           = 0x4C
	testUint32Bytes               = 4
	testUint16Align               = 2
	// Sector 0 holds the FAT and sector 1 the directory, so stream data starts at
	// sector 2; the directory sits after the 512-byte header block and the FAT sector.
	testCFBFFirstDataSect      uint32 = 2
	testCFBFDirFileOff                = 2 * testCFBFSectorSizeV3
	testBIFFRecordHeaderLen           = 4
	testBIFFLenFieldOff               = 2
	testBIFFBOFPayloadLen      uint16 = 16
	testBIFFFilePassPayloadLen        = testUint32Bytes
)

var testOLE2Magic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

type testOLE2Stream struct {
	name string
	data []byte
}

func makeZipOOXML(t *testing.T, baseEntries, extraEntries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	merged := make(map[string][]byte, len(baseEntries)+len(extraEntries))
	for k, v := range baseEntries {
		merged[k] = v
	}
	for k, v := range extraEntries {
		merged[k] = v
	}
	for name, data := range merged {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func makeTestXLSX(t *testing.T, extraEntries map[string][]byte) []byte {
	t.Helper()
	base := map[string][]byte{
		"[Content_Types].xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`</Types>`),
		"xl/workbook.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
			`<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets>` +
			`</workbook>`),
		"xl/worksheets/sheet1.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData></worksheet>`),
	}
	return makeZipOOXML(t, base, extraEntries)
}

func makeTestPPTX(t *testing.T, extraEntries map[string][]byte) []byte {
	t.Helper()
	base := map[string][]byte{
		"[Content_Types].xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>` +
			`</Types>`),
		"ppt/presentation.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>`),
		"ppt/slides/slide1.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">` +
			`<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide 1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>`),
	}
	return makeZipOOXML(t, base, extraEntries)
}

func writeTestCFBFDirEntry(dst []byte, name string, objType byte, left, right, child, startSect uint32, streamSize uint64) {
	u16 := utf16.Encode([]rune(name))
	for i, cu := range u16 {
		binary.LittleEndian.PutUint16(dst[i*testUint16Align:], cu)
	}
	binary.LittleEndian.PutUint16(dst[testCFBFDirNameLenOff:], uint16((len(u16)+1)*testUint16Align))
	dst[testCFBFDirObjTypeOff] = objType
	binary.LittleEndian.PutUint32(dst[testCFBFDirLeftOff:], left)
	binary.LittleEndian.PutUint32(dst[testCFBFDirRightOff:], right)
	binary.LittleEndian.PutUint32(dst[testCFBFDirChildOff:], child)
	binary.LittleEndian.PutUint32(dst[testCFBFDirStartOff:], startSect)
	binary.LittleEndian.PutUint64(dst[testCFBFDirSizeOff:], streamSize)
}

func buildTestOLE2(streams []testOLE2Stream) []byte {
	const sectorSize = testCFBFSectorSizeV3
	starts := make([]uint32, len(streams))
	nextSector := testCFBFFirstDataSect
	for i, st := range streams {
		if len(st.data) == 0 {
			starts[i] = testCFBFEndOfChain
			continue
		}
		starts[i] = nextSector
		nextSector += uint32((len(st.data) + sectorSize - 1) / sectorSize)
	}
	buf := make([]byte, (1+int(nextSector))*sectorSize)
	copy(buf, testOLE2Magic)
	binary.LittleEndian.PutUint16(buf[testCFBFHdrVersionOff:], testCFBFVersion3)
	binary.LittleEndian.PutUint16(buf[testCFBFHdrOrderOff:], testCFBFLittleEndian)
	binary.LittleEndian.PutUint16(buf[testCFBFHdrShiftOff:], testCFBFShiftV3)
	binary.LittleEndian.PutUint16(buf[testCFBFHdrMiniShOff:], testCFBFMiniShift)
	binary.LittleEndian.PutUint32(buf[testCFBFHdrFatCntOff:], 1)
	binary.LittleEndian.PutUint32(buf[testCFBFHdrDirStartOff:], 1)
	binary.LittleEndian.PutUint32(buf[testCFBFHdrCutoffOff:], testCFBFMiniCutoff)
	binary.LittleEndian.PutUint32(buf[testCFBFHdrMiniFatOff:], testCFBFEndOfChain)
	binary.LittleEndian.PutUint32(buf[testCFBFHdrDifatStart:], testCFBFEndOfChain)
	for i := 0; i < testCFBFHeaderDifatCnt; i++ {
		binary.LittleEndian.PutUint32(buf[testCFBFHdrDifatOff+i*testUint32Bytes:], testCFBFTailFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[testCFBFHdrDifatOff:], 0)

	fatOff := sectorSize
	fatEntries := sectorSize / testUint32Bytes
	for i := 0; i < fatEntries; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*testUint32Bytes:], testCFBFTailFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff:], testCFBFFatSect)
	binary.LittleEndian.PutUint32(buf[fatOff+testUint32Bytes:], testCFBFEndOfChain)

	for i, st := range streams {
		if len(st.data) == 0 {
			continue
		}
		nSects := (len(st.data) + sectorSize - 1) / sectorSize
		start := starts[i]
		for s := 0; s < nSects; s++ {
			sect := start + uint32(s)
			next := testCFBFEndOfChain
			if s+1 < nSects {
				next = sect + 1
			}
			binary.LittleEndian.PutUint32(buf[fatOff+int(sect)*testUint32Bytes:], next)
			dataStart := s * sectorSize
			dataEnd := dataStart + sectorSize
			if dataEnd > len(st.data) {
				dataEnd = len(st.data)
			}
			copy(buf[(1+int(sect))*sectorSize:], st.data[dataStart:dataEnd])
		}
	}

	dirOff := testCFBFDirFileOff
	writeTestCFBFDirEntry(buf[dirOff:], "Root Entry", testCFBFObjRoot, testCFBFNoStream, testCFBFNoStream, 1, testCFBFEndOfChain, 0)
	for i, st := range streams {
		right := testCFBFNoStream
		if i+1 < len(streams) {
			right = uint32(i + 2)
		}
		writeTestCFBFDirEntry(buf[dirOff+(i+1)*testCFBFDirEntrySize:], st.name, testCFBFObjStream, testCFBFNoStream, right, testCFBFNoStream, starts[i], uint64(len(st.data)))
	}
	return buf
}

func buildTestNestedOLE2(rootStreamName string, rootData []byte, storageName, childName string) []byte {
	raw := buildTestOLE2([]testOLE2Stream{{name: rootStreamName, data: rootData}})
	dirOff := testCFBFDirFileOff
	writeTestCFBFDirEntry(raw[dirOff+testCFBFDirEntrySize:], rootStreamName, testCFBFObjStream, testCFBFNoStream, 2, testCFBFNoStream, 2, uint64(len(rootData)))
	writeTestCFBFDirEntry(raw[dirOff+2*testCFBFDirEntrySize:], storageName, testCFBFObjStorage, testCFBFNoStream, testCFBFNoStream, 3, testCFBFEndOfChain, 0)
	writeTestCFBFDirEntry(raw[dirOff+3*testCFBFDirEntrySize:], childName, testCFBFObjStream, testCFBFNoStream, testCFBFNoStream, testCFBFNoStream, testCFBFEndOfChain, 0)
	return raw
}

func makeTestWordFIB(encrypted bool) []byte {
	fib := make([]byte, testCFBFStreamMinSize)
	binary.LittleEndian.PutUint16(fib[0:], testCFBFWordMagic)
	if encrypted {
		binary.LittleEndian.PutUint16(fib[testCFBFWordFlagsOff:], testCFBFWordEncrypted)
	}
	return fib
}

func makeTestExcelBIFF(encrypted bool) []byte {
	biff := make([]byte, testCFBFStreamMinSize)
	binary.LittleEndian.PutUint16(biff[0:], testCFBFExcelBOF)
	binary.LittleEndian.PutUint16(biff[testBIFFLenFieldOff:], testBIFFBOFPayloadLen)
	off := testBIFFRecordHeaderLen + int(testBIFFBOFPayloadLen)
	if encrypted {
		binary.LittleEndian.PutUint16(biff[off:], testCFBFExcelFilePass)
		binary.LittleEndian.PutUint16(biff[off+testBIFFLenFieldOff:], testBIFFFilePassPayloadLen)
		off += testBIFFRecordHeaderLen + testBIFFFilePassPayloadLen
	}
	binary.LittleEndian.PutUint16(biff[off:], testCFBFExcelEOF)
	binary.LittleEndian.PutUint16(biff[off+testBIFFLenFieldOff:], 0)
	return biff
}

func makeTestDOC() []byte {
	return buildTestOLE2([]testOLE2Stream{{name: "WordDocument", data: makeTestWordFIB(false)}})
}

func makeTestXLS() []byte {
	return buildTestOLE2([]testOLE2Stream{{name: "Workbook", data: makeTestExcelBIFF(false)}})
}

func makeTestPPT() []byte {
	pptStream := make([]byte, testCFBFStreamMinSize)
	copy(pptStream, "clean-ppt-stream")
	return buildTestOLE2([]testOLE2Stream{{name: "PowerPoint Document", data: pptStream}})
}

func readJSONLAuditRecords(t *testing.T, jsonlPath string) map[string]model.AuditRecord {
	t.Helper()
	f, err := os.Open(jsonlPath)
	if err != nil {
		t.Fatalf("open jsonl %q: %v", jsonlPath, err)
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]model.AuditRecord)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec model.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal jsonl audit line: %v", err)
		}
		out[rec.ScanID] = rec
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan jsonl %q: %v", jsonlPath, err)
	}
	return out
}

func TestPipelineExtendedFormatsCleanAndRefusals(t *testing.T) {
	env := newTestEnv(t)
	objects := &trackingObjectStore{inner: env.objects}
	eng := newReadyStubEngine()

	malwareMarker := []byte("EICAR-EXTENDED-MARKER")
	eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		if bytes.Contains(payload, malwareMarker) {
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: "Win.Test.EICAR_EXT-1",
				Detail:     "malware matched extended payload",
			}
		}
		return engine.EngineReport{Verdict: model.VerdictClean, Reason: model.ReasonNone}
	}

	p := scanner.NewPipeline(eng, env.audit, objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea5CDR,
	})

	cleanXLSX := makeTestXLSX(t, nil)
	cleanPPTX := makeTestPPTX(t, nil)
	cleanDOC := makeTestDOC()
	cleanXLS := makeTestXLS()
	cleanPPT := makeTestPPT()
	cleanTXT := []byte("Plain text upload report line 1.\nLine 2.\n")
	cleanXML := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<report><status>ok</status></report>\n")
	cleanSVG := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\"><rect width=\"24\" height=\"24\"/></svg>\n")

	cleanCases := []struct {
		name           string
		filename       string
		data           []byte
		wantType       model.FileType
		wantMIME       string
		wantSafeHeader bool
	}{
		{
			name:     "xlsx_clean",
			filename: "budget.xlsx",
			data:     cleanXLSX,
			wantType: model.FileTypeXLSX,
			wantMIME: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		},
		{
			name:     "xls_clean",
			filename: "ledger.xls",
			data:     cleanXLS,
			wantType: model.FileTypeXLS,
			wantMIME: "application/vnd.ms-excel",
		},
		{
			name:     "doc_clean",
			filename: "memo.doc",
			data:     cleanDOC,
			wantType: model.FileTypeDOC,
			wantMIME: "application/msword",
		},
		{
			name:     "ppt_clean",
			filename: "deck.ppt",
			data:     cleanPPT,
			wantType: model.FileTypePPT,
			wantMIME: "application/vnd.ms-powerpoint",
		},
		{
			name:     "pptx_clean",
			filename: "slides.pptx",
			data:     cleanPPTX,
			wantType: model.FileTypePPTX,
			wantMIME: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
		},
		{
			name:           "txt_clean_safe_headers",
			filename:       "notes.txt",
			data:           cleanTXT,
			wantType:       model.FileTypeTXT,
			wantMIME:       "text/plain; charset=utf-8",
			wantSafeHeader: true,
		},
		{
			name:           "xml_clean_safe_headers",
			filename:       "config.xml",
			data:           cleanXML,
			wantType:       model.FileTypeXML,
			wantMIME:       "application/xml; charset=utf-8",
			wantSafeHeader: true,
		},
		{
			name:           "svg_clean_safe_headers",
			filename:       "logo.svg",
			data:           cleanSVG,
			wantType:       model.FileTypeSVG,
			wantMIME:       "image/svg+xml",
			wantSafeHeader: true,
		},
	}

	wantAudit := make(map[string]model.AuditRecord)
	for _, tc := range cleanCases {
		t.Run("clean/"+tc.name, func(t *testing.T) {
			res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
			wantAudit[res.ScanID] = res.ToAuditRecord(time.Now())
			if res.Verdict != model.VerdictClean || res.Reason != model.ReasonNone {
				t.Fatalf("Verdict/Reason = (%s, %s, %q), want CLEAN", res.Verdict, res.Reason, res.Detail)
			}
			if res.FileType != tc.wantType {
				t.Fatalf("FileType = %q, want %q", res.FileType, tc.wantType)
			}
			if res.StorageRef == "" || res.QuarantineRef != "" {
				t.Fatalf("unexpected refs: StorageRef=%q QuarantineRef=%q", res.StorageRef, res.QuarantineRef)
			}
			if res.DeliveredSHA256 != sha256Hex(tc.data) || res.OriginalSHA256 != res.DeliveredSHA256 {
				t.Fatalf("SHA mismatch: orig=%q delivered=%q", res.OriginalSHA256, res.DeliveredSHA256)
			}

			rc, meta, err := env.objects.OpenClean(context.Background(), res.StorageRef)
			if err != nil {
				t.Fatalf("OpenClean(%q): %v", res.StorageRef, err)
			}
			delivered, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil || !bytes.Equal(delivered, tc.data) {
				t.Fatalf("clean payload mismatch: err=%v len=%d", readErr, len(delivered))
			}
			if meta.ContentType != tc.wantMIME {
				t.Fatalf("CleanMeta.ContentType = %q, want %q", meta.ContentType, tc.wantMIME)
			}
			if tc.wantSafeHeader {
				wantDisposition := fmt.Sprintf("attachment; filename=%q", tc.filename)
				if res.Headers["Content-Disposition"] != wantDisposition || res.Headers["X-Content-Type-Options"] != "nosniff" {
					t.Fatalf("res.Headers = %+v, want attachment (%q) + nosniff", res.Headers, wantDisposition)
				}
				if meta.Headers["Content-Disposition"] != wantDisposition || meta.Headers["X-Content-Type-Options"] != "nosniff" {
					t.Fatalf("meta.Headers = %+v, want attachment (%q) + nosniff", meta.Headers, wantDisposition)
				}
			} else if len(res.Headers) != 0 || len(meta.Headers) != 0 {
				t.Fatalf("expected empty headers for %s, got res=%+v meta=%+v", tc.wantType, res.Headers, meta.Headers)
			}
		})
	}

	infectedXLSX := makeTestXLSX(t, map[string][]byte{"xl/sharedStrings.xml": malwareMarker})
	infectedPPTX := makeTestPPTX(t, map[string][]byte{"ppt/notes.bin": malwareMarker})
	infectedDOC := buildTestOLE2([]testOLE2Stream{{name: "WordDocument", data: append(makeTestWordFIB(false), malwareMarker...)}})
	infectedXLS := buildTestOLE2([]testOLE2Stream{{name: "Workbook", data: append(makeTestExcelBIFF(false), malwareMarker...)}})
	infectedPPT := buildTestOLE2([]testOLE2Stream{{name: "PowerPoint Document", data: append(make([]byte, testCFBFStreamMinSize), malwareMarker...)}})
	infectedTXT := append(append([]byte{}, cleanTXT...), malwareMarker...)
	infectedXML := []byte("<?xml version=\"1.0\"?><root>" + string(malwareMarker) + "</root>")
	infectedSVG := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><desc>" + string(malwareMarker) + "</desc></svg>")

	macroXLSX := makeTestXLSX(t, map[string][]byte{"xl/vbaProject.bin": []byte("vba-macro")})
	activeXLSX := makeTestXLSX(t, map[string][]byte{"xl/activeX/activeX1.xml": []byte(`<ocx/>`)})
	ddeXLSX := makeTestXLSX(t, map[string][]byte{
		"xl/worksheets/sheet1.xml": []byte(`<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>cmd|'/C calc'!A0</f></c></row></sheetData></worksheet>`),
	})
	macroPPTX := makeTestPPTX(t, map[string][]byte{"ppt/vbaProject.bin": []byte("vba-macro")})
	olePPTX := makeTestPPTX(t, map[string][]byte{"ppt/embeddings/oleObject1.bin": []byte("ole-bytes")})
	macroDOC := buildTestNestedOLE2("WordDocument", makeTestWordFIB(false), "Macros", "VBA")
	encryptedXLS := buildTestOLE2([]testOLE2Stream{{name: "Workbook", data: makeTestExcelBIFF(true)}})
	olePPT := buildTestNestedOLE2("PowerPoint Document", make([]byte, testCFBFStreamMinSize), "ObjectPool", "\x01Ole10Native")
	xxeXML := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>\n")
	scriptSVG := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>")
	onloadSVG := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"><circle r=\"5\"/></svg>")

	refusalCases := []struct {
		name        string
		filename    string
		data        []byte
		wantVerdict model.Verdict
		wantReason  model.Reason
	}{
		{name: "infected_xlsx", filename: "eicar.xlsx", data: infectedXLSX, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_xls", filename: "eicar.xls", data: infectedXLS, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_doc", filename: "eicar.doc", data: infectedDOC, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_ppt", filename: "eicar.ppt", data: infectedPPT, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_pptx", filename: "eicar.pptx", data: infectedPPTX, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_txt", filename: "eicar.txt", data: infectedTXT, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_xml", filename: "eicar.xml", data: infectedXML, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "infected_svg", filename: "eicar.svg", data: infectedSVG, wantVerdict: model.VerdictInfected, wantReason: model.ReasonMalware},
		{name: "xlsx_macros", filename: "macro.xlsx", data: macroXLSX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonMacros},
		{name: "xlsx_activex", filename: "activex.xlsx", data: activeXLSX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "xlsx_dde", filename: "dde.xlsx", data: ddeXLSX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "pptx_macros", filename: "macro.pptx", data: macroPPTX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonMacros},
		{name: "pptx_embeddings", filename: "ole.pptx", data: olePPTX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "doc_macros", filename: "macro.doc", data: macroDOC, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonMacros},
		{name: "xls_encrypted", filename: "locked.xls", data: encryptedXLS, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonEncrypted},
		{name: "ppt_ole10native", filename: "native.ppt", data: olePPT, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "xml_xxe", filename: "xxe.xml", data: xxeXML, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "svg_script", filename: "script.svg", data: scriptSVG, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "svg_onload", filename: "onload.svg", data: onloadSVG, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonActiveContent},
		{name: "spoof_txt_as_pdf", filename: "bad.pdf", data: cleanTXT, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
		{name: "spoof_txt_as_md", filename: "notes.md", data: cleanTXT, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
		{name: "spoof_xlsx_as_docx", filename: "sheet.docx", data: cleanXLSX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
		{name: "spoof_pptx_as_xlsx", filename: "slides.xlsx", data: cleanPPTX, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
		{name: "spoof_xls_as_doc", filename: "ledger.doc", data: cleanXLS, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
		{name: "spoof_svg_as_html", filename: "graphic.html", data: cleanSVG, wantVerdict: model.VerdictBlocked, wantReason: model.ReasonWrongType},
	}

	for _, tc := range refusalCases {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
			wantAudit[res.ScanID] = res.ToAuditRecord(time.Now())
			if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
				t.Fatalf("Verdict/Reason = (%s, %s, %q), want (%s, %s)", res.Verdict, res.Reason, res.Detail, tc.wantVerdict, tc.wantReason)
			}
			if res.StorageRef != "" || res.DeliveredSHA256 != "" || res.QuarantineRef == "" {
				t.Fatalf("refused file routing invalid: StorageRef=%q DeliveredSHA=%q QuarantineRef=%q", res.StorageRef, res.DeliveredSHA256, res.QuarantineRef)
			}
			qBytes, err := env.objects.OpenQuarantine(context.Background(), res.QuarantineRef)
			if err != nil || !bytes.Equal(qBytes, tc.data) {
				t.Fatalf("OpenQuarantine(%q) mismatch: err=%v", res.QuarantineRef, err)
			}
		})
	}

	objects.mu.Lock()
	cleanPutCount := len(objects.putCleanRef)
	objects.mu.Unlock()
	if cleanPutCount != len(cleanCases) {
		t.Fatalf("PutClean count = %d, want %d (refused uploads must never hit clean storage)", cleanPutCount, len(cleanCases))
	}

	// Verify both SQLite and JSONL audit persistence for all clean and refused extended scans.
	sqliteRecs, err := env.audit.ListRecent(context.Background(), 100, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	wantTotal := len(cleanCases) + len(refusalCases)
	if len(sqliteRecs) != wantTotal {
		t.Fatalf("SQLite audit count = %d, want %d", len(sqliteRecs), wantTotal)
	}
	jsonlRecs := readJSONLAuditRecords(t, env.jsonlPath)
	if len(jsonlRecs) != wantTotal {
		t.Fatalf("JSONL audit count = %d, want %d", len(jsonlRecs), wantTotal)
	}
	for _, rec := range sqliteRecs {
		want, ok := wantAudit[rec.ScanID]
		if !ok || !reflect.DeepEqual(rec, want) {
			t.Fatalf("SQLite audit mismatch for %s: got=%+v want=%+v", rec.ScanID, rec, want)
		}
		jRec, ok := jsonlRecs[rec.ScanID]
		if !ok || !reflect.DeepEqual(jRec, want) {
			t.Fatalf("JSONL audit mismatch for %s: got=%+v want=%+v", rec.ScanID, jRec, want)
		}
	}
}

func TestPipelineUnnamedUploadsAll14Formats(t *testing.T) {
	env := newTestEnv(t)
	eng := newReadyStubEngine()
	p := scanner.NewPipeline(eng, env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
		AreaMode:    scanner.AreaModeArea1Refuse,
	})

	samples := map[model.FileType]struct {
		data           []byte
		wantMIME       string
		wantSafeHeader bool
	}{
		model.FileTypePDF:      {data: makeCleanPDF(), wantMIME: "application/pdf"},
		model.FileTypeDOCX:     {data: makeTestDOCX(t, nil), wantMIME: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		model.FileTypeXLSX:     {data: makeTestXLSX(t, nil), wantMIME: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
		model.FileTypePPTX:     {data: makeTestPPTX(t, nil), wantMIME: "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
		model.FileTypeDOC:      {data: makeTestDOC(), wantMIME: "application/msword"},
		model.FileTypeXLS:      {data: makeTestXLS(), wantMIME: "application/vnd.ms-excel"},
		model.FileTypePPT:      {data: makeTestPPT(), wantMIME: "application/vnd.ms-powerpoint"},
		model.FileTypeHTML:     {data: []byte("<!DOCTYPE html><html><body><p>ok</p></body></html>"), wantMIME: "text/html; charset=utf-8", wantSafeHeader: true},
		model.FileTypeMarkdown: {data: []byte("# Title\n\n- Item\n"), wantMIME: "text/markdown; charset=utf-8", wantSafeHeader: true},
		model.FileTypeTXT:      {data: []byte("Ordinary plain text note.\n"), wantMIME: "text/plain; charset=utf-8", wantSafeHeader: true},
		model.FileTypeXML:      {data: []byte("<?xml version=\"1.0\"?><note>ok</note>"), wantMIME: "application/xml; charset=utf-8", wantSafeHeader: true},
		model.FileTypeSVG:      {data: []byte("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"><circle r=\"4\"/></svg>"), wantMIME: "image/svg+xml", wantSafeHeader: true},
		model.FileTypeJPEG:     {data: makeJPEGWithEXIFAndTrailing(t, []byte("Exif\x00\x00TAG"), nil), wantMIME: "image/jpeg"},
		model.FileTypePNG:      {data: makePNGWithTrailing(t, nil), wantMIME: "image/png"},
	}

	allowed := model.AllowedFileTypes()
	if len(samples) != len(allowed) {
		t.Fatalf("sample count = %d, want %d", len(samples), len(allowed))
	}

	for _, ft := range allowed {
		sample, ok := samples[ft]
		if !ok {
			t.Fatalf("missing sample for allowed FileType %q", ft)
		}
		for _, inputName := range []string{"", "upload"} {
			label := inputName
			if label == "" {
				label = "empty_name"
			}
			t.Run(string(ft)+"/"+label, func(t *testing.T) {
				res := p.ScanBytes(context.Background(), testTenantB, inputName, bytes.NewReader(sample.data))
				if res.Verdict != model.VerdictClean || res.Reason != model.ReasonNone {
					t.Fatalf("Verdict/Reason = (%s, %s, %q), want CLEAN", res.Verdict, res.Reason, res.Detail)
				}
				if res.FileType != ft {
					t.Fatalf("FileType = %q, want %q", res.FileType, ft)
				}
				if res.StorageRef == "" || res.QuarantineRef != "" {
					t.Fatalf("unexpected refs: StorageRef=%q QuarantineRef=%q", res.StorageRef, res.QuarantineRef)
				}
				rc, meta, err := env.objects.OpenClean(context.Background(), res.StorageRef)
				if err != nil {
					t.Fatalf("OpenClean(%q): %v", res.StorageRef, err)
				}
				_ = rc.Close()
				if meta.ContentType != sample.wantMIME {
					t.Fatalf("CleanMeta.ContentType = %q, want %q", meta.ContentType, sample.wantMIME)
				}
				wantMetaFilename := inputName
				if wantMetaFilename == "" {
					wantMetaFilename = "artifact." + string(ft)
				}
				if meta.Filename != wantMetaFilename {
					t.Fatalf("CleanMeta.Filename = %q, want %q", meta.Filename, wantMetaFilename)
				}
				if sample.wantSafeHeader {
					wantDisp := fmt.Sprintf("attachment; filename=%q", wantMetaFilename)
					if res.Headers["Content-Disposition"] != wantDisp || res.Headers["X-Content-Type-Options"] != "nosniff" {
						t.Fatalf("res.Headers = %+v, want attachment (%q) + nosniff", res.Headers, wantDisp)
					}
					if meta.Headers["Content-Disposition"] != wantDisp || meta.Headers["X-Content-Type-Options"] != "nosniff" {
						t.Fatalf("meta.Headers = %+v, want attachment (%q) + nosniff", meta.Headers, wantDisp)
					}
				}
			})
		}
	}
}

type zeroRetentionGuardStore struct {
	*store.LocalObjectStore
	putCleanCalls      atomic.Int64
	putQuarantineCalls atomic.Int64
}

func (s *zeroRetentionGuardStore) PutClean(_ context.Context, key string, _ []byte, _ store.CleanMeta) (string, error) {
	s.putCleanCalls.Add(1)
	return "", fmt.Errorf("unexpected PutClean(%q) in zero-retention mode", key)
}

func (s *zeroRetentionGuardStore) PutQuarantine(_ context.Context, key string, _ []byte) (string, error) {
	s.putQuarantineCalls.Add(1)
	return "", fmt.Errorf("unexpected PutQuarantine(%q) in zero-retention mode", key)
}

func TestPipelineZeroRetention(t *testing.T) {
	const (
		zrInfectedRule   = "Win.Test.EICAR_ZR-1"
		zrSuspectRule    = "YARA.Review.ZeroRetention"
		zrBatchTotal     = 6
		zrBatchClean     = 2
		zrBatchBlocked   = 2
		zrBatchInfected  = 1
		zrBatchSuspect   = 1
		zrAuditListLimit = 100
	)

	var nilPipeline *scanner.Pipeline
	if nilPipeline.ZeroRetention() {
		t.Fatal("nil Pipeline.ZeroRetention() = true, want false")
	}

	env := newTestEnv(t)
	defaultPipeline := scanner.NewPipeline(newReadyStubEngine(), env.audit, env.objects, scanner.Config{
		StagingRoot: env.stagingRoot,
		TempDir:     env.tempDir,
	})
	if defaultPipeline.ZeroRetention() {
		t.Fatal("default Pipeline.ZeroRetention() = true, want false")
	}

	guardStore := &zeroRetentionGuardStore{LocalObjectStore: env.objects}
	eng := newReadyStubEngine()
	malwareMarker := []byte("EICAR-ZERO-RETENTION-MARKER")
	suspectMarker := []byte("SUSPECT-ZERO-RETENTION-MARKER")
	eng.scanHandler = func(_ context.Context, payload []byte) engine.EngineReport {
		switch {
		case bytes.Contains(payload, malwareMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictInfected,
				Reason:     model.ReasonMalware,
				ThreatRule: zrInfectedRule,
				Detail:     "malware signature matched",
			}
		case bytes.Contains(payload, suspectMarker):
			return engine.EngineReport{
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: zrSuspectRule,
				Detail:     "review-mode rule matched",
			}
		default:
			return engine.EngineReport{
				Verdict: model.VerdictClean,
				Reason:  model.ReasonNone,
			}
		}
	}

	p := scanner.NewPipeline(eng, env.audit, guardStore, scanner.Config{
		StagingRoot:   env.stagingRoot,
		TempDir:       env.tempDir,
		AreaMode:      scanner.AreaModeArea1Refuse,
		ZeroRetention: true,
		Sandbox:       env.audit,
	})
	if !p.ZeroRetention() {
		t.Fatal("zero-retention Pipeline.ZeroRetention() = false, want true")
	}

	cleanPDF := makeCleanPDF()
	dirtyJPEG := makeJPEGWithEXIFAndTrailing(t, []byte("Exif\x00\x00TAG"), []byte("TRAILING"))
	cleanSVG := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\"><rect width=\"24\" height=\"24\"/></svg>\n")
	cleanHTML := []byte("<!DOCTYPE html><html><body><p>Zero Retention Report</p></body></html>")
	wrongPDF := []byte("plain text pretending to be a pdf")
	activePDF := makeActiveJSPDF()
	infectedPDF := append(makeCleanPDF(), malwareMarker...)
	suspectHTML := append([]byte("<!DOCTYPE html><html><body>"), append(suspectMarker, []byte("</body></html>")...)...)

	cases := []struct {
		name           string
		filename       string
		data           []byte
		wantVerdict    model.Verdict
		wantReason     model.Reason
		wantType       model.FileType
		wantThreatRule string
		wantSafeHeader bool
	}{
		{
			name:        "clean_pdf",
			filename:    "contract.pdf",
			data:        cleanPDF,
			wantVerdict: model.VerdictClean,
			wantReason:  model.ReasonNone,
			wantType:    model.FileTypePDF,
		},
		{
			name:        "clean_jpeg",
			filename:    "photo.jpg",
			data:        dirtyJPEG,
			wantVerdict: model.VerdictClean,
			wantReason:  model.ReasonNone,
			wantType:    model.FileTypeJPEG,
		},
		{
			name:           "clean_svg_advisory_headers",
			filename:       "logo.svg",
			data:           cleanSVG,
			wantVerdict:    model.VerdictClean,
			wantReason:     model.ReasonNone,
			wantType:       model.FileTypeSVG,
			wantSafeHeader: true,
		},
		{
			name:           "clean_html_advisory_headers",
			filename:       "summary.html",
			data:           cleanHTML,
			wantVerdict:    model.VerdictClean,
			wantReason:     model.ReasonNone,
			wantType:       model.FileTypeHTML,
			wantSafeHeader: true,
		},
		{
			name:        "blocked_wrong_type",
			filename:    "disguised.pdf",
			data:        wrongPDF,
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonWrongType,
			wantType:    model.FileTypeTXT,
		},
		{
			name:        "blocked_active_content",
			filename:    "active.pdf",
			data:        activePDF,
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonActiveContent,
			wantType:    model.FileTypePDF,
		},
		{
			name:           "infected_malware",
			filename:       "eicar.pdf",
			data:           infectedPDF,
			wantVerdict:    model.VerdictInfected,
			wantReason:     model.ReasonMalware,
			wantType:       model.FileTypePDF,
			wantThreatRule: zrInfectedRule,
		},
		{
			name:           "suspect_no_sandbox_enqueue",
			filename:       "suspect.html",
			data:           suspectHTML,
			wantVerdict:    model.VerdictSuspect,
			wantReason:     model.ReasonMalware,
			wantType:       model.FileTypeHTML,
			wantThreatRule: zrSuspectRule,
		},
	}

	wantAudit := make(map[string]model.AuditRecord, len(cases)+zrBatchTotal)
	for _, tc := range cases {
		t.Run("scan_bytes/"+tc.name, func(t *testing.T) {
			res := p.ScanBytes(context.Background(), testTenantA, tc.filename, bytes.NewReader(tc.data))
			wantAudit[res.ScanID] = res.ToAuditRecord(time.Now())
			if res.Verdict != tc.wantVerdict || res.Reason != tc.wantReason {
				t.Fatalf("Verdict/Reason = (%s, %s, %q), want (%s, %s)", res.Verdict, res.Reason, res.Detail, tc.wantVerdict, tc.wantReason)
			}
			if res.FileType != tc.wantType {
				t.Fatalf("FileType = %q, want %q", res.FileType, tc.wantType)
			}
			if res.OriginalSHA256 != sha256Hex(tc.data) {
				t.Fatalf("OriginalSHA256 = %q, want %q", res.OriginalSHA256, sha256Hex(tc.data))
			}
			if res.StorageRef != "" || res.QuarantineRef != "" || res.DeliveredSHA256 != "" {
				t.Fatalf("zero-retention refs must be empty: storage=%q quarantine=%q delivered=%q", res.StorageRef, res.QuarantineRef, res.DeliveredSHA256)
			}
			if tc.wantThreatRule != "" && res.ThreatRule != tc.wantThreatRule {
				t.Fatalf("ThreatRule = %q, want %q", res.ThreatRule, tc.wantThreatRule)
			}
			if tc.wantVerdict != model.VerdictClean && res.Detail == "" {
				t.Fatalf("non-clean verdict %s missing Detail", tc.wantVerdict)
			}
			if tc.wantSafeHeader {
				wantDisp := fmt.Sprintf("attachment; filename=%q", tc.filename)
				if res.Headers["Content-Disposition"] != wantDisp || res.Headers["X-Content-Type-Options"] != "nosniff" {
					t.Fatalf("Headers = %+v, want attachment (%q) + nosniff", res.Headers, wantDisp)
				}
			} else if len(res.Headers) != 0 {
				t.Fatalf("expected empty headers, got %+v", res.Headers)
			}
		})
	}

	// Verify ScanPath under ZeroRetention preserves caller source files and writes zero stored objects.
	batchDir := filepath.Join(env.stagingRoot, "zr-batch")
	if err := os.MkdirAll(batchDir, testDirPerm); err != nil {
		t.Fatalf("mkdir batchDir: %v", err)
	}
	batchFixtures := map[string][]byte{
		"01-clean.pdf":    cleanPDF,
		"02-clean.svg":    cleanSVG,
		"03-wrong.pdf":    wrongPDF,
		"04-active.pdf":   activePDF,
		"05-infected.pdf": infectedPDF,
		"06-suspect.html": suspectHTML,
	}
	for name, data := range batchFixtures {
		if err := os.WriteFile(filepath.Join(batchDir, name), data, testFilePerm); err != nil {
			t.Fatalf("write batch fixture %s: %v", name, err)
		}
	}

	batch := p.ScanPath(context.Background(), testTenantA, batchDir)
	if batch.Total != zrBatchTotal || batch.Clean != zrBatchClean || batch.Blocked != zrBatchBlocked ||
		batch.Infected != zrBatchInfected || batch.Suspect != zrBatchSuspect || batch.Error != 0 {
		t.Fatalf("zero-retention ScanPath tallies = %+v, want Total=%d Clean=%d Blocked=%d Infected=%d Suspect=%d Error=0",
			batch, zrBatchTotal, zrBatchClean, zrBatchBlocked, zrBatchInfected, zrBatchSuspect)
	}
	for _, r := range batch.Results {
		wantAudit[r.ScanID] = r.ToAuditRecord(time.Now())
		if r.StorageRef != "" || r.QuarantineRef != "" || r.DeliveredSHA256 != "" {
			t.Fatalf("ScanPath(%s) leaked stored refs: %+v", r.InputName, r)
		}
		if r.OriginalSHA256 == "" {
			t.Fatalf("ScanPath(%s) missing OriginalSHA256", r.InputName)
		}
		if filepath.Base(r.InputName) == "02-clean.svg" {
			wantDisp := `attachment; filename="02-clean.svg"`
			if r.Headers["Content-Disposition"] != wantDisp || r.Headers["X-Content-Type-Options"] != "nosniff" {
				t.Fatalf("ScanPath(02-clean.svg) Headers = %+v, want attachment + nosniff", r.Headers)
			}
		}
	}
	for name, wantBytes := range batchFixtures {
		gotBytes, err := os.ReadFile(filepath.Join(batchDir, name))
		if err != nil {
			t.Fatalf("caller source file %s missing after ScanPath: %v", name, err)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("caller source file %s modified after ScanPath", name)
		}
	}

	// Verify zero object writes, zero sandbox jobs, and zero leftover files across temp/clean/quarantine.
	if guardStore.putCleanCalls.Load() != 0 || guardStore.putQuarantineCalls.Load() != 0 {
		t.Fatalf("unexpected object store writes: PutClean=%d PutQuarantine=%d", guardStore.putCleanCalls.Load(), guardStore.putQuarantineCalls.Load())
	}
	for label, dir := range map[string]string{
		"tempDir":       env.tempDir,
		"cleanDir":      env.cleanDir,
		"quarantineDir": env.quarantineDir,
	} {
		if n := countFilesRecursive(t, dir); n != 0 {
			t.Fatalf("%s file count = %d, want 0", label, n)
		}
	}
	jobs, err := env.audit.ListSandboxJobs(context.Background(), zrAuditListLimit, testTenantA, "")
	if err != nil {
		t.Fatalf("ListSandboxJobs: %v", err)
	}
	if len(jobs) != 0 {
		t.Fatalf("sandbox job count = %d, want 0 in zero-retention mode", len(jobs))
	}

	// Verify SQLite and JSONL audit stores hold complete non-file metadata for every scan.
	sqliteRecs, err := env.audit.ListRecent(context.Background(), zrAuditListLimit, testTenantA)
	if err != nil {
		t.Fatalf("ListRecent: %v", err)
	}
	wantTotal := len(cases) + zrBatchTotal
	if len(sqliteRecs) != wantTotal {
		t.Fatalf("SQLite audit count = %d, want %d", len(sqliteRecs), wantTotal)
	}
	jsonlRecs := readJSONLAuditRecords(t, env.jsonlPath)
	if len(jsonlRecs) != wantTotal {
		t.Fatalf("JSONL audit count = %d, want %d", len(jsonlRecs), wantTotal)
	}
	for _, rec := range sqliteRecs {
		want, ok := wantAudit[rec.ScanID]
		if !ok || !reflect.DeepEqual(rec, want) {
			t.Fatalf("SQLite audit mismatch for %s: got=%+v want=%+v", rec.ScanID, rec, want)
		}
		if rec.Tenant != testTenantA || rec.OriginalSHA256 == "" || rec.StorageRef != "" || rec.QuarantineRef != "" || rec.DeliveredSHA256 != "" {
			t.Fatalf("SQLite audit metadata invalid for %s: %+v", rec.ScanID, rec)
		}
		jRec, ok := jsonlRecs[rec.ScanID]
		if !ok || !reflect.DeepEqual(jRec, want) {
			t.Fatalf("JSONL audit mismatch for %s: got=%+v want=%+v", rec.ScanID, jRec, want)
		}
	}

	// Verify RescanClean succeeds with 0 scanned objects when cleanDir is empty.
	rescanSummary, err := p.RescanClean(context.Background(), scanner.RescanOptions{Tenant: testTenantA})
	if err != nil {
		t.Fatalf("RescanClean under zero retention: %v", err)
	}
	if rescanSummary.Scanned != 0 || rescanSummary.Clean != 0 || rescanSummary.LateHits != 0 || rescanSummary.Errors != 0 {
		t.Fatalf("RescanClean summary = %+v, want all zero counts", rescanSummary)
	}

	// Verify fail-closed audit error behavior on both clean and non-clean zero-retention paths.
	t.Run("audit_failure_fails_closed", func(t *testing.T) {
		failEnv := newTestEnv(t)
		failGuard := &zeroRetentionGuardStore{LocalObjectStore: failEnv.objects}
		auditWrap := &failingAuditStore{
			inner:   failEnv.audit,
			failErr: errors.New("injected audit write failure"),
		}
		auditWrap.failActive.Store(true)

		fp := scanner.NewPipeline(eng, auditWrap, failGuard, scanner.Config{
			StagingRoot:   failEnv.stagingRoot,
			TempDir:       failEnv.tempDir,
			AreaMode:      scanner.AreaModeArea1Refuse,
			ZeroRetention: true,
			Sandbox:       failEnv.audit,
		})

		cleanFail := fp.ScanBytes(context.Background(), testTenantA, "report.html", bytes.NewReader(cleanHTML))
		if cleanFail.Verdict != model.VerdictError || cleanFail.Reason != model.ReasonScannerError {
			t.Fatalf("clean audit failure = (%s, %s, %q), want (ERROR, scanner_error)", cleanFail.Verdict, cleanFail.Reason, cleanFail.Detail)
		}
		if len(cleanFail.Headers) != 0 || cleanFail.StorageRef != "" || cleanFail.QuarantineRef != "" || cleanFail.DeliveredSHA256 != "" {
			t.Fatalf("clean audit failure must clear headers and refs: %+v", cleanFail)
		}
		if !strings.Contains(cleanFail.Detail, "audit record") {
			t.Fatalf("clean audit failure Detail = %q, want audit error context", cleanFail.Detail)
		}

		infFail := fp.ScanBytes(context.Background(), testTenantA, "eicar.pdf", bytes.NewReader(infectedPDF))
		if infFail.Verdict != model.VerdictError || infFail.Reason != model.ReasonScannerError {
			t.Fatalf("infected audit failure = (%s, %s, %q), want (ERROR, scanner_error)", infFail.Verdict, infFail.Reason, infFail.Detail)
		}
		if infFail.StorageRef != "" || infFail.QuarantineRef != "" || infFail.DeliveredSHA256 != "" {
			t.Fatalf("infected audit failure must keep refs empty: %+v", infFail)
		}

		// False-pass discriminator: restoring audit persistence returns CLEAN with advisory headers and zero stored files.
		auditWrap.failActive.Store(false)
		recovered := fp.ScanBytes(context.Background(), testTenantA, "report.html", bytes.NewReader(cleanHTML))
		if recovered.Verdict != model.VerdictClean || recovered.Reason != model.ReasonNone {
			t.Fatalf("recovered zero-retention scan = (%s, %s, %q), want CLEAN", recovered.Verdict, recovered.Reason, recovered.Detail)
		}
		if recovered.StorageRef != "" || recovered.QuarantineRef != "" || recovered.DeliveredSHA256 != "" {
			t.Fatalf("recovered zero-retention refs must stay empty: %+v", recovered)
		}
		if recovered.Headers["X-Content-Type-Options"] != "nosniff" {
			t.Fatalf("recovered zero-retention Headers = %+v, want nosniff", recovered.Headers)
		}

		if failGuard.putCleanCalls.Load() != 0 || failGuard.putQuarantineCalls.Load() != 0 {
			t.Fatalf("unexpected object writes during audit failure test: clean=%d quarantine=%d", failGuard.putCleanCalls.Load(), failGuard.putQuarantineCalls.Load())
		}
		for label, dir := range map[string]string{
			"tempDir":       failEnv.tempDir,
			"cleanDir":      failEnv.cleanDir,
			"quarantineDir": failEnv.quarantineDir,
		} {
			if n := countFilesRecursive(t, dir); n != 0 {
				t.Fatalf("%s file count = %d, want 0", label, n)
			}
		}
	})
}
