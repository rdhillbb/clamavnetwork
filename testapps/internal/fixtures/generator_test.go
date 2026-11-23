package fixtures_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"testapps/internal/fixtures"
	"testapps/internal/wire"
)

const (
	wantImageWidth      = 16
	wantImageHeight     = 12
	wantEICARByteLen    = 68
	wantEICARSHA256     = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	docxMainPartHeader  = `PartName="/word/document.xml"`
	docxMainMIME        = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
	xlsxMainPartHeader  = `PartName="/xl/workbook.xml"`
	xlsxMainMIME        = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
	pptxMainPartHeader  = `PartName="/ppt/presentation.xml"`
	pptxMainMIME        = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
	testForbiddenMask   = 0x33
	app1PayloadStart    = 6
	exifPrefixLen       = 6
	tiffHeaderLen       = 8
	ifdEntryLen         = 12
	imageDescriptionTag = 0x010e
	tiffASCII           = 2
	wantDescription     = "SCANGATE_FIXTURE_EXIF\x00"
	cfbfDirEntryBytes   = 128
	cfbfSectorBytes     = 512
	cfbfDataSectorOff   = 3 * cfbfSectorBytes
	cfbfDirSectorOff    = 2 * cfbfSectorBytes
	cfbfMajorVerOff     = 0x1A
	cfbfByteOrderOff    = 0x1C
	cfbfSectorShiftOff  = 0x1E
	cfbfWantMajorVer    = 3
	cfbfWantByteOrder   = 0xFFFE
	cfbfWantSectorShift = 9
	cfbfDirNameLenOff   = 0x40
	cfbfDirObjTypeOff   = 0x42
	cfbfDirChildOff     = 0x4C
	cfbfDirStreamSzOff  = 0x78
	cfbfObjRoot         = 5
	cfbfObjStream       = 2
	cfbfWantChildID     = 1
	cfbfMaxNameBytes    = 64
	cfbfMinStreamSize   = 4096
	biffBOFRecord       = 0x0809
	wordFIBMagic        = 0xA5EC
)

// XOR-masked 28-byte signature fragment so test source itself never holds
// a raw antivirus test-string fragment literally.
var forbiddenSignatureMasked = []byte{
	0x60, 0x67, 0x72, 0x7d, 0x77, 0x72, 0x61, 0x77, 0x1e,
	0x72, 0x7d, 0x67, 0x7a, 0x65, 0x7a, 0x61, 0x66, 0x60, 0x1e,
	0x67, 0x76, 0x60, 0x67, 0x1e,
	0x75, 0x7a, 0x7f, 0x76,
}

func sha256File(t *testing.T, path string) ([]byte, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:])
}

func readZipEntries(t *testing.T, data []byte) map[string]struct {
	method uint16
	body   []byte
} {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip reader: %v", err)
	}
	entries := make(map[string]struct {
		method uint16
		body   []byte
	}, len(zr.File))
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", zf.Name, err)
		}
		body, err := io.ReadAll(rc)
		closeErr := rc.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("read zip entry %s: read=%v close=%v", zf.Name, err, closeErr)
		}
		entries[zf.Name] = struct {
			method uint16
			body   []byte
		}{method: zf.Method, body: body}
	}
	return entries
}

func assertValidPDFStructure(t *testing.T, label string, data []byte) {
	t.Helper()
	text := string(data)
	for _, marker := range []string{"%PDF-1.4", "xref", "trailer", "startxref", "%%EOF"} {
		if !strings.Contains(text, marker) {
			t.Fatalf("%s missing PDF marker %q", label, marker)
		}
	}
}

func TestGenerateCleanAndTrailingImageFixtures(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fixtures-root")
	m1, err := fixtures.GenerateAll(root)
	if err != nil {
		t.Fatalf("GenerateAll(first) failed: %v", err)
	}
	// Snapshot before regeneration; reading the same overwritten paths twice cannot
	// distinguish a deterministic generator from one that changes every run.
	firstHashes := make(map[wire.FileType]string)
	for _, ft := range wire.AllowedFileTypes() {
		_, firstHashes[ft] = sha256File(t, m1.Clean[ft])
	}
	m2, err := fixtures.GenerateAll(root)
	if err != nil {
		t.Fatalf("GenerateAll(idempotent second) failed: %v", err)
	}

	if m1.StagingRoot == "" || m1.RootDir == "" {
		t.Fatalf("expected non-empty RootDir and StagingRoot, got %+v", m1)
	}

	seenHashes := make(map[string]wire.FileType)
	for _, ft := range wire.AllowedFileTypes() {
		absPath, ok := m1.Clean[ft]
		if !ok || absPath == "" {
			t.Fatalf("missing Clean path for %q", ft)
		}
		relPath, ok := m1.CleanRel[ft]
		if !ok || relPath == "" {
			t.Fatalf("missing CleanRel path for %q", ft)
		}
		if gotFromRel := filepath.Join(m1.StagingRoot, filepath.FromSlash(relPath)); gotFromRel != absPath {
			t.Fatalf("CleanRel[%s]=%q joins to %q, want %q", ft, relPath, gotFromRel, absPath)
		}

		data1, hash1 := sha256File(t, absPath)
		if len(data1) == 0 {
			t.Fatalf("clean fixture %s is empty", ft)
		}
		_, hash2 := sha256File(t, m2.Clean[ft])
		if firstHashes[ft] != hash2 {
			t.Fatalf("clean fixture %s not deterministic across GenerateAll calls: %s != %s", ft, firstHashes[ft], hash2)
		}
		if prev, dup := seenHashes[hash1]; dup {
			t.Fatalf("clean fixtures %s and %s collided on sha256 %s", prev, ft, hash1)
		}
		seenHashes[hash1] = ft
	}

	// Verify clean PDF.
	pdfBytes, _ := sha256File(t, m1.Clean[wire.FileTypePDF])
	assertValidPDFStructure(t, "clean.pdf", pdfBytes)
	for _, forbidden := range []string{"/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFiles", "/XFA", "/Encrypt"} {
		if bytes.Contains(pdfBytes, []byte(forbidden)) {
			t.Fatalf("clean.pdf unexpectedly contains %s", forbidden)
		}
	}

	// Verify clean DOCX.
	docxBytes, _ := sha256File(t, m1.Clean[wire.FileTypeDOCX])
	if !bytes.HasPrefix(docxBytes, []byte{0x50, 0x4B, 0x03, 0x04}) {
		t.Fatalf("clean.docx missing ZIP magic")
	}
	docxEntries := readZipEntries(t, docxBytes)
	ct, ok := docxEntries["[Content_Types].xml"]
	if !ok || !strings.Contains(string(ct.body), docxMainPartHeader) || !strings.Contains(string(ct.body), docxMainMIME) {
		t.Fatalf("clean.docx missing valid [Content_Types].xml main part override")
	}
	if _, ok := docxEntries["word/document.xml"]; !ok {
		t.Fatalf("clean.docx missing word/document.xml")
	}
	if _, ok := docxEntries["word/vbaProject.bin"]; ok {
		t.Fatalf("clean.docx unexpectedly contains vbaProject.bin")
	}

	// Verify clean HTML and Markdown.
	htmlBytes, _ := sha256File(t, m1.Clean[wire.FileTypeHTML])
	if !strings.Contains(strings.ToLower(string(htmlBytes)), "<!doctype html>") || !strings.Contains(string(htmlBytes), "<html") {
		t.Fatalf("clean.html missing HTML document tags: %q", string(htmlBytes))
	}
	mdBytes, _ := sha256File(t, m1.Clean[wire.FileTypeMarkdown])
	if !strings.HasPrefix(string(mdBytes), "# ") || strings.Contains(string(mdBytes), "<html") {
		t.Fatalf("clean.md invalid markdown structure: %q", string(mdBytes))
	}

	// Verify JPEG EXIF + trailing EOF bytes + valid decode bounds.
	jpegBytes, jpegOrigHash := sha256File(t, m1.Clean[wire.FileTypeJPEG])
	if !bytes.HasPrefix(jpegBytes, []byte{0xFF, 0xD8, 0xFF, 0xE1}) {
		t.Fatalf("clean.jpg missing SOI + APP1 EXIF header")
	}
	if !bytes.Contains(jpegBytes, []byte(fixtures.JPEGEXIFPayload)) {
		t.Fatalf("clean.jpg missing EXIF payload marker")
	}
	// Decode the TIFF ImageDescription entry, so an APP1 label with corrupt
	// offsets cannot masquerade as EXIF metadata.

	app1End := 4 + int(binary.BigEndian.Uint16(jpegBytes[4:6]))
	if app1End > len(jpegBytes) || app1End < app1PayloadStart+exifPrefixLen+tiffHeaderLen {
		t.Fatalf("invalid APP1 extent: %d", app1End)
	}
	tiff := jpegBytes[app1PayloadStart+exifPrefixLen : app1End]
	if !bytes.Equal(tiff[:4], []byte{'M', 'M', 0, 42}) {
		t.Fatalf("invalid EXIF TIFF header: %x", tiff[:4])
	}
	ifd := int(binary.BigEndian.Uint32(tiff[4:8]))
	if ifd < tiffHeaderLen || ifd > len(tiff)-2-ifdEntryLen-4 {
		t.Fatalf("EXIF IFD offset %d outside %d-byte TIFF", ifd, len(tiff))
	}
	if count := binary.BigEndian.Uint16(tiff[ifd:]); count != 1 {
		t.Fatalf("EXIF IFD entry count = %d, want 1", count)
	}
	entry := tiff[ifd+2 : ifd+2+ifdEntryLen]
	if binary.BigEndian.Uint16(entry[:2]) != imageDescriptionTag || binary.BigEndian.Uint16(entry[2:4]) != tiffASCII {
		t.Fatalf("EXIF description tag/type invalid: %x", entry)
	}
	count := int(binary.BigEndian.Uint32(entry[4:8]))
	offset := int(binary.BigEndian.Uint32(entry[8:12]))
	if count != len(wantDescription) || offset < ifd+2+ifdEntryLen+4 || offset > len(tiff)-count {
		t.Fatalf("invalid EXIF description extent: offset=%d count=%d", offset, count)
	}
	if string(tiff[offset:offset+count]) != wantDescription || binary.BigEndian.Uint32(tiff[ifd+2+ifdEntryLen:]) != 0 {
		t.Fatal("EXIF description or terminal IFD pointer invalid")
	}
	eoiIdx := bytes.Index(jpegBytes, []byte{0xFF, 0xD9})
	if eoiIdx < 0 || !bytes.HasSuffix(jpegBytes, []byte(fixtures.JPEGTrailingPayload)) {
		t.Fatalf("clean.jpg missing EOI or trailing payload after EOI")
	}
	cfg, fmtName, err := image.DecodeConfig(bytes.NewReader(jpegBytes))
	if err != nil || fmtName != "jpeg" || cfg.Width != wantImageWidth || cfg.Height != wantImageHeight {
		t.Fatalf("clean.jpg DecodeConfig=(%dx%d, %q, %v), want %dx%d jpeg", cfg.Width, cfg.Height, fmtName, err, wantImageWidth, wantImageHeight)
	}
	decodedJPEG, err := jpeg.Decode(bytes.NewReader(jpegBytes))
	if err != nil {
		t.Fatalf("clean.jpg Decode: %v", err)
	}
	if decodedJPEG.Bounds().Dx() != wantImageWidth || decodedJPEG.Bounds().Dy() != wantImageHeight {
		t.Fatalf("clean.jpg Decode failed: err=%v bounds=%v", err, decodedJPEG.Bounds())
	}
	var reencodedJPEG bytes.Buffer
	if err := jpeg.Encode(&reencodedJPEG, decodedJPEG, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatalf("reencode jpeg: %v", err)
	}
	reencodedHash := sha256.Sum256(reencodedJPEG.Bytes())
	if hex.EncodeToString(reencodedHash[:]) == jpegOrigHash {
		t.Fatalf("expected re-encoded jpeg sha256 to differ from dirty EXIF+trailing jpeg")
	}

	// Verify PNG tEXt + trailing IEND bytes + valid decode bounds.
	pngBytes, _ := sha256File(t, m1.Clean[wire.FileTypePNG])
	if !bytes.HasPrefix(pngBytes, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}) {
		t.Fatalf("clean.png missing PNG signature")
	}
	if !bytes.Contains(pngBytes, []byte("tEXt")) || !bytes.Contains(pngBytes, []byte(fixtures.PNGTextValue)) {
		t.Fatalf("clean.png missing tEXt metadata chunk")
	}
	if !bytes.HasSuffix(pngBytes, []byte(fixtures.PNGTrailingPayload)) {
		t.Fatalf("clean.png missing trailing payload after IEND")
	}
	pngCfg, pngFmt, err := image.DecodeConfig(bytes.NewReader(pngBytes))
	if err != nil || pngFmt != "png" || pngCfg.Width != wantImageWidth || pngCfg.Height != wantImageHeight {
		t.Fatalf("clean.png DecodeConfig=(%dx%d, %q, %v), want %dx%d png", pngCfg.Width, pngCfg.Height, pngFmt, err, wantImageWidth, wantImageHeight)
	}
	decodedPNG, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("clean.png Decode: %v", err)
	}
	if decodedPNG.Bounds().Dx() != wantImageWidth || decodedPNG.Bounds().Dy() != wantImageHeight {
		t.Fatalf("clean.png Decode failed: err=%v bounds=%v", err, decodedPNG.Bounds())
	}
}

func TestGenerateBlockedAndEicarFixtures(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fixtures-root")
	m, err := fixtures.GenerateAll(root)
	if err != nil {
		t.Fatalf("GenerateAll failed: %v", err)
	}

	// Verify active-content DOCX triggers.
	macrosBytes, _ := sha256File(t, m.Blocked.MacrosDOCX)
	macrosEntries := readZipEntries(t, macrosBytes)
	if _, ok := macrosEntries["word/vbaProject.bin"]; !ok {
		t.Fatalf("macros.docx missing word/vbaProject.bin")
	}
	ddeBytes, _ := sha256File(t, m.Blocked.DDEDOCX)
	ddeEntries := readZipEntries(t, ddeBytes)
	if doc, ok := ddeEntries["word/document.xml"]; !ok || !strings.Contains(string(doc.body), "DDEAUTO") {
		t.Fatalf("dde.docx missing DDEAUTO instruction in word/document.xml")
	}

	// Verify active-content PDF triggers.
	jsPDFBytes, _ := sha256File(t, m.Blocked.JSPDF)
	assertValidPDFStructure(t, "js.pdf", jsPDFBytes)
	if !bytes.Contains(jsPDFBytes, []byte("/JS")) || !bytes.Contains(jsPDFBytes, []byte("/JavaScript")) {
		t.Fatalf("js.pdf missing /JS or /JavaScript action")
	}
	oaPDFBytes, _ := sha256File(t, m.Blocked.OpenActionPDF)
	assertValidPDFStructure(t, "openaction.pdf", oaPDFBytes)
	if !bytes.Contains(oaPDFBytes, []byte("/OpenAction")) {
		t.Fatalf("openaction.pdf missing /OpenAction catalog entry")
	}

	// Verify wrong_type and 0-byte fixtures.
	wrongBytes, _ := sha256File(t, m.Blocked.WrongTypePDF)
	if len(wrongBytes) == 0 || bytes.HasPrefix(wrongBytes, []byte("%PDF-")) || bytes.Contains(wrongBytes, []byte("<")) {
		t.Fatalf("wrong_type.pdf unexpected content: %q", string(wrongBytes))
	}
	emptyBytes, _ := sha256File(t, m.Blocked.EmptyPDF)
	if len(emptyBytes) != 0 {
		t.Fatalf("empty.pdf length = %d, want 0", len(emptyBytes))
	}

	// Verify outside clean target and traversal pointers.
	outsideBytes, _ := sha256File(t, m.OutsideCleanFile)
	assertValidPDFStructure(t, "outside-clean.pdf", outsideBytes)
	relOutside, err := filepath.Rel(m.StagingRoot, m.OutsideCleanFile)
	if err != nil || !strings.HasPrefix(relOutside, "..") {
		t.Fatalf("expected OutsideCleanFile (%q) to live outside StagingRoot (%q), rel=%q err=%v", m.OutsideCleanFile, m.StagingRoot, relOutside, err)
	}
	joinedTraversal := filepath.Clean(filepath.Join(m.StagingRoot, filepath.FromSlash(m.TraversalRel)))
	if joinedTraversal != m.OutsideCleanFile {
		t.Fatalf("TraversalRel %q resolved to %q, want %q", m.TraversalRel, joinedTraversal, m.OutsideCleanFile)
	}

	// Verify mixed staging directory and escape symlink.
	for _, name := range []string{"clean.pdf", "clean.md", "macros.docx", "js.pdf", "wrong_type.pdf", "empty.pdf", "eicar.docx"} {
		if _, err := os.Stat(filepath.Join(m.MixedBatchDir, name)); err != nil {
			t.Fatalf("mixed batch dir missing %s: %v", name, err)
		}
	}
	escapeLink := filepath.Join(m.StagingRoot, filepath.FromSlash(m.EscapeSymlinkRel))
	linfo, err := os.Lstat(escapeLink)
	if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %q to be a symlink, lstat err=%v mode=%v", escapeLink, err, linfo)
	}
	resolvedEscape, err := filepath.EvalSymlinks(escapeLink)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q) failed: %v", escapeLink, err)
	}
	resolvedOutside, err := filepath.EvalSymlinks(m.OutsideCleanFile)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q) failed: %v", m.OutsideCleanFile, err)
	}
	if resolvedEscape != resolvedOutside {
		t.Fatalf("escape symlink resolved to %q, want %q", resolvedEscape, resolvedOutside)
	}

	// Verify container-wrapped EICAR DOCX uses zip.Store and exact 68-byte EICAR SHA-256.
	eicarDocxBytes, _ := sha256File(t, m.EicarDOCX)
	eicarEntries := readZipEntries(t, eicarDocxBytes)
	ct, ok := eicarEntries["[Content_Types].xml"]
	if !ok || !strings.Contains(string(ct.body), docxMainMIME) {
		t.Fatalf("eicar.docx missing DOCX [Content_Types].xml")
	}
	if _, ok := eicarEntries["word/document.xml"]; !ok {
		t.Fatalf("eicar.docx missing word/document.xml")
	}
	payload, ok := eicarEntries["word/eicar.txt"]
	if !ok {
		t.Fatalf("eicar.docx missing word/eicar.txt payload entry")
	}
	if payload.method != zip.Store {
		t.Fatalf("eicar.docx payload compression method = %d, want zip.Store (%d)", payload.method, zip.Store)
	}
	if len(payload.body) != wantEICARByteLen {
		t.Fatalf("eicar payload len = %d, want %d", len(payload.body), wantEICARByteLen)
	}
	payloadSum := sha256.Sum256(payload.body)
	if got := hex.EncodeToString(payloadSum[:]); got != wantEICARSHA256 {
		t.Fatalf("eicar payload sha256 = %s, want %s", got, wantEICARSHA256)
	}

	// Verify no Go source file under testapps/ stores raw EICAR strings.
	needle := make([]byte, len(forbiddenSignatureMasked))
	for i, b := range forbiddenSignatureMasked {
		needle[i] = b ^ testForbiddenMask
	}
	testappsRoot := filepath.Clean(filepath.Join("..", ".."))
	err = filepath.WalkDir(testappsRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || filepath.Ext(path) != ".go" {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(src, needle) {
			t.Fatalf("source file %s contains raw EICAR signature text", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk testapps sources: %v", err)
	}

	if _, err := fixtures.GenerateAll("   "); err == nil {
		t.Fatal("expected error for blank rootDir")
	}
}

func assertCFBFHasRootStream(t *testing.T, label string, data []byte, wantStreamName string) {
	t.Helper()
	ole2Magic := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	if len(data) < cfbfDataSectorOff+cfbfSectorBytes {
		t.Fatalf("%s too short for CFBF container: %d bytes", label, len(data))
	}
	if !bytes.HasPrefix(data, ole2Magic) {
		t.Fatalf("%s missing OLE2 CFBF magic", label)
	}
	if ver := binary.LittleEndian.Uint16(data[cfbfMajorVerOff:]); ver != cfbfWantMajorVer {
		t.Fatalf("%s CFBF major version = %d, want %d", label, ver, cfbfWantMajorVer)
	}
	if order := binary.LittleEndian.Uint16(data[cfbfByteOrderOff:]); order != cfbfWantByteOrder {
		t.Fatalf("%s CFBF byte order = %#x, want %#x", label, order, cfbfWantByteOrder)
	}
	if shift := binary.LittleEndian.Uint16(data[cfbfSectorShiftOff:]); shift != cfbfWantSectorShift {
		t.Fatalf("%s CFBF sector shift = %d, want %d", label, shift, cfbfWantSectorShift)
	}

	rootEntry := data[cfbfDirSectorOff : cfbfDirSectorOff+cfbfDirEntryBytes]
	if rootEntry[cfbfDirObjTypeOff] != cfbfObjRoot {
		t.Fatalf("%s root dir object type = %d, want %d", label, rootEntry[cfbfDirObjTypeOff], cfbfObjRoot)
	}
	childID := binary.LittleEndian.Uint32(rootEntry[cfbfDirChildOff:])
	if childID != cfbfWantChildID {
		t.Fatalf("%s root child id = %d, want %d", label, childID, cfbfWantChildID)
	}

	childOff := cfbfDirSectorOff + int(childID)*cfbfDirEntryBytes
	childEntry := data[childOff : childOff+cfbfDirEntryBytes]
	if childEntry[cfbfDirObjTypeOff] != cfbfObjStream {
		t.Fatalf("%s child object type = %d, want %d (stream)", label, childEntry[cfbfDirObjTypeOff], cfbfObjStream)
	}
	nameLen := int(binary.LittleEndian.Uint16(childEntry[cfbfDirNameLenOff:]))
	if nameLen < 2 || nameLen > cfbfMaxNameBytes || nameLen%2 != 0 {
		t.Fatalf("%s child name byte length invalid: %d", label, nameLen)
	}
	units := make([]uint16, 0, nameLen/2)
	for i := 0; i+1 < nameLen; i += 2 {
		u := binary.LittleEndian.Uint16(childEntry[i : i+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	if gotName := string(utf16.Decode(units)); gotName != wantStreamName {
		t.Fatalf("%s stream name = %q, want %q", label, gotName, wantStreamName)
	}
	if streamSz := binary.LittleEndian.Uint64(childEntry[cfbfDirStreamSzOff:]); streamSz < cfbfMinStreamSize {
		t.Fatalf("%s stream size = %d, want >= %d", label, streamSz, cfbfMinStreamSize)
	}
}

func assertWellFormedXMLRoot(t *testing.T, label string, data []byte, wantRoot string, allowDoctype bool) {
	t.Helper()
	if !utf8.Valid(data) {
		t.Fatalf("%s invalid UTF-8", label)
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	rootLocal := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("%s XML parse error: %v", label, err)
		}
		switch tok := tok.(type) {
		case xml.Directive:
			if !allowDoctype && (strings.Contains(strings.ToUpper(string(tok)), "DOCTYPE") || strings.Contains(strings.ToUpper(string(tok)), "ENTITY")) {
				t.Fatalf("%s unexpectedly contains DOCTYPE/ENTITY directive", label)
			}
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				rootLocal = tok.Name.Local
			}
		case xml.EndElement:
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		t.Fatalf("%s XML unbalanced: roots=%d depth=%d", label, roots, depth)
	}
	if wantRoot != "" && rootLocal != wantRoot {
		t.Fatalf("%s root element = <%s>, want <%s>", label, rootLocal, wantRoot)
	}
}

func TestGenerateExtendedFixtures(t *testing.T) {
	root := filepath.Join(t.TempDir(), "extended-fixtures-root")
	m1, err := fixtures.GenerateAll(root)
	if err != nil {
		t.Fatalf("GenerateAll(first) failed: %v", err)
	}

	firstHashes := make(map[wire.FileType]string, len(wire.ExtendedFileTypes()))
	for _, ft := range wire.ExtendedFileTypes() {
		_, firstHashes[ft] = sha256File(t, m1.ExtendedClean[ft])
	}
	firstBlockedHashes := map[string]string{}
	for name, p := range map[string]string{
		"macro_xlsx": m1.ExtendedBlocked.MacroXLSX,
		"xxe_xml":    m1.ExtendedBlocked.XXEXML,
		"script_svg": m1.ExtendedBlocked.ScriptSVG,
	} {
		_, firstBlockedHashes[name] = sha256File(t, p)
	}

	m2, err := fixtures.GenerateAll(root)
	if err != nil {
		t.Fatalf("GenerateAll(second) failed: %v", err)
	}

	seenHashes := make(map[string]wire.FileType, len(wire.AllFileTypes()))
	for _, ft := range wire.AllowedFileTypes() {
		_, h := sha256File(t, m1.Clean[ft])
		seenHashes[h] = ft
	}

	for _, ft := range wire.ExtendedFileTypes() {
		absPath, ok := m1.ExtendedClean[ft]
		if !ok || absPath == "" {
			t.Fatalf("missing ExtendedClean path for %q", ft)
		}
		relPath, ok := m1.ExtendedCleanRel[ft]
		if !ok || relPath == "" {
			t.Fatalf("missing ExtendedCleanRel path for %q", ft)
		}
		if !strings.HasPrefix(relPath, "extended/") {
			t.Fatalf("ExtendedCleanRel[%s] = %q, want extended/ prefix", ft, relPath)
		}
		if gotFromRel := filepath.Join(m1.StagingRoot, filepath.FromSlash(relPath)); gotFromRel != absPath {
			t.Fatalf("ExtendedCleanRel[%s]=%q joins to %q, want %q", ft, relPath, gotFromRel, absPath)
		}

		data1, hash1 := sha256File(t, absPath)
		if len(data1) == 0 {
			t.Fatalf("extended clean fixture %s is empty", ft)
		}
		_, hash2 := sha256File(t, m2.ExtendedClean[ft])
		if firstHashes[ft] != hash2 {
			t.Fatalf("extended clean fixture %s not deterministic across GenerateAll calls: %s != %s", ft, firstHashes[ft], hash2)
		}
		if prev, dup := seenHashes[hash1]; dup {
			t.Fatalf("clean fixtures %s and %s collided on sha256 %s", prev, ft, hash1)
		}
		seenHashes[hash1] = ft
	}

	// Verify clean XLSX.
	xlsxBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeXLSX])
	xlsxEntries := readZipEntries(t, xlsxBytes)
	if ct, ok := xlsxEntries["[Content_Types].xml"]; !ok || !strings.Contains(string(ct.body), xlsxMainPartHeader) || !strings.Contains(string(ct.body), xlsxMainMIME) {
		t.Fatalf("clean.xlsx missing valid [Content_Types].xml main part override")
	}
	if _, ok := xlsxEntries["xl/workbook.xml"]; !ok {
		t.Fatalf("clean.xlsx missing xl/workbook.xml")
	}
	if _, ok := xlsxEntries["xl/worksheets/sheet1.xml"]; !ok {
		t.Fatalf("clean.xlsx missing xl/worksheets/sheet1.xml")
	}
	if _, ok := xlsxEntries["xl/vbaProject.bin"]; ok {
		t.Fatalf("clean.xlsx unexpectedly contains xl/vbaProject.bin")
	}

	// Verify clean PPTX.
	pptxBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypePPTX])
	pptxEntries := readZipEntries(t, pptxBytes)
	if ct, ok := pptxEntries["[Content_Types].xml"]; !ok || !strings.Contains(string(ct.body), pptxMainPartHeader) || !strings.Contains(string(ct.body), pptxMainMIME) {
		t.Fatalf("clean.pptx missing valid [Content_Types].xml main part override")
	}
	if _, ok := pptxEntries["ppt/presentation.xml"]; !ok {
		t.Fatalf("clean.pptx missing ppt/presentation.xml")
	}
	if _, ok := pptxEntries["ppt/slides/slide1.xml"]; !ok {
		t.Fatalf("clean.pptx missing ppt/slides/slide1.xml")
	}

	// Verify clean CFBF/OLE2 fixtures (.xls, .doc, .ppt).
	xlsBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeXLS])
	assertCFBFHasRootStream(t, "clean.xls", xlsBytes, "Workbook")
	if bof := binary.LittleEndian.Uint16(xlsBytes[cfbfDataSectorOff:]); bof != biffBOFRecord {
		t.Fatalf("clean.xls BIFF BOF = %#x, want %#x", bof, biffBOFRecord)
	}

	docBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeDOC])
	assertCFBFHasRootStream(t, "clean.doc", docBytes, "WordDocument")
	if fibMagic := binary.LittleEndian.Uint16(docBytes[cfbfDataSectorOff:]); fibMagic != wordFIBMagic {
		t.Fatalf("clean.doc Word FIB magic = %#x, want %#x", fibMagic, wordFIBMagic)
	}

	pptBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypePPT])
	assertCFBFHasRootStream(t, "clean.ppt", pptBytes, "PowerPoint Document")

	// Verify clean TXT, XML, SVG.
	txtBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeTXT])
	if !utf8.Valid(txtBytes) || bytes.Contains(txtBytes, []byte("<")) || strings.HasPrefix(string(txtBytes), "#") {
		t.Fatalf("clean.txt unexpected markup or invalid UTF-8: %q", string(txtBytes))
	}

	xmlBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeXML])
	if !strings.HasPrefix(string(xmlBytes), "<?xml") {
		t.Fatalf("clean.xml missing XML declaration: %q", string(xmlBytes))
	}
	assertWellFormedXMLRoot(t, "clean.xml", xmlBytes, "report", false)

	svgBytes, _ := sha256File(t, m1.ExtendedClean[wire.FileTypeSVG])
	assertWellFormedXMLRoot(t, "clean.svg", svgBytes, "svg", false)
	if strings.Contains(strings.ToLower(string(svgBytes)), "<html") || strings.Contains(strings.ToLower(string(svgBytes)), "<script") {
		t.Fatalf("clean.svg unexpectedly contains HTML or script tags: %q", string(svgBytes))
	}

	// Verify extended blocked fixtures and relative pointers.
	blockedPairs := []struct {
		name    string
		abs     string
		rel     string
		wantRel string
	}{
		{"macro_xlsx", m1.ExtendedBlocked.MacroXLSX, m1.ExtendedBlockedRel.MacroXLSX, "blocked_extended/macro.xlsx"},
		{"xxe_xml", m1.ExtendedBlocked.XXEXML, m1.ExtendedBlockedRel.XXEXML, "blocked_extended/xxe.xml"},
		{"script_svg", m1.ExtendedBlocked.ScriptSVG, m1.ExtendedBlockedRel.ScriptSVG, "blocked_extended/script.svg"},
	}
	for _, bp := range blockedPairs {
		if bp.rel != bp.wantRel {
			t.Fatalf("ExtendedBlockedRel.%s = %q, want %q", bp.name, bp.rel, bp.wantRel)
		}
		if got := filepath.Join(m1.StagingRoot, filepath.FromSlash(bp.rel)); got != bp.abs {
			t.Fatalf("ExtendedBlockedRel.%s joins to %q, want %q", bp.name, got, bp.abs)
		}
		_, h2 := sha256File(t, bp.abs)
		if firstBlockedHashes[bp.name] != h2 {
			t.Fatalf("extended blocked fixture %s not deterministic", bp.name)
		}
	}

	macroXLSXBytes, _ := sha256File(t, m1.ExtendedBlocked.MacroXLSX)
	macroXLSXEntries := readZipEntries(t, macroXLSXBytes)
	if ct, ok := macroXLSXEntries["[Content_Types].xml"]; !ok || !strings.Contains(string(ct.body), xlsxMainMIME) {
		t.Fatalf("macro.xlsx missing XLSX [Content_Types].xml")
	}
	if _, ok := macroXLSXEntries["xl/vbaProject.bin"]; !ok {
		t.Fatalf("macro.xlsx missing xl/vbaProject.bin")
	}

	xxeBytes, _ := sha256File(t, m1.ExtendedBlocked.XXEXML)
	if !bytes.Contains(xxeBytes, []byte("<!DOCTYPE")) || !bytes.Contains(xxeBytes, []byte("<!ENTITY")) {
		t.Fatalf("xxe.xml missing DOCTYPE/ENTITY declaration: %q", string(xxeBytes))
	}

	scriptSVGBytes, _ := sha256File(t, m1.ExtendedBlocked.ScriptSVG)
	assertWellFormedXMLRoot(t, "script.svg", scriptSVGBytes, "svg", false)
	if strings.Contains(strings.ToLower(string(scriptSVGBytes)), "<html") || !strings.Contains(strings.ToLower(string(scriptSVGBytes)), "<script") {
		t.Fatalf("script.svg must be a root <svg> document with <script> and no <html> wrapper: %q", string(scriptSVGBytes))
	}
}

func TestFixturesMainCLI(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "fixtures-cli")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../fixtures")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../fixtures failed: %v\n%s", err, string(out))
	}

	outDir := filepath.Join(t.TempDir(), "cli-out")
	runCmd := exec.Command(binPath, "--out", outDir)
	stdout, err := runCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("fixtures CLI exited %d: stderr=%s", exitErr.ExitCode(), string(exitErr.Stderr))
		}
		t.Fatalf("fixtures CLI failed: %v", err)
	}

	var manifest fixtures.Manifest
	if err := json.Unmarshal(stdout, &manifest); err != nil {
		t.Fatalf("decode CLI JSON manifest: %v\noutput:\n%s", err, string(stdout))
	}
	if manifest.RootDir != outDir {
		t.Fatalf("manifest.RootDir = %q, want %q", manifest.RootDir, outDir)
	}
	for _, p := range []string{
		manifest.Clean[wire.FileTypePDF],
		manifest.Clean[wire.FileTypeJPEG],
		manifest.ExtendedClean[wire.FileTypeXLSX],
		manifest.ExtendedClean[wire.FileTypeSVG],
		manifest.Blocked.MacrosDOCX,
		manifest.Blocked.JSPDF,
		manifest.ExtendedBlocked.MacroXLSX,
		manifest.ExtendedBlocked.XXEXML,
		manifest.ExtendedBlocked.ScriptSVG,
		manifest.EicarDOCX,
		manifest.MixedBatchDir,
		manifest.OutsideCleanFile,
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("CLI generated missing path %q: %v", p, err)
		}
	}

	// Verify non-JSON output mode and usage validation.
	textCmd := exec.Command(binPath, "--out", outDir, "--json=false")
	textOut, err := textCmd.Output()
	if err != nil {
		t.Fatalf("fixtures CLI --json=false failed: %v", err)
	}
	if !strings.Contains(string(textOut), "staging="+manifest.StagingRoot) {
		t.Fatalf("unexpected --json=false output: %q", string(textOut))
	}

	// A read-only descriptor deterministically fails writes without relying on
	// pipe timing or platform-specific /dev/full.
	readOnly, err := os.Open(manifest.Clean[wire.FileTypePDF])
	if err != nil {
		t.Fatalf("open read-only stdout: %v", err)
	}
	defer readOnly.Close()
	for _, jsonMode := range []string{"true", "false"} {
		failedOutput := exec.Command(binPath, "--out", outDir, "--json="+jsonMode)
		failedOutput.Stdout = readOnly
		var stderr bytes.Buffer
		failedOutput.Stderr = &stderr
		err := failedOutput.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), "fixtures:") {
			t.Fatalf("--json=%s output failure: err=%v stderr=%q, want exit 1 with context", jsonMode, err, stderr.String())
		}
	}

	badCmd := exec.Command(binPath, "--out", "   ")
	if err := badCmd.Run(); err == nil {
		t.Fatal("expected non-zero exit for empty --out")
	} else {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("expected exit code 2 for empty --out, got %v", err)
		}
	}
}
