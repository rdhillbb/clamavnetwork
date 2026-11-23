package intake

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"gateway/internal/model"
)

func buildZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	return buf.Bytes()
}

func buildTestJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 200, G: 100, B: 50, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func buildTestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(1, 1, color.RGBA{R: 20, G: 180, B: 90, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

const (
	cfbfTestFatSect  = uint32(0xFFFFFFFD)
	cfbfTestDifSect  = uint32(0xFFFFFFFC)
	cfbfTestFreeByte = 0xFF
)

type cfbfTestEntry struct {
	name               string
	objType            byte
	left, right, child uint32
}

func writeCFBFDirEntry(buf []byte, e cfbfTestEntry) {
	u16 := utf16.Encode([]rune(e.name))
	if len(u16)*cfbfDirNameAlignment+cfbfDirNameAlignment > cfbfDirNameMaxBytes {
		panic("CFBF test entry name exceeds 64 bytes")
	}
	for i, cu := range u16 {
		binary.LittleEndian.PutUint16(buf[i*cfbfDirNameAlignment:], cu)
	}
	nameLen := uint16((len(u16) + 1) * cfbfDirNameAlignment)
	binary.LittleEndian.PutUint16(buf[cfbfDirNameLenOffset:], nameLen)
	buf[cfbfDirObjTypeOffset] = e.objType
	binary.LittleEndian.PutUint32(buf[cfbfDirLeftOffset:], e.left)
	binary.LittleEndian.PutUint32(buf[cfbfDirRightOffset:], e.right)
	binary.LittleEndian.PutUint32(buf[cfbfDirChildOffset:], e.child)
}

// cfbfRootStreams lays streamNames out as Root Entry children chained through right siblings.
func cfbfRootStreams(streamNames []string) []cfbfTestEntry {
	entries := []cfbfTestEntry{{name: "Root Entry", objType: cfbfDirObjRoot, left: cfbfNoStream, right: cfbfNoStream, child: cfbfNoStream}}
	for i, name := range streamNames {
		right := cfbfNoStream
		if i+1 < len(streamNames) {
			right = uint32(i + 2)
		}
		entries = append(entries, cfbfTestEntry{name: name, objType: cfbfDirObjStream, left: cfbfNoStream, right: right, child: cfbfNoStream})
	}
	if len(streamNames) > 0 {
		entries[0].child = 1
	}
	return entries
}

func buildCFBFBytes(t *testing.T, sectorShift uint16, streamNames []string) []byte {
	t.Helper()
	return buildCFBFTree(t, sectorShift, cfbfRootStreams(streamNames))
}

func writeCFBFHeader(data []byte, majorVersion, sectorShift uint16, fatCount, dirStart, difatStart, difatCount uint32) {
	copy(data, ole2MagicPrefix)
	binary.LittleEndian.PutUint16(data[cfbfVersionOffset:], majorVersion)
	binary.LittleEndian.PutUint16(data[cfbfByteOrderOffset:], cfbfLittleEndianMarker)
	binary.LittleEndian.PutUint16(data[cfbfSectorShiftOffset:], sectorShift)
	binary.LittleEndian.PutUint32(data[cfbfFatCountOffset:], fatCount)
	binary.LittleEndian.PutUint32(data[cfbfDirStartOffset:], dirStart)
	binary.LittleEndian.PutUint32(data[cfbfDifatStartOffset:], difatStart)
	binary.LittleEndian.PutUint32(data[cfbfDifatCountOffset:], difatCount)
	for i := 0; i < cfbfHeaderDifatEntries; i++ {
		binary.LittleEndian.PutUint32(data[cfbfHeaderDifatOffset+i*cfbfUint32Size:], cfbfFreeSect)
	}
}

// buildCFBFTree writes one FAT sector (sector 0) and the directory entries from sector 1 on.
func buildCFBFTree(t *testing.T, sectorShift uint16, entries []cfbfTestEntry) []byte {
	t.Helper()
	var majorVersion uint16 = cfbfVersion3
	if sectorShift == cfbfSectorShiftV4 {
		majorVersion = cfbfVersion4
	}
	sectorSize := 1 << sectorShift
	entriesPerSector := sectorSize / cfbfDirEntrySize
	dirSectors := (len(entries) + entriesPerSector - 1) / entriesPerSector
	totalSectors := 1 + dirSectors

	data := make([]byte, (1+totalSectors)*sectorSize)
	writeCFBFHeader(data, majorVersion, sectorShift, 1, 1, cfbfEndOfChain, 0)
	binary.LittleEndian.PutUint32(data[cfbfHeaderDifatOffset:], 0)

	fatOff := sectorSize
	fatEntries := sectorSize / cfbfUint32Size
	for i := 0; i < fatEntries; i++ {
		binary.LittleEndian.PutUint32(data[fatOff+i*cfbfUint32Size:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(data[fatOff:], cfbfTestFatSect)
	for s := 1; s < dirSectors; s++ {
		binary.LittleEndian.PutUint32(data[fatOff+s*cfbfUint32Size:], uint32(s+1))
	}
	binary.LittleEndian.PutUint32(data[fatOff+dirSectors*cfbfUint32Size:], cfbfEndOfChain)

	dirBase := 2 * sectorSize
	for i, e := range entries {
		writeCFBFDirEntry(data[dirBase+i*cfbfDirEntrySize:], e)
	}
	return data
}

// buildCFBFWithDIFAT builds a v3 XLS whose FAT needs one DIFAT sector past the
// 109 header slots: FAT sectors 0..108 and 110, DIFAT sector 109, directory 111.
// With difatLoop the DIFAT sector names itself as next and the header claims
// one FAT sector more than the DIFAT lists, so only loop detection refuses it.
func buildCFBFWithDIFAT(t *testing.T, difatLoop bool) []byte {
	t.Helper()
	sectorSize := cfbfSectorSizeV3
	difatSector := uint32(cfbfHeaderDifatEntries)
	extraFATSector := difatSector + 1
	dirSector := extraFATSector + 1
	totalSectors := int(dirSector) + 1
	fatCount := uint32(cfbfHeaderDifatEntries + 1)
	difatCount, difatNext := uint32(1), cfbfEndOfChain
	if difatLoop {
		fatCount++
		difatCount++
		difatNext = difatSector
	}

	data := bytes.Repeat([]byte{cfbfTestFreeByte}, (1+totalSectors)*sectorSize)
	clear(data[:cfbfHeaderSize])
	writeCFBFHeader(data, cfbfVersion3, cfbfSectorShiftV3, fatCount, dirSector, difatSector, difatCount)
	sectorOff := func(s uint32) int { return int(s+1) * sectorSize }
	for i := uint32(0); i < cfbfHeaderDifatEntries; i++ {
		binary.LittleEndian.PutUint32(data[cfbfHeaderDifatOffset+int(i)*cfbfUint32Size:], i)
		binary.LittleEndian.PutUint32(data[sectorOff(0)+int(i)*cfbfUint32Size:], cfbfTestFatSect)
	}
	binary.LittleEndian.PutUint32(data[sectorOff(0)+int(difatSector)*cfbfUint32Size:], cfbfTestDifSect)
	binary.LittleEndian.PutUint32(data[sectorOff(0)+int(extraFATSector)*cfbfUint32Size:], cfbfTestFatSect)
	binary.LittleEndian.PutUint32(data[sectorOff(0)+int(dirSector)*cfbfUint32Size:], cfbfEndOfChain)

	difatOff := sectorOff(difatSector)
	binary.LittleEndian.PutUint32(data[difatOff:], extraFATSector)
	binary.LittleEndian.PutUint32(data[difatOff+sectorSize-cfbfUint32Size:], difatNext)

	dirOff := sectorOff(dirSector)
	clear(data[dirOff : dirOff+sectorSize])
	for i, e := range cfbfRootStreams([]string{"Workbook"}) {
		writeCFBFDirEntry(data[dirOff+i*cfbfDirEntrySize:], e)
	}
	return data
}

func TestClassifyContentStrictAllowlist(t *testing.T) {
	dir := t.TempDir()

	docxContentTypes := []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`</Types>`)
	xlsxContentTypes := []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`</Types>`)
	pptxContentTypes := []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>` +
		`</Types>`)

	docxBytes := buildZipBytes(t, map[string][]byte{
		"[Content_Types].xml": docxContentTypes,
		"word/document.xml":   []byte(`<w:document><w:body><w:p><w:r><w:t>Clean</w:t></w:r></w:p></w:body></w:document>`),
	})
	xlsxBytes := buildZipBytes(t, map[string][]byte{
		"[Content_Types].xml": xlsxContentTypes,
		"xl/workbook.xml":     []byte(`<workbook/>`),
	})
	pptxBytes := buildZipBytes(t, map[string][]byte{
		"[Content_Types].xml":  pptxContentTypes,
		"ppt/presentation.xml": []byte(`<p:presentation/>`),
	})
	plainZipBytes := buildZipBytes(t, map[string][]byte{
		"readme.txt": []byte("hello"),
	})
	jarBytes := buildZipBytes(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n"),
	})

	docBytes := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
	xlsBytes := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"Workbook"})
	xlsLegacyBytes := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"Book"})
	pptBytes := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"PowerPoint Document"})

	pdfBytes := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")
	jpegBytes := buildTestJPEG(t)
	pngBytes := buildTestPNG(t)
	htmlDocBytes := []byte("<!DOCTYPE html>\n<html><head><title>Test</title></head><body><h1>Doc</h1></body></html>\n")
	htmlScriptBytes := []byte("<div class=\"box\"><p>Hello</p><script>console.log(1)</script></div>\n")
	svgDeclBytes := []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`)
	svgBareBytes := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>Icon</title><style>.c{fill:red}</style><a href="#x"><circle r="5"/></a><script>void(0)</script></svg>`)
	xmlDeclBytes := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<note><to>Alice</to><msg>Hi</msg></note>\n")
	xmlNoDeclBytes := []byte("<catalog><item id=\"1\">Widget</item></catalog>\n")
	mdDocBytes := []byte("# Policy Header\n\n- Requirement one\n- **Bold** item with [ref](https://example.com)\n")
	mdWithFencedHTML := []byte("# Guide\n\nExample snippet:\n\n```html\n<div>example</div>\n```\n")
	plainTxtBytes := []byte("Hello world.\nThis is ordinary plain text.\n")

	allowedCases := []struct {
		name     string
		filename string
		data     []byte
		want     model.FileType
	}{
		{name: "pdf_standard_ext", filename: "doc.pdf", data: pdfBytes, want: model.FileTypePDF},
		{name: "pdf_renamed_txt", filename: "disguised_pdf.txt", data: pdfBytes, want: model.FileTypePDF},
		{name: "docx_standard_ext", filename: "report.docx", data: docxBytes, want: model.FileTypeDOCX},
		{name: "docx_renamed_zip", filename: "report.zip", data: docxBytes, want: model.FileTypeDOCX},
		{name: "xlsx_standard_ext", filename: "sheet.xlsx", data: xlsxBytes, want: model.FileTypeXLSX},
		{name: "xlsx_renamed_zip", filename: "sheet.zip", data: xlsxBytes, want: model.FileTypeXLSX},
		{name: "pptx_standard_ext", filename: "deck.pptx", data: pptxBytes, want: model.FileTypePPTX},
		{name: "doc_standard_ext", filename: "memo.doc", data: docBytes, want: model.FileTypeDOC},
		{name: "doc_renamed_bin", filename: "memo.bin", data: docBytes, want: model.FileTypeDOC},
		{name: "xls_workbook_stream", filename: "ledger.xls", data: xlsBytes, want: model.FileTypeXLS},
		{name: "xls_book_stream", filename: "legacy.xls", data: xlsLegacyBytes, want: model.FileTypeXLS},
		{name: "ppt_standard_ext", filename: "slides.ppt", data: pptBytes, want: model.FileTypePPT},
		{name: "jpeg_standard_ext", filename: "photo.jpg", data: jpegBytes, want: model.FileTypeJPEG},
		{name: "jpeg_renamed_png", filename: "photo.png", data: jpegBytes, want: model.FileTypeJPEG},
		{name: "png_standard_ext", filename: "diagram.png", data: pngBytes, want: model.FileTypePNG},
		{name: "png_renamed_bin", filename: "diagram.bin", data: pngBytes, want: model.FileTypePNG},
		{name: "svg_with_xml_decl", filename: "graphic.svg", data: svgDeclBytes, want: model.FileTypeSVG},
		{name: "svg_with_html_like_children", filename: "icon.svg", data: svgBareBytes, want: model.FileTypeSVG},
		{name: "html_document", filename: "page.html", data: htmlDocBytes, want: model.FileTypeHTML},
		{name: "html_fragment_renamed_md", filename: "snippet.md", data: htmlScriptBytes, want: model.FileTypeHTML},
		{name: "xml_with_decl", filename: "config.xml", data: xmlDeclBytes, want: model.FileTypeXML},
		{name: "xml_single_root_no_decl", filename: "catalog.xml", data: xmlNoDeclBytes, want: model.FileTypeXML},
		{name: "markdown_document", filename: "notes.md", data: mdDocBytes, want: model.FileTypeMarkdown},
		{name: "markdown_with_fenced_html", filename: "guide.txt", data: mdWithFencedHTML, want: model.FileTypeMarkdown},
		{name: "plain_txt", filename: "plain.txt", data: plainTxtBytes, want: model.FileTypeTXT},
		{name: "plain_txt_with_bom", filename: "bom.txt", data: append(append([]byte(nil), utf8BOM...), plainTxtBytes...), want: model.FileTypeTXT},
	}

	seenTypes := make(map[model.FileType]bool)
	for _, tc := range allowedCases {
		seenTypes[tc.want] = true
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.filename)
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			got, err := ClassifyContent(p)
			if err != nil {
				t.Fatalf("ClassifyContent(%s) unexpected error: %v", tc.filename, err)
			}
			if got != tc.want {
				t.Fatalf("ClassifyContent(%s) = %q, want %q", tc.filename, got, tc.want)
			}
		})
	}
	for _, ft := range model.AllowedFileTypes() {
		if !seenTypes[ft] {
			t.Fatalf("allowlist coverage missing file type %q", ft)
		}
	}

	// Build a zip with an oversized (> 10 MiB) [Content_Types].xml entry to verify bounded read.
	oversizeContentTypes := bytes.Repeat([]byte(" "), maxContentTypesBytes+1024)
	oversizeZipBytes := buildZipBytes(t, map[string][]byte{
		"[Content_Types].xml": oversizeContentTypes,
	})

	refusalCases := []struct {
		name     string
		filename string
		data     []byte
	}{
		{name: "zero_byte_pdf", filename: "empty.pdf", data: nil},
		{name: "zero_byte_docx", filename: "empty.docx", data: []byte{}},
		{name: "whitespace_only_md", filename: "blank.md", data: []byte("   \n\t\r\n")},
		{name: "plain_zip_renamed_docx", filename: "bundle.docx", data: plainZipBytes},
		{name: "jar_renamed_docx", filename: "lib.docx", data: jarBytes},
		{name: "exe_renamed_pdf", filename: "payload.pdf", data: []byte{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}},
		{name: "gif_renamed_png", filename: "anim.png", data: []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")},
		{name: "invalid_utf8_binary", filename: "raw.md", data: []byte{0xff, 0xfe, 0xfd, 0x80, 0x90}},
		{name: "nul_byte_txt", filename: "nul.txt", data: []byte("hello\x00world")},
		{name: "control_byte_txt", filename: "ctrl.txt", data: []byte("hello\x07world")},
		{name: "oversize_content_types_zip", filename: "bomb.docx", data: oversizeZipBytes},
	}

	for _, tc := range refusalCases {
		t.Run("refuse_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.filename)
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			got, err := ClassifyContent(p)
			if !errors.Is(err, ErrWrongType) {
				t.Fatalf("ClassifyContent(%s) = (%q, %v), want ErrWrongType", tc.filename, got, err)
			}
		})
	}
}

func TestClassifyRejectsSpoofedOOXML(t *testing.T) {
	valid := `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`
	multiOffice := `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`</Types>`
	cases := map[string]string{
		"wrong_root":           strings.ReplaceAll(valid, "Types", "Fake"),
		"wrong_namespace":      strings.ReplaceAll(valid, contentTypesNamespace, "urn:fake"),
		"nested_override":      strings.ReplaceAll(strings.ReplaceAll(valid, "<Override", "<Nested><Override"), "/></Types>", "/></Nested></Types>"),
		"missing_main_part":    strings.ReplaceAll(valid, "/word/document.xml", "/absent.xml"),
		"multiple_roots":       valid + "<extra/>",
		"trailing_text":        valid + "garbage",
		"truncated_xml":        strings.TrimSuffix(valid, "</Types>"),
		"namespaced_attribute": strings.ReplaceAll(valid, " ContentType=", ` xmlns:x="urn:fake" x:ContentType=`),
		"multi_office_mixed":   multiOffice,
	}
	for name, manifest := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "spoof.docx")
			writeTestFile(t, p, buildZipBytes(t, map[string][]byte{ooxmlContentTypesXML: []byte(manifest), "word/document.xml": []byte("<document/>"), "xl/workbook.xml": []byte("<workbook/>")}))
			got, err := ClassifyContent(p)
			if !errors.Is(err, ErrWrongType) || got != "" {
				t.Fatalf("got (%s, %v), want wrong_type", got, err)
			}
		})
	}
	t.Run("duplicate_content_types", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, entry := range []struct{ name, data string }{{ooxmlContentTypesXML, valid}, {ooxmlContentTypesXML, "<fake/>"}, {"word/document.xml", "<document/>"}} {
			w, err := zw.Create(entry.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, entry.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "duplicate.docx")
		writeTestFile(t, p, buf.Bytes())
		if _, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) {
			t.Fatalf("got %v, want wrong_type", err)
		}
	})
}

func TestClassifyOLE2EdgeCasesAndRefusals(t *testing.T) {
	t.Run("valid_v4_4096_sector_doc", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "v4.doc")
		writeTestFile(t, p, buildCFBFBytes(t, cfbfSectorShiftV4, []string{"SummaryInformation", "WordDocument"}))
		got, err := ClassifyContent(p)
		if err != nil || got != model.FileTypeDOC {
			t.Fatalf("got (%q, %v), want %q", got, err, model.FileTypeDOC)
		}
	})

	t.Run("valid_multi_sector_directory_ppt", func(t *testing.T) {
		// 5 entries in v3 (4 entries/sector) spans 2 directory sectors chained via FAT.
		p := filepath.Join(t.TempDir(), "multi.ppt")
		writeTestFile(t, p, buildCFBFBytes(t, cfbfSectorShiftV3, []string{
			"SummaryInformation",
			"DocumentSummaryInformation",
			"Current User",
			"PowerPoint Document",
		}))
		got, err := ClassifyContent(p)
		if err != nil || got != model.FileTypePPT {
			t.Fatalf("got (%q, %v), want %q", got, err, model.FileTypePPT)
		}
	})

	t.Run("refuse_unknown_ole2_streams", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "unknown.ole")
		writeTestFile(t, p, buildCFBFBytes(t, cfbfSectorShiftV3, []string{"CustomStream", "SummaryInformation"}))
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_ambiguous_multi_app_ole2", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "mixed.doc")
		writeTestFile(t, p, buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument", "Workbook"}))
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_truncated_header", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "short.doc")
		writeTestFile(t, p, append(append([]byte(nil), ole2MagicPrefix...), make([]byte, 128)...))
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_bad_byte_order", func(t *testing.T) {
		raw := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
		binary.LittleEndian.PutUint16(raw[cfbfByteOrderOffset:], 0x1234)
		p := filepath.Join(t.TempDir(), "badorder.doc")
		writeTestFile(t, p, raw)
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_giant_fat_count_bomb", func(t *testing.T) {
		raw := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
		binary.LittleEndian.PutUint32(raw[cfbfFatCountOffset:], 0x0FFFFFFF)
		p := filepath.Join(t.TempDir(), "bomb.doc")
		writeTestFile(t, p, raw)
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_looping_directory_fat_chain", func(t *testing.T) {
		raw := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
		// FAT sector is sector 0 (offset 512). Set FAT[1] = 1 so dirStart=1 loops onto itself.
		binary.LittleEndian.PutUint32(raw[cfbfSectorSizeV3+1*cfbfUint32Size:], 1)
		p := filepath.Join(t.TempDir(), "loop.doc")
		writeTestFile(t, p, raw)
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_truncated_directory_fat_chain", func(t *testing.T) {
		raw := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
		binary.LittleEndian.PutUint32(raw[cfbfSectorSizeV3+1*cfbfUint32Size:], cfbfFreeSect)
		p := filepath.Join(t.TempDir(), "truncdir.doc")
		writeTestFile(t, p, raw)
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	t.Run("refuse_invalid_dir_name_length", func(t *testing.T) {
		raw := buildCFBFBytes(t, cfbfSectorShiftV3, []string{"WordDocument"})
		dirEntry1Off := 2*cfbfSectorSizeV3 + cfbfDirEntrySize
		binary.LittleEndian.PutUint16(raw[dirEntry1Off+cfbfDirNameLenOffset:], 3)
		p := filepath.Join(t.TempDir(), "badname.doc")
		writeTestFile(t, p, raw)
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})

	none := cfbfNoStream
	treeCases := []struct {
		name    string
		entries []cfbfTestEntry
		want    model.FileType
	}{
		{
			name: "doc_with_embedded_workbook_storage_stays_doc",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: 2, child: none},
				{name: "ObjectPool", objType: cfbfDirObjStorage, left: none, right: none, child: 3},
				{name: "_1234567890", objType: cfbfDirObjStorage, left: none, right: none, child: 4},
				{name: "Workbook", objType: cfbfDirObjStream, left: none, right: none, child: none},
			},
			want: model.FileTypeDOC,
		},
		{
			name: "xls_found_through_left_sibling",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "SummaryInformation", objType: cfbfDirObjStream, left: 2, right: none, child: none},
				{name: "Workbook", objType: cfbfDirObjStream, left: none, right: none, child: none},
			},
			want: model.FileTypeXLS,
		},
		{
			name: "refuse_office_stream_only_nested_in_storage",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "__substg1.0_3701000D", objType: cfbfDirObjStorage, left: none, right: none, child: 2},
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: none, child: none},
			},
		},
		{
			name: "refuse_looping_sibling_tree",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "SummaryInformation", objType: cfbfDirObjStream, left: none, right: 2, child: none},
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: 1, child: none},
			},
		},
		{
			name: "refuse_sibling_points_at_root",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: 0, child: none},
			},
		},
		{
			name: "refuse_out_of_range_child",
			entries: []cfbfTestEntry{
				{name: "Root Entry", objType: cfbfDirObjRoot, left: none, right: none, child: 1},
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: 9, child: none},
			},
		},
		{
			name: "refuse_first_entry_not_root",
			entries: []cfbfTestEntry{
				{name: "WordDocument", objType: cfbfDirObjStream, left: none, right: none, child: none},
			},
		},
	}
	for _, tc := range treeCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "tree.doc")
			writeTestFile(t, p, buildCFBFTree(t, cfbfSectorShiftV3, tc.entries))
			got, err := ClassifyContent(p)
			if tc.want == "" {
				if !errors.Is(err, ErrWrongType) || got != "" {
					t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want %q", got, err, tc.want)
			}
		})
	}

	t.Run("valid_difat_extended_fat_xls", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "large.xls")
		writeTestFile(t, p, buildCFBFWithDIFAT(t, false))
		got, err := ClassifyContent(p)
		if err != nil || got != model.FileTypeXLS {
			t.Fatalf("got (%q, %v), want %q", got, err, model.FileTypeXLS)
		}
	})

	t.Run("refuse_looping_difat_chain", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "difatloop.xls")
		writeTestFile(t, p, buildCFBFWithDIFAT(t, true))
		if got, err := ClassifyContent(p); !errors.Is(err, ErrWrongType) || got != "" {
			t.Fatalf("got (%q, %v), want ErrWrongType", got, err)
		}
	})
}

// TestClassifyThenValidateSpoofMatrix runs the TO spoof filenames on real bytes:
// classification succeeds, then the claimed extension is refused.
func TestClassifyThenValidateSpoofMatrix(t *testing.T) {
	xlsxBytes := buildZipBytes(t, map[string][]byte{
		ooxmlContentTypesXML: []byte(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>`),
		"xl/workbook.xml": []byte(`<workbook/>`),
	})
	cases := []struct {
		filename string
		data     []byte
		detected model.FileType
	}{
		{filename: "wrong_type.pdf", data: []byte("Ordinary text pretending to be PDF.\n"), detected: model.FileTypeTXT},
		{filename: "wrong_type.pdf.", data: []byte("Ordinary text pretending to be PDF.\n"), detected: model.FileTypeTXT},
		{filename: "plain_as.md", data: []byte("Meeting notes from Tuesday at 2pm.\n"), detected: model.FileTypeTXT},
		{filename: "sheet.docx", data: xlsxBytes, detected: model.FileTypeXLSX},
		{filename: "graphic.html", data: []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`), detected: model.FileTypeSVG},
	}
	for _, tc := range cases {
		t.Run(tc.filename, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "upload.bin")
			writeTestFile(t, p, tc.data)
			got, err := ClassifyContent(p)
			if err != nil || got != tc.detected {
				t.Fatalf("ClassifyContent = (%q, %v), want %q", got, err, tc.detected)
			}
			if err := ValidateClaimedExtension(tc.filename, got); !errors.Is(err, ErrWrongType) {
				t.Fatalf("ValidateClaimedExtension(%q, %q) = %v, want ErrWrongType", tc.filename, got, err)
			}
		})
	}
}

func TestClassifyTextPrecedence(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		content  string
		want     model.FileType
	}{
		{
			name:     "html_snippet_stays_html_not_xml",
			filename: "snippet.html",
			content:  "<div><p>Paragraph</p></div>",
			want:     model.FileTypeHTML,
		},
		{
			name:     "doctype_html_stays_html",
			filename: "page.html",
			content:  "<!DOCTYPE html><html><body><p>Hello</p></body></html>",
			want:     model.FileTypeHTML,
		},
		{
			name:     "svg_with_title_style_a_script_stays_svg",
			filename: "diagram.svg",
			content:  `<svg xmlns="http://www.w3.org/2000/svg"><title>Diagram</title><style>.x{fill:blue}</style><a href="https://example.com"><circle r="4"/></a><script>alert(1)</script></svg>`,
			want:     model.FileTypeSVG,
		},
		{
			name:     "svg_with_doctype_stays_svg",
			filename: "legacy.svg",
			content:  "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\n<svg><title>Legacy</title><rect width=\"10\" height=\"10\"/></svg>",
			want:     model.FileTypeSVG,
		},
		{
			name:     "xml_with_doctype_xxe_stays_xml",
			filename: "xxe.xml",
			content:  "<?xml version=\"1.0\"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n<foo>&xxe;</foo>",
			want:     model.FileTypeXML,
		},
		{
			name:     "xml_single_root_without_decl",
			filename: "data.xml",
			content:  "<!-- comment -->\n<inventory><part code=\"A1\">Bolt</part></inventory>",
			want:     model.FileTypeXML,
		},
		{
			name:     "multi_root_markup_falls_back_to_txt",
			filename: "multi.txt",
			content:  "<item>one</item><item>two</item>",
			want:     model.FileTypeTXT,
		},
		{
			name:     "markdown_with_fenced_svg_stays_markdown",
			filename: "guide.md",
			content:  "# SVG Example\n\n```svg\n<svg><circle r=\"5\"/></svg>\n```\n",
			want:     model.FileTypeMarkdown,
		},
		{
			name:     "plain_text_with_angle_brackets_stays_txt",
			filename: "notes.txt",
			content:  "Threshold a < b and c > d in normal prose.",
			want:     model.FileTypeTXT,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.filename)
			writeTestFile(t, p, []byte(tc.content))
			got, err := ClassifyContent(p)
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestValidateClaimedExtension(t *testing.T) {
	allowed := []struct {
		name     string
		filename string
		detected model.FileType
	}{
		{name: "empty_filename", filename: "", detected: model.FileTypeTXT},
		{name: "no_extension_upload", filename: "upload", detected: model.FileTypePDF},
		{name: "trailing_dot_no_extension", filename: "upload.", detected: model.FileTypeTXT},
		{name: "unknown_bin_ext", filename: "diagram.bin", detected: model.FileTypePNG},
		{name: "plain_txt_matching", filename: "plain.txt", detected: model.FileTypeTXT},
		{name: "plain_txt_log_ext", filename: "app.log", detected: model.FileTypeTXT},
		{name: "zip_ext_docx_benign", filename: "report.zip", detected: model.FileTypeDOCX},
		{name: "zip_ext_xlsx_benign", filename: "sheet.zip", detected: model.FileTypeXLSX},
		{name: "zip_ext_pptx_benign", filename: "deck.zip", detected: model.FileTypePPTX},
		{name: "txt_ext_pdf_benign", filename: "disguised_pdf.txt", detected: model.FileTypePDF},
		{name: "txt_ext_markdown_benign", filename: "guide.txt", detected: model.FileTypeMarkdown},
		{name: "txt_ext_xml_benign", filename: "payload.txt", detected: model.FileTypeXML},
		{name: "md_ext_html_fragment", filename: "snippet.md", detected: model.FileTypeHTML},
		{name: "uppercase_docx_matching", filename: "REPORT.DOCX", detected: model.FileTypeDOCX},
		{name: "jpeg_jpg_matching", filename: "photo.jpg", detected: model.FileTypeJPEG},
		{name: "jpeg_jpeg_matching", filename: "photo.jpeg", detected: model.FileTypeJPEG},
		{name: "html_htm_matching", filename: "page.htm", detected: model.FileTypeHTML},
	}

	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := ValidateClaimedExtension(tc.filename, tc.detected); err != nil {
				t.Fatalf("ValidateClaimedExtension(%q, %q) unexpected error: %v", tc.filename, tc.detected, err)
			}
		})
	}

	rejected := []struct {
		name     string
		filename string
		detected model.FileType
	}{
		{name: "txt_claiming_pdf", filename: "wrong_type.pdf", detected: model.FileTypeTXT},
		{name: "txt_claiming_pdf_trailing_dot", filename: "wrong_type.pdf.", detected: model.FileTypeTXT},
		{name: "txt_claiming_pdf_trailing_dot_space", filename: "wrong_type.pdf . ", detected: model.FileTypeTXT},
		{name: "svg_claiming_html_trailing_dots", filename: "graphic.html..", detected: model.FileTypeSVG},
		{name: "txt_claiming_md", filename: "plain_as.md", detected: model.FileTypeTXT},
		{name: "txt_claiming_markdown", filename: "plain_as.markdown", detected: model.FileTypeTXT},
		{name: "txt_claiming_docx", filename: "plain_as.docx", detected: model.FileTypeTXT},
		{name: "txt_claiming_xlsx", filename: "plain_as.xlsx", detected: model.FileTypeTXT},
		{name: "txt_claiming_doc", filename: "plain_as.doc", detected: model.FileTypeTXT},
		{name: "txt_claiming_xls", filename: "plain_as.xls", detected: model.FileTypeTXT},
		{name: "txt_claiming_ppt", filename: "plain_as.ppt", detected: model.FileTypeTXT},
		{name: "txt_claiming_pptx", filename: "plain_as.pptx", detected: model.FileTypeTXT},
		{name: "txt_claiming_jpg", filename: "plain_as.jpg", detected: model.FileTypeTXT},
		{name: "txt_claiming_png", filename: "plain_as.png", detected: model.FileTypeTXT},
		{name: "txt_claiming_gif", filename: "plain_as.gif", detected: model.FileTypeTXT},
		{name: "txt_claiming_exe", filename: "plain_as.exe", detected: model.FileTypeTXT},
		{name: "txt_claiming_zip", filename: "plain_as.zip", detected: model.FileTypeTXT},
		{name: "txt_claiming_xml", filename: "plain_as.xml", detected: model.FileTypeTXT},
		{name: "txt_claiming_svg", filename: "plain_as.svg", detected: model.FileTypeTXT},
		{name: "txt_claiming_html", filename: "plain_as.html", detected: model.FileTypeTXT},
		{name: "xlsx_claiming_docx", filename: "sheet.docx", detected: model.FileTypeXLSX},
		{name: "docx_claiming_pptx", filename: "doc.pptx", detected: model.FileTypeDOCX},
		{name: "pptx_claiming_xlsx", filename: "deck.xlsx", detected: model.FileTypePPTX},
		{name: "doc_claiming_xls", filename: "memo.xls", detected: model.FileTypeDOC},
		{name: "xls_claiming_ppt", filename: "grid.ppt", detected: model.FileTypeXLS},
		{name: "ppt_claiming_doc", filename: "slides.doc", detected: model.FileTypePPT},
		{name: "svg_claiming_html", filename: "graphic.html", detected: model.FileTypeSVG},
		{name: "svg_claiming_htm", filename: "graphic.htm", detected: model.FileTypeSVG},
		{name: "jpeg_claiming_png", filename: "photo.png", detected: model.FileTypeJPEG},
		{name: "png_claiming_jpg", filename: "diagram.jpg", detected: model.FileTypePNG},
		{name: "html_claiming_pdf", filename: "page.pdf", detected: model.FileTypeHTML},
		{name: "invalid_detected_type", filename: "file.txt", detected: model.FileType("unknown")},
	}

	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			err := ValidateClaimedExtension(tc.filename, tc.detected)
			if !errors.Is(err, ErrWrongType) {
				t.Fatalf("ValidateClaimedExtension(%q, %q) = %v, want ErrWrongType", tc.filename, tc.detected, err)
			}
		})
	}
}

func TestClassifyHTMLWithUnmatchedBacktick(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       model.FileType
	}{
		{"unmatched", "# Header\n`<script>alert(1)</script>", model.FileTypeHTML},
		{"mismatched_runs", "# Header\n``<script>alert(1)</script>`", model.FileTypeHTML},
		{"matched_runs", "# Header\n``<script>example</script>``", model.FileTypeMarkdown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "content.txt")
			writeTestFile(t, p, []byte(tc.text))
			got, err := ClassifyContent(p)
			if err != nil || got != tc.want {
				t.Fatalf("got (%s, %v), want %s", got, err, tc.want)
			}
		})
	}
}

func TestClassifyHTMLWithInlineSVG(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		data     []byte
		want     model.FileType
		wantExt  error
	}{
		{
			name:     "doctype_html_with_inline_svg",
			filename: "page.html",
			data:     []byte("<!DOCTYPE html><html><body><svg><rect/></svg></body></html>"),
			want:     model.FileTypeHTML,
		},
		{
			name:     "html_div_fragment_with_inline_svg",
			filename: "page.html",
			data:     []byte("<div><svg><circle/></svg></div>"),
			want:     model.FileTypeHTML,
		},
		{
			name:     "xml_decl_html_with_inline_svg",
			filename: "page.html",
			data:     []byte("<?xml version=\"1.0\"?>\n<!-- layout -->\n<html><body><svg><path d=\"M0 0\"/></svg></body></html>"),
			want:     model.FileTypeHTML,
		},
		{
			name:     "doctype_html_before_bare_svg_not_svg",
			filename: "page.html",
			data:     []byte("<!DOCTYPE html><svg><rect/></svg>"),
			want:     model.FileTypeHTML,
		},
		{
			name:     "standalone_svg_element",
			filename: "icon.html",
			data:     []byte("<svg><circle r=\"4\"/></svg>"),
			want:     model.FileTypeSVG,
			wantExt:  ErrWrongType,
		},
		{
			name:     "standalone_svg_with_bom_comment_and_xml_decl",
			filename: "icon.html",
			data:     append(append([]byte(nil), utf8BOM...), []byte("  <!-- logo -->\n<?xml version=\"1.0\"?>\n<svg\nxmlns=\"http://www.w3.org/2000/svg\"><circle r=\"4\"/></svg>")...),
			want:     model.FileTypeSVG,
			wantExt:  ErrWrongType,
		},
		{
			name:     "standalone_svg_with_doctype_internal_subset_and_html_children",
			filename: "icon.html",
			data:     []byte("<!DOCTYPE svg [<!ENTITY desc \"a>b]c\">]>\n<svg xmlns=\"http://www.w3.org/2000/svg\"><title>Icon</title><style>.x{fill:red}</style><a href=\"#x\"><rect/></a><script>void(0)</script></svg>"),
			want:     model.FileTypeSVG,
			wantExt:  ErrWrongType,
		},
		{
			name:     "xml_root_embedding_svg_stays_xml",
			filename: "report.xml",
			data:     []byte("<?xml version=\"1.0\"?><report><svg><rect/></svg></report>"),
			want:     model.FileTypeXML,
		},
		{
			name:     "markdown_fenced_svg_only_stays_markdown",
			filename: "example.md",
			data:     []byte("```svg\n<svg><circle r=\"5\"/></svg>\n```\n"),
			want:     model.FileTypeMarkdown,
		},
		{
			name:     "prose_with_inline_svg_tag_stays_txt",
			filename: "notes.txt",
			data:     []byte("Inline icon: <svg><circle/></svg> in plain text."),
			want:     model.FileTypeTXT,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.filename)
			writeTestFile(t, p, tc.data)
			got, err := ClassifyContent(p)
			if err != nil || got != tc.want {
				t.Fatalf("ClassifyContent = (%q, %v), want %q", got, err, tc.want)
			}
			extErr := ValidateClaimedExtension(tc.filename, got)
			if tc.wantExt != nil {
				if !errors.Is(extErr, tc.wantExt) {
					t.Fatalf("ValidateClaimedExtension(%q, %q) = %v, want %v", tc.filename, got, extErr, tc.wantExt)
				}
				return
			}
			if extErr != nil {
				t.Fatalf("ValidateClaimedExtension(%q, %q) unexpected error: %v", tc.filename, got, extErr)
			}
		})
	}
}

func TestLooksLikeSVGPrologueBounds(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{name: "quoted_gt_in_doctype_external_ids", text: "<!DOCTYPE svg PUBLIC \"-//X//a>b\" 'c>d'><svg></svg>", want: true},
		{name: "bracket_and_gt_in_subset_comment", text: "<!DOCTYPE svg [<!-- ] > -->]><svg></svg>", want: true},
		{name: "bracket_and_gt_in_subset_pi", text: "<!DOCTYPE svg [<?pi ] > ?>]><svg></svg>", want: true},
		{name: "lowercase_doctype_svg", text: "<!doctype svg><svg/>", want: true},
		{name: "second_doctype_refused", text: "<!DOCTYPE svg><!DOCTYPE svg><svg></svg>", want: false},
		{name: "doctype_name_svgx_refused", text: "<!DOCTYPE svgx><svg></svg>", want: false},
		{name: "doctype_without_space_refused", text: "<!DOCTYPEsvg><svg></svg>", want: false},
		{name: "svg_prefix_without_tag_boundary_refused", text: "<svgfoo></svgfoo>", want: false},
		{name: "svg_without_closing_gt_refused", text: "<svg width=\"1\"", want: false},
		{name: "unterminated_comment", text: "<!-- x <svg></svg>", want: false},
		{name: "unterminated_pi", text: "<?xml version=\"1.0\" <svg></svg>", want: false},
		{name: "unterminated_doctype_subset", text: "<!DOCTYPE svg [ <!ENTITY a \"b\"> <svg></svg>", want: false},
		{name: "unterminated_doctype_quote", text: "<!DOCTYPE svg PUBLIC \"abc <svg></svg>", want: false},
		{name: "unterminated_subset_comment", text: "<!DOCTYPE svg [<!-- ]> <svg></svg>", want: false},
		{name: "unterminated_subset_pi", text: "<!DOCTYPE svg [<? ]> <svg></svg>", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := looksLikeSVG(tc.text); got != tc.want {
				t.Fatalf("looksLikeSVG(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}
