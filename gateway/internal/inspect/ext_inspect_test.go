package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"gateway/internal/model"
)

const (
	cfbfTestFatSect     = cfbfMaxRegSect + 3 // FATSECT marker in the FAT
	cfbfTestMiniCutoff  = 4096
	pptCurUserPlainTok  = uint32(0xE391C05F)
	pptCurUserRecType   = 0x0FF6
	pptCurUserAtomSize  = 0x14
	pptCurUserTestBytes = 32
	xlsTestMiniBytes    = 128
	bombEntryBytes      = 9 << 20
	bombEntryCount      = 12

	testDDESheetXML = `<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>cmd|'/C calc'!A0</f></c></row></sheetData>
</worksheet>`

	testContentTypesXLSX = `<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>`

	testContentTypesPPTX = `<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>`

	testWorkbookXML = `<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets>
</workbook>`

	testWorksheetCleanXML = `<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1"><v>10</v></c>
      <c r="A2"><f>SUM(A1:A1)</f><v>10</v></c>
      <c r="A3"><f>IF(A1=1,"a|b!c","ok")</f><v>a|b!c</v></c>
      <c r="A4"><f>'Sheet|One'!A1</f><v>10</v></c>
    </row>
  </sheetData>
</worksheet>`

	testPresentationXML = `<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>`

	testSlideCleanXML = `<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hello presentation</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>`

	testCleanHyperlinkRels = `<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/report" TargetMode="External"/>
</Relationships>`
)

func baseCleanXLSXEntries() map[string][]byte {
	return map[string][]byte{
		"[Content_Types].xml":                 []byte(testContentTypesXLSX),
		"_rels/.rels":                         []byte(cleanRootRelsXML),
		"xl/workbook.xml":                     []byte(testWorkbookXML),
		"xl/worksheets/sheet1.xml":            []byte(testWorksheetCleanXML),
		"xl/worksheets/_rels/sheet1.xml.rels": []byte(testCleanHyperlinkRels),
	}
}

func baseCleanPPTXEntries() map[string][]byte {
	return map[string][]byte{
		"[Content_Types].xml":              []byte(testContentTypesPPTX),
		"_rels/.rels":                      []byte(cleanRootRelsXML),
		"ppt/presentation.xml":             []byte(testPresentationXML),
		"ppt/slides/slide1.xml":            []byte(testSlideCleanXML),
		"ppt/slides/_rels/slide1.xml.rels": []byte(testCleanHyperlinkRels),
	}
}

func writeTestZipArchive(t *testing.T, name string, entries map[string][]byte, encryptFirstEntry bool) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	first := true
	for entryName, content := range entries {
		hdr := &zip.FileHeader{
			Name:   entryName,
			Method: zip.Deflate,
		}
		if encryptFirstEntry && first {
			hdr.Flags |= zipEncryptedFlag
		}
		first = false
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip header %s: %v", entryName, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write zip entry %s: %v", entryName, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write zip fixture %s: %v", outPath, err)
	}
	return outPath
}

func writeTempBytes(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write temp file %s: %v", name, err)
	}
	return p
}

func TestInspectXLSXCases(t *testing.T) {
	oversizedSheet := `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c><v>` +
		strings.Repeat("X", maxDOCXXMLEntryBytes+512) +
		`</v></c></row></sheetData></worksheet>`

	cases := []struct {
		name        string
		mutate      func(map[string][]byte)
		rawBytes    []byte
		encryptZip  bool
		wantBlocked bool
		wantReason  model.Reason
		wantRule    string
	}{
		{
			name:        "clean_xlsx_with_formulas_and_https_hyperlink",
			mutate:      func(_ map[string][]byte) {},
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name: "vba_project_macros",
			mutate: func(e map[string][]byte) {
				e["xl/vbaProject.bin"] = []byte("dummy-vba")
			},
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
		},
		{
			name: "xlm_macrosheet",
			mutate: func(e map[string][]byte) {
				e["xl/macrosheets/sheet1.xml"] = []byte(`<?xml version="1.0"?><xm:macrosheet xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"/>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
		},
		{
			name: "activex_control",
			mutate: func(e map[string][]byte) {
				e["xl/activeX/activeX1.xml"] = []byte(`<?xml version="1.0"?><ax:ocx/>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "embedded_ole_object",
			mutate: func(e map[string][]byte) {
				e["xl/embeddings/oleObject1.bin"] = []byte("ole-payload")
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "external_link_path_rel",
			mutate: func(e map[string][]byte) {
				e["xl/externalLinks/_rels/externalLink1.xml.rels"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="https://evil.example/book.xlsx" TargetMode="External"/>
</Relationships>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "non_http_external_rel",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/_rels/sheet1.xml.rels"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="file:///etc/passwd" TargetMode="External"/>
</Relationships>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "dde_pipe_formula",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>cmd|'/C calc'!A0</f></c></row></sheetData>
</worksheet>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "dde_function_formula",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>=DDE("cmd","/C calc","A0")</f></c></row></sheetData>
</worksheet>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "dde_link_element",
			mutate: func(e map[string][]byte) {
				e["xl/externalLinks/externalLink1.xml"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <ddeLink ddeService="cmd" ddeTopic="/C calc"/>
</externalLink>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "xxe_doctype_in_xml",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "test">]><worksheet/>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "encrypted_zip_flag",
			mutate:      func(_ map[string][]byte) {},
			encryptZip:  true,
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name: "encrypted_package_entry",
			mutate: func(e map[string][]byte) {
				e["EncryptionInfo"] = []byte{0x04, 0x00}
				e["EncryptedPackage"] = []byte("cipher")
			},
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name: "encrypted_cfbf_wrapped_ooxml",
			rawBytes: buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{
				{name: "EncryptionInfo", data: []byte{0x04, 0x00}},
				{name: "EncryptedPackage", data: []byte("encrypted-bytes")},
			}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:        "corrupt_zip",
			rawBytes:    []byte("not a zip archive"),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name: "malformed_xml",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(`<worksheet><unclosed>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name: "oversize_xml_entry",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(oversizedSheet)
			},
			wantBlocked: true,
			wantReason:  model.ReasonOversize,
		},
		{
			name: "clean_xlsx_with_non_xml_vml_and_media_parts",
			mutate: func(e map[string][]byte) {
				e["[Content_Types].xml"] = []byte(strings.Replace(testContentTypesXLSX, "</Types>",
					`<Default Extension="vml" ContentType="application/vnd.openxmlformats-officedocument.vmlDrawing"/><Default Extension="png" ContentType="image/png"/></Types>`, 1))
				e["xl/drawings/vmlDrawing1.vml"] = []byte(`<xml><o:shapelayout><br></xml>`)
				e["xl/media/image1.png"] = []byte("\x89PNG-not-xml")
			},
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name: "dde_formula_in_part_renamed_by_override",
			mutate: func(e map[string][]byte) {
				delete(e, "xl/worksheets/sheet1.xml")
				e["xl/worksheets/sheet1.dat"] = []byte(testDDESheetXML)
				e["[Content_Types].xml"] = []byte(strings.Replace(testContentTypesXLSX, "</Types>",
					`<Override PartName="/xl/worksheets/sheet1.dat" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`, 1))
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    "xlsx_" + ruleSuffixDDEFormula,
		},
		{
			name: "dde_formula_in_part_typed_by_default_extension",
			mutate: func(e map[string][]byte) {
				delete(e, "xl/worksheets/sheet1.xml")
				e["xl/worksheets/sheet1.part"] = []byte(testDDESheetXML)
				e["[Content_Types].xml"] = []byte(strings.Replace(testContentTypesXLSX, "</Types>",
					`<Default Extension="part" ContentType="text/xml"/></Types>`, 1))
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    "xlsx_" + ruleSuffixDDEFormula,
		},
		{
			name: "dde_in_defined_name",
			mutate: func(e map[string][]byte) {
				e["xl/workbook.xml"] = []byte(`<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><definedNames><definedName name="x">cmd|'/C calc'!A0</definedName></definedNames></workbook>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    "xlsx_" + ruleSuffixDDEFormula,
		},
		{
			name: "dde_in_data_validation_formula1",
			mutate: func(e map[string][]byte) {
				e["xl/worksheets/sheet1.xml"] = []byte(`<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dataValidations><dataValidation><formula1>=DDE("cmd","/C calc","A0")</formula1></dataValidation></dataValidations></worksheet>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    "xlsx_" + ruleSuffixDDEFormula,
		},
		{
			name: "vba_project_renamed_part_via_relationship",
			mutate: func(e map[string][]byte) {
				e["xl/media/image9.bin"] = []byte("vba")
				e["xl/_rels/workbook.xml.rels"] = []byte(`<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="media/image9.bin"/></Relationships>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
			wantRule:    "xlsx_" + ruleSuffixVBAMacros,
		},
		{
			name: "vba_project_content_type_override",
			mutate: func(e map[string][]byte) {
				e["xl/media/image9.bin"] = []byte("vba")
				e["[Content_Types].xml"] = []byte(strings.Replace(testContentTypesXLSX, "</Types>",
					`<Override PartName="/xl/media/image9.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>`, 1))
			},
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
			wantRule:    "xlsx_" + ruleSuffixVBAMacros,
		},
		{
			name: "zip_bomb_many_parts_over_total_budget",
			mutate: func(e map[string][]byte) {
				body := []byte(`<?xml version="1.0"?><worksheet><v>` + strings.Repeat("A", bombEntryBytes) + `</v></worksheet>`)
				for i := 0; i < bombEntryCount; i++ {
					e[fmt.Sprintf("xl/worksheets/bulk%02d.xml", i)] = body
				}
			},
			wantBlocked: true,
			wantReason:  model.ReasonOversize,
			wantRule:    "xlsx_" + ruleSuffixXMLTotalLimit,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p string
			if tc.rawBytes != nil {
				p = writeTempBytes(t, tc.name+".xlsx", tc.rawBytes)
			} else {
				entries := baseCleanXLSXEntries()
				tc.mutate(entries)
				p = writeTestZipArchive(t, tc.name+".xlsx", entries, tc.encryptZip)
			}
			fnd, err := InspectXLSX(p)
			if err != nil {
				t.Fatalf("InspectXLSX(%s) unexpected error: %v", tc.name, err)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectXLSX(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
			if tc.wantRule != "" && fnd.Rule != tc.wantRule {
				t.Fatalf("InspectXLSX(%s) rule = %q, want %q (detail %q)", tc.name, fnd.Rule, tc.wantRule, fnd.Detail)
			}
		})
	}
}

func TestInspectPPTXCases(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(map[string][]byte)
		rawBytes    []byte
		wantBlocked bool
		wantReason  model.Reason
		wantRule    string
	}{
		{
			name:        "clean_pptx",
			mutate:      func(_ map[string][]byte) {},
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name: "vba_macros",
			mutate: func(e map[string][]byte) {
				e["ppt/vbaProject.bin"] = []byte("vba-bin")
			},
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
		},
		{
			name: "activex",
			mutate: func(e map[string][]byte) {
				e["ppt/activeX/activeX1.xml"] = []byte("<ax/>")
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "embeddings",
			mutate: func(e map[string][]byte) {
				e["ppt/embeddings/oleObject1.bin"] = []byte("ole")
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "oleobj_xml_element",
			mutate: func(e map[string][]byte) {
				e["ppt/slides/slide1.xml"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:oleObj name="Evil"/></p:sld>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "external_ole_rel",
			mutate: func(e map[string][]byte) {
				e["ppt/slides/_rels/slide1.xml.rels"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="https://evil.example/obj.bin" TargetMode="External"/>
</Relationships>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "dde_field_in_slide_xml",
			mutate: func(e map[string][]byte) {
				e["ppt/slides/slide1.xml"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:fldSimple w:instr="DDEAUTO cmd /c calc"/>
</p:sld>`)
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name: "encrypted_drm",
			mutate: func(e map[string][]byte) {
				e["0x06DataSpaces/TransformInfo/Primary"] = []byte("drm")
			},
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:        "corrupt_zip",
			rawBytes:    []byte("corrupt-pptx"),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name: "malformed_rels",
			mutate: func(e map[string][]byte) {
				e["ppt/slides/_rels/slide1.xml.rels"] = []byte("<Relationships><broken")
			},
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name: "oleobj_in_slide_renamed_by_override",
			mutate: func(e map[string][]byte) {
				delete(e, "ppt/slides/slide1.xml")
				e["ppt/slides/slide1.bin"] = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:oleObj name="Evil"/></p:sld>`)
				e["[Content_Types].xml"] = []byte(strings.Replace(testContentTypesPPTX, "</Types>",
					`<Override PartName="/ppt/slides/slide1.bin" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>`, 1))
			},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    "pptx_" + ruleSuffixOLEObject,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p string
			if tc.rawBytes != nil {
				p = writeTempBytes(t, tc.name+".pptx", tc.rawBytes)
			} else {
				entries := baseCleanPPTXEntries()
				tc.mutate(entries)
				p = writeTestZipArchive(t, tc.name+".pptx", entries, false)
			}
			fnd, err := InspectPPTX(p)
			if err != nil {
				t.Fatalf("InspectPPTX(%s) unexpected error: %v", tc.name, err)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectPPTX(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
			if tc.wantRule != "" && fnd.Rule != tc.wantRule {
				t.Fatalf("InspectPPTX(%s) rule = %q, want %q (detail %q)", tc.name, fnd.Rule, tc.wantRule, fnd.Detail)
			}
		})
	}
}

type ole2FixtureStream struct {
	name string
	data []byte
}

func buildOLE2Fixture(t *testing.T, sectorShift uint16, streams []ole2FixtureStream) []byte {
	t.Helper()
	sectorSize := 1 << sectorShift
	majorVersion := uint16(cfbfVersion3)
	if sectorShift == cfbfSectorShiftV4 {
		majorVersion = cfbfVersion4
	}

	// Layout: header | sector 0: FAT | sector 1: directory | sectors 2..N: stream data.
	streamStartSectors := make([]uint32, len(streams))
	nextSector := uint32(2)
	for i, st := range streams {
		if len(st.data) == 0 {
			streamStartSectors[i] = cfbfEndOfChain
			continue
		}
		streamStartSectors[i] = nextSector
		nSects := (len(st.data) + sectorSize - 1) / sectorSize
		nextSector += uint32(nSects)
	}
	totalSectors := int(nextSector)
	buf := make([]byte, (1+totalSectors)*sectorSize)

	copy(buf[:len(ole2MagicBytes)], ole2MagicBytes)
	binary.LittleEndian.PutUint16(buf[cfbfVersionOffset:], majorVersion)
	binary.LittleEndian.PutUint16(buf[cfbfByteOrderOffset:], cfbfLittleEndianMarker)
	binary.LittleEndian.PutUint16(buf[cfbfSectorShiftOffset:], sectorShift)
	binary.LittleEndian.PutUint16(buf[cfbfMiniShiftOffset:], cfbfMiniSectorShift)
	binary.LittleEndian.PutUint32(buf[cfbfFatCountOffset:], 1)
	binary.LittleEndian.PutUint32(buf[cfbfDirStartOffset:], 1)
	binary.LittleEndian.PutUint32(buf[cfbfMiniCutoffOffset:], cfbfTestMiniCutoff)
	binary.LittleEndian.PutUint32(buf[cfbfMiniFatStartOffset:], cfbfEndOfChain)
	binary.LittleEndian.PutUint32(buf[cfbfDifatStartOffset:], cfbfEndOfChain)
	for i := 0; i < cfbfHeaderDifatEntries; i++ {
		binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOffset+i*cfbfUint32Size:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOffset:], 0)

	fatOff := sectorSize
	fatEntries := sectorSize / cfbfUint32Size
	for i := 0; i < fatEntries; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*cfbfUint32Size:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff:], cfbfTestFatSect)
	binary.LittleEndian.PutUint32(buf[fatOff+1*cfbfUint32Size:], cfbfEndOfChain)

	for i, st := range streams {
		if len(st.data) == 0 {
			continue
		}
		nSects := (len(st.data) + sectorSize - 1) / sectorSize
		start := streamStartSectors[i]
		for s := 0; s < nSects; s++ {
			sect := start + uint32(s)
			next := cfbfEndOfChain
			if s+1 < nSects {
				next = sect + 1
			}
			binary.LittleEndian.PutUint32(buf[fatOff+int(sect)*cfbfUint32Size:], next)
			dataStart := s * sectorSize
			dataEnd := dataStart + sectorSize
			if dataEnd > len(st.data) {
				dataEnd = len(st.data)
			}
			copy(buf[(1+int(sect))*sectorSize:], st.data[dataStart:dataEnd])
		}
	}

	dirOff := 2 * sectorSize
	writeCFBFEntryRaw(buf[dirOff:], "Root Entry", cfbfDirObjRoot, cfbfNoStream, cfbfNoStream, 1, cfbfEndOfChain, 0)
	for i, st := range streams {
		entryOff := dirOff + (i+1)*cfbfDirEntrySize
		right := cfbfNoStream
		if i+1 < len(streams) {
			right = uint32(i + 2)
		}
		writeCFBFEntryRaw(buf[entryOff:], st.name, cfbfDirObjStream, cfbfNoStream, right, cfbfNoStream, streamStartSectors[i], uint64(len(st.data)))
	}

	return buf
}

func writeCFBFEntryRaw(dst []byte, name string, objType byte, left, right, child, startSect uint32, streamSize uint64) {
	u16 := utf16.Encode([]rune(name))
	for i, cu := range u16 {
		binary.LittleEndian.PutUint16(dst[i*cfbfDirNameAlignment:], cu)
	}
	binary.LittleEndian.PutUint16(dst[cfbfDirNameLenOffset:], uint16((len(u16)+1)*cfbfDirNameAlignment))
	dst[cfbfDirObjTypeOffset] = objType
	binary.LittleEndian.PutUint32(dst[cfbfDirLeftOffset:], left)
	binary.LittleEndian.PutUint32(dst[cfbfDirRightOffset:], right)
	binary.LittleEndian.PutUint32(dst[cfbfDirChildOffset:], child)
	binary.LittleEndian.PutUint32(dst[cfbfDirStartSectOffset:], startSect)
	binary.LittleEndian.PutUint64(dst[cfbfDirStreamSzOffset:], streamSize)
}

func buildWordFIBStream(encrypted bool) []byte {
	// Stream >= 4096 bytes so it stays in regular FAT.
	fib := make([]byte, 4096)
	binary.LittleEndian.PutUint16(fib[0:], wordFIBMagic)
	if encrypted {
		binary.LittleEndian.PutUint16(fib[wordFIBFlagsOffset:], wordFIBEncrypted)
	}
	return fib
}

func buildExcelBIFFStream(encrypted bool) []byte {
	biff := make([]byte, 4096)
	// BOF record (0x0809, len 16)
	binary.LittleEndian.PutUint16(biff[0:], xlsBIFF5BOF)
	binary.LittleEndian.PutUint16(biff[2:], 16)
	off := 20
	if encrypted {
		binary.LittleEndian.PutUint16(biff[off:], xlsBIFFFilePassRec)
		binary.LittleEndian.PutUint16(biff[off+2:], 4)
		off += 8
	}
	binary.LittleEndian.PutUint16(biff[off:], xlsBIFFEOFRec)
	binary.LittleEndian.PutUint16(biff[off+2:], 0)
	return biff
}

func buildNestedStorageOLE2(t *testing.T, storageName, childName string) []byte {
	t.Helper()
	raw := buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{
		{name: "WordDocument", data: buildWordFIBStream(false)},
	})
	dirOff := 2 * cfbfSectorSizeV3
	// Entry 1: WordDocument (right=2)
	writeCFBFEntryRaw(raw[dirOff+cfbfDirEntrySize:], "WordDocument", cfbfDirObjStream, cfbfNoStream, 2, cfbfNoStream, 2, 4096)
	// Entry 2: storageName (child=3)
	writeCFBFEntryRaw(raw[dirOff+2*cfbfDirEntrySize:], storageName, cfbfDirObjStorage, cfbfNoStream, cfbfNoStream, 3, cfbfEndOfChain, 0)
	// Entry 3: childName inside storageName
	writeCFBFEntryRaw(raw[dirOff+3*cfbfDirEntrySize:], childName, cfbfDirObjStream, cfbfNoStream, cfbfNoStream, cfbfNoStream, cfbfEndOfChain, 0)
	return raw
}

// buildOLE2MiniFixture places every stream in the mini stream (all are smaller
// than the 4096-byte cutoff), as Office does for small streams.
// Layout: header | sector 0: FAT | 1: directory | 2: MiniFAT | 3..: mini stream.
func buildOLE2MiniFixture(t *testing.T, streams []ole2FixtureStream) []byte {
	t.Helper()
	const sectorSize = cfbfSectorSizeV3
	starts := make([]uint32, len(streams))
	nextMini := uint32(0)
	for i, st := range streams {
		if len(st.data) >= cfbfTestMiniCutoff {
			t.Fatalf("mini fixture stream %s is %d bytes, must be < %d", st.name, len(st.data), cfbfTestMiniCutoff)
		}
		starts[i] = nextMini
		nextMini += uint32((len(st.data) + cfbfMiniSectorSize - 1) / cfbfMiniSectorSize)
	}
	miniBytes := int(nextMini) * cfbfMiniSectorSize
	miniSects := (miniBytes + sectorSize - 1) / sectorSize
	buf := make([]byte, (1+3+miniSects)*sectorSize)

	copy(buf, ole2MagicBytes)
	binary.LittleEndian.PutUint16(buf[cfbfVersionOffset:], cfbfVersion3)
	binary.LittleEndian.PutUint16(buf[cfbfByteOrderOffset:], cfbfLittleEndianMarker)
	binary.LittleEndian.PutUint16(buf[cfbfSectorShiftOffset:], cfbfSectorShiftV3)
	binary.LittleEndian.PutUint16(buf[cfbfMiniShiftOffset:], cfbfMiniSectorShift)
	binary.LittleEndian.PutUint32(buf[cfbfFatCountOffset:], 1)
	binary.LittleEndian.PutUint32(buf[cfbfDirStartOffset:], 1)
	binary.LittleEndian.PutUint32(buf[cfbfMiniCutoffOffset:], cfbfTestMiniCutoff)
	binary.LittleEndian.PutUint32(buf[cfbfMiniFatStartOffset:], 2)
	binary.LittleEndian.PutUint32(buf[cfbfMiniFatCountOffset:], 1)
	binary.LittleEndian.PutUint32(buf[cfbfDifatStartOffset:], cfbfEndOfChain)
	for i := 0; i < cfbfHeaderDifatEntries; i++ {
		binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOffset+i*cfbfUint32Size:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOffset:], 0)

	fatOff, miniFatOff := sectorSize, 3*sectorSize
	for i := 0; i < sectorSize/cfbfUint32Size; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*cfbfUint32Size:], cfbfFreeSect)
		binary.LittleEndian.PutUint32(buf[miniFatOff+i*cfbfUint32Size:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff:], cfbfTestFatSect)
	binary.LittleEndian.PutUint32(buf[fatOff+1*cfbfUint32Size:], cfbfEndOfChain)
	binary.LittleEndian.PutUint32(buf[fatOff+2*cfbfUint32Size:], cfbfEndOfChain)
	for s := 0; s < miniSects; s++ {
		next := cfbfEndOfChain
		if s+1 < miniSects {
			next = uint32(3 + s + 1)
		}
		binary.LittleEndian.PutUint32(buf[fatOff+(3+s)*cfbfUint32Size:], next)
	}

	miniStreamOff := 4 * sectorSize
	for i, st := range streams {
		n := (len(st.data) + cfbfMiniSectorSize - 1) / cfbfMiniSectorSize
		for m := 0; m < n; m++ {
			ms := starts[i] + uint32(m)
			next := cfbfEndOfChain
			if m+1 < n {
				next = ms + 1
			}
			binary.LittleEndian.PutUint32(buf[miniFatOff+int(ms)*cfbfUint32Size:], next)
		}
		copy(buf[miniStreamOff+int(starts[i])*cfbfMiniSectorSize:], st.data)
	}

	dirOff := 2 * sectorSize
	writeCFBFEntryRaw(buf[dirOff:], "Root Entry", cfbfDirObjRoot, cfbfNoStream, cfbfNoStream, 1, 3, uint64(miniBytes))
	for i, st := range streams {
		right := cfbfNoStream
		if i+1 < len(streams) {
			right = uint32(i + 2)
		}
		writeCFBFEntryRaw(buf[dirOff+(i+1)*cfbfDirEntrySize:], st.name, cfbfDirObjStream, cfbfNoStream, right, cfbfNoStream, starts[i], uint64(len(st.data)))
	}
	return buf
}

func buildPPTCurrentUserStream(encrypted bool) []byte {
	cu := make([]byte, pptCurUserTestBytes)
	binary.LittleEndian.PutUint16(cu[cfbfUint16Size:], pptCurUserRecType)
	binary.LittleEndian.PutUint32(cu[cfbfUint32Size:], pptCurUserTestBytes-8)
	binary.LittleEndian.PutUint32(cu[8:], pptCurUserAtomSize)
	token := pptCurUserPlainTok
	if encrypted {
		token = pptCurUserEncryptedToken
	}
	binary.LittleEndian.PutUint32(cu[pptCurUserTokenOffset:], token)
	return cu
}

func TestInspectOLE2Cases(t *testing.T) {
	cases := []struct {
		name        string
		fileType    model.FileType
		raw         []byte
		wantBlocked bool
		wantReason  model.Reason
		wantRule    string
		wantErr     bool
	}{
		{
			name:        "clean_doc_v3",
			fileType:    model.FileTypeDOC,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "WordDocument", data: buildWordFIBStream(false)}}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "clean_doc_v4",
			fileType:    model.FileTypeDOC,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV4, []ole2FixtureStream{{name: "WordDocument", data: buildWordFIBStream(false)}}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "clean_xls_biff",
			fileType:    model.FileTypeXLS,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "Workbook", data: buildExcelBIFFStream(false)}}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "clean_ppt",
			fileType:    model.FileTypePPT,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "PowerPoint Document", data: []byte("clean-ppt")}}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "nested_vba_macro_storage",
			fileType:    model.FileTypeDOC,
			raw:         buildNestedStorageOLE2(t, "Macros", "VBA"),
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
		},
		{
			name:        "xls_vba_project_cur_storage",
			fileType:    model.FileTypeXLS,
			raw:         buildNestedStorageOLE2(t, "_VBA_PROJECT_CUR", "VBA"),
			wantBlocked: true,
			wantReason:  model.ReasonMacros,
		},
		{
			name:        "nested_ole10native_embedding",
			fileType:    model.FileTypeDOC,
			raw:         buildNestedStorageOLE2(t, "ObjectPool", "\x01Ole10Native"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "encrypted_word_fib_flag",
			fileType:    model.FileTypeDOC,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "WordDocument", data: buildWordFIBStream(true)}}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:        "encrypted_xls_filepass_record",
			fileType:    model.FileTypeXLS,
			raw:         buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "Workbook", data: buildExcelBIFFStream(true)}}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:     "encrypted_package_stream",
			fileType: model.FileTypeDOC,
			raw: buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{
				{name: "EncryptionInfo", data: []byte{1, 2}},
				{name: "EncryptedPackage", data: []byte{3, 4}},
			}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:     "encrypted_ppt_summary_stream",
			fileType: model.FileTypePPT,
			raw: buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{
				{name: "PowerPoint Document", data: []byte("ppt")},
				{name: "EncryptedSummary", data: []byte("enc")},
			}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
		},
		{
			name:        "corrupt_truncated_header",
			fileType:    model.FileTypeDOC,
			raw:         []byte{0xD0, 0xCF, 0x11, 0xE0},
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name:     "corrupt_fat_bomb_count",
			fileType: model.FileTypeXLS,
			raw: func() []byte {
				b := buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "Workbook"}})
				binary.LittleEndian.PutUint32(b[cfbfFatCountOffset:], 0x0FFFFFFF)
				return b
			}(),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name:     "corrupt_looping_directory_chain",
			fileType: model.FileTypeDOC,
			raw: func() []byte {
				b := buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "WordDocument"}})
				binary.LittleEndian.PutUint32(b[cfbfSectorSizeV3+1*cfbfUint32Size:], 1)
				return b
			}(),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name:     "corrupt_stream_size_exceeds_file",
			fileType: model.FileTypeDOC,
			raw: func() []byte {
				b := buildOLE2Fixture(t, cfbfSectorShiftV3, []ole2FixtureStream{{name: "WordDocument", data: buildWordFIBStream(false)}})
				dirEntry1Off := 2*cfbfSectorSizeV3 + cfbfDirEntrySize
				binary.LittleEndian.PutUint32(b[dirEntry1Off+cfbfDirStreamSzOffset:], 0x7FFFFFFF)
				return b
			}(),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
		},
		{
			name:     "clean_ppt_current_user_plain_token_ministream",
			fileType: model.FileTypePPT,
			raw: buildOLE2MiniFixture(t, []ole2FixtureStream{
				{name: "PowerPoint Document", data: []byte("clean-ppt")},
				{name: "Current User", data: buildPPTCurrentUserStream(false)},
			}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:     "encrypted_ppt_current_user_token_ministream",
			fileType: model.FileTypePPT,
			raw: buildOLE2MiniFixture(t, []ole2FixtureStream{
				{name: "PowerPoint Document", data: []byte("enc-ppt")},
				{name: "Current User", data: buildPPTCurrentUserStream(true)},
			}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
			wantRule:    ruleOLE2Encrypted,
		},
		{
			name:        "clean_xls_biff_ministream",
			fileType:    model.FileTypeXLS,
			raw:         buildOLE2MiniFixture(t, []ole2FixtureStream{{name: "Workbook", data: buildExcelBIFFStream(false)[:xlsTestMiniBytes]}}),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "encrypted_xls_filepass_ministream",
			fileType:    model.FileTypeXLS,
			raw:         buildOLE2MiniFixture(t, []ole2FixtureStream{{name: "Workbook", data: buildExcelBIFFStream(true)[:xlsTestMiniBytes]}}),
			wantBlocked: true,
			wantReason:  model.ReasonEncrypted,
			wantRule:    ruleOLE2Encrypted,
		},
		{
			name:     "second_root_typed_entry_hiding_macro_storage",
			fileType: model.FileTypeDOC,
			raw: func() []byte {
				b := buildNestedStorageOLE2(t, "Macros", "VBA")
				b[2*cfbfSectorSizeV3+2*cfbfDirEntrySize+cfbfDirObjTypeOffset] = cfbfDirObjRoot
				return b
			}(),
			wantBlocked: true,
			wantReason:  model.ReasonUnrebuildable,
			wantRule:    ruleOLE2CorruptCFBF,
		},
		{
			name:        "unsupported_filetype_argument",
			fileType:    model.FileTypePDF,
			raw:         []byte("not-ole2"),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
			wantErr:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempBytes(t, tc.name+".bin", tc.raw)
			fnd, err := InspectOLE2(p, tc.fileType)
			if (err != nil) != tc.wantErr {
				t.Fatalf("InspectOLE2(%s) err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectOLE2(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
			if tc.wantRule != "" && fnd.Rule != tc.wantRule {
				t.Fatalf("InspectOLE2(%s) rule = %q, want %q (detail %q)", tc.name, fnd.Rule, tc.wantRule, fnd.Detail)
			}
		})
	}
}

func TestInspectXMLCases(t *testing.T) {
	cases := []struct {
		name        string
		data        []byte
		wantBlocked bool
		wantReason  model.Reason
	}{
		{
			name:        "clean_xml_with_decl_and_bom",
			data:        append([]byte{0xEF, 0xBB, 0xBF}, []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- note --><config><item id=\"1\">ok</item></config>")...),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "xxe_doctype_entity",
			data:        []byte("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "standalone_entity_directive",
			data:        []byte("<!ENTITY test \"abc\"><root/>"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "malformed_unclosed_tag",
			data:        []byte("<root><child></root>"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "multiple_roots",
			data:        []byte("<a/><b/>"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "invalid_utf8",
			data:        []byte{0x3C, 0x61, 0x3E, 0xFF, 0x3C, 0x2F, 0x61, 0x3E},
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "disallowed_control_byte",
			data:        []byte("<a\x01/>"),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempBytes(t, tc.name+".xml", tc.data)
			fnd, err := InspectXML(p)
			if err != nil {
				t.Fatalf("InspectXML(%s) unexpected error: %v", tc.name, err)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectXML(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
		})
	}
}

func TestInspectSVGCases(t *testing.T) {
	cases := []struct {
		name        string
		data        []byte
		wantBlocked bool
		wantReason  model.Reason
		wantRule    string
	}{
		{
			name: "clean_svg_with_decl_pi_comments_and_safe_style",
			data: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/css" href="style.css"?>
<!-- vector diagram -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="100" height="100">
  <defs><linearGradient id="g1"><stop offset="0%"/></linearGradient></defs>
  <a xlink:href="https://example.com/info"><rect width="50" height="50" style="fill:url(#g1)"/></a>
</svg>`),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "non_svg_root_rejected",
			data:        []byte(`<html><body><svg/></body></html>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "doctype_xxe_rejected",
			data:        []byte(`<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"/>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "script_element_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "foreign_object_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div xmlns="http://www.w3.org/1999/xhtml">hi</div></foreignObject></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "onload_event_attr_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "onmouseover_event_attr_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="10" onMouseOver="evil()"/></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "javascript_href_obfuscated_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><a href="  java&#x09;script:alert(1)"><rect/></a></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "vbscript_xlink_href_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="vbscript:msgbox(1)"><rect/></a></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "data_text_html_src_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><image src="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;"/></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "action_and_formaction_javascript_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><g formaction="javascript:alert(1)"/></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "style_attr_css_url_javascript_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect style="background: url( 'java\73 cript:alert(1)' )"/></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "style_element_css_url_data_html_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>rect { fill: url(data:text/html,evil); }</style><rect/></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "malformed_svg_rejected",
			data:        []byte(`<svg><rect></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
		},
		{
			name:        "clean_svg_with_numeric_animation",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect width="9" height="9"><animate attributeName="opacity" values="0;1" dur="1s"/><set attributeName="fill" to="red"/></rect></svg>`),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "set_to_javascript_href_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><a><set attributeName="href" to="javascript:alert(1)"/><rect width="9" height="9"/></a></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    ruleSVGDangerousURI,
		},
		{
			name:        "animate_values_list_javascript_rejected",
			data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><a><animate attributeName="href" values="#a; JavaScript:alert(1)"/><rect/></a></svg>`),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    ruleSVGDangerousURI,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempBytes(t, tc.name+".svg", tc.data)
			fnd, err := InspectSVG(p)
			if err != nil {
				t.Fatalf("InspectSVG(%s) unexpected error: %v", tc.name, err)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectSVG(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
			if tc.wantRule != "" && fnd.Rule != tc.wantRule {
				t.Fatalf("InspectSVG(%s) rule = %q, want %q (detail %q)", tc.name, fnd.Rule, tc.wantRule, fnd.Detail)
			}
		})
	}
}

func TestInspectTXTCases(t *testing.T) {
	cases := []struct {
		name        string
		data        []byte
		wantBlocked bool
		wantReason  model.Reason
	}{
		{
			name:        "clean_utf8_with_bom_tabs_newlines",
			data:        append([]byte{0xEF, 0xBB, 0xBF}, []byte("Line 1\tColumn 2\r\nLine 2 - unicode ok 日本語\n")...),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "empty_file",
			data:        []byte(""),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "whitespace_only",
			data:        []byte("   \t\r\n  "),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "nul_byte",
			data:        []byte("hello\x00world"),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "invalid_utf8",
			data:        []byte{0x41, 0xFE, 0xFF, 0x42},
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "disallowed_control_byte_bel",
			data:        []byte("hello\x07world"),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
		{
			name:        "disallowed_control_byte_del",
			data:        []byte("hello\x7fworld"),
			wantBlocked: true,
			wantReason:  model.ReasonWrongType,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempBytes(t, tc.name+".txt", tc.data)
			fnd, err := InspectTXT(p)
			if err != nil {
				t.Fatalf("InspectTXT(%s) unexpected error: %v", tc.name, err)
			}
			if fnd.Blocked != tc.wantBlocked || fnd.Reason != tc.wantReason {
				t.Fatalf("InspectTXT(%s) = {Blocked:%v Reason:%q Rule:%q Detail:%q}, want {Blocked:%v Reason:%q}",
					tc.name, fnd.Blocked, fnd.Reason, fnd.Rule, fnd.Detail, tc.wantBlocked, tc.wantReason)
			}
		})
	}
}
