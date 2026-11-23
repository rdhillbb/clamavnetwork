// Package fixtures deterministically generates safe test files across all six
// allowlisted upload formats, active-content blocks, invalid inputs, mixed
// staging directories, and a runtime-assembled container EICAR DOCX.
package fixtures

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"testapps/internal/wire"
)

const (
	dirPerm  = 0o750
	filePerm = 0o640

	stagingSubdir         = "staging"
	outsideSubdir         = "outside"
	cleanSubdir           = "clean"
	blockedSubdir         = "blocked"
	extendedSubdir        = "extended"
	blockedExtendedSubdir = "blocked_extended"
	infectedSubdir        = "infected"
	mixedSubdir           = "mixed"

	cleanPDFName      = "clean.pdf"
	cleanDOCXName     = "clean.docx"
	cleanHTMLName     = "clean.html"
	cleanMarkdownName = "clean.md"
	cleanJPEGName     = "clean.jpg"
	cleanPNGName      = "clean.png"
	cleanXLSXName     = "clean.xlsx"
	cleanXLSName      = "clean.xls"
	cleanDOCName      = "clean.doc"
	cleanPPTName      = "clean.ppt"
	cleanPPTXName     = "clean.pptx"
	cleanTXTName      = "clean.txt"
	cleanXMLName      = "clean.xml"
	cleanSVGName      = "clean.svg"

	macrosDOCXName     = "macros.docx"
	ddeDOCXName        = "dde.docx"
	jsPDFName          = "js.pdf"
	openActionPDFName  = "openaction.pdf"
	wrongTypePDFName   = "wrong_type.pdf"
	emptyPDFName       = "empty.pdf"
	macroXLSXName      = "macro.xlsx"
	xxeXMLName         = "xxe.xml"
	scriptSVGName      = "script.svg"
	eicarDOCXName      = "eicar.docx"
	outsideCleanName   = "outside-clean.pdf"
	escapeSymlinkName  = "escape-link.pdf"
	escapeRelativePath = "../../" + outsideSubdir + "/" + outsideCleanName
	traversalRelPath   = "../" + outsideSubdir + "/" + outsideCleanName

	fixtureImgWidth    = 16
	fixtureImgHeight   = 12
	fixtureJPEGQuality = 95
	pngIENDBytes       = 12
	jpegSOILen         = 2
	jpegAPP1MarkerHi   = 0xFF
	jpegAPP1MarkerLo   = 0xE1
	jpegMarkerLenBytes = 2

	docxContentTypesEntry = "[Content_Types].xml"
	docxRootRelsEntry     = "_rels/.rels"
	docxMainDocEntry      = "word/document.xml"
	docxMainDocRelsEntry  = "word/_rels/document.xml.rels"
	docxVBAProjectEntry   = "word/vbaProject.bin"
	docxEicarPayloadEntry = "word/eicar.txt"

	xlsxWorkbookEntry     = "xl/workbook.xml"
	xlsxWorkbookRelsEntry = "xl/_rels/workbook.xml.rels"
	xlsxSheet1Entry       = "xl/worksheets/sheet1.xml"
	xlsxVBAProjectEntry   = "xl/vbaProject.bin"

	pptxPresentationEntry     = "ppt/presentation.xml"
	pptxPresentationRelsEntry = "ppt/_rels/presentation.xml.rels"
	pptxSlide1Entry           = "ppt/slides/slide1.xml"

	cfbfStreamWordDoc    = "WordDocument"
	cfbfStreamWorkbook   = "Workbook"
	cfbfStreamPowerPoint = "PowerPoint Document"
	cfbfRootEntryName    = "Root Entry"

	cfbfSectorSize       = 512
	cfbfVersion3         = 3
	cfbfMinorVersion     = 0x003E
	cfbfByteOrderLE      = 0xFFFE
	cfbfSectorShiftV3    = 9
	cfbfMiniShift        = 6
	cfbfMiniCutoff       = 4096
	cfbfFatSectMark      = uint32(0xFFFFFFFD)
	cfbfEndOfChain       = uint32(0xFFFFFFFE)
	cfbfFreeSect         = uint32(0xFFFFFFFF)
	cfbfNoStream         = uint32(0xFFFFFFFF)
	cfbfDirEntrySize     = 128
	cfbfDirObjStream     = byte(2)
	cfbfDirObjRoot       = byte(5)
	cfbfFATSect          = uint32(0)
	cfbfDirSect          = uint32(1)
	cfbfFirstDataSect    = uint32(2)
	cfbfFATSectCount     = uint32(1)
	cfbfStreamDirID      = uint32(1)
	cfbfMaxNameCodeUnits = 31
	cfbfUint16Bytes      = 2
	cfbfUint32Bytes      = 4
	cfbfMaxSingleFatSec  = cfbfSectorSize / cfbfUint32Bytes
	cfbfStreamMinSize    = 4096

	cfbfMinorVerOff      = 0x18
	cfbfMajorVerOff      = 0x1A
	cfbfByteOrderOff     = 0x1C
	cfbfSectorShiftOff   = 0x1E
	cfbfMiniShiftOff     = 0x20
	cfbfFatCountOff      = 0x2C
	cfbfDirStartOff      = 0x30
	cfbfMiniCutoffOff    = 0x38
	cfbfMiniFatStartOff  = 0x3C
	cfbfDifatStartOff    = 0x44
	cfbfHeaderDifatOff   = 0x4C
	cfbfHeaderDifatCount = 109

	cfbfDirNameLenOff    = 0x40
	cfbfDirObjTypeOff    = 0x42
	cfbfDirLeftOff       = 0x44
	cfbfDirRightOff      = 0x48
	cfbfDirChildOff      = 0x4C
	cfbfDirStartSectOff  = 0x74
	cfbfDirStreamSizeOff = 0x78

	cfbfWordMagic      = uint16(0xA5EC)
	cfbfExcelBOF       = uint16(0x0809)
	cfbfExcelEOF       = uint16(0x000A)
	cfbfExcelBOFLen    = uint16(16)
	cfbfBIFFHeaderLen  = 4
	cfbfBIFFLenOff     = 2
	cfbfPowerPointText = "Deterministic safe PPT upload fixture."

	// Trailing payloads and metadata markers let tests prove gateway image sanitization
	// strips EXIF/tEXt metadata and post-EOF bytes via delivered_sha256 != original_sha256.
	// Big-endian TIFF: IFD0 at offset 8, one ASCII ImageDescription entry,
	// its value at offset 26, and a zero next-IFD pointer.
	JPEGEXIFPayload = "Exif\x00\x00MM\x00*\x00\x00\x00\x08" +
		"\x00\x01\x01\x0e\x00\x02\x00\x00\x00\x16\x00\x00\x00\x1a\x00\x00\x00\x00" +
		"SCANGATE_FIXTURE_EXIF\x00"
	JPEGTrailingPayload = "SCANGATE_JPEG_TRAILING_EOF_PAYLOAD"
	PNGTextKey          = "Comment"
	PNGTextValue        = "SCANGATE_FIXTURE_PNG_TEXT"
	PNGTrailingPayload  = "SCANGATE_PNG_TRAILING_IEND_PAYLOAD"

	eicarXORMask byte = 0x5A

	pdfHeaderVersion = "1.4"
	pdfTrailerEOF    = "%%%%EOF\n"

	cleanContentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="txt" ContentType="text/plain"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`

	cleanRootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

	cleanDocumentRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/scangate-docs" TargetMode="External"/>
</Relationships>`

	cleanDocumentXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Deterministic safe DOCX upload fixture.</w:t></w:r></w:p>
  </w:body>
</w:document>`

	ddeDocumentXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:fldChar w:fldCharType="begin"/>
      <w:instrText> DDEAUTO c:\\windows\\system32\\cmd.exe "/c echo scangate" </w:instrText>
      <w:fldChar w:fldCharType="end"/>
    </w:p>
  </w:body>
</w:document>`

	cleanHTMLDoc = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Clean HTML Fixture</title></head>
<body><h1>Clean HTML Fixture</h1><p>Deterministic safe HTML upload sample.</p></body>
</html>
`

	cleanMarkdownDoc = "# Clean Markdown Fixture\n\n- Deterministic safe **Markdown** upload sample.\n- Classified without HTML tags.\n"

	wrongTypePlainText = "Plain text payload disguised with a .pdf filename without PDF magic, HTML tags, or Markdown markers.\n"
	dummyVBAPayload    = "SCANGATE-DUMMY-VBA-MACRO-PROJECT-FIXTURE"

	xlsxContentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>`

	xlsxRootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`

	xlsxWorkbookXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>`

	xlsxWorkbookRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>`

	xlsxSheet1XML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData>
</worksheet>`

	pptxContentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>`

	pptxRootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>`

	pptxPresentationXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>`

	pptxPresentationRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>`

	pptxSlide1XML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Deterministic safe PPTX upload fixture.</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>`

	cleanTXTDoc = "Deterministic safe plain text upload fixture.\nLine two without markup or HTML.\n"

	cleanXMLDoc = `<?xml version="1.0" encoding="UTF-8"?>
<report><item id="1"><status>clean</status></item></report>
`

	cleanSVGDoc = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect x="4" y="4" width="56" height="56" fill="#2563eb"/>
</svg>
`

	xxeXMLDoc = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe "scangate-xxe-blocked">]>
<report><value>&xxe;</value></report>
`

	scriptSVGDoc = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <script>alert("scangate-svg-blocked")</script>
</svg>
`
)

var (
	// Standard 68-byte EICAR test string XOR-masked with eicarXORMask so raw EICAR
	// bytes never appear literally in repository source files.
	eicarMaskedBytes = []byte{
		0x02, 0x6f, 0x15, 0x7b, 0x0a, 0x7f, 0x1a, 0x1b, 0x0a, 0x01, 0x6e, 0x06, 0x0a, 0x00, 0x02, 0x6f,
		0x6e, 0x72, 0x0a, 0x04, 0x73, 0x6d, 0x19, 0x19, 0x73, 0x6d, 0x27, 0x7e, 0x1f, 0x13, 0x19, 0x1b,
		0x08, 0x77, 0x09, 0x0e, 0x1b, 0x14, 0x1e, 0x1b, 0x08, 0x1e, 0x77, 0x1b, 0x14, 0x0e, 0x13, 0x0c,
		0x13, 0x08, 0x0f, 0x09, 0x77, 0x0e, 0x1f, 0x09, 0x0e, 0x77, 0x1c, 0x13, 0x16, 0x1f, 0x7b, 0x7e,
		0x12, 0x71, 0x12, 0x70,
	}

	deterministicZIPTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

	ole2MagicBytes = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
)

// BlockedFixtures records paths to active-content, wrong-type, and zero-byte fixtures.
type BlockedFixtures struct {
	MacrosDOCX    string `json:"macros_docx"`
	DDEDOCX       string `json:"dde_docx"`
	JSPDF         string `json:"js_pdf"`
	OpenActionPDF string `json:"openaction_pdf"`
	WrongTypePDF  string `json:"wrong_type_pdf"`
	EmptyPDF      string `json:"empty_pdf"`
}

// ExtendedBlockedFixtures records paths to active-content fixtures for extended formats.
type ExtendedBlockedFixtures struct {
	MacroXLSX string `json:"macro_xlsx"`
	XXEXML    string `json:"xxe_xml"`
	ScriptSVG string `json:"script_svg"`
}

// Manifest describes every deterministic fixture generated under RootDir.
// Clean/Blocked/ExtendedClean/ExtendedBlocked/EicarDOCX/MixedBatchDir/OutsideCleanFile are
// absolute paths on disk; *Rel fields hold slash-separated paths relative to StagingRoot.
type Manifest struct {
	RootDir            string                   `json:"root_dir"`
	StagingRoot        string                   `json:"staging_root"`
	Clean              map[wire.FileType]string `json:"clean"`
	CleanRel           map[wire.FileType]string `json:"clean_rel"`
	Blocked            BlockedFixtures          `json:"blocked"`
	BlockedRel         BlockedFixtures          `json:"blocked_rel"`
	ExtendedClean      map[wire.FileType]string `json:"extended_clean"`
	ExtendedCleanRel   map[wire.FileType]string `json:"extended_clean_rel"`
	ExtendedBlocked    ExtendedBlockedFixtures  `json:"extended_blocked"`
	ExtendedBlockedRel ExtendedBlockedFixtures  `json:"extended_blocked_rel"`
	EicarDOCX          string                   `json:"eicar_docx"`
	EicarDOCXRel       string                   `json:"eicar_docx_rel"`
	MixedBatchDir      string                   `json:"mixed_batch_dir"`
	MixedBatchRel      string                   `json:"mixed_batch_rel"`
	OutsideCleanFile   string                   `json:"outside_clean_file"`
	TraversalRel       string                   `json:"traversal_rel"`
	EscapeSymlinkRel   string                   `json:"escape_symlink_rel"`
}

// GenerateAll idempotently writes the complete deterministic fixture tree under rootDir
// and returns a Manifest with both absolute paths and StagingRoot-relative pointers.
func GenerateAll(rootDir string) (Manifest, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return Manifest{}, errors.New("generate fixtures: rootDir must not be empty")
	}
	absRoot, err := filepath.Abs(trimmed)
	if err != nil {
		return Manifest{}, fmt.Errorf("generate fixtures: resolve rootDir %q: %w", trimmed, err)
	}

	stagingRoot := filepath.Join(absRoot, stagingSubdir)
	cleanDir := filepath.Join(stagingRoot, cleanSubdir)
	blockedDir := filepath.Join(stagingRoot, blockedSubdir)
	extendedDir := filepath.Join(stagingRoot, extendedSubdir)
	blockedExtendedDir := filepath.Join(stagingRoot, blockedExtendedSubdir)
	infectedDir := filepath.Join(stagingRoot, infectedSubdir)
	mixedDir := filepath.Join(stagingRoot, mixedSubdir)
	outsideDir := filepath.Join(absRoot, outsideSubdir)

	for _, dir := range []string{absRoot, stagingRoot, cleanDir, blockedDir, extendedDir, blockedExtendedDir, infectedDir, mixedDir, outsideDir} {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return Manifest{}, fmt.Errorf("generate fixtures: create dir %q: %w", dir, err)
		}
	}

	payloads, err := buildFixturePayloads()
	if err != nil {
		return Manifest{}, err
	}

	cleanFiles := map[wire.FileType]string{
		wire.FileTypePDF:      cleanPDFName,
		wire.FileTypeDOCX:     cleanDOCXName,
		wire.FileTypeHTML:     cleanHTMLName,
		wire.FileTypeMarkdown: cleanMarkdownName,
		wire.FileTypeJPEG:     cleanJPEGName,
		wire.FileTypePNG:      cleanPNGName,
	}

	extendedCleanFiles := map[wire.FileType]string{
		wire.FileTypeXLSX: cleanXLSXName,
		wire.FileTypeXLS:  cleanXLSName,
		wire.FileTypeDOC:  cleanDOCName,
		wire.FileTypePPT:  cleanPPTName,
		wire.FileTypePPTX: cleanPPTXName,
		wire.FileTypeTXT:  cleanTXTName,
		wire.FileTypeXML:  cleanXMLName,
		wire.FileTypeSVG:  cleanSVGName,
	}

	manifest := Manifest{
		RootDir:          absRoot,
		StagingRoot:      stagingRoot,
		Clean:            make(map[wire.FileType]string, len(cleanFiles)),
		CleanRel:         make(map[wire.FileType]string, len(cleanFiles)),
		ExtendedClean:    make(map[wire.FileType]string, len(extendedCleanFiles)),
		ExtendedCleanRel: make(map[wire.FileType]string, len(extendedCleanFiles)),
		MixedBatchDir:    mixedDir,
		MixedBatchRel:    mixedSubdir,
		TraversalRel:     traversalRelPath,
		EscapeSymlinkRel: filepath.ToSlash(filepath.Join(mixedSubdir, escapeSymlinkName)),
	}

	for _, ft := range wire.AllowedFileTypes() {
		name := cleanFiles[ft]
		target := filepath.Join(cleanDir, name)
		if err := writeFixtureFile(target, payloads.clean[ft]); err != nil {
			return Manifest{}, err
		}
		manifest.Clean[ft] = target
		manifest.CleanRel[ft] = filepath.ToSlash(filepath.Join(cleanSubdir, name))
	}

	for _, ft := range wire.ExtendedFileTypes() {
		name := extendedCleanFiles[ft]
		target := filepath.Join(extendedDir, name)
		if err := writeFixtureFile(target, payloads.extendedClean[ft]); err != nil {
			return Manifest{}, err
		}
		manifest.ExtendedClean[ft] = target
		manifest.ExtendedCleanRel[ft] = filepath.ToSlash(filepath.Join(extendedSubdir, name))
	}

	blockedTargets := []struct {
		dir    string
		subdir string
		name   string
		data   []byte
		abs    *string
		rel    *string
	}{
		{blockedDir, blockedSubdir, macrosDOCXName, payloads.macrosDOCX, &manifest.Blocked.MacrosDOCX, &manifest.BlockedRel.MacrosDOCX},
		{blockedDir, blockedSubdir, ddeDOCXName, payloads.ddeDOCX, &manifest.Blocked.DDEDOCX, &manifest.BlockedRel.DDEDOCX},
		{blockedDir, blockedSubdir, jsPDFName, payloads.jsPDF, &manifest.Blocked.JSPDF, &manifest.BlockedRel.JSPDF},
		{blockedDir, blockedSubdir, openActionPDFName, payloads.openActionPDF, &manifest.Blocked.OpenActionPDF, &manifest.BlockedRel.OpenActionPDF},
		{blockedDir, blockedSubdir, wrongTypePDFName, payloads.wrongTypePDF, &manifest.Blocked.WrongTypePDF, &manifest.BlockedRel.WrongTypePDF},
		{blockedDir, blockedSubdir, emptyPDFName, payloads.emptyPDF, &manifest.Blocked.EmptyPDF, &manifest.BlockedRel.EmptyPDF},
		{blockedExtendedDir, blockedExtendedSubdir, macroXLSXName, payloads.macroXLSX, &manifest.ExtendedBlocked.MacroXLSX, &manifest.ExtendedBlockedRel.MacroXLSX},
		{blockedExtendedDir, blockedExtendedSubdir, xxeXMLName, payloads.xxeXML, &manifest.ExtendedBlocked.XXEXML, &manifest.ExtendedBlockedRel.XXEXML},
		{blockedExtendedDir, blockedExtendedSubdir, scriptSVGName, payloads.scriptSVG, &manifest.ExtendedBlocked.ScriptSVG, &manifest.ExtendedBlockedRel.ScriptSVG},
	}
	for _, item := range blockedTargets {
		target := filepath.Join(item.dir, item.name)
		if err := writeFixtureFile(target, item.data); err != nil {
			return Manifest{}, err
		}
		*item.abs = target
		*item.rel = filepath.ToSlash(filepath.Join(item.subdir, item.name))
	}

	eicarTarget := filepath.Join(infectedDir, eicarDOCXName)
	if err := writeFixtureFile(eicarTarget, payloads.eicarDOCX); err != nil {
		return Manifest{}, err
	}
	manifest.EicarDOCX = eicarTarget
	manifest.EicarDOCXRel = filepath.ToSlash(filepath.Join(infectedSubdir, eicarDOCXName))

	outsideTarget := filepath.Join(outsideDir, outsideCleanName)
	if err := writeFixtureFile(outsideTarget, payloads.clean[wire.FileTypePDF]); err != nil {
		return Manifest{}, err
	}
	manifest.OutsideCleanFile = outsideTarget

	mixedTargets := []struct {
		name string
		data []byte
	}{
		{cleanPDFName, payloads.clean[wire.FileTypePDF]},
		{cleanMarkdownName, payloads.clean[wire.FileTypeMarkdown]},
		{macrosDOCXName, payloads.macrosDOCX},
		{jsPDFName, payloads.jsPDF},
		{wrongTypePDFName, payloads.wrongTypePDF},
		{emptyPDFName, payloads.emptyPDF},
		{eicarDOCXName, payloads.eicarDOCX},
	}
	for _, item := range mixedTargets {
		if err := writeFixtureFile(filepath.Join(mixedDir, item.name), item.data); err != nil {
			return Manifest{}, err
		}
	}

	escapeLinkPath := filepath.Join(mixedDir, escapeSymlinkName)
	if err := writeSymlinkIdempotent(escapeRelativePath, escapeLinkPath); err != nil {
		return Manifest{}, err
	}

	return manifest, nil
}

type fixturePayloads struct {
	clean         map[wire.FileType][]byte
	extendedClean map[wire.FileType][]byte
	macrosDOCX    []byte
	ddeDOCX       []byte
	jsPDF         []byte
	openActionPDF []byte
	wrongTypePDF  []byte
	emptyPDF      []byte
	eicarDOCX     []byte
	macroXLSX     []byte
	xxeXML        []byte
	scriptSVG     []byte
}

func buildFixturePayloads() (fixturePayloads, error) {
	cleanPDF := buildMinimalPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		streamObject("BT /F1 12 Tf 72 720 Td (Clean sample upload fixture) Tj ET"),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	})

	cleanDOCX, err := buildOOXMLArchive(baseDOCXEntries(cleanDocumentXML), nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean docx: %w", err)
	}

	cleanXLSX, err := buildOOXMLArchive(baseXLSXEntries(), nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean xlsx: %w", err)
	}

	cleanPPTX, err := buildOOXMLArchive(basePPTXEntries(), nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean pptx: %w", err)
	}

	cleanDOC, err := buildCFBFDocument(cfbfStreamWordDoc, makeWordFIBPayload())
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean doc: %w", err)
	}

	cleanXLS, err := buildCFBFDocument(cfbfStreamWorkbook, makeExcelBIFFPayload())
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean xls: %w", err)
	}

	cleanPPT, err := buildCFBFDocument(cfbfStreamPowerPoint, makePPTStreamPayload())
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean ppt: %w", err)
	}

	sampleImg := buildSampleImage(fixtureImgWidth, fixtureImgHeight)
	cleanJPEG, err := buildJPEGWithEXIFAndTrailing(sampleImg, []byte(JPEGEXIFPayload), []byte(JPEGTrailingPayload))
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean jpeg: %w", err)
	}

	cleanPNG, err := buildPNGWithTextAndTrailing(sampleImg, PNGTextKey, PNGTextValue, []byte(PNGTrailingPayload))
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build clean png: %w", err)
	}

	macroEntries := baseDOCXEntries(cleanDocumentXML)
	macroEntries[docxVBAProjectEntry] = []byte(dummyVBAPayload)
	macrosDOCX, err := buildOOXMLArchive(macroEntries, nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build macros docx: %w", err)
	}

	macroXLSXEntries := baseXLSXEntries()
	macroXLSXEntries[xlsxVBAProjectEntry] = []byte(dummyVBAPayload)
	macroXLSX, err := buildOOXMLArchive(macroXLSXEntries, nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build macro xlsx: %w", err)
	}

	ddeDOCX, err := buildOOXMLArchive(baseDOCXEntries(ddeDocumentXML), nil)
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build dde docx: %w", err)
	}

	jsPDF := buildMinimalPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
		"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
		"<< /S /JavaScript /JS (app.alert('scangate-test')) >>",
	})

	openActionPDF := buildMinimalPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
	})

	eicarEntries := baseDOCXEntries(cleanDocumentXML)
	eicarEntries[docxEicarPayloadEntry] = assembleEICARBytes()
	eicarDOCX, err := buildOOXMLArchive(eicarEntries, map[string]uint16{
		docxEicarPayloadEntry: zip.Store,
	})
	if err != nil {
		return fixturePayloads{}, fmt.Errorf("build eicar docx: %w", err)
	}

	return fixturePayloads{
		clean: map[wire.FileType][]byte{
			wire.FileTypePDF:      cleanPDF,
			wire.FileTypeDOCX:     cleanDOCX,
			wire.FileTypeHTML:     []byte(cleanHTMLDoc),
			wire.FileTypeMarkdown: []byte(cleanMarkdownDoc),
			wire.FileTypeJPEG:     cleanJPEG,
			wire.FileTypePNG:      cleanPNG,
		},
		extendedClean: map[wire.FileType][]byte{
			wire.FileTypeXLSX: cleanXLSX,
			wire.FileTypeXLS:  cleanXLS,
			wire.FileTypeDOC:  cleanDOC,
			wire.FileTypePPT:  cleanPPT,
			wire.FileTypePPTX: cleanPPTX,
			wire.FileTypeTXT:  []byte(cleanTXTDoc),
			wire.FileTypeXML:  []byte(cleanXMLDoc),
			wire.FileTypeSVG:  []byte(cleanSVGDoc),
		},
		macrosDOCX:    macrosDOCX,
		ddeDOCX:       ddeDOCX,
		jsPDF:         jsPDF,
		openActionPDF: openActionPDF,
		wrongTypePDF:  []byte(wrongTypePlainText),
		emptyPDF:      []byte{},
		eicarDOCX:     eicarDOCX,
		macroXLSX:     macroXLSX,
		xxeXML:        []byte(xxeXMLDoc),
		scriptSVG:     []byte(scriptSVGDoc),
	}, nil
}

func assembleEICARBytes() []byte {
	out := make([]byte, len(eicarMaskedBytes))
	for i, b := range eicarMaskedBytes {
		out[i] = b ^ eicarXORMask
	}
	return out
}

func baseDOCXEntries(documentXML string) map[string][]byte {
	return map[string][]byte{
		docxContentTypesEntry: []byte(cleanContentTypesXML),
		docxRootRelsEntry:     []byte(cleanRootRelsXML),
		docxMainDocEntry:      []byte(documentXML),
		docxMainDocRelsEntry:  []byte(cleanDocumentRelsXML),
	}
}

func baseXLSXEntries() map[string][]byte {
	return map[string][]byte{
		docxContentTypesEntry: []byte(xlsxContentTypesXML),
		docxRootRelsEntry:     []byte(xlsxRootRelsXML),
		xlsxWorkbookEntry:     []byte(xlsxWorkbookXML),
		xlsxWorkbookRelsEntry: []byte(xlsxWorkbookRelsXML),
		xlsxSheet1Entry:       []byte(xlsxSheet1XML),
	}
}

func basePPTXEntries() map[string][]byte {
	return map[string][]byte{
		docxContentTypesEntry:     []byte(pptxContentTypesXML),
		docxRootRelsEntry:         []byte(pptxRootRelsXML),
		pptxPresentationEntry:     []byte(pptxPresentationXML),
		pptxPresentationRelsEntry: []byte(pptxPresentationRelsXML),
		pptxSlide1Entry:           []byte(pptxSlide1XML),
	}
}

func makeWordFIBPayload() []byte {
	fib := make([]byte, cfbfStreamMinSize)
	binary.LittleEndian.PutUint16(fib[0:], cfbfWordMagic)
	return fib
}

func makeExcelBIFFPayload() []byte {
	biff := make([]byte, cfbfStreamMinSize)
	binary.LittleEndian.PutUint16(biff[0:], cfbfExcelBOF)
	binary.LittleEndian.PutUint16(biff[cfbfBIFFLenOff:], cfbfExcelBOFLen)
	eofOff := cfbfBIFFHeaderLen + int(cfbfExcelBOFLen)
	binary.LittleEndian.PutUint16(biff[eofOff:], cfbfExcelEOF)
	binary.LittleEndian.PutUint16(biff[eofOff+cfbfBIFFLenOff:], 0)
	return biff
}

func makePPTStreamPayload() []byte {
	ppt := make([]byte, cfbfStreamMinSize)
	copy(ppt, cfbfPowerPointText)
	return ppt
}

// buildCFBFDocument writes a deterministic CFBF v3 container with a single root
// child stream named streamName so legacy DOC/XLS/PPT fixtures share one layout.
func buildCFBFDocument(streamName string, payload []byte) ([]byte, error) {
	if streamName == "" {
		return nil, errors.New("build cfbf document: streamName must not be empty")
	}
	if len(utf16.Encode([]rune(streamName))) > cfbfMaxNameCodeUnits {
		return nil, fmt.Errorf("build cfbf document: streamName %q exceeds %d UTF-16 code units", streamName, cfbfMaxNameCodeUnits)
	}
	streamData := payload
	if len(streamData) < cfbfStreamMinSize {
		streamData = make([]byte, cfbfStreamMinSize)
		copy(streamData, payload)
	}
	nSects := (len(streamData) + cfbfSectorSize - 1) / cfbfSectorSize
	totalDataSectors := int(cfbfFirstDataSect) + nSects
	if totalDataSectors > cfbfMaxSingleFatSec {
		return nil, fmt.Errorf("build cfbf document: %d sectors exceeds single FAT capacity %d", totalDataSectors, cfbfMaxSingleFatSec)
	}

	buf := make([]byte, cfbfSectorFileOffset(uint32(totalDataSectors)))
	copy(buf, ole2MagicBytes)
	binary.LittleEndian.PutUint16(buf[cfbfMinorVerOff:], cfbfMinorVersion)
	binary.LittleEndian.PutUint16(buf[cfbfMajorVerOff:], cfbfVersion3)
	binary.LittleEndian.PutUint16(buf[cfbfByteOrderOff:], cfbfByteOrderLE)
	binary.LittleEndian.PutUint16(buf[cfbfSectorShiftOff:], cfbfSectorShiftV3)
	binary.LittleEndian.PutUint16(buf[cfbfMiniShiftOff:], cfbfMiniShift)
	binary.LittleEndian.PutUint32(buf[cfbfFatCountOff:], cfbfFATSectCount)
	binary.LittleEndian.PutUint32(buf[cfbfDirStartOff:], cfbfDirSect)
	binary.LittleEndian.PutUint32(buf[cfbfMiniCutoffOff:], cfbfMiniCutoff)
	binary.LittleEndian.PutUint32(buf[cfbfMiniFatStartOff:], cfbfEndOfChain)
	binary.LittleEndian.PutUint32(buf[cfbfDifatStartOff:], cfbfEndOfChain)
	for i := 0; i < cfbfHeaderDifatCount; i++ {
		binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOff+i*cfbfUint32Bytes:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[cfbfHeaderDifatOff:], cfbfFATSect)

	fatOff := cfbfSectorFileOffset(cfbfFATSect)
	for i := 0; i < cfbfMaxSingleFatSec; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*cfbfUint32Bytes:], cfbfFreeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff+int(cfbfFATSect)*cfbfUint32Bytes:], cfbfFatSectMark)
	binary.LittleEndian.PutUint32(buf[fatOff+int(cfbfDirSect)*cfbfUint32Bytes:], cfbfEndOfChain)
	for s := 0; s < nSects; s++ {
		sect := int(cfbfFirstDataSect) + s
		next := cfbfEndOfChain
		if s+1 < nSects {
			next = uint32(sect + 1)
		}
		binary.LittleEndian.PutUint32(buf[fatOff+sect*cfbfUint32Bytes:], next)
		dataStart := s * cfbfSectorSize
		dataEnd := dataStart + cfbfSectorSize
		if dataEnd > len(streamData) {
			dataEnd = len(streamData)
		}
		copy(buf[cfbfSectorFileOffset(uint32(sect)):], streamData[dataStart:dataEnd])
	}

	dirOff := cfbfSectorFileOffset(cfbfDirSect)
	writeCFBFDirEntry(buf[dirOff:], cfbfRootEntryName, cfbfDirObjRoot, cfbfStreamDirID, cfbfEndOfChain, 0)
	writeCFBFDirEntry(buf[dirOff+int(cfbfStreamDirID)*cfbfDirEntrySize:], streamName, cfbfDirObjStream, cfbfNoStream, cfbfFirstDataSect, uint64(len(streamData)))
	return buf, nil
}

// cfbfSectorFileOffset maps a CFBF sector number to its file offset; the
// 512-byte header occupies the slot before sector 0.
func cfbfSectorFileOffset(sect uint32) int {
	return (1 + int(sect)) * cfbfSectorSize
}

func writeCFBFDirEntry(dst []byte, name string, objType byte, child, startSect uint32, streamSize uint64) {
	u16 := utf16.Encode([]rune(name))
	for i, cu := range u16 {
		binary.LittleEndian.PutUint16(dst[i*cfbfUint16Bytes:], cu)
	}
	binary.LittleEndian.PutUint16(dst[cfbfDirNameLenOff:], uint16((len(u16)+1)*cfbfUint16Bytes))
	dst[cfbfDirObjTypeOff] = objType
	binary.LittleEndian.PutUint32(dst[cfbfDirLeftOff:], cfbfNoStream)
	binary.LittleEndian.PutUint32(dst[cfbfDirRightOff:], cfbfNoStream)
	binary.LittleEndian.PutUint32(dst[cfbfDirChildOff:], child)
	binary.LittleEndian.PutUint32(dst[cfbfDirStartSectOff:], startSect)
	binary.LittleEndian.PutUint64(dst[cfbfDirStreamSizeOff:], streamSize)
}

func buildOOXMLArchive(entries map[string][]byte, methodOverrides map[string]uint16) ([]byte, error) {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		method := zip.Deflate
		if override, ok := methodOverrides[name]; ok {
			method = override
		}
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   method,
			Modified: deterministicZIPTime,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("create zip entry %q: %w", name, err)
		}
		if _, err := w.Write(entries[name]); err != nil {
			return nil, fmt.Errorf("write zip entry %q: %w", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close ooxml archive: %w", err)
	}
	return buf.Bytes(), nil
}

func streamObject(content string) string {
	return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)
}

func buildMinimalPDF(objects []string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%%PDF-%s\n", pdfHeaderVersion)

	offsets := make([]int, len(objects))
	for i, body := range objects {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}

	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n"+pdfTrailerEOF, len(objects)+1, xrefOffset)
	return buf.Bytes()
}

func buildSampleImage(width, height int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{
				R: uint8((x * 29) % 255),
				G: uint8((y * 43) % 255),
				B: 160,
				A: 255,
			})
		}
	}
	return img
}

func buildJPEGWithEXIFAndTrailing(img image.Image, exifMarker, trailing []byte) ([]byte, error) {
	var base bytes.Buffer
	if err := jpeg.Encode(&base, img, &jpeg.Options{Quality: fixtureJPEGQuality}); err != nil {
		return nil, fmt.Errorf("encode base jpeg: %w", err)
	}
	raw := base.Bytes()
	if len(raw) < jpegSOILen || raw[0] != 0xFF || raw[1] != 0xD8 {
		return nil, errors.New("encoded jpeg missing SOI marker")
	}

	app1Len := len(exifMarker) + jpegMarkerLenBytes
	var out bytes.Buffer
	out.Write(raw[:jpegSOILen])
	out.Write([]byte{jpegAPP1MarkerHi, jpegAPP1MarkerLo, byte(app1Len >> 8), byte(app1Len)})
	out.Write(exifMarker)
	out.Write(raw[jpegSOILen:])
	out.Write(trailing)
	return out.Bytes(), nil
}

func buildPNGWithTextAndTrailing(img image.Image, textKey, textVal string, trailing []byte) ([]byte, error) {
	var base bytes.Buffer
	if err := png.Encode(&base, img); err != nil {
		return nil, fmt.Errorf("encode base png: %w", err)
	}
	raw := base.Bytes()
	if len(raw) < pngIENDBytes {
		return nil, fmt.Errorf("encoded png too short (%d bytes)", len(raw))
	}

	textPayload := append([]byte(textKey), 0)
	textPayload = append(textPayload, []byte(textVal)...)

	var out bytes.Buffer
	out.Write(raw[:len(raw)-pngIENDBytes])
	out.Write(encodePNGChunk("tEXt", textPayload))
	out.Write(raw[len(raw)-pngIENDBytes:])
	out.Write(trailing)
	return out.Bytes(), nil
}

func encodePNGChunk(chunkType string, payload []byte) []byte {
	var chunk bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	chunk.Write(lenBuf[:])
	chunk.WriteString(chunkType)
	chunk.Write(payload)

	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(chunkType))
	_, _ = crc.Write(payload)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	chunk.Write(crcBuf[:])
	return chunk.Bytes()
}

func writeFixtureFile(targetPath string, data []byte) error {
	if err := os.WriteFile(targetPath, data, filePerm); err != nil {
		return fmt.Errorf("write fixture %q: %w", targetPath, err)
	}
	return nil
}

func writeSymlinkIdempotent(target, linkPath string) error {
	if _, err := os.Lstat(linkPath); err == nil {
		if rmErr := os.Remove(linkPath); rmErr != nil {
			return fmt.Errorf("remove existing symlink %q: %w", linkPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat symlink %q: %w", linkPath, err)
	}
	if err := os.Symlink(target, linkPath); err != nil {
		return fmt.Errorf("create escape symlink %q -> %q: %w", linkPath, target, err)
	}
	return nil
}
