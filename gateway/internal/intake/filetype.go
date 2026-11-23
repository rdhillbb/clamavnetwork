package intake

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"gateway/internal/model"
)

const (
	sniffPrefixBytes     = 64 << 10
	maxContentTypesBytes = 10 << 20

	pdfMagicPrefix         = "%PDF-"
	pdfMinHeaderLen        = 8
	xmlDeclPrefix          = "<?xml"
	ooxmlContentTypesXML   = "[Content_Types].xml"
	contentTypesNamespace  = "http://schemas.openxmlformats.org/package/2006/content-types"
	contentTypesRoot       = "Types"
	contentTypesOverride   = "Override"
	contentTypeAttribute   = "ContentType"
	partNameAttribute      = "PartName"
	contentTypesChildDepth = 2
	docxMainContentType    = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
	xlsxMainContentType    = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
	pptxMainContentType    = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"

	cfbfHeaderSize         = 512
	cfbfVersionOffset      = 0x1A
	cfbfByteOrderOffset    = 0x1C
	cfbfSectorShiftOffset  = 0x1E
	cfbfFatCountOffset     = 0x2C
	cfbfDirStartOffset     = 0x30
	cfbfDifatStartOffset   = 0x44
	cfbfDifatCountOffset   = 0x48
	cfbfHeaderDifatOffset  = 0x4C
	cfbfHeaderDifatEntries = 109
	cfbfUint32Size         = 4
	cfbfVersion3           = 3
	cfbfVersion4           = 4
	cfbfLittleEndianMarker = 0xFFFE
	cfbfSectorShiftV3      = 9
	cfbfSectorShiftV4      = 12
	cfbfSectorSizeV3       = 1 << cfbfSectorShiftV3
	cfbfSectorSizeV4       = 1 << cfbfSectorShiftV4
	cfbfMaxRegSect         = uint32(0xFFFFFFFA)
	cfbfEndOfChain         = uint32(0xFFFFFFFE)
	cfbfFreeSect           = uint32(0xFFFFFFFF)
	cfbfDirEntrySize       = 128
	cfbfDirNameMaxBytes    = 64
	cfbfDirNameLenOffset   = 0x40
	cfbfDirObjTypeOffset   = 0x42
	cfbfDirLeftOffset      = 0x44
	cfbfDirRightOffset     = 0x48
	cfbfDirChildOffset     = 0x4C
	cfbfNoStream           = uint32(0xFFFFFFFF)
	cfbfRootEntryID        = uint32(0)
	cfbfDirObjUnallocated  = 0
	cfbfDirObjStorage      = 1
	cfbfDirObjStream       = 2
	cfbfDirObjRoot         = 5
	cfbfDirNameAlignment   = 2
	maxCFBFFatSectors      = 4096
	maxCFBFDifatSectors    = 256
	maxCFBFDirSectors      = 1024

	ole2StreamWordDoc    = "WordDocument"
	ole2StreamWorkbook   = "Workbook"
	ole2StreamBook       = "Book"
	ole2StreamPowerPoint = "PowerPoint Document"

	asciiSpace        = 0x20
	asciiDEL          = 0x7f
	fenceBackticks    = "```"
	fenceTildes       = "~~~"
	maxMarkdownIndent = 3
	minHeadingHashes  = 1
	maxHeadingHashes  = 6
	minRuleRepeats    = 3

	svgTagPrefix     = "<svg"
	xmlPIPrefix      = "<?"
	xmlPISuffix      = "?>"
	xmlCommentPrefix = "<!--"
	xmlCommentSuffix = "-->"
	xmlDoctypePrefix = "<!doctype"
	svgDoctypeName   = "svg"

	// Windows drops trailing dots and spaces from saved names, so "a.pdf. " lands as "a.pdf".
	filenameTrailingTrim = ". "
)

var (
	// ErrWrongType indicates content bytes or claimed filename extension violate the 14-type allowlist.
	ErrWrongType = errors.New(string(model.ReasonWrongType))

	jpegMagicPrefix = []byte{0xFF, 0xD8, 0xFF}
	pngMagicPrefix  = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	zipLocalMagic   = []byte{0x50, 0x4B, 0x03, 0x04}
	zipEmptyMagic   = []byte{0x50, 0x4B, 0x05, 0x06}
	zipSpannedMagic = []byte{0x50, 0x4B, 0x07, 0x08}
	ole2MagicPrefix = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	utf8BOM         = []byte{0xEF, 0xBB, 0xBF}

	ooxmlMainContentTypes = map[string]model.FileType{
		docxMainContentType: model.FileTypeDOCX,
		xlsxMainContentType: model.FileTypeXLSX,
		pptxMainContentType: model.FileTypePPTX,
	}

	ole2StreamFileTypes = map[string]model.FileType{
		ole2StreamWordDoc:    model.FileTypeDOC,
		ole2StreamWorkbook:   model.FileTypeXLS,
		ole2StreamBook:       model.FileTypeXLS,
		ole2StreamPowerPoint: model.FileTypePPT,
	}

	txtDisallowedClaimedExts = map[string]struct{}{
		".pdf":      {},
		".doc":      {},
		".docx":     {},
		".xls":      {},
		".xlsx":     {},
		".ppt":      {},
		".pptx":     {},
		".jpg":      {},
		".jpeg":     {},
		".png":      {},
		".gif":      {},
		".exe":      {},
		".zip":      {},
		".xml":      {},
		".svg":      {},
		".html":     {},
		".htm":      {},
		".md":       {},
		".markdown": {},
	}

	explicitExtensionFileTypes = map[string]model.FileType{
		".pdf":  model.FileTypePDF,
		".docx": model.FileTypeDOCX,
		".xlsx": model.FileTypeXLSX,
		".pptx": model.FileTypePPTX,
		".doc":  model.FileTypeDOC,
		".xls":  model.FileTypeXLS,
		".ppt":  model.FileTypePPT,
		".jpg":  model.FileTypeJPEG,
		".jpeg": model.FileTypeJPEG,
		".png":  model.FileTypePNG,
		".html": model.FileTypeHTML,
		".htm":  model.FileTypeHTML,
	}

	htmlSignatureTags = []string{
		"!doctype html",
		"html",
		"head",
		"body",
		"title",
		"meta",
		"link",
		"style",
		"script",
		"iframe",
		"object",
		"embed",
		"div",
		"span",
		"p",
		"h1",
		"h2",
		"h3",
		"h4",
		"h5",
		"h6",
		"ul",
		"ol",
		"li",
		"table",
		"thead",
		"tbody",
		"tr",
		"td",
		"th",
		"form",
		"input",
		"button",
		"a",
		"img",
		"br",
		"hr",
		"pre",
		"section",
		"article",
		"header",
		"footer",
		"nav",
		"main",
	}
)

// ClassifyContent identifies the artifact's FileType strictly from its byte contents,
// ignoring file extensions and returning ErrWrongType for 0-byte, non-allowlisted binary,
// and disguised archive/office/OLE2 inputs.
func ClassifyContent(path string) (model.FileType, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("classify content %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat content %q: %w", path, err)
	}
	if info.Size() == 0 {
		return "", fmt.Errorf("%w: empty 0-byte file", ErrWrongType)
	}

	prefix := make([]byte, sniffPrefixBytes)
	n, err := io.ReadFull(f, prefix)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("read header of %q: %w", path, err)
	}
	head := prefix[:n]

	if hasPDFMagic(head) {
		return model.FileTypePDF, nil
	}
	if bytes.HasPrefix(head, jpegMagicPrefix) {
		return model.FileTypeJPEG, nil
	}
	if bytes.HasPrefix(head, pngMagicPrefix) {
		return model.FileTypePNG, nil
	}
	if hasZIPMagic(head) {
		return classifyZipOOXML(f, info.Size())
	}
	if bytes.HasPrefix(head, ole2MagicPrefix) {
		return classifyOLE2(f, info.Size())
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind content %q: %w", path, err)
	}
	full, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return "", fmt.Errorf("read content %q: %w", path, err)
	}
	if int64(len(full)) > MaxFileSize {
		return "", fmt.Errorf("%w: text inspection input exceeds %d bytes", ErrWrongType, MaxFileSize)
	}

	return classifyTextContent(full)
}

// ValidateClaimedExtension rejects filename extensions that conflict with the
// byte-detected FileType while permitting unnamed uploads, unknown extensions
// such as .bin, and benign archive/text renames.
func ValidateClaimedExtension(filename string, detected model.FileType) error {
	if !detected.IsValid() {
		return fmt.Errorf("%w: unrecognized detected file type %q", ErrWrongType, detected)
	}
	ext := strings.ToLower(filepath.Ext(strings.TrimRight(strings.TrimSpace(filename), filenameTrailingTrim)))
	if ext == "" {
		return nil
	}
	if detected == model.FileTypeTXT {
		if _, disallowed := txtDisallowedClaimedExts[ext]; disallowed {
			return fmt.Errorf("%w: extension %q does not match detected %s content", ErrWrongType, ext, detected)
		}
		return nil
	}
	if expected, ok := explicitExtensionFileTypes[ext]; ok && expected != detected {
		return fmt.Errorf("%w: extension %q does not match detected %s content", ErrWrongType, ext, detected)
	}
	return nil
}

func hasPDFMagic(head []byte) bool {
	if len(head) < pdfMinHeaderLen || !bytes.HasPrefix(head, []byte(pdfMagicPrefix)) {
		return false
	}
	major := head[len(pdfMagicPrefix)]
	dot := head[len(pdfMagicPrefix)+1]
	minor := head[len(pdfMagicPrefix)+2]
	return (major == '1' || major == '2') && dot == '.' && minor >= '0' && minor <= '9'
}

func hasZIPMagic(head []byte) bool {
	return bytes.HasPrefix(head, zipLocalMagic) ||
		bytes.HasPrefix(head, zipEmptyMagic) ||
		bytes.HasPrefix(head, zipSpannedMagic)
}

func classifyZipOOXML(r io.ReaderAt, size int64) (model.FileType, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return "", fmt.Errorf("%w: invalid zip archive: %v", ErrWrongType, err)
	}

	var ctFile *zip.File
	for _, zf := range zr.File {
		if zf.Name == ooxmlContentTypesXML {
			if ctFile != nil {
				return "", fmt.Errorf("%w: duplicate %s", ErrWrongType, ooxmlContentTypesXML)
			}
			ctFile = zf
		}
	}
	if ctFile == nil {
		return "", fmt.Errorf("%w: zip archive missing %s", ErrWrongType, ooxmlContentTypesXML)
	}
	if ctFile.UncompressedSize64 > maxContentTypesBytes {
		return "", fmt.Errorf("%w: %s exceeds %d byte limit", ErrWrongType, ooxmlContentTypesXML, maxContentTypesBytes)
	}

	rc, err := ctFile.Open()
	if err != nil {
		return "", fmt.Errorf("%w: open %s: %v", ErrWrongType, ooxmlContentTypesXML, err)
	}
	xmlBytes, readErr := io.ReadAll(io.LimitReader(rc, maxContentTypesBytes+1))
	closeErr := rc.Close()
	if readErr != nil || closeErr != nil {
		return "", fmt.Errorf("%w: read %s failed", ErrWrongType, ooxmlContentTypesXML)
	}
	if int64(len(xmlBytes)) > maxContentTypesBytes {
		return "", fmt.Errorf("%w: %s exceeds %d byte limit", ErrWrongType, ooxmlContentTypesXML, maxContentTypesBytes)
	}

	ft, err := detectOOXMLMainContentType(xmlBytes, zr.File)
	if err != nil {
		return "", fmt.Errorf("%w: parse %s: %v", ErrWrongType, ooxmlContentTypesXML, err)
	}
	if ft == "" {
		return "", fmt.Errorf("%w: zip archive is not a supported OOXML document", ErrWrongType)
	}
	return ft, nil
}

func detectOOXMLMainContentType(xmlBytes []byte, entries []*zip.File) (model.FileType, error) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	depth, roots := 0, 0
	var detected model.FileType
	mainPart := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if roots != 1 || tok.Name != (xml.Name{Space: contentTypesNamespace, Local: contentTypesRoot}) {
					return "", fmt.Errorf("invalid content-types document root")
				}
			}
			if depth != contentTypesChildDepth || tok.Name != (xml.Name{Space: contentTypesNamespace, Local: contentTypesOverride}) {
				continue
			}
			part, contentType := "", ""
			seen := make(map[xml.Name]bool)
			for _, attr := range tok.Attr {
				if seen[attr.Name] {
					return "", fmt.Errorf("duplicate content-type attribute")
				}
				seen[attr.Name] = true
				if attr.Name.Space != "" {
					continue
				}
				switch attr.Name.Local {
				case contentTypeAttribute:
					contentType = attr.Value
				case partNameAttribute:
					part = attr.Value
				}
			}
			if ft, ok := ooxmlMainContentTypes[contentType]; ok {
				if detected != "" || mainPart != "" || !strings.HasPrefix(part, "/") || containsParentSegment(part) {
					return "", fmt.Errorf("invalid or ambiguous OOXML main part")
				}
				detected = ft
				mainPart = strings.TrimPrefix(part, "/")
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(tok)) != 0 {
				return "", fmt.Errorf("text outside content-types root")
			}
		}
	}
	if roots != 1 || detected == "" || mainPart == "" {
		return "", nil
	}
	matches := 0
	for _, entry := range entries {
		if entry.Name == mainPart && !entry.FileInfo().IsDir() {
			matches++
		}
	}
	if matches != 1 {
		return "", nil
	}
	return detected, nil
}

func classifyOLE2(r io.ReaderAt, size int64) (model.FileType, error) {
	if size < cfbfHeaderSize {
		return "", fmt.Errorf("%w: truncated OLE2 header", ErrWrongType)
	}
	header := make([]byte, cfbfHeaderSize)
	if err := readAtExact(r, header, 0); err != nil {
		return "", fmt.Errorf("%w: read OLE2 header: %v", ErrWrongType, err)
	}
	if !bytes.HasPrefix(header, ole2MagicPrefix) {
		return "", fmt.Errorf("%w: invalid OLE2 signature", ErrWrongType)
	}
	if binary.LittleEndian.Uint16(header[cfbfByteOrderOffset:]) != cfbfLittleEndianMarker {
		return "", fmt.Errorf("%w: invalid OLE2 byte order marker", ErrWrongType)
	}

	sectorSize, err := cfbfSectorSize(
		binary.LittleEndian.Uint16(header[cfbfVersionOffset:]),
		binary.LittleEndian.Uint16(header[cfbfSectorShiftOffset:]),
	)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrWrongType, err)
	}
	if size < int64(sectorSize) {
		return "", fmt.Errorf("%w: OLE2 file smaller than sector size", ErrWrongType)
	}
	totalSectors := (size - int64(sectorSize)) / int64(sectorSize)
	if totalSectors <= 0 {
		return "", fmt.Errorf("%w: OLE2 file contains no data sectors", ErrWrongType)
	}

	fatCount := binary.LittleEndian.Uint32(header[cfbfFatCountOffset:])
	dirStart := binary.LittleEndian.Uint32(header[cfbfDirStartOffset:])
	difatStart := binary.LittleEndian.Uint32(header[cfbfDifatStartOffset:])
	difatCount := binary.LittleEndian.Uint32(header[cfbfDifatCountOffset:])
	if fatCount == 0 || fatCount > maxCFBFFatSectors || int64(fatCount) > totalSectors {
		return "", fmt.Errorf("%w: invalid OLE2 FAT sector count %d", ErrWrongType, fatCount)
	}
	if difatCount > maxCFBFDifatSectors || int64(difatCount) > totalSectors {
		return "", fmt.Errorf("%w: invalid OLE2 DIFAT sector count %d", ErrWrongType, difatCount)
	}
	if dirStart > cfbfMaxRegSect || int64(dirStart) >= totalSectors {
		return "", fmt.Errorf("%w: invalid OLE2 directory start sector %d", ErrWrongType, dirStart)
	}

	fatSectors, err := collectCFBFFatSectors(r, header, sectorSize, totalSectors, fatCount, difatStart, difatCount)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrWrongType, err)
	}
	fat, err := loadCFBFFat(r, fatSectors, sectorSize)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrWrongType, err)
	}
	ft, err := inspectCFBFDirectory(r, fat, dirStart, sectorSize, totalSectors)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrWrongType, err)
	}
	return ft, nil
}

func cfbfSectorSize(majorVersion, sectorShift uint16) (int, error) {
	switch {
	case majorVersion == cfbfVersion3 && sectorShift == cfbfSectorShiftV3:
		return cfbfSectorSizeV3, nil
	case majorVersion == cfbfVersion4 && sectorShift == cfbfSectorShiftV4:
		return cfbfSectorSizeV4, nil
	default:
		return 0, fmt.Errorf("unsupported OLE2 version %d shift %d", majorVersion, sectorShift)
	}
}

func collectCFBFFatSectors(
	r io.ReaderAt,
	header []byte,
	sectorSize int,
	totalSectors int64,
	fatCount uint32,
	difatStart uint32,
	difatCount uint32,
) ([]uint32, error) {
	fatSectors := make([]uint32, 0, fatCount)
	for i := 0; i < cfbfHeaderDifatEntries && len(fatSectors) < int(fatCount); i++ {
		sect := binary.LittleEndian.Uint32(header[cfbfHeaderDifatOffset+i*cfbfUint32Size:])
		if sect == cfbfFreeSect || sect == cfbfEndOfChain {
			break
		}
		if sect > cfbfMaxRegSect || int64(sect) >= totalSectors {
			return nil, fmt.Errorf("out-of-range OLE2 FAT sector %d", sect)
		}
		fatSectors = append(fatSectors, sect)
	}

	if len(fatSectors) < int(fatCount) {
		entriesPerDifat := sectorSize/cfbfUint32Size - 1
		visited := make(map[uint32]struct{}, difatCount)
		buf := make([]byte, sectorSize)
		curr := difatStart
		for step := uint32(0); step < difatCount && len(fatSectors) < int(fatCount); step++ {
			if curr > cfbfMaxRegSect || int64(curr) >= totalSectors {
				return nil, fmt.Errorf("invalid OLE2 DIFAT sector %d", curr)
			}
			if _, seen := visited[curr]; seen {
				return nil, fmt.Errorf("looping OLE2 DIFAT chain at sector %d", curr)
			}
			visited[curr] = struct{}{}
			if err := readCFBFSector(r, curr, sectorSize, buf); err != nil {
				return nil, fmt.Errorf("read OLE2 DIFAT sector %d: %w", curr, err)
			}
			for i := 0; i < entriesPerDifat && len(fatSectors) < int(fatCount); i++ {
				sect := binary.LittleEndian.Uint32(buf[i*cfbfUint32Size:])
				if sect == cfbfFreeSect || sect == cfbfEndOfChain {
					break
				}
				if sect > cfbfMaxRegSect || int64(sect) >= totalSectors {
					return nil, fmt.Errorf("out-of-range OLE2 FAT sector %d in DIFAT", sect)
				}
				fatSectors = append(fatSectors, sect)
			}
			curr = binary.LittleEndian.Uint32(buf[entriesPerDifat*cfbfUint32Size:])
		}
	}

	if len(fatSectors) != int(fatCount) {
		return nil, fmt.Errorf("OLE2 FAT sector table incomplete (%d/%d)", len(fatSectors), fatCount)
	}
	return fatSectors, nil
}

func loadCFBFFat(r io.ReaderAt, fatSectors []uint32, sectorSize int) ([]uint32, error) {
	entriesPerSector := sectorSize / cfbfUint32Size
	fat := make([]uint32, 0, len(fatSectors)*entriesPerSector)
	buf := make([]byte, sectorSize)
	for _, sect := range fatSectors {
		if err := readCFBFSector(r, sect, sectorSize, buf); err != nil {
			return nil, fmt.Errorf("read OLE2 FAT sector %d: %w", sect, err)
		}
		for i := 0; i < entriesPerSector; i++ {
			fat = append(fat, binary.LittleEndian.Uint32(buf[i*cfbfUint32Size:]))
		}
	}
	return fat, nil
}

func inspectCFBFDirectory(
	r io.ReaderAt,
	fat []uint32,
	dirStart uint32,
	sectorSize int,
	totalSectors int64,
) (model.FileType, error) {
	visited := make(map[uint32]struct{})
	buf := make([]byte, sectorSize)
	entriesPerSector := sectorSize / cfbfDirEntrySize
	var entries []cfbfDirEntry

	curr := dirStart
	for step := 0; ; step++ {
		if step >= maxCFBFDirSectors {
			return "", fmt.Errorf("OLE2 directory chain exceeds %d sector limit", maxCFBFDirSectors)
		}
		if curr > cfbfMaxRegSect || int64(curr) >= totalSectors || int(curr) >= len(fat) {
			return "", fmt.Errorf("invalid OLE2 directory sector %d", curr)
		}
		if _, seen := visited[curr]; seen {
			return "", fmt.Errorf("looping OLE2 directory FAT chain at sector %d", curr)
		}
		visited[curr] = struct{}{}

		if err := readCFBFSector(r, curr, sectorSize, buf); err != nil {
			return "", fmt.Errorf("read OLE2 directory sector %d: %w", curr, err)
		}

		for i := 0; i < entriesPerSector; i++ {
			entry, err := parseCFBFDirEntry(buf[i*cfbfDirEntrySize : (i+1)*cfbfDirEntrySize])
			if err != nil {
				return "", err
			}
			entries = append(entries, entry)
		}

		next := fat[curr]
		if next == cfbfEndOfChain {
			break
		}
		curr = next
	}
	return classifyCFBFRootStreams(entries)
}

type cfbfDirEntry struct {
	name               string
	objType            byte
	left, right, child uint32
}

func parseCFBFDirEntry(raw []byte) (cfbfDirEntry, error) {
	entry := cfbfDirEntry{objType: raw[cfbfDirObjTypeOffset]}
	if entry.objType == cfbfDirObjUnallocated {
		return entry, nil
	}
	if entry.objType != cfbfDirObjStorage && entry.objType != cfbfDirObjStream && entry.objType != cfbfDirObjRoot {
		return entry, fmt.Errorf("invalid OLE2 directory object type %d", entry.objType)
	}
	nameLen := int(binary.LittleEndian.Uint16(raw[cfbfDirNameLenOffset:]))
	if nameLen < cfbfDirNameAlignment || nameLen > cfbfDirNameMaxBytes || nameLen%cfbfDirNameAlignment != 0 {
		return entry, fmt.Errorf("invalid OLE2 directory entry name length %d", nameLen)
	}
	entry.name = decodeUTF16LEName(raw[:nameLen])
	entry.left = binary.LittleEndian.Uint32(raw[cfbfDirLeftOffset:])
	entry.right = binary.LittleEndian.Uint32(raw[cfbfDirRightOffset:])
	entry.child = binary.LittleEndian.Uint32(raw[cfbfDirChildOffset:])
	return entry, nil
}

// classifyCFBFRootStreams reads only the Root Entry's direct children (its child
// tree, walked through left/right siblings). Office marker streams nested in
// storages are embedded objects (an XLS chart inside a DOC) or foreign
// containers (a DOC attached inside an MSG), so they never decide the type.
func classifyCFBFRootStreams(entries []cfbfDirEntry) (model.FileType, error) {
	if len(entries) == 0 || entries[cfbfRootEntryID].objType != cfbfDirObjRoot {
		return "", fmt.Errorf("OLE2 directory missing root entry")
	}
	var detected model.FileType
	visited := map[uint32]struct{}{cfbfRootEntryID: {}}
	pending := []uint32{entries[cfbfRootEntryID].child}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if id == cfbfNoStream {
			continue
		}
		if int64(id) >= int64(len(entries)) || entries[id].objType == cfbfDirObjUnallocated {
			return "", fmt.Errorf("invalid OLE2 directory entry reference %d", id)
		}
		if _, seen := visited[id]; seen {
			return "", fmt.Errorf("looping OLE2 directory tree at entry %d", id)
		}
		visited[id] = struct{}{}
		entry := entries[id]
		pending = append(pending, entry.left, entry.right)
		ft, known := ole2StreamFileTypes[entry.name]
		if entry.objType != cfbfDirObjStream || !known {
			continue
		}
		if detected != "" && detected != ft {
			return "", fmt.Errorf("ambiguous multi-application OLE2 container (%s and %s)", detected, ft)
		}
		detected = ft
	}
	if detected == "" {
		return "", fmt.Errorf("unrecognized OLE2 container")
	}
	return detected, nil
}

func decodeUTF16LEName(raw []byte) string {
	codeUnits := make([]uint16, 0, len(raw)/cfbfDirNameAlignment)
	for i := 0; i+1 < len(raw); i += cfbfDirNameAlignment {
		u := uint16(raw[i]) | uint16(raw[i+1])<<8
		if u == 0 {
			break
		}
		codeUnits = append(codeUnits, u)
	}
	return string(utf16.Decode(codeUnits))
}

func readCFBFSector(r io.ReaderAt, sector uint32, sectorSize int, buf []byte) error {
	offset := int64(sector+1) * int64(sectorSize)
	return readAtExact(r, buf, offset)
}

func readAtExact(r io.ReaderAt, buf []byte, off int64) error {
	if off < 0 {
		return fmt.Errorf("negative read offset %d", off)
	}
	n, err := r.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n != len(buf) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func classifyTextContent(raw []byte) (model.FileType, error) {
	data := bytes.TrimPrefix(raw, utf8BOM)
	if len(bytes.TrimSpace(data)) == 0 {
		return "", fmt.Errorf("%w: whitespace-only content", ErrWrongType)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("%w: binary NUL byte detected", ErrWrongType)
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%w: non-allowlisted binary or invalid UTF-8 content", ErrWrongType)
	}
	if hasDisallowedControlRune(data) {
		return "", fmt.Errorf("%w: control bytes detected in non-binary content", ErrWrongType)
	}

	text := string(data)
	if looksLikeSVG(text) {
		return model.FileTypeSVG, nil
	}
	if containsTagOutsideCode(text, htmlSignatureTags) {
		return model.FileTypeHTML, nil
	}
	if looksLikeXML(text) {
		return model.FileTypeXML, nil
	}
	if looksLikeMarkdown(text) {
		return model.FileTypeMarkdown, nil
	}
	return model.FileTypeTXT, nil
}

func hasDisallowedControlRune(data []byte) bool {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		if r == asciiDEL {
			return true
		}
		if r < asciiSpace && r != '\t' && r != '\n' && r != '\r' && r != '\f' && r != '\v' {
			return true
		}
	}
	return false
}

// looksLikeSVG matches root <svg> after XML prologues so inline <svg> inside HTML falls through to FileTypeHTML.
func looksLikeSVG(text string) bool {
	s := strings.TrimPrefix(text, string(utf8BOM))
	seenDoctype := false
	for {
		s = strings.TrimSpace(s)
		if s == "" || s[0] != '<' {
			return false
		}
		if strings.HasPrefix(s, xmlPIPrefix) {
			end := strings.Index(s[len(xmlPIPrefix):], xmlPISuffix)
			if end < 0 {
				return false
			}
			s = s[len(xmlPIPrefix)+end+len(xmlPISuffix):]
			continue
		}
		if strings.HasPrefix(s, xmlCommentPrefix) {
			end := strings.Index(s[len(xmlCommentPrefix):], xmlCommentSuffix)
			if end < 0 {
				return false
			}
			s = s[len(xmlCommentPrefix)+end+len(xmlCommentSuffix):]
			continue
		}
		if hasASCIIFoldPrefix(s, xmlDoctypePrefix) {
			if seenDoctype {
				return false
			}
			rest, ok := skipSVGDoctype(s)
			if !ok {
				return false
			}
			seenDoctype = true
			s = rest
			continue
		}
		if !hasASCIIFoldPrefix(s, svgTagPrefix) {
			return false
		}
		after := s[len(svgTagPrefix):]
		return len(after) > 0 && isTagBoundary(after[0]) && strings.IndexByte(after, '>') >= 0
	}
}

func skipSVGDoctype(s string) (string, bool) {
	rest := s[len(xmlDoctypePrefix):]
	ws := 0
	for ws < len(rest) && isXMLSpace(rest[ws]) {
		ws++
	}
	if ws == 0 {
		return "", false
	}
	rest = rest[ws:]
	if !hasASCIIFoldPrefix(rest, svgDoctypeName) {
		return "", false
	}
	rest = rest[len(svgDoctypeName):]
	if len(rest) == 0 || (!isXMLSpace(rest[0]) && rest[0] != '>' && rest[0] != '[') {
		return "", false
	}

	inSubset := false
	var quote byte
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if inSubset {
			if strings.HasPrefix(rest[i:], xmlCommentPrefix) {
				end := strings.Index(rest[i+len(xmlCommentPrefix):], xmlCommentSuffix)
				if end < 0 {
					return "", false
				}
				i += len(xmlCommentPrefix) + end + len(xmlCommentSuffix) - 1
				continue
			}
			if strings.HasPrefix(rest[i:], xmlPIPrefix) {
				end := strings.Index(rest[i+len(xmlPIPrefix):], xmlPISuffix)
				if end < 0 {
					return "", false
				}
				i += len(xmlPIPrefix) + end + len(xmlPISuffix) - 1
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == ']' {
				inSubset = false
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			inSubset = true
		case '>':
			return rest[i+1:], true
		}
	}
	return "", false
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func hasASCIIFoldPrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a := s[i]
		b := prefix[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func looksLikeXML(text string) bool {
	trimmedLower := strings.ToLower(strings.TrimSpace(text))
	if strings.HasPrefix(trimmedLower, xmlDeclPrefix) {
		return true
	}
	return isWellFormedSingleRootXML(text)
}

func isWellFormedSingleRootXML(text string) bool {
	dec := xml.NewDecoder(strings.NewReader(text))
	depth, roots := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if roots > 1 {
					return false
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(tok)) != 0 {
				return false
			}
		}
	}
	return roots == 1 && depth == 0
}

func containsTagOutsideCode(text string, tags []string) bool {
	stripped := stripMarkdownCodeRegions(text)
	lower := strings.ToLower(stripped)

	for i := 0; i < len(lower); i++ {
		if lower[i] != '<' {
			continue
		}
		rest := lower[i+1:]
		if strings.HasPrefix(rest, "/") {
			rest = rest[1:]
		}
		for _, tag := range tags {
			if !strings.HasPrefix(rest, tag) {
				continue
			}
			after := rest[len(tag):]
			if len(after) == 0 {
				continue
			}
			if !isTagBoundary(after[0]) {
				continue
			}
			if strings.IndexByte(after, '>') >= 0 {
				return true
			}
		}
	}
	return false
}

func isTagBoundary(b byte) bool {
	return b == '>' || b == '/' || b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func stripMarkdownCodeRegions(text string) string {
	lines := strings.Split(text, "\n")
	var kept []string
	inFence := false
	fenceMarker := ""

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(trimmed, fenceBackticks) {
				inFence = true
				fenceMarker = fenceBackticks
				continue
			}
			if strings.HasPrefix(trimmed, fenceTildes) {
				inFence = true
				fenceMarker = fenceTildes
				continue
			}
			kept = append(kept, stripInlineBackticks(line))
			continue
		}
		if strings.HasPrefix(trimmed, fenceMarker) {
			inFence = false
			fenceMarker = ""
		}
	}
	return strings.Join(kept, "\n")
}

func stripInlineBackticks(line string) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		if line[i] != '`' {
			out.WriteByte(line[i])
			i++
			continue
		}
		start := i
		for i < len(line) && line[i] == '`' {
			i++
		}
		width := i - start
		closeEnd := -1
		for j := i; j < len(line); {
			if line[j] != '`' {
				j++
				continue
			}
			closeStart := j
			for j < len(line) && line[j] == '`' {
				j++
			}
			if j-closeStart == width {
				closeEnd = j
				break
			}
		}
		if closeEnd < 0 {
			// An unmatched delimiter is literal text, so HTML following it still counts.
			out.WriteString(line[start:i])
			continue
		}
		i = closeEnd
	}
	return out.String()
}

func looksLikeMarkdown(text string) bool {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	for i, line := range lines {
		if isATXHeading(line) ||
			isFenceLine(line) ||
			isBlockquoteLine(line) ||
			isUnorderedListLine(line) ||
			isOrderedListLine(line) ||
			isHorizontalRule(line) ||
			isMarkdownTableSeparator(line) ||
			hasInlineMarkdownSyntax(line) {
			return true
		}
		if i > 0 && strings.TrimSpace(lines[i-1]) != "" && isSetextUnderline(line) {
			return true
		}
	}
	return false
}

func trimUpToThreeSpaces(line string) string {
	i := 0
	for i < len(line) && i < maxMarkdownIndent && line[i] == ' ' {
		i++
	}
	return line[i:]
}

func isATXHeading(line string) bool {
	s := trimUpToThreeSpaces(line)
	hashes := 0
	for hashes < len(s) && s[hashes] == '#' {
		hashes++
	}
	if hashes < minHeadingHashes || hashes > maxHeadingHashes || hashes >= len(s) {
		return false
	}
	if s[hashes] != ' ' && s[hashes] != '\t' {
		return false
	}
	return strings.TrimSpace(s[hashes:]) != ""
}

func isFenceLine(line string) bool {
	s := trimUpToThreeSpaces(line)
	return strings.HasPrefix(s, fenceBackticks) || strings.HasPrefix(s, fenceTildes)
}

func isBlockquoteLine(line string) bool {
	s := trimUpToThreeSpaces(line)
	if !strings.HasPrefix(s, ">") {
		return false
	}
	return strings.TrimSpace(s[1:]) != ""
}

func isUnorderedListLine(line string) bool {
	s := trimUpToThreeSpaces(line)
	if len(s) < 3 {
		return false
	}
	if s[0] != '-' && s[0] != '*' && s[0] != '+' {
		return false
	}
	if s[1] != ' ' && s[1] != '\t' {
		return false
	}
	return strings.TrimSpace(s[2:]) != ""
}

func isOrderedListLine(line string) bool {
	s := trimUpToThreeSpaces(line)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i+1 >= len(s) {
		return false
	}
	if s[i] != '.' && s[i] != ')' {
		return false
	}
	if s[i+1] != ' ' && s[i+1] != '\t' {
		return false
	}
	return strings.TrimSpace(s[i+2:]) != ""
}

func isHorizontalRule(line string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(line), " ", "")
	if len(s) < minRuleRepeats {
		return false
	}
	ch := s[0]
	if ch != '-' && ch != '*' && ch != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != ch {
			return false
		}
	}
	return true
}

func isSetextUnderline(line string) bool {
	s := strings.TrimSpace(line)
	if len(s) < minRuleRepeats {
		return false
	}
	ch := s[0]
	if ch != '=' && ch != '-' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != ch {
			return false
		}
	}
	return true
}

func isMarkdownTableSeparator(line string) bool {
	s := strings.TrimSpace(line)
	if !strings.Contains(s, "|") {
		return false
	}
	cells := strings.Split(strings.Trim(s, "|"), "|")
	if len(cells) < 2 {
		return false
	}
	for _, cell := range cells {
		c := strings.Trim(strings.TrimSpace(cell), ":")
		if len(c) < minRuleRepeats {
			return false
		}
		for i := 0; i < len(c); i++ {
			if c[i] != '-' {
				return false
			}
		}
	}
	return true
}

func hasInlineMarkdownSyntax(line string) bool {
	if hasMarkdownLink(line) || hasPairedDelimiter(line, "**") || hasPairedDelimiter(line, "__") {
		return true
	}
	return hasPairedDelimiter(line, "`")
}

func hasMarkdownLink(line string) bool {
	openBracket := strings.IndexByte(line, '[')
	if openBracket < 0 {
		return false
	}
	closeBracket := strings.Index(line[openBracket+1:], "](")
	if closeBracket <= 0 {
		return false
	}
	urlStart := openBracket + 1 + closeBracket + 2
	closeParen := strings.IndexByte(line[urlStart:], ')')
	return closeParen > 0
}

func hasPairedDelimiter(line, delim string) bool {
	first := strings.Index(line, delim)
	if first < 0 {
		return false
	}
	rest := line[first+len(delim):]
	second := strings.Index(rest, delim)
	return second > 0 && strings.TrimSpace(rest[:second]) != ""
}
