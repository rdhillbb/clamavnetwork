package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"unicode"
	"unicode/utf16"

	"gateway/internal/model"
)

const (
	rootActiveXPrefix    = "activex/"
	rootEmbeddingsPrefix = "embeddings/"
	macroSheetsDirPrefix = "xl/macrosheets/"
	macroSheetsSubdir    = "/macrosheets/"

	ooxmlDDELinkElem        = "ddeLink"
	ooxmlDDEItemElem        = "ddeItem"
	ooxmlFormulaElem        = "f"
	ooxmlDefinedNameElem    = "definedName"
	ooxmlCondFormulaElem    = "formula"
	ooxmlDVFormula1Elem     = "formula1"
	ooxmlDVFormula2Elem     = "formula2"
	ooxmlOLEObjElem         = "oleobj"
	ooxmlOLEObjectEl        = "oleobject"
	ooxmlMacroSheetEl       = "macrosheet"
	encryptedStrongPrefix   = "strongencryption"
	encryptedDataSpacesPart = "dataspaces/"
	encryptedDRMContentPart = "drmcontent"
	xmlDirectiveDoc         = "DOCTYPE"
	xmlDirectiveEnt         = "ENTITY"

	ctDefaultElem         = "Default"
	ctOverrideElem        = "Override"
	ctExtensionAttr       = "Extension"
	ctContentTypeAttr     = "ContentType"
	ctXMLSuffix           = "+xml"
	ctApplicationXML      = "application/xml"
	ctTextXML             = "text/xml"
	ctVBAProjectType      = "application/vnd.ms-office.vbaproject"
	relsVBAProjectTypeKey = "vbaproject"

	// maxOOXMLInspectTotalBytes caps the summed declared size of all XML parts one
	// archive may make us decompress and parse (zip bomb of many 10 MiB parts). The
	// declared size is a hard bound: archive/zip fails a read past it with ErrFormat.
	maxOOXMLInspectTotalBytes = maxDOCXRebuildOutputBytes

	cfbfHeaderSize         = 512
	cfbfVersionOffset      = 0x1A
	cfbfByteOrderOffset    = 0x1C
	cfbfSectorShiftOffset  = 0x1E
	cfbfMiniShiftOffset    = 0x20
	cfbfFatCountOffset     = 0x2C
	cfbfDirStartOffset     = 0x30
	cfbfMiniCutoffOffset   = 0x38
	cfbfMiniFatStartOffset = 0x3C
	cfbfMiniFatCountOffset = 0x40
	cfbfDifatStartOffset   = 0x44
	cfbfDifatCountOffset   = 0x48
	cfbfHeaderDifatOffset  = 0x4C
	cfbfHeaderDifatEntries = 109
	cfbfUint16Size         = 2
	cfbfUint32Size         = 4
	cfbfVersion3           = 3
	cfbfVersion4           = 4
	cfbfLittleEndianMarker = 0xFFFE
	cfbfSectorShiftV3      = 9
	cfbfSectorShiftV4      = 12
	cfbfMiniSectorShift    = 6
	cfbfSectorSizeV3       = 1 << cfbfSectorShiftV3
	cfbfSectorSizeV4       = 1 << cfbfSectorShiftV4
	cfbfMiniSectorSize     = 1 << cfbfMiniSectorShift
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
	cfbfDirStartSectOffset = 0x74
	cfbfDirStreamSzOffset  = 0x78
	cfbfNoStream           = uint32(0xFFFFFFFF)
	cfbfRootEntryID        = uint32(0)
	cfbfDirObjUnallocated  = 0
	cfbfDirObjStorage      = 1
	cfbfDirObjStream       = 2
	cfbfDirObjRoot         = 5
	cfbfDirNameAlignment   = 2

	maxCFBFFatSectors     = 4096
	maxCFBFDifatSectors   = 256
	maxCFBFDirSectors     = 1024
	maxCFBFMiniFatSectors = 1024
	maxCFBFInspectBytes   = 64 << 10
	maxCFBFMiniStreamRead = 1 << 20

	ole2StreamWordDoc    = "worddocument"
	ole2StreamWorkbook   = "workbook"
	ole2StreamBook       = "book"
	ole2StreamOle1Native = "\x01ole10native"
	ole2StreamOle1Bare   = "ole10native"
	ole2StreamPPTCurUser = "current user"

	// PowerPoint CurrentUserAtom: 8-byte record header, 4-byte size, then headerToken.
	pptCurUserTokenOffset           = 12
	pptCurUserMinBytes              = pptCurUserTokenOffset + cfbfUint32Size
	pptCurUserEncryptedToken uint32 = 0xF3D1C4DF

	wordFIBMagic       uint16 = 0xA5EC
	wordFIBMinBytes           = 12
	wordFIBFlagsOffset        = 0x0A
	wordFIBEncrypted   uint16 = 0x0100

	xlsBIFFHeaderBytes = 4
	xlsBIFFMinBOFBytes = 4
	xlsBIFF5BOF        = 0x0809
	xlsBIFF4BOF        = 0x0409
	xlsBIFF3BOF        = 0x0209
	xlsBIFF2BOF        = 0x0009
	xlsBIFFFilePassRec = 0x002F
	xlsBIFFEOFRec      = 0x000A
	xlsMaxBIFFScanRecs = 64

	ruleSuffixOpenError        = "open_error"
	ruleSuffixStatError        = "stat_error"
	ruleSuffixCorruptZip       = "corrupt_zip"
	ruleSuffixCorruptZipEntry  = "corrupt_zip_entry"
	ruleSuffixVBAMacros        = "vba_macros"
	ruleSuffixMacroSheet       = "xlm_macrosheet"
	ruleSuffixEncrypted        = "encrypted"
	ruleSuffixActiveX          = "activex"
	ruleSuffixEmbeddings       = "embeddings"
	ruleSuffixXMLSizeLimit     = "xml_size_limit"
	ruleSuffixXMLTotalLimit    = "xml_total_size_limit"
	ruleSuffixMalformedRelsXML = "malformed_rels_xml"
	ruleSuffixMalformedXML     = "malformed_xml"
	ruleSuffixDoctypeEntity    = "xml_doctype_entity"
	ruleSuffixDDELink          = "dde_link"
	ruleSuffixDDEFormula       = "dde_formula"
	ruleSuffixDDEField         = "dde_field"
	ruleSuffixOLEObject        = "ole_object"
	ruleSuffixAltChunk         = "altchunk"

	ruleOLE2UnsupportedType = "ole2_unsupported_type"
	ruleOLE2OpenError       = "ole2_open_error"
	ruleOLE2StatError       = "ole2_stat_error"
	ruleOLE2CorruptCFBF     = "ole2_corrupt_cfbf"
	ruleOLE2VBAMacros       = "ole2_vba_macros"
	ruleOLE2Encrypted       = "ole2_encrypted"
	ruleOLE2EncryptedStream = "ole2_encrypted_stream"
	ruleOLE2NativeEmbedding = "ole2_ole10native_embedding"
)

var (
	ole2MagicBytes = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

	ole2MacroStorageNames = map[string]struct{}{
		"vba":              {},
		"_vba_project_cur": {},
		"_vba_project":     {},
		"macros":           {},
	}

	xlsxFormulaElems = map[string]struct{}{
		ooxmlFormulaElem:     {},
		ooxmlDefinedNameElem: {},
		ooxmlCondFormulaElem: {},
		ooxmlDVFormula1Elem:  {},
		ooxmlDVFormula2Elem:  {},
	}

	ole2EncryptedStreamNames = map[string]struct{}{
		"encryptioninfo":            {},
		"encryptedpackage":          {},
		"encryptedsummary":          {},
		"strongencryptiondataspace": {},
		"strongencryptiontransform": {},
	}
)

// InspectXLSX inspects an OOXML XLSX archive for VBA/XLM macros, encrypted
// containers or entries, ActiveX, OLE embeddings, dangerous external
// relationships, DDE links/formulas, XXE declarations, and corrupt ZIP/XML.
func InspectXLSX(path string) (InspectFinding, error) {
	return inspectOOXMLArchive(path, model.FileTypeXLSX)
}

// InspectPPTX inspects an OOXML PPTX archive for VBA macros, encrypted
// containers or entries, ActiveX, OLE embeddings, dangerous external
// relationships, DDE/OLE elements, XXE declarations, and corrupt ZIP/XML.
func InspectPPTX(path string) (InspectFinding, error) {
	return inspectOOXMLArchive(path, model.FileTypePPTX)
}

// InspectOLE2 inspects a legacy CFBF/OLE2 container (.doc, .xls, or .ppt) in pure
// Go, validating header/FAT/DIFAT/directory integrity and blocking VBA macro
// storages, OLE1 native embeddings, encrypted streams/flags, and corrupt CFBF.
func InspectOLE2(path string, fileType model.FileType) (InspectFinding, error) {
	if fileType != model.FileTypeDOC && fileType != model.FileTypeXLS && fileType != model.FileTypePPT {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleOLE2UnsupportedType,
			Detail:  fmt.Sprintf("unsupported OLE2 file type %q", fileType),
		}, fmt.Errorf("inspect ole2 %q: unsupported type %q", path, fileType)
	}

	f, size, finding, err := openInspectFile(path, string(fileType), ruleOLE2OpenError, ruleOLE2StatError)
	if err != nil {
		return finding, err
	}
	defer func() { _ = f.Close() }()

	return inspectCFBFOLE2(f, size, fileType), nil
}

func openInspectFile(filePath, label, openRule, statRule string) (*os.File, int64, InspectFinding, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, 0, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    openRule,
			Detail:  err.Error(),
		}, fmt.Errorf("open %s %q: %w", label, filePath, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    statRule,
			Detail:  err.Error(),
		}, fmt.Errorf("stat %s %q: %w", label, filePath, err)
	}

	return f, info.Size(), InspectFinding{}, nil
}

func inspectOOXMLArchive(filePath string, kind model.FileType) (InspectFinding, error) {
	prefix := string(kind)
	f, size, finding, err := openInspectFile(filePath, prefix, prefix+"_"+ruleSuffixOpenError, prefix+"_"+ruleSuffixStatError)
	if err != nil {
		return finding, err
	}
	defer func() { _ = f.Close() }()

	// Encrypted Office 2007+ OOXML files are often wrapped in an OLE2 CFBF container
	// holding EncryptionInfo and EncryptedPackage streams.
	if size >= int64(len(ole2MagicBytes)) {
		magic := make([]byte, len(ole2MagicBytes))
		if err := readAtExactBounded(f, magic, 0); err == nil && bytes.Equal(magic, ole2MagicBytes) {
			if fnd := inspectCFBFForEncryptedOOXML(f, size, prefix); fnd.Blocked {
				return fnd, nil
			}
		}
	}

	zr, err := zip.NewReader(f, size)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    prefix + "_" + ruleSuffixCorruptZip,
			Detail:  fmt.Sprintf("invalid %s zip archive: %v", prefix, err),
		}, nil
	}

	// Pass 1: macros first so macro-bearing archives deterministically report ReasonMacros.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isVBAProjectPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonMacros,
				Rule:    prefix + "_" + ruleSuffixVBAMacros,
				Detail:  fmt.Sprintf("macro binary present: %s", zf.Name),
			}, nil
		}
		if kind == model.FileTypeXLSX && isMacroSheetPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonMacros,
				Rule:    prefix + "_" + ruleSuffixMacroSheet,
				Detail:  fmt.Sprintf("macro sheet entry present: %s", zf.Name),
			}, nil
		}
	}

	// Pass 2: encrypted/DRM entries or encrypted ZIP entry flags before attempting decompression.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isEncryptedOOXMLZipEntry(zf, norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    prefix + "_" + ruleSuffixEncrypted,
				Detail:  fmt.Sprintf("encrypted or DRM entry present: %s", zf.Name),
			}, nil
		}
	}

	// Pass 3: ActiveX and OLE embedding entries by path.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isOOXMLActiveXPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    prefix + "_" + ruleSuffixActiveX,
				Detail:  fmt.Sprintf("activeX entry present: %s", zf.Name),
			}, nil
		}
		if isOOXMLEmbeddingsPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    prefix + "_" + ruleSuffixEmbeddings,
				Detail:  fmt.Sprintf("embedded object entry present: %s", zf.Name),
			}, nil
		}
	}

	// Parts are typed by [Content_Types].xml, not by file extension: a worksheet or
	// slide stored as "sheet1.dat" with an XML Override still loads in Office.
	xmlTypes, fnd := collectOOXMLXMLPartTypes(zr, prefix)
	if fnd.Blocked {
		return fnd, nil
	}
	var parts []*zip.File
	var totalDeclared uint64
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		norm := normalizeZipPath(zf.Name)
		if !strings.HasSuffix(norm, relsExtension) && !xmlTypes.isXMLPart(norm) {
			continue
		}
		parts = append(parts, zf)
		totalDeclared += zf.UncompressedSize64
		if totalDeclared > uint64(maxOOXMLInspectTotalBytes) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonOversize,
				Rule:    prefix + "_" + ruleSuffixXMLTotalLimit,
				Detail:  fmt.Sprintf("%s XML parts declare more than %d bytes in total", prefix, maxOOXMLInspectTotalBytes),
			}, nil
		}
	}

	// Pass 4: bounded .rels and XML part inspection.
	for _, zf := range parts {
		isRels := strings.HasSuffix(normalizeZipPath(zf.Name), relsExtension)
		data, fnd := readBoundedZipData(zf, maxDOCXXMLEntryBytes)
		if fnd.Blocked {
			if fnd.Reason == model.ReasonOversize {
				fnd.Rule = prefix + "_" + ruleSuffixXMLSizeLimit
				return fnd, nil
			}
			fnd.Reason = model.ReasonUnrebuildable
			fnd.Rule = prefix + "_" + ruleSuffixCorruptZipEntry
			return fnd, nil
		}

		if isRels {
			if hasVBAProjectRelationship(data) {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonMacros,
					Rule:    prefix + "_" + ruleSuffixVBAMacros,
					Detail:  fmt.Sprintf("vbaProject relationship present in %s", zf.Name),
				}, nil
			}
			if relFnd := inspectRelsXML(zf.Name, data); relFnd.Blocked {
				if relFnd.Rule == ruleDOCXMalformedRelsXML {
					relFnd.Reason = model.ReasonUnrebuildable
					relFnd.Rule = prefix + "_" + ruleSuffixMalformedRelsXML
				}
				return relFnd, nil
			}
			continue
		}

		if xmlFnd := inspectOOXMLDocumentXML(zf.Name, data, kind); xmlFnd.Blocked {
			return xmlFnd, nil
		}
	}

	return InspectFinding{}, nil
}

// ooxmlXMLPartTypes holds the lower-case part names and extensions that
// [Content_Types].xml declares with an XML content type.
type ooxmlXMLPartTypes struct {
	parts map[string]struct{}
	exts  map[string]struct{}
}

func (x ooxmlXMLPartTypes) isXMLPart(normLowerPath string) bool {
	if strings.HasSuffix(normLowerPath, xmlExtension) {
		return true
	}
	if _, ok := x.parts[normLowerPath]; ok {
		return true
	}
	_, ok := x.exts[strings.TrimPrefix(path.Ext(normLowerPath), ".")]
	return ok
}

func collectOOXMLXMLPartTypes(zr *zip.Reader, prefix string) (ooxmlXMLPartTypes, InspectFinding) {
	types := ooxmlXMLPartTypes{parts: map[string]struct{}{}, exts: map[string]struct{}{}}
	for _, zf := range zr.File {
		if normalizeZipPath(zf.Name) != contentTypesZipPath {
			continue
		}
		data, fnd := readBoundedZipData(zf, maxDOCXXMLEntryBytes)
		if fnd.Blocked {
			if fnd.Reason == model.ReasonOversize {
				fnd.Rule = prefix + "_" + ruleSuffixXMLSizeLimit
				return types, fnd
			}
			fnd.Reason = model.ReasonUnrebuildable
			fnd.Rule = prefix + "_" + ruleSuffixCorruptZipEntry
			return types, fnd
		}
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return types, InspectFinding{
					Blocked: true,
					Reason:  model.ReasonUnrebuildable,
					Rule:    prefix + "_" + ruleSuffixMalformedXML,
					Detail:  fmt.Sprintf("malformed XML in %s: %v", zf.Name, err),
				}
			}
			se, ok := tok.(xml.StartElement)
			if !ok || (se.Name.Local != ctDefaultElem && se.Name.Local != ctOverrideElem) {
				continue
			}
			ct := strings.ToLower(strings.TrimSpace(attrLocalValue(se.Attr, ctContentTypeAttr)))
			if ct == ctVBAProjectType {
				return types, InspectFinding{
					Blocked: true,
					Reason:  model.ReasonMacros,
					Rule:    prefix + "_" + ruleSuffixVBAMacros,
					Detail:  fmt.Sprintf("vbaProject content type declared in %s", zf.Name),
				}
			}
			if !strings.HasSuffix(ct, ctXMLSuffix) && ct != ctApplicationXML && ct != ctTextXML {
				continue
			}
			if se.Name.Local == ctDefaultElem {
				types.exts[strings.ToLower(strings.TrimSpace(attrLocalValue(se.Attr, ctExtensionAttr)))] = struct{}{}
			} else {
				types.parts[normalizeZipPath(strings.TrimSpace(attrLocalValue(se.Attr, partNameAttr)))] = struct{}{}
			}
		}
	}
	return types, InspectFinding{}
}

func attrLocalValue(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Space == "" && a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// hasVBAProjectRelationship catches a VBA project stored under any part name:
// Office loads it through the relationship type, not the vbaProject.bin name.
func hasVBAProjectRelationship(data []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != relsElementName {
			continue
		}
		relType, _, _ := extractRelAttributes(se.Attr)
		if relationshipTypeShortName(relType) == relsVBAProjectTypeKey {
			return true
		}
	}
}

func isMacroSheetPath(normLowerPath string) bool {
	return strings.HasPrefix(normLowerPath, macroSheetsDirPrefix) || strings.Contains(normLowerPath, macroSheetsSubdir)
}

func isOOXMLActiveXPath(normLowerPath string) bool {
	return isActiveXPath(normLowerPath) || strings.HasPrefix(normLowerPath, rootActiveXPrefix)
}

func isOOXMLEmbeddingsPath(normLowerPath string) bool {
	return isEmbeddingsPath(normLowerPath) || strings.HasPrefix(normLowerPath, rootEmbeddingsPrefix)
}

func isEncryptedOOXMLZipEntry(zf *zip.File, normLowerPath string) bool {
	if zf.Flags&zipEncryptedFlag != 0 || zf.Method == zipMethodAES {
		return true
	}
	return isEncryptedOOXMLPath(normLowerPath)
}

func isEncryptedOOXMLPath(normLowerPath string) bool {
	base := normLowerPath
	if idx := strings.LastIndex(normLowerPath, "/"); idx >= 0 {
		base = normLowerPath[idx+1:]
	}
	return isEncryptedOLE2Name(base) ||
		strings.Contains(normLowerPath, encryptedDataSpacesPart) ||
		strings.Contains(normLowerPath, encryptedDRMContentPart)
}

func inspectOOXMLDocumentXML(entryName string, data []byte, kind model.FileType) InspectFinding {
	prefix := string(kind)
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	inFormula, inInstrText := false, false
	var formulaBuf, instrBuf strings.Builder

	checkInstr := func() InspectFinding {
		if instrBuf.Len() == 0 {
			return InspectFinding{}
		}
		if isDDEInstruction(instrBuf.String()) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    prefix + "_" + ruleSuffixDDEField,
				Detail:  fmt.Sprintf("DDE/DDEAUTO field instruction in %s", entryName),
			}
		}
		return InspectFinding{}
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    prefix + "_" + ruleSuffixMalformedXML,
				Detail:  fmt.Sprintf("malformed XML in %s: %v", entryName, err),
			}
		}

		switch t := tok.(type) {
		case xml.Directive:
			if isDoctypeOrEntityDirective(t) {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    prefix + "_" + ruleSuffixDoctypeEntity,
					Detail:  fmt.Sprintf("disallowed XML DOCTYPE/ENTITY declaration in %s", entryName),
				}
			}
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if roots > 1 {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonUnrebuildable,
						Rule:    prefix + "_" + ruleSuffixMalformedXML,
						Detail:  fmt.Sprintf("multiple root elements in %s", entryName),
					}
				}
			}
			localLower := strings.ToLower(t.Name.Local)
			switch {
			case kind == model.FileTypeXLSX && localLower == ooxmlMacroSheetEl:
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonMacros,
					Rule:    prefix + "_" + ruleSuffixMacroSheet,
					Detail:  fmt.Sprintf("XLM macrosheet element present in %s", entryName),
				}
			case t.Name.Local == ooxmlDDELinkElem || t.Name.Local == ooxmlDDEItemElem:
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    prefix + "_" + ruleSuffixDDELink,
					Detail:  fmt.Sprintf("DDE element <%s> present in %s", t.Name.Local, entryName),
				}
			case localLower == ooxmlOLEObjElem || localLower == ooxmlOLEObjectEl:
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    prefix + "_" + ruleSuffixOLEObject,
					Detail:  fmt.Sprintf("embedded OLE element <%s> present in %s", t.Name.Local, entryName),
				}
			case t.Name.Local == wordAltChunkElement:
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    prefix + "_" + ruleSuffixAltChunk,
					Detail:  fmt.Sprintf("altChunk element present in %s", entryName),
				}
			case t.Name.Local == wordFldSimpleElem:
				if hasDDEInstrAttr(t, true) {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    prefix + "_" + ruleSuffixDDEField,
						Detail:  fmt.Sprintf("DDE/DDEAUTO fldSimple instruction in %s", entryName),
					}
				}
			case t.Name.Local == wordFldCharElem:
				switch fldCharTypeValue(t, true) {
				case fldCharBegin, fldCharSeparate, fldCharEnd:
					if fnd := checkInstr(); fnd.Blocked {
						return fnd
					}
					instrBuf.Reset()
				}
			case t.Name.Local == wordInstrTextElem:
				inInstrText = true
			case kind == model.FileTypeXLSX && isXLSXFormulaElem(t.Name.Local):
				inFormula = true
				formulaBuf.Reset()
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonUnrebuildable,
					Rule:    prefix + "_" + ruleSuffixMalformedXML,
					Detail:  fmt.Sprintf("unexpected character data outside root in %s", entryName),
				}
			}
			if inFormula {
				formulaBuf.Write(t)
			}
			if inInstrText {
				instrBuf.Write(t)
			}
		case xml.EndElement:
			depth--
			switch {
			case kind == model.FileTypeXLSX && isXLSXFormulaElem(t.Name.Local):
				inFormula = false
				if isExcelDDEFormula(formulaBuf.String()) {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    prefix + "_" + ruleSuffixDDEFormula,
						Detail:  fmt.Sprintf("DDE formula present in %s", entryName),
					}
				}
				formulaBuf.Reset()
			case t.Name.Local == wordInstrTextElem:
				inInstrText = false
				if fnd := checkInstr(); fnd.Blocked {
					return fnd
				}
			case t.Name.Local == wordParagraphElem:
				if fnd := checkInstr(); fnd.Blocked {
					return fnd
				}
				instrBuf.Reset()
			}
		}
	}

	if fnd := checkInstr(); fnd.Blocked {
		return fnd
	}
	if roots != 1 || depth != 0 {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    prefix + "_" + ruleSuffixMalformedXML,
			Detail:  fmt.Sprintf("incomplete or empty XML document in %s", entryName),
		}
	}
	return InspectFinding{}
}

func isXLSXFormulaElem(local string) bool {
	_, ok := xlsxFormulaElems[local]
	return ok
}

func isDoctypeOrEntityDirective(directive []byte) bool {
	upper := strings.ToUpper(strings.TrimSpace(string(directive)))
	for _, kw := range []string{xmlDirectiveDoc, xmlDirectiveEnt} {
		if upper == kw {
			return true
		}
		if strings.HasPrefix(upper, kw) {
			next := rune(upper[len(kw)])
			if unicode.IsSpace(next) || next == '[' {
				return true
			}
		}
	}
	return false
}

func isExcelDDEFormula(formula string) bool {
	trimmed := strings.TrimSpace(formula)
	trimmed = strings.TrimLeft(trimmed, "=+-@ \t\r\n")
	if trimmed == "" {
		return false
	}
	if isDDEInstruction(trimmed) {
		return true
	}
	upper := strings.ToUpper(trimmed)
	for _, fn := range []string{ddeAutoKeyword, ddeKeyword} {
		if strings.HasPrefix(upper, fn) {
			rest := strings.TrimSpace(upper[len(fn):])
			if strings.HasPrefix(rest, "(") {
				return true
			}
		}
	}
	return hasUnquotedDDECommandSeparator(trimmed)
}

// hasUnquotedDDECommandSeparator detects Excel DDE syntax (<service>|<topic>!<item>)
// outside string and sheet-name quotes while ignoring quoted text or Sheet!A1 refs.
func hasUnquotedDDECommandSeparator(formula string) bool {
	inDouble := false
	inSingle := false
	seenServiceChar := false
	seenUnquotedPipe := false

	for i := 0; i < len(formula); i++ {
		ch := formula[i]
		if ch == '"' && !inSingle {
			if inDouble && i+1 < len(formula) && formula[i+1] == '"' {
				i++
				continue
			}
			inDouble = !inDouble
			continue
		}
		if ch == '\'' && !inDouble {
			if inSingle && i+1 < len(formula) && formula[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if inDouble || inSingle {
			continue
		}
		if !seenUnquotedPipe {
			if ch == '|' && seenServiceChar {
				seenUnquotedPipe = true
			} else if !unicode.IsSpace(rune(ch)) {
				seenServiceChar = true
			}
			continue
		}
		if ch == '!' {
			return true
		}
	}
	return false
}

type cfbfContainer struct {
	reader       io.ReaderAt
	size         int64
	sectorSize   int
	totalSectors int64
	miniCutoff   uint32
	miniFatStart uint32
	miniFatCount uint32
	fat          []uint32
	entries      []cfbfNode
}

type cfbfNode struct {
	name        string
	objType     byte
	left        uint32
	right       uint32
	child       uint32
	startSector uint32
	streamSize  uint64
}

func inspectCFBFForEncryptedOOXML(r io.ReaderAt, size int64, prefix string) InspectFinding {
	c, err := parseCFBFContainer(r, size)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    prefix + "_" + ruleSuffixCorruptZip,
			Detail:  fmt.Sprintf("corrupt %s container: %v", prefix, err),
		}
	}
	var encryptedName string
	if err := walkCFBFDirectoryTree(c.entries, func(node cfbfNode) {
		if encryptedName == "" && isEncryptedOLE2Name(strings.ToLower(node.name)) {
			encryptedName = node.name
		}
	}); err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    prefix + "_" + ruleSuffixCorruptZip,
			Detail:  fmt.Sprintf("corrupt %s container directory: %v", prefix, err),
		}
	}
	if encryptedName != "" {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonEncrypted,
			Rule:    prefix + "_" + ruleSuffixEncrypted,
			Detail:  fmt.Sprintf("encrypted OOXML container stream present: %s", encryptedName),
		}
	}
	return InspectFinding{
		Blocked: true,
		Reason:  model.ReasonUnrebuildable,
		Rule:    prefix + "_" + ruleSuffixCorruptZip,
		Detail:  fmt.Sprintf("%s file is an OLE2 container rather than a valid OOXML ZIP", prefix),
	}
}

func inspectCFBFOLE2(r io.ReaderAt, size int64, fileType model.FileType) InspectFinding {
	c, err := parseCFBFContainer(r, size)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleOLE2CorruptCFBF,
			Detail:  fmt.Sprintf("corrupt OLE2 CFBF container: %v", err),
		}
	}

	var (
		macroNode     string
		encryptedNode string
		ole1Node      string
		rootStreams   []cfbfNode
	)
	if err := walkCFBFDirectoryTree(c.entries, func(node cfbfNode) {
		lower := strings.ToLower(node.name)
		if macroNode == "" && isMacroOLE2Name(lower) {
			macroNode = node.name
		}
		if encryptedNode == "" && isEncryptedOLE2Name(lower) {
			encryptedNode = node.name
		}
		if ole1Node == "" && isNativeEmbeddingOLE2Name(lower) {
			ole1Node = node.name
		}
	}); err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleOLE2CorruptCFBF,
			Detail:  fmt.Sprintf("corrupt OLE2 directory tree: %v", err),
		}
	}

	if macroNode != "" {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonMacros,
			Rule:    ruleOLE2VBAMacros,
			Detail:  fmt.Sprintf("VBA macro storage/stream present: %s", macroNode),
		}
	}
	if encryptedNode != "" {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonEncrypted,
			Rule:    ruleOLE2EncryptedStream,
			Detail:  fmt.Sprintf("encrypted OLE2 stream present: %s", encryptedNode),
		}
	}

	rootStreams = directRootStreams(c.entries)
	for _, st := range rootStreams {
		lower := strings.ToLower(st.name)
		if !matchesStreamEncryptionTarget(fileType, lower) || st.streamSize == 0 {
			continue
		}
		data, err := readCFBFStreamPrefix(c, st, maxCFBFInspectBytes)
		if err != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleOLE2CorruptCFBF,
				Detail:  fmt.Sprintf("corrupt OLE2 stream %s: %v", st.name, err),
			}
		}
		if fnd := checkOLE2StreamEncryption(fileType, st.name, data); fnd.Blocked {
			return fnd
		}
	}

	if ole1Node != "" {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleOLE2NativeEmbedding,
			Detail:  fmt.Sprintf("OLE1 native embedding stream present: %s", ole1Node),
		}
	}

	return InspectFinding{}
}

func parseCFBFContainer(r io.ReaderAt, size int64) (*cfbfContainer, error) {
	if size < cfbfHeaderSize {
		return nil, fmt.Errorf("truncated header (%d bytes)", size)
	}
	header := make([]byte, cfbfHeaderSize)
	if err := readAtExactBounded(r, header, 0); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if !bytes.Equal(header[:len(ole2MagicBytes)], ole2MagicBytes) {
		return nil, fmt.Errorf("invalid CFBF signature")
	}
	if binary.LittleEndian.Uint16(header[cfbfByteOrderOffset:]) != cfbfLittleEndianMarker {
		return nil, fmt.Errorf("invalid CFBF byte order marker")
	}

	majorVersion := binary.LittleEndian.Uint16(header[cfbfVersionOffset:])
	sectorShift := binary.LittleEndian.Uint16(header[cfbfSectorShiftOffset:])
	sectorSize, err := cfbfSectorBytes(majorVersion, sectorShift)
	if err != nil {
		return nil, err
	}
	if size < int64(sectorSize) {
		return nil, fmt.Errorf("file smaller than sector size %d", sectorSize)
	}
	totalSectors := (size - int64(sectorSize)) / int64(sectorSize)
	if totalSectors <= 0 {
		return nil, fmt.Errorf("file contains no data sectors")
	}

	fatCount := binary.LittleEndian.Uint32(header[cfbfFatCountOffset:])
	dirStart := binary.LittleEndian.Uint32(header[cfbfDirStartOffset:])
	miniCutoff := binary.LittleEndian.Uint32(header[cfbfMiniCutoffOffset:])
	miniFatStart := binary.LittleEndian.Uint32(header[cfbfMiniFatStartOffset:])
	miniFatCount := binary.LittleEndian.Uint32(header[cfbfMiniFatCountOffset:])
	difatStart := binary.LittleEndian.Uint32(header[cfbfDifatStartOffset:])
	difatCount := binary.LittleEndian.Uint32(header[cfbfDifatCountOffset:])

	if fatCount == 0 || fatCount > maxCFBFFatSectors || int64(fatCount) > totalSectors {
		return nil, fmt.Errorf("invalid FAT sector count %d", fatCount)
	}
	if difatCount > maxCFBFDifatSectors || int64(difatCount) > totalSectors {
		return nil, fmt.Errorf("invalid DIFAT sector count %d", difatCount)
	}
	if miniFatCount > maxCFBFMiniFatSectors || int64(miniFatCount) > totalSectors {
		return nil, fmt.Errorf("invalid MiniFAT sector count %d", miniFatCount)
	}
	if miniFatCount > 0 && binary.LittleEndian.Uint16(header[cfbfMiniShiftOffset:]) != cfbfMiniSectorShift {
		return nil, fmt.Errorf("invalid MiniFAT sector shift")
	}
	if dirStart > cfbfMaxRegSect || int64(dirStart) >= totalSectors {
		return nil, fmt.Errorf("invalid directory start sector %d", dirStart)
	}

	fatSectors, err := collectCFBFFatSectorTable(r, header, sectorSize, totalSectors, fatCount, difatStart, difatCount)
	if err != nil {
		return nil, err
	}
	fat, err := loadCFBFFatTable(r, fatSectors, sectorSize)
	if err != nil {
		return nil, err
	}
	entries, err := loadCFBFDirectoryEntries(r, fat, dirStart, sectorSize, totalSectors, majorVersion)
	if err != nil {
		return nil, err
	}

	return &cfbfContainer{
		reader:       r,
		size:         size,
		sectorSize:   sectorSize,
		totalSectors: totalSectors,
		miniCutoff:   miniCutoff,
		miniFatStart: miniFatStart,
		miniFatCount: miniFatCount,
		fat:          fat,
		entries:      entries,
	}, nil
}

func cfbfSectorBytes(majorVersion, sectorShift uint16) (int, error) {
	switch {
	case majorVersion == cfbfVersion3 && sectorShift == cfbfSectorShiftV3:
		return cfbfSectorSizeV3, nil
	case majorVersion == cfbfVersion4 && sectorShift == cfbfSectorShiftV4:
		return cfbfSectorSizeV4, nil
	default:
		return 0, fmt.Errorf("unsupported CFBF version %d shift %d", majorVersion, sectorShift)
	}
}

func collectCFBFFatSectorTable(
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
			return nil, fmt.Errorf("out-of-range FAT sector %d", sect)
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
				return nil, fmt.Errorf("invalid DIFAT sector %d", curr)
			}
			if _, seen := visited[curr]; seen {
				return nil, fmt.Errorf("looping DIFAT chain at sector %d", curr)
			}
			visited[curr] = struct{}{}
			if err := readCFBFSectorBuf(r, curr, sectorSize, buf); err != nil {
				return nil, fmt.Errorf("read DIFAT sector %d: %w", curr, err)
			}
			for i := 0; i < entriesPerDifat && len(fatSectors) < int(fatCount); i++ {
				sect := binary.LittleEndian.Uint32(buf[i*cfbfUint32Size:])
				if sect == cfbfFreeSect || sect == cfbfEndOfChain {
					break
				}
				if sect > cfbfMaxRegSect || int64(sect) >= totalSectors {
					return nil, fmt.Errorf("out-of-range FAT sector %d in DIFAT", sect)
				}
				fatSectors = append(fatSectors, sect)
			}
			curr = binary.LittleEndian.Uint32(buf[entriesPerDifat*cfbfUint32Size:])
		}
	}

	if len(fatSectors) != int(fatCount) {
		return nil, fmt.Errorf("FAT sector table incomplete (%d/%d)", len(fatSectors), fatCount)
	}
	return fatSectors, nil
}

func loadCFBFFatTable(r io.ReaderAt, fatSectors []uint32, sectorSize int) ([]uint32, error) {
	entriesPerSector := sectorSize / cfbfUint32Size
	fat := make([]uint32, 0, len(fatSectors)*entriesPerSector)
	buf := make([]byte, sectorSize)
	for _, sect := range fatSectors {
		if err := readCFBFSectorBuf(r, sect, sectorSize, buf); err != nil {
			return nil, fmt.Errorf("read FAT sector %d: %w", sect, err)
		}
		for i := 0; i < entriesPerSector; i++ {
			fat = append(fat, binary.LittleEndian.Uint32(buf[i*cfbfUint32Size:]))
		}
	}
	return fat, nil
}

func loadCFBFDirectoryEntries(
	r io.ReaderAt,
	fat []uint32,
	dirStart uint32,
	sectorSize int,
	totalSectors int64,
	majorVersion uint16,
) ([]cfbfNode, error) {
	visited := make(map[uint32]struct{})
	buf := make([]byte, sectorSize)
	entriesPerSector := sectorSize / cfbfDirEntrySize
	var entries []cfbfNode

	curr := dirStart
	for step := 0; ; step++ {
		if step >= maxCFBFDirSectors {
			return nil, fmt.Errorf("directory chain exceeds %d sector limit", maxCFBFDirSectors)
		}
		if curr > cfbfMaxRegSect || int64(curr) >= totalSectors || int(curr) >= len(fat) {
			return nil, fmt.Errorf("invalid directory sector %d", curr)
		}
		if _, seen := visited[curr]; seen {
			return nil, fmt.Errorf("looping directory FAT chain at sector %d", curr)
		}
		visited[curr] = struct{}{}

		if err := readCFBFSectorBuf(r, curr, sectorSize, buf); err != nil {
			return nil, fmt.Errorf("read directory sector %d: %w", curr, err)
		}
		for i := 0; i < entriesPerSector; i++ {
			node, err := parseCFBFNode(buf[i*cfbfDirEntrySize:(i+1)*cfbfDirEntrySize], majorVersion)
			if err != nil {
				return nil, err
			}
			entries = append(entries, node)
		}
		next := fat[curr]
		if next == cfbfEndOfChain {
			break
		}
		curr = next
	}
	if len(entries) == 0 || entries[cfbfRootEntryID].objType != cfbfDirObjRoot {
		return nil, fmt.Errorf("directory missing root entry")
	}
	return entries, nil
}

func parseCFBFNode(raw []byte, majorVersion uint16) (cfbfNode, error) {
	node := cfbfNode{objType: raw[cfbfDirObjTypeOffset]}
	if node.objType == cfbfDirObjUnallocated {
		return node, nil
	}
	if node.objType != cfbfDirObjStorage && node.objType != cfbfDirObjStream && node.objType != cfbfDirObjRoot {
		return node, fmt.Errorf("invalid directory object type %d", node.objType)
	}
	nameLen := int(binary.LittleEndian.Uint16(raw[cfbfDirNameLenOffset:]))
	if nameLen < cfbfDirNameAlignment || nameLen > cfbfDirNameMaxBytes || nameLen%cfbfDirNameAlignment != 0 {
		return node, fmt.Errorf("invalid directory entry name length %d", nameLen)
	}
	node.name = decodeUTF16LE(raw[:nameLen])
	node.left = binary.LittleEndian.Uint32(raw[cfbfDirLeftOffset:])
	node.right = binary.LittleEndian.Uint32(raw[cfbfDirRightOffset:])
	node.child = binary.LittleEndian.Uint32(raw[cfbfDirChildOffset:])
	node.startSector = binary.LittleEndian.Uint32(raw[cfbfDirStartSectOffset:])
	if majorVersion == cfbfVersion3 {
		node.streamSize = uint64(binary.LittleEndian.Uint32(raw[cfbfDirStreamSzOffset:]))
	} else {
		node.streamSize = binary.LittleEndian.Uint64(raw[cfbfDirStreamSzOffset:])
	}
	return node, nil
}

func decodeUTF16LE(raw []byte) string {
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

func walkCFBFDirectoryTree(entries []cfbfNode, visit func(cfbfNode)) error {
	visited := map[uint32]struct{}{cfbfRootEntryID: {}}
	pending := []uint32{entries[cfbfRootEntryID].child}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if id == cfbfNoStream {
			continue
		}
		if int64(id) >= int64(len(entries)) || entries[id].objType == cfbfDirObjUnallocated {
			return fmt.Errorf("invalid directory entry reference %d", id)
		}
		if _, seen := visited[id]; seen {
			return fmt.Errorf("looping directory tree at entry %d", id)
		}
		visited[id] = struct{}{}
		node := entries[id]
		// A second root-typed entry would hide its subtree, since only storages are descended.
		if node.objType == cfbfDirObjRoot {
			return fmt.Errorf("unexpected root entry type at directory entry %d", id)
		}
		visit(node)
		pending = append(pending, node.left, node.right)
		if node.objType == cfbfDirObjStorage && node.child != cfbfNoStream {
			pending = append(pending, node.child)
		}
	}
	return nil
}

func directRootStreams(entries []cfbfNode) []cfbfNode {
	var streams []cfbfNode
	pending := []uint32{entries[cfbfRootEntryID].child}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if id == cfbfNoStream || int(id) >= len(entries) {
			continue
		}
		node := entries[id]
		if node.objType == cfbfDirObjStream {
			streams = append(streams, node)
		}
		pending = append(pending, node.left, node.right)
	}
	return streams
}

func readCFBFStreamPrefix(c *cfbfContainer, node cfbfNode, maxBytes int) ([]byte, error) {
	if node.streamSize == 0 {
		return nil, nil
	}
	if node.streamSize > uint64(c.size) {
		return nil, fmt.Errorf("stream %s size %d exceeds container size %d", node.name, node.streamSize, c.size)
	}
	want := maxBytes
	if node.streamSize < uint64(want) {
		want = int(node.streamSize)
	}
	if node.streamSize < uint64(c.miniCutoff) && c.miniFatCount > 0 && c.miniFatStart <= cfbfMaxRegSect {
		return readCFBFMiniStreamPrefix(c, node.startSector, want)
	}
	return readCFBFConsolidatedChain(c, node.startSector, want)
}

func readCFBFConsolidatedChain(c *cfbfContainer, startSector uint32, want int) ([]byte, error) {
	if startSector > cfbfMaxRegSect {
		return nil, fmt.Errorf("invalid stream start sector %d", startSector)
	}
	out := make([]byte, 0, want)
	visited := make(map[uint32]struct{})
	buf := make([]byte, c.sectorSize)
	curr := startSector
	for len(out) < want {
		if curr > cfbfMaxRegSect || int64(curr) >= c.totalSectors || int(curr) >= len(c.fat) {
			return nil, fmt.Errorf("invalid stream sector %d", curr)
		}
		if _, seen := visited[curr]; seen {
			return nil, fmt.Errorf("looping stream FAT chain at sector %d", curr)
		}
		visited[curr] = struct{}{}
		if err := readCFBFSectorBuf(c.reader, curr, c.sectorSize, buf); err != nil {
			return nil, err
		}
		need := want - len(out)
		if need > len(buf) {
			need = len(buf)
		}
		out = append(out, buf[:need]...)
		if len(out) >= want {
			break
		}
		next := c.fat[curr]
		if next == cfbfEndOfChain {
			return nil, fmt.Errorf("stream ended prematurely before %d bytes", want)
		}
		curr = next
	}
	return out, nil
}

func readCFBFMiniStreamPrefix(c *cfbfContainer, startMiniSector uint32, want int) ([]byte, error) {
	root := c.entries[cfbfRootEntryID]
	if root.streamSize == 0 || root.startSector > cfbfMaxRegSect {
		return nil, fmt.Errorf("missing root mini-stream container")
	}
	miniFatBytes, err := readCFBFConsolidatedChain(c, c.miniFatStart, int(c.miniFatCount)*c.sectorSize)
	if err != nil {
		return nil, fmt.Errorf("read MiniFAT: %w", err)
	}
	miniFat := make([]uint32, len(miniFatBytes)/cfbfUint32Size)
	for i := range miniFat {
		miniFat[i] = binary.LittleEndian.Uint32(miniFatBytes[i*cfbfUint32Size:])
	}

	miniStreamCap := maxCFBFMiniStreamRead
	if root.streamSize < uint64(miniStreamCap) {
		miniStreamCap = int(root.streamSize)
	}
	miniStream, err := readCFBFConsolidatedChain(c, root.startSector, miniStreamCap)
	if err != nil {
		return nil, fmt.Errorf("read mini-stream container: %w", err)
	}

	out := make([]byte, 0, want)
	visited := make(map[uint32]struct{})
	curr := startMiniSector
	for len(out) < want {
		if int(curr) >= len(miniFat) {
			return nil, fmt.Errorf("invalid mini-sector %d", curr)
		}
		if _, seen := visited[curr]; seen {
			return nil, fmt.Errorf("looping MiniFAT chain at mini-sector %d", curr)
		}
		visited[curr] = struct{}{}
		start := int(curr) * cfbfMiniSectorSize
		end := start + cfbfMiniSectorSize
		if start < 0 || end > len(miniStream) {
			return nil, fmt.Errorf("mini-sector %d outside mini-stream bounds", curr)
		}
		chunk := miniStream[start:end]
		need := want - len(out)
		if need > len(chunk) {
			need = len(chunk)
		}
		out = append(out, chunk[:need]...)
		if len(out) >= want {
			break
		}
		next := miniFat[curr]
		if next == cfbfEndOfChain {
			return nil, fmt.Errorf("mini-stream ended prematurely before %d bytes", want)
		}
		curr = next
	}
	return out, nil
}

func isMacroOLE2Name(lower string) bool {
	_, ok := ole2MacroStorageNames[lower]
	return ok
}

func isEncryptedOLE2Name(lower string) bool {
	if _, ok := ole2EncryptedStreamNames[lower]; ok {
		return true
	}
	return strings.HasPrefix(lower, encryptedStrongPrefix)
}

func isNativeEmbeddingOLE2Name(lower string) bool {
	return lower == ole2StreamOle1Native || lower == ole2StreamOle1Bare
}

func matchesStreamEncryptionTarget(fileType model.FileType, lowerName string) bool {
	switch fileType {
	case model.FileTypeDOC:
		return lowerName == ole2StreamWordDoc
	case model.FileTypeXLS:
		return lowerName == ole2StreamWorkbook || lowerName == ole2StreamBook
	case model.FileTypePPT:
		return lowerName == ole2StreamPPTCurUser
	default:
		return false
	}
}

func checkOLE2StreamEncryption(fileType model.FileType, streamName string, data []byte) InspectFinding {
	switch fileType {
	case model.FileTypeDOC:
		if len(data) >= wordFIBMinBytes && binary.LittleEndian.Uint16(data[0:cfbfUint16Size]) == wordFIBMagic {
			flags := binary.LittleEndian.Uint16(data[wordFIBFlagsOffset : wordFIBFlagsOffset+cfbfUint16Size])
			if flags&wordFIBEncrypted != 0 {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonEncrypted,
					Rule:    ruleOLE2Encrypted,
					Detail:  fmt.Sprintf("encrypted Word FIB flag set in %s", streamName),
				}
			}
		}
	case model.FileTypeXLS:
		if hasExcelFilePassRecord(data) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    ruleOLE2Encrypted,
				Detail:  fmt.Sprintf("Excel BIFF FILEPASS encryption record present in %s", streamName),
			}
		}
	case model.FileTypePPT:
		if len(data) >= pptCurUserMinBytes &&
			binary.LittleEndian.Uint32(data[pptCurUserTokenOffset:pptCurUserMinBytes]) == pptCurUserEncryptedToken {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    ruleOLE2Encrypted,
				Detail:  fmt.Sprintf("encrypted PowerPoint CurrentUserAtom header token in %s", streamName),
			}
		}
	}
	return InspectFinding{}
}

func hasExcelFilePassRecord(data []byte) bool {
	if len(data) < xlsBIFFHeaderBytes+xlsBIFFMinBOFBytes {
		return false
	}
	firstType := binary.LittleEndian.Uint16(data[0:cfbfUint16Size])
	if firstType != xlsBIFF5BOF && firstType != xlsBIFF4BOF && firstType != xlsBIFF3BOF && firstType != xlsBIFF2BOF {
		return false
	}
	offset := 0
	for rec := 0; rec < xlsMaxBIFFScanRecs && offset+xlsBIFFHeaderBytes <= len(data); rec++ {
		recType := binary.LittleEndian.Uint16(data[offset : offset+cfbfUint16Size])
		recLen := int(binary.LittleEndian.Uint16(data[offset+cfbfUint16Size : offset+xlsBIFFHeaderBytes]))
		if recType == xlsBIFFFilePassRec {
			return true
		}
		if recType == xlsBIFFEOFRec {
			return false
		}
		next := offset + xlsBIFFHeaderBytes + recLen
		if next <= offset || next > len(data) {
			return false
		}
		offset = next
	}
	return false
}

func readCFBFSectorBuf(r io.ReaderAt, sector uint32, sectorSize int, buf []byte) error {
	offset := (int64(sector) + 1) * int64(sectorSize)
	return readAtExactBounded(r, buf, offset)
}

func readAtExactBounded(r io.ReaderAt, buf []byte, off int64) error {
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
