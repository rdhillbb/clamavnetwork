// Package inspect implements Area 1 pure-Go format-specific content inspection
// and sanitization for DOCX archives and JPEG/PNG images.
package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
	"unicode"

	"gateway/internal/model"
)

const (
	// maxDOCXXMLEntryBytes bounds per-entry XML/rels decompression inside a DOCX ZIP.
	maxDOCXXMLEntryBytes = 10 << 20

	vbaProjectFileName = "vbaproject.bin"
	activeXDirPrefix   = "word/activex/"
	activeXSubdirPart  = "/activex/"
	embeddingsPrefix   = "word/embeddings/"
	embeddingsSubdir   = "/embeddings/"
	relsExtension      = ".rels"
	xmlExtension       = ".xml"

	relsElementName       = "Relationship"
	relsAttrType          = "Type"
	relsAttrTarget        = "Target"
	relsAttrTargetMode    = "TargetMode"
	relsExternalMode      = "External"
	relsHyperlinkTypeName = "hyperlink"

	wordAltChunkElement = "altChunk"
	wordFldSimpleElem   = "fldSimple"
	wordInstrTextElem   = "instrText"
	wordFldCharElem     = "fldChar"
	wordParagraphElem   = "p"
	wordInstrAttr       = "instr"
	wordFldCharTypeAttr = "fldCharType"
	fldCharBegin        = "begin"
	fldCharSeparate     = "separate"
	fldCharEnd          = "end"

	httpScheme  = "http"
	httpsScheme = "https"

	ddeKeyword     = "DDE"
	ddeAutoKeyword = "DDEAUTO"

	ruleDOCXOpenError            = "docx_open_error"
	ruleDOCXStatError            = "docx_stat_error"
	ruleDOCXCorruptZip           = "docx_corrupt_zip"
	ruleDOCXCorruptZipEntry      = "docx_corrupt_zip_entry"
	ruleDOCXVBAMacros            = "docx_vba_macros"
	ruleDOCXActiveX              = "docx_activex"
	ruleDOCXEmbeddings           = "docx_embeddings"
	ruleDOCXXMLSizeLimit         = "docx_xml_size_limit"
	ruleDOCXMalformedRelsXML     = "docx_malformed_rels_xml"
	ruleDOCXMalformedXML         = "docx_malformed_xml"
	ruleDOCXExternalDangerousRel = "docx_external_dangerous_rel"
	ruleDOCXExternalNonHTTPRel   = "docx_external_non_http_rel"
	ruleDOCXExternalNonHyperlink = "docx_external_non_hyperlink_rel"
	ruleDOCXAltChunk             = "docx_altchunk"
	ruleDOCXDDEField             = "docx_dde_field"
)

var dangerousRelTypes = map[string]struct{}{
	"attachedtemplate": {},
	"externallink":     {},
	"externallinkpath": {},
	"frame":            {},
	"oleobject":        {},
	"subdocument":      {},
	"control":          {},
}

// InspectFinding reports whether an inspected artifact was blocked and why.
type InspectFinding struct {
	Blocked bool
	Reason  model.Reason
	Rule    string
	Detail  string
}

// InspectDOCX inspects a DOCX ZIP archive for macros, dangerous external or embedded
// relationships, ActiveX, OLE embeddings, altChunk elements, and DDE/DDEAUTO fields
// within bounded 10 MiB per-entry XML reads. Corrupt archives and oversized XML entries
// fail closed with Blocked=true.
func InspectDOCX(filePath string) (InspectFinding, error) {
	f, size, finding, err := openDOCXFile(filePath)
	if err != nil {
		return finding, err
	}
	defer func() { _ = f.Close() }()

	zr, err := zip.NewReader(f, size)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXCorruptZip,
			Detail:  fmt.Sprintf("invalid docx zip archive: %v", err),
		}, nil
	}

	// Pass 1: detect macro projects first so macro-bearing files report ReasonMacros deterministically.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isVBAProjectPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonMacros,
				Rule:    ruleDOCXVBAMacros,
				Detail:  fmt.Sprintf("macro binary present: %s", zf.Name),
			}, nil
		}
	}

	// Pass 2: detect ActiveX and OLE embedding entries by archive path.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isActiveXPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleDOCXActiveX,
				Detail:  fmt.Sprintf("activeX entry present: %s", zf.Name),
			}, nil
		}
		if isEmbeddingsPath(norm) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleDOCXEmbeddings,
				Detail:  fmt.Sprintf("embedded object entry present: %s", zf.Name),
			}, nil
		}
	}

	// Pass 3: inspect bounded .rels and .xml entries.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		isRels := strings.HasSuffix(norm, relsExtension)
		isXML := strings.HasSuffix(norm, xmlExtension)
		if !isRels && !isXML {
			continue
		}

		data, finding := readBoundedZipEntry(zf)
		if finding.Blocked {
			return finding, nil
		}

		if isRels {
			if fnd := inspectRelsXML(zf.Name, data); fnd.Blocked {
				return fnd, nil
			}
			continue
		}
		if fnd := inspectWordXML(zf.Name, data); fnd.Blocked {
			return fnd, nil
		}
	}

	return InspectFinding{}, nil
}

func openDOCXFile(filePath string) (*os.File, int64, InspectFinding, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, 0, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    ruleDOCXOpenError,
			Detail:  err.Error(),
		}, fmt.Errorf("open docx %q: %w", filePath, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    ruleDOCXStatError,
			Detail:  err.Error(),
		}, fmt.Errorf("stat docx %q: %w", filePath, err)
	}

	return f, info.Size(), InspectFinding{}, nil
}

func normalizeZipPath(name string) string {
	cleaned := strings.ReplaceAll(name, "\\", "/")
	return strings.ToLower(strings.TrimLeft(cleaned, "/"))
}

func isVBAProjectPath(normLowerPath string) bool {
	return path.Base(normLowerPath) == vbaProjectFileName
}

func isActiveXPath(normLowerPath string) bool {
	return strings.HasPrefix(normLowerPath, activeXDirPrefix) || strings.Contains(normLowerPath, activeXSubdirPart)
}

func isEmbeddingsPath(normLowerPath string) bool {
	return strings.HasPrefix(normLowerPath, embeddingsPrefix) || strings.Contains(normLowerPath, embeddingsSubdir)
}

func readBoundedZipEntry(zf *zip.File) ([]byte, InspectFinding) {
	return readBoundedZipData(zf, maxDOCXXMLEntryBytes)
}

func readBoundedZipData(zf *zip.File, maxBytes int64) ([]byte, InspectFinding) {
	if zf.UncompressedSize64 > uint64(maxBytes) {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    ruleDOCXXMLSizeLimit,
			Detail:  fmt.Sprintf("entry %s declared size %d exceeds %d byte limit", zf.Name, zf.UncompressedSize64, maxBytes),
		}
	}

	rc, err := zf.Open()
	if err != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXCorruptZipEntry,
			Detail:  fmt.Sprintf("open zip entry %s: %v", zf.Name, err),
		}
	}

	data, readErr := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	closeErr := rc.Close()
	if readErr != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXCorruptZipEntry,
			Detail:  fmt.Sprintf("read zip entry %s: %v", zf.Name, readErr),
		}
	}
	if closeErr != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXCorruptZipEntry,
			Detail:  fmt.Sprintf("close zip entry %s: %v", zf.Name, closeErr),
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    ruleDOCXXMLSizeLimit,
			Detail:  fmt.Sprintf("entry %s decompressed size exceeds %d byte limit", zf.Name, maxBytes),
		}
	}

	return data, InspectFinding{}
}

func inspectRelsXML(entryName string, data []byte) InspectFinding {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleDOCXMalformedRelsXML,
				Detail:  fmt.Sprintf("malformed rels XML in %s: %v", entryName, err),
			}
		}

		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != relsElementName {
			continue
		}

		relType, target, targetMode := extractRelAttributes(se.Attr)
		if fnd := checkRelationship(entryName, relType, target, targetMode); fnd.Blocked {
			return fnd
		}
	}
	return InspectFinding{}
}

func extractRelAttributes(attrs []xml.Attr) (relType, target, targetMode string) {
	for _, attr := range attrs {
		// Relationship attributes are unqualified; extension attributes must not shadow them.
		if attr.Name.Space != "" {
			continue
		}
		switch {
		case attr.Name.Local == relsAttrType:
			relType = strings.TrimSpace(attr.Value)
		case attr.Name.Local == relsAttrTarget:
			target = strings.TrimSpace(attr.Value)
		case attr.Name.Local == relsAttrTargetMode:
			targetMode = strings.TrimSpace(attr.Value)
		}
	}
	return relType, target, targetMode
}

func checkRelationship(entryName, relType, target, targetMode string) InspectFinding {
	relShort := relationshipTypeShortName(relType)
	isExternal := strings.EqualFold(targetMode, relsExternalMode)

	if _, dangerous := dangerousRelTypes[relShort]; dangerous && (isExternal || looksLikeExternalTarget(target)) {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXExternalDangerousRel,
			Detail:  fmt.Sprintf("dangerous external %s relationship in %s: %q", relShort, entryName, target),
		}
	}

	if !isExternal {
		return InspectFinding{}
	}

	if !isAllowedHTTPTarget(target) {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXExternalNonHTTPRel,
			Detail:  fmt.Sprintf("non-http(s) external relationship (%s) in %s: %q", relShort, entryName, target),
		}
	}

	// Only ordinary http(s) hyperlink relationships are allowed as external links.
	if relShort != relsHyperlinkTypeName {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleDOCXExternalNonHyperlink,
			Detail:  fmt.Sprintf("external %s relationship not permitted in %s: %q", relShort, entryName, target),
		}
	}

	return InspectFinding{}
}

func relationshipTypeShortName(relType string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(relType), "/")
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
		return strings.ToLower(trimmed[idx+1:])
	}
	return strings.ToLower(trimmed)
}

func looksLikeExternalTarget(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(lower, "\\\\") || strings.Contains(lower, "://") || strings.HasPrefix(lower, "file:")
}

func isAllowedHTTPTarget(target string) bool {
	if target == "" || strings.HasPrefix(target, "\\\\") || strings.HasPrefix(target, "//") {
		return false
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	return (scheme == httpScheme || scheme == httpsScheme) && parsed.Host != ""
}

func inspectWordXML(entryName string, data []byte) InspectFinding {
	dec := xml.NewDecoder(bytes.NewReader(data))
	inInstrText := false
	var fieldInstr strings.Builder

	checkBufferedInstr := func() InspectFinding {
		if fieldInstr.Len() == 0 {
			return InspectFinding{}
		}
		if isDDEInstruction(fieldInstr.String()) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleDOCXDDEField,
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
				Reason:  model.ReasonActiveContent,
				Rule:    ruleDOCXMalformedXML,
				Detail:  fmt.Sprintf("malformed XML in %s: %v", entryName, err),
			}
		}

		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case wordAltChunkElement:
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleDOCXAltChunk,
					Detail:  fmt.Sprintf("altChunk element present in %s", entryName),
				}
			case wordFldSimpleElem:
				if hasDDEInstrAttr(t, false) {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    ruleDOCXDDEField,
						Detail:  fmt.Sprintf("DDE/DDEAUTO fldSimple instruction in %s", entryName),
					}
				}
			case wordFldCharElem:
				if ftype, ok := attrValue(t.Attr, xml.Name{Space: t.Name.Space, Local: wordFldCharTypeAttr}); ok {
					switch strings.ToLower(strings.TrimSpace(ftype)) {
					case fldCharBegin:
						if fnd := checkBufferedInstr(); fnd.Blocked {
							return fnd
						}
						fieldInstr.Reset()
					case fldCharSeparate, fldCharEnd:
						if fnd := checkBufferedInstr(); fnd.Blocked {
							return fnd
						}
						fieldInstr.Reset()
					}
				}
			case wordInstrTextElem:
				inInstrText = true
			}
		case xml.CharData:
			if inInstrText {
				fieldInstr.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case wordInstrTextElem:
				inInstrText = false
				if fnd := checkBufferedInstr(); fnd.Blocked {
					return fnd
				}
			case wordParagraphElem:
				if fnd := checkBufferedInstr(); fnd.Blocked {
					return fnd
				}
				fieldInstr.Reset()
			}
		}
	}

	return checkBufferedInstr()
}

func attrValue(attrs []xml.Attr, name xml.Name) (string, bool) {
	for _, attr := range attrs {
		if attr.Name == name {
			return attr.Value, true
		}
	}
	return "", false
}

func hasDDEInstrAttr(se xml.StartElement, allowUnqualified bool) bool {
	if instr, ok := attrValue(se.Attr, xml.Name{Space: se.Name.Space, Local: wordInstrAttr}); ok && isDDEInstruction(instr) {
		return true
	}
	if allowUnqualified {
		if instr, ok := attrValue(se.Attr, xml.Name{Local: wordInstrAttr}); ok && isDDEInstruction(instr) {
			return true
		}
	}
	return false
}

func fldCharTypeValue(se xml.StartElement, allowUnqualified bool) string {
	if ftype, ok := attrValue(se.Attr, xml.Name{Space: se.Name.Space, Local: wordFldCharTypeAttr}); ok {
		return strings.ToLower(strings.TrimSpace(ftype))
	}
	if allowUnqualified {
		if ftype, ok := attrValue(se.Attr, xml.Name{Local: wordFldCharTypeAttr}); ok {
			return strings.ToLower(strings.TrimSpace(ftype))
		}
	}
	return ""
}

func isDDEInstruction(instr string) bool {
	trimmed := strings.TrimSpace(instr)
	if trimmed == "" {
		return false
	}
	upper := strings.ToUpper(trimmed)
	for _, kw := range []string{ddeAutoKeyword, ddeKeyword} {
		if upper == kw {
			return true
		}
		if strings.HasPrefix(upper, kw) {
			next := rune(upper[len(kw)])
			if unicode.IsSpace(next) || next == '"' || next == '\'' || next == '\\' {
				return true
			}
		}
	}
	return false
}
