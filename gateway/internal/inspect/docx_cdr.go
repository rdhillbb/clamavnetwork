package inspect

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"gateway/internal/model"
)

const (
	// maxDOCXRebuildOutputBytes caps total rebuilt DOCX ZIP output and uncompressed reads at 100 MiB.
	maxDOCXRebuildOutputBytes int64  = 100 << 20
	zipEncryptedFlag          uint16 = 0x1
	zipMethodAES              uint16 = 99

	contentTypesZipPath     = "[content_types].xml"
	encryptionInfoZipPath   = "encryptioninfo"
	encryptedPackageZipPath = "encryptedpackage"
	overrideElementName     = "Override"
	partNameAttr            = "PartName"
	relsDirSuffix           = "/_rels"
	relsRootDir             = "_rels"
	wordRunElem             = "r"
	xmlNamespaceURI         = "http://www.w3.org/XML/1998/namespace"
	xmlnsSpace              = "xmlns"

	ruleDOCXEncryptedZip      = "docx_encrypted_zip"
	ruleDOCXRebuildSizeLimit  = "docx_rebuild_size_limit"
	ruleDOCXStrippedPartRel   = "docx_stripped_part_rel"
	ruleDOCXPostRebuildVerify = "docx_post_rebuild_verify_failed"
	ruleDOCXUnsafePath        = "docx_unsafe_zip_path"
)

// CDRResult holds sanitized bytes, SHA-256 hex digest, and stripping metadata
// produced by Area 5 Content Disarm and Reconstruction (CDR).
type CDRResult struct {
	Bytes         []byte
	SHA256        string
	Stripped      bool
	StrippedRules []string
}

type docxArchiveEntry struct {
	name     string
	modified time.Time
	data     []byte
}

// RebuildDOCX strips active content (VBA macros, ActiveX, OLE embeddings, unsafe
// relationships, altChunk elements, and DDE/DDEAUTO field instructions) from a DOCX
// archive, prunes stripped overrides from [Content_Types].xml, repacks a fresh ZIP
// within bounded size limits, and verifies the rebuilt bytes fail-closed via InspectDOCX.
func RebuildDOCX(filePath string) (CDRResult, InspectFinding, error) {
	f, size, finding, err := openDOCXFile(filePath)
	if err != nil {
		return CDRResult{}, finding, err
	}
	defer func() { _ = f.Close() }()

	if size > maxDOCXRebuildOutputBytes {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    ruleDOCXRebuildSizeLimit,
			Detail:  fmt.Sprintf("docx file size %d exceeds %d byte limit", size, maxDOCXRebuildOutputBytes),
		}, nil
	}

	zr, err := zip.NewReader(f, size)
	if err != nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXCorruptZip,
			Detail:  fmt.Sprintf("invalid docx zip archive: %v", err),
		}, nil
	}

	strippedEntries := make(map[string]struct{})
	ruleSet := make(map[string]struct{})
	stripped := false

	// Pass 1: fail closed on encrypted/unsafe entries and collect active archive parts to strip.
	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if isEncryptedZipEntry(zf, norm) {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    ruleDOCXEncryptedZip,
				Detail:  fmt.Sprintf("encrypted docx entry present: %s", zf.Name),
			}, nil
		}
		if isUnsafeZipPath(zf.Name) {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXUnsafePath,
				Detail:  fmt.Sprintf("unsafe zip entry path: %s", zf.Name),
			}, nil
		}

		switch {
		case isVBAProjectPath(norm):
			strippedEntries[norm] = struct{}{}
			ruleSet[ruleDOCXVBAMacros] = struct{}{}
			stripped = true
		case isActiveXPath(norm):
			strippedEntries[norm] = struct{}{}
			ruleSet[ruleDOCXActiveX] = struct{}{}
			stripped = true
		case isEmbeddingsPath(norm):
			strippedEntries[norm] = struct{}{}
			ruleSet[ruleDOCXEmbeddings] = struct{}{}
			stripped = true
		}
	}

	// Pass 2: read, sanitize, and bound remaining entries before repacking.
	rebuiltEntries := make([]docxArchiveEntry, 0, len(zr.File))
	var totalUncompressed int64

	for _, zf := range zr.File {
		norm := normalizeZipPath(zf.Name)
		if _, skip := strippedEntries[norm]; skip {
			continue
		}

		remaining := maxDOCXRebuildOutputBytes - totalUncompressed
		isContentTypes := norm == contentTypesZipPath
		isRels := strings.HasSuffix(norm, relsExtension)
		isXML := strings.HasSuffix(norm, xmlExtension)

		if isRels || isXML {
			raw, fnd := readBoundedZipEntry(zf)
			if fnd.Blocked {
				if fnd.Reason != model.ReasonOversize {
					fnd.Reason = model.ReasonUnrebuildable
				}
				return CDRResult{}, fnd, nil
			}

			var outData []byte
			switch {
			case isContentTypes:
				var ctChanged bool
				outData, ctChanged, fnd = sanitizeContentTypesXML(zf.Name, raw, strippedEntries)
				if fnd.Blocked {
					return CDRResult{}, fnd, nil
				}
				if ctChanged {
					stripped = true
				}
			case isRels:
				var relRules []string
				outData, relRules, fnd = sanitizeRelsXML(zf.Name, raw, strippedEntries)
				if fnd.Blocked {
					return CDRResult{}, fnd, nil
				}
				if len(relRules) > 0 {
					stripped = true
					addRuleSet(ruleSet, relRules)
				}
			default:
				var xmlRules []string
				outData, xmlRules, fnd = sanitizeWordXML(zf.Name, raw)
				if fnd.Blocked {
					return CDRResult{}, fnd, nil
				}
				if len(xmlRules) > 0 {
					stripped = true
					addRuleSet(ruleSet, xmlRules)
				}
			}

			if int64(len(outData)) > remaining {
				return CDRResult{}, InspectFinding{
					Blocked: true,
					Reason:  model.ReasonOversize,
					Rule:    ruleDOCXRebuildSizeLimit,
					Detail:  fmt.Sprintf("rebuilt docx uncompressed size exceeds %d byte cap", maxDOCXRebuildOutputBytes),
				}, nil
			}
			totalUncompressed += int64(len(outData))
			rebuiltEntries = append(rebuiltEntries, docxArchiveEntry{
				name:     zf.Name,
				modified: zf.Modified,
				data:     outData,
			})
			continue
		}

		raw, fnd := readBoundedZipData(zf, remaining)
		if fnd.Blocked {
			if fnd.Reason == model.ReasonOversize {
				fnd.Rule = ruleDOCXRebuildSizeLimit
			} else {
				fnd.Reason = model.ReasonUnrebuildable
			}
			return CDRResult{}, fnd, nil
		}
		totalUncompressed += int64(len(raw))
		rebuiltEntries = append(rebuiltEntries, docxArchiveEntry{
			name:     zf.Name,
			modified: zf.Modified,
			data:     raw,
		})
	}

	var outBytes []byte
	if !stripped {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonScannerError,
				Rule:    ruleDOCXOpenError,
				Detail:  err.Error(),
			}, fmt.Errorf("rewind docx %q: %w", filePath, err)
		}
		orig, err := io.ReadAll(io.LimitReader(f, maxDOCXRebuildOutputBytes+1))
		if err != nil {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXCorruptZip,
				Detail:  fmt.Sprintf("read clean docx %q: %v", filePath, err),
			}, fmt.Errorf("read clean docx %q: %w", filePath, err)
		}
		if int64(len(orig)) > maxDOCXRebuildOutputBytes {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonOversize,
				Rule:    ruleDOCXRebuildSizeLimit,
				Detail:  fmt.Sprintf("docx file size exceeds %d byte limit", maxDOCXRebuildOutputBytes),
			}, nil
		}
		outBytes = orig
	} else {
		var packFinding InspectFinding
		outBytes, packFinding = packDOCXArchive(rebuiltEntries)
		if packFinding.Blocked {
			return CDRResult{}, packFinding, nil
		}
	}

	if verifyFinding := verifyRebuiltDOCXBytes(outBytes); verifyFinding.Blocked {
		return CDRResult{}, verifyFinding, nil
	}

	sum := sha256.Sum256(outBytes)
	return CDRResult{
		Bytes:         outBytes,
		SHA256:        hex.EncodeToString(sum[:]),
		Stripped:      stripped,
		StrippedRules: sortedRuleKeys(ruleSet),
	}, InspectFinding{}, nil
}

func isEncryptedZipEntry(zf *zip.File, normLowerPath string) bool {
	if zf.Flags&zipEncryptedFlag != 0 || zf.Method == zipMethodAES {
		return true
	}
	base := path.Base(normLowerPath)
	return normLowerPath == encryptionInfoZipPath ||
		normLowerPath == encryptedPackageZipPath ||
		base == encryptionInfoZipPath ||
		base == encryptedPackageZipPath
}

func isUnsafeZipPath(name string) bool {
	if name == "" || strings.ContainsRune(name, '\x00') {
		return true
	}
	slashed := strings.ReplaceAll(name, "\\", "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func addRuleSet(dst map[string]struct{}, rules []string) {
	for _, r := range rules {
		if r != "" {
			dst[r] = struct{}{}
		}
	}
}

func sortedRuleKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func packDOCXArchive(entries []docxArchiveEntry) ([]byte, InspectFinding) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		hdr := &zip.FileHeader{
			Name:     entry.name,
			Method:   zip.Deflate,
			Modified: entry.modified,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXCorruptZipEntry,
				Detail:  fmt.Sprintf("create rebuilt zip entry %s: %v", entry.name, err),
			}
		}
		if _, err := w.Write(entry.data); err != nil {
			return nil, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXCorruptZipEntry,
				Detail:  fmt.Sprintf("write rebuilt zip entry %s: %v", entry.name, err),
			}
		}
	}
	if err := zw.Close(); err != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXCorruptZip,
			Detail:  fmt.Sprintf("finalize rebuilt docx zip: %v", err),
		}
	}
	if int64(buf.Len()) > maxDOCXRebuildOutputBytes {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    ruleDOCXRebuildSizeLimit,
			Detail:  fmt.Sprintf("rebuilt docx size %d exceeds %d byte cap", buf.Len(), maxDOCXRebuildOutputBytes),
		}
	}
	return buf.Bytes(), InspectFinding{}
}

func verifyRebuiltDOCXBytes(data []byte) InspectFinding {
	tmp, err := os.CreateTemp("", "scangate-docx-cdr-*.docx")
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXPostRebuildVerify,
			Detail:  fmt.Sprintf("create post-rebuild verification file: %v", err),
		}
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXPostRebuildVerify,
			Detail:  fmt.Sprintf("write post-rebuild verification file: %v", err),
		}
	}
	if err := tmp.Close(); err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXPostRebuildVerify,
			Detail:  fmt.Sprintf("close post-rebuild verification file: %v", err),
		}
	}

	postFinding, postErr := InspectDOCX(tmpPath)
	if postErr != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXPostRebuildVerify,
			Detail:  fmt.Sprintf("post-rebuild inspection error: %v", postErr),
		}
	}
	if postFinding.Blocked {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    ruleDOCXPostRebuildVerify,
			Detail:  fmt.Sprintf("post-rebuild inspection blocked (%s/%s): %s", postFinding.Reason, postFinding.Rule, postFinding.Detail),
		}
	}
	return InspectFinding{}
}

func sanitizeContentTypesXML(entryName string, data []byte, strippedEntries map[string]struct{}) ([]byte, bool, InspectFinding) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var w xmlTokenWriter
	changed := false
	skipDepth := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXMalformedXML,
				Detail:  fmt.Sprintf("malformed XML in %s: %v", entryName, err),
			}
		}

		if skipDepth > 0 {
			switch tok.(type) {
			case xml.StartElement:
				skipDepth++
			case xml.EndElement:
				skipDepth--
			}
			continue
		}

		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == overrideElementName {
			if partName, hasPart := attrValue(se.Attr, xml.Name{Local: partNameAttr}); hasPart {
				if _, stripped := strippedEntries[normalizeZipPath(partName)]; stripped {
					skipDepth = 1
					changed = true
					continue
				}
			}
		}

		w.writeToken(tok)
	}

	if !changed {
		return data, false, InspectFinding{}
	}
	return w.Bytes(), true, InspectFinding{}
}

func sanitizeRelsXML(entryName string, data []byte, strippedEntries map[string]struct{}) ([]byte, []string, InspectFinding) {
	baseDir := relsTargetBaseDir(entryName)
	dec := xml.NewDecoder(bytes.NewReader(data))
	var w xmlTokenWriter
	var rules []string
	skipDepth := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXMalformedRelsXML,
				Detail:  fmt.Sprintf("malformed rels XML in %s: %v", entryName, err),
			}
		}

		if skipDepth > 0 {
			switch tok.(type) {
			case xml.StartElement:
				skipDepth++
			case xml.EndElement:
				skipDepth--
			}
			continue
		}

		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == relsElementName {
			relType, target, targetMode := extractRelAttributes(se.Attr)
			fnd := checkRelationship(entryName, relType, target, targetMode)
			if fnd.Blocked {
				skipDepth = 1
				rules = append(rules, fnd.Rule)
				continue
			}
			if !strings.EqualFold(targetMode, relsExternalMode) && target != "" && !looksLikeExternalTarget(target) {
				resolved := resolveRelTargetPath(baseDir, target)
				if _, stripped := strippedEntries[resolved]; stripped {
					skipDepth = 1
					rules = append(rules, ruleDOCXStrippedPartRel)
					continue
				}
			}
		}

		w.writeToken(tok)
	}

	if len(rules) == 0 {
		return data, nil, InspectFinding{}
	}
	return w.Bytes(), rules, InspectFinding{}
}

func relsTargetBaseDir(relsEntryName string) string {
	norm := normalizeZipPath(relsEntryName)
	dir := path.Dir(norm)
	if dir == relsRootDir {
		return ""
	}
	if strings.HasSuffix(dir, relsDirSuffix) {
		parent := strings.TrimSuffix(dir, relsDirSuffix)
		if parent == "." {
			return ""
		}
		return parent
	}
	return ""
}

func resolveRelTargetPath(baseDir, target string) string {
	slashed := strings.ReplaceAll(strings.TrimSpace(target), "\\", "/")
	if strings.HasPrefix(slashed, "/") {
		return normalizeZipPath(path.Clean(slashed))
	}
	return normalizeZipPath(path.Clean(path.Join(baseDir, slashed)))
}

type xmlFieldFrame struct {
	tokens []xml.Token
	instr  strings.Builder
	sawDDE bool
}

type xmlParaState struct {
	fieldStack          []*xmlFieldFrame
	runDepth            int
	runBuffering        bool
	runTokens           []xml.Token
	runHasFldBegin      bool
	runWillCloseField   bool
	runSawDDEInstr      bool
	inInstrText         bool
	bareInstr           strings.Builder
	paraBareInstr       strings.Builder
	bareInstrBuffering  bool
	bareInstrTokens     []xml.Token
	closeFieldOnFldEnd  bool
}

type wordXMLSanitizer struct {
	writer    xmlTokenWriter
	pStack    []*xmlParaState
	rules     []string
	changed   bool
	skipDepth int
}

func sanitizeWordXML(entryName string, data []byte) ([]byte, []string, InspectFinding) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	s := &wordXMLSanitizer{
		pStack: []*xmlParaState{{}},
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleDOCXMalformedXML,
				Detail:  fmt.Sprintf("malformed XML in %s: %v", entryName, err),
			}
		}
		s.handleToken(xml.CopyToken(tok))
	}

	s.unwindAllFields(s.topPara())
	if !s.changed {
		return data, nil, InspectFinding{}
	}
	return s.writer.Bytes(), s.rules, InspectFinding{}
}

func (s *wordXMLSanitizer) topPara() *xmlParaState {
	return s.pStack[len(s.pStack)-1]
}

func (s *wordXMLSanitizer) emitTokens(tokens []xml.Token) {
	p := s.topPara()
	if len(p.fieldStack) > 0 {
		top := p.fieldStack[len(p.fieldStack)-1]
		top.tokens = append(top.tokens, tokens...)
		return
	}
	for _, tok := range tokens {
		s.writer.writeToken(tok)
	}
}

func (s *wordXMLSanitizer) emitToken(tok xml.Token) {
	p := s.topPara()
	if p.runBuffering {
		p.runTokens = append(p.runTokens, tok)
		return
	}
	if p.bareInstrBuffering {
		p.bareInstrTokens = append(p.bareInstrTokens, tok)
		return
	}
	if len(p.fieldStack) > 0 {
		top := p.fieldStack[len(p.fieldStack)-1]
		top.tokens = append(top.tokens, tok)
		return
	}
	s.writer.writeToken(tok)
}

func (s *wordXMLSanitizer) handleToken(tok xml.Token) {
	if s.skipDepth > 0 {
		switch tok.(type) {
		case xml.StartElement:
			s.skipDepth++
		case xml.EndElement:
			s.skipDepth--
		}
		return
	}

	switch t := tok.(type) {
	case xml.StartElement:
		s.handleStartElement(t)
	case xml.CharData:
		p := s.topPara()
		if p.inInstrText {
			if len(p.fieldStack) > 0 {
				p.fieldStack[len(p.fieldStack)-1].instr.Write(t)
			} else {
				p.bareInstr.Write(t)
				p.paraBareInstr.Write(t)
			}
		}
		s.emitToken(t)
	case xml.EndElement:
		s.handleEndElement(t)
	default:
		s.emitToken(tok)
	}
}

func (s *wordXMLSanitizer) handleStartElement(se xml.StartElement) {
	switch se.Name.Local {
	case wordAltChunkElement:
		s.skipDepth = 1
		s.rules = append(s.rules, ruleDOCXAltChunk)
		s.changed = true
		return
	case wordFldSimpleElem:
		if hasDDEInstrAttr(se, true) {
			s.skipDepth = 1
			s.rules = append(s.rules, ruleDOCXDDEField)
			s.changed = true
			return
		}
	case wordParagraphElem:
		// Flush any enclosing buffered run (e.g. a textbox inside <w:r>) before opening a nested <w:p>.
		outer := s.topPara()
		if outer.runBuffering {
			s.emitTokens(outer.runTokens)
			outer.runTokens = nil
			outer.runBuffering = false
		}
		s.pStack = append(s.pStack, &xmlParaState{})
		s.emitToken(se)
		return
	case wordRunElem:
		p := s.topPara()
		p.runDepth++
		if p.runDepth == 1 && !p.runBuffering && !p.bareInstrBuffering {
			p.runBuffering = true
			p.runTokens = []xml.Token{se}
			p.runHasFldBegin = false
			p.runWillCloseField = false
			p.runSawDDEInstr = false
			return
		}
	case wordFldCharElem:
		p := s.topPara()
		ftype := fldCharTypeValue(se, true)
		switch ftype {
		case fldCharBegin:
			if p.runBuffering {
				p.runHasFldBegin = true
			} else {
				p.fieldStack = append(p.fieldStack, &xmlFieldFrame{tokens: []xml.Token{se}})
				return
			}
		case fldCharSeparate:
			if len(p.fieldStack) > 0 {
				top := p.fieldStack[len(p.fieldStack)-1]
				if isDDEInstruction(top.instr.String()) {
					top.sawDDE = true
				}
				top.instr.Reset()
			}
		case fldCharEnd:
			if len(p.fieldStack) > 0 {
				if p.runBuffering {
					p.runWillCloseField = true
				} else {
					p.closeFieldOnFldEnd = true
				}
			}
		}
	case wordInstrTextElem:
		p := s.topPara()
		p.inInstrText = true
		p.bareInstr.Reset()
		if len(p.fieldStack) == 0 && !p.runBuffering && !p.bareInstrBuffering {
			p.bareInstrBuffering = true
			p.bareInstrTokens = []xml.Token{se}
			return
		}
	}

	s.emitToken(se)
}

func (s *wordXMLSanitizer) handleEndElement(ee xml.EndElement) {
	p := s.topPara()
	switch ee.Name.Local {
	case wordInstrTextElem:
		p.inInstrText = false
		if p.bareInstrBuffering {
			p.bareInstrTokens = append(p.bareInstrTokens, ee)
			p.bareInstrBuffering = false
			isDDE := isDDEInstruction(p.bareInstr.String()) || isDDEInstruction(p.paraBareInstr.String())
			p.bareInstr.Reset()
			if isDDE {
				p.bareInstrTokens = nil
				p.paraBareInstr.Reset()
				s.rules = append(s.rules, ruleDOCXDDEField)
				s.changed = true
				return
			}
			s.emitTokens(p.bareInstrTokens)
			p.bareInstrTokens = nil
			return
		}
		if p.runBuffering && len(p.fieldStack) == 0 {
			if isDDEInstruction(p.bareInstr.String()) || isDDEInstruction(p.paraBareInstr.String()) {
				p.runSawDDEInstr = true
			}
			p.bareInstr.Reset()
		}
	case wordFldCharElem:
		if p.closeFieldOnFldEnd {
			p.closeFieldOnFldEnd = false
			s.emitToken(ee)
			s.closeTopField(p)
			return
		}
	case wordRunElem:
		if p.runDepth > 0 {
			p.runDepth--
		}
		if p.runDepth == 0 && p.runBuffering {
			p.runTokens = append(p.runTokens, ee)
			tokens := p.runTokens
			hasBegin := p.runHasFldBegin
			willClose := p.runWillCloseField
			sawDDE := p.runSawDDEInstr
			p.runTokens = nil
			p.runBuffering = false
			p.runHasFldBegin = false
			p.runWillCloseField = false
			p.runSawDDEInstr = false

			if sawDDE {
				p.paraBareInstr.Reset()
				s.rules = append(s.rules, ruleDOCXDDEField)
				s.changed = true
				return
			}
			if hasBegin {
				p.fieldStack = append(p.fieldStack, &xmlFieldFrame{tokens: tokens})
				return
			}
			s.emitTokens(tokens)
			if willClose {
				s.closeTopField(p)
			}
			return
		}
	case wordParagraphElem:
		s.unwindAllFields(p)
		s.emitToken(ee)
		if len(s.pStack) > 1 {
			s.pStack = s.pStack[:len(s.pStack)-1]
		}
		return
	}

	s.emitToken(ee)
}

func (s *wordXMLSanitizer) closeTopField(p *xmlParaState) {
	if len(p.fieldStack) == 0 {
		return
	}
	frame := p.fieldStack[len(p.fieldStack)-1]
	p.fieldStack = p.fieldStack[:len(p.fieldStack)-1]

	if frame.sawDDE || isDDEInstruction(frame.instr.String()) {
		s.rules = append(s.rules, ruleDOCXDDEField)
		s.changed = true
		return
	}
	s.emitTokens(frame.tokens)
}

func (s *wordXMLSanitizer) unwindAllFields(p *xmlParaState) {
	for len(p.fieldStack) > 0 {
		s.closeTopField(p)
	}
}

type xmlNSFrame struct {
	prefixByURI map[string]string
	defaultURI  string
	hasDefault  bool
}

// xmlTokenWriter serializes xml.Token streams back to valid XML while preserving
// declared namespace prefixes (avoiding Go encoding/xml's _xmlns attribute bug).
type xmlTokenWriter struct {
	buf      bytes.Buffer
	scopes   []xmlNSFrame
	openTags []string
}

func (w *xmlTokenWriter) Bytes() []byte {
	return w.buf.Bytes()
}

func (w *xmlTokenWriter) writeToken(tok xml.Token) {
	switch t := tok.(type) {
	case xml.StartElement:
		w.writeStartElement(t)
	case xml.EndElement:
		if len(w.openTags) > 0 {
			qname := w.openTags[len(w.openTags)-1]
			w.openTags = w.openTags[:len(w.openTags)-1]
			w.buf.WriteString("</")
			w.buf.WriteString(qname)
			w.buf.WriteByte('>')
		}
		if len(w.scopes) > 0 {
			w.scopes = w.scopes[:len(w.scopes)-1]
		}
	case xml.CharData:
		_ = xml.EscapeText(&w.buf, t)
	case xml.Comment:
		w.buf.WriteString("<!--")
		w.buf.Write(t)
		w.buf.WriteString("-->")
	case xml.ProcInst:
		w.buf.WriteString("<?")
		w.buf.WriteString(t.Target)
		if len(t.Inst) > 0 {
			w.buf.WriteByte(' ')
			w.buf.Write(t.Inst)
		}
		w.buf.WriteString("?>")
	case xml.Directive:
		w.buf.WriteString("<!")
		w.buf.Write(t)
		w.buf.WriteString(">")
	}
}

func (w *xmlTokenWriter) writeStartElement(se xml.StartElement) {
	frame := xmlNSFrame{prefixByURI: make(map[string]string)}
	for _, attr := range se.Attr {
		if attr.Name.Space == xmlnsSpace {
			frame.prefixByURI[attr.Value] = attr.Name.Local
		} else if attr.Name.Space == "" && attr.Name.Local == xmlnsSpace {
			frame.hasDefault = true
			frame.defaultURI = attr.Value
		}
	}
	w.scopes = append(w.scopes, frame)

	qname := w.resolveElementQName(se.Name)
	w.openTags = append(w.openTags, qname)

	w.buf.WriteByte('<')
	w.buf.WriteString(qname)
	for _, attr := range se.Attr {
		w.buf.WriteByte(' ')
		w.buf.WriteString(w.resolveAttrQName(attr.Name))
		w.buf.WriteString(`="`)
		_ = xml.EscapeText(&w.buf, []byte(attr.Value))
		w.buf.WriteByte('"')
	}
	w.buf.WriteByte('>')
}

func (w *xmlTokenWriter) resolveElementQName(name xml.Name) string {
	if name.Space == "" {
		return name.Local
	}
	for i := len(w.scopes) - 1; i >= 0; i-- {
		sc := w.scopes[i]
		if sc.hasDefault && sc.defaultURI == name.Space {
			return name.Local
		}
		if prefix, ok := sc.prefixByURI[name.Space]; ok && prefix != "" {
			return prefix + ":" + name.Local
		}
	}
	return name.Local
}

func (w *xmlTokenWriter) resolveAttrQName(name xml.Name) string {
	if name.Space == xmlnsSpace {
		return "xmlns:" + name.Local
	}
	if name.Space == "" {
		return name.Local
	}
	if name.Space == xmlNamespaceURI {
		return "xml:" + name.Local
	}
	for i := len(w.scopes) - 1; i >= 0; i-- {
		if prefix, ok := w.scopes[i].prefixByURI[name.Space]; ok && prefix != "" {
			return prefix + ":" + name.Local
		}
	}
	return name.Local
}
