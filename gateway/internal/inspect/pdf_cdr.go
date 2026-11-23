package inspect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	pdfmodel "github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"gateway/internal/model"
)

const (
	// maxPDFRebuildOutputBytes caps input and rebuilt PDF bytes at 100 MiB.
	maxPDFRebuildOutputBytes int64 = 100 << 20

	rulePDFStatError         = "pdf.stat_error"
	rulePDFRebuildSizeLimit  = "pdf.rebuild_size_limit"
	rulePDFPostRebuildVerify = "pdf.post_rebuild_verify_failed"

	pdfNamesKey           = "Names"
	pdfTypeKey            = "Type"
	pdfActionType         = "Action"
	pdfActionShortType    = "A"
	pdfActionSubKey       = "S"
	pdfJSKey              = "JS"
	pdfLaunchKey          = "Launch"
	pdfJavaScriptKey      = "JavaScript"
	pdfEmbeddedFilesKey   = "EmbeddedFiles"
	pdfRebuildTempPattern = "scangate-pdf-cdr-*.pdf"
)

var errPDFRebuildOversize = errors.New("rebuilt pdf exceeds size limit")

type boundedBytesWriter struct {
	buf bytes.Buffer
	max int64
}

func (w *boundedBytesWriter) Write(p []byte) (int, error) {
	if int64(w.buf.Len())+int64(len(p)) > w.max {
		return 0, errPDFRebuildOversize
	}
	return w.buf.Write(p)
}

// RebuildPDF strips active PDF vectors (/JS, /JavaScript, /OpenAction, /AA, /Launch,
// /EmbeddedFiles, and /XFA, including objects inside compressed /ObjStm streams and
// hex-escaped names) using pure-Go pdfcpu, re-serializes clean PDFs via api.WriteContext,
// enforces size bounds, and verifies the output fail-closed via InspectPDF.
func RebuildPDF(filePath string) (CDRResult, InspectFinding, error) {
	disablePDFCPUConfig()

	f, finding, err := openPDFForRebuild(filePath)
	if err != nil {
		return CDRResult{}, finding, err
	}
	if finding.Blocked {
		return CDRResult{}, finding, nil
	}
	defer func() { _ = f.Close() }()

	conf := pdfmodel.NewDefaultConfiguration()
	conf.ValidationMode = pdfmodel.ValidationRelaxed

	ctx, err := api.ReadContext(f, conf)
	if err != nil {
		if isPDFEncryptionError(err) {
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    rulePDFEncrypted,
				Detail:  fmt.Sprintf("encrypted PDF refused: %v", err),
			}, nil
		}
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("invalid or corrupt PDF: %v", err),
		}, nil
	}

	if ctx.Encrypt != nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonEncrypted,
			Rule:    rulePDFEncrypted,
			Detail:  "encrypted PDF trailer /Encrypt entry is not permitted",
		}, nil
	}

	if ctx.Root == nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  "invalid PDF: missing catalog /Root",
		}, nil
	}

	if err := decodeLazyPDFObjects(ctx); err != nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("failed to decode compressed PDF objects: %v", err),
		}, nil
	}

	if err := checkPDFTreeCycles(ctx); err != nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("cyclic or overly deep PDF tree: %v", err),
		}, nil
	}

	s := newPDFSanitizer(ctx)
	if err := s.sanitizeContext(); err != nil {
		return CDRResult{}, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("failed to sanitize PDF objects: %v", err),
		}, nil
	}

	var outBytes []byte
	if !s.stripped {
		outBytes, finding, err = readBoundedOriginalPDF(f, filePath)
		if err != nil || finding.Blocked {
			return CDRResult{}, finding, err
		}
	} else {
		var w boundedBytesWriter
		w.max = maxPDFRebuildOutputBytes
		if err := api.WriteContext(ctx, &w); err != nil {
			if errors.Is(err, errPDFRebuildOversize) {
				return CDRResult{}, InspectFinding{
					Blocked: true,
					Reason:  model.ReasonOversize,
					Rule:    rulePDFRebuildSizeLimit,
					Detail:  fmt.Sprintf("rebuilt pdf size exceeds %d byte cap", maxPDFRebuildOutputBytes),
				}, nil
			}
			return CDRResult{}, InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    rulePDFMalformed,
				Detail:  fmt.Sprintf("serialize rebuilt PDF: %v", err),
			}, nil
		}
		outBytes = w.buf.Bytes()
	}

	if verifyFinding := verifyRebuiltPDFBytes(outBytes); verifyFinding.Blocked {
		return CDRResult{}, verifyFinding, nil
	}

	sum := sha256.Sum256(outBytes)
	return CDRResult{
		Bytes:         outBytes,
		SHA256:        hex.EncodeToString(sum[:]),
		Stripped:      s.stripped,
		StrippedRules: sortedRuleKeys(s.rules),
	}, InspectFinding{}, nil
}

func openPDFForRebuild(filePath string) (*os.File, InspectFinding, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    rulePDFOpenError,
			Detail:  err.Error(),
		}, fmt.Errorf("open pdf %q: %w", filePath, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    rulePDFStatError,
			Detail:  err.Error(),
		}, fmt.Errorf("stat pdf %q: %w", filePath, err)
	}

	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("pdf path %q is not a regular file", filePath),
		}, nil
	}

	if info.Size() > maxPDFRebuildOutputBytes {
		_ = f.Close()
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    rulePDFRebuildSizeLimit,
			Detail:  fmt.Sprintf("pdf file size %d exceeds %d byte limit", info.Size(), maxPDFRebuildOutputBytes),
		}, nil
	}

	return f, InspectFinding{}, nil
}

func readBoundedOriginalPDF(f *os.File, filePath string) ([]byte, InspectFinding, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    rulePDFOpenError,
			Detail:  err.Error(),
		}, fmt.Errorf("rewind pdf %q: %w", filePath, err)
	}

	buf, err := io.ReadAll(io.LimitReader(f, maxPDFRebuildOutputBytes+1))
	if err != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("read clean pdf %q: %v", filePath, err),
		}, fmt.Errorf("read clean pdf %q: %w", filePath, err)
	}
	if int64(len(buf)) > maxPDFRebuildOutputBytes {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    rulePDFRebuildSizeLimit,
			Detail:  fmt.Sprintf("pdf file size exceeds %d byte limit", maxPDFRebuildOutputBytes),
		}, nil
	}
	return buf, InspectFinding{}, nil
}

func decodeLazyPDFObjects(ctx *pdfmodel.Context) error {
	for _, objNr := range sortedPDFTableKeys(ctx) {
		entry := ctx.Table[objNr]
		if entry == nil || entry.Free {
			continue
		}
		var lazy *types.LazyObjectStreamObject
		switch v := entry.Object.(type) {
		case types.LazyObjectStreamObject:
			lazy = &v
		case *types.LazyObjectStreamObject:
			lazy = v
		}
		if lazy == nil {
			continue
		}
		decoded, err := lazy.DecodedObject(context.Background())
		if err != nil {
			return fmt.Errorf("decode compressed object %d: %w", objNr, err)
		}
		pdfmodel.ProcessRefCounts(ctx.XRefTable, decoded)
		entry.Object = decoded
	}
	return nil
}

func checkPDFTreeCycles(ctx *pdfmodel.Context) error {
	for _, objNr := range sortedPDFTableKeys(ctx) {
		entry := ctx.Table[objNr]
		if entry == nil || entry.Free {
			continue
		}
		d, ok := entry.Object.(types.Dict)
		if !ok {
			continue
		}
		if outline, ok := d[pdfOutlinesKey]; ok {
			if err := checkPDFOutlineTree(ctx, outline, make(map[types.IndirectRef]bool), 0); err != nil {
				return fmt.Errorf("object %d outlines: %w", objNr, err)
			}
		}
		if _, ok := d[pdfKidsKey]; ok {
			if err := checkPDFKidsTree(ctx, d, make(map[types.IndirectRef]bool), 0); err != nil {
				return fmt.Errorf("object %d kids: %w", objNr, err)
			}
		}
	}
	return nil
}

func sortedPDFTableKeys(ctx *pdfmodel.Context) []int {
	keys := make([]int, 0, len(ctx.Table))
	for objNr := range ctx.Table {
		keys = append(keys, objNr)
	}
	sort.Ints(keys)
	return keys
}

type pdfSanitizer struct {
	ctx           *pdfmodel.Context
	activeTargets map[int]string
	rules         map[string]struct{}
	stripped      bool
	visiting      map[int]bool
}

func newPDFSanitizer(ctx *pdfmodel.Context) *pdfSanitizer {
	return &pdfSanitizer{
		ctx:           ctx,
		activeTargets: make(map[int]string),
		rules:         make(map[string]struct{}),
		visiting:      make(map[int]bool),
	}
}

func (s *pdfSanitizer) recordRule(rule string) {
	s.stripped = true
	if rule != "" {
		s.rules[rule] = struct{}{}
	}
}

func (s *pdfSanitizer) sanitizeContext() error {
	objNums := sortedPDFTableKeys(s.ctx)

	// Identify active action dictionaries and bare active names before mutating
	// any dictionary in place so parent references (/A, /Next) always drop cleanly.
	for _, objNr := range objNums {
		entry := s.ctx.Table[objNr]
		if entry == nil || entry.Free {
			continue
		}
		if rule, active := classifyActiveTargetObject(entry.Object); active {
			s.activeTargets[objNr] = rule
		}
	}

	for _, objNr := range objNums {
		entry := s.ctx.Table[objNr]
		if entry == nil || entry.Free {
			continue
		}
		cleaned, _, err := s.sanitizeValue(entry.Object, 0)
		if err != nil {
			return fmt.Errorf("object %d: %w", objNr, err)
		}
		entry.Object = cleaned
	}

	if s.ctx.AdditionalStreams != nil {
		cleaned, changed, err := s.sanitizeArray(*s.ctx.AdditionalStreams, 0)
		if err != nil {
			return fmt.Errorf("additional streams: %w", err)
		}
		if changed {
			if len(cleaned) == 0 {
				s.ctx.AdditionalStreams = nil
			} else {
				arr := cleaned
				s.ctx.AdditionalStreams = &arr
			}
		}
	}

	if s.stripped {
		s.pruneEmptyCatalogNames()
		delete(s.ctx.Names, pdfJavaScriptKey)
		delete(s.ctx.Names, pdfEmbeddedFilesKey)
	}

	return nil
}

func (s *pdfSanitizer) pruneEmptyCatalogNames() {
	catalog, err := s.ctx.Catalog()
	if err != nil || catalog == nil {
		return
	}
	namesObj, found := catalog[pdfNamesKey]
	if !found {
		return
	}
	namesDict, err := s.ctx.DereferenceDict(namesObj)
	if err == nil && namesDict != nil && len(namesDict) == 0 {
		delete(catalog, pdfNamesKey)
	}
}

func classifyActiveTargetObject(obj types.Object) (string, bool) {
	switch v := obj.(type) {
	case types.Name:
		rule, ok := activePDFNameRules[string(v)]
		return rule, ok
	case types.Dict:
		return isActiveActionDict(v)
	}
	return "", false
}

func isActiveActionDict(d types.Dict) (string, bool) {
	if typ, ok := d[pdfTypeKey].(types.Name); ok && typ != pdfActionType && typ != pdfActionShortType {
		return "", false
	}
	if sub, ok := d[pdfActionSubKey].(types.Name); ok {
		if rule, active := activePDFNameRules[string(sub)]; active {
			return rule, true
		}
	}
	if _, ok := d[pdfJSKey]; ok {
		return rulePDFJS, true
	}
	if _, ok := d[pdfLaunchKey]; ok {
		return rulePDFLaunch, true
	}
	return "", false
}

func (s *pdfSanitizer) isActiveReferenceOrInline(obj types.Object) (string, bool) {
	switch v := obj.(type) {
	case types.Name:
		rule, ok := activePDFNameRules[string(v)]
		return rule, ok
	case types.Dict:
		return isActiveActionDict(v)
	case types.IndirectRef:
		rule, ok := s.activeTargets[v.ObjectNumber.Value()]
		return rule, ok
	}
	return "", false
}

func (s *pdfSanitizer) sanitizeValue(obj types.Object, depth int) (types.Object, bool, error) {
	if obj == nil {
		return nil, false, nil
	}
	if depth > maxPDFWalkDepth {
		return nil, false, fmt.Errorf("object nesting exceeds depth limit %d", maxPDFWalkDepth)
	}

	switch v := obj.(type) {
	case types.Name:
		if rule, ok := activePDFNameRules[string(v)]; ok {
			s.recordRule(rule)
			return nil, true, nil
		}
	case types.Dict:
		changed, err := s.sanitizeDict(v, depth)
		return v, changed, err
	case types.StreamDict:
		changed, err := s.sanitizeDict(v.Dict, depth+1)
		return v, changed, err
	case types.ObjectStreamDict:
		dictChanged, err := s.sanitizeDict(v.Dict, depth+1)
		if err != nil {
			return v, false, err
		}
		arr, arrChanged, err := s.sanitizeArray(v.ObjArray, depth+1)
		if err != nil {
			return v, false, err
		}
		v.ObjArray = arr
		return v, dictChanged || arrChanged, nil
	case types.XRefStreamDict:
		changed, err := s.sanitizeDict(v.Dict, depth+1)
		return v, changed, err
	case types.Array:
		return s.sanitizeArray(v, depth)
	case types.IndirectRef:
		refNr := v.ObjectNumber.Value()
		if s.visiting[refNr] {
			return v, false, nil
		}
		entry, ok := s.ctx.Table[refNr]
		if !ok || entry == nil || entry.Free {
			return v, false, nil
		}
		s.visiting[refNr] = true
		defer delete(s.visiting, refNr)

		cleaned, changed, err := s.sanitizeValue(entry.Object, depth+1)
		if err != nil {
			return v, false, err
		}
		if changed {
			entry.Object = cleaned
		}
		return v, false, nil
	}

	return obj, false, nil
}

func (s *pdfSanitizer) sanitizeDict(d types.Dict, depth int) (bool, error) {
	if depth > maxPDFWalkDepth {
		return false, fmt.Errorf("dictionary nesting exceeds depth limit %d", maxPDFWalkDepth)
	}
	if d == nil {
		return false, nil
	}

	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	changed := false
	for _, k := range keys {
		if rule, active := activePDFNameRules[k]; active {
			delete(d, k)
			s.recordRule(rule)
			changed = true
			continue
		}

		val := d[k]
		if rule, active := s.isActiveReferenceOrInline(val); active {
			delete(d, k)
			s.recordRule(rule)
			changed = true
			continue
		}

		cleaned, valChanged, err := s.sanitizeValue(val, depth+1)
		if err != nil {
			return false, err
		}
		if valChanged {
			changed = true
			if cleaned == nil {
				delete(d, k)
			} else if arr, ok := cleaned.(types.Array); ok && len(arr) == 0 {
				delete(d, k)
			} else {
				d[k] = cleaned
			}
		}
	}

	return changed, nil
}

func (s *pdfSanitizer) sanitizeArray(arr types.Array, depth int) (types.Array, bool, error) {
	if depth > maxPDFWalkDepth {
		return nil, false, fmt.Errorf("array nesting exceeds depth limit %d", maxPDFWalkDepth)
	}
	if len(arr) == 0 {
		return arr, false, nil
	}

	out := make(types.Array, 0, len(arr))
	changed := false
	for _, elem := range arr {
		if rule, active := s.isActiveReferenceOrInline(elem); active {
			s.recordRule(rule)
			changed = true
			continue
		}

		cleaned, elemChanged, err := s.sanitizeValue(elem, depth+1)
		if err != nil {
			return nil, false, err
		}
		if elemChanged {
			changed = true
		}
		if cleaned == nil && elemChanged {
			continue
		}
		out = append(out, cleaned)
	}

	if !changed {
		return arr, false, nil
	}
	return out, true, nil
}

func verifyRebuiltPDFBytes(data []byte) InspectFinding {
	tmp, err := os.CreateTemp("", pdfRebuildTempPattern)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFPostRebuildVerify,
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
			Rule:    rulePDFPostRebuildVerify,
			Detail:  fmt.Sprintf("write post-rebuild verification file: %v", err),
		}
	}
	if err := tmp.Close(); err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFPostRebuildVerify,
			Detail:  fmt.Sprintf("close post-rebuild verification file: %v", err),
		}
	}

	postFinding, postErr := InspectPDF(tmpPath)
	if postErr != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFPostRebuildVerify,
			Detail:  fmt.Sprintf("post-rebuild inspection error: %v", postErr),
		}
	}
	if postFinding.Blocked {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    rulePDFPostRebuildVerify,
			Detail:  fmt.Sprintf("post-rebuild inspection blocked (%s/%s): %s", postFinding.Reason, postFinding.Rule, postFinding.Detail),
		}
	}
	return InspectFinding{}
}
