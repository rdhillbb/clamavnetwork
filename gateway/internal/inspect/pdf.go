package inspect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	pdfmodel "github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"gateway/internal/model"
)

const (
	rulePDFOpenError     = "pdf.open_error"
	rulePDFEncrypted     = "pdf.encrypted"
	rulePDFMalformed     = "pdf.malformed"
	rulePDFJS            = "pdf.js"
	rulePDFOpenAction    = "pdf.openaction"
	rulePDFAA            = "pdf.aa"
	rulePDFLaunch        = "pdf.launch"
	rulePDFEmbeddedFiles = "pdf.embedded_files"
	rulePDFXFA           = "pdf.xfa"

	maxPDFWalkDepth = 256
	pdfKidsKey      = "Kids"
	pdfOutlinesKey  = "Outlines"
)

var (
	disablePDFCPUConfigOnce sync.Once

	activePDFNameRules = map[string]string{
		"JS":            rulePDFJS,
		"JavaScript":    rulePDFJS,
		"OpenAction":    rulePDFOpenAction,
		"AA":            rulePDFAA,
		"Launch":        rulePDFLaunch,
		"EmbeddedFiles": rulePDFEmbeddedFiles,
		"XFA":           rulePDFXFA,
	}

	encryptionErrorSubstrings = []string{
		"unsupported encryption",
		"corrupted permissions",
		"please provide the correct password",
		"please provide owner password",
		"please provide the owner password",
		"permission bits setting",
	}
)

// InspectPDF inspects a PDF document using pure-Go pdfcpu, decoding /ObjStm object
// streams and hex-escaped PDF names (#XX), and fails closed on active content
// (ReasonActiveContent), encrypted PDFs (ReasonEncrypted), or corrupt PDFs (ReasonActiveContent).
func InspectPDF(path string) (InspectFinding, error) {
	disablePDFCPUConfig()

	f, err := os.Open(path)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    rulePDFOpenError,
			Detail:  err.Error(),
		}, fmt.Errorf("open pdf %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	conf := pdfmodel.NewDefaultConfiguration()
	conf.ValidationMode = pdfmodel.ValidationRelaxed

	ctx, err := api.ReadContext(f, conf)
	if err != nil {
		if isPDFEncryptionError(err) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonEncrypted,
				Rule:    rulePDFEncrypted,
				Detail:  fmt.Sprintf("encrypted PDF refused: %v", err),
			}, nil
		}
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("invalid or corrupt PDF: %v", err),
		}, nil
	}

	if ctx.Encrypt != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonEncrypted,
			Rule:    rulePDFEncrypted,
			Detail:  "encrypted PDF trailer /Encrypt entry is not permitted",
		}, nil
	}

	// Walk all parsed objects (including /ObjStm contents) before ValidateContext so active-content
	// vectors report their specific rule even when accompanied by spec-version quirks.
	if finding := inspectPDFXRefTable(ctx); finding.Blocked {
		return finding, nil
	}

	if err := api.ValidateContext(ctx); err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("PDF validation failed: %v", err),
		}, nil
	}

	return InspectFinding{}, nil
}

func disablePDFCPUConfig() {
	// Disable pdfcpu's user config directory so library calls never write to ~/.config/pdfcpu or exit on unwritable $HOME.
	disablePDFCPUConfigOnce.Do(api.DisableConfigDir)
}

func isPDFEncryptionError(err error) bool {
	if errors.Is(err, pdfcpu.ErrWrongPassword) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, sub := range encryptionErrorSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func inspectPDFXRefTable(ctx *pdfmodel.Context) InspectFinding {
	objNums := make([]int, 0, len(ctx.Table))
	for objNr := range ctx.Table {
		objNums = append(objNums, objNr)
	}
	sort.Ints(objNums)

	visited := make(map[int]bool, len(objNums))
	for _, objNr := range objNums {
		if visited[objNr] {
			continue
		}
		entry := ctx.Table[objNr]
		if entry == nil || entry.Free {
			continue
		}
		visited[objNr] = true
		if finding := inspectPDFObject(ctx, entry.Object, objNr, visited, 0); finding.Blocked {
			return finding
		}
	}

	if ctx.AdditionalStreams != nil {
		if finding := inspectPDFObject(ctx, *ctx.AdditionalStreams, 0, visited, 0); finding.Blocked {
			return finding
		}
	}

	return InspectFinding{}
}

func inspectPDFObject(ctx *pdfmodel.Context, obj types.Object, objNr int, visited map[int]bool, depth int) InspectFinding {
	if obj == nil {
		return InspectFinding{}
	}
	if depth > maxPDFWalkDepth {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("PDF object nesting exceeds depth limit %d at object %d", maxPDFWalkDepth, objNr),
		}
	}

	switch v := obj.(type) {
	case types.Name:
		if rule, ok := activePDFNameRules[string(v)]; ok {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    rule,
				Detail:  fmt.Sprintf("active PDF name /%s detected in object %d", string(v), objNr),
			}
		}
	case types.Dict:
		return inspectPDFDict(ctx, v, objNr, visited, depth)
	case types.StreamDict:
		return inspectPDFDict(ctx, v.Dict, objNr, visited, depth+1)
	case types.ObjectStreamDict:
		if finding := inspectPDFDict(ctx, v.Dict, objNr, visited, depth+1); finding.Blocked {
			return finding
		}
		return inspectPDFArray(ctx, v.ObjArray, objNr, visited, depth+1)
	case types.XRefStreamDict:
		return inspectPDFDict(ctx, v.Dict, objNr, visited, depth+1)
	case types.Array:
		return inspectPDFArray(ctx, v, objNr, visited, depth)
	case types.LazyObjectStreamObject:
		return inspectLazyPDFObject(ctx, &v, objNr, visited, depth)
	case *types.LazyObjectStreamObject:
		return inspectLazyPDFObject(ctx, v, objNr, visited, depth)
	case types.IndirectRef:
		return inspectPDFIndirectRef(ctx, v, visited, depth)
	}

	return InspectFinding{}
}

func inspectLazyPDFObject(ctx *pdfmodel.Context, lazy *types.LazyObjectStreamObject, objNr int, visited map[int]bool, depth int) InspectFinding {
	if lazy == nil {
		return InspectFinding{}
	}
	decoded, err := lazy.DecodedObject(context.Background())
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("failed to decode compressed object in stream %d: %v", objNr, err),
		}
	}
	return inspectPDFObject(ctx, decoded, objNr, visited, depth+1)
}

func inspectPDFDict(ctx *pdfmodel.Context, d types.Dict, objNr int, visited map[int]bool, depth int) InspectFinding {
	if outline, ok := d[pdfOutlinesKey]; ok {
		if err := checkPDFOutlineTree(ctx, outline, make(map[types.IndirectRef]bool), 0); err != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    rulePDFMalformed,
				Detail:  fmt.Sprintf("invalid PDF outline tree at object %d: %v", objNr, err),
			}
		}
	}
	// pdfcpu's page/name/number-tree validators recurse through Kids without a
	// cycle guard. Parent back-references are valid and must not participate.
	if _, ok := d[pdfKidsKey]; ok {
		if err := checkPDFKidsTree(ctx, d, make(map[types.IndirectRef]bool), 0); err != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    rulePDFMalformed,
				Detail:  fmt.Sprintf("invalid PDF Kids tree at object %d: %v", objNr, err),
			}
		}
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if rule, ok := activePDFNameRules[k]; ok {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    rule,
				Detail:  fmt.Sprintf("active PDF dictionary key /%s detected in object %d", k, objNr),
			}
		}
		if finding := inspectPDFObject(ctx, d[k], objNr, visited, depth+1); finding.Blocked {
			return finding
		}
	}

	return InspectFinding{}
}

func checkPDFKidsTree(ctx *pdfmodel.Context, obj types.Object, seen map[types.IndirectRef]bool, depth int) error {
	if depth > maxPDFWalkDepth {
		return fmt.Errorf("tree exceeds depth limit %d", maxPDFWalkDepth)
	}
	if ref, ok := obj.(types.IndirectRef); ok {
		if seen[ref] {
			return fmt.Errorf("repeated child reference %s", ref.PDFString())
		}
		seen[ref] = true
	}
	d, err := ctx.DereferenceDict(obj)
	if err != nil {
		return fmt.Errorf("dereference child: %w", err)
	}
	if d == nil {
		return nil
	}
	kids, err := ctx.DereferenceArray(d[pdfKidsKey])
	if err != nil {
		return fmt.Errorf("dereference Kids: %w", err)
	}
	for _, child := range kids {
		if err := checkPDFKidsTree(ctx, child, seen, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// pdfcpu checks sibling loops but starts a fresh visited set for each First
// child list. Track the whole outline tree, excluding Parent/Prev/Last links.
func checkPDFOutlineTree(ctx *pdfmodel.Context, obj types.Object, seen map[types.IndirectRef]bool, depth int) error {
	if depth > maxPDFWalkDepth {
		return fmt.Errorf("outline exceeds depth limit %d", maxPDFWalkDepth)
	}
	for obj != nil {
		if ref, ok := obj.(types.IndirectRef); ok {
			if seen[ref] {
				return fmt.Errorf("repeated outline reference %s", ref.PDFString())
			}
			seen[ref] = true
		}
		d, err := ctx.DereferenceDict(obj)
		if err != nil {
			return fmt.Errorf("dereference outline: %w", err)
		}
		if d == nil {
			return nil
		}
		if child, ok := d["First"]; ok {
			if err := checkPDFOutlineTree(ctx, child, seen, depth+1); err != nil {
				return err
			}
		}
		obj = d["Next"]
	}
	return nil
}

func inspectPDFArray(ctx *pdfmodel.Context, arr types.Array, objNr int, visited map[int]bool, depth int) InspectFinding {
	for _, elem := range arr {
		if finding := inspectPDFObject(ctx, elem, objNr, visited, depth+1); finding.Blocked {
			return finding
		}
	}
	return InspectFinding{}
}

func inspectPDFIndirectRef(ctx *pdfmodel.Context, ir types.IndirectRef, visited map[int]bool, depth int) InspectFinding {
	refNr := ir.ObjectNumber.Value()
	if visited[refNr] {
		return InspectFinding{}
	}
	visited[refNr] = true

	deref, err := ctx.XRefTable.Dereference(ir)
	if err != nil {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    rulePDFMalformed,
			Detail:  fmt.Sprintf("failed to dereference PDF object %d: %v", refNr, err),
		}
	}
	return inspectPDFObject(ctx, deref, refNr, visited, depth+1)
}
