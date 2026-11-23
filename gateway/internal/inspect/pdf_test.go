package inspect

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	pdfmodel "github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"gateway/internal/model"
)

func buildPDFWithObjects(version string, objects []string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%%PDF-%s\n", version)

	offsets := make([]int, len(objects))
	for i, objBody := range objects {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, objBody)
	}

	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return buf.Bytes()
}

func cleanPDFBytes() []byte {
	return buildPDFWithObjects("1.4", []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
	})
}

func writePDFFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write pdf fixture %s: %v", p, err)
	}
	return p
}

func buildObjStmPDF(t *testing.T, objects []string) []byte {
	t.Helper()

	var prolog, body bytes.Buffer
	for i, objBody := range objects {
		if i > 0 {
			prolog.WriteByte(' ')
		}
		fmt.Fprintf(&prolog, "%d %d", i+1, body.Len())
		body.WriteString(objBody)
		body.WriteByte('\n')
	}

	var plain bytes.Buffer
	plain.Write(prolog.Bytes())
	plain.WriteByte(' ')
	firstOffset := plain.Len()
	plain.Write(body.Bytes())

	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	if _, err := zw.Write(plain.Bytes()); err != nil {
		t.Fatalf("zlib write objstm: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close objstm: %v", err)
	}

	objStmNr := len(objects) + 1
	xrefNr := len(objects) + 2
	totalSize := len(objects) + 3

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.5\n%\xE2\xE3\xCF\xD3\n")

	objStmOffset := pdf.Len()
	fmt.Fprintf(&pdf, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Length %d /Filter /FlateDecode >>\nstream\n",
		objStmNr, len(objects), firstOffset, compressed.Len())
	pdf.Write(compressed.Bytes())
	pdf.WriteString("\nendstream\nendobj\n")

	xrefOffset := pdf.Len()
	var xrefData bytes.Buffer
	writeXRefEntry := func(entryType byte, f2 uint32, f3 uint16) {
		var row [7]byte
		row[0] = entryType
		binary.BigEndian.PutUint32(row[1:5], f2)
		binary.BigEndian.PutUint16(row[5:7], f3)
		xrefData.Write(row[:])
	}
	writeXRefEntry(0, 0, 65535)
	for i := range objects {
		writeXRefEntry(2, uint32(objStmNr), uint16(i))
	}
	writeXRefEntry(1, uint32(objStmOffset), 0)
	writeXRefEntry(1, uint32(xrefOffset), 0)

	fmt.Fprintf(&pdf, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 2] /Length %d >>\nstream\n",
		xrefNr, totalSize, xrefData.Len())
	pdf.Write(xrefData.Bytes())
	pdf.WriteString("\nendstream\nendobj\nstartxref\n")
	fmt.Fprintf(&pdf, "%d\n%%%%EOF\n", xrefOffset)
	return pdf.Bytes()
}

func encryptPDFBytes(t *testing.T, rawPDF []byte, userPW, ownerPW string) []byte {
	t.Helper()
	disablePDFCPUConfigOnce.Do(api.DisableConfigDir)

	conf := pdfmodel.NewAESConfiguration(userPW, ownerPW, 256)
	var out bytes.Buffer
	if err := api.Encrypt(bytes.NewReader(rawPDF), &out, conf); err != nil {
		t.Fatalf("encrypt pdf fixture: %v", err)
	}
	return out.Bytes()
}

func TestPDFActiveContentVectors(t *testing.T) {
	cases := []struct {
		name        string
		data        []byte
		wantBlocked bool
		wantReason  model.Reason
		wantRule    string
	}{
		{
			name:        "clean_minimal_pdf",
			data:        cleanPDFBytes(),
			wantBlocked: false,
			wantReason:  model.ReasonNone,
			wantRule:    "",
		},
		{
			name: "js_action_key",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
				"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
				"<< /JS (app.alert('xss')) >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFJS,
		},
		{
			name: "javascript_name_tree_and_subtype",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R /Names 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /JavaScript << /Names [(init) 5 0 R] >> >>",
				"<< /S /JavaScript /JS (app.alert(1)) >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFJS,
		},
		{
			name: "javascript_key_without_js",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R /Names << /JavaScript << /Names [] >> >> >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFJS,
		},
		{
			name: "javascript_name_without_js_key",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /S /JavaScript >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFJS,
		},
		{
			name: "openaction_goto_destination",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFOpenAction,
		},
		{
			name: "additional_actions_aa",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /AA << /O 4 0 R >> >>",
				"<< /S /URI /URI (https://example.com) >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFAA,
		},
		{
			name: "launch_action",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
				"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
				"<< /S /Launch /F (cmd.exe) >>",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFLaunch,
		},
		{
			name: "embedded_files_name_tree",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R /Names 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /EmbeddedFiles << /Names [(payload.txt) 5 0 R] >> >>",
				"<< /Type /Filespec /F (payload.txt) /EF << /F 6 0 R >> >>",
				"<< /Type /EmbeddedFile /Length 5 >>\nstream\nhello\nendstream",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFEmbeddedFiles,
		},
		{
			name: "xfa_acroform",
			data: buildPDFWithObjects("1.5", []string{
				"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /Fields [] /XFA 5 0 R >>",
				"<< /Length 13 >>\nstream\n<xdp:xdp/>\nendstream",
			}),
			wantBlocked: true,
			wantReason:  model.ReasonActiveContent,
			wantRule:    rulePDFXFA,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writePDFFixture(t, tc.name+".pdf", tc.data)
			finding, err := InspectPDF(path)
			if err != nil {
				t.Fatalf("InspectPDF(%s) unexpected error: %v", tc.name, err)
			}
			if finding.Blocked != tc.wantBlocked {
				t.Fatalf("InspectPDF(%s) Blocked=%v, want %v (reason=%q rule=%q detail=%q)",
					tc.name, finding.Blocked, tc.wantBlocked, finding.Reason, finding.Rule, finding.Detail)
			}
			if finding.Reason != tc.wantReason {
				t.Fatalf("InspectPDF(%s) Reason=%q, want %q (rule=%q detail=%q)",
					tc.name, finding.Reason, tc.wantReason, finding.Rule, finding.Detail)
			}
			if finding.Rule != tc.wantRule {
				t.Fatalf("InspectPDF(%s) Rule=%q, want %q (detail=%q)",
					tc.name, finding.Rule, tc.wantRule, finding.Detail)
			}
			if tc.wantBlocked && finding.Detail == "" {
				t.Fatalf("InspectPDF(%s) expected non-empty Detail when blocked", tc.name)
			}
		})
	}
}

func TestPDFObjStmAndHexEscapedNames(t *testing.T) {
	t.Run("compressed_objstm_clean", func(t *testing.T) {
		compressed := buildObjStmPDF(t, []string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		})
		if !bytes.Contains(compressed, []byte("/ObjStm")) {
			t.Fatalf("expected compressed PDF fixture to contain /ObjStm")
		}
		finding, err := InspectPDF(writePDFFixture(t, "objstm-clean.pdf", compressed))
		if err != nil {
			t.Fatalf("InspectPDF(objstm-clean) unexpected error: %v", err)
		}
		if finding.Blocked {
			t.Fatalf("InspectPDF(objstm-clean) = %+v, want clean Blocked=false", finding)
		}
	})

	t.Run("compressed_objstm_with_js", func(t *testing.T) {
		compressed := buildObjStmPDF(t, []string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
			"<< /S /JavaScript /JS (app.alert('compressed')) >>",
		})
		if !bytes.Contains(compressed, []byte("/ObjStm")) {
			t.Fatalf("expected compressed PDF fixture to contain /ObjStm")
		}
		if bytes.Contains(compressed, []byte("/JS")) || bytes.Contains(compressed, []byte("/JavaScript")) {
			t.Fatalf("expected /JS and /JavaScript to be hidden inside compressed /ObjStm, not plaintext")
		}

		finding, err := InspectPDF(writePDFFixture(t, "objstm-js.pdf", compressed))
		if err != nil {
			t.Fatalf("InspectPDF(objstm-js) unexpected error: %v", err)
		}
		if !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFJS {
			t.Fatalf("InspectPDF(objstm-js) = %+v, want Blocked=true Reason=%q Rule=%q",
				finding, model.ReasonActiveContent, rulePDFJS)
		}
	})

	t.Run("compressed_objstm_with_openaction", func(t *testing.T) {
		compressed := buildObjStmPDF(t, []string{
			"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		})
		if !bytes.Contains(compressed, []byte("/ObjStm")) {
			t.Fatalf("expected compressed PDF fixture to contain /ObjStm")
		}
		if bytes.Contains(compressed, []byte("/OpenAction")) {
			t.Fatalf("expected /OpenAction to be hidden inside compressed /ObjStm, not plaintext")
		}

		finding, err := InspectPDF(writePDFFixture(t, "objstm-openaction.pdf", compressed))
		if err != nil {
			t.Fatalf("InspectPDF(objstm-openaction) unexpected error: %v", err)
		}
		if !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFOpenAction {
			t.Fatalf("InspectPDF(objstm-openaction) = %+v, want Blocked=true Reason=%q Rule=%q",
				finding, model.ReasonActiveContent, rulePDFOpenAction)
		}
	})

	t.Run("hex_escaped_js_name", func(t *testing.T) {
		raw := buildPDFWithObjects("1.4", []string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
			"<< /#4a#53 (app.alert('hex')) >>",
		})
		if !bytes.Contains(raw, []byte("/#4a#53")) || bytes.Contains(raw, []byte("/JS")) {
			t.Fatalf("expected hex-escaped /#4a#53 without literal /JS")
		}

		finding, err := InspectPDF(writePDFFixture(t, "hex-js.pdf", raw))
		if err != nil {
			t.Fatalf("InspectPDF(hex-js) unexpected error: %v", err)
		}
		if !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFJS {
			t.Fatalf("InspectPDF(hex-js) = %+v, want Blocked=true Reason=%q Rule=%q",
				finding, model.ReasonActiveContent, rulePDFJS)
		}
	})

	t.Run("hex_escaped_openaction_name", func(t *testing.T) {
		raw := buildPDFWithObjects("1.4", []string{
			"<< /Type /Catalog /Pages 2 0 R /#4f#70#65#6e#41#63#74#69#6f#6e [3 0 R /Fit] >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		})
		if !bytes.Contains(raw, []byte("/#4f#70#65#6e#41#63#74#69#6f#6e")) || bytes.Contains(raw, []byte("/OpenAction")) {
			t.Fatalf("expected hex-escaped /OpenAction without literal /OpenAction")
		}

		finding, err := InspectPDF(writePDFFixture(t, "hex-openaction.pdf", raw))
		if err != nil {
			t.Fatalf("InspectPDF(hex-openaction) unexpected error: %v", err)
		}
		if !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFOpenAction {
			t.Fatalf("InspectPDF(hex-openaction) = %+v, want Blocked=true Reason=%q Rule=%q",
				finding, model.ReasonActiveContent, rulePDFOpenAction)
		}
	})
}

func TestPDFEncryptedAndCorruptFailClosed(t *testing.T) {
	clean := cleanPDFBytes()

	cases := []struct {
		name       string
		data       []byte
		wantReason model.Reason
		wantRule   string
	}{
		{
			name:       "encrypted_user_password",
			data:       encryptPDFBytes(t, clean, rand.Text(), rand.Text()),
			wantReason: model.ReasonEncrypted,
			wantRule:   rulePDFEncrypted,
		},
		{
			name:       "encrypted_owner_only_empty_user_password",
			data:       encryptPDFBytes(t, clean, "", rand.Text()),
			wantReason: model.ReasonEncrypted,
			wantRule:   rulePDFEncrypted,
		},
		{
			name:       "truncated_pdf",
			data:       clean[:len(clean)/2],
			wantReason: model.ReasonActiveContent,
			wantRule:   rulePDFMalformed,
		},
		{
			name:       "corrupt_non_pdf_bytes",
			data:       []byte("%PDF-1.4\nnot-a-valid-xref-or-objects\n"),
			wantReason: model.ReasonActiveContent,
			wantRule:   rulePDFMalformed,
		},
		{
			name:       "empty_zero_byte_pdf",
			data:       []byte{},
			wantReason: model.ReasonActiveContent,
			wantRule:   rulePDFMalformed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finding, err := InspectPDF(writePDFFixture(t, tc.name+".pdf", tc.data))
			if err != nil {
				t.Fatalf("InspectPDF(%s) unexpected error: %v", tc.name, err)
			}
			if !finding.Blocked {
				t.Fatalf("InspectPDF(%s) expected fail-closed Blocked=true, got clean", tc.name)
			}
			if finding.Reason != tc.wantReason {
				t.Fatalf("InspectPDF(%s) Reason=%q, want %q (rule=%q detail=%q)",
					tc.name, finding.Reason, tc.wantReason, finding.Rule, finding.Detail)
			}
			if finding.Rule != tc.wantRule {
				t.Fatalf("InspectPDF(%s) Rule=%q, want %q (detail=%q)",
					tc.name, finding.Rule, tc.wantRule, finding.Detail)
			}
			if finding.Detail == "" {
				t.Fatalf("InspectPDF(%s) expected non-empty Detail", tc.name)
			}
		})
	}
}

func TestPDFGraphSafety(t *testing.T) {
	t.Run("outline_child_cycle", func(t *testing.T) {
		raw := buildPDFWithObjects("1.4", []string{
			"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
			"<< /Type /Outlines /First 5 0 R /Last 5 0 R /Count 1 >>",
			"<< /Title (loop) /Parent 4 0 R /First 6 0 R /Last 6 0 R /Count 1 >>",
			"<< /Title (loop) /Parent 5 0 R /First 5 0 R /Last 5 0 R /Count 1 >>",
		})
		finding, err := InspectPDF(writePDFFixture(t, "outline-cycle.pdf", raw))
		if err != nil || !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFMalformed || !strings.Contains(finding.Detail, "repeated outline reference") {
			t.Fatalf("outline cycle: finding=%+v err=%v; want malformed repeated outline refusal", finding, err)
		}
	})

	t.Run("clean_nested_pages_and_outline", func(t *testing.T) {
		raw := buildPDFWithObjects("1.4", []string{
			"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Pages /Parent 2 0 R /Kids [4 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>",
			"<< /Type /Outlines /First 6 0 R /Last 6 0 R /Count 2 >>",
			"<< /Title (parent) /Parent 5 0 R /First 7 0 R /Last 7 0 R /Count 1 >>",
			"<< /Title (child) /Parent 6 0 R /Dest [4 0 R /Fit] >>",
		})
		finding, err := InspectPDF(writePDFFixture(t, "nested-clean.pdf", raw))
		if err != nil || finding.Blocked || finding.Reason != model.ReasonNone || finding.Rule != "" {
			t.Fatalf("valid parent links: finding=%+v err=%v; want clean", finding, err)
		}
	})

	for _, tc := range []struct {
		name    string
		objects []string
	}{
		{
			name: "self_referencing_pages",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [2 0 R] /Parent 2 0 R /Count 1 >>",
			},
		},
		{
			name: "two_node_pages_cycle",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Parent 3 0 R /Count 1 >>",
				"<< /Type /Pages /Kids [2 0 R] /Parent 2 0 R /Count 1 >>",
			},
		},
		{
			name: "name_tree_cycle",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R /Names << /Dests 4 0 R >> >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /Kids [4 0 R] >>",
			},
		},
		{
			name: "number_tree_cycle",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R /PageLabels 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /Kids [4 0 R] >>",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding, err := InspectPDF(writePDFFixture(t, tc.name+".pdf", buildPDFWithObjects("1.4", tc.objects)))
			if err != nil || !finding.Blocked || finding.Reason != model.ReasonActiveContent || finding.Rule != rulePDFMalformed || !strings.Contains(finding.Detail, "repeated child reference") {
				t.Fatalf("cyclic tree: finding=%+v err=%v; want malformed repeated child refusal", finding, err)
			}
		})
	}

	t.Run("walk_depth_limit", func(t *testing.T) {
		var obj types.Object = types.Integer(0)
		for i := 0; i <= maxPDFWalkDepth; i++ {
			obj = types.Array{obj}
		}
		finding := inspectPDFObject(nil, obj, 1, make(map[int]bool), 0)
		if !finding.Blocked || finding.Rule != rulePDFMalformed || finding.Reason != model.ReasonActiveContent {
			t.Fatalf("deep object: %+v; want malformed refusal", finding)
		}
	})

	t.Run("kids_depth_limit", func(t *testing.T) {
		ctx := &pdfmodel.Context{XRefTable: &pdfmodel.XRefTable{}}
		var obj types.Object = types.Dict{}
		for i := 0; i <= maxPDFWalkDepth; i++ {
			obj = types.Dict{pdfKidsKey: types.Array{obj}}
		}
		if err := checkPDFKidsTree(ctx, obj, make(map[types.IndirectRef]bool), 0); err == nil || !strings.Contains(err.Error(), "depth limit") {
			t.Fatalf("deep Kids tree: %v; want depth refusal", err)
		}
	})
}

func assertContainsRules(t *testing.T, got []string, want ...string) {
	t.Helper()
	for _, r := range want {
		if !slices.Contains(got, r) {
			t.Fatalf("StrippedRules=%v missing expected rule %q", got, r)
		}
	}
}

func TestRebuildPDFStripsAllActiveVectorsAndObjStm(t *testing.T) {
	t.Run("benign_clean_pdf_unchanged", func(t *testing.T) {
		orig := cleanPDFBytes()
		p := writePDFFixture(t, "clean-cdr.pdf", orig)

		res, finding, err := RebuildPDF(p)
		if err != nil {
			t.Fatalf("RebuildPDF(clean) unexpected error: %v", err)
		}
		if finding.Blocked {
			t.Fatalf("RebuildPDF(clean) unexpectedly blocked: %+v", finding)
		}
		if res.Stripped || len(res.StrippedRules) != 0 {
			t.Fatalf("RebuildPDF(clean) Stripped=%v StrippedRules=%v, want false/empty", res.Stripped, res.StrippedRules)
		}
		if !bytes.Equal(res.Bytes, orig) {
			t.Fatalf("RebuildPDF(clean) bytes modified for clean input")
		}
		if res.SHA256 != sha256HexBytes(orig) {
			t.Fatalf("RebuildPDF(clean) SHA256=%q, want %q", res.SHA256, sha256HexBytes(orig))
		}
	})

	t.Run("strips_all_active_vectors_preserving_benign_content", func(t *testing.T) {
		weaponized := buildPDFWithObjects("1.5", []string{
			// 1: Catalog with OpenAction, Names, AcroForm
			"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] /Names 4 0 R /AcroForm 8 0 R >>",
			// 2: Pages
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			// 3: Page with /AA and 3 Link annotations (Launch, JS, benign URI)
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /AA << /O 10 0 R >> /Annots [11 0 R 12 0 R 13 0 R] >>",
			// 4: Names dict with JavaScript and EmbeddedFiles
			"<< /JavaScript << /Names [(init) 5 0 R] >> /EmbeddedFiles << /Names [(payload.txt) 6 0 R] >> >>",
			// 5: JS action
			"<< /S /JavaScript /JS (app.alert('names')) >>",
			// 6: Filespec
			"<< /Type /Filespec /F (payload.txt) /EF << /F 7 0 R >> >>",
			// 7: EmbeddedFile stream
			"<< /Type /EmbeddedFile /Length 5 >>\nstream\nhello\nendstream",
			// 8: AcroForm with XFA
			"<< /Fields [] /XFA 9 0 R >>",
			// 9: XFA stream
			"<< /Length 10 >>\nstream\n<xdp:xdp/>\nendstream",
			// 10: AA target
			"<< /S /JavaScript /JS (app.alert('aa')) >>",
			// 11: Launch annotation
			"<< /Type /Annot /Subtype /Link /Rect [0 0 50 50] /A << /S /Launch /F (cmd.exe) >> >>",
			// 12: JS annotation via indirect ref
			"<< /Type /Annot /Subtype /Link /Rect [50 0 100 50] /A 14 0 R >>",
			// 13: Benign URI annotation
			"<< /Type /Annot /Subtype /Link /Rect [100 0 150 50] /A 15 0 R >>",
			// 14: JS indirect action
			"<< /JS (app.alert('annot')) >>",
			// 15: Benign URI action
			"<< /S /URI /URI (https://example.com) >>",
		})

		srcPath := writePDFFixture(t, "weaponized-all.pdf", weaponized)
		preFinding, preErr := InspectPDF(srcPath)
		if preErr != nil || !preFinding.Blocked {
			t.Fatalf("InspectPDF(weaponized) = (%+v, %v), want Blocked=true", preFinding, preErr)
		}

		res, finding, err := RebuildPDF(srcPath)
		if err != nil {
			t.Fatalf("RebuildPDF(weaponized) unexpected error: %v", err)
		}
		if finding.Blocked {
			t.Fatalf("RebuildPDF(weaponized) blocked: %+v", finding)
		}
		if !res.Stripped {
			t.Fatalf("RebuildPDF(weaponized) expected Stripped=true")
		}
		assertContainsRules(t, res.StrippedRules,
			rulePDFJS,
			rulePDFOpenAction,
			rulePDFAA,
			rulePDFLaunch,
			rulePDFEmbeddedFiles,
			rulePDFXFA,
		)
		if res.SHA256 != sha256HexBytes(res.Bytes) {
			t.Fatalf("RebuildPDF(weaponized) SHA256=%q != computed %q", res.SHA256, sha256HexBytes(res.Bytes))
		}
		if res.SHA256 == sha256HexBytes(weaponized) {
			t.Fatalf("RebuildPDF(weaponized) SHA256 matched original weaponized PDF")
		}

		rebuiltPath := writePDFFixture(t, "rebuilt-all.pdf", res.Bytes)
		postFinding, postErr := InspectPDF(rebuiltPath)
		if postErr != nil || postFinding.Blocked {
			t.Fatalf("InspectPDF(rebuilt) = (%+v, %v), want clean Blocked=false", postFinding, postErr)
		}

		conf := pdfmodel.NewDefaultConfiguration()
		conf.ValidationMode = pdfmodel.ValidationRelaxed
		rebuiltCtx, err := api.ReadContext(bytes.NewReader(res.Bytes), conf)
		if err != nil {
			t.Fatalf("ReadContext(rebuilt): %v", err)
		}
		if err := api.ValidateContext(rebuiltCtx); err != nil {
			t.Fatalf("ValidateContext(rebuilt): %v", err)
		}
		pageDict, _, _, err := rebuiltCtx.PageDict(1, false)
		if err != nil {
			t.Fatalf("PageDict(1) on rebuilt PDF: %v", err)
		}
		annots, err := rebuiltCtx.DereferenceArray(pageDict["Annots"])
		if err != nil || len(annots) != 3 {
			t.Fatalf("rebuilt page Annots = %v (err=%v), want 3 annotations", annots, err)
		}
		foundURI := false
		for _, a := range annots {
			ad, err := rebuiltCtx.DereferenceDict(a)
			if err != nil {
				t.Fatalf("DereferenceDict(annot): %v", err)
			}
			act, err := rebuiltCtx.DereferenceDict(ad["A"])
			if err != nil {
				t.Fatalf("DereferenceDict(A): %v", err)
			}
			if act != nil && act["URI"] == types.StringLiteral("https://example.com") {
				foundURI = true
			}
		}
		if !foundURI {
			t.Fatalf("expected benign URI action (https://example.com) to be preserved in rebuilt PDF")
		}
	})

	t.Run("strips_compressed_objstm_js_and_openaction", func(t *testing.T) {
		compressed := buildObjStmPDF(t, []string{
			"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
			"<< /S /JavaScript /JS (app.alert('compressed')) >>",
		})
		srcPath := writePDFFixture(t, "objstm-active.pdf", compressed)

		res, finding, err := RebuildPDF(srcPath)
		if err != nil {
			t.Fatalf("RebuildPDF(objstm) unexpected error: %v", err)
		}
		if finding.Blocked {
			t.Fatalf("RebuildPDF(objstm) blocked: %+v", finding)
		}
		if !res.Stripped {
			t.Fatalf("RebuildPDF(objstm) expected Stripped=true")
		}
		assertContainsRules(t, res.StrippedRules, rulePDFOpenAction, rulePDFJS)
		if res.SHA256 != sha256HexBytes(res.Bytes) {
			t.Fatalf("RebuildPDF(objstm) SHA256=%q != computed %q", res.SHA256, sha256HexBytes(res.Bytes))
		}

		postFinding, postErr := InspectPDF(writePDFFixture(t, "objstm-rebuilt.pdf", res.Bytes))
		if postErr != nil || postFinding.Blocked {
			t.Fatalf("InspectPDF(objstm-rebuilt) = (%+v, %v), want clean", postFinding, postErr)
		}
	})

	t.Run("strips_hex_escaped_names_and_orphan_objects", func(t *testing.T) {
		raw := buildPDFWithObjects("1.4", []string{
			"<< /Type /Catalog /Pages 2 0 R /#4f#70#65#6e#41#63#74#69#6f#6e [3 0 R /Fit] >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
			"<< /Type /Annot /Subtype /Link /Rect [0 0 100 100] /A 5 0 R >>",
			"<< /#4a#53 (app.alert('hex')) >>",
			"<< /S /JavaScript >>",
		})
		res, finding, err := RebuildPDF(writePDFFixture(t, "hex-orphan.pdf", raw))
		if err != nil {
			t.Fatalf("RebuildPDF(hex) unexpected error: %v", err)
		}
		if finding.Blocked {
			t.Fatalf("RebuildPDF(hex) blocked: %+v", finding)
		}
		if !res.Stripped {
			t.Fatalf("RebuildPDF(hex) expected Stripped=true")
		}
		assertContainsRules(t, res.StrippedRules, rulePDFOpenAction, rulePDFJS)
		if res.SHA256 != sha256HexBytes(res.Bytes) {
			t.Fatalf("RebuildPDF(hex) SHA256 mismatch")
		}
		postFinding, postErr := InspectPDF(writePDFFixture(t, "hex-rebuilt.pdf", res.Bytes))
		if postErr != nil || postFinding.Blocked {
			t.Fatalf("InspectPDF(hex-rebuilt) = (%+v, %v), want clean", postFinding, postErr)
		}
	})
}

func TestRebuildPDFFailsClosedOnEncryptedOrCorrupt(t *testing.T) {
	clean := cleanPDFBytes()

	cases := []struct {
		name       string
		data       []byte
		wantReason model.Reason
		wantRule   string
	}{
		{
			name:       "encrypted_user_password",
			data:       encryptPDFBytes(t, clean, rand.Text(), rand.Text()),
			wantReason: model.ReasonEncrypted,
			wantRule:   rulePDFEncrypted,
		},
		{
			name:       "encrypted_owner_only_empty_user_password",
			data:       encryptPDFBytes(t, clean, "", rand.Text()),
			wantReason: model.ReasonEncrypted,
			wantRule:   rulePDFEncrypted,
		},
		{
			name:       "truncated_pdf",
			data:       clean[:len(clean)/2],
			wantReason: model.ReasonUnrebuildable,
			wantRule:   rulePDFMalformed,
		},
		{
			name:       "corrupt_non_pdf_bytes",
			data:       []byte("%PDF-1.4\nnot-a-valid-xref-or-objects\n"),
			wantReason: model.ReasonUnrebuildable,
			wantRule:   rulePDFMalformed,
		},
		{
			name:       "empty_zero_byte_pdf",
			data:       []byte{},
			wantReason: model.ReasonUnrebuildable,
			wantRule:   rulePDFMalformed,
		},
		{
			name: "cyclic_pages_tree",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [2 0 R] /Parent 2 0 R /Count 1 >>",
			}),
			wantReason: model.ReasonUnrebuildable,
			wantRule:   rulePDFMalformed,
		},
		{
			name: "cyclic_outline_tree",
			data: buildPDFWithObjects("1.4", []string{
				"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
				"<< /Type /Outlines /First 5 0 R /Last 5 0 R /Count 1 >>",
				"<< /Title (loop) /Parent 4 0 R /First 6 0 R /Last 6 0 R /Count 1 >>",
				"<< /Title (loop) /Parent 5 0 R /First 5 0 R /Last 5 0 R /Count 1 >>",
			}),
			wantReason: model.ReasonUnrebuildable,
			wantRule:   rulePDFMalformed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, finding, err := RebuildPDF(writePDFFixture(t, tc.name+".pdf", tc.data))
			if err != nil {
				t.Fatalf("RebuildPDF(%s) unexpected error: %v", tc.name, err)
			}
			if !finding.Blocked {
				t.Fatalf("RebuildPDF(%s) expected fail-closed Blocked=true, got clean", tc.name)
			}
			if finding.Reason != tc.wantReason {
				t.Fatalf("RebuildPDF(%s) Reason=%q, want %q (rule=%q detail=%q)",
					tc.name, finding.Reason, tc.wantReason, finding.Rule, finding.Detail)
			}
			if finding.Rule != tc.wantRule {
				t.Fatalf("RebuildPDF(%s) Rule=%q, want %q (detail=%q)",
					tc.name, finding.Rule, tc.wantRule, finding.Detail)
			}
			if finding.Detail == "" {
				t.Fatalf("RebuildPDF(%s) expected non-empty Detail", tc.name)
			}
			if len(res.Bytes) != 0 || res.SHA256 != "" {
				t.Fatalf("RebuildPDF(%s) returned bytes/sha256 on blocked PDF", tc.name)
			}
		})
	}

	t.Run("missing_file_returns_scanner_error", func(t *testing.T) {
		res, finding, err := RebuildPDF(filepath.Join(t.TempDir(), "missing.pdf"))
		if err == nil {
			t.Fatalf("RebuildPDF(missing) expected error, got nil")
		}
		if !finding.Blocked || finding.Reason != model.ReasonScannerError || finding.Rule != rulePDFOpenError {
			t.Fatalf("RebuildPDF(missing) finding=%+v, want Blocked=true Reason=%q Rule=%q",
				finding, model.ReasonScannerError, rulePDFOpenError)
		}
		if len(res.Bytes) != 0 || res.SHA256 != "" {
			t.Fatalf("RebuildPDF(missing) returned non-empty CDRResult")
		}
	})
}
