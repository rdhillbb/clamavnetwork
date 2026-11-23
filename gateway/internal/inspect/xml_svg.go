package inspect

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gateway/internal/intake"
	"gateway/internal/model"
)

const (
	// maxTextInspectBytes bounds standalone XML, SVG, and TXT reads to the gateway intake cap.
	maxTextInspectBytes = intake.MaxFileSize

	asciiSpaceByte     = 0x20
	asciiDELRune       = 0x7f
	hexRadix           = 16
	maxCSSHexDigits    = 6
	cssUnicodeBitWidth = 32

	svgRootElement       = "svg"
	svgScriptElement     = "script"
	svgForeignObjElement = "foreignobject"
	svgStyleElement      = "style"
	svgEventAttrPrefix   = "on"
	attrNameHref         = "href"
	attrNameSrc          = "src"
	attrNameAction       = "action"
	attrNameFormAction   = "formaction"
	attrNameStyle        = "style"
	attrNameAnimTo       = "to"
	attrNameAnimFrom     = "from"
	attrNameAnimBy       = "by"
	attrNameAnimValues   = "values"
	cssURLCallPrefix     = "url("
	cssExpressionCall    = "expression("
	uriSchemeJavaScript  = "javascript:"
	uriSchemeVBScript    = "vbscript:"
	uriSchemeDataHTML    = "data:text/html"

	ruleXMLOpenError     = "xml_open_error"
	ruleXMLStatError     = "xml_stat_error"
	ruleXMLSizeLimit     = "xml_size_limit"
	ruleXMLBadUTF8       = "xml_invalid_utf8_or_control"
	ruleXMLDoctypeEntity = "xml_doctype_entity"
	ruleXMLMalformed     = "xml_malformed"

	ruleSVGOpenError     = "svg_open_error"
	ruleSVGStatError     = "svg_stat_error"
	ruleSVGSizeLimit     = "svg_size_limit"
	ruleSVGBadUTF8       = "svg_invalid_utf8_or_control"
	ruleSVGDoctypeEntity = "svg_doctype_entity"
	ruleSVGMalformed     = "svg_malformed"
	ruleSVGRootRequired  = "svg_root_required"
	ruleSVGScriptElement = "svg_script_element"
	ruleSVGForeignObject = "svg_foreign_object"
	ruleSVGEventHandler  = "svg_event_handler_attr"
	ruleSVGDangerousURI  = "svg_dangerous_uri"
	ruleSVGStyleUnsafe   = "svg_unsafe_css"

	ruleTXTOpenError   = "txt_open_error"
	ruleTXTStatError   = "txt_stat_error"
	ruleTXTSizeLimit   = "txt_size_limit"
	ruleTXTEmpty       = "txt_empty"
	ruleTXTNULByte     = "txt_nul_byte"
	ruleTXTInvalidUTF8 = "txt_invalid_utf8"
	ruleTXTControlByte = "txt_disallowed_control"
)

var (
	utf8BOMBytes = []byte{0xEF, 0xBB, 0xBF}

	svgURIAttributes = map[string]struct{}{
		attrNameHref:       {},
		attrNameSrc:        {},
		attrNameAction:     {},
		attrNameFormAction: {},
	}

	// SMIL <set>/<animate> can write a javascript: URI into href at run time, and
	// "values" is a ";" list, so these are matched anywhere in the value.
	svgAnimationValueAttributes = map[string]struct{}{
		attrNameAnimTo:     {},
		attrNameAnimFrom:   {},
		attrNameAnimBy:     {},
		attrNameAnimValues: {},
	}

	dangerousURISchemes = []string{
		uriSchemeJavaScript,
		uriSchemeVBScript,
		uriSchemeDataHTML,
	}
)

// InspectXML verifies that a standalone XML file is non-empty valid UTF-8 with
// no disallowed control bytes, parses as single-root well-formed XML via
// xml.Decoder, and contains no <!DOCTYPE or <!ENTITY declarations.
func InspectXML(path string) (InspectFinding, error) {
	data, fnd, err := readValidatedUTF8TextFile(path, string(model.FileTypeXML), ruleXMLOpenError, ruleXMLStatError, ruleXMLSizeLimit, ruleXMLBadUTF8)
	if err != nil || fnd.Blocked {
		return fnd, err
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	for {
		tok, decErr := dec.Token()
		if errors.Is(decErr, io.EOF) {
			break
		}
		if decErr != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleXMLMalformed,
				Detail:  fmt.Sprintf("malformed XML: %v", decErr),
			}, nil
		}

		switch t := tok.(type) {
		case xml.Directive:
			if isDoctypeOrEntityDirective(t) {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleXMLDoctypeEntity,
					Detail:  "disallowed XML DOCTYPE or ENTITY declaration",
				}, nil
			}
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if roots > 1 {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    ruleXMLMalformed,
						Detail:  "multiple XML root elements",
					}, nil
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleXMLMalformed,
					Detail:  "character data outside XML root element",
				}, nil
			}
		}
	}

	if roots != 1 || depth != 0 {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleXMLMalformed,
			Detail:  "XML document missing single balanced root element",
		}, nil
	}

	return InspectFinding{}, nil
}

// InspectSVG verifies that an SVG file is valid UTF-8 well-formed XML with an
// <svg> root element (after optional XML declaration/PI/comments) and rejects
// <!DOCTYPE/<!ENTITY, <script>, <foreignObject>, on* event attributes, and
// javascript:/vbscript:/data:text/html URIs in link or style attributes.
func InspectSVG(path string) (InspectFinding, error) {
	data, fnd, err := readValidatedUTF8TextFile(path, string(model.FileTypeSVG), ruleSVGOpenError, ruleSVGStatError, ruleSVGSizeLimit, ruleSVGBadUTF8)
	if err != nil || fnd.Blocked {
		return fnd, err
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	inStyleElem := false
	var styleBuf strings.Builder

	for {
		tok, decErr := dec.Token()
		if errors.Is(decErr, io.EOF) {
			break
		}
		if decErr != nil {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleSVGMalformed,
				Detail:  fmt.Sprintf("malformed SVG XML: %v", decErr),
			}, nil
		}

		switch t := tok.(type) {
		case xml.Directive:
			if isDoctypeOrEntityDirective(t) {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleSVGDoctypeEntity,
					Detail:  "disallowed SVG DOCTYPE or ENTITY declaration",
				}, nil
			}
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if roots > 1 {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    ruleSVGMalformed,
						Detail:  "multiple SVG root elements",
					}, nil
				}
				if t.Name.Local != svgRootElement {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    ruleSVGRootRequired,
						Detail:  fmt.Sprintf("SVG root element must be <svg>, got <%s>", t.Name.Local),
					}, nil
				}
			}

			localLower := strings.ToLower(t.Name.Local)
			if localLower == svgScriptElement {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleSVGScriptElement,
					Detail:  "disallowed <script> element in SVG",
				}, nil
			}
			if localLower == svgForeignObjElement {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleSVGForeignObject,
					Detail:  "disallowed <foreignObject> element in SVG",
				}, nil
			}
			if attrFnd := inspectSVGAttributes(t.Name.Local, t.Attr); attrFnd.Blocked {
				return attrFnd, nil
			}
			if localLower == svgStyleElement {
				inStyleElem = true
				styleBuf.Reset()
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleSVGMalformed,
					Detail:  "character data outside SVG root element",
				}, nil
			}
			if inStyleElem {
				styleBuf.Write(t)
			}
		case xml.EndElement:
			depth--
			if strings.ToLower(t.Name.Local) == svgStyleElement {
				inStyleElem = false
				if hasDangerousCSSPayload(styleBuf.String()) {
					return InspectFinding{
						Blocked: true,
						Reason:  model.ReasonActiveContent,
						Rule:    ruleSVGStyleUnsafe,
						Detail:  "dangerous URI or expression inside SVG <style> element",
					}, nil
				}
				styleBuf.Reset()
			}
		}
	}

	if roots != 1 || depth != 0 {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    ruleSVGRootRequired,
			Detail:  "SVG document missing single balanced <svg> root element",
		}, nil
	}

	return InspectFinding{}, nil
}

// InspectTXT verifies that a plain-text file is non-empty valid UTF-8 with no
// NUL bytes or disallowed control characters, failing closed with ReasonWrongType.
func InspectTXT(path string) (InspectFinding, error) {
	data, fnd, err := readBoundedTextBytes(path, string(model.FileTypeTXT), ruleTXTOpenError, ruleTXTStatError, ruleTXTSizeLimit)
	if err != nil || fnd.Blocked {
		return fnd, err
	}
	trimmed := bytes.TrimPrefix(data, utf8BOMBytes)
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleTXTEmpty,
			Detail:  "empty or whitespace-only text file",
		}, nil
	}
	if bytes.IndexByte(trimmed, 0) >= 0 {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleTXTNULByte,
			Detail:  "NUL byte detected in text file",
		}, nil
	}
	if !utf8.Valid(trimmed) {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleTXTInvalidUTF8,
			Detail:  "invalid UTF-8 sequence in text file",
		}, nil
	}
	if hasDisallowedControlByte(trimmed) {
		return InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleTXTControlByte,
			Detail:  "disallowed control character in text file",
		}, nil
	}
	return InspectFinding{}, nil
}

func readBoundedTextBytes(filePath, label, openRule, statRule, oversizeRule string) ([]byte, InspectFinding, error) {
	f, _, fnd, err := openInspectFile(filePath, label, openRule, statRule)
	if err != nil {
		return nil, fnd, err
	}
	defer func() { _ = f.Close() }()

	data, readErr := io.ReadAll(io.LimitReader(f, maxTextInspectBytes+1))
	if readErr != nil {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    openRule,
			Detail:  readErr.Error(),
		}, fmt.Errorf("read %s %q: %w", label, filePath, readErr)
	}
	if int64(len(data)) > maxTextInspectBytes {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    oversizeRule,
			Detail:  fmt.Sprintf("%s file exceeds %d byte inspection limit", label, maxTextInspectBytes),
		}, nil
	}
	return data, InspectFinding{}, nil
}

func readValidatedUTF8TextFile(filePath, label, openRule, statRule, oversizeRule, badUTF8Rule string) ([]byte, InspectFinding, error) {
	raw, fnd, err := readBoundedTextBytes(filePath, label, openRule, statRule, oversizeRule)
	if err != nil || fnd.Blocked {
		return nil, fnd, err
	}
	data := bytes.TrimPrefix(raw, utf8BOMBytes)
	if len(bytes.TrimSpace(data)) == 0 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) || hasDisallowedControlByte(data) {
		return nil, InspectFinding{
			Blocked: true,
			Reason:  model.ReasonActiveContent,
			Rule:    badUTF8Rule,
			Detail:  fmt.Sprintf("empty, binary, invalid UTF-8, or control-byte content in %s", label),
		}, nil
	}
	return data, InspectFinding{}, nil
}

func hasDisallowedControlByte(data []byte) bool {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		if r == asciiDELRune {
			return true
		}
		if r < asciiSpaceByte && r != '\t' && r != '\n' && r != '\r' && r != '\f' && r != '\v' {
			return true
		}
	}
	return false
}

func inspectSVGAttributes(elemName string, attrs []xml.Attr) InspectFinding {
	for _, attr := range attrs {
		attrLower := strings.ToLower(attr.Name.Local)
		if isSVGEventAttr(attrLower) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleSVGEventHandler,
				Detail:  fmt.Sprintf("disallowed event handler attribute %q on <%s>", attr.Name.Local, elemName),
			}
		}
		if _, isURI := svgURIAttributes[attrLower]; isURI {
			if hasDangerousURIScheme(attr.Value) {
				return InspectFinding{
					Blocked: true,
					Reason:  model.ReasonActiveContent,
					Rule:    ruleSVGDangerousURI,
					Detail:  fmt.Sprintf("dangerous URI scheme in %s attribute on <%s>", attr.Name.Local, elemName),
				}
			}
		}
		if _, isAnim := svgAnimationValueAttributes[attrLower]; isAnim && containsDangerousURIScheme(attr.Value) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleSVGDangerousURI,
				Detail:  fmt.Sprintf("dangerous URI scheme in animation %s attribute on <%s>", attr.Name.Local, elemName),
			}
		}
		if attrLower == attrNameStyle && hasDangerousCSSPayload(attr.Value) {
			return InspectFinding{
				Blocked: true,
				Reason:  model.ReasonActiveContent,
				Rule:    ruleSVGStyleUnsafe,
				Detail:  fmt.Sprintf("dangerous URI or expression in style attribute on <%s>", elemName),
			}
		}
	}
	return InspectFinding{}
}

func isSVGEventAttr(lowerName string) bool {
	if !strings.HasPrefix(lowerName, svgEventAttrPrefix) {
		return false
	}
	for _, r := range lowerName[len(svgEventAttrPrefix):] {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func hasDangerousURIScheme(val string) bool {
	normalized := stripWhitespaceAndControlsLower(val)
	for _, scheme := range dangerousURISchemes {
		if strings.HasPrefix(normalized, scheme) {
			return true
		}
	}
	return false
}

func containsDangerousURIScheme(val string) bool {
	normalized := stripWhitespaceAndControlsLower(val)
	for _, scheme := range dangerousURISchemes {
		if strings.Contains(normalized, scheme) {
			return true
		}
	}
	return false
}

func hasDangerousCSSPayload(css string) bool {
	decoded := decodeCSSSimpleEscapes(css)
	if strings.Contains(stripWhitespaceAndControlsLower(decoded), cssExpressionCall) || containsDangerousURIScheme(decoded) {
		return true
	}
	lower := strings.ToLower(decoded)
	searchFrom := 0
	for {
		idx := strings.Index(lower[searchFrom:], cssURLCallPrefix)
		if idx < 0 {
			break
		}
		argStart := searchFrom + idx + len(cssURLCallPrefix)
		endRel := strings.IndexByte(lower[argStart:], ')')
		var arg string
		if endRel >= 0 {
			arg = decoded[argStart : argStart+endRel]
			searchFrom = argStart + endRel + 1
		} else {
			arg = decoded[argStart:]
			searchFrom = len(lower)
		}
		trimmedArg := strings.TrimSpace(arg)
		trimmedArg = strings.Trim(trimmedArg, `"'`)
		if hasDangerousURIScheme(trimmedArg) {
			return true
		}
	}
	return false
}

func stripWhitespaceAndControlsLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= asciiSpaceByte || r == asciiDELRune || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func decodeCSSSimpleEscapes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		j := i + 1
		for j < len(s) && j-(i+1) < maxCSSHexDigits && isHexByte(s[j]) {
			j++
		}
		if j > i+1 {
			if code, err := strconv.ParseUint(s[i+1:j], hexRadix, cssUnicodeBitWidth); err == nil && code > 0 && utf8.ValidRune(rune(code)) {
				b.WriteRune(rune(code))
			}
			if j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			i = j - 1
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
