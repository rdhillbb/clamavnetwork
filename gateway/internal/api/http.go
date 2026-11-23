package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	_ "unsafe" // for go:linkname to net/textproto.readMIMEHeader

	"gateway/internal/engine"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	apiPathStatus            = "/api/status"
	apiPathScan              = "/api/scan"
	apiPathScanPath          = "/api/scan-path"
	apiPathScans             = "/api/scans"
	apiPathRescan            = "/api/rescan"
	apiPathIncidents         = "/api/incidents"
	apiPathSandboxJobs       = "/api/sandbox/jobs"
	apiPathSandboxJobsPrefix = "/api/sandbox/jobs/"
	apiPathCleanPrefix       = "/api/clean/"
	apiPathRawScan           = "/v1/scan"
	apiPathRawHealth         = "/v1/health"

	multipartEnvelopeHeadroom = 1 << 20 // 1 MiB headroom for multipart headers/boundaries over MaxFileSize
	maxMultipartBodyBytes     = intake.MaxFileSize + multipartEnvelopeHeadroom
	maxRawScanBodyBytes       = intake.MaxFileSize + 1
	multipartMaxMemory        = 8 << 20
	maxJSONBodyBytes          = 1 << 20
	defaultAuditListLimit     = 100
	maxAuditListLimit         = 1000
	maxSandboxJobIDLen        = 128

	// ReadForm's form-wide budgets also apply when file contents are staged instead of buffered.
	multipartValueReserveBytes = 10 << 20
	multipartMapEntryOverhead  = 200
	multipartFileHeaderSize    = 100
	multipartMIMEHeaderBase    = 400
	defaultMultipartMaxParts   = 1000
	defaultMultipartMaxHeaders = 10000
	godebugEnvVar              = "GODEBUG"
	godebugBuildSetting        = "DefaultGODEBUG"
	godebugMaxParts            = "multipartmaxparts"
	godebugMaxHeaders          = "multipartmaxheaders"
	godebugSettingSep          = ","
	godebugValueSep            = "="
	godebugBisectSep           = "#"
	multipartFormDataType      = "multipart/form-data"
	multipartBoundaryParam     = "boundary"
	multipartTransferEncoding  = "Content-Transfer-Encoding"
	multipartQuotedPrintable   = "quoted-printable"
	multipartNewline           = "\r\n"
	multipartDashes            = "--"
	multipartPeekBufferSize    = 4096 // mime/multipart peekBufferSize; must hold "\r\n--" plus a 70-byte boundary
	textprotoTooLargeMessage   = "message too large"

	// The probes contain only synthetic headers and empty, unnamed parts.
	multipartProbeBoundary = "scangate-limit-probe"
	multipartProbeHeader   = "X-Probe: x"
	multipartProbeInvalid  = "invalid-header"

	// stageTempCleanup matches the scanner's cleanup-stage label in operator-visible logs.
	stageTempCleanup = "temp_cleanup"
	requestIDPrefix  = "req-"

	formFieldTenant       = "tenant"
	formFieldFile         = "file"
	queryParamLimit       = "limit"
	queryParamStatus      = "status"
	defaultUploadFilename = "upload"
	defaultDownloadName   = "artifact"
	defaultRawTenant      = "default"

	headerContentType        = "Content-Type"
	headerContentDisposition = "Content-Disposition"
	headerNoSniff            = "X-Content-Type-Options"
	headerCacheControl       = "Cache-Control"
	headerWWWAuthenticate    = "WWW-Authenticate"
	headerAllow              = "Allow"
	headerRawFilename        = "X-Filename"
	headerRawTenant          = "X-Tenant"

	contentTypeJSON            = "application/json; charset=utf-8"
	contentTypeOctetStream     = "application/octet-stream"
	multipartContentTypePrefix = "multipart/"
	noSniffValue               = "nosniff"
	cacheNoStoreValue          = "no-store"
	bearerChallenge            = `Bearer realm="scangate"`

	rawHealthStatusOK          = "ok"
	rawHealthStatusUnhealthy   = "unhealthy"
	rawHealthUnavailableDetail = "scanner not ready"
	rawResultClean             = "clean"
	rawResultInfected          = "infected"
	rawResultBlocked           = "blocked"
	rawResultSuspect           = "suspect"
	rawResultError             = "error"

	asciiControlLimit     = 0x20
	asciiDEL              = 0x7f
	quarantineSegment     = "quarantine"
	reservedMetaExt       = ".meta.json"
	reservedEncExt        = ".enc"
	encodedDotLower       = "%2e"
	encodedSlashLower     = "%2f"
	encodedBackslashLower = "%5c"
	uriSchemeDelim        = "://"
	unknownSubEngineFmt   = "engine-%d"
)

// EngineStatus reports an individual scanning engine's readiness and signature freshness.
type EngineStatus struct {
	Name           string `json:"name"`
	Ready          bool   `json:"ready"`
	EngineVersion  string `json:"engine_version"`
	SigVersion     string `json:"sig_version"`
	FreshnessLevel string `json:"freshness_level"`
	Detail         string `json:"detail,omitempty"`
}

// StatusResponse is the JSON payload returned by GET /api/status and gRPC Status.
type StatusResponse struct {
	Ready          bool           `json:"ready"`
	EngineVersion  string         `json:"engine_version"`
	SigVersion     string         `json:"sig_version"`
	SigTimestamp   string         `json:"sig_timestamp,omitempty"`
	SigAgeSeconds  int64          `json:"sig_age_seconds"`
	FreshnessLevel string         `json:"freshness_level"`
	Detail         string         `json:"detail"`
	Engines        []EngineStatus `json:"engines,omitempty"`
}

// BuildStatusResponse converts engine.StatusInfo into the wire StatusResponse shared by REST, gRPC, and CLI.
func BuildStatusResponse(st engine.StatusInfo) StatusResponse {
	ageSec := int64(st.SigAge / time.Second)
	if ageSec < 0 {
		ageSec = 0
	}
	sigTS := ""
	if !st.SigTimestamp.IsZero() {
		sigTS = st.SigTimestamp.UTC().Format(time.RFC3339Nano)
	}
	var engines []EngineStatus
	if len(st.SubStatuses) > 0 {
		engines = make([]EngineStatus, 0, len(st.SubStatuses))
		for i, sub := range st.SubStatuses {
			name := strings.TrimSpace(sub.Engine)
			if name == "" {
				name = fmt.Sprintf(unknownSubEngineFmt, i+1)
			}
			engines = append(engines, EngineStatus{
				Name:           name,
				Ready:          sub.Ready,
				EngineVersion:  sub.EngineVersion,
				SigVersion:     sub.SigVersion,
				FreshnessLevel: sub.FreshnessLevel,
				Detail:         sub.Detail,
			})
		}
	}
	return StatusResponse{
		Ready:          st.Ready,
		EngineVersion:  st.EngineVersion,
		SigVersion:     st.SigVersion,
		SigTimestamp:   sigTS,
		SigAgeSeconds:  ageSec,
		FreshnessLevel: st.FreshnessLevel,
		Detail:         st.Detail,
		Engines:        engines,
	}
}

// ScansResponse is the JSON payload returned by GET /api/scans.
type ScansResponse struct {
	Scans []model.AuditRecord `json:"scans"`
	Count int                 `json:"count"`
}

// IncidentsResponse is the JSON payload returned by GET /api/incidents and gRPC ListIncidents.
type IncidentsResponse struct {
	Incidents []model.IncidentRecord `json:"incidents"`
	Count     int                    `json:"count"`
}

// SandboxJobsResponse is the JSON payload returned by GET /api/sandbox/jobs and gRPC ListSandboxJobs.
type SandboxJobsResponse struct {
	Jobs  []model.SandboxJob `json:"jobs"`
	Count int                `json:"count"`
}

// RawScanResponse is the JSON payload returned by POST /v1/scan.
type RawScanResponse struct {
	Result     string       `json:"result"`
	Reason     model.Reason `json:"reason,omitempty"`
	Detail     string       `json:"detail,omitempty"`
	Threat     string       `json:"threat,omitempty"`
	ScanID     string       `json:"scan_id,omitempty"`
	StorageRef string       `json:"storage_ref,omitempty"`
	SHA256     string       `json:"sha256,omitempty"`
}

// RawHealthResponse is the JSON payload returned by GET /v1/health.
type RawHealthResponse struct {
	Status            string `json:"status"`
	SignaturesUpdated string `json:"signatures_updated,omitempty"`
	Detail            string `json:"detail,omitempty"`
}

type errorResponse struct {
	Error  string       `json:"error"`
	Reason model.Reason `json:"reason,omitempty"`
}

// NewHTTPHandler constructs an http.ServeMux with all REST API routes registered,
// invokes attach when non-nil so callers can mount additional routes (e.g. "/"),
// and wraps the mux with WrapRawPathGuard so raw traversal under /api/clean/ is
// rejected before ServeMux canonicalization.
func NewHTTPHandler(p *scanner.Pipeline, audit store.AuditStore, objects store.ObjectStore, auth AuthConfig, attach func(mux *http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	RegisterHTTPRoutes(mux, p, audit, objects, auth)
	if attach != nil {
		attach(mux)
	}
	return WrapRawPathGuard(mux)
}

// WrapRawPathGuard inspects raw request paths before http.ServeMux canonicalizes
// dot segments and issues 301 redirects, rejecting traversal attempts under
// /api/clean/ (HTTP 403) and /api/sandbox/jobs/ (HTTP 400).
func WrapRawPathGuard(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil {
			if hasForbiddenRawPrefixRequest(r, apiPathCleanPrefix) {
				writeJSONError(w, http.StatusForbidden, "clean object key contains forbidden path traversal", model.ReasonPathRejected)
				return
			}
			if hasForbiddenRawPrefixRequest(r, apiPathSandboxJobsPrefix) {
				writeJSONError(w, http.StatusBadRequest, "sandbox job_id contains forbidden path traversal", model.ReasonPathRejected)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RegisterHTTPRoutes registers the REST API routes on mux, leaving "/" unregistered
// for the embedded Web console.
func RegisterHTTPRoutes(mux *http.ServeMux, p *scanner.Pipeline, audit store.AuditStore, objects store.ObjectStore, auth AuthConfig) {
	if mux == nil {
		return
	}

	h := &httpAPI{
		pipeline: p,
		audit:    audit,
		objects:  objects,
		auth:     auth,
	}

	mux.Handle(apiPathStatus, h.withAuth(http.MethodGet, h.handleStatus))
	mux.Handle(apiPathScan, h.withAuth(http.MethodPost, h.handleScanUpload))
	mux.Handle(apiPathScanPath, h.withAuth(http.MethodPost, h.handleScanPath))
	mux.Handle(apiPathScans, h.withAuth(http.MethodGet, h.handleListScans))
	mux.Handle(apiPathRescan, h.withAuth(http.MethodPost, h.handleRescan))
	mux.Handle(apiPathIncidents, h.withAuth(http.MethodGet, h.handleListIncidents))
	mux.Handle(apiPathSandboxJobs, h.withAuth(http.MethodGet, h.handleListSandboxJobs))
	mux.Handle(apiPathSandboxJobsPrefix, h.withAuth(http.MethodGet, h.handleGetSandboxJob))
	mux.Handle(apiPathCleanPrefix, h.withAuth(http.MethodGet, h.handleCleanDownload))
	mux.Handle(apiPathRawScan, h.withAuth(http.MethodPost, h.handleRawScan))
	mux.Handle(apiPathRawHealth, h.withAuth(http.MethodGet, h.handleRawHealth))
}

type httpAPI struct {
	pipeline *scanner.Pipeline
	audit    store.AuditStore
	objects  store.ObjectStore
	auth     AuthConfig
}

func (h *httpAPI) withAuth(allowedMethod string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := ValidateBearerToken(r.Header.Get(HeaderAuthorization), h.auth); err != nil {
			w.Header().Set(headerWWWAuthenticate, bearerChallenge)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", model.ReasonNone)
			return
		}
		if r.Method != allowedMethod {
			w.Header().Set(headerAllow, allowedMethod)
			writeJSONError(w, http.StatusMethodNotAllowed, fmt.Sprintf("method %s not allowed", r.Method), model.ReasonNone)
			return
		}
		next(w, r)
	})
}

func (h *httpAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := h.pipeline.Status(r.Context())
	resp := BuildStatusResponse(st)

	statusCode := http.StatusOK
	if !st.Ready {
		statusCode = http.StatusServiceUnavailable
	}
	writeJSON(w, statusCode, resp)
}

func (h *httpAPI) handleRawHealth(w http.ResponseWriter, r *http.Request) {
	if h.pipeline == nil {
		writeJSON(w, http.StatusServiceUnavailable, RawHealthResponse{
			Status: rawHealthStatusUnhealthy,
			Detail: "scan pipeline is not configured",
		})
		return
	}

	st := h.pipeline.Status(r.Context())
	sigsUpdated := formatRawSignaturesUpdated(st)
	if !st.Ready {
		detail := strings.TrimSpace(st.Detail)
		if detail == "" {
			detail = rawHealthUnavailableDetail
		}
		writeJSON(w, http.StatusServiceUnavailable, RawHealthResponse{
			Status:            rawHealthStatusUnhealthy,
			SignaturesUpdated: sigsUpdated,
			Detail:            detail,
		})
		return
	}

	writeJSON(w, http.StatusOK, RawHealthResponse{
		Status:            rawHealthStatusOK,
		SignaturesUpdated: sigsUpdated,
	})
}

func (h *httpAPI) handleRawScan(w http.ResponseWriter, r *http.Request) {
	if h.pipeline == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scan pipeline is not configured", model.ReasonScannerError)
		return
	}

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get(headerContentType))), multipartContentTypePrefix) {
		writeJSONError(w, http.StatusBadRequest, "raw scan endpoint does not accept multipart uploads; send raw body bytes", model.ReasonNone)
		return
	}

	tenant := defaultRawTenant
	if rawTenant := strings.TrimSpace(r.Header.Get(headerRawTenant)); rawTenant != "" {
		validated, err := ValidateTenant(rawTenant)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
			return
		}
		tenant = validated
	}

	filename, err := sanitizeRawFilename(r.Header.Get(headerRawFilename))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	rawBody := r.Body
	if rawBody == nil {
		rawBody = http.NoBody
	}
	limitedBody := http.MaxBytesReader(w, rawBody, maxRawScanBodyBytes)
	res := h.pipeline.ScanBytes(r.Context(), tenant, filename, limitedBody)
	writeJSON(w, http.StatusOK, buildRawScanResponse(res, h.pipeline.ZeroRetention()))
}

func formatRawSignaturesUpdated(st engine.StatusInfo) string {
	if !st.SigTimestamp.IsZero() {
		return st.SigTimestamp.UTC().Format(time.RFC3339)
	}
	if st.Ready {
		ts := time.Now().UTC()
		if st.SigAge > 0 {
			ts = ts.Add(-st.SigAge)
		}
		return ts.Format(time.RFC3339)
	}
	return ""
}

func sanitizeRawFilename(raw string) (string, error) {
	for _, r := range raw {
		if r < asciiControlLimit || r == asciiDEL {
			return "", errors.New("validate X-Filename: control characters are not permitted")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultUploadFilename, nil
	}
	base := path.Base(strings.ReplaceAll(trimmed, "\\", "/"))
	if base == dotSegment || base == parentSegment || base == "/" {
		return defaultUploadFilename, nil
	}
	return base, nil
}

func buildRawScanResponse(res model.ScanResult, zeroRetention bool) RawScanResponse {
	if res.Verdict == model.VerdictClean {
		if zeroRetention {
			return RawScanResponse{
				Result: rawResultClean,
				ScanID: res.ScanID,
				SHA256: res.OriginalSHA256,
			}
		}
		if strings.TrimSpace(res.StorageRef) != "" {
			return RawScanResponse{
				Result:     rawResultClean,
				ScanID:     res.ScanID,
				StorageRef: res.StorageRef,
				SHA256:     res.DeliveredSHA256,
			}
		}
	}
	result := rawScanResultLabel(res.Verdict)
	reason := res.Reason
	detail := strings.TrimSpace(res.Detail)
	if res.Verdict == model.VerdictClean {
		// Invariant: fail closed if a clean verdict somehow lacks a clean storage reference.
		result = rawResultError
		if reason == model.ReasonNone {
			reason = model.ReasonScannerError
		}
		if detail == "" {
			detail = "clean disposition missing storage reference"
		}
	}
	return RawScanResponse{
		Result: result,
		Reason: reason,
		Detail: detail,
		Threat: rawScanThreat(res, result),
		ScanID: res.ScanID,
	}
}

func rawScanResultLabel(v model.Verdict) string {
	switch v {
	case model.VerdictClean:
		return rawResultClean
	case model.VerdictInfected:
		return rawResultInfected
	case model.VerdictBlocked:
		return rawResultBlocked
	case model.VerdictSuspect:
		return rawResultSuspect
	default:
		return rawResultError
	}
}

func rawScanThreat(res model.ScanResult, fallback string) string {
	if rule := strings.TrimSpace(res.ThreatRule); rule != "" {
		return rule
	}
	if detail := strings.TrimSpace(res.Detail); detail != "" {
		return detail
	}
	if reason := strings.TrimSpace(string(res.Reason)); reason != "" {
		return reason
	}
	return fallback
}

func (h *httpAPI) handleScanUpload(w http.ResponseWriter, r *http.Request) {
	if h.pipeline == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scan pipeline is not configured", model.ReasonScannerError)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBodyBytes)
	zeroRetention := h.pipeline.ZeroRetention()
	if !zeroRetention {
		defer cleanupMultipartForm(r)
	}
	maxParts, maxHeaders, err := parseScanMultipart(r, zeroRetention)
	if err != nil {
		writeMultipartError(w, err)
		return
	}
	if zeroRetention {
		h.handleZeroRetentionScanUpload(w, r, maxParts, maxHeaders)
		return
	}

	tenant, err := ValidateTenant(r.FormValue(formFieldTenant))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	file, header, err := r.FormFile(formFieldFile)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("missing multipart file field %q: %v", formFieldFile, err), model.ReasonNone)
		return
	}
	defer func() { _ = file.Close() }()

	res := h.pipeline.ScanBytes(r.Context(), tenant, uploadFilename(header.Filename), file)
	writeJSON(w, http.StatusOK, res)
}

// handleZeroRetentionScanUpload streams the first "file" part into the pipeline's one
// tracked copy, so ParseMultipartForm never spills a second copy under TMPDIR.
// The whole form is validated before ScanStagedUpload; a rejected request releases
// the copy before replying.
func (h *httpAPI) handleZeroRetentionScanUpload(w http.ResponseWriter, r *http.Request, maxParts, maxHeaders int64) {
	form := &streamedForm{values: make(url.Values)}
	if err := h.streamMultipartForm(r, form, maxParts, maxHeaders); err != nil {
		form.release()
		writeMultipartError(w, err)
		return
	}

	tenant, err := ValidateTenant(r.FormValue(formFieldTenant))
	if err != nil {
		form.release()
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}
	if !form.hasFile {
		form.release()
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("missing multipart file field %q: %v", formFieldFile, http.ErrMissingFile), model.ReasonNone)
		return
	}

	res := h.pipeline.ScanStagedUpload(r.Context(), tenant, form.upload)
	writeJSON(w, http.StatusOK, res)
}

// streamedForm holds the multipart values and the staged first "file" part of one request.
type streamedForm struct {
	values  url.Values
	upload  scanner.StagedUpload
	hasFile bool
}

// release removes the staged copy of a rejected request. No scan ID exists yet, so a
// failed removal is logged under a fresh request ID with the copy's path.
func (f *streamedForm) release() {
	err := f.upload.Release()
	if err == nil {
		return
	}
	var cleanupErr intake.ErrCleanupFailed
	tempPath := ""
	if errors.As(err, &cleanupErr) {
		tempPath = cleanupErr.Path
	}
	slog.Error("release rejected upload temp copy failed", "request_id", requestIDPrefix+rand.Text(), "stage", stageTempCleanup, "path", tempPath, "error", err)
}

// streamMultipartForm parses r like ParseMultipartForm(multipartMaxMemory): query values
// keep FormValue precedence, a query parse error is returned after a successful body
// parse, and multipart values are appended to r.Form and r.PostForm.
func (h *httpAPI) streamMultipartForm(r *http.Request, form *streamedForm, maxParts, maxHeaders int64) error {
	parseFormErr := r.ParseForm()
	mr, err := formDataReader(r)
	if err != nil {
		return err
	}
	if err := h.readStreamedForm(mr, form, maxParts, maxHeaders); err != nil {
		return err
	}
	for k, v := range form.values {
		r.Form[k] = append(r.Form[k], v...)
		r.PostForm[k] = append(r.PostForm[k], v...)
	}
	return parseFormErr
}

// formDataReader accepts only multipart/form-data, as ParseMultipartForm does.
func formDataReader(r *http.Request) (*formReader, error) {
	ct := r.Header.Get(headerContentType)
	if ct == "" {
		return nil, http.ErrNotMultipart
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != multipartFormDataType {
		return nil, http.ErrNotMultipart
	}
	boundary, ok := params[multipartBoundaryParam]
	if !ok {
		return nil, http.ErrMissingBoundary
	}
	return newFormReader(r.Body, boundary), nil
}

// readStreamedForm mirrors mime/multipart Reader.ReadForm accounting (part count,
// aggregate file-header count, and the memory budget for values and metadata) but
// never buffers or spills file content: the first "file" part is staged and every
// other file part is drained.
func (h *httpAPI) readStreamedForm(mr *formReader, form *streamedForm, maxParts, maxHeaders int64) error {
	maxFileMemoryBytes := int64(multipartMaxMemory)
	maxMemoryBytes := int64(multipartMaxMemory) + multipartValueReserveBytes
	for {
		p, err := mr.nextPart(maxMemoryBytes, maxHeaders)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if maxParts <= 0 {
			return multipart.ErrMessageTooLarge
		}
		maxParts--

		name := p.disposition.FormName()
		if name == "" {
			continue
		}
		filename := p.disposition.FileName()
		maxMemoryBytes -= int64(len(name)) + multipartMapEntryOverhead
		if maxMemoryBytes < 0 {
			return multipart.ErrMessageTooLarge
		}

		if filename == "" {
			var b bytes.Buffer
			n, err := io.CopyN(&b, p, maxMemoryBytes+1)
			if err != nil && err != io.EOF {
				return err
			}
			maxMemoryBytes -= n
			if maxMemoryBytes < 0 {
				return multipart.ErrMessageTooLarge
			}
			form.values[name] = append(form.values[name], b.String())
			continue
		}

		maxMemoryBytes -= mimeHeaderSize(p.header) + multipartMapEntryOverhead + multipartFileHeaderSize
		if maxMemoryBytes < 0 {
			return multipart.ErrMessageTooLarge
		}
		for _, v := range p.header {
			maxHeaders -= int64(len(v))
		}
		n, err := h.consumeFilePart(form, name, filename, p)
		if err != nil {
			return err
		}
		// ReadForm keeps a file in memory, charging both budgets, only when it fits.
		if n <= maxFileMemoryBytes {
			maxFileMemoryBytes -= n
			maxMemoryBytes -= n
		}
	}
}

// consumeFilePart stages the first "file" part and drains the rest of every file part,
// returning the part size. A part read error (malformed body or the body cap) is
// returned even when StageUpload saw it first.
func (h *httpAPI) consumeFilePart(form *streamedForm, name, filename string, p io.Reader) (int64, error) {
	part := &partReadRecorder{r: p}
	if name == formFieldFile && !form.hasFile {
		form.hasFile = true
		form.upload = h.pipeline.StageUpload(uploadFilename(filename), part)
		if part.err != nil {
			return part.n, part.err
		}
	}
	// StageUpload stops after intake.MaxFileSize+1 bytes; the rest is still form input.
	if _, err := io.Copy(io.Discard, part); err != nil {
		return part.n, err
	}
	return part.n, nil
}

// partReadRecorder counts part bytes and keeps the first non-EOF read error, which
// StageUpload otherwise folds into an opaque staging error.
type partReadRecorder struct {
	r   io.Reader
	n   int64
	err error
}

func (p *partReadRecorder) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if err != nil && err != io.EOF && p.err == nil {
		p.err = err
	}
	return n, err
}

// readMIMEHeader is the header parser ReadForm uses: it charges every original header
// line against the remaining memory and header budgets as it reads. The public
// NextPart and NextRawPart pass it a fixed 10 MiB cap instead. Go keeps this symbol
// for linkname callers (go.dev/issue/67401).
//
//go:linkname readMIMEHeader net/textproto.readMIMEHeader
func readMIMEHeader(r *textproto.Reader, maxMemory, maxHeaders int64) (textproto.MIMEHeader, error)

// Third-party code: formReader through matchAfterPrefix below, and the ReadForm
// accounting in readStreamedForm and mimeHeaderSize, are adapted from the Go
// standard library (src/mime/multipart, Copyright 2010-2011 The Go Authors),
// BSD 3-Clause License. See gateway/THIRD_PARTY_NOTICES.md for the full text.
//
// formReader is mime/multipart's Reader with ReadForm's part iterator, which passes
// the form's remaining budgets to readMIMEHeader. Boundary scanning is unchanged.
type formReader struct {
	buf       *bufio.Reader
	current   *formPart
	partsRead int

	nl               []byte // "\r\n" or "\n" (set after seeing the first boundary line)
	nlDashBoundary   []byte // nl + "--boundary"
	dashBoundaryDash []byte // "--boundary--"
	dashBoundary     []byte // "--boundary"
}

func newFormReader(r io.Reader, boundary string) *formReader {
	b := []byte(multipartNewline + multipartDashes + boundary + multipartDashes)
	return &formReader{
		buf:              bufio.NewReaderSize(&stickyErrorReader{r: r}, multipartPeekBufferSize),
		nl:               b[:len(multipartNewline)],
		nlDashBoundary:   b[:len(b)-len(multipartDashes)],
		dashBoundaryDash: b[len(multipartNewline):],
		dashBoundary:     b[len(multipartNewline) : len(b)-len(multipartDashes)],
	}
}

// stickyErrorReader never reads again after its reader returned an error.
type stickyErrorReader struct {
	r   io.Reader
	err error
}

func (r *stickyErrorReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	var n int
	n, r.err = r.r.Read(p)
	return n, r.err
}

// formPart is one part as ReadForm sees it: a quoted-printable body is decoded and its
// encoding header removed after the header budget check.
type formPart struct {
	header      textproto.MIMEHeader
	disposition *multipart.Part // Header only; parses Content-Disposition like NextPart
	mr          *formReader
	body        io.Reader

	n       int   // known data bytes waiting in mr.buf
	total   int64 // data bytes already read
	err     error // error to return when n == 0
	readErr error // read error observed from mr.buf
}

func (r *formReader) nextPart(maxMemory, maxHeaders int64) (*formPart, error) {
	if r.current != nil {
		r.current.close()
	}
	if string(r.dashBoundary) == multipartDashes {
		return nil, errors.New("multipart: boundary is empty")
	}
	expectNewPart := false
	for {
		line, err := r.buf.ReadSlice('\n')
		if err == io.EOF && r.isFinalBoundary(line) {
			return nil, io.EOF
		}
		if err != nil {
			return nil, fmt.Errorf("multipart: NextPart: %w", err)
		}
		if r.isBoundaryDelimiterLine(line) {
			r.partsRead++
			p, err := r.newPart(maxMemory, maxHeaders)
			if err != nil {
				return nil, err
			}
			r.current = p
			return p, nil
		}
		if r.isFinalBoundary(line) {
			return nil, io.EOF
		}
		if expectNewPart {
			return nil, fmt.Errorf("multipart: expecting a new Part; got line %q", string(line))
		}
		if r.partsRead == 0 {
			continue // preamble
		}
		if bytes.Equal(line, r.nl) {
			expectNewPart = true
			continue
		}
		return nil, fmt.Errorf("multipart: unexpected line in Next(): %q", line)
	}
}

func (r *formReader) newPart(maxMemory, maxHeaders int64) (*formPart, error) {
	header, err := readMIMEHeader(textproto.NewReader(r.buf), maxMemory, maxHeaders)
	if err != nil {
		if err.Error() == textprotoTooLargeMessage {
			return nil, multipart.ErrMessageTooLarge
		}
		return nil, err
	}
	p := &formPart{header: header, disposition: &multipart.Part{Header: header}, mr: r}
	p.body = formPartBody{p}
	if strings.EqualFold(header.Get(multipartTransferEncoding), multipartQuotedPrintable) {
		header.Del(multipartTransferEncoding)
		p.body = quotedprintable.NewReader(p.body)
	}
	return p, nil
}

// isFinalBoundary matches `^--boundary--[ \t]*(\r\n)?$`.
func (r *formReader) isFinalBoundary(line []byte) bool {
	if !bytes.HasPrefix(line, r.dashBoundaryDash) {
		return false
	}
	rest := skipLWSPChar(line[len(r.dashBoundaryDash):])
	return len(rest) == 0 || bytes.Equal(rest, r.nl)
}

func (r *formReader) isBoundaryDelimiterLine(line []byte) bool {
	if !bytes.HasPrefix(line, r.dashBoundary) {
		return false
	}
	rest := skipLWSPChar(line[len(r.dashBoundary):])
	// A first boundary line ending in a bare "\n" switches the reader to "\n" line ends.
	if r.partsRead == 0 && len(rest) == 1 && rest[0] == '\n' {
		r.nl = r.nl[1:]
		r.nlDashBoundary = r.nlDashBoundary[1:]
	}
	return bytes.Equal(rest, r.nl)
}

func skipLWSPChar(b []byte) []byte {
	return bytes.TrimLeft(b, " \t")
}

func (p *formPart) Read(d []byte) (int, error) {
	return p.body.Read(d)
}

// close skips the rest of the part. Like Part.Close it ignores read errors: a body
// that does not end at a boundary fails the next boundary search.
func (p *formPart) close() {
	_, _ = io.Copy(io.Discard, p)
}

// formPartBody reads raw part bytes up to the next boundary.
type formPartBody struct {
	p *formPart
}

func (pb formPartBody) Read(d []byte) (int, error) {
	p := pb.p
	br := p.mr.buf
	for p.n == 0 && p.err == nil {
		peek, _ := br.Peek(br.Buffered())
		p.n, p.err = scanUntilBoundary(peek, p.mr.dashBoundary, p.mr.nlDashBoundary, p.total, p.readErr)
		if p.n == 0 && p.err == nil {
			// Force buffered I/O to read more into the buffer.
			_, p.readErr = br.Peek(len(peek) + 1)
			if p.readErr == io.EOF {
				p.readErr = io.ErrUnexpectedEOF
			}
		}
	}
	if p.n == 0 {
		return 0, p.err
	}
	n, _ := br.Read(d[:min(len(d), p.n)])
	p.total += int64(n)
	p.n -= n
	if p.n == 0 {
		return n, p.err
	}
	return n, nil
}

// scanUntilBoundary returns how many bytes of buf belong to the part body and the
// error to return once they are read. At the start of a body (total == 0) a leading
// "--boundary" is recognized; elsewhere "\n--boundary" ends the body.
func scanUntilBoundary(buf, dashBoundary, nlDashBoundary []byte, total int64, readErr error) (int, error) {
	if total == 0 {
		if bytes.HasPrefix(buf, dashBoundary) {
			switch matchAfterPrefix(buf, dashBoundary, readErr) {
			case -1:
				return len(dashBoundary), nil
			case 0:
				return 0, nil
			case +1:
				return 0, io.EOF
			}
		}
		if bytes.HasPrefix(dashBoundary, buf) {
			return 0, readErr
		}
	}
	if i := bytes.Index(buf, nlDashBoundary); i >= 0 {
		switch matchAfterPrefix(buf[i:], nlDashBoundary, readErr) {
		case -1:
			return i + len(nlDashBoundary), nil
		case 0:
			return i, nil
		case +1:
			return i, io.EOF
		}
	}
	if bytes.HasPrefix(nlDashBoundary, buf) {
		return 0, readErr
	}
	// Bytes before the last "\n" are body; so is a tail that cannot start the boundary.
	i := bytes.LastIndexByte(buf, nlDashBoundary[0])
	if i >= 0 && bytes.HasPrefix(nlDashBoundary, buf[i:]) {
		return i, nil
	}
	return len(buf), readErr
}

// matchAfterPrefix reports +1 when the prefix is a boundary (followed by "--", space,
// tab, CR, LF or end of input), -1 when it is not, and 0 when more input is needed.
func matchAfterPrefix(buf, prefix []byte, readErr error) int {
	if len(buf) == len(prefix) {
		if readErr != nil {
			return +1
		}
		return 0
	}
	c := buf[len(prefix)]
	if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
		return +1
	}
	if c == '-' {
		if len(buf) == len(prefix)+1 {
			if readErr != nil {
				return -1 // prefix + "-" does not match
			}
			return 0
		}
		if buf[len(prefix)+1] == '-' {
			return +1
		}
	}
	return -1
}

// mimeHeaderSize is ReadForm's memory charge for a file part's header.
func mimeHeaderSize(header textproto.MIMEHeader) int64 {
	size := int64(multipartMIMEHeaderBase)
	for key, values := range header {
		size += int64(len(key)) + multipartMapEntryOverhead
		for _, v := range values {
			size += int64(len(v))
		}
	}
	return size
}

var defaultGoDebug = func() string {
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, setting := range info.Settings {
			if setting.Key == godebugBuildSetting {
				return setting.Value
			}
		}
	}
	return ""
}()

// parseScanMultipart uses the same ParseMultipartForm call site for retained
// uploads and for zero-retention GODEBUG probes. Go's bisect selectors depend
// on the caller stack. Only retained mode gives this parser the real body.
func parseScanMultipart(r *http.Request, zeroRetention bool) (int64, int64, error) {
	var parts, headers multipartLimit
	requests := [2]*http.Request{r}
	if zeroRetention {
		env := os.Getenv(godebugEnvVar)
		parts = godebugLimit(env, godebugMaxParts, defaultMultipartMaxParts, strconv.IntSize)
		headers = godebugLimit(env, godebugMaxHeaders, defaultMultipartMaxHeaders, 64)

		boundary := multipartDashes + multipartProbeBoundary
		closeBoundary := boundary + multipartDashes + multipartNewline
		requests[0] = nil
		if parts.low < parts.high {
			// Use empty, headerless parts so the header limit cannot affect this probe.
			body := strings.Repeat(boundary+multipartNewline+multipartNewline, int(parts.low+1))
			requests[0] = multipartProbe(body + closeBoundary)
		}
		if headers.low < headers.high {
			// An invalid header after the threshold detects the higher header
			// limit before ReadForm checks the part limit, even when it is zero.
			body := strings.Repeat(multipartProbeHeader+multipartNewline, int(headers.low+1))
			requests[1] = multipartProbe(boundary + multipartNewline + body + multipartProbeInvalid + multipartNewline)
		}
	}

	maxParts, maxHeaders := parts.low, headers.low
	for i, req := range requests {
		if req == nil {
			continue
		}
		err := req.ParseMultipartForm(multipartMaxMemory)
		if !zeroRetention {
			return 0, 0, err
		}
		if errors.Is(err, multipart.ErrMessageTooLarge) {
			continue // the lower limit was selected
		}
		if i == 0 && err == nil {
			maxParts = parts.high
			continue
		}
		var protocolErr textproto.ProtocolError
		if i == 1 && errors.As(err, &protocolErr) {
			maxHeaders = headers.high
			continue
		}
		return 0, 0, fmt.Errorf("resolve multipart GODEBUG limit: unexpected probe result %v", err)
	}
	return maxParts, maxHeaders, nil
}

type multipartLimit struct {
	low, high int64
}

// A plain override has a single budget. With a selector, Go chooses between
// the override and the default; testing one past the lower limit is enough.
func godebugLimit(env, key string, def int64, bitSize int) multipartLimit {
	setting := ""
	for _, settings := range []string{defaultGoDebug, env} {
		for kv := range strings.SplitSeq(settings, godebugSettingSep) {
			if k, v, ok := strings.Cut(kv, godebugValueSep); ok && k == key {
				setting = v
			}
		}
	}
	value, selector, _ := strings.Cut(setting, godebugBisectSep)
	override, err := strconv.ParseInt(value, 10, bitSize)
	switch {
	case err != nil || override < 0:
		return multipartLimit{def, def}
	case selector == "":
		return multipartLimit{override, override}
	default:
		return multipartLimit{min(override, def), max(override, def)}
	}
}

func multipartProbe(body string) *http.Request {
	return &http.Request{
		Header: http.Header{headerContentType: {multipartFormDataType + "; boundary=" + multipartProbeBoundary}},
		Body:   io.NopCloser(strings.NewReader(body)),
	}
}

func uploadFilename(raw string) string {
	filename := strings.TrimSpace(raw)
	if filename == "" {
		return defaultUploadFilename
	}
	return filename
}

func writeMultipartError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "multipart upload exceeds maximum body limit", model.ReasonOversize)
		return
	}
	writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart upload: %v", err), model.ReasonNone)
}

func (h *httpAPI) handleScanPath(w http.ResponseWriter, r *http.Request) {
	if h.pipeline == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scan pipeline is not configured", model.ReasonScannerError)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req model.ScanRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "json request exceeds maximum body limit", model.ReasonOversize)
			return
		}
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid scan-path json body: %v", err), model.ReasonNone)
		return
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid scan-path json body: unexpected trailing data", model.ReasonNone)
		return
	}

	tenant, err := ValidateTenant(req.Tenant)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeJSONError(w, http.StatusBadRequest, "scan-path request requires non-empty path", model.ReasonPathRejected)
		return
	}

	batch := h.pipeline.ScanPath(r.Context(), tenant, req.Path)
	writeJSON(w, http.StatusOK, batch)
}

func (h *httpAPI) handleListScans(w http.ResponseWriter, r *http.Request) {
	if h.audit == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "audit store is not configured", model.ReasonScannerError)
		return
	}

	limit, tenant, err := parseListQueryParams(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	records, err := h.audit.ListRecent(r.Context(), limit, tenant)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list recent scans failed: %v", err), model.ReasonScannerError)
		return
	}
	if records == nil {
		records = []model.AuditRecord{}
	}

	writeJSON(w, http.StatusOK, ScansResponse{
		Scans: records,
		Count: len(records),
	})
}

func (h *httpAPI) handleRescan(w http.ResponseWriter, r *http.Request) {
	if h.pipeline == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scan pipeline is not configured", model.ReasonScannerError)
		return
	}

	var req RescanRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		err := dec.Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "json request exceeds maximum body limit", model.ReasonOversize)
				return
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid rescan json body: %v", err), model.ReasonNone)
			return
		}
		if err == nil {
			var trailing any
			if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
				writeJSONError(w, http.StatusBadRequest, "invalid rescan json body: unexpected trailing data", model.ReasonNone)
				return
			}
		}
	}

	opts, err := validateRescanRequest(&req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	summary, err := h.pipeline.RescanClean(r.Context(), opts)
	if err != nil {
		statusCode, reason := classifyRescanHTTPError(err)
		writeJSONError(w, statusCode, err.Error(), reason)
		return
	}
	if summary.SigVersions == nil {
		summary.SigVersions = []string{}
	}
	if summary.Incidents == nil {
		summary.Incidents = []model.IncidentRecord{}
	}
	writeJSON(w, http.StatusOK, summary)
}

func (h *httpAPI) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	incStore, err := requireIncidentStore(h.audit)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error(), model.ReasonScannerError)
		return
	}

	limit, tenant, err := parseListQueryParams(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	incidents, err := incStore.ListIncidents(r.Context(), limit, tenant)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list incidents failed: %v", err), model.ReasonScannerError)
		return
	}
	if incidents == nil {
		incidents = []model.IncidentRecord{}
	}

	writeJSON(w, http.StatusOK, IncidentsResponse{
		Incidents: incidents,
		Count:     len(incidents),
	})
}

func (h *httpAPI) handleListSandboxJobs(w http.ResponseWriter, r *http.Request) {
	sbxStore, err := requireSandboxStore(h.audit)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error(), model.ReasonScannerError)
		return
	}

	limit, tenant, err := parseListQueryParams(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	statusFilter, err := validateSandboxJobStatusFilter(r.URL.Query().Get(queryParamStatus))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonNone)
		return
	}

	jobs, err := sbxStore.ListSandboxJobs(r.Context(), limit, tenant, statusFilter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list sandbox jobs failed: %v", err), model.ReasonScannerError)
		return
	}
	if jobs == nil {
		jobs = []model.SandboxJob{}
	}

	writeJSON(w, http.StatusOK, SandboxJobsResponse{
		Jobs:  jobs,
		Count: len(jobs),
	})
}

func (h *httpAPI) handleGetSandboxJob(w http.ResponseWriter, r *http.Request) {
	sbxStore, err := requireSandboxStore(h.audit)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error(), model.ReasonScannerError)
		return
	}

	rawID := strings.TrimPrefix(r.URL.Path, apiPathSandboxJobsPrefix)
	escapedID := strings.TrimPrefix(r.URL.EscapedPath(), apiPathSandboxJobsPrefix)
	jobID, err := validateSandboxJobID(rawID, escapedID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error(), model.ReasonPathRejected)
		return
	}

	job, err := sbxStore.GetSandboxJob(r.Context(), jobID)
	if err != nil {
		if errors.Is(err, store.ErrSandboxJobNotFound) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("sandbox job %q not found", jobID), model.ReasonNone)
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("get sandbox job %q failed: %v", jobID, err), model.ReasonScannerError)
		return
	}

	writeJSON(w, http.StatusOK, job)
}

func (h *httpAPI) handleCleanDownload(w http.ResponseWriter, r *http.Request) {
	zeroRetention := h.pipeline.ZeroRetention()
	if h.objects == nil && !zeroRetention {
		writeJSONError(w, http.StatusServiceUnavailable, "object store is not configured", model.ReasonScannerError)
		return
	}

	key := strings.TrimPrefix(r.URL.Path, apiPathCleanPrefix)
	escapedKey := strings.TrimPrefix(r.URL.EscapedPath(), apiPathCleanPrefix)
	if key == "" {
		writeJSONError(w, http.StatusNotFound, "clean object key not specified", model.ReasonNone)
		return
	}
	if err := validateCleanDownloadKey(key, escapedKey); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error(), model.ReasonPathRejected)
		return
	}
	// Zero retention never opens the retained store, so a key the store would
	// refuse (a symlink) is also 404 here; the request-path 403 guards above still apply.
	if zeroRetention {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("clean object %q not found", key), model.ReasonNone)
		return
	}

	rc, meta, err := h.objects.OpenClean(r.Context(), key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("clean object %q not found", key), model.ReasonNone)
			return
		}
		if isCleanKeyAccessDenied(err) {
			writeJSONError(w, http.StatusForbidden, fmt.Sprintf("access denied for key %q: %v", key, err), model.ReasonPathRejected)
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("open clean object %q failed: %v", key, err), model.ReasonScannerError)
		return
	}
	defer func() { _ = rc.Close() }()

	for hk, hv := range meta.Headers {
		if strings.EqualFold(hk, headerContentDisposition) || strings.EqualFold(hk, headerNoSniff) || strings.EqualFold(hk, headerContentType) {
			continue
		}
		w.Header().Set(hk, hv)
	}

	contentType := strings.TrimSpace(meta.ContentType)
	if contentType == "" {
		contentType = contentTypeOctetStream
	}
	w.Header().Set(headerContentType, contentType)
	w.Header().Set(headerContentDisposition, fmt.Sprintf(`attachment; filename="%s"`, sanitizeAttachmentName(meta.Filename, key)))
	w.Header().Set(headerNoSniff, noSniffValue)
	w.Header().Set(headerCacheControl, cacheNoStoreValue)
	w.WriteHeader(http.StatusOK)

	if _, err := io.Copy(w, rc); err != nil {
		slog.Warn("stream clean download interrupted", "key", key, "error", err)
	}
}

func hasForbiddenRawPrefixRequest(r *http.Request, prefix string) bool {
	candidates := collectRawRequestPaths(r)
	targetsPrefix := false
	for _, candidate := range candidates {
		if strings.HasPrefix(candidate, prefix) || strings.HasPrefix(path.Clean(candidate), prefix) {
			targetsPrefix = true
			break
		}
	}
	if !targetsPrefix {
		return false
	}
	for _, candidate := range candidates {
		if hasForbiddenPathTokens(candidate) || hasDotPathSegment(candidate) {
			return true
		}
	}
	return false
}

func collectRawRequestPaths(r *http.Request) []string {
	var candidates []string
	if uriPath := extractRequestURIPath(r.RequestURI); uriPath != "" {
		candidates = append(candidates, uriPath)
	}
	if r.URL != nil {
		if r.URL.RawPath != "" {
			candidates = append(candidates, r.URL.RawPath)
		}
		if r.URL.Path != "" {
			candidates = append(candidates, r.URL.Path)
		}
	}
	return candidates
}

// extractRequestURIPath strips query/fragment and any absolute-form authority from
// r.RequestURI without decoding percent-escapes or collapsing dot segments.
func extractRequestURIPath(rawURI string) string {
	if rawURI == "" {
		return ""
	}
	trimmed := rawURI
	if before, _, found := strings.Cut(trimmed, "?"); found {
		trimmed = before
	}
	if before, _, found := strings.Cut(trimmed, "#"); found {
		trimmed = before
	}
	if !strings.HasPrefix(trimmed, "/") {
		if schemeIdx := strings.Index(trimmed, uriSchemeDelim); schemeIdx >= 0 {
			firstSlash := strings.IndexByte(trimmed, '/')
			if firstSlash < 0 || schemeIdx < firstSlash {
				rest := trimmed[schemeIdx+len(uriSchemeDelim):]
				if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
					return rest[slashIdx:]
				}
				return "/"
			}
		}
	}
	return trimmed
}

func hasForbiddenPathTokens(raw string) bool {
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return true
	}
	lower := strings.ToLower(raw)
	return strings.Contains(lower, encodedDotLower) ||
		strings.Contains(lower, encodedSlashLower) ||
		strings.Contains(lower, encodedBackslashLower)
}

func hasDotPathSegment(raw string) bool {
	for _, seg := range strings.Split(raw, "/") {
		if seg == dotSegment || seg == parentSegment {
			return true
		}
	}
	return false
}

func parseListQueryParams(r *http.Request) (int, string, error) {
	q := r.URL.Query()
	limit := defaultAuditListLimit
	if rawLimit := strings.TrimSpace(q.Get(queryParamLimit)); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > maxAuditListLimit {
			return 0, "", fmt.Errorf("invalid limit %q: must be between 1 and %d", rawLimit, maxAuditListLimit)
		}
		limit = parsed
	}

	tenant := ""
	if rawTenant := q.Get(formFieldTenant); rawTenant != "" {
		validated, err := ValidateTenant(rawTenant)
		if err != nil {
			return 0, "", err
		}
		tenant = validated
	}
	return limit, tenant, nil
}

func requireIncidentStore(audit store.AuditStore) (store.IncidentStore, error) {
	if audit == nil {
		return nil, errors.New("audit store is not configured")
	}
	incStore, ok := audit.(store.IncidentStore)
	if !ok {
		return nil, errors.New("audit store does not implement incident queries")
	}
	return incStore, nil
}

func requireSandboxStore(audit store.AuditStore) (store.SandboxStore, error) {
	if audit == nil {
		return nil, errors.New("audit store is not configured")
	}
	sbxStore, ok := audit.(store.SandboxStore)
	if !ok {
		return nil, errors.New("audit store does not implement sandbox job queries")
	}
	return sbxStore, nil
}

func validateSandboxJobStatusFilter(raw string) (model.SandboxJobStatus, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	status := model.SandboxJobStatus(trimmed)
	if !status.IsValid() || trimmed != raw {
		return "", fmt.Errorf("invalid sandbox job status %q", raw)
	}
	return status, nil
}

func validateSandboxJobID(raw, escaped string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) == "" {
		return "", errors.New("validate sandbox job_id: job_id must not be empty")
	}
	if len(raw) > maxSandboxJobIDLen {
		return "", fmt.Errorf("validate sandbox job_id: job_id length %d exceeds max %d", len(raw), maxSandboxJobIDLen)
	}
	if hasForbiddenPathTokens(escaped) || hasForbiddenPathTokens(raw) {
		return "", fmt.Errorf("validate sandbox job_id %q: contains forbidden traversal encoding or path characters", raw)
	}
	if raw == dotSegment || raw == parentSegment || strings.Contains(raw, parentSegment) || strings.ContainsRune(raw, '/') {
		return "", fmt.Errorf("validate sandbox job_id %q: path traversal sequences are not permitted", raw)
	}
	if !isValidIdentifierChars(raw) {
		return "", fmt.Errorf("validate sandbox job_id %q: contains invalid characters", raw)
	}
	return raw, nil
}

func isValidIdentifierChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return false
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validateRescanRequest(req *RescanRequest) (scanner.RescanOptions, error) {
	if req == nil {
		return scanner.RescanOptions{}, nil
	}
	prefix, err := validateRescanPrefix(req.Prefix)
	if err != nil {
		return scanner.RescanOptions{}, err
	}
	tenant := ""
	if req.Tenant != "" {
		validated, err := ValidateTenant(req.Tenant)
		if err != nil {
			return scanner.RescanOptions{}, err
		}
		tenant = validated
	}
	return scanner.RescanOptions{
		Prefix: prefix,
		Tenant: tenant,
	}, nil
}

func validateRescanPrefix(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("validate rescan prefix: prefix must not be whitespace-only")
	}
	if hasForbiddenPathTokens(raw) {
		return "", errors.New("validate rescan prefix: contains forbidden traversal encoding or path characters")
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" {
		return "", errors.New("validate rescan prefix: prefix must not be root slash")
	}
	if err := validateCleanKeyPath(trimmed); err != nil {
		return "", fmt.Errorf("validate rescan prefix: %w", err)
	}
	return raw, nil
}

func validateCleanDownloadKey(key, escapedKey string) error {
	if hasForbiddenPathTokens(escapedKey) {
		return errors.New("clean object key contains forbidden traversal encoding or path characters")
	}
	return validateCleanKeyPath(key)
}

func validateCleanKeyPath(key string) error {
	if hasForbiddenPathTokens(key) {
		return errors.New("clean object key contains forbidden traversal encoding or path characters")
	}
	if strings.HasPrefix(key, "/") {
		return errors.New("clean object key contains invalid path characters")
	}
	parts := strings.Split(key, "/")
	for _, seg := range parts {
		if seg == "" || seg == dotSegment || seg == parentSegment {
			return fmt.Errorf("clean object key %q contains invalid path segment", key)
		}
	}
	if strings.EqualFold(parts[0], quarantineSegment) {
		return errors.New("quarantine objects cannot be downloaded")
	}
	last := parts[len(parts)-1]
	if strings.HasSuffix(last, reservedMetaExt) || strings.HasSuffix(last, reservedEncExt) {
		return errors.New("reserved object suffix cannot be downloaded")
	}
	return nil
}

type rescanErrKind uint8

const (
	rescanErrInternal rescanErrKind = iota
	rescanErrInvalid
	rescanErrStale
	rescanErrUnavailable
)

func classifyRescanError(err error) (rescanErrKind, model.Reason) {
	if err == nil {
		return rescanErrInternal, model.ReasonNone
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return rescanErrUnavailable, model.ReasonScannerError
	}
	msg := err.Error()
	if strings.Contains(msg, string(model.ReasonStaleSignatures)) ||
		strings.Contains(msg, "scanner signatures expired") {
		return rescanErrStale, model.ReasonStaleSignatures
	}
	if strings.Contains(msg, "scanner not ready") ||
		strings.Contains(msg, "engine scan error (scanner_error)") ||
		strings.Contains(msg, "is not configured") ||
		strings.Contains(msg, "does not implement") {
		return rescanErrUnavailable, model.ReasonScannerError
	}
	if strings.Contains(msg, "invalid tenant filter") ||
		strings.Contains(msg, "tenant filter must not be whitespace-only") {
		return rescanErrInvalid, model.ReasonNone
	}
	return rescanErrInternal, model.ReasonScannerError
}

func classifyRescanHTTPError(err error) (int, model.Reason) {
	kind, reason := classifyRescanError(err)
	switch kind {
	case rescanErrInvalid:
		return http.StatusBadRequest, reason
	case rescanErrStale, rescanErrUnavailable:
		return http.StatusServiceUnavailable, reason
	default:
		return http.StatusInternalServerError, reason
	}
}

func isCleanKeyAccessDenied(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "quarantine") ||
		strings.Contains(msg, "escapes") ||
		strings.Contains(msg, "symlink") ||
		strings.Contains(msg, "invalid path") ||
		strings.Contains(msg, "reserved object suffix") ||
		strings.Contains(msg, "must be relative") ||
		strings.Contains(msg, "not a regular file")
}

func sanitizeAttachmentName(metaFilename, key string) string {
	candidate := strings.TrimSpace(metaFilename)
	if candidate == "" {
		candidate = path.Base(key)
	}
	candidate = path.Base(strings.ReplaceAll(candidate, "\\", "/"))
	var b strings.Builder
	b.Grow(len(candidate))
	for _, r := range candidate {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == ';' || r == '/' {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" || cleaned == dotSegment || cleaned == parentSegment {
		return defaultDownloadName
	}
	return cleaned
}

func cleanupMultipartForm(r *http.Request) {
	if r != nil && r.MultipartForm != nil {
		if err := r.MultipartForm.RemoveAll(); err != nil {
			slog.Error("remove multipart upload temporary files failed", "error", err)
		}
	}
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set(headerContentType, contentTypeJSON)
	w.Header().Set(headerCacheControl, cacheNoStoreValue)
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Warn("encode http json response failed", "status", statusCode, "error", err)
	}
}

func writeJSONError(w http.ResponseWriter, statusCode int, message string, reason model.Reason) {
	writeJSON(w, statusCode, errorResponse{
		Error:  message,
		Reason: reason,
	})
}
