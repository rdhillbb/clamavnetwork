// Package wire provides pure-Go REST HTTP and wire-level gRPC JSON clients
// plus canonical DTOs matching gateway/docs/API-AND-INTERFACE-GUIDE.md without
// importing any gateway/internal package.
package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
)

const (
	// API route paths matching gateway/internal/api/http.go.
	APIPathStatus      = "/api/status"
	APIPathScan        = "/api/scan"
	APIPathScanPath    = "/api/scan-path"
	APIPathScans       = "/api/scans"
	APIPathCleanPrefix = "/api/clean/"

	// gRPC service and method paths matching gateway/proto/scangate.proto.
	GRPCServiceName      = "scangate.v1.ScanGateway"
	GRPCMethodScanStream = "/" + GRPCServiceName + "/ScanStream"
	GRPCMethodScanPath   = "/" + GRPCServiceName + "/ScanPath"
	GRPCMethodStatus     = "/" + GRPCServiceName + "/Status"
	JSONCodecName        = "json"

	// DefaultGRPCChunkSize is the documented 64 KiB client streaming chunk size.
	DefaultGRPCChunkSize = 64 * 1024

	// Header and metadata constants matching gateway/internal/api/auth.go.
	HeaderAuthorization = "Authorization"
	BearerScheme        = "Bearer"
	GRPCAuthMetadataKey = "authorization"

	// Freshness level values documented in API-AND-INTERFACE-GUIDE.md.
	FreshnessOK          = "ok"
	FreshnessWarn        = "warn"
	FreshnessCritical    = "critical"
	FreshnessExpired     = "expired"
	FreshnessUnreachable = "unreachable"

	formFieldTenant     = "tenant"
	formFieldFile       = "file"
	queryParamLimit     = "limit"
	headerContentType   = "Content-Type"
	contentTypeJSON     = "application/json; charset=utf-8"
	maxTenantLen        = 64
	dotSegment          = "."
	parentSegment       = ".."
	defaultHTTPTimeout  = 60 * time.Second
	maxErrorBodyPreview = 512
	grpcScanStreamName  = "ScanStream"
)

func init() {
	// Register the JSON codec once so external Go callers require no protoc codegen.
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func (jsonCodec) Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

func (jsonCodec) Name() string {
	return JSONCodecName
}

// Verdict represents the final fail-closed disposition of a scanned artifact.
type Verdict string

const (
	VerdictClean    Verdict = "CLEAN"
	VerdictBlocked  Verdict = "BLOCKED"
	VerdictInfected Verdict = "INFECTED"
	VerdictSuspect  Verdict = "SUSPECT"
	VerdictError    Verdict = "ERROR"
)

var validVerdicts = map[Verdict]struct{}{
	VerdictClean:    {},
	VerdictBlocked:  {},
	VerdictInfected: {},
	VerdictSuspect:  {},
	VerdictError:    {},
}

// AllVerdicts returns the canonical ordered list of all five Verdict values.
func AllVerdicts() []Verdict {
	return []Verdict{
		VerdictClean,
		VerdictBlocked,
		VerdictInfected,
		VerdictSuspect,
		VerdictError,
	}
}

// IsValid reports whether v is one of the five canonical Verdict values.
func (v Verdict) IsValid() bool {
	_, ok := validVerdicts[v]
	return ok
}

// MayReleaseClean reports whether a scan verdict permits clean object release.
func (v Verdict) MayReleaseClean() bool {
	return v == VerdictClean
}

// Reason identifies why an artifact was refused, held, or failed scanning.
type Reason string

const (
	ReasonNone            Reason = ""
	ReasonMalware         Reason = "malware"
	ReasonMacros          Reason = "macros"
	ReasonActiveContent   Reason = "active_content"
	ReasonEncrypted       Reason = "encrypted"
	ReasonOversize        Reason = "oversize"
	ReasonWrongType       Reason = "wrong_type"
	ReasonStaleSignatures Reason = "stale_signatures"
	ReasonPathRejected    Reason = "path_rejected"
	ReasonUnrebuildable   Reason = "unrebuildable"
	ReasonScannerError    Reason = "scanner_error"
)

var validReasons = map[Reason]struct{}{
	ReasonNone:            {},
	ReasonMalware:         {},
	ReasonMacros:          {},
	ReasonActiveContent:   {},
	ReasonEncrypted:       {},
	ReasonOversize:        {},
	ReasonWrongType:       {},
	ReasonStaleSignatures: {},
	ReasonPathRejected:    {},
	ReasonUnrebuildable:   {},
	ReasonScannerError:    {},
}

// NonCleanReasons returns all 10 distinct non-clean Reason strings.
func NonCleanReasons() []Reason {
	return []Reason{
		ReasonMalware,
		ReasonMacros,
		ReasonActiveContent,
		ReasonEncrypted,
		ReasonOversize,
		ReasonWrongType,
		ReasonStaleSignatures,
		ReasonPathRejected,
		ReasonUnrebuildable,
		ReasonScannerError,
	}
}

// IsValid reports whether r is ReasonNone or one of the 10 canonical refusal reasons.
func (r Reason) IsValid() bool {
	_, ok := validReasons[r]
	return ok
}

// FileType identifies a content-verified upload format in the 14-type allowlist.
type FileType string

const (
	FileTypePDF      FileType = "pdf"
	FileTypeDOCX     FileType = "docx"
	FileTypeHTML     FileType = "html"
	FileTypeMarkdown FileType = "markdown"
	FileTypeJPEG     FileType = "jpeg"
	FileTypePNG      FileType = "png"
	FileTypeXLSX     FileType = "xlsx"
	FileTypeXLS      FileType = "xls"
	FileTypeDOC      FileType = "doc"
	FileTypePPT      FileType = "ppt"
	FileTypePPTX     FileType = "pptx"
	FileTypeTXT      FileType = "txt"
	FileTypeXML      FileType = "xml"
	FileTypeSVG      FileType = "svg"
)

var validFileTypes = map[FileType]struct{}{
	FileTypePDF:      {},
	FileTypeDOCX:     {},
	FileTypeHTML:     {},
	FileTypeMarkdown: {},
	FileTypeJPEG:     {},
	FileTypePNG:      {},
	FileTypeXLSX:     {},
	FileTypeXLS:      {},
	FileTypeDOC:      {},
	FileTypePPT:      {},
	FileTypePPTX:     {},
	FileTypeTXT:      {},
	FileTypeXML:      {},
	FileTypeSVG:      {},
}

// AllowedFileTypes returns the 6 core content types used by existing batch tests.
func AllowedFileTypes() []FileType {
	return []FileType{
		FileTypePDF,
		FileTypeDOCX,
		FileTypeHTML,
		FileTypeMarkdown,
		FileTypeJPEG,
		FileTypePNG,
	}
}

// ExtendedFileTypes returns the 8 extended content types added to the gateway allowlist.
func ExtendedFileTypes() []FileType {
	return []FileType{
		FileTypeXLSX,
		FileTypeXLS,
		FileTypeDOC,
		FileTypePPT,
		FileTypePPTX,
		FileTypeTXT,
		FileTypeXML,
		FileTypeSVG,
	}
}

// AllFileTypes returns all 14 content types accepted by the gateway.
func AllFileTypes() []FileType {
	all := make([]FileType, 0, len(validFileTypes))
	all = append(all, AllowedFileTypes()...)
	all = append(all, ExtendedFileTypes()...)
	return all
}

// IsValid reports whether ft is in the 14-type allowlist.
func (ft FileType) IsValid() bool {
	_, ok := validFileTypes[ft]
	return ok
}

// ValidateTenant checks that raw conforms to the gateway tenant syntax:
// trimmed length 1..64, leading ASCII alphanumeric, characters [a-zA-Z0-9._-],
// and no "." or ".." traversal sequences.
func ValidateTenant(raw string) error {
	tenant := strings.TrimSpace(raw)
	if tenant == "" {
		return errors.New("validate tenant: tenant must not be empty")
	}
	if len(tenant) > maxTenantLen {
		return fmt.Errorf("validate tenant: tenant length %d exceeds max %d", len(tenant), maxTenantLen)
	}
	if tenant == dotSegment || tenant == parentSegment || strings.Contains(tenant, parentSegment) {
		return fmt.Errorf("validate tenant %q: path traversal sequences are not permitted", tenant)
	}

	for i := 0; i < len(tenant); i++ {
		c := tenant[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return fmt.Errorf("validate tenant %q: must start with ASCII letter or digit", tenant)
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("validate tenant %q: invalid character %q", tenant, c)
		}
	}
	return nil
}

// StatusResponse is the JSON payload returned by REST GET /api/status and gRPC Status.
type StatusResponse struct {
	Ready          bool   `json:"ready"`
	EngineVersion  string `json:"engine_version"`
	SigVersion     string `json:"sig_version"`
	SigTimestamp   string `json:"sig_timestamp,omitempty"`
	SigAgeSeconds  int64  `json:"sig_age_seconds"`
	FreshnessLevel string `json:"freshness_level"`
	Detail         string `json:"detail"`
}

// EngineVersion records an individual scanning engine's identity, version, and verdict.
type EngineVersion struct {
	Engine  string  `json:"engine"`
	Version string  `json:"version"`
	Verdict Verdict `json:"verdict,omitempty"`
}

// ScanResult is the structured findings response returned across CLI, gRPC, REST, and Web.
type ScanResult struct {
	ScanID            string            `json:"scan_id"`
	Timestamp         string            `json:"timestamp"`
	Tenant            string            `json:"tenant"`
	InputName         string            `json:"input_name"`
	FileType          FileType          `json:"file_type"`
	SizeBytes         int64             `json:"size_bytes"`
	OriginalSHA256    string            `json:"original_sha256"`
	DeliveredSHA256   string            `json:"delivered_sha256"`
	Verdict           Verdict           `json:"verdict"`
	Reason            Reason            `json:"reason"`
	ThreatRule        string            `json:"threat_rule"`
	EngineVersions    []EngineVersion   `json:"engine_versions"`
	SignatureVersions []string          `json:"signature_versions"`
	StorageRef        string            `json:"storage_ref"`
	QuarantineRef     string            `json:"quarantine_ref"`
	Headers           map[string]string `json:"headers"`
	DurationMS        int64             `json:"duration_ms"`
	Detail            string            `json:"detail"`
}

// AuditRecord captures the immutable per-scan audit entry returned by GET /api/scans.
type AuditRecord struct {
	ScanID            string            `json:"scan_id"`
	Timestamp         string            `json:"timestamp"`
	Tenant            string            `json:"tenant"`
	InputName         string            `json:"input_name"`
	FileType          FileType          `json:"file_type"`
	SizeBytes         int64             `json:"size_bytes"`
	OriginalSHA256    string            `json:"original_sha256"`
	DeliveredSHA256   string            `json:"delivered_sha256"`
	Verdict           Verdict           `json:"verdict"`
	Reason            Reason            `json:"reason"`
	ThreatRule        string            `json:"threat_rule"`
	EngineVersions    []EngineVersion   `json:"engine_versions"`
	SignatureVersions []string          `json:"signature_versions"`
	StorageRef        string            `json:"storage_ref"`
	QuarantineRef     string            `json:"quarantine_ref"`
	Headers           map[string]string `json:"headers"`
	DurationMS        int64             `json:"duration_ms"`
	Detail            string            `json:"detail"`
}

// BatchResult aggregates independent per-file findings for a staged path or directory scan.
type BatchResult struct {
	BatchID   string       `json:"batch_id"`
	Timestamp string       `json:"timestamp"`
	Tenant    string       `json:"tenant"`
	Path      string       `json:"path"`
	Total     int          `json:"total"`
	Clean     int          `json:"clean"`
	Blocked   int          `json:"blocked"`
	Infected  int          `json:"infected"`
	Suspect   int          `json:"suspect"`
	Error     int          `json:"error"`
	Results   []ScanResult `json:"results"`
}

// ScansResponse is the JSON payload returned by GET /api/scans.
type ScansResponse struct {
	Scans []AuditRecord `json:"scans"`
	Count int           `json:"count"`
}

// ErrorResponse is the JSON payload returned on REST error responses.
type ErrorResponse struct {
	Error  string `json:"error"`
	Reason Reason `json:"reason,omitempty"`
}

// ScanChunk carries streamed file bytes and initial caller metadata for gRPC ScanStream.
type ScanChunk struct {
	Tenant   string `json:"tenant,omitempty"`
	Filename string `json:"filename,omitempty"`
	Data     []byte `json:"data,omitempty"`
}

// ScanPathRequest identifies a tenant and staged file or directory path for ScanPath.
type ScanPathRequest struct {
	Tenant string `json:"tenant"`
	Path   string `json:"path"`
}

// StatusRequest is the empty request payload for the gRPC Status RPC.
type StatusRequest struct{}

// APIError captures a non-2xx HTTP response returned by the REST gateway.
type APIError struct {
	StatusCode int
	ErrorMsg   string
	Reason     Reason
	Header     http.Header
	Body       []byte
}

func (e *APIError) Error() string {
	if e.Reason != ReasonNone {
		return fmt.Sprintf("http %d (%s): %s", e.StatusCode, e.Reason, e.ErrorMsg)
	}
	if e.ErrorMsg != "" {
		return fmt.Sprintf("http %d: %s", e.StatusCode, e.ErrorMsg)
	}
	return fmt.Sprintf("http %d", e.StatusCode)
}

// RESTClient drives the scangate REST HTTP endpoints using net/http.
type RESTClient struct {
	BaseURL     string
	BearerToken string
	HTTPClient  *http.Client
}

func (c *RESTClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: defaultHTTPTimeout}
}

func (c *RESTClient) buildEndpointURL(pathSuffix string) (string, error) {
	if c == nil || strings.TrimSpace(c.BaseURL) == "" {
		return "", errors.New("rest client: BaseURL is empty")
	}
	return strings.TrimRight(c.BaseURL, "/") + pathSuffix, nil
}

func (c *RESTClient) applyAuth(req *http.Request) {
	if c != nil && c.BearerToken != "" {
		req.Header.Set(HeaderAuthorization, BearerScheme+" "+c.BearerToken)
	}
}

func (c *RESTClient) doRequest(req *http.Request) (int, http.Header, []byte, error) {
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header.Clone(), nil, fmt.Errorf("read response body (status %d): %w", resp.StatusCode, err)
	}
	return resp.StatusCode, resp.Header.Clone(), body, nil
}

func parseAPIError(statusCode int, headers http.Header, body []byte) error {
	var errPayload ErrorResponse
	if err := json.Unmarshal(body, &errPayload); err == nil && (errPayload.Error != "" || errPayload.Reason != ReasonNone) {
		return &APIError{
			StatusCode: statusCode,
			ErrorMsg:   errPayload.Error,
			Reason:     errPayload.Reason,
			Header:     headers,
			Body:       body,
		}
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > maxErrorBodyPreview {
		msg = msg[:maxErrorBodyPreview]
	}
	return &APIError{
		StatusCode: statusCode,
		ErrorMsg:   msg,
		Header:     headers,
		Body:       body,
	}
}

// Status calls GET /api/status. Both 200 OK and 503 Service Unavailable with a valid
// StatusResponse JSON payload return the decoded StatusResponse and status code.
func (c *RESTClient) Status(ctx context.Context) (StatusResponse, int, error) {
	target, err := c.buildEndpointURL(APIPathStatus)
	if err != nil {
		return StatusResponse{}, 0, fmt.Errorf("rest status: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return StatusResponse{}, 0, fmt.Errorf("build status request: %w", err)
	}
	c.applyAuth(req)

	statusCode, headers, body, err := c.doRequest(req)
	if err != nil {
		return StatusResponse{}, statusCode, fmt.Errorf("execute status request: %w", err)
	}
	if statusCode != http.StatusOK && statusCode != http.StatusServiceUnavailable {
		return StatusResponse{}, statusCode, parseAPIError(statusCode, headers, body)
	}
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		return StatusResponse{}, statusCode, fmt.Errorf("decode status response (http %d): %w", statusCode, err)
	}
	return st, statusCode, nil
}

// ScanFile streams r via multipart/form-data to POST /api/scan.
func (c *RESTClient) ScanFile(ctx context.Context, tenant, filename string, r io.Reader) (ScanResult, error) {
	if r == nil {
		return ScanResult{}, errors.New("rest scan file: input reader is nil")
	}
	target, err := c.buildEndpointURL(APIPathScan)
	if err != nil {
		return ScanResult{}, fmt.Errorf("rest scan file: %w", err)
	}

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	writeErrCh := make(chan error, 1)
	go func() {
		var writeErr error
		defer func() {
			if closeErr := mw.Close(); closeErr != nil && writeErr == nil {
				writeErr = closeErr
			}
			if writeErr != nil {
				_ = pw.CloseWithError(writeErr)
			} else {
				_ = pw.Close()
			}
			writeErrCh <- writeErr
		}()
		if err := mw.WriteField(formFieldTenant, tenant); err != nil {
			writeErr = fmt.Errorf("write multipart tenant field: %w", err)
			return
		}
		part, err := mw.CreateFormFile(formFieldFile, filename)
		if err != nil {
			writeErr = fmt.Errorf("create multipart file part: %w", err)
			return
		}
		if _, err := io.Copy(part, r); err != nil {
			writeErr = fmt.Errorf("copy multipart file bytes: %w", err)
			return
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, pr)
	if err != nil {
		_ = pr.Close()
		<-writeErrCh
		return ScanResult{}, fmt.Errorf("build scan upload request: %w", err)
	}
	req.Header.Set(headerContentType, mw.FormDataContentType())
	c.applyAuth(req)

	statusCode, headers, body, doErr := c.doRequest(req)
	_ = pr.Close()
	writeErr := <-writeErrCh
	if doErr != nil {
		if writeErr != nil {
			return ScanResult{}, fmt.Errorf("stream scan upload: %w", writeErr)
		}
		return ScanResult{}, fmt.Errorf("execute scan upload: %w", doErr)
	}
	if statusCode != http.StatusOK {
		return ScanResult{}, parseAPIError(statusCode, headers, body)
	}
	if writeErr != nil {
		return ScanResult{}, fmt.Errorf("stream scan upload: %w", writeErr)
	}
	var res ScanResult
	if err := json.Unmarshal(body, &res); err != nil {
		return ScanResult{}, fmt.Errorf("decode scan result: %w", err)
	}
	return res, nil
}

// ScanPath calls POST /api/scan-path with a JSON ScanPathRequest body.
func (c *RESTClient) ScanPath(ctx context.Context, tenant, rawPath string) (BatchResult, error) {
	target, err := c.buildEndpointURL(APIPathScanPath)
	if err != nil {
		return BatchResult{}, fmt.Errorf("rest scan path: %w", err)
	}
	payload, err := json.Marshal(ScanPathRequest{
		Tenant: tenant,
		Path:   rawPath,
	})
	if err != nil {
		return BatchResult{}, fmt.Errorf("marshal scan-path request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return BatchResult{}, fmt.Errorf("build scan-path request: %w", err)
	}
	req.Header.Set(headerContentType, contentTypeJSON)
	c.applyAuth(req)

	statusCode, headers, body, err := c.doRequest(req)
	if err != nil {
		return BatchResult{}, fmt.Errorf("execute scan-path request: %w", err)
	}
	if statusCode != http.StatusOK {
		return BatchResult{}, parseAPIError(statusCode, headers, body)
	}
	var batch BatchResult
	if err := json.Unmarshal(body, &batch); err != nil {
		return BatchResult{}, fmt.Errorf("decode batch result: %w", err)
	}
	return batch, nil
}

// ListScans calls GET /api/scans with optional limit (>0) and tenant filter.
func (c *RESTClient) ListScans(ctx context.Context, limit int, tenant string) (ScansResponse, error) {
	target, err := c.buildEndpointURL(APIPathScans)
	if err != nil {
		return ScansResponse{}, fmt.Errorf("rest list scans: %w", err)
	}
	u, err := url.Parse(target)
	if err != nil {
		return ScansResponse{}, fmt.Errorf("parse scans url: %w", err)
	}
	q := u.Query()
	if limit > 0 {
		q.Set(queryParamLimit, strconv.Itoa(limit))
	}
	if tenant != "" {
		q.Set(formFieldTenant, tenant)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ScansResponse{}, fmt.Errorf("build list scans request: %w", err)
	}
	c.applyAuth(req)

	statusCode, headers, body, err := c.doRequest(req)
	if err != nil {
		return ScansResponse{}, fmt.Errorf("execute list scans request: %w", err)
	}
	if statusCode != http.StatusOK {
		return ScansResponse{}, parseAPIError(statusCode, headers, body)
	}
	var scans ScansResponse
	if err := json.Unmarshal(body, &scans); err != nil {
		return ScansResponse{}, fmt.Errorf("decode scans response: %w", err)
	}
	return scans, nil
}

// DownloadClean downloads a clean object via GET /api/clean/{key}, encoding each
// slash-separated segment without emitting %2f between segments.
func (c *RESTClient) DownloadClean(ctx context.Context, key string) ([]byte, http.Header, error) {
	baseTarget, err := c.buildEndpointURL(APIPathCleanPrefix)
	if err != nil {
		return nil, nil, fmt.Errorf("rest download clean: %w", err)
	}
	escapedSegments := strings.Split(strings.TrimLeft(key, "/"), "/")
	for i, seg := range escapedSegments {
		escapedSegments[i] = url.PathEscape(seg)
	}
	target := baseTarget + strings.Join(escapedSegments, "/")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("build clean download request: %w", err)
	}
	c.applyAuth(req)

	statusCode, headers, body, err := c.doRequest(req)
	if err != nil {
		return nil, headers, fmt.Errorf("execute clean download request: %w", err)
	}
	if statusCode != http.StatusOK {
		return nil, headers, parseAPIError(statusCode, headers, body)
	}
	return body, headers, nil
}

// RawGetCleanPath issues GET /api/clean/<rawCleanURLSuffix> with HTTP redirects disabled
// and preserves raw dot segments and percent-encodings via Request.URL.Opaque and RawPath
// so net/http does not canonicalize traversal probes before hitting the server.
func (c *RESTClient) RawGetCleanPath(ctx context.Context, rawCleanURLSuffix string) (int, http.Header, []byte, error) {
	if c == nil || strings.TrimSpace(c.BaseURL) == "" {
		return 0, nil, nil, errors.New("rest raw clean get: BaseURL is empty")
	}
	base, err := url.Parse(strings.TrimRight(c.BaseURL, "/"))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("parse base url %q: %w", c.BaseURL, err)
	}
	if base.Scheme == "" || base.Host == "" {
		return 0, nil, nil, fmt.Errorf("rest raw clean get: base url %q missing scheme or host", c.BaseURL)
	}

	rawPath := strings.TrimRight(base.Path, "/") + APIPathCleanPrefix + rawCleanURLSuffix
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("build raw clean get request: %w", err)
	}
	// Setting a single-slash Opaque path causes url.URL.RequestURI() to emit the
	// exact raw string over the wire without EscapedPath() or path.Clean() rewrites.
	req.URL = &url.URL{
		Scheme:  base.Scheme,
		Host:    base.Host,
		Path:    rawPath,
		RawPath: rawPath,
		Opaque:  rawPath,
	}
	c.applyAuth(req)

	baseClient := c.httpClient()
	noRedirectClient := &http.Client{
		Transport: baseClient.Transport,
		Jar:       baseClient.Jar,
		Timeout:   baseClient.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("execute raw clean get %q: %w", rawPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header.Clone(), nil, fmt.Errorf("read raw clean get response (status %d): %w", resp.StatusCode, err)
	}
	return resp.StatusCode, resp.Header.Clone(), body, nil
}

// GRPCClient invokes /scangate.v1.ScanGateway RPCs over a grpc.ClientConn using
// the registered application/grpc+json codec.
type GRPCClient struct {
	conn *grpc.ClientConn
}

// NewGRPCClient wraps conn with wire-level ScanStream, ScanPath, and Status helpers.
func NewGRPCClient(conn *grpc.ClientConn) *GRPCClient {
	return &GRPCClient{conn: conn}
}

// WithBearerToken attaches an outgoing authorization: Bearer <token> metadata header.
func WithBearerToken(ctx context.Context, token string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return metadata.AppendToOutgoingContext(ctx, GRPCAuthMetadataKey, BearerScheme+" "+token)
}

// Status invokes the unary /scangate.v1.ScanGateway/Status RPC.
func (c *GRPCClient) Status(ctx context.Context) (StatusResponse, error) {
	if c == nil || c.conn == nil {
		return StatusResponse{}, errors.New("grpc status: client connection is nil")
	}
	var resp StatusResponse
	err := c.conn.Invoke(ctx, GRPCMethodStatus, &StatusRequest{}, &resp, grpc.CallContentSubtype(JSONCodecName))
	if err != nil {
		return StatusResponse{}, fmt.Errorf("invoke grpc status: %w", err)
	}
	return resp, nil
}

// ScanPath invokes the unary /scangate.v1.ScanGateway/ScanPath RPC.
func (c *GRPCClient) ScanPath(ctx context.Context, tenant, rawPath string) (BatchResult, error) {
	if c == nil || c.conn == nil {
		return BatchResult{}, errors.New("grpc scan path: client connection is nil")
	}
	var resp BatchResult
	err := c.conn.Invoke(ctx, GRPCMethodScanPath, &ScanPathRequest{
		Tenant: tenant,
		Path:   rawPath,
	}, &resp, grpc.CallContentSubtype(JSONCodecName))
	if err != nil {
		return BatchResult{}, fmt.Errorf("invoke grpc scan path: %w", err)
	}
	return resp, nil
}

// ScanStream streams r in chunkSize-bounded chunks to /scangate.v1.ScanGateway/ScanStream.
// If r returns a non-EOF error, ScanStream cancels its child RPC context before returning
// the caller's underlying read error so the server aborts rather than treating EOF as clean.
func (c *GRPCClient) ScanStream(ctx context.Context, tenant, filename string, r io.Reader, chunkSize int) (ScanResult, error) {
	if c == nil || c.conn == nil {
		return ScanResult{}, errors.New("grpc scan stream: client connection is nil")
	}
	if r == nil {
		return ScanResult{}, errors.New("grpc scan stream: input reader is nil")
	}
	if chunkSize <= 0 {
		chunkSize = DefaultGRPCChunkSize
	}

	rpcCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	streamDesc := &grpc.StreamDesc{
		StreamName:    grpcScanStreamName,
		ClientStreams: true,
	}
	stream, err := c.conn.NewStream(rpcCtx, streamDesc, GRPCMethodScanStream, grpc.CallContentSubtype(JSONCodecName))
	if err != nil {
		return ScanResult{}, fmt.Errorf("open grpc scan stream: %w", err)
	}

	buf := make([]byte, chunkSize)
	sentFirst := false
	for {
		n, readErr := r.Read(buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return ScanResult{}, fmt.Errorf("read grpc scan input: %w", readErr)
		}
		if n > 0 || !sentFirst {
			dataCopy := make([]byte, n)
			copy(dataCopy, buf[:n])
			chunk := &ScanChunk{Data: dataCopy}
			if !sentFirst {
				chunk.Tenant = tenant
				chunk.Filename = filename
				sentFirst = true
			}
			if sendErr := stream.SendMsg(chunk); sendErr != nil {
				if errors.Is(sendErr, io.EOF) {
					break
				}
				return ScanResult{}, fmt.Errorf("send grpc scan chunk: %w", sendErr)
			}
		}
		if readErr != nil {
			break
		}
	}

	if err := stream.CloseSend(); err != nil {
		return ScanResult{}, fmt.Errorf("close grpc scan stream: %w", err)
	}
	var resp ScanResult
	if err := stream.RecvMsg(&resp); err != nil {
		return ScanResult{}, fmt.Errorf("receive grpc scan response: %w", err)
	}
	return resp, nil
}
