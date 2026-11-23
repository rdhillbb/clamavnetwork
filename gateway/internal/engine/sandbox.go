package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gateway/internal/model"
)

const (
	defaultSandboxStatusPath   = defaultStandardStatusPath
	defaultSandboxDetonatePath = "/detonate"
	headerSandboxFilename      = "X-Scan-Filename"
	ruleSandboxStreamCap       = "SANDBOX.StreamSizeLimitExceeded"
)

// SandboxDetonator defines the host-internal asynchronous detonation contract
// used to evaluate held SUSPECT files inside an isolated self-hosted sandbox.
type SandboxDetonator interface {
	Name() string
	Status(ctx context.Context) StatusInfo
	Detonate(ctx context.Context, filename string, r io.Reader, size int64) EngineReport
}

// HTTPSandboxConfig configures a host-internal HTTP or Unix-socket SandboxDetonator client.
type HTTPSandboxConfig struct {
	Name             string
	BaseURL          string
	UnixSocket       string
	APIKey           string
	StatusPath       string
	DetonatePath     string
	Timeout          time.Duration
	AllowNonLoopback bool
}

// HTTPSandboxClient submits held SUSPECT files to a self-hosted background detonation
// sandbox over loopback HTTP(S) or a local Unix domain socket with boundary confinement.
type HTTPSandboxClient struct {
	name        string
	statusURL   string
	detonateURL string
	apiKey      string
	timeout     time.Duration
	nowFunc     func() time.Time
	httpClient  *http.Client
}

var _ SandboxDetonator = (*HTTPSandboxClient)(nil)

// NewHTTPSandboxClient validates cfg fail-closed and constructs an HTTPSandboxClient.
// Unless AllowNonLoopback is true, endpoints must target a loopback IP/localhost or UnixSocket.
func NewHTTPSandboxClient(cfg HTTPSandboxConfig) (*HTTPSandboxClient, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return nil, errors.New("http sandbox config: Name must not be empty")
	}

	socketPath := strings.TrimSpace(cfg.UnixSocket)
	if strings.Contains(socketPath, "\x00") {
		return nil, fmt.Errorf("http sandbox %q: invalid UnixSocket path", name)
	}

	baseURL, err := validateEndpointURL(name, cfg.BaseURL, socketPath, cfg.AllowNonLoopback)
	if err != nil {
		return nil, err
	}

	statusURL, err := buildEndpointURL(name, baseURL, cfg.StatusPath, defaultSandboxStatusPath)
	if err != nil {
		return nil, err
	}
	detonateURL, err := buildEndpointURL(name, baseURL, cfg.DetonatePath, defaultSandboxDetonatePath)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	return &HTTPSandboxClient{
		name:        name,
		statusURL:   statusURL,
		detonateURL: detonateURL,
		apiKey:      strings.TrimSpace(cfg.APIKey),
		timeout:     timeout,
		nowFunc:     time.Now,
		httpClient:  buildConfinedHTTPClient(socketPath),
	}, nil
}

// Name returns the configured sandbox identifier.
func (c *HTTPSandboxClient) Name() string {
	if c == nil {
		return ""
	}
	return c.name
}

// Status queries the sandbox readiness endpoint and fails closed on HTTP, transport, or JSON errors.
func (c *HTTPSandboxClient) Status(ctx context.Context) StatusInfo {
	if c == nil {
		return unreachableStatus("http sandbox client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return c.unreachable(fmt.Sprintf("%s status context cancelled: %v", c.name, err))
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	statusCode, body, err := c.doRequest(reqCtx, http.MethodGet, c.statusURL, "", nil, "")
	if err != nil {
		return c.unreachable(fmt.Sprintf("%s status request failed: %v", c.name, err))
	}
	if !isHTTP2xx(statusCode) {
		return c.unreachable(fmt.Sprintf("%s status HTTP %d", c.name, statusCode))
	}
	return c.parseStatus(body)
}

// Detonate streams up to DefaultStreamMax bytes to the sandbox and maps its reply fail-closed.
func (c *HTTPSandboxClient) Detonate(ctx context.Context, filename string, r io.Reader, size int64) EngineReport {
	if c == nil {
		return EngineReport{
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "http sandbox client is nil",
		}
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return c.detonateErrorReport("detonation context cancelled", err)
	}
	if r == nil {
		return c.detonateErrorReport("detonation failed", errors.New("nil reader"))
	}
	if size > DefaultStreamMax {
		return c.detonateOversizeReport(fmt.Sprintf("%s declared size %d exceeds stream max %d", c.name, size, DefaultStreamMax))
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	capped := &cappedStreamReader{
		r:   r,
		max: DefaultStreamMax,
	}
	statusCode, body, err := c.doRequest(reqCtx, http.MethodPost, c.detonateURL, filename, capped, contentTypeOctet)
	if capped.isOverCap() || errors.Is(err, errStreamOverCap) {
		return c.detonateOversizeReport(fmt.Sprintf("%s stream exceeded configured max %d bytes", c.name, DefaultStreamMax))
	}
	if err != nil {
		return c.detonateErrorReport("detonation request failed", err)
	}
	if !isHTTP2xx(statusCode) {
		return c.detonateErrorReport("sandbox returned error status", fmt.Errorf("HTTP %d", statusCode))
	}
	return c.parseDetonateResponse(body)
}

func (c *HTTPSandboxClient) doRequest(ctx context.Context, method, targetURL, filename string, body io.Reader, contentType string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set(headerContentType, contentType)
	}
	if c.apiKey != "" {
		req.Header.Set(headerAPIKeyStd, c.apiKey)
	}
	if safeFilename := sanitizeHeaderFilename(filename); safeFilename != "" {
		req.Header.Set(headerSandboxFilename, safeFilename)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxHTTPResponseBody+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if int64(len(raw)) > maxHTTPResponseBody {
		return resp.StatusCode, nil, fmt.Errorf("response body exceeded %d bytes", maxHTTPResponseBody)
	}
	return resp.StatusCode, raw, nil
}

func (c *HTTPSandboxClient) parseStatus(body []byte) StatusInfo {
	var p standardStatusPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return c.unreachable(fmt.Sprintf("%s malformed status JSON: %v", c.name, err))
	}
	if p.Ready == nil {
		return c.unreachable(fmt.Sprintf("%s status JSON missing required ready field", c.name))
	}

	info := StatusInfo{
		Engine:        c.name,
		Ready:         *p.Ready,
		EngineVersion: strings.TrimSpace(p.EngineVersion),
		SigVersion:    strings.TrimSpace(p.SigVersion),
		Detail:        strings.TrimSpace(p.Detail),
	}

	if tsRaw := strings.TrimSpace(p.SigTimestamp); tsRaw != "" {
		sigTS, err := parseISOTimestamp(tsRaw)
		if err != nil {
			return c.unreachable(fmt.Sprintf("%s invalid sig_timestamp %q: %v", c.name, tsRaw, err))
		}
		age, level, detail := evaluateTimestampFreshness(c.name, c.nowFunc(), sigTS)
		info.SigTimestamp = sigTS
		info.SigAge = age
		info.FreshnessLevel = level
		if info.Detail == "" {
			info.Detail = detail
		}
		if level == FreshnessExpired {
			info.Ready = false
		}
		return info
	}

	if info.Ready {
		info.FreshnessLevel = FreshnessOK
	} else {
		info.FreshnessLevel = FreshnessUnreachable
	}
	return info
}

func (c *HTTPSandboxClient) parseDetonateResponse(body []byte) EngineReport {
	var p standardScanPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return c.detonateErrorReport("malformed sandbox JSON", err)
	}

	verdict := model.Verdict(strings.ToUpper(strings.TrimSpace(p.Verdict)))
	if !verdict.IsValid() {
		return c.detonateErrorReport("invalid verdict in sandbox reply", fmt.Errorf("%q", p.Verdict))
	}

	engVer := strings.TrimSpace(p.EngineVersion)
	sigVer := strings.TrimSpace(p.SigVersion)
	threatRule := strings.TrimSpace(p.ThreatRule)
	detail := strings.TrimSpace(p.Detail)

	if verdict == model.VerdictClean {
		if threatRule != "" {
			return c.detonateErrorReport("inconsistent clean reply with threat_rule", errors.New(threatRule))
		}
		return EngineReport{
			Engine:        c.name,
			EngineVersion: engVer,
			SigVersion:    sigVer,
			Verdict:       model.VerdictClean,
			Reason:        model.ReasonNone,
			Detail:        detail,
		}
	}

	reason := normalizeSidecarReason(verdict, model.Reason(strings.ToLower(strings.TrimSpace(p.Reason))))
	return EngineReport{
		Engine:        c.name,
		EngineVersion: engVer,
		SigVersion:    sigVer,
		Verdict:       verdict,
		Reason:        reason,
		ThreatRule:    threatRule,
		Detail:        detail,
	}
}

func (c *HTTPSandboxClient) unreachable(detail string) StatusInfo {
	st := unreachableStatus(detail)
	st.Engine = c.name
	return st
}

func (c *HTTPSandboxClient) detonateErrorReport(what string, err error) EngineReport {
	return EngineReport{
		Engine:  c.name,
		Verdict: model.VerdictError,
		Reason:  model.ReasonScannerError,
		Detail:  fmt.Sprintf("%s %s: %v", c.name, what, err),
	}
}

func (c *HTTPSandboxClient) detonateOversizeReport(detail string) EngineReport {
	return EngineReport{
		Engine:     c.name,
		Verdict:    model.VerdictError,
		Reason:     model.ReasonScannerError,
		ThreatRule: ruleSandboxStreamCap,
		Detail:     detail,
	}
}

func isHTTP2xx(statusCode int) bool {
	return statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices
}

func sanitizeHeaderFilename(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, trimmed)
}
