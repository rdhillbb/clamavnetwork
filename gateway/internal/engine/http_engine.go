package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"gateway/internal/model"
)

const (
	// DialectStandard identifies the generic host-internal JSON sidecar REST dialect.
	DialectStandard = "standard"
	// DialectCoreV4 identifies the MetaDefender Core v4 compatible REST JSON dialect.
	DialectCoreV4 = "core_v4"

	defaultStandardStatusPath = "/status"
	defaultStandardScanPath   = "/scan"
	defaultCoreV4StatusPath   = "/readyz"
	defaultCoreV4ScanPath     = "/file"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	localhostName       = "localhost"
	unixDummyBaseURL    = "http://localhost"
	headerAPIKeyStd     = "X-Api-Key"
	headerAPIKeyCoreV4  = "Apikey"
	headerContentType   = "Content-Type"
	contentTypeOctet    = "application/octet-stream"
	httpStatusErrorMin  = http.StatusBadRequest
	maxHTTPResponseBody = int64(1 << 20)
	ruleHTTPStreamCap   = "HTTP.StreamSizeLimitExceeded"
	ruleCoreV4Infected  = "core_v4.infected"
	ruleCoreV4Blocked   = "core_v4.blocked"
	ruleCoreV4Suspect   = "core_v4.suspect"

	coreV4ResultClean      = "no threat detected"
	coreV4ResultCleanAlt   = "clean"
	coreV4ResultInfected   = "infected"
	coreV4ResultThreat     = "threat found"
	coreV4ResultSuspicious = "suspicious"
	coreV4ResultSuspect    = "suspect"
	coreV4ResultBlocked    = "blocked"

	coreV4StatusReady     = "ready"
	coreV4StatusOK        = "ok"
	coreV4StatusHealthy   = "healthy"
	coreV4StatusUnhealthy = "unhealthy"
	coreV4StatusNotReady  = "not_ready"
	coreV4StatusDown      = "down"
	coreV4StatusError     = "error"
)

var (
	validDialects = map[string]struct{}{
		DialectStandard: {},
		DialectCoreV4:   {},
	}

	errStreamOverCap = errors.New("http engine stream exceeded DefaultStreamMax")
	errNoRedirect    = errors.New("http engine redirects are disabled for boundary confinement")
)

// HTTPEngineConfig configures a host-internal HTTP or Unix-socket ScannerEngine client.
type HTTPEngineConfig struct {
	Name             string
	BaseURL          string
	UnixSocket       string
	Dialect          string
	APIKey           string
	StatusPath       string
	ScanPath         string
	Timeout          time.Duration
	AllowNonLoopback bool
	ReviewOnly       bool
	SuspectPrefixes  []string
	NowFunc          func() time.Time
}

// HTTPEngineClient calls a self-hosted secondary scanning sidecar over loopback HTTP(S)
// or a local Unix domain socket while enforcing boundary confinement and fail-closed errors.
type HTTPEngineClient struct {
	name            string
	dialect         string
	statusURL       string
	scanURL         string
	apiKey          string
	timeout         time.Duration
	reviewOnly      bool
	suspectPrefixes []string
	nowFunc         func() time.Time
	httpClient      *http.Client
}

var _ ScannerEngine = (*HTTPEngineClient)(nil)

// NewHTTPEngineClient validates cfg fail-closed and constructs an HTTPEngineClient.
// Unless AllowNonLoopback is true, endpoints must target a loopback IP/localhost or UnixSocket.
func NewHTTPEngineClient(cfg HTTPEngineConfig) (*HTTPEngineClient, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return nil, errors.New("http engine config: Name must not be empty")
	}

	dialect := strings.TrimSpace(cfg.Dialect)
	if _, ok := validDialects[dialect]; !ok {
		return nil, fmt.Errorf("http engine %q: unsupported Dialect %q", name, cfg.Dialect)
	}

	socketPath := strings.TrimSpace(cfg.UnixSocket)
	if strings.Contains(socketPath, "\x00") {
		return nil, fmt.Errorf("http engine %q: invalid UnixSocket path", name)
	}

	baseURL, err := validateEndpointURL(name, cfg.BaseURL, socketPath, cfg.AllowNonLoopback)
	if err != nil {
		return nil, err
	}

	defaultStatus, defaultScan := defaultPathsForDialect(dialect)
	statusURL, err := buildEndpointURL(name, baseURL, cfg.StatusPath, defaultStatus)
	if err != nil {
		return nil, err
	}
	scanURL, err := buildEndpointURL(name, baseURL, cfg.ScanPath, defaultScan)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}

	return &HTTPEngineClient{
		name:            name,
		dialect:         dialect,
		statusURL:       statusURL,
		scanURL:         scanURL,
		apiKey:          strings.TrimSpace(cfg.APIKey),
		timeout:         timeout,
		reviewOnly:      cfg.ReviewOnly,
		suspectPrefixes: copyTrimmedPrefixes(cfg.SuspectPrefixes),
		nowFunc:         nowFunc,
		httpClient:      buildConfinedHTTPClient(socketPath),
	}, nil
}

// Name returns the configured engine identifier.
func (c *HTTPEngineClient) Name() string {
	if c == nil {
		return ""
	}
	return c.name
}

// Status queries the sidecar readiness endpoint and fails closed on HTTP, transport, or JSON errors.
func (c *HTTPEngineClient) Status(ctx context.Context) StatusInfo {
	if c == nil {
		return unreachableStatus("http engine client is nil")
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return unreachableStatus(fmt.Sprintf("%s status context cancelled: %v", c.name, err))
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	statusCode, body, err := c.doRequest(reqCtx, http.MethodGet, c.statusURL, nil, "")
	if err != nil {
		return unreachableStatus(fmt.Sprintf("%s status request failed: %v", c.name, err))
	}
	if statusCode >= httpStatusErrorMin || statusCode < http.StatusOK {
		return unreachableStatus(fmt.Sprintf("%s status HTTP %d", c.name, statusCode))
	}

	switch c.dialect {
	case DialectStandard:
		return c.parseStandardStatus(body)
	case DialectCoreV4:
		return c.parseCoreV4Status(body)
	default:
		return unreachableStatus(fmt.Sprintf("%s unsupported dialect %q", c.name, c.dialect))
	}
}

// ScanStream streams up to DefaultStreamMax bytes to the sidecar and maps its reply fail-closed.
func (c *HTTPEngineClient) ScanStream(ctx context.Context, r io.Reader, size int64) EngineReport {
	if c == nil {
		return EngineReport{
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "http engine client is nil",
		}
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return c.scanErrorReport("scan context cancelled", err)
	}
	if r == nil {
		return c.scanErrorReport("scan failed", errors.New("nil reader"))
	}
	if size > DefaultStreamMax {
		return EngineReport{
			Engine:     c.name,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: ruleHTTPStreamCap,
			Detail:     fmt.Sprintf("%s declared size %d exceeds stream max %d", c.name, size, DefaultStreamMax),
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	capped := &cappedStreamReader{
		r:   r,
		max: DefaultStreamMax,
	}
	statusCode, body, err := c.doRequest(reqCtx, http.MethodPost, c.scanURL, capped, contentTypeOctet)
	if capped.isOverCap() || errors.Is(err, errStreamOverCap) {
		return EngineReport{
			Engine:     c.name,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: ruleHTTPStreamCap,
			Detail:     fmt.Sprintf("%s stream exceeded configured max %d bytes", c.name, DefaultStreamMax),
		}
	}
	if err != nil {
		return c.scanErrorReport("scan request failed", err)
	}
	if statusCode >= httpStatusErrorMin || statusCode < http.StatusOK {
		return c.scanErrorReport("sidecar returned error status", fmt.Errorf("HTTP %d", statusCode))
	}

	var rep EngineReport
	switch c.dialect {
	case DialectStandard:
		rep = c.parseStandardScan(body)
	case DialectCoreV4:
		rep = c.parseCoreV4Scan(body)
	default:
		rep = c.scanErrorReport("unsupported dialect", errors.New(c.dialect))
	}

	return applySuspectRouting(rep, c.suspectPrefixes, c.reviewOnly)
}

func (c *HTTPEngineClient) doRequest(ctx context.Context, method, targetURL string, body io.Reader, contentType string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set(headerContentType, contentType)
	}
	if c.apiKey != "" {
		if c.dialect == DialectCoreV4 {
			req.Header.Set(headerAPIKeyCoreV4, c.apiKey)
		} else {
			req.Header.Set(headerAPIKeyStd, c.apiKey)
		}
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

type standardStatusPayload struct {
	Ready         *bool  `json:"ready"`
	EngineVersion string `json:"engine_version"`
	SigVersion    string `json:"sig_version"`
	SigTimestamp  string `json:"sig_timestamp"`
	Detail        string `json:"detail"`
}

func (c *HTTPEngineClient) parseStandardStatus(body []byte) StatusInfo {
	var p standardStatusPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return unreachableStatus(fmt.Sprintf("%s malformed status JSON: %v", c.name, err))
	}
	if p.Ready == nil {
		return unreachableStatus(fmt.Sprintf("%s status JSON missing required ready field", c.name))
	}

	info := StatusInfo{
		Ready:         *p.Ready,
		EngineVersion: strings.TrimSpace(p.EngineVersion),
		SigVersion:    strings.TrimSpace(p.SigVersion),
		Detail:        strings.TrimSpace(p.Detail),
	}

	if tsRaw := strings.TrimSpace(p.SigTimestamp); tsRaw != "" {
		sigTS, err := parseISOTimestamp(tsRaw)
		if err != nil {
			return unreachableStatus(fmt.Sprintf("%s invalid sig_timestamp %q: %v", c.name, tsRaw, err))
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

type coreV4StatusNode struct {
	Ready           *bool  `json:"ready"`
	Active          *bool  `json:"active"`
	Status          string `json:"status"`
	EngineVersion   string `json:"engine_version"`
	Version         string `json:"version"`
	SigVersion      string `json:"sig_version"`
	DatabaseVersion string `json:"database_version"`
	Detail          string `json:"detail"`
	Message         string `json:"message"`
}

func (c *HTTPEngineClient) parseCoreV4Status(body []byte) StatusInfo {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return unreachableStatus(fmt.Sprintf("%s empty status response", c.name))
	}

	if strings.HasPrefix(trimmed, "[") {
		var nodes []coreV4StatusNode
		if err := json.Unmarshal(body, &nodes); err != nil {
			return unreachableStatus(fmt.Sprintf("%s malformed core_v4 node list JSON: %v", c.name, err))
		}
		if len(nodes) == 0 {
			return unreachableStatus(fmt.Sprintf("%s core_v4 node list is empty", c.name))
		}
		for _, n := range nodes {
			if info, ok := coreV4NodeToStatus(n); ok && info.Ready {
				return info
			}
		}
		info, _ := coreV4NodeToStatus(nodes[0])
		info.Ready = false
		info.FreshnessLevel = FreshnessUnreachable
		return info
	}

	var node coreV4StatusNode
	if err := json.Unmarshal(body, &node); err != nil {
		return unreachableStatus(fmt.Sprintf("%s malformed core_v4 status JSON: %v", c.name, err))
	}
	info, known := coreV4NodeToStatus(node)
	if !known {
		return unreachableStatus(fmt.Sprintf("%s core_v4 status JSON missing readiness state", c.name))
	}
	return info
}

func coreV4NodeToStatus(n coreV4StatusNode) (StatusInfo, bool) {
	engVer := firstNonEmpty(n.EngineVersion, n.Version)
	sigVer := firstNonEmpty(n.SigVersion, n.DatabaseVersion)
	detail := firstNonEmpty(n.Detail, n.Message)

	var ready bool
	var known bool
	switch {
	case n.Ready != nil:
		ready = *n.Ready
		known = true
	case n.Active != nil:
		ready = *n.Active
		known = true
	case strings.TrimSpace(n.Status) != "":
		switch strings.ToLower(strings.TrimSpace(n.Status)) {
		case coreV4StatusReady, coreV4StatusOK, coreV4StatusHealthy:
			ready = true
			known = true
		case coreV4StatusUnhealthy, coreV4StatusNotReady, coreV4StatusDown, coreV4StatusError:
			ready = false
			known = true
		}
	}
	if !known {
		return StatusInfo{}, false
	}

	level := FreshnessUnreachable
	if ready {
		level = FreshnessOK
	}
	return StatusInfo{
		Ready:          ready,
		EngineVersion:  engVer,
		SigVersion:     sigVer,
		FreshnessLevel: level,
		Detail:         detail,
	}, true
}

type standardScanPayload struct {
	Verdict       string `json:"verdict"`
	Reason        string `json:"reason"`
	ThreatRule    string `json:"threat_rule"`
	EngineVersion string `json:"engine_version"`
	SigVersion    string `json:"sig_version"`
	Detail        string `json:"detail"`
}

func (c *HTTPEngineClient) parseStandardScan(body []byte) EngineReport {
	var p standardScanPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return c.scanErrorReport("malformed standard scan JSON", err)
	}

	verdict := model.Verdict(strings.ToUpper(strings.TrimSpace(p.Verdict)))
	if !verdict.IsValid() {
		return c.scanErrorReport("invalid verdict in standard scan reply", fmt.Errorf("%q", p.Verdict))
	}

	engVer := strings.TrimSpace(p.EngineVersion)
	sigVer := strings.TrimSpace(p.SigVersion)
	threatRule := strings.TrimSpace(p.ThreatRule)
	detail := strings.TrimSpace(p.Detail)

	if verdict == model.VerdictClean {
		if threatRule != "" {
			return c.scanErrorReport("inconsistent clean reply with threat_rule", errors.New(threatRule))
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

	reason := normalizeSidecarReason(verdict, model.Reason(strings.TrimSpace(p.Reason)))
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

type coreV4ScanPayload struct {
	EngineVersion string `json:"engine_version"`
	SigVersion    string `json:"sig_version"`
	ScanResults   *struct {
		ScanAllResultA string `json:"scan_all_result_a"`
		ThreatFound    string `json:"threat_found"`
	} `json:"scan_results"`
	ProcessInfo *struct {
		Result        string `json:"result"`
		BlockedReason string `json:"blocked_reason"`
	} `json:"process_info"`
}

func (c *HTTPEngineClient) parseCoreV4Scan(body []byte) EngineReport {
	var p coreV4ScanPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return c.scanErrorReport("malformed core_v4 scan JSON", err)
	}
	if p.ScanResults == nil {
		return c.scanErrorReport("missing scan_results in core_v4 reply", errors.New("scan_results is null"))
	}

	resultA := strings.ToLower(strings.TrimSpace(p.ScanResults.ScanAllResultA))
	threat := strings.TrimSpace(p.ScanResults.ThreatFound)
	engVer := strings.TrimSpace(p.EngineVersion)
	sigVer := strings.TrimSpace(p.SigVersion)
	procResult := ""
	blockedReason := ""
	if p.ProcessInfo != nil {
		procResult = strings.ToLower(strings.TrimSpace(p.ProcessInfo.Result))
		blockedReason = strings.TrimSpace(p.ProcessInfo.BlockedReason)
	}

	rep := EngineReport{
		Engine:        c.name,
		EngineVersion: engVer,
		SigVersion:    sigVer,
		ThreatRule:    threat,
	}

	switch {
	case resultA == coreV4ResultClean || resultA == coreV4ResultCleanAlt:
		if threat != "" {
			rep.Verdict = model.VerdictInfected
			rep.Reason = model.ReasonMalware
			rep.Detail = fmt.Sprintf("core_v4 reported threat %q alongside %q", threat, p.ScanResults.ScanAllResultA)
			return rep
		}
		if procResult == coreV4ResultBlocked {
			rep.Verdict = model.VerdictBlocked
			rep.Reason = mapCoreV4BlockedReason(blockedReason)
			rep.ThreatRule = firstNonEmpty(blockedReason, ruleCoreV4Blocked)
			rep.Detail = firstNonEmpty(blockedReason, "core_v4 policy blocked upload")
			return rep
		}
		rep.Verdict = model.VerdictClean
		rep.Reason = model.ReasonNone
		rep.Detail = strings.TrimSpace(p.ScanResults.ScanAllResultA)
		return rep

	case resultA == coreV4ResultInfected || resultA == coreV4ResultThreat || strings.Contains(resultA, coreV4ResultInfected):
		rep.Verdict = model.VerdictInfected
		rep.Reason = model.ReasonMalware
		rep.ThreatRule = firstNonEmpty(threat, ruleCoreV4Infected)
		rep.Detail = firstNonEmpty(threat, strings.TrimSpace(p.ScanResults.ScanAllResultA))
		return rep

	case resultA == coreV4ResultSuspicious || resultA == coreV4ResultSuspect || strings.Contains(resultA, coreV4ResultSuspicious):
		rep.Verdict = model.VerdictSuspect
		rep.Reason = model.ReasonMalware
		rep.ThreatRule = firstNonEmpty(threat, ruleCoreV4Suspect)
		rep.Detail = firstNonEmpty(threat, strings.TrimSpace(p.ScanResults.ScanAllResultA))
		return rep

	case resultA == coreV4ResultBlocked || strings.Contains(resultA, coreV4ResultBlocked):
		rep.Verdict = model.VerdictBlocked
		rep.Reason = mapCoreV4BlockedReason(blockedReason)
		rep.ThreatRule = firstNonEmpty(threat, blockedReason, ruleCoreV4Blocked)
		rep.Detail = firstNonEmpty(blockedReason, threat, strings.TrimSpace(p.ScanResults.ScanAllResultA))
		return rep

	default:
		return c.scanErrorReport("unrecognized core_v4 scan_all_result_a", fmt.Errorf("%q", p.ScanResults.ScanAllResultA))
	}
}

func mapCoreV4BlockedReason(raw string) model.Reason {
	candidate := model.Reason(strings.ToLower(strings.TrimSpace(raw)))
	if candidate.IsValid() && candidate != model.ReasonNone {
		return candidate
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "encrypt"):
		return model.ReasonEncrypted
	case strings.Contains(lower, "macro"):
		return model.ReasonMacros
	case strings.Contains(lower, "size") || strings.Contains(lower, "limit"):
		return model.ReasonOversize
	case strings.Contains(lower, "type"):
		return model.ReasonWrongType
	default:
		return model.ReasonActiveContent
	}
}

func normalizeSidecarReason(verdict model.Verdict, reason model.Reason) model.Reason {
	if reason.IsValid() && reason != model.ReasonNone {
		return reason
	}
	switch verdict {
	case model.VerdictInfected, model.VerdictSuspect:
		return model.ReasonMalware
	case model.VerdictBlocked:
		return model.ReasonActiveContent
	default:
		return model.ReasonScannerError
	}
}

func applySuspectRouting(rep EngineReport, suspectPrefixes []string, reviewOnly bool) EngineReport {
	if rep.Verdict == model.VerdictError || rep.Verdict == model.VerdictClean {
		return rep
	}
	if reviewOnly {
		rep.Verdict = model.VerdictSuspect
		if rep.Reason == model.ReasonNone {
			rep.Reason = model.ReasonMalware
		}
		return rep
	}
	if matchesSuspectPrefix(rep.ThreatRule, suspectPrefixes) {
		rep.Verdict = model.VerdictSuspect
		if rep.Reason == model.ReasonNone {
			rep.Reason = model.ReasonMalware
		}
	}
	return rep
}

func matchesSuspectPrefix(rule string, prefixes []string) bool {
	if rule == "" {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(rule, prefix) {
			return true
		}
	}
	return false
}

func (c *HTTPEngineClient) scanErrorReport(what string, err error) EngineReport {
	return EngineReport{
		Engine:  c.name,
		Verdict: model.VerdictError,
		Reason:  model.ReasonScannerError,
		Detail:  fmt.Sprintf("%s %s: %v", c.name, what, err),
	}
}

func unreachableStatus(detail string) StatusInfo {
	return StatusInfo{
		Ready:          false,
		FreshnessLevel: FreshnessUnreachable,
		Detail:         detail,
	}
}

func validateEndpointURL(name, rawURL, socketPath string, allowNonLoopback bool) (*url.URL, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		if socketPath == "" {
			return nil, fmt.Errorf("http engine %q: BaseURL or UnixSocket is required", name)
		}
		return url.Parse(unixDummyBaseURL)
	}

	u, err := url.Parse(trimmedURL)
	if err != nil {
		return nil, fmt.Errorf("http engine %q: invalid BaseURL %q: %w", name, trimmedURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != schemeHTTP && scheme != schemeHTTPS {
		return nil, fmt.Errorf("http engine %q: unsupported URL scheme %q (must be http or https)", name, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("http engine %q: BaseURL %q missing host", name, trimmedURL)
	}
	if socketPath == "" && !allowNonLoopback && !isLoopbackHost(host) {
		return nil, fmt.Errorf("http engine %q: non-loopback host %q rejected by boundary policy (set AllowNonLoopback to override)", name, host)
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, localhostName) {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func defaultPathsForDialect(dialect string) (statusPath, scanPath string) {
	if dialect == DialectCoreV4 {
		return defaultCoreV4StatusPath, defaultCoreV4ScanPath
	}
	return defaultStandardStatusPath, defaultStandardScanPath
}

func buildEndpointURL(name string, base *url.URL, overridePath, defaultPath string) (string, error) {
	p := strings.TrimSpace(overridePath)
	if p == "" {
		p = defaultPath
	}
	if strings.Contains(p, "://") || strings.ContainsAny(p, " \t\r\n\x00") {
		return "", fmt.Errorf("http engine %q: invalid endpoint path %q", name, overridePath)
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	joined := *base
	basePath := strings.TrimRight(joined.Path, "/")
	joined.Path = basePath + p
	joined.RawPath = ""
	return joined.String(), nil
}

func buildConfinedHTTPClient(socketPath string) *http.Client {
	dialer := &net.Dialer{Timeout: DefaultDialTimeout}
	// Proxy is explicitly nil so HTTP_PROXY/HTTPS_PROXY cannot route upload bytes outside the boundary.
	transport := &http.Transport{
		Proxy: nil,
	}
	if socketPath != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		}
	} else {
		transport.DialContext = dialer.DialContext
	}

	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errNoRedirect
		},
	}
}

func copyTrimmedPrefixes(prefixes []string) []string {
	if len(prefixes) == 0 {
		return nil
	}
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseISOTimestamp(raw string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil && !ts.IsZero() {
			return ts, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported RFC3339 timestamp %q", raw)
}

func evaluateTimestampFreshness(name string, now, sigTS time.Time) (age time.Duration, level, detail string) {
	age = now.Sub(sigTS)
	if age < 0 {
		age = 0
	}
	switch {
	case age > FreshnessExpiryAge:
		return age, FreshnessExpired, fmt.Sprintf("%s signatures expired (age %s > %s)", name, age.Round(time.Second), FreshnessExpiryAge)
	case age > FreshnessCriticalAge:
		return age, FreshnessCritical, fmt.Sprintf("%s signatures critical (age %s > %s)", name, age.Round(time.Second), FreshnessCriticalAge)
	case age > FreshnessWarnAge:
		return age, FreshnessWarn, fmt.Sprintf("%s signatures stale warning (age %s > %s)", name, age.Round(time.Second), FreshnessWarnAge)
	default:
		return age, FreshnessOK, fmt.Sprintf("%s signatures fresh (age %s)", name, age.Round(time.Second))
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type cappedStreamReader struct {
	r       io.Reader
	max     int64
	read    int64
	overCap atomic.Bool
}

func (c *cappedStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.overCap.Load() {
		return 0, errStreamOverCap
	}
	remaining := c.max - c.read
	if remaining <= 0 {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			c.overCap.Store(true)
			return 0, errStreamOverCap
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *cappedStreamReader) isOverCap() bool {
	return c.overCap.Load()
}
