// Package engine provides scanning engine abstractions and the pure-Go
// Unix-socket client for unmodified ClamAV clamd.
package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"gateway/internal/model"
)

const (
	// DefaultEngineName identifies the ClamAV clamd scanning engine.
	DefaultEngineName = "clamd"
	// DefaultTimeout bounds each clamd socket command or stream scan.
	DefaultTimeout = 30 * time.Second
	// DefaultDialTimeout bounds Unix-socket connection establishment.
	DefaultDialTimeout = 5 * time.Second
	// DefaultStreamMax caps INSTREAM payload size at 100 MiB (matching StreamMaxLength).
	DefaultStreamMax int64 = 100 << 20

	streamChunkSize = 64 * 1024
	maxReplyBytes   = 64 * 1024
	termFrameBytes  = 4

	// Signature freshness thresholds enforced at runtime.
	FreshnessWarnAge     = 24 * time.Hour
	FreshnessCriticalAge = 48 * time.Hour
	FreshnessExpiryAge   = 7 * 24 * time.Hour

	// Closed set of StatusInfo.FreshnessLevel values.
	FreshnessOK          = "ok"
	FreshnessWarn        = "warn"
	FreshnessCritical    = "critical"
	FreshnessExpired     = "expired"
	FreshnessUnreachable = "unreachable"

	cmdPing     = "PING"
	cmdVersion  = "VERSION"
	cmdInstream = "INSTREAM"

	pingReplyOK       = "PONG"
	replyStreamOK     = "stream: OK"
	replyStreamPrefix = "stream: "
	replyFoundSuffix  = " FOUND"
	replyErrorSuffix  = " ERROR"
	replyInstreamCap  = "INSTREAM size limit exceeded."
	versionPrefix     = "ClamAV "

	rulePrefixMacros    = "Heuristics.OLE2.ContainsMacros"
	rulePrefixEncrypted = "Heuristics.Encrypted."
	ruleExactEncrypted  = "Heuristics.Encrypted"
	rulePrefixLimits    = "Heuristics.Limits.Exceeded"
	ruleInstreamCap     = "INSTREAM.SizeLimitExceeded"
)

// EngineReport holds the normalized result from a single or combined ScannerEngine invocation.
type EngineReport struct {
	Engine        string
	EngineVersion string
	SigVersion    string
	SigTimestamp  time.Time
	Verdict       model.Verdict
	Reason        model.Reason
	ThreatRule    string
	Detail        string
	SubReports    []EngineReport
}

// StatusInfo reports daemon readiness and runtime signature freshness.
type StatusInfo struct {
	Engine         string
	Ready          bool
	EngineVersion  string
	SigVersion     string
	SigTimestamp   time.Time
	SigAge         time.Duration
	FreshnessLevel string
	Detail         string
	SubStatuses    []StatusInfo
}

// ScannerEngine defines the pluggable engine contract implemented by clamd
// and future Area 4 commercial engines.
type ScannerEngine interface {
	Name() string
	ScanStream(ctx context.Context, r io.Reader, size int64) EngineReport
	Status(ctx context.Context) StatusInfo
}

// ClamdClient talks to an unmodified ClamAV daemon over a local Unix socket.
type ClamdClient struct {
	socketPath      string
	timeout         time.Duration
	nowFunc         func() time.Time
	suspectPrefixes []string
	streamMax       int64
}

var _ ScannerEngine = (*ClamdClient)(nil)

// Option configures a ClamdClient.
type Option func(*ClamdClient)

// WithTimeout sets the per-operation deadline for clamd socket calls.
func WithTimeout(d time.Duration) Option {
	return func(c *ClamdClient) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithClock overrides the wall clock used for runtime signature-age checks.
func WithClock(fn func() time.Time) Option {
	return func(c *ClamdClient) {
		if fn != nil {
			c.nowFunc = fn
		}
	}
}

// WithSuspectPrefixes configures signature/rule prefixes routed to SUSPECT
// instead of INFECTED.
func WithSuspectPrefixes(prefixes []string) Option {
	return func(c *ClamdClient) {
		copied := make([]string, 0, len(prefixes))
		for _, p := range prefixes {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				copied = append(copied, trimmed)
			}
		}
		c.suspectPrefixes = copied
	}
}

// WithStreamMax overrides the maximum byte count streamed to zINSTREAM.
func WithStreamMax(maxBytes int64) Option {
	return func(c *ClamdClient) {
		if maxBytes > 0 {
			c.streamMax = maxBytes
		}
	}
}

// NewClamdClient constructs a ClamdClient bound to socketPath.
func NewClamdClient(socketPath string, opts ...Option) *ClamdClient {
	c := &ClamdClient{
		socketPath: strings.TrimSpace(socketPath),
		timeout:    DefaultTimeout,
		nowFunc:    time.Now,
		streamMax:  DefaultStreamMax,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Name returns the canonical engine identifier.
func (c *ClamdClient) Name() string {
	return DefaultEngineName
}

// Status verifies clamd liveness via zPING and checks runtime signature
// freshness via zVERSION, failing closed when unreachable, unparseable, or >7d old.
func (c *ClamdClient) Status(ctx context.Context) StatusInfo {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return StatusInfo{
			Engine:         DefaultEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("clamd status context cancelled: %v", err),
		}
	}

	pingReply, err := c.sendCommand(ctx, cmdPing)
	if err != nil {
		return StatusInfo{
			Engine:         DefaultEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("clamd PING failed: %v", err),
		}
	}
	if strings.TrimSpace(pingReply) != pingReplyOK {
		return StatusInfo{
			Engine:         DefaultEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("unexpected clamd PING reply: %q", pingReply),
		}
	}

	verReply, err := c.sendCommand(ctx, cmdVersion)
	if err != nil {
		return StatusInfo{
			Engine:         DefaultEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("clamd VERSION failed: %v", err),
		}
	}

	engVer, sigVer, sigTS, err := ParseVersionReply(verReply)
	if err != nil {
		return StatusInfo{
			Engine:         DefaultEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("clamd VERSION parse failed: %v", err),
		}
	}

	age, level, detail := c.evaluateFreshness(sigTS)
	logFreshness(level, engVer, sigVer, age)
	return StatusInfo{
		Engine:         DefaultEngineName,
		Ready:          level != FreshnessExpired,
		EngineVersion:  engVer,
		SigVersion:     sigVer,
		SigTimestamp:   sigTS,
		SigAge:         age,
		FreshnessLevel: level,
		Detail:         detail,
	}
}

// ScanStream enforces runtime signature freshness and streams r to clamd via
// zINSTREAM, failing closed on socket errors, malformed replies, or >7d signatures.
func (c *ClamdClient) ScanStream(ctx context.Context, r io.Reader, size int64) EngineReport {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return errorReport("clamd scan context cancelled", err)
	}
	if r == nil {
		return EngineReport{
			Engine:  DefaultEngineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "clamd scan failed: nil reader",
		}
	}

	// Enforce runtime signature freshness before streaming file bytes.
	verReply, err := c.sendCommand(ctx, cmdVersion)
	if err != nil {
		return errorReport("clamd VERSION check failed", err)
	}
	engVer, sigVer, sigTS, err := ParseVersionReply(verReply)
	if err != nil {
		return errorReport("clamd VERSION parse failed", err)
	}

	age, level, detail := c.evaluateFreshness(sigTS)
	logFreshness(level, engVer, sigVer, age)
	if level == FreshnessExpired {
		return EngineReport{
			Engine:        DefaultEngineName,
			EngineVersion: engVer,
			SigVersion:    sigVer,
			SigTimestamp:  sigTS,
			Verdict:       model.VerdictError,
			Reason:        model.ReasonStaleSignatures,
			Detail:        detail,
		}
	}

	if size > c.streamMax && c.streamMax > 0 {
		return EngineReport{
			Engine:        DefaultEngineName,
			EngineVersion: engVer,
			SigVersion:    sigVer,
			SigTimestamp:  sigTS,
			Verdict:       model.VerdictBlocked,
			Reason:        model.ReasonOversize,
			ThreatRule:    ruleInstreamCap,
			Detail:        fmt.Sprintf("declared size %d exceeds stream max %d", size, c.streamMax),
		}
	}

	conn, stopWatch, err := c.dial(ctx)
	if err != nil {
		return EngineReport{
			Engine:        DefaultEngineName,
			EngineVersion: engVer,
			SigVersion:    sigVer,
			SigTimestamp:  sigTS,
			Verdict:       model.VerdictError,
			Reason:        model.ReasonScannerError,
			Detail:        fmt.Sprintf("cannot reach clamd socket %q: %v", c.socketPath, err),
		}
	}
	defer stopWatch()
	defer conn.Close()

	if _, err := conn.Write([]byte("z" + cmdInstream + "\x00")); err != nil {
		return reportWithVersion(engVer, sigVer, sigTS, errorReport("cannot send zINSTREAM command", err))
	}

	writeErr, readErr, overCap := sendChunks(conn, r, c.streamMax)
	if overCap {
		return EngineReport{
			Engine:        DefaultEngineName,
			EngineVersion: engVer,
			SigVersion:    sigVer,
			SigTimestamp:  sigTS,
			Verdict:       model.VerdictBlocked,
			Reason:        model.ReasonOversize,
			ThreatRule:    ruleInstreamCap,
			Detail:        fmt.Sprintf("stream exceeded configured max %d bytes", c.streamMax),
		}
	}
	if readErr != nil {
		// Never emit the zero terminator on a read failure so clamd cannot evaluate a partial file.
		return reportWithVersion(engVer, sigVer, sigTS, errorReport("failed reading input stream", readErr))
	}
	if writeErr != nil {
		// An early limit reply can explain a failed write, but CLEAN cannot
		// certify a stream whose complete transmission failed.
		if reply, rerr := readReply(conn); rerr == nil {
			parsed := ParseClamdReply(reply, c.suspectPrefixes)
			if parsed.Verdict != model.VerdictClean {
				return reportWithVersion(engVer, sigVer, sigTS, parsed)
			}
		}
		return reportWithVersion(engVer, sigVer, sigTS, errorReport("clamd stopped accepting INSTREAM data", writeErr))
	}

	reply, err := readReply(conn)
	if err != nil {
		return reportWithVersion(engVer, sigVer, sigTS, errorReport("incomplete or missing reply from clamd", err))
	}
	return reportWithVersion(engVer, sigVer, sigTS, ParseClamdReply(reply, c.suspectPrefixes))
}

// ParseVersionReply parses clamd's VERSION string produced by print_ver in
// clamd/session.c:484-499 ("ClamAV <ver>/<sig_num>/<ctime>"). Responses missing
// signature number or timestamp, or with unparseable timestamps, return an error.
func ParseVersionReply(reply string) (engineVersion, sigVersion string, sigTimestamp time.Time, err error) {
	trimmed := strings.TrimSpace(reply)
	if !strings.HasPrefix(trimmed, versionPrefix) {
		return "", "", time.Time{}, fmt.Errorf("reply %q missing %q prefix", trimmed, versionPrefix)
	}
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) != 3 {
		return "", "", time.Time{}, fmt.Errorf("reply %q missing signature version or timestamp", trimmed)
	}

	engineVersion = strings.TrimSpace(strings.TrimPrefix(parts[0], versionPrefix))
	if engineVersion == "" {
		return "", "", time.Time{}, fmt.Errorf("reply %q has empty engine version", trimmed)
	}

	sigVersion = strings.TrimSpace(parts[1])
	sigNum, err := strconv.ParseUint(sigVersion, 10, 64)
	if err != nil || sigNum == 0 {
		return "", "", time.Time{}, fmt.Errorf("reply %q has invalid signature version %q", trimmed, sigVersion)
	}

	tsRaw := strings.TrimSpace(parts[2])
	sigTimestamp, err = parseClamdTimestamp(tsRaw)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("reply %q has unparseable signature timestamp %q: %w", trimmed, tsRaw, err)
	}

	return engineVersion, sigVersion, sigTimestamp, nil
}

// ParseClamdReply maps a NUL-trimmed clamd INSTREAM reply into a fail-closed
// EngineReport with distinct Area 1 verdict and refusal reasons.
func ParseClamdReply(reply string, suspectPrefixes []string) EngineReport {
	trimmed := strings.TrimSpace(reply)
	if trimmed == replyStreamOK {
		return EngineReport{
			Engine:  DefaultEngineName,
			Verdict: model.VerdictClean,
			Reason:  model.ReasonNone,
		}
	}

	if strings.HasPrefix(trimmed, replyInstreamCap) && strings.HasSuffix(trimmed, replyErrorSuffix) {
		return EngineReport{
			Engine:     DefaultEngineName,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: ruleInstreamCap,
			Detail:     trimmed,
		}
	}

	body, hasPrefix := strings.CutPrefix(trimmed, replyStreamPrefix)
	name, hasSuffix := strings.CutSuffix(body, replyFoundSuffix)
	name = strings.TrimSpace(name)
	if hasPrefix && hasSuffix && name != "" {
		return classifyFoundRule(name, suspectPrefixes)
	}

	return EngineReport{
		Engine:  DefaultEngineName,
		Verdict: model.VerdictError,
		Reason:  model.ReasonScannerError,
		Detail:  fmt.Sprintf("unexpected clamd reply: %q", trimmed),
	}
}

func classifyFoundRule(name string, suspectPrefixes []string) EngineReport {
	if name == rulePrefixMacros || strings.HasPrefix(name, rulePrefixMacros+".") {
		return EngineReport{
			Engine:     DefaultEngineName,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonMacros,
			ThreatRule: name,
			Detail:     "OLE2 document carries macro alert",
		}
	}
	if name == ruleExactEncrypted || strings.HasPrefix(name, rulePrefixEncrypted) {
		return EngineReport{
			Engine:     DefaultEngineName,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonEncrypted,
			ThreatRule: name,
			Detail:     "encrypted archive or document could not be inspected",
		}
	}
	if strings.HasPrefix(name, rulePrefixLimits) {
		return EngineReport{
			Engine:     DefaultEngineName,
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: name,
			Detail:     "clamd scan limit exceeded",
		}
	}
	for _, prefix := range suspectPrefixes {
		if strings.HasPrefix(name, prefix) {
			return EngineReport{
				Engine:     DefaultEngineName,
				Verdict:    model.VerdictSuspect,
				Reason:     model.ReasonMalware,
				ThreatRule: name,
				Detail:     "review-mode or suspect rule matched",
			}
		}
	}
	return EngineReport{
		Engine:     DefaultEngineName,
		Verdict:    model.VerdictInfected,
		Reason:     model.ReasonMalware,
		ThreatRule: name,
		Detail:     "malware signature matched",
	}
}

func parseClamdTimestamp(raw string) (time.Time, error) {
	layouts := []string{
		time.ANSIC,
		"Mon Jan 2 15:04:05 2006",
		time.RFC1123,
		time.RFC1123Z,
	}
	for _, layout := range layouts {
		// cli_ctime emits daemon-local wall time without a zone. The local
		// Unix-socket daemon and gateway must share a timezone.
		if ts, err := time.ParseInLocation(layout, raw, time.Local); err == nil && !ts.IsZero() {
			return ts, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp format %q", raw)
}

func (c *ClamdClient) evaluateFreshness(sigTS time.Time) (age time.Duration, level, detail string) {
	age = c.nowFunc().Sub(sigTS)
	if age < 0 {
		age = 0
	}
	switch {
	case age > FreshnessExpiryAge:
		return age, FreshnessExpired, fmt.Sprintf("clamd signatures expired (age %s > %s)", age.Round(time.Second), FreshnessExpiryAge)
	case age > FreshnessCriticalAge:
		return age, FreshnessCritical, fmt.Sprintf("clamd signatures critical (age %s > %s)", age.Round(time.Second), FreshnessCriticalAge)
	case age > FreshnessWarnAge:
		return age, FreshnessWarn, fmt.Sprintf("clamd signatures stale warning (age %s > %s)", age.Round(time.Second), FreshnessWarnAge)
	default:
		return age, FreshnessOK, fmt.Sprintf("clamd signatures fresh (age %s)", age.Round(time.Second))
	}
}

func logFreshness(level, engVer, sigVer string, age time.Duration) {
	switch level {
	case FreshnessExpired:
		slog.Error("clamd signature database expired; refusing scans",
			"engine_version", engVer,
			"sig_version", sigVer,
			"sig_age", age.Round(time.Second).String(),
			"freshness", level,
		)
	case FreshnessCritical:
		slog.Error("clamd signature database age critical",
			"engine_version", engVer,
			"sig_version", sigVer,
			"sig_age", age.Round(time.Second).String(),
			"freshness", level,
		)
	case FreshnessWarn:
		slog.Warn("clamd signature database age warning",
			"engine_version", engVer,
			"sig_version", sigVer,
			"sig_age", age.Round(time.Second).String(),
			"freshness", level,
		)
	}
}

func (c *ClamdClient) dial(ctx context.Context) (net.Conn, func() bool, error) {
	if c.socketPath == "" {
		return nil, nil, errors.New("empty clamd socket path")
	}
	dialer := net.Dialer{Timeout: DefaultDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, nil, err
	}

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	return conn, stop, nil
}

func (c *ClamdClient) sendCommand(ctx context.Context, cmd string) (string, error) {
	conn, stopWatch, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer stopWatch()
	defer conn.Close()

	if _, err := conn.Write([]byte("z" + cmd + "\x00")); err != nil {
		return "", err
	}
	return readReply(conn)
}

func readReply(conn net.Conn) (string, error) {
	limited := io.LimitReader(conn, maxReplyBytes)
	reply, err := bufio.NewReader(limited).ReadString(0)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(reply, "\x00"), nil
}

func sendChunks(w io.Writer, r io.Reader, streamMax int64) (writeErr, readErr error, overCap bool) {
	frame := make([]byte, termFrameBytes+streamChunkSize)
	var total int64
	for {
		n, err := r.Read(frame[termFrameBytes:])
		if n > 0 {
			total += int64(n)
			if streamMax > 0 && total > streamMax {
				return nil, nil, true
			}
			binary.BigEndian.PutUint32(frame[:termFrameBytes], uint32(n))
			if _, werr := w.Write(frame[:termFrameBytes+n]); werr != nil {
				return werr, nil, false
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err, false
		}
	}
	_, werr := w.Write(make([]byte, termFrameBytes))
	return werr, nil, false
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func errorReport(what string, err error) EngineReport {
	return EngineReport{
		Engine:  DefaultEngineName,
		Verdict: model.VerdictError,
		Reason:  model.ReasonScannerError,
		Detail:  fmt.Sprintf("%s: %v", what, err),
	}
}

func reportWithVersion(engVer, sigVer string, sigTS time.Time, r EngineReport) EngineReport {
	r.Engine = DefaultEngineName
	r.EngineVersion = engVer
	r.SigVersion = sigVer
	r.SigTimestamp = sigTS
	return r
}
