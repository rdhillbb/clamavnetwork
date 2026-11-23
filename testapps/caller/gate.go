// Package caller is a local test caller that applies the documented ScanGate
// upload gate rule: an upload is accepted only when POST /v1/scan answers HTTP
// 200 with result "clean"; every other result, HTTP error and timeout is refused.
// It reads its settings only from the documented MALWARE_SCANNER_* variables.
package caller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Documented caller environment variable names
// (gateway/docs/build-install-setup-instructions.md, Step 6).
const (
	EnvScannerURL       = "MALWARE_SCANNER_URL"
	EnvScannerToken     = "MALWARE_SCANNER_TOKEN"
	EnvScannerTimeoutMS = "MALWARE_SCANNER_TIMEOUT_MS"
)

// Reason codes carried by Decision.Reason. Refusals that carry a detail are
// written as "<code>: <detail>".
const (
	ReasonClean              = "clean"
	ReasonTimeout            = "timeout"
	ReasonScannerUnreachable = "scanner_unreachable"
	ReasonHTTPStatus         = "http_status"
	ReasonResult             = "result"
	ReasonInvalidResponse    = "invalid_response"
)

const (
	scanPath            = "/v1/scan"
	resultClean         = "clean"
	headerAuthorization = "Authorization"
	headerContentType   = "Content-Type"
	headerFilename      = "X-Filename"
	bearerPrefix        = "Bearer "
	contentTypeOctet    = "application/octet-stream"
	schemeHTTP          = "http"
	schemeHTTPS         = "https"
	maxResponseBytes    = 1 << 20
)

// Config holds the scanner endpoint, bearer token and per-request timeout.
type Config struct {
	URL, Token string
	Timeout    time.Duration
}

// Decision is the gate outcome for one upload.
type Decision struct {
	Accepted bool
	Reason   string
}

// Do not follow redirects or use environment proxies: the verdict must come
// from the configured loopback scanner's POST response.
var scannerClient = &http.Client{
	Transport: &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// ConfigFromEnv reads and validates the three documented MALWARE_SCANNER_*
// variables through getenv.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	rawURL := strings.TrimSpace(getenv(EnvScannerURL))
	rawTimeout := strings.TrimSpace(getenv(EnvScannerTimeoutMS))
	ms, err := strconv.ParseInt(rawTimeout, 10, 64)
	if err != nil {
		return Config{}, fmt.Errorf("read %s: want a positive integer in milliseconds", EnvScannerTimeoutMS)
	}
	if ms <= 0 || ms > math.MaxInt64/int64(time.Millisecond) {
		return Config{}, fmt.Errorf("read %s: %d is out of range", EnvScannerTimeoutMS, ms)
	}

	cfg := Config{
		URL:     rawURL,
		Token:   strings.TrimSpace(getenv(EnvScannerToken)),
		Timeout: time.Duration(ms) * time.Millisecond,
	}
	if _, err := cfg.endpoint(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (cfg Config) endpoint() (string, error) {
	base, err := url.Parse(cfg.URL)
	if err != nil {
		return "", fmt.Errorf("%s: invalid URL", EnvScannerURL)
	}
	host, err := netip.ParseAddr(base.Hostname())
	if err != nil || !host.Unmap().IsLoopback() ||
		(base.Scheme != schemeHTTP && base.Scheme != schemeHTTPS) ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || base.Fragment != "" {
		return "", fmt.Errorf("%s: want an HTTP(S) base URL with a loopback IP and no credentials, query or fragment", EnvScannerURL)
	}
	if cfg.Token == "" || strings.IndexFunc(cfg.Token, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
		return "", fmt.Errorf("%s: want a non-empty bearer token without whitespace", EnvScannerToken)
	}
	if cfg.Timeout <= 0 {
		return "", fmt.Errorf("%s: want a positive timeout", EnvScannerTimeoutMS)
	}
	return base.JoinPath(scanPath).String(), nil
}

// Gate sends srcPath to the scanner and moves it into acceptedDir only when the
// reply is HTTP 200 with result "clean". A refused file stays at srcPath and is
// never written to acceptedDir. Scanner-side failures (timeout, transport,
// HTTP error, non-clean or unreadable reply) are refusals with a nil error; the
// error is non-nil when a local step fails. If the file is already published
// when source removal fails, the returned decision still reports acceptance.
func Gate(ctx context.Context, cfg Config, srcPath, acceptedDir string) (Decision, error) {
	endpoint, err := cfg.endpoint()
	if err != nil {
		return Decision{}, err
	}
	entry, err := os.Lstat(srcPath)
	if err != nil {
		return Decision{}, fmt.Errorf("gate: stat upload %q: %w", srcPath, err)
	}
	if !entry.Mode().IsRegular() {
		return Decision{}, fmt.Errorf("gate: upload %q is not a regular file", srcPath)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return Decision{}, fmt.Errorf("gate: open upload: %w", err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return Decision{}, fmt.Errorf("gate: stat opened upload %q: %w", srcPath, err)
	}
	if !os.SameFile(info, entry) {
		return Decision{}, fmt.Errorf("gate: upload %q changed before scanning", srcPath)
	}

	scanCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	// The transport owns the request body; the caller keeps the file open to
	// publish the scanned upload even when the destination is on another volume.
	body := io.NewSectionReader(src, 0, info.Size())
	req, err := http.NewRequestWithContext(scanCtx, http.MethodPost, endpoint, body)
	if err != nil {
		return Decision{}, fmt.Errorf("gate: build scan request: %w", err)
	}
	req.ContentLength = info.Size()
	req.Header.Set(headerContentType, contentTypeOctet)
	req.Header.Set(headerFilename, filepath.Base(srcPath))
	req.Header.Set(headerAuthorization, bearerPrefix+cfg.Token)

	decision := scan(scanCtx, req)
	if !decision.Accepted {
		return decision, nil
	}
	dst := filepath.Join(acceptedDir, filepath.Base(srcPath))
	current, err := os.Lstat(srcPath)
	if err != nil {
		return Decision{}, fmt.Errorf("gate: check scanned upload %q: %w", srcPath, err)
	}
	if !os.SameFile(info, current) {
		return Decision{}, fmt.Errorf("gate: upload %q changed during scanning", srcPath)
	}
	if existing, err := os.Lstat(dst); err == nil && os.SameFile(info, existing) {
		return Decision{}, fmt.Errorf("gate: accepted destination %q is the upload file", dst)
	}
	if err := publishUpload(src, info, dst); err != nil {
		return Decision{}, fmt.Errorf("gate: publish clean upload to %q: %w", dst, err)
	}
	if err := os.Remove(srcPath); err != nil {
		return decision, fmt.Errorf("gate: remove accepted upload source: %w", err)
	}
	return decision, nil
}

func publishUpload(src *os.File, info os.FileInfo, dst string) (err error) {
	// Stage on the destination filesystem so only a complete file is published.
	staged, err := os.CreateTemp(filepath.Dir(dst), ".caller-upload-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(staged.Name()))
		}
	}()
	size := info.Size()
	_, copyErr := io.CopyN(staged, io.NewSectionReader(src, 0, size), size)
	if err := errors.Join(copyErr, staged.Chmod(info.Mode().Perm()), staged.Close()); err != nil {
		return err
	}
	return os.Rename(staged.Name(), dst)
}

func scan(scanCtx context.Context, req *http.Request) Decision {
	resp, err := scannerClient.Do(req)
	if err != nil {
		return refusal(scanCtx, ReasonScannerUnreachable)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Decision{Reason: ReasonHTTPStatus + ": " + strconv.Itoa(resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return refusal(scanCtx, ReasonInvalidResponse)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return refusal(scanCtx, ReasonInvalidResponse)
	}
	if scanCtx.Err() != nil {
		return refusal(scanCtx, ReasonScannerUnreachable)
	}
	result, ok := body["result"].(string)
	if !ok {
		return Decision{Reason: ReasonInvalidResponse}
	}
	if result != resultClean {
		return Decision{Reason: ReasonResult + ": " + strconv.Quote(result)}
	}
	return Decision{Accepted: true, Reason: ReasonClean}
}

func refusal(scanCtx context.Context, fallback string) Decision {
	if errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
		return Decision{Reason: ReasonTimeout}
	}
	return Decision{Reason: fallback}
}
