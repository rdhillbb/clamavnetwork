// Command verify checks the embedded Web console (GET /) security headers,
// CSP, zero external asset URLs, DOM hooks, FRESHNESS_BANNERS states, and live
// REST API parity (status, upload, optional staged path-scan, audit list, clean download).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"testapps/internal/fixtures"
	"testapps/internal/wire"
)

const (
	envGatewayURL    = "GATEWAY_URL"
	envGatewayAPIKey = "GATEWAY_API_KEY"
	defaultTenant    = "web-verify"
	defaultTimeout   = 60 * time.Second
	exitCodeSuccess  = 0
	exitCodeFailure  = 1
	exitCodeUsage    = 2

	headerContentType     = "Content-Type"
	headerNoSniff         = "X-Content-Type-Options"
	headerCacheControl    = "Cache-Control"
	headerFrameOptions    = "X-Frame-Options"
	headerReferrer        = "Referrer-Policy"
	headerCSP             = "Content-Security-Policy"
	headerContentDispos   = "Content-Disposition"
	expectedContentType   = "text/html; charset=utf-8"
	expectedNoSniff       = "nosniff"
	expectedCacheControl  = "no-store"
	expectedFrameOptions  = "DENY"
	expectedReferrer      = "no-referrer"
	expectedAttachPrefix  = "attachment; filename="
	cleanSubdir           = "clean"
	cleanPDFName          = "clean.pdf"
	cleanPDFRelPath       = cleanSubdir + "/" + cleanPDFName
	freshnessStartMarker  = "const FRESHNESS_BANNERS"
	freshnessEndMarker    = "});"
	staleSignaturesMarker = "stale_signatures"
	scannerErrorMarker    = "scanner_error"
	auditListVerifyLimit  = 25
)

var (
	externalAssetPattern = regexp.MustCompile(`(?i)(https?://|(?:src|href|action)\s*=\s*["']?//|url\(\s*["']?//)`)

	requiredCSPDirectives = []string{
		"default-src 'none'",
		"style-src 'unsafe-inline'",
		"script-src 'unsafe-inline'",
		"connect-src 'self'",
		"img-src 'self' data:",
		"form-action 'self'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	}

	requiredDOMHooks = []string{
		`id="tenantId"`,
		`id="apiToken"`,
		`id="fileInput"`,
		`id="uploadBtn"`,
		`id="stagingPath"`,
		`id="runPathBtn"`,
		`id="refreshStatusBtn"`,
		`id="refreshScansBtn"`,
		`id="latestResults"`,
		`id="recentScans"`,
		`id="freshnessBanner"`,
	}

	requiredConsoleEndpoints = []string{
		wire.APIPathStatus,
		wire.APIPathScan,
		wire.APIPathScanPath,
		wire.APIPathScans,
		wire.APIPathCleanPrefix,
	}

	requiredFreshnessKeys = []string{
		wire.FreshnessOK,
		wire.FreshnessWarn,
		wire.FreshnessCritical,
		wire.FreshnessExpired,
		wire.FreshnessUnreachable,
	}
)

type verifyReport struct {
	URL                string `json:"url"`
	Tenant             string `json:"tenant"`
	HeadersOK          bool   `json:"headers_ok"`
	ZeroExternalURLs   bool   `json:"zero_external_urls"`
	DOMHooksOK         bool   `json:"dom_hooks_ok"`
	FreshnessBannersOK bool   `json:"freshness_banners_ok"`
	StatusOK           bool   `json:"status_ok"`
	EngineVersion      string `json:"engine_version"`
	SigVersion         string `json:"sig_version"`
	FreshnessLevel     string `json:"freshness_level"`
	UploadCleanOK      bool   `json:"upload_clean_ok"`
	UploadScanID       string `json:"upload_scan_id"`
	StorageRef         string `json:"storage_ref"`
	DeliveredSHA256    string `json:"delivered_sha256"`
	DownloadOK         bool   `json:"download_ok"`
	PathScanChecked    bool   `json:"path_scan_checked"`
	PathScanOK         bool   `json:"path_scan_ok"`
	PathScanID         string `json:"path_scan_id,omitempty"`
	AuditScansOK       bool   `json:"audit_scans_ok"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST/Web base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	stagingRoot := fs.String("staging-root", "", "optional SCAN_STAGING_ROOT directory containing generated fixtures")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier for live API checks")
	timeout := fs.Duration("timeout", defaultTimeout, "verification timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "verify: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	parsedURL, err := validateBaseURL(*baseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: %v\n", err)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "verify: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "verify: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	trimmedRoot := strings.TrimSpace(*stagingRoot)
	if trimmedRoot != "" {
		info, statErr := os.Stat(trimmedRoot)
		if statErr != nil || !info.IsDir() {
			fmt.Fprintf(os.Stderr, "verify: --staging-root %q must be an existing directory (err=%v)\n", trimmedRoot, statErr)
			return exitCodeUsage
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report, err := executeVerification(ctx, parsedURL, strings.TrimSpace(*token), trimmedRoot, strings.TrimSpace(*tenant))
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: %v\n", err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "verify: encode report json: %v\n", err)
		return exitCodeFailure
	}
	return exitCodeSuccess
}

func executeVerification(ctx context.Context, baseURL, token, stagingRoot, tenant string) (verifyReport, error) {
	report := verifyReport{
		URL:    baseURL,
		Tenant: tenant,
	}

	if err := verifyConsolePage(ctx, baseURL); err != nil {
		return report, err
	}
	report.HeadersOK = true
	report.ZeroExternalURLs = true
	report.DOMHooksOK = true
	report.FreshnessBannersOK = true

	client := &wire.RESTClient{
		BaseURL:     baseURL,
		BearerToken: token,
		HTTPClient: &http.Client{
			Timeout:   defaultTimeout,
			Transport: &http.Transport{DisableKeepAlives: true},
		},
	}

	st, code, err := client.Status(ctx)
	if err != nil {
		return report, fmt.Errorf("status check failed: %w", err)
	}
	if code != http.StatusOK || !st.Ready {
		return report, fmt.Errorf("status check not ready: http=%d ready=%t freshness=%s detail=%q", code, st.Ready, st.FreshnessLevel, st.Detail)
	}
	if st.EngineVersion == "" || st.SigVersion == "" {
		return report, fmt.Errorf("status response missing versions: %+v", st)
	}
	report.StatusOK = true
	report.EngineVersion = st.EngineVersion
	report.SigVersion = st.SigVersion
	report.FreshnessLevel = st.FreshnessLevel

	cleanBytes, cleanup, err := loadCleanPDFBytes(stagingRoot)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return report, err
	}
	wantSum := sha256.Sum256(cleanBytes)
	wantSHA := hex.EncodeToString(wantSum[:])

	uploadRes, err := client.ScanFile(ctx, tenant, cleanPDFName, bytes.NewReader(cleanBytes))
	if err != nil {
		return report, fmt.Errorf("upload scan failed: %w", err)
	}
	if err := assertCleanScanResult("upload", uploadRes, tenant, wantSHA); err != nil {
		return report, err
	}
	report.UploadCleanOK = true
	report.UploadScanID = uploadRes.ScanID
	report.StorageRef = uploadRes.StorageRef
	report.DeliveredSHA256 = uploadRes.DeliveredSHA256

	if err := verifyCleanDownload(ctx, client, uploadRes.StorageRef, uploadRes.DeliveredSHA256); err != nil {
		return report, fmt.Errorf("upload clean download: %w", err)
	}
	report.DownloadOK = true

	expectedIDs := []string{uploadRes.ScanID}
	if stagingRoot != "" {
		report.PathScanChecked = true
		batch, err := client.ScanPath(ctx, tenant, cleanPDFRelPath)
		if err != nil {
			return report, fmt.Errorf("scan-path %q failed: %w", cleanPDFRelPath, err)
		}
		if batch.Total != 1 || batch.Clean != 1 || batch.Blocked != 0 || batch.Infected != 0 || batch.Suspect != 0 || batch.Error != 0 || len(batch.Results) != 1 {
			return report, fmt.Errorf("scan-path %q unexpected counts: %+v", cleanPDFRelPath, batch)
		}
		pathRes := batch.Results[0]
		if err := assertCleanScanResult("scan-path", pathRes, tenant, wantSHA); err != nil {
			return report, err
		}
		if err := verifyCleanDownload(ctx, client, pathRes.StorageRef, pathRes.DeliveredSHA256); err != nil {
			return report, fmt.Errorf("scan-path clean download: %w", err)
		}
		report.PathScanOK = true
		report.PathScanID = pathRes.ScanID
		expectedIDs = append(expectedIDs, pathRes.ScanID)
	}

	scans, err := client.ListScans(ctx, auditListVerifyLimit, tenant)
	if err != nil {
		return report, fmt.Errorf("list scans failed: %w", err)
	}
	if err := assertAuditContains(scans, tenant, expectedIDs); err != nil {
		return report, err
	}
	report.AuditScansOK = true

	return report, nil
}

func verifyConsolePage(ctx context.Context, baseURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/", nil)
	if err != nil {
		return fmt.Errorf("build GET / request: %w", err)
	}
	client := &http.Client{
		Timeout:   defaultTimeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET / failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read GET / body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET / status=%d, want 200", resp.StatusCode)
	}

	if err := verifyConsoleHeaders(resp.Header); err != nil {
		return err
	}

	html := string(bodyBytes)
	if match := externalAssetPattern.FindString(html); match != "" {
		return fmt.Errorf("GET / contains external asset or protocol-relative URL %q", match)
	}
	for _, hook := range requiredDOMHooks {
		if !strings.Contains(html, hook) {
			return fmt.Errorf("GET / missing required DOM hook %s", hook)
		}
	}
	for _, endpoint := range requiredConsoleEndpoints {
		if !strings.Contains(html, endpoint) {
			return fmt.Errorf("GET / missing required API endpoint reference %s", endpoint)
		}
	}
	if err := verifyFreshnessBanners(html); err != nil {
		return err
	}
	return nil
}

func verifyConsoleHeaders(hdr http.Header) error {
	checks := []struct {
		name string
		want string
	}{
		{headerContentType, expectedContentType},
		{headerNoSniff, expectedNoSniff},
		{headerCacheControl, expectedCacheControl},
		{headerFrameOptions, expectedFrameOptions},
		{headerReferrer, expectedReferrer},
	}
	for _, c := range checks {
		if got := hdr.Get(c.name); got != c.want {
			return fmt.Errorf("GET / header %s=%q, want %q", c.name, got, c.want)
		}
	}
	csp := hdr.Get(headerCSP)
	if csp == "" {
		return errors.New("GET / missing Content-Security-Policy header")
	}
	if strings.Contains(strings.ToLower(csp), "http://") || strings.Contains(strings.ToLower(csp), "https://") {
		return fmt.Errorf("GET / Content-Security-Policy %q must not allow external HTTP(S) origins", csp)
	}
	directives := make(map[string]string)
	for _, raw := range strings.Split(csp, ";") {
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, exists := directives[name]; exists {
			return fmt.Errorf("GET / Content-Security-Policy has duplicate directive %q", name)
		}
		directives[name] = strings.Join(fields[1:], " ")
	}
	for _, directive := range requiredCSPDirectives {
		name, want, _ := strings.Cut(directive, " ")
		if got, ok := directives[name]; !ok || got != want {
			return fmt.Errorf("GET / Content-Security-Policy directive %s=%q, want %q", name, got, want)
		}
	}
	return nil
}

func verifyFreshnessBanners(html string) error {
	startIdx := strings.Index(html, freshnessStartMarker)
	if startIdx < 0 {
		return fmt.Errorf("GET / missing %q definition", freshnessStartMarker)
	}
	rest := html[startIdx:]
	endIdx := strings.Index(rest, freshnessEndMarker)
	if endIdx < 0 {
		return fmt.Errorf("GET / unterminated %q block", freshnessStartMarker)
	}
	block := rest[:endIdx]
	for _, level := range requiredFreshnessKeys {
		if !strings.Contains(block, level+":") {
			return fmt.Errorf("FRESHNESS_BANNERS missing state %q", level)
		}
	}
	if !strings.Contains(block, staleSignaturesMarker) || !strings.Contains(block, scannerErrorMarker) {
		return fmt.Errorf("FRESHNESS_BANNERS missing fail-closed markers (%s, %s)", staleSignaturesMarker, scannerErrorMarker)
	}
	return nil
}

func loadCleanPDFBytes(stagingRoot string) ([]byte, func(), error) {
	if stagingRoot != "" {
		stagedPDF := filepath.Join(stagingRoot, cleanSubdir, cleanPDFName)
		data, err := os.ReadFile(stagedPDF)
		if err != nil {
			return nil, nil, fmt.Errorf("read staged clean fixture %q: %w", stagedPDF, err)
		}
		return data, nil, nil
	}

	tmpDir, err := os.MkdirTemp("", "scangate-web-verify-")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp fixture dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	manifest, err := fixtures.GenerateAll(tmpDir)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("generate temporary clean fixture: %w", err)
	}
	data, err := os.ReadFile(manifest.Clean[wire.FileTypePDF])
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("read generated clean fixture: %w", err)
	}
	return data, cleanup, nil
}

func assertCleanScanResult(label string, res wire.ScanResult, wantTenant, wantSHA string) error {
	if res.Verdict != wire.VerdictClean || res.Reason != wire.ReasonNone {
		return fmt.Errorf("%s verdict=%q reason=%q detail=%q, want CLEAN", label, res.Verdict, res.Reason, res.Detail)
	}
	if res.Tenant != wantTenant || res.ScanID == "" {
		return fmt.Errorf("%s unexpected tenant/scan_id: %+v", label, res)
	}
	if res.OriginalSHA256 != wantSHA || res.DeliveredSHA256 != wantSHA {
		return fmt.Errorf("%s sha mismatch: orig=%q deliv=%q want=%q", label, res.OriginalSHA256, res.DeliveredSHA256, wantSHA)
	}
	if res.StorageRef == "" || res.QuarantineRef != "" {
		return fmt.Errorf("%s invalid refs: storage=%q quarantine=%q", label, res.StorageRef, res.QuarantineRef)
	}
	return nil
}

func verifyCleanDownload(ctx context.Context, client *wire.RESTClient, storageRef, wantSHA string) error {
	data, hdr, err := client.DownloadClean(ctx, storageRef)
	if err != nil {
		return err
	}
	if got := hdr.Get(headerNoSniff); got != expectedNoSniff {
		return fmt.Errorf("download header %s=%q, want %q", headerNoSniff, got, expectedNoSniff)
	}
	if got := hdr.Get(headerCacheControl); got != expectedCacheControl {
		return fmt.Errorf("download header %s=%q, want %q", headerCacheControl, got, expectedCacheControl)
	}
	if got := hdr.Get(headerContentDispos); !strings.HasPrefix(got, expectedAttachPrefix) {
		return fmt.Errorf("download header %s=%q, want prefix %q", headerContentDispos, got, expectedAttachPrefix)
	}
	sum := sha256.Sum256(data)
	if gotSHA := hex.EncodeToString(sum[:]); gotSHA != wantSHA {
		return fmt.Errorf("downloaded sha256=%q, want %q", gotSHA, wantSHA)
	}
	return nil
}

func assertAuditContains(scans wire.ScansResponse, wantTenant string, wantIDs []string) error {
	seen := make(map[string]wire.AuditRecord, len(scans.Scans))
	for _, rec := range scans.Scans {
		if rec.Tenant != wantTenant {
			return fmt.Errorf("audit record %q returned foreign tenant %q, want %q", rec.ScanID, rec.Tenant, wantTenant)
		}
		seen[rec.ScanID] = rec
	}
	for _, id := range wantIDs {
		rec, ok := seen[id]
		if !ok {
			return fmt.Errorf("audit list missing scan_id %q", id)
		}
		if rec.Verdict != wire.VerdictClean {
			return fmt.Errorf("audit record %q verdict=%q, want CLEAN", id, rec.Verdict)
		}
	}
	return nil
}

func validateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("--url (or %s) is required", envGatewayURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid --url %q: %w", trimmed, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid --url %q: must use http or https with host", trimmed)
	}
	return strings.TrimRight(trimmed, "/"), nil
}
