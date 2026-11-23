package web_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"testapps/internal/fixtures"
	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	testTenant              = "tenant-web"
	zeroRetentionTenant     = "tenant-web-zr"
	testCommandTimeout      = 60 * time.Second
	demoStartupTimeout      = 90 * time.Second
	demoShutdownTimeout     = 15 * time.Second
	bannerWaitTimeout       = 15 * time.Second
	stubPollInterval        = 50 * time.Millisecond
	stubStartedMarker       = "[stub-go] waiting for release"
	streamLineBuffer        = 32
	testAPIKeyBytes         = 24
	hexTokenChars           = testAPIKeyBytes * 2
	exitCodeSuccess         = 0
	exitCodeFailure         = 1
	exitCodeUsage           = 2
	scanDirExitMismatch     = 1
	customDocsTestCount     = 2
	customDirMode           = 0o750
	customFileMode          = 0o640
	stubExeMode             = 0o750
	headerContentType       = "Content-Type"
	headerNoSniff           = "X-Content-Type-Options"
	headerCacheControl      = "Cache-Control"
	headerFrameOptions      = "X-Frame-Options"
	headerReferrer          = "Referrer-Policy"
	headerCSP               = "Content-Security-Policy"
	headerAllow             = "Allow"
	headerWWWAuthenticate   = "WWW-Authenticate"
	contentTypeHTML         = "text/html; charset=utf-8"
	noSniffValue            = "nosniff"
	cacheNoStoreValue       = "no-store"
	frameDenyValue          = "DENY"
	referrerNoValue         = "no-referrer"
	bearerChallenge         = `Bearer realm="scangate"`
	cleanZeroRetentionLabel = "CLEAN - VERIFIED (NOT STORED)"
	cleanZeroRetentionGuard = "(verdict === 'CLEAN' && !(rec && rec.storage_ref))"
	gatewayDataSubdir       = "gateway-data"
	gatewayCleanSubdir      = "clean"
	gatewayQuarantineSubdir = "quarantine"
	gatewayTempSubdir       = "tmp"
	auditDBRelPath          = "audit/scans.db"
	mixedBatchTotal         = 8
	mixedBatchClean         = 2
	mixedBatchBlocked       = 5
	mixedBatchInfected      = 1
	staleEpochAgeSeconds    = 9 * 24 * 3600
	registryPortFloor       = 5050
	maxTCPPort              = 65535
	maxSecretScanFileSize   = 1 << 20
	executableMask          = 0o111
)

var (
	reservedServicePorts = []string{"5125", "5126", "6500"}
	externalURLRegex     = regexp.MustCompile(`(?i)(https?://|(?:src|href|action)\s*=\s*["']?//|url\(\s*["']?//)`)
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
	PathScanID         string `json:"path_scan_id"`
	AuditScansOK       bool   `json:"audit_scans_ok"`
}

type demoReadyInfo struct {
	URL             string            `json:"url"`
	HTTPAddr        string            `json:"http_addr"`
	GRPCAddr        string            `json:"grpc_addr"`
	ClamdSocket     string            `json:"clamd_socket"`
	StagingRoot     string            `json:"staging_root"`
	AuthEnabled     bool              `json:"auth_enabled"`
	BearerToken     string            `json:"bearer_token"`
	CustomDocsCount int               `json:"custom_docs_count"`
	CustomDocsPaths []string          `json:"custom_docs_paths"`
	SamplePaths     map[string]string `json:"sample_paths"`
}

func buildWebBinary(t *testing.T, name, pkg string) string {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", outPath, pkg)
	cmd.Env = withEnv(os.Environ(), map[string]string{"CGO_ENABLED": "0"})
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build %s (%s): %v\n%s", name, pkg, err, strings.TrimSpace(string(out)))
	}
	return outPath
}

func runCLI(t *testing.T, binPath string, extraEnv map[string]string, args ...string) (int, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, args...)
	overrides := map[string]string{
		"GATEWAY_URL":     "",
		"GATEWAY_API_KEY": "",
	}
	for k, v := range extraEnv {
		overrides[k] = v
	}
	cmd.Env = withEnv(os.Environ(), overrides)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return exitCodeSuccess, stdout.Bytes(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.Bytes(), stderr.String()
	}
	t.Fatalf("run %s %v: %v (stderr=%q)", binPath, args, err, stderr.String())
	return -1, nil, ""
}

func withEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, replaced := overrides[k]; replaced {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		if v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func randomHexToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, testAPIKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate random token: %v", err)
	}
	return hex.EncodeToString(buf)
}

func TestWebVerifyLiveConsoleAndAPIParity(t *testing.T) {
	verifyBin := buildWebBinary(t, "web-verify", "./verify")
	apiKey := randomHexToken(t)

	modes := []struct {
		name      string
		apiKey    string
		wantToken bool
	}{
		{name: "unauth_loopback"},
		{name: "bearer_auth", apiKey: apiKey, wantToken: true},
	}

	for _, tc := range modes {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			stack := harness.StartStack(t, harness.Options{
				APIKey:            tc.apiKey,
				RequireFreshClamd: true,
			})
			stack.REST.HTTPClient = &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			}

			baseURL := "http://" + stack.HTTPAddr
			args := []string{
				"--url", baseURL,
				"--staging-root", stack.StagingRoot,
				"--tenant", testTenant,
			}
			if tc.wantToken {
				args = append(args, "--token", tc.apiKey)
			}

			code, stdout, stderr := runCLI(t, verifyBin, nil, args...)
			if code != exitCodeSuccess {
				t.Fatalf("verify exited %d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
			}

			var rep verifyReport
			if err := json.Unmarshal(stdout, &rep); err != nil {
				t.Fatalf("decode verify report JSON: %v\n%s", err, string(stdout))
			}
			if !rep.HeadersOK || !rep.ZeroExternalURLs || !rep.DOMHooksOK || !rep.FreshnessBannersOK ||
				!rep.StatusOK || !rep.UploadCleanOK || !rep.DownloadOK || !rep.PathScanChecked ||
				!rep.PathScanOK || !rep.AuditScansOK {
				t.Fatalf("verify report incomplete: %+v", rep)
			}
			if rep.UploadScanID == "" || rep.PathScanID == "" || rep.StorageRef == "" || rep.DeliveredSHA256 == "" {
				t.Fatalf("verify report missing identifiers: %+v", rep)
			}

			ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
			defer cancel()

			// Direct GET /, 405, and 404 checks.
			client := &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/", nil)
			if err != nil {
				t.Fatalf("build GET /: %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET /: %v", err)
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				t.Fatalf("read GET / body: %v", readErr)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET / status=%d, want 200", resp.StatusCode)
			}
			if resp.Header.Get(headerContentType) != contentTypeHTML ||
				resp.Header.Get(headerNoSniff) != noSniffValue ||
				resp.Header.Get(headerCacheControl) != cacheNoStoreValue ||
				resp.Header.Get(headerFrameOptions) != frameDenyValue ||
				resp.Header.Get(headerReferrer) != referrerNoValue {
				t.Fatalf("GET / unexpected security headers: %+v", resp.Header)
			}
			csp := resp.Header.Get(headerCSP)
			if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "connect-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
				t.Fatalf("GET / CSP %q missing expected self-contained directives", csp)
			}
			html := string(body)
			if match := externalURLRegex.FindString(html); match != "" {
				t.Fatalf("GET / body contains external URL %q", match)
			}
			for _, hook := range []string{
				`id="tenantId"`, `id="apiToken"`, `id="fileInput"`, `id="uploadBtn"`,
				`id="stagingPath"`, `id="runPathBtn"`, `id="refreshStatusBtn"`,
				`id="refreshScansBtn"`, `id="latestResults"`, `id="recentScans"`,
				`id="freshnessBanner"`, `FRESHNESS_BANNERS`,
			} {
				if !strings.Contains(html, hook) {
					t.Fatalf("GET / missing DOM/script hook %q", hook)
				}
			}

			if !tc.wantToken {
				for _, mutation := range []struct {
					name string
					csp  string
				}{
					{"external_wildcard", strings.Replace(csp, "connect-src 'self'", "connect-src 'self' *", 1)},
					{"duplicate_unsafe_directive", "connect-src *; " + csp},
					{"directive_name_substring", strings.Replace(csp, "connect-src", "x-connect-src", 1)},
				} {
					t.Run(mutation.name, func(t *testing.T) {
						// Mutate only the live page's CSP. Require its diagnostic so an
						// unrelated API failure cannot make this negative test pass.
						server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							if r.URL.Path != "/" {
								http.Error(w, "unexpected API request after invalid CSP", http.StatusInternalServerError)
								return
							}
							for key, values := range resp.Header {
								w.Header()[key] = append([]string(nil), values...)
							}
							w.Header().Set(headerCSP, mutation.csp)
							if _, err := w.Write(body); err != nil {
								t.Errorf("serve mutated console: %v", err)
							}
						}))
						defer server.Close()
						code, _, stderr := runCLI(t, verifyBin, nil, "--url", server.URL)
						if code != exitCodeFailure || !strings.Contains(stderr, headerCSP) {
							t.Fatalf("weakened CSP exit=%d stderr=%q; want CSP-specific rejection", code, stderr)
						}
					})
				}
			}

			postRootReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/", nil)
			if err != nil {
				t.Fatalf("build POST /: %v", err)
			}
			postRootResp, err := client.Do(postRootReq)
			if err != nil {
				t.Fatalf("POST /: %v", err)
			}
			_ = postRootResp.Body.Close()
			if postRootResp.StatusCode != http.StatusMethodNotAllowed || postRootResp.Header.Get(headerAllow) != http.MethodGet {
				t.Fatalf("POST / status=%d allow=%q, want 405 Allow: GET", postRootResp.StatusCode, postRootResp.Header.Get(headerAllow))
			}

			notFoundReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/no-such-console-route", nil)
			if err != nil {
				t.Fatalf("build GET /no-such-console-route: %v", err)
			}
			notFoundResp, err := client.Do(notFoundReq)
			if err != nil {
				t.Fatalf("GET /no-such-console-route: %v", err)
			}
			_ = notFoundResp.Body.Close()
			if notFoundResp.StatusCode != http.StatusNotFound {
				t.Fatalf("GET unknown route status=%d, want 404", notFoundResp.StatusCode)
			}

			// Verify JPEG sanitization parity & mixed batch parity + pre-mux 403 traversal denial.
			jpegFile, err := os.Open(stack.Fixtures.Clean[wire.FileTypeJPEG])
			if err != nil {
				t.Fatalf("open clean jpeg: %v", err)
			}
			jpegRes, err := stack.REST.ScanFile(ctx, testTenant, "clean.jpg", jpegFile)
			_ = jpegFile.Close()
			if err != nil {
				t.Fatalf("REST.ScanFile(clean.jpg): %v", err)
			}
			if jpegRes.Verdict != wire.VerdictClean || jpegRes.DeliveredSHA256 == jpegRes.OriginalSHA256 {
				t.Fatalf("clean.jpg expected sanitized CLEAN result, got %+v", jpegRes)
			}
			downloadedJPG, _, err := stack.REST.DownloadClean(ctx, jpegRes.StorageRef)
			if err != nil {
				t.Fatalf("DownloadClean(clean.jpg): %v", err)
			}
			dlSum := sha256.Sum256(downloadedJPG)
			if hex.EncodeToString(dlSum[:]) != jpegRes.DeliveredSHA256 {
				t.Fatalf("downloaded JPEG sha256 mismatch")
			}

			mixedBatch, err := stack.REST.ScanPath(ctx, testTenant, stack.Fixtures.MixedBatchRel)
			if err != nil {
				t.Fatalf("REST.ScanPath(mixed): %v", err)
			}
			if mixedBatch.Total != mixedBatchTotal || mixedBatch.Clean != mixedBatchClean ||
				mixedBatch.Blocked != mixedBatchBlocked || mixedBatch.Infected != mixedBatchInfected {
				t.Fatalf("mixed batch = %+v, want total=%d clean=%d blocked=%d infected=%d",
					mixedBatch, mixedBatchTotal, mixedBatchClean, mixedBatchBlocked, mixedBatchInfected)
			}

			for _, trav := range []string{"../outside.pdf", "scans/%2e%2e/secret"} {
				travCode, _, travBody, err := stack.REST.RawGetCleanPath(ctx, trav)
				if err != nil {
					t.Fatalf("RawGetCleanPath(%q): %v", trav, err)
				}
				if travCode != http.StatusForbidden {
					t.Fatalf("RawGetCleanPath(%q) status=%d, want 403 (body=%q)", trav, travCode, string(travBody))
				}
			}

			if tc.wantToken {
				// Negative check: verify must fail without bearer token on an auth-enabled server.
				unauthCode, _, _ := runCLI(t, verifyBin, nil, "--url", baseURL, "--staging-root", stack.StagingRoot)
				if unauthCode != exitCodeFailure {
					t.Fatalf("verify without token on auth server exited %d, want 1", unauthCode)
				}
				unauthStatusReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+wire.APIPathStatus, nil)
				if err != nil {
					t.Fatalf("build unauth status request: %v", err)
				}
				unauthStatusResp, err := client.Do(unauthStatusReq)
				if err != nil {
					t.Fatalf("execute unauth status request: %v", err)
				}
				_ = unauthStatusResp.Body.Close()
				if unauthStatusResp.StatusCode != http.StatusUnauthorized || unauthStatusResp.Header.Get(headerWWWAuthenticate) != bearerChallenge {
					t.Fatalf("unauth /api/status got status=%d www-auth=%q, want 401 %q",
						unauthStatusResp.StatusCode, unauthStatusResp.Header.Get(headerWWWAuthenticate), bearerChallenge)
				}
			}
		})
	}

	t.Run("Stale503_RefusalAndVerifyFailsClosed", func(t *testing.T) {
		staleSock := harness.StartStaleClamdSocket(t)
		staleStack := harness.StartStack(t, harness.Options{
			ClamdSocket:   staleSock,
			SkipReadyWait: true,
		})
		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()

		st, code, err := staleStack.REST.Status(ctx)
		if err != nil {
			t.Fatalf("stale REST.Status error: %v", err)
		}
		if code != http.StatusServiceUnavailable || st.Ready || st.FreshnessLevel != wire.FreshnessExpired {
			t.Fatalf("stale status code=%d %+v, want 503 ready=false freshness=expired", code, st)
		}

		f, err := os.Open(staleStack.Fixtures.Clean[wire.FileTypePDF])
		if err != nil {
			t.Fatalf("open clean.pdf: %v", err)
		}
		scanRes, scanErr := staleStack.REST.ScanFile(ctx, testTenant, "clean.pdf", f)
		_ = f.Close()
		if scanErr != nil {
			t.Fatalf("stale REST.ScanFile error: %v", scanErr)
		}
		if scanRes.Verdict != wire.VerdictError || scanRes.Reason != wire.ReasonStaleSignatures {
			t.Fatalf("stale scan result = %+v, want ERROR/stale_signatures", scanRes)
		}

		verifyCode, _, _ := runCLI(t, verifyBin, nil,
			"--url", "http://"+staleStack.HTTPAddr,
			"--staging-root", staleStack.StagingRoot,
		)
		if verifyCode != exitCodeFailure {
			t.Fatalf("verify against stale 503 stack exited %d, want 1", verifyCode)
		}
	})
}

func TestWebDemoConfigAndStartup(t *testing.T) {
	demoBin := buildWebBinary(t, "web-demo", "./demo")

	t.Run("UnauthEphemeral_LifecycleAndStaging", func(t *testing.T) {
		rtDir := filepath.Join(t.TempDir(), "demo-rt")
		ready, exitCh := startDemoAndAwaitReady(t, demoBin, nil,
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--runtime-dir", rtDir,
		)
		assertLoopbackEphemeralAddr(t, "demo HTTP", ready.HTTPAddr)
		assertLoopbackEphemeralAddr(t, "demo gRPC", ready.GRPCAddr)
		if ready.AuthEnabled || ready.BearerToken != "" {
			t.Fatalf("unauth demo unexpected auth fields: enabled=%t token=%q", ready.AuthEnabled, ready.BearerToken)
		}
		if ready.CustomDocsCount != 0 || len(ready.CustomDocsPaths) != 0 {
			t.Fatalf("unauth demo without --docs-dir unexpected custom docs: count=%d paths=%v", ready.CustomDocsCount, ready.CustomDocsPaths)
		}
		wantStaging := filepath.Join(rtDir, "staging")
		if ready.StagingRoot != wantStaging {
			t.Fatalf("demo StagingRoot=%q, want %q", ready.StagingRoot, wantStaging)
		}
		assertStagedFixturesExist(t, ready.StagingRoot)

		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()
		restClient := &wire.RESTClient{
			BaseURL: "http://" + ready.HTTPAddr,
			HTTPClient: &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			},
		}
		st, code, err := restClient.Status(ctx)
		if err != nil || code != http.StatusOK || !st.Ready {
			t.Fatalf("demo REST.Status code=%d ready=%t err=%v", code, st.Ready, err)
		}
		assertDemoConsoleReachable(t, ctx, ready.URL)

		assertDemoGracefulShutdown(t, exitCh)
	})

	t.Run("AuthEphemeral_CSPRNGNotPersisted", func(t *testing.T) {
		rtDir := filepath.Join(t.TempDir(), "demo-auth-rt")
		ready, exitCh := startDemoAndAwaitReady(t, demoBin, nil,
			"--auth",
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--runtime-dir", rtDir,
		)
		if !ready.AuthEnabled || len(ready.BearerToken) != hexTokenChars {
			t.Fatalf("auth demo unexpected auth state: enabled=%t tokenLen=%d", ready.AuthEnabled, len(ready.BearerToken))
		}
		assertStagedFixturesExist(t, ready.StagingRoot)

		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()
		unauthClient := &wire.RESTClient{
			BaseURL: "http://" + ready.HTTPAddr,
			HTTPClient: &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			},
		}
		if _, _, err := unauthClient.Status(ctx); err == nil {
			t.Fatal("expected unauthenticated /api/status to fail on demo --auth")
		} else {
			var apiErr *wire.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated /api/status err=%v, want 401", err)
			}
		}

		authClient := &wire.RESTClient{
			BaseURL:     "http://" + ready.HTTPAddr,
			BearerToken: ready.BearerToken,
			HTTPClient: &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			},
		}
		st, code, err := authClient.Status(ctx)
		if err != nil || code != http.StatusOK || !st.Ready {
			t.Fatalf("authenticated demo /api/status code=%d ready=%t err=%v", code, st.Ready, err)
		}

		// Verify the ephemeral bearer token was never persisted anywhere inside rtDir.
		if err := filepath.WalkDir(rtDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			info, statErr := d.Info()
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxSecretScanFileSize {
				return nil
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if bytes.Contains(data, []byte(ready.BearerToken)) {
				t.Fatalf("ephemeral bearer token persisted to disk at %q", path)
			}
			return nil
		}); err != nil {
			t.Fatalf("walk runtime dir %q for secret leak check: %v", rtDir, err)
		}

		assertDemoGracefulShutdown(t, exitCh)
	})

	t.Run("PortRegistryLookup_IsolatedRegistry", func(t *testing.T) {
		tmpDir := t.TempDir()
		isolatedRegistry := filepath.Join(tmpDir, "port-registry.json")
		rtDir := filepath.Join(tmpDir, "demo-reg-rt")

		ready, exitCh := startDemoAndAwaitReady(t, demoBin, map[string]string{
			"PORT_REGISTRY_PATH": isolatedRegistry,
		},
			"--open-chrome=false",
			"--runtime-dir", rtDir,
		)

		regData, err := os.ReadFile(isolatedRegistry)
		if err != nil {
			t.Fatalf("read isolated port registry %q: %v", isolatedRegistry, err)
		}
		var reg struct {
			Reservations map[string]struct {
				Port int `json:"port"`
			} `json:"reservations"`
		}
		if err := json.Unmarshal(regData, &reg); err != nil {
			t.Fatalf("decode isolated port registry JSON: %v", err)
		}
		httpRec, okHTTP := reg.Reservations["clamav-gateway-http"]
		grpcRec, okGRPC := reg.Reservations["clamav-gateway-grpc"]
		if !okHTTP || !okGRPC || httpRec.Port < registryPortFloor || grpcRec.Port < registryPortFloor {
			t.Fatalf("isolated registry missing reserved gateway ports: %+v", reg.Reservations)
		}
		if _, gotHTTPPort, _ := net.SplitHostPort(ready.HTTPAddr); gotHTTPPort != strconv.Itoa(httpRec.Port) {
			t.Fatalf("demo bound HTTP %q, want port %d from registry", ready.HTTPAddr, httpRec.Port)
		}
		if _, gotGRPCPort, _ := net.SplitHostPort(ready.GRPCAddr); gotGRPCPort != strconv.Itoa(grpcRec.Port) {
			t.Fatalf("demo bound gRPC %q, want port %d from registry", ready.GRPCAddr, grpcRec.Port)
		}

		assertDemoGracefulShutdown(t, exitCh)
	})

	t.Run("CustomDocsDir_StagingScanAndReuse", func(t *testing.T) {
		fx, err := fixtures.GenerateAll(t.TempDir())
		if err != nil {
			t.Fatalf("generate fixtures: %v", err)
		}

		customDocsDir := filepath.Join(t.TempDir(), "custom-docs")
		pdfDst := filepath.Join(customDocsDir, "01-clean.pdf")
		docxDst := filepath.Join(customDocsDir, "nested", "macros.docx")
		copyTestFile(t, fx.Clean[wire.FileTypePDF], pdfDst)
		copyTestFile(t, fx.Blocked.MacrosDOCX, docxDst)
		// Hidden files must be ignored by staging without failing startup.
		if err := os.WriteFile(filepath.Join(customDocsDir, ".DS_Store"), []byte("ignored"), customFileMode); err != nil {
			t.Fatalf("write hidden file: %v", err)
		}

		rtDir := filepath.Join(t.TempDir(), "demo-custom-rt")
		ready, exitCh := startDemoAndAwaitReady(t, demoBin, nil,
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--runtime-dir", rtDir,
			"--docs-dir", customDocsDir,
		)

		if ready.CustomDocsCount != customDocsTestCount {
			t.Fatalf("demo CustomDocsCount=%d, want %d (paths=%v)", ready.CustomDocsCount, customDocsTestCount, ready.CustomDocsPaths)
		}
		wantPaths := []string{"custom/01-clean.pdf", "custom/nested/macros.docx"}
		if !slices.Equal(ready.CustomDocsPaths, wantPaths) {
			t.Fatalf("demo CustomDocsPaths=%v, want %v", ready.CustomDocsPaths, wantPaths)
		}
		if ready.SamplePaths["custom_dir"] != "custom" || ready.SamplePaths["custom_sample"] != "custom/01-clean.pdf" {
			t.Fatalf("demo SamplePaths missing custom hints: %+v", ready.SamplePaths)
		}
		assertStagedFixturesExist(t, ready.StagingRoot)

		stagedPDF := filepath.Join(ready.StagingRoot, "custom", "01-clean.pdf")
		stagedDOCX := filepath.Join(ready.StagingRoot, "custom", "nested", "macros.docx")
		origPDFBytes, err := os.ReadFile(stagedPDF)
		if err != nil {
			t.Fatalf("read staged custom PDF %q: %v", stagedPDF, err)
		}
		if _, err := os.Stat(stagedDOCX); err != nil {
			t.Fatalf("stat staged custom DOCX %q: %v", stagedDOCX, err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()
		restClient := &wire.RESTClient{
			BaseURL: "http://" + ready.HTTPAddr,
			HTTPClient: &http.Client{
				Timeout:   testCommandTimeout,
				Transport: &http.Transport{DisableKeepAlives: true},
			},
		}
		singleBatch, err := restClient.ScanPath(ctx, testTenant, ready.CustomDocsPaths[0])
		if err != nil {
			t.Fatalf("REST.ScanPath(%q): %v", ready.CustomDocsPaths[0], err)
		}
		if singleBatch.Total != 1 || singleBatch.Clean != 1 || len(singleBatch.Results) != 1 || singleBatch.Results[0].Verdict != wire.VerdictClean {
			t.Fatalf("REST.ScanPath(%q) = %+v, want 1 CLEAN result", ready.CustomDocsPaths[0], singleBatch)
		}

		dirBatch, err := restClient.ScanPath(ctx, testTenant, "custom")
		if err != nil {
			t.Fatalf("REST.ScanPath(\"custom\"): %v", err)
		}
		if dirBatch.Total != customDocsTestCount || dirBatch.Clean != 1 || dirBatch.Blocked != 1 {
			t.Fatalf("REST.ScanPath(\"custom\") = %+v, want total=%d clean=1 blocked=1", dirBatch, customDocsTestCount)
		}

		assertDemoGracefulShutdown(t, exitCh)

		// Read stderr only after SIGTERM wait completes so there is no race with child output capture.
		stderrText := exitCh.stderr.String()
		if !strings.Contains(stderrText, "custom/01-clean.pdf") || !strings.Contains(stderrText, "Scan Staged Path") {
			t.Fatalf("demo stderr missing Chrome Scan Staged Path hint for custom docs: %q", stderrText)
		}

		// Explicit --runtime-dir reuse must preserve existing staging/custom/ and surface StartProcess error cleanly.
		otherDocsDir := filepath.Join(t.TempDir(), "other-custom-docs")
		copyTestFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(otherDocsDir, "extra.pdf"))
		reuseCode, _, reuseStderr := runCLI(t, demoBin, nil,
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--runtime-dir", rtDir,
			"--docs-dir", otherDocsDir,
		)
		if reuseCode != exitCodeFailure {
			t.Fatalf("reused --runtime-dir demo exit=%d, want %d (stderr=%q)", reuseCode, exitCodeFailure, reuseStderr)
		}
		if !strings.Contains(reuseStderr, "stage custom docs") || !strings.Contains(reuseStderr, "already exists") {
			t.Fatalf("reused --runtime-dir stderr=%q, want preserved-target error", reuseStderr)
		}
		preservedBytes, err := os.ReadFile(stagedPDF)
		if err != nil || !bytes.Equal(preservedBytes, origPDFBytes) {
			t.Fatalf("existing staged file %q was not preserved after reuse rejection (err=%v)", stagedPDF, err)
		}
		if _, err := os.Stat(filepath.Join(ready.StagingRoot, "custom", "extra.pdf")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("new file extra.pdf leaked into preserved custom/ dir (stat err=%v)", err)
		}

		missingCode, _, missingStderr := runCLI(t, demoBin, nil,
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--docs-dir", filepath.Join(t.TempDir(), "missing-docs-dir"),
		)
		if missingCode != exitCodeFailure || !strings.Contains(missingStderr, "stage custom docs") {
			t.Fatalf("missing --docs-dir exit=%d stderr=%q, want failure with stage custom docs error", missingCode, missingStderr)
		}

		emptyFlagCode, _, emptyFlagStderr := runCLI(t, demoBin, nil,
			"--open-chrome=false",
			"--http-port", "0",
			"--grpc-port", "0",
			"--docs-dir", "",
		)
		if emptyFlagCode != exitCodeUsage || !strings.Contains(emptyFlagStderr, "--docs-dir") {
			t.Fatalf("empty --docs-dir exit=%d stderr=%q, want usage exit %d", emptyFlagCode, emptyFlagStderr, exitCodeUsage)
		}
	})
}

func copyTestFile(t *testing.T, srcPath, dstPath string) {
	t.Helper()
	data, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read %q: %v", srcPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), customDirMode); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(dstPath), err)
	}
	if err := os.WriteFile(dstPath, data, customFileMode); err != nil {
		t.Fatalf("write %q: %v", dstPath, err)
	}
}

type demoProcResult struct {
	cmd     *exec.Cmd
	stderr  *bytes.Buffer
	done    chan struct{}
	waitErr *error
}

func startDemoAndAwaitReady(t *testing.T, demoBin string, extraEnv map[string]string, args ...string) (demoReadyInfo, demoProcResult) {
	t.Helper()
	cmd := exec.Command(demoBin, args...)
	cmd.Env = withEnv(os.Environ(), extraEnv)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pipe demo stdout: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start demo %v: %v", args, err)
	}

	doneCh := make(chan struct{})
	var waitErr error
	readyCh := make(chan demoReadyInfo, 1)
	readErrCh := make(chan error, 1)

	go func() {
		scanner := bufio.NewScanner(stdoutPipe)
		if scanner.Scan() {
			var info demoReadyInfo
			if uerr := json.Unmarshal(scanner.Bytes(), &info); uerr != nil {
				readErrCh <- errors.New("decode demo ready JSON: " + uerr.Error() + " line=" + scanner.Text())
				_, _ = io.Copy(io.Discard, stdoutPipe)
				return
			}
			readyCh <- info
			_, _ = io.Copy(io.Discard, stdoutPipe)
			return
		}
		if serr := scanner.Err(); serr != nil {
			readErrCh <- serr
		} else {
			readErrCh <- io.EOF
		}
	}()
	go func() {
		waitErr = cmd.Wait()
		close(doneCh)
	}()

	proc := demoProcResult{cmd: cmd, stderr: &stderrBuf, done: doneCh, waitErr: &waitErr}
	t.Cleanup(func() {
		select {
		case <-doneCh:
			return
		default:
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-doneCh
		}
	})

	timer := time.NewTimer(demoStartupTimeout)
	defer timer.Stop()

	select {
	case info := <-readyCh:
		return info, proc
	case rerr := <-readErrCh:
		t.Fatalf("demo failed before ready (%v); stderr=%s", rerr, stderrBuf.String())
	case <-doneCh:
		t.Fatalf("demo exited early (%v); stderr=%s", waitErr, stderrBuf.String())
	case <-timer.C:
		t.Fatalf("timed out waiting for demo ready after %s; stderr=%s", demoStartupTimeout, stderrBuf.String())
	}
	return demoReadyInfo{}, proc
}

func assertDemoGracefulShutdown(t *testing.T, proc demoProcResult) {
	t.Helper()
	if err := proc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM to demo: %v", err)
	}
	timer := time.NewTimer(demoShutdownTimeout)
	defer timer.Stop()
	select {
	case <-proc.done:
		if *proc.waitErr != nil {
			t.Fatalf("demo SIGTERM exit error: %v (stderr=%s)", *proc.waitErr, proc.stderr.String())
		}
	case <-timer.C:
		t.Fatalf("demo did not exit within %s after SIGTERM (stderr=%s)", demoShutdownTimeout, proc.stderr.String())
	}
}

func assertLoopbackEphemeralAddr(t *testing.T, label, addr string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s invalid addr %q: %v", label, addr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("%s host=%q, want 127.0.0.1", label, host)
	}
	if port == "" || port == "0" || slices.Contains(reservedServicePorts, port) {
		t.Fatalf("%s port=%q must be ephemeral, not a reserved service port", label, port)
	}
}

func assertStagedFixturesExist(t *testing.T, stagingRoot string) {
	t.Helper()
	for _, rel := range []string{
		filepath.Join("clean", "clean.pdf"),
		filepath.Join("blocked", "macros.docx"),
		filepath.Join("infected", "eicar.docx"),
		filepath.Join("mixed", "clean.pdf"),
	} {
		full := filepath.Join(stagingRoot, rel)
		if _, err := os.Stat(full); err != nil {
			t.Fatalf("expected staged demo fixture %q: %v", full, err)
		}
	}
}

func assertDemoConsoleReachable(t *testing.T, ctx context.Context, targetURL string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		t.Fatalf("build demo GET /: %v", err)
	}
	client := &http.Client{
		Timeout:   testCommandTimeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("execute demo GET /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo GET / status=%d, want 200", resp.StatusCode)
	}
}

func TestWebLauncherSyntaxAndModes(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "run-tests.sh"))
	if err != nil {
		t.Fatalf("resolve run-tests.sh: %v", err)
	}
	info, err := os.Stat(scriptPath)
	if err != nil || info.IsDir() {
		t.Fatalf("stat run-tests.sh %q: %v", scriptPath, err)
	}
	if info.Mode().Perm()&executableMask != executableMask {
		t.Fatalf("run-tests.sh mode %o is not executable", info.Mode().Perm())
	}

	gitignorePath := filepath.Join(filepath.Dir(scriptPath), ".gitignore")
	gitignoreBytes, err := os.ReadFile(gitignorePath)
	if err != nil {
		t.Fatalf("read testapps/.gitignore: %v", err)
	}
	if !strings.Contains(string(gitignoreBytes), "/.runtime/") {
		t.Fatalf("testapps/.gitignore missing /.runtime/ rule (got %q)", string(gitignoreBytes))
	}

	// Verify bash -n syntax passes.
	syntaxCmd := exec.Command("bash", "-n", scriptPath)
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n %s failed: %v\n%s", scriptPath, err, string(out))
	}

	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	scriptText := string(scriptBytes)
	for _, bannedPort := range reservedServicePorts {
		if strings.Contains(scriptText, bannedPort) {
			t.Fatalf("run-tests.sh contains hardcoded port %q", bannedPort)
		}
	}
	for _, requiredToken := range []string{
		"port_registry.py",
		"clamav-gateway-http",
		"clamav-gateway-grpc",
		"TESTAPPS_CLAMD_DB_DIR",
		"CVD_CERTS_DIR",
		"freshclam",
		"CGO_ENABLED=0",
	} {
		if !strings.Contains(scriptText, requiredToken) {
			t.Fatalf("run-tests.sh missing required token %q", requiredToken)
		}
	}

	// Verify unknown mode returns exit code 2.
	badCmd := exec.Command(scriptPath, "nonexistent-mode")
	badErr := badCmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(badErr, &exitErr) || exitErr.ExitCode() != exitCodeUsage {
		t.Fatalf("run-tests.sh invalid mode err=%v, want exit code %d", badErr, exitCodeUsage)
	}

	// Verify live port_registry.py resolves clamav-gateway-http & clamav-gateway-grpc cleanly.
	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("resolve user home dir: %v", err)
	}
	portRegistry := filepath.Join(homeDir, "bin", "port_registry.py")
	for _, appName := range []string{"clamav-gateway-http", "clamav-gateway-grpc"} {
		out, err := exec.Command("python3", "-B", portRegistry, "get", appName, "--quiet").CombinedOutput()
		if err != nil {
			t.Fatalf("port_registry.py get %s failed: %v (%s)", appName, err, string(out))
		}
		portNum, convErr := strconv.Atoi(strings.TrimSpace(string(out)))
		if convErr != nil || portNum < registryPortFloor || portNum > maxTCPPort {
			t.Fatalf("port_registry.py get %s returned invalid port %q", appName, string(out))
		}
	}

	// Verify fixtures mode runs cleanly end-to-end.
	fixturesOut := filepath.Join(t.TempDir(), "fx-out")
	fixturesCmd := exec.Command(scriptPath, "fixtures", "--out", fixturesOut)
	if out, err := fixturesCmd.CombinedOutput(); err != nil {
		t.Fatalf("run-tests.sh fixtures failed: %v\n%s", err, string(out))
	}
	assertStagedFixturesExist(t, filepath.Join(fixturesOut, "staging"))

	// Verify stale (>6d) DB refresh with freshclam + CVD_CERTS_DIR + synchronous
	// TESTAPPS_CLAMD_DB_DIR export and dispatch across all 6 test/demo modes.
	t.Run("StaleDBRefreshAndModeDispatch", func(t *testing.T) {
		tmpRoot := t.TempDir()
		stubBinDir := filepath.Join(tmpRoot, "bin")
		seedDir := filepath.Join(tmpRoot, "seed-db")
		certsDir := filepath.Join(tmpRoot, "certs")
		runtimeDir := filepath.Join(tmpRoot, "runtime")
		goLog := filepath.Join(tmpRoot, "go-calls.log")
		fcLog := filepath.Join(tmpRoot, "freshclam-calls.log")
		isolatedRegistry := filepath.Join(tmpRoot, "port-registry.json")
		for _, d := range []string{stubBinDir, seedDir, certsDir} {
			if err := os.MkdirAll(d, 0o750); err != nil {
				t.Fatalf("mkdir %q: %v", d, err)
			}
		}

		staleEpoch := time.Now().UTC().Unix() - staleEpochAgeSeconds
		staleHeader := "ClamAV-VDB:01 Jan 2020 00-00 +0000:100:1:77:md5:sig:builder:" + strconv.FormatInt(staleEpoch, 10)
		if err := os.WriteFile(filepath.Join(seedDir, "daily.cvd"), []byte(staleHeader), 0o640); err != nil {
			t.Fatalf("write stale daily.cvd seed: %v", err)
		}

		freshEpoch := time.Now().UTC().Unix()
		freshHeader := "ClamAV-VDB:16 Nov 2026 00-00 +0000:200:1:77:md5:sig:builder:" + strconv.FormatInt(freshEpoch, 10)

		fcStub := filepath.Join(stubBinDir, "freshclam")
		fcScript := "#!/usr/bin/env bash\n" +
			"set -euo pipefail\n" +
			"printf 'TZ=%s CVD_CERTS_DIR=%s ARGS=%s\\n' \"${TZ:-}\" \"${CVD_CERTS_DIR:-}\" \"$*\" >> " + strconv.Quote(fcLog) + "\n" +
			"printf '%s' " + strconv.Quote(freshHeader) + " > " + strconv.Quote(filepath.Join(runtimeDir, "db", "daily.cvd")) + "\n"
		if err := os.WriteFile(fcStub, []byte(fcScript), 0o750); err != nil {
			t.Fatalf("write freshclam stub: %v", err)
		}

		goStub := filepath.Join(stubBinDir, "go")
		goScript := "#!/usr/bin/env bash\n" +
			"set -euo pipefail\n" +
			"printf 'CGO=%s TZ=%s DB=%s ARGS=%s\\n' \"${CGO_ENABLED:-}\" \"${TZ:-}\" \"${TESTAPPS_CLAMD_DB_DIR:-}\" \"$*\" >> " + strconv.Quote(goLog) + "\n" +
			"test -n \"${TESTAPPS_CLAMD_DB_DIR:-}\"\n" +
			"grep -q '" + strconv.FormatInt(freshEpoch, 10) + "' \"${TESTAPPS_CLAMD_DB_DIR}/daily.cvd\"\n" +
			"prev=\"\"; out_bin=\"\"\n" +
			"for arg in \"$@\"; do\n" +
			"  if [ \"$prev\" = \"-o\" ]; then out_bin=\"$arg\"; fi\n" +
			"  prev=\"$arg\"\n" +
			"done\n" +
			"if [ -n \"$out_bin\" ]; then\n" +
			"  printf '#!/usr/bin/env bash\\nexit \"${STUB_SCANDIR_EXIT:-0}\"\\n' > \"$out_bin\"\n" +
			"  chmod +x \"$out_bin\"\n" +
			"fi\n"
		if err := os.WriteFile(goStub, []byte(goScript), stubExeMode); err != nil {
			t.Fatalf("write go stub: %v", err)
		}

		t.Run("FailuresStopBeforeDispatch", func(t *testing.T) {
			const failureExit = 17
			for _, stage := range []string{"freshclam", "probe"} {
				t.Run(stage, func(t *testing.T) {
					failureDir := t.TempDir()
					failureBin := filepath.Join(failureDir, "bin")
					if err := os.MkdirAll(failureBin, customDirMode); err != nil {
						t.Fatal(err)
					}
					stubName := "freshclam"
					if stage == "probe" {
						stubName = "python3"
					}
					failingStub := filepath.Join(failureBin, stubName)
					if err := os.WriteFile(failingStub, []byte("#!/usr/bin/env bash\nexit "+strconv.Itoa(failureExit)+"\n"), stubExeMode); err != nil {
						t.Fatal(err)
					}
					cmd := exec.Command(scriptPath, "web")
					cmd.Env = withEnv(os.Environ(), map[string]string{
						"PATH":                  failureBin + string(os.PathListSeparator) + stubBinDir + string(os.PathListSeparator) + os.Getenv("PATH"),
						"TESTAPPS_RUNTIME_DIR":  filepath.Join(failureDir, "runtime"),
						"TESTAPPS_CLAMD_DB_DIR": "",
						"SEED_DB_DIR":           seedDir,
						"FRESHCLAM_BIN":         failingStub,
						"CVD_CERTS_DIR":         certsDir,
					})
					out, err := cmd.CombinedOutput()
					var exitErr *exec.ExitError
					if !errors.As(err, &exitErr) || exitErr.ExitCode() != failureExit {
						t.Fatalf("%s failure exit=%v output=%q; want %d", stage, err, out, failureExit)
					}
					if _, err := os.Stat(goLog); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("go dispatched after %s failed (log stat: %v)", stage, err)
					}
				})
			}
		})

		stubDocsDir := filepath.Join(tmpRoot, "stub-docs")
		if err := os.MkdirAll(stubDocsDir, customDirMode); err != nil {
			t.Fatalf("mkdir stub docs: %v", err)
		}
		if err := os.WriteFile(filepath.Join(stubDocsDir, "note.txt"), []byte("ok\n"), customFileMode); err != nil {
			t.Fatalf("write stub doc: %v", err)
		}

		modeCases := []struct {
			mode        string
			args        []string
			wantSubstr  string
			forbidSub   string
			expectFC    bool
			expectPorts bool
		}{
			{mode: "all", args: []string{"all"}, wantSubstr: "test ./... -count=1 -v -p 1", expectFC: true},
			{mode: "rest", args: []string{"rest"}, wantSubstr: "test ./rest -count=1 -v"},
			{mode: "grpc", args: []string{"grpc"}, wantSubstr: "test ./grpc -count=1 -v"},
			{mode: "cli", args: []string{"cli"}, wantSubstr: "test ./cli -count=1 -v"},
			{mode: "web", args: []string{"web"}, wantSubstr: "test ./web -count=1 -v"},
			{mode: "scan-dir", args: []string{"scan-dir", stubDocsDir, "--json"}, wantSubstr: "build -o ", forbidSub: " -v"},
			{mode: "demo", args: []string{"demo"}, wantSubstr: "run ./web/demo", forbidSub: " -v", expectPorts: true},
		}

		for _, mc := range modeCases {
			cmd := exec.Command(scriptPath, mc.args...)
			cmd.Env = withEnv(os.Environ(), map[string]string{
				"PATH":                  stubBinDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"TESTAPPS_RUNTIME_DIR":  runtimeDir,
				"TESTAPPS_CLAMD_DB_DIR": "",
				"SEED_DB_DIR":           seedDir,
				"FRESHCLAM_BIN":         fcStub,
				"CVD_CERTS_DIR":         certsDir,
				"PORT_REGISTRY_PATH":    isolatedRegistry,
			})
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("run-tests.sh %s failed: %v\n%s", mc.mode, err, string(out))
			}
		}

		fcData, err := os.ReadFile(fcLog)
		if err != nil {
			t.Fatalf("read freshclam log: %v", err)
		}
		fcLines := strings.Split(strings.TrimSpace(string(fcData)), "\n")
		if len(fcLines) != 1 {
			t.Fatalf("expected freshclam to run exactly once (on stale DB) then cache, got %d calls:\n%s", len(fcLines), string(fcData))
		}
		if !strings.Contains(fcLines[0], "TZ=UTC") || !strings.Contains(fcLines[0], "CVD_CERTS_DIR="+certsDir) {
			t.Fatalf("freshclam invocation missing TZ=UTC or CVD_CERTS_DIR: %q", fcLines[0])
		}

		goData, err := os.ReadFile(goLog)
		if err != nil {
			t.Fatalf("read go dispatch log: %v", err)
		}
		goLines := strings.Split(strings.TrimSpace(string(goData)), "\n")
		if len(goLines) != len(modeCases) {
			t.Fatalf("go call count=%d, want %d:\n%s", len(goLines), len(modeCases), string(goData))
		}
		wantDB := filepath.Join(runtimeDir, "db")
		for i, mc := range modeCases {
			line := goLines[i]
			if !strings.Contains(line, "CGO=0") || !strings.Contains(line, "TZ=UTC") || !strings.Contains(line, "DB="+wantDB) {
				t.Fatalf("mode %s missing expected env in %q", mc.mode, line)
			}
			if !strings.Contains(line, mc.wantSubstr) {
				t.Fatalf("mode %s dispatch %q missing %q", mc.mode, line, mc.wantSubstr)
			}
			if mc.forbidSub != "" && strings.Contains(line, mc.forbidSub) {
				t.Fatalf("mode %s dispatch %q unexpectedly contains %q", mc.mode, line, mc.forbidSub)
			}
			if mc.expectPorts && (!strings.Contains(line, "--http-port ") || !strings.Contains(line, "--grpc-port ")) {
				t.Fatalf("demo mode dispatch %q missing registry-resolved --http-port/--grpc-port", line)
			}
		}

		// Verify scan-dir propagates exit code 1 from the compiled binary without masking.
		mismatchCmd := exec.Command(scriptPath, "scan-dir", stubDocsDir)
		mismatchCmd.Env = withEnv(os.Environ(), map[string]string{
			"PATH":                  stubBinDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"TESTAPPS_RUNTIME_DIR":  runtimeDir,
			"TESTAPPS_CLAMD_DB_DIR": "",
			"SEED_DB_DIR":           seedDir,
			"FRESHCLAM_BIN":         fcStub,
			"CVD_CERTS_DIR":         certsDir,
			"STUB_SCANDIR_EXIT":     strconv.Itoa(scanDirExitMismatch),
		})
		var mismatchExitErr *exec.ExitError
		if out, err := mismatchCmd.CombinedOutput(); !errors.As(err, &mismatchExitErr) || mismatchExitErr.ExitCode() != scanDirExitMismatch {
			t.Fatalf("stubbed scan-dir exit=%v output=%q, want %d", err, string(out), scanDirExitMismatch)
		}
	})

	t.Run("StreamingProgress_BeforeBlockedGoUnblocks", func(t *testing.T) {
		tmpRoot := t.TempDir()
		stubBinDir := filepath.Join(tmpRoot, "bin")
		seedDir := filepath.Join(tmpRoot, "seed-db")
		certsDir := filepath.Join(tmpRoot, "certs")
		runtimeDir := filepath.Join(tmpRoot, "runtime")
		releaseFile := filepath.Join(tmpRoot, "go-release.flag")
		for _, d := range []string{stubBinDir, seedDir, certsDir} {
			if err := os.MkdirAll(d, customDirMode); err != nil {
				t.Fatalf("mkdir %q: %v", d, err)
			}
		}
		freshEpoch := time.Now().UTC().Unix()
		freshHeader := "ClamAV-VDB:16 Nov 2026 00-00 +0000:200:1:77:md5:sig:builder:" + strconv.FormatInt(freshEpoch, 10)
		if err := os.WriteFile(filepath.Join(seedDir, "daily.cvd"), []byte(freshHeader), customFileMode); err != nil {
			t.Fatalf("write fresh daily.cvd seed: %v", err)
		}

		// Stub go blocks on releaseFile so we prove [run-tests] banners stream to stderr before go exits.
		goStub := filepath.Join(stubBinDir, "go")
		goScript := "#!/usr/bin/env bash\n" +
			"set -euo pipefail\n" +
			"printf '%s\\n' " + strconv.Quote(stubStartedMarker) + " >&2\n" +
			"while [ ! -f " + strconv.Quote(releaseFile) + " ]; do\n" +
			"  sleep " + strconv.FormatFloat(stubPollInterval.Seconds(), 'f', -1, 64) + "\n" +
			"done\n"
		if err := os.WriteFile(goStub, []byte(goScript), stubExeMode); err != nil {
			t.Fatalf("write blocking go stub: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, scriptPath, "all")
		cmd.Env = withEnv(os.Environ(), map[string]string{
			"PATH":                  stubBinDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"TESTAPPS_RUNTIME_DIR":  runtimeDir,
			"TESTAPPS_CLAMD_DB_DIR": "",
			"SEED_DB_DIR":           seedDir,
			"CVD_CERTS_DIR":         certsDir,
		})
		stderrPipe, err := cmd.StderrPipe()
		if err != nil {
			t.Fatalf("pipe stderr: %v", err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start run-tests.sh all: %v", err)
		}
		t.Cleanup(func() {
			_ = os.WriteFile(releaseFile, []byte("cleanup\n"), customFileMode)
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})

		lineCh := make(chan string, streamLineBuffer)
		scanErrCh := make(chan error, 1)
		go func() {
			scanner := bufio.NewScanner(stderrPipe)
			for scanner.Scan() {
				lineCh <- scanner.Text()
			}
			scanErrCh <- scanner.Err()
			close(lineCh)
		}()

		timer := time.NewTimer(bannerWaitTimeout)
		defer timer.Stop()

		var preReleaseLines []string
		sawCompileBanner := false
		sawBlockedChild := false
		// Do not release on the launcher banner alone: it precedes child startup.
		for !sawCompileBanner || !sawBlockedChild {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("stderr closed before pre-release [run-tests] banner arrived (got %v, scanErr=%v)", preReleaseLines, <-scanErrCh)
				}
				preReleaseLines = append(preReleaseLines, line)
				if strings.HasPrefix(line, "[run-tests]") && strings.Contains(line, "Compiling scangate + test packages") {
					sawCompileBanner = true
				}
				if line == stubStartedMarker {
					sawBlockedChild = true
				}
				if strings.Contains(line, "[run-tests] All testapps suites finished successfully.") {
					t.Fatal("launcher completed before the blocked child was released")
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for pre-release banner and blocked-child handshake (got %v)", preReleaseLines)
			}
		}
		if _, err := os.Stat(releaseFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("releaseFile unexpectedly exists before banner assertion (err=%v)", err)
		}
		if err := os.WriteFile(releaseFile, []byte("go\n"), customFileMode); err != nil {
			t.Fatalf("write releaseFile: %v", err)
		}

		var postReleaseLines []string
		for line := range lineCh {
			postReleaseLines = append(postReleaseLines, line)
		}
		if serr := <-scanErrCh; serr != nil {
			t.Fatalf("scan stderr pipe: %v", serr)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("run-tests.sh all exited with error after release: %v (pre=%v post=%v)", err, preReleaseLines, postReleaseLines)
		}
		if !slices.ContainsFunc(postReleaseLines, func(s string) bool {
			return strings.Contains(s, "[run-tests] All testapps suites finished successfully.")
		}) {
			t.Fatalf("missing completion banner after go unblocked; post=%v", postReleaseLines)
		}
	})

	t.Run("LiveScanDir_UsageAndParity", func(t *testing.T) {
		liveRuntimeDir := t.TempDir()
		dbDir, err := harness.EnsureFreshDB("")
		if err != nil {
			t.Fatalf("ensure fresh db for live scan-dir: %v", err)
		}
		liveEnv := map[string]string{
			"TESTAPPS_RUNTIME_DIR":  liveRuntimeDir,
			"TESTAPPS_CLAMD_DB_DIR": dbDir,
		}

		regularFile := filepath.Join(t.TempDir(), "not-a-dir.txt")
		if err := os.WriteFile(regularFile, []byte("hello"), customFileMode); err != nil {
			t.Fatalf("write regularFile: %v", err)
		}
		emptyDir := filepath.Join(t.TempDir(), "empty-dir")
		if err := os.MkdirAll(emptyDir, customDirMode); err != nil {
			t.Fatalf("mkdir emptyDir: %v", err)
		}

		invalidCases := []struct {
			name string
			args []string
		}{
			{name: "missing_dir", args: []string{"scan-dir"}},
			{name: "nonexistent_dir", args: []string{"scan-dir", filepath.Join(t.TempDir(), "does-not-exist")}},
			{name: "regular_file", args: []string{"scan-dir", regularFile}},
			{name: "empty_dir", args: []string{"scan-dir", emptyDir}},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				code, _, stderr := runCLI(t, scriptPath, liveEnv, tc.args...)
				if code != exitCodeUsage {
					t.Fatalf("run-tests.sh %v exit=%d, want %d (stderr=%q)", tc.args, code, exitCodeUsage, stderr)
				}
			})
		}

		fx, err := fixtures.GenerateAll(t.TempDir())
		if err != nil {
			t.Fatalf("generate fixtures: %v", err)
		}
		docsDir := filepath.Join(t.TempDir(), "live-scan-docs")
		copyTestFile(t, fx.Clean[wire.FileTypePDF], filepath.Join(docsDir, "01-clean.pdf"))
		copyTestFile(t, fx.Blocked.MacrosDOCX, filepath.Join(docsDir, "02-macros.docx"))

		code, stdout, stderr := runCLI(t, scriptPath, liveEnv, "scan-dir", docsDir, "--json")
		if code != exitCodeSuccess {
			t.Fatalf("live run-tests.sh scan-dir exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}

		scandirBin := filepath.Join(liveRuntimeDir, "bin", "scandir")
		if info, err := os.Stat(scandirBin); err != nil || info.Mode().Perm()&executableMask == 0 {
			t.Fatalf("compiled scandir binary missing or not executable at %q (err=%v)", scandirBin, err)
		}
		if !strings.Contains(stderr, "[run-tests] Starting multi-interface parity scan...") {
			t.Fatalf("live scan-dir stderr missing startup banner: %q", stderr)
		}

		var rep struct {
			Total       int  `json:"total"`
			Matched     int  `json:"matched"`
			Mismatched  int  `json:"mismatched"`
			Clean       int  `json:"clean"`
			Blocked     int  `json:"blocked"`
			ExitCode    int  `json:"exit_code"`
			AllParityOK bool `json:"all_parity_ok"`
		}
		if err := json.Unmarshal(stdout, &rep); err != nil {
			t.Fatalf("decode live scan-dir JSON: %v\nstdout=%s", err, string(stdout))
		}
		if rep.Total != customDocsTestCount || rep.Matched != customDocsTestCount || rep.Mismatched != 0 ||
			rep.Clean != 1 || rep.Blocked != 1 || !rep.AllParityOK || rep.ExitCode != exitCodeSuccess {
			t.Fatalf("unexpected live scan-dir report: %+v", rep)
		}
	})
}

func assertNoRegularFilesInDir(t *testing.T, dirPath string) {
	t.Helper()
	if _, err := os.Stat(dirPath); errors.Is(err, os.ErrNotExist) {
		return
	} else if err != nil {
		t.Fatalf("stat %q: %v", dirPath, err)
	}
	var found []string
	err := filepath.WalkDir(dirPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			rel, relErr := filepath.Rel(dirPath, path)
			if relErr != nil {
				found = append(found, path)
			} else {
				found = append(found, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %q: %v", dirPath, err)
	}
	if len(found) != 0 {
		t.Fatalf("expected 0 files in %q, found %d: %v", dirPath, len(found), found)
	}
}

func TestWebZeroRetentionE2E(t *testing.T) {
	stack := harness.StartStack(t, harness.Options{
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	baseURL := "http://" + stack.HTTPAddr
	dataDir := filepath.Join(filepath.Dir(stack.StagingRoot), gatewayDataSubdir)
	// Confirm dataDir points at the live scangate instance before asserting empty storage dirs.
	if _, err := os.Stat(filepath.Join(dataDir, auditDBRelPath)); err != nil {
		t.Fatalf("live audit database missing under %q: %v", dataDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testCommandTimeout)
	defer cancel()

	client := &http.Client{
		Timeout:   testCommandTimeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/", nil)
	if err != nil {
		t.Fatalf("build GET /: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read GET / body: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get(headerContentType) != contentTypeHTML {
		t.Fatalf("GET / status=%d content-type=%q, want 200 %q", resp.StatusCode, resp.Header.Get(headerContentType), contentTypeHTML)
	}
	html := string(body)
	if !strings.Contains(html, cleanZeroRetentionLabel) {
		t.Fatalf("GET / HTML missing zero-retention label %q", cleanZeroRetentionLabel)
	}
	if !strings.Contains(html, cleanZeroRetentionGuard) {
		t.Fatalf("GET / HTML missing zero-retention JS guard %q", cleanZeroRetentionGuard)
	}

	pdfPath := stack.Fixtures.Clean[wire.FileTypePDF]
	pdfBytes, err := os.ReadFile(pdfPath)
	if err != nil {
		t.Fatalf("read clean pdf fixture %q: %v", pdfPath, err)
	}
	pdfSum := sha256.Sum256(pdfBytes)
	wantOrigSHA := hex.EncodeToString(pdfSum[:])

	pdfFile, err := os.Open(pdfPath)
	if err != nil {
		t.Fatalf("open clean pdf fixture %q: %v", pdfPath, err)
	}
	scanRes, scanErr := stack.REST.ScanFile(ctx, zeroRetentionTenant, filepath.Base(pdfPath), pdfFile)
	_ = pdfFile.Close()
	if scanErr != nil {
		t.Fatalf("POST /api/scan clean.pdf: %v", scanErr)
	}
	if scanRes.Verdict != wire.VerdictClean || scanRes.Reason != wire.ReasonNone || scanRes.ScanID == "" {
		t.Fatalf("POST /api/scan = %+v, want CLEAN with scan_id", scanRes)
	}
	if scanRes.OriginalSHA256 != wantOrigSHA {
		t.Fatalf("POST /api/scan original_sha256=%q, want %q", scanRes.OriginalSHA256, wantOrigSHA)
	}
	if scanRes.StorageRef != "" || scanRes.QuarantineRef != "" || scanRes.DeliveredSHA256 != "" {
		t.Fatalf("POST /api/scan expected empty storage_ref/quarantine_ref/delivered_sha256, got %+v", scanRes)
	}

	scans, err := stack.REST.ListScans(ctx, 0, zeroRetentionTenant)
	if err != nil {
		t.Fatalf("GET /api/scans(%q): %v", zeroRetentionTenant, err)
	}
	foundAudit := false
	for _, rec := range scans.Scans {
		if rec.ScanID == scanRes.ScanID {
			foundAudit = true
			if rec.Verdict != wire.VerdictClean || rec.StorageRef != "" || rec.QuarantineRef != "" || rec.DeliveredSHA256 != "" {
				t.Fatalf("audit record %q unexpected fields: %+v", rec.ScanID, rec)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("audit log missing web scan_id %q", scanRes.ScanID)
	}

	for _, subdir := range []string{gatewayCleanSubdir, gatewayQuarantineSubdir, gatewayTempSubdir} {
		assertNoRegularFilesInDir(t, filepath.Join(dataDir, subdir))
	}
}
