package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"gateway/internal/model"
)

const (
	expectedTitleToken      = "<title>Document Scan Gate - Web Console</title>"
	expectedTextContentHook = "textContent"
	forbiddenInnerHTMLHook  = "innerHTML"
	schemeHTTPLower         = "http://"
	schemeHTTPSLower        = "https://"
)

const (
	cleanStoredLabelToken        = "CLEAN - ROUTED TO CLEAN OBJECT STORE"
	cleanZeroRetentionLabelToken = "CLEAN - VERIFIED (NOT STORED)"
	cleanZeroRetentionGuardToken = "verdict === 'CLEAN' && !(rec && rec.storage_ref)"
	cleanDownloadGuardToken      = "if (rec && rec.storage_ref && verdict === 'CLEAN')"
)

var (
	externalScriptPattern = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=`)
	externalLinkPattern   = regexp.MustCompile(`(?is)<link\b[^>]*\bhref\s*=`)
)

func TestWebHandlerServesSelfContainedConsole(t *testing.T) {
	h := NewHandler()

	t.Run("GET root returns offline HTML console with security headers and canonical tokens", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, rootRoutePath, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		res := rec.Result()
		defer func() { _ = res.Body.Close() }()

		bodyBytes, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("read response body: %v", err)
		}
		body := string(bodyBytes)

		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d, want %d", res.StatusCode, http.StatusOK)
		}
		if got := res.Header.Get(headerContentType); got != contentTypeHTML {
			t.Fatalf("%s = %q, want %q", headerContentType, got, contentTypeHTML)
		}
		if got := res.Header.Get(headerNoSniff); got != noSniffValue {
			t.Fatalf("%s = %q, want %q", headerNoSniff, got, noSniffValue)
		}
		if got := res.Header.Get(headerCacheControl); got != cacheNoStoreValue {
			t.Fatalf("%s = %q, want %q", headerCacheControl, got, cacheNoStoreValue)
		}

		lowerBody := strings.ToLower(body)
		if strings.Contains(lowerBody, schemeHTTPLower) || strings.Contains(lowerBody, schemeHTTPSLower) {
			t.Fatalf("embedded page.html must not contain external http:// or https:// URLs")
		}
		if externalScriptPattern.MatchString(body) || externalLinkPattern.MatchString(body) {
			t.Fatalf("embedded page.html must not reference external script src or link href")
		}
		if !strings.Contains(body, expectedTextContentHook) || strings.Contains(body, forbiddenInnerHTMLHook) {
			t.Fatalf("embedded page.html must use safe textContent escaping without innerHTML")
		}

		requiredTokens := []string{
			expectedTitleToken,
			"/api/status",
			"/api/scan",
			"/api/scan-path",
			"/api/scans",
			"/api/clean/",
			`type="file"`,
			`id="stagingPath"`,
			`id="tenantId"`,
			`id="apiToken"`,
			"X-Tenant",
			"Bearer",
			"freshness_level",
			"7-day",
			"warn",
			"critical",
			"expired",
			"unreachable",
			"original_sha256",
			"delivered_sha256",
			"storage_ref",
			"quarantine_ref",
		}
		for _, tok := range requiredTokens {
			if !strings.Contains(body, tok) {
				t.Fatalf("embedded page.html missing required UI/API token %q", tok)
			}
		}

		// All 5 canonical verdicts and all 10 non-clean reasons must be represented.
		for _, v := range model.AllVerdicts() {
			if !strings.Contains(body, string(v)) {
				t.Fatalf("embedded page.html missing canonical verdict %q", v)
			}
		}
		for _, r := range model.NonCleanReasons() {
			if !strings.Contains(body, string(r)) {
				t.Fatalf("embedded page.html missing canonical reason %q", r)
			}
		}

		// Zero-retention CLEAN label vs retained CLEAN label and download-link guard.
		for _, tok := range []string{
			cleanStoredLabelToken,
			cleanZeroRetentionLabelToken,
			cleanZeroRetentionGuardToken,
			cleanDownloadGuardToken,
		} {
			if !strings.Contains(body, tok) {
				t.Fatalf("embedded page.html missing clean-label / download-guard token %q", tok)
			}
		}
	})

	t.Run("unknown paths return 404", func(t *testing.T) {
		for _, path := range []string{"/unknown", "/index.html", "/api/missing"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			res := rec.Result()
			_ = res.Body.Close()
			if res.StatusCode != http.StatusNotFound {
				t.Fatalf("GET %s status = %d, want %d", path, res.StatusCode, http.StatusNotFound)
			}
		}
	})

	t.Run("non-GET methods on root return 405 with Allow GET", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, rootRoutePath, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			res := rec.Result()
			_ = res.Body.Close()
			if res.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s / status = %d, want %d", method, res.StatusCode, http.StatusMethodNotAllowed)
			}
			if got := res.Header.Get(headerAllow); got != http.MethodGet {
				t.Fatalf("%s / %s = %q, want %q", method, headerAllow, got, http.MethodGet)
			}
		}
	})
}
