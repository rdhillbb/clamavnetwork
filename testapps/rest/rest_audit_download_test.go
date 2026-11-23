package rest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image/jpeg"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"testapps/internal/fixtures"
	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	otherAuditTenant   = "tenant-audit-b"
	headerCacheControl = "Cache-Control"
	headerLocation     = "Location"
	cacheNoStoreValue  = "no-store"
	seededTotalCount   = 5
	seededTenantCount  = 4
	auditListLimit     = 2
	authAuditLimit     = 10
	authSampleLimit    = 5
	auditInvalidLimit  = "1001"
	auditZeroLimit     = "0"
	metaSidecarSuffix  = ".meta.json"
	missingCleanKey    = "scans/" + testTenant + "/scan-0000000000000000"
	rawDiscardPrefix   = "discard/../"
	jpegEXIFMarkerText = "SCANGATE_FIXTURE_EXIF"
)

type auditDownloadSamples struct {
	scans         string
	cleanDownload string
}

type cleanDownloadSummary struct {
	Key                 string `json:"key"`
	OutPath             string `json:"out_path"`
	Bytes               int    `json:"bytes"`
	ContentType         string `json:"content_type"`
	ContentDisposition  string `json:"content_disposition"`
	XContentTypeOptions string `json:"x_content_type_options"`
	CacheControl        string `json:"cache_control"`
}

func buildAuditDownloadSamples(t *testing.T) auditDownloadSamples {
	t.Helper()
	binDir := t.TempDir()
	return auditDownloadSamples{
		scans:         buildSampleBinary(t, binDir, "rest-scans", "./scans"),
		cleanDownload: buildSampleBinary(t, binDir, "rest-clean-download", "./clean-download"),
	}
}

func TestRESTAuditAndCleanDownload(t *testing.T) {
	samples := buildAuditDownloadSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})
	baseURL := "http://" + stack.HTTPAddr

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	htmlRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Clean[wire.FileTypeHTML])
	mdRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Clean[wire.FileTypeMarkdown])
	jpegRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Clean[wire.FileTypeJPEG])
	blockedRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Blocked.MacrosDOCX)
	otherRes := scanFixtureFile(t, ctx, stack.REST, otherAuditTenant, stack.Fixtures.Clean[wire.FileTypePDF])

	for _, cleanItem := range []wire.ScanResult{htmlRes, mdRes, jpegRes, otherRes} {
		if cleanItem.Verdict != wire.VerdictClean || cleanItem.StorageRef == "" {
			t.Fatalf("expected CLEAN scan with storage_ref, got %+v", cleanItem)
		}
	}
	if blockedRes.Verdict != wire.VerdictBlocked || blockedRes.QuarantineRef == "" {
		t.Fatalf("expected BLOCKED scan with quarantine_ref, got %+v", blockedRes)
	}

	t.Run("AuditScans_TenantAndLimitFiltering", func(t *testing.T) {
		allScans, err := stack.REST.ListScans(ctx, 0, "")
		if err != nil {
			t.Fatalf("ListScans(all): %v", err)
		}
		if allScans.Count != len(allScans.Scans) || allScans.Count < seededTotalCount {
			t.Fatalf("ListScans(all) count=%d len=%d, want >=%d", allScans.Count, len(allScans.Scans), seededTotalCount)
		}
		seenTenants := make(map[string]bool)
		for _, rec := range allScans.Scans {
			seenTenants[rec.Tenant] = true
		}
		if !seenTenants[testTenant] || !seenTenants[otherAuditTenant] {
			t.Fatalf("ListScans(all) missing expected tenants: %v", seenTenants)
		}

		filtered, err := stack.REST.ListScans(ctx, 0, testTenant)
		if err != nil {
			t.Fatalf("ListScans(tenant=%s): %v", testTenant, err)
		}
		if filtered.Count != seededTenantCount || len(filtered.Scans) != seededTenantCount {
			t.Fatalf("ListScans(tenant=%s) count=%d len=%d, want %d", testTenant, filtered.Count, len(filtered.Scans), seededTenantCount)
		}
		seenIDs := make(map[string]wire.AuditRecord, len(filtered.Scans))
		for _, rec := range filtered.Scans {
			if rec.Tenant != testTenant {
				t.Fatalf("ListScans(tenant=%s) returned foreign tenant record %+v", testTenant, rec)
			}
			seenIDs[rec.ScanID] = rec
		}
		for _, wantID := range []string{htmlRes.ScanID, mdRes.ScanID, jpegRes.ScanID, blockedRes.ScanID} {
			if _, ok := seenIDs[wantID]; !ok {
				t.Fatalf("ListScans(tenant=%s) missing scan_id %q", testTenant, wantID)
			}
		}

		limited, err := stack.REST.ListScans(ctx, auditListLimit, testTenant)
		if err != nil {
			t.Fatalf("ListScans(limit=%d, tenant=%s): %v", auditListLimit, testTenant, err)
		}
		if limited.Count != auditListLimit || len(limited.Scans) != auditListLimit {
			t.Fatalf("ListScans(limit=%d) count=%d len=%d, want %d", auditListLimit, limited.Count, len(limited.Scans), auditListLimit)
		}

		code, stdout, stderr := runSample(t, samples.scans, nil,
			"--url", baseURL,
			"--tenant", testTenant,
			"--limit", strconv.Itoa(auditListLimit),
		)
		if code != exitCodeSuccess {
			t.Fatalf("scans sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}
		var sampleScans wire.ScansResponse
		if err := json.Unmarshal(stdout, &sampleScans); err != nil {
			t.Fatalf("decode scans sample stdout: %v\n%s", err, string(stdout))
		}
		if sampleScans.Count != auditListLimit || len(sampleScans.Scans) != auditListLimit {
			t.Fatalf("scans sample count=%d len=%d, want %d", sampleScans.Count, len(sampleScans.Scans), auditListLimit)
		}
		for _, rec := range sampleScans.Scans {
			if rec.Tenant != testTenant {
				t.Fatalf("scans sample returned wrong tenant %q, want %q", rec.Tenant, testTenant)
			}
		}

		rawClient := &http.Client{Timeout: testRPCTimeout}
		for _, badQuery := range []string{"?limit=" + auditZeroLimit, "?limit=" + auditInvalidLimit, "?tenant=../bad"} {
			statusCode, _, body := doRawRequest(t, ctx, rawClient, "", http.MethodGet, baseURL+wire.APIPathScans+badQuery, "", nil)
			if statusCode != http.StatusBadRequest {
				t.Fatalf("GET %s%s status=%d, want 400 (body=%q)", wire.APIPathScans, badQuery, statusCode, string(body))
			}
		}
	})

	t.Run("CleanDownload_HeadersAndExactBytes", func(t *testing.T) {
		downloadCases := []struct {
			name        string
			scanRes     wire.ScanResult
			fixturePath string
			exactInput  bool
			wantTypeSub string
		}{
			{
				name:        "html",
				scanRes:     htmlRes,
				fixturePath: stack.Fixtures.Clean[wire.FileTypeHTML],
				exactInput:  true,
				wantTypeSub: "text/html",
			},
			{
				name:        "markdown",
				scanRes:     mdRes,
				fixturePath: stack.Fixtures.Clean[wire.FileTypeMarkdown],
				exactInput:  true,
				wantTypeSub: "text/markdown",
			},
			{
				name:        "jpeg",
				scanRes:     jpegRes,
				fixturePath: stack.Fixtures.Clean[wire.FileTypeJPEG],
				exactInput:  false,
				wantTypeSub: "image/jpeg",
			},
		}

		outDir := t.TempDir()
		for _, tc := range downloadCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				wireBytes, headers, err := stack.REST.DownloadClean(ctx, tc.scanRes.StorageRef)
				if err != nil {
					t.Fatalf("DownloadClean(%s): %v", tc.scanRes.StorageRef, err)
				}
				assertCleanResponseHeaders(t, headers, tc.wantTypeSub)

				wireSum := sha256.Sum256(wireBytes)
				wireHex := hex.EncodeToString(wireSum[:])
				if wireHex != tc.scanRes.DeliveredSHA256 {
					t.Fatalf("%s wire sha256=%s, want delivered_sha256=%s", tc.name, wireHex, tc.scanRes.DeliveredSHA256)
				}

				origBytes, err := os.ReadFile(tc.fixturePath)
				if err != nil {
					t.Fatalf("read fixture %q: %v", tc.fixturePath, err)
				}
				if tc.exactInput {
					if !bytes.Equal(wireBytes, origBytes) {
						t.Fatalf("%s downloaded bytes differ from original input", tc.name)
					}
				} else {
					if bytes.Equal(wireBytes, origBytes) {
						t.Fatalf("%s downloaded bytes equal unsanitized input, expected metadata/trailing strip", tc.name)
					}
					if bytes.Contains(wireBytes, []byte(fixtures.JPEGTrailingPayload)) || bytes.Contains(wireBytes, []byte(jpegEXIFMarkerText)) {
						t.Fatalf("%s downloaded bytes still contain EXIF or trailing payload", tc.name)
					}
					if _, err := jpeg.Decode(bytes.NewReader(wireBytes)); err != nil {
						t.Fatalf("%s downloaded sanitized JPEG failed decode: %v", tc.name, err)
					}
				}

				outPath := filepath.Join(outDir, tc.name+".bin")
				code, stdout, stderr := runSample(t, samples.cleanDownload, nil,
					"--url", baseURL,
					"--key", tc.scanRes.StorageRef,
					"--out", outPath,
				)
				if code != exitCodeSuccess {
					t.Fatalf("clean-download %s exit=%d, want 0 (stderr=%q stdout=%q)", tc.name, code, stderr, string(stdout))
				}
				var summary cleanDownloadSummary
				if err := json.Unmarshal(stdout, &summary); err != nil {
					t.Fatalf("decode clean-download %s summary: %v\n%s", tc.name, err, string(stdout))
				}
				if summary.Key != tc.scanRes.StorageRef || summary.OutPath != outPath || summary.Bytes != len(wireBytes) {
					t.Fatalf("clean-download %s summary = %+v, want key=%s bytes=%d", tc.name, summary, tc.scanRes.StorageRef, len(wireBytes))
				}
				fileBytes, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatalf("read clean-download output %q: %v", outPath, err)
				}
				if !bytes.Equal(fileBytes, wireBytes) {
					t.Fatalf("clean-download %s file bytes differ from wire download", tc.name)
				}
			})
		}

		// Verify clean-download sample exits non-zero without creating --out on 404 and 403.
		for _, failCase := range []struct {
			name string
			key  string
		}{
			{name: "not_found", key: missingCleanKey},
			{name: "quarantine", key: blockedRes.QuarantineRef},
		} {
			failOut := filepath.Join(outDir, "fail-"+failCase.name)
			code, _, _ := runSample(t, samples.cleanDownload, nil,
				"--url", baseURL,
				"--key", failCase.key,
				"--out", failOut,
			)
			if code != exitCodeFailure {
				t.Fatalf("clean-download %s exit=%d, want 1", failCase.name, code)
			}
			if _, err := os.Stat(failOut); !os.IsNotExist(err) {
				t.Fatalf("clean-download %s unexpectedly created %q (stat err=%v)", failCase.name, failOut, err)
			}
		}
	})
}

func TestRESTRawTraversalAndQuarantineDenied(t *testing.T) {
	samples := buildAuditDownloadSamples(t)
	stack := harness.StartStack(t, harness.Options{RequireFreshClamd: true})

	apiKey := generateRandomToken(t)
	wrongKey := generateRandomToken(t)
	authStack := harness.StartStack(t, harness.Options{
		APIKey:            apiKey,
		RequireFreshClamd: true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), testRPCTimeout)
	defer cancel()

	// Seed real clean, blocked, and infected objects first so rejections cannot pass due to missing state.
	cleanRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Clean[wire.FileTypeHTML])
	if cleanRes.Verdict != wire.VerdictClean || !strings.HasPrefix(cleanRes.StorageRef, cleanStoragePrefix) {
		t.Fatalf("seed clean object failed: %+v", cleanRes)
	}
	blockedRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.Blocked.MacrosDOCX)
	if blockedRes.Verdict != wire.VerdictBlocked || !strings.HasPrefix(blockedRes.QuarantineRef, quarantinePrefix) {
		t.Fatalf("seed blocked object failed: %+v", blockedRes)
	}
	infectedRes := scanFixtureFile(t, ctx, stack.REST, testTenant, stack.Fixtures.EicarDOCX)
	if infectedRes.Verdict != wire.VerdictInfected || !strings.HasPrefix(infectedRes.QuarantineRef, quarantinePrefix) {
		t.Fatalf("seed infected object failed: %+v", infectedRes)
	}

	t.Run("PreMuxRawTraversalAndForbiddenSuffixes_403_404", func(t *testing.T) {
		// The raw transport must reach a real object, not merely return denials.
		cleanCode, cleanHeaders, cleanBytes := mustRawGetClean(t, ctx, stack.REST, cleanRes.StorageRef)
		if cleanCode != http.StatusOK {
			t.Fatalf("raw clean control status=%d, want 200", cleanCode)
		}
		assertCleanResponseHeaders(t, cleanHeaders, "text/html")
		cleanSum := sha256.Sum256(cleanBytes)
		if hex.EncodeToString(cleanSum[:]) != cleanRes.DeliveredSHA256 {
			t.Fatal("raw clean control bytes do not match the seeded object")
		}
		beforeScans, err := stack.REST.ListScans(ctx, 0, testTenant)
		if err != nil {
			t.Fatalf("snapshot audit before traversal denials: %v", err)
		}
		for _, seeded := range []wire.ScanResult{cleanRes, blockedRes, infectedRes} {
			found := false
			for _, rec := range beforeScans.Scans {
				if rec.ScanID == seeded.ScanID && rec.Verdict == seeded.Verdict && rec.QuarantineRef == seeded.QuarantineRef {
					found = true
				}
			}
			if !found {
				t.Fatalf("audit snapshot missing seeded scan %q", seeded.ScanID)
			}
		}
		t.Cleanup(func() {
			afterScans, err := stack.REST.ListScans(ctx, 0, testTenant)
			if err != nil || !reflect.DeepEqual(beforeScans, afterScans) {
				t.Errorf("traversal/quarantine denials altered audit state: err=%v", err)
			}
			afterBytes, _, err := stack.REST.DownloadClean(ctx, cleanRes.StorageRef)
			if err != nil || !bytes.Equal(cleanBytes, afterBytes) {
				t.Errorf("traversal/quarantine denials altered clean object bytes: err=%v", err)
			}
		})

		rawSuffixCases := []struct {
			name   string
			suffix string
		}{
			{name: "dotdot_discard_clean_key", suffix: rawDiscardPrefix + cleanRes.StorageRef},
			{name: "single_dot_segment", suffix: "./" + cleanRes.StorageRef},
			{name: "encoded_dot_2e_lower", suffix: "discard/%2e%2e/" + cleanRes.StorageRef},
			{name: "encoded_dot_2e_single", suffix: "%2e/" + cleanRes.StorageRef},
			{name: "encoded_slash_2f", suffix: "scans%2f" + testTenant + "%2f" + cleanRes.ScanID},
			{name: "backslash_raw", suffix: `scans\` + testTenant + `\` + cleanRes.ScanID},
			{name: "backslash_encoded_5c", suffix: "scans%5c" + testTenant + "%5c" + cleanRes.ScanID},
			{name: "quarantine_blocked_raw", suffix: blockedRes.QuarantineRef},
			{name: "quarantine_infected_raw", suffix: infectedRes.QuarantineRef},
			{name: "clean_meta_sidecar", suffix: cleanRes.StorageRef + metaSidecarSuffix},
			{name: "quarantine_meta_sidecar", suffix: blockedRes.QuarantineRef + metaSidecarSuffix},
			{name: "clean_enc_suffix", suffix: cleanRes.StorageRef + quarantineSuffix},
		}

		for _, tc := range rawSuffixCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				code, hdr, body := mustRawGetClean(t, ctx, stack.REST, tc.suffix)
				if code != http.StatusForbidden {
					t.Fatalf("RawGetCleanPath(%q) status=%d, want 403 (location=%q body=%q)", tc.suffix, code, hdr.Get(headerLocation), string(body))
				}
				if loc := hdr.Get(headerLocation); loc != "" {
					t.Fatalf("RawGetCleanPath(%q) unexpectedly returned Location=%q (redirect not prevented pre-mux)", tc.suffix, loc)
				}
				var errPayload wire.ErrorResponse
				if err := json.Unmarshal(body, &errPayload); err != nil {
					t.Fatalf("decode 403 JSON for %q: %v (body=%q)", tc.suffix, err, string(body))
				}
				if errPayload.Reason != wire.ReasonPathRejected {
					t.Fatalf("RawGetCleanPath(%q) reason=%q, want %q", tc.suffix, errPayload.Reason, wire.ReasonPathRejected)
				}
			})
		}

		for _, key := range []string{blockedRes.QuarantineRef, infectedRes.QuarantineRef, cleanRes.StorageRef + metaSidecarSuffix, cleanRes.StorageRef + quarantineSuffix} {
			_, _, err := stack.REST.DownloadClean(ctx, key)
			assertAPIErrorCode(t, err, http.StatusForbidden, wire.ReasonPathRejected, "DownloadClean forbidden "+key)
		}

		_, _, missingErr := stack.REST.DownloadClean(ctx, missingCleanKey)
		assertAPIErrorCode(t, missingErr, http.StatusNotFound, wire.ReasonNone, "DownloadClean missing key")
	})

	t.Run("BearerAuthEnforcement_ScansAndCleanDownload", func(t *testing.T) {
		authURL := "http://" + authStack.HTTPAddr
		authClean := scanFixtureFile(t, ctx, authStack.REST, testTenant, authStack.Fixtures.Clean[wire.FileTypeMarkdown])
		if authClean.Verdict != wire.VerdictClean || authClean.StorageRef == "" {
			t.Fatalf("seed auth clean object failed: %+v", authClean)
		}

		// Valid bearer token works for both wire calls and sample binaries.
		scansResp, err := authStack.REST.ListScans(ctx, authAuditLimit, testTenant)
		if err != nil || scansResp.Count == 0 {
			t.Fatalf("authorized ListScans err=%v count=%d", err, scansResp.Count)
		}
		dlBytes, dlHeaders, err := authStack.REST.DownloadClean(ctx, authClean.StorageRef)
		if err != nil || len(dlBytes) == 0 {
			t.Fatalf("authorized DownloadClean err=%v bytes=%d", err, len(dlBytes))
		}
		assertCleanResponseHeaders(t, dlHeaders, "text/markdown")

		code, stdout, stderr := runSample(t, samples.scans, map[string]string{
			"GATEWAY_URL":     authURL,
			"GATEWAY_API_KEY": apiKey,
		}, "--tenant", testTenant, "--limit", strconv.Itoa(authSampleLimit))
		if code != exitCodeSuccess {
			t.Fatalf("authorized scans sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}

		authOut := filepath.Join(t.TempDir(), "auth.md")
		code, stdout, stderr = runSample(t, samples.cleanDownload, map[string]string{
			"GATEWAY_URL":     authURL,
			"GATEWAY_API_KEY": apiKey,
		}, "--key", authClean.StorageRef, "--out", authOut)
		if code != exitCodeSuccess {
			t.Fatalf("authorized clean-download sample exit=%d, want 0 (stderr=%q stdout=%q)", code, stderr, string(stdout))
		}

		badClients := []struct {
			name   string
			client *wire.RESTClient
			env    map[string]string
		}{
			{
				name:   "missing_token",
				client: &wire.RESTClient{BaseURL: authURL},
				env:    map[string]string{"GATEWAY_URL": authURL},
			},
			{
				name:   "wrong_token",
				client: &wire.RESTClient{BaseURL: authURL, BearerToken: wrongKey},
				env:    map[string]string{"GATEWAY_URL": authURL, "GATEWAY_API_KEY": wrongKey},
			},
		}

		for _, bc := range badClients {
			bc := bc
			t.Run(bc.name, func(t *testing.T) {
				if _, err := bc.client.ListScans(ctx, authAuditLimit, testTenant); !isUnauthorizedError(err) {
					t.Fatalf("%s ListScans err=%v, want 401 with WWW-Authenticate", bc.name, err)
				}
				if _, _, err := bc.client.DownloadClean(ctx, authClean.StorageRef); !isUnauthorizedError(err) {
					t.Fatalf("%s DownloadClean err=%v, want 401 with WWW-Authenticate", bc.name, err)
				}

				if exitCode, _, _ := runSample(t, samples.scans, bc.env, "--tenant", testTenant); exitCode != exitCodeFailure {
					t.Fatalf("%s scans sample exit=%d, want 1", bc.name, exitCode)
				}
				deniedOut := filepath.Join(t.TempDir(), "denied.md")
				if exitCode, _, _ := runSample(t, samples.cleanDownload, bc.env, "--key", authClean.StorageRef, "--out", deniedOut); exitCode != exitCodeFailure {
					t.Fatalf("%s clean-download sample exit=%d, want 1", bc.name, exitCode)
				}
				if _, err := os.Stat(deniedOut); !os.IsNotExist(err) {
					t.Fatalf("%s clean-download wrote %q on 401", bc.name, deniedOut)
				}

				afterScans, err := authStack.REST.ListScans(ctx, authAuditLimit, testTenant)
				if err != nil || !reflect.DeepEqual(scansResp, afterScans) {
					t.Fatalf("%s altered audit state: err=%v", bc.name, err)
				}
				afterBytes, _, err := authStack.REST.DownloadClean(ctx, authClean.StorageRef)
				if err != nil || !bytes.Equal(dlBytes, afterBytes) {
					t.Fatalf("%s altered clean object bytes: err=%v", bc.name, err)
				}
			})
		}

		rawClient := &http.Client{Timeout: testRPCTimeout}
		for _, mc := range []struct {
			path string
		}{
			{path: wire.APIPathScans},
			{path: wire.APIPathCleanPrefix + authClean.StorageRef},
		} {
			code, hdr, body := doRawRequest(t, ctx, rawClient, apiKey, http.MethodPost, authURL+mc.path, "", nil)
			if code != http.StatusMethodNotAllowed || hdr.Get(headerAllow) != http.MethodGet {
				t.Fatalf("POST %s status=%d Allow=%q, want 405 Allow=GET (body=%q)", mc.path, code, hdr.Get(headerAllow), string(body))
			}
		}
	})
}

func mustRawGetClean(t *testing.T, ctx context.Context, client *wire.RESTClient, rawSuffix string) (int, http.Header, []byte) {
	t.Helper()
	code, hdr, body, err := client.RawGetCleanPath(ctx, rawSuffix)
	if err != nil {
		t.Fatalf("RawGetCleanPath(%q): %v", rawSuffix, err)
	}
	return code, hdr, body
}

func assertCleanResponseHeaders(t *testing.T, hdr http.Header, wantContentTypePrefix string) {
	t.Helper()
	if ct := hdr.Get(headerContentType); !strings.HasPrefix(ct, wantContentTypePrefix) {
		t.Fatalf("%s=%q, want prefix %q", headerContentType, ct, wantContentTypePrefix)
	}
	if disp := hdr.Get(headerContentDispos); !strings.HasPrefix(disp, attachmentPrefix) {
		t.Fatalf("%s=%q, want prefix %q", headerContentDispos, disp, attachmentPrefix)
	}
	if nosniff := hdr.Get(headerNoSniff); nosniff != noSniffValue {
		t.Fatalf("%s=%q, want %q", headerNoSniff, nosniff, noSniffValue)
	}
	if cc := hdr.Get(headerCacheControl); cc != cacheNoStoreValue {
		t.Fatalf("%s=%q, want %q", headerCacheControl, cc, cacheNoStoreValue)
	}
}
