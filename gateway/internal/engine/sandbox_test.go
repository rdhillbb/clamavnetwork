package engine_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
)

func TestHTTPSandboxClientDetonateAndStatus(t *testing.T) {
	t.Run("loopback_http_status_detonate_headers_and_verdicts", func(t *testing.T) {
		var mu sync.Mutex
		var statusBody string
		var detonateBody string
		var requests []recordedHTTPRequest

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			requests = append(requests, recordedHTTPRequest{
				method: r.Method,
				path:   r.URL.Path,
				header: r.Header.Clone(),
				body:   raw,
			})
			curStatus := statusBody
			curDetonate := detonateBody
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/status", "/v1/ready":
				_, _ = io.WriteString(w, curStatus)
			case "/detonate", "/v1/detonate":
				_, _ = io.WriteString(w, curDetonate)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		authToken := testSyntheticHeaderCredential()
		client, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
			Name:    "sandbox-local",
			BaseURL: srv.URL,
			APIKey:  authToken,
		})
		if err != nil {
			t.Fatalf("NewHTTPSandboxClient() failed: %v", err)
		}
		var _ engine.SandboxDetonator = client
		if client.Name() != "sandbox-local" {
			t.Fatalf("Name() = %q, want %q", client.Name(), "sandbox-local")
		}

		// Ready status with recent sig_timestamp.
		freshTS := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
		mu.Lock()
		statusBody = `{"ready":true,"engine_version":"sbx-1.2","sig_version":"20261117.1","sig_timestamp":"` + freshTS + `","detail":"sandbox ready"}`
		mu.Unlock()

		st := client.Status(context.Background())
		if !st.Ready || st.Engine != "sandbox-local" || st.FreshnessLevel != engine.FreshnessOK || st.EngineVersion != "sbx-1.2" || st.SigVersion != "20261117.1" || st.Detail != "sandbox ready" {
			t.Fatalf("Status(ready) = %+v, want Ready=true FreshnessOK sbx-1.2/20261117.1", st)
		}

		// Status when sandbox reports ready=false.
		mu.Lock()
		statusBody = `{"ready":false,"engine_version":"sbx-1.2","sig_version":"20261117.1","detail":"vm pool warming"}`
		mu.Unlock()
		stNotReady := client.Status(context.Background())
		if stNotReady.Ready || stNotReady.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("Status(ready=false) = %+v, want Ready=false FreshnessUnreachable", stNotReady)
		}

		// Status when embedded sig_timestamp is >7d old fails closed.
		expiredTS := time.Now().UTC().Add(-8 * 24 * time.Hour).Format(time.RFC3339)
		mu.Lock()
		statusBody = `{"ready":true,"engine_version":"sbx-1.2","sig_version":"20261101.1","sig_timestamp":"` + expiredTS + `"}`
		mu.Unlock()
		stExpired := client.Status(context.Background())
		if stExpired.Ready || stExpired.FreshnessLevel != engine.FreshnessExpired {
			t.Fatalf("Status(8d old) = %+v, want Ready=false FreshnessExpired", stExpired)
		}

		cases := []struct {
			name        string
			filename    string
			wantHeader  string
			payload     string
			respJSON    string
			wantVerdict model.Verdict
			wantReason  model.Reason
			wantRule    string
			wantDetail  string
		}{
			{
				name:        "clean",
				filename:    "invoice.pdf",
				wantHeader:  "invoice.pdf",
				payload:     "pdf-clean-bytes",
				respJSON:    `{"verdict":"CLEAN","reason":"","threat_rule":"","engine_version":"sbx-1.2","sig_version":"20261117.1","detail":"no behavioral indicators"}`,
				wantVerdict: model.VerdictClean,
				wantReason:  model.ReasonNone,
				wantDetail:  "no behavioral indicators",
			},
			{
				name:        "infected_normalized_case",
				filename:    "payload.docm\r\n",
				wantHeader:  "payload.docm",
				payload:     "dropper-bytes",
				respJSON:    `{"verdict":"infected","reason":"MALWARE","threat_rule":"Behavior.Dropper.Exec","engine_version":"sbx-1.2","sig_version":"20261117.1","detail":"spawned child shell"}`,
				wantVerdict: model.VerdictInfected,
				wantReason:  model.ReasonMalware,
				wantRule:    "Behavior.Dropper.Exec",
				wantDetail:  "spawned child shell",
			},
			{
				name:        "blocked_default_reason",
				filename:    "locked.docx",
				wantHeader:  "locked.docx",
				payload:     "encrypted-bytes",
				respJSON:    `{"verdict":"BLOCKED","reason":"encrypted","threat_rule":"Sandbox.Encrypted.Refused","engine_version":"sbx-1.2","sig_version":"20261117.1","detail":"password prompt stalled"}`,
				wantVerdict: model.VerdictBlocked,
				wantReason:  model.ReasonEncrypted,
				wantRule:    "Sandbox.Encrypted.Refused",
				wantDetail:  "password prompt stalled",
			},
			{
				name:        "suspect_empty_filename_omits_header",
				filename:    "   ",
				wantHeader:  "",
				payload:     "ambiguous-bytes",
				respJSON:    `{"verdict":"SUSPECT","reason":"","threat_rule":"Behavior.AnomalousDelay","engine_version":"sbx-1.2","sig_version":"20261117.1","detail":"inconclusive trace"}`,
				wantVerdict: model.VerdictSuspect,
				wantReason:  model.ReasonMalware,
				wantRule:    "Behavior.AnomalousDelay",
				wantDetail:  "inconclusive trace",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mu.Lock()
				detonateBody = tc.respJSON
				mu.Unlock()

				rep := client.Detonate(context.Background(), tc.filename, strings.NewReader(tc.payload), int64(len(tc.payload)))
				if rep.Engine != "sandbox-local" || rep.Verdict != tc.wantVerdict || rep.Reason != tc.wantReason || rep.ThreatRule != tc.wantRule || rep.Detail != tc.wantDetail {
					t.Fatalf("Detonate(%s) = %+v, want Engine=sandbox-local Verdict=%s Reason=%s Rule=%q Detail=%q",
						tc.name, rep, tc.wantVerdict, tc.wantReason, tc.wantRule, tc.wantDetail)
				}
				if rep.EngineVersion != "sbx-1.2" || rep.SigVersion != "20261117.1" {
					t.Fatalf("Detonate(%s) versions = (%q, %q), want (sbx-1.2, 20261117.1)", tc.name, rep.EngineVersion, rep.SigVersion)
				}

				mu.Lock()
				last := requests[len(requests)-1]
				mu.Unlock()

				if last.method != http.MethodPost || last.path != "/detonate" {
					t.Fatalf("request = %s %s, want POST /detonate", last.method, last.path)
				}
				if got := last.header.Get("X-Api-Key"); got != authToken {
					t.Fatalf("X-Api-Key = %q, want %q", got, authToken)
				}
				if got := last.header.Get("Content-Type"); got != "application/octet-stream" {
					t.Fatalf("Content-Type = %q, want application/octet-stream", got)
				}
				if tc.wantHeader == "" {
					if _, exists := last.header["X-Scan-Filename"]; exists {
						t.Fatalf("expected X-Scan-Filename header to be omitted, got %q", last.header.Get("X-Scan-Filename"))
					}
				} else if got := last.header.Get("X-Scan-Filename"); got != tc.wantHeader {
					t.Fatalf("X-Scan-Filename = %q, want %q", got, tc.wantHeader)
				}
				if string(last.body) != tc.payload {
					t.Fatalf("request body = %q, want %q", string(last.body), tc.payload)
				}
			})
		}

		// Verify custom StatusPath/DetonatePath and omitted X-Api-Key when APIKey is empty.
		customClient, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
			Name:         "sandbox-custom",
			BaseURL:      srv.URL,
			StatusPath:   "v1/ready",
			DetonatePath: "/v1/detonate",
		})
		if err != nil {
			t.Fatalf("NewHTTPSandboxClient(custom paths) failed: %v", err)
		}
		mu.Lock()
		statusBody = `{"ready":true,"engine_version":"sbx-2.0","sig_version":"20261117.9"}`
		detonateBody = `{"verdict":"CLEAN","engine_version":"sbx-2.0","sig_version":"20261117.9"}`
		mu.Unlock()

		if customSt := customClient.Status(context.Background()); !customSt.Ready || customSt.EngineVersion != "sbx-2.0" {
			t.Fatalf("custom Status() = %+v, want Ready=true sbx-2.0", customSt)
		}
		if customRep := customClient.Detonate(context.Background(), "sample.html", strings.NewReader("<html></html>"), -1); customRep.Verdict != model.VerdictClean {
			t.Fatalf("custom Detonate() = %+v, want CLEAN", customRep)
		}

		mu.Lock()
		last := requests[len(requests)-1]
		mu.Unlock()
		if last.path != "/v1/detonate" {
			t.Fatalf("custom DetonatePath = %q, want /v1/detonate", last.path)
		}
		if _, exists := last.header["X-Api-Key"]; exists {
			t.Fatalf("expected X-Api-Key header omitted when APIKey is empty, got %q", last.header.Get("X-Api-Key"))
		}
	})

	t.Run("unix_socket_transport", func(t *testing.T) {
		sockPath := newShortSocketPath(t)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("net.Listen(unix, %q): %v", sockPath, err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/status":
				_, _ = io.WriteString(w, `{"ready":true,"engine_version":"sbx-unix","sig_version":"10"}`)
			case "/detonate":
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, `{"verdict":"INFECTED","reason":"malware","threat_rule":"Unix.Behavioral.Hit","engine_version":"sbx-unix","sig_version":"10"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		client, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
			Name:       "unix-sandbox",
			UnixSocket: sockPath,
		})
		if err != nil {
			t.Fatalf("NewHTTPSandboxClient(UnixSocket) failed: %v", err)
		}
		if st := client.Status(context.Background()); !st.Ready || st.FreshnessLevel != engine.FreshnessOK {
			t.Fatalf("UnixSocket Status() = %+v, want Ready=true", st)
		}
		if rep := client.Detonate(context.Background(), "suspect.bin", strings.NewReader("hello"), 5); rep.Verdict != model.VerdictInfected || rep.ThreatRule != "Unix.Behavioral.Hit" {
			t.Fatalf("UnixSocket Detonate() = %+v, want INFECTED Unix.Behavioral.Hit", rep)
		}
	})
}

func TestHTTPSandboxBoundaryFailClosedAndCloudAgnostic(t *testing.T) {
	t.Run("config_boundary_validation", func(t *testing.T) {
		invalidConfigs := []struct {
			name string
			cfg  engine.HTTPSandboxConfig
		}{
			{
				name: "empty_name",
				cfg:  engine.HTTPSandboxConfig{Name: "  ", BaseURL: "http://127.0.0.1:9090"},
			},
			{
				name: "missing_endpoint",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx"},
			},
			{
				name: "nul_in_unix_socket",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", UnixSocket: "/tmp/bad\x00.sock"},
			},
			{
				name: "non_http_scheme_ftp",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "ftp://127.0.0.1:21"},
			},
			{
				name: "non_http_scheme_file",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "file:///etc/passwd"},
			},
			{
				name: "invalid_url_syntax",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "://bad-url"},
			},
			{
				name: "missing_host",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "http:///detonate"},
			},
			{
				name: "invalid_status_path",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "http://127.0.0.1:9090", StatusPath: "http://other/status"},
			},
			{
				name: "invalid_detonate_path",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "http://127.0.0.1:9090", DetonatePath: "/bad path"},
			},
			{
				name: "non_loopback_ip_rejected_by_default",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "http://10.20.30.40:9090"},
			},
			{
				name: "non_loopback_hostname_rejected_by_default",
				cfg:  engine.HTTPSandboxConfig{Name: "sbx", BaseURL: "https://sandbox.internal.example:8443"},
			},
		}

		for _, tc := range invalidConfigs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := engine.NewHTTPSandboxClient(tc.cfg); err == nil {
					t.Fatalf("NewHTTPSandboxClient(%s) unexpectedly succeeded", tc.name)
				}
			})
		}

		validConfigs := []engine.HTTPSandboxConfig{
			{Name: "sbx", BaseURL: "http://127.0.0.1:9090"},
			{Name: "sbx", BaseURL: "http://localhost:9090"},
			{Name: "sbx", BaseURL: "http://[::1]:9090"},
			{Name: "sbx", BaseURL: "https://10.20.30.40:8443", AllowNonLoopback: true},
		}
		for i, cfg := range validConfigs {
			if _, err := engine.NewHTTPSandboxClient(cfg); err != nil {
				t.Fatalf("validConfigs[%d] (%s) failed: %v", i, cfg.BaseURL, err)
			}
		}
	})

	t.Run("runtime_fail_closed_and_oversize", func(t *testing.T) {
		var mode atomic.Value
		mode.Store("ok")
		var serverHits atomic.Int32
		var redirectedHits atomic.Int32

		redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectedHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"verdict":"CLEAN"}`)
		}))
		defer redirectTarget.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serverHits.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			curMode, _ := mode.Load().(string)
			w.Header().Set("Content-Type", "application/json")

			switch curMode {
			case "ok":
				if r.URL.Path == "/status" {
					_, _ = io.WriteString(w, `{"ready":true,"engine_version":"sbx-1.2","sig_version":"1"}`)
					return
				}
				_, _ = io.WriteString(w, `{"verdict":"CLEAN","engine_version":"sbx-1.2","sig_version":"1"}`)
			case "http_500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":"internal"}`)
			case "http_401":
				w.WriteHeader(http.StatusUnauthorized)
			case "http_304":
				w.WriteHeader(http.StatusNotModified)
			case "bad_json":
				_, _ = io.WriteString(w, `{not-json`)
			case "missing_ready_and_empty_verdict":
				_, _ = io.WriteString(w, `{}`)
			case "unknown_verdict":
				_, _ = io.WriteString(w, `{"verdict":"ALLOW"}`)
			case "inconsistent_clean":
				_, _ = io.WriteString(w, `{"verdict":"CLEAN","threat_rule":"Trojan.Hidden"}`)
			case "redirect":
				http.Redirect(w, r, redirectTarget.URL+"/detonate", http.StatusFound)
			case "slow":
				time.Sleep(150 * time.Millisecond)
				_, _ = io.WriteString(w, `{"verdict":"CLEAN"}`)
			}
		}))
		defer srv.Close()

		// Confirm baseline working state first.
		client, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
			Name:    "sandbox-local",
			BaseURL: srv.URL,
			Timeout: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewHTTPSandboxClient() failed: %v", err)
		}
		if st := client.Status(context.Background()); !st.Ready {
			t.Fatalf("baseline Status() = %+v, want Ready=true", st)
		}
		if rep := client.Detonate(context.Background(), "clean.pdf", strings.NewReader("clean"), 5); rep.Verdict != model.VerdictClean {
			t.Fatalf("baseline Detonate() = %+v, want CLEAN", rep)
		}

		failCases := []struct {
			mode             string
			checkStatusReady bool
		}{
			{mode: "http_500", checkStatusReady: true},
			{mode: "http_401", checkStatusReady: true},
			{mode: "http_304", checkStatusReady: true},
			{mode: "bad_json", checkStatusReady: true},
			{mode: "missing_ready_and_empty_verdict", checkStatusReady: true},
			{mode: "unknown_verdict", checkStatusReady: false},
			{mode: "inconsistent_clean", checkStatusReady: false},
			{mode: "redirect", checkStatusReady: true},
			{mode: "slow", checkStatusReady: true},
		}
		for _, fc := range failCases {
			t.Run(fc.mode, func(t *testing.T) {
				mode.Store(fc.mode)
				if fc.checkStatusReady {
					st := client.Status(context.Background())
					if st.Ready || st.FreshnessLevel != engine.FreshnessUnreachable {
						t.Fatalf("Status(%s) = %+v, want Ready=false FreshnessUnreachable", fc.mode, st)
					}
				}
				rep := client.Detonate(context.Background(), "sample.pdf", strings.NewReader("sample"), 6)
				if rep.Verdict != model.VerdictError || rep.Reason != model.ReasonScannerError {
					t.Fatalf("Detonate(%s) = %+v, want ERROR/scanner_error", fc.mode, rep)
				}
			})
		}
		if redirectedHits.Load() != 0 {
			t.Fatalf("redirect target received %d hits, want 0 (redirects must be blocked)", redirectedHits.Load())
		}

		// Declared oversize fails closed as ERROR/scanner_error without contacting the sandbox.
		mode.Store("ok")
		beforeHits := serverHits.Load()
		declaredOversize := client.Detonate(context.Background(), "huge.pdf", strings.NewReader("small"), engine.DefaultStreamMax+1)
		if declaredOversize.Verdict != model.VerdictError || declaredOversize.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(declared oversize) = %+v, want ERROR/scanner_error", declaredOversize)
		}
		if serverHits.Load() != beforeHits {
			t.Fatalf("declared oversize contacted sandbox (%d -> %d)", beforeHits, serverHits.Load())
		}

		// Actual stream > DefaultStreamMax aborts upload and fails closed as ERROR/scanner_error.
		oversizeClient, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
			Name:    "sandbox-local",
			BaseURL: srv.URL,
			Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewHTTPSandboxClient(oversize) failed: %v", err)
		}
		streamOversize := oversizeClient.Detonate(context.Background(), "huge.pdf", io.LimitReader(zeroStreamReader{}, engine.DefaultStreamMax+1), -1)
		if streamOversize.Verdict != model.VerdictError || streamOversize.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(stream oversize) = %+v, want ERROR/scanner_error", streamOversize)
		}

		// Reader failure mid-stream, nil reader, cancelled context, and nil client fail closed.
		readFail := client.Detonate(context.Background(), "bad.pdf", &errAfterBytesReader{data: []byte("abc"), err: errors.New("disk read error")}, -1)
		if readFail.Verdict != model.VerdictError || readFail.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(reader error) = %+v, want ERROR/scanner_error", readFail)
		}
		nilRep := client.Detonate(context.Background(), "nil.pdf", nil, 0)
		if nilRep.Verdict != model.VerdictError || nilRep.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(nil reader) = %+v, want ERROR/scanner_error", nilRep)
		}
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		cancelRep := client.Detonate(cancelledCtx, "cancel.pdf", strings.NewReader("abc"), 3)
		if cancelRep.Verdict != model.VerdictError || cancelRep.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(cancelled ctx) = %+v, want ERROR/scanner_error", cancelRep)
		}
		if cancelSt := client.Status(cancelledCtx); cancelSt.Ready || cancelSt.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("Status(cancelled ctx) = %+v, want Ready=false FreshnessUnreachable", cancelSt)
		}

		var nilClient *engine.HTTPSandboxClient
		if nilClient.Name() != "" {
			t.Fatalf("nilClient.Name() = %q, want empty", nilClient.Name())
		}
		if nilSt := nilClient.Status(context.Background()); nilSt.Ready || nilSt.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("nilClient.Status() = %+v, want Ready=false FreshnessUnreachable", nilSt)
		}
		if nilDet := nilClient.Detonate(context.Background(), "a.pdf", strings.NewReader("abc"), 3); nilDet.Verdict != model.VerdictError || nilDet.Reason != model.ReasonScannerError {
			t.Fatalf("nilClient.Detonate() = %+v, want ERROR/scanner_error", nilDet)
		}

		// Closed server / transport failure fails closed.
		srv.Close()
		downSt := client.Status(context.Background())
		if downSt.Ready || downSt.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("Status(closed server) = %+v, want Ready=false FreshnessUnreachable", downSt)
		}
		downRep := client.Detonate(context.Background(), "down.pdf", strings.NewReader("abc"), 3)
		if downRep.Verdict != model.VerdictError || downRep.Reason != model.ReasonScannerError {
			t.Fatalf("Detonate(closed server) = %+v, want ERROR/scanner_error", downRep)
		}
	})

	t.Run("cloud_agnostic_check", func(t *testing.T) {
		// False-pass discriminator: prove the regex catches split vendor tokens when combined.
		syntheticProbe := strings.Join([]string{"o" + "ci", "ora" + "cle", "a" + "ws", "van" + "guard", "cm" + "mc"}, " ")
		if !forbiddenEngineVendorPattern.MatchString(syntheticProbe) {
			t.Fatalf("forbiddenEngineVendorPattern failed false-pass discriminator on synthetic probe")
		}

		for _, path := range []string{"sandbox.go", "sandbox_test.go"} {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("os.ReadFile(%q): %v", path, err)
			}
			if match := forbiddenEngineVendorPattern.FindString(string(raw)); match != "" {
				t.Fatalf("%s contains forbidden vendor/cloud token %q (violates the cloud-agnostic rule)", path, match)
			}
		}
	})
}
