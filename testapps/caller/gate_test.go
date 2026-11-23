package caller_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"testapps/caller"
	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	tokenBytes        = 24
	liveTimeoutMS     = "30000"
	stubTimeoutMS     = "200"
	stubTimeout       = 200 * time.Millisecond
	timeoutWatchdog   = 5 * time.Second
	uploadName        = "upload.bin"
	scanPath          = "/v1/scan"
	dirPerm           = 0o750
	filePerm          = 0o640
	errorVerdictReply = `{"result":"error","reason":"scanner_error","detail":"stub","threat":"scanner_error","scan_id":"scan-stub"}`
	// A 503 that still claims "clean" proves the HTTP status alone refuses the upload.
	unavailableReply = `{"result":"clean","error":"scanner unavailable","reason":"scanner_error"}`
)

type folders struct {
	upload, accepted string
}

func newFolders(t *testing.T) folders {
	t.Helper()
	root := t.TempDir()
	f := folders{
		upload:   filepath.Join(root, "upload"),
		accepted: filepath.Join(root, "accepted"),
	}
	for _, dir := range []string{f.upload, f.accepted} {
		if err := os.Mkdir(dir, dirPerm); err != nil {
			t.Fatalf("create folder %q: %v", dir, err)
		}
	}
	return f
}

func randomToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate token: %v", err)
	}
	return hex.EncodeToString(buf)
}

func writeUpload(t *testing.T, dir string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, uploadName)
	if err := os.WriteFile(path, data, filePerm); err != nil {
		t.Fatalf("write upload %q: %v", path, err)
	}
	return path
}

func configFor(t *testing.T, scannerURL, token, timeoutMS string) caller.Config {
	t.Helper()
	env := map[string]string{
		caller.EnvScannerURL:       scannerURL,
		caller.EnvScannerToken:     token,
		caller.EnvScannerTimeoutMS: timeoutMS,
	}
	cfg, err := caller.ConfigFromEnv(func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	return cfg
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read folder %q: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("folder %q has %d entries, want 0", dir, len(entries))
	}
}

func assertUploadKept(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("refused upload %q missing: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("refused upload %q changed", path)
	}
}

// stubScanner serves reply for POST /v1/scan after checking the documented
// request shape; hits counts requests that passed the shape check.
func stubScanner(t *testing.T, token string, body []byte, hits *atomic.Int32, reply http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != scanPath ||
			r.Header.Get("Authorization") != "Bearer "+token ||
			r.Header.Get("Content-Type") != "application/octet-stream" ||
			r.Header.Get("X-Filename") != uploadName || !bytes.Equal(got, body) {
			t.Errorf("stub got unexpected request %s %s (read err %v)", r.Method, r.URL.Path, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits.Add(1)
		reply(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGateAcceptsLiveClean(t *testing.T) {
	token := randomToken(t)
	stack := harness.StartStack(t, harness.Options{
		APIKey:            token,
		RequireFreshClamd: true,
		ZeroRetention:     true,
	})
	clean, err := os.ReadFile(stack.Fixtures.Clean[wire.FileTypePDF])
	if err != nil {
		t.Fatalf("read clean fixture: %v", err)
	}
	f := newFolders(t)
	src := writeUpload(t, f.upload, clean)
	cfg := configFor(t, "http://"+stack.HTTPAddr, token, liveTimeoutMS)

	got, err := caller.Gate(context.Background(), cfg, src, f.accepted)
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	if want := (caller.Decision{Accepted: true, Reason: caller.ReasonClean}); got != want {
		t.Fatalf("Gate = %+v, want %+v", got, want)
	}
	accepted, err := os.ReadFile(filepath.Join(f.accepted, uploadName))
	if err != nil {
		t.Fatalf("accepted file missing: %v", err)
	}
	if !bytes.Equal(accepted, clean) {
		t.Fatal("accepted file differs from the uploaded fixture")
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("upload %q still present after acceptance (stat err %v)", src, err)
	}
}

func TestGateRefusesErrorVerdict(t *testing.T) {
	token := randomToken(t)
	f := newFolders(t)
	body := []byte("scangate caller error-verdict fixture")
	src := writeUpload(t, f.upload, body)
	var hits atomic.Int32
	srv := stubScanner(t, token, body, &hits, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, errorVerdictReply); err != nil {
			t.Errorf("write error verdict: %v", err)
		}
	})
	cfg := configFor(t, srv.URL, token, stubTimeoutMS)

	got, err := caller.Gate(context.Background(), cfg, src, f.accepted)
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	want := caller.Decision{Reason: caller.ReasonResult + ": " + strconv.Quote("error")}
	if got != want {
		t.Fatalf("Gate = %+v, want %+v", got, want)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("stub scanner received %d valid requests, want 1", n)
	}
	assertEmptyDir(t, f.accepted)
	assertUploadKept(t, src, body)
}

func TestGateRefusesTimeoutAndHTTPError(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		token := randomToken(t)
		f := newFolders(t)
		body := []byte("scangate caller timeout fixture")
		src := writeUpload(t, f.upload, body)
		var hits atomic.Int32
		srv := stubScanner(t, token, body, &hits, func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		cfg := configFor(t, srv.URL, token, stubTimeoutMS)
		if cfg.Timeout != stubTimeout {
			t.Fatalf("Timeout = %v, want %v", cfg.Timeout, stubTimeout)
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeoutWatchdog)
		defer cancel()
		start := time.Now()
		got, err := caller.Gate(ctx, cfg, src, f.accepted)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Gate: %v", err)
		}
		if want := (caller.Decision{Reason: caller.ReasonTimeout}); got != want {
			t.Fatalf("Gate = %+v, want %+v", got, want)
		}
		if elapsed < stubTimeout {
			t.Fatalf("Gate returned after %v, before the %v timeout", elapsed, stubTimeout)
		}
		if ctx.Err() != nil {
			t.Fatal("Gate used the watchdog deadline instead of the configured scanner timeout")
		}
		if n := hits.Load(); n != 1 {
			t.Fatalf("stub scanner received %d valid requests, want 1", n)
		}
		assertEmptyDir(t, f.accepted)
		assertUploadKept(t, src, body)
	})

	t.Run("http_503", func(t *testing.T) {
		token := randomToken(t)
		f := newFolders(t)
		body := []byte("scangate caller http-error fixture")
		src := writeUpload(t, f.upload, body)
		var hits atomic.Int32
		srv := stubScanner(t, token, body, &hits, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			if _, err := io.WriteString(w, unavailableReply); err != nil {
				t.Errorf("write HTTP 503 response: %v", err)
			}
		})
		cfg := configFor(t, srv.URL, token, stubTimeoutMS)

		got, err := caller.Gate(context.Background(), cfg, src, f.accepted)
		if err != nil {
			t.Fatalf("Gate: %v", err)
		}
		want := caller.Decision{Reason: caller.ReasonHTTPStatus + ": " + strconv.Itoa(http.StatusServiceUnavailable)}
		if got != want {
			t.Fatalf("Gate = %+v, want %+v", got, want)
		}
		if n := hits.Load(); n != 1 {
			t.Fatalf("stub scanner received %d valid requests, want 1", n)
		}
		assertEmptyDir(t, f.accepted)
		assertUploadKept(t, src, body)
	})
}

func TestGateRefusesInvalidScanResponses(t *testing.T) {
	const cleanReply = `{"result":"clean"}`
	tests := []struct {
		name    string
		reply   string
		partial bool
	}{
		{name: "trailing data", reply: cleanReply + " {}"},
		{name: "wrong field name", reply: `{"Result":"clean"}`},
		{name: "incomplete HTTP body", reply: cleanReply, partial: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := randomToken(t)
			f := newFolders(t)
			body := []byte("scangate caller invalid-response fixture")
			src := writeUpload(t, f.upload, body)
			var hits atomic.Int32
			srv := stubScanner(t, token, body, &hits, func(w http.ResponseWriter, _ *http.Request) {
				if tt.partial {
					w.Header().Set("Content-Length", strconv.Itoa(len(tt.reply)+1))
				}
				if _, err := io.WriteString(w, tt.reply); err != nil {
					t.Errorf("write scan reply: %v", err)
				}
			})
			cfg := configFor(t, srv.URL, token, liveTimeoutMS)

			got, err := caller.Gate(context.Background(), cfg, src, f.accepted)
			if want := (caller.Decision{Reason: caller.ReasonInvalidResponse}); err != nil || got != want {
				t.Fatalf("Gate = %+v, %v, want %+v", got, err, want)
			}
			if n := hits.Load(); n != 1 {
				t.Fatalf("stub scanner received %d valid requests, want 1", n)
			}
			assertEmptyDir(t, f.accepted)
			assertUploadKept(t, src, body)
		})
	}
}

func TestGateRefusesRedirect(t *testing.T) {
	token := randomToken(t)
	f := newFolders(t)
	body := []byte("scangate caller redirect fixture")
	src := writeUpload(t, f.upload, body)
	var hits atomic.Int32
	srv := stubScanner(t, token, body, &hits, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/redirected")
		w.WriteHeader(http.StatusFound)
	})
	cfg := configFor(t, srv.URL, token, liveTimeoutMS)

	got, err := caller.Gate(context.Background(), cfg, src, f.accepted)
	want := caller.Decision{Reason: caller.ReasonHTTPStatus + ": " + strconv.Itoa(http.StatusFound)}
	if err != nil || got != want {
		t.Fatalf("Gate = %+v, %v, want %+v", got, err, want)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("stub scanner received %d valid requests, want 1", n)
	}
	assertEmptyDir(t, f.accepted)
	assertUploadKept(t, src, body)
}

func TestGateValidatesConfigAndUpload(t *testing.T) {
	token := randomToken(t)
	f := newFolders(t)
	body := []byte("scangate caller local upload")
	src := writeUpload(t, f.upload, body)
	link := filepath.Join(f.upload, "upload-link.bin")
	if err := os.Symlink(src, link); err != nil {
		t.Fatalf("create upload symlink: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid input reached the scanner")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	cfg := configFor(t, srv.URL, token, liveTimeoutMS)
	remote := cfg
	remote.URL = "http://192.0.2.1"
	credentialURL := cfg
	credentialURL.URL = "http://user:" + token + "@["
	for _, tt := range []struct {
		name, path string
		config     caller.Config
		cancelled  bool
	}{
		{name: "non-loopback endpoint", path: src, config: remote, cancelled: true},
		{name: "malformed credential URL", path: src, config: credentialURL},
		{name: "symlink", path: link, config: cfg},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancelled {
				// A validation regression must still never dial off loopback.
				cancel()
			}
			got, err := caller.Gate(ctx, tt.config, tt.path, f.accepted)
			if err == nil || got.Accepted {
				t.Fatalf("Gate = %+v, %v, want a local validation error", got, err)
			}
			if bytes.Contains([]byte(err.Error()), []byte(token)) {
				t.Fatal("validation error included a credential")
			}
			assertEmptyDir(t, f.accepted)
			assertUploadKept(t, src, body)
		})
	}
}
