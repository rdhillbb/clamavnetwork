package ops_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gateway/internal/lab"
	"gateway/internal/model"
)

const (
	relMirrorSyncScript   = "mirror/mirror-sync.sh"
	relNginxConfExample   = "mirror/nginx-cvd.conf.example"
	relPatchRunbook       = "patching/PATCH-RUNBOOK.md"
	relCanaryCheck        = "patching/canary-check.sh"
	relLabSOP             = "lab/LAB-SOP.md"
	relLabRunnerScript    = "lab/run-quarterly-lab.sh"
	relLabManifestExample = "lab/manifest.example.json"
	relEngine2SOP          = "engine2/ENGINE2-SIDECAR-SOP.md"
	relSandboxSOP          = "sandbox/SANDBOX-CDR-SOP.md"
	relCmdScangateMain     = "../cmd/scangate/main.go"
	relCmdScangateSandbox  = "../cmd/scangate/sandbox.go"
	minEngine2SettingCount = 11
	minSandboxSettingCount = 8
	loopbackIPv4Prefix     = "127."

	apiPathStatus         = "/api/status"
	freshnessOK           = "ok"
	freshnessExp          = "expired"
	testTokenEnv          = "CANARY_TEST_AUTH_TOKEN"
	testTokenVal          = "ephemeral-loopback-check-value"
	envLabIsolated        = "SCAN_LAB_ISOLATED"
	envLabDir             = "SCAN_LAB_DIR"
	envLabManifest        = "SCAN_LAB_MANIFEST"
	envLabOutDir          = "SCAN_LAB_OUT_DIR"
	quarterlyReportPrefix = "quarterly-report-"
)

// Split literals keep static repo greps on gateway/ops/ free of vendor tokens
// while still enforcing the cloud-agnostic constraint across all ops files.
var forbiddenVendorPattern = regexp.MustCompile(
	`(?i)\b(` +
		`o` + `ci|` +
		`ora` + `cle|` +
		`a` + `ws|` +
		`van` + `guard|` +
		`cm` + `mc` +
		`)\b`,
)

var ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

type canaryEvidence struct {
	TimestampUTC      string `json:"timestamp_utc"`
	Mode              string `json:"mode"`
	Passed            bool   `json:"passed"`
	ExpectedFreshness string `json:"expected_freshness"`
	CLIStatus         struct {
		Checked        bool   `json:"checked"`
		ExitCode       int    `json:"exit_code"`
		Ready          bool   `json:"ready"`
		FreshnessLevel string `json:"freshness_level"`
		EngineVersion  string `json:"engine_version"`
		SigVersion     string `json:"sig_version"`
	} `json:"cli_status"`
	HTTPStatus struct {
		Checked        bool   `json:"checked"`
		URL            string `json:"url"`
		StatusCode     int    `json:"status_code"`
		Ready          bool   `json:"ready"`
		FreshnessLevel string `json:"freshness_level"`
	} `json:"http_status"`
	Errors []string `json:"errors"`
}

func TestMirrorSyncVerificationAndAtomicSwap(t *testing.T) {
	t.Parallel()

	assertBashSyntaxAndExec(t, relMirrorSyncScript)
	assertNoForbiddenVendorsInOps(t)

	tmp := t.TempDir()
	mirrorRoot := filepath.Join(tmp, "mirror")
	liveDir := filepath.Join(mirrorRoot, "live")
	stubOK := writeExecutableScript(t, filepath.Join(tmp, "cvdupdate-ok.sh"), `#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${CVDUPDATE_DB_DIR}"
printf 'v2-main' > "${CVDUPDATE_DB_DIR}/main.cvd"
printf 'sig-main-v2' > "${CVDUPDATE_DB_DIR}/main.cvd.sign"
printf 'v2-daily' > "${CVDUPDATE_DB_DIR}/daily.cvd"
printf 'sig-daily-v2' > "${CVDUPDATE_DB_DIR}/daily-28176.cvd.sign"
printf 'v2-bytecode' > "${CVDUPDATE_DB_DIR}/bytecode.cvd"
printf 'sig-bytecode-v2' > "${CVDUPDATE_DB_DIR}/bytecode.cvd.sign"
printf 'v2-cdiff' > "${CVDUPDATE_DB_DIR}/daily-28176.cdiff"
printf 'sig-cdiff' > "${CVDUPDATE_DB_DIR}/daily-28176.cdiff.sign"
`)

	// Dry-run must succeed without invoking stub or creating live artifacts.
	dryCmd := exec.Command("bash", relMirrorSyncScript, "--dry-run", "--root", mirrorRoot, "--cvdupdate-bin", stubOK)
	dryOut, err := dryCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mirror-sync --dry-run failed: %v\n%s", err, dryOut)
	}
	if !strings.Contains(string(dryOut), "[dry-run]") {
		t.Fatalf("expected [dry-run] output, got:\n%s", dryOut)
	}
	if _, err := os.Stat(liveDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create live dir %s", liveDir)
	}

	// Valid sync promotes .cvd, .sign, and .cdiff into live/ and cleans staging dirs.
	okCmd := exec.Command("bash", relMirrorSyncScript, "--root", mirrorRoot, "--cvdupdate-bin", stubOK)
	okOut, err := okCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mirror-sync valid run failed: %v\n%s", err, okOut)
	}
	expectedLive := map[string]string{
		"main.cvd":              "v2-main",
		"main.cvd.sign":         "sig-main-v2",
		"daily.cvd":             "v2-daily",
		"daily-28176.cvd.sign":  "sig-daily-v2",
		"bytecode.cvd":          "v2-bytecode",
		"bytecode.cvd.sign":     "sig-bytecode-v2",
		"daily-28176.cdiff":     "v2-cdiff",
		"daily-28176.cdiff.sign": "sig-cdiff",
	}
	for name, want := range expectedLive {
		got, readErr := os.ReadFile(filepath.Join(liveDir, name))
		if readErr != nil {
			t.Fatalf("read promoted %s: %v", name, readErr)
		}
		if string(got) != want {
			t.Fatalf("promoted %s = %q, want %q", name, string(got), want)
		}
	}
	assertNoLeftoverStagingDirs(t, mirrorRoot)

	// Negative path: missing .sign companion must abort fail-closed and preserve live/.
	stubMissingSign := writeExecutableScript(t, filepath.Join(tmp, "cvdupdate-missing-sign.sh"), `#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${CVDUPDATE_DB_DIR}"
printf 'v3-main' > "${CVDUPDATE_DB_DIR}/main.cvd"
printf 'sig-main-v3' > "${CVDUPDATE_DB_DIR}/main.cvd.sign"
printf 'v3-daily-unsigned' > "${CVDUPDATE_DB_DIR}/daily.cvd"
printf 'v3-bytecode' > "${CVDUPDATE_DB_DIR}/bytecode.cvd"
printf 'sig-bytecode-v3' > "${CVDUPDATE_DB_DIR}/bytecode.cvd.sign"
`)
	failCmd := exec.Command("bash", relMirrorSyncScript, "--root", mirrorRoot, "--cvdupdate-bin", stubMissingSign)
	failOut, failErr := failCmd.CombinedOutput()
	if failErr == nil {
		t.Fatalf("expected failure when daily .sign is missing; output:\n%s", failOut)
	}
	if !strings.Contains(string(failOut), ".sign") {
		t.Fatalf("expected .sign failure diagnostic, got:\n%s", failOut)
	}
	preserved, err := os.ReadFile(filepath.Join(liveDir, "daily.cvd"))
	if err != nil {
		t.Fatalf("read preserved daily.cvd: %v", err)
	}
	if string(preserved) != "v2-daily" {
		t.Fatalf("live/daily.cvd was corrupted on failed sync: got %q, want %q", string(preserved), "v2-daily")
	}
	assertNoLeftoverStagingDirs(t, mirrorRoot)

	// Negative path: empty (0-byte) .sign companion must also abort fail-closed.
	stubEmptySign := writeExecutableScript(t, filepath.Join(tmp, "cvdupdate-empty-sign.sh"), `#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${CVDUPDATE_DB_DIR}"
printf 'v3-main' > "${CVDUPDATE_DB_DIR}/main.cvd"
printf 'sig-main-v3' > "${CVDUPDATE_DB_DIR}/main.cvd.sign"
printf 'v3-daily-empty-sig' > "${CVDUPDATE_DB_DIR}/daily.cvd"
: > "${CVDUPDATE_DB_DIR}/daily.cvd.sign"
printf 'v3-bytecode' > "${CVDUPDATE_DB_DIR}/bytecode.cvd"
printf 'sig-bytecode-v3' > "${CVDUPDATE_DB_DIR}/bytecode.cvd.sign"
`)
	emptyCmd := exec.Command("bash", relMirrorSyncScript, "--root", mirrorRoot, "--cvdupdate-bin", stubEmptySign)
	if out, err := emptyCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected failure when daily.cvd.sign is empty; output:\n%s", out)
	}
	preservedAfterEmpty, err := os.ReadFile(filepath.Join(liveDir, "daily.cvd"))
	if err != nil || string(preservedAfterEmpty) != "v2-daily" {
		t.Fatalf("live/daily.cvd changed after empty-sign abort: got %q, err=%v", string(preservedAfterEmpty), err)
	}
	assertNoLeftoverStagingDirs(t, mirrorRoot)

	// Verify nginx-cvd.conf.example has required PrivateMirror directives and zero hardcoded IPs/ports.
	nginxBytes, err := os.ReadFile(relNginxConfExample)
	if err != nil {
		t.Fatalf("read %s: %v", relNginxConfExample, err)
	}
	nginxText := string(nginxBytes)
	for _, want := range []string{
		"server_tokens off;",
		"location /cvd/",
		"limit_except GET HEAD",
		"etag on;",
		"if_modified_since exact;",
		"__MIRROR_LIVE_DIR__",
		"__MIRROR_LISTEN_PORT__",
	} {
		if !strings.Contains(nginxText, want) {
			t.Fatalf("%s missing required directive %q", relNginxConfExample, want)
		}
	}
	if ipv4Pattern.MatchString(nginxText) {
		t.Fatalf("%s must not contain hardcoded IPv4 addresses", relNginxConfExample)
	}
}

func TestCanaryCheckScriptAndRunbook(t *testing.T) {
	t.Parallel()

	assertBashSyntaxAndExec(t, relCanaryCheck)
	assertNoForbiddenVendorsInOps(t)

	tmp := t.TempDir()

	// Dry-run writes valid structured JSON evidence.
	dryEvidencePath := filepath.Join(tmp, "evidence", "dry-run.json")
	dryCmd := exec.Command("bash", relCanaryCheck, "--dry-run", "--evidence-out", dryEvidencePath)
	dryOut, err := dryCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("canary-check --dry-run failed: %v\n%s", err, dryOut)
	}
	dryEv := decodeEvidenceFile(t, dryEvidencePath)
	if dryEv.Mode != "dry-run" || !dryEv.Passed || dryEv.TimestampUTC == "" {
		t.Fatalf("unexpected dry-run evidence: %+v", dryEv)
	}

	// Stub scangate returning healthy status.
	stubScangateOK := writeExecutableScript(t, filepath.Join(tmp, "scangate-ok.sh"), `#!/usr/bin/env bash
set -euo pipefail
cat <<'JSON'
{
  "ready": true,
  "engine_version": "ClamAV 1.5.4",
  "sig_version": "27600",
  "sig_age_seconds": 120,
  "freshness_level": "ok",
  "detail": "clamd signatures fresh"
}
JSON
`)

	// Mock HTTP /api/status requiring Bearer token from testTokenEnv.
	var httpStatusCode int
	var httpReady bool
	var httpFreshness string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != apiPathStatus {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testTokenVal {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(httpStatusCode)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ready":           httpReady,
			"engine_version":  "ClamAV 1.5.4",
			"sig_version":     "27600",
			"sig_age_seconds": 120,
			"freshness_level": httpFreshness,
		})
	}))
	defer srv.Close()

	// Passing case: CLI and HTTP both report ready=true, freshness_level=ok.
	httpStatusCode = http.StatusOK
	httpReady = true
	httpFreshness = freshnessOK
	passEvidencePath := filepath.Join(tmp, "evidence", "pass.json")
	passCmd := exec.Command("bash", relCanaryCheck,
		"--scangate-bin", stubScangateOK,
		"--http-url", srv.URL,
		"--token-env", testTokenEnv,
		"--timeout", "5",
		"--evidence-out", passEvidencePath,
	)
	passCmd.Env = append(os.Environ(), testTokenEnv+"="+testTokenVal)
	passOut, err := passCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("canary-check passing run failed: %v\n%s", err, passOut)
	}
	if strings.Contains(string(passOut), testTokenVal) {
		t.Fatalf("canary-check leaked bearer token in stdout/stderr")
	}
	passEv := decodeEvidenceFile(t, passEvidencePath)
	if !passEv.Passed || !passEv.CLIStatus.Ready || passEv.CLIStatus.FreshnessLevel != freshnessOK {
		t.Fatalf("unexpected CLI pass evidence: %+v", passEv)
	}
	if !passEv.HTTPStatus.Checked || passEv.HTTPStatus.StatusCode != http.StatusOK || !passEv.HTTPStatus.Ready {
		t.Fatalf("unexpected HTTP pass evidence: %+v", passEv)
	}

	// Negative path 1: HTTP /api/status returns 503 expired while CLI is healthy.
	httpStatusCode = http.StatusServiceUnavailable
	httpReady = false
	httpFreshness = freshnessExp
	failHTTPEvidence := filepath.Join(tmp, "evidence", "fail-http.json")
	failHTTPCmd := exec.Command("bash", relCanaryCheck,
		"--scangate-bin", stubScangateOK,
		"--http-url", srv.URL,
		"--token-env", testTokenEnv,
		"--evidence-out", failHTTPEvidence,
	)
	failHTTPCmd.Env = append(os.Environ(), testTokenEnv+"="+testTokenVal)
	if out, err := failHTTPCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected canary-check failure on HTTP 503, got pass:\n%s", out)
	}
	failHTTPEv := decodeEvidenceFile(t, failHTTPEvidence)
	if failHTTPEv.Passed || failHTTPEv.HTTPStatus.StatusCode != http.StatusServiceUnavailable || len(failHTTPEv.Errors) == 0 {
		t.Fatalf("unexpected HTTP fail evidence: %+v", failHTTPEv)
	}

	// Negative path 2: CLI reports expired (exit 1).
	stubScangateExpired := writeExecutableScript(t, filepath.Join(tmp, "scangate-expired.sh"), `#!/usr/bin/env bash
set -euo pipefail
cat <<'JSON'
{
  "ready": false,
  "engine_version": "ClamAV 1.5.4",
  "sig_version": "27500",
  "sig_age_seconds": 691200,
  "freshness_level": "expired",
  "detail": "clamd signatures expired"
}
JSON
exit 1
`)
	failCLIEvidence := filepath.Join(tmp, "evidence", "fail-cli.json")
	failCLICmd := exec.Command("bash", relCanaryCheck,
		"--scangate-bin", stubScangateExpired,
		"--evidence-out", failCLIEvidence,
	)
	if out, err := failCLICmd.CombinedOutput(); err == nil {
		t.Fatalf("expected canary-check failure when CLI status is expired, got pass:\n%s", out)
	}
	failCLIEv := decodeEvidenceFile(t, failCLIEvidence)
	if failCLIEv.Passed || failCLIEv.CLIStatus.Ready || failCLIEv.CLIStatus.FreshnessLevel != freshnessExp {
		t.Fatalf("unexpected CLI fail evidence: %+v", failCLIEv)
	}

	// Verify PATCH-RUNBOOK.md covers Day 0-7, canary gate, mirror-sync, and N-1 rollback.
	runbookBytes, err := os.ReadFile(relPatchRunbook)
	if err != nil {
		t.Fatalf("read %s: %v", relPatchRunbook, err)
	}
	runbook := string(runbookBytes)
	for _, section := range []string{
		"Day 0-1",
		"Day 2",
		"Day 3",
		"Days 4-6",
		"Day 7",
		"N-1",
		"Rollback",
		"canary-check.sh",
		"mirror-sync.sh",
	} {
		if !strings.Contains(runbook, section) {
			t.Fatalf("%s missing required section/reference %q", relPatchRunbook, section)
		}
	}
}

func TestLabQuarterlyScriptAndSOP(t *testing.T) {
	t.Parallel()

	assertBashSyntaxAndExec(t, relLabRunnerScript)
	visited := assertNoForbiddenVendorsInOps(t)
	for _, req := range []string{relLabSOP, relLabRunnerScript, relLabManifestExample} {
		if !visited[filepath.Clean(req)] {
			t.Fatalf("vendor sweep did not visit %s", req)
		}
	}

	// Verify manifest.example.json decodes cleanly via lab.LoadManifest with all 5 cohorts.
	manifestFile, err := os.Open(relLabManifestExample)
	if err != nil {
		t.Fatalf("open %s: %v", relLabManifestExample, err)
	}
	defer func() {
		_ = manifestFile.Close()
	}()
	exampleManifest, err := lab.LoadManifest(manifestFile)
	if err != nil {
		t.Fatalf("lab.LoadManifest(%s) failed: %v", relLabManifestExample, err)
	}
	if exampleManifest.ManifestVersion == "" || exampleManifest.LabID == "" {
		t.Fatalf("manifest header missing fields: %+v", exampleManifest)
	}
	seenCohorts := make(map[lab.CohortBucket]bool)
	for _, s := range exampleManifest.Samples {
		seenCohorts[s.Cohort] = true
		if len(s.SHA256) != 64 {
			t.Fatalf("sample %s sha256 length = %d, want 64", s.ID, len(s.SHA256))
		}
		if s.Cohort == lab.CohortClean && s.ExpectedVerdict != model.VerdictClean {
			t.Fatalf("clean sample %s expected_verdict = %s, want CLEAN", s.ID, s.ExpectedVerdict)
		}
	}
	for _, bucket := range lab.AllCohortBuckets() {
		if !seenCohorts[bucket] {
			t.Fatalf("%s missing cohort %q", relLabManifestExample, bucket)
		}
	}

	// Verify LAB-SOP.md covers required isolation, intake/destruction, cadence, and targets.
	sopBytes, err := os.ReadFile(relLabSOP)
	if err != nil {
		t.Fatalf("read %s: %v", relLabSOP, err)
	}
	sop := string(sopBytes)
	for _, want := range []string{
		"day0",
		"day1",
		"day7",
		"day30",
		"clean",
		"MalwareBazaar",
		"run-quarterly-lab.sh",
		"scangate status --json",
		"scangate lab-eval",
		"SCAN_LAB_ISOLATED=1",
		">= 90%",
		">= 95%",
		"0.0%",
		"ClamAV",
		"outbound",
	} {
		if !strings.Contains(sop, want) {
			t.Fatalf("%s missing required section/term %q", relLabSOP, want)
		}
	}

	tmp := t.TempDir()
	labDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(labDir, 0o755); err != nil {
		t.Fatalf("mkdir labDir: %v", err)
	}
	manifestBytes, err := os.ReadFile(relLabManifestExample)
	if err != nil {
		t.Fatalf("read %s: %v", relLabManifestExample, err)
	}
	manifestCopy := filepath.Join(tmp, "manifest.json")
	if err := os.WriteFile(manifestCopy, manifestBytes, 0o600); err != nil {
		t.Fatalf("write manifest copy: %v", err)
	}

	markerFile := filepath.Join(tmp, "scangate-invoked.marker")
	stubMarker := writeExecutableScript(t, filepath.Join(tmp, "scangate-marker.sh"), `#!/usr/bin/env bash
set -euo pipefail
: > "`+markerFile+`"
exit 0
`)

	// Dry-run synthetic smoke succeeds without invoking scangate or creating outDir.
	dryOutDir := filepath.Join(tmp, "dry-out")
	drySmokeCmd := exec.Command("bash", relLabRunnerScript,
		"--dry-run",
		"--synthetic-smoke",
		"--out-dir", dryOutDir,
		"--scangate-bin", stubMarker,
	)
	drySmokeCmd.Env = cleanLabEnv()
	drySmokeOut, err := drySmokeCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run-quarterly-lab --dry-run --synthetic-smoke failed: %v\n%s", err, drySmokeOut)
	}
	if !strings.Contains(string(drySmokeOut), "[dry-run]") || !strings.Contains(string(drySmokeOut), "--synthetic-smoke") {
		t.Fatalf("unexpected dry-run synthetic output:\n%s", drySmokeOut)
	}
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run invoked scangate unexpectedly")
	}
	if _, statErr := os.Stat(dryOutDir); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run created output directory %s unexpectedly", dryOutDir)
	}

	// Dry-run manifest succeeds when --isolated-lab is provided.
	dryManifestCmd := exec.Command("bash", relLabRunnerScript,
		"--dry-run",
		"--lab-dir", labDir,
		"--manifest", manifestCopy,
		"--isolated-lab",
		"--out-dir", dryOutDir,
		"--scangate-bin", stubMarker,
	)
	dryManifestCmd.Env = cleanLabEnv()
	dryManifestOut, err := dryManifestCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run-quarterly-lab --dry-run manifest failed: %v\n%s", err, dryManifestOut)
	}
	if !strings.Contains(string(dryManifestOut), "[dry-run]") || !strings.Contains(string(dryManifestOut), "--isolated-lab") {
		t.Fatalf("unexpected dry-run manifest output:\n%s", dryManifestOut)
	}

	// Negative path: manifest run without --isolated-lab or SCAN_LAB_ISOLATED=1 must fail closed before calling scangate.
	isoFailOutDir := filepath.Join(tmp, "iso-fail-out")
	isoFailCmd := exec.Command("bash", relLabRunnerScript,
		"--lab-dir", labDir,
		"--manifest", manifestCopy,
		"--out-dir", isoFailOutDir,
		"--scangate-bin", stubMarker,
	)
	isoFailCmd.Env = cleanLabEnv()
	isoFailOut, isoFailErr := isoFailCmd.CombinedOutput()
	if isoFailErr == nil {
		t.Fatalf("expected failure without isolation guard; output:\n%s", isoFailOut)
	}
	if !strings.Contains(string(isoFailOut), "--isolated-lab") || !strings.Contains(string(isoFailOut), envLabIsolated) {
		t.Fatalf("expected isolation guard diagnostic, got:\n%s", isoFailOut)
	}
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatalf("isolation failure still invoked scangate")
	}
	if _, statErr := os.Stat(isoFailOutDir); !os.IsNotExist(statErr) {
		t.Fatalf("isolation failure created output dir %s", isoFailOutDir)
	}

	// Negative path: status --json reports ready=false -> aborts before lab-eval.
	labEvalCalledMarker := filepath.Join(tmp, "lab-eval-called.marker")
	stubNotReady := writeExecutableScript(t, filepath.Join(tmp, "scangate-not-ready.sh"), `#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
if [ "$sub" = "status" ]; then
  cat <<'JSON'
{
  "ready": false,
  "freshness_level": "expired",
  "detail": "clamd signatures expired"
}
JSON
  exit 1
fi
: > "`+labEvalCalledMarker+`"
exit 0
`)
	statusFailOutDir := filepath.Join(tmp, "status-fail-out")
	statusFailCmd := exec.Command("bash", relLabRunnerScript,
		"--lab-dir", labDir,
		"--manifest", manifestCopy,
		"--out-dir", statusFailOutDir,
		"--scangate-bin", stubNotReady,
		"--isolated-lab",
	)
	statusFailCmd.Env = cleanLabEnv()
	if out, err := statusFailCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected failure when scangate status is not ready; output:\n%s", out)
	}
	if _, statErr := os.Stat(labEvalCalledMarker); !os.IsNotExist(statErr) {
		t.Fatalf("lab-eval was invoked despite failing readiness gate")
	}
	assertNoQuarterlyReports(t, statusFailOutDir)

	// Positive path: stubbed scangate passes readiness and emits quarterly-report-<stamp>.json + .html.
	callLogPath := filepath.Join(tmp, "stub-calls.log")
	stubPass := writeExecutableScript(t, filepath.Join(tmp, "scangate-pass.sh"), `#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
printf '%s %s\n' "$sub" "$*" >> "`+callLogPath+`"
if [ "$sub" = "status" ]; then
  cat <<'JSON'
{
  "ready": true,
  "engine_version": "ClamAV 1.5.4",
  "sig_version": "27600",
  "sig_age_seconds": 60,
  "freshness_level": "ok",
  "detail": "clamd signatures fresh"
}
JSON
  exit 0
fi
if [ "$sub" = "lab-eval" ]; then
  out_json=""
  out_html=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --out-json) out_json="$2"; shift 2 ;;
      --out-html) out_html="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  cat > "$out_json" <<'JSON'
{
  "report_id": "report-20261117T000000Z",
  "lab_id": "quarterly-lab-example",
  "generated_at": "2026-11-17T00:00:00Z",
  "mode": "area3_single_engine_baseline",
  "engine_version": "clamd ClamAV 1.5.4",
  "sig_version": "27600",
  "total_samples": 6,
  "cohorts": [],
  "latency_ms": {"min_ms": 1, "p50_ms": 2, "p95_ms": 4, "max_ms": 5, "mean_ms": 2.5},
  "parity_matrix": [],
  "area4_targets_met": false
}
JSON
  printf '<!doctype html><html><body><h1>Stub Lab Report</h1></body></html>\n' > "$out_html"
  cat "$out_json"
  exit 0
fi
exit 2
`)

	passFlagOutDir := filepath.Join(tmp, "pass-flag-out")
	passFlagCmd := exec.Command("bash", relLabRunnerScript,
		"--lab-dir", labDir,
		"--manifest", manifestCopy,
		"--out-dir", passFlagOutDir,
		"--scangate-bin", stubPass,
		"--clamd-socket", "/tmp/test-clamd.sock",
		"--timeout", "15s",
		"--isolated-lab",
	)
	passFlagCmd.Env = cleanLabEnv()
	passFlagOut, err := passFlagCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run-quarterly-lab --isolated-lab failed: %v\n%s", err, passFlagOut)
	}
	assertQuarterlyReportPair(t, passFlagOutDir, len(exampleManifest.Samples))

	// Env-based isolation (SCAN_LAB_ISOLATED=1 without --isolated-lab flag) also succeeds.
	passEnvOutDir := filepath.Join(tmp, "pass-env-out")
	passEnvCmd := exec.Command("bash", relLabRunnerScript,
		"--lab-dir", labDir,
		"--manifest", manifestCopy,
		"--out-dir", passEnvOutDir,
		"--scangate-bin", stubPass,
	)
	passEnvCmd.Env = append(cleanLabEnv(), envLabIsolated+"=1")
	if out, err := passEnvCmd.CombinedOutput(); err != nil {
		t.Fatalf("run-quarterly-lab with SCAN_LAB_ISOLATED=1 failed: %v\n%s", err, out)
	}
	assertQuarterlyReportPair(t, passEnvOutDir, len(exampleManifest.Samples))

	// Synthetic smoke succeeds without isolation flag and emits quarterly reports.
	passSmokeOutDir := filepath.Join(tmp, "pass-smoke-out")
	passSmokeCmd := exec.Command("bash", relLabRunnerScript,
		"--synthetic-smoke",
		"--out-dir", passSmokeOutDir,
		"--scangate-bin", stubPass,
	)
	passSmokeCmd.Env = cleanLabEnv()
	if out, err := passSmokeCmd.CombinedOutput(); err != nil {
		t.Fatalf("run-quarterly-lab --synthetic-smoke failed: %v\n%s", err, out)
	}
	assertQuarterlyReportPair(t, passSmokeOutDir, len(exampleManifest.Samples))

	callLogBytes, err := os.ReadFile(callLogPath)
	if err != nil {
		t.Fatalf("read stub call log: %v", err)
	}
	callLog := string(callLogBytes)
	if !strings.Contains(callLog, "status --json --timeout 15s --clamd-socket /tmp/test-clamd.sock") {
		t.Fatalf("expected status readiness call with timeout/socket in call log:\n%s", callLog)
	}
	if !strings.Contains(callLog, "lab-eval ") || !strings.Contains(callLog, "--synthetic-smoke") {
		t.Fatalf("expected lab-eval and --synthetic-smoke calls in call log:\n%s", callLog)
	}
}

func TestEngine2SidecarSOPAndCloudAgnostic(t *testing.T) {
	t.Parallel()

	visited := assertNoForbiddenVendorsInOps(t)
	if !visited[filepath.Clean(relEngine2SOP)] {
		t.Fatalf("vendor sweep did not visit %s", relEngine2SOP)
	}

	sopBytes, err := os.ReadFile(relEngine2SOP)
	if err != nil {
		t.Fatalf("read %s: %v", relEngine2SOP, err)
	}
	sop := string(sopBytes)

	for _, want := range []string{
		"## 1. Host-Boundary Topology",
		"## 2. Configuration Reference",
		"## 3. Filtered YARA & Review-Mode Configuration",
		"## 4. Area 4 Dual-Engine Quarterly Benchmark",
		"standard",
		"core_v4",
		"Dual-engine boundary confinement",
		"YARA Forge core",
		"<=64",
		"SUSPECT",
		"run-quarterly-lab.sh",
		"area4_dual_engine",
		"area4_targets_met",
		">= 90%",
		">= 95%",
		"0.0%",
	} {
		if !strings.Contains(sop, want) {
			t.Fatalf("%s missing required section/term %q", relEngine2SOP, want)
		}
	}

	// Verify env var and CLI flag parity directly against cmd/scangate/main.go.
	mainBytes, err := os.ReadFile(relCmdScangateMain)
	if err != nil {
		t.Fatalf("read %s: %v", relCmdScangateMain, err)
	}
	mainSrc := string(mainBytes)

	assertSOPMatchesMainSettings(
		t, relEngine2SOP, sop, mainSrc,
		`"(GATEWAY_(?:ENGINE2_[A-Z0-9_]+|REQUIRE_DUAL_ENGINE|SUSPECT_PREFIXES))"`,
		`"(engine2-[a-z0-9-]+|require-dual-engine|suspect-prefixes)"`,
		minEngine2SettingCount,
	)
	assertLoopbackIPv4AndNoSecrets(t, relEngine2SOP, sop)
}

func TestSandboxCDRSOPAndCloudAgnostic(t *testing.T) {
	t.Parallel()

	visited := assertNoForbiddenVendorsInOps(t)
	if !visited[filepath.Clean(relSandboxSOP)] {
		t.Fatalf("vendor sweep did not visit %s", relSandboxSOP)
	}

	sopBytes, err := os.ReadFile(relSandboxSOP)
	if err != nil {
		t.Fatalf("read %s: %v", relSandboxSOP, err)
	}
	sop := string(sopBytes)

	for _, want := range []string{
		"## 1. Host-Boundary Sandbox Topology & Isolation",
		"## 2. Area 5 CDR Rollout & Area 1 Rollback",
		"## 3. Configuration Reference",
		"## 4. Health Checks, Lab Verification & Operator Recovery",
		"area5_cdr",
		"area1_refuse",
		"area5_cdr_sandbox",
		"15/16",
		"AES-256-GCM",
		"GATEWAY_QUARANTINE_KEY",
		"OriginalSHA256",
		"DeliveredSHA256",
		"QuarantineRef",
		"100 MiB",
		"DefaultStreamMax",
		"GET /status",
		"POST /detonate",
		"X-Scan-Filename",
		"Zero-egress",
		"network namespace",
		"Unix domain socket",
		"127.0.0.1",
		"scangate sandbox list",
		"scangate sandbox process --once",
		"/api/sandbox/jobs",
	} {
		if !strings.Contains(sop, want) {
			t.Fatalf("%s missing required section/term %q", relSandboxSOP, want)
		}
	}

	mainBytes, err := os.ReadFile(relCmdScangateMain)
	if err != nil {
		t.Fatalf("read %s: %v", relCmdScangateMain, err)
	}
	assertSOPMatchesMainSettings(
		t, relSandboxSOP, sop, string(mainBytes),
		`"(GATEWAY_(?:AREA_MODE|SANDBOX_[A-Z0-9_]+))"`,
		`"(area-mode|sandbox-[a-z0-9-]+)"`,
		minSandboxSettingCount,
	)

	sandboxBytes, err := os.ReadFile(relCmdScangateSandbox)
	if err != nil {
		t.Fatalf("read %s: %v", relCmdScangateSandbox, err)
	}
	sandboxSrc := string(sandboxBytes)
	for _, subcmdMatch := range regexp.MustCompile(`sandboxSubcmd[A-Za-z]+\s*=\s*"([a-z]+)"`).FindAllStringSubmatch(sandboxSrc, -1) {
		wantCmd := "scangate sandbox " + subcmdMatch[1]
		if !strings.Contains(sop, wantCmd) {
			t.Errorf("%s missing CLI subcommand %q declared in %s", relSandboxSOP, wantCmd, relCmdScangateSandbox)
		}
	}

	assertLoopbackIPv4AndNoSecrets(t, relSandboxSOP, sop)
}

func assertSOPMatchesMainSettings(t *testing.T, sopPath, sop, mainSrc, envPattern, flagPattern string, minCount int) {
	t.Helper()

	envMatches := regexp.MustCompile(envPattern).FindAllStringSubmatch(mainSrc, -1)
	seenEnvs := make(map[string]bool)
	for _, m := range envMatches {
		seenEnvs[m[1]] = true
	}
	if len(seenEnvs) < minCount {
		t.Fatalf("expected at least %d env constants matching %s in %s, found %d", minCount, envPattern, relCmdScangateMain, len(seenEnvs))
	}
	for envName := range seenEnvs {
		if !strings.Contains(sop, envName) {
			t.Errorf("%s missing env var %s declared in %s", sopPath, envName, relCmdScangateMain)
		}
	}

	flagMatches := regexp.MustCompile(flagPattern).FindAllStringSubmatch(mainSrc, -1)
	seenFlags := make(map[string]bool)
	for _, m := range flagMatches {
		seenFlags["--"+m[1]] = true
	}
	if len(seenFlags) < minCount {
		t.Fatalf("expected at least %d CLI flags matching %s in %s, found %d", minCount, flagPattern, relCmdScangateMain, len(seenFlags))
	}
	for flagName := range seenFlags {
		if !strings.Contains(sop, flagName) {
			t.Errorf("%s missing CLI flag %s declared in %s", sopPath, flagName, relCmdScangateMain)
		}
	}
}

func assertLoopbackIPv4AndNoSecrets(t *testing.T, sopPath, sop string) {
	t.Helper()

	for _, ip := range ipv4Pattern.FindAllString(sop, -1) {
		if !strings.HasPrefix(ip, loopbackIPv4Prefix) {
			t.Errorf("%s contains non-loopback IPv4 literal %q", sopPath, ip)
		}
	}

	secretLiteralPattern := regexp.MustCompile(`(?i)(?:GATEWAY_ENGINE2_API_KEY|GATEWAY_SANDBOX_API_KEY|GATEWAY_QUARANTINE_KEY|GATEWAY_API_KEY|X-Api-Key|Apikey)\s*[:=]\s*["']?([A-Za-z0-9._/+=-]{8,})["']?`)
	if match := secretLiteralPattern.FindString(sop); match != "" {
		t.Errorf("%s appears to contain literal secret assignment %q", sopPath, match)
	}
}

func assertBashSyntaxAndExec(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s must have executable permission bits set (mode=%o)", path, info.Mode().Perm())
	}
	cmd := exec.Command("bash", "-n", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n %s failed: %v\n%s", path, err, out)
	}
}

func assertNoForbiddenVendorsInOps(t *testing.T) map[string]bool {
	t.Helper()
	visited := make(map[string]bool)
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		visited[filepath.Clean(path)] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if match := forbiddenVendorPattern.FindString(string(data)); match != "" {
			t.Errorf("%s contains forbidden vendor keyword %q", path, match)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk gateway/ops: %v", err)
	}
	return visited
}

func cleanLabEnv() []string {
	scrubbed := []string{envLabIsolated + "=", envLabDir + "=", envLabManifest + "=", envLabOutDir + "="}
	var out []string
	for _, entry := range os.Environ() {
		skip := false
		for _, prefix := range scrubbed {
			if strings.HasPrefix(entry, prefix) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, entry)
		}
	}
	return out
}

func assertNoQuarterlyReports(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), quarterlyReportPrefix) {
			t.Fatalf("unexpected report file created in %s: %s", dir, e.Name())
		}
	}
}

func assertQuarterlyReportPair(t *testing.T, dir string, wantSamples int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	var jsonNames, htmlNames []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, quarterlyReportPrefix) {
			continue
		}
		switch {
		case strings.HasSuffix(name, ".json"):
			jsonNames = append(jsonNames, name)
		case strings.HasSuffix(name, ".html"):
			htmlNames = append(htmlNames, name)
		}
	}
	if len(jsonNames) != 1 || len(htmlNames) != 1 {
		t.Fatalf("expected 1 JSON and 1 HTML quarterly report in %s, got json=%v html=%v", dir, jsonNames, htmlNames)
	}
	slices.Sort(jsonNames)
	rawJSON, err := os.ReadFile(filepath.Join(dir, jsonNames[0]))
	if err != nil {
		t.Fatalf("read %s: %v", jsonNames[0], err)
	}
	var rep lab.LabReport
	if err := json.Unmarshal(rawJSON, &rep); err != nil {
		t.Fatalf("decode %s: %v", jsonNames[0], err)
	}
	if rep.ReportID == "" || rep.LabID != "quarterly-lab-example" || rep.Mode != "area3_single_engine_baseline" || rep.TotalSamples != wantSamples {
		t.Fatalf("unexpected decoded LabReport %s: %+v", jsonNames[0], rep)
	}
	rawHTML, err := os.ReadFile(filepath.Join(dir, htmlNames[0]))
	if err != nil {
		t.Fatalf("read %s: %v", htmlNames[0], err)
	}
	if !strings.Contains(string(rawHTML), "<html") {
		t.Fatalf("HTML report %s missing <html tag", htmlNames[0])
	}
}

func assertNoLeftoverStagingDirs(t *testing.T, mirrorRoot string) {
	t.Helper()
	entries, err := os.ReadDir(mirrorRoot)
	if err != nil {
		t.Fatalf("readdir %s: %v", mirrorRoot, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".staging.") {
			t.Fatalf("leftover staging directory found in %s: %s", mirrorRoot, entry.Name())
		}
	}
}

func writeExecutableScript(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write stub script %s: %v", path, err)
	}
	return path
}

func decodeEvidenceFile(t *testing.T, path string) canaryEvidence {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read evidence %s: %v", path, err)
	}
	if strings.Contains(string(raw), testTokenVal) {
		t.Fatalf("evidence file %s leaked bearer token", path)
	}
	var ev canaryEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatalf("unmarshal evidence %s: %v\n%s", path, err, raw)
	}
	return ev
}
