package engine_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
)

type stubMultiEngine struct {
	name      string
	statusFn  func(ctx context.Context) engine.StatusInfo
	scanFn    func(ctx context.Context, r io.Reader, size int64) engine.EngineReport
	scanCalls atomic.Int32
}

func (s *stubMultiEngine) Name() string {
	return s.name
}

func (s *stubMultiEngine) Status(ctx context.Context) engine.StatusInfo {
	if s.statusFn != nil {
		return s.statusFn(ctx)
	}
	return engine.StatusInfo{
		Engine:         s.name,
		Ready:          true,
		EngineVersion:  "1.0",
		SigVersion:     "sig-1",
		FreshnessLevel: engine.FreshnessOK,
		Detail:         "ready",
	}
}

func (s *stubMultiEngine) ScanStream(ctx context.Context, r io.Reader, size int64) engine.EngineReport {
	s.scanCalls.Add(1)
	if s.scanFn != nil {
		return s.scanFn(ctx, r, size)
	}
	return engine.EngineReport{
		Engine:  s.name,
		Verdict: model.VerdictClean,
		Reason:  model.ReasonNone,
	}
}

func TestMultiEngineConcurrentAndVoteRule(t *testing.T) {
	t.Run("constructor_validation", func(t *testing.T) {
		if _, err := engine.NewMultiEngine(); err == nil {
			t.Fatal("NewMultiEngine() succeeded with zero engines, want error")
		}
		if _, err := engine.NewMultiEngine(&stubMultiEngine{name: "e1"}, nil); err == nil {
			t.Fatal("NewMultiEngine() succeeded with nil engine, want error")
		}
		var typedNil *engine.ClamdClient
		if _, err := engine.NewMultiEngine(&stubMultiEngine{name: "e1"}, typedNil); err == nil {
			t.Fatal("NewMultiEngine() succeeded with typed nil *ClamdClient, want error")
		}
	})

	t.Run("full_vote_matrix_concurrent_byte_parity", func(t *testing.T) {
		type voteCase struct {
			verdict model.Verdict
			reason  model.Reason
			rule    string
			detail  string
			rank    int
		}
		cases := []voteCase{
			{verdict: model.VerdictClean, reason: model.ReasonNone, rule: "", detail: "clean", rank: 1},
			{verdict: model.VerdictSuspect, reason: model.ReasonMalware, rule: "YARA.Review.Heuristic", detail: "review hit", rank: 2},
			{verdict: model.VerdictError, reason: model.ReasonScannerError, rule: "", detail: "sidecar timeout", rank: 3},
			{verdict: model.VerdictBlocked, reason: model.ReasonMacros, rule: "Heuristics.OLE2.ContainsMacros", detail: "macro blocked", rank: 4},
			{verdict: model.VerdictInfected, reason: model.ReasonMalware, rule: "Win.Trojan.Test", detail: "malware detected", rank: 5},
		}

		payload := []byte("dual-engine-identical-payload-0123456789abcdef")
		ts1 := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
		ts2 := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)

		for _, c1 := range cases {
			for _, c2 := range cases {
				name := fmt.Sprintf("%s_vs_%s", c1.verdict, c2.verdict)
				t.Run(name, func(t *testing.T) {
					var entered atomic.Int32
					bothEntered := make(chan struct{})

					makeStub := func(engName, engVer, sigVer string, sigTS time.Time, vc voteCase, gotBytes *[]byte) *stubMultiEngine {
						return &stubMultiEngine{
							name: engName,
							scanFn: func(ctx context.Context, r io.Reader, size int64) engine.EngineReport {
								if entered.Add(1) == 2 {
									close(bothEntered)
								}
								select {
								case <-bothEntered:
								case <-time.After(2 * time.Second):
									return engine.EngineReport{
										Engine:  engName,
										Verdict: model.VerdictError,
										Reason:  model.ReasonScannerError,
										Detail:  "engines did not execute concurrently",
									}
								}
								raw, err := io.ReadAll(r)
								if err != nil {
									return engine.EngineReport{
										Engine:  engName,
										Verdict: model.VerdictError,
										Reason:  model.ReasonScannerError,
										Detail:  err.Error(),
									}
								}
								*gotBytes = raw
								if size != int64(len(payload)) {
									return engine.EngineReport{
										Engine:  engName,
										Verdict: model.VerdictError,
										Reason:  model.ReasonScannerError,
										Detail:  fmt.Sprintf("size mismatch: got %d want %d", size, len(payload)),
									}
								}
								return engine.EngineReport{
									Engine:        engName,
									EngineVersion: engVer,
									SigVersion:    sigVer,
									SigTimestamp:  sigTS,
									Verdict:       vc.verdict,
									Reason:        vc.reason,
									ThreatRule:    vc.rule,
									Detail:        vc.detail,
								}
							},
						}
					}

					var got1, got2 []byte
					e1 := makeStub("clamd", "1.5.4", "27000", ts1, c1, &got1)
					e2 := makeStub("engine2", "2.4.0", "20261116.1", ts2, c2, &got2)

					me, err := engine.NewMultiEngine(e1, e2)
					if err != nil {
						t.Fatalf("NewMultiEngine() failed: %v", err)
					}
					if me.Name() != engine.MultiEngineName {
						t.Fatalf("Name() = %q, want %q", me.Name(), engine.MultiEngineName)
					}

					rep := me.ScanStream(context.Background(), bytes.NewBuffer(payload), int64(len(payload)))
					want := c1
					if c2.rank > c1.rank {
						want = c2
					}
					if rep.Verdict != want.verdict || rep.Reason != want.reason || rep.ThreatRule != want.rule {
						t.Fatalf("combined verdict/reason/rule = (%s, %s, %q), want (%s, %s, %q); detail=%q",
							rep.Verdict, rep.Reason, rep.ThreatRule, want.verdict, want.reason, want.rule, rep.Detail)
					}
					if !bytes.Equal(got1, payload) || !bytes.Equal(got2, payload) {
						t.Fatalf("byte mismatch across engines: len(got1)=%d len(got2)=%d want=%d", len(got1), len(got2), len(payload))
					}
					if len(rep.SubReports) != 2 || rep.SubReports[0].Engine != "clamd" || rep.SubReports[1].Engine != "engine2" {
						t.Fatalf("SubReports = %+v, want [clamd, engine2]", rep.SubReports)
					}
					if rep.SubReports[0].Verdict != c1.verdict || rep.SubReports[1].Verdict != c2.verdict {
						t.Fatalf("SubReports verdicts = (%s, %s), want (%s, %s)",
							rep.SubReports[0].Verdict, rep.SubReports[1].Verdict, c1.verdict, c2.verdict)
					}
					if !strings.Contains(rep.EngineVersion, "1.5.4") || !strings.Contains(rep.EngineVersion, "2.4.0") {
						t.Fatalf("EngineVersion = %q, want both 1.5.4 and 2.4.0", rep.EngineVersion)
					}
					if !strings.Contains(rep.SigVersion, "27000") || !strings.Contains(rep.SigVersion, "20261116.1") {
						t.Fatalf("SigVersion = %q, want both 27000 and 20261116.1", rep.SigVersion)
					}
					if !rep.SigTimestamp.Equal(ts2) {
						t.Fatalf("SigTimestamp = %s, want oldest %s", rep.SigTimestamp, ts2)
					}
					if rep.Detail == "" {
						t.Fatal("combined Detail must not be empty")
					}
				})
			}
		}
	})

	t.Run("seekable_os_file_and_large_unseekable_spill", func(t *testing.T) {
		dir := t.TempDir()
		filePath := filepath.Join(dir, "sample.bin")
		prefix := []byte("HDR:")
		body := bytes.Repeat([]byte("A1B2C3D4"), 1024)
		full := append(append([]byte(nil), prefix...), body...)
		if err := os.WriteFile(filePath, full, 0o600); err != nil {
			t.Fatalf("WriteFile(%q): %v", filePath, err)
		}

		f, err := os.Open(filePath)
		if err != nil {
			t.Fatalf("Open(%q): %v", filePath, err)
		}
		defer f.Close()

		// Advance past prefix so we verify SectionReader starts from the caller's current offset.
		if _, err := f.Seek(int64(len(prefix)), io.SeekStart); err != nil {
			t.Fatalf("Seek: %v", err)
		}

		var mu sync.Mutex
		seen := make(map[string][]byte)
		makeRecorder := func(name string) *stubMultiEngine {
			return &stubMultiEngine{
				name: name,
				scanFn: func(_ context.Context, r io.Reader, size int64) engine.EngineReport {
					raw, readErr := io.ReadAll(r)
					if readErr != nil {
						return engine.EngineReport{Engine: name, Verdict: model.VerdictError, Reason: model.ReasonScannerError, Detail: readErr.Error()}
					}
					mu.Lock()
					seen[name] = raw
					mu.Unlock()
					return engine.EngineReport{
						Engine:        name,
						EngineVersion: "1.0",
						SigVersion:    "s1",
						Verdict:       model.VerdictClean,
						Reason:        model.ReasonNone,
						Detail:        fmt.Sprintf("read %d (size=%d)", len(raw), size),
					}
				},
			}
		}

		me, err := engine.NewMultiEngine(makeRecorder("e1"), makeRecorder("e2"))
		if err != nil {
			t.Fatalf("NewMultiEngine() failed: %v", err)
		}
		rep := me.ScanStream(context.Background(), f, int64(len(body)))
		if rep.Verdict != model.VerdictClean {
			t.Fatalf("ScanStream(*os.File) = %+v, want CLEAN", rep)
		}
		if !bytes.Equal(seen["e1"], body) || !bytes.Equal(seen["e2"], body) {
			t.Fatalf("seekable *os.File bytes differed across engines: e1=%d e2=%d want=%d", len(seen["e1"]), len(seen["e2"]), len(body))
		}

		// Large unseekable stream (>4 MiB spill threshold) exercises temp-file fan-out & cleanup.
		largePayload := bytes.Repeat([]byte("Z9Y8X7W6"), (5<<20)/8)
		seen = make(map[string][]byte)
		repLarge := me.ScanStream(context.Background(), bytes.NewBuffer(largePayload), int64(len(largePayload)))
		if repLarge.Verdict != model.VerdictClean {
			t.Fatalf("ScanStream(5MiB unseekable) = %+v, want CLEAN", repLarge)
		}
		if !bytes.Equal(seen["e1"], largePayload) || !bytes.Equal(seen["e2"], largePayload) {
			t.Fatalf("5MiB unseekable bytes differed across engines: e1=%d e2=%d want=%d", len(seen["e1"]), len(seen["e2"]), len(largePayload))
		}
	})

	t.Run("oversize_nil_cancelled_and_read_error_fail_closed", func(t *testing.T) {
		e1 := &stubMultiEngine{name: "clamd"}
		e2 := &stubMultiEngine{name: "engine2"}
		me, err := engine.NewMultiEngine(e1, e2)
		if err != nil {
			t.Fatalf("NewMultiEngine() failed: %v", err)
		}

		declaredOver := me.ScanStream(context.Background(), strings.NewReader("tiny"), engine.DefaultStreamMax+1)
		if declaredOver.Verdict != model.VerdictBlocked || declaredOver.Reason != model.ReasonOversize {
			t.Fatalf("declared oversize = %+v, want BLOCKED/oversize", declaredOver)
		}

		streamOver := me.ScanStream(context.Background(), io.LimitReader(zeroStreamReader{}, engine.DefaultStreamMax+1), -1)
		if streamOver.Verdict != model.VerdictBlocked || streamOver.Reason != model.ReasonOversize {
			t.Fatalf("stream oversize = %+v, want BLOCKED/oversize", streamOver)
		}

		nilRep := me.ScanStream(context.Background(), nil, 0)
		if nilRep.Verdict != model.VerdictError || nilRep.Reason != model.ReasonScannerError {
			t.Fatalf("nil reader = %+v, want ERROR/scanner_error", nilRep)
		}

		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		cancelRep := me.ScanStream(cancelledCtx, strings.NewReader("abc"), 3)
		if cancelRep.Verdict != model.VerdictError || cancelRep.Reason != model.ReasonScannerError {
			t.Fatalf("cancelled ctx = %+v, want ERROR/scanner_error", cancelRep)
		}

		readErrRep := me.ScanStream(context.Background(), &errAfterBytesReader{data: []byte("abc"), err: errors.New("broken pipe")}, -1)
		if readErrRep.Verdict != model.VerdictError || readErrRep.Reason != model.ReasonScannerError {
			t.Fatalf("reader error = %+v, want ERROR/scanner_error", readErrRep)
		}

		if e1.scanCalls.Load() != 0 || e2.scanCalls.Load() != 0 {
			t.Fatalf("fail-closed pre-scan checks invoked child engines (%d, %d)", e1.scanCalls.Load(), e2.scanCalls.Load())
		}
	})

	t.Run("combine_reports_edges_and_single_engine_wrapper", func(t *testing.T) {
		empty := engine.CombineReports(nil)
		if empty.Verdict != model.VerdictError || empty.Reason != model.ReasonScannerError {
			t.Fatalf("CombineReports(nil) = %+v, want ERROR/scanner_error", empty)
		}

		invalidChild := engine.CombineReports([]engine.EngineReport{
			{Engine: "clamd", Verdict: model.VerdictClean},
			{Engine: "engine2", Verdict: model.Verdict("BOGUS")},
		})
		if invalidChild.Verdict != model.VerdictError || invalidChild.Reason != model.ReasonScannerError {
			t.Fatalf("CombineReports(invalid verdict) = %+v, want ERROR/scanner_error", invalidChild)
		}

		single := engine.CombineReports([]engine.EngineReport{
			{Engine: "clamd", EngineVersion: "1.5.4", SigVersion: "27000", Verdict: model.VerdictClean, Detail: "ok"},
		})
		if single.Engine != "clamd" || single.Verdict != model.VerdictClean || len(single.SubReports) != 1 {
			t.Fatalf("CombineReports(single) = %+v, want Engine=clamd CLEAN SubReports=1", single)
		}

		soloStub := &stubMultiEngine{
			name: "solo",
			scanFn: func(_ context.Context, r io.Reader, _ int64) engine.EngineReport {
				raw, _ := io.ReadAll(r)
				return engine.EngineReport{
					EngineVersion: "3.0",
					SigVersion:    "99",
					Verdict:       model.VerdictClean,
					Reason:        model.ReasonNone,
					Detail:        fmt.Sprintf("solo read %d", len(raw)),
				}
			},
		}
		soloMulti, err := engine.NewMultiEngine(soloStub)
		if err != nil {
			t.Fatalf("NewMultiEngine(solo) failed: %v", err)
		}
		if soloMulti.Name() != "solo" {
			t.Fatalf("soloMulti.Name() = %q, want %q", soloMulti.Name(), "solo")
		}
		soloRep := soloMulti.ScanStream(context.Background(), strings.NewReader("hello"), 5)
		if soloRep.Engine != "solo" || soloRep.Verdict != model.VerdictClean || soloRep.Detail != "solo read 5" {
			t.Fatalf("soloMulti.ScanStream = %+v", soloRep)
		}
	})
}

func TestMultiEngineStatusAggregation(t *testing.T) {
	tsNew := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	tsOld := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		st1       engine.StatusInfo
		st2       engine.StatusInfo
		wantReady bool
		wantLevel string
	}{
		{
			name:      "both_ok",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, EngineVersion: "1.5.4", SigVersion: "27000", SigTimestamp: tsNew, SigAge: 2 * time.Hour, FreshnessLevel: engine.FreshnessOK, Detail: "ok"},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: true, EngineVersion: "2.4.0", SigVersion: "20261117.1", SigTimestamp: tsOld, SigAge: 20 * time.Hour, FreshnessLevel: engine.FreshnessOK, Detail: "ok"},
			wantReady: true,
			wantLevel: engine.FreshnessOK,
		},
		{
			name:      "ok_and_warn",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, SigAge: 2 * time.Hour, FreshnessLevel: engine.FreshnessOK},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: true, SigAge: 30 * time.Hour, FreshnessLevel: engine.FreshnessWarn},
			wantReady: true,
			wantLevel: engine.FreshnessWarn,
		},
		{
			name:      "warn_and_critical",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, SigAge: 30 * time.Hour, FreshnessLevel: engine.FreshnessWarn},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: true, SigAge: 50 * time.Hour, FreshnessLevel: engine.FreshnessCritical},
			wantReady: true,
			wantLevel: engine.FreshnessCritical,
		},
		{
			name:      "critical_and_unreachable",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, SigAge: 50 * time.Hour, FreshnessLevel: engine.FreshnessCritical},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: false, FreshnessLevel: engine.FreshnessUnreachable, Detail: "connection refused"},
			wantReady: false,
			wantLevel: engine.FreshnessUnreachable,
		},
		{
			name:      "unreachable_and_expired",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: false, FreshnessLevel: engine.FreshnessUnreachable},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: false, SigAge: 8 * 24 * time.Hour, FreshnessLevel: engine.FreshnessExpired},
			wantReady: false,
			wantLevel: engine.FreshnessExpired,
		},
		{
			name:      "child_age_over_7d_forces_expired_even_if_child_claims_ready",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, SigAge: 1 * time.Hour, FreshnessLevel: engine.FreshnessOK},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: true, SigAge: 8 * 24 * time.Hour, FreshnessLevel: engine.FreshnessOK},
			wantReady: false,
			wantLevel: engine.FreshnessExpired,
		},
		{
			name:      "unknown_freshness_level_fails_closed",
			st1:       engine.StatusInfo{Engine: "clamd", Ready: true, FreshnessLevel: engine.FreshnessOK},
			st2:       engine.StatusInfo{Engine: "engine2", Ready: true, FreshnessLevel: "mystery"},
			wantReady: false,
			wantLevel: engine.FreshnessUnreachable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e1 := &stubMultiEngine{name: "clamd", statusFn: func(context.Context) engine.StatusInfo { return tc.st1 }}
			e2 := &stubMultiEngine{name: "engine2", statusFn: func(context.Context) engine.StatusInfo { return tc.st2 }}

			me, err := engine.NewMultiEngine(e1, e2)
			if err != nil {
				t.Fatalf("NewMultiEngine() failed: %v", err)
			}
			got := me.Status(context.Background())
			if got.Ready != tc.wantReady || got.FreshnessLevel != tc.wantLevel {
				t.Fatalf("Status() = (Ready=%v, FreshnessLevel=%q), want (Ready=%v, FreshnessLevel=%q); detail=%q",
					got.Ready, got.FreshnessLevel, tc.wantReady, tc.wantLevel, got.Detail)
			}
			if got.Engine != engine.MultiEngineName {
				t.Fatalf("Status().Engine = %q, want %q", got.Engine, engine.MultiEngineName)
			}
			if len(got.SubStatuses) != 2 || got.SubStatuses[0].Engine != "clamd" || got.SubStatuses[1].Engine != "engine2" {
				t.Fatalf("SubStatuses = %+v, want [clamd, engine2]", got.SubStatuses)
			}
		})
	}

	t.Run("status_runs_concurrently_and_aggregates_versions", func(t *testing.T) {
		var entered atomic.Int32
		bothEntered := make(chan struct{})

		makeConcurrentStatus := func(name, engVer, sigVer string, sigTS time.Time, age time.Duration) *stubMultiEngine {
			return &stubMultiEngine{
				name: name,
				statusFn: func(context.Context) engine.StatusInfo {
					if entered.Add(1) == 2 {
						close(bothEntered)
					}
					select {
					case <-bothEntered:
					case <-time.After(2 * time.Second):
						return engine.StatusInfo{Engine: name, Ready: false, FreshnessLevel: engine.FreshnessUnreachable, Detail: "sequential status"}
					}
					return engine.StatusInfo{
						Ready:          true,
						EngineVersion:  engVer,
						SigVersion:     sigVer,
						SigTimestamp:   sigTS,
						SigAge:         age,
						FreshnessLevel: engine.FreshnessOK,
						Detail:         "ok",
					}
				},
			}
		}

		e1 := makeConcurrentStatus("clamd", "1.5.4", "27000", tsNew, 2*time.Hour)
		e2 := makeConcurrentStatus("engine2", "2.4.0", "20261116.1", tsOld, 20*time.Hour)
		me, err := engine.NewMultiEngine(e1, e2)
		if err != nil {
			t.Fatalf("NewMultiEngine() failed: %v", err)
		}

		st := me.Status(context.Background())
		if !st.Ready || st.FreshnessLevel != engine.FreshnessOK {
			t.Fatalf("Status() = %+v, want Ready=true FreshnessOK", st)
		}
		if st.SigAge != 20*time.Hour || !st.SigTimestamp.Equal(tsOld) {
			t.Fatalf("SigAge/SigTimestamp = (%s, %s), want (20h, %s)", st.SigAge, st.SigTimestamp, tsOld)
		}
		if !strings.Contains(st.EngineVersion, "1.5.4") || !strings.Contains(st.EngineVersion, "2.4.0") {
			t.Fatalf("EngineVersion = %q, want both 1.5.4 and 2.4.0", st.EngineVersion)
		}
		if !strings.Contains(st.SigVersion, "27000") || !strings.Contains(st.SigVersion, "20261116.1") {
			t.Fatalf("SigVersion = %q, want both 27000 and 20261116.1", st.SigVersion)
		}

		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		down := me.Status(cancelled)
		if down.Ready || down.FreshnessLevel != engine.FreshnessUnreachable {
			t.Fatalf("Status(cancelled) = %+v, want Ready=false FreshnessUnreachable", down)
		}
	})
}

func TestMultiEngineClamdAndHTTPEngineIntegration(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	freshReply := "ClamAV 1.5.4/27000/" + now.Add(-2*time.Hour).Format(time.ANSIC)
	clamdSrv := startFakeClamd(t, freshReply, "stream: OK")

	var mu sync.Mutex
	var sidecarStatusBody string
	var sidecarScanBody string
	var sidecarLastPayload []byte

	sidecarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		if r.URL.Path == "/file" {
			sidecarLastPayload = body
		}
		curStatus := sidecarStatusBody
		curScan := sidecarScanBody
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/readyz":
			_, _ = io.WriteString(w, curStatus)
		case "/file":
			_, _ = io.WriteString(w, curScan)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sidecarSrv.Close()

	clamdClient := engine.NewClamdClient(clamdSrv.socketPath, engine.WithClock(func() time.Time { return now }))
	httpClient, err := engine.NewHTTPEngineClient(engine.HTTPEngineConfig{
		Name:    "engine2",
		BaseURL: sidecarSrv.URL,
		Dialect: engine.DialectCoreV4,
		NowFunc: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHTTPEngineClient() failed: %v", err)
	}

	multi, err := engine.NewMultiEngine(clamdClient, httpClient)
	if err != nil {
		t.Fatalf("NewMultiEngine() failed: %v", err)
	}

	// Both ready -> combined ready with ClamdClient.Engine == "clamd" and HTTPEngineClient.Engine == "engine2".
	mu.Lock()
	sidecarStatusBody = `{"ready":true,"engine_version":"2.5.0","sig_version":"20261117.1","detail":"ready"}`
	sidecarScanBody = `{"engine_version":"2.5.0","sig_version":"20261117.1","scan_results":{"scan_all_result_a":"No Threat Detected"}}`
	mu.Unlock()

	st := multi.Status(context.Background())
	if !st.Ready || st.FreshnessLevel != engine.FreshnessOK {
		t.Fatalf("Status() = %+v, want Ready=true FreshnessOK", st)
	}
	if len(st.SubStatuses) != 2 || st.SubStatuses[0].Engine != engine.DefaultEngineName || st.SubStatuses[1].Engine != "engine2" {
		t.Fatalf("SubStatuses = %+v, want [clamd, engine2]", st.SubStatuses)
	}

	// Both clean on an *os.File -> CLEAN, identical bytes reached both clamd and sidecar.
	samplePath := filepath.Join(t.TempDir(), "doc.pdf")
	payload := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
	if err := os.WriteFile(samplePath, payload, 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", samplePath, err)
	}
	f, err := os.Open(samplePath)
	if err != nil {
		t.Fatalf("Open(%q): %v", samplePath, err)
	}
	defer f.Close()

	cleanRep := multi.ScanStream(context.Background(), f, int64(len(payload)))
	if cleanRep.Verdict != model.VerdictClean || cleanRep.Reason != model.ReasonNone {
		t.Fatalf("ScanStream(both clean) = %+v, want CLEAN", cleanRep)
	}
	mu.Lock()
	gotSidecar := append([]byte(nil), sidecarLastPayload...)
	mu.Unlock()
	clamdSrv.mu.Lock()
	gotClamd := append([]byte(nil), clamdSrv.lastPayload...)
	clamdSrv.mu.Unlock()
	if !bytes.Equal(gotClamd, payload) || !bytes.Equal(gotSidecar, payload) {
		t.Fatalf("payload mismatch: clamd=%q sidecar=%q want=%q", gotClamd, gotSidecar, payload)
	}

	// clamd clean + Engine 2 infected -> INFECTED.
	mu.Lock()
	sidecarScanBody = `{"engine_version":"2.5.0","sig_version":"20261117.1","scan_results":{"scan_all_result_a":"Infected","threat_found":"Trojan.Commercial.Test"}}`
	mu.Unlock()
	infRep := multi.ScanStream(context.Background(), bytes.NewReader(payload), int64(len(payload)))
	if infRep.Verdict != model.VerdictInfected || infRep.Reason != model.ReasonMalware || infRep.ThreatRule != "Trojan.Commercial.Test" {
		t.Fatalf("ScanStream(clamd clean, engine2 infected) = %+v", infRep)
	}
	if len(infRep.SubReports) != 2 || infRep.SubReports[0].Verdict != model.VerdictClean || infRep.SubReports[1].Verdict != model.VerdictInfected {
		t.Fatalf("SubReports = %+v, want [CLEAN, INFECTED]", infRep.SubReports)
	}

	// clamd expired signatures (>7d) -> Status forces Ready=false, FreshnessExpired.
	clamdSrv.mu.Lock()
	clamdSrv.versionReply = "ClamAV 1.5.4/27000/" + now.Add(-8*24*time.Hour).Format(time.ANSIC)
	clamdSrv.mu.Unlock()
	expSt := multi.Status(context.Background())
	if expSt.Ready || expSt.FreshnessLevel != engine.FreshnessExpired {
		t.Fatalf("Status(clamd 8d expired) = %+v, want Ready=false FreshnessExpired", expSt)
	}

	// Reset clamd to fresh + macro hit, close Engine 2 sidecar -> BLOCKED > ERROR.
	clamdSrv.mu.Lock()
	clamdSrv.versionReply = freshReply
	clamdSrv.instreamReply = "stream: Heuristics.OLE2.ContainsMacros.vba FOUND"
	clamdSrv.mu.Unlock()
	sidecarSrv.Close()

	blockedOverErr := multi.ScanStream(context.Background(), bytes.NewReader(payload), int64(len(payload)))
	if blockedOverErr.Verdict != model.VerdictBlocked || blockedOverErr.Reason != model.ReasonMacros {
		t.Fatalf("ScanStream(clamd blocked, engine2 unreachable) = %+v, want BLOCKED/macros", blockedOverErr)
	}
	if blockedOverErr.SubReports[1].Verdict != model.VerdictError {
		t.Fatalf("SubReports[1] = %+v, want ERROR when sidecar unreachable", blockedOverErr.SubReports[1])
	}

	// clamd clean + Engine 2 unreachable -> ERROR > CLEAN (fail closed).
	clamdSrv.mu.Lock()
	clamdSrv.instreamReply = "stream: OK"
	clamdSrv.mu.Unlock()
	errOverClean := multi.ScanStream(context.Background(), bytes.NewReader(payload), int64(len(payload)))
	if errOverClean.Verdict != model.VerdictError || errOverClean.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(clamd clean, engine2 unreachable) = %+v, want ERROR/scanner_error", errOverClean)
	}

	downSt := multi.Status(context.Background())
	if downSt.Ready || downSt.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("Status(engine2 unreachable) = %+v, want Ready=false FreshnessUnreachable", downSt)
	}
}
