package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
)

const (
	raceTestTimeout = 2 * time.Second
	raceStreamMax   = 10
)

type fakeClamdServer struct {
	socketPath string
	listener   net.Listener
	wg         sync.WaitGroup
	connWg     sync.WaitGroup

	mu                  sync.Mutex
	versionReply        string
	pingReply           string
	instreamReply       string
	dropNoNull          bool
	streamDropNoNull    bool
	earlyScanReply      bool
	beforeCommandReply  func()
	beforeInstreamCount func()
	instreamCalls       atomic.Int32
	lastPayload         []byte
}

func startFakeClamd(t *testing.T, versionReply, instreamReply string) *fakeClamdServer {
	t.Helper()
	sockPath := newShortSocketPath(t)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix, %q): %v", sockPath, err)
	}

	srv := &fakeClamdServer{
		socketPath:    sockPath,
		listener:      ln,
		versionReply:  versionReply,
		pingReply:     "PONG",
		instreamReply: instreamReply,
	}
	srv.wg.Add(1)
	go srv.serve()

	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

const maxUnixSocketPathBytes = 80

func newShortSocketPath(t *testing.T) string {
	t.Helper()
	// A relative socket name stays below sockaddr_un's limit even when
	// t.TempDir's absolute path is long. Cleanup closes the listener before
	// t.Chdir restores the working directory and t.TempDir removes the fixture.
	t.Chdir(t.TempDir())
	sockPath := "s.sock"
	if len(sockPath) > maxUnixSocketPathBytes {
		t.Fatalf("socket path %q exceeds %d-byte limit (%d bytes)", sockPath, maxUnixSocketPathBytes, len(sockPath))
	}
	return sockPath
}

func (s *fakeClamdServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		s.connWg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.connWg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

// waitConnectionsIdle drains any client connections queued in the socket accept
// backlog via a FIFO barrier probe before waiting for active handlers to exit.
func (s *fakeClamdServer) waitConnectionsIdle(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("unix", s.socketPath, engine.DefaultDialTimeout)
	if err != nil {
		t.Fatalf("waitConnectionsIdle dial %q: %v", s.socketPath, err)
	}
	if err := conn.SetDeadline(time.Now().Add(engine.DefaultDialTimeout)); err != nil {
		_ = conn.Close()
		t.Fatalf("waitConnectionsIdle set deadline: %v", err)
	}
	if _, err := conn.Write([]byte("zPING\x00")); err != nil {
		_ = conn.Close()
		t.Fatalf("waitConnectionsIdle write zPING: %v", err)
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		_ = conn.Close()
		t.Fatalf("waitConnectionsIdle drain probe: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("waitConnectionsIdle close probe: %v", err)
	}
	s.connWg.Wait()
}

func (s *fakeClamdServer) handleConn(c net.Conn) {
	reader := bufio.NewReader(c)
	cmd, err := reader.ReadString(0)
	if err != nil {
		return
	}
	cmd = strings.TrimRight(cmd, "\x00")

	s.mu.Lock()
	ping := s.pingReply
	ver := s.versionReply
	scanReply := s.instreamReply
	dropNoNull := s.dropNoNull
	streamDropNoNull := s.streamDropNoNull
	earlyScanReply := s.earlyScanReply
	beforeCommandReply := s.beforeCommandReply
	beforeInstreamCount := s.beforeInstreamCount
	s.mu.Unlock()

	switch cmd {
	case "zPING":
		if beforeCommandReply != nil {
			beforeCommandReply()
		}
		s.writeReply(c, ping, dropNoNull)
	case "zVERSION":
		if beforeCommandReply != nil {
			beforeCommandReply()
		}
		s.writeReply(c, ver, dropNoNull)
	case "zINSTREAM":
		if beforeInstreamCount != nil {
			beforeInstreamCount()
		}
		s.instreamCalls.Add(1)
		if earlyScanReply {
			// Close the read half before replying so the client cannot finish its upload.
			if err := c.(*net.UnixConn).CloseRead(); err != nil {
				return
			}
			s.writeReply(c, scanReply, false)
			return
		}
		payload, err := readInstreamFrames(reader)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.lastPayload = payload
		s.mu.Unlock()
		s.writeReply(c, scanReply, dropNoNull || streamDropNoNull)
	default:
		s.writeReply(c, "UNKNOWN COMMAND", dropNoNull)
	}
}

func (s *fakeClamdServer) writeReply(c net.Conn, reply string, dropNoNull bool) {
	if dropNoNull {
		_, _ = c.Write([]byte(reply))
		return
	}
	_, _ = c.Write([]byte(reply + "\x00"))
}

func readInstreamFrames(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		chunkLen := binary.BigEndian.Uint32(lenBuf[:])
		if chunkLen == 0 {
			return buf.Bytes(), nil
		}
		if _, err := io.CopyN(&buf, r, int64(chunkLen)); err != nil {
			return nil, err
		}
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent && len(f.prefix) > 0 {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, errors.New("injected read failure")
}

func TestClamdClientProtocolAndFailClosed(t *testing.T) {
	sigTime := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	verStr := "ClamAV 1.5.4/27890/" + sigTime.In(time.Local).Format(time.ANSIC)

	srv := startFakeClamd(t, verStr, "stream: OK")
	client := engine.NewClamdClient(
		srv.socketPath,
		engine.WithClock(func() time.Time { return sigTime.Add(1 * time.Hour) }),
		engine.WithTimeout(2*time.Second),
	)

	if client.Name() != "clamd" {
		t.Fatalf("Name() = %q, want %q", client.Name(), "clamd")
	}

	status := client.Status(context.Background())
	if !status.Ready || status.FreshnessLevel != engine.FreshnessOK {
		t.Fatalf("Status() = %+v, want Ready=true FreshnessLevel=ok", status)
	}
	if status.EngineVersion != "1.5.4" || status.SigVersion != "27890" {
		t.Fatalf("Status() version = (%q, %q), want (1.5.4, 27890)", status.EngineVersion, status.SigVersion)
	}

	payload := bytes.Repeat([]byte("hello-clamd-"), 8192)
	rep := client.ScanStream(context.Background(), bytes.NewReader(payload), int64(len(payload)))
	if rep.Verdict != model.VerdictClean || rep.Reason != model.ReasonNone {
		t.Fatalf("ScanStream(clean) = %+v, want CLEAN/none", rep)
	}
	if rep.Engine != "clamd" || rep.EngineVersion != "1.5.4" || rep.SigVersion != "27890" {
		t.Fatalf("ScanStream(clean) metadata = %+v, want clamd 1.5.4/27890", rep)
	}
	srv.mu.Lock()
	gotPayload := append([]byte(nil), srv.lastPayload...)
	srv.mu.Unlock()
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("server received %d bytes, want %d bytes matching payload", len(gotPayload), len(payload))
	}

	// EOF before NUL terminator in reply must fail closed as ERROR/scanner_error.
	srv.mu.Lock()
	srv.dropNoNull = true
	srv.mu.Unlock()
	eofRep := client.ScanStream(context.Background(), strings.NewReader("sample"), 6)
	if eofRep.Verdict != model.VerdictError || eofRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(no NUL terminator) = %+v, want ERROR/scanner_error", eofRep)
	}
	if eofRep.Verdict.MayReleaseClean() {
		t.Fatalf("EOF malformed reply must never allow clean release")
	}

	// Missing sig_num/timestamp in VERSION (clamd/session.c:499) must fail closed.
	srv.mu.Lock()
	srv.dropNoNull = false
	srv.versionReply = "ClamAV 1.5.4"
	srv.mu.Unlock()
	noSigStatus := client.Status(context.Background())
	if noSigStatus.Ready || noSigStatus.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("Status(missing sig/ts) = %+v, want Ready=false/unreachable", noSigStatus)
	}
	noSigRep := client.ScanStream(context.Background(), strings.NewReader("sample"), 6)
	if noSigRep.Verdict != model.VerdictError || noSigRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(missing sig/ts) = %+v, want ERROR/scanner_error", noSigRep)
	}

	// Unparseable timestamp in VERSION must fail closed.
	srv.mu.Lock()
	srv.versionReply = "ClamAV 1.5.4/27890/not-a-timestamp"
	srv.mu.Unlock()
	badTSRep := client.ScanStream(context.Background(), strings.NewReader("sample"), 6)
	if badTSRep.Verdict != model.VerdictError || badTSRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(bad timestamp) = %+v, want ERROR/scanner_error", badTSRep)
	}

	// Restore valid VERSION and test input reader failure mid-stream fails closed.
	srv.mu.Lock()
	srv.versionReply = verStr
	srv.mu.Unlock()
	readErrRep := client.ScanStream(context.Background(), &failingReader{prefix: []byte("abc")}, -1)
	if readErrRep.Verdict != model.VerdictError || readErrRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(read failure) = %+v, want ERROR/scanner_error", readErrRep)
	}

	// Unreachable socket fails closed for both Status and ScanStream.
	missingSock := filepath.Join(filepath.Dir(srv.socketPath), "does-not-exist.sock")
	downClient := engine.NewClamdClient(missingSock, engine.WithTimeout(500*time.Millisecond))
	downStatus := downClient.Status(context.Background())
	if downStatus.Ready || downStatus.FreshnessLevel != engine.FreshnessUnreachable {
		t.Fatalf("Status(missing socket) = %+v, want Ready=false/unreachable", downStatus)
	}
	downRep := downClient.ScanStream(context.Background(), strings.NewReader("sample"), 6)
	if downRep.Verdict != model.VerdictError || downRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(missing socket) = %+v, want ERROR/scanner_error", downRep)
	}
	if downRep.Verdict.MayReleaseClean() {
		t.Fatalf("unreachable socket must never allow clean release")
	}

	// Stream exceeding WithStreamMax is refused fail-closed as BLOCKED/oversize without zINSTREAM.
	srv.waitConnectionsIdle(t)
	callsBeforeCap := srv.instreamCalls.Load()
	cappedClient := engine.NewClamdClient(
		srv.socketPath,
		engine.WithClock(func() time.Time { return sigTime.Add(1 * time.Hour) }),
		engine.WithStreamMax(10),
	)
	capRep := cappedClient.ScanStream(context.Background(), strings.NewReader("0123456789ABCDEF"), 16)
	if capRep.Verdict != model.VerdictBlocked || capRep.Reason != model.ReasonOversize {
		t.Fatalf("ScanStream(over cap) = %+v, want BLOCKED/oversize", capRep)
	}
	srv.waitConnectionsIdle(t)
	if srv.instreamCalls.Load() != callsBeforeCap {
		t.Fatalf("oversize stream still sent zINSTREAM (%d -> %d)", callsBeforeCap, srv.instreamCalls.Load())
	}
}

func TestClamdReadFailureDoesNotRaceInstreamCounter(t *testing.T) {
	sigTime := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	verStr := "ClamAV 1.5.4/27890/" + sigTime.In(time.Local).Format(time.ANSIC)

	srv := startFakeClamd(t, verStr, "stream: OK")
	releaseCount := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCount) }) }
	t.Cleanup(release)
	srv.mu.Lock()
	srv.beforeInstreamCount = func() { <-releaseCount }
	srv.mu.Unlock()

	client := engine.NewClamdClient(
		srv.socketPath,
		engine.WithClock(func() time.Time { return sigTime.Add(1 * time.Hour) }),
		engine.WithTimeout(raceTestTimeout),
	)

	// Early read failure aborts client-side without reading a reply, leaving
	// the server's zINSTREAM handler running concurrently.
	readErrRep := client.ScanStream(context.Background(), &failingReader{prefix: []byte("abc")}, -1)
	if readErrRep.Verdict != model.VerdictError || readErrRep.Reason != model.ReasonScannerError {
		t.Fatalf("ScanStream(read failure) = %+v, want ERROR/scanner_error", readErrRep)
	}

	if gotCalls := srv.instreamCalls.Load(); gotCalls != 0 {
		t.Fatalf("delayed read-failure scan counted before release: %d", gotCalls)
	}
	// The idle barrier's PING releases the pending count. Without that barrier,
	// the capped scan's VERSION releases it after the baseline snapshot instead.
	srv.mu.Lock()
	srv.beforeCommandReply = release
	srv.mu.Unlock()
	srv.waitConnectionsIdle(t)
	callsBeforeCap := srv.instreamCalls.Load()
	cappedClient := engine.NewClamdClient(
		srv.socketPath,
		engine.WithClock(func() time.Time { return sigTime.Add(1 * time.Hour) }),
		engine.WithTimeout(raceTestTimeout),
		engine.WithStreamMax(raceStreamMax),
	)
	capRep := cappedClient.ScanStream(context.Background(), strings.NewReader("0123456789ABCDEF"), 16)
	if capRep.Verdict != model.VerdictBlocked || capRep.Reason != model.ReasonOversize {
		t.Fatalf("ScanStream(over cap) = %+v, want BLOCKED/oversize", capRep)
	}
	srv.waitConnectionsIdle(t)
	if gotCalls := srv.instreamCalls.Load(); gotCalls != callsBeforeCap {
		t.Fatalf("oversize stream still sent zINSTREAM (%d -> %d)", callsBeforeCap, gotCalls)
	}
	if callsBeforeCap != 1 {
		t.Fatalf("expected prior read-failure scan to record 1 zINSTREAM call before cap check, got %d", callsBeforeCap)
	}
}

func TestParseClamdReplyDistinctReasons(t *testing.T) {
	suspectPrefixes := []string{"Review.", "YARA.Suspect."}

	cases := []struct {
		name        string
		reply       string
		wantVerdict model.Verdict
		wantReason  model.Reason
		wantRule    string
	}{
		{
			name:        "clean",
			reply:       "stream: OK",
			wantVerdict: model.VerdictClean,
			wantReason:  model.ReasonNone,
		},
		{
			name:        "ole2_macros_subrule",
			reply:       "stream: Heuristics.OLE2.ContainsMacros.VBA FOUND",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonMacros,
			wantRule:    "Heuristics.OLE2.ContainsMacros.VBA",
		},
		{
			name:        "ole2_macros_exact",
			reply:       "stream: Heuristics.OLE2.ContainsMacros FOUND",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonMacros,
			wantRule:    "Heuristics.OLE2.ContainsMacros",
		},
		{
			name:        "encrypted_pdf",
			reply:       "stream: Heuristics.Encrypted.PDF FOUND",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonEncrypted,
			wantRule:    "Heuristics.Encrypted.PDF",
		},
		{
			name:        "encrypted_zip",
			reply:       "stream: Heuristics.Encrypted.Zip FOUND",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonEncrypted,
			wantRule:    "Heuristics.Encrypted.Zip",
		},
		{
			name:        "limits_exceeded",
			reply:       "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonOversize,
			wantRule:    "Heuristics.Limits.Exceeded.MaxFileSize",
		},
		{
			name:        "instream_size_limit_error",
			reply:       "INSTREAM size limit exceeded. ERROR",
			wantVerdict: model.VerdictBlocked,
			wantReason:  model.ReasonOversize,
			wantRule:    "INSTREAM.SizeLimitExceeded",
		},
		{
			name:        "suspect_review_prefix",
			reply:       "stream: Review.Feed.SuspiciousMacro FOUND",
			wantVerdict: model.VerdictSuspect,
			wantReason:  model.ReasonMalware,
			wantRule:    "Review.Feed.SuspiciousMacro",
		},
		{
			name:        "suspect_yara_prefix",
			reply:       "stream: YARA.Suspect.ObfuscatedStream FOUND",
			wantVerdict: model.VerdictSuspect,
			wantReason:  model.ReasonMalware,
			wantRule:    "YARA.Suspect.ObfuscatedStream",
		},
		{
			name:        "malware_signature",
			reply:       "stream: Win.Test.EICAR_HDB-1 FOUND",
			wantVerdict: model.VerdictInfected,
			wantReason:  model.ReasonMalware,
			wantRule:    "Win.Test.EICAR_HDB-1",
		},
		{
			name:        "empty_threat_name_fails_closed",
			reply:       "stream:  FOUND",
			wantVerdict: model.VerdictError,
			wantReason:  model.ReasonScannerError,
		},
		{
			name:        "malformed_reply_fails_closed",
			reply:       "COMMAND UNAVAILABLE",
			wantVerdict: model.VerdictError,
			wantReason:  model.ReasonScannerError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := engine.ParseClamdReply(tc.reply, suspectPrefixes)
			if got.Verdict != tc.wantVerdict || got.Reason != tc.wantReason {
				t.Fatalf("ParseClamdReply(%q) = (%s, %s), want (%s, %s)",
					tc.reply, got.Verdict, got.Reason, tc.wantVerdict, tc.wantReason)
			}
			if tc.wantRule != "" && got.ThreatRule != tc.wantRule {
				t.Fatalf("ParseClamdReply(%q) ThreatRule = %q, want %q", tc.reply, got.ThreatRule, tc.wantRule)
			}
			if !got.Reason.IsValid() || !got.Verdict.IsValid() {
				t.Fatalf("invalid verdict/reason returned: %+v", got)
			}
		})
	}
}

func TestClamdRuntimeSignatureFreshness(t *testing.T) {
	sigTime := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	verStr := "ClamAV 1.5.4/27890/" + sigTime.In(time.Local).Format(time.ANSIC)
	srv := startFakeClamd(t, verStr, "stream: OK")

	var currentTime time.Time
	client := engine.NewClamdClient(
		srv.socketPath,
		engine.WithClock(func() time.Time { return currentTime }),
	)

	steps := []struct {
		name           string
		age            time.Duration
		wantReady      bool
		wantFreshness  string
		wantVerdict    model.Verdict
		wantReason     model.Reason
		expectInstream bool
	}{
		{
			name:           "23h_ok",
			age:            23 * time.Hour,
			wantReady:      true,
			wantFreshness:  engine.FreshnessOK,
			wantVerdict:    model.VerdictClean,
			wantReason:     model.ReasonNone,
			expectInstream: true,
		},
		{
			name:           "25h_warn",
			age:            25 * time.Hour,
			wantReady:      true,
			wantFreshness:  engine.FreshnessWarn,
			wantVerdict:    model.VerdictClean,
			wantReason:     model.ReasonNone,
			expectInstream: true,
		},
		{
			name:           "49h_critical",
			age:            49 * time.Hour,
			wantReady:      true,
			wantFreshness:  engine.FreshnessCritical,
			wantVerdict:    model.VerdictClean,
			wantReason:     model.ReasonNone,
			expectInstream: true,
		},
		{
			name:           "8d_expired_fail_closed",
			age:            8 * 24 * time.Hour,
			wantReady:      false,
			wantFreshness:  engine.FreshnessExpired,
			wantVerdict:    model.VerdictError,
			wantReason:     model.ReasonStaleSignatures,
			expectInstream: false,
		},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			currentTime = sigTime.Add(step.age)
			beforeCalls := srv.instreamCalls.Load()

			st := client.Status(context.Background())
			if st.Ready != step.wantReady || st.FreshnessLevel != step.wantFreshness {
				t.Fatalf("Status() = {Ready:%v Freshness:%q}, want {Ready:%v Freshness:%q}",
					st.Ready, st.FreshnessLevel, step.wantReady, step.wantFreshness)
			}
			if st.SigAge != step.age {
				t.Fatalf("Status().SigAge = %s, want %s", st.SigAge, step.age)
			}

			rep := client.ScanStream(context.Background(), strings.NewReader("clean-doc"), 9)
			if rep.Verdict != step.wantVerdict || rep.Reason != step.wantReason {
				t.Fatalf("ScanStream() = (%s, %s), want (%s, %s)",
					rep.Verdict, rep.Reason, step.wantVerdict, step.wantReason)
			}
			afterCalls := srv.instreamCalls.Load()
			gotInstream := afterCalls > beforeCalls
			if gotInstream != step.expectInstream {
				t.Fatalf("zINSTREAM invoked = %v, want %v (before=%d after=%d)",
					gotInstream, step.expectInstream, beforeCalls, afterCalls)
			}
		})
	}

	// Verify RFC1123 timestamp also parses accurately.
	rfcVer := "ClamAV 1.5.4/27891/" + sigTime.Format(time.RFC1123)
	engVer, sigVer, parsedTS, err := engine.ParseVersionReply(rfcVer)
	if err != nil {
		t.Fatalf("ParseVersionReply(RFC1123) failed: %v", err)
	}
	if engVer != "1.5.4" || sigVer != "27891" || !parsedTS.Equal(sigTime) {
		t.Fatalf("ParseVersionReply(RFC1123) = (%q, %q, %v), want (1.5.4, 27891, %v)", engVer, sigVer, parsedTS, sigTime)
	}
}

func TestClamdScanReplyFailures(t *testing.T) {
	sigTime := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name           string
		reply          string
		early          bool
		dropTerminator bool
		verdict        model.Verdict
		reason         model.Reason
	}{
		{"early_clean_after_write_failure", "stream: OK", true, false, model.VerdictError, model.ReasonScannerError},
		{"early_stream_limit", "INSTREAM size limit exceeded. ERROR", true, false, model.VerdictBlocked, model.ReasonOversize},
		{"scan_eof_without_terminator", "stream: OK", false, true, model.VerdictError, model.ReasonScannerError},
		{"scan_malformed_reply", "NOT A SCAN RESULT", false, false, model.VerdictError, model.ReasonScannerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakeClamd(t, "ClamAV 1.5.4/27890/"+sigTime.In(time.Local).Format(time.ANSIC), tc.reply)
			srv.mu.Lock()
			srv.earlyScanReply = tc.early
			srv.streamDropNoNull = tc.dropTerminator
			srv.mu.Unlock()
			client := engine.NewClamdClient(srv.socketPath, engine.WithClock(func() time.Time { return sigTime.Add(time.Hour) }), engine.WithTimeout(2*time.Second))
			// Exceed socket buffering so an early peer shutdown reaches the write-error branch.
			payload := bytes.Repeat([]byte("x"), 4<<20)
			rep := client.ScanStream(context.Background(), bytes.NewReader(payload), int64(len(payload)))
			if rep.Verdict != tc.verdict || rep.Reason != tc.reason {
				t.Fatalf("ScanStream = %+v, want %s/%s", rep, tc.verdict, tc.reason)
			}
			if srv.instreamCalls.Load() != 1 {
				t.Fatal("failure must occur during INSTREAM, after successful VERSION")
			}
			if tc.name == "early_clean_after_write_failure" && !strings.Contains(rep.Detail, "stopped accepting INSTREAM data") {
				t.Fatalf("expected write failure, got %+v", rep)
			}
			if tc.dropTerminator && !strings.Contains(rep.Detail, "incomplete or missing reply") {
				t.Fatalf("expected scan reply read failure, got %+v", rep)
			}
		})
	}
}

func TestClamdLocalTimestampFreshness(t *testing.T) {
	originalLocal := time.Local
	t.Cleanup(func() { time.Local = originalLocal })
	// cli_ctime uses the daemon's local zone, including on hosts whose local zone is not UTC.
	time.Local = time.FixedZone("KHT", 7*60*60)
	sigTime := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	version := "ClamAV 1.5.4/27890/" + sigTime.In(time.Local).Format(time.ANSIC)
	_, _, parsed, err := engine.ParseVersionReply(version)
	if err != nil || !parsed.Equal(sigTime) {
		t.Fatalf("local VERSION timestamp = %v, %v; want %v", parsed, err, sigTime)
	}
	srv := startFakeClamd(t, version, "stream: OK")
	actualAge := 7*24*time.Hour + time.Hour
	client := engine.NewClamdClient(srv.socketPath, engine.WithClock(func() time.Time { return sigTime.Add(actualAge) }))
	status := client.Status(context.Background())
	if status.Ready || status.FreshnessLevel != engine.FreshnessExpired || status.SigAge != actualAge {
		t.Fatalf("local VERSION must expire at true age: %+v", status)
	}
	rep := client.ScanStream(context.Background(), strings.NewReader("sample"), 6)
	if rep.Verdict != model.VerdictError || rep.Reason != model.ReasonStaleSignatures || srv.instreamCalls.Load() != 0 {
		t.Fatalf("expired local VERSION must prevent streaming: %+v", rep)
	}
}
