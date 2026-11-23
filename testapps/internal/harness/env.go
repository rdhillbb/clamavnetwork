// Package harness manages live clamd and scangate subprocesses, refreshed
// signature database caches, ephemeral loopback ports, and an isolated stale
// clamd socket probe for end-to-end tests and the interactive web demo.
package harness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"testapps/internal/fixtures"
	"testapps/internal/wire"
)

const (
	dirPerm  = 0o750
	filePerm = 0o640

	// macOS sockaddr_un.sun_path is 104 bytes including the trailing NUL.
	maxUnixSocketPathLen = 104
	dbRefreshThreshold   = 6 * 24 * time.Hour
	staleProbeAge        = 8 * 24 * time.Hour
	quarantineKeyBytes   = 32
	cvdHeaderBytes       = 512
	cvdMinFields         = 9
	cvdEpochField        = 8
	cvdDateField         = 1
	mockCommandMaxBytes  = 1024
	clamdLogTailBytes    = 2048
	maxTCPPort           = 65535

	clamdStartTimeout    = 60 * time.Second
	scangateStartTimeout = 30 * time.Second
	freshclamTimeout     = 120 * time.Second
	readyPollInterval    = 100 * time.Millisecond
	socketDialTimeout    = 2 * time.Second
	processStopTimeout   = 5 * time.Second
	maxLogBufferBytes    = 64 * 1024

	cacheAppDir         = "scangate-testapps"
	cacheDBSubdir       = "db"
	envDBCacheDir       = "TESTAPPS_CLAMD_DB_DIR"
	defaultLoopbackBind = "127.0.0.1:0"

	scangateBinaryName      = "scangate"
	scangateListeningPrefix = "scangate listening "
	clamdSocketFilename     = "clamd.sock"
	clamdConfFilename       = "clamd.conf"
	clamdLogFilename        = "clamd.log"
	freshclamConfFilename   = "freshclam.conf"
	gatewayDataSubdir       = "gateway-data"
	customStagingSubdir     = "custom"
	customStageTempPattern  = ".custom-stage-*"
	hiddenEntryPrefix       = "."

	clamdPingCmd           = "PING"
	clamdVersionCmd        = "VERSION"
	clamdInstreamCmd       = "INSTREAM"
	clamdPongReply         = "PONG"
	clamdMockVersionPrefix = "ClamAV 1.5.4/27500/"
	clamdMockInstreamErr   = "stream: stale probe rejects INSTREAM ERROR"

	cvdHeaderPrefix          = "ClamAV-VDB:"
	cvdTimeLayout            = "02 Jan 2006 15-04 -0700"
	cvdSingleDigitTimeLayout = "2 Jan 2006 15-04 -0700"
	dailyCVDName             = "daily.cvd"
	dailyCLDName             = "daily.cld"
	mainCVDName              = "main.cvd"
	mainCLDName              = "main.cld"
	bytecodeCVDName          = "bytecode.cvd"
	bytecodeCLDName          = "bytecode.cld"
)

var (
	relClamdBin     = filepath.Join("scantest", ".runtime", "clamav", "sbin", "clamd")
	relFreshclamBin = filepath.Join("scantest", ".runtime", "clamav", "bin", "freshclam")
	relCertsDir     = filepath.Join("scantest", ".runtime", "clamav", "etc", "certs")
	relSeedDBDir    = filepath.Join("scantest", ".runtime", "db")
	relGatewayDir   = "gateway"
	relScangateMain = filepath.Join("gateway", "cmd", "scangate", "main.go")

	scangateBuildOnce sync.Once
	builtScangateBin  string
	builtScangateErr  error

	freshclamMu sync.Mutex
)

// ProcessConfig configures a live or probe-attached clamd + scangate serve stack.
type ProcessConfig struct {
	RuntimeDir        string
	DBDir             string
	ClamdSocket       string
	HTTPAddr          string
	GRPCAddr          string
	APIKey            string
	CustomDocsDir     string
	RequireFreshClamd bool
	SkipReadyWait     bool
	ZeroRetention     bool
}

// Options configures StartStack for automated tests.
type Options struct {
	APIKey            string
	ClamdSocket       string
	HTTPAddr          string
	GRPCAddr          string
	RequireFreshClamd bool
	SkipReadyWait     bool
	ZeroRetention     bool
}

// ProcessStack holds handles and pure-wire clients for a running clamd + scangate stack.
type ProcessStack struct {
	ClamdSocket     string
	HTTPAddr        string
	GRPCAddr        string
	APIKey          string
	ScangateBin     string
	StagingRoot     string
	Fixtures        fixtures.Manifest
	CustomDocsPaths []string
	REST            *wire.RESTClient
	GRPC            *wire.GRPCClient

	mu             sync.Mutex
	closed         bool
	grpcConn       *grpc.ClientConn
	clamdCmd       *exec.Cmd
	clamdDone      chan error
	scangateCmd    *exec.Cmd
	scangateDone   chan error
	socketDir      string
	ownedRuntime   bool
	runtimeDirPath string
}

// BuildScangate compiles ../gateway/cmd/scangate with CGO_ENABLED=0 into dir
// (or a new temporary directory when dir is empty) and returns the binary path.
func BuildScangate(dir string) (string, error) {
	repoRoot, err := findRepoRoot()
	if err != nil {
		return "", fmt.Errorf("build scangate: %w", err)
	}
	targetDir := strings.TrimSpace(dir)
	if targetDir == "" {
		targetDir, err = os.MkdirTemp("", "sg-bin-")
		if err != nil {
			return "", fmt.Errorf("build scangate: create temp dir: %w", err)
		}
	} else {
		targetDir, err = filepath.Abs(targetDir)
		if err != nil {
			return "", fmt.Errorf("build scangate: resolve target dir %q: %w", dir, err)
		}
		if err := os.MkdirAll(targetDir, dirPerm); err != nil {
			return "", fmt.Errorf("build scangate: create target dir %q: %w", targetDir, err)
		}
	}

	outBin := filepath.Join(targetDir, scangateBinaryName)
	gatewayDir := filepath.Join(repoRoot, relGatewayDir)

	cmd := exec.Command("go", "-C", gatewayDir, "build", "-o", outBin, "./cmd/scangate")
	cmd.Env = setEnvOverrides(os.Environ(), map[string]string{"CGO_ENABLED": "0"})
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("build scangate (%s): %w\n%s", gatewayDir, err, strings.TrimSpace(string(out)))
	}
	return outBin, nil
}

func cachedScangateBinary() (string, error) {
	scangateBuildOnce.Do(func() {
		builtScangateBin, builtScangateErr = BuildScangate("")
	})
	return builtScangateBin, builtScangateErr
}

// EnsureFreshDB seeds cacheDir from scantest/.runtime/db if needed (without
// mutating scantest/.runtime/) and runs freshclam with CVD_CERTS_DIR whenever
// daily.cvd/daily.cld is missing or older than 6 days.
func EnsureFreshDB(cacheDir string) (string, error) {
	repoRoot, err := findRepoRoot()
	if err != nil {
		return "", fmt.Errorf("ensure fresh db: %w", err)
	}

	resolvedDir, err := resolveDBCacheDir(cacheDir)
	if err != nil {
		return "", fmt.Errorf("ensure fresh db: %w", err)
	}

	freshclamMu.Lock()
	defer freshclamMu.Unlock()

	if err := os.MkdirAll(resolvedDir, dirPerm); err != nil {
		return "", fmt.Errorf("ensure fresh db: create cache dir %q: %w", resolvedDir, err)
	}

	seedDir := filepath.Join(repoRoot, relSeedDBDir)
	if err := seedDBCache(seedDir, resolvedDir); err != nil {
		return "", fmt.Errorf("ensure fresh db: %w", err)
	}

	age, hasDaily, err := dailyDatabaseAge(resolvedDir)
	if err == nil && hasDaily && age <= dbRefreshThreshold {
		return resolvedDir, nil
	}

	freshclamBin := filepath.Join(repoRoot, relFreshclamBin)
	certsDir := filepath.Join(repoRoot, relCertsDir)
	if err := runFreshclam(freshclamBin, certsDir, resolvedDir); err != nil {
		return "", fmt.Errorf("ensure fresh db: %w", err)
	}

	return resolvedDir, nil
}

type customDocEntry struct {
	relSlash string
	info     fs.FileInfo
}

// StageCustomDocs validates customDir first (rejecting missing, non-directory,
// unreadable, empty, symlink, or special-file inputs before modifying stagingRoot),
// stages regular non-hidden files into a sibling temp directory with mode 0640,
// atomically renames into <stagingRoot>/custom, and returns sorted "custom/<rel>" paths.
func StageCustomDocs(customDir, stagingRoot string) ([]string, error) {
	trimmedCustom := strings.TrimSpace(customDir)
	if trimmedCustom == "" {
		return nil, errors.New("stage custom docs: custom directory path must not be empty")
	}
	trimmedStaging := strings.TrimSpace(stagingRoot)
	if trimmedStaging == "" {
		return nil, errors.New("stage custom docs: staging root must not be empty")
	}

	absCustom, err := filepath.Abs(trimmedCustom)
	if err != nil {
		return nil, fmt.Errorf("stage custom docs: resolve custom dir %q: %w", trimmedCustom, err)
	}
	absStaging, err := filepath.Abs(trimmedStaging)
	if err != nil {
		return nil, fmt.Errorf("stage custom docs: resolve staging root %q: %w", trimmedStaging, err)
	}

	info, err := os.Lstat(absCustom)
	if err != nil {
		return nil, fmt.Errorf("stage custom docs: stat %q: %w", absCustom, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("stage custom docs: %q must be a directory, not a symlink or special file", absCustom)
	}
	root, err := os.OpenRoot(absCustom)
	if err != nil {
		return nil, fmt.Errorf("stage custom docs: open directory %q: %w", absCustom, err)
	}
	defer root.Close()
	openedInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("stage custom docs: directory %q changed while opening (stat error: %v)", absCustom, err)
	}
	if info, err := os.Stat(absStaging); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("stage custom docs: staging root %q is not a directory (mode %s)", absStaging, info.Mode())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stage custom docs: stat staging root %q: %w", absStaging, err)
	}

	entries, err := collectCustomDocEntries(root)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("stage custom docs: directory %q contains no non-hidden regular files", absCustom)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].relSlash < entries[j].relSlash
	})

	if err := os.MkdirAll(absStaging, dirPerm); err != nil {
		return nil, fmt.Errorf("stage custom docs: create staging root %q: %w", absStaging, err)
	}
	return commitStagedCustomDocs(root, absStaging, entries)
}

func collectCustomDocEntries(root *os.Root) ([]customDocEntry, error) {
	var entries []customDocEntry
	walkErr := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("stage custom docs: walk %q: %w", path, err)
		}
		if path == "." {
			return nil
		}
		info, err := root.Lstat(path)
		if err != nil {
			return fmt.Errorf("stage custom docs: lstat %q: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("stage custom docs: symlink not allowed at %q", path)
		}
		if info.IsDir() {
			// Hidden directories are validated too, but their files are never staged.
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("stage custom docs: non-regular file %q (mode %s) is not allowed", path, info.Mode())
		}
		for _, component := range strings.Split(path, "/") {
			if strings.HasPrefix(component, hiddenEntryPrefix) {
				return nil
			}
		}
		entry := customDocEntry{relSlash: path, info: info}
		f, err := openCustomDoc(root, entry)
		if err != nil {
			return fmt.Errorf("stage custom docs: validate %q: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("stage custom docs: close %q: %w", path, err)
		}
		entries = append(entries, entry)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return entries, nil
}

func openCustomDoc(root *os.Root, entry customDocEntry) (*os.File, error) {
	// Root confines intermediate path traversal; NOFOLLOW and NONBLOCK prevent
	// a swapped final symlink or FIFO from escaping validation or hanging the copy.
	f, err := root.OpenFile(entry.relSlash, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(entry.info, info) {
		closeErr := f.Close()
		return nil, errors.Join(fmt.Errorf("source %q changed after validation (stat error: %v)", entry.relSlash, err), closeErr)
	}
	return f, nil
}

func commitStagedCustomDocs(root *os.Root, absStaging string, entries []customDocEntry) (_ []string, resultErr error) {
	targetDir := filepath.Join(absStaging, customStagingSubdir)
	// Replacing an existing tree requires multiple renames and cannot keep the
	// all-or-nothing contract. Each process stages into a fresh runtime directory.
	if _, err := os.Lstat(targetDir); err == nil {
		return nil, fmt.Errorf("stage custom docs: target %q already exists", targetDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stage custom docs: stat target %q: %w", targetDir, err)
	}
	tmpDir, err := os.MkdirTemp(absStaging, customStageTempPattern)
	if err != nil {
		return nil, fmt.Errorf("stage custom docs: create temp dir in %q: %w", absStaging, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			if err := os.RemoveAll(tmpDir); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("stage custom docs: remove temp %q: %w", tmpDir, err))
			}
		}
	}()
	if err := os.Chmod(tmpDir, dirPerm); err != nil {
		return nil, fmt.Errorf("stage custom docs: chmod temp dir %q: %w", tmpDir, err)
	}

	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		dstPath := filepath.Join(tmpDir, filepath.FromSlash(entry.relSlash))
		if err := os.MkdirAll(filepath.Dir(dstPath), dirPerm); err != nil {
			return nil, fmt.Errorf("stage custom docs: create parent dir for %q: %w", entry.relSlash, err)
		}
		if err := copyRegularFile(root, entry, dstPath, filePerm); err != nil {
			return nil, fmt.Errorf("stage custom docs: copy %q: %w", entry.relSlash, err)
		}
		paths = append(paths, customStagingSubdir+"/"+entry.relSlash)
	}
	sort.Strings(paths)

	if err := os.Rename(tmpDir, targetDir); err != nil {
		return nil, fmt.Errorf("stage custom docs: activate %q: %w", targetDir, err)
	}
	cleanupTmp = false
	return paths, nil
}

func copyRegularFile(root *os.Root, entry customDocEntry, dstPath string, perm fs.FileMode) error {
	src, err := openCustomDoc(root, entry)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

// StartProcess prepares fixtures, builds scangate once, starts clamd (unless
// cfg.ClamdSocket is supplied), starts scangate serve on loopback, and polls
// /api/status unless cfg.SkipReadyWait is true.
func StartProcess(ctx context.Context, cfg ProcessConfig) (_ *ProcessStack, resultErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for label, addr := range map[string]string{"HTTP": cfg.HTTPAddr, "gRPC": cfg.GRPCAddr} {
		if err := validateLoopbackBind(addr); err != nil {
			return nil, fmt.Errorf("start process: %s address: %w", label, err)
		}
	}
	repoRoot, err := findRepoRoot()
	if err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	scangateBin, err := cachedScangateBinary()
	if err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	runtimeDir, ownedRuntime, err := resolveRuntimeDir(cfg.RuntimeDir)
	if err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	stack := &ProcessStack{
		APIKey:         cfg.APIKey,
		ScangateBin:    scangateBin,
		ownedRuntime:   ownedRuntime,
		runtimeDirPath: runtimeDir,
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			resultErr = errors.Join(resultErr, stack.Close())
		}
	}()

	manifest, err := fixtures.GenerateAll(runtimeDir)
	if err != nil {
		return nil, fmt.Errorf("start process: generate fixtures in %q: %w", runtimeDir, err)
	}
	stack.Fixtures = manifest
	stack.StagingRoot = manifest.StagingRoot

	if cfg.CustomDocsDir != "" {
		customPaths, err := StageCustomDocs(cfg.CustomDocsDir, manifest.StagingRoot)
		if err != nil {
			return nil, fmt.Errorf("start process: %w", err)
		}
		stack.CustomDocsPaths = customPaths
	}

	if trimmedSock := strings.TrimSpace(cfg.ClamdSocket); trimmedSock != "" {
		stack.ClamdSocket = trimmedSock
	} else {
		dbDir, err := EnsureFreshDB(cfg.DBDir)
		if err != nil {
			return nil, fmt.Errorf("start process: %w", err)
		}
		if err := stack.launchClamd(ctx, repoRoot, runtimeDir, dbDir); err != nil {
			return nil, fmt.Errorf("start process: %w", err)
		}
	}

	if err := stack.launchScangate(ctx, runtimeDir, cfg); err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	grpcConn, err := grpc.NewClient(stack.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("start process: dial grpc %q: %w", stack.GRPCAddr, err)
	}
	stack.grpcConn = grpcConn
	stack.GRPC = wire.NewGRPCClient(grpcConn)
	stack.REST = &wire.RESTClient{
		BaseURL:     "http://" + stack.HTTPAddr,
		BearerToken: cfg.APIKey,
	}

	if err := stack.waitForScangateReady(ctx, cfg.SkipReadyWait, cfg.RequireFreshClamd); err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	cleanupOnErr = false
	return stack, nil
}

// StartStack wraps StartProcess for tests using t.TempDir() and registers
// t.Cleanup to shut down scangate, clamd, and temp sockets cleanly.
func StartStack(t testing.TB, opts Options) *ProcessStack {
	t.Helper()
	stack, err := StartProcess(context.Background(), ProcessConfig{
		RuntimeDir:        t.TempDir(),
		ClamdSocket:       opts.ClamdSocket,
		HTTPAddr:          opts.HTTPAddr,
		GRPCAddr:          opts.GRPCAddr,
		APIKey:            opts.APIKey,
		RequireFreshClamd: opts.RequireFreshClamd,
		SkipReadyWait:     opts.SkipReadyWait,
		ZeroRetention:     opts.ZeroRetention,
	})
	if err != nil {
		t.Fatalf("start process stack: %v", err)
	}
	t.Cleanup(func() {
		if cerr := stack.Close(); cerr != nil {
			t.Errorf("close process stack: %v", cerr)
		}
	})
	return stack
}

// Close shuts down scangate serve and any harness-started clamd process, closes
// client connections, and removes temporary runtime socket directories.
func (s *ProcessStack) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	grpcConn := s.grpcConn
	scangateCmd := s.scangateCmd
	scangateDone := s.scangateDone
	clamdCmd := s.clamdCmd
	clamdDone := s.clamdDone
	socketDir := s.socketDir
	ownedRuntime := s.ownedRuntime
	runtimeDir := s.runtimeDirPath
	s.mu.Unlock()

	var errs []error
	if grpcConn != nil {
		if err := grpcConn.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close grpc conn: %w", err))
		}
	}
	if scangateCmd != nil {
		if err := stopChildProcess("scangate", scangateCmd, scangateDone); err != nil {
			errs = append(errs, err)
		}
	}
	if clamdCmd != nil {
		if err := stopChildProcess("clamd", clamdCmd, clamdDone); err != nil {
			errs = append(errs, err)
		}
	}
	if socketDir != "" {
		if err := os.RemoveAll(socketDir); err != nil {
			errs = append(errs, fmt.Errorf("remove socket dir %q: %w", socketDir, err))
		}
	}
	if ownedRuntime && runtimeDir != "" {
		if err := os.RemoveAll(runtimeDir); err != nil {
			errs = append(errs, fmt.Errorf("remove runtime dir %q: %w", runtimeDir, err))
		}
	}
	return errors.Join(errs...)
}

// KillScangate sends SIGKILL to the scangate child only and reaps it, so a test can
// simulate a crash: Close sends SIGTERM and would give a clean shutdown instead. clamd
// keeps running. Repeated calls, and calls after Close, return nil.
func (s *ProcessStack) KillScangate() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd, done := s.scangateCmd, s.scangateDone
	if s.closed || cmd == nil || cmd.Process == nil {
		return nil
	}
	if done == nil {
		return errors.New("kill scangate: missing process waiter")
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("kill scangate pid %d: %w", cmd.Process.Pid, err)
	}
	waitErr := <-done
	// The waiter result is consumed here, so Close must not wait for this child again.
	s.scangateCmd, s.scangateDone = nil, nil
	if waitErr != nil && !exitedBySignal(waitErr, syscall.SIGKILL) {
		return fmt.Errorf("scangate pid %d exited before kill: %w", cmd.Process.Pid, waitErr)
	}
	return nil
}

// StartStaleClamdSocket starts an isolated Unix-socket responder replying PONG
// and an 8-day-old UTC VERSION string so tests can verify fail-closed >7d refusal.
func StartStaleClamdSocket(t testing.TB) string {
	t.Helper()
	socketDir, err := os.MkdirTemp("", "sg-stale-")
	if err != nil {
		t.Fatalf("create stale socket dir: %v", err)
	}
	sockPath := filepath.Join(socketDir, clamdSocketFilename)
	if len(sockPath) >= maxUnixSocketPathLen {
		_ = os.RemoveAll(socketDir)
		t.Fatalf("stale socket path %q length %d exceeds macOS AF_UNIX limit %d", sockPath, len(sockPath), maxUnixSocketPathLen)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(socketDir)
		t.Fatalf("listen stale clamd socket %q: %v", sockPath, err)
	}

	staleVersion := clamdMockVersionPrefix + time.Now().UTC().Add(-staleProbeAge).Format(time.ANSIC)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				serveMockClamdConn(c, staleVersion)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
		_ = os.RemoveAll(socketDir)
	})
	return sockPath
}

func serveMockClamdConn(conn net.Conn, versionReply string) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(socketDialTimeout))

	cmd, err := readMockClamdCommand(conn)
	if err != nil || cmd == "" {
		return
	}
	switch cmd {
	case clamdPingCmd:
		_, _ = conn.Write([]byte(clamdPongReply + "\x00"))
	case clamdVersionCmd:
		_, _ = conn.Write([]byte(versionReply + "\x00"))
	case clamdInstreamCmd:
		_, _ = conn.Write([]byte(clamdMockInstreamErr + "\x00"))
	default:
		_, _ = conn.Write([]byte("UNKNOWN COMMAND\x00"))
	}
}

func readMockClamdCommand(r io.Reader) (string, error) {
	reader := bufio.NewReader(io.LimitReader(r, mockCommandMaxBytes))
	var buf bytes.Buffer
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				break
			}
			return "", err
		}
		if b == 0 || b == '\n' {
			break
		}
		buf.WriteByte(b)
	}
	raw := strings.TrimSpace(buf.String())
	if len(raw) > 1 && (raw[0] == 'z' || raw[0] == 'n') {
		raw = raw[1:]
	}
	return strings.ToUpper(strings.TrimSpace(raw)), nil
}

func (s *ProcessStack) launchClamd(ctx context.Context, repoRoot, runtimeDir, dbDir string) error {
	socketDir, err := os.MkdirTemp("", "sg-")
	if err != nil {
		return fmt.Errorf("create clamd socket dir: %w", err)
	}
	s.socketDir = socketDir

	sockPath := filepath.Join(socketDir, clamdSocketFilename)
	if len(sockPath) >= maxUnixSocketPathLen {
		return fmt.Errorf("clamd socket path %q length %d exceeds AF_UNIX limit %d (shorten TMPDIR)", sockPath, len(sockPath), maxUnixSocketPathLen)
	}
	s.ClamdSocket = sockPath

	certsDir := filepath.Join(repoRoot, relCertsDir)
	confPath := filepath.Join(runtimeDir, clamdConfFilename)
	logPath := filepath.Join(runtimeDir, clamdLogFilename)
	confBody := renderClamdConf(dbDir, sockPath, logPath, certsDir)
	if err := os.WriteFile(confPath, []byte(confBody), filePerm); err != nil {
		return fmt.Errorf("write clamd.conf %q: %w", confPath, err)
	}

	clamdBin := filepath.Join(repoRoot, relClamdBin)
	cmd := exec.Command(clamdBin, "--config-file="+confPath)
	cmd.Env = setEnvOverrides(os.Environ(), map[string]string{
		"TZ":            "UTC",
		"CVD_CERTS_DIR": certsDir,
	})
	var outputBuf syncBuffer
	cmd.Stdout = &outputBuf
	cmd.Stderr = &outputBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start clamd %q: %w", clamdBin, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	s.clamdCmd = cmd
	s.clamdDone = done

	return waitForClamdReady(ctx, sockPath, done, &outputBuf, logPath)
}

func (s *ProcessStack) launchScangate(ctx context.Context, runtimeDir string, cfg ProcessConfig) error {
	httpBind := strings.TrimSpace(cfg.HTTPAddr)
	if httpBind == "" {
		httpBind = defaultLoopbackBind
	}
	grpcBind := strings.TrimSpace(cfg.GRPCAddr)
	if grpcBind == "" {
		grpcBind = defaultLoopbackBind
	}

	var quarantineKey string
	if !cfg.ZeroRetention {
		var err error
		quarantineKey, err = randomHexKey(quarantineKeyBytes)
		if err != nil {
			return fmt.Errorf("generate quarantine key: %w", err)
		}
	}

	dataDir := filepath.Join(runtimeDir, gatewayDataSubdir)
	if err := os.MkdirAll(dataDir, dirPerm); err != nil {
		return fmt.Errorf("create gateway data dir %q: %w", dataDir, err)
	}

	args := []string{
		"serve",
		"--http-addr", httpBind,
		"--grpc-addr", grpcBind,
		"--clamd-socket", s.ClamdSocket,
		"--data-dir", dataDir,
		"--staging-root", s.StagingRoot,
	}
	cmd := exec.Command(s.ScangateBin, args...)
	// Override gateway listener/secret/socket env vars so ambient shell vars never leak into tests.
	cmd.Env = setEnvOverrides(os.Environ(), scangateServeEnvOverrides(cfg, s.ClamdSocket, httpBind, grpcBind, dataDir, s.StagingRoot, quarantineKey))

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("pipe scangate stdout: %w", err)
	}
	var errBuf syncBuffer
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start scangate serve: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	s.scangateCmd = cmd
	s.scangateDone = done

	listenCh := make(chan [2]string, 1)
	scanErrCh := make(chan error, 1)
	go readScangateStdout(stdoutPipe, &errBuf, listenCh, scanErrCh)

	addrs, err := awaitScangateListener(ctx, scangateStartup{
		listen: listenCh,
		stdout: scanErrCh,
		done:   done,
		output: &errBuf,
	}, scangateStartTimeout)
	if err != nil {
		return err
	}
	s.HTTPAddr = addrs[0]
	s.GRPCAddr = addrs[1]
	return nil
}

// scangateStartup holds the launch signals that decide whether serve started listening.
type scangateStartup struct {
	listen <-chan [2]string
	stdout <-chan error
	// done is the single process waiter; a received result is re-queued for Close.
	done   chan error
	output *syncBuffer
}

func awaitScangateListener(ctx context.Context, st scangateStartup, timeout time.Duration) ([2]string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	stdout := st.stdout
	var stdoutErr error
	for {
		select {
		case addrs := <-st.listen:
			return addrs, nil
		case stdoutErr = <-stdout:
			if !errors.Is(stdoutErr, io.EOF) {
				return [2]string{}, fmt.Errorf("scangate serve exited before listening (%v): %s", stdoutErr, st.output.String())
			}
			// Stdout can close before stderr is copied; cmd.Wait returns only after the
			// stderr copy finishes, so the diagnostic snapshot waits for the waiter.
			stdout = nil
		case waitErr := <-st.done:
			st.done <- waitErr
			if stdoutErr != nil {
				return [2]string{}, fmt.Errorf("scangate serve exited before listening (%v; exit: %v): %s", stdoutErr, waitErr, st.output.String())
			}
			return [2]string{}, fmt.Errorf("scangate serve exited early (%v): %s", waitErr, st.output.String())
		case <-timer.C:
			return [2]string{}, fmt.Errorf("timed out waiting for scangate serve listener after %s (stdout: %v): %s", timeout, stdoutErr, st.output.String())
		case <-ctx.Done():
			return [2]string{}, fmt.Errorf("cancelled waiting for scangate serve: %w", ctx.Err())
		}
	}
}

func readScangateStdout(r io.Reader, outBuf *syncBuffer, listenCh chan<- [2]string, scanErrCh chan<- error) {
	scanner := bufio.NewScanner(r)
	sentListen := false
	for scanner.Scan() {
		line := scanner.Text()
		_, _ = outBuf.Write([]byte(line + "\n"))
		if !sentListen && strings.HasPrefix(line, scangateListeningPrefix) {
			if httpAddr, grpcAddr, ok := parseListeningLine(line); ok {
				sentListen = true
				listenCh <- [2]string{httpAddr, grpcAddr}
			}
		}
	}
	if !sentListen {
		if err := scanner.Err(); err != nil {
			scanErrCh <- err
		} else {
			scanErrCh <- io.EOF
		}
	}
}

func parseListeningLine(line string) (httpAddr, grpcAddr string, ok bool) {
	fields := strings.Fields(strings.TrimPrefix(line, scangateListeningPrefix))
	for _, field := range fields {
		if after, found := strings.CutPrefix(field, "http="); found {
			httpAddr = after
		} else if after, found := strings.CutPrefix(field, "grpc="); found {
			grpcAddr = after
		}
	}
	return httpAddr, grpcAddr, httpAddr != "" && grpcAddr != ""
}

func (s *ProcessStack) waitForScangateReady(ctx context.Context, skipReadyWait, requireFreshClamd bool) error {
	deadline := time.Now().Add(scangateStartTimeout)
	for {
		callCtx, cancel := context.WithTimeout(ctx, socketDialTimeout)
		st, code, err := s.REST.Status(callCtx)
		cancel()
		if err == nil {
			if skipReadyWait {
				if requireFreshClamd && !st.Ready {
					return fmt.Errorf("scangate status not ready (http %d, freshness=%s): %s", code, st.FreshnessLevel, st.Detail)
				}
				return nil
			}
			if code == http.StatusOK && st.Ready {
				return nil
			}
			if requireFreshClamd && st.FreshnessLevel == wire.FreshnessExpired {
				return fmt.Errorf("clamd signatures expired (http %d): %s", code, st.Detail)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for scangate /api/status (last code=%d ready=%t err=%v)", code, st.Ready, err)
		}
		select {
		case waitErr := <-s.scangateDone:
			s.scangateDone <- waitErr
			return fmt.Errorf("scangate exited during readiness check: %v", waitErr)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(readyPollInterval):
		}
	}
}

func waitForClamdReady(ctx context.Context, sockPath string, done chan error, outBuf *syncBuffer, logPath string) error {
	deadline := time.Now().Add(clamdStartTimeout)
	for {
		if pingClamdSocket(sockPath) {
			return nil
		}
		if time.Now().After(deadline) {
			logTail := readTail(logPath, clamdLogTailBytes)
			return fmt.Errorf("timed out waiting for clamd socket %q after %s (output=%q log=%q)", sockPath, clamdStartTimeout, outBuf.String(), logTail)
		}
		select {
		case waitErr := <-done:
			done <- waitErr
			logTail := readTail(logPath, clamdLogTailBytes)
			return fmt.Errorf("clamd exited early (%v) (output=%q log=%q)", waitErr, outBuf.String(), logTail)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(readyPollInterval):
		}
	}
}

func pingClamdSocket(sockPath string) bool {
	conn, err := net.DialTimeout("unix", sockPath, socketDialTimeout)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(socketDialTimeout))

	if _, err := conn.Write([]byte("z" + clamdPingCmd + "\x00")); err != nil {
		return false
	}
	reply, err := bufio.NewReader(conn).ReadString(0)
	if err != nil {
		return false
	}
	return strings.TrimRight(reply, "\x00\r\n ") == clamdPongReply
}

func stopChildProcess(name string, cmd *exec.Cmd, done <-chan error) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if done == nil {
		return fmt.Errorf("stop %s: missing process waiter", name)
	}
	// A crash before shutdown must not be mistaken for successful teardown.
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%s exited before shutdown: %w", name, err)
		}
		return nil
	default:
	}
	signalErr := cmd.Process.Signal(syscall.SIGTERM)
	if errors.Is(signalErr, os.ErrProcessDone) {
		signalErr = nil
	}
	timer := time.NewTimer(processStopTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		// Some children use the default SIGTERM disposition rather than exiting 0.
		if exitedBySignal(err, syscall.SIGTERM) {
			err = nil
		}
		if err = errors.Join(signalErr, err); err != nil {
			return fmt.Errorf("stop %s pid %d: %w", name, cmd.Process.Pid, err)
		}
		return nil
	case <-timer.C:
		if kerr := cmd.Process.Kill(); kerr != nil && !errors.Is(kerr, os.ErrProcessDone) {
			return fmt.Errorf("kill %s pid %d: %w", name, cmd.Process.Pid, kerr)
		}
		<-done
		return fmt.Errorf("stop %s pid %d: forced kill after %s (signal error: %v)", name, cmd.Process.Pid, processStopTimeout, signalErr)
	}
}

func exitedBySignal(waitErr error, sig syscall.Signal) bool {
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == sig
}

func validateLoopbackBind(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid bind %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("bind %q must use a loopback host", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > maxTCPPort {
		return fmt.Errorf("bind %q must use a numeric TCP port", addr)
	}
	return nil
}

func renderClamdConf(dbDir, sockPath, logPath, certsDir string) string {
	lines := []string{
		"DatabaseDirectory " + dbDir,
		"LocalSocket " + sockPath,
		"LocalSocketMode 660",
		"FixStaleSocket yes",
		"Foreground yes",
		"LogFile " + logPath,
		"LogTime yes",
		"CVDCertsDirectory " + certsDir,
		"EnableShutdownCommand no",
		"FIPSCryptoHashLimits yes",
		"FailIfCvdOlderThan 7",
		"AlertOLE2Macros yes",
		"AlertEncrypted yes",
		"AlertEncryptedArchive yes",
		"AlertEncryptedDoc yes",
		"AlertExceedsMax yes",
		"StreamMaxLength 100M",
		"MaxFileSize 100M",
		"MaxScanSize 250M",
		"MaxRecursion 10",
		"MaxFiles 10000",
		"ReadTimeout 60",
		"CommandReadTimeout 15",
		"IdleTimeout 30",
		"ExtendedDetectionInfo yes",
	}
	return strings.Join(lines, "\n") + "\n"
}

func resolveDBCacheDir(explicit string) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return filepath.Abs(trimmed)
	}
	if envDir := strings.TrimSpace(os.Getenv(envDBCacheDir)); envDir != "" {
		return filepath.Abs(envDir)
	}
	userCache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache dir: %w", err)
	}
	return filepath.Join(userCache, cacheAppDir, cacheDBSubdir), nil
}

func resolveRuntimeDir(explicit string) (dir string, owned bool, err error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return "", false, fmt.Errorf("resolve runtime dir %q: %w", trimmed, err)
		}
		if err := os.MkdirAll(abs, dirPerm); err != nil {
			return "", false, fmt.Errorf("create runtime dir %q: %w", abs, err)
		}
		return abs, false, nil
	}
	tmp, err := os.MkdirTemp("", "scangate-rt-")
	if err != nil {
		return "", false, fmt.Errorf("create temp runtime dir: %w", err)
	}
	return tmp, true, nil
}

func seedDBCache(seedDir, cacheDir string) error {
	entries, err := os.ReadDir(seedDir)
	if err != nil {
		return fmt.Errorf("read seed db dir %q: %w", seedDir, err)
	}
	cldPairs := map[string]string{
		dailyCVDName:    dailyCLDName,
		mainCVDName:     mainCLDName,
		bytecodeCVDName: bytecodeCLDName,
	}
	for _, entry := range entries {
		if entry.IsDir() || !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		dstPath := filepath.Join(cacheDir, name)
		if _, err := os.Stat(dstPath); err == nil {
			continue
		}
		if cldName, hasCLD := cldPairs[name]; hasCLD {
			if _, err := os.Stat(filepath.Join(cacheDir, cldName)); err == nil {
				continue
			}
		}
		if err := copyFileAtomic(filepath.Join(seedDir, name), dstPath); err != nil {
			return fmt.Errorf("seed db file %q: %w", name, err)
		}
	}
	return nil
}

func copyFileAtomic(srcPath, dstPath string) error {
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	srcFile, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = srcFile.Close() }()

	tmpFile, err := os.CreateTemp(filepath.Dir(dstPath), ".seed-*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := io.Copy(tmpFile, srcFile); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(filePerm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	// Preserve source mtime so seeded files accurately reflect original database age.
	if err := os.Chtimes(tmpName, srcInfo.ModTime(), srcInfo.ModTime()); err != nil {
		return fmt.Errorf("preserve seed timestamp %q: %w", srcPath, err)
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func dailyDatabaseAge(dbDir string) (age time.Duration, found bool, err error) {
	now := time.Now().UTC()
	var newest time.Time
	for _, name := range []string{dailyCLDName, dailyCVDName} {
		path := filepath.Join(dbDir, name)
		ts, ok, parseErr := readCVDTimestamp(path)
		if parseErr != nil || !ok {
			continue
		}
		if !found || ts.After(newest) {
			newest = ts
			found = true
		}
	}
	if !found {
		return 0, false, errors.New("daily database not present or unreadable")
	}
	age = now.Sub(newest)
	if age < 0 {
		age = 0
	}
	return age, true, nil
}

func readCVDTimestamp(path string) (time.Time, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, err
	}
	defer func() { _ = f.Close() }()

	header := make([]byte, cvdHeaderBytes)
	n, err := io.ReadFull(f, header)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return time.Time{}, false, err
	}
	raw := strings.TrimRight(string(header[:n]), "\x00\r\n ")
	if !strings.HasPrefix(raw, cvdHeaderPrefix) {
		return time.Time{}, false, fmt.Errorf("missing %q header in %q", cvdHeaderPrefix, path)
	}

	fields := strings.Split(raw, ":")
	if len(fields) >= cvdMinFields {
		if epochSec, parseErr := strconv.ParseInt(strings.TrimSpace(fields[cvdEpochField]), 10, 64); parseErr == nil && epochSec > 0 {
			return time.Unix(epochSec, 0).UTC(), true, nil
		}
	}
	if len(fields) > cvdDateField {
		timeStr := strings.TrimSpace(fields[cvdDateField])
		for _, layout := range []string{cvdTimeLayout, cvdSingleDigitTimeLayout} {
			if ts, parseErr := time.Parse(layout, timeStr); parseErr == nil {
				return ts.UTC(), true, nil
			}
		}
	}
	info, statErr := f.Stat()
	if statErr != nil {
		return time.Time{}, false, statErr
	}
	return info.ModTime().UTC(), true, nil
}

func runFreshclam(freshclamBin, certsDir, cacheDir string) error {
	confDir, err := os.MkdirTemp("", "sg-fc-")
	if err != nil {
		return fmt.Errorf("create temp freshclam config dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(confDir) }()

	confPath := filepath.Join(confDir, freshclamConfFilename)
	confContent := fmt.Sprintf("DatabaseDirectory %s\nDatabaseMirror database.clamav.net\n", cacheDir)
	if err := os.WriteFile(confPath, []byte(confContent), filePerm); err != nil {
		return fmt.Errorf("write freshclam.conf: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), freshclamTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, freshclamBin,
		"--config-file="+confPath,
		"--datadir="+cacheDir,
		"--cvdcertsdir="+certsDir,
		"--stdout",
	)
	cmd.Env = setEnvOverrides(os.Environ(), map[string]string{
		"TZ":            "UTC",
		"CVD_CERTS_DIR": certsDir,
	})
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("freshclam update in %q failed: %w\n%s", cacheDir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func findRepoRoot() (string, error) {
	if wd, err := os.Getwd(); err == nil {
		if root, ok := walkUpForRepoRoot(wd); ok {
			return root, nil
		}
	}
	if _, thisFile, _, ok := runtime.Caller(0); ok {
		if root, ok := walkUpForRepoRoot(filepath.Dir(thisFile)); ok {
			return root, nil
		}
	}
	return "", fmt.Errorf("could not locate repository root containing %s and %s", relClamdBin, relScangateMain)
}

func walkUpForRepoRoot(start string) (string, bool) {
	cur, err := filepath.Abs(start)
	if err != nil {
		return "", false
	}
	for {
		if fileExists(filepath.Join(cur, relClamdBin)) && fileExists(filepath.Join(cur, relScangateMain)) {
			return cur, true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func randomHexKey(numBytes int) (string, error) {
	raw := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func scangateServeEnvOverrides(cfg ProcessConfig, clamdSocket, httpBind, grpcBind, dataDir, stagingRoot, quarantineKey string) map[string]string {
	retainFiles := "true"
	if cfg.ZeroRetention {
		retainFiles = ""
		quarantineKey = ""
	}
	return map[string]string{
		"TZ":                       "UTC",
		"CLAMD_SOCKET":             clamdSocket,
		"GATEWAY_CLAMD_SOCKET":     clamdSocket,
		"GATEWAY_HTTP_ADDR":        httpBind,
		"GATEWAY_HTTP_HOST":        "",
		"GATEWAY_HTTP_PORT":        "",
		"GATEWAY_GRPC_ADDR":        grpcBind,
		"GATEWAY_GRPC_HOST":        "",
		"GATEWAY_GRPC_PORT":        "",
		"GATEWAY_API_KEY":          cfg.APIKey,
		"GATEWAY_QUARANTINE_KEY":   quarantineKey,
		"GATEWAY_RETAIN_FILES":     retainFiles,
		"GATEWAY_DATA_DIR":         dataDir,
		"SCAN_STAGING_ROOT":        stagingRoot,
		"GATEWAY_TEMP_DIR":         "",
		"GATEWAY_CLEAN_DIR":        "",
		"GATEWAY_QUARANTINE_DIR":   "",
		"GATEWAY_AUDIT_DB_PATH":    "",
		"GATEWAY_AUDIT_JSONL_PATH": "",
	}
}

func setEnvOverrides(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			continue
		}
		if _, overridden := overrides[key]; overridden {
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

func readTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	start := info.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len()+len(p) > maxLogBufferBytes {
		existing := b.buf.Bytes()
		keep := maxLogBufferBytes / 2
		if len(existing) > keep {
			tail := append([]byte(nil), existing[len(existing)-keep:]...)
			b.buf.Reset()
			b.buf.Write(tail)
		} else {
			b.buf.Reset()
		}
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}
