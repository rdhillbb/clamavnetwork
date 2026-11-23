// Command scangate provides the unified CLI and guarded HTTP/gRPC server
// entrypoint over the shared gateway scan pipeline.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"gateway/internal/api"
	"gateway/internal/engine"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
	"gateway/internal/web"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2

	subcmdServe   = "serve"
	subcmdScan    = "scan"
	subcmdStatus  = "status"
	subcmdSandbox = "sandbox"

	defaultLoopbackHost        = "127.0.0.1"
	defaultTenant              = "default"
	defaultDataDir             = ".runtime"
	defaultEngine2Name         = "engine2"
	defaultSandboxName         = "sandbox"
	defaultSandboxPollInterval = 500 * time.Millisecond

	relStagingDir    = "staging"
	relTempDir       = "tmp"
	relCleanDir      = "clean"
	relQuarantineDir = "quarantine"
	relAuditDB       = "audit/scans.db"
	relAuditJSONL    = "audit/scans.jsonl"

	quarantineKeyBytes = 32

	httpReadHeaderTimeout    = 10 * time.Second
	httpIdleTimeout          = 60 * time.Second
	httpNewConnShutdownGrace = 50 * time.Millisecond
	serverShutdownTimeout    = 10 * time.Second

	envHTTPAddr               = "GATEWAY_HTTP_ADDR"
	envHTTPHost               = "GATEWAY_HTTP_HOST"
	envHTTPPort               = "GATEWAY_HTTP_PORT"
	envGRPCAddr               = "GATEWAY_GRPC_ADDR"
	envGRPCHost               = "GATEWAY_GRPC_HOST"
	envGRPCPort               = "GATEWAY_GRPC_PORT"
	envAPIKey                 = "GATEWAY_API_KEY"
	envQuarantineKey          = "GATEWAY_QUARANTINE_KEY"
	envRetainFiles            = "GATEWAY_RETAIN_FILES"
	envClamdSocket            = "CLAMD_SOCKET"
	envGatewaySocket          = "GATEWAY_CLAMD_SOCKET"
	envStagingRoot            = "SCAN_STAGING_ROOT"
	envTempDir                = "GATEWAY_TEMP_DIR"
	envCleanDir               = "GATEWAY_CLEAN_DIR"
	envQuarantineDir          = "GATEWAY_QUARANTINE_DIR"
	envAuditDBPath            = "GATEWAY_AUDIT_DB_PATH"
	envAuditJSONLPath         = "GATEWAY_AUDIT_JSONL_PATH"
	envDataDir                = "GATEWAY_DATA_DIR"
	envWorkers                = "GATEWAY_WORKERS"
	envScanTimeout            = "GATEWAY_SCAN_TIMEOUT"
	envAreaMode               = "GATEWAY_AREA_MODE"
	envSuspectPrefixes        = "GATEWAY_SUSPECT_PREFIXES"
	envEngine2URL             = "GATEWAY_ENGINE2_URL"
	envEngine2UnixSocket      = "GATEWAY_ENGINE2_UNIX_SOCKET"
	envEngine2Name            = "GATEWAY_ENGINE2_NAME"
	envEngine2Dialect         = "GATEWAY_ENGINE2_DIALECT"
	envEngine2APIKey          = "GATEWAY_ENGINE2_API_KEY"
	envEngine2Timeout         = "GATEWAY_ENGINE2_TIMEOUT"
	envEngine2SuspectPrefixes = "GATEWAY_ENGINE2_SUSPECT_PREFIXES"
	envEngine2ReviewOnly      = "GATEWAY_ENGINE2_REVIEW_ONLY"
	envEngine2AllowNonLoop    = "GATEWAY_ENGINE2_ALLOW_NON_LOOPBACK"
	envRequireDualEngine      = "GATEWAY_REQUIRE_DUAL_ENGINE"
	envSandboxURL             = "GATEWAY_SANDBOX_URL"
	envSandboxUnixSocket      = "GATEWAY_SANDBOX_UNIX_SOCKET"
	envSandboxName            = "GATEWAY_SANDBOX_NAME"
	envSandboxAPIKey          = "GATEWAY_SANDBOX_API_KEY"
	envSandboxTimeout         = "GATEWAY_SANDBOX_TIMEOUT"
	envSandboxInterval        = "GATEWAY_SANDBOX_INTERVAL"
	envSandboxAllowNonLoop    = "GATEWAY_SANDBOX_ALLOW_NON_LOOPBACK"
)

type sandboxConfig struct {
	url              string
	unixSocket       string
	name             string
	apiKey           string
	timeout          time.Duration
	interval         time.Duration
	allowNonLoopback bool
}

type engineConfig struct {
	clamdSocket         string
	timeout             time.Duration
	suspectPrefixesRaw  string
	suspectPrefixes     []string
	engine2URL          string
	engine2UnixSocket   string
	engine2Name         string
	engine2Dialect      string
	engine2APIKey       string
	engine2Timeout      time.Duration
	engine2SuspectRaw   string
	engine2Suspect      []string
	engine2ReviewOnly   bool
	engine2AllowNonLoop bool
	requireDualEngine   bool
}

type runtimeConfig struct {
	engineConfig
	stagingRoot   string
	tempDir       string
	cleanDir      string
	quarantineDir string
	auditDBPath   string
	auditJSONL    string
	dataDir       string
	areaMode      string
	workers       int
	zeroRetention bool
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

// NewHTTPMux registers the gateway REST API routes and mounts webHandler at "/"
// when non-nil, leaving "/" unregistered when webHandler is nil.
func NewHTTPMux(p *scanner.Pipeline, audit store.AuditStore, objects store.ObjectStore, auth api.AuthConfig, webHandler http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	api.RegisterHTTPRoutes(mux, p, audit, objects, auth)
	if webHandler != nil {
		mux.Handle("/", webHandler)
	}
	return mux
}

// NewServerHTTPHandler wraps NewHTTPMux with api.WrapRawPathGuard so raw
// traversal sequences targeting /api/clean/ are rejected before ServeMux
// canonicalization and redirects.
func NewServerHTTPHandler(p *scanner.Pipeline, audit store.AuditStore, objects store.ObjectStore, auth api.AuthConfig, webHandler http.Handler) http.Handler {
	return api.WrapRawPathGuard(NewHTTPMux(p, audit, objects, auth, webHandler))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	case subcmdServe:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runServeContext(ctx, args[1:], stdout, stderr, getenv, nil)
	case subcmdScan:
		return runScan(args[1:], stdin, stdout, stderr, getenv)
	case subcmdStatus:
		return runStatus(args[1:], stdout, stderr, getenv)
	case subcmdRescan:
		return runRescan(args[1:], stdout, stderr, getenv)
	case subcmdIncidents:
		return runIncidents(args[1:], stdout, stderr, getenv)
	case subcmdFalsePositive:
		return runFalsePositive(args[1:], stdout, stderr, getenv)
	case subcmdLabEval:
		return runLabEval(args[1:], stdout, stderr, getenv)
	case subcmdSandbox:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSandboxContext(ctx, args[1:], stdout, stderr, getenv)
	default:
		_, _ = fmt.Fprintf(stderr, "scangate: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `scangate - upload-scan gateway CLI and HTTP/gRPC server

Usage:
  scangate serve [flags]
  scangate scan [flags] <file-or-dir-path>
  scangate scan [flags] --stdin <filename>
  scangate status [flags]
  scangate rescan [flags]
  scangate incidents [flags]
  scangate false-positive add [flags]
  scangate lab-eval [flags]
  scangate sandbox <list|process> [flags]

Subcommands:
  serve           Start the guarded HTTP/REST and gRPC servers (zero-retention by default; --retain-files / GATEWAY_RETAIN_FILES=true to retain)
  scan            Scan a staged file/directory path or direct bytes on stdin (retains by default; --retain-files=false for zero-retention)
  status          Check clamd readiness and runtime signature freshness
  rescan          Re-scan stored clean objects and quarantine late hits
  incidents       List quarantined late-hit security incidents
  false-positive  Manage local SHA-256 false-positive allowlist entries
  lab-eval        Run isolated detection lab evaluation or synthetic smoke check
  sandbox         List or process asynchronous background sandbox jobs
`)
}

func runStatus(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet(subcmdStatus, flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", true, "emit structured JSON output")
	engCfg := engineConfig{}
	bindEngineFlags(fs, &engCfg)

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate status: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	if err := resolveEngineConfig(fs, &engCfg, getenv, false); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate status: %v\n", err)
		return exitFail
	}

	eng, err := buildScannerEngine(engCfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate status: %v\n", err)
		return exitFail
	}
	pipeline := scanner.NewPipeline(eng, nil, nil, scanner.Config{})

	ctx, cancel := context.WithTimeout(context.Background(), engCfg.statusTimeout())
	defer cancel()

	st := pipeline.Status(ctx)
	resp := statusResponseFromInfo(st)

	if *jsonOut {
		if err := writeJSONOutput(stdout, resp); err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate status: encode json: %v\n", err)
			return exitFail
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "ready=%t freshness=%s engine=%q sig=%q age=%ds detail=%q\n",
			resp.Ready, resp.FreshnessLevel, resp.EngineVersion, resp.SigVersion, resp.SigAgeSeconds, resp.Detail); err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate status: write output: %v\n", err)
			return exitFail
		}
		for _, sub := range resp.Engines {
			if _, err := fmt.Fprintf(stdout, "engine_status name=%q ready=%t freshness=%s engine=%q sig=%q detail=%q\n",
				sub.Name, sub.Ready, sub.FreshnessLevel, sub.EngineVersion, sub.SigVersion, sub.Detail); err != nil {
				_, _ = fmt.Fprintf(stderr, "scangate status: write output: %v\n", err)
				return exitFail
			}
		}
	}

	if !resp.Ready {
		return exitFail
	}
	return exitOK
}

func runScan(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet(subcmdScan, flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	retainFilesFlag := fs.Bool("retain-files", true, "retain clean and quarantined files on disk (env "+envRetainFiles+")")
	stdinName := fs.String("stdin", "", "read direct file bytes from stdin using this filename")
	tenantFlag := fs.String("tenant", defaultTenant, "tenant identifier")
	jsonOut := fs.Bool("json", true, "emit structured JSON findings")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}

	stdinMode := hasVisitedFlag(fs, "stdin") || strings.TrimSpace(*stdinName) != ""
	if stdinMode && len(pos) > 0 {
		_, _ = fmt.Fprintln(stderr, "scangate scan: --stdin cannot be combined with a positional path")
		return exitUsage
	}
	if !stdinMode && len(pos) != 1 {
		_, _ = fmt.Fprintln(stderr, "scangate scan: provide exactly one <file-or-dir-path> or --stdin <filename>")
		return exitUsage
	}
	if stdinMode && strings.TrimSpace(*stdinName) == "" {
		_, _ = fmt.Fprintln(stderr, "scangate scan: --stdin requires a non-empty filename")
		return exitUsage
	}

	tenant, err := api.ValidateTenant(*tenantFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: %v\n", err)
		return exitUsage
	}

	if err := resolveRuntimeConfig(fs, &cfg, getenv); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: %v\n", err)
		return exitFail
	}
	retainFiles, err := resolveBoolSetting(fs, "retain-files", *retainFilesFlag, envRetainFiles, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: %v\n", err)
		return exitFail
	}
	cfg.zeroRetention = !retainFiles

	qKey, _, err := resolveQuarantineKey(getenv(envQuarantineKey), true)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: %v\n", err)
		return exitFail
	}

	pipeline, _, audit, err := openPipeline(cfg, qKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: %v\n", err)
		return exitFail
	}
	defer func() {
		if cerr := audit.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate scan: close audit store: %v\n", cerr)
		}
	}()

	ctx := context.Background()
	if stdinMode {
		if stdin == nil {
			_, _ = fmt.Fprintln(stderr, "scangate scan: stdin reader is nil")
			return exitFail
		}
		res := pipeline.ScanBytes(ctx, tenant, strings.TrimSpace(*stdinName), stdin)
		if err := emitScanResult(stdout, res, *jsonOut); err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate scan: write output: %v\n", err)
			return exitFail
		}
		if res.Verdict != model.VerdictClean {
			return exitFail
		}
		return exitOK
	}

	batch := pipeline.ScanPath(ctx, tenant, pos[0])
	if err := emitBatchResult(stdout, batch, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate scan: write output: %v\n", err)
		return exitFail
	}
	for _, r := range batch.Results {
		if r.Verdict != model.VerdictClean {
			return exitFail
		}
	}
	return exitOK
}

// serveStartup holds the per-invocation startup calls that serve makes before readiness.
// Tests substitute spies at these exact call sites to observe startup order.
type serveStartup struct {
	acquireScratch func(tempDir string) (*intake.ServiceScratch, error)
	listen         func(network, address string) (net.Listener, error)
}

func defaultServeStartup() serveStartup {
	return serveStartup{
		acquireScratch: intake.AcquireServiceScratch,
		listen:         net.Listen,
	}
}

func runServeContext(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	onReady func(httpAddr, grpcAddr string),
) int {
	return runServeWithStartup(ctx, args, stdout, stderr, getenv, onReady, defaultServeStartup())
}

func runServeWithStartup(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	onReady func(httpAddr, grpcAddr string),
	startup serveStartup,
) (exitCode int) {
	fs := flag.NewFlagSet(subcmdServe, flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	sbxCfg := sandboxConfig{}
	bindSandboxFlags(fs, &sbxCfg)
	retainFilesFlag := fs.Bool("retain-files", false, "retain clean and quarantined uploaded files on disk (env "+envRetainFiles+")")
	httpAddrFlag := fs.String("http-addr", "", "HTTP listen address (host:port)")
	grpcAddrFlag := fs.String("grpc-addr", "", "gRPC listen address (host:port)")
	rescanIntervalFlag := fs.Duration("rescan-interval", 0, "periodic stored-clean rescan interval (0 disables watcher)")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate serve: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	rescanInterval, err := resolveRescanInterval(*rescanIntervalFlag, hasVisitedFlag(fs, "rescan-interval"), getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}

	httpAddr, err := resolveListenAddr(*httpAddrFlag, getenv(envHTTPAddr), getenv(envHTTPHost), getenv(envHTTPPort), "HTTP")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	grpcAddr, err := resolveListenAddr(*grpcAddrFlag, getenv(envGRPCAddr), getenv(envGRPCHost), getenv(envGRPCPort), "gRPC")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}

	isLoopbackOnly := api.IsLoopbackAddr(httpAddr) && api.IsLoopbackAddr(grpcAddr)
	apiKey := getenv(envAPIKey)
	httpAuth := api.AuthConfig{BindAddr: httpAddr, APIKey: apiKey}
	grpcAuth := api.AuthConfig{BindAddr: grpcAddr, APIKey: apiKey}

	if !isLoopbackOnly && strings.TrimSpace(apiKey) == "" {
		_, _ = fmt.Fprintf(stderr, "scangate serve: refusing non-loopback bind (http=%q, grpc=%q) without %s\n", httpAddr, grpcAddr, envAPIKey)
		return exitFail
	}
	if err := httpAuth.Validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: invalid HTTP auth config: %v\n", err)
		return exitFail
	}
	if err := grpcAuth.Validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: invalid gRPC auth config: %v\n", err)
		return exitFail
	}

	retainFiles, err := resolveBoolSetting(fs, "retain-files", *retainFilesFlag, envRetainFiles, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	cfg.zeroRetention = !retainFiles

	if err := resolveRuntimeConfig(fs, &cfg, getenv); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	if err := resolveSandboxConfig(fs, &sbxCfg, getenv, false); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	if cfg.zeroRetention && cfg.areaMode == scanner.AreaModeArea5CDR {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %s cannot be combined with zero-retention mode; pass --retain-files or set %s=true\n", scanner.AreaModeArea5CDR, envRetainFiles)
		return exitFail
	}
	if cfg.zeroRetention && sbxCfg.hasEndpoint() {
		_, _ = fmt.Fprintf(stderr, "scangate serve: background sandbox (--sandbox-url/--sandbox-unix-socket) cannot be combined with zero-retention mode; pass --retain-files or set %s=true\n", envRetainFiles)
		return exitFail
	}

	qKey, ephemeralQKey, err := resolveQuarantineKey(getenv(envQuarantineKey), isLoopbackOnly || cfg.zeroRetention)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	if ephemeralQKey && !cfg.zeroRetention {
		slog.Warn("using ephemeral in-memory quarantine encryption key for loopback local test mode", "env", envQuarantineKey)
	}

	var detonator engine.SandboxDetonator
	if sbxCfg.hasEndpoint() {
		client, err := buildSandboxClient(sbxCfg)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
			return exitFail
		}
		detonator = client
	}

	pipelineCfg := cfg
	if cfg.zeroRetention {
		// Recovery must finish before a listener can admit scans.
		scratchExisted, err := validateServeScratchPaths(cfg)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: scratch_recovery: %v\n", err)
			return exitFail
		}
		scratch, err := startup.acquireScratch(cfg.tempDir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: acquire service scratch: %v\n", err)
			return exitFail
		}
		defer func() {
			if cerr := scratch.Close(); cerr != nil {
				_, _ = fmt.Fprintf(stderr, "scangate serve: close service scratch: %v\n", cerr)
				exitCode = exitFail
			}
		}()
		if !scratchExisted {
			// A newly created directory exposes aliases on case-insensitive filesystems.
			if _, err := validateServeScratchPaths(cfg); err != nil {
				_, _ = fmt.Fprintf(stderr, "scangate serve: scratch_recovery: %v\n", err)
				return exitFail
			}
		}
		pipelineCfg.tempDir = scratch.Dir()
	}

	pipeline, objects, audit, err := openPipeline(pipelineCfg, qKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", err)
		return exitFail
	}
	defer func() {
		if cerr := audit.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: close audit store: %v\n", cerr)
		}
	}()

	var sandboxWorker *scanner.SandboxWorker
	if detonator != nil {
		worker, err := scanner.NewSandboxWorker(objects, audit, detonator, cfg.areaMode, cfg.tempDir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: init sandbox worker: %v\n", err)
			return exitFail
		}
		sandboxWorker = worker
	}

	httpLn, err := startup.listen("tcp", httpAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate serve: listen HTTP %q: %v\n", httpAddr, err)
		return exitFail
	}
	grpcLn, err := startup.listen("tcp", grpcAddr)
	if err != nil {
		_ = httpLn.Close()
		_, _ = fmt.Fprintf(stderr, "scangate serve: listen gRPC %q: %v\n", grpcAddr, err)
		return exitFail
	}

	var (
		newConnsMu        sync.Mutex
		newConns          = make(map[net.Conn]struct{})
		closeNewOnArrival bool
	)

	httpHandler := NewServerHTTPHandler(pipeline, audit, objects, httpAuth, web.NewHandler())
	httpSrv := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpIdleTimeout,
		ConnState: func(c net.Conn, state http.ConnState) {
			newConnsMu.Lock()
			if state == http.StateNew {
				if closeNewOnArrival {
					newConnsMu.Unlock()
					_ = c.Close()
					return
				}
				newConns[c] = struct{}{}
			} else {
				delete(newConns, c)
			}
			newConnsMu.Unlock()
		},
	}
	grpcSrv := api.NewGRPCServerWithAudit(pipeline, audit, grpcAuth)

	stopWatcher := startRescanWatcher(ctx, pipeline, audit, rescanInterval, nil)
	defer stopWatcher()
	stopSandbox := startSandboxWorker(ctx, sandboxWorker, sbxCfg.interval)
	defer stopSandbox()

	boundHTTP := httpLn.Addr().String()
	boundGRPC := grpcLn.Addr().String()

	errCh := make(chan error, 2)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
			return
		}
		errCh <- nil
	}()
	go func() {
		if err := grpcSrv.Serve(grpcLn); err != nil {
			errCh <- fmt.Errorf("grpc server: %w", err)
			return
		}
		errCh <- nil
	}()

	_, _ = fmt.Fprintf(stdout, "scangate listening http=%s grpc=%s\n", boundHTTP, boundGRPC)
	slog.Info("scangate server started",
		"http_addr", boundHTTP,
		"grpc_addr", boundGRPC,
		"auth_required", httpAuth.RequiresAuth() || grpcAuth.RequiresAuth(),
		"area_mode", cfg.areaMode,
		"zero_retention", cfg.zeroRetention,
		"rescan_interval", rescanInterval.String(),
		"sandbox_enabled", sandboxWorker != nil,
	)
	if onReady != nil {
		onReady(boundHTTP, boundGRPC)
	}

	select {
	case <-ctx.Done():
		exitCode = exitOK
	case serveErr := <-errCh:
		if serveErr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate serve: %v\n", serveErr)
			exitCode = exitFail
		}
	}

	stopWatcher()
	stopSandbox()
	if shutdownCode := shutdownServeServers(httpSrv, grpcSrv, &newConnsMu, newConns, &closeNewOnArrival, stderr); shutdownCode != exitOK {
		exitCode = shutdownCode
	}

	return exitCode
}

func validateServeScratchPaths(cfg runtimeConfig) (bool, error) {
	tempDir, err := filepath.Abs(cfg.tempDir)
	if err != nil {
		return false, fmt.Errorf("resolve scratch parent %q: %w", cfg.tempDir, err)
	}
	realTempDir, err := resolveServePath(tempDir)
	if err != nil {
		return false, fmt.Errorf("resolve scratch parent %q: %w", tempDir, err)
	}
	scratch := filepath.Join(tempDir, intake.ServiceScratchDirName)
	realScratch := filepath.Join(realTempDir, intake.ServiceScratchDirName)
	scratchInfo, err := os.Stat(scratch)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat service scratch %q: %w", scratch, err)
	}
	protected := []struct{ name, path string }{
		{envStagingRoot, cfg.stagingRoot},
		{envCleanDir, cfg.cleanDir},
		{envQuarantineDir, cfg.quarantineDir},
		{envAuditDBPath, cfg.auditDBPath},
		{envAuditJSONLPath, cfg.auditJSONL},
		{envClamdSocket, cfg.clamdSocket},
		{envEngine2UnixSocket, cfg.engine2UnixSocket},
	}
	for _, location := range protected {
		if location.path == "" {
			continue
		}
		absPath, err := filepath.Abs(location.path)
		if err != nil {
			return false, fmt.Errorf("resolve %s %q: %w", location.name, location.path, err)
		}
		realPath, err := resolveServePath(absPath)
		if err != nil {
			return false, fmt.Errorf("resolve %s %q: %w", location.name, location.path, err)
		}
		if pathUsesServeScratch(absPath, scratch, scratchInfo) || pathUsesServeScratch(realPath, realScratch, scratchInfo) {
			return false, fmt.Errorf("%s %q falls inside service scratch %q", location.name, location.path, scratch)
		}
	}
	return scratchInfo != nil, nil
}

// Resolve symlinks even when a configured store has not been created yet.
func resolveServePath(absPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(absPath)
	parent := filepath.Dir(absPath)
	if !errors.Is(err, os.ErrNotExist) || parent == absPath {
		return resolved, err
	}
	resolvedParent, err := resolveServePath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(absPath)), nil
}

func pathUsesServeScratch(path, scratch string, scratchInfo os.FileInfo) bool {
	for {
		if path == scratch {
			return true
		}
		// An existing scratch directory can also be spelled with different case.
		if scratchInfo != nil {
			if info, err := os.Stat(path); err == nil && os.SameFile(info, scratchInfo) {
				return true
			}
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

// shutdownServeServers drains HTTP and gRPC servers concurrently within serverShutdownTimeout.
// Go's net/http.Server.Shutdown waits 5-6s before treating StateNew connections (no request bytes
// read yet, Go issue 22682) as idle; after httpNewConnShutdownGrace, any remaining StateNew
// sockets are closed so pre-dialed keep-alive connections do not stall graceful shutdown.
func shutdownServeServers(
	httpSrv *http.Server,
	grpcSrv *grpc.Server,
	newConnsMu *sync.Mutex,
	newConns map[net.Conn]struct{},
	closeNewOnArrival *bool,
	stderr io.Writer,
) int {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), serverShutdownTimeout)
	defer cancel()

	httpDone := make(chan error, 1)
	var httpDoneCh <-chan error = httpDone
	go func() {
		httpDone <- httpSrv.Shutdown(shutdownCtx)
	}()

	grpcDone := make(chan struct{})
	var grpcDoneCh <-chan struct{} = grpcDone
	go func() {
		grpcSrv.GracefulStop()
		close(grpcDone)
	}()

	newConnTimer := time.NewTimer(httpNewConnShutdownGrace)
	defer newConnTimer.Stop()
	newConnC := newConnTimer.C

	exitCode := exitOK
	shutdownDone := shutdownCtx.Done()
	for httpDoneCh != nil || grpcDoneCh != nil {
		select {
		case err := <-httpDoneCh:
			httpDoneCh = nil
			newConnTimer.Stop()
			newConnC = nil
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "scangate serve: shutdown HTTP server: %v\n", err)
				exitCode = exitFail
			}
		case <-newConnC:
			newConnC = nil
			newConnsMu.Lock()
			*closeNewOnArrival = true
			conns := make([]net.Conn, 0, len(newConns))
			for c := range newConns {
				conns = append(conns, c)
			}
			clear(newConns)
			newConnsMu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
		case <-grpcDoneCh:
			grpcDoneCh = nil
		case <-shutdownDone:
			shutdownDone = nil
			if grpcDoneCh != nil {
				grpcSrv.Stop()
				<-grpcDoneCh
				grpcDoneCh = nil
			}
			if httpDoneCh != nil {
				_ = httpSrv.Close()
				if err := <-httpDoneCh; err != nil {
					_, _ = fmt.Fprintf(stderr, "scangate serve: shutdown HTTP server: %v\n", err)
					exitCode = exitFail
				}
				httpDoneCh = nil
			}
		}
	}
	return exitCode
}

func bindEngineFlags(fs *flag.FlagSet, cfg *engineConfig) {
	fs.StringVar(&cfg.clamdSocket, "clamd-socket", "", "path to clamd Unix socket")
	fs.DurationVar(&cfg.timeout, "timeout", 0, "clamd socket timeout")
	fs.StringVar(&cfg.suspectPrefixesRaw, "suspect-prefixes", "", "comma-separated primary clamd rule prefixes routed to SUSPECT")
	fs.StringVar(&cfg.engine2URL, "engine2-url", "", "optional Engine 2 HTTP(S) sidecar base URL")
	fs.StringVar(&cfg.engine2UnixSocket, "engine2-unix-socket", "", "optional Engine 2 HTTP-over-Unix socket path")
	fs.StringVar(&cfg.engine2Name, "engine2-name", "", "Engine 2 identifier (default engine2)")
	fs.StringVar(&cfg.engine2Dialect, "engine2-dialect", "", "Engine 2 REST dialect (standard or core_v4)")
	fs.StringVar(&cfg.engine2APIKey, "engine2-api-key", "", "optional API key header for Engine 2 sidecar (prefer "+envEngine2APIKey+")")
	fs.DurationVar(&cfg.engine2Timeout, "engine2-timeout", 0, "Engine 2 HTTP sidecar timeout")
	fs.StringVar(&cfg.engine2SuspectRaw, "engine2-suspect-prefixes", "", "comma-separated Engine 2 rule prefixes routed to SUSPECT")
	fs.BoolVar(&cfg.engine2ReviewOnly, "engine2-review-only", false, "route all Engine 2 non-clean detections to SUSPECT")
	fs.BoolVar(&cfg.engine2AllowNonLoop, "engine2-allow-non-loopback", false, "allow non-loopback Engine 2 URL (disabled by default)")
	fs.BoolVar(&cfg.requireDualEngine, "require-dual-engine", false, "fail closed unless Engine 2 is configured")
}

func bindSandboxFlags(fs *flag.FlagSet, cfg *sandboxConfig) {
	fs.StringVar(&cfg.url, "sandbox-url", "", "optional self-hosted sandbox HTTP(S) base URL")
	fs.StringVar(&cfg.unixSocket, "sandbox-unix-socket", "", "optional self-hosted sandbox HTTP-over-Unix socket path")
	fs.StringVar(&cfg.name, "sandbox-name", "", "sandbox identifier (default sandbox)")
	fs.StringVar(&cfg.apiKey, "sandbox-api-key", "", "optional API key header for sandbox sidecar (prefer "+envSandboxAPIKey+")")
	fs.DurationVar(&cfg.timeout, "sandbox-timeout", 0, "sandbox HTTP sidecar timeout")
	fs.DurationVar(&cfg.interval, "sandbox-interval", 0, "background sandbox worker poll interval")
	fs.BoolVar(&cfg.allowNonLoopback, "sandbox-allow-non-loopback", false, "allow non-loopback sandbox URL (disabled by default)")
}

func (c sandboxConfig) hasEndpoint() bool {
	return c.url != "" || c.unixSocket != ""
}

func resolveSandboxConfig(fs *flag.FlagSet, cfg *sandboxConfig, getenv func(string) string, requireEndpoint bool) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	cfg.url = resolveStringSetting(fs, "sandbox-url", cfg.url, envSandboxURL, "", getenv)
	cfg.unixSocket = resolveStringSetting(fs, "sandbox-unix-socket", cfg.unixSocket, envSandboxUnixSocket, "", getenv)
	cfg.name = resolveStringSetting(fs, "sandbox-name", cfg.name, envSandboxName, defaultSandboxName, getenv)
	cfg.apiKey = resolveStringSetting(fs, "sandbox-api-key", cfg.apiKey, envSandboxAPIKey, "", getenv)

	timeout, err := resolvePositiveDuration(fs, "sandbox-timeout", cfg.timeout, envSandboxTimeout, engine.DefaultTimeout, getenv)
	if err != nil {
		return err
	}
	cfg.timeout = timeout

	interval, err := resolvePositiveDuration(fs, "sandbox-interval", cfg.interval, envSandboxInterval, defaultSandboxPollInterval, getenv)
	if err != nil {
		return err
	}
	cfg.interval = interval

	allowNonLoop, err := resolveBoolSetting(fs, "sandbox-allow-non-loopback", cfg.allowNonLoopback, envSandboxAllowNonLoop, getenv)
	if err != nil {
		return err
	}
	cfg.allowNonLoopback = allowNonLoop

	if requireEndpoint && !cfg.hasEndpoint() {
		return fmt.Errorf("sandbox endpoint required: set %s (--sandbox-url) or %s (--sandbox-unix-socket)", envSandboxURL, envSandboxUnixSocket)
	}
	return nil
}

func buildSandboxClient(cfg sandboxConfig) (*engine.HTTPSandboxClient, error) {
	client, err := engine.NewHTTPSandboxClient(engine.HTTPSandboxConfig{
		Name:             cfg.name,
		BaseURL:          cfg.url,
		UnixSocket:       cfg.unixSocket,
		APIKey:           cfg.apiKey,
		Timeout:          cfg.timeout,
		AllowNonLoopback: cfg.allowNonLoopback,
	})
	if err != nil {
		return nil, fmt.Errorf("configure sandbox: %w", err)
	}
	return client, nil
}

func startSandboxWorker(ctx context.Context, worker *scanner.SandboxWorker, interval time.Duration) func() {
	if worker == nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Run(workerCtx, interval)
	}()
	return func() {
		cancel()
		<-done
	}
}

func bindRuntimeFlags(fs *flag.FlagSet, cfg *runtimeConfig) {
	bindEngineFlags(fs, &cfg.engineConfig)
	fs.StringVar(&cfg.stagingRoot, "staging-root", "", "staging root directory for path-pointer scans")
	fs.StringVar(&cfg.tempDir, "temp-dir", "", "temporary directory for staged uploads")
	fs.StringVar(&cfg.cleanDir, "clean-dir", "", "clean object storage directory")
	fs.StringVar(&cfg.quarantineDir, "quarantine-dir", "", "encrypted quarantine storage directory")
	fs.StringVar(&cfg.auditDBPath, "audit-db", "", "SQLite WAL audit database path")
	fs.StringVar(&cfg.auditJSONL, "audit-jsonl", "", "append-only JSONL audit log path")
	fs.StringVar(&cfg.dataDir, "data-dir", "", "base runtime directory when individual store paths are unset")
	fs.StringVar(&cfg.areaMode, "area-mode", "", "pipeline area enforcement mode")
	fs.IntVar(&cfg.workers, "workers", 0, "worker count for directory path scans")
}

func resolveAuditPaths(cfg *runtimeConfig, getenv func(string) string) {
	cfg.dataDir = firstNonEmpty(cfg.dataDir, getenv(envDataDir), defaultDataDir)
	cfg.auditDBPath = firstNonEmpty(cfg.auditDBPath, getenv(envAuditDBPath), filepath.Join(cfg.dataDir, relAuditDB))
	cfg.auditJSONL = firstNonEmpty(cfg.auditJSONL, getenv(envAuditJSONLPath), filepath.Join(cfg.dataDir, relAuditJSONL))
}

func resolveEngineConfig(fs *flag.FlagSet, cfg *engineConfig, getenv func(string) string, requireClamdSocket bool) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	cfg.clamdSocket = firstNonEmpty(cfg.clamdSocket, getenv(envClamdSocket), getenv(envGatewaySocket))
	if requireClamdSocket && cfg.clamdSocket == "" {
		return fmt.Errorf("%s (or --clamd-socket) must not be empty", envClamdSocket)
	}

	timeout, err := resolvePositiveDuration(fs, "timeout", cfg.timeout, envScanTimeout, engine.DefaultTimeout, getenv)
	if err != nil {
		return err
	}
	cfg.timeout = timeout

	cfg.suspectPrefixesRaw = resolveStringSetting(fs, "suspect-prefixes", cfg.suspectPrefixesRaw, envSuspectPrefixes, "", getenv)
	cfg.suspectPrefixes = splitCommaPrefixes(cfg.suspectPrefixesRaw)

	cfg.engine2URL = resolveStringSetting(fs, "engine2-url", cfg.engine2URL, envEngine2URL, "", getenv)
	cfg.engine2UnixSocket = resolveStringSetting(fs, "engine2-unix-socket", cfg.engine2UnixSocket, envEngine2UnixSocket, "", getenv)
	cfg.engine2Name = resolveStringSetting(fs, "engine2-name", cfg.engine2Name, envEngine2Name, defaultEngine2Name, getenv)
	cfg.engine2Dialect = resolveStringSetting(fs, "engine2-dialect", cfg.engine2Dialect, envEngine2Dialect, engine.DialectStandard, getenv)
	if cfg.engine2Dialect != engine.DialectStandard && cfg.engine2Dialect != engine.DialectCoreV4 {
		return fmt.Errorf("invalid engine2 dialect %q (expected %q or %q)", cfg.engine2Dialect, engine.DialectStandard, engine.DialectCoreV4)
	}
	cfg.engine2APIKey = resolveStringSetting(fs, "engine2-api-key", cfg.engine2APIKey, envEngine2APIKey, "", getenv)

	eng2Timeout, err := resolvePositiveDuration(fs, "engine2-timeout", cfg.engine2Timeout, envEngine2Timeout, engine.DefaultTimeout, getenv)
	if err != nil {
		return err
	}
	cfg.engine2Timeout = eng2Timeout

	cfg.engine2SuspectRaw = resolveStringSetting(fs, "engine2-suspect-prefixes", cfg.engine2SuspectRaw, envEngine2SuspectPrefixes, "", getenv)
	cfg.engine2Suspect = splitCommaPrefixes(cfg.engine2SuspectRaw)

	reviewOnly, err := resolveBoolSetting(fs, "engine2-review-only", cfg.engine2ReviewOnly, envEngine2ReviewOnly, getenv)
	if err != nil {
		return err
	}
	cfg.engine2ReviewOnly = reviewOnly

	allowNonLoop, err := resolveBoolSetting(fs, "engine2-allow-non-loopback", cfg.engine2AllowNonLoop, envEngine2AllowNonLoop, getenv)
	if err != nil {
		return err
	}
	cfg.engine2AllowNonLoop = allowNonLoop

	reqDual, err := resolveBoolSetting(fs, "require-dual-engine", cfg.requireDualEngine, envRequireDualEngine, getenv)
	if err != nil {
		return err
	}
	cfg.requireDualEngine = reqDual

	if cfg.requireDualEngine && !cfg.hasEngine2() {
		return fmt.Errorf("dual-engine mode required (--require-dual-engine / %s) without --engine2-url (%s) or --engine2-unix-socket (%s)",
			envRequireDualEngine, envEngine2URL, envEngine2UnixSocket)
	}
	return nil
}

func (c engineConfig) hasEngine2() bool {
	return c.engine2URL != "" || c.engine2UnixSocket != ""
}

func (c engineConfig) statusTimeout() time.Duration {
	if c.engine2Timeout > c.timeout {
		return c.engine2Timeout
	}
	return c.timeout
}

func resolveStringSetting(fs *flag.FlagSet, flagName, flagVal, envName, defaultVal string, getenv func(string) string) string {
	if fs != nil && hasVisitedFlag(fs, flagName) {
		return strings.TrimSpace(flagVal)
	}
	return firstNonEmpty(flagVal, getenv(envName), defaultVal)
}

func resolveBoolSetting(fs *flag.FlagSet, flagName string, flagVal bool, envName string, getenv func(string) string) (bool, error) {
	if fs != nil && hasVisitedFlag(fs, flagName) {
		return flagVal, nil
	}
	if raw := strings.TrimSpace(getenv(envName)); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return false, fmt.Errorf("invalid %s %q: must be boolean", envName, raw)
		}
		return parsed, nil
	}
	return flagVal, nil
}

func resolvePositiveDuration(fs *flag.FlagSet, flagName string, flagVal time.Duration, envName string, defaultVal time.Duration, getenv func(string) string) (time.Duration, error) {
	if flagVal < 0 || (fs != nil && hasVisitedFlag(fs, flagName) && flagVal <= 0) {
		return 0, fmt.Errorf("invalid --%s %s: must be positive", flagName, flagVal)
	}
	if flagVal > 0 {
		return flagVal, nil
	}
	if raw := strings.TrimSpace(getenv(envName)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return 0, fmt.Errorf("invalid %s %q: must be positive duration", envName, raw)
		}
		return parsed, nil
	}
	return defaultVal, nil
}

func splitCommaPrefixes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func buildScannerEngine(cfg engineConfig) (engine.ScannerEngine, error) {
	clamd := engine.NewClamdClient(
		cfg.clamdSocket,
		engine.WithTimeout(cfg.timeout),
		engine.WithSuspectPrefixes(cfg.suspectPrefixes),
	)
	if !cfg.hasEngine2() {
		if cfg.requireDualEngine {
			return nil, fmt.Errorf("dual-engine mode required (%s) without Engine 2 endpoint", envRequireDualEngine)
		}
		return clamd, nil
	}

	httpEng, err := engine.NewHTTPEngineClient(engine.HTTPEngineConfig{
		Name:             cfg.engine2Name,
		BaseURL:          cfg.engine2URL,
		UnixSocket:       cfg.engine2UnixSocket,
		Dialect:          cfg.engine2Dialect,
		APIKey:           cfg.engine2APIKey,
		Timeout:          cfg.engine2Timeout,
		AllowNonLoopback: cfg.engine2AllowNonLoop,
		ReviewOnly:       cfg.engine2ReviewOnly,
		SuspectPrefixes:  cfg.engine2Suspect,
	})
	if err != nil {
		return nil, fmt.Errorf("configure Engine 2: %w", err)
	}

	multi, err := engine.NewMultiEngine(clamd, httpEng)
	if err != nil {
		return nil, fmt.Errorf("build multi-engine scanner: %w", err)
	}
	return multi, nil
}

func resolveAreaMode(fs *flag.FlagSet, flagVal string, getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	mode := resolveStringSetting(fs, "area-mode", flagVal, envAreaMode, scanner.AreaModeArea1Refuse, getenv)
	switch mode {
	case scanner.AreaModeArea1Refuse, scanner.AreaModeArea5CDR:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported area mode %q (expected %q or %q)", mode, scanner.AreaModeArea1Refuse, scanner.AreaModeArea5CDR)
	}
}

func resolveStorageAndModeConfig(fs *flag.FlagSet, cfg *runtimeConfig, getenv func(string) string) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	resolveAuditPaths(cfg, getenv)
	cfg.stagingRoot = firstNonEmpty(cfg.stagingRoot, getenv(envStagingRoot), filepath.Join(cfg.dataDir, relStagingDir))
	cfg.tempDir = firstNonEmpty(cfg.tempDir, getenv(envTempDir), filepath.Join(cfg.dataDir, relTempDir))
	cfg.cleanDir = firstNonEmpty(cfg.cleanDir, getenv(envCleanDir), filepath.Join(cfg.dataDir, relCleanDir))
	cfg.quarantineDir = firstNonEmpty(cfg.quarantineDir, getenv(envQuarantineDir), filepath.Join(cfg.dataDir, relQuarantineDir))

	areaMode, err := resolveAreaMode(fs, cfg.areaMode, getenv)
	if err != nil {
		return err
	}
	cfg.areaMode = areaMode

	if cfg.workers == 0 {
		if rawWorkers := strings.TrimSpace(getenv(envWorkers)); rawWorkers != "" {
			parsed, err := strconv.Atoi(rawWorkers)
			if err != nil || parsed <= 0 {
				return fmt.Errorf("invalid %s %q: must be positive integer", envWorkers, rawWorkers)
			}
			cfg.workers = parsed
		} else {
			cfg.workers = scanner.DefaultWorkers
		}
	} else if cfg.workers < 0 {
		return fmt.Errorf("invalid --workers %d: must be positive integer", cfg.workers)
	}
	return nil
}

func resolveRuntimeConfig(fs *flag.FlagSet, cfg *runtimeConfig, getenv func(string) string) error {
	if err := resolveEngineConfig(fs, &cfg.engineConfig, getenv, true); err != nil {
		return err
	}
	return resolveStorageAndModeConfig(fs, cfg, getenv)
}

func resolveListenAddr(flagVal, envAddr, envHost, envPort, label string) (string, error) {
	if trimmed := strings.TrimSpace(flagVal); trimmed != "" {
		return trimmed, nil
	}
	if trimmed := strings.TrimSpace(envAddr); trimmed != "" {
		return trimmed, nil
	}
	port := strings.TrimSpace(envPort)
	if port == "" {
		return "", fmt.Errorf("%s listen port is required: set the %s port environment variable or pass the address flag", label, label)
	}
	host := strings.TrimSpace(envHost)
	if host == "" {
		host = defaultLoopbackHost
	}
	return net.JoinHostPort(host, port), nil
}

func resolveQuarantineKey(rawEnv string, allowEphemeral bool) (key []byte, ephemeral bool, err error) {
	trimmed := strings.TrimSpace(rawEnv)
	if trimmed == "" {
		if !allowEphemeral {
			return nil, false, fmt.Errorf("refusing non-loopback bind without %s", envQuarantineKey)
		}
		ephemeralKey := make([]byte, quarantineKeyBytes)
		if _, err := io.ReadFull(rand.Reader, ephemeralKey); err != nil {
			return nil, false, fmt.Errorf("generate ephemeral quarantine key: %w", err)
		}
		return ephemeralKey, true, nil
	}
	decoded, err := parseQuarantineKey(trimmed)
	if err != nil {
		return nil, false, fmt.Errorf("invalid %s: %w", envQuarantineKey, err)
	}
	return decoded, false, nil
}

func parseQuarantineKey(raw string) ([]byte, error) {
	if len(raw) == quarantineKeyBytes*2 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == quarantineKeyBytes {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(raw); err == nil && len(decoded) == quarantineKeyBytes {
			return decoded, nil
		}
	}
	if len(raw) == quarantineKeyBytes {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("must decode to %d bytes (64-char hex, base64, or 32-byte key)", quarantineKeyBytes)
}

func openLocalStores(cfg runtimeConfig, quarantineKey []byte) (*store.LocalObjectStore, *store.SQLiteAuditStore, error) {
	objects, err := store.NewLocalObjectStore(cfg.cleanDir, cfg.quarantineDir, quarantineKey)
	if err != nil {
		return nil, nil, fmt.Errorf("init object store: %w", err)
	}
	audit, err := store.OpenSQLiteAuditStore(cfg.auditDBPath, cfg.auditJSONL)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit store: %w", err)
	}
	return objects, audit, nil
}

func openPipeline(cfg runtimeConfig, quarantineKey []byte) (*scanner.Pipeline, *store.LocalObjectStore, *store.SQLiteAuditStore, error) {
	if cfg.zeroRetention && cfg.areaMode == scanner.AreaModeArea5CDR {
		return nil, nil, nil, fmt.Errorf("%s cannot be combined with zero-retention mode; pass --retain-files or set %s=true", scanner.AreaModeArea5CDR, envRetainFiles)
	}
	eng, err := buildScannerEngine(cfg.engineConfig)
	if err != nil {
		return nil, nil, nil, err
	}
	objects, audit, err := openLocalStores(cfg, quarantineKey)
	if err != nil {
		return nil, nil, nil, err
	}
	pipeline := scanner.NewPipeline(eng, audit, objects, scanner.Config{
		StagingRoot:   cfg.stagingRoot,
		TempDir:       cfg.tempDir,
		AreaMode:      cfg.areaMode,
		Workers:       cfg.workers,
		ZeroRetention: cfg.zeroRetention,
		Sandbox:       audit,
	})
	return pipeline, objects, audit, nil
}

func statusResponseFromInfo(st engine.StatusInfo) api.StatusResponse {
	return api.BuildStatusResponse(st)
}

func emitScanResult(w io.Writer, res model.ScanResult, jsonOut bool) error {
	if jsonOut {
		return writeJSONOutput(w, res)
	}
	_, err := fmt.Fprintf(w, "verdict=%s reason=%s file=%q type=%s orig_sha256=%s delivered_sha256=%s storage_ref=%q quarantine_ref=%q detail=%q\n",
		res.Verdict, res.Reason, res.InputName, res.FileType, res.OriginalSHA256, res.DeliveredSHA256, res.StorageRef, res.QuarantineRef, res.Detail)
	return err
}

func emitBatchResult(w io.Writer, batch model.BatchResult, jsonOut bool) error {
	if jsonOut {
		return writeJSONOutput(w, batch)
	}
	if _, err := fmt.Fprintf(w, "batch=%s total=%d clean=%d blocked=%d infected=%d suspect=%d error=%d\n",
		batch.BatchID, batch.Total, batch.Clean, batch.Blocked, batch.Infected, batch.Suspect, batch.Error); err != nil {
		return err
	}
	for _, r := range batch.Results {
		if err := emitScanResult(w, r, false); err != nil {
			return err
		}
	}
	return nil
}

func writeJSONOutput(w io.Writer, payload any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

func parseFlagsAnywhere(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	cur := args
	for len(cur) > 0 {
		if err := fs.Parse(cur); err != nil {
			return nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			break
		}
		consumed := len(cur) - len(rem)
		if consumed > 0 && cur[consumed-1] == "--" {
			positional = append(positional, rem...)
			break
		}
		positional = append(positional, rem[0])
		cur = rem[1:]
	}
	return positional, nil
}

func hasVisitedFlag(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
