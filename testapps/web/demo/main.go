// Command demo starts a live clamd + scangate serve stack via harness.StartProcess
// on port_registry.py reserved ports (or explicit test ports), stages generated
// fixtures under <runtime-dir>/staging, optionally opens Google Chrome, and runs
// cleanly until SIGINT or SIGTERM.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"testapps/internal/harness"
)

const (
	envPortRegistry      = "PORT_REGISTRY"
	portRegistrySubpath  = "bin/port_registry.py"
	httpRegistryName     = "clamav-gateway-http"
	grpcRegistryName     = "clamav-gateway-grpc"
	loopbackHost         = "127.0.0.1"
	unsetPort            = -1
	maxTCPPort           = 65535
	ephemeralKeyBytes    = 24
	portLookupTimeout    = 10 * time.Second
	browserLaunchWait    = 10 * time.Second
	exitCodeSuccess      = 0
	exitCodeFailure      = 1
	exitCodeUsage        = 2
	maxSampleCustomPaths = 3
	customStagingDirName = "custom"
)

type demoReadyInfo struct {
	URL             string            `json:"url"`
	HTTPAddr        string            `json:"http_addr"`
	GRPCAddr        string            `json:"grpc_addr"`
	ClamdSocket     string            `json:"clamd_socket"`
	StagingRoot     string            `json:"staging_root"`
	AuthEnabled     bool              `json:"auth_enabled"`
	BearerToken     string            `json:"bearer_token,omitempty"`
	CustomDocsCount int               `json:"custom_docs_count"`
	CustomDocsPaths []string          `json:"custom_docs_paths,omitempty"`
	SamplePaths     map[string]string `json:"sample_paths"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	auth := fs.Bool("auth", false, "generate an ephemeral CSPRNG bearer token for API/UI auth")
	openChrome := fs.Bool("open-chrome", false, "open the live Web console in a foreground Chrome window")
	httpPort := fs.Int("http-port", unsetPort, "loopback HTTP port (default: resolve clamav-gateway-http via port_registry.py)")
	grpcPort := fs.Int("grpc-port", unsetPort, "loopback gRPC port (default: resolve clamav-gateway-grpc via port_registry.py)")
	runtimeDir := fs.String("runtime-dir", "", "runtime/staging directory (default: temporary directory cleaned on exit)")
	docsDir := fs.String("docs-dir", "", "optional directory of custom documents to stage under <staging_root>/custom")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "demo: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}
	if err := validatePortFlag("http-port", *httpPort); err != nil {
		fmt.Fprintf(os.Stderr, "demo: %v\n", err)
		return exitCodeUsage
	}
	if err := validatePortFlag("grpc-port", *grpcPort); err != nil {
		fmt.Fprintf(os.Stderr, "demo: %v\n", err)
		return exitCodeUsage
	}

	docsDirProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "docs-dir" {
			docsDirProvided = true
		}
	})
	trimmedDocsDir := strings.TrimSpace(*docsDir)
	if docsDirProvided && trimmedDocsDir == "" {
		fmt.Fprintln(os.Stderr, "demo: --docs-dir requires a non-empty directory path")
		return exitCodeUsage
	}

	resolvedHTTPPort := *httpPort
	if resolvedHTTPPort == unsetPort {
		port, err := resolveRegistryPort(httpRegistryName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "demo: resolve %s port: %v\n", httpRegistryName, err)
			return exitCodeFailure
		}
		resolvedHTTPPort = port
	}

	resolvedGRPCPort := *grpcPort
	if resolvedGRPCPort == unsetPort {
		port, err := resolveRegistryPort(grpcRegistryName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "demo: resolve %s port: %v\n", grpcRegistryName, err)
			return exitCodeFailure
		}
		resolvedGRPCPort = port
	}

	var apiKey string
	if *auth {
		generated, err := generateEphemeralToken(ephemeralKeyBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "demo: generate ephemeral bearer token: %v\n", err)
			return exitCodeFailure
		}
		apiKey = generated
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	stack, err := harness.StartProcess(sigCtx, harness.ProcessConfig{
		RuntimeDir:        strings.TrimSpace(*runtimeDir),
		HTTPAddr:          fmt.Sprintf("%s:%d", loopbackHost, resolvedHTTPPort),
		GRPCAddr:          fmt.Sprintf("%s:%d", loopbackHost, resolvedGRPCPort),
		APIKey:            apiKey,
		CustomDocsDir:     trimmedDocsDir,
		RequireFreshClamd: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "demo: start live stack: %v\n", err)
		return exitCodeFailure
	}
	defer func() {
		if closeErr := stack.Close(); closeErr != nil {
			fmt.Fprintf(os.Stderr, "demo: shutdown stack: %v\n", closeErr)
		}
	}()

	consoleURL := "http://" + stack.HTTPAddr + "/"
	samplePaths := map[string]string{
		"clean_dir":   "clean",
		"mixed_dir":   stack.Fixtures.MixedBatchRel,
		"clean_pdf":   "clean/clean.pdf",
		"macros_docx": stack.Fixtures.BlockedRel.MacrosDOCX,
		"eicar_docx":  stack.Fixtures.EicarDOCXRel,
	}
	if len(stack.CustomDocsPaths) > 0 {
		samplePaths["custom_dir"] = customStagingDirName
		samplePaths["custom_sample"] = stack.CustomDocsPaths[0]
	}

	ready := demoReadyInfo{
		URL:         consoleURL,
		HTTPAddr:    stack.HTTPAddr,
		GRPCAddr:    stack.GRPCAddr,
		ClamdSocket: stack.ClamdSocket,
		StagingRoot: stack.StagingRoot,
		AuthEnabled: *auth,
		// WHY: When --auth is enabled, the ephemeral token is surfaced once on stdout so
		// the interactive operator can paste it into Chrome #apiToken; never written to disk.
		BearerToken:     apiKey,
		CustomDocsCount: len(stack.CustomDocsPaths),
		CustomDocsPaths: append([]string(nil), stack.CustomDocsPaths...),
		SamplePaths:     samplePaths,
	}

	line, err := json.Marshal(ready)
	if err != nil {
		fmt.Fprintf(os.Stderr, "demo: encode ready payload: %v\n", err)
		return exitCodeFailure
	}
	fmt.Println(string(line))

	fmt.Fprintf(os.Stderr, "Web Console ready at %s\n", consoleURL)
	fmt.Fprintf(os.Stderr, "Staged fixtures root: %s (try staged path %q or %q)\n", stack.StagingRoot, "clean", stack.Fixtures.MixedBatchRel)
	if len(stack.CustomDocsPaths) > 0 {
		sampleLimit := min(len(stack.CustomDocsPaths), maxSampleCustomPaths)
		fmt.Fprintf(os.Stderr, "Staged custom docs (%d file(s)): in Chrome Scan Staged Path try %q or %s\n",
			len(stack.CustomDocsPaths), customStagingDirName, strings.Join(stack.CustomDocsPaths[:sampleLimit], ", "))
	}
	if *auth {
		fmt.Fprintln(os.Stderr, "Auth enabled: paste the ephemeral bearer_token printed on stdout into #apiToken in the Web UI.")
	}
	fmt.Fprintln(os.Stderr, "Press Ctrl-C (SIGINT) or send SIGTERM to shut down.")

	if *openChrome {
		if err := openChromeWindow(consoleURL); err != nil {
			fmt.Fprintf(os.Stderr, "demo: could not open Chrome automatically (%v); open %s manually\n", err, consoleURL)
		}
	}

	<-sigCtx.Done()
	if err := stack.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "demo: clean shutdown failed: %v\n", err)
		return exitCodeFailure
	}
	return exitCodeSuccess
}

func validatePortFlag(name string, port int) error {
	if port < unsetPort || port > maxTCPPort {
		return fmt.Errorf("--%s %d must be -1 (registry) or 0..%d", name, port, maxTCPPort)
	}
	return nil
}

func resolveRegistryPort(serviceName string) (int, error) {
	registryScript := strings.TrimSpace(os.Getenv(envPortRegistry))
	if registryScript == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return 0, fmt.Errorf("resolve home directory for %s: %w", portRegistrySubpath, err)
		}
		registryScript = filepath.Join(homeDir, portRegistrySubpath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), portLookupTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "python3", "-B", registryScript, "get", serviceName, "--quiet")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("execute %s get %s: %w (%s)", registryScript, serviceName, err, strings.TrimSpace(string(out)))
	}
	port, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || port <= 0 || port > maxTCPPort {
		return 0, fmt.Errorf("invalid port %q returned by %s for %s", strings.TrimSpace(string(out)), registryScript, serviceName)
	}
	return port, nil
}

func generateEphemeralToken(numBytes int) (string, error) {
	raw := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func openChromeWindow(targetURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), browserLaunchWait)
	defer cancel()

	if runtime.GOOS == "darwin" {
		// WHY: `open -a "Google Chrome"` reuses background Spaces on macOS;
		// AppleScript opens a new window in the active Space and activates Chrome.
		script := `on run argv
	set targetURL to item 1 of argv
	tell application "Google Chrome"
		make new window
		set URL of active tab of front window to targetURL
		activate
	end tell
end run`
		cmd := exec.CommandContext(ctx, "osascript", "-e", script, "--", targetURL)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("osascript open Chrome %q: %w (%s)", targetURL, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	cmd := exec.CommandContext(ctx, "xdg-open", targetURL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("xdg-open %q: %w (%s)", targetURL, err, strings.TrimSpace(string(out)))
	}
	return nil
}
