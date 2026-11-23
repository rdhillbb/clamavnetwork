// Command scan-path runs `scangate scan` on a staged file or directory,
// forwards BatchResult JSON findings, and preserves scangate's exit code (0/1/2).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"testapps/internal/wire"
)

const (
	envScangateBin     = "SCANGATE_BIN"
	defaultScangateBin = "scangate"
	defaultTenant      = "default"
	exitCodeFailure    = 1
	exitCodeUsage      = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	defaultBin := strings.TrimSpace(os.Getenv(envScangateBin))
	if defaultBin == "" {
		defaultBin = defaultScangateBin
	}

	fs := flag.NewFlagSet("scan-path", flag.ContinueOnError)
	scangateBin := fs.String("scangate", defaultBin, "path to scangate binary (or SCANGATE_BIN)")
	clamdSocket := fs.String("clamd-socket", "", "path to clamd Unix socket (defaults to CLAMD_SOCKET)")
	stagingRoot := fs.String("staging-root", "", "staging root directory (defaults to SCAN_STAGING_ROOT)")
	dataDir := fs.String("data-dir", "", "gateway runtime data directory (defaults to GATEWAY_DATA_DIR)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	scanPath := fs.String("path", "", "staged file or directory path relative to staging root")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan-path: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	bin := strings.TrimSpace(*scangateBin)
	if bin == "" {
		fmt.Fprintf(os.Stderr, "scan-path: --scangate (or %s) must not be empty\n", envScangateBin)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}
	trimmedPath := strings.TrimSpace(*scanPath)
	if trimmedPath == "" {
		fmt.Fprintln(os.Stderr, "scan-path: --path is required")
		return exitCodeUsage
	}

	cmdArgs := []string{"scan", "--json", "--tenant", strings.TrimSpace(*tenant)}
	if sock := strings.TrimSpace(*clamdSocket); sock != "" {
		cmdArgs = append(cmdArgs, "--clamd-socket", sock)
	}
	if root := strings.TrimSpace(*stagingRoot); root != "" {
		cmdArgs = append(cmdArgs, "--staging-root", root)
	}
	if dir := strings.TrimSpace(*dataDir); dir != "" {
		cmdArgs = append(cmdArgs, "--data-dir", dir)
	}
	cmdArgs = append(cmdArgs, "--", trimmedPath)

	cmd := exec.Command(bin, cmdArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "scan-path: execute %q %v: %v\n", bin, cmdArgs, err)
		return exitCodeFailure
	}
	return 0
}
