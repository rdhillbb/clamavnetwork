// Command scan-stdin pipes a local file (or standard input) to
// `scangate scan --stdin <name>`, forwards ScanResult JSON findings, and
// preserves scangate's exit code (0/1/2).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

	fs := flag.NewFlagSet("scan-stdin", flag.ContinueOnError)
	scangateBin := fs.String("scangate", defaultBin, "path to scangate binary (or SCANGATE_BIN)")
	clamdSocket := fs.String("clamd-socket", "", "path to clamd Unix socket (defaults to CLAMD_SOCKET)")
	dataDir := fs.String("data-dir", "", "gateway runtime data directory (defaults to GATEWAY_DATA_DIR)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	name := fs.String("name", "", "filename passed to scangate --stdin (defaults to basename of --file)")
	filePath := fs.String("file", "", "optional local file to stream via stdin (reads os.Stdin when omitted)")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan-stdin: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	bin := strings.TrimSpace(*scangateBin)
	if bin == "" {
		fmt.Fprintf(os.Stderr, "scan-stdin: --scangate (or %s) must not be empty\n", envScangateBin)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "scan-stdin: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}

	trimmedFile := strings.TrimSpace(*filePath)
	stdinName := strings.TrimSpace(*name)
	var stdinReader io.Reader = os.Stdin
	if trimmedFile != "" {
		f, err := os.Open(trimmedFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan-stdin: open %q: %v\n", trimmedFile, err)
			return exitCodeFailure
		}
		defer func() { _ = f.Close() }()

		info, err := f.Stat()
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan-stdin: stat %q: %v\n", trimmedFile, err)
			return exitCodeFailure
		}
		if info.IsDir() {
			fmt.Fprintf(os.Stderr, "scan-stdin: --file %q must be a regular file, not a directory\n", trimmedFile)
			return exitCodeUsage
		}
		stdinReader = f
		if stdinName == "" {
			stdinName = filepath.Base(trimmedFile)
		}
	}
	if stdinName == "" {
		fmt.Fprintln(os.Stderr, "scan-stdin: --name is required when --file is omitted")
		return exitCodeUsage
	}

	cmdArgs := []string{"scan", "--json", "--tenant", strings.TrimSpace(*tenant), "--stdin", stdinName}
	if sock := strings.TrimSpace(*clamdSocket); sock != "" {
		cmdArgs = append(cmdArgs, "--clamd-socket", sock)
	}
	if dir := strings.TrimSpace(*dataDir); dir != "" {
		cmdArgs = append(cmdArgs, "--data-dir", dir)
	}

	cmd := exec.Command(bin, cmdArgs...)
	cmd.Stdin = stdinReader
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "scan-stdin: execute %q %v: %v\n", bin, cmdArgs, err)
		return exitCodeFailure
	}
	return 0
}
