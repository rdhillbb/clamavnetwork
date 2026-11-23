// Command status runs `scangate status` against a clamd Unix socket,
// forwards its JSON (or compact text) output, and preserves its exit code (0/1/2).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	envScangateBin     = "SCANGATE_BIN"
	defaultScangateBin = "scangate"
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

	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	scangateBin := fs.String("scangate", defaultBin, "path to scangate binary (or SCANGATE_BIN)")
	clamdSocket := fs.String("clamd-socket", "", "path to clamd Unix socket (defaults to CLAMD_SOCKET)")
	jsonOut := fs.Bool("json", true, "emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "status: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	bin := strings.TrimSpace(*scangateBin)
	if bin == "" {
		fmt.Fprintf(os.Stderr, "status: --scangate (or %s) must not be empty\n", envScangateBin)
		return exitCodeUsage
	}

	cmdArgs := []string{"status", fmt.Sprintf("--json=%t", *jsonOut)}
	if sock := strings.TrimSpace(*clamdSocket); sock != "" {
		cmdArgs = append(cmdArgs, "--clamd-socket", sock)
	}

	cmd := exec.Command(bin, cmdArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "status: execute %q %v: %v\n", bin, cmdArgs, err)
		return exitCodeFailure
	}
	return 0
}
