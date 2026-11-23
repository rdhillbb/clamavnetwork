// Command scandir walks a user-supplied document directory, starts an isolated
// live clamd + scangate serve stack via harness.StartProcess, scans every
// staged regular file across REST (POST /api/scan), gRPC (ScanStream), and CLI
// (scangate scan --stdin), prints live per-file progress to stderr, and asserts
// cross-interface parity on Verdict, Reason, FileType, and OriginalSHA256.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"testapps/internal/harness"
	"testapps/internal/wire"
)

const (
	exitCodeSuccess = 0
	exitCodeFailure = 1
	exitCodeUsage   = 2

	defaultTenant         = "default"
	loopbackDynamicBind   = "127.0.0.1:0"
	perFileScanTimeout    = 60 * time.Second
	shortSHALength        = 12
	progressVerdictWidth  = 9
	progressPathWidth     = 32
	summaryTablePadding   = 2
	summaryTablePadChar   = ' '
	summaryHeaderRowCount = 2
	hiddenEntryPrefix     = "."
	cliExitCodeFailure    = 1

	parityLabelOK       = "OK"
	parityLabelMismatch = "MISMATCH"
	parityStatusPass    = "PASS"
	parityStatusFail    = "FAIL"
	emptyReasonDisplay  = "none"
	emptyColumnDisplay  = "-"
)

// InterfaceSummary captures the parity-relevant fields returned by one interface.
type InterfaceSummary struct {
	Verdict        wire.Verdict  `json:"verdict"`
	Reason         wire.Reason   `json:"reason"`
	FileType       wire.FileType `json:"file_type"`
	OriginalSHA256 string        `json:"original_sha256"`
	ThreatRule     string        `json:"threat_rule,omitempty"`
	Error          string        `json:"error,omitempty"`
}

// FileParityReport records cross-interface scan outcomes for one staged file.
type FileParityReport struct {
	Path            string           `json:"path"`
	Name            string           `json:"name"`
	Parity          bool             `json:"parity"`
	MismatchDetails []string         `json:"mismatch_details,omitempty"`
	Verdict         wire.Verdict     `json:"verdict,omitempty"`
	Reason          wire.Reason      `json:"reason,omitempty"`
	FileType        wire.FileType    `json:"file_type,omitempty"`
	OriginalSHA256  string           `json:"original_sha256,omitempty"`
	REST            InterfaceSummary `json:"rest"`
	GRPC            InterfaceSummary `json:"grpc"`
	CLI             InterfaceSummary `json:"cli"`
}

// ScanDirReport summarizes the parity run across all staged documents in a directory.
type ScanDirReport struct {
	Dir         string             `json:"dir"`
	Tenant      string             `json:"tenant"`
	Total       int                `json:"total"`
	Matched     int                `json:"matched"`
	Mismatched  int                `json:"mismatched"`
	Clean       int                `json:"clean"`
	Blocked     int                `json:"blocked"`
	Infected    int                `json:"infected"`
	Suspect     int                `json:"suspect"`
	Error       int                `json:"error"`
	ExitCode    int                `json:"exit_code"`
	AllParityOK bool               `json:"all_parity_ok"`
	Files       []FileParityReport `json:"files"`
}

type interfaceResults struct {
	rest    wire.ScanResult
	restErr error
	grpc    wire.ScanResult
	grpcErr error
	cli     wire.ScanResult
	cliErr  error
}

type scanDeps struct {
	startProcess func(ctx context.Context, cfg harness.ProcessConfig) (*harness.ProcessStack, error)
	scanFile     func(ctx context.Context, stack *harness.ProcessStack, cliDataDir, tenant, rel, fullPath string, index, total int) interfaceResults
}

func defaultScanDeps() scanDeps {
	return scanDeps{
		startProcess: harness.StartProcess,
		scanFile: func(ctx context.Context, stack *harness.ProcessStack, cliDataDir, tenant, rel, fullPath string, _, _ int) interfaceResults {
			return scanStagedFile(ctx, stack, cliDataDir, tenant, rel, fullPath)
		},
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultScanDeps()))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, deps scanDeps) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.startProcess == nil {
		deps.startProcess = harness.StartProcess
	}
	if deps.scanFile == nil {
		deps.scanFile = defaultScanDeps().scanFile
	}

	opts, code := parseAndValidateArgs(args, stderr)
	if code != exitCodeSuccess {
		return code
	}

	stack, err := deps.startProcess(ctx, harness.ProcessConfig{
		RuntimeDir:        opts.runtimeDir,
		HTTPAddr:          loopbackDynamicBind,
		GRPCAddr:          loopbackDynamicBind,
		CustomDocsDir:     opts.resolvedDir,
		RequireFreshClamd: true,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: start live stack for %q: %v\n", opts.resolvedDir, err)
		return exitCodeFailure
	}

	exitCode := runParityScan(ctx, opts, stack, stdout, stderr, deps)
	if closeErr := stack.Close(); closeErr != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: close live stack: %v\n", closeErr)
		if exitCode == exitCodeSuccess {
			exitCode = exitCodeFailure
		}
	}
	return exitCode
}

type parsedOptions struct {
	resolvedDir string
	tenant      string
	jsonOut     bool
	runtimeDir  string
}

func parseAndValidateArgs(args []string, stderr io.Writer) (parsedOptions, int) {
	fs := flag.NewFlagSet("scandir", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dirFlag := fs.String("dir", "", "directory of documents to scan across REST, gRPC, and CLI")
	tenantFlag := fs.String("tenant", defaultTenant, "tenant identifier")
	jsonOut := fs.Bool("json", false, "emit structured JSON summary report after progress lines")
	runtimeDir := fs.String("runtime-dir", "", "optional runtime/staging root directory")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return parsedOptions{}, exitCodeUsage
	}

	dirProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "dir" {
			dirProvided = true
		}
	})
	trimmedDir := strings.TrimSpace(*dirFlag)
	if dirProvided && trimmedDir == "" {
		_, _ = fmt.Fprintln(stderr, "scandir: --dir requires a non-empty directory path")
		return parsedOptions{}, exitCodeUsage
	}
	if dirProvided && len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scandir: cannot combine --dir %q with positional arguments %v\n", trimmedDir, pos)
		return parsedOptions{}, exitCodeUsage
	}
	if trimmedDir == "" {
		if len(pos) != 1 {
			_, _ = fmt.Fprintln(stderr, "scandir: usage: scandir [--dir] <directory> [--tenant <id>] [--json] [--runtime-dir <dir>]")
			return parsedOptions{}, exitCodeUsage
		}
		trimmedDir = strings.TrimSpace(pos[0])
	}
	if trimmedDir == "" {
		_, _ = fmt.Fprintln(stderr, "scandir: directory path must not be empty")
		return parsedOptions{}, exitCodeUsage
	}

	if err := wire.ValidateTenant(*tenantFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: invalid --tenant: %v\n", err)
		return parsedOptions{}, exitCodeUsage
	}

	resolvedDir, err := validateCustomDocsDir(trimmedDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: invalid directory %q: %v\n", trimmedDir, err)
		return parsedOptions{}, exitCodeUsage
	}

	return parsedOptions{
		resolvedDir: resolvedDir,
		tenant:      strings.TrimSpace(*tenantFlag),
		jsonOut:     *jsonOut,
		runtimeDir:  strings.TrimSpace(*runtimeDir),
	}, exitCodeSuccess
}

func validateCustomDocsDir(rawDir string) (string, error) {
	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return "", fmt.Errorf("stat directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("path must be a directory, not a symlink or regular file (mode %s)", info.Mode())
	}

	root, err := os.OpenRoot(absDir)
	if err != nil {
		return "", fmt.Errorf("open directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	openedInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) {
		return "", fmt.Errorf("directory changed during open (stat error: %v)", err)
	}

	regularCount := 0
	walkErr := fs.WalkDir(root.FS(), ".", func(relPath string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relPath == "." {
			return nil
		}
		entryInfo, err := root.Lstat(relPath)
		if err != nil {
			return fmt.Errorf("lstat %q: %w", relPath, err)
		}
		if entryInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink not allowed at %q", relPath)
		}
		if entryInfo.IsDir() {
			return nil
		}
		if !entryInfo.Mode().IsRegular() {
			return fmt.Errorf("non-regular file %q (mode %s) is not allowed", relPath, entryInfo.Mode())
		}
		for _, seg := range strings.Split(relPath, "/") {
			if strings.HasPrefix(seg, hiddenEntryPrefix) {
				return nil
			}
		}
		f, err := root.OpenFile(relPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("open %q: %w", relPath, err)
		}
		statInfo, statErr := f.Stat()
		closeErr := f.Close()
		if statErr != nil || !statInfo.Mode().IsRegular() || !os.SameFile(entryInfo, statInfo) {
			return errors.Join(fmt.Errorf("validate regular file %q (stat error: %v)", relPath, statErr), closeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %q: %w", relPath, closeErr)
		}
		regularCount++
		return nil
	})
	if walkErr != nil {
		return "", walkErr
	}
	if regularCount == 0 {
		return "", errors.New("directory contains no non-hidden regular files")
	}
	return absDir, nil
}

func runParityScan(
	ctx context.Context,
	opts parsedOptions,
	stack *harness.ProcessStack,
	stdout io.Writer,
	stderr io.Writer,
	deps scanDeps,
) int {
	if len(stack.CustomDocsPaths) == 0 {
		_, _ = fmt.Fprintf(stderr, "scandir: no staged custom documents found for %q\n", opts.resolvedDir)
		return exitCodeFailure
	}

	cliDataDir, err := os.MkdirTemp("", "scandir-cli-")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: create cli data dir: %v\n", err)
		return exitCodeFailure
	}
	defer func() {
		if rmErr := os.RemoveAll(cliDataDir); rmErr != nil {
			_, _ = fmt.Fprintf(stderr, "scandir: remove cli data dir %q: %v\n", cliDataDir, rmErr)
		}
	}()

	report := ScanDirReport{
		Dir:         opts.resolvedDir,
		Tenant:      opts.tenant,
		Total:       len(stack.CustomDocsPaths),
		AllParityOK: true,
		Files:       make([]FileParityReport, 0, len(stack.CustomDocsPaths)),
	}

	hasErrorVerdict := false
	for idx, rel := range stack.CustomDocsPaths {
		fullPath := filepath.Join(stack.StagingRoot, filepath.FromSlash(rel))
		scanCtx, cancel := context.WithTimeout(ctx, perFileScanTimeout)
		res := deps.scanFile(scanCtx, stack, cliDataDir, opts.tenant, rel, fullPath, idx, report.Total)
		cancel()

		entry := evaluateFileParity(rel, res)
		report.Files = append(report.Files, entry)
		if entry.Parity {
			report.Matched++
		} else {
			report.Mismatched++
			report.AllParityOK = false
		}
		tallyVerdict(&report, entry, &hasErrorVerdict)

		if _, writeErr := fmt.Fprintln(stderr, formatProgressLine(idx, report.Total, entry)); writeErr != nil {
			_, _ = fmt.Fprintf(stderr, "scandir: write progress for %q: %v\n", rel, writeErr)
			return exitCodeFailure
		}
	}

	if !report.AllParityOK || hasErrorVerdict {
		report.ExitCode = exitCodeFailure
	} else {
		report.ExitCode = exitCodeSuccess
	}

	if err := writeSummary(stdout, report, opts.jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scandir: write summary output: %v\n", err)
		return exitCodeFailure
	}
	return report.ExitCode
}

func scanStagedFile(ctx context.Context, stack *harness.ProcessStack, cliDataDir, tenant, rel, fullPath string) interfaceResults {
	name := path.Base(rel)
	var out interfaceResults

	restFile, err := os.Open(fullPath)
	if err != nil {
		out.restErr = fmt.Errorf("open %q for REST upload: %w", fullPath, err)
	} else {
		out.rest, out.restErr = stack.REST.ScanFile(ctx, tenant, name, restFile)
		if closeErr := restFile.Close(); closeErr != nil && out.restErr == nil {
			out.restErr = fmt.Errorf("close %q after REST upload: %w", fullPath, closeErr)
		}
	}

	grpcFile, err := os.Open(fullPath)
	if err != nil {
		out.grpcErr = fmt.Errorf("open %q for gRPC stream: %w", fullPath, err)
	} else {
		out.grpc, out.grpcErr = stack.GRPC.ScanStream(ctx, tenant, name, grpcFile, wire.DefaultGRPCChunkSize)
		if closeErr := grpcFile.Close(); closeErr != nil && out.grpcErr == nil {
			out.grpcErr = fmt.Errorf("close %q after gRPC stream: %w", fullPath, closeErr)
		}
	}

	out.cli, out.cliErr = runCLIScanStdin(ctx, stack.ScangateBin, stack.ClamdSocket, cliDataDir, tenant, name, fullPath)
	return out
}

func runCLIScanStdin(ctx context.Context, scangateBin, clamdSocket, cliDataDir, tenant, name, fullPath string) (wire.ScanResult, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return wire.ScanResult{}, fmt.Errorf("open %q for CLI scan: %w", fullPath, err)
	}
	defer func() { _ = f.Close() }()

	args := []string{
		"scan",
		"--clamd-socket", clamdSocket,
		"--data-dir", cliDataDir,
		"--tenant", tenant,
		"--stdin", name,
		"--json",
	}
	cmd := exec.CommandContext(ctx, scangateBin, args...)
	cmd.Stdin = f
	cmd.Env = sanitizeCLIEnv(os.Environ())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != cliExitCodeFailure {
			return wire.ScanResult{}, fmt.Errorf("execute %q %v: %w (stderr=%q)", scangateBin, args, runErr, strings.TrimSpace(stderr.String()))
		}
	}

	var res wire.ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		return wire.ScanResult{}, fmt.Errorf("decode CLI scan JSON for %q: %w (stdout=%q stderr=%q)", name, err, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()))
	}
	return res, nil
}

func evaluateFileParity(rel string, res interfaceResults) FileParityReport {
	entry := FileParityReport{
		Path: rel,
		Name: path.Base(rel),
		REST: summarizeInterface(res.rest, res.restErr),
		GRPC: summarizeInterface(res.grpc, res.grpcErr),
		CLI:  summarizeInterface(res.cli, res.cliErr),
	}

	var mismatches []string
	if res.restErr != nil {
		mismatches = append(mismatches, fmt.Sprintf("rest error: %v", res.restErr))
	}
	if res.grpcErr != nil {
		mismatches = append(mismatches, fmt.Sprintf("grpc error: %v", res.grpcErr))
	}
	if res.cliErr != nil {
		mismatches = append(mismatches, fmt.Sprintf("cli error: %v", res.cliErr))
	}

	if len(mismatches) == 0 {
		if entry.REST.Verdict != entry.GRPC.Verdict || entry.GRPC.Verdict != entry.CLI.Verdict {
			mismatches = append(mismatches, fmt.Sprintf("verdict: rest=%s grpc=%s cli=%s", entry.REST.Verdict, entry.GRPC.Verdict, entry.CLI.Verdict))
		}
		if entry.REST.Reason != entry.GRPC.Reason || entry.GRPC.Reason != entry.CLI.Reason {
			mismatches = append(mismatches, fmt.Sprintf("reason: rest=%q grpc=%q cli=%q", entry.REST.Reason, entry.GRPC.Reason, entry.CLI.Reason))
		}
		if entry.REST.FileType != entry.GRPC.FileType || entry.GRPC.FileType != entry.CLI.FileType {
			mismatches = append(mismatches, fmt.Sprintf("file_type: rest=%q grpc=%q cli=%q", entry.REST.FileType, entry.GRPC.FileType, entry.CLI.FileType))
		}
		if entry.REST.OriginalSHA256 != entry.GRPC.OriginalSHA256 || entry.GRPC.OriginalSHA256 != entry.CLI.OriginalSHA256 {
			mismatches = append(mismatches, fmt.Sprintf("original_sha256: rest=%s grpc=%s cli=%s", entry.REST.OriginalSHA256, entry.GRPC.OriginalSHA256, entry.CLI.OriginalSHA256))
		}
	}

	entry.MismatchDetails = mismatches
	entry.Parity = len(mismatches) == 0
	if entry.Parity {
		entry.Verdict = entry.REST.Verdict
		entry.Reason = entry.REST.Reason
		entry.FileType = entry.REST.FileType
		entry.OriginalSHA256 = entry.REST.OriginalSHA256
	} else {
		entry.Verdict = firstNonEmptyVerdict(entry.REST.Verdict, entry.GRPC.Verdict, entry.CLI.Verdict)
		entry.Reason = firstNonEmptyReason(entry.REST.Reason, entry.GRPC.Reason, entry.CLI.Reason)
		entry.FileType = firstNonEmptyFileType(entry.REST.FileType, entry.GRPC.FileType, entry.CLI.FileType)
		entry.OriginalSHA256 = firstNonEmptyString(entry.REST.OriginalSHA256, entry.GRPC.OriginalSHA256, entry.CLI.OriginalSHA256)
	}
	return entry
}

func summarizeInterface(res wire.ScanResult, err error) InterfaceSummary {
	if err != nil {
		return InterfaceSummary{
			Verdict: wire.VerdictError,
			Error:   err.Error(),
		}
	}
	return InterfaceSummary{
		Verdict:        res.Verdict,
		Reason:         res.Reason,
		FileType:       res.FileType,
		OriginalSHA256: res.OriginalSHA256,
		ThreatRule:     res.ThreatRule,
	}
}

func tallyVerdict(report *ScanDirReport, entry FileParityReport, hasErrorVerdict *bool) {
	if entry.REST.Verdict == wire.VerdictError || entry.GRPC.Verdict == wire.VerdictError || entry.CLI.Verdict == wire.VerdictError {
		*hasErrorVerdict = true
	}
	switch entry.Verdict {
	case wire.VerdictClean:
		report.Clean++
	case wire.VerdictBlocked:
		report.Blocked++
	case wire.VerdictInfected:
		report.Infected++
	case wire.VerdictSuspect:
		report.Suspect++
	case wire.VerdictError:
		report.Error++
		*hasErrorVerdict = true
	}
}

func formatProgressLine(idx, total int, entry FileParityReport) string {
	verdict := string(entry.Verdict)
	if verdict == "" {
		verdict = string(wire.VerdictError)
	}
	parity := parityLabelOK
	if !entry.Parity {
		parity = parityLabelMismatch
	}
	idxWidth := len(strconv.Itoa(total))
	line := fmt.Sprintf("[%*d/%d] %-*s %-*s parity=%s",
		idxWidth, idx+1, total,
		progressVerdictWidth, humanCell(verdict),
		progressPathWidth, humanCell(entry.Path),
		parity,
	)
	if entry.Reason != wire.ReasonNone && string(entry.Reason) != emptyReasonDisplay {
		line += fmt.Sprintf("  reason=%s", humanCell(string(entry.Reason)))
	}
	return line
}

// Control bytes in filenames must not become table delimiters or terminal commands.
func humanCell(value string) string {
	if utf8.ValidString(value) && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return value
	}
	return strconv.QuoteToGraphic(value)
}

func writeSummary(stdout io.Writer, report ScanDirReport, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	parityStatus := parityStatusPass
	if !report.AllParityOK {
		parityStatus = parityStatusFail
	}
	if _, err := fmt.Fprintf(stdout, "scandir summary: %s (tenant=%s)\n", humanCell(report.Dir), humanCell(report.Tenant)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "  Total: %d | Parity: %d/%d (%s) | Clean: %d | Blocked: %d | Infected: %d | Suspect: %d | Error: %d\n\n",
		report.Total, report.Matched, report.Total, parityStatus,
		report.Clean, report.Blocked, report.Infected, report.Suspect, report.Error); err != nil {
		return err
	}

	// Format all table rows in one tabwriter pass so un-tabbed mismatch lines do not reset column widths.
	var tableBuf bytes.Buffer
	tw := tabwriter.NewWriter(&tableBuf, 0, 0, summaryTablePadding, summaryTablePadChar, 0)
	if _, err := fmt.Fprintln(tw, "  FILE\tTYPE\tVERDICT\tREASON\tSHA-256\tPARITY"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(tw, "  ----\t----\t-------\t------\t-------\t------"); err != nil {
		return err
	}
	for _, f := range report.Files {
		fileType := string(f.FileType)
		if fileType == "" {
			fileType = emptyColumnDisplay
		}
		verdict := string(f.Verdict)
		if verdict == "" {
			verdict = string(wire.VerdictError)
		}
		reason := string(f.Reason)
		if reason == "" || reason == emptyReasonDisplay {
			reason = emptyColumnDisplay
		}
		sha := f.OriginalSHA256
		if sha == "" {
			sha = emptyColumnDisplay
		} else if len(sha) > shortSHALength {
			sha = sha[:shortSHALength]
		}
		parity := parityLabelOK
		if !f.Parity {
			parity = parityLabelMismatch
		}
		if _, err := fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			humanCell(f.Path), humanCell(fileType), humanCell(verdict), humanCell(reason), humanCell(sha), parity); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	rows := strings.Split(strings.TrimSuffix(tableBuf.String(), "\n"), "\n")
	for i := 0; i < summaryHeaderRowCount && i < len(rows); i++ {
		if _, err := fmt.Fprintln(stdout, rows[i]); err != nil {
			return err
		}
	}
	for i, f := range report.Files {
		rowIdx := summaryHeaderRowCount + i
		if rowIdx < len(rows) {
			if _, err := fmt.Fprintln(stdout, rows[rowIdx]); err != nil {
				return err
			}
		}
		for _, detail := range f.MismatchDetails {
			if _, err := fmt.Fprintf(stdout, "      mismatch: %s\n", humanCell(detail)); err != nil {
				return err
			}
		}
	}
	return nil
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

// Clear ambient gateway/clamd env vars so operator shell settings never redirect CLI parity checks.
func sanitizeCLIEnv(base []string) []string {
	overrides := map[string]string{
		"TZ":                       "UTC",
		"CLAMD_SOCKET":             "",
		"GATEWAY_CLAMD_SOCKET":     "",
		"GATEWAY_DATA_DIR":         "",
		"GATEWAY_TEMP_DIR":         "",
		"GATEWAY_CLEAN_DIR":        "",
		"GATEWAY_QUARANTINE_DIR":   "",
		"GATEWAY_QUARANTINE_KEY":   "",
		"GATEWAY_AUDIT_DB_PATH":    "",
		"GATEWAY_AUDIT_JSONL_PATH": "",
		"SCAN_STAGING_ROOT":        "",
	}
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, overridden := overrides[k]; overridden {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, "TZ=UTC")
	return out
}

func firstNonEmptyVerdict(vals ...wire.Verdict) wire.Verdict {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return wire.VerdictError
}

func firstNonEmptyReason(vals ...wire.Reason) wire.Reason {
	for _, r := range vals {
		if r != "" {
			return r
		}
	}
	return wire.ReasonNone
}

func firstNonEmptyFileType(vals ...wire.FileType) wire.FileType {
	for _, ft := range vals {
		if ft != "" {
			return ft
		}
	}
	return ""
}

func firstNonEmptyString(vals ...string) string {
	for _, s := range vals {
		if s != "" {
			return s
		}
	}
	return ""
}
