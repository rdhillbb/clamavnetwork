package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"time"

	"gateway/internal/api"
	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	subcmdRescan        = "rescan"
	subcmdIncidents     = "incidents"
	subcmdFalsePositive = "false-positive"
	fpSubcmdAdd         = "add"

	envRescanInterval = "GATEWAY_RESCAN_INTERVAL"

	defaultListLimit       = 100
	maxListLimit           = 1000
	maxWatcherPollInterval = 1 * time.Minute

	rescanStateLastSigKey = "last_sig_version"
	rescanStateLastRunKey = "last_rescan_at"

	triggerReasonVersionChanged = "version_changed"
	triggerReasonScheduled      = "scheduled"

	quarantineSegmentName = "quarantine"
	metaSuffix            = ".meta.json"
	encSuffix             = ".enc"
	sha256HexLen          = 64
)

type falsePositiveAddResult struct {
	Path   string `json:"path"`
	Entry  string `json:"entry"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Name   string `json:"name"`
}

func runRescan(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet(subcmdRescan, flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	prefixFlag := fs.String("prefix", "", "clean object key prefix to re-scan")
	tenantFlag := fs.String("tenant", "", "optional tenant identifier filter")
	jsonOut := fs.Bool("json", true, "emit structured JSON summary")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	prefix, err := validateCLIPrefix(*prefixFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", err)
		return exitUsage
	}

	tenant, err := parseOptionalTenant(*tenantFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", err)
		return exitUsage
	}

	if err := resolveRuntimeConfig(fs, &cfg, getenv); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", err)
		return exitFail
	}

	qKey, _, err := resolveQuarantineKey(getenv(envQuarantineKey), true)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", err)
		return exitFail
	}

	pipeline, _, audit, err := openPipeline(cfg, qKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", err)
		return exitFail
	}
	auditClosed := false
	defer func() {
		if !auditClosed {
			_ = audit.Close()
		}
	}()

	summary, rescanErr := pipeline.RescanClean(context.Background(), scanner.RescanOptions{
		Prefix: prefix,
		Tenant: tenant,
	})
	auditClosed = true
	closeErr := audit.Close()
	if closeErr != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: close audit store: %v\n", closeErr)
	}
	if err := emitRescanSummary(stdout, summary, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: write output: %v\n", err)
		return exitFail
	}
	if rescanErr != nil {
		_, _ = fmt.Fprintf(stderr, "scangate rescan: %v\n", rescanErr)
		return exitFail
	}
	if summary.Errors > 0 || closeErr != nil {
		return exitFail
	}
	return exitOK
}

func runIncidents(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet(subcmdIncidents, flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	tenantFlag := fs.String("tenant", "", "optional tenant identifier filter")
	limitFlag := fs.Int("limit", defaultListLimit, "maximum number of incidents to list (1..1000)")
	jsonOut := fs.Bool("json", true, "emit structured JSON output")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	if err := validateListLimit(*limitFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: %v\n", err)
		return exitUsage
	}

	tenant, err := parseOptionalTenant(*tenantFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: %v\n", err)
		return exitUsage
	}

	resolveAuditPaths(&cfg, getenv)
	audit, err := store.OpenSQLiteAuditStore(cfg.auditDBPath, cfg.auditJSONL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: open audit store: %v\n", err)
		return exitFail
	}
	defer func() {
		if cerr := audit.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate incidents: close audit store: %v\n", cerr)
		}
	}()

	incidents, err := audit.ListIncidents(context.Background(), *limitFlag, tenant)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: list incidents: %v\n", err)
		return exitFail
	}
	if incidents == nil {
		incidents = []model.IncidentRecord{}
	}

	if err := emitIncidents(stdout, incidents, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate incidents: write output: %v\n", err)
		return exitFail
	}
	return exitOK
}

func runFalsePositive(args []string, stdout, stderr io.Writer, _ func(string) string) int {
	if len(args) == 0 {
		printFalsePositiveUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		printFalsePositiveUsage(stdout)
		return exitOK
	case fpSubcmdAdd:
		return runFalsePositiveAdd(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "scangate false-positive: unknown action %q\n\n", args[0])
		printFalsePositiveUsage(stderr)
		return exitUsage
	}
}

func runFalsePositiveAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("false-positive add", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dbDir := fs.String("db-dir", "", "ClamAV signature database directory")
	sha256Hex := fs.String("sha256", "", "64-character SHA-256 hex digest")
	sizeBytes := fs.Int64("size", 0, "exact file size in bytes")
	ruleName := fs.String("name", "", "false-positive rule label")
	jsonOut := fs.Bool("json", true, "emit structured JSON output")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	trimmedDir := strings.TrimSpace(*dbDir)
	if trimmedDir == "" {
		_, _ = fmt.Fprintln(stderr, "scangate false-positive add: --db-dir is required")
		return exitUsage
	}
	normalizedHash, err := validateHexSHA256(*sha256Hex)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: %v\n", err)
		return exitUsage
	}
	if *sizeBytes <= 0 {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: --size must be positive, got %d\n", *sizeBytes)
		return exitUsage
	}
	if err := validateFalsePositiveName(*ruleName); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: %v\n", err)
		return exitUsage
	}

	outPath, err := engine.WriteFalsePositiveSHA256(trimmedDir, normalizedHash, *sizeBytes, *ruleName)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: %v\n", err)
		return exitFail
	}

	res := falsePositiveAddResult{
		Path:   outPath,
		Entry:  fmt.Sprintf("%s:%d:%s", normalizedHash, *sizeBytes, *ruleName),
		SHA256: normalizedHash,
		Size:   *sizeBytes,
		Name:   *ruleName,
	}
	if *jsonOut {
		if err := writeJSONOutput(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "scangate false-positive add: write output: %v\n", err)
			return exitFail
		}
		return exitOK
	}
	if _, err := fmt.Fprintf(stdout, "path=%s entry=%s\n", res.Path, res.Entry); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate false-positive add: write output: %v\n", err)
		return exitFail
	}
	return exitOK
}

func printFalsePositiveUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  scangate false-positive add --db-dir <dir> --sha256 <hex> --size <bytes> --name <label> [--json]
`)
}

// startRescanWatcher polls scanner signature readiness on interval and runs
// Pipeline.RescanClean whenever the signature version changes or interval elapses.
// It returns an idempotent stop-and-wait function.
func startRescanWatcher(
	ctx context.Context,
	p *scanner.Pipeline,
	audit store.IncidentStore,
	interval time.Duration,
	nowFn func() time.Time,
) func() {
	if interval <= 0 || p == nil || audit == nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	pollInterval := interval
	if pollInterval > maxWatcherPollInterval {
		pollInterval = maxWatcherPollInterval
	}

	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)
		ticker := time.NewTicker(pollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				runRescanWatcherTick(watchCtx, p, audit, interval, nowFn)
			}
		}
	}()

	return func() {
		cancel()
		<-done
	}
}

func runRescanWatcherTick(
	ctx context.Context,
	p *scanner.Pipeline,
	audit store.IncidentStore,
	interval time.Duration,
	nowFn func() time.Time,
) {
	if ctx.Err() != nil {
		return
	}

	st := p.Status(ctx)
	if !st.Ready {
		if ctx.Err() == nil {
			slog.Warn("rescan watcher skipping pass: scanner not ready",
				"freshness", st.FreshnessLevel,
				"detail", st.Detail,
			)
		}
		return
	}

	lastSig, err := audit.GetRescanState(ctx, rescanStateLastSigKey)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("rescan watcher failed to read signature state", "key", rescanStateLastSigKey, "error", err)
		}
		return
	}

	lastRunRaw, err := audit.GetRescanState(ctx, rescanStateLastRunKey)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("rescan watcher failed to read last rescan timestamp", "key", rescanStateLastRunKey, "error", err)
		}
		return
	}

	now := nowFn().UTC()
	versionChanged := st.SigVersion != "" && st.SigVersion != lastSig
	scheduleDue := isWatcherScheduleDue(lastRunRaw, now, interval)

	if !versionChanged && !scheduleDue {
		return
	}

	triggerReason := triggerReasonScheduled
	if versionChanged {
		triggerReason = triggerReasonVersionChanged
	}

	summary, err := p.RescanClean(ctx, scanner.RescanOptions{})
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("rescan watcher stored-clean rescan failed",
				"reason", triggerReason,
				"prev_sig", lastSig,
				"sig_version", st.SigVersion,
				"error", err,
			)
		}
		return
	}

	newSig := st.SigVersion
	if newSig == "" && len(summary.SigVersions) > 0 {
		newSig = summary.SigVersions[0]
	}
	if newSig != "" {
		if err := audit.SetRescanState(ctx, rescanStateLastSigKey, newSig); err != nil && ctx.Err() == nil {
			slog.Error("rescan watcher failed to persist signature state", "key", rescanStateLastSigKey, "value", newSig, "error", err)
		}
	}
	runAt := nowFn().UTC().Format(time.RFC3339Nano)
	if err := audit.SetRescanState(ctx, rescanStateLastRunKey, runAt); err != nil && ctx.Err() == nil {
		slog.Error("rescan watcher failed to persist last rescan timestamp", "key", rescanStateLastRunKey, "value", runAt, "error", err)
	}

	slog.Info("rescan watcher completed stored-clean rescan",
		"reason", triggerReason,
		"rescan_id", summary.RescanID,
		"prev_sig", lastSig,
		"new_sig", newSig,
		"scanned", summary.Scanned,
		"clean", summary.Clean,
		"late_hits", summary.LateHits,
	)
	if summary.LateHits > 0 {
		slog.Warn("rescan watcher quarantined late-hit objects",
			"rescan_id", summary.RescanID,
			"late_hits", summary.LateHits,
		)
	}
}

func isWatcherScheduleDue(lastRunRaw string, now time.Time, interval time.Duration) bool {
	if strings.TrimSpace(lastRunRaw) == "" {
		return true
	}
	lastRun, err := time.Parse(time.RFC3339Nano, lastRunRaw)
	if err != nil {
		return true
	}
	return now.Sub(lastRun) >= interval
}

func resolveRescanInterval(flagVal time.Duration, flagVisited bool, getenv func(string) string) (time.Duration, error) {
	if flagVisited {
		if flagVal < 0 {
			return 0, fmt.Errorf("invalid --rescan-interval %s: must be non-negative", flagVal)
		}
		return flagVal, nil
	}
	if flagVal < 0 {
		return 0, fmt.Errorf("invalid --rescan-interval %s: must be non-negative", flagVal)
	}
	if flagVal > 0 {
		return flagVal, nil
	}
	if getenv == nil {
		return 0, nil
	}
	if raw := strings.TrimSpace(getenv(envRescanInterval)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 0 {
			return 0, fmt.Errorf("invalid %s %q: must be non-negative duration", envRescanInterval, raw)
		}
		return parsed, nil
	}
	return 0, nil
}

func validateCLIPrefix(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("invalid --prefix: must not be whitespace-only")
	}
	if strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("invalid --prefix %q: forbidden path character", raw)
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", fmt.Errorf("invalid --prefix %q: encoded path traversal is forbidden", raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" {
		return "", errors.New("invalid --prefix: must not be root slash")
	}
	parts := strings.Split(trimmed, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid --prefix %q: invalid path segment", raw)
		}
	}
	if strings.EqualFold(parts[0], quarantineSegmentName) {
		return "", fmt.Errorf("invalid --prefix %q: quarantine prefix is forbidden", raw)
	}
	last := path.Base(trimmed)
	if strings.HasSuffix(last, metaSuffix) || strings.HasSuffix(last, encSuffix) {
		return "", fmt.Errorf("invalid --prefix %q: reserved suffix is forbidden", raw)
	}
	return raw, nil
}

func validateHexSHA256(raw string) (string, error) {
	if len(raw) != sha256HexLen {
		return "", fmt.Errorf("--sha256 must be %d hex characters, got %d", sha256HexLen, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return "", fmt.Errorf("--sha256 contains non-hex character at index %d", i)
		}
	}
	return strings.ToLower(raw), nil
}

func validateFalsePositiveName(name string) error {
	if name == "" || name == "." || strings.Contains(name, "..") {
		return fmt.Errorf("invalid --name %q", name)
	}
	if strings.ContainsAny(name, ":/\\") {
		return fmt.Errorf("invalid --name %q: contains forbidden separator", name)
	}
	for _, r := range name {
		if r <= 0x20 || r >= 0x7f {
			return fmt.Errorf("invalid --name %q: contains whitespace or control character", name)
		}
	}
	return nil
}

func emitRescanSummary(w io.Writer, summary model.RescanSummary, jsonOut bool) error {
	if summary.SigVersions == nil {
		summary.SigVersions = []string{}
	}
	if summary.Incidents == nil {
		summary.Incidents = []model.IncidentRecord{}
	}
	if jsonOut {
		return writeJSONOutput(w, summary)
	}
	if _, err := fmt.Fprintf(w, "rescan=%s scanned=%d clean=%d late_hits=%d errors=%d tenant=%q prefix=%q sig_versions=%s\n",
		summary.RescanID, summary.Scanned, summary.Clean, summary.LateHits, summary.Errors, summary.Tenant, summary.Prefix, strings.Join(summary.SigVersions, ",")); err != nil {
		return err
	}
	for _, inc := range summary.Incidents {
		if err := emitIncidentLine(w, inc); err != nil {
			return err
		}
	}
	return nil
}

func emitIncidents(w io.Writer, incidents []model.IncidentRecord, jsonOut bool) error {
	if jsonOut {
		return writeJSONOutput(w, api.IncidentsResponse{
			Incidents: incidents,
			Count:     len(incidents),
		})
	}
	if _, err := fmt.Fprintf(w, "count=%d\n", len(incidents)); err != nil {
		return err
	}
	for _, inc := range incidents {
		if err := emitIncidentLine(w, inc); err != nil {
			return err
		}
	}
	return nil
}

func emitIncidentLine(w io.Writer, inc model.IncidentRecord) error {
	_, err := fmt.Fprintf(w, "incident=%s verdict=%s reason=%s tenant=%q storage_ref=%q quarantine_ref=%q prev_sig=%q new_sig=%q rule=%q sha256=%s\n",
		inc.IncidentID, inc.Verdict, inc.Reason, inc.Tenant, inc.StorageRef, inc.QuarantineRef, inc.PrevSigVersion, inc.NewSigVersion, inc.ThreatRule, inc.OriginalSHA256)
	return err
}

func validateListLimit(limit int) error {
	if limit <= 0 || limit > maxListLimit {
		return fmt.Errorf("invalid --limit %d: must be between 1 and %d", limit, maxListLimit)
	}
	return nil
}

func parseOptionalTenant(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	return api.ValidateTenant(raw)
}
