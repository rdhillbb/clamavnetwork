package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"gateway/internal/api"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	sandboxSubcmdList    = "list"
	sandboxSubcmdProcess = "process"
)

type sandboxProcessSummary struct {
	Processed int                `json:"processed"`
	Clean     int                `json:"clean"`
	Malicious int                `json:"malicious"`
	Blocked   int                `json:"blocked"`
	Errors    int                `json:"errors"`
	Jobs      []model.SandboxJob `json:"jobs"`
}

func runSandboxContext(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		printSandboxUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		printSandboxUsage(stdout)
		return exitOK
	case sandboxSubcmdList:
		return runSandboxList(ctx, args[1:], stdout, stderr, getenv)
	case sandboxSubcmdProcess:
		return runSandboxProcess(ctx, args[1:], stdout, stderr, getenv)
	default:
		_, _ = fmt.Fprintf(stderr, "scangate sandbox: unknown action %q\n\n", args[0])
		printSandboxUsage(stderr)
		return exitUsage
	}
}

func printSandboxUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  scangate sandbox list [--limit N --tenant T --status S --json]
  scangate sandbox process [--once --json] [flags]
`)
}

func runSandboxList(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("sandbox list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	limitFlag := fs.Int("limit", defaultListLimit, "maximum number of sandbox jobs to list (1..1000)")
	tenantFlag := fs.String("tenant", "", "optional tenant identifier filter")
	statusFlag := fs.String("status", "", "optional status filter (pending, running, clean, malicious, blocked, error)")
	jsonOut := fs.Bool("json", true, "emit structured JSON output")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	if err := validateListLimit(*limitFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: %v\n", err)
		return exitUsage
	}
	tenant, err := parseOptionalTenant(*tenantFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: %v\n", err)
		return exitUsage
	}
	statusFilter, err := parseOptionalSandboxStatus(*statusFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: %v\n", err)
		return exitUsage
	}

	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	resolveAuditPaths(&cfg, getenv)
	audit, err := store.OpenSQLiteAuditStore(cfg.auditDBPath, cfg.auditJSONL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: open audit store: %v\n", err)
		return exitFail
	}
	defer func() {
		if cerr := audit.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate sandbox list: close audit store: %v\n", cerr)
		}
	}()

	jobs, err := audit.ListSandboxJobs(ctx, *limitFlag, tenant, statusFilter)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: %v\n", err)
		return exitFail
	}
	if jobs == nil {
		jobs = []model.SandboxJob{}
	}

	if err := emitSandboxJobs(stdout, jobs, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox list: write output: %v\n", err)
		return exitFail
	}
	return exitOK
}

func runSandboxProcess(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("sandbox process", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfg := runtimeConfig{}
	bindRuntimeFlags(fs, &cfg)
	sbxCfg := sandboxConfig{}
	bindSandboxFlags(fs, &sbxCfg)
	onceFlag := fs.Bool("once", false, "process all currently pending sandbox jobs once and exit")
	jsonOut := fs.Bool("json", true, "emit structured JSON output")

	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: unexpected positional arguments: %v\n", pos)
		return exitUsage
	}

	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if err := resolveStorageAndModeConfig(fs, &cfg, getenv); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}
	if err := resolveSandboxConfig(fs, &sbxCfg, getenv, true); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}

	detonator, err := buildSandboxClient(sbxCfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}

	qKey, _, err := resolveQuarantineKey(getenv(envQuarantineKey), true)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}

	objects, audit, err := openLocalStores(cfg, qKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}
	auditClosed := false
	defer func() {
		if !auditClosed {
			_ = audit.Close()
		}
	}()

	worker, err := scanner.NewSandboxWorker(objects, audit, detonator, cfg.areaMode, cfg.tempDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", err)
		return exitFail
	}

	if !*onceFlag {
		worker.Run(ctx, sbxCfg.interval)
		auditClosed = true
		if closeErr := audit.Close(); closeErr != nil {
			_, _ = fmt.Fprintf(stderr, "scangate sandbox process: close audit store: %v\n", closeErr)
			return exitFail
		}
		return exitOK
	}

	summary, procErr := drainSandboxOnce(ctx, worker, audit)
	auditClosed = true
	closeErr := audit.Close()
	if closeErr != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: close audit store: %v\n", closeErr)
	}
	if err := emitSandboxProcessSummary(stdout, summary, *jsonOut); err != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: write output: %v\n", err)
		return exitFail
	}
	if procErr != nil {
		_, _ = fmt.Fprintf(stderr, "scangate sandbox process: %v\n", procErr)
		return exitFail
	}
	if summary.Errors > 0 || closeErr != nil {
		return exitFail
	}
	return exitOK
}

func drainSandboxOnce(ctx context.Context, worker *scanner.SandboxWorker, audit *store.SQLiteAuditStore) (sandboxProcessSummary, error) {
	summary := sandboxProcessSummary{
		Jobs: []model.SandboxJob{},
	}

	pending, err := audit.ListSandboxJobs(ctx, maxListLimit, "", model.SandboxJobStatusPending)
	if err != nil {
		return summary, fmt.Errorf("list pending sandbox jobs: %w", err)
	}

	trackedIDs := make([]string, 0, len(pending))
	for _, job := range pending {
		trackedIDs = append(trackedIDs, job.JobID)
	}

	var procErr error
	for ctx.Err() == nil {
		processed, nextErr := worker.ProcessNext(ctx)
		if processed {
			summary.Processed++
		}
		if nextErr != nil {
			procErr = errors.Join(procErr, nextErr)
			if !processed {
				break
			}
			continue
		}
		if !processed {
			break
		}
	}
	if procErr == nil && ctx.Err() != nil {
		procErr = ctx.Err()
	}

	for _, jobID := range trackedIDs {
		job, getErr := audit.GetSandboxJob(ctx, jobID)
		if getErr != nil {
			procErr = errors.Join(procErr, fmt.Errorf("reload sandbox job %q: %w", jobID, getErr))
			continue
		}
		if job.Status == model.SandboxJobStatusPending || job.Status == model.SandboxJobStatusRunning {
			continue
		}
		summary.Jobs = append(summary.Jobs, job)
		switch job.Status {
		case model.SandboxJobStatusClean:
			summary.Clean++
		case model.SandboxJobStatusMalicious:
			summary.Malicious++
		case model.SandboxJobStatusBlocked:
			summary.Blocked++
		case model.SandboxJobStatusError:
			summary.Errors++
		}
	}
	if procErr != nil && summary.Errors == 0 {
		summary.Errors = 1
	}

	return summary, procErr
}

func parseOptionalSandboxStatus(raw string) (model.SandboxJobStatus, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	status := model.SandboxJobStatus(trimmed)
	if !status.IsValid() || trimmed != raw {
		return "", fmt.Errorf("invalid --status %q", raw)
	}
	return status, nil
}

func emitSandboxJobs(w io.Writer, jobs []model.SandboxJob, jsonOut bool) error {
	if jsonOut {
		return writeJSONOutput(w, api.SandboxJobsResponse{
			Jobs:  jobs,
			Count: len(jobs),
		})
	}
	if _, err := fmt.Fprintf(w, "count=%d\n", len(jobs)); err != nil {
		return err
	}
	for _, job := range jobs {
		if err := emitSandboxJobLine(w, job); err != nil {
			return err
		}
	}
	return nil
}

func emitSandboxProcessSummary(w io.Writer, summary sandboxProcessSummary, jsonOut bool) error {
	if summary.Jobs == nil {
		summary.Jobs = []model.SandboxJob{}
	}
	if jsonOut {
		return writeJSONOutput(w, summary)
	}
	if _, err := fmt.Fprintf(w, "processed=%d clean=%d malicious=%d blocked=%d errors=%d\n",
		summary.Processed, summary.Clean, summary.Malicious, summary.Blocked, summary.Errors); err != nil {
		return err
	}
	for _, job := range summary.Jobs {
		if err := emitSandboxJobLine(w, job); err != nil {
			return err
		}
	}
	return nil
}

func emitSandboxJobLine(w io.Writer, job model.SandboxJob) error {
	_, err := fmt.Fprintf(w, "job=%s scan=%s status=%s verdict=%s reason=%s tenant=%q file=%q storage_ref=%q quarantine_ref=%q rule=%q\n",
		job.JobID, job.ScanID, job.Status, job.Verdict, job.Reason, job.Tenant, job.InputName, job.StorageRef, job.QuarantineRef, job.ThreatRule)
	return err
}
