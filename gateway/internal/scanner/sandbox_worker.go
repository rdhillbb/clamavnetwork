package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"gateway/internal/engine"
	"gateway/internal/inspect"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/store"
)

const (
	defaultSandboxPollInterval = 500 * time.Millisecond

	sandboxAuditDetailFmt      = "sandbox job %s (initial scan %s): %s"
	sandboxAuditDetailShortFmt = "sandbox job %s (initial scan %s)"
	sandboxClearedDetail       = "cleared by sandbox"

	errSandboxMissingQuarantineRef = "sandbox job missing quarantine_ref"
	errSandboxHashMismatch         = "quarantined artifact sha256 mismatch"
	errSandboxOversize             = "quarantined artifact exceeds max file size"
	errSandboxInvalidVerdictFmt    = "sandbox returned invalid verdict %q"
	errSandboxSuspectNotCleared    = "sandbox returned non-clear suspect verdict"
)

// SandboxWorker polls pending SUSPECT jobs from SandboxStore, decrypts held
// quarantine artifacts via QuarantineOpener, submits them to a host-internal
// SandboxDetonator, and releases cleared files through inspectAndSanitize while
// holding malicious, blocked, or failed files permanently in quarantine.
type SandboxWorker struct {
	objects   store.ObjectStore
	opener    store.QuarantineOpener
	audit     store.AuditStore
	sandbox   store.SandboxStore
	detonator engine.SandboxDetonator
	areaMode  string
	tempDir   string
}

// NewSandboxWorker validates dependencies and constructs an asynchronous SandboxWorker.
func NewSandboxWorker(
	objects store.ObjectStore,
	audit store.AuditStore,
	detonator engine.SandboxDetonator,
	areaMode string,
	tempDir string,
) (*SandboxWorker, error) {
	if objects == nil {
		return nil, errors.New("new sandbox worker: object store must not be nil")
	}
	opener, ok := objects.(store.QuarantineOpener)
	if !ok {
		return nil, errors.New("new sandbox worker: object store does not implement store.QuarantineOpener")
	}
	if audit == nil {
		return nil, errors.New("new sandbox worker: audit store must not be nil")
	}
	sandbox, ok := audit.(store.SandboxStore)
	if !ok {
		return nil, errors.New("new sandbox worker: audit store does not implement store.SandboxStore")
	}
	if detonator == nil {
		return nil, errors.New("new sandbox worker: sandbox detonator must not be nil")
	}

	mode := strings.TrimSpace(areaMode)
	if mode == "" {
		mode = AreaModeArea1Refuse
	}
	if !isValidAreaMode(mode) {
		return nil, fmt.Errorf("new sandbox worker: unsupported area mode %q", mode)
	}

	return &SandboxWorker{
		objects:   objects,
		opener:    opener,
		audit:     audit,
		sandbox:   sandbox,
		detonator: detonator,
		areaMode:  mode,
		tempDir:   strings.TrimSpace(tempDir),
	}, nil
}

// Run drains pending sandbox jobs immediately and on each interval tick until ctx is cancelled.
func (w *SandboxWorker) Run(ctx context.Context, interval time.Duration) {
	if w == nil {
		return
	}
	ctx = normalizeContext(ctx)
	if interval <= 0 {
		interval = defaultSandboxPollInterval
	}

	w.drainPending(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.drainPending(ctx)
		}
	}
}

func (w *SandboxWorker) drainPending(ctx context.Context) {
	for ctx.Err() == nil {
		processed, err := w.ProcessNext(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("sandbox worker failed to process job", "error", err)
			}
			return
		}
		if !processed {
			return
		}
	}
}

// ProcessNext claims the oldest pending sandbox job, detonates its decrypted
// quarantine payload, and records the terminal audit and job disposition.
func (w *SandboxWorker) ProcessNext(ctx context.Context) (bool, error) {
	if w == nil {
		return false, errors.New("sandbox worker is nil")
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return false, err
	}

	job, err := w.sandbox.ClaimNextSandboxJob(ctx, time.Now().UTC())
	if err != nil {
		return false, fmt.Errorf("claim next sandbox job: %w", err)
	}
	if job == nil {
		return false, nil
	}

	start := time.Now().UTC()
	if strings.TrimSpace(job.QuarantineRef) == "" {
		return true, w.finalizeNonClean(
			ctx, start, *job, 0, nil, nil,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "",
			errSandboxMissingQuarantineRef, errors.New(errSandboxMissingQuarantineRef),
		)
	}

	qBytes, err := w.opener.OpenQuarantine(ctx, job.QuarantineRef)
	if err != nil {
		cause := fmt.Errorf("open quarantine %q for job %q: %w", job.QuarantineRef, job.JobID, err)
		return true, w.finalizeNonClean(
			ctx, start, *job, 0, nil, nil,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "",
			cause.Error(), cause,
		)
	}

	sizeBytes := int64(len(qBytes))
	if sizeBytes > intake.MaxFileSize {
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, nil, nil,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "",
			errSandboxOversize, errors.New(errSandboxOversize),
		)
	}

	origSHA := sha256HexBytes(qBytes)
	if job.OriginalSHA256 != "" && origSHA != job.OriginalSHA256 {
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, nil, nil,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "",
			errSandboxHashMismatch, errors.New(errSandboxHashMismatch),
		)
	}

	st := w.detonator.Status(ctx)
	engVersions, sigVersions := resolveSandboxStatusVersions(w.detonator.Name(), st)
	if !st.Ready || isExpiredStatus(st) {
		detail := strings.TrimSpace(st.Detail)
		if detail == "" {
			detail = st.FreshnessLevel
		}
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusError, model.VerdictError, nonReadyReason(st), "",
			detail, nil,
		)
	}

	rep := w.detonator.Detonate(ctx, job.InputName, bytes.NewReader(qBytes), sizeBytes)
	engVersions, sigVersions = resolveReportVersions(w.detonator.Name(), st, rep)
	if !rep.Verdict.IsValid() {
		detail := fmt.Sprintf(errSandboxInvalidVerdictFmt, rep.Verdict)
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, rep.ThreatRule,
			detail, nil,
		)
	}

	switch rep.Verdict {
	case model.VerdictClean:
		return true, w.releaseClearedArtifact(ctx, start, *job, qBytes, origSHA, engVersions, sigVersions)
	case model.VerdictInfected:
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusMalicious, model.VerdictInfected, normalizeNonCleanReason(model.VerdictInfected, rep.Reason),
			rep.ThreatRule, rep.Detail, nil,
		)
	case model.VerdictBlocked:
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusBlocked, model.VerdictBlocked, normalizeNonCleanReason(model.VerdictBlocked, rep.Reason),
			rep.ThreatRule, rep.Detail, nil,
		)
	case model.VerdictSuspect:
		// A sandbox that cannot clear a SUSPECT artifact fails closed in quarantine.
		detail := strings.TrimSpace(rep.Detail)
		if detail == "" {
			detail = errSandboxSuspectNotCleared
		}
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusBlocked, model.VerdictSuspect, normalizeNonCleanReason(model.VerdictSuspect, rep.Reason),
			rep.ThreatRule, detail, nil,
		)
	default:
		return true, w.finalizeNonClean(
			ctx, start, *job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusError, model.VerdictError, normalizeNonCleanReason(model.VerdictError, rep.Reason),
			rep.ThreatRule, rep.Detail, nil,
		)
	}
}

func (w *SandboxWorker) releaseClearedArtifact(
	ctx context.Context,
	start time.Time,
	job model.SandboxJob,
	qBytes []byte,
	origSHA string,
	engVersions []model.EngineVersion,
	sigVersions []string,
) error {
	sizeBytes := int64(len(qBytes))
	sf, err := intake.StageFromReader(bytes.NewReader(qBytes), w.tempDir, job.InputName)
	if err != nil {
		verdict, reason := mapStagingError(err)
		status := model.SandboxJobStatusError
		if verdict == model.VerdictBlocked {
			status = model.SandboxJobStatusBlocked
		}
		return w.finalizeNonClean(
			ctx, start, job, sizeBytes, engVersions, sigVersions,
			status, verdict, reason, "", err.Error(), err,
		)
	}
	if sf.Cleanup != nil {
		defer func() { logCleanupFailure(sf.Cleanup(), "job_id", job.JobID) }()
	}

	fileType, err := classifyAndValidateFileType(sf.TempPath, job.InputName)
	if err != nil {
		if errors.Is(err, intake.ErrWrongType) {
			return w.finalizeNonClean(
				ctx, start, job, sizeBytes, engVersions, sigVersions,
				model.SandboxJobStatusBlocked, model.VerdictBlocked, model.ReasonWrongType, "", err.Error(), nil,
			)
		}
		return w.finalizeNonClean(
			ctx, start, job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "", err.Error(), err,
		)
	}

	deliveredBytes, deliveredSHA, headers, contentType, cdrResult, finding, inspectErr := inspectAndSanitize(
		sf.TempPath,
		job.InputName,
		origSHA,
		fileType,
		w.areaMode,
	)
	if inspectErr != nil {
		return w.finalizeNonClean(
			ctx, start, job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, finding.Rule, inspectErr.Error(), inspectErr,
		)
	}
	if finding.Blocked {
		return w.finalizeNonClean(
			ctx, start, job, sizeBytes, engVersions, sigVersions,
			model.SandboxJobStatusBlocked, model.VerdictBlocked, normalizeNonCleanReason(model.VerdictBlocked, finding.Reason),
			finding.Rule, finding.Detail, nil,
		)
	}

	releaseScanID := newPrefixedID(scanIDPrefix)
	objectKey := buildObjectKey(job.Tenant, releaseScanID)
	detail := formatSandboxReleaseDetail(job, cdrResult)

	res := model.ScanResult{
		ScanID:            releaseScanID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		Tenant:            job.Tenant,
		InputName:         job.InputName,
		FileType:          fileType,
		SizeBytes:         sizeBytes,
		OriginalSHA256:    origSHA,
		EngineVersions:    engVersions,
		SignatureVersions: sigVersions,
		QuarantineRef:     job.QuarantineRef,
		Headers:           map[string]string{},
		Detail:            detail,
	}

	persistCtx := context.WithoutCancel(ctx)
	deliveredRes, cleanErr := deliverCleanAndAudit(
		persistCtx,
		w.objects,
		w.audit,
		start,
		objectKey,
		job.InputName,
		fileType,
		deliveredBytes,
		deliveredSHA,
		headers,
		contentType,
		res,
	)
	if cleanErr != nil {
		if errors.Is(cleanErr, errCleanStoreWrite) {
			return w.finalizeNonClean(
				ctx, start, job, sizeBytes, engVersions, sigVersions,
				model.SandboxJobStatusError, model.VerdictError, model.ReasonScannerError, "",
				deliveredRes.Detail, cleanErr,
			)
		}
		nowStr := time.Now().UTC().Format(time.RFC3339Nano)
		completeErr := w.sandbox.CompleteSandboxJob(persistCtx, model.SandboxJob{
			JobID:       job.JobID,
			Status:      model.SandboxJobStatusError,
			Verdict:     model.VerdictError,
			Reason:      model.ReasonScannerError,
			Detail:      deliveredRes.Detail,
			UpdatedAt:   nowStr,
			CompletedAt: nowStr,
		})
		return errors.Join(cleanErr, completeErr)
	}

	completedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return w.sandbox.CompleteSandboxJob(persistCtx, model.SandboxJob{
		JobID:           job.JobID,
		Status:          model.SandboxJobStatusClean,
		Verdict:         model.VerdictClean,
		Reason:          model.ReasonNone,
		ThreatRule:      "",
		StorageRef:      deliveredRes.StorageRef,
		DeliveredSHA256: deliveredRes.DeliveredSHA256,
		Detail:          deliveredRes.Detail,
		UpdatedAt:       completedAt,
		CompletedAt:     completedAt,
	})
}

func (w *SandboxWorker) finalizeNonClean(
	ctx context.Context,
	start time.Time,
	job model.SandboxJob,
	sizeBytes int64,
	engVersions []model.EngineVersion,
	sigVersions []string,
	status model.SandboxJobStatus,
	verdict model.Verdict,
	reason model.Reason,
	threatRule string,
	detail string,
	cause error,
) error {
	// Use WithoutCancel so an already-claimed running job settles to a terminal row
	// even if the caller cancels the worker context mid-detonation.
	persistCtx := context.WithoutCancel(ctx)
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	formattedDetail := formatSandboxJobDetail(job, detail)
	if engVersions == nil {
		engVersions = []model.EngineVersion{}
	}
	if sigVersions == nil {
		sigVersions = []string{}
	}

	auditRec := model.AuditRecord{
		ScanID:            newPrefixedID(scanIDPrefix),
		Timestamp:         nowStr,
		Tenant:            job.Tenant,
		InputName:         job.InputName,
		FileType:          job.FileType,
		SizeBytes:         sizeBytes,
		OriginalSHA256:    job.OriginalSHA256,
		DeliveredSHA256:   "",
		Verdict:           verdict,
		Reason:            reason,
		ThreatRule:        threatRule,
		EngineVersions:    engVersions,
		SignatureVersions: sigVersions,
		StorageRef:        "",
		QuarantineRef:     job.QuarantineRef,
		Headers:           map[string]string{},
		DurationMS:        elapsedMillis(start),
		Detail:            formattedDetail,
	}
	auditErr := w.audit.Record(persistCtx, auditRec)

	completed := model.SandboxJob{
		JobID:           job.JobID,
		Status:          status,
		Verdict:         verdict,
		Reason:          reason,
		ThreatRule:      threatRule,
		StorageRef:      "",
		DeliveredSHA256: "",
		Detail:          formattedDetail,
		UpdatedAt:       nowStr,
		CompletedAt:     nowStr,
	}
	completeErr := w.sandbox.CompleteSandboxJob(persistCtx, completed)
	return errors.Join(cause, auditErr, completeErr)
}

func resolveSandboxStatusVersions(defaultEngine string, st engine.StatusInfo) ([]model.EngineVersion, []string) {
	engName := strings.TrimSpace(st.Engine)
	if engName == "" {
		engName = strings.TrimSpace(defaultEngine)
	}
	var engVersions []model.EngineVersion
	if engName != "" || strings.TrimSpace(st.EngineVersion) != "" {
		engVersions = []model.EngineVersion{{
			Engine:  engName,
			Version: strings.TrimSpace(st.EngineVersion),
		}}
	} else {
		engVersions = []model.EngineVersion{}
	}
	return engVersions, statusSignatureVersions(st)
}

func formatSandboxJobDetail(job model.SandboxJob, detail string) string {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return fmt.Sprintf(sandboxAuditDetailShortFmt, job.JobID, job.ScanID)
	}
	return fmt.Sprintf(sandboxAuditDetailFmt, job.JobID, job.ScanID, trimmed)
}

func formatSandboxReleaseDetail(job model.SandboxJob, cdrResult inspect.CDRResult) string {
	if cdrResult.Stripped {
		return formatSandboxJobDetail(job, formatCDRStrippedDetail(cdrResult.StrippedRules))
	}
	return formatSandboxJobDetail(job, sandboxClearedDetail)
}
