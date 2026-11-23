// Package scanner implements the single shared fail-closed scan pipeline
// consumed by the CLI, gRPC, REST, and Web interfaces.
package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gateway/internal/engine"
	"gateway/internal/inspect"
	"gateway/internal/intake"
	"gateway/internal/model"
	"gateway/internal/store"
)

const (
	// AreaModeArea1Refuse enforces Area 1 fail-closed active-content refusal.
	AreaModeArea1Refuse = "area1_refuse"
	// AreaModeArea5CDR enables Area 5 PDF/DOCX Content Disarm and Reconstruction.
	AreaModeArea5CDR = "area5_cdr"
	// DefaultWorkers bounds concurrent file scanning inside a ScanPath batch.
	DefaultWorkers = 4

	scanIDPrefix       = "scan-"
	batchIDPrefix      = "batch-"
	sandboxJobIDPrefix = "sbx-"
	idRandomByteCount  = 16

	// stageTempCleanup names the staged-copy removal stage in operator-visible error logs.
	stageTempCleanup = "temp_cleanup"

	cleanKeyRoot             = "scans"
	defaultSafeFilename      = "artifact"
	defaultSafeTenant        = "default"
	reservedMetaSuffix       = ".meta.json"
	reservedEncSuffix        = ".enc"
	headerContentDispos      = "Content-Disposition"
	headerNoSniffKey         = "X-Content-Type-Options"
	headerNoSniffValue       = "nosniff"
	attachmentDispositionF   = `attachment; filename="%s"`
	unknownSubEngineFmt      = "engine-%d"
	sigPartSeparator         = ","
	sigJoinSeparator         = ", "
	cdrStrippedDetailPrefix  = "cdr stripped: "
	cdrStrippedDefaultDetail = "cdr stripped active content"
	ruleDOCXEmptyCDR         = "docx_empty_cdr_output"
	rulePDFEmptyCDR          = "pdf_empty_cdr_output"
	ruleImageEmptyOutput     = "image_empty_output"
	ruleUnsupportedFileType  = "unsupported_file_type"
)

var (
	errCleanStoreWrite = errors.New("put clean object")
	errNilScanReader   = errors.New("scan input reader is nil")
)

// stageFromPath is ScanPath's staging step; finalize_test.go swaps it to inject one item's
// cleanup failure (per-item failure hook).
var stageFromPath = intake.StageFromPath

var fileContentTypes = map[model.FileType]string{
	model.FileTypePDF:      "application/pdf",
	model.FileTypeDOCX:     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	model.FileTypeXLSX:     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	model.FileTypePPTX:     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	model.FileTypeDOC:      "application/msword",
	model.FileTypeXLS:      "application/vnd.ms-excel",
	model.FileTypePPT:      "application/vnd.ms-powerpoint",
	model.FileTypeHTML:     "text/html; charset=utf-8",
	model.FileTypeMarkdown: "text/markdown; charset=utf-8",
	model.FileTypeTXT:      "text/plain; charset=utf-8",
	model.FileTypeXML:      "application/xml; charset=utf-8",
	model.FileTypeSVG:      "image/svg+xml",
	model.FileTypeJPEG:     "image/jpeg",
	model.FileTypePNG:      "image/png",
}

// Config configures staging confinement, temporary storage, area mode, batch concurrency,
// optional zero uploaded-file retention, and optional background sandbox queueing for SUSPECT uploads.
type Config struct {
	StagingRoot   string
	TempDir       string
	AreaMode      string
	Workers       int
	ZeroRetention bool
	Sandbox       store.SandboxStore
}

// Pipeline orchestrates staging, classification, engine scanning, format inspection/sanitization,
// quarantine/clean object routing, and atomic audit persistence.
type Pipeline struct {
	eng     engine.ScannerEngine
	audit   store.AuditStore
	objects store.ObjectStore
	cfg     Config

	delayAudit bool // Set only on the per-scan copy used while deciding a zero-retention verdict.
}

// NewPipeline constructs a Pipeline with Area 1 defaults applied to Config.
func NewPipeline(eng engine.ScannerEngine, audit store.AuditStore, objects store.ObjectStore, cfg Config) *Pipeline {
	if strings.TrimSpace(cfg.AreaMode) == "" {
		cfg.AreaMode = AreaModeArea1Refuse
	}
	if cfg.Workers <= 0 {
		cfg.Workers = DefaultWorkers
	}
	return &Pipeline{
		eng:     eng,
		audit:   audit,
		objects: objects,
		cfg:     cfg,
	}
}

// ZeroRetention reports whether this pipeline skips clean and quarantine object writes.
func (p *Pipeline) ZeroRetention() bool {
	return p != nil && p.cfg.ZeroRetention
}

// Status returns engine readiness and runtime signature freshness, failing closed
// when the engine is nil, unreachable, or signatures exceed the 7-day expiry window
// (including any sub-status reported by a composite MultiEngine).
func (p *Pipeline) Status(ctx context.Context) engine.StatusInfo {
	ctx = normalizeContext(ctx)
	if p == nil || p.eng == nil {
		return engine.StatusInfo{
			Ready:          false,
			FreshnessLevel: engine.FreshnessUnreachable,
			Detail:         "scanner engine is not configured",
		}
	}
	st := p.eng.Status(ctx)
	expired := isExpiredStatus(st)
	notReady := !st.Ready
	if len(st.SubStatuses) > 0 {
		subs := append([]engine.StatusInfo(nil), st.SubStatuses...)
		for i := range subs {
			if isExpiredStatus(subs[i]) {
				expired = true
				subs[i].Ready = false
				subs[i].FreshnessLevel = engine.FreshnessExpired
			} else if !subs[i].Ready || subs[i].FreshnessLevel == engine.FreshnessUnreachable {
				notReady = true
				subs[i].Ready = false
				if subs[i].FreshnessLevel == "" || subs[i].FreshnessLevel == engine.FreshnessOK {
					subs[i].FreshnessLevel = engine.FreshnessUnreachable
				}
			}
		}
		st.SubStatuses = subs
	}
	if expired {
		st.Ready = false
		st.FreshnessLevel = engine.FreshnessExpired
	} else if notReady && len(st.SubStatuses) > 0 {
		st.Ready = false
		st.FreshnessLevel = engine.FreshnessUnreachable
	}
	return st
}

// ScanBytes stages a direct byte stream into bounded temp storage, runs the shared
// scan/inspect/routing pipeline, records an audit entry, and releases the temp copy
// (in zero retention, before the audit entry).
func (p *Pipeline) ScanBytes(ctx context.Context, tenant, filename string, r io.Reader) model.ScanResult {
	start := time.Now().UTC()
	ctx = normalizeContext(ctx)
	res := newBaseScanResult(start, tenant, filename)

	if err := p.validateDependencies(tenant); err != nil {
		return finishWithoutAudit(start, res, model.VerdictError, model.ReasonScannerError, err.Error())
	}
	if err := ctx.Err(); err != nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("scan context cancelled: %v", err))
	}
	if r == nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, errNilScanReader.Error())
	}
	res, ready := p.checkReady(ctx, start, res)
	if !ready {
		return res
	}

	u := p.StageUpload(filename, r)
	return p.finalize(ctx, start, res.ScanID, u.Release, func(q *Pipeline) model.ScanResult {
		return q.scanUpload(ctx, start, res, u)
	})
}

// StagedUpload is an upload copied into Config.TempDir by StageUpload and not yet scanned.
// A staging error is kept inside it for ScanStagedUpload and Release.
type StagedUpload struct {
	filename string
	file     intake.StagedFile
	err      error
}

// StageUpload copies r into Config.TempDir as the upload's one tracked copy.
func (p *Pipeline) StageUpload(filename string, r io.Reader) StagedUpload {
	if p == nil {
		return StagedUpload{filename: filename, err: errors.New("scan pipeline is nil")}
	}
	if r == nil {
		return StagedUpload{filename: filename, err: errNilScanReader}
	}
	sf, err := intake.StageFromReader(r, p.cfg.TempDir, filename)
	return StagedUpload{filename: filename, file: sf, err: err}
}

// Release removes the copy of an upload rejected before a verdict. It is idempotent and
// returns the ErrCleanupFailed kept from staging joined with its own removal failure.
func (u StagedUpload) Release() error {
	return errors.Join(stagingCleanupCause(u.err), releaseCopy(u.file))
}

// ScanStagedUpload scans a StageUpload copy with the readiness, verdict, reason and audit
// behavior of ScanBytes, and releases the copy.
func (p *Pipeline) ScanStagedUpload(ctx context.Context, tenant string, u StagedUpload) model.ScanResult {
	start := time.Now().UTC()
	ctx = normalizeContext(ctx)
	res := newBaseScanResult(start, tenant, u.filename)

	if err := p.validateDependencies(tenant); err != nil {
		logCleanupFailure(u.Release(), "scan_id", res.ScanID)
		return finishWithoutAudit(start, res, model.VerdictError, model.ReasonScannerError, err.Error())
	}
	return p.finalize(ctx, start, res.ScanID, u.Release, func(q *Pipeline) model.ScanResult {
		if err := ctx.Err(); err != nil {
			return q.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("scan context cancelled: %v", err))
		}
		if errors.Is(u.err, errNilScanReader) {
			return q.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, u.err.Error())
		}
		res, ready := q.checkReady(ctx, start, res)
		if !ready {
			return res
		}
		return q.scanUpload(ctx, start, res, u)
	})
}

// checkReady audits a not-ready engine; ready=false means res is final.
func (p *Pipeline) checkReady(ctx context.Context, start time.Time, res model.ScanResult) (model.ScanResult, bool) {
	st := p.Status(ctx)
	applyStatusVersions(&res, st)
	if !st.Ready {
		return p.failAndAudit(ctx, start, res, model.VerdictError, nonReadyReason(st), st.Detail), false
	}
	return res, true
}

func (p *Pipeline) scanUpload(ctx context.Context, start time.Time, res model.ScanResult, u StagedUpload) model.ScanResult {
	if u.err != nil {
		verdict, reason := p.stagingErrorVerdict(u.err)
		return p.failAndAudit(ctx, start, res, verdict, reason, u.err.Error())
	}
	if u.file.RelPath != "" && res.InputName == "" {
		res.InputName = u.file.RelPath
	}
	res.SizeBytes = u.file.SizeBytes
	res.OriginalSHA256 = u.file.OriginalSHA256
	return p.processStagedFile(ctx, start, res, u.file)
}

// ScanPath resolves a file or directory inside StagingRoot, processes each valid
// sibling independently through a bounded worker pool, isolates path/type/content
// failures, and removes all staged temporary files before returning.
func (p *Pipeline) ScanPath(ctx context.Context, tenant, rawPath string) model.BatchResult {
	start := time.Now().UTC()
	ctx = normalizeContext(ctx)
	batch := model.BatchResult{
		BatchID:   newPrefixedID(batchIDPrefix),
		Timestamp: start.Format(time.RFC3339Nano),
		Tenant:    tenant,
		Path:      rawPath,
		Results:   []model.ScanResult{},
	}

	if err := p.validateDependencies(tenant); err != nil {
		res := finishWithoutAudit(start, newBaseScanResult(start, tenant, rawPath), model.VerdictError, model.ReasonScannerError, err.Error())
		batch.Results = append(batch.Results, res)
		tallyBatch(&batch)
		return batch
	}
	if err := ctx.Err(); err != nil {
		res := p.failAndAudit(ctx, start, newBaseScanResult(start, tenant, rawPath), model.VerdictError, model.ReasonScannerError, fmt.Sprintf("path scan context cancelled: %v", err))
		batch.Results = append(batch.Results, res)
		tallyBatch(&batch)
		return batch
	}

	staged, failures, err := stageFromPath(p.cfg.StagingRoot, rawPath, p.cfg.TempDir)
	if len(staged) > 0 && !p.cfg.ZeroRetention {
		// Retained mode keeps releasing the batch after the tally; zero retention
		// releases each copy in scanStagedItem before that item's audit.
		defer cleanupStagedFiles(batch.BatchID, staged)
	}
	if err != nil {
		res := newBaseScanResult(start, tenant, rawPath)
		res = p.finalize(ctx, start, res.ScanID, func() error { return stagingCleanupCause(err) }, func(q *Pipeline) model.ScanResult {
			verdict, reason := q.stagingErrorVerdict(err)
			return q.failAndAudit(ctx, start, res, verdict, reason, err.Error())
		})
		batch.Results = append(batch.Results, res)
		tallyBatch(&batch)
		return batch
	}

	failureResults := make([]model.ScanResult, len(failures))
	for i, pf := range failures {
		fStart := time.Now().UTC()
		res := newBaseScanResult(fStart, tenant, pf.Path)
		reason := pf.Reason
		if !reason.IsValid() || reason == model.ReasonNone {
			reason = model.ReasonPathRejected
		}
		detail := ""
		if pf.Err != nil {
			detail = pf.Err.Error()
		}
		failureResults[i] = p.finalize(ctx, fStart, res.ScanID, func() error { return stagingCleanupCause(pf.Err) }, func(q *Pipeline) model.ScanResult {
			return q.failAndAudit(ctx, fStart, res, model.VerdictBlocked, reason, detail)
		})
	}

	stagedResults := make([]model.ScanResult, len(staged))
	if len(staged) > 0 {
		workerCount := p.cfg.Workers
		if workerCount > len(staged) {
			workerCount = len(staged)
		}
		var next atomic.Int64
		var wg sync.WaitGroup
		wg.Add(workerCount)
		for w := 0; w < workerCount; w++ {
			go func() {
				defer wg.Done()
				for {
					idx := int(next.Add(1) - 1)
					if idx >= len(staged) {
						return
					}
					stagedResults[idx] = p.scanStagedItem(ctx, tenant, staged[idx])
				}
			}()
		}
		wg.Wait()
	}

	batch.Results = make([]model.ScanResult, 0, len(stagedResults)+len(failureResults))
	batch.Results = append(batch.Results, stagedResults...)
	batch.Results = append(batch.Results, failureResults...)
	sort.SliceStable(batch.Results, func(i, j int) bool {
		if batch.Results[i].InputName != batch.Results[j].InputName {
			return batch.Results[i].InputName < batch.Results[j].InputName
		}
		return batch.Results[i].ScanID < batch.Results[j].ScanID
	})
	tallyBatch(&batch)
	return batch
}

func (p *Pipeline) scanStagedItem(ctx context.Context, tenant string, sf intake.StagedFile) model.ScanResult {
	start := time.Now().UTC()
	inputName := sf.RelPath
	if inputName == "" {
		inputName = sf.OriginalPath
	}
	res := newBaseScanResult(start, tenant, inputName)
	res.SizeBytes = sf.SizeBytes
	res.OriginalSHA256 = sf.OriginalSHA256
	var release func() error // Retained ScanPath releases the batch after the tally.
	if p.cfg.ZeroRetention {
		release = func() error { return releaseCopy(sf) }
	}
	return p.finalize(ctx, start, res.ScanID, release, func(q *Pipeline) model.ScanResult {
		return q.processStagedFile(ctx, start, res, sf)
	})
}

// finalize runs scan, releases the scan's temp copy, and returns the final result.
// Retained mode keeps its order: scan writes the audit, then a failed release is only
// logged. In zero retention the final audit follows release even when the
// caller cancels. Cleanup is deferred within the scan phase so a panic cannot
// strand a copy when the request handler recovers.
func (p *Pipeline) finalize(ctx context.Context, start time.Time, scanID string, release func() error, scan func(*Pipeline) model.ScanResult) model.ScanResult {
	scanner := p
	if p.cfg.ZeroRetention {
		held := *p
		held.delayAudit = true
		scanner = &held
	}
	var releaseErr error
	res := func() model.ScanResult {
		if release != nil {
			defer func() {
				releaseErr = release()
				logCleanupFailure(releaseErr, "scan_id", scanID)
			}()
		}
		return scan(scanner)
	}()
	if !p.cfg.ZeroRetention {
		return res
	}
	auditCtx := context.WithoutCancel(ctx)
	if releaseErr != nil {
		detail := fmt.Sprintf("release temp copy for scan %q: %v", res.ScanID, releaseErr)
		return p.failAndAudit(auditCtx, start, res, model.VerdictError, model.ReasonScannerError, detail)
	}
	if res.Verdict == model.VerdictClean {
		return p.recordZeroRetentionClean(auditCtx, start, res)
	}
	return p.auditNonClean(auditCtx, start, res)
}

// Staging already attempted to remove its partial copy. Keep just the typed
// cause in the cleanup diagnostic so it cannot carry unrelated reader errors.
func stagingCleanupCause(err error) error {
	var cause intake.ErrCleanupFailed
	if errors.As(err, &cause) {
		return cause
	}
	return nil
}

func releaseCopy(sf intake.StagedFile) error {
	if sf.Cleanup == nil {
		return nil
	}
	return sf.Cleanup()
}

func (p *Pipeline) processStagedFile(ctx context.Context, start time.Time, res model.ScanResult, sf intake.StagedFile) model.ScanResult {
	if err := ctx.Err(); err != nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("scan context cancelled: %v", err))
	}

	// An upload can cross the expiry threshold while staging; never reuse
	// the readiness snapshot taken before reading caller-controlled bytes.
	st := p.Status(ctx)
	applyStatusVersions(&res, st)
	if !st.Ready {
		return p.failAndAudit(ctx, start, res, model.VerdictError, nonReadyReason(st), st.Detail)
	}

	fileType, err := classifyAndValidateFileType(sf.TempPath, res.InputName)
	if fileType != "" {
		res.FileType = fileType
	}
	if err != nil {
		if errors.Is(err, intake.ErrWrongType) {
			res.Verdict = model.VerdictBlocked
			res.Reason = model.ReasonWrongType
			res.Detail = err.Error()
			return p.quarantineAndAudit(ctx, start, res, sf.TempPath)
		}
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("classify staged file %q: %v", res.InputName, err))
	}

	f, err := os.Open(sf.TempPath)
	if err != nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("open staged file %q: %v", res.InputName, err))
	}
	report := func() engine.EngineReport {
		defer f.Close()
		return p.eng.ScanStream(ctx, f, sf.SizeBytes)
	}()

	applyReportVersions(&res, p.eng.Name(), st, report)
	if !report.Verdict.IsValid() {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("engine returned invalid verdict %q", report.Verdict))
	}
	if report.Verdict != model.VerdictClean {
		res.Verdict = report.Verdict
		res.Reason = normalizeNonCleanReason(report.Verdict, report.Reason)
		res.ThreatRule = report.ThreatRule
		res.Detail = report.Detail
		if shouldQuarantineVerdict(res.Verdict) {
			return p.quarantineAndAudit(ctx, start, res, sf.TempPath)
		}
		return p.auditNonClean(ctx, start, res)
	}

	deliveredBytes, deliveredSHA, headers, contentType, cdrResult, finding, inspectErr := inspectAndSanitize(sf.TempPath, sf.RelPath, sf.OriginalSHA256, fileType, p.cfg.AreaMode)
	if inspectErr != nil {
		res.ThreatRule = finding.Rule
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, inspectErr.Error())
	}
	if finding.Blocked {
		res.Verdict = model.VerdictBlocked
		res.Reason = normalizeNonCleanReason(model.VerdictBlocked, finding.Reason)
		res.ThreatRule = finding.Rule
		res.Detail = finding.Detail
		return p.quarantineAndAudit(ctx, start, res, sf.TempPath)
	}

	if p.cfg.ZeroRetention {
		res.Verdict = model.VerdictClean
		res.Reason = model.ReasonNone
		res.StorageRef = ""
		res.QuarantineRef = ""
		res.DeliveredSHA256 = ""
		res.Headers = headers
		return p.recordZeroRetentionClean(ctx, start, res)
	}

	metaKey := buildObjectKey(res.Tenant, res.ScanID)
	if cdrResult.Stripped {
		// Quarantine the unmodified original before writing the rebuilt clean copy.
		origBytes, readErr := os.ReadFile(sf.TempPath)
		if readErr != nil {
			return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("read original file for cdr quarantine (%s): %v", res.ScanID, readErr))
		}
		qRef, qErr := p.objects.PutQuarantine(ctx, metaKey, origBytes)
		if qErr != nil {
			return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("cdr quarantine write failed (%s): %v", res.ScanID, qErr))
		}
		res.QuarantineRef = qRef
		res.Detail = formatCDRStrippedDetail(cdrResult.StrippedRules)
	}

	deliveredRes, cleanErr := deliverCleanAndAudit(
		ctx,
		p.objects,
		p.audit,
		start,
		metaKey,
		sf.RelPath,
		fileType,
		deliveredBytes,
		deliveredSHA,
		headers,
		contentType,
		res,
	)
	if errors.Is(cleanErr, errCleanStoreWrite) {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, cleanErr.Error())
	}
	return deliveredRes
}

func (p *Pipeline) recordZeroRetentionClean(ctx context.Context, start time.Time, res model.ScanResult) model.ScanResult {
	if p.delayAudit {
		return res
	}
	res.DurationMS = elapsedMillis(start)
	if err := p.audit.Record(ctx, res.ToAuditRecord(time.Now().UTC())); err != nil {
		res.Verdict = model.VerdictError
		res.Reason = model.ReasonScannerError
		res.Headers = map[string]string{}
		res.Detail = fmt.Sprintf("audit record %q failed: %v", res.ScanID, err)
	}
	return res
}

func deliverCleanAndAudit(
	ctx context.Context,
	objects store.ObjectStore,
	audit store.AuditStore,
	start time.Time,
	objectKey string,
	relPath string,
	fileType model.FileType,
	deliveredBytes []byte,
	deliveredSHA string,
	headers map[string]string,
	contentType string,
	res model.ScanResult,
) (model.ScanResult, error) {
	meta := store.CleanMeta{
		ContentType: contentType,
		Filename:    safeBaseFilename(relPath, fileType),
		SHA256:      deliveredSHA,
		Headers:     maps.Clone(headers),
	}

	storageRef, err := objects.PutClean(ctx, objectKey, deliveredBytes, meta)
	if err != nil {
		res.Verdict = model.VerdictError
		res.Reason = model.ReasonScannerError
		res.StorageRef = ""
		res.DeliveredSHA256 = ""
		res.Headers = map[string]string{}
		res.Detail = fmt.Sprintf("put clean object %q: %v", objectKey, err)
		return res, fmt.Errorf("%w %q: %w", errCleanStoreWrite, objectKey, err)
	}

	res.Verdict = model.VerdictClean
	res.Reason = model.ReasonNone
	res.StorageRef = storageRef
	res.DeliveredSHA256 = deliveredSHA
	res.Headers = headers
	res.DurationMS = elapsedMillis(start)

	if err := audit.Record(ctx, res.ToAuditRecord(time.Now().UTC())); err != nil {
		// Fail closed on audit error: never leave an un-audited clean object.
		delErr := objects.DeleteClean(context.WithoutCancel(ctx), storageRef)
		res.Verdict = model.VerdictError
		res.Reason = model.ReasonScannerError
		res.StorageRef = ""
		res.DeliveredSHA256 = ""
		res.Headers = map[string]string{}
		if delErr != nil {
			res.Detail = fmt.Sprintf("audit record %q failed (%v) and clean rollback %q failed (%v)", res.ScanID, err, storageRef, delErr)
		} else {
			res.Detail = fmt.Sprintf("audit record %q failed (clean object %q rolled back): %v", res.ScanID, storageRef, err)
		}
		return res, errors.Join(fmt.Errorf("audit record %q: %w", res.ScanID, err), delErr)
	}
	return res, nil
}

func inspectAndSanitize(tempPath, relPath, originalSHA string, fileType model.FileType, areaMode string) (
	delivered []byte,
	deliveredSHA string,
	headers map[string]string,
	contentType string,
	cdrResult inspect.CDRResult,
	finding inspect.InspectFinding,
	err error,
) {
	headers = map[string]string{}
	contentType = fileContentTypes[fileType]

	switch fileType {
	case model.FileTypeDOCX:
		if areaMode == AreaModeArea5CDR {
			cdrResult, finding, err = inspect.RebuildDOCX(tempPath)
			return validateCDRDelivery(cdrResult, finding, err, headers, contentType, ruleDOCXEmptyCDR, "rebuilt docx output was empty")
		}
		finding, err = inspect.InspectDOCX(tempPath)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypePDF:
		if areaMode == AreaModeArea5CDR {
			cdrResult, finding, err = inspect.RebuildPDF(tempPath)
			return validateCDRDelivery(cdrResult, finding, err, headers, contentType, rulePDFEmptyCDR, "rebuilt pdf output was empty")
		}
		finding, err = inspect.InspectPDF(tempPath)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypeJPEG, model.FileTypePNG:
		delivered, deliveredSHA, finding, err = inspect.SanitizeImage(tempPath, fileType)
		if err != nil || finding.Blocked {
			return nil, "", headers, contentType, inspect.CDRResult{}, finding, err
		}
		if len(delivered) == 0 || deliveredSHA == "" {
			return nil, "", headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{
				Blocked: true,
				Reason:  model.ReasonUnrebuildable,
				Rule:    ruleImageEmptyOutput,
				Detail:  "sanitized image output was empty",
			}, nil
		}
		return delivered, deliveredSHA, headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{}, nil

	case model.FileTypeXLSX:
		finding, err = inspect.InspectXLSX(tempPath)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypePPTX:
		finding, err = inspect.InspectPPTX(tempPath)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypeDOC, model.FileTypeXLS, model.FileTypePPT:
		finding, err = inspect.InspectOLE2(tempPath, fileType)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypeXML, model.FileTypeSVG, model.FileTypeTXT:
		switch fileType {
		case model.FileTypeXML:
			finding, err = inspect.InspectXML(tempPath)
		case model.FileTypeSVG:
			finding, err = inspect.InspectSVG(tempPath)
		case model.FileTypeTXT:
			finding, err = inspect.InspectTXT(tempPath)
		}
		if err == nil && !finding.Blocked {
			setSafeAttachmentHeaders(headers, relPath, fileType)
		}
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, finding, err)

	case model.FileTypeHTML, model.FileTypeMarkdown:
		setSafeAttachmentHeaders(headers, relPath, fileType)
		return readCleanDocument(tempPath, relPath, originalSHA, fileType, headers, contentType, inspect.InspectFinding{}, nil)

	default:
		return nil, "", headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    ruleUnsupportedFileType,
			Detail:  fmt.Sprintf("unsupported file type %q", fileType),
		}, nil
	}
}

func validateCDRDelivery(
	cdrResult inspect.CDRResult,
	finding inspect.InspectFinding,
	err error,
	headers map[string]string,
	contentType string,
	emptyRule string,
	emptyDetail string,
) ([]byte, string, map[string]string, string, inspect.CDRResult, inspect.InspectFinding, error) {
	if err != nil || finding.Blocked {
		return nil, "", headers, contentType, inspect.CDRResult{}, finding, err
	}
	if len(cdrResult.Bytes) == 0 || cdrResult.SHA256 == "" {
		return nil, "", headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    emptyRule,
			Detail:  emptyDetail,
		}, nil
	}
	return cdrResult.Bytes, cdrResult.SHA256, headers, contentType, cdrResult, inspect.InspectFinding{}, nil
}

func classifyAndValidateFileType(tempPath, inputName string) (model.FileType, error) {
	fileType, err := intake.ClassifyContent(tempPath)
	if err != nil {
		return "", err
	}
	if err := intake.ValidateClaimedExtension(inputName, fileType); err != nil {
		return fileType, err
	}
	return fileType, nil
}

func setSafeAttachmentHeaders(headers map[string]string, relPath string, fileType model.FileType) {
	headers[headerContentDispos] = fmt.Sprintf(attachmentDispositionF, safeBaseFilename(relPath, fileType))
	headers[headerNoSniffKey] = headerNoSniffValue
}

func readCleanDocument(
	tempPath string,
	relPath string,
	originalSHA string,
	fileType model.FileType,
	headers map[string]string,
	contentType string,
	finding inspect.InspectFinding,
	err error,
) ([]byte, string, map[string]string, string, inspect.CDRResult, inspect.InspectFinding, error) {
	if err != nil || finding.Blocked {
		return nil, "", headers, contentType, inspect.CDRResult{}, finding, err
	}
	delivered, readErr := os.ReadFile(tempPath)
	if readErr != nil {
		return nil, "", headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{}, fmt.Errorf("read clean %s %q: %w", fileType, relPath, readErr)
	}
	return delivered, originalSHA, headers, contentType, inspect.CDRResult{}, inspect.InspectFinding{}, nil
}

func (p *Pipeline) quarantineAndAudit(ctx context.Context, start time.Time, res model.ScanResult, tempPath string) model.ScanResult {
	if p.cfg.ZeroRetention {
		res.QuarantineRef = ""
		res.StorageRef = ""
		res.DeliveredSHA256 = ""
		return p.auditNonClean(ctx, start, res)
	}
	origBytes, err := os.ReadFile(tempPath)
	if err != nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("read file for quarantine (%s): %v", res.ScanID, err))
	}
	objectKey := buildObjectKey(res.Tenant, res.ScanID)
	qRef, err := p.objects.PutQuarantine(ctx, objectKey, origBytes)
	if err != nil {
		return p.failAndAudit(ctx, start, res, model.VerdictError, model.ReasonScannerError, fmt.Sprintf("quarantine write failed (%s): %v", res.ScanID, err))
	}
	res.QuarantineRef = qRef
	res.StorageRef = ""
	res.DeliveredSHA256 = ""
	res = p.auditNonClean(ctx, start, res)
	if res.Verdict == model.VerdictSuspect && p.cfg.Sandbox != nil {
		// Enqueue only after quarantine and initial audit persistence succeed so a
		// concurrent SandboxWorker always sees both the held blob and initial record.
		now := time.Now().UTC().Format(time.RFC3339Nano)
		job := model.SandboxJob{
			JobID:          newPrefixedID(sandboxJobIDPrefix),
			ScanID:         res.ScanID,
			Tenant:         res.Tenant,
			InputName:      res.InputName,
			FileType:       res.FileType,
			QuarantineRef:  res.QuarantineRef,
			OriginalSHA256: res.OriginalSHA256,
			Status:         model.SandboxJobStatusPending,
			Verdict:        model.VerdictSuspect,
			Reason:         res.Reason,
			ThreatRule:     res.ThreatRule,
			Detail:         res.Detail,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := p.cfg.Sandbox.EnqueueSandboxJob(ctx, job); err != nil {
			res.Verdict = model.VerdictError
			res.Reason = model.ReasonScannerError
			res.Detail = fmt.Sprintf("enqueue sandbox job (%s) failed after quarantine: %v", res.ScanID, err)
		}
	}
	return res
}

func (p *Pipeline) failAndAudit(ctx context.Context, start time.Time, res model.ScanResult, verdict model.Verdict, reason model.Reason, detail string) model.ScanResult {
	res.Verdict = verdict
	res.Reason = reason
	res.Detail = detail
	res.StorageRef = ""
	res.DeliveredSHA256 = ""
	res.Headers = map[string]string{}
	return p.auditNonClean(ctx, start, res)
}

func (p *Pipeline) auditNonClean(ctx context.Context, start time.Time, res model.ScanResult) model.ScanResult {
	res.StorageRef = ""
	res.DeliveredSHA256 = ""
	if p.delayAudit {
		return res
	}
	res.DurationMS = elapsedMillis(start)
	if err := p.audit.Record(ctx, res.ToAuditRecord(time.Now().UTC())); err != nil {
		prevVerdict := res.Verdict
		prevReason := res.Reason
		res.Verdict = model.VerdictError
		res.Reason = model.ReasonScannerError
		if res.Detail != "" {
			res.Detail = fmt.Sprintf("audit record %q failed after %s (%s: %s): %v", res.ScanID, prevVerdict, prevReason, res.Detail, err)
		} else {
			res.Detail = fmt.Sprintf("audit record %q failed after %s (%s): %v", res.ScanID, prevVerdict, prevReason, err)
		}
	}
	return res
}

func (p *Pipeline) validateDependencies(tenant string) error {
	if p == nil {
		return errors.New("scan pipeline is nil")
	}
	if p.eng == nil {
		return errors.New("scanner engine is not configured")
	}
	if p.audit == nil {
		return errors.New("audit store is not configured")
	}
	if p.objects == nil {
		return errors.New("object store is not configured")
	}
	if !isValidAreaMode(p.cfg.AreaMode) {
		return fmt.Errorf("unsupported area mode %q", p.cfg.AreaMode)
	}
	if strings.TrimSpace(tenant) == "" {
		return errors.New("tenant must not be empty")
	}
	return nil
}

func isValidAreaMode(mode string) bool {
	return mode == AreaModeArea1Refuse || mode == AreaModeArea5CDR
}

func formatCDRStrippedDetail(rules []string) string {
	if len(rules) == 0 {
		return cdrStrippedDefaultDetail
	}
	return cdrStrippedDetailPrefix + strings.Join(rules, sigJoinSeparator)
}

func newBaseScanResult(start time.Time, tenant, inputName string) model.ScanResult {
	return model.ScanResult{
		ScanID:            newPrefixedID(scanIDPrefix),
		Timestamp:         start.UTC().Format(time.RFC3339Nano),
		Tenant:            tenant,
		InputName:         inputName,
		EngineVersions:    []model.EngineVersion{},
		SignatureVersions: []string{},
		Headers:           map[string]string{},
	}
}

func finishWithoutAudit(start time.Time, res model.ScanResult, verdict model.Verdict, reason model.Reason, detail string) model.ScanResult {
	res.Verdict = verdict
	res.Reason = reason
	res.Detail = detail
	res.StorageRef = ""
	res.DeliveredSHA256 = ""
	res.DurationMS = elapsedMillis(start)
	return res
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func isExpiredStatus(st engine.StatusInfo) bool {
	return st.FreshnessLevel == engine.FreshnessExpired || st.SigAge > engine.FreshnessExpiryAge
}

func nonReadyReason(st engine.StatusInfo) model.Reason {
	if isExpiredStatus(st) {
		return model.ReasonStaleSignatures
	}
	return model.ReasonScannerError
}

func applyStatusVersions(res *model.ScanResult, st engine.StatusInfo) {
	if len(st.SubStatuses) == 0 {
		if st.EngineVersion != "" {
			res.EngineVersions = []model.EngineVersion{{
				Engine:  engine.DefaultEngineName,
				Version: st.EngineVersion,
			}}
		}
		if st.SigVersion != "" {
			res.SignatureVersions = []string{st.SigVersion}
		}
		return
	}
	engVersions := make([]model.EngineVersion, 0, len(st.SubStatuses))
	for i, sub := range st.SubStatuses {
		engVersions = append(engVersions, model.EngineVersion{
			Engine:  subEngineLabel(sub.Engine, i),
			Version: strings.TrimSpace(sub.EngineVersion),
		})
	}
	res.EngineVersions = engVersions
	res.SignatureVersions = statusSignatureVersions(st)
}

func applyReportVersions(res *model.ScanResult, defaultEngine string, st engine.StatusInfo, report engine.EngineReport) {
	engVersions, sigVersions := resolveReportVersions(defaultEngine, st, report)
	res.EngineVersions = engVersions
	res.SignatureVersions = sigVersions
}

func statusSignatureVersions(st engine.StatusInfo) []string {
	if len(st.SubStatuses) == 0 {
		if st.SigVersion != "" {
			return []string{st.SigVersion}
		}
		return []string{}
	}
	sigs := make([]string, 0, len(st.SubStatuses))
	seen := make(map[string]struct{}, len(st.SubStatuses))
	for _, sub := range st.SubStatuses {
		sigs = appendDedupSigs(sigs, seen, sub.SigVersion)
	}
	if len(sigs) == 0 && st.SigVersion != "" {
		sigs = appendDedupSigs(sigs, seen, st.SigVersion)
	}
	return sigs
}

func resolveReportVersions(defaultEngine string, st engine.StatusInfo, report engine.EngineReport) ([]model.EngineVersion, []string) {
	if len(report.SubReports) == 0 && len(st.SubStatuses) == 0 {
		engName := report.Engine
		if engName == "" {
			engName = defaultEngine
		}
		if engName == "" {
			engName = engine.DefaultEngineName
		}
		engVer := report.EngineVersion
		if engVer == "" {
			engVer = st.EngineVersion
		}
		sigVer := report.SigVersion
		if sigVer == "" {
			sigVer = st.SigVersion
		}
		engVersions := []model.EngineVersion{{
			Engine:  engName,
			Version: engVer,
			Verdict: report.Verdict,
		}}
		sigVersions := []string{}
		if sigVer != "" {
			sigVersions = []string{sigVer}
		}
		return engVersions, sigVersions
	}

	if len(report.SubReports) == 0 {
		engVersions := make([]model.EngineVersion, 0, len(st.SubStatuses))
		for i, sub := range st.SubStatuses {
			engVersions = append(engVersions, model.EngineVersion{
				Engine:  subEngineLabel(sub.Engine, i),
				Version: strings.TrimSpace(sub.EngineVersion),
				Verdict: report.Verdict,
			})
		}
		sigVersions := statusSignatureVersions(st)
		if len(sigVersions) == 0 && report.SigVersion != "" {
			sigVersions = appendDedupSigs(sigVersions, map[string]struct{}{}, report.SigVersion)
		}
		return engVersions, sigVersions
	}

	engVersions := make([]model.EngineVersion, 0, len(report.SubReports))
	sigVersions := make([]string, 0, len(report.SubReports))
	seenSigs := make(map[string]struct{}, len(report.SubReports))
	for i, sub := range report.SubReports {
		subName := strings.TrimSpace(sub.Engine)
		subStatus, hasSubStatus := lookupSubStatus(st.SubStatuses, i, subName)
		if subName == "" && hasSubStatus {
			subName = strings.TrimSpace(subStatus.Engine)
		}
		subName = subEngineLabel(subName, i)

		subVer := strings.TrimSpace(sub.EngineVersion)
		if subVer == "" && hasSubStatus {
			subVer = strings.TrimSpace(subStatus.EngineVersion)
		}

		subSig := strings.TrimSpace(sub.SigVersion)
		if subSig == "" && hasSubStatus {
			subSig = strings.TrimSpace(subStatus.SigVersion)
		}

		engVersions = append(engVersions, model.EngineVersion{
			Engine:  subName,
			Version: subVer,
			Verdict: sub.Verdict,
		})
		sigVersions = appendDedupSigs(sigVersions, seenSigs, subSig)
	}
	if len(sigVersions) == 0 {
		fallbackSig := strings.TrimSpace(report.SigVersion)
		if fallbackSig == "" {
			fallbackSig = strings.TrimSpace(st.SigVersion)
		}
		if fallbackSig != "" {
			sigVersions = appendDedupSigs(sigVersions, seenSigs, fallbackSig)
		}
	}
	return engVersions, sigVersions
}

func subEngineLabel(raw string, idx int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		return trimmed
	}
	return fmt.Sprintf(unknownSubEngineFmt, idx+1)
}

func lookupSubStatus(subStatuses []engine.StatusInfo, idx int, engName string) (engine.StatusInfo, bool) {
	if engName != "" {
		if idx < len(subStatuses) && strings.TrimSpace(subStatuses[idx].Engine) == engName {
			return subStatuses[idx], true
		}
		for _, sub := range subStatuses {
			if strings.TrimSpace(sub.Engine) == engName {
				return sub, true
			}
		}
		return engine.StatusInfo{}, false
	}
	if idx < len(subStatuses) {
		return subStatuses[idx], true
	}
	return engine.StatusInfo{}, false
}

func appendDedupSigs(dst []string, seen map[string]struct{}, raw string) []string {
	for _, part := range strings.Split(raw, sigPartSeparator) {
		sig := strings.TrimSpace(part)
		if sig == "" {
			continue
		}
		if _, dup := seen[sig]; dup {
			continue
		}
		seen[sig] = struct{}{}
		dst = append(dst, sig)
	}
	return dst
}

func normalizeNonCleanReason(verdict model.Verdict, reason model.Reason) model.Reason {
	if reason.IsValid() && reason != model.ReasonNone {
		return reason
	}
	switch verdict {
	case model.VerdictInfected, model.VerdictSuspect:
		return model.ReasonMalware
	case model.VerdictBlocked:
		return model.ReasonActiveContent
	default:
		return model.ReasonScannerError
	}
}

func shouldQuarantineVerdict(v model.Verdict) bool {
	return v == model.VerdictInfected || v == model.VerdictBlocked || v == model.VerdictSuspect
}

func (p *Pipeline) stagingErrorVerdict(err error) (model.Verdict, model.Reason) {
	if p.cfg.ZeroRetention && stagingCleanupCause(err) != nil {
		return model.VerdictError, model.ReasonScannerError
	}
	return mapStagingError(err)
}

func mapStagingError(err error) (model.Verdict, model.Reason) {
	var oversizeErr intake.ErrOversize
	if errors.As(err, &oversizeErr) {
		return model.VerdictBlocked, model.ReasonOversize
	}
	var rejectedErr intake.ErrPathRejected
	if errors.As(err, &rejectedErr) {
		return model.VerdictBlocked, model.ReasonPathRejected
	}
	return model.VerdictError, model.ReasonScannerError
}

func cleanupStagedFiles(batchID string, staged []intake.StagedFile) {
	for _, sf := range staged {
		logCleanupFailure(releaseCopy(sf), "batch_id", batchID)
	}
}

// logCleanupFailure records a staged-copy removal failure; the error names the temp path only, never file bytes.
func logCleanupFailure(err error, idKey, id string) {
	if err == nil {
		return
	}
	slog.Error("staged temp file cleanup failed", "stage", stageTempCleanup, idKey, id, "error", err)
}

func tallyBatch(batch *model.BatchResult) {
	batch.Total = len(batch.Results)
	for _, r := range batch.Results {
		switch r.Verdict {
		case model.VerdictClean:
			batch.Clean++
		case model.VerdictBlocked:
			batch.Blocked++
		case model.VerdictInfected:
			batch.Infected++
		case model.VerdictSuspect:
			batch.Suspect++
		default:
			batch.Error++
		}
	}
}

func newPrefixedID(prefix string) string {
	var buf [idRandomByteCount]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UTC().UnixNano())
	}
	return prefix + hex.EncodeToString(buf[:])
}

func buildObjectKey(tenant, scanID string) string {
	return cleanKeyRoot + "/" + sanitizeKeySegment(tenant) + "/" + scanID
}

func sanitizeKeySegment(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return defaultSafeTenant
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" || strings.HasSuffix(out, reservedMetaSuffix) || strings.HasSuffix(out, reservedEncSuffix) {
		return "t-" + hex.EncodeToString([]byte(trimmed))
	}
	return out
}

func safeBaseFilename(raw string, fileType model.FileType) string {
	base := filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == ';' || r == '/' {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return defaultSafeFilename + "." + string(fileType)
	}
	return cleaned
}

func elapsedMillis(start time.Time) int64 {
	ms := time.Since(start).Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}
