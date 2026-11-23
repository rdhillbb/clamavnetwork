package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/store"
)

const (
	rescanIDPrefix         = "rescan-"
	incidentIDPrefix       = "inc-"
	rescanStateLastSigKey  = "last_sig_version"
	maxRescanErrorDetails  = 16
	rescanAuditDetailPrefx = "rescan late hit for "
)

var errRescanStaleSignatures = errors.New("scanner signatures expired during rescan")

// RescanOptions scopes a stored-clean re-scan pass by object key prefix and/or tenant.
type RescanOptions struct {
	Prefix string
	Tenant string
}

// RescanClean enumerates stored clean objects matching opts, streams each object
// through the scanning engine, and moves any late hit fail-closed into encrypted
// quarantine with incident and audit records before deleting the clean copy.
// In zero retention it validates and checks readiness, then returns a zero-object summary.
func (p *Pipeline) RescanClean(ctx context.Context, opts RescanOptions) (model.RescanSummary, error) {
	ctx = normalizeContext(ctx)
	start := time.Now().UTC()
	summary := model.RescanSummary{
		RescanID:    newPrefixedID(rescanIDPrefix),
		Timestamp:   start.Format(time.RFC3339Nano),
		Prefix:      opts.Prefix,
		Tenant:      opts.Tenant,
		SigVersions: []string{},
		Incidents:   []model.IncidentRecord{},
	}

	if err := p.validateRescanDependencies(); err != nil {
		return summary, err
	}
	if err := ctx.Err(); err != nil {
		return summary, fmt.Errorf("rescan clean: context cancelled: %w", err)
	}
	if opts.Tenant != "" {
		if err := validateTenantFilter(opts.Tenant); err != nil {
			return summary, err
		}
	}

	lister, ok := p.objects.(store.CleanLister)
	if !ok {
		return summary, errors.New("rescan clean: object store does not implement store.CleanLister")
	}
	incStore, ok := p.audit.(store.IncidentStore)
	if !ok {
		return summary, errors.New("rescan clean: audit store does not implement store.IncidentStore")
	}

	st := p.Status(ctx)
	summary.SigVersions = statusSignatureVersions(st)
	if !st.Ready {
		reason := nonReadyReason(st)
		detail := strings.TrimSpace(st.Detail)
		if detail == "" {
			detail = st.FreshnessLevel
		}
		return summary, fmt.Errorf("rescan clean: scanner not ready (%s): %s", reason, detail)
	}
	// Zero retention never lists, reads, moves or deletes retained objects; REST,
	// gRPC and the watcher all share this check and get the zero-object summary.
	if p.cfg.ZeroRetention {
		return summary, nil
	}

	prevSig, err := incStore.GetRescanState(ctx, rescanStateLastSigKey)
	if err != nil {
		return summary, fmt.Errorf("rescan clean: read previous signature state: %w", err)
	}

	items, err := lister.ListClean(ctx, opts.Prefix)
	if err != nil {
		return summary, fmt.Errorf("rescan clean: list clean objects: %w", err)
	}

	wantTenant := ""
	if opts.Tenant != "" {
		wantTenant = sanitizeKeySegment(opts.Tenant)
	}

	var itemErrs []error
	for _, item := range items {
		if wantTenant != "" && tenantFromCleanKey(item.Key) != wantTenant {
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			summary.Errors++
			appendBoundedRescanError(&itemErrs, summary.Errors, fmt.Errorf("%s: %w", item.Key, ctxErr))
			break
		}

		scanned, inc, itemErr := p.rescanCleanObject(ctx, st, incStore, prevSig, item)
		if scanned {
			summary.Scanned++
		}
		if inc != nil {
			summary.Incidents = append(summary.Incidents, *inc)
		}
		if itemErr != nil {
			summary.Errors++
			appendBoundedRescanError(&itemErrs, summary.Errors, fmt.Errorf("%s: %w", item.Key, itemErr))
			if errors.Is(itemErr, errRescanStaleSignatures) {
				break
			}
			continue
		}
		if inc != nil {
			summary.LateHits++
		} else {
			summary.Clean++
		}
	}

	if summary.Errors > 0 {
		if summary.Errors > maxRescanErrorDetails {
			itemErrs = append(itemErrs, fmt.Errorf("... and %d more rescan errors", summary.Errors-maxRescanErrorDetails))
		}
		return summary, fmt.Errorf("rescan clean completed with %d error(s): %w", summary.Errors, errors.Join(itemErrs...))
	}
	return summary, nil
}

func (p *Pipeline) validateRescanDependencies() error {
	if p == nil {
		return errors.New("rescan clean: scan pipeline is nil")
	}
	if p.eng == nil {
		return errors.New("rescan clean: scanner engine is not configured")
	}
	if p.audit == nil {
		return errors.New("rescan clean: audit store is not configured")
	}
	if p.objects == nil {
		return errors.New("rescan clean: object store is not configured")
	}
	if p.cfg.AreaMode != AreaModeArea1Refuse {
		return fmt.Errorf("rescan clean: unsupported area mode %q", p.cfg.AreaMode)
	}
	return nil
}

func (p *Pipeline) rescanCleanObject(
	ctx context.Context,
	st engine.StatusInfo,
	incStore store.IncidentStore,
	prevSig string,
	item model.CleanObjectInfo,
) (bool, *model.IncidentRecord, error) {
	if item.SizeBytes > engine.DefaultStreamMax {
		return false, nil, fmt.Errorf("object size %d exceeds stream max %d", item.SizeBytes, engine.DefaultStreamMax)
	}

	rc, meta, err := p.objects.OpenClean(ctx, item.Key)
	if err != nil {
		return false, nil, fmt.Errorf("open clean object: %w", err)
	}
	objBytes, err := readBoundedAndClose(rc, engine.DefaultStreamMax)
	if err != nil {
		return false, nil, fmt.Errorf("read clean object: %w", err)
	}

	itemStart := time.Now().UTC()
	report := p.eng.ScanStream(ctx, bytes.NewReader(objBytes), int64(len(objBytes)))
	if !report.Verdict.IsValid() {
		return true, nil, fmt.Errorf("engine returned invalid verdict %q", report.Verdict)
	}
	if report.Verdict == model.VerdictError {
		if report.Reason == model.ReasonStaleSignatures {
			return true, nil, fmt.Errorf("%w: %s", errRescanStaleSignatures, report.Detail)
		}
		return true, nil, fmt.Errorf("engine scan error (%s): %s", report.Reason, report.Detail)
	}
	if report.Verdict == model.VerdictClean {
		return true, nil, nil
	}
	if !report.Verdict.MayQuarantine() {
		return true, nil, fmt.Errorf("unexpected non-clean verdict %q", report.Verdict)
	}

	qRef, err := p.objects.PutQuarantine(ctx, item.Key, objBytes)
	if err != nil {
		return true, nil, fmt.Errorf("quarantine late hit: %w", err)
	}

	now := time.Now().UTC()
	objSHA := sha256HexBytes(objBytes)
	itemTenant := tenantFromCleanKey(item.Key)
	reason := normalizeNonCleanReason(report.Verdict, report.Reason)
	engVersions, sigVersions := resolveReportVersions(p.eng.Name(), st, report)
	newSigVer := strings.Join(sigVersions, sigJoinSeparator)

	inc := model.IncidentRecord{
		IncidentID:     newPrefixedID(incidentIDPrefix),
		Timestamp:      now.Format(time.RFC3339Nano),
		Tenant:         itemTenant,
		StorageRef:     item.Key,
		QuarantineRef:  qRef,
		OriginalSHA256: objSHA,
		PrevSigVersion: prevSig,
		NewSigVersion:  newSigVer,
		Verdict:        report.Verdict,
		Reason:         reason,
		ThreatRule:     report.ThreatRule,
		Detail:         report.Detail,
	}
	if err := incStore.RecordIncident(ctx, inc); err != nil {
		return true, nil, fmt.Errorf("record incident: %w", err)
	}

	auditRec := model.AuditRecord{
		ScanID:            newPrefixedID(scanIDPrefix),
		Timestamp:         now.Format(time.RFC3339Nano),
		Tenant:            itemTenant,
		InputName:         item.Key,
		FileType:          fileTypeFromContentType(meta.ContentType),
		SizeBytes:         int64(len(objBytes)),
		OriginalSHA256:    objSHA,
		DeliveredSHA256:   "",
		Verdict:           report.Verdict,
		Reason:            reason,
		ThreatRule:        report.ThreatRule,
		EngineVersions:    engVersions,
		SignatureVersions: sigVersions,
		StorageRef:        "",
		QuarantineRef:     qRef,
		Headers:           map[string]string{},
		DurationMS:        elapsedMillis(itemStart),
		Detail:            formatRescanAuditDetail(item.Key, report.Detail),
	}
	if err := p.audit.Record(ctx, auditRec); err != nil {
		return true, &inc, fmt.Errorf("record audit: %w", err)
	}

	// Remove the compromised clean object only after quarantine, incident, and audit writes all succeed.
	if err := p.objects.DeleteClean(ctx, item.Key); err != nil {
		return true, &inc, fmt.Errorf("delete clean object after quarantine %q: %w", qRef, err)
	}
	return true, &inc, nil
}

func readBoundedAndClose(rc io.ReadCloser, maxBytes int64) ([]byte, error) {
	data, readErr := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	closeErr := rc.Close()
	if readErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("object exceeds stream max %d bytes", maxBytes)
	}
	return data, nil
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validateTenantFilter(tenant string) error {
	trimmed := strings.TrimSpace(tenant)
	if trimmed == "" {
		return errors.New("rescan clean: tenant filter must not be whitespace-only")
	}
	if strings.ContainsRune(tenant, '\x00') || strings.ContainsAny(tenant, "/\\") || trimmed == "." || trimmed == ".." {
		return fmt.Errorf("rescan clean: invalid tenant filter %q", tenant)
	}
	return nil
}

func tenantFromCleanKey(key string) string {
	trimmed := strings.TrimPrefix(key, cleanKeyRoot+"/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 2 && parts[0] != "" {
		return parts[0]
	}
	return defaultSafeTenant
}

func fileTypeFromContentType(ct string) model.FileType {
	for ft, mapped := range fileContentTypes {
		if ct == mapped {
			return ft
		}
	}
	return ""
}

func formatRescanAuditDetail(key, detail string) string {
	if strings.TrimSpace(detail) == "" {
		return rescanAuditDetailPrefx + key
	}
	return rescanAuditDetailPrefx + key + ": " + detail
}

func appendBoundedRescanError(errs *[]error, total int, err error) {
	if total <= maxRescanErrorDetails {
		*errs = append(*errs, err)
	}
}
