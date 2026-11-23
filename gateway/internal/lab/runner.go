package lab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gateway/internal/engine"
	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	evalTempPattern             = "scangate-lab-*"
	evalTenant                  = "lab-eval"
	reportIDTimeFormat          = "20060102T150405Z"
	minDualEngineCount          = 2
	area4Day0NeutralizedTarget  = 0.90
	area4Day7DetectedTarget     = 0.95
	percentile50                = 50
	percentile95                = 95
	percentileDivisor           = 100.0
	noReleaseCleanRefPrefix     = "lab-throwaway/"
	noReleaseQuarantineRefPrefx = "quarantine/lab-throwaway/"
)

// EvalConfig configures an isolated lab evaluation run against a labeled corpus.
type EvalConfig struct {
	LabDir   string
	Manifest Manifest
	NowFn    func() time.Time
	Workers  int
	AreaMode string
}

// Evaluate scans all samples listed in cfg.Manifest under cfg.LabDir through the
// shared scanner.Pipeline using throwaway no-release stores, computes cohort
// detection/neutralization/false-positive rates and latency percentiles, and
// returns a LabReport.
func Evaluate(ctx context.Context, eng engine.ScannerEngine, cfg EvalConfig) (LabReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return LabReport{}, fmt.Errorf("evaluate lab: context cancelled: %w", err)
	}
	if eng == nil {
		return LabReport{}, errors.New("evaluate lab: scanner engine is nil")
	}
	areaMode, err := normalizeAreaMode(cfg.AreaMode)
	if err != nil {
		return LabReport{}, err
	}

	labDir := strings.TrimSpace(cfg.LabDir)
	if labDir == "" {
		return LabReport{}, errors.New("evaluate lab: lab_dir is required")
	}
	labInfo, err := os.Stat(labDir)
	if err != nil {
		return LabReport{}, fmt.Errorf("evaluate lab: stat lab_dir %q: %w", labDir, err)
	}
	if !labInfo.IsDir() {
		return LabReport{}, fmt.Errorf("evaluate lab: lab_dir %q is not a directory", labDir)
	}

	manifest, err := cloneAndValidateManifest(cfg.Manifest)
	if err != nil {
		return LabReport{}, fmt.Errorf("evaluate lab: %w", err)
	}

	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = scanner.DefaultWorkers
	}
	if workers > len(manifest.Samples) {
		workers = len(manifest.Samples)
	}

	evalTempDir, err := os.MkdirTemp("", evalTempPattern)
	if err != nil {
		return LabReport{}, fmt.Errorf("evaluate lab: create throwaway temp dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(evalTempDir)
	}()

	root, err := os.OpenRoot(labDir)
	if err != nil {
		return LabReport{}, fmt.Errorf("evaluate lab: open lab_dir root %q: %w", labDir, err)
	}
	defer func() {
		_ = root.Close()
	}()

	pipe := scanner.NewPipeline(eng, &labDiscardAudit{}, &labNoReleaseStore{}, scanner.Config{
		TempDir:  evalTempDir,
		AreaMode: areaMode,
		Workers:  1,
	})

	st := pipe.Status(ctx)
	if !st.Ready {
		return LabReport{}, fmt.Errorf("evaluate lab: scanner engine not ready (%s): %s", st.FreshnessLevel, st.Detail)
	}

	dualEngine := isDualEngine(st)
	if areaMode == scanner.AreaModeArea5CDR && !dualEngine {
		return LabReport{}, errors.New("evaluate lab: area5_cdr mode requires dual-engine readiness")
	}
	evalMode, parityMatrix := selectEvalModeAndParity(areaMode, dualEngine)

	results, err := evaluateSamples(ctx, root, pipe, manifest.Samples, workers)
	if err != nil {
		return LabReport{}, err
	}

	cohorts := buildCohortStats(results)
	latency := computeLatencyStats(results)
	targetsMet := meetsArea4Targets(cohorts)
	now := nowFn().UTC()

	return LabReport{
		ReportID:        "report-" + now.Format(reportIDTimeFormat),
		LabID:           manifest.LabID,
		GeneratedAt:     now.Format(time.RFC3339Nano),
		Mode:            evalMode,
		EngineVersion:   formatEngineVersion(eng.Name(), st.EngineVersion),
		SigVersion:      st.SigVersion,
		TotalSamples:    len(results),
		Cohorts:         cohorts,
		LatencyMS:       latency,
		ParityMatrix:    parityMatrix,
		Area4TargetsMet: targetsMet,
		Results:         results,
		Notes:           buildReportNotes(evalMode, targetsMet),
	}, nil
}

func cloneAndValidateManifest(src Manifest) (Manifest, error) {
	m := Manifest{
		ManifestVersion: src.ManifestVersion,
		LabID:           src.LabID,
		Samples:         slices.Clone(src.Samples),
	}
	if err := validateManifestHeader(&m); err != nil {
		return Manifest{}, err
	}
	seenIDs := make(map[string]struct{}, len(m.Samples))
	for i := range m.Samples {
		if err := validateAndNormalizeSample(i, &m.Samples[i], seenIDs); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}

func evaluateSamples(ctx context.Context, root *os.Root, pipe *scanner.Pipeline, samples []Sample, workers int) ([]SampleResult, error) {
	results := make([]SampleResult, len(samples))
	var next atomic.Int64
	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				if workerCtx.Err() != nil {
					return
				}
				idx := int(next.Add(1) - 1)
				if idx >= len(samples) {
					return
				}
				res, err := evaluateSingleSample(workerCtx, root, pipe, samples[idx])
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				results[idx] = res
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("evaluate lab: context cancelled: %w", err)
	}
	return results, nil
}

func evaluateSingleSample(ctx context.Context, root *os.Root, pipe *scanner.Pipeline, sample Sample) (SampleResult, error) {
	if err := ctx.Err(); err != nil {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): %w", sample.ID, sample.RelPath, err)
	}

	relOS := filepath.FromSlash(sample.RelPath)
	linfo, err := root.Lstat(relOS)
	if err != nil {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): lstat failed: %w", sample.ID, sample.RelPath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): symlinks are not permitted", sample.ID, sample.RelPath)
	}
	if !linfo.Mode().IsRegular() {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): non-regular file mode %s", sample.ID, sample.RelPath, linfo.Mode().Type())
	}
	if linfo.Size() == 0 {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): 0-byte sample file is not permitted", sample.ID, sample.RelPath)
	}
	if linfo.Size() > engine.DefaultStreamMax {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): size %d exceeds max %d", sample.ID, sample.RelPath, linfo.Size(), engine.DefaultStreamMax)
	}

	f, err := root.Open(relOS)
	if err != nil {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): open sample: %w", sample.ID, sample.RelPath, err)
	}
	defer func() {
		_ = f.Close()
	}()

	finfo, err := f.Stat()
	if err != nil {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): stat open file: %w", sample.ID, sample.RelPath, err)
	}
	if !finfo.Mode().IsRegular() || finfo.Size() == 0 || finfo.Size() > engine.DefaultStreamMax {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): invalid open file state (size=%d, mode=%s)", sample.ID, sample.RelPath, finfo.Size(), finfo.Mode().Type())
	}

	scanRes := pipe.ScanBytes(ctx, evalTenant, sample.RelPath, f)
	if scanRes.Verdict == model.VerdictError && scanRes.Reason == model.ReasonStaleSignatures {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): scanner signatures expired: %s", sample.ID, sample.RelPath, scanRes.Detail)
	}
	if sample.SHA256 != "" && scanRes.OriginalSHA256 != "" && !strings.EqualFold(sample.SHA256, scanRes.OriginalSHA256) {
		return SampleResult{}, fmt.Errorf("evaluate sample %q (%s): sha256 mismatch: got %s, want %s", sample.ID, sample.RelPath, scanRes.OriginalSHA256, sample.SHA256)
	}

	errDetail := ""
	if scanRes.Verdict == model.VerdictError {
		errDetail = scanRes.Detail
	}

	return SampleResult{
		SampleID:        sample.ID,
		RelPath:         sample.RelPath,
		Cohort:          sample.Cohort,
		ExpectedVerdict: sample.ExpectedVerdict,
		ActualVerdict:   scanRes.Verdict,
		Reason:          scanRes.Reason,
		ThreatRule:      scanRes.ThreatRule,
		OriginalSHA256:  scanRes.OriginalSHA256,
		DurationMS:      scanRes.DurationMS,
		ErrorDetail:     errDetail,
	}, nil
}

func buildCohortStats(results []SampleResult) []CohortStats {
	buckets := AllCohortBuckets()
	index := make(map[CohortBucket]*CohortStats, len(buckets))
	out := make([]CohortStats, len(buckets))
	for i, b := range buckets {
		out[i] = CohortStats{Cohort: b}
		index[b] = &out[i]
	}

	for _, r := range results {
		cs := index[r.Cohort]
		if cs == nil {
			continue
		}
		cs.Total++
		switch r.ActualVerdict {
		case model.VerdictClean:
			cs.Clean++
		case model.VerdictBlocked:
			cs.Blocked++
		case model.VerdictInfected:
			cs.Infected++
		case model.VerdictSuspect:
			cs.Suspect++
		default:
			cs.Errors++
		}
	}

	for i := range out {
		cs := &out[i]
		if cs.Total == 0 {
			continue
		}
		total := float64(cs.Total)
		neutralized := cs.Infected + cs.Blocked + cs.Suspect
		cs.DetectedRate = float64(cs.Infected) / total
		cs.NeutralizedRate = float64(neutralized) / total
		if cs.Cohort == CohortClean {
			cs.FalsePositiveRate = float64(neutralized) / total
		}
	}
	return out
}

func computeLatencyStats(results []SampleResult) LatencyStats {
	if len(results) == 0 {
		return LatencyStats{}
	}
	durations := make([]int64, len(results))
	var sum int64
	for i, r := range results {
		d := r.DurationMS
		if d < 0 {
			d = 0
		}
		durations[i] = d
		sum += d
	}
	slices.Sort(durations)

	return LatencyStats{
		MinMS:  durations[0],
		P50MS:  nearestRankPercentile(durations, percentile50),
		P95MS:  nearestRankPercentile(durations, percentile95),
		MaxMS:  durations[len(durations)-1],
		MeanMS: float64(sum) / float64(len(durations)),
	}
}

func nearestRankPercentile(sorted []int64, pct int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil((float64(pct)/percentileDivisor)*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

func meetsArea4Targets(cohorts []CohortStats) bool {
	var day0, day7, clean CohortStats
	for _, c := range cohorts {
		switch c.Cohort {
		case CohortDay0:
			day0 = c
		case CohortDay7:
			day7 = c
		case CohortClean:
			clean = c
		}
	}
	if day0.Total == 0 || day7.Total == 0 {
		return false
	}
	return day0.NeutralizedRate >= area4Day0NeutralizedTarget &&
		day7.DetectedRate >= area4Day7DetectedTarget &&
		clean.FalsePositiveRate == 0.0
}

func formatEngineVersion(name, ver string) string {
	n := strings.TrimSpace(name)
	v := strings.TrimSpace(ver)
	if n == "" {
		return v
	}
	if v == "" {
		return n
	}
	if strings.HasPrefix(strings.ToLower(v), strings.ToLower(n)) {
		return v
	}
	return n + " " + v
}

func isDualEngine(st engine.StatusInfo) bool {
	return len(st.SubStatuses) >= minDualEngineCount
}

func normalizeAreaMode(raw string) (string, error) {
	mode := strings.TrimSpace(raw)
	if mode == "" {
		return scanner.AreaModeArea1Refuse, nil
	}
	switch mode {
	case scanner.AreaModeArea1Refuse, scanner.AreaModeArea5CDR:
		return mode, nil
	default:
		return "", fmt.Errorf("evaluate lab: unsupported area_mode %q", raw)
	}
}

func selectEvalModeAndParity(areaMode string, dualEngine bool) (string, []FeatureParityItem) {
	if areaMode == scanner.AreaModeArea5CDR {
		return EvalModeArea5CDR, ParityMatrixForArea5()
	}
	if dualEngine {
		return EvalModeDualEngine, ParityMatrixForMode(true)
	}
	return EvalModeBaseline, ParityMatrixForMode(false)
}

func buildReportNotes(evalMode string, targetsMet bool) []string {
	notes := []string{
		"Evaluated via isolated throwaway stores; zero sample bytes retained in clean object storage.",
	}
	switch evalMode {
	case EvalModeArea5CDR:
		if targetsMet {
			notes = append(notes, "Area 5 CDR + dual-engine evaluation satisfies detection thresholds (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) on this corpus.")
		} else {
			notes = append(notes, "Area 5 CDR + dual-engine evaluation recorded; detection targets (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) are not yet met.")
		}
	case EvalModeDualEngine:
		if targetsMet {
			notes = append(notes, "Area 4 dual-engine evaluation satisfies detection thresholds (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) on this corpus.")
		} else {
			notes = append(notes, "Area 4 dual-engine evaluation recorded; detection targets (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) are not yet met.")
		}
	default:
		if targetsMet {
			notes = append(notes, "Area 3 baseline run satisfies Area 4 detection thresholds (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) on this corpus.")
		} else {
			notes = append(notes, "Area 3 single-engine baseline recorded; Area 4 dual-engine targets (>=90% Day-0 neutralized, >=95% Day-7 detected, 0% clean false positives) are not yet met.")
		}
	}
	return notes
}

// labNoReleaseStore discards all clean and quarantine objects during lab runs so
// evaluated samples never enter live object storage.
type labNoReleaseStore struct{}

var _ store.ObjectStore = (*labNoReleaseStore)(nil)

func (s *labNoReleaseStore) PutClean(_ context.Context, key string, _ []byte, _ store.CleanMeta) (string, error) {
	return noReleaseCleanRefPrefix + key, nil
}

func (s *labNoReleaseStore) PutQuarantine(_ context.Context, key string, _ []byte) (string, error) {
	return noReleaseQuarantineRefPrefx + key, nil
}

func (s *labNoReleaseStore) DeleteClean(_ context.Context, _ string) error {
	return nil
}

func (s *labNoReleaseStore) OpenClean(_ context.Context, _ string) (io.ReadCloser, store.CleanMeta, error) {
	return nil, store.CleanMeta{}, os.ErrNotExist
}

// labDiscardAudit satisfies store.AuditStore for isolated lab evaluation without
// touching live audit databases or JSONL files.
type labDiscardAudit struct{}

var _ store.AuditStore = (*labDiscardAudit)(nil)

func (a *labDiscardAudit) Record(_ context.Context, _ model.AuditRecord) error {
	return nil
}

func (a *labDiscardAudit) ListRecent(_ context.Context, _ int, _ string) ([]model.AuditRecord, error) {
	return []model.AuditRecord{}, nil
}

func (a *labDiscardAudit) Close() error {
	return nil
}
