package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"gateway/internal/model"
)

const (
	// MultiEngineName identifies the combined multi-engine scanner adapter.
	MultiEngineName = "multi"

	ruleMultiStreamCap = "MULTI.StreamSizeLimitExceeded"

	inMemFanoutCap  int64 = 4 << 20
	fanoutChunkSize       = 64 * 1024

	verdictRankClean    = 1
	verdictRankSuspect  = 2
	verdictRankError    = 3
	verdictRankBlocked  = 4
	verdictRankInfected = 5

	freshnessRankOK          = 1
	freshnessRankWarn        = 2
	freshnessRankCritical    = 3
	freshnessRankUnreachable = 4
	freshnessRankExpired     = 5
)

var (
	verdictPrecedence = map[model.Verdict]int{
		model.VerdictClean:    verdictRankClean,
		model.VerdictSuspect:  verdictRankSuspect,
		model.VerdictError:    verdictRankError,
		model.VerdictBlocked:  verdictRankBlocked,
		model.VerdictInfected: verdictRankInfected,
	}

	freshnessPrecedence = map[string]int{
		FreshnessOK:          freshnessRankOK,
		FreshnessWarn:        freshnessRankWarn,
		FreshnessCritical:    freshnessRankCritical,
		FreshnessUnreachable: freshnessRankUnreachable,
		FreshnessExpired:     freshnessRankExpired,
	}
)

// MultiEngine fans out scans and readiness checks concurrently across configured
// ScannerEngine instances and combines verdicts and readiness fail-closed.
type MultiEngine struct {
	engines []ScannerEngine
}

var _ ScannerEngine = (*MultiEngine)(nil)

// NewMultiEngine validates engines and constructs a concurrent MultiEngine adapter.
func NewMultiEngine(engines ...ScannerEngine) (*MultiEngine, error) {
	if len(engines) == 0 {
		return nil, errors.New("multi engine: at least one scanner engine is required")
	}
	copied := make([]ScannerEngine, 0, len(engines))
	for i, eng := range engines {
		if isNilScannerEngine(eng) {
			return nil, fmt.Errorf("multi engine: engine at index %d must not be nil", i)
		}
		copied = append(copied, eng)
	}
	return &MultiEngine{engines: copied}, nil
}

// Name returns the underlying engine name for a single-engine wrapper or MultiEngineName.
func (m *MultiEngine) Name() string {
	if m == nil || len(m.engines) == 0 {
		return MultiEngineName
	}
	if len(m.engines) == 1 {
		return firstNonEmpty(m.engines[0].Name(), MultiEngineName)
	}
	return MultiEngineName
}

// Status queries all configured engines concurrently, requiring every engine to be
// ready and non-expired (<= FreshnessExpiryAge) and selecting the worst FreshnessLevel.
func (m *MultiEngine) Status(ctx context.Context) StatusInfo {
	if m == nil || len(m.engines) == 0 {
		return StatusInfo{
			Engine:         MultiEngineName,
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         "multi engine has no configured engines",
		}
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return StatusInfo{
			Engine:         m.Name(),
			Ready:          false,
			FreshnessLevel: FreshnessUnreachable,
			Detail:         fmt.Sprintf("multi engine status context cancelled: %v", err),
		}
	}

	statuses := make([]StatusInfo, len(m.engines))
	var wg sync.WaitGroup
	wg.Add(len(m.engines))
	for i, eng := range m.engines {
		go func(idx int, e ScannerEngine) {
			defer wg.Done()
			st := e.Status(ctx)
			if strings.TrimSpace(st.Engine) == "" {
				st.Engine = e.Name()
			}
			statuses[idx] = normalizeChildStatus(st)
		}(i, eng)
	}
	wg.Wait()

	return combineStatuses(m.Name(), statuses)
}

// ScanStream replicates r safely across all configured engines concurrently and
// combines the resulting reports using fail-closed precedence.
func (m *MultiEngine) ScanStream(ctx context.Context, r io.Reader, size int64) EngineReport {
	if m == nil || len(m.engines) == 0 {
		return EngineReport{
			Engine:  MultiEngineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "multi engine has no configured engines",
		}
	}
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return EngineReport{
			Engine:  m.Name(),
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  fmt.Sprintf("multi engine scan context cancelled: %v", err),
		}
	}
	if r == nil {
		return EngineReport{
			Engine:  m.Name(),
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "multi engine scan failed: nil reader",
		}
	}
	if size > DefaultStreamMax {
		return EngineReport{
			Engine:     m.Name(),
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: ruleMultiStreamCap,
			Detail:     fmt.Sprintf("declared size %d exceeds stream max %d", size, DefaultStreamMax),
		}
	}

	if len(m.engines) == 1 {
		rep := m.engines[0].ScanStream(ctx, r, size)
		if strings.TrimSpace(rep.Engine) == "" {
			rep.Engine = m.engines[0].Name()
		}
		return rep
	}

	openReader, actualSize, cleanup, oversize, err := prepareFanoutReader(r)
	if oversize {
		return EngineReport{
			Engine:     m.Name(),
			Verdict:    model.VerdictBlocked,
			Reason:     model.ReasonOversize,
			ThreatRule: ruleMultiStreamCap,
			Detail:     fmt.Sprintf("stream exceeded configured max %d bytes", DefaultStreamMax),
		}
	}
	if err != nil {
		return EngineReport{
			Engine:  m.Name(),
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  fmt.Sprintf("multi engine failed buffering stream: %v", err),
		}
	}
	defer cleanup()

	reports := make([]EngineReport, len(m.engines))
	var wg sync.WaitGroup
	wg.Add(len(m.engines))
	for i, eng := range m.engines {
		childReader := openReader()
		go func(idx int, e ScannerEngine, sr io.Reader) {
			defer wg.Done()
			rep := e.ScanStream(ctx, sr, actualSize)
			if strings.TrimSpace(rep.Engine) == "" {
				rep.Engine = e.Name()
			}
			reports[idx] = rep
		}(i, eng, childReader)
	}
	wg.Wait()

	return CombineReports(reports)
}

// CombineReports merges per-engine reports in deterministic order using fail-closed
// precedence: INFECTED > BLOCKED > ERROR > SUSPECT > CLEAN.
func CombineReports(reports []EngineReport) EngineReport {
	if len(reports) == 0 {
		return EngineReport{
			Engine:  MultiEngineName,
			Verdict: model.VerdictError,
			Reason:  model.ReasonScannerError,
			Detail:  "no engine reports to combine",
		}
	}

	subReports := make([]EngineReport, len(reports))
	winnerIdx := 0
	winnerRank := -1

	engVersions := make([]engineFieldItem, 0, len(reports))
	sigVersions := make([]engineFieldItem, 0, len(reports))
	sigTimes := make([]time.Time, 0, len(reports))
	detailParts := make([]string, 0, len(reports))

	for i, raw := range reports {
		rep := normalizeChildReport(raw)
		if len(raw.SubReports) > 0 {
			rep.SubReports = append([]EngineReport(nil), raw.SubReports...)
		}
		subReports[i] = rep

		rank := rankForVerdict(rep.Verdict)
		if rank > winnerRank {
			winnerRank = rank
			winnerIdx = i
		}

		engLabel := firstNonEmpty(rep.Engine, fmt.Sprintf("engine-%d", i+1))
		engVersions = append(engVersions, engineFieldItem{engine: engLabel, value: rep.EngineVersion})
		sigVersions = append(sigVersions, engineFieldItem{engine: engLabel, value: rep.SigVersion})
		sigTimes = append(sigTimes, rep.SigTimestamp)

		msg := firstNonEmpty(rep.Detail, rep.ThreatRule, string(rep.Verdict))
		detailParts = append(detailParts, fmt.Sprintf("%s=%s(%s)", engLabel, rep.Verdict, msg))
	}

	winner := subReports[winnerIdx]
	threatRule := winner.ThreatRule
	if threatRule == "" && winner.Verdict != model.VerdictClean {
		for _, sr := range subReports {
			if sr.Verdict == winner.Verdict && sr.ThreatRule != "" {
				threatRule = sr.ThreatRule
				break
			}
		}
	}

	combinedEngine := MultiEngineName
	detail := strings.Join(detailParts, "; ")
	if len(subReports) == 1 {
		combinedEngine = firstNonEmpty(winner.Engine, MultiEngineName)
		detail = firstNonEmpty(winner.Detail, winner.ThreatRule, detail)
	}

	return EngineReport{
		Engine:        combinedEngine,
		EngineVersion: joinEngineField(engVersions),
		SigVersion:    joinEngineField(sigVersions),
		SigTimestamp:  oldestNonZeroTime(sigTimes),
		Verdict:       winner.Verdict,
		Reason:        winner.Reason,
		ThreatRule:    threatRule,
		Detail:        detail,
		SubReports:    subReports,
	}
}

func combineStatuses(engineName string, statuses []StatusInfo) StatusInfo {
	subStatuses := make([]StatusInfo, len(statuses))
	copy(subStatuses, statuses)

	allReady := true
	worstLevel := FreshnessOK
	worstRank := freshnessRankOK
	var maxAge time.Duration

	engVersions := make([]engineFieldItem, 0, len(statuses))
	sigVersions := make([]engineFieldItem, 0, len(statuses))
	sigTimes := make([]time.Time, 0, len(statuses))
	detailParts := make([]string, 0, len(statuses))

	for i, st := range statuses {
		if !st.Ready {
			allReady = false
		}
		if st.SigAge > maxAge {
			maxAge = st.SigAge
		}
		if r := rankForFreshness(st.FreshnessLevel); r > worstRank {
			worstRank = r
			worstLevel = st.FreshnessLevel
		}

		engLabel := firstNonEmpty(st.Engine, fmt.Sprintf("engine-%d", i+1))
		engVersions = append(engVersions, engineFieldItem{engine: engLabel, value: st.EngineVersion})
		sigVersions = append(sigVersions, engineFieldItem{engine: engLabel, value: st.SigVersion})
		sigTimes = append(sigTimes, st.SigTimestamp)

		state := "not_ready"
		if st.Ready {
			state = "ready"
		}
		msg := firstNonEmpty(st.Detail, st.FreshnessLevel)
		detailParts = append(detailParts, fmt.Sprintf("%s=%s(%s): %s", engLabel, state, st.FreshnessLevel, msg))
	}

	detail := strings.Join(detailParts, "; ")
	if len(statuses) == 1 {
		detail = firstNonEmpty(statuses[0].Detail, detail)
	}

	return StatusInfo{
		Engine:         engineName,
		Ready:          allReady,
		EngineVersion:  joinEngineField(engVersions),
		SigVersion:     joinEngineField(sigVersions),
		SigTimestamp:   oldestNonZeroTime(sigTimes),
		SigAge:         maxAge,
		FreshnessLevel: worstLevel,
		Detail:         detail,
		SubStatuses:    subStatuses,
	}
}

func normalizeChildStatus(st StatusInfo) StatusInfo {
	if st.FreshnessLevel == FreshnessExpired || st.SigAge > FreshnessExpiryAge {
		st.Ready = false
		st.FreshnessLevel = FreshnessExpired
		return st
	}
	if _, known := freshnessPrecedence[st.FreshnessLevel]; !known && st.FreshnessLevel != "" {
		st.Ready = false
		st.FreshnessLevel = FreshnessUnreachable
		return st
	}
	if !st.Ready {
		if st.FreshnessLevel == "" || st.FreshnessLevel == FreshnessOK {
			st.FreshnessLevel = FreshnessUnreachable
		}
		return st
	}
	if st.FreshnessLevel == "" {
		st.FreshnessLevel = FreshnessOK
	}
	if st.FreshnessLevel == FreshnessUnreachable {
		st.Ready = false
	}
	return st
}

func normalizeChildReport(rep EngineReport) EngineReport {
	if !rep.Verdict.IsValid() {
		rep.Verdict = model.VerdictError
		rep.Reason = model.ReasonScannerError
		return rep
	}
	if rep.Verdict == model.VerdictClean {
		rep.Reason = model.ReasonNone
		return rep
	}
	if !rep.Reason.IsValid() || rep.Reason == model.ReasonNone {
		rep.Reason = normalizeSidecarReason(rep.Verdict, rep.Reason)
	}
	return rep
}

func rankForVerdict(v model.Verdict) int {
	if rank, ok := verdictPrecedence[v]; ok {
		return rank
	}
	return verdictRankError
}

func rankForFreshness(level string) int {
	if rank, ok := freshnessPrecedence[level]; ok {
		return rank
	}
	return freshnessRankUnreachable
}

type engineFieldItem struct {
	engine string
	value  string
}

func joinEngineField(items []engineFieldItem) string {
	if len(items) == 1 {
		return strings.TrimSpace(items[0].value)
	}
	seen := make(map[string]struct{}, len(items))
	parts := make([]string, 0, len(items))
	for _, item := range items {
		val := strings.TrimSpace(item.value)
		if val == "" {
			continue
		}
		entry := val
		if eng := strings.TrimSpace(item.engine); eng != "" {
			entry = eng + ":" + val
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		parts = append(parts, entry)
	}
	return strings.Join(parts, ", ")
}

func oldestNonZeroTime(times []time.Time) time.Time {
	var oldest time.Time
	for _, ts := range times {
		if ts.IsZero() {
			continue
		}
		if oldest.IsZero() || ts.Before(oldest) {
			oldest = ts
		}
	}
	return oldest
}

// prepareFanoutReader gives each concurrent engine its own independent io.Reader over
// identical bytes without allocating large buffers for seekable files or exceeding DefaultStreamMax.
func prepareFanoutReader(r io.Reader) (openFn func() io.Reader, size int64, cleanup func(), oversize bool, err error) {
	if ra, ok := r.(io.ReaderAt); ok {
		if sk, hasSeek := r.(io.Seeker); hasSeek {
			if curOff, seekErr := sk.Seek(0, io.SeekCurrent); seekErr == nil {
				if endOff, endErr := sk.Seek(0, io.SeekEnd); endErr == nil && endOff >= curOff {
					actualSize := endOff - curOff
					if actualSize > DefaultStreamMax {
						return nil, 0, nil, true, nil
					}
					return func() io.Reader {
						return io.NewSectionReader(ra, curOff, actualSize)
					}, actualSize, func() {}, false, nil
				}
			}
		}
	}

	var buf bytes.Buffer
	var tmp *os.File
	cleanTmp := func() {
		if tmp != nil {
			name := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(name)
			tmp = nil
		}
	}

	chunk := make([]byte, fanoutChunkSize)
	var total int64
	for {
		n, readErr := r.Read(chunk)
		if n > 0 {
			total += int64(n)
			if total > DefaultStreamMax {
				cleanTmp()
				return nil, 0, nil, true, nil
			}
			if tmp == nil && total > inMemFanoutCap {
				created, tmpErr := os.CreateTemp("", "scangate-multi-*")
				if tmpErr != nil {
					return nil, 0, nil, false, fmt.Errorf("create fanout temp file: %w", tmpErr)
				}
				tmp = created
				if buf.Len() > 0 {
					if _, werr := tmp.Write(buf.Bytes()); werr != nil {
						cleanTmp()
						return nil, 0, nil, false, fmt.Errorf("spill buffer to fanout temp file: %w", werr)
					}
					buf.Reset()
				}
			}
			if tmp != nil {
				if _, werr := tmp.Write(chunk[:n]); werr != nil {
					cleanTmp()
					return nil, 0, nil, false, fmt.Errorf("write fanout temp file: %w", werr)
				}
			} else {
				_, _ = buf.Write(chunk[:n])
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			cleanTmp()
			return nil, 0, nil, false, readErr
		}
	}

	if tmp != nil {
		spillFile := tmp
		spillSize := total
		return func() io.Reader {
			return io.NewSectionReader(spillFile, 0, spillSize)
		}, spillSize, cleanTmp, false, nil
	}

	data := append([]byte(nil), buf.Bytes()...)
	return func() io.Reader {
		return bytes.NewReader(data)
	}, int64(len(data)), func() {}, false, nil
}

func isNilScannerEngine(eng ScannerEngine) bool {
	if eng == nil {
		return true
	}
	v := reflect.ValueOf(eng)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
