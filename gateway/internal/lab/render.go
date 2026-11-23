package lab

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

const (
	svgPlotLeft          = 56
	svgPlotTop           = 24
	svgPlotBottom        = 196
	svgPlotHeight        = svgPlotBottom - svgPlotTop
	svgGroupWidth        = 128
	svgBarWidth          = 24
	svgBarGap            = 6
	svgMinVisibleBarPx   = 2
	percentMultiplier    = 100.0
	unitRateMax          = 1.0
	unitRateMin          = 0.0
	defaultParityTotal   = 16
	gridTickQuarter      = 25
	gridTickHalf         = 50
	gridTickThreeQuarter = 75
	gridTickFull         = 100
)

type htmlReportView struct {
	Report             LabReport
	ParityImplemented  int
	ParityTotal        int
	Day0NeutralizedPct string
	Day7DetectedPct    string
	CleanFPPct         string
	Area4BadgeClass    string
	Area4StatusLabel   string
	CohortRows         []cohortRowView
	ChartBars          []chartGroupView
	ChartGrid          []chartGridLine
	ParityRows         []parityRowView
	SampleRows         []sampleRowView
}

type cohortRowView struct {
	Cohort            string
	Total             int
	Clean             int
	Blocked           int
	Infected          int
	Suspect           int
	Errors            int
	DetectedPct       string
	NeutralizedPct    string
	FalsePositivePct  string
	FalsePositiveWarn bool
}

type chartGridLine struct {
	Y     int
	Label string
}

type chartGroupView struct {
	LabelX          int
	Cohort          string
	DetectedX       int
	DetectedY       int
	DetectedH       int
	DetectedPct     string
	NeutralizedX    int
	NeutralizedY    int
	NeutralizedH    int
	NeutralizedPct  string
	FalsePosX       int
	FalsePosY       int
	FalsePosH       int
	FalsePosPct     string
}

type parityRowView struct {
	FeatureID   string
	Name        string
	Area        string
	Status      string
	StatusClass string
	Detail      string
}

type sampleRowView struct {
	SampleID        string
	RelPath         string
	Cohort          string
	ExpectedVerdict string
	ActualVerdict   string
	Reason          string
	ThreatRule      string
	DurationMS      int64
	ErrorDetail     string
}

var reportTemplate = template.Must(template.New("lab-report").Parse(`<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Detection Lab Report - {{.Report.LabID}}</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-alt: #f1f5f9;
    --text: #0f172a;
    --muted: #475569;
    --border: #cbd5e1;
    --accent: #2563eb;
    --ok: #059669;
    --warn: #d97706;
    --danger: #dc2626;
    --planned: #64748b;
    --deferred: #7c3aed;
  }
  html[data-theme="dark"] {
    --bg: #0b1120;
    --surface: #111827;
    --surface-alt: #1e293b;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --border: #334155;
    --accent: #60a5fa;
    --ok: #34d399;
    --warn: #fbbf24;
    --danger: #f87171;
    --planned: #94a3b8;
    --deferred: #a78bfa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    padding: 20px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 20px;
  }
  h1 { margin: 0 0 6px 0; font-size: 1.45rem; }
  h2 { margin: 0 0 12px 0; font-size: 1.1rem; }
  .meta { color: var(--muted); font-size: 0.9rem; }
  .meta span { margin-right: 14px; display: inline-block; }
  .theme-btn {
    border: 1px solid var(--border);
    background: var(--surface-alt);
    color: var(--text);
    padding: 8px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.88rem;
    font-weight: 600;
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
  }
  .kpi-label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-value { font-size: 1.45rem; font-weight: 700; margin-top: 6px; }
  .section {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
    margin-bottom: 20px;
    overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td {
    text-align: left;
    padding: 9px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { background: var(--surface-alt); font-weight: 600; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid currentColor;
  }
  .badge-ok { color: var(--ok); }
  .badge-warn { color: var(--warn); }
  .badge-danger { color: var(--danger); }
  .badge-planned { color: var(--planned); }
  .badge-deferred { color: var(--deferred); }
  .legend { display: flex; flex-wrap: wrap; gap: 16px; font-size: 0.85rem; margin-bottom: 10px; color: var(--muted); }
  .legend-dot { display: inline-block; width: 11px; height: 11px; border-radius: 2px; margin-right: 6px; vertical-align: middle; }
  .chart-wrap { width: 100%; overflow-x: auto; }
  svg.cohort-chart { width: 100%; max-width: 720px; height: auto; display: block; }
  .notes { margin: 0; padding-left: 20px; color: var(--muted); }
  .notes li { margin-bottom: 6px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Detection Lab Evaluation Report</h1>
      <div class="meta">
        <span><strong>Report ID:</strong> <code>{{.Report.ReportID}}</code></span>
        <span><strong>Lab ID:</strong> <code>{{.Report.LabID}}</code></span>
        <span><strong>Generated:</strong> <code>{{.Report.GeneratedAt}}</code></span>
        <span><strong>Mode:</strong> <code>{{.Report.Mode}}</code></span>
        <span><strong>Engine:</strong> <code>{{.Report.EngineVersion}}</code></span>
        <span><strong>Signatures:</strong> <code>{{.Report.SigVersion}}</code></span>
      </div>
    </div>
    <button id="theme-toggle" class="theme-btn" type="button" aria-label="Toggle color theme">Dark Mode</button>
  </header>

  <section class="kpi-grid" aria-label="Key Performance Indicators">
    <div class="card">
      <div class="kpi-label">Total Samples</div>
      <div class="kpi-value">{{.Report.TotalSamples}}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Day-0 Neutralized</div>
      <div class="kpi-value">{{.Day0NeutralizedPct}}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Day-7 Detected</div>
      <div class="kpi-value">{{.Day7DetectedPct}}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Clean False Positives</div>
      <div class="kpi-value">{{.CleanFPPct}}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Parity Implemented</div>
      <div class="kpi-value">{{.ParityImplemented}} / {{.ParityTotal}}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Area 4 Targets</div>
      <div class="kpi-value"><span class="badge {{.Area4BadgeClass}}">{{.Area4StatusLabel}}</span></div>
    </div>
  </section>

  <section class="section">
    <h2>Cohort Rates Chart</h2>
    <div class="legend">
      <span><span class="legend-dot" style="background:#2563eb;"></span>Detected Rate (%)</span>
      <span><span class="legend-dot" style="background:#059669;"></span>Neutralized Rate (%)</span>
      <span><span class="legend-dot" style="background:#dc2626;"></span>False-Positive Rate (%)</span>
    </div>
    <div class="chart-wrap">
      <svg class="cohort-chart" viewBox="0 0 720 250" role="img" aria-label="Cohort Detection, Neutralization, and False-Positive Rates">
        {{range .ChartGrid}}
        <line x1="48" y1="{{.Y}}" x2="700" y2="{{.Y}}" stroke="#94a3b8" stroke-opacity="0.35" stroke-dasharray="3,3" />
        <text x="42" y="{{.Y}}" text-anchor="end" dominant-baseline="middle" font-size="11" fill="currentColor" opacity="0.7">{{.Label}}</text>
        {{end}}
        {{range .ChartBars}}
        <rect x="{{.DetectedX}}" y="{{.DetectedY}}" width="24" height="{{.DetectedH}}" rx="2" fill="#2563eb">
          <title>{{.Cohort}} detected: {{.DetectedPct}}</title>
        </rect>
        <rect x="{{.NeutralizedX}}" y="{{.NeutralizedY}}" width="24" height="{{.NeutralizedH}}" rx="2" fill="#059669">
          <title>{{.Cohort}} neutralized: {{.NeutralizedPct}}</title>
        </rect>
        <rect x="{{.FalsePosX}}" y="{{.FalsePosY}}" width="24" height="{{.FalsePosH}}" rx="2" fill="#dc2626">
          <title>{{.Cohort}} false positive: {{.FalsePosPct}}</title>
        </rect>
        <text x="{{.LabelX}}" y="216" text-anchor="middle" font-size="12" font-weight="600" fill="currentColor">{{.Cohort}}</text>
        {{end}}
      </svg>
    </div>
  </section>

  <section class="section">
    <h2>Cohort Detection &amp; False-Alarm Summary</h2>
    <table>
      <thead>
        <tr>
          <th>Cohort</th>
          <th class="num">Total</th>
          <th class="num">Clean</th>
          <th class="num">Blocked</th>
          <th class="num">Infected</th>
          <th class="num">Suspect</th>
          <th class="num">Errors</th>
          <th class="num">Detected Rate</th>
          <th class="num">Neutralized Rate</th>
          <th class="num">False-Positive Rate</th>
        </tr>
      </thead>
      <tbody>
        {{range .CohortRows}}
        <tr>
          <td><code>{{.Cohort}}</code></td>
          <td class="num">{{.Total}}</td>
          <td class="num">{{.Clean}}</td>
          <td class="num">{{.Blocked}}</td>
          <td class="num">{{.Infected}}</td>
          <td class="num">{{.Suspect}}</td>
          <td class="num">{{.Errors}}</td>
          <td class="num">{{.DetectedPct}}</td>
          <td class="num">{{.NeutralizedPct}}</td>
          <td class="num">{{if .FalsePositiveWarn}}<span class="badge badge-danger">{{.FalsePositivePct}}</span>{{else}}{{.FalsePositivePct}}{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>

  <section class="section">
    <h2>Latency Summary (ms)</h2>
    <table>
      <thead>
        <tr>
          <th class="num">Min (ms)</th>
          <th class="num">P50 (ms)</th>
          <th class="num">P95 (ms)</th>
          <th class="num">Max (ms)</th>
          <th class="num">Mean (ms)</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td class="num">{{.Report.LatencyMS.MinMS}}</td>
          <td class="num">{{.Report.LatencyMS.P50MS}}</td>
          <td class="num">{{.Report.LatencyMS.P95MS}}</td>
          <td class="num">{{.Report.LatencyMS.MaxMS}}</td>
          <td class="num">{{printf "%.2f" .Report.LatencyMS.MeanMS}}</td>
        </tr>
      </tbody>
    </table>
  </section>

  <section class="section">
    <h2>16-Feature Commercial Parity Matrix</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Capability</th>
          <th>Area</th>
          <th>Status</th>
          <th>Detail</th>
        </tr>
      </thead>
      <tbody>
        {{range .ParityRows}}
        <tr>
          <td><code>{{.FeatureID}}</code></td>
          <td>{{.Name}}</td>
          <td>{{.Area}}</td>
          <td><span class="badge {{.StatusClass}}">{{.Status}}</span></td>
          <td>{{.Detail}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>

  {{if .SampleRows}}
  <section class="section">
    <h2>Evaluated Samples ({{len .SampleRows}})</h2>
    <table>
      <thead>
        <tr>
          <th>Sample ID</th>
          <th>Path</th>
          <th>Cohort</th>
          <th>Expected</th>
          <th>Actual</th>
          <th>Reason</th>
          <th>Rule</th>
          <th class="num">Duration (ms)</th>
        </tr>
      </thead>
      <tbody>
        {{range .SampleRows}}
        <tr>
          <td><code>{{.SampleID}}</code></td>
          <td><code>{{.RelPath}}</code></td>
          <td><code>{{.Cohort}}</code></td>
          <td>{{.ExpectedVerdict}}</td>
          <td>{{.ActualVerdict}}</td>
          <td>{{.Reason}}</td>
          <td><code>{{.ThreatRule}}</code></td>
          <td class="num">{{.DurationMS}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>
  {{end}}

  {{if .Report.Notes}}
  <section class="section">
    <h2>Operational Notes</h2>
    <ul class="notes">
      {{range .Report.Notes}}
      <li>{{.}}</li>
      {{end}}
    </ul>
  </section>
  {{end}}
</div>
<script>
(function() {
  var btn = document.getElementById("theme-toggle");
  if (!btn) { return; }
  btn.addEventListener("click", function() {
    var root = document.documentElement;
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    btn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
  });
})();
</script>
</body>
</html>
`))

// RenderHTML renders a self-contained responsive HTML report with inline CSS,
// dark/light toggle, KPI summary cards, cohort table, inline SVG cohort chart,
// latency summary, and 16-feature parity table.
func RenderHTML(report LabReport) ([]byte, error) {
	view := buildHTMLReportView(report)
	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, view); err != nil {
		return nil, fmt.Errorf("render lab html: %w", err)
	}
	return buf.Bytes(), nil
}

func buildHTMLReportView(report LabReport) htmlReportView {
	matrix := report.ParityMatrix
	if len(matrix) == 0 {
		matrix = DefaultParityMatrix()
	}

	parityImplemented := 0
	parityRows := make([]parityRowView, 0, len(matrix))
	for _, item := range matrix {
		if item.Status == ParityImplemented {
			parityImplemented++
		}
		parityRows = append(parityRows, parityRowView{
			FeatureID:   item.FeatureID,
			Name:        item.Name,
			Area:        item.Area,
			Status:      string(item.Status),
			StatusClass: parityBadgeClass(item.Status),
			Detail:      item.Detail,
		})
	}

	cohorts := normalizeCohortOrder(report.Cohorts)
	cohortRows := make([]cohortRowView, 0, len(cohorts))
	chartBars := make([]chartGroupView, 0, len(cohorts))
	day0Neutralized := "0.0%"
	day7Detected := "0.0%"
	cleanFP := "0.0%"

	for i, c := range cohorts {
		detPct := formatRatePct(c.DetectedRate)
		neuPct := formatRatePct(c.NeutralizedRate)
		fpPct := formatRatePct(c.FalsePositiveRate)

		switch c.Cohort {
		case CohortDay0:
			day0Neutralized = neuPct
		case CohortDay7:
			day7Detected = detPct
		case CohortClean:
			cleanFP = fpPct
		}

		cohortRows = append(cohortRows, cohortRowView{
			Cohort:            string(c.Cohort),
			Total:             c.Total,
			Clean:             c.Clean,
			Blocked:           c.Blocked,
			Infected:          c.Infected,
			Suspect:           c.Suspect,
			Errors:            c.Errors,
			DetectedPct:       detPct,
			NeutralizedPct:    neuPct,
			FalsePositivePct:  fpPct,
			FalsePositiveWarn: c.Cohort == CohortClean && c.FalsePositiveRate > 0.0,
		})

		baseX := svgPlotLeft + i*svgGroupWidth
		detX := baseX + svgBarGap
		neuX := detX + svgBarWidth + svgBarGap
		fpX := neuX + svgBarWidth + svgBarGap
		detH, detY := rateBarGeometry(c.DetectedRate)
		neuH, neuY := rateBarGeometry(c.NeutralizedRate)
		fpH, fpY := rateBarGeometry(c.FalsePositiveRate)

		chartBars = append(chartBars, chartGroupView{
			LabelX:         neuX + svgBarWidth/2,
			Cohort:         string(c.Cohort),
			DetectedX:      detX,
			DetectedY:      detY,
			DetectedH:      detH,
			DetectedPct:    detPct,
			NeutralizedX:   neuX,
			NeutralizedY:   neuY,
			NeutralizedH:   neuH,
			NeutralizedPct: neuPct,
			FalsePosX:      fpX,
			FalsePosY:      fpY,
			FalsePosH:      fpH,
			FalsePosPct:    fpPct,
		})
	}

	sampleRows := make([]sampleRowView, 0, len(report.Results))
	for _, r := range report.Results {
		sampleRows = append(sampleRows, sampleRowView{
			SampleID:        r.SampleID,
			RelPath:         r.RelPath,
			Cohort:          string(r.Cohort),
			ExpectedVerdict: string(r.ExpectedVerdict),
			ActualVerdict:   string(r.ActualVerdict),
			Reason:          string(r.Reason),
			ThreatRule:      r.ThreatRule,
			DurationMS:      r.DurationMS,
			ErrorDetail:     r.ErrorDetail,
		})
	}

	badgeClass := "badge-warn"
	statusLabel := "Baseline Only"
	if report.Area4TargetsMet {
		badgeClass = "badge-ok"
		statusLabel = "Targets Met"
	}

	parityTotal := len(matrix)
	if parityTotal == 0 {
		parityTotal = defaultParityTotal
	}

	return htmlReportView{
		Report:             report,
		ParityImplemented:  parityImplemented,
		ParityTotal:        parityTotal,
		Day0NeutralizedPct: day0Neutralized,
		Day7DetectedPct:    day7Detected,
		CleanFPPct:         cleanFP,
		Area4BadgeClass:    badgeClass,
		Area4StatusLabel:   statusLabel,
		CohortRows:         cohortRows,
		ChartBars:          chartBars,
		ChartGrid:          buildChartGridLines(),
		ParityRows:         parityRows,
		SampleRows:         sampleRows,
	}
}

func normalizeCohortOrder(in []CohortStats) []CohortStats {
	byBucket := make(map[CohortBucket]CohortStats, len(in))
	for _, c := range in {
		byBucket[c.Cohort] = c
	}
	buckets := AllCohortBuckets()
	out := make([]CohortStats, len(buckets))
	for i, b := range buckets {
		if existing, ok := byBucket[b]; ok {
			out[i] = existing
		} else {
			out[i] = CohortStats{Cohort: b}
		}
	}
	return out
}

func rateBarGeometry(rate float64) (height int, y int) {
	clamped := rate
	if clamped < unitRateMin {
		clamped = unitRateMin
	}
	if clamped > unitRateMax {
		clamped = unitRateMax
	}
	h := int(clamped * float64(svgPlotHeight))
	if h < svgMinVisibleBarPx {
		h = svgMinVisibleBarPx
	}
	return h, svgPlotBottom - h
}

func buildChartGridLines() []chartGridLine {
	ticks := []int{0, gridTickQuarter, gridTickHalf, gridTickThreeQuarter, gridTickFull}
	lines := make([]chartGridLine, 0, len(ticks))
	for _, pct := range ticks {
		y := svgPlotBottom - (pct*svgPlotHeight)/gridTickFull
		lines = append(lines, chartGridLine{
			Y:     y,
			Label: fmt.Sprintf("%d%%", pct),
		})
	}
	return lines
}

func formatRatePct(rate float64) string {
	clamped := rate
	if clamped < unitRateMin {
		clamped = unitRateMin
	}
	if clamped > unitRateMax {
		clamped = unitRateMax
	}
	return fmt.Sprintf("%.1f%%", clamped*percentMultiplier)
}

func parityBadgeClass(status ParityStatus) string {
	switch status {
	case ParityImplemented:
		return "badge-ok"
	case ParityPartial:
		return "badge-warn"
	case ParityPlanned:
		return "badge-planned"
	case ParityDeferred:
		return "badge-deferred"
	default:
		if strings.TrimSpace(string(status)) == "" {
			return "badge-planned"
		}
		return "badge-planned"
	}
}
