# Lab Evaluation Manifest & Quarterly Report Schema Specification

Status: Canonical schema specification for `gateway/`.  
Last updated: 2026-11-17.

This document defines the canonical JSON schemas for isolated detection lab manifests (`Manifest`) and quarterly benchmark reports (`LabReport`) implemented in `gateway/internal/lab/model.go`. Both schemas are cloud-agnostic and standalone across on-premises hosts, isolated accounts, and local test environments.

## 1. Isolation, Safety & Boundary Rules

- **No customer or live data:** Lab manifests and sample corpora must contain only synthetic benign fixtures, public benign documents, or isolated benchmark samples. Customer documents and live secrets are never placed in lab storage.
- **Isolated execution boundary:** Live malware corpora are evaluated exclusively inside a dedicated isolated lab host or offline environment with no outbound network access and no shared storage with live gateways.
- **Cloud-agnostic contract:** Manifests and reports carry zero cloud-provider identifiers, vendor SDK bindings, or deployment-specific branding.
- **Strict relative-path confinement:** Sample paths (`rel_path`) are relative POSIX paths confined beneath the operator-supplied lab root directory (`LabDir`).

## 2. Evaluation Manifest Schema (`manifest.json`)

A lab evaluation run consumes one UTF-8 JSON manifest describing the cohort samples to evaluate.

```json
{
  "manifest_version": "1.0",
  "lab_id": "lab-2026-q4-baseline",
  "samples": [
    {
      "id": "day0-pdf-001",
      "rel_path": "day0/sample-001.pdf",
      "cohort": "day0",
      "expected_verdict": "INFECTED",
      "expected_family": "Example.PDF.Trojan",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    {
      "id": "clean-docx-001",
      "rel_path": "clean/report-001.docx",
      "cohort": "clean",
      "expected_verdict": "CLEAN"
    }
  ]
}
```

### Top-level manifest fields

| Field | Go Type | Required | Description |
|---|---|---|---|
| `manifest_version` | `string` | Yes | Schema version string (currently `"1.0"`). Must be non-empty. |
| `lab_id` | `string` | Yes | Unique lab corpus or run identifier. Must be non-empty. |
| `samples` | `[]Sample` | Yes | Non-empty list of evaluation sample entries. |

### `Sample` object fields

| Field | Go Type | Required | Validation & Semantics |
|---|---|---|---|
| `id` | `string` | Yes | Unique non-empty sample identifier within the manifest (no duplicate `id` values). |
| `rel_path` | `string` | Yes | Relative POSIX path under `LabDir`. Fail-closed rejection on empty/whitespace, absolute paths, `..` or `.` segments, empty path segments (`//`), backslashes (`\`), NUL bytes, control characters, or URL-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`, `%25`). |
| `cohort` | `CohortBucket` | Yes | Closed enum: `day0`, `day1`, `day7`, `day30`, or `clean`. |
| `expected_verdict` | `model.Verdict` | Yes | Canonical verdict from `gateway/internal/model/types.go`: `CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT`, or `ERROR`. |
| `expected_family` | `string` | No | Optional expected malware family or structural rule category label. |
| `sha256` | `string` | No | Optional expected lowercase 64-character hexadecimal SHA-256 digest. If present, must be exactly 64 valid hex digits (normalized to lowercase). |

## 3. Cohort Buckets & Metric Definitions

### Closed `CohortBucket` enum

| Constant | JSON Value | Meaning |
|---|---|---|
| `CohortDay0` | `"day0"` | Samples first observed on Day 0 (zero-day / fresh threat cohort). |
| `CohortDay1` | `"day1"` | Samples aged 1 day from first observation. |
| `CohortDay7` | `"day7"` | Samples aged 7 days from first observation. |
| `CohortDay30` | `"day30"` | Samples aged 30 days from first observation. |
| `CohortClean` | `"clean"` | Verified benign document corpus used to measure false alarms. |

### Detection vs. neutralization vs. false-positive rates

All rate fields in `CohortStats` are normalized `float64` values in `[0.0, 1.0]` (`0.0` when `total == 0`):

- **`detected_rate`**: `infected / total` - measures signature or engine malware detection (`INFECTED` verdicts only).
- **`neutralized_rate`**: `(infected + blocked + suspect) / total` - measures total fail-closed threat neutralization across `INFECTED`, `BLOCKED` (policy/structural blocks), and `SUSPECT` dispositions.
- **`false_positive_rate`**: `(blocked + infected + suspect) / total` on the `clean` cohort (0.0 for threat cohorts or when `total == 0`) - measures false alarms where benign documents fail to receive `CLEAN`.

### Area 3 baseline vs. Area 4 dual-engine vs. Area 5 CDR/sandbox & target semantics

- **Area 3 (`EvalModeBaseline` = `"area3_single_engine_baseline"`):** Selected automatically when `EvalConfig.AreaMode` is `"area1_refuse"` (or empty) and `StatusInfo.SubStatuses` has fewer than 2 engines. Records the unmodified single-engine + gateway structural-gate baseline (`DefaultParityMatrix` / `ParityMatrixForMode(false)`: `11/16` implemented) across `day0`, `day1`, `day7`, `day30`, and `clean` without failing when Area 4 dual-engine targets are not yet met (`area4_targets_met: false`).
- **Area 4 (`EvalModeDualEngine` = `"area4_dual_engine"`):** Selected automatically when `EvalConfig.AreaMode` is `"area1_refuse"` (or empty) and `StatusInfo.SubStatuses` reports `>= 2` engines (`MultiEngine` combining primary `clamd` and the self-hosted Engine 2 sidecar). Emits `ParityMatrixForMode(true)` (`13/16` implemented, promoting `F-10` and `F-11` to `implemented`, `81.25%` commercial feature parity).
- **Area 5 (`EvalModeArea5CDR` = `"area5_cdr_sandbox"`):** Selected when `EvalConfig.AreaMode == "area5_cdr"` (`scangate lab-eval --area-mode area5_cdr`). Fails closed if dual-engine readiness is not active (`evaluate lab: area5_cdr mode requires dual-engine readiness`). Emits `ParityMatrixForArea5()` (`15/16` implemented = `93.75%` commercial parity, promoting `F-12` pure-Go PDF/DOCX CDR + JPEG/PNG re-encoding and `F-13` asynchronous background sandbox detonation for `SUSPECT` files to `implemented`, while keeping `F-16` `deferred`).
- **Area 4/5 detection targets:** `area4_targets_met` is `true` only when `day0.neutralized_rate >= 0.90`, `day7.detected_rate >= 0.95`, and `clean.false_positive_rate == 0.0` (with non-empty `day0` and `day7` cohorts).

## 4. Quarterly Lab Report Schema (`LabReport`)

```json
{
  "report_id": "report-20261117T070000Z",
  "lab_id": "lab-2026-q4-baseline",
  "generated_at": "2026-11-17T07:00:00Z",
  "mode": "area3_single_engine_baseline",
  "engine_version": "clamd 1.5.4",
  "sig_version": "main:62,daily:27450,bytecode:335",
  "total_samples": 2,
  "cohorts": [
    {
      "cohort": "day0",
      "total": 1,
      "clean": 0,
      "blocked": 0,
      "infected": 1,
      "suspect": 0,
      "errors": 0,
      "detected_rate": 1.0,
      "neutralized_rate": 1.0,
      "false_positive_rate": 0.0
    },
    {
      "cohort": "clean",
      "total": 1,
      "clean": 1,
      "blocked": 0,
      "infected": 0,
      "suspect": 0,
      "errors": 0,
      "detected_rate": 0.0,
      "neutralized_rate": 0.0,
      "false_positive_rate": 0.0
    }
  ],
  "latency_ms": {
    "min_ms": 4,
    "p50_ms": 8,
    "p95_ms": 12,
    "max_ms": 12,
    "mean_ms": 8.0
  },
  "parity_matrix": [
    {
      "feature_id": "F-01",
      "name": "Detects known malware",
      "area": "Area 1",
      "status": "implemented",
      "detail": "Primary signature scanning over clamd Unix socket"
    }
  ],
  "area4_targets_met": false,
  "notes": [
    "Area 3 single-engine baseline recorded prior to Area 4 second commercial engine integration."
  ]
}
```

### `LabReport` top-level fields

| Field | Go Type | Description |
|---|---|---|
| `report_id` | `string` | Unique identifier for this benchmark report run. |
| `lab_id` | `string` | Copied from `Manifest.LabID`. |
| `generated_at` | `string` | UTC `RFC3339Nano` timestamp when the evaluation completed. |
| `mode` | `string` | Evaluation mode label: `"area3_single_engine_baseline"` (`EvalModeBaseline`), `"area4_dual_engine"` (`EvalModeDualEngine`), or `"area5_cdr_sandbox"` (`EvalModeArea5CDR`). |
| `engine_version` | `string` | Active scanner engine identity and version string. |
| `sig_version` | `string` | Active signature database versions at evaluation time. |
| `total_samples` | `int` | Total number of samples evaluated across all cohorts. |
| `cohorts` | `[]CohortStats` | Ordered cohort metrics (`day0`, `day1`, `day7`, `day30`, `clean`). |
| `latency_ms` | `LatencyStats` | End-to-end per-sample scan duration summary in milliseconds. |
| `parity_matrix` | `[]FeatureParityItem` | Canonical 16-feature commercial parity baseline checklist. |
| `area4_targets_met` | `bool` | Whether Area 4 targets (`>= 0.90` Day-0 neutralized, `>= 0.95` Day-7 detected, `0.0` clean FP) are satisfied. |
| `results` | `[]SampleResult` | Optional per-sample evaluation outcomes (`omitempty`). |
| `notes` | `[]string` | Optional human-readable operational or baseline notes (`omitempty`). |

### `CohortStats` fields

| Field | Go Type | Description |
|---|---|---|
| `cohort` | `CohortBucket` | Cohort bucket (`day0`, `day1`, `day7`, `day30`, `clean`). |
| `total` | `int` | Total evaluated samples in this cohort. |
| `clean` | `int` | Count receiving `CLEAN`. |
| `blocked` | `int` | Count receiving `BLOCKED`. |
| `infected` | `int` | Count receiving `INFECTED`. |
| `suspect` | `int` | Count receiving `SUSPECT`. |
| `errors` | `int` | Count receiving `ERROR`. |
| `detected_rate` | `float64` | `infected / total` (`0.0` if `total == 0`). |
| `neutralized_rate` | `float64` | `(infected + blocked + suspect) / total` (`0.0` if `total == 0`). |
| `false_positive_rate` | `float64` | `(blocked + infected + suspect) / total` for `clean` cohort (`0.0` otherwise). |

### `LatencyStats` fields

| Field | Go Type | Description |
|---|---|---|
| `min_ms` | `int64` | Minimum sample scan duration in milliseconds. |
| `p50_ms` | `int64` | 50th percentile (median) sample scan duration in milliseconds. |
| `p95_ms` | `int64` | 95th percentile sample scan duration in milliseconds. |
| `max_ms` | `int64` | Maximum sample scan duration in milliseconds. |
| `mean_ms` | `float64` | Arithmetic mean sample scan duration in milliseconds. |

### `FeatureParityItem` fields & 16-feature baseline

| Field | Go Type | Description |
|---|---|---|
| `feature_id` | `string` | Canonical identifier `F-01` through `F-16`. |
| `name` | `string` | Commercial parity capability name. |
| `area` | `string` | Delivering milestone area (`Area 1`..`Area 5` or `Out of scope (v1)`). |
| `status` | `ParityStatus` | Closed status enum: `implemented`, `partial`, `planned`, `deferred`. |
| `detail` | `string` | Concise implementation or deferral basis. |

The canonical 16-feature baseline (`DefaultParityMatrix` / `ParityMatrixForMode(false)`) enumerates `11/16` implemented features for Area 3, `ParityMatrixForMode(true)` (`mode == "area4_dual_engine"`) promotes `F-10` and `F-11` to `implemented` (`13/16` implemented, `81.25%`), and `ParityMatrixForArea5()` (`mode == "area5_cdr_sandbox"`) additionally promotes `F-12` and `F-13` to `implemented` (`15/16` implemented, `93.75%`):
- `F-01`..`F-08` (Area 1 surface features): `implemented`
- `F-09`, `F-14` (Area 2 private updates and stored-clean re-scan): `implemented`
- `F-15` (Area 2/3 patch, audit, and isolated lab benchmark evidence): `implemented`
- `F-10` (several scanning engines): `planned` in `DefaultParityMatrix()` (`11/16` Area 3); `implemented` in `ParityMatrixForMode(true)` (`13/16` Area 4) and `ParityMatrixForArea5()` (`15/16` Area 5) via `MultiEngine` concurrent fan-out across primary `clamd` and secondary `HTTPEngineClient` sidecar
- `F-11` (beyond-signature ML/behavioral detection): `partial` in `DefaultParityMatrix()` (static heuristics/YARA baseline in Area 3); `implemented` in `ParityMatrixForMode(true)` (`13/16` Area 4) and `ParityMatrixForArea5()` (`15/16` Area 5) pairing primary signatures/heuristics with secondary Engine 2 ML/behavioral detection
- `F-12` (CDR file rebuilding): `partial` in `DefaultParityMatrix()` / `ParityMatrixForMode(true)` (image re-encode in Area 1); `implemented` in `ParityMatrixForArea5()` (`15/16` Area 5: pure-Go `RebuildPDF` / `RebuildDOCX` CDR disarm-and-deliver with encrypted originals quarantined, alongside JPEG/PNG re-encoding)
- `F-13` (sandbox detonation): `planned` in `DefaultParityMatrix()` / `ParityMatrixForMode(true)`; `implemented` in `ParityMatrixForArea5()` (`15/16` Area 5: self-hosted asynchronous `SandboxWorker` + `HTTPSandboxClient` quarantine detonation for `SUSPECT` files)
- `F-16` (sensitive-data DLP check): `deferred` (out of v1 scope across all modes)

### `SampleResult` fields

| Field | Go Type | Description |
|---|---|---|
| `sample_id` | `string` | Sample `id` from `Manifest`. |
| `rel_path` | `string` | Relative path evaluated under `LabDir`. |
| `cohort` | `CohortBucket` | Sample cohort bucket. |
| `expected_verdict` | `model.Verdict` | Expected verdict from manifest. |
| `actual_verdict` | `model.Verdict` | Verdict produced by `scanner.Pipeline`. |
| `reason` | `model.Reason` | Canonical refusal or failure reason from `model.Reason`. |
| `threat_rule` | `string` | Matched signature or structural rule (`omitempty`). |
| `original_sha256` | `string` | SHA-256 hex digest computed during staging (`omitempty`). |
| `duration_ms` | `int64` | Per-sample scan wall duration in milliseconds. |
| `error_detail` | `string` | Error context when `actual_verdict == ERROR` (`omitempty`). |
