# Isolated Detection Lab Standard Operating Procedure

Generic, cloud-agnostic operating procedure for provisioning an isolated malware evaluation lab, running quarterly Day-0/Day-1/Day-7/Day-30 and false-alarm benchmarks via `run-quarterly-lab.sh`, and retaining compliance evidence safely.

## 1. Isolated Topology & Non-Negotiable Invariants

- **Isolated host / tenancy:** Provision the lab inside a separate cloud account/tenancy that carries no live service, isolated VLAN/network namespace, or air-gapped offline VM/container. Never share credentials, storage buckets, or network routes with live scanning hosts.
- **Zero live or customer data:** Live files, customer uploads, and regulated documents are strictly prohibited in the lab. Use only labeled threat corpora and synthetic or public benign fixtures.
- **Zero outbound traffic during scans:** Drop all outbound network egress (firewall rule or isolated network namespace) before running `scangate lab-eval`. Database signature updates occur only between benchmark runs from an internal mirror (`gateway/ops/mirror/mirror-sync.sh`).
- **Unmodified upstream scanner:** Run official signed upstream ClamAV 1.5.x (`clamd` over Unix socket `660` with `FIPSCryptoHashLimits yes` and verified `CVDCertsDirectory`) alongside the pure-Go `scangate` binary.
- **Fail-closed isolation guard:** `run-quarterly-lab.sh` and `scangate lab-eval` refuse any file-backed manifest execution unless `--isolated-lab` or `SCAN_LAB_ISOLATED=1` is explicitly supplied, and evaluate samples via `os.OpenRoot` confinement and throwaway no-release stores so zero sample bytes ever enter clean object storage.

## 2. Corpus Intake, Hygiene & Destruction

### Threat Cohorts (`day0`, `day1`, `day7`, `day30`)

1. Source aged malware samples from MalwareBazaar directly onto the isolated lab host's dedicated corpus volume (`--lab-dir`), grouped by age cohort (`day0/`, `day1/`, `day7/`, `day30/`).
2. Never commit real malware samples into source control, and never open, execute, or extract malware samples outside the isolated lab host.
3. Record each sample in a manifest JSON matching `gateway/ops/lab/manifest.example.json` (`id`, relative slash-separated `rel_path`, `cohort`, `expected_verdict`, optional `expected_family`, and `sha256`).

### Benign Clean Cohort (`clean`)

1. Stage harmless, non-sensitive test documents covering all six allowed content types (`PDF`, `DOCX`, `HTML`, `Markdown`, `JPEG`, `PNG`) under `clean/`.
2. Verify zero customer or live files are included.

### Post-Run Sample Destruction

1. After `run-quarterly-lab.sh` completes and `quarterly-report-<stamp>.json` + `.html` are verified, purge temporary staging files and securely delete working malware samples from the lab volume (or destroy the ephemeral lab VM/volume).
2. Export and archive only the generated JSON and HTML benchmark reports, never raw malware binaries or sample archives.

## 3. Quarterly Benchmark Cadence (`run-quarterly-lab.sh`)

Execute quarterly (and after major engine or policy upgrades):

### Step 1: Preflight Synthetic Smoke (Safe Anywhere)

Verify `clamd` + `scangate` connectivity and structural policy checks without touching real malware:

```bash
./gateway/ops/lab/run-quarterly-lab.sh \
  --synthetic-smoke \
  --clamd-socket "$CLAMD_SOCKET" \
  --out-dir ./lab-reports \
  --timeout 30s
```

### Step 2: Dry-Run Validation

Validate manifest paths and planned commands before live evaluation:

```bash
./gateway/ops/lab/run-quarterly-lab.sh \
  --dry-run \
  --lab-dir /var/lib/scan-lab/corpus \
  --manifest /var/lib/scan-lab/manifest.json \
  --out-dir /var/lib/scan-lab/reports \
  --clamd-socket "$CLAMD_SOCKET" \
  --isolated-lab
```

### Step 3: Quarterly Isolated Evaluation

With network egress blocked and `SCAN_LAB_ISOLATED=1` (or `--isolated-lab`) set inside the isolated host:

```bash
SCAN_LAB_ISOLATED=1 ./gateway/ops/lab/run-quarterly-lab.sh \
  --lab-dir /var/lib/scan-lab/corpus \
  --manifest /var/lib/scan-lab/manifest.json \
  --out-dir /var/lib/scan-lab/reports \
  --clamd-socket "$CLAMD_SOCKET" \
  --timeout 30s \
  --isolated-lab
```

`run-quarterly-lab.sh` first gates on `scangate status --json` (`ready: true`), then invokes `scangate lab-eval` to produce:
- `<out-dir>/quarterly-report-<UTC-stamp>.json`
- `<out-dir>/quarterly-report-<UTC-stamp>.html`

## 4. Baseline Interpretation (Area 3 vs Area 4 Targets)

- **Area 3 Single-Engine Baseline (`area3_single_engine_baseline`):** Records ClamAV 1.5.x signature coverage plus Go structural/active-content blocking. Because Area 3 uses a single signature-first engine without a second commercial ML/behavioral engine or background detonation sandbox, Day-0 and Day-7 signature catch rates represent the pre-Engine-2 baseline floor.
- **Area 4 Commercial Parity Targets (`area4_targets_met`):** Requires all three conditions on the evaluated corpus:
  - **Day-0 neutralized rate:** `>= 90%` (`(INFECTED + BLOCKED + SUSPECT) / total`)
  - **Day-7 detected rate:** `>= 95%` (`INFECTED / total`)
  - **Clean-set false-positive rate:** `0.0%` (`0` false blocks/detections across the `clean` cohort)
- Track quarterly trends across `quarterly-report-<stamp>.json` artifacts and review any clean-set false positives through the local `.fp` allowlist workflow before promoting signature or policy changes.
