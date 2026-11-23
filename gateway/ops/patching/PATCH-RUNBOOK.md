# ClamAV & `scangate` 7-Day Security Patch Runbook

Generic Linux/POSIX standard operating procedure for applying upstream ClamAV security fixes within 7 days of release, using isolated canary validation and N-1 rollback retention.

## 1. Scope and Invariants

- **Unmodified upstream scanner:** Live hosts run official signed upstream ClamAV packages/images (`clamd`, `freshclam`, `libclamav`) without source forks.
- **Cloud-agnostic host model:** All commands operate over standard Linux/POSIX paths, systemd/container units, CLI flags, and HTTP checks with no cloud-vendor coupling.
- **Internal signature mirror:** Hosts pull databases from the internal `cvdupdate` + `nginx` mirror (`gateway/ops/mirror/mirror-sync.sh`, `gateway/ops/mirror/nginx-cvd.conf.example`) with `FIPSCryptoHashLimits yes` and matching `CVDCertsDirectory` in `clamd.conf` and `freshclam.conf`.
- **Fail-closed signature gate:** Runtime signature age >7 days causes `scangate status --json` to exit non-zero and `/api/status` to return HTTP `503`.

## 2. Pre-Check & Mirror Verification

Before starting any patch cycle, confirm the internal signature mirror is healthy and carries valid `.cvd` + `.sign` companions:

```bash
MIRROR_ROOT=/path/to/mirror ./gateway/ops/mirror/mirror-sync.sh --dry-run
MIRROR_ROOT=/path/to/mirror ./gateway/ops/mirror/mirror-sync.sh
```

Verify `mirror-sync.sh` exited `0` and updated `<MIRROR_ROOT>/live/` with non-empty `main.cvd`, `daily.cvd`, `bytecode.cvd`, and their `.sign` companions.

## 3. Seven-Day Patch Cadence

### Day 0-1: CVE Triage & Compatibility Assessment

1. Review the upstream ClamAV security advisory, CVE severity, and release notes.
2. Record current baseline versions on live and canary hosts:
   ```bash
   scangate status --json --clamd-socket "$CLAMD_SOCKET"
   ```
3. Confirm whether the advisory affects `clamd`/`libclamav` (requires package upgrade) or only signature feeds (handled by `mirror-sync.sh`).
4. Verify target Linux distribution packages or signed upstream container tags are available in the internal package repository.

### Day 2: Canary Package Build / Stage & N-1 Rollback Retention

1. **Retain N-1 rollback artifacts before upgrading:**
   - Record the installed N-1 ClamAV package version and keep the N-1 package archive (`.rpm`/`.deb` or immutable container digest) in the host rollback cache.
   - Copy the N-1 `scangate` binary to a versioned backup path (e.g. `scangate.n-1`).
   - Snapshot the current `live/` database directory (`main`, `daily`, `bytecode` `.cvd` + `.sign`) into a local rollback directory.
2. Upgrade only the isolated **canary** host to the candidate ClamAV package (and `scangate` release if updated).
3. Confirm `CVDCertsDirectory` permissions and `FIPSCryptoHashLimits yes` remain intact, then restart `clamd` and `scangate`.

### Day 3: Canary Verification Gate

1. Run `canary-check.sh` against the canary host to verify `scangate status --json` and `/api/status` report `ready: true` and `freshness_level: "ok"`:
   ```bash
   ./gateway/ops/patching/canary-check.sh \
     --scangate-bin "$SCANGATE_BIN" \
     --clamd-socket "$CLAMD_SOCKET" \
     --http-url "$SCANGATE_HTTP_URL" \
     --token-env GATEWAY_API_KEY \
     --timeout 10 \
     --evidence-out "$EVIDENCE_DIR/canary-day3.json"
   ```
2. Run a deterministic corpus comparison on the canary host (clean PDF/DOCX/JPEG/PNG/HTML/MD, blocked macro/JS/XFA fixtures, and EICAR infected fixture) using `scangate scan` or `POST /api/scan`, and compare verdicts against the N-1 baseline.
3. **Fail-closed gate:** If `canary-check.sh` exits non-zero or any corpus verdict regresses, **halt rollout immediately** and execute Section 4 (N-1 Rollback Procedure).

### Days 4-6: Staged Live Rollout

1. **Day 4 (Wave 1, ~10-25% of scanning hosts):** Apply the verified upgrade, run `canary-check.sh` on each upgraded node, and observe `/api/status`, scan latency, and `audit/scans.jsonl` error rates for 24 hours.
2. **Days 5-6 (Wave 2, remaining hosts):** Roll out across the remaining fleet in batches, running `canary-check.sh` after each batch restarts.
3. Confirm post-upgrade `scangate rescan` completes cleanly with no unexpected false-positive spikes.

### Day 7: Evidence Closure & Audit Pack

Archive the following artifacts in the release evidence directory before closing the 7-day SLA:
- Day 0-1 CVE triage note and target vs N-1 engine/signature versions.
- Day 3 `canary-check.sh` JSON evidence (`passed: true`, `ready: true`, `freshness_level: "ok"`).
- Day 3 clean/blocked/infected corpus comparison summary (zero regressions).
- Wave 1 and Wave 2 node `canary-check.sh` outputs confirming fleet-wide completion within 7 days.

## 4. N-1 Rollback Procedure

Execute immediately if the Day 3 canary gate or any staged rollout wave fails:

1. Stop `scangate` and `clamd` on the affected host(s).
2. Downgrade/reinstall the retained N-1 signed ClamAV package (or revert to the retained N-1 immutable image digest) and restore `scangate.n-1` if `scangate` was upgraded.
3. If a database update contributed to the regression, restore the retained N-1 `.cvd` + `.sign` snapshot into `DatabaseDirectory`.
4. Start `clamd` and `scangate`, then re-run the canary gate to verify recovery:
   ```bash
   ./gateway/ops/patching/canary-check.sh \
     --scangate-bin "$SCANGATE_BIN" \
     --clamd-socket "$CLAMD_SOCKET" \
     --http-url "$SCANGATE_HTTP_URL" \
     --token-env GATEWAY_API_KEY \
     --evidence-out "$EVIDENCE_DIR/rollback-verify.json"
   ```
5. Confirm `rollback-verify.json` reports `"passed": true` before returning the host to active traffic.
