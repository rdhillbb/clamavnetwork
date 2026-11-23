#!/usr/bin/env bash
# Quarterly isolated detection lab runner: enforces fail-closed isolation
# (--isolated-lab or SCAN_LAB_ISOLATED=1) for manifest runs, verifies scanner
# readiness via `scangate status --json`, and executes `scangate lab-eval` to
# emit timestamped quarterly-report-<stamp>.json and .html artifacts.
set -euo pipefail

readonly EXIT_OK=0
readonly EXIT_FAIL=1
readonly EXIT_USAGE=2

readonly DEFAULT_SCANGATE_BIN="scangate"
readonly DEFAULT_OUT_DIR="./lab-reports"
readonly DEFAULT_TIMEOUT="30s"
readonly REPORT_PREFIX="quarterly-report-"

usage() {
  cat >&2 <<'EOF'
Usage: run-quarterly-lab.sh [options]

Options:
  --lab-dir <dir>         Isolated lab corpus root directory (or SCAN_LAB_DIR)
  --manifest <path>       Lab evaluation manifest JSON path (or SCAN_LAB_MANIFEST)
  --out-dir <dir>         Output directory for quarterly JSON/HTML reports (or SCAN_LAB_OUT_DIR; default: ./lab-reports)
  --scangate-bin <path>   scangate executable (or SCANGATE_BIN; default: scangate)
  --clamd-socket <path>   clamd Unix socket path (or CLAMD_SOCKET)
  --timeout <duration>    clamd socket timeout (e.g. 30s, 2m, or seconds; or GATEWAY_SCAN_TIMEOUT; default: 30s)
  --isolated-lab          Confirm execution inside an isolated lab environment (or SCAN_LAB_ISOLATED=1)
  --synthetic-smoke       Run harmless synthetic smoke corpus instead of a file-backed manifest
  --dry-run               Validate flags and print planned commands without executing scangate
  -h, --help              Show this help
EOF
}

resolve_executable() {
  local bin="$1"
  if [[ "$bin" == */* ]]; then
    [ -x "$bin" ]
  else
    command -v "$bin" >/dev/null 2>&1
  fi
}

normalize_timeout() {
  local raw="$1"
  if [[ "$raw" =~ ^[1-9][0-9]*$ ]]; then
    printf '%ss' "$raw"
    return 0
  fi
  if [[ "$raw" =~ ^[1-9][0-9]*(ns|us|ms|s|m|h)$ ]]; then
    printf '%s' "$raw"
    return 0
  fi
  return 1
}

check_status_readiness() {
  local scangate_bin="$1"
  local clamd_socket="$2"
  local timeout_dur="$3"

  local status_cmd=("$scangate_bin" "status" "--json" "--timeout" "$timeout_dur")
  if [ -n "$clamd_socket" ]; then
    status_cmd+=("--clamd-socket" "$clamd_socket")
  fi

  local status_out=""
  local status_rc=0
  set +e
  status_out="$("${status_cmd[@]}" 2>&1)"
  status_rc=$?
  set -e

  if [ "$status_rc" -ne 0 ]; then
    echo "run-quarterly-lab: readiness check failed (exit ${status_rc}): ${status_out}" >&2
    return 1
  fi

  if ! python3 -B - "$status_out" <<'PY'
import json
import sys

raw = sys.argv[1]
try:
    data = json.loads(raw)
except Exception as exc:
    sys.stderr.write(f"run-quarterly-lab: invalid status JSON: {exc}\n")
    sys.exit(1)

if not isinstance(data, dict) or not data.get("ready", False):
    detail = data.get("detail", "") if isinstance(data, dict) else ""
    sys.stderr.write(f"run-quarterly-lab: scanner not ready (ready=false): {detail}\n")
    sys.exit(1)
PY
  then
    return 1
  fi

  return 0
}

main() {
  local lab_dir="${SCAN_LAB_DIR:-}"
  local manifest="${SCAN_LAB_MANIFEST:-}"
  local out_dir="${SCAN_LAB_OUT_DIR:-$DEFAULT_OUT_DIR}"
  local scangate_bin="${SCANGATE_BIN:-$DEFAULT_SCANGATE_BIN}"
  local clamd_socket="${CLAMD_SOCKET:-}"
  local timeout_raw="${GATEWAY_SCAN_TIMEOUT:-$DEFAULT_TIMEOUT}"
  local isolated_lab=0
  local synthetic_smoke=0
  local dry_run=0

  if [ "${SCAN_LAB_ISOLATED:-}" = "1" ]; then
    isolated_lab=1
  fi

  while [ $# -gt 0 ]; do
    case "$1" in
      --lab-dir)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --lab-dir requires a non-empty directory" >&2; exit "$EXIT_USAGE"; }
        lab_dir="$2"
        shift 2
        ;;
      --manifest)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --manifest requires a non-empty file path" >&2; exit "$EXIT_USAGE"; }
        manifest="$2"
        shift 2
        ;;
      --out-dir)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --out-dir requires a non-empty directory" >&2; exit "$EXIT_USAGE"; }
        out_dir="$2"
        shift 2
        ;;
      --scangate-bin)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --scangate-bin requires a non-empty executable" >&2; exit "$EXIT_USAGE"; }
        scangate_bin="$2"
        shift 2
        ;;
      --clamd-socket)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --clamd-socket requires a non-empty path" >&2; exit "$EXIT_USAGE"; }
        clamd_socket="$2"
        shift 2
        ;;
      --timeout)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "run-quarterly-lab: --timeout requires a positive duration" >&2; exit "$EXIT_USAGE"; }
        timeout_raw="$2"
        shift 2
        ;;
      --isolated-lab)
        isolated_lab=1
        shift
        ;;
      --synthetic-smoke)
        synthetic_smoke=1
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      -h|--help)
        usage
        exit "$EXIT_OK"
        ;;
      *)
        echo "run-quarterly-lab: unknown argument: $1" >&2
        usage
        exit "$EXIT_USAGE"
        ;;
    esac
  done

  local timeout_dur=""
  if ! timeout_dur="$(normalize_timeout "$timeout_raw")"; then
    echo "run-quarterly-lab: invalid --timeout value: ${timeout_raw}" >&2
    exit "$EXIT_USAGE"
  fi

  if [ "$synthetic_smoke" -eq 1 ]; then
    if [ -n "$lab_dir" ] || [ -n "$manifest" ]; then
      echo "run-quarterly-lab: --synthetic-smoke cannot be combined with --lab-dir or --manifest" >&2
      exit "$EXIT_USAGE"
    fi
  else
    if [ -z "$lab_dir" ] || [ -z "$manifest" ]; then
      echo "run-quarterly-lab: provide --synthetic-smoke or both --lab-dir and --manifest" >&2
      exit "$EXIT_USAGE"
    fi
    # Fail closed before touching any manifest or calling scangate outside an isolated lab.
    if [ "$isolated_lab" -ne 1 ]; then
      echo "run-quarterly-lab: refusing manifest execution without --isolated-lab or SCAN_LAB_ISOLATED=1" >&2
      exit "$EXIT_FAIL"
    fi
  fi

  local stamp
  stamp="$(date -u "+%Y%m%dT%H%M%SZ")"
  local out_json="${out_dir%/}/${REPORT_PREFIX}${stamp}.json"
  local out_html="${out_dir%/}/${REPORT_PREFIX}${stamp}.html"

  local eval_cmd=("$scangate_bin" "lab-eval" "--out-json" "$out_json" "--out-html" "$out_html" "--timeout" "$timeout_dur")
  if [ "$synthetic_smoke" -eq 1 ]; then
    eval_cmd+=("--synthetic-smoke")
  else
    eval_cmd+=("--lab-dir" "$lab_dir" "--manifest" "$manifest" "--isolated-lab")
  fi
  if [ -n "$clamd_socket" ]; then
    eval_cmd+=("--clamd-socket" "$clamd_socket")
  fi

  if [ "$dry_run" -eq 1 ]; then
    echo "[dry-run] readiness: ${scangate_bin} status --json --timeout ${timeout_dur}"
    echo "[dry-run] command: ${eval_cmd[*]}"
    echo "[dry-run] out_json=${out_json} out_html=${out_html}"
    exit "$EXIT_OK"
  fi

  if ! resolve_executable "$scangate_bin"; then
    echo "run-quarterly-lab: scangate executable not found or not executable: ${scangate_bin}" >&2
    exit "$EXIT_FAIL"
  fi

  if [ "$synthetic_smoke" -eq 0 ]; then
    if [ ! -d "$lab_dir" ]; then
      echo "run-quarterly-lab: lab directory does not exist: ${lab_dir}" >&2
      exit "$EXIT_FAIL"
    fi
    if [ ! -f "$manifest" ]; then
      echo "run-quarterly-lab: manifest file does not exist: ${manifest}" >&2
      exit "$EXIT_FAIL"
    fi
  fi

  mkdir -p "$out_dir"

  if ! check_status_readiness "$scangate_bin" "$clamd_socket" "$timeout_dur"; then
    exit "$EXIT_FAIL"
  fi

  "${eval_cmd[@]}"

  if [ ! -s "$out_json" ] || [ ! -s "$out_html" ]; then
    echo "run-quarterly-lab: expected non-empty reports at ${out_json} and ${out_html}" >&2
    exit "$EXIT_FAIL"
  fi
}

main "$@"
