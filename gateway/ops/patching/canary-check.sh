#!/usr/bin/env bash
# Validate canary scangate CLI readiness (`scangate status --json`) and
# optional HTTP `/api/status`, verify `ready == true` and `freshness_level == "ok"`,
# and emit structured timestamped evidence JSON.
set -euo pipefail

readonly EXIT_OK=0
readonly EXIT_FAIL=1
readonly EXIT_USAGE=2

readonly DEFAULT_SCANGATE_BIN="scangate"
readonly DEFAULT_TIMEOUT_SEC=10
readonly EXPECTED_FRESHNESS="ok"

usage() {
  cat >&2 <<'EOF'
Usage: canary-check.sh [options]

Options:
  --scangate-bin <path>  scangate executable (or SCANGATE_BIN; default: scangate)
  --clamd-socket <path>  clamd Unix socket path (or CLAMD_SOCKET)
  --http-url <url>       Optional base HTTP URL to check GET <url>/api/status (or SCANGATE_HTTP_URL)
  --token-env <name>     Optional env var name holding bearer token (or SCANGATE_TOKEN_ENV)
  --timeout <seconds>    Timeout in whole seconds (or CANARY_TIMEOUT_SECONDS; default: 10)
  --evidence-out <path>  Optional output file path for structured evidence JSON (or CANARY_EVIDENCE_OUT)
  --dry-run              Validate flags and emit dry-run evidence without invoking scangate/HTTP
  -h, --help             Show this help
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

main() {
  local scangate_bin="${SCANGATE_BIN:-$DEFAULT_SCANGATE_BIN}"
  local clamd_socket="${CLAMD_SOCKET:-}"
  local http_url="${SCANGATE_HTTP_URL:-}"
  local token_env="${SCANGATE_TOKEN_ENV:-}"
  local timeout_sec="${CANARY_TIMEOUT_SECONDS:-$DEFAULT_TIMEOUT_SEC}"
  local evidence_out="${CANARY_EVIDENCE_OUT:-}"
  local dry_run=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --scangate-bin)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --scangate-bin requires a non-empty value" >&2; exit "$EXIT_USAGE"; }
        scangate_bin="$2"
        shift 2
        ;;
      --clamd-socket)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --clamd-socket requires a non-empty value" >&2; exit "$EXIT_USAGE"; }
        clamd_socket="$2"
        shift 2
        ;;
      --http-url)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --http-url requires a non-empty value" >&2; exit "$EXIT_USAGE"; }
        http_url="$2"
        shift 2
        ;;
      --token-env)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --token-env requires a non-empty value" >&2; exit "$EXIT_USAGE"; }
        token_env="$2"
        shift 2
        ;;
      --timeout)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --timeout requires a positive integer" >&2; exit "$EXIT_USAGE"; }
        timeout_sec="$2"
        shift 2
        ;;
      --evidence-out)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "canary-check: --evidence-out requires a non-empty path" >&2; exit "$EXIT_USAGE"; }
        evidence_out="$2"
        shift 2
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
        echo "canary-check: unknown argument: $1" >&2
        usage
        exit "$EXIT_USAGE"
        ;;
    esac
  done

  if ! [[ "$timeout_sec" =~ ^[1-9][0-9]*$ ]]; then
    echo "canary-check: --timeout must be a positive integer (got: ${timeout_sec})" >&2
    exit "$EXIT_USAGE"
  fi

  if [ -n "$token_env" ] && ! [[ "$token_env" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "canary-check: --token-env must be a valid environment variable name" >&2
    exit "$EXIT_USAGE"
  fi

  if [ -n "$http_url" ] && ! [[ "$http_url" =~ ^https?:// ]]; then
    echo "canary-check: --http-url must start with http:// or https://" >&2
    exit "$EXIT_USAGE"
  fi

  if [ "$dry_run" -eq 1 ]; then
    python3 -B - "$scangate_bin" "$http_url" "$timeout_sec" "$evidence_out" "$EXPECTED_FRESHNESS" <<'PY'
import datetime
import json
import os
import sys

scangate_bin, http_url, timeout_sec, evidence_out, expected_freshness = sys.argv[1:6]
record = {
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "mode": "dry-run",
    "passed": True,
    "expected_freshness": expected_freshness,
    "timeout_seconds": int(timeout_sec),
    "cli_status": {
        "checked": False,
        "planned_bin": scangate_bin,
    },
    "http_status": {
        "checked": False,
        "planned_url": (http_url.rstrip("/") + "/api/status") if http_url else "",
    },
    "errors": [],
}
payload = json.dumps(record, indent=2) + "\n"
if evidence_out:
    parent = os.path.dirname(evidence_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(evidence_out, "w", encoding="utf-8") as fh:
        fh.write(payload)
sys.stdout.write(payload)
PY
    exit "$EXIT_OK"
  fi

  local cli_stdout=""
  local cli_rc=0
  if ! resolve_executable "$scangate_bin"; then
    cli_rc=127
    cli_stdout=""
  else
    local cmd=("$scangate_bin" "status" "--json" "--timeout" "${timeout_sec}s")
    if [ -n "$clamd_socket" ]; then
      cmd+=("--clamd-socket" "$clamd_socket")
    fi
    set +e
    cli_stdout="$("${cmd[@]}" 2>&1)"
    cli_rc=$?
    set -e
  fi

  local eval_rc=0
  set +e
  python3 -B - "$cli_rc" "$cli_stdout" "$http_url" "$token_env" "$timeout_sec" "$evidence_out" "$EXPECTED_FRESHNESS" <<'PY'
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

cli_rc_raw, cli_stdout, http_url, token_env, timeout_raw, evidence_out, expected_freshness = sys.argv[1:8]
cli_rc = int(cli_rc_raw)
timeout_sec = int(timeout_raw)

errors = []
cli_info = {
    "checked": True,
    "exit_code": cli_rc,
    "ready": False,
    "freshness_level": "",
}

if cli_rc == 127:
    errors.append("scangate binary not found or not executable")
else:
    try:
        parsed_cli = json.loads(cli_stdout)
    except Exception as exc:
        errors.append(f"cli status json parse error: {exc}")
        parsed_cli = None
    if isinstance(parsed_cli, dict):
        cli_info["ready"] = bool(parsed_cli.get("ready", False))
        cli_info["freshness_level"] = str(parsed_cli.get("freshness_level", ""))
        cli_info["engine_version"] = str(parsed_cli.get("engine_version", ""))
        cli_info["sig_version"] = str(parsed_cli.get("sig_version", ""))
        cli_info["sig_age_seconds"] = parsed_cli.get("sig_age_seconds", 0)
        if cli_rc != 0:
            errors.append(f"cli status exited {cli_rc}")
        if not cli_info["ready"]:
            errors.append("cli status reported ready=false")
        if cli_info["freshness_level"] != expected_freshness:
            errors.append(f"cli freshness_level={cli_info['freshness_level']!r}, expected {expected_freshness!r}")
    elif parsed_cli is not None:
        errors.append("cli status payload was not a JSON object")

http_info = {"checked": False}
if http_url:
    target = http_url.rstrip("/") + "/api/status"
    http_info = {
        "checked": True,
        "url": target,
        "status_code": 0,
        "ready": False,
        "freshness_level": "",
    }
    headers = {"Accept": "application/json"}
    if token_env:
        token_val = os.environ.get(token_env, "")
        if token_val:
            headers["Authorization"] = f"Bearer {token_val}"
    req = urllib.request.Request(target, headers=headers, method="GET")
    raw_body = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            http_info["status_code"] = resp.status
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        http_info["status_code"] = exc.code
        raw_body = exc.read().decode("utf-8", errors="replace")
        errors.append(f"http /api/status returned HTTP {exc.code}")
    except Exception as exc:
        errors.append(f"http /api/status request failed: {exc}")

    if raw_body:
        try:
            parsed_http = json.loads(raw_body)
        except Exception as exc:
            errors.append(f"http /api/status json parse error: {exc}")
            parsed_http = None
        if isinstance(parsed_http, dict):
            http_info["ready"] = bool(parsed_http.get("ready", False))
            http_info["freshness_level"] = str(parsed_http.get("freshness_level", ""))
            http_info["engine_version"] = str(parsed_http.get("engine_version", ""))
            http_info["sig_version"] = str(parsed_http.get("sig_version", ""))
            if http_info["status_code"] != 200 and not any("returned HTTP" in e for e in errors):
                errors.append(f"http /api/status returned HTTP {http_info['status_code']}")
            if not http_info["ready"]:
                errors.append("http /api/status reported ready=false")
            if http_info["freshness_level"] != expected_freshness:
                errors.append(
                    f"http freshness_level={http_info['freshness_level']!r}, expected {expected_freshness!r}"
                )

passed = len(errors) == 0
record = {
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "mode": "live",
    "passed": passed,
    "expected_freshness": expected_freshness,
    "cli_status": cli_info,
    "http_status": http_info,
    "errors": errors,
}
payload = json.dumps(record, indent=2) + "\n"
if evidence_out:
    parent = os.path.dirname(evidence_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(evidence_out, "w", encoding="utf-8") as fh:
        fh.write(payload)
sys.stdout.write(payload)
if not passed:
    for err in errors:
        sys.stderr.write(f"canary-check: FAIL: {err}\n")
    sys.exit(1)
PY
  eval_rc=$?
  set -e

  if [ "$eval_rc" -ne 0 ]; then
    exit "$EXIT_FAIL"
  fi
  exit "$EXIT_OK"
}

main "$@"
