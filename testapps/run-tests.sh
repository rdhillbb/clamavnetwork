#!/usr/bin/env bash
# Unified test and demo launcher for the standalone testapps Go module.
# Refreshes testapps/.runtime/db/ via freshclam when >6d old and exports
# TESTAPPS_CLAMD_DB_DIR synchronously before launching any Go test packages.
set -euo pipefail

readonly TESTAPPS_DIR="$(cd "$(dirname "$0")" && pwd)"
readonly REPO_ROOT="$(cd "$TESTAPPS_DIR/.." && pwd)"
readonly RUNTIME_DIR="${TESTAPPS_RUNTIME_DIR:-$TESTAPPS_DIR/.runtime}"
readonly DB_DIR="${TESTAPPS_CLAMD_DB_DIR:-$RUNTIME_DIR/db}"
readonly SEED_DB_DIR="${SEED_DB_DIR:-$REPO_ROOT/scantest/.runtime/db}"
readonly FRESHCLAM_BIN="${FRESHCLAM_BIN:-$REPO_ROOT/scantest/.runtime/clamav/bin/freshclam}"
readonly CERTS_DIR="${CVD_CERTS_DIR:-$REPO_ROOT/scantest/.runtime/clamav/etc/certs}"
readonly PORT_REGISTRY="${PORT_REGISTRY:-$HOME/bin/port_registry.py}"
readonly DB_MAX_AGE_SECONDS=518400 # 6 days; clamd fails closed past 7 days
readonly EXIT_USAGE=2

usage() {
  cat >&2 <<'EOF'
Usage: ./testapps/run-tests.sh [mode] [extra args...]

Modes:
  all       Run all testapps E2E suites synchronously after DB check (default)
  rest      Run ./rest E2E tests
  grpc      Run ./grpc E2E tests
  cli       Run ./cli E2E tests
  web       Run ./web E2E tests
  scan-dir  Compile and run cross-interface parity scan on <dir> (exit 0/1/2)
  fixtures  Generate deterministic fixtures into testapps/.runtime/fixtures
  demo      Start live web demo on port_registry.py reserved ports
EOF
}

seed_db_from_scantest() {
  mkdir -p "$DB_DIR"
  if [ ! -d "$SEED_DB_DIR" ]; then
    echo "seed database directory missing at $SEED_DB_DIR" >&2
    exit 1
  fi

  local src name dst
  for src in "$SEED_DB_DIR"/*; do
    [ -f "$src" ] || continue
    name="$(basename "$src")"
    dst="$DB_DIR/$name"
    if [ -e "$dst" ]; then
      continue
    fi
    case "$name" in
      daily.cvd) [ -e "$DB_DIR/daily.cld" ] && continue ;;
      main.cvd) [ -e "$DB_DIR/main.cld" ] && continue ;;
      bytecode.cvd) [ -e "$DB_DIR/bytecode.cld" ] && continue ;;
    esac
    cp -p "$src" "$dst"
  done
}

daily_db_needs_refresh() {
  python3 -B - "$DB_DIR" "$DB_MAX_AGE_SECONDS" <<'PY'
import os
import sys
import time
from datetime import datetime, timezone

db_dir = sys.argv[1]
max_age = int(sys.argv[2])
now = time.time()
newest = None

for name in ("daily.cld", "daily.cvd"):
    path = os.path.join(db_dir, name)
    if not os.path.isfile(path):
        continue
    ts = None
    with open(path, "rb") as fh:
        raw = fh.read(512).rstrip(b"\x00\r\n ").decode("ascii", errors="ignore")
    if raw.startswith("ClamAV-VDB:"):
        fields = raw.split(":")
        if len(fields) >= 9 and fields[8].strip().isdigit():
            ts = int(fields[8].strip())
        elif len(fields) > 1:
            for fmt in ("%d %b %Y %H-%M %z",):
                try:
                    ts = int(datetime.strptime(fields[1].strip(), fmt).astimezone(timezone.utc).timestamp())
                    break
                except ValueError:
                    pass
    if ts is None:
        ts = int(os.stat(path).st_mtime)
    if newest is None or ts > newest:
        newest = ts

print("stale" if newest is None or (now - newest) > max_age else "fresh")
PY
}

log_step() {
  printf '[run-tests] %s\n' "$*" >&2
}

ensure_fresh_db() {
  log_step "Checking ClamAV signature cache in $DB_DIR..."
  seed_db_from_scantest

  local freshness
  # Keep probe errors distinct from a successful freshness result.
  freshness="$(daily_db_needs_refresh)"
  if [ "$freshness" = "fresh" ]; then
    export TESTAPPS_CLAMD_DB_DIR="$DB_DIR"
    log_step "ClamAV signature DB is fresh (using $DB_DIR)."
    return 0
  fi

  if [ ! -x "$FRESHCLAM_BIN" ]; then
    echo "freshclam binary not executable at $FRESHCLAM_BIN" >&2
    exit 1
  fi
  if [ ! -d "$CERTS_DIR" ]; then
    echo "ClamAV certs directory missing at $CERTS_DIR" >&2
    exit 1
  fi

  local conf_dir conf_file rc=0
  conf_dir="$(mktemp -d)"
  conf_file="$conf_dir/freshclam.conf"
  cat >"$conf_file" <<EOF
DatabaseDirectory $DB_DIR
DatabaseMirror database.clamav.net
EOF

  echo "Refreshing ClamAV signature database in $DB_DIR via freshclam..." >&2
  TZ=UTC CVD_CERTS_DIR="$CERTS_DIR" "$FRESHCLAM_BIN" \
    --config-file="$conf_file" \
    --datadir="$DB_DIR" \
    --cvdcertsdir="$CERTS_DIR" \
    --stdout || rc=$?
  rm -rf "$conf_dir"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi

  export TESTAPPS_CLAMD_DB_DIR="$DB_DIR"
}

resolve_registry_port() {
  local app_name="$1"
  if [ ! -f "$PORT_REGISTRY" ]; then
    echo "port registry helper not found at $PORT_REGISTRY" >&2
    exit 1
  fi
  python3 -B "$PORT_REGISTRY" get "$app_name" --quiet
}

main() {
  local mode="${1:-all}"
  if [ $# -gt 0 ]; then
    shift
  fi

  case "$mode" in
    -h|--help|help)
      usage
      exit 0
      ;;
    all|rest|grpc|cli|web|scan-dir|fixtures|demo)
      ;;
    *)
      echo "run-tests.sh: unknown mode '$mode'" >&2
      usage
      exit "$EXIT_USAGE"
      ;;
  esac

  if [ "$mode" = "scan-dir" ] && [ $# -eq 0 ]; then
    echo "run-tests.sh: scan-dir requires a directory argument" >&2
    usage
    exit "$EXIT_USAGE"
  fi

  export CGO_ENABLED=0
  export TZ=UTC

  if [ "$mode" != "fixtures" ]; then
    # Complete DB sync and export TESTAPPS_CLAMD_DB_DIR synchronously before any
    # parallel `go test ./...` packages start their own clamd subprocesses.
    ensure_fresh_db
  fi

  local extra_flags=()
  if [ $# -eq 0 ]; then
    if [ "$mode" = "all" ]; then
      extra_flags=(-v -p 1)
    else
      extra_flags=(-v)
    fi
  fi

  case "$mode" in
    all)
      log_step "Compiling scangate + test packages and running full E2E suite (wire, fixtures, harness, cli, grpc, rest, web)..."
      go -C "$TESTAPPS_DIR" test ./... -count=1 "${extra_flags[@]}" "$@"
      log_step "All testapps suites finished successfully."
      ;;
    rest)
      log_step "Compiling and running REST E2E suite (./rest)..."
      go -C "$TESTAPPS_DIR" test ./rest -count=1 "${extra_flags[@]}" "$@"
      ;;
    grpc)
      log_step "Compiling and running gRPC E2E suite (./grpc)..."
      go -C "$TESTAPPS_DIR" test ./grpc -count=1 "${extra_flags[@]}" "$@"
      ;;
    cli)
      log_step "Compiling and running CLI E2E suite (./cli)..."
      go -C "$TESTAPPS_DIR" test ./cli -count=1 "${extra_flags[@]}" "$@"
      ;;
    web)
      log_step "Compiling and running Web E2E suite (./web)..."
      go -C "$TESTAPPS_DIR" test ./web -count=1 "${extra_flags[@]}" "$@"
      ;;
    scan-dir)
      log_step "Starting multi-interface parity scan..."
      mkdir -p "$RUNTIME_DIR/bin"
      local scandir_bin="$RUNTIME_DIR/bin/scandir"
      go -C "$TESTAPPS_DIR" build -o "$scandir_bin" ./scandir
      # Exec the compiled binary directly so scandir exit codes 0/1/2 propagate verbatim (never masked by go run).
      exec "$scandir_bin" "$@"
      ;;
    fixtures)
      log_step "Generating deterministic fixtures under $RUNTIME_DIR/fixtures..."
      go -C "$TESTAPPS_DIR" run ./fixtures --out "$RUNTIME_DIR/fixtures" "$@"
      ;;
    demo)
      log_step "Resolving reserved ports via port_registry.py and starting live clamd + scangate demo..."
      local http_port grpc_port
      http_port="$(resolve_registry_port clamav-gateway-http)"
      grpc_port="$(resolve_registry_port clamav-gateway-grpc)"
      log_step "Web UI & REST: http://127.0.0.1:$http_port | gRPC: 127.0.0.1:$grpc_port (press Ctrl-C to stop)"
      exec go -C "$TESTAPPS_DIR" run ./web/demo \
        --http-port "$http_port" \
        --grpc-port "$grpc_port" \
        --runtime-dir "$RUNTIME_DIR/demo" \
        --open-chrome \
        "$@"
      ;;
  esac
}

main "$@"
