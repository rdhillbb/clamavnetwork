#!/usr/bin/env bash
# Starts the scangate gateway in 127.0.0.1 loopback test mode with reserved ports.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
RUNTIME="$ROOT/.runtime"
PORT_REGISTRY="${PORT_REGISTRY:-$HOME/bin/port_registry.py}"

if [ ! -x "$PORT_REGISTRY" ]; then
  echo "port registry helper not executable at $PORT_REGISTRY" >&2
  exit 1
fi

export GATEWAY_HTTP_HOST="${GATEWAY_HTTP_HOST:-127.0.0.1}"
export GATEWAY_GRPC_HOST="${GATEWAY_GRPC_HOST:-127.0.0.1}"
export GATEWAY_HTTP_PORT="${GATEWAY_HTTP_PORT:-$("$PORT_REGISTRY" get clamav-gateway-http)}"
export GATEWAY_GRPC_PORT="${GATEWAY_GRPC_PORT:-$("$PORT_REGISTRY" get clamav-gateway-grpc)}"

export GATEWAY_DATA_DIR="${GATEWAY_DATA_DIR:-$RUNTIME}"
export SCAN_STAGING_ROOT="${SCAN_STAGING_ROOT:-$RUNTIME/staging}"
export GATEWAY_TEMP_DIR="${GATEWAY_TEMP_DIR:-$RUNTIME/tmp}"
export GATEWAY_CLEAN_DIR="${GATEWAY_CLEAN_DIR:-$RUNTIME/clean}"
export GATEWAY_QUARANTINE_DIR="${GATEWAY_QUARANTINE_DIR:-$RUNTIME/quarantine}"
export GATEWAY_AUDIT_DB_PATH="${GATEWAY_AUDIT_DB_PATH:-$RUNTIME/audit/scans.db}"
export GATEWAY_AUDIT_JSONL_PATH="${GATEWAY_AUDIT_JSONL_PATH:-$RUNTIME/audit/scans.jsonl}"
export CLAMD_SOCKET="${CLAMD_SOCKET:-$RUNTIME/run/clamd.sock}"

mkdir -p \
  "$SCAN_STAGING_ROOT" \
  "$GATEWAY_TEMP_DIR" \
  "$GATEWAY_CLEAN_DIR" \
  "$GATEWAY_QUARANTINE_DIR" \
  "$(dirname "$GATEWAY_AUDIT_DB_PATH")" \
  "$(dirname "$GATEWAY_AUDIT_JSONL_PATH")" \
  "$RUNTIME/run"

if [ ! -S "$CLAMD_SOCKET" ]; then
  echo "Warning: clamd socket not found at $CLAMD_SOCKET; configure clamd using $ROOT/config/clamd.conf.example" >&2
fi

CGO_ENABLED=0 go -C "$ROOT" build -o "$RUNTIME/scangate" ./cmd/scangate

if [ $# -eq 0 ]; then
  exec "$RUNTIME/scangate" serve
fi
exec "$RUNTIME/scangate" "$@"
