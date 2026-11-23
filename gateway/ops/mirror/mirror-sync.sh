#!/usr/bin/env bash
# Stage ClamAV CVD updates into a temporary directory, verify every required
# .cvd database and .sign companion is present and non-empty, then promote
# atomically into the live mirror directory.
set -euo pipefail

readonly EXIT_OK=0
readonly EXIT_FAIL=1
readonly EXIT_USAGE=2

readonly DEFAULT_CVDUPDATE_BIN="cvdupdate"
readonly LIVE_DIR_NAME="live"
readonly STAGING_TEMPLATE=".staging.XXXXXX"
readonly REQUIRED_DBS=("main" "daily" "bytecode")

STAGE_DIR=""

usage() {
  cat >&2 <<'EOF'
Usage: mirror-sync.sh [--dry-run] [--root <dir>] [--cvdupdate-bin <bin>]

Options:
  --root <dir>           Mirror root directory (or set MIRROR_ROOT)
  --cvdupdate-bin <bin>  cvdupdate executable (or set CVDUPDATE_BIN; default: cvdupdate)
  --dry-run              Validate inputs and print planned stages without modifying live mirror
  -h, --help             Show this help
EOF
}

cleanup_stage() {
  if [ -n "${STAGE_DIR:-}" ] && [ -d "$STAGE_DIR" ]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup_stage EXIT

has_valid_sign_companion() {
  local stage_dir="$1"
  local db_name="$2"
  local unversioned="${stage_dir}/${db_name}.cvd.sign"

  if [ -f "$unversioned" ] && [ -s "$unversioned" ]; then
    return 0
  fi

  local candidate
  for candidate in "${stage_dir}/${db_name}-"[0-9]*".cvd.sign"; do
    if [ -f "$candidate" ] && [ -s "$candidate" ]; then
      return 0
    fi
  done

  return 1
}

verify_staged_databases() {
  local stage_dir="$1"
  local db cvd_path

  for db in "${REQUIRED_DBS[@]}"; do
    cvd_path="${stage_dir}/${db}.cvd"
    if [ ! -f "$cvd_path" ] || [ ! -s "$cvd_path" ]; then
      echo "mirror-sync: verification failed (fail-closed): missing or empty ${db}.cvd in ${stage_dir}" >&2
      return 1
    fi
    if ! has_valid_sign_companion "$stage_dir" "$db"; then
      echo "mirror-sync: verification failed (fail-closed): missing or empty .sign companion for ${db}.cvd in ${stage_dir}" >&2
      return 1
    fi
  done

  return 0
}

promote_atomically() {
  local stage_dir="$1"
  local live_dir="$2"
  local src base

  mkdir -p "$live_dir"

  # Stage dir resides inside mirror_root alongside live_dir on the same
  # filesystem so mv -f performs an atomic rename(2) per verified artifact.
  for src in "$stage_dir"/*; do
    [ -f "$src" ] || continue
    base="$(basename "$src")"
    case "$base" in
      *.cvd|*.cld|*.cdiff|*.sign)
        mv -f "$src" "${live_dir}/${base}"
        ;;
    esac
  done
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
  local mirror_root="${MIRROR_ROOT:-}"
  local cvdupdate_bin="${CVDUPDATE_BIN:-$DEFAULT_CVDUPDATE_BIN}"
  local dry_run=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --root)
        if [ $# -lt 2 ] || [ -z "$2" ]; then
          echo "mirror-sync: --root requires a non-empty directory argument" >&2
          exit "$EXIT_USAGE"
        fi
        mirror_root="$2"
        shift 2
        ;;
      --cvdupdate-bin)
        if [ $# -lt 2 ] || [ -z "$2" ]; then
          echo "mirror-sync: --cvdupdate-bin requires a non-empty executable argument" >&2
          exit "$EXIT_USAGE"
        fi
        cvdupdate_bin="$2"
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
        echo "mirror-sync: unknown argument: $1" >&2
        usage
        exit "$EXIT_USAGE"
        ;;
    esac
  done

  if [ -z "$mirror_root" ]; then
    echo "mirror-sync: mirror root is required (--root <dir> or MIRROR_ROOT)" >&2
    exit "$EXIT_USAGE"
  fi

  local live_dir="${mirror_root}/${LIVE_DIR_NAME}"

  if [ "$dry_run" -eq 1 ]; then
    echo "[dry-run] mirror_root=${mirror_root} live_dir=${live_dir} cvdupdate_bin=${cvdupdate_bin}"
    echo "[dry-run] would stage into temporary directory under ${mirror_root}"
    echo "[dry-run] would run: CVDUPDATE_DB_DIR=<stage_dir> ${cvdupdate_bin} update"
    echo "[dry-run] would verify non-empty .cvd and .sign companions for: ${REQUIRED_DBS[*]}"
    echo "[dry-run] would atomically promote verified artifacts into ${live_dir}"
    exit "$EXIT_OK"
  fi

  if ! resolve_executable "$cvdupdate_bin"; then
    echo "mirror-sync: cvdupdate executable not found or not executable: ${cvdupdate_bin}" >&2
    exit "$EXIT_FAIL"
  fi

  mkdir -p "$mirror_root"
  STAGE_DIR="$(mktemp -d "${mirror_root}/${STAGING_TEMPLATE}")"

  if ! CVDUPDATE_DB_DIR="$STAGE_DIR" MIRROR_STAGE_DIR="$STAGE_DIR" "$cvdupdate_bin" update; then
    echo "mirror-sync: cvdupdate failed; live mirror ${live_dir} left untouched" >&2
    exit "$EXIT_FAIL"
  fi

  if ! verify_staged_databases "$STAGE_DIR"; then
    echo "mirror-sync: aborting promotion; live mirror ${live_dir} left untouched" >&2
    exit "$EXIT_FAIL"
  fi

  promote_atomically "$STAGE_DIR" "$live_dir"
  echo "mirror-sync: promoted verified databases (${REQUIRED_DBS[*]}) to ${live_dir}"
}

main "$@"
