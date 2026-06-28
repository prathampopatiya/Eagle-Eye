#!/usr/bin/env bash
# =============================================================================
#  report.sh — wrapper around gen_report.py
#  Generates the HTML recon dashboard and (optionally) opens it / serves it.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat << EOF
Usage: $0 <recon_output_dir> [-o report.html] [--embed] [--open] [--watch]

  <recon_output_dir>   The OUTPUT_DIR from recon.sh (e.g. ~/Recon/workflows/MyTarget)
  -o, --out FILE       Where to write the report (default: report.html in cwd)
  --embed              Base64-embed screenshots so the HTML is fully portable
  --open               Try to open the report in a browser after generating
  --watch              Regenerate every 20s (use while recon.sh is still scanning)

Examples:
  $0 ~/Recon/workflows/MyTarget --open
  $0 ~/Recon/workflows/MyTarget -o MyTarget_report.html --embed
  $0 ~/Recon/workflows/MyTarget --watch       # live-updating while scan runs
EOF
  exit 1
}

[[ $# -eq 0 ]] && usage

TARGET_DIR=""
OUT="report.html"
EMBED=""
DO_OPEN=false
DO_WATCH=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out) OUT="$2"; shift 2 ;;
    --embed) EMBED="--embed-screenshots"; shift ;;
    --open) DO_OPEN=true; shift ;;
    --watch) DO_WATCH=true; shift ;;
    -h|--help) usage ;;
    *)
      if [[ -z "$TARGET_DIR" ]]; then TARGET_DIR="$1"; shift
      else echo "Unknown arg: $1"; usage; fi
      ;;
  esac
done

[[ -z "$TARGET_DIR" ]] && usage

generate() {
  python3 "${SCRIPT_DIR}/gen_report.py" "$TARGET_DIR" -o "$OUT" $EMBED
}

open_report() {
  if command -v xdg-open &>/dev/null; then xdg-open "$OUT" &>/dev/null &
  elif command -v open &>/dev/null; then open "$OUT"
  else echo "Open manually: file://$(realpath "$OUT")"
  fi
}

if $DO_WATCH; then
  echo "[*] Watch mode — regenerating every 20s. Ctrl+C to stop."
  while true; do
    generate || true
    sleep 20
  done
else
  generate
  if $DO_OPEN; then
    open_report
  fi
fi
