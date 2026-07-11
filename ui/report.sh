#!/usr/bin/env bash
# =============================================================================
#  Eagle Eye — ui/report.sh
#  Wrapper around gen_report.py — generates HTML report from recon output.
#  Usage: ./ui/report.sh <recon_output_dir> [options]
# =============================================================================
set -euo pipefail

UI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="$(dirname "${UI_DIR}")"

usage() {
  cat << EOF
${BOLD:-}Eagle Eye — HTML Report Generator${NC:-}

Usage: $0 <recon_output_dir> [options]

  <recon_output_dir>   Workflow dir from recon.sh  (e.g. ~/Recon/workflows/Target)

Options:
  -o, --out FILE       Output HTML path  (default: <output_dir>/report.html)
  --embed              Base64-embed all screenshots into HTML (portable)
  --open               Open report in browser after generating
  --watch              Regenerate every 20s (use while recon.sh is still running)
  -h, --help           Show this help

Examples:
  $0 ~/Recon/workflows/MyTarget --open
  $0 ~/Recon/workflows/MyTarget -o ~/Desktop/report.html --embed
  $0 ~/Recon/workflows/MyTarget --watch
EOF
  exit 1
}

[[ $# -eq 0 ]] && usage

TARGET_DIR=""
OUT=""
EMBED=""
DO_OPEN=false
DO_WATCH=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out)   OUT="$2"; shift 2 ;;
    --embed)    EMBED="--embed-screenshots"; shift ;;
    --open)     DO_OPEN=true; shift ;;
    --watch)    DO_WATCH=true; shift ;;
    -h|--help)  usage ;;
    *)
      if [[ -z "$TARGET_DIR" ]]; then TARGET_DIR="$1"; shift
      else echo "Unknown argument: $1"; usage; fi
      ;;
  esac
done

[[ -z "$TARGET_DIR" ]] && usage

# Default output path
[[ -z "$OUT" ]] && OUT="${TARGET_DIR}/report.html"

generate() {
  echo "[*] Generating report from: ${TARGET_DIR}"
  python3 "${UI_DIR}/gen_report.py" "${TARGET_DIR}" -o "${OUT}" ${EMBED}
  echo "[✔] Report written → ${OUT}"
}

open_report() {
  if command -v xdg-open &>/dev/null; then xdg-open "$OUT" &>/dev/null &
  elif command -v open &>/dev/null;    then open "$OUT"
  else echo "    Open manually: file://$(realpath "${OUT}")"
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
  $DO_OPEN && open_report
fi
