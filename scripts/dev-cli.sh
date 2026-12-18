#!/usr/bin/env sh
# Run the AutoAudit.AI CLI from the backend image against a local directory (development helper).
# Usage: scripts/dev-cli.sh <repo-dir> [cli args...]
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$(cd "$1" && pwd)"; shift
export MSYS_NO_PATHCONV=1
mkdir -p "$ROOT/.cli-out"
docker run --rm \
  -v "$ROOT/backend:/app" -v "$ROOT/compliance_controls:/app/compliance_controls:ro" \
  -v "$TARGET:/scan:ro" -v "$ROOT/.cli-out:/out" -w /app \
  -e AUTOAUDIT_CONTROLS_DIR=/app/compliance_controls -e LOG_LEVEL="${LOG_LEVEL:-WARNING}" \
  -e GEMINI_API_KEY="${GEMINI_API_KEY:-}" \
  autoaudit-backend:dev python -m app.cli scan /scan --out-dir /out "$@"
