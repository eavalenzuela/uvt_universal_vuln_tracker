#!/usr/bin/env bash
# Run from the repository root with the project virtual environment activated.
set -euo pipefail
if command -v python >/dev/null 2>&1; then
  exec python -m backend.recovery upgrade "$@"
fi
exec python3 -m backend.recovery upgrade "$@"
