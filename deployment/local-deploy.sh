#!/usr/bin/env bash
# Local deployment entry point — runs the interactive deploy from the repo root.
#
#   bash deployment/local-deploy.sh           # interactive (asks for .env values if missing, then confirms)
#   bash deployment/local-deploy.sh --yes     # non-interactive (all values must already be set)
#
# This is a thin wrapper around deploy-pulsefit.sh (repo root). It just makes
# sure you are in the repo root and passes your arguments through.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."
bash deploy-pulsefit.sh "$@"
