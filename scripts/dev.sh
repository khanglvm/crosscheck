#!/usr/bin/env bash
# Start a local gnodev node with CrossCheck package and realm loaded.
# Web UI: http://127.0.0.1:8888/r/nym-khanglvm001/crosscheck
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MV_ROOT="${MV_ROOT:-/Volumes/Data/projects/personal/milestonevault}"
export PATH="${GNO_BIN:-$MV_ROOT/.tools/bin}:$PATH"
export GNOROOT="${GNOROOT:-$MV_ROOT/.tools/gno}"

exec gnodev local -C "$ROOT/gno" -no-watch -empty-blocks "$@"
