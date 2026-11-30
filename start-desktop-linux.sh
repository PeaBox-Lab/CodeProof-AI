#!/usr/bin/env bash
# Shortcut for the native CodeProof desktop window.
set -euo pipefail
exec "$(dirname "$0")/start-linux.sh" --desktop "$@"
