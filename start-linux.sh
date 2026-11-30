#!/usr/bin/env bash
# CodeProof launcher for Linux and macOS. Run: ./start-linux.sh
# Choose web or desktop mode; use --web or --desktop to skip the question.
# Other arguments are passed to the app (for example --port 9000).

set -euo pipefail
cd "$(dirname "$0")"

MODE=web
MODE_SET=0
if [[ "${1:-}" == "--desktop" || "${1:-}" == "--web" ]]; then
    MODE="${1#--}"
    MODE_SET=1
    shift
fi

if [ "$MODE_SET" -eq 0 ] && [ "$#" -eq 0 ] && [ -t 0 ]; then
    echo
    echo "Launch CodeProof in:"
    echo "  [W] Web browser      - same workspace, opens in your default browser"
    echo "  [D] Desktop window   - same workspace, opens as a native app window"
    read -r -p "Choose W or D [W]: " choice || true
    [[ "$choice" == [Dd2]* ]] && MODE=desktop
fi

# --- Find a Python interpreter ---------------------------------------------
PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "[ERROR] Python 3.10+ was not found on PATH." >&2
    exit 1
fi

# --- Isolated environment ---------------------------------------------------
if [ ! -x .venv/bin/python ]; then
    echo "Creating .venv with $PY ..."
    "$PY" -m venv .venv
fi
VPY=.venv/bin/python

if ! "$VPY" -c 'import codeproof' >/dev/null 2>&1; then
    echo "Installing CodeProof and optional checkers ..."
    "$VPY" -m pip install -e '.[checkers]'
fi
if [ "$MODE" = "desktop" ] && ! "$VPY" -c 'import webview' >/dev/null 2>&1; then
    echo "Installing the desktop window support ..."
    "$VPY" -m pip install -e '.[desktop]'
fi

echo
if [ "$MODE" = "desktop" ]; then
    echo "Opening the CodeProof desktop window. Same features, local only."
else
    echo "CodeProof workspace: http://127.0.0.1:8765/"
    echo "Browser scans ask for explicit consent before running code or using the network."
fi
echo "Press Ctrl+C in this window to stop the server."
echo

if [ "$MODE" = "desktop" ]; then
    exec "$VPY" -m codeproof.cli desktop . "$@"
fi

# Best-effort browser launch after the server has time to bind.
if [ "$#" -eq 0 ]; then
    (
        sleep 2
        if command -v xdg-open >/dev/null 2>&1; then
            xdg-open http://127.0.0.1:8765/ >/dev/null 2>&1 || true
        elif command -v open >/dev/null 2>&1; then
            open http://127.0.0.1:8765/ >/dev/null 2>&1 || true
        fi
    ) &
else
    echo "Custom options detected; open the URL printed by the server manually."
fi

exec "$VPY" -m codeproof.cli serve . "$@"
