#!/bin/zsh
# Double-click to bring back the Allow/Deny box on this Mac for every app.
# Takes effect on the next request; no restart needed.
STATE="${HERDR_BRIDGE_STATE:-$HOME/.local/share/herdr-remote-bridge}"
cd "$STATE/app" && "$STATE/venv/bin/python" -m herdr_remote_bridge allow-box on
"$STATE/venv/bin/python" -m herdr_remote_bridge allow-box status
echo
echo "You can close this window."
