#!/bin/zsh
# Double-click to let a new app (Claude, Gemini) connect for the next 10 minutes.
# Existing connections never need this. Turn pairing off early: python -m herdr_remote_bridge pair-off
STATE="${HERDR_BRIDGE_STATE:-$HOME/.local/share/herdr-remote-bridge}"
cd "$STATE/app" && "$STATE/venv/bin/python" -m herdr_remote_bridge pair
echo
echo "Now press Connect in the new app. You can close this window."
