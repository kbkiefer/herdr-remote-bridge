#!/bin/sh
# Set up herdr-remote-bridge on this Mac: checks what it needs, makes its own Python environment, writes a first
# config and offers to run it in the background. It never changes Herdr itself.
# Usage: ./install.sh            (asks before installing the background service)
#        ./install.sh --service  (installs or updates the background service without asking)
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
STATE="${HERDR_BRIDGE_STATE:-$HOME/.local/share/herdr-remote-bridge}"
APP="$STATE/app"
VENV="$STATE/venv"
LABEL=com.herdr-remote-bridge.server
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PORT_DEFAULT=7431

fail() { echo "error: $*" >&2; exit 1; }

# 1. What it needs.
[ "$(uname -s)" = Darwin ] || fail "this runs on macOS only"
PY=""
for candidate in python3.14 python3.13 python3.12 python3; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(not ((3, 12) <= sys.version_info[:2] <= (3, 14)))' 2>/dev/null; then
    PY=$(command -v "$candidate"); break
  fi
done
[ -n "$PY" ] || fail "Python 3.12, 3.13 or 3.14 is needed (for example: brew install python@3.14)"
ARCH=$("$PY" -c 'import platform; print(platform.machine())')
[ "$ARCH" = arm64 ] || fail "this needs an Apple silicon Mac and an arm64 Python (found $ARCH). Intel Macs are not supported"
HC=$(command -v hc 2>/dev/null || true)
[ -n "$HC" ] || [ ! -x "$HOME/.local/bin/hc" ] || HC="$HOME/.local/bin/hc"
[ -n "$HC" ] || fail "the hc command was not found. Install the newer Herdr app (the one with herdr-core and hc), not the older terminal version"
echo "macOS ok, Python: $PY, hc: $HC"

# 2. Its own environment and a copy of the code outside ~/Documents (so the background service does not need
#    access to Documents).
mkdir -p "$APP" "$STATE/logs"
chmod 700 "$STATE"
rm -rf "$APP/herdr_remote_bridge.new"
cp -R "$SRC/herdr_remote_bridge" "$APP/herdr_remote_bridge.new"
find "$APP/herdr_remote_bridge.new" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "$APP/herdr_remote_bridge" && mv "$APP/herdr_remote_bridge.new" "$APP/herdr_remote_bridge"
[ -x "$VENV/bin/python" ] || "$PY" -m venv "$VENV"
"$VENV/bin/python" -m pip install -q --disable-pip-version-check --no-cache-dir --require-hashes -r "$SRC/requirements.lock"
echo "environment ready in $VENV"

# 3. A first config (never overwritten).
if [ ! -f "$STATE/config.json" ]; then
  umask 077
  cat > "$STATE/config.json" <<JSON
{
  "public_url": "",
  "port": $PORT_DEFAULT,
  "hc": "$HC",
  "enable_write": false,
  "write_approval": "every",
  "projects": {},
  "protected_terminals": []
}
JSON
  echo "wrote $STATE/config.json (read-only, this Mac only; see README.md to change it)"
else
  echo "kept your existing $STATE/config.json"
fi
PORT=$("$VENV/bin/python" -c "import json,sys; print(json.load(open(sys.argv[1])).get('port', $PORT_DEFAULT))" "$STATE/config.json")

# 4. The background service, if wanted.
ANSWER=n
if [ "${1:-}" = "--service" ]; then ANSWER=y
elif [ -t 0 ]; then printf "Run the bridge in the background now and at every login? [y/N] "; read -r ANSWER || ANSWER=n; fi
case "$ANSWER" in
  y|Y|yes|YES) ;;
  *) echo "Skipped the background service. Run it by hand with:"
     echo "  cd \"$APP\" && \"$VENV/bin/python\" -m herdr_remote_bridge serve"
     exit 0 ;;
esac

# Write tools load only when config.json says "enable_write": true AND the service has this variable.
WRITE_ENV=""
if grep -Eq '"enable_write"[[:space:]]*:[[:space:]]*true' "$STATE/config.json"; then
  WRITE_ENV="<key>HERDR_BRIDGE_ENABLE_WRITE</key><string>1</string>"
fi
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$VENV/bin/python</string><string>-m</string><string>herdr_remote_bridge</string><string>serve</string>
  </array>
  <key>WorkingDirectory</key><string>$APP</string>
  <key>EnvironmentVariables</key><dict><key>PYTHONPATH</key><string>$APP</string><key>HERDR_BRIDGE_STATE</key><string>$STATE</string>$WRITE_ENV</dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$STATE/logs/server.out.log</string>
  <key>StandardErrorPath</key><string>$STATE/logs/server.err.log</string>
</dict></plist>
PLIST
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
i=0; while launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 && [ $i -lt 20 ]; do sleep 0.5; i=$((i+1)); done
launchctl bootstrap "gui/$(id -u)" "$PLIST" || { sleep 2; launchctl bootstrap "gui/$(id -u)" "$PLIST"; }
i=0; until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done
curl -fsS "http://127.0.0.1:$PORT/health" && echo " <- $LABEL is up on 127.0.0.1:$PORT"
