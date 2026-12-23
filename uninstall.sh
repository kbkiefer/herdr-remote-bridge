#!/bin/sh
# Remove herdr-remote-bridge from this Mac: stops and removes the background service, then (after asking) its
# state folder with sign-ins, logs and config. It never changes Herdr itself, and never touches this source folder.
set -eu
STATE="${HERDR_BRIDGE_STATE:-$HOME/.local/share/herdr-remote-bridge}"
LABEL=com.herdr-remote-bridge.server
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null && echo "stopped $LABEL" || echo "$LABEL was not running"
[ -f "$PLIST" ] && rm -f "$PLIST" && echo "removed $PLIST"

if [ -d "$STATE" ]; then
  ANSWER=n
  if [ "${1:-}" = "--all" ]; then ANSWER=y
  elif [ -t 0 ]; then printf "Also delete %s (sign-ins, logs, config)? [y/N] " "$STATE"; read -r ANSWER || ANSWER=n; fi
  case "$ANSWER" in
    y|Y|yes|YES) rm -rf "$STATE" && echo "deleted $STATE" ;;
    *) echo "kept $STATE" ;;
  esac
fi
echo "Done. Also remove the connector in your chat app's settings, and stop your tunnel if you made one."
