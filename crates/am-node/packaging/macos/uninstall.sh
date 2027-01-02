#!/bin/bash
# Removes AegisMANET. Keeps the node's data unless called with --purge.
#   sudo /Applications/AegisMANET.app/Contents/Resources/uninstall.sh [--purge]
if [[ $EUID != 0 ]]; then
  echo "Put sudo in front of the command." >&2
  exit 1
fi
# launchctl bootout returns before the program has ended, and a node that still runs could
# write its data back. launchd kills a program that takes longer than 20 seconds.
stop() {
  launchctl bootout "$1" 2>/dev/null
  for _ in $(seq 60); do
    launchctl print "$1" > /dev/null 2>&1 || return 0
    sleep 0.5
  done
}
stop system/org.aegismanet.node
stop "gui/$(stat -f %u /dev/console)/org.aegismanet.bluetooth"
rm -f /Library/LaunchDaemons/org.aegismanet.node.plist /Library/LaunchAgents/org.aegismanet.bluetooth.plist
rm -f /usr/local/bin/am-node /usr/local/bin/am-pass
pkgutil --forget org.aegismanet.node > /dev/null 2>&1
if [[ "${1:-}" == --purge ]]; then
  rm -rf "/Library/Application Support/AegisMANET" /Library/Logs/AegisMANET
  dscl . -delete /Users/_aegismanet 2>/dev/null
  dscl . -delete /Groups/_aegismanet 2>/dev/null
  echo "AegisMANET and its data are removed."
else
  echo "AegisMANET is removed. Its data is still in /Library/Application Support/AegisMANET."
fi
rm -rf /Applications/AegisMANET.app
