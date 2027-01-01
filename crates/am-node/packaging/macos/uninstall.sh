#!/bin/bash
# Removes AegisMANET. Keeps the node's data unless called with --purge.
#   sudo /Applications/AegisMANET.app/Contents/Resources/uninstall.sh [--purge]
if [[ $EUID != 0 ]]; then
  echo "Put sudo in front of the command." >&2
  exit 1
fi
launchctl bootout system/org.aegismanet.node 2>/dev/null
launchctl bootout "gui/$(stat -f %u /dev/console)/org.aegismanet.bluetooth" 2>/dev/null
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
