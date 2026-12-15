#!/bin/bash
# Removes the am-node launchd agent and binary. Keeps your state folder
# (~/Library/Application Support/AegisMANET); delete it by hand to remove all data.
set -uo pipefail
agent="$HOME/Library/LaunchAgents/org.aegismanet.node.plist"
launchctl bootout "gui/$(id -u)" "$agent" 2>/dev/null
rm -f "$agent"
sudo rm -f /usr/local/bin/am-node
echo "am-node removed. Your data is still in ~/Library/Application Support/AegisMANET."
