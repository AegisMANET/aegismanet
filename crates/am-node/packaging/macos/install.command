#!/bin/bash
# Installs am-node for the current user: the binary in /usr/local/bin (asks for your
# password) and a launchd agent that starts it at log-in.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
agent="$HOME/Library/LaunchAgents/org.aegismanet.node.plist"

echo "Installing /usr/local/bin/am-node (administrator password needed)…"
sudo mkdir -p /usr/local/bin
sudo cp "$here/am-node" /usr/local/bin/am-node
sudo chmod 755 /usr/local/bin/am-node

if [[ ! -f "$HOME/Library/Application Support/AegisMANET/am-node.toml" ]]; then
  echo "Name this node: a short name people will recognise, such as Clinic north (at most 24 characters)."
  until read -rp "Node name: " name && /usr/local/bin/am-node init "$name"; do :; done
fi

mkdir -p "$HOME/Library/LaunchAgents"
launchctl bootout "gui/$(id -u)" "$agent" 2>/dev/null || true
cp "$here/org.aegismanet.node.plist" "$agent"
launchctl bootstrap "gui/$(id -u)" "$agent"

echo
echo "am-node is running. Open http://127.0.0.1:8470/ and sign in with this token:"
/usr/local/bin/am-node token
echo
echo "Log file: /tmp/am-node.log"
