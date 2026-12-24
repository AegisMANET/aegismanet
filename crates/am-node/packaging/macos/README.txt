AegisMANET Node (am-node)

am-node is a headless daemon. It runs in the background and is managed through a web
page on this Mac only.

Install
  Double-click "install.command". It copies am-node to /usr/local/bin (asks for your
  password), starts it at log-in, and prints the token for the web UI.
  If macOS refuses to open it, open System Settings, Privacy & Security, and choose
  Open Anyway.

Use
  Open http://127.0.0.1:8470/ and paste the token.
  "am-node token" in Terminal prints the token again.
  Settings live in ~/Library/Application Support/AegisMANET/am-node.toml.

Remove
  Double-click "uninstall.command". Your data folder is kept.
