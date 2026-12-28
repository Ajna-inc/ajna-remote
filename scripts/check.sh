#!/usr/bin/env bash
# Everything, without a window: the server's tests, then the whole system
# simulated (our server program + computers running the app's code with a drawn
# screen), then the interface build. Run this before trying the app.
set -euo pipefail
cd "$(dirname "$0")/.."
(cd server && cargo test && cargo build --release)
(cd app/src-tauri && cargo test)
(cd app && { [[ -d node_modules ]] || npm ci; } && npm test && npm run build)
echo "All checks passed."
