#!/usr/bin/env bash
# Run the whole system on this machine: our server and two copies of the app.
# The "shared screen" is drawn by the app and shows the input it receives, so
# nothing is captured and nothing controls this computer. Ctrl+C stops it all.
#
#   scripts/sim.sh          build, then run
#   scripts/sim.sh --real   use the real screen and input (grant permissions first)
set -euo pipefail
cd "$(dirname "$0")/.."

SIM=1
[[ "${1:-}" == "--real" ]] && SIM=""

(cd server && cargo build --release)
(cd app && { [[ -d node_modules ]] || npm ci; } && npm run tauri build -- --debug --no-bundle)

RUN=.sim
mkdir -p "$RUN"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM

KEY=$(server/target/release/relay-server --directory "$RUN/numbers.txt" --print-key)
server/target/release/relay-server --dev --directory "$RUN/numbers.txt" & pids+=($!)
sleep 1

for name in A B; do
  AJNA_REMOTE_SERVER="http://127.0.0.1:3340#$KEY" \
  AJNA_REMOTE_CONFIG_DIR="$PWD/$RUN/$name" \
  AJNA_REMOTE_NAME="Computer $name" \
  AJNA_REMOTE_SIM="$SIM" \
    app/src-tauri/target/debug/ajna-remote & pids+=($!)
done

echo
echo "Two windows are open. Type the number shown in one into the other,"
echo "press Connect, type the code they see into the other window, then Allow."
echo "The first time, read the code then shown there back into the first window."
echo "Ctrl+C here stops everything."
wait
