#!/usr/bin/env bash
# Builds the Mac app signed with a Developer ID, then has Apple notarize and
# staple it, so it opens without a warning. Sends the app to Apple.
#
#   APPLE_SIGNING_IDENTITY=... APPLE_API_KEY=... APPLE_API_ISSUER=... \
#     scripts/build-mac.sh
#
# APPLE_SIGNING_IDENTITY  name or fingerprint of your "Developer ID Application"
#                         certificate (`security find-identity -v -p codesigning`)
# APPLE_API_KEY           App Store Connect API key ID
# APPLE_API_ISSUER        App Store Connect issuer ID
# APPLE_API_KEY_PATH      the .p8 file, if not in ~/.appstoreconnect/private_keys/
set -euo pipefail
cd "$(dirname "$0")/../app"
export PATH="/usr/bin:/bin:$PATH"   # Apple's xattr first: another one on PATH breaks bundling

: "${APPLE_SIGNING_IDENTITY:?set it to your Developer ID Application certificate}"
: "${APPLE_API_KEY:?set it to your App Store Connect API key ID}"
: "${APPLE_API_ISSUER:?set it to your App Store Connect issuer ID}"
export APPLE_SIGNING_IDENTITY APPLE_API_KEY APPLE_API_ISSUER
export APPLE_API_KEY_PATH="${APPLE_API_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$APPLE_API_KEY.p8}"
[[ -r "$APPLE_API_KEY_PATH" ]] || { echo "No API key at $APPLE_API_KEY_PATH" >&2; exit 1; }

# Tauri signs, then notarizes and staples the app before putting it in the DMG.
npm run tauri build -- --bundles app,dmg \
  --config "{\"bundle\":{\"macOS\":{\"signingIdentity\":\"$APPLE_SIGNING_IDENTITY\"}}}"

out=src-tauri/target/release/bundle
dmg=$(ls -t "$out"/dmg/*.dmg | head -1)
app="$out/macos/Ajna Remote.app"

# The DMG gets its own ticket.
xcrun notarytool submit "$dmg" --key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY" \
  --issuer "$APPLE_API_ISSUER" --wait --timeout 30m
for _ in 1 2 3 4 5; do xcrun stapler staple "$dmg" && break; sleep 10; done   # fetching the ticket can fail once

xcrun stapler validate "$dmg"
xcrun stapler validate "$app"
spctl -a -t open --context context:primary-signature -vv "$dmg"
spctl -a -t exec -vv "$app"
echo "Ready: app/$dmg"
