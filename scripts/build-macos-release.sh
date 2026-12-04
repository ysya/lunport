#!/bin/bash
# Verify the fixed identity before any release asset leaves the build job.
set -euo pipefail
bundle="${1:?Package output path required}"
: "${APPLE_SIGNING_IDENTITY:?Run macos-signing.sh prepare first}"
python3 scripts/verify-macos-credential-helper.py
python3 src-tauri/signing/legacy/verify-credential-bridge.py
python3 scripts/verify-macos-credential-helper.py --version v2
app="$(node scripts/identity.mjs | python3 -c 'import json, sys; print(json.load(sys.stdin)["production"]["productName"])').app"
bash scripts/macos-signing.sh verify "$bundle/app/$app"
shopt -s nullglob
for archive in "$bundle/"*.app.tar.gz; do
  unpacked="$(mktemp -d "${RUNNER_TEMP}/lunport-updater.XXXXXX")"
  trap 'rm -rf "$unpacked"' EXIT
  tar -xzf "$archive" -C "$unpacked"
  bash scripts/macos-signing.sh verify "$unpacked/$app"
done
