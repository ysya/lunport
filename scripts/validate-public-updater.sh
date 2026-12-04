#!/usr/bin/env bash
# Confirm the published feed and payloads are accessible without credentials.
set -euo pipefail
channel="${1:?Updater channel required}"
expected="${2:?Verified manifest path required}"
repo="${GITHUB_REPOSITORY:?}"
tag="${3:?Published release tag required}"
github="https://github.com/$repo/releases"
primary="https://lunport.ysya.dev/update/$channel.json"
case "$channel" in
  stable) fallback="$github/latest/download/latest.json" ;;
  beta) fallback="$github/download/updater-beta/latest.json" ;;
  candidate) primary="$github/download/$tag/latest.json"; fallback="$primary" ;;
  *) exit 1 ;;
esac
if [[ "$channel" == beta ]]; then
  offered_version="$(jq -er '.version' "$expected")"
  [[ "$offered_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+)?$ ]]
  set -- "$primary" "$fallback" "$github/download/v$offered_version/latest.json"
elif [[ "$primary" == "$fallback" ]]; then
  set -- "$primary"
else
  set -- "$primary" "$fallback"
fi
scratch="$(mktemp -d "${RUNNER_TEMP:?}/lunport-public-update.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
jq -S . "$expected" > "$scratch/expected.json"
for endpoint in "$@"; do
  for attempt in {1..8}; do
    if curl --fail --silent --show-error --location "$endpoint" > "$scratch/download.json" &&
      jq -S . "$scratch/download.json" > "$scratch/canonical.json" &&
      cmp -s "$scratch/expected.json" "$scratch/canonical.json"; then
      break
    fi
    if [[ "$attempt" == 8 ]]; then
      echo "Public $channel manifest differs from the verified release." >&2
      exit 1
    fi
    sleep 5
  done
done

jq -e '[.platforms[].url | startswith("https://github.com/")] | all' "$expected"
jq -r '[.platforms[].url] | unique[]' "$expected" | while IFS= read -r url; do
  curl --fail --silent --show-error --head --location --retry 4 "$url" >/dev/null
done
