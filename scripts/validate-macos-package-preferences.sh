#!/usr/bin/env bash
# Run the signed release app against an earlier-origin WebKit profile on a disposable runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Disposable GitHub macOS runner required.' >&2
  exit 1
}
previous="${1:?Earlier app path required}"
app="${2:?Candidate app path required}"
app_id="$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$previous/Contents/Info.plist")"
test "$app_id" = "$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$app/Contents/Info.plist")"
product_exe="$(/usr/libexec/PlistBuddy -c 'Print CFBundleExecutable' "$app/Contents/Info.plist")"
profile="$HOME/Library/Application Support/$app_id"
preferences="$profile/window-preferences.json"
test ! -e "$profile"
test ! -e "$HOME/Library/WebKit/$app_id"

scratch="$(mktemp -d "${RUNNER_TEMP:?}/lunport-package-preferences.XXXXXX")"
owner=''
cleanup() {
  if [[ -n "$owner" ]]; then
    kill "$owner" 2>/dev/null || true
    wait "$owner" 2>/dev/null || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT
fixture="$scratch/PreferenceFixture.app/Contents"
mkdir -p "$fixture/MacOS"
cp "$previous/Contents/Info.plist" "$fixture/Info.plist"
/usr/libexec/PlistBuddy -c "Set CFBundleExecutable write-preferences-fixture" "$fixture/Info.plist"
cat > "$scratch/fixture.m" <<'SOURCE'
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
int lunport_read_wk_preferences(const char *, const char *, const char *,
                                const char *, const unsigned char *, char *, size_t);

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    const int write = strcmp(argv[2], "write") == 0;
    if (!write && strcmp(argv[2], "read") != 0)
        return 2;
    char output[16];
    const char *script = write
        ? "localStorage.setItem('lunport-settings', JSON.stringify({version:1,state:{"
          "theme:'dark',terminalFontSize:19,autoCheckUpdates:false,updateChannel:'beta'}}));"
          "'written'"
        : "JSON.parse(localStorage.getItem('lunport-settings') ?? 'null')?.state?.terminalFontSize === 19"
          " ? 'persisted' : 'missing'";
    int status = lunport_read_wk_preferences("tauri://localhost/fixture", "<!doctype html>",
                                            script, argv[1], NULL, output, sizeof output);
    if (status == 0) {
        // Let WebKit finish its asynchronous local storage write before exiting.
        if (write)
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 3.0, false);
        puts(output);
    }
    return status;
}
SOURCE
clang -fobjc-arc -framework AppKit -framework WebKit -framework CoreFoundation "$scratch/fixture.m"   src-tauri/src/desktop_core/preferences/macos.m -o "$fixture/MacOS/write-preferences-fixture"
codesign --sign - "$scratch/PreferenceFixture.app"

# Confirm that a separate writer and reader agree on the persisted fixture
# before the production migration opens it.
fixture_output="$scratch/fixture.log"
run_fixture() {
  "$fixture/MacOS/write-preferences-fixture" "$app_id" "$1" > "$fixture_output" &
  owner=$!
  for attempt in {1..20}; do
    kill -0 "$owner" 2>/dev/null || break
    test "$attempt" -lt 20
    sleep 1
  done
  wait "$owner"
  owner=''
}
for attempt in {1..3}; do
  run_fixture write
  grep -Fx 'written' "$fixture_output"
  run_fixture read
  if grep -Fx 'persisted' "$fixture_output"; then break; fi
  if [[ "$attempt" == 3 ]]; then
    echo 'The legacy WebView fixture could not read its own persisted settings.' >&2
    exit 1
  fi
done
reader="$("$app/Contents/MacOS/$product_exe" --read-legacy-window-preferences installed)"
echo "$reader" | jq -e '.theme == "dark" and .terminalFontSize == 19 and .autoCheckUpdates == false and .updateChannel == "beta"'

"$app/Contents/MacOS/$product_exe" --owned > "$scratch/app.log" 2>&1 &
owner=$!
for attempt in {1..45}; do
  if [[ -s "$preferences" ]] && jq -e '.imported and .values.theme == "dark" and .values.terminalFontSize == 19 and .values.autoCheckUpdates == false and .values.updateChannel == "beta"' "$preferences"; then
    break
  fi
  if ! kill -0 "$owner" 2>/dev/null || [[ "$attempt" == 45 ]]; then
    cat "$scratch/app.log" >&2
    exit 1
  fi
  sleep 1
done
kill "$owner"
wait "$owner" 2>/dev/null || true
owner=''
