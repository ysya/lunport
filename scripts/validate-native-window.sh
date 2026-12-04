#!/usr/bin/env bash
# Run inside an isolated X11 display and D-Bus session.
set -euo pipefail
desktop=${1:?Pass the native Development desktop executable}
export XDG_DATA_HOME
XDG_DATA_HOME=$(mktemp -d "${XDG_RUNTIME_DIR:?}/library.XXXXXX")
openbox >"$XDG_RUNTIME_DIR/openbox.log" 2>&1 &
manager=$!
trayer --edge top --align right --widthtype request >"$XDG_RUNTIME_DIR/trayer.log" 2>&1 &
panel=$!
window_pid=
cleanup() {
  if [[ -n "$window_pid" ]]; then kill "$window_pid" 2>/dev/null || true; fi
  kill "$panel" 2>/dev/null || true
  kill "$manager" 2>/dev/null || true
}
trap cleanup EXIT

"$desktop" --smoke
"$desktop" --smoke-system-hotkey >"$XDG_RUNTIME_DIR/quick-connect.log" 2>&1 &
window_pid=$!
for ((attempt=0; attempt<150; attempt++)); do
  if ! kill -0 "$window_pid" 2>/dev/null; then break; fi
  if grep -q 'Waiting for the global quick-connect shortcut' "$XDG_RUNTIME_DIR/quick-connect.log"; then
    xdotool key --clearmodifiers ctrl+alt+k
    break
  fi
  sleep 0.1
done
wait "$window_pid" || { cat "$XDG_RUNTIME_DIR/quick-connect.log"; exit 1; }
grep -q 'global shortcut opened Quick connect in Workspace' "$XDG_RUNTIME_DIR/quick-connect.log"
grep -q 'reopening the same Connections window' "$XDG_RUNTIME_DIR/quick-connect.log"
window_pid=
"$desktop" >"$XDG_RUNTIME_DIR/workspace.log" 2>&1 &
window_pid=$!
window=
for ((attempt=0; attempt<100; attempt++)); do
  window=$(wmctrl -lp 2>/dev/null | awk -v pid="$window_pid" '$3 == pid && $NF == "Connections" {print $1}') || true
  if [[ -n "$window" ]]; then break; fi
  if ! kill -0 "$window_pid" 2>/dev/null; then break; fi
  sleep 0.1
done
if [[ -z "$window" ]]; then cat "$XDG_RUNTIME_DIR/workspace.log"; exit 1; fi

# A second foreground launch restores the original owner's minimized Connections window.
xdotool windowminimize "$window"
timeout 8 "$desktop" >"$XDG_RUNTIME_DIR/second.log" 2>&1
for ((attempt=0; attempt<60; attempt++)); do
  active=$(xdotool getactivewindow 2>/dev/null || true)
  if [[ -n "$active" ]] && (( active == window )); then break; fi
  sleep 0.1
done
[[ -n "$active" ]] && (( active == window ))
kill -0 "$window_pid"
wmctrl -ic "$window"
wait "$window_pid" || { cat "$XDG_RUNTIME_DIR/workspace.log"; exit 1; }
window_pid=

# A genuine terminal starts the human CLI's background owner and queries the synthetic library.
# The isolated profile has no saved host; no remote connection is attempted.
export LUNPORT_TEST_DESKTOP="$desktop"
python3 - <<'PTY'
import errno
import os
import pty
import select
import signal
import time

program = os.environ["LUNPORT_TEST_DESKTOP"]
pid, master = pty.fork()
if pid == 0:
    os.execl(program, program, "connect", "web-1")
output = bytearray()
deadline = time.monotonic() + 25
try:
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.25)[0]:
            try:
                part = os.read(master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not part:
                break
            output.extend(part)
    else:
        os.kill(pid, signal.SIGTERM)
        raise RuntimeError("The terminal client did not finish within 25 seconds.")
finally:
    _, status = os.waitpid(pid, 0)
    os.close(master)
if os.waitstatus_to_exitcode(status) != 255 or b"No saved host" not in output:
    raise RuntimeError(f"Unexpected human CLI result ({os.waitstatus_to_exitcode(status)}): {bytes(output)!r}")
PTY
# Reveal the existing host, then close Connections. The explicit background host stays available.
timeout 8 "$desktop"
for ((attempt=0; attempt<100; attempt++)); do
  line=$(wmctrl -lp | awk '$NF == "Connections" {print $1, $3; exit}')
  if [[ -n "$line" ]]; then break; fi
  sleep 0.1
done
read -r window window_pid <<< "$line"
[[ -n "$window_pid" && "$window_pid" != 0 ]]
wmctrl -ic "$window"
for ((attempt=0; attempt<60; attempt++)); do
  if ! wmctrl -lp | awk -v id="$window" '$1 == id {found=1} END { exit !found }'; then break; fi
  sleep 0.1
done
if ! kill -0 "$window_pid" 2>/dev/null; then
  echo "The background owner ended when its Connections window closed." >&2
  find "$XDG_DATA_HOME" -name 'app.log*' -exec tail -n 40 {} + >&2 || true
  exit 1
fi
echo "Verified foreground window handoff, a human CLI background launch, and one persistent Records owner."
