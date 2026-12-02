#!/usr/bin/env bash
# Run inside Xvfb to give the nested Wayland compositor a keyboard and pointer.
set -eu
desktop=$1
export WAYLAND_DISPLAY=lunport-wayland
: "${XDG_RUNTIME_DIR:?Wayland requires a private runtime directory}"
renderer=--use-pixman
if [[ $(weston --help) == *--renderer=* ]]; then renderer=--renderer=pixman; fi
weston --backend=x11-backend.so "$renderer" --width=1280 --height=800 \
  --socket="$WAYLAND_DISPLAY" --idle-time=0 --log="$XDG_RUNTIME_DIR/weston.log" &
compositor=$!
trap 'kill "$compositor" 2>/dev/null || true' EXIT
for ((i=0;i<100;i++)); do
  [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]] && break
  kill -0 "$compositor" 2>/dev/null || { cat "$XDG_RUNTIME_DIR/weston.log"; exit 1; }
  sleep 0.1
done
[[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]]
unset DISPLAY
"$desktop" --smoke
