#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '::error::%s\n' "$1" >&2
    exit 1
}

[[ $# == 3 ]] || fail "Usage: $0 <system-image-package> <port> <work-dir>"
image=$1
port=$2
serial=emulator-$port
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[[ -n $sdk ]] || fail "Set ANDROID_HOME or ANDROID_SDK_ROOT"
mkdir -p "$3"
work=$(cd "$3" && pwd)
export ANDROID_AVD_HOME="$work/avd"
name=passman_smoke
avd="$ANDROID_AVD_HOME/$name.avd"
mkdir -p "$ANDROID_AVD_HOME"
if [[ -e "$ANDROID_AVD_HOME/$name.ini" || -e "$avd" ]]; then
    fail "AVD $name already exists in $ANDROID_AVD_HOME"
fi

# macOS has no timeout command. Bound even an adb call that hangs during boot.
run_adb() {
    python3 -c 'import os, signal, sys; signal.alarm(10); os.execv(sys.argv[1], sys.argv[1:])' \
        "$sdk/platform-tools/adb" "$@"
}

devices=$(run_adb devices) || fail "Cannot list adb devices"
if awk -v serial="$serial" '$1 == serial { found=1 } END { exit !found }' <<< "$devices"; then
    fail "$serial is already attached"
fi

"$sdk/cmdline-tools/latest/bin/avdmanager" create avd --name "$name" --package "$image" \
    --device pixel_6 --path "$avd" <<< no >&2

# Hosted runners are short on disk. Use the emulator's 6 GB minimum instead of the 10 GB default.
awk '!/^[[:space:]]*disk\.dataPartition\.size[[:space:]]*=/; END { print "disk.dataPartition.size=6G" }' \
    "$avd/config.ini" > "$avd/config.tmp"
mv "$avd/config.tmp" "$avd/config.ini"

log="$work/emulator.log"
nohup "$sdk/emulator/emulator" -avd "$name" -port "$port" \
    -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect \
    </dev/null >"$log" 2>&1 &
pid=$!
echo "$pid" > "$work/emulator.pid"

deadline=$((SECONDS + 300))
reason="Timed out waiting for $serial to boot and start the package manager"
while (( SECONDS < deadline )); do
    if ! kill -0 "$pid" 2>/dev/null; then
        reason="$serial exited during boot"
        break
    fi
    if [[ $(run_adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null) == 1 ]] &&
        run_adb -s "$serial" shell pm path android 2>/dev/null | grep -q '^package:'; then
        for setting in window_animation_scale transition_animation_scale animator_duration_scale; do
            run_adb -s "$serial" shell settings put global "$setting" 0 >&2 || true
        done
        printf '%s\n' "$serial"
        exit 0
    fi
    sleep 2
done

tail -n 60 "$log" >&2
fail "$reason"
