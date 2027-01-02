#!/bin/sh
# Fixed public fixture inside an independently admitted disposable Wine11 image.
# The caller mounts this source and the acquired reference read-only, and mounts
# /evidence writable. No user profile, credentials or host socket is needed.
set -eu

test "$(id -u)" -ne 0 || { echo 'BLOCKED: use an unprivileged container user' >&2; exit 2; }
test -f /target/dos2unix.exe || { echo 'BLOCKED: fixed reference mount missing' >&2; exit 2; }
test -d /evidence || { echo 'BLOCKED: evidence mount missing' >&2; exit 2; }
test ! -e /tmp/cre-wine11-prefix || { echo 'BLOCKED: prefix already exists' >&2; exit 2; }
test ! -e /evidence/host-io || { echo 'BLOCKED: evidence already exists' >&2; exit 2; }

export HOME=/tmp/cre-wine11-home
export WINEPREFIX=/tmp/cre-wine11-prefix
export WINEARCH=win64
export WINEDEBUG=-all
export WINEDLLOVERRIDES='mscoree,mshtml='
export LC_ALL=C.UTF-8
export PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR="$HOME/runtime"
export DISPLAY=:99
unset WAYLAND_DISPLAY
umask 077
# Wine refuses to create its prefix below root-owned shared /tmp. Materialize
# this previously absent directory as the unprivileged fixture user first.
mkdir "$HOME" "$WINEPREFIX"
mkdir "$XDG_RUNTIME_DIR"

XVFB_PID=
cleanup() {
    timeout 10 wineserver -k >/dev/null 2>&1 || true
    if [ -n "$XVFB_PID" ]; then
        kill "$XVFB_PID" >/dev/null 2>&1 || true
        wait "$XVFB_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

run_stage() {
    stage_name="$1"
    shift
    printf '%s\n' "$stage_name" > /evidence/stage.txt
    if "$@" > "/evidence/$stage_name.stdout" 2> "/evidence/$stage_name.stderr"; then
        printf '0\n' > "/evidence/$stage_name.exit-code"
    else
        stage_status=$?
        printf '%s\n' "$stage_status" > "/evidence/$stage_name.exit-code"
        return "$stage_status"
    fi
}

wine --version > /evidence/wine-version.txt
case "$(cat /evidence/wine-version.txt)" in
    wine-11.*) ;;
    *) echo 'BLOCKED: this job qualifies Wine11 only' >&2; exit 2 ;;
esac
strace --version > /evidence/strace-version.txt
printf '%s\n' display-preparation > /evidence/stage.txt
# The pinned image's own prefix preparation uses Xvfb. Reuse that installed
# prerequisite without starting its API, VNC server or other optional services.
test ! -e /tmp/.X99-lock && test ! -e /tmp/.X11-unix/X99
Xvfb "$DISPLAY" -screen 0 640x480x24 -nolisten tcp -noreset \
    > /evidence/display.stdout 2> /evidence/display.stderr &
XVFB_PID=$!
display_ready=0
display_attempt=0
while [ "$display_attempt" -lt 40 ]; do
    kill -0 "$XVFB_PID" 2>/dev/null || break
    if timeout 1 xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then
        display_ready=1
        break
    fi
    display_attempt=$((display_attempt + 1))
    sleep 0.25
done
test "$display_ready" -eq 1 || { echo 'BLOCKED: owned Xvfb did not become ready' >&2; exit 2; }
# Start persistence before any Wine client. A second wineserver exits 2 when
# the first already owns the prefix lock; it cannot reconfigure that server.
run_stage server-start timeout 10 wineserver -p120
run_stage prefix-preparation timeout 90 env WINEDEBUG=-all,err+all wineboot -i
run_stage prefix-warmup timeout 30 wine cmd /c exit

# Run the real syscall tests too. A skipped native check must fail this CI gate.
printf '%s\n' native-sensor-tests > /evidence/stage.txt
python3 - <<'PY' > /evidence/tests.txt 2>&1
import sys, unittest
suite=unittest.defaultTestLoader.discover('/source/qualification/cre/windows_re',pattern='test_wine_host_io.py')
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
PY
printf '%s\n' fixed-pe-probe > /evidence/stage.txt
python3 /source/qualification/cre/windows_re/wine_host_io.py \
    --reference /target/dos2unix.exe --prefix "$WINEPREFIX" --outputdir /evidence/host-io
python3 /source/qualification/cre/windows_re/wine_host_io.py \
    --reference /target/dos2unix.exe --prefix "$WINEPREFIX" --outputdir /evidence/host-io-repeat
printf '%s\n' repeatability > /evidence/stage.txt
python3 - <<'PY'
import json, pathlib
root=pathlib.Path('/evidence')
a=json.loads((root/'host-io/host-io.json').read_text())
b=json.loads((root/'host-io-repeat/host-io.json').read_text())
keys=('reference_sha256','probe_sha256','wine','strace','input_read_bytes','temporary_write_bytes')
passed=a['qualified'] and b['qualified'] and all(a[k]==b[k] for k in keys) and a['convert']['output_sha256']==b['convert']['output_sha256']
(root/'repeatability.json').write_text(json.dumps({'schema':'cre.wine-host-io-repeatability.v1','passed':passed,'compared_fields':list(keys)+['convert.output_sha256']},indent=2)+'\n')
raise SystemExit(0 if passed else 1)
PY
printf '%s\n' complete > /evidence/stage.txt
