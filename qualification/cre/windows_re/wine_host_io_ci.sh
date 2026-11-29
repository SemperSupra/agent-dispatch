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
unset DISPLAY WAYLAND_DISPLAY
umask 077
# Wine refuses to create its prefix below root-owned shared /tmp. Materialize
# this previously absent directory as the unprivileged fixture user first.
mkdir "$HOME" "$WINEPREFIX"

cleanup() {
    timeout 10 wineserver -k >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

wine --version > /evidence/wine-version.txt
case "$(cat /evidence/wine-version.txt)" in
    wine-11.*) ;;
    *) echo 'BLOCKED: this job qualifies Wine11 only' >&2; exit 2 ;;
esac
strace --version > /evidence/strace-version.txt
timeout 90 wineboot -u > /evidence/prefix.stdout 2> /evidence/prefix.stderr
wineserver -p120
timeout 30 wine cmd /c exit > /evidence/warm.stdout 2> /evidence/warm.stderr

# Run the real syscall tests too. A skipped native check must fail this CI gate.
python3 - <<'PY' > /evidence/tests.txt 2>&1
import sys, unittest
suite=unittest.defaultTestLoader.discover('/source/qualification/cre/windows_re',pattern='test_wine_host_io.py')
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
PY
python3 /source/qualification/cre/windows_re/wine_host_io.py \
    --reference /target/dos2unix.exe --prefix "$WINEPREFIX" --outputdir /evidence/host-io
python3 /source/qualification/cre/windows_re/wine_host_io.py \
    --reference /target/dos2unix.exe --prefix "$WINEPREFIX" --outputdir /evidence/host-io-repeat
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
