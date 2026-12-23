#!/usr/bin/env bash
# Independent profile and deterministic mutation control, public synthetic fixtures only.
set -euo pipefail
case "${1:?profile}" in asc) profile=1;; onfi) profile=2;; eip97) profile=3;; *) exit 2;; esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cp "$2/check.c" "$dir/"
cp "$3/"{asc_control.h,onfi_discovery.h,eip97_core.h} "$dir/"
cd "$dir"
test "$(git hash-object asc_control.h)" = 8350eb2d793e8a4d7f727317c0191bfcfd766eaf
test "$(git hash-object onfi_discovery.h)" = 742826efa6ee4aba9866f0c19a36521a25ba950d
test "$(git hash-object eip97_core.h)" = b77a83edf13070133ce518434c43cc26d863a73a
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -DPROFILE="$profile" check.c -o check
./check
case "$profile" in
  1) sed -i 's/s->tx_pending = false/s->tx_pending = true/' asc_control.h;;
  2) sed -i 's/s->cursor < 768/s->cursor < 769/' onfi_discovery.h;;
  3) sed -i 's/s->synthetic_clock = false/s->synthetic_clock = true/' eip97_core.h;;
esac
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -DPROFILE="$profile" check.c -o mutant
set +e
./mutant
rc=$?
set -e
test "$rc" = 2
echo "profile=$profile injected_mutation_refused=PASS"
