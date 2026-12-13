#!/usr/bin/env bash
set -euo pipefail
out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
bash "$here/../federated_vm_lab/build-guest.sh" "$out"
gcc -static -O2 -Wall -Wextra -Werror "$here/peer.c" -o "$out/root/bin/peer"
install -m 755 "$here/peer-init.sh" "$out/root/init"
(cd "$out/root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n > "$out/initramfs.gz")
chmod a+r "$out/kernel" "$out/initramfs.gz" "$out/root/bin/peer"
