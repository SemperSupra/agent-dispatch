#!/usr/bin/env bash
set -euo pipefail
out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
bash "$here/../federated_vm_lab/build-guest.sh" "$out"
kver="$(cat "$out/kernel-version")"
modprobe -S "$kver" --show-depends virtio_blk > "$out/virtio_blk.deps"
while read -r kind path _; do
  [ "$kind" = insmod ] || continue
  name="$(basename "$path")"
  name="${name%.zst}"; name="${name%.xz}"; name="${name%.gz}"
  dest="$out/root/mods/$name"
  [ ! -e "$dest" ] || continue
  case "$path" in
    *.zst) zstd -q -d -c "$path" > "$dest";;
    *.xz) xz -dc "$path" > "$dest";;
    *.gz) gzip -dc "$path" > "$dest";;
    *) cp "$path" "$dest";;
  esac
  printf '/mods/%s\n' "$name" >> "$out/root/modules.list"
done < "$out/virtio_blk.deps"
gcc -static -O2 -Wall -Wextra -Werror "$here/state.c" -o "$out/root/bin/state"
install -m 755 "$here/state-init.sh" "$out/root/init"
(cd "$out/root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n > "$out/initramfs.gz")
chmod a+r "$out/kernel" "$out/initramfs.gz" "$out/root/bin/state"
