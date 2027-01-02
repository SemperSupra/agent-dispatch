#!/usr/bin/env bash
set -euo pipefail
out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$out/root/bin" "$out/root/proc" "$out/root/sys" "$out/root/dev" "$out/root/mods"
# Exact distro kernel and matching module tree, not the vendor device's kernel.
image="$(find /boot -maxdepth 1 -type f -name 'vmlinuz-*-generic' -printf '%f\n' | sort -V | tail -1)"
test -n "$image"
kver="${image#vmlinuz-}"
test -d "/lib/modules/$kver"
cp "/boot/$image" "$out/kernel"
cp /bin/busybox "$out/root/bin/busybox"
cp "$here/guest-init.sh" "$out/root/init"
chmod 755 "$out/root/init"
for app in sh mount cat ip insmod seq sleep ping poweroff awk; do ln -s busybox "$out/root/bin/$app"; done
mknod -m 600 "$out/root/dev/console" c 5 1
mknod -m 666 "$out/root/dev/null" c 1 3
: > "$out/root/modules.list"
for mod in virtio_pci virtio_net; do
  modprobe -S "$kver" --show-depends "$mod" > "$out/$mod.deps"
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
  done < "$out/$mod.deps"
done
(cd "$out/root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n > "$out/initramfs.gz")
printf '%s\n' "$kver" > "$out/kernel-version"
