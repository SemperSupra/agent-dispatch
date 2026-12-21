set -eu
curl -fsSL --retry 2 https://download.qemu.org/qemu-10.2.0.tar.xz -o q.tar.xz
echo '9e30ad1b8b9f7b4463001582d1ab297f39cfccea5d08540c0ca6d6672785883a  q.tar.xz'|sha256sum -c -
tar xf q.tar.xz
mkdir qb
cd qb
../qemu-10.2.0/configure --target-list=aarch64-softmmu --without-default-features --enable-pixman --enable-tcg --enable-rutabaga-gfx --enable-fdt=system --disable-docs --disable-werror --extra-cflags=-${OPT} >/tmp/config 2>&1 || { tail -35 /tmp/config; exit 1; }
ninja -j4 qemu-system-aarch64 >/tmp/qbuild 2>&1 || { tail -35 /tmp/qbuild; exit 1; }
python3 - <<'PY' >../out/compiler
import json,re,collections
rows=json.load(open('compile_commands.json'))
print(collections.Counter(tuple(re.findall(r'(?<!\S)-O[0123sg]',x['command'])) for x in rows))
for x in rows:
 if x['file'].endswith(('virtio-gpu-rutabaga.c','cpu-exec.c')): print(x['file'],re.findall(r'(?<!\S)-O[0123sg]',x['command']))
PY
cat ../out/compiler
q=./qemu-system-aarch64
$q --version
sha256sum "$q"
$q -device virtio-gpu-rutabaga-pci,help >../out/device 2>&1
grep x-gfxstream-gles ../out/device
grep x-gfxstream-composer ../out/device
printf '%s\n' '{"execute":"qmp_capabilities"}' '{"execute":"query-status"}' '{"execute":"quit"}' | timeout 50 "$q" -machine virt -cpu cortex-a57 -nodefaults -nic none -display none -S -device virtio-gpu-rutabaga-pci,x-gfxstream-gles=on,x-gfxstream-composer=on,hostmem=256M -qmp stdio >../out/qmp
grep prelaunch ../out/qmp
