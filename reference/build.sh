set -euo pipefail
deps(){ sudo apt-get -qq update; sudo apt-get -qq install -y --no-install-recommends "$@" >/tmp/packages; }
case "$1" in
renderer)
 deps meson ninja-build libdrm-dev libvulkan-dev libegl-dev libgles-dev libx11-dev libwayland-dev libgl-dev libxfixes-dev libxcb1-dev libxrandr-dev libxext-dev libxrender-dev libgbm-dev libstb-dev
 sha=d13e5bf96b75fd98e2c42a4c269cc86cde543bfb
 echo "$sha"
 curl -fsSL --retry 3 "https://codeload.github.com/google/gfxstream/tar.gz/$sha" -o gfx.tgz
 sha256sum gfx.tgz
 mkdir gfx; tar xf gfx.tgz -C gfx --strip-components=1
 CC=clang CXX=clang++ meson setup build gfx --buildtype=plain -Ddefault_library=shared -Dgfxstream-build=host --prefix="$PWD/stage"
 ninja -C build -j3 install
 find stage -type f | sort
 find build -name 'libgfxstream_backend.so*' -type f -exec sha256sum {} \;
 ;;
ffi)
 cargo search rutabaga_gfx --limit 8
 cargo info rutabaga_gfx_ffi || true
 cargo info rutabaga_gfx
 find ~/.cargo/registry/src -name '*rutabaga*.h' -print
 ;;
device)
 docker run --rm debian:sid-slim bash -ec 'apt-get -qq update; apt-cache search "rutabaga|gfxstream"; apt-get -qq install -y --no-install-recommends qemu-system-arm qemu-system-gui >/tmp/log; qemu-system-aarch64 --version; qemu-system-aarch64 -device help|grep -E "virtio-gpu|rutabaga"; qemu-system-aarch64 -device virtio-gpu-rutabaga,help'
 ;;
egl)
 deps libegl1-mesa-dev libgles2-mesa-dev libgl1-mesa-dri
 gcc reference/egl.c -o /tmp/probe -lEGL -lGLESv2
 EGL_PLATFORM=surfaceless LIBGL_ALWAYS_SOFTWARE=1 /tmp/probe
 ;;
esac