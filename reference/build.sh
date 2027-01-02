set -euo pipefail
deps(){ sudo apt-get -qq update; sudo apt-get -qq install -y --no-install-recommends "$@" >/tmp/packages; }
 deps gcc-aarch64-linux-gnu libc6-dev-arm64-cross cpio meson ninja-build libdrm-dev libvulkan-dev libegl-dev libgles-dev libx11-dev libwayland-dev libgl-dev libxfixes-dev libxcb1-dev libxrandr-dev libxext-dev libxrender-dev libgbm-dev libstb-dev libglm-dev libpixman-1-dev libfdt-dev libglib2.0-dev python3-venv libslirp-dev libepoxy-dev libxkbcommon-dev libgl1-mesa-dri mesa-vulkan-drivers
 sha=d13e5bf96b75fd98e2c42a4c269cc86cde543bfb
 echo "$sha"
 curl -fsSL --retry 3 "https://codeload.github.com/google/gfxstream/tar.gz/$sha" -o gfx.tgz
 echo 'b2d932c0f04fa73d922eec30fe565cb1a5763e6c106a57663621d4b166892028  gfx.tgz' | sha256sum -c -
 mkdir gfx; tar xf gfx.tgz -C gfx --strip-components=1
 CC=clang CXX=clang++ meson setup build gfx --libdir=lib --buildtype=plain -Ddefault_library=shared -Dgfxstream-build=host --prefix="$PWD/stage"
 ninja -C build -j4 install > /tmp/compile || { tail -60 /tmp/compile; exit 1; }
 find stage -type f | sort
 find build -name 'libgfxstream_backend.so*' -type f -exec sha256sum {} \;

 export PKG_CONFIG_PATH="$PWD/stage/lib/pkgconfig"
 export LD_LIBRARY_PATH="$PWD/stage/lib"
 export LIBGL_ALWAYS_SOFTWARE=1 EGL_PLATFORM=surfaceless
 sha=481477db08f02c1067011393c43551ee469a5eee
 echo "$sha"
 curl -fsSL --retry 3 "https://codeload.github.com/magma-gpu/rutabaga_gfx/tar.gz/$sha" -o ru.tgz
 echo '8d925a54022724120edd0f921c3bd6e081d5952aed3209506e7acbd3635812b9  ru.tgz' | sha256sum -c -
 mkdir ru;tar xf ru.tgz -C ru --strip-components=1
 cargo build --manifest-path ru/ffi/Cargo.toml --features gfxstream --target-dir "$PWD/rbuild"
 cp rbuild/debug/librutabaga_gfx_ffi.so stage/lib/
 ln -s librutabaga_gfx_ffi.so stage/lib/librutabaga_gfx_ffi.so.0
 mkdir -p stage/include/rutabaga_gfx
 cp ru/ffi/src/include/rutabaga_gfx_ffi.h stage/include/rutabaga_gfx/
 printf 'prefix=%s/stage\nName: rutabaga_gfx_ffi\nDescription: local Rutabaga\nVersion: 0.1.90\nLibs: -L${prefix}/lib -lrutabaga_gfx_ffi\nCflags: -I${prefix}/include\n' "$PWD" >stage/lib/pkgconfig/rutabaga_gfx_ffi.pc
 sha256sum stage/lib/*.so
 gcc reference/caps.c $(pkg-config --cflags --libs rutabaga_gfx_ffi) -o cap
 ldd ./cap | tee out/linked
 if grep -q 'not found' out/linked; then exit 1;fi
 timeout 45 ./cap zero >out/zero 2>&1 || { cat out/zero; exit 1; }
 cat out/zero
 result=0; timeout 60 ./cap >out/android 2>&1 || result=$?
 cat out/android
 bash reference/qemu.sh
 bash reference/guest.sh
 mkdir runtime vulkan
 cp -L stage/lib/libgfxstream_backend.so.0 stage/lib/librutabaga_gfx_ffi.so.0 qb/qemu-system-aarch64 runtime/
 strip runtime/*
 cp qemu-10.2.0/COPYING runtime/
 cp -L /usr/lib/x86_64-linux-gnu/libvulkan_lvp.so vulkan/
 cp /usr/share/vulkan/icd.d/lvp*json vulkan/
 cp /usr/share/doc/mesa-vulkan-drivers/copyright vulkan/
 sha256sum runtime/* vulkan/* | tee out/runtime.sha256
 exit "$result"
