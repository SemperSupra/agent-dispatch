# CRE GPU R01 — independent Mesa CPU raster execution

Owned R01 roadmap: [GPU R01 DLE](https://github.com/mark-e-deyoung/ghidra-tools/issues/27). Independent workcell from [Go CPU compute/pixel oracle](https://github.com/SemperSupra/agent-dispatch/pull/1192), existing JFL #1094 PTX subset and native Tegra QEMU device experiments.

This experiment *actually executes* an OpenGL triangle draw through Mesa's CPU-only OSMesa raster implementation on a standard public Ubuntu GitHub-hosted free runner, retains PPM/PNG, and independently checks the geometry using a second Python implementation and adversarial mutations.

It is **not** Tegra/NVIDIA Maxwell instruction execution, a source-built native GPU driver, GPU silicon performance, a shader ISA decoder or physical hardware. The OSMesa library is an open-source host software renderer installed by Ubuntu packages; compiler and library versions must be retained. No private images, firmware, keys or owner hardware are involved.

## Reproduction on a local Linux host with OSMesa development headers

```sh
mkdir -p out/mesa
cc -std=c11 -O2 -Wall -Wextra -Werror \
  qualification/cre_gpu_r01/mesa/triangle_osmesa.c -lOSMesa -lm -o out/mesa/mesa-triangle-bin
LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe \
  out/mesa/mesa-triangle-bin out/mesa/triangle-mesa.ppm out/mesa/renderer.txt
python3 qualification/cre_gpu_r01/mesa/verify_mesa.py out/mesa
```

The output includes actual RGB `triangle-mesa.ppm`, viewable `triangle-mesa.png`, exact renderer ID/version, full-pixel geometric verdict, four refused corruption controls, output SHA-256 and public runner provenance. Exit nonzero on hardware renderer detection, wrong image geometry, invalid dimensions, or unrefused tampering.

The canonical public workflow is `.github/workflows/cre-gpu-r01-mesa-render.yml`. It uses public apt sources and no credentials. Next stage: differential comparison against CPU reference output, and only then against genuine virtual GPU execution when available. Do not equate Mesa software pixels with Tegra GPU instruction execution.
