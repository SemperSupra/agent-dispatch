# CRE GPU R01 — actual cross-run software-rendering differential

Authoritative task: [GPU R01 DLE](https://github.com/mark-e-deyoung/ghidra-tools/issues/27). This *consumer* does not rebuild or invent source evidence. It takes two actual successful public free-tier GHA artifacts from independent implementations and compares them:

1. Go stdlib numerical/pixel oracle: [run 46435632558](https://github.com/SemperSupra/agent-dispatch/actions/runs/46435632558), artifact 15386728784, PPM SHA `cc65f325dfdcea861ed5f344ed3e6a19945cf3f4c4aac8a398b3941cc2cdb837`.
2. OSMesa/llvmpipe CPU OpenGL rendering: [run 46435944216](https://github.com/SemperSupra/agent-dispatch/actions/runs/46435944216), artifact 15387362374, PPM SHA `9c4a27a0ff7a26c43390ed960a94c0f8bdbcddd9058743ad770fc716bb3dc56e`.

Both use 128x96 triangles and exact core colors. Actual edge-pixel fill convention may differ; compare strict interior and background pixels with color tolerance one, record all exact mismatches without hiding them. Fail if core geometry differs. Run five intentional corruption/identity negatives. Produce a PNG side-by-side montage, a highlighted difference PNG and a structured JSON verdict.

## Reproduce from hydrated artifacts

```sh
python3 qualification/cre_gpu_r01/differential/compare.py \
  --reference inputs/reference/triangle.ppm \
  --mesa inputs/mesa/triangle-mesa.ppm \
  --out out/differential
```

Source-adjacent interface usable by human, deterministic automation and agent. Artifacts are available via the public source repo's `actions/download-artifact@v4` cross-run read-only API. No private source, device secrets, cloud GPU allocation, external credentials, paid minutes, hardware modification or release authority. This is **two independent host CPU render backends**; it does not imply executed Maxwell instructions, Tegra device semantics or physical silicon fidelity.
