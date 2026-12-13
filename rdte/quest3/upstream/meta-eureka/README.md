# Public Meta Eureka DT overlay fixture slice (B0-E2A)

These eight source files are **verbatim GPL-2.0 source files** from
[`facebookincubator/oculus-linux-kernel` commit `dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f`](https://github.com/facebookincubator/oculus-linux-kernel/tree/dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f),
under `arch/arm64/boot/dts/oculus/eureka/`. Exact owning Eureka Git tree:
`e0a13073657bc747409f297dc46efe422e21e790`.

Source-file SPDX notices were retained without edits. The test script in
`../../b0e2a_eureka_overlay_compile.py` checks each Git blob SHA-1 against
the original observed official public source identity before running native
device-tree compiler `dtc -@`.

The eight overlays **have no C preprocessor includes**, enabling bounded
isolated DTBO compilation. They still reference base-DTB phandle labels
(`&wlan`, `&fan`, `&cypd3177`); those unresolved references belong in
DTBO fixups, and this workcell does NOT apply these overlays to a production
base tree or establish a real board/boot configuration.

The five remaining Eureka overlay variants with external dependencies,
full base `eureka.dts` and transitive Anorak/includes/Kconfig build
are separate B0-E2B qualification. Retain the original B0-E1 31-source
manifest in [CRE/Quest3 DLE #28](https://github.com/mark-e-deyoung/ghidra-tools/issues/28)
rather than creating a parallel registry.
