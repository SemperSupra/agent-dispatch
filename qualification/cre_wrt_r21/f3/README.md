# WRT R21 — independent source-built HostCmd/BBP vertical slice

**This lane exists to make replacement WRT3200ACM firmware, not MeshBridge or a generic CRE sensor catalog.**

R20 already proved independently authored ARMv7 BBP helper behavior against actual original 88W8964 firmware instruction execution. R21 extends the code to a **source-built ARMv7 host command dispatcher** consuming an exact `mwlwifi` driver-shaped 16-byte `HOSTCMD_CMD_BBP_REG_ACCESS (0x001a)` buffer and yielding a response-shaped packet. Original 88W8964 helper instructions run as differential oracle on the same input MMIO state.

## Exact public evidence anchors

- `kaloz/mwlwifi@db97edf20fadea2617805006f5230665fadc6a8c` host source: `hif/hostcmd.h`, `hif/fwcmd.c` and `hif/pcie/pcie.c`.
- Exact vendor original `bin/firmware/88W8964.bin`: **451040 bytes**, SHA256 `ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751`, 855 load records and one terminal; bytes downloaded ephemerally to the public disposable runner and never uploaded/persisted.
- Source-declared wire ABI: common header 8 bytes, cmd at +0, length +2, seq +4, macid +5, result +6; action u16 at +8, BBP offset u16 +10, value u8 +12, reserved 3 bytes. Driver waits for command ID `0x8000 | cmd`.
- Original firmware helper calls: read `0x7bf0`, write `0x7c14`, the bounded index `0x83` mapping to synthetic MMIO address `0xA000420C`. **Actual original handler `0x37f58` full preconditions/response finalizer have not been reconstructed here.**

## Independent production code and execution

`hostcmd-bbp.S` is original Apache-2.0 ARMv7-A code, not a disassembly copy or vendor-derived binary. `compare.py` assembles/links standalone ARM ELF and raw BIN, emits SHA256 + sizes + symbols, constructs driver-layout request packets, executes source-built dispatcher+helpers in pinned Unicorn 2.1.4, separately executes actual original 88W8964 helper instructions, and compares MMIO event/effect for four permitted cases. Both normal read and write must produce driver-shaped command+status responses, and 20 invalid packet/index/action/reserved combinations must refuse before memory effects.

**Critical distinction:** Source-declared packet layout and driver polling expectation do not prove real host-driver execution, original command handler finalizer semantics, PCIe doorbell or IRQ behavior. Our deliberate fail-closed error policy is not a claim of OEM behavior. The original packet **handler** at `0x37f58` is *not* executed/differentially compared in R21: this is **F3 partial**, not F3 acceptance. Successful candidate is **not** a firmware image. This run must report `f3_complete=false`, `generated_full_firmware=false`, `real_radio_or_router_executed=false`.

## Reproduce on public-safe Linux

```sh
sudo apt-get install -y binutils-arm-none-eabi python3-venv
python3 -m venv /tmp/wrt-r21-venv
/tmp/wrt-r21-venv/bin/pip install unicorn==2.1.4
WRT_R21_OUT=/tmp/wrt-r21 /tmp/wrt-r21-venv/bin/python qualification/cre_wrt_r21/f3/compare.py
```

Only publish `f3-partial-receipt.json` and our own ELF/BIN. No restricted bytes, no physical flash, RF, calibration, live host or actual CRE policy connections.

## Next F3 then F4 (do not substitute more source surveys)

**R22:** Dynamically execute original `0x37f58` host-command handler with source-grounded packet pointer/global state preconditions; recover its finalizer, response result/command bit and side effects, compare to our original source-built dispatcher. Continue into real driver execution through evidence-backed virtual PCIe/DMA/doorbell and IRQ/timeout. Record first *actual* unsupported device access as a falsifier and add only the needed emulation.

**F4:** Independently author startup, vector/linker/memory image framing, service/dispatcher table, loader-compatible checksums and cold/warm lifecycle; never include original vendor instructions in shipped ELF/BIN or overwrite board-specific calibration data. Physical effects require a separate HIL gate.
