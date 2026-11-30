# WRT3200 R22 — actual original 88W8964 HostCmd handler precondition exploration

This is a **real original instruction execution** step toward independently generated WRT3200 radio firmware, not a full HostCmd service or a hardware/mesh experiment.

Previous source-built R21 [public PR #1170](https://github.com/SemperSupra/agent-dispatch/pull/1170) produced own ARMv7 dispatcher ELF/BIN, four actual firmware helper instruction-vs-own comparisons, and 20 negative packet controls. **F3 remains incomplete** because the true original 88W8964 command handler `0x37f58` has runtime/global-state and caller contracts not yet accepted.

The R22 probe downloads the exact public `kaloz/mwlwifi@db97edf20fadea2617805006f5230665fadc6a8c` firmware blob (451040 bytes, SHA256 `ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751`) ephemerally on a public GitHub-hosted Ubuntu runner, verifies downloader framing and executes the *real original ARM handler entry point* under pinned Unicorn 2.1.4 with 12 bounded register-argument candidate arrangements. Each experiment uses only a synthetic 16-byte BBP request, zeroed hypothetical runtime memory, a mocked MMIO test cell and a sentinel return PC.

This makes the **first unmapped bus/device access, handler reachability, packet state changes and whether a direct call returns** independently observable. It does *not* prove that the hypothetical register arrangements are valid actual driver/scheduler ABI, nor does it re-create the firmware's real global state. In particular: original firmware `0x37f58` code entry success is not proof that the complete host command status/response, PCIe doorbell and IRQ, command completion, runtime lifecycle, or all wireless services are correct.

The result may be a useful negative/UNKNOWN. Even on a passing experiment, `source_built_handler_differential=false`, `native_driver_or_pcie_executed=false`, `full_original_handler_execution_proven=false`, and `firmware_replaced=false` remain mandatory. Do not promote this run into F3/F4 acceptance without independent end-to-end equivalence.

No physical routers, RF transmissions, board calibration, driver/kernel mutation, vendor firmware redistribution, private hypotheses, credentials or private GitHub Actions minutes are involved. Only a derived JSON receipt is kept; original firmware bytes are never published.

**Next priority:** Read the first genuinely unsupported original-handler dependency and establish a source-anchored function signature and real dispatcher precondition, then pair the R21 source-built command endpoint with an exact original-handler response/status/side-effect differential. If runtime init is required, solve only the minimum real firmware global-state setup that makes the comparison falsifiable.
