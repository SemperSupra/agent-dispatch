# Quest 3 VP-MMIO1 — public QEMU QTest PL011 device-model qualification

Owner [Quest 3 DLE #28](https://github.com/mark-e-deyoung/ghidra-tools/issues/28). Shared CRE instrumented-runtime adoption belongs to [CRE #4](https://github.com/mark-e-deyoung/ghidra-tools/issues/4); the ongoing VP-GDB1 full-system GDB/QMP/UART sensor has separate source/acceptance ownership. This workcell does **not** operate Quest hardware, stock firmware, Eureka board DTB, Qualcomm GENI UART, system software or a real sensor bus.

## Question and exact venue

On **native QEMU `qemu-system-aarch64 -machine virt -cpu cortex-a57 -S -accel tcg`** with no kernel/guest executable, can we independently verify a short, controlled PL011 MMIO interaction through actual QTest requests/responses, QMP state/reset, and a host serial-output effect? Use private scratch Unix sockets and serial file, owned QEMU termination, no TCP listener or target login. Public standard ubuntu-24.04 GitHub Actions only. QTest line protocol (upstream QEMU) and PL011 base `0x09000000` on generic ARM `virt` are documented; never import this address into Eureka as a physical board fact.

## Bounded contract

- Sensor `readl` is allowed only at PL011 `FR=0x09000018`, `CR=0x09000030` and peripheral-ID `PID0=0x09000fe0`.
- Actuator `writel` is allowed **only** at `CR` with `0x300` or `0x301`, and `DR=0x09000000` with `0x51` (`Q`) or `0x52` (`R`). No arbitrary MMIO write, no QMP arbitrary command, no GIC writes, no unsafe serial input. Address/width/value denial happens before sending anything to QTest.
- Protector uses independent raw evidence, fixed ordered markers, exact two-character `QR` external effect, CR register changed and restored after genuine QMP `RESET`, matching native QEMU process exit code 0; malformed/absent/duplicate or contradictory claims refuse promotion.
- The script stores QMP incoming/sent frames, QTest incoming/sent lines, original serial bytes and SHA256 digest map in `receipt.json`. First failures are retained and explicitly marked non-accepted.

## Three audience access

Humans: read this guide and the DLE, call `python3 rdte/quest3/vpmmio1_qtest_pl011.py --help` or `selftest`. Automation: `python3 rdte/quest3/vpmmio1_qtest_pl011.py run --out <new-directory>` on a disposable Linux host with `qemu-system-aarch64`; consume typed `quest3-vpmmio1-qtest-pl011/v1` JSON receipt and separate original evidence. Agents: identical bounded interface, same source and authority, no private firmware/image parameter, no authority escalation through a command string.

## Explicit non-claims / next gate

Generic QEMU PL011 effect does not establish a Meta/Eureka peripheral model, Qualcomm GENI coverage, actual IRQ routing/delivery, DMA, timing fidelity, kernel driver or Android service behavior, physical sensors/actuators, target hardware, Ghidra connection or CRE product admission. After independent original provider ZIP-byte replay, CRE #4 can consider a reusable **allowlisted QTest access adapter**, with a second unrelated peripheral model and a real guest-driver assertion as separately scoped future gates. Maintain the existing DLE/AGENTS governance and source-owner boundaries; no merge/release on CI green alone.
