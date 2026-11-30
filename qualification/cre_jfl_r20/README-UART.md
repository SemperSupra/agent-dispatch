# JFL R20 — Read-only local UART boot observation (not a release gate alone)

This source-specific CRE sensor helps diagnose actual Jetson Nano boot from
spare SD cards through a **local owner computer**, without modifying the
Jetson, the stock boot chain, QSPI, flash, fuses or network state.

NVIDIA Nano serial pinouts and voltage must be verified for the exact
A02/B01 carrier before connecting an appropriate **3.3 V TTL**
USB-UART adapter; do not connect a 5 V TTL interface or assume any
connector/pinout from this source-only program. Capture host should be
the existing authorized local HILDA/Agent Dispatch cell or Linux host.

## One bounded owner-local command

This tool **does not configure the local UART baud rate** or send a
single byte to the guest. The owner/local operator must independently
configure their actual host USB serial port at the bootloader's
documented baud rate using a suitable local tool before capture. The
read-only sensor itself opens with `O_RDONLY|O_NONBLOCK|O_NOCTTY`.

```sh
python3 qualification/cre_jfl_r20/local_uart.py \
  --mode physical \
  --device /dev/serial/by-id/YOUR_INSPECTED_USB_UART_ADAPTER \
  --seconds 60 --max-bytes 131072 \
  --out /private/jfl-owner-hil/NEW-UART-CAPTURE-DIR
```

The device must be a **specific, explicit** existing
`/dev/serial/by-id/` symlink that resolves to one local
`/dev/ttyUSB*` or `/dev/ttyACM*`. The tool never scans for or
automatically selects devices. An existing output directory is
refused. The raw bytes and typed JSON receipt are created with
private 0600 permissions beneath a new 0700 directory on the
*local owner host*. Do not put actual UART logs, device IDs or
closed-source firmware bytes into public GitHub Actions/chat.

Results include a SHA256 identity for the captured raw bytes, bounded
host monotonic timestamps, byte-budget/truncation status and
**untrusted content indicators** such as U-Boot banner, Linux version,
Nano model claim, PID1 or login prompt. **UART text can be faked by
the target** and does not by itself prove authenticated BootROM,
signed firmware, board identity, recovery readiness, PID1 execution,
normal NIC service, or correctness of a modified SD image.
Clock alignment/transport-byte loss remain UNKNOWN. Any buffer
truncation is a failure, never an accepted boot.

Physical **boot qualification** also requires independent R15/R16/R18
local HMAC and pinned-SSH read-only inventory of an actual accessible
Nano, real QSPI/SD recovery/stock backup, owner-controlled source
identities, three observed cold boots and a demonstrated rollback.
The CRE/VHE general importer is owned separately by VHE #12; this
source-specific UART reader is not a new one.

## Public free-tier CI

The native public workflow exercises the exact host UART capture
against a **real Linux PTY**, including valid synthetic boot-text,
missing/wrong source, spoofed banner, overwritten evidence refusal,
non-whitelisted serial device, byte truncation and timestamp
contracts. It does NOT attach a real physical Nano, public USB
device, external UART, network connection or proprietary NVIDIA
firmware. Only synthetic machine test summary may be retained.
