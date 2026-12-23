#!/usr/bin/env python3
"""Independent mock state/control-flow check of emitted MIPS guest.

This is not QEMU execution; native qualification is qualify_asc_irq.py.
"""
import struct
import tempfile
from pathlib import Path
from qualify_asc_irq import guest_bios


def need(condition, label):
    if not condition:
        raise ValueError(label)


def run(words, fault=None):
    regs = [0] * 32
    enabled, pending, mask, cause, pc = 1, 0, 0, 0, 0
    output = []
    for _ in range(500):
        need(0 <= pc < len(words), "guest pc bounds")
        ins = words[pc]
        op, rs, rt, imm = ins >> 26, (ins >> 21) & 31, (ins >> 16) & 31, ins & 65535
        nxt = pc + 1
        if ins in (0, 0x0000000f, 0x000000c0):
            pass
        elif op == 15:
            regs[rt] = imm << 16
        elif op == 9:
            regs[rt] = (regs[rs] + (imm if imm < 32768 else imm - 65536)) & 0xffffffff
        elif op == 12:
            regs[rt] = regs[rs] & imm
        elif op in (4, 5):
            cond = (regs[rs] == regs[rt]) if op == 4 else (regs[rs] != regs[rt])
            need(words[pc + 1] == 0, "branch delay slot")
            nxt = pc + 1 + (imm if imm < 32768 else imm - 65536) if cond else pc + 2
            if nxt == pc:
                return bytes(output)
        elif op in (43, 40):
            need(regs[rs] == 0xbe000000, "synthetic MMIO alias")
            value = regs[rt]
            if op == 40:
                need(imm == 0x23 and enabled and value < 256, "TX byte")
                pending = 1
                output.append(value)
            elif imm == 0:
                enabled = value != 0
            elif imm == 0xf4:
                mask = int(value != 0)
            elif imm == 0xf8:
                if fault != "w1c":
                    pending = 0
            else:
                raise ValueError("unexpected word store")
            cause = 0x400 if (enabled or fault == "gate") and (mask or fault == "mask") and pending else 0
            if fault == "never_signal":
                cause = 0
        elif op == 35:
            need(regs[rs] == 0xbe000000, "synthetic MMIO alias")
            regs[rt] = {0: 256 if enabled else 2, 0xf4: mask, 0xf8: pending}[imm]
        elif ins == 0x400b6800:
            regs[11] = cause
        else:
            raise ValueError(f"unmodeled instruction {ins:#x}")
        pc = nxt
    raise ValueError("bounded mock execution exceeded")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "guest.bin"
        checks = guest_bios(path)
        data = path.read_bytes()
        words = struct.unpack(">" + str(len(data) // 4) + "I", data)
    need(len(checks) == 19, "source assertion count")
    need(run(words) == b"ABCP", "positive control")
    for fault in ("never_signal", "mask", "gate", "w1c"):
        recovered = run(words, fault)
        need(recovered == b"A", fault)
        print(f"mock negative {fault} detected before completion")
    print("PASS_MOCK_GUEST_19_ASSERTIONS_4_FAULTS (not native)")


if __name__ == "__main__":
    main()
