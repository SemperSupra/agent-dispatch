#!/usr/bin/env python3
"""Wire the synthetic MIPS CPU to cold reset, as in pinned Malta."""
from pathlib import Path
import sys


def one(s, marker, replacement):
    if s.count(marker) != 1:
        raise ValueError(f"source anchor drift: {marker}")
    return s.replace(marker, replacement)


if __name__ == "__main__":
    path = Path(sys.argv[1])
    s = path.read_text()
    s = one(s, 'static void cre_asc_reset(void *opaque) {',
            '''/* Like Malta's main_cpu_reset, attach the standalone MIPS CPU to
 * machine reset. qdev_realize(..., NULL) alone is not a reset registration. */
static void cre_asc_cpu_reset(void *opaque)
{
    cpu_reset(CPU(opaque));
}

static void cre_asc_reset(void *opaque) {''')
    s = one(s, '    cpu_mips_clock_init(cpu);',
            '    cpu_mips_clock_init(cpu);\n    qemu_register_reset(cre_asc_cpu_reset, cpu);')
    path.write_text(s)
