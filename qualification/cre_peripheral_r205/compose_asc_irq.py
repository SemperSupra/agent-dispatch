#!/usr/bin/env python3
"""Wire the R203 synthetic ASC pending/mask/clock state to a MIPS CPU input."""
from pathlib import Path
import sys


def one(s, marker, replacement):
    if s.count(marker) != 1:
        raise ValueError(f"source anchor drift: {marker}")
    return s.replace(marker, replacement)


def compose(s):
    s = one(s, '#include "system/reset.h"',
               '#include "system/reset.h"\n#include "hw/irq.h"')
    s = one(s, '    CreAscControl control;',
               '    CreAscControl control;\n    qemu_irq tx_irq;')
    s = one(s, 'static bool cre_asc_lab_emit(void *opaque, uint8_t byte)',
               '''/*
 * Synthetic lab topology only: direct wire to MIPS HW interrupt input 2.
 * This is not a recovered FRITZ physical interrupt routing or UART timing.
 */
static void cre_asc_irq_update(CreAscLab *s)
{
    qemu_set_irq(s->tx_irq, s->control.enabled && s->control.tx_mask &&
                              s->control.tx_pending);
}

static bool cre_asc_lab_emit(void *opaque, uint8_t byte)''')
    s = one(s, '    if (cre_asc_control_write(&s->control, offset, size, value)) return MEMTX_OK;',
               '''    if (cre_asc_control_write(&s->control, offset, size, value)) {
        cre_asc_irq_update(s);
        return MEMTX_OK;
    }''')
    s = one(s, '        s->control.tx_pending = true;',
               '        s->control.tx_pending = true;\n        cre_asc_irq_update(s);')
    s = one(s, '    cre_asc_control_reset(&s->control);\n}',
               '    cre_asc_control_reset(&s->control);\n    cre_asc_irq_update(s);\n}')
    s = one(s, '    cpu_mips_irq_init_cpu(cpu);',
               '    cpu_mips_irq_init_cpu(cpu);\n    s->tx_irq = cpu->env.irq[2];')
    s = one(s, '    cre_asc_control_reset(&s->control);\n    qemu_register_reset(cre_asc_reset, s);',
               '    cre_asc_control_reset(&s->control);\n    cre_asc_irq_update(s);\n    qemu_register_reset(cre_asc_reset, s);')
    return s


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_text(compose(path.read_text()))
