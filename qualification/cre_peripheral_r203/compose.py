#!/usr/bin/env python3
"""Patch exact public synthetic lab wrappers in ephemeral QEMU source only."""
from pathlib import Path
import sys

def one(s, marker, replacement):
    if s.count(marker) != 1:
        raise ValueError('source anchor drift: '+marker)
    return s.replace(marker, replacement)

def asc(s):
    s=one(s,'#include "cre_asc_tx.h"','#include "cre_asc_tx.h"\n#include "asc_control.h"\n#include "system/reset.h"')
    s=one(s,'    CharFrontend chr;','    CharFrontend chr;\n    CreAscControl control;')
    s=one(s,'    if (cre_asc_tx_read(offset, size, data)) {','    CreAscLab *s = opaque;\n    if (cre_asc_control_read(&s->control, offset, size, data)) return MEMTX_OK;\n    if (offset == CRE_ASC_TX_FSTAT && size == 4 && !s->control.enabled) { *data = 0; return MEMTX_OK; }\n    if (cre_asc_tx_read(offset, size, data)) {')
    s=one(s,'    if (cre_asc_tx_write(offset, size, value, cre_asc_lab_emit, opaque)) {','    CreAscLab *s = opaque;\n    if (cre_asc_control_write(&s->control, offset, size, value)) return MEMTX_OK;\n    if (s->control.enabled && cre_asc_tx_write(offset, size, value, cre_asc_lab_emit, opaque)) {\n        s->control.tx_pending = true;')
    s=one(s,'static void cre_asc_lab_init(MachineState *machine)','static void cre_asc_reset(void *opaque) {\n    CreAscLab *s = opaque;\n    cre_asc_control_reset(&s->control);\n}\n\n#include "cre_onfi_lab.inc"\n\nstatic void cre_asc_lab_init(MachineState *machine)')
    s=one(s,'    memory_region_add_subregion(get_system_memory(), CRE_ASC_LAB_BASE, &s->io);','    memory_region_add_subregion(get_system_memory(), CRE_ASC_LAB_BASE, &s->io);\n    cre_asc_control_reset(&s->control);\n    qemu_register_reset(cre_asc_reset, s);\n    cre_onfi_lab_init(machine);')
    return s

def eip(s):
    s=one(s,'#include "eip97_core.h"','#include "eip97_core.h"\n#include "system/reset.h"')
    s=one(s,'static void cre_eip97_lab_init(MachineState *machine)','static void cre_eip97_lab_reset(void *opaque) {\n    CreEIP97Model *s=opaque;\n    cre_eip97_reset(&s->state);\n}\n\nstatic void cre_eip97_lab_init(MachineState *machine)')
    s=one(s,'    cre_eip97_reset(&s->state);\n    if (!diag)', '    cre_eip97_reset(&s->state);\n    qemu_register_reset(cre_eip97_lab_reset, s);\n    if (!diag)')
    return s

if __name__=='__main__':
    p=Path(sys.argv[2]); mode=sys.argv[1]; s=p.read_text(); p.write_text({'asc':asc,'eip':eip}[mode](s))
