#!/usr/bin/env python3
"""Patch exact R203-reset-corrected synthetic EIP97 QEMU wrapper."""
from pathlib import Path
import sys
def one(s,a,b):
    if s.count(a)!=1: raise ValueError("anchor drift: "+a)
    return s.replace(a,b)
def compose(s):
    s=one(s,'#include "eip97_core.h"','#include "eip97_core.h"\n#include "desc.h"')
    s=one(s,'    CreEIP97LabState state;','    CreEIP97LabState state;\n    CreDesc desc;')
    s=one(s,'    if (cre_eip97_read(&s->state, offset, size, data)) {','''    if (cre_desc_in_range(offset)) {
        if (cre_desc_read(&s->desc, offset, size, data)) return MEMTX_OK;
        qemu_log_mask(LOG_GUEST_ERROR, "CRE_DESC_REFUSED_READ\\n");
        return MEMTX_ERROR;
    }
    if (cre_eip97_read(&s->state, offset, size, data)) {''')
    s=one(s,'    if (cre_eip97_write(&s->state, offset, size, value)) {','''    if (cre_desc_in_range(offset)) {
        if (cre_desc_write(&s->desc, offset, size, value, s->state.synthetic_clock)) return MEMTX_OK;
        qemu_log_mask(LOG_GUEST_ERROR, "CRE_DESC_REFUSED_WRITE\\n");
        return MEMTX_ERROR;
    }
    if (cre_eip97_write(&s->state, offset, size, value)) {''')
    s=one(s,'    cre_eip97_reset(&s->state);\n}', '    cre_eip97_reset(&s->state);\n    cre_desc_reset(&s->desc);\n}')
    s=one(s,'    cre_eip97_reset(&s->state);\n    qemu_register_reset','    cre_eip97_reset(&s->state);\n    cre_desc_reset(&s->desc);\n    qemu_register_reset')
    return s
if __name__=="__main__":
    p=Path(sys.argv[1]);p.write_text(compose(p.read_text()))
