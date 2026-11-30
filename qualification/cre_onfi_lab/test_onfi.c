/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "onfi_discovery.h"
#include <assert.h>

static uint64_t rd(CreOnfi *s)
{
    uint64_t n = 0;
    assert(cre_onfi_read(s, CRE_NAND_DATA, 1, &n));
    return n;
}
static void wr(CreOnfi *s, unsigned addr, unsigned value)
{
    assert(cre_onfi_write(s, addr, 1, value));
}
static void parameter(CreOnfi *s, uint8_t *p)
{
    wr(s, 0, 0xec); wr(s, 1, 0);
    for (unsigned n=0; n<256; ++n) p[n] = (uint8_t)rd(s);
    for (unsigned n=0; n<512; ++n) assert(rd(s) == p[n%256]);
}
int main(void)
{
    CreOnfi s;
    uint8_t page[256], again[256];
    uint64_t n = 0;
    cre_onfi_init(&s);
    wr(&s,0,0xff); wr(&s,0,0x70); assert(rd(&s)==0x40);
    wr(&s,0,0x90); wr(&s,1,0x20);
    for (unsigned i=0; i<4; ++i) assert(rd(&s)==(uint8_t)"ONFI"[i]);
    assert(!cre_onfi_read(&s,2,1,&n));
    parameter(&s,page);
    assert(!memcmp(page,"ONFI",4));
    assert(page[80]==0 && page[81]==8 && page[84]==64);
    assert(cre_onfi_crc(page,254)==(uint16_t)(page[254] | page[255]<<8));
    assert(!cre_onfi_write(&s,0,1,0x80)); /* no program */
    wr(&s,0,0x70); assert(rd(&s)==0x41);
    assert(!cre_onfi_write(&s,2,1,0x11)); /* no data write */
    wr(&s,0,0x90); assert(!cre_onfi_write(&s,1,1,0)); /* no fabricated part ID */
    assert(!cre_onfi_write(&s,0,4,0xff)); /* wrong width */
    wr(&s,0,0xff);
    assert(!cre_onfi_read(&s,2,1,&n)); /* no stale data */
    wr(&s,0,0xff); wr(&s,0,0x70); assert(rd(&s)==0x40);
    parameter(&s,again);
    assert(!memcmp(page,again,256));
    return 0;
}
