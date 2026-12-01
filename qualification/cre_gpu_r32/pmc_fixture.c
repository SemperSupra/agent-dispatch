/* SPDX-License-Identifier: MIT */
#include "fixture_adapter.h"
#include <assert.h>
#include <stdio.h>
#include <inttypes.h>
#include <errno.h>
#include <pmc.h>
#include <tegra_def.h>
extern int plat_sip_handler(uint32_t,uint64_t,uint64_t,uint64_t,uint64_t,const void*,void*,uint64_t);
static unsigned reads,writes,invalid;
static uint32_t clock_control=0x12345678,blink=0xa5a5a5a5;
uint32_t mmio_read_32(uintptr_t addr) {
    reads++;
    if(addr==TEGRA_PMC_BASE+0x1a8) return clock_control;
    if(addr==TEGRA_PMC_BASE+0x40) return blink;
    invalid++;return 0;
}
void mmio_write_32(uintptr_t addr,uint32_t value) {
    writes++;
    if(addr==TEGRA_PMC_BASE+0x40){blink=value;return;}
    invalid++;
}
static void run(const char *name,uint32_t fid,uint64_t op,uint64_t off,uint64_t val,
                uint64_t flags,int status,uint64_t x1,unsigned rd,unsigned wr) {
    struct fixture_context ctx={{0,0x55,0,0}};
    uint32_t prev=blink,prev_clock=clock_control;
    reads=writes=invalid=0;
    int actual=plat_sip_handler(fid,op,off,val,0,NULL,&ctx,flags);
    bool ok=actual==status&&ctx.x[1]==x1&&reads==rd&&writes==wr&&invalid==0
        &&clock_control==prev_clock&&blink==(wr?(uint32_t)val:prev);
    printf("{\"case\":\"%s\",\"status\":%d,\"x1\":%" PRIu64 ",\"reads\":%u,\"writes\":%u,\"mmio_outside_fixture\":%s,\"pass\":%s}\n",
       name,actual,ctx.x[1],reads,writes,invalid?"true":"false",ok?"true":"false");
    assert(ok);
}
int main(void) {
    const uint32_t fid=0xc2fffe00;
    run("read_clock",fid,0xaa,0x1a8,0,1,0,0x12345678,1,0);
    run("read_blink",fid,0xaa,0x40,0,1,0,0xa5a5a5a5,1,0);
    run("write_blink",fid,0xbb,0x40,0x10203040,1,0,0x55,0,1);
    run("read_after_write",fid,0xaa,0x40,0,1,0,0x10203040,1,0);
    run("misaligned",fid,0xaa,0x41,0,1,-EINVAL,0x55,0,0);
    run("out_of_range",fid,0xaa,TEGRA_PMC_SIZE,0,1,-EINVAL,0x55,0,0);
    run("invalid_op",fid,0xab,0x40,0,1,-EINVAL,0x55,0,0);
    run("other_fid",0x84000000,0xaa,0x40,0,1,-ENOTSUP,0x55,0,0);
    run("newer_fid",0xc200fe00,0xaa,0x40,0,1,-ENOTSUP,0x55,0,0);
    run("secure_only",fid,0xaa,PMC_SCRATCH1,0,1,-EFAULT,0x55,0,0);
    run("secure_caller",fid,0xaa,0x40,0,0,-1,0x55,0,0);
    return 0;
}
