/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "contract.inc"
#define PAGE UINT64_C(0x80010000)
#define BASE 0x20080010U
static void refuse(uint64_t page, uint32_t base, uint32_t cmd, const char *why)
{
    uint64_t addr=1;
    size_t size=1;
    const char *r=cre_r72_admit(page,base,cmd,&addr,&size);
    assert(r && !strcmp(r,why) && !addr && !size);
}
static void put(uint8_t *p,uint32_t v)
{
    for(unsigned i=0;i<4;i++) p[i]=(uint8_t)(v>>(i*8));
}
int main(void)
{
    uint64_t addr;size_t bytes;
    uint8_t buf[128]={0};
    assert(!cre_r72_admit(PAGE,BASE,1,&addr,&bytes) && addr==PAGE && bytes==8);
    assert(!cre_r72_admit(PAGE,BASE,16,&addr,&bytes) && bytes==128);
    puts("PASS admitted_bounds");
    refuse(0,BASE,1,"disabled");
    refuse(PAGE,BASE,0,"command");
    refuse(PAGE,BASE,17,"command");
    refuse(PAGE,BASE,0x100001,"command");
    refuse(PAGE,BASE,0x10000,"command");
    puts("PASS command_refusal");
    refuse(PAGE,0x30080010,1,"aperture");
    refuse(PAGE,0x00080010,1,"aperture");
    refuse(PAGE,0x21080010,1,"page_mismatch");
    refuse(PAGE,BASE+1,1,"page_mismatch");
    puts("PASS aperture_and_address");
    refuse(PAGE+1,BASE,1,"host_page");
    refuse(UINT64_C(0x57000000),0x20057000,1,"host_page");
    refuse(UINT64_C(0x10000000000),BASE,1,"host_page");
    puts("PASS host_page_refusal");
    put(buf,7);assert(cre_r72_shape(buf,1));
    uint64_t h=cre_r72_fingerprint(buf,8);
    put(buf,11);assert(cre_r72_shape(buf,1)&&cre_r72_fingerprint(buf,8)!=h);
    puts("PASS content_sensitive_channel");
    put(buf,(2U<<26)|(128U<<18)|(3U<<14)|0x2000|5);
    put(buf+8,7);put(buf+16,11);assert(cre_r72_shape(buf,3));
    assert(!cre_r72_shape(buf,2));
    puts("PASS group_length");
    put(buf+12,1);assert(!cre_r72_shape(buf,3));put(buf+12,0);
    put(buf+8,0x1000);assert(!cre_r72_shape(buf,3));
    put(buf+8,0x2000|(1U<<26));assert(!cre_r72_shape(buf,3));
    puts("PASS malformed_descriptors");
    memset(buf,0,sizeof(buf));assert(cre_r72_shape(buf,16));
    assert(!cre_r72_shape(buf,0)&&!cre_r72_shape(buf,17));
    puts("PASS shape_resource_bound");
    return 0;
}
