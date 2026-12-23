/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "cre_onfi_discovery.h"
#include <stdio.h>
#include <stdlib.h>
static unsigned checks;
#define CHECK(p) do { ++checks; if (!(p)) { fprintf(stderr, "FAIL line=%d check=%u\n", __LINE__, checks); exit(2); } } while (0)
static void wr(CreOnfi *s, unsigned off, unsigned v) { CHECK(cre_onfi_write(s, off, 1, v)); }
static unsigned rd(CreOnfi *s) { uint64_t v=999; CHECK(cre_onfi_read(s,2,1,&v)); CHECK(v<256); return (unsigned)v; }
static void no_read(CreOnfi *s) { uint64_t v=999; CHECK(!cre_onfi_read(s,2,1,&v)); CHECK(v==0); }
static void failed(CreOnfi *s) { wr(s,0,0x70); CHECK(rd(s)==0x41); }
static void ready(CreOnfi *s) { wr(s,0,0x70); CHECK(rd(s)==0x40); }
static void address(CreOnfi *s, unsigned row, unsigned col) {
    wr(s,0,0); wr(s,1,col&255); wr(s,1,(col>>8)&255);
    wr(s,1,row&255); wr(s,1,(row>>8)&255); wr(s,1,(row>>16)&255);
}
static void open_page(CreOnfi *s, unsigned row, unsigned col) { address(s,row,col); wr(s,0,0x30); }
static void expect_byte(CreOnfi *s, unsigned row, unsigned col) {
    /* independent decomposition: 73 * 256 contributes 0 mod 256 */
    unsigned want=((col%256)*73u + col/256 + row*37u + 90u)%256;
    CHECK(rd(s)==want);
}
int main(void) {
    CreOnfi s;
    uint8_t param[256];
    cre_onfi_init(&s); memcpy(param,s.page,sizeof(param));
    for(unsigned row=0; row<2; ++row){
        open_page(&s,row,0);
        for(unsigned col=0;col<2112;++col) expect_byte(&s,row,col);
        no_read(&s);failed(&s);
        for(unsigned col=0;col<2112;++col){
            open_page(&s,row,col);expect_byte(&s,row,col);
            wr(&s,0,0xff);no_read(&s);wr(&s,0,0xff);ready(&s);
        }
    }
    for(unsigned count=0;count<5;++count){
        wr(&s,0,0);
        for(unsigned i=0;i<count;++i)wr(&s,1,0);
        CHECK(!cre_onfi_write(&s,0,1,0x30));failed(&s);
    }
    address(&s,0,0);CHECK(!cre_onfi_write(&s,1,1,0));failed(&s);
    address(&s,2,0);CHECK(!cre_onfi_write(&s,0,1,0x30));failed(&s);
    address(&s,0,2112);CHECK(!cre_onfi_write(&s,0,1,0x30));failed(&s);
    address(&s,65536,0);CHECK(!cre_onfi_write(&s,0,1,0x30));failed(&s);
    open_page(&s,0,42);expect_byte(&s,0,42);uint64_t x=999;
    CHECK(!cre_onfi_read(&s,2,2,&x));CHECK(x==0);expect_byte(&s,0,43);
    CHECK(!cre_onfi_write(&s,2,1,0xaa));failed(&s);
    for(unsigned opcode=0;opcode<256;++opcode){
        if(opcode==0||opcode==0x30||opcode==0x70||opcode==0x90||opcode==0xec||opcode==0xff)continue;
        CHECK(!cre_onfi_write(&s,0,1,opcode));failed(&s);
    }
    open_page(&s,1,1024);expect_byte(&s,1,1024);
    cre_onfi_init(&s);no_read(&s);wr(&s,0,0xff);ready(&s);
    open_page(&s,1,1024);expect_byte(&s,1,1024);
    CHECK(memcmp(param,s.page,sizeof(param))==0);
    printf("ONFI_DATA_PORTABLE checks=%u PASS\n",checks);
    return 0;
}
