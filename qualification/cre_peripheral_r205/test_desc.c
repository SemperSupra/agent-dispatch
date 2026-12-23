/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include "desc.h"
static unsigned checks;
#define CHECK(p) do { ++checks; if(!(p)){fprintf(stderr,"FAIL line %d case %u\n",__LINE__,checks);exit(2);} } while(0)
static bool rd(CreDesc*d,uint64_t a,uint32_t v){uint64_t x=UINT64_MAX;return cre_desc_read(d,a,4,&x)&&x==v;}
#define WR(a,v) cre_desc_write(&d,(a),4,(v),1)
static void cases(void)
{
    /* Independent enumeration of index overlap, including extreme wrap input. */
    for(uint32_t s=0;s<18;s++)for(uint32_t t=0;t<18;t++)for(uint32_t n=0;n<18;n++){
        bool valid=n && s+n<=16 && t+n<=16;
        if(valid)for(uint32_t x=s;x<s+n;x++)for(uint32_t y=t;y<t+n;y++)if(x==y)valid=false;
        CreDesc d;
        cre_desc_reset(&d);
        for(unsigned j=0;j<16;j++)CHECK(WR(CD_BUFFER+4*j,0x10203040u+j));
        CHECK(WR(CD_SRC,s)&&WR(CD_DST,t)&&WR(CD_COUNT,n));
        CHECK(!cre_desc_write(&d,CD_GO,4,1,0));
        CHECK(rd(&d,CD_STATUS,CD_IDLE));
        CHECK(WR(CD_GO,1));
        CHECK(rd(&d,CD_STATUS,valid?CD_BUSY:CD_FAULT));
        CHECK(!WR(CD_SRC,0));CHECK(!WR(CD_BUFFER,42));
        if(valid){
            CHECK(!cre_desc_write(&d,CD_STEP,4,1,0));
            CHECK(rd(&d,CD_STATUS,CD_BUSY));
            CHECK(WR(CD_STEP,1));
            CHECK(rd(&d,CD_RESULT,n)&&rd(&d,CD_STATUS,CD_DONE));
        }else{CHECK(!WR(CD_STEP,1));CHECK(rd(&d,CD_RESULT,0));}
        for(unsigned j=0;j<16;j++)
            CHECK(rd(&d,CD_BUFFER+4*j,0x10203040u+(valid&&j>=t&&j<t+n?s+j-t:j)));
        CHECK(!WR(CD_STEP,1));
        CHECK(WR(CD_ACK,1));
        CHECK(rd(&d,CD_STATUS,CD_IDLE)&&rd(&d,CD_RESULT,0));
        cre_desc_reset(&d);
        CHECK(rd(&d,CD_STATUS,CD_IDLE));
        CHECK(rd(&d,CD_COUNT,0));
        for(unsigned j=0;j<16;j++)CHECK(rd(&d,CD_BUFFER+4*j,0));
    }
    CreDesc d;cre_desc_reset(&d);
    CHECK(WR(CD_SRC,UINT32_MAX)&&WR(CD_DST,0)&&WR(CD_COUNT,2));
    CHECK(WR(CD_GO,1)&&rd(&d,CD_STATUS,CD_FAULT));
    CHECK(WR(CD_ACK,1));CHECK(WR(CD_SRC,0)&&WR(CD_DST,1)&&WR(CD_COUNT,UINT32_MAX));
    CHECK(WR(CD_GO,1)&&rd(&d,CD_STATUS,CD_FAULT));
    CHECK(!cre_desc_write(&d,CD_COUNT,2,1,1));
    CHECK(!cre_desc_write(&d,CD_COUNT+1,4,1,1));
    CHECK(!cre_desc_write(&d,CD_COUNT,4,UINT64_MAX,1));
}
int main(void){cases();printf("descriptor checks=%u PASS_SYNTHETIC\n",checks);return 0;}
