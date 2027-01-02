/* SPDX-License-Identifier: Apache-2.0 */
/* Independent ARM Linux userspace cross-check of the real synthetic preview
 * and runtime. No network, device file, native radio driver, or vendor code. */
#include "runtime_service.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned count;
static void check(const char *name,int ok) {
    if(!ok){fprintf(stderr,"FAIL %s\n",name);assert(ok);}
    ++count;printf("PASS %s\n",name);
}
static int filled(const uint8_t *p,size_t n,uint8_t v){
    for(size_t i=0;i<n;++i)if(p[i]!=v)return 0;
    return 1;
}
static void request(uint8_t *q,uint8_t seq){
    memset(q,0,120);q[0]=3;q[2]=120;q[4]=seq;memset(q+14,255,6);
}
int main(void){
    _Alignas(16) uint8_t raw[ARENA_LIMIT+32],other[ARENA_LIMIT+32];
    uint8_t *a=raw+16,*b=other+16;
    struct arena_state s={0},t={0},snapshot;
    uint8_t q[120],original[120],cfg[12]={1,2,0,0,0,0,1,0,0,0,1,0},cfg0[12],out[32];
    request(q,7);memcpy(original,q,120);memcpy(cfg0,cfg,12);
    memset(raw,0x71,sizeof(raw));memset(other,0x53,sizeof(other));memset(out,0xa5,sizeof(out));
#define P(S,A,N,Q,QL,C,CL,O,OL) rdte_runtime_preview(S,A,N,Q,QL,C,CL,O,OL)
#define NORMAL P(&s,a,ARENA_LIMIT,q,120,cfg,12,out+8,16)
#define GUARDS (filled(out,8,0xa5)&&filled(out+24,8,0xa5))
#define UNCHANGED filled(out,sizeof(out),0xa5)
    check("cold_preview",NORMAL==-2 && UNCHANGED && s.ready==0 && filled(raw,sizeof(raw),0x71));
    check("arm_abi_state_size",sizeof(uintptr_t)==4 && sizeof(struct arena_state)==64);
    check("init",rdte_arena_init(&s,a,ARENA_LIMIT)==ARENA_INIT && s.used==ARENA_BYTES && filled(a,ARENA_BYTES,0));
    check("arena_guards",filled(raw,16,0x71)&&filled(a+ARENA_BYTES,ARENA_LIMIT-ARENA_BYTES+16,0x71));
    a[7]=0x42;memcpy(&snapshot,&s,sizeof(s));
    check("actual_preview",NORMAL==1 && GUARDS && memcmp(out+8,"PVW1",4)==0 && memcmp(out+12,cfg,12)==0);
    check("repeat_preview",NORMAL==1 && GUARDS && a[7]==0x42 && memcmp(&snapshot,&s,sizeof(s))==0);
    check("inputs_preserved",memcmp(q,original,120)==0 && memcmp(cfg,cfg0,12)==0);
    memset(out,0xa5,sizeof(out));
    q[0]=4;check("invalid_command",NORMAL==-3 && UNCHANGED);q[0]=3;
    cfg[0]=0;check("invalid_config",NORMAL==-3 && UNCHANGED);cfg[0]=1;
    check("wrong_request_len",P(&s,a,ARENA_LIMIT,q,119,cfg,12,out+8,16)==-1 && UNCHANGED);
    check("wrong_output_len",P(&s,a,ARENA_LIMIT,q,120,cfg,12,out+8,15)==-1 && UNCHANGED);
    check("output_alias_request",P(&s,a,ARENA_LIMIT,q,120,cfg,12,q+10,16)==-1 && memcmp(q,original,120)==0);
    check("output_alias_state",P(&s,a,ARENA_LIMIT,q,120,cfg,12,(uint8_t*)&s,16)==-1 && memcmp(&s,&snapshot,sizeof(s))==0);
    check("different_arena",P(&s,b,ARENA_LIMIT,q,120,cfg,12,out+8,16)==-2 && UNCHANGED && filled(other,sizeof(other),0x53));
    s.offsets[0]++;check("corrupt_state",NORMAL==-2 && UNCHANGED);s=snapshot;
    check("second_arena",rdte_arena_init(&t,b,ARENA_BYTES)==ARENA_INIT && P(&t,b,ARENA_BYTES,q,120,cfg,12,out+8,16)==1 && GUARDS && b[7]==0 && a[7]==0x42 && memcmp(&s,&snapshot,sizeof(s))==0);
    printf("PASS_COUNT %u actual_arm_preview=1 test_oracle=0\n",count);
    return count==16?0:1;
}
