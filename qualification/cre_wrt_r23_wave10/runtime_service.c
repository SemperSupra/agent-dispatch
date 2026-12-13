/* SPDX-License-Identifier: Apache-2.0 */
/* Independently authored offline lifecycle composition. Uses the exact arena
 * and preview components. This returns a non-HostCmd preview only. Caller
 * supplies valid mapped memory and serializes access; no device/driver/DMA. */
#include "runtime_arena.c"
#define RDTE_REQ_BYTES 120u
#define RDTE_CFG_BYTES 12u
#define RDTE_PREVIEW_BYTES 16u
extern int hw_spec_preview(const uint8_t*,uint32_t,const uint8_t*,uint8_t*);

static int overlap(uintptr_t a, uintptr_t ae,uintptr_t b,uintptr_t be) { return a<be && b<ae; }
int rdte_runtime_preview(struct arena_state *s, uint8_t *arena,uint32_t capacity,
                         const uint8_t *request,uint32_t request_len,
                         const uint8_t *config,uint32_t config_len,
                         uint8_t *output,uint32_t output_len) {
    uintptr_t bases[5]={(uintptr_t)s,(uintptr_t)arena,(uintptr_t)request,(uintptr_t)config,(uintptr_t)output};
    uintptr_t sizes[5]={sizeof(*s),capacity,request_len,config_len,output_len}, ends[5];
    uint8_t staged[RDTE_PREVIEW_BYTES];
    if(request_len!=RDTE_REQ_BYTES || config_len!=RDTE_CFG_BYTES || output_len!=RDTE_PREVIEW_BYTES) return -1;
    if(capacity<ARENA_BYTES || capacity>ARENA_LIMIT || bases[0]%_Alignof(struct arena_state) || bases[1]%ARENA_ALIGN) return -1;
    for(unsigned i=0;i<5;++i) {
        if(!bases[i] || !range_end(bases[i],sizes[i],&ends[i]))return -1;
        for(unsigned j=0;j<i;++j) if(overlap(bases[i],ends[i],bases[j],ends[j]))return -1;
    }
    /* Preview may not initialize an arena implicitly. */
    if(s->ready!=ARENA_READY) return -2;
    if(rdte_arena_init(s,arena,capacity)!=ARENA_ALREADY)return -2;
    for(unsigned i=0;i<RDTE_PREVIEW_BYTES;++i) staged[i]=0;
    if(hw_spec_preview(request,request_len,config,staged)!=1)return -3;
    if(staged[0]!='P'||staged[1]!='V'||staged[2]!='W'||staged[3]!='1')return -3;
    for(unsigned i=0;i<RDTE_CFG_BYTES;++i)if(staged[i+4]!=config[i])return -3;
    for(unsigned i=0;i<RDTE_PREVIEW_BYTES;++i)output[i]=staged[i];
    return 1;
}
