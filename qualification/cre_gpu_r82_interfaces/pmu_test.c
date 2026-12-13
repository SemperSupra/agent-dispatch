/* Isolated host-side ABI and queue extraction experiment. No PMU execution.
 * The original public header definitions and producer functions are pinned
 * and materialized into original.inc at run time.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
struct nvgpu_falcon_queue { u32 index, offset, size; };

#include "original.inc"

_Static_assert(sizeof(struct pmu_hdr)==4,"header size");
_Static_assert(offsetof(struct pmu_hdr,unit_id)==0,"unit offset");
_Static_assert(offsetof(struct pmu_hdr,size)==1,"size offset");
_Static_assert(offsetof(struct pmu_hdr,ctrl_flags)==2,"flags offset");
_Static_assert(offsetof(struct pmu_hdr,seq_id)==3,"sequence offset");
_Static_assert(sizeof(struct pmu_init_msg_pmu_v1)==38,"v1 layout");
_Static_assert(sizeof(struct pmu_init_msg_pmu_v3)==36,"v3 layout");
_Static_assert(sizeof(struct pmu_init_msg_pmu_v4)==42,"v4 layout");
_Static_assert(sizeof(struct pmu_init_msg_pmu_v5)==42,"v5 layout");

static void check(struct nvgpu_falcon_queue q,u32 index,u32 offset,u32 size) {
    assert(q.index==index && q.offset==offset && q.size==size);
}
/* Conservative diagnostic frame contract, not the original driver's policy.
 * Version is independently supplied. Require one exact complete frame and
 * alignment padding, bounded in a caller-supplied synthetic DMEM extent.
 * Never copy from a guest pointer or dispatch the payload.
 */
static bool frame(const u8 *buf,size_t len,unsigned version,u32 tail,u32 extent,u32 *next) {
    size_t body;
    switch(version) {
    case 1:body=38;break;
    case 3:body=36;break;
    case 4:case 5:body=42;break;
    default:return false;
    }
    const size_t total=4+body,padded=(total+3)&~(size_t)3;
    if(!buf||!next||len!=padded||tail%4||tail>extent||padded>extent-tail)
        return false;
    if(buf[0]!=7||buf[1]!=total||buf[4]!=0)return false;
    for(size_t i=total;i<padded;++i)if(buf[i]!=0)return false;
    *next=tail+(u32)padded;
    return true;
}
int main(void) {
    assert(PMU_COMMAND_QUEUE_HPQ==0 && PMU_COMMAND_QUEUE_LPQ==1 && PMU_MESSAGE_QUEUE==4);
    assert(PMU_UNIT_INIT==7 && PMU_INIT_MSG_TYPE_PMU_INIT==0 && PMU_DMEM_ALIGNMENT==4 && PMU_MSG_HDR_SIZE==4);
    unsigned tested=0,unchanged=0;
    for(unsigned seed=0;seed<64;++seed) {
        struct pmu_init_msg_pmu_v1 v1={0};
        struct pmu_init_msg_pmu_v3 v3={0};
        struct pmu_init_msg_pmu_v4 v4={0};
        struct pmu_init_msg_pmu_v5 v5={0};
        u32 base=0x100+seed*4;
        v3.queue_offset=v4.queue_offset=v5.queue_offset=(u16)base;
        for(unsigned j=0;j<5;++j) {
            u16 size=(u16)(4*(seed+1+j));
            u8 index=(u8)(20+j+seed);
            v1.queue_info[j].index=index;
            v1.queue_info[j].offset=(u16)(base+0x100*j);
            v1.queue_info[j].size=size;
            if(j<3){v3.queue_index[j]=index;v3.queue_size[j]=size;}
            v4.queue_index[j]=index;v4.queue_size[j]=size;
            if(j<4){v5.queue_index[j]=index;v5.queue_size[j]=size;}
        }
        for(unsigned id=0;id<5;++id) {
            struct nvgpu_falcon_queue q={0xdead,0xbeef,0xcafe};
            get_pmu_init_msg_pmu_queue_params_v1(&q,id,&v1);
            check(q,20+id+seed,base+0x100*id,4*(seed+1+id));
            ++tested;
            for(unsigned version=3;version<=5;++version) {
                q=(struct nvgpu_falcon_queue){0xdead,0xbeef,0xcafe};
                if(version==3)get_pmu_init_msg_pmu_queue_params_v3(&q,id,&v3);
                else if(version==4)get_pmu_init_msg_pmu_queue_params_v4(&q,id,&v4);
                else get_pmu_init_msg_pmu_queue_params_v5(&q,id,&v5);
                if(id==2||id==3) {
                    check(q,0xdead,0xbeef,0xcafe);++unchanged;
                } else {
                    unsigned j=id==4?(version==5?3:2):id;
                    /* Sum of j sizes 4*(seed+1+i), i=0..j-1. */
                    u32 offset=base+4*(j*(seed+1)+j*(j-1)/2);
                    check(q,20+j+seed,offset,4*(seed+1+j));
                }
                ++tested;
            }
        }
    }
    unsigned positives=0,refusals=0;
    const unsigned versions[]={1,3,4,5};
    const size_t bodies[]={38,36,42,42};
    for(unsigned i=0;i<4;++i) {
        unsigned version=versions[i];size_t total=4+bodies[i],pad=(total+3)&~(size_t)3;
        u8 buf[64]={0};buf[0]=7;buf[1]=(u8)total;
        for(unsigned seq=0;seq<256;++seq) {
            buf[3]=(u8)seq;
            u32 next=0;
            assert(frame(buf,pad,version,32,32+(u32)pad,&next)&&next==32+pad);
            ++positives;
        }
        for(size_t n=0;n<pad;++n) {
            u32 next=0xfeedface;
            assert(!frame(buf,n,version,32,128,&next)&&next==0xfeedface);++refusals;
        }
        for(unsigned size=0;size<256;++size)if(size!=total) {
            buf[1]=(u8)size;u32 next=0xfeedface;
            assert(!frame(buf,pad,version,32,128,&next)&&next==0xfeedface);++refusals;
        }
        buf[1]=(u8)total;
        u32 next=0xfeedface;
        buf[0]=8;assert(!frame(buf,pad,version,32,128,&next));++refusals;buf[0]=7;
        buf[4]=1;assert(!frame(buf,pad,version,32,128,&next));++refusals;buf[4]=0;
        /* Only mutate bytes inside the declared frame. V3 has no
         * alignment padding; the next byte belongs to a different extent. */
        for(size_t p=total;p<pad;++p) {
            buf[p]=1;
            assert(!frame(buf,pad,version,32,128,&next)&&next==0xfeedface);
            ++refusals;buf[p]=0;
        }
        /* An appended byte is rejected even when the frame needs no padding. */
        buf[pad]=1;
        assert(!frame(buf,pad+1,version,32,128,&next)&&next==0xfeedface);
        ++refusals;buf[pad]=0;
        if(total==pad) {
            u32 observed=0;
            buf[pad]=1;
            assert(frame(buf,pad,version,32,128,&observed)&&observed==32+pad);
            buf[pad]=0;
        }
        assert(!frame(buf,pad,version,33,128,&next));++refusals;
        assert(!frame(buf,pad,version,32,31,&next));++refusals;
        assert(!frame(buf,pad,version,32,32+(u32)pad-1,&next));++refusals;
        assert(!frame(buf,pad,version,UINT32_MAX-3,UINT32_MAX,&next));++refusals;
        assert(!frame(buf,pad,2,32,128,&next));++refusals;
        assert(next==0xfeedface);
    }
    assert(tested==1280&&unchanged==384&&positives==1024);
    printf("{\"classification\":\"PASS\",\"scope\":\"original host PMU queue extractors and synthetic frame policy\","
           "\"queue_cases\":%u,\"unhandled_queue_ids_unchanged\":%u,\"frame_positives\":%u,\"frame_refusals\":%u,"
           "\"header_bytes\":%zu,\"init_body_bytes\":[%zu,%zu,%zu,%zu],"
           "\"original_pmu_init_executed\":false,\"firmware_executed\":false}\n",
           tested,unchanged,positives,refusals,sizeof(struct pmu_hdr),sizeof(struct pmu_init_msg_pmu_v1),
           sizeof(struct pmu_init_msg_pmu_v3),sizeof(struct pmu_init_msg_pmu_v4),sizeof(struct pmu_init_msg_pmu_v5));
    return 0;
}
