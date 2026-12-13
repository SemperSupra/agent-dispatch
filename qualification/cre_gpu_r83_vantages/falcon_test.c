/* Original CPU fixture for pinned, read-only host Falcon capability routines.
 * No hardware register access, memory copy, firmware execution or reset.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint32_t u32;
struct gk20a { const char *name; };
struct nvgpu_falcon {
    struct gk20a *g;
    u32 flcn_id, flcn_base;
    bool is_falcon_supported, is_interrupt_enabled;
    int copy_lock;
};
#define nvgpu_err(g, ...) ((void)(g))
#define nvgpu_log_info(g, ...) ((void)(g))
static unsigned reads, mutex_calls, ops_calls;
static u32 expected_reg, mock_value;
static int mutex_result;
static u32 gk20a_readl(struct gk20a *g,u32 a) {
    (void)g;
    assert(a==expected_reg);
    ++reads;return mock_value;
}
static int nvgpu_mutex_init(int *lock) {
    ++mutex_calls;*lock=0;return mutex_result;
}
static void gk20a_falcon_ops(struct nvgpu_falcon *f) {
    assert(f->is_falcon_supported);++ops_calls;
}
#include "original.inc"
static void probe(u32 address,u32 value) {
    expected_reg=address;mock_value=value;reads=0;
}
int main(void) {
    struct gk20a g={"gm20b"};
    unsigned init_cases=0,supported=0;
    for(unsigned id=0;id<256;++id) {
        struct nvgpu_falcon f={.g=&g,.flcn_id=id};
        const bool yes=id==0||id==2||id==3;
        u32 base=0;
        switch(id) {
        case 0:base=0x10a000;break;
        case 2:base=0x409000;break;
        case 3:base=0x41a000;break;
        case 4:base=0x84000;break;
        case 7:base=0x87000;break;
        }
        reads=mutex_calls=ops_calls=0;mutex_result=0;
        assert(gk20a_falcon_hal_sw_init(&f)==0);
        assert(f.flcn_base==base&&f.is_falcon_supported==yes&&f.is_interrupt_enabled==(id==0));
        assert(mutex_calls==(unsigned)yes&&ops_calls==(unsigned)yes&&reads==0);
        ++init_cases;supported+=yes;
    }
    const u32 ids[]={0,2,3},bases[]={0x10a000,0x409000,0x41a000};
    unsigned memory_cases=0,idle_cases=0,halt_cases=0,scrub_cases=0,mutex_refusals=0;
    for(unsigned k=0;k<3;++k) {
        struct nvgpu_falcon f={.g=&g,.flcn_id=ids[k]};
        mutex_result=-1;mutex_calls=ops_calls=0;
        assert(gk20a_falcon_hal_sw_init(&f)==-1&&mutex_calls==1&&ops_calls==0);
        ++mutex_refusals;
        mutex_result=0;
        assert(gk20a_falcon_hal_sw_init(&f)==0);
        assert(f.flcn_base==bases[k]);
        for(u32 i=0;i<512;++i)for(u32 d=0;d<512;++d) {
            /* Independent expected byte counts; irrelevant high bits vary. */
            u32 cfg=i+(d*512)+(((i^d)*0x9e37u)&0xfffc0000u);
            probe(bases[k]+0x108,cfg);
            assert(gk20a_falcon_get_mem_size(&f,MEM_IMEM)==i*256&&reads==1);
            probe(bases[k]+0x108,cfg);
            assert(gk20a_falcon_get_mem_size(&f,MEM_DMEM)==d*256&&reads==1);
            memory_cases+=2;
        }
        for(u32 value=0;value<65536;++value) {
            probe(bases[k]+0x4c,value|0x80000000u);
            assert(gk20a_is_falcon_idle(&f)==(value==0)&&reads==1);
            ++idle_cases;
        }
        for(u32 value=0;value<64;++value) {
            probe(bases[k]+0x100,value|0x80000000u);
            assert(gk20a_is_falcon_cpu_halted(&f)==((value/16)%2==1)&&reads==1);
            ++halt_cases;
            probe(bases[k]+0x10c,value|0x80000000u);
            assert(gk20a_is_falcon_scrubbing_done(&f)==((value/2)%4==0)&&reads==1);
            ++scrub_cases;
        }
    }
    assert(supported==3&&mutex_refusals==3&&memory_cases==1572864&&idle_cases==196608);
    printf("{\"classification\":\"PASS\",\"scope\":\"original host HAL read-only capability queries with synthetic MMIO\","
      "\"initialization_cases\":%u,\"supported_ids\":%u,\"mutex_refusals\":%u,"
      "\"memory_field_cases\":%u,\"idle_field_cases\":%u,\"halt_field_cases\":%u,\"scrub_field_cases\":%u,"
      "\"actual_core_revision\":\"UNKNOWN\",\"physical_memory_capacity\":\"UNKNOWN\","
      "\"native_mmio\":false,\"firmware_executed\":false}\n",
      init_cases,supported,mutex_refusals,memory_cases,idle_cases,halt_cases,scrub_cases);
    return 0;
}
