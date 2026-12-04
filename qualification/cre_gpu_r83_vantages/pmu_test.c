/* Execute the selected queue-binding projection and original queue extractors.
 * This is a source contract test, not the complete PMU initialization function.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
struct nvgpu_falcon_queue { u32 index, offset, size; };
typedef void (*queue_fn)(struct nvgpu_falcon_queue *,u32,void *);
struct gk20a {
    struct { struct { queue_fn get_pmu_init_msg_pmu_queue_params; } pmu_ver; } ops;
};
struct descriptor { u32 app_version; };
struct nvgpu_pmu {struct gk20a *g;struct descriptor *desc;};
#include "original.inc"

static unsigned abi(queue_fn q) {
    if(q==get_pmu_init_msg_pmu_queue_params_v1)return 1;
    if(q==get_pmu_init_msg_pmu_queue_params_v3)return 3;
    if(q==get_pmu_init_msg_pmu_queue_params_v4)return 4;
    if(q==get_pmu_init_msg_pmu_queue_params_v5)return 5;
    return 0;
}
/* Synthetic admission receipt: version comes from an independently
 * supplied specimen record, never inferred from message length. The
 * numeric specimen ID and generation are fixtures, not authentication.
 * Do not publish a callback until all fields agree.
 */
struct binding {
    u32 app, specimen, generation;
    unsigned layout;
    queue_fn callback;
};
static bool bind(struct binding *out,u32 app,unsigned declared,u32 specimen,u32 expected_specimen,u32 generation,u32 expected_generation) {
    if(!out)return false;
    *out=(struct binding){0};
    if(!specimen||specimen!=expected_specimen||!generation||generation!=expected_generation)return false;
    struct gk20a g={0};
    struct descriptor d={app};
    struct nvgpu_pmu pmu={&g,&d};
    if(project_queue_binding(&pmu)!=0)return false;
    queue_fn q=g.ops.pmu_ver.get_pmu_init_msg_pmu_queue_params;
    if(!q||abi(q)!=declared)return false;
    *out=(struct binding){app,specimen,generation,declared,q};
    return true;
}
static void check(struct nvgpu_falcon_queue q,u32 index,u32 offset,u32 size) {
    assert(q.index==index&&q.offset==offset&&q.size==size);
}
static void exercise(queue_fn q,unsigned layout) {
    struct pmu_init_msg_pmu_v1 a={0};
    struct pmu_init_msg_pmu_v3 b={0};
    struct pmu_init_msg_pmu_v4 c={0};
    struct pmu_init_msg_pmu_v5 d={0};
    b.queue_offset=c.queue_offset=d.queue_offset=0x100;
    for(unsigned i=0;i<5;++i){
        a.queue_info[i].index=(u8)(10+i);
        a.queue_info[i].offset=(u16)(0x100+0x40*i);
        a.queue_info[i].size=(u16)(8+4*i);
        if(i<3){b.queue_index[i]=(u8)(10+i);b.queue_size[i]=(u16)(8+4*i);}
        c.queue_index[i]=(u8)(10+i);c.queue_size[i]=(u16)(8+4*i);
        if(i<4){d.queue_index[i]=(u8)(10+i);d.queue_size[i]=(u16)(8+4*i);}
    }
    void *p=layout==1?(void*)&a:layout==3?(void*)&b:layout==4?(void*)&c:(void*)&d;
    for(unsigned id=0;id<5;++id){
        struct nvgpu_falcon_queue observed={0xdead,0xbeef,0xcafe};
        q(&observed,id,p);
        if(layout==1)check(observed,10+id,0x100+0x40*id,8+4*id);
        else if(id==2||id==3)check(observed,0xdead,0xbeef,0xcafe);
        else {
            unsigned j=id==4?(layout==5?3:2):id;
            check(observed,10+j,0x100+8*j+2*j*(j-1),8+4*j);
        }
    }
}
int main(void) {
    _Static_assert(sizeof(struct pmu_hdr)==4,"header");
    _Static_assert(sizeof(struct pmu_init_msg_pmu_v1)==38,"v1");
    _Static_assert(sizeof(struct pmu_init_msg_pmu_v3)==36,"v3");
    _Static_assert(sizeof(struct pmu_init_msg_pmu_v4)==42,"v4");
    _Static_assert(sizeof(struct pmu_init_msg_pmu_v5)==42,"v5");
    const struct {u32 app;unsigned layout;} expected[]={
        {29594520,1},{25005711,4},{23647491,5},{24408680,5},{24076634,3},{20490253,1},
    };
    assert(APP_VERSION_GP10B==29594520&&APP_VERSION_GV11B==25005711&&
           APP_VERSION_GV10X==23647491&&APP_VERSION_GPU_NEXT==24408680&&
           APP_VERSION_GP10X==24076634&&APP_VERSION_GM20B==20490253);
    unsigned accepted=0,refused=0,queue_cases=0;
    for(unsigned i=0;i<6;++i) {
        struct binding b={0};
        for(unsigned l=0;l<=6;++l)for(unsigned identity=0;identity<3;++identity)
          for(unsigned epoch=0;epoch<3;++epoch) {
            /* Deliberately seed old state; refusal must publish nothing. */
            b=(struct binding){123,9,9,1,get_pmu_init_msg_pmu_queue_params_v1};
            const u32 specimen=identity==0?7:identity==1?8:0;
            const u32 gen=epoch==0?3:epoch==1?2:0;
            bool want=l==expected[i].layout&&identity==0&&epoch==0;
            bool got=bind(&b,expected[i].app,l,specimen,7,gen,3);
            assert(got==want);
            if(got) {
                assert(b.app==expected[i].app&&b.specimen==7&&b.generation==3&&
                       b.layout==expected[i].layout&&abi(b.callback)==b.layout);
                exercise(b.callback,b.layout);queue_cases+=5;++accepted;
            }else{
                assert(b.app==0&&b.specimen==0&&b.generation==0&&b.layout==0&&b.callback==NULL);++refused;
            }
        }
        /* Neighbors of exact known version are not aliases. */
        for(int delta=-1;delta<=1;delta+=2) {
            assert(!bind(&b,expected[i].app+delta,expected[i].layout,7,7,3,3));
            assert(b.callback==NULL);++refused;
        }
    }
    for(unsigned i=0;i<4096;++i){
        struct binding b={0};
        assert(!bind(&b,i,1,7,7,3,3)&&b.callback==NULL);++refused;
    }
    assert(accepted==6&&refused==4480&&queue_cases==30);
    printf("{\"classification\":\"PASS\",\"scope\":\"projected original PMU queue selection and exact queue routines\","
           "\"accepted_profiles\":%u,\"refused_bindings\":%u,\"queue_cases\":%u,"
           "\"gm20b_app_version\":20490253,\"gm20b_init_layout\":1,"
           "\"whole_original_init_executed\":false,\"actual_firmware_version_observed\":false,"
           "\"synthetic_identity_not_authentication\":true,\"firmware_executed\":false}\n",
           accepted,refused,queue_cases);
    return 0;
}
