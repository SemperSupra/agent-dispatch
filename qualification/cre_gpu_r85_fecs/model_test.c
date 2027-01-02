/* Original narrow device-side FECS lifecycle model, exercised with exact
 * pinned original host routines. No firmware, hardware or context DMA.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
struct gr_gk20a {
    int fecs_mutex;
    struct {
        bool golden_image_initialized;
        u32 golden_image_size,zcull_ctxsw_image_size,pm_ctxsw_image_size,priv_access_map_size;
    } ctx_vars;
};
struct gk20a {
    int ctxsw_disable_lock,ctxsw_disable_count;
    struct gr_gk20a gr;
};
struct nvgpu_timeout {int dummy;};
#define NVGPU_TIMER_CPU_TIMER 0
#define nvgpu_log_fn(g,...) ((void)(g))
#define nvgpu_log(g,...) ((void)(g))
#define nvgpu_log_info(g,...) ((void)(g))
#define nvgpu_err(g,...) ((void)(g))
#define WARN_ON(x) assert(!(x))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
enum phase { IDLE, ARG, CLEARED, DATA };
enum engine { RUNNING, STOPPED };
struct controller {
    enum phase phase;
    enum engine state;
    bool elpg, arg, reject_stop, reject_start;
    bool fail_elpg_disable, fail_elpg_enable;
    u32 generation, profile_generation;
    u32 declared[3], measured[3], data, mailbox[2];
    unsigned stops, starts, queries, refused, writes, reads;
    unsigned elpg_disables, elpg_enables;
    bool transition_unknown;
};
static struct controller dev;
static void init(void) {
    memset(&dev,0,sizeof(dev));
    dev.state=RUNNING;dev.elpg=true;dev.generation=7;dev.profile_generation=7;
    const u32 extent[]={64,32,16};
    memcpy(dev.declared,extent,sizeof(extent));memcpy(dev.measured,extent,sizeof(extent));
}
static bool extent(unsigned i) {
    return i<3&&dev.profile_generation==dev.generation&&dev.declared[i]==dev.measured[i]&&
           dev.declared[i]>=16&&dev.declared[i]<=4096&&dev.declared[i]%4==0;
}
static void reject(void) {
    ++dev.refused;dev.phase=IDLE;dev.arg=false;dev.data=0;
    dev.mailbox[0]=0;dev.mailbox[1]=2;
}
static void model_write(u32 a,u32 v) {
    ++dev.writes;
    if(a==0x409804&&dev.phase==IDLE&&v==UINT32_MAX){
        dev.arg=true;dev.phase=ARG;return;
    }
    if(a==0x409840&&(dev.phase==IDLE||dev.phase==ARG)&&v==UINT32_MAX){
        dev.mailbox[0]=dev.mailbox[1]=0;dev.phase=CLEARED;return;
    }
    if(a==0x409500&&dev.phase==CLEARED){
        dev.data=v;dev.phase=DATA;return;
    }
    if(a!=0x409504||dev.phase!=DATA){reject();return;}
    bool ctx=v==0x38||v==0x39;
    if(ctx) {
        if(!dev.arg||dev.data!=UINT32_MAX||dev.elpg||
           (v==0x38&&dev.reject_stop)||(v==0x39&&dev.reject_start)){
            dev.transition_unknown=true;reject();return;
        }
        /* Idempotent duplicate requests do not create an additional effect.
         * These are deliberate model semantics, not recovered firmware behavior.
         */
        if(v==0x38&&dev.state==RUNNING){dev.state=STOPPED;++dev.stops;}
        if(v==0x39&&dev.state==STOPPED){dev.state=RUNNING;++dev.starts;}
        dev.mailbox[1]=1;
    } else {
        unsigned i=v==0x10?0:v==0x16?1:v==0x25?2:3;
        if(dev.arg||dev.data!=0||!extent(i)){reject();return;}
        dev.mailbox[0]=dev.measured[i];++dev.queries;
    }
    dev.phase=IDLE;dev.arg=false;dev.data=0;
}
static u32 model_read(u32 a){
    ++dev.reads;
    assert(a==0x409800||a==0x409804);
    return dev.mailbox[(a-0x409800)/4];
}
static void nvgpu_mutex_acquire(int *l){assert(*l==0);*l=1;}
static void nvgpu_mutex_release(int *l){assert(*l==1);*l=0;}
static int nvgpu_pg_elpg_disable(struct gk20a *g){
    assert(g->ctxsw_disable_lock==1);++dev.elpg_disables;
    if(dev.fail_elpg_disable)return -7;
    dev.elpg=false;return 0;
}
static int nvgpu_pg_elpg_enable(struct gk20a *g){
    assert(g->ctxsw_disable_lock==1);++dev.elpg_enables;
    if(dev.fail_elpg_enable||dev.state!=RUNNING)return -9;
    dev.elpg=true;return 0;
}
static u32 gk20a_readl(struct gk20a *g,u32 a){
    assert(g->gr.fecs_mutex==1);return model_read(a);
}
static void gk20a_writel(struct gk20a *g,u32 a,u32 v){
    assert(g->gr.fecs_mutex==1);model_write(a,v);
}
static u32 gk20a_get_gr_idle_timeout(struct gk20a *g){(void)g;return 100;}
static void nvgpu_timeout_init(struct gk20a *g,struct nvgpu_timeout *t,u32 ms,int mode){(void)g;(void)t;(void)ms;(void)mode;}
static int nvgpu_timeout_expired(struct nvgpu_timeout *t){(void)t;return 1;}
static void nvgpu_udelay(u32 us){assert(us>0);}
static void nvgpu_usleep_range(u32 a,u32 b){assert(a>0&&b>=a);}
static void gk20a_fecs_dump_falcon_stats(struct gk20a *g){(void)g;}
static void gk20a_gpccs_dump_falcon_stats(struct gk20a *g){(void)g;}
static void gk20a_gr_debug_dump(struct gk20a *g){(void)g;}
#include "original.inc"

/* Separate modeled-state observer. Return code and host count alone are
 * insufficient. A real protector requires independent authenticated evidence.
 */
static bool ready(const struct gk20a *g) {
    return g->ctxsw_disable_count==0&&dev.state==RUNNING&&dev.elpg&&
        !dev.transition_unknown&&dev.phase==IDLE;
}
static bool sizes_admitted(const struct gk20a *g){
    return extent(0)&&extent(1)&&extent(2)&&dev.queries==3&&
        g->gr.ctx_vars.golden_image_size==dev.measured[0]&&
        g->gr.ctx_vars.zcull_ctxsw_image_size==dev.measured[1]&&
        g->gr.ctx_vars.pm_ctxsw_image_size==dev.measured[2];
}
static void direct_ctx(u32 method){
    model_write(0x409804,UINT32_MAX);model_write(0x409840,UINT32_MAX);
    model_write(0x409500,UINT32_MAX);model_write(0x409504,method);
}
int main(void){
    unsigned depth_cases=0,accepted=0,refused=0;
    for(int depth=1;depth<=64;++depth){
        struct gk20a g={0};init();assert(ready(&g));
        for(int i=1;i<=depth;++i){
            assert(gr_gk20a_disable_ctxsw(&g)==0&&g.ctxsw_disable_count==i);
            assert(dev.state==STOPPED&&!ready(&g)&&dev.stops==1&&dev.starts==0);
        }
        for(int i=depth-1;i>=0;--i){
            assert(gr_gk20a_enable_ctxsw(&g)==0&&g.ctxsw_disable_count==i);
            assert(ready(&g)==(i==0));
        }
        assert(dev.elpg_disables==1&&dev.elpg_enables==1&&dev.stops==1&&dev.starts==1);
        assert(gr_gk20a_enable_ctxsw(&g)==0&&dev.starts==1);
        assert(g.gr.fecs_mutex==0&&g.ctxsw_disable_lock==0);++depth_cases;
    }
    struct gk20a g={0};init();dev.fail_elpg_disable=true;
    assert(gr_gk20a_disable_ctxsw(&g)==-7&&dev.stops==0&&ready(&g));
    g=(struct gk20a){0};init();dev.reject_stop=true;
    assert(gr_gk20a_disable_ctxsw(&g)==-1&&g.ctxsw_disable_count==0&&!ready(&g)&&dev.stops==0);
    g=(struct gk20a){0};init();dev.reject_start=true;
    assert(gr_gk20a_disable_ctxsw(&g)==0);
    assert(gr_gk20a_enable_ctxsw(&g)==-1&&g.ctxsw_disable_count==0&&!ready(&g));
    unsigned writes=dev.writes;
    assert(gr_gk20a_enable_ctxsw(&g)==0&&dev.writes==writes&&!ready(&g));
    g=(struct gk20a){0};init();dev.fail_elpg_enable=true;
    assert(gr_gk20a_disable_ctxsw(&g)==0&&gr_gk20a_enable_ctxsw(&g)==0&&!ready(&g));
    assert(dev.state==RUNNING&&!dev.elpg);
    /* Independently vary each declared extent and generation. */
    for(unsigned a=0;a<4;++a)for(unsigned b=0;b<4;++b)for(unsigned c=0;c<4;++c)
      for(unsigned epoch=0;epoch<2;++epoch){
        g=(struct gk20a){0};init();
        const unsigned select[]={a,b,c};
        for(unsigned i=0;i<3;++i){
            if(select[i]==1)dev.declared[i]=1;
            if(select[i]==2)dev.declared[i]=dev.measured[i]+4;
            if(select[i]==3)dev.declared[i]=0;
        }
        if(epoch)dev.profile_generation=6;
        bool want=!a&&!b&&!c&&!epoch;
        assert((gr_gk20a_init_ctx_state(&g)==0)==want);
        assert(sizes_admitted(&g)==want);
        if(want)++accepted;else ++refused;
    }
    /* Malformed order, unknown method, and missing power dependency. */
    init();model_write(0x409504,0x38);
    assert(dev.state==RUNNING&&dev.refused==1);
    init();direct_ctx(0x38);assert(dev.state==RUNNING&&dev.refused==1);
    init();dev.elpg=false;direct_ctx(0x38);direct_ctx(0x38);
    assert(dev.state==STOPPED&&dev.stops==1&&dev.refused==0);
    direct_ctx(0x39);direct_ctx(0x39);
    assert(dev.state==RUNNING&&dev.starts==1&&dev.refused==0);
    model_write(0x409840,UINT32_MAX);model_write(0x409500,0);model_write(0x409504,0xabc);
    assert(dev.refused==1&&dev.mailbox[0]==0&&dev.state==RUNNING);
    assert(accepted==1&&refused==127&&depth_cases==64);
    printf("{\"classification\":\"PASS\",\"scope\":\"original host lifecycle against bounded original FECS device-side model\","
           "\"nested_depth_cases\":%u,\"fault_scenarios\":4,\"size_profiles_accepted\":%u,\"size_profiles_refused\":%u,"
           "\"direct_controls\":5,\"duplicate_stop_start_idempotent\":true,\"failed_restart_false_ready_refused\":true,"
           "\"stock_firmware_equivalence\":false,\"native_qemu\":false,\"hardware\":false,\"admission\":false}\n",
           depth_cases,accepted,refused);
    return 0;
}
