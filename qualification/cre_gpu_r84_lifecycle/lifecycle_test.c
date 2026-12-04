/* CPU-only fixture. Execute exact pinned host code; no firmware or hardware. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
struct gk20a {
    int ctxsw_disable_lock,ctxsw_disable_count;
    struct gr_gk20a {
        int fecs_mutex;
        struct {
            bool golden_image_initialized;
            u32 golden_image_size,zcull_ctxsw_image_size,pm_ctxsw_image_size,priv_access_map_size;
        } ctx_vars;
    } gr;
};
struct nvgpu_timeout {int dummy;};
#define NVGPU_TIMER_CPU_TIMER 0
#define nvgpu_log_fn(g,...) ((void)(g))
#define nvgpu_log(g,...) ((void)(g))
#define nvgpu_log_info(g,...) ((void)(g))
#define nvgpu_err(g,...) ((void)(g))
#define WARN_ON(x) assert(!(x))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
static struct {char kind;u32 address,value;} tape[128];
static unsigned used,read_index,read_count;
static u32 replies[16];
static int elpg_disable_rc,elpg_enable_rc;
static bool elpg_enabled;
static void record(char kind,u32 address,u32 value) {
    assert(used<128);
    tape[used].kind=kind;tape[used].address=address;tape[used++].value=value;
}
static void reset_tape(void) {
    used=read_index=read_count=0;elpg_disable_rc=elpg_enable_rc=0;elpg_enabled=true;
}
static void reply(u32 x) {assert(read_count<16);replies[read_count++]=x;}
static void nvgpu_mutex_acquire(int *l) {assert(*l==0);*l=1;}
static void nvgpu_mutex_release(int *l) {assert(*l==1);*l=0;}
static int nvgpu_pg_elpg_disable(struct gk20a *g) {
    assert(g->ctxsw_disable_lock==1);
    record('D',0,(u32)elpg_disable_rc);
    if(!elpg_disable_rc)elpg_enabled=false;
    return elpg_disable_rc;
}
static int nvgpu_pg_elpg_enable(struct gk20a *g) {
    assert(g->ctxsw_disable_lock==1);
    record('E',0,(u32)elpg_enable_rc);
    if(!elpg_enable_rc)elpg_enabled=true;
    return elpg_enable_rc;
}
static u32 gk20a_readl(struct gk20a *g,u32 a) {
    assert(g->gr.fecs_mutex==1&&read_index<read_count);
    u32 v=replies[read_index++];record('R',a,v);return v;
}
static void gk20a_writel(struct gk20a *g,u32 a,u32 v) {
    assert(g->gr.fecs_mutex==1);record('W',a,v);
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

static void event(unsigned i,char kind,u32 a,u32 v){
    assert(i<used&&tape[i].kind==kind&&tape[i].address==a&&tape[i].value==v);
}
static void ctx_method(unsigned i,u32 method,u32 answer){
    event(i,'W',0x409804,UINT32_MAX);
    event(i+1,'W',0x409840,UINT32_MAX);
    event(i+2,'W',0x409500,UINT32_MAX);
    event(i+3,'W',0x409504,method);
    event(i+4,'R',0x409804,answer);
}
static void size_method(unsigned i,u32 method,u32 answer){
    event(i,'W',0x409840,UINT32_MAX);
    event(i+1,'W',0x409500,0);
    event(i+2,'W',0x409504,method);
    event(i+3,'R',0x409800,answer);
}
static void unlocked(struct gk20a *g){assert(g->ctxsw_disable_lock==0&&g->gr.fecs_mutex==0);}
int main(void){
    unsigned depth_cases=0,query_cases=0;
    for(int depth=1;depth<=64;++depth){
        struct gk20a g={0};reset_tape();reply(1);reply(1);
        for(int i=1;i<=depth;++i){
            assert(gr_gk20a_disable_ctxsw(&g)==0&&g.ctxsw_disable_count==i&&!elpg_enabled);
            assert(used==6);unlocked(&g);
        }
        for(int i=depth-1;i>=0;--i){
            assert(gr_gk20a_enable_ctxsw(&g)==0&&g.ctxsw_disable_count==i);
            assert(used==(i==0?12u:6u));unlocked(&g);
        }
        event(0,'D',0,0);ctx_method(1,0x38,1);ctx_method(6,0x39,1);event(11,'E',0,0);
        assert(elpg_enabled&&read_index==2);
        assert(gr_gk20a_enable_ctxsw(&g)==0&&used==12);
        ++depth_cases;
    }
    struct gk20a g={0};
    reset_tape();elpg_disable_rc=-7;
    assert(gr_gk20a_disable_ctxsw(&g)==-7&&g.ctxsw_disable_count==0&&elpg_enabled&&used==1);
    event(0,'D',0,(u32)-7);unlocked(&g);
    g=(struct gk20a){0};reset_tape();reply(2);
    assert(gr_gk20a_disable_ctxsw(&g)==-1&&g.ctxsw_disable_count==0&&!elpg_enabled&&used==6);
    ctx_method(1,0x38,2);unlocked(&g);
    /* Observed original behavior, not a recommended retry policy. */
    g=(struct gk20a){0};reset_tape();reply(1);reply(2);
    assert(gr_gk20a_disable_ctxsw(&g)==0&&g.ctxsw_disable_count==1);
    assert(gr_gk20a_enable_ctxsw(&g)==-1&&g.ctxsw_disable_count==0&&!elpg_enabled&&used==11);
    ctx_method(6,0x39,2);
    assert(gr_gk20a_enable_ctxsw(&g)==0&&used==11&&!elpg_enabled);
    unlocked(&g);
    g=(struct gk20a){0};reset_tape();reply(1);reply(1);elpg_enable_rc=-9;
    assert(gr_gk20a_disable_ctxsw(&g)==0);
    assert(gr_gk20a_enable_ctxsw(&g)==0&&g.ctxsw_disable_count==0&&!elpg_enabled&&used==12);
    event(11,'E',0,(u32)-9);unlocked(&g);
    /* Original nonzero size rule; no allocation or firmware access. */
    const u32 values[]={0,1,16,4096,UINT32_MAX};
    const u32 methods[]={0x10,0x16,0x25};
    for(unsigned a=0;a<5;++a)for(unsigned b=0;b<5;++b)for(unsigned c=0;c<5;++c){
        g=(struct gk20a){0};reset_tape();
        const u32 v[]={values[a],values[b],values[c]};
        for(unsigned j=0;j<3;++j)reply(v[j]);
        unsigned calls=0;bool ok=true;
        for(unsigned j=0;j<3;++j){++calls;if(!v[j]){ok=false;break;}}
        assert(gr_gk20a_init_ctx_state(&g)==(ok?0:-1));
        assert(used==4*calls&&read_index==calls);
        for(unsigned j=0;j<calls;++j)size_method(4*j,methods[j],v[j]);
        assert(g.gr.ctx_vars.golden_image_size==v[0]);
        assert(g.gr.ctx_vars.zcull_ctxsw_image_size==(calls>1?v[1]:0));
        assert(g.gr.ctx_vars.pm_ctxsw_image_size==(calls>2?v[2]:0));
        assert(g.gr.ctx_vars.priv_access_map_size==(ok?524288u:0u));
        unlocked(&g);++query_cases;
    }
    g=(struct gk20a){0};reset_tape();g.gr.ctx_vars.golden_image_initialized=true;
    assert(gr_gk20a_init_ctx_state(&g)==0&&used==0);
    g=(struct gk20a){0};reset_tape();reply(1);reply(1);reply(1);
    assert(gr_gk20a_init_ctx_state(&g)==0&&g.gr.ctx_vars.golden_image_size==1&&
        g.gr.ctx_vars.zcull_ctxsw_image_size==1&&g.gr.ctx_vars.pm_ctxsw_image_size==1);
    printf("{\"classification\":\"PASS\",\"scope\":\"original host FECS lifecycle functions with controlled MMIO and ELPG doubles\","
           "\"nested_depth_cases\":%u,\"failure_scenarios\":4,\"size_query_cases\":%u,"
           "\"initialized_skip\":true,\"dummy_one_accepted_by_host\":true,"
           "\"failed_stop_count_zero_elpg_disabled\":true,"
           "\"failed_start_count_zero_retry_no_submission\":true,"
           "\"elpg_enable_error_not_returned\":true,"
           "\"firmware_executed\":false,\"physical_hardware\":false}\n",depth_cases,query_cases);
    return 0;
}
