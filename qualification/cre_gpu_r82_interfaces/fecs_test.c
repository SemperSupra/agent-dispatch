/* Original CPU fixture; pinned public driver functions are materialized at run time.
 * No device, hardware MMIO, firmware, or kernel execution.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
struct gk20a { unsigned dummy; };
struct nvgpu_timeout { unsigned dummy; };
#define NVGPU_TIMER_CPU_TIMER 0
#define nvgpu_log_fn(g, ...) ((void)(g))
#define nvgpu_err(g, ...) ((void)(g))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
static struct { u32 address, value; char kind; } events[32];
static unsigned used, reads, expire_at, sample_count, delays, dumps;
static u32 samples[8];
static void reset(u32 first,unsigned expires) {
    used=reads=delays=dumps=0; expire_at=expires; sample_count=1;samples[0]=first;
}
static void event(char kind,u32 address,u32 value) {
    assert(used<32);
    events[used].kind=kind;events[used].address=address;events[used++].value=value;
}
static u32 gk20a_readl(struct gk20a *g,u32 a) {
    (void)g;
    assert(reads<sample_count);
    u32 r=samples[reads++];
    event('R',a,r);return r;
}
static void gk20a_writel(struct gk20a *g,u32 a,u32 v) {
    (void)g;event('W',a,v);
}
static u32 gk20a_get_gr_idle_timeout(struct gk20a *g) {(void)g;return 100;}
static void nvgpu_timeout_init(struct gk20a *g,struct nvgpu_timeout *t,u32 ms,int mode) {
    (void)g;(void)t;(void)ms;(void)mode;
}
static int nvgpu_timeout_expired(struct nvgpu_timeout *t) {
    (void)t;return reads>=expire_at;
}
static void nvgpu_udelay(u32 us) {assert(us>0);++delays;}
static void nvgpu_usleep_range(u32 a,u32 b) {assert(a>0&&b>=a);++delays;}
static void gk20a_fecs_dump_falcon_stats(struct gk20a *g){(void)g;++dumps;}
static void gk20a_gpccs_dump_falcon_stats(struct gk20a *g){(void)g;++dumps;}
static void gk20a_gr_debug_dump(struct gk20a *g){(void)g;++dumps;}

#include "original.inc"

static bool oracle(unsigned op,u32 value,u32 criterion) {
    switch(op) {
    case 0:return value==criterion;
    case 1:return value!=criterion;
    case 2:return (value&criterion)!=0;
    case 3:return value<criterion;
    case 4:return value<=criterion;
    default:return false;
    }
}
static void check_event(unsigned i,char kind,u32 address,u32 value) {
    assert(i<used && events[i].kind==kind && events[i].address==address && events[i].value==value);
}
int main(void) {
    struct gk20a g={0};
    assert(GR_IS_UCODE_OP_EQUAL==0 && GR_IS_UCODE_OP_NOT_EQUAL==1 &&
           GR_IS_UCODE_OP_AND==2 && GR_IS_UCODE_OP_LESSER==3 &&
           GR_IS_UCODE_OP_LESSER_EQUAL==4 && GR_IS_UCODE_OP_SKIP==5);
    unsigned matrix=0,passed=0,failed=0,timeout_overrides=0,conflicts=0;
    const u32 values[]={0,1,2,3,UINT32_MAX};
    /* Immediate expiry deliberately observes the final sample once.
     * Failure is evaluated after success and takes precedence.
     */
    for(unsigned ok=0;ok<7;++ok)for(unsigned bad=0;bad<7;++bad)
      for(unsigned i=0;i<5;++i)for(unsigned j=0;j<5;++j)for(unsigned k=0;k<5;++k)
      for(unsigned sleep=0;sleep<2;++sleep) {
        u32 value=values[i],yes=values[j],no=values[k],ret=0xdeadbeef;
        bool pass=oracle(ok,value,yes),fail=oracle(bad,value,no);
        /* Original function: invalid success sets error; valid failure
         * check can only preserve/force error, never clear it. */
        bool expected=pass&&!fail&&ok<6&&bad<6;
        reset(value,0);
        int rc=gr_gk20a_ctx_wait_ucode(&g,3,&ret,ok,yes,bad,no,sleep);
        assert(rc==(expected?0:-1)&&ret==value&&reads==1&&delays==1);
        assert(used==1);
        check_event(0,'R',0x40980c,value);
        assert(dumps==(expected?0:(fail||ok==6||bad==6?2:3)));
        ++matrix; if(expected){++passed;++timeout_overrides;}else ++failed;
        if(pass&&fail)++conflicts;
      }
    unsigned traces=0;
    /* Genuine original producer routine, with controlled independent mock
     * replies. No invented hardware mailbox value is used as qualification. */
    for(unsigned id=0;id<16;++id)for(unsigned outcome=0;outcome<3;++outcome) {
        u32 ret=0;
        struct fecs_method_op_gk20a op={
            .method={.addr=0x135,.data=0x12345678},
            .mailbox={.id=id,.data=0x22222222,.clr=0xffffffff,.ret=&ret,.ok=1,.fail=2},
            .cond={.ok=0,.fail=0},
        };
        reset(outcome==0?1:outcome==1?2:0,0);
        int rc=gr_gk20a_submit_fecs_method_op_locked(&g,op,false);
        assert(rc==(outcome==0?0:-1));
        unsigned i=0;
        if(id)check_event(i++,'W',0x409800+4*id,0x22222222);
        check_event(i++,'W',0x409840,0xffffffff);
        check_event(i++,'W',0x409500,0x12345678);
        check_event(i++,'W',0x409504,0x135);
        check_event(i++,'R',0x409800+4*(id==4?0:id),samples[0]);
        assert(i==used && ret==samples[0]);++traces;
    }
    reset(0,2);sample_count=3;samples[1]=0;samples[2]=1;
    u32 ret=0;
    assert(gr_gk20a_ctx_wait_ucode(&g,0,&ret,0,1,0,2,true)==0&&reads==3&&ret==1&&delays==3);
    reset(0,2);sample_count=3;samples[1]=0;samples[2]=0;
    assert(gr_gk20a_ctx_wait_ucode(&g,0,&ret,0,1,0,2,false)==-1&&reads==3&&dumps==3);
    printf("{\"classification\":\"PASS\",\"scope\":\"original host FECS routines with mock MMIO and timeout\","
           "\"poll_cases\":%u,\"poll_success\":%u,\"poll_failure\":%u,\"success_overrides_expiry\":%u,"
           "\"success_failure_overlap\":%u,\"submission_traces\":%u,\"multisample_cases\":2,"
           "\"firmware_executed\":false,\"native_mmio\":false}\n",
           matrix,passed,failed,timeout_overrides,conflicts,traces);
    return 0;
}
