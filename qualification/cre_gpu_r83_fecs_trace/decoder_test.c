/* Original CPU fixture for the exact public FECS record decoder. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#include "original.inc"

_Static_assert(sizeof(struct gk20a_fecs_trace_record)==24,"prefix");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,magic_hi)==4,"magic");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,context_id)==8,"old id");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,context_ptr)==12,"old pointer");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,new_context_id)==16,"new id");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,new_context_ptr)==20,"new pointer");
_Static_assert(offsetof(struct gk20a_fecs_trace_record,ts)==24,"timestamps");

int main(void)
{
    assert(ctxsw_prog_record_timestamp_record_size_in_bytes_v()==128);
    assert(gk20a_fecs_trace_num_ts()==13);
    const u32 tag_defs[]={
        ctxsw_prog_record_timestamp_timestamp_hi_tag_ctxsw_req_by_host_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_fe_ack_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_save_end_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_restore_start_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_context_start_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_fe_ack_wfi_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_fe_ack_gfxp_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_fe_ack_ctap_v(),
        ctxsw_prog_record_timestamp_timestamp_hi_tag_fe_ack_cilp_v(),
        gk20a_fecs_trace_record_ts_tag_invalid_ts_v()
    };
    const u32 expect[]={1,2,3,4,5,10,11,12,13,255};
    assert(memcmp(tag_defs,expect,sizeof(expect))==0);
    const u64 timestamps[]={0,1,UINT64_C(0xffffffff),UINT64_C(0x100000000),
                             (UINT64_C(1)<<56)-2,(UINT64_C(1)<<56)-1};
    unsigned cases=0,magic=0,refusals=0;
    for(unsigned t=0;t<256;++t)
      for(unsigned j=0;j<sizeof(timestamps)/sizeof(*timestamps);++j) {
        u64 input=((u64)t<<56)|timestamps[j];
        assert(gk20a_fecs_trace_record_ts_tag_v(input)==t);
        assert(gk20a_fecs_trace_record_ts_timestamp_v(input)==timestamps[j]);
        ++cases;
      }
    struct gk20a_fecs_trace_record r={0};
    r.magic_hi=UINT32_C(0x600dbeef);
    for(unsigned i=0;i<256;++i) {
        r.magic_lo=i;
        assert(gk20a_fecs_trace_is_valid_record(&r));++magic;
    }
    for(unsigned i=0;i<32;++i) {
        r.magic_hi=UINT32_C(0x600dbeef)^(UINT32_C(1)<<i);
        assert(!gk20a_fecs_trace_is_valid_record(&r));++refusals;
    }
    r.magic_hi=0;
    assert(!gk20a_fecs_trace_is_valid_record(&r));++refusals;
    printf("{\"classification\":\"PASS\",\"scope\":\"original host FECS trace decode helpers, synthetic records\","
           "\"record_bytes\":128,\"timestamps_per_record\":13,\"tag_timestamp_cases\":%u,"
           "\"low_magic_variants_accepted\":%u,\"high_magic_refusals\":%u,\"source_tag_definitions\":10,"
           "\"firmware_executed\":false,\"native_capture\":false}\n",cases,magic,refusals);
    return 0;
}
