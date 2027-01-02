/* SPDX-License-Identifier: Apache-2.0 */
/* Independent packed-layout compiler oracle based on public ABI facts. */
#include <stddef.h>
#include <stdint.h>
struct __attribute__((packed)) preview_header {
    uint16_t cmd,len;
    uint8_t seq_num,macid;
    uint16_t result;
};
struct __attribute__((packed)) preview_payload {
    uint8_t version,host_if;
    uint16_t num_wcb,num_mcast_addr;
    uint8_t permanent_addr[6];
    uint16_t region_code,num_antenna;
    uint32_t fw_release_num,wcb_base0,rxpd_wr_ptr,rxpd_rd_ptr,fw_awake_cookie;
    uint32_t wcb_base[19];
};
struct __attribute__((packed)) preview_request {
    struct preview_header header;
    struct preview_payload payload;
};
#define H(f,n) _Static_assert(offsetof(struct preview_request,header.f)==n,#f)
#define P(f,n) _Static_assert(offsetof(struct preview_request,payload.f)==n,#f)
_Static_assert(sizeof(struct preview_header)==8,"header_size");
_Static_assert(sizeof(struct preview_request)==120,"wire_size");
H(cmd,0);H(len,2);H(seq_num,4);H(macid,5);H(result,6);
P(version,8);P(host_if,9);P(num_wcb,10);P(num_mcast_addr,12);
P(permanent_addr,14);P(region_code,20);P(num_antenna,22);
P(fw_release_num,24);P(wcb_base0,28);P(rxpd_wr_ptr,32);
P(rxpd_rd_ptr,36);P(fw_awake_cookie,40);P(wcb_base,44);
#ifndef __arm__
#include <stdio.h>
#define HH(f) (unsigned)offsetof(struct preview_request,header.f)
#define PP(f) (unsigned)offsetof(struct preview_request,payload.f)
int main(void) {
    printf("{\"header_size\":%u,\"wire_size\":%u,\"queue_count\":%u,"
           "\"offsets\":{\"cmd\":%u,\"len\":%u,\"seq_num\":%u,\"macid\":%u,\"result\":%u,"
           "\"version\":%u,\"host_if\":%u,\"num_wcb\":%u,\"num_mcast_addr\":%u,"
           "\"permanent_addr\":%u,\"region_code\":%u,\"num_antenna\":%u,"
           "\"fw_release_num\":%u,\"wcb_base0\":%u,\"rxpd_wr_ptr\":%u,"
           "\"rxpd_rd_ptr\":%u,\"fw_awake_cookie\":%u,\"wcb_base\":%u}}\n",
           (unsigned)sizeof(struct preview_header),(unsigned)sizeof(struct preview_request),
           1u+(unsigned)(sizeof(((struct preview_payload*)0)->wcb_base)/sizeof(uint32_t)),
           HH(cmd),HH(len),HH(seq_num),HH(macid),HH(result),PP(version),PP(host_if),PP(num_wcb),
           PP(num_mcast_addr),PP(permanent_addr),PP(region_code),PP(num_antenna),
           PP(fw_release_num),PP(wcb_base0),PP(rxpd_wr_ptr),PP(rxpd_rd_ptr),PP(fw_awake_cookie),PP(wcb_base));
    return 0;
}
#endif
