/* SPDX-License-Identifier: MIT */
/* Compile using actual exported TF-A entry point types and exact extracted
 * platform structs. Emit test data only, no privileged hardware accesses. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <export/common/bl_common_exp.h>
#include "pinned_platform_structs.h"

int main(void) {
    unsigned char blob[4096]={0};
    struct tegra_bl31_params p={0};
    plat_params_from_bl2_t q={0};
    entry_point_info_t ep={0};
    _Static_assert(sizeof(param_header_t)==8,"header ABI");
    _Static_assert(offsetof(entry_point_info_t,pc)==8,"PC ABI");
    _Static_assert(offsetof(entry_point_info_t,args)==24,"argument ABI");
    _Static_assert(offsetof(struct tegra_bl31_params,bl33_ep_info)==32,"Tegra BL33 pointer ABI");
    _Static_assert(offsetof(plat_params_from_bl2_t,uart_id)==16,"Tegra UART ABI");
    _Static_assert(sizeof(p)<256 && sizeof(q)<256 && sizeof(ep)<256,"placement");
    p.h.type=PARAM_BL31;
    p.h.version=PARAM_VERSION_1;
    p.h.size=sizeof(p);
    p.bl33_ep_info=(entry_point_info_t *)(uintptr_t)0xff880200;
    q.tzdram_base=0xff800000;
    q.tzdram_size=0x400000;
    q.uart_id=1;
    q.boot_profiler_shmem_base=0x80030000;
    ep.h.type=PARAM_EP;
    ep.h.version=PARAM_VERSION_1;
    ep.h.size=sizeof(ep);
    ep.h.attr=EP_NON_SECURE|EP_EXECUTABLE;
    ep.pc=0x80020000;
    ep.spsr=0x3c9; /* AArch64 EL2h, DAIF masked */
    ep.args.arg0=0x524335;
    memcpy(blob,&p,sizeof(p));
    memcpy(blob+0x100,&q,sizeof(q));
    memcpy(blob+0x200,&ep,sizeof(ep));
    FILE *f=fopen("params.bin","wb");
    assert(f && fwrite(blob,1,sizeof(blob),f)==sizeof(blob));
    assert(fclose(f)==0);
    printf("{\"tegra_bl31_params_bytes\":%zu,\"platform_params_bytes\":%zu,\"entry_point_bytes\":%zu,\"bl33_pointer_offset\":%zu,\"platform_uart_offset\":%zu,\"entry_pc_offset\":%zu,\"entry_args_offset\":%zu}\n",sizeof(p),sizeof(q),sizeof(ep),offsetof(struct tegra_bl31_params,bl33_ep_info),offsetof(plat_params_from_bl2_t,uart_id),offsetof(entry_point_info_t,pc),offsetof(entry_point_info_t,args));
    return 0;
}
