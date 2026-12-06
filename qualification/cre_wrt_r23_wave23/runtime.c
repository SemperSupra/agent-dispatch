/* SPDX-License-Identifier: Apache-2.0 */
/* Compose independent region initialization and diagnostic services.
 * All addresses and lifecycle fields are explicit TEST FIXTURE semantics.
 * No SDIO, MMIO, target address admission or vendor runtime substitute.
 */
#include <stddef.h>
#include <stdint.h>
extern int init_region(uint8_t *, size_t, size_t, size_t, size_t, unsigned);
extern int cre_version_query(uint8_t *, size_t);
int runtime_main(uint8_t *arena, size_t cap, size_t packet_len)
{
    if ((uintptr_t)arena != UINT32_C(0x10000000) || cap != 512 || packet_len != 137)
        return -1;
    if (init_region(arena,cap,0,0,16,0) != 0 ||
        init_region(arena,cap,32,64,32,1) != 0)
        return -1;
    int rc = cre_version_query(arena+128,packet_len);
    arena[0] = 1; /* initialization completed, NOT radio-ready */
    arena[4] = (uint8_t)(rc == 0 ? 1 : 2);
    return rc;
}
