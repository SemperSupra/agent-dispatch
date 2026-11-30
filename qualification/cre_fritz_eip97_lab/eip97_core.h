/* SPDX-License-Identifier: GPL-2.0-or-later
 * CRE public synthetic EIP97 observability fixture.
 *
 * Register OFFSETS are F0 facts extracted from the exact official AVM
 * 7590/8.25 eip97-regs.h (SHA256:
 * 4f68a8fb76f9910accff758be8423f03e53a32535872508b7bcba8510bc3f432).
 *
 * Clock behavior and VERSION VALUE are independently authored test mechanics.
 * NOT the vendor's register behavior, accelerator algorithm, IRQ, DMA or board.
 */
#ifndef CRE_EIP97_CORE_H
#define CRE_EIP97_CORE_H
#include <stdint.h>
#include <stdbool.h>

#define CRE_EIP97_CLOCK_STATE   UINT64_C(0x1ffe4)
#define CRE_EIP97_CLOCK_ON      UINT64_C(0x1ffe8)
#define CRE_EIP97_CLOCK_OFF     UINT64_C(0x1ffec)
#define CRE_EIP97_OPTIONS       UINT64_C(0x1fff8)
#define CRE_EIP97_VERSION       UINT64_C(0x1fffc)
#define CRE_EIP97_SYNTH_VERSION UINT32_C(0xe1970001)

typedef struct CreEIP97LabState {
    bool synthetic_clock;
    uint32_t accepted_writes;
    uint32_t denied_accesses;
} CreEIP97LabState;

static inline void cre_eip97_reset(CreEIP97LabState *s)
{
    s->synthetic_clock = false;
    s->accepted_writes = 0;
    s->denied_accesses = 0;
}

static inline bool cre_eip97_read(CreEIP97LabState *s,
                                   uint64_t offset, unsigned width,
                                   uint64_t *value)
{
    if (!s || !value || width != 4) {
        if (s) ++s->denied_accesses;
        return false;
    }
    switch (offset) {
    case CRE_EIP97_VERSION:
        *value = CRE_EIP97_SYNTH_VERSION;
        return true;
    case CRE_EIP97_OPTIONS:
        *value = 0;  /* explicit NO synthetic acceleration algorithms */
        return true;
    case CRE_EIP97_CLOCK_STATE:
        *value = s->synthetic_clock ? 1 : 0;
        return true;
    default:
        ++s->denied_accesses;
        return false;
    }
}

static inline bool cre_eip97_write(CreEIP97LabState *s,
                                    uint64_t offset, unsigned width,
                                    uint64_t value)
{
    if (!s || width != 4 || value != 1) {
        if (s) ++s->denied_accesses;
        return false;
    }
    switch (offset) {
    case CRE_EIP97_CLOCK_ON:
        s->synthetic_clock = true;
        ++s->accepted_writes;
        return true;
    case CRE_EIP97_CLOCK_OFF:
        s->synthetic_clock = false;
        ++s->accepted_writes;
        return true;
    default:
        ++s->denied_accesses;
        return false;
    }
}
#endif
