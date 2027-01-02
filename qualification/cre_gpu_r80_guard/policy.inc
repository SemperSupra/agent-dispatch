/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Deliberately fixed diagnostic profile, not a general Maxwell GMMU. */
#ifndef CRE_R80_POLICY_INC
#define CRE_R80_POLICY_INC
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static bool cre_r80_mode(bool qtest, bool paused, bool opt_in,
                         bool runlist_enabled, uint64_t runlist_page)
{
    return qtest && paused && opt_in && !runlist_enabled && !runlist_page;
}

static bool cre_r80_shape(uint64_t pdb, uint64_t va, uint64_t pa,
                          size_t size, bool write)
{
    if (pdb != UINT64_C(0x80003000) || !size ||
        (va & UINT64_C(0xfff)) + size > 4096 || size > 256) {
        return false;
    }
    switch (va) {
    case 0x5000:
        return !write && size == 256 && pa == UINT64_C(0x80008000);
    case 0x6008: case 0x6010: case 0x6018:
    case 0x6028: case 0x6030: case 0x6038:
        return !write && size == 8 && pa == UINT64_C(0x80003000) + va;
    case 0x7000:
        return size == 4 && pa == UINT64_C(0x8000a000);
    case 0x7004:
        return !write && size == 4 && pa == UINT64_C(0x8000a004);
    case 0x7008:
        return size == (write ? 4 : 8) && pa == UINT64_C(0x8000a008);
    default:
        return false;
    }
}

static bool cre_r80_pde(uint32_t low, uint32_t high)
{
    /* Exact original staged coherent 4 KiB PTE table. No foreign pointer. */
    return low == 0 && high == UINT32_C(0x800045);
}

static bool cre_r80_pte(uint64_t va, uint64_t pa, uint32_t low,
                        uint32_t high, bool write)
{
    uint64_t expected;
    switch (va >> 12) {
    case 5: expected = UINT64_C(0x80008000); break;
    case 6: expected = UINT64_C(0x80009000); break;
    case 7: expected = UINT64_C(0x8000a000); break;
    default: return false;
    }
    if ((pa & ~UINT64_C(0xfff)) != expected ||
        (va & 0xfff) != (pa & 0xfff)) {
        return false;
    }
    uint32_t frame = (uint32_t)((expected >> 12) << 4);
    if ((low != (frame | 1) && low != (frame | 5)) ||
        (high != 0 && high != UINT32_C(0x40000000))) {
        return false;
    }
    return write ? !(low & 4) : !(high & UINT32_C(0x40000000));
}

#endif
