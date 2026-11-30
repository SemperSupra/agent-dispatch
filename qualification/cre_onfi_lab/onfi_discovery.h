/* SPDX-License-Identifier: GPL-2.0-or-later
 * Bounded ONFI discovery subset; NO actual NAND part identity or controller map.
 * Public protocol references: Linux v6.12 include/linux/mtd/rawnand.h,
 * drivers/mtd/nand/raw/nand_onfi.c and include/linux/mtd/onfi.h.
 * Synthetic geometry only. No persistent backing, erase, program, OTP,
 * ECC, timing, raw page access or physical device authority.
 */
#ifndef CRE_ONFI_DISCOVERY_H
#define CRE_ONFI_DISCOVERY_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

enum CreOnfiMode { CRE_IDLE, CRE_ID_ADDR, CRE_PARAM_ADDR, CRE_ID, CRE_PARAM, CRE_STATUS };
enum { CRE_NAND_CMD = 0, CRE_NAND_ADDR = 1, CRE_NAND_DATA = 2 };
typedef struct {
    enum CreOnfiMode mode;
    size_t cursor;
    bool failed;
    uint8_t page[256];
} CreOnfi;

static inline uint16_t cre_onfi_crc(const uint8_t *data, size_t count)
{
    uint16_t crc = 0x4f4e;
    for (size_t i = 0; i < count; ++i) {
        crc ^= (uint16_t)data[i] << 8;
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x8005 : 0));
        }
    }
    return crc;
}
static inline void cre_onfi_le(uint8_t *p, uint32_t value, unsigned size)
{
    for (unsigned i = 0; i < size; ++i) p[i] = (uint8_t)(value >> (8*i));
}
static inline void cre_onfi_init(CreOnfi *s)
{
    memset(s, 0, sizeof(*s));
    memcpy(s->page, "ONFI", 4);
    cre_onfi_le(s->page+4, 2, 2); /* ONFI 1.0 bit */
    s->page[14] = 3;
    memcpy(s->page+32, "CRE FIXTURE ", 12);
    memcpy(s->page+44, "DISCOVERY ONLY      ", 20);
    cre_onfi_le(s->page+80, 2048, 4); /* invented lab geometry, not target */
    cre_onfi_le(s->page+84, 64, 2);
    cre_onfi_le(s->page+92, 64, 4);
    cre_onfi_le(s->page+96, 64, 4);
    s->page[100] = 1;
    s->page[101] = 0x22;
    s->page[102] = 1;
    s->page[112] = 1;
    cre_onfi_le(s->page+254, cre_onfi_crc(s->page,254), 2);
}
static inline bool cre_onfi_reject(CreOnfi *s)
{
    s->mode = CRE_IDLE;
    s->cursor = 0;
    s->failed = true;
    return false;
}
static inline bool cre_onfi_write(CreOnfi *s, uint64_t offset, unsigned width, uint64_t value)
{
    if (width != 1 || value > 255) return false;
    if (offset == CRE_NAND_CMD) {
        s->cursor = 0;
        switch(value) {
        case 0xff: s->mode = CRE_IDLE; s->failed = false; return true;
        case 0x70: s->mode = CRE_STATUS; return true;
        case 0x90: s->mode = CRE_ID_ADDR; s->failed = false; return true;
        case 0xec: s->mode = CRE_PARAM_ADDR; s->failed = false; return true;
        default: return cre_onfi_reject(s);
        }
    }
    if (offset == CRE_NAND_ADDR) {
        if (s->mode == CRE_ID_ADDR && value == 0x20) {
            s->mode = CRE_ID; return true;
        }
        if (s->mode == CRE_PARAM_ADDR && value == 0) {
            s->mode = CRE_PARAM; return true;
        }
        return cre_onfi_reject(s);
    }
    return cre_onfi_reject(s);
}
static inline bool cre_onfi_read(CreOnfi *s, uint64_t offset, unsigned width, uint64_t *value)
{
    *value = 0;
    if (width != 1 || offset != CRE_NAND_DATA) return false;
    if (s->mode == CRE_STATUS) {
        *value = 0x40 | (s->failed ? 1 : 0); /* ready, write protected */
        return true;
    }
    if (s->mode == CRE_ID && s->cursor < 4) {
        *value = (uint8_t)"ONFI"[s->cursor++]; return true;
    }
    if (s->mode == CRE_PARAM && s->cursor < 768) {
        *value = s->page[s->cursor++ % 256]; return true;
    }
    return cre_onfi_reject(s);
}
#endif
