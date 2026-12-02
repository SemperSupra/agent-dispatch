/* SPDX-License-Identifier: GPL-2.0-or-later
 * Experimental read-only descriptor observation. No scheduling or completion.
 * Source anchors: GM20B fifo_runlist_base/length/engine and ram_rl_entry_*.
 */
#define R72_LIMIT 16U
#define R72_ENTRY_BYTES 8U

static const char *cre_r72_admit(uint64_t page, uint32_t base, uint32_t command,
                                  uint64_t *addr, size_t *bytes)
{
    *addr = 0;
    *bytes = 0;
    if (!page) {
        return "disabled";
    }
    if (command == 0 || command > R72_LIMIT) {
        return "command";
    }
    if ((base & 0xf0000000U) != 0x20000000U) {
        return "aperture";
    }
    if (page < UINT64_C(0x80000000) || (page & 0xfffU) ||
        page > UINT64_C(0xfffffff000)) {
        return "host_page";
    }
    if (((uint64_t)(base & 0x0fffffffU) << 12) != page) {
        return "page_mismatch";
    }
    *addr = page;
    *bytes = command * R72_ENTRY_BYTES;
    return NULL;
}

static uint32_t cre_r72_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool cre_r72_shape(const uint8_t *buf, unsigned count)
{
    unsigned remaining = 0;
    if (!count || count > R72_LIMIT) {
        return false;
    }
    for (unsigned i = 0; i < count; i++) {
        uint32_t a = cre_r72_le32(buf + i * R72_ENTRY_BYTES);
        uint32_t b = cre_r72_le32(buf + i * R72_ENTRY_BYTES + 4);
        if (b || (a & 0x1000U)) {
            return false;
        }
        if (a & 0x2000U) {
            unsigned members = a >> 26;
            if (remaining || !members || members > count - i - 1) {
                return false;
            }
            remaining = members;
        } else {
            if (a & ~0xfffU) {
                return false;
            }
            if (remaining) {
                remaining--;
            }
        }
    }
    return remaining == 0;
}

/* Non-cryptographic, opt-in synthetic evidence fingerprint, not a MAC. */
static uint64_t cre_r72_fingerprint(const uint8_t *buf, size_t bytes)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < bytes; i++) {
        h = (h ^ buf[i]) * UINT64_C(1099511628211);
    }
    return h;
}
