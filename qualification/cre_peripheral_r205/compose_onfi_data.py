#!/usr/bin/env python3
"""Compose synthetic read-only page-buffer onto exact R203 public ONFI core."""
import hashlib
from pathlib import Path
import sys

PIN = "742826efa6ee4aba9866f0c19a36521a25ba950d"

def one(s, marker, replacement):
    if s.count(marker) != 1:
        raise ValueError("ONFI source anchor drift")
    return s.replace(marker, replacement)

def compose(s):
    s = one(s, "enum CreOnfiMode { CRE_IDLE, CRE_ID_ADDR, CRE_PARAM_ADDR, CRE_ID, CRE_PARAM, CRE_STATUS };",
        """/* Read-only synthetic data-page fixture. Geometry is invented, not target-derived.
 * Only two deterministic rows are backed by the ephemeral page buffer; the discovery
 * geometry remains unchanged for backward compatibility. No program/erase/ECC/timing. */
#define CRE_ONFI_PAGE_BYTES 2048u
#define CRE_ONFI_SPARE_BYTES 64u
#define CRE_ONFI_DATA_BYTES (CRE_ONFI_PAGE_BYTES + CRE_ONFI_SPARE_BYTES)
#define CRE_ONFI_DATA_ROWS 2u
enum CreOnfiMode { CRE_IDLE, CRE_ID_ADDR, CRE_PARAM_ADDR, CRE_ID, CRE_PARAM, CRE_STATUS,
                   CRE_DATA_ADDR, CRE_DATA_READ };""")
    s = one(s, "    uint8_t page[256];", """    uint8_t page[256];
    uint8_t read_addr[5];
    size_t read_addr_count;
    uint8_t read_buffer[CRE_ONFI_DATA_BYTES];""")
    s = one(s, "static inline bool cre_onfi_reject(CreOnfi *s)", """static inline void cre_onfi_invalidate_data(CreOnfi *s)
{
    s->read_addr_count = 0;
    memset(s->read_addr, 0, sizeof(s->read_addr));
    memset(s->read_buffer, 0, sizeof(s->read_buffer));
}
static inline bool cre_onfi_reject(CreOnfi *s)""")
    s = one(s, "    s->failed = true;\n    return false;", """    s->failed = true;
    cre_onfi_invalidate_data(s);
    return false;""")
    s = one(s, "    if (offset == CRE_NAND_CMD) {\n        s->cursor = 0;", """    if (offset == CRE_NAND_CMD) {
        if (value == 0x30) { /* confirm read: exactly 2 column + 3 row cycles */
            if (s->mode != CRE_DATA_ADDR || s->read_addr_count != 5)
                return cre_onfi_reject(s);
            uint32_t col = (uint32_t)s->read_addr[0] |
                           (uint32_t)s->read_addr[1] << 8;
            uint32_t row = (uint32_t)s->read_addr[2] |
                           (uint32_t)s->read_addr[3] << 8 |
                           (uint32_t)s->read_addr[4] << 16;
            if (col >= CRE_ONFI_DATA_BYTES || row >= CRE_ONFI_DATA_ROWS)
                return cre_onfi_reject(s);
            for (size_t i = 0; i < CRE_ONFI_DATA_BYTES; ++i)
                s->read_buffer[i] = (uint8_t)(i * 73u + row * 37u + (i >> 8) + 0x5au);
            s->cursor = col;
            s->mode = CRE_DATA_READ;
            s->failed = false;
            return true;
        }
        cre_onfi_invalidate_data(s);
        s->cursor = 0;""")
    s = one(s, "        case 0xff: s->mode = CRE_IDLE; s->failed = false; return true;",
        """        case 0xff: s->mode = CRE_IDLE; s->failed = false; return true;
        case 0x00: s->mode = CRE_DATA_ADDR; s->failed = false; return true;""")
    s = one(s, "    if (offset == CRE_NAND_ADDR) {", """    if (offset == CRE_NAND_ADDR) {
        if (s->mode == CRE_DATA_ADDR) {
            if (s->read_addr_count >= sizeof(s->read_addr))
                return cre_onfi_reject(s);
            s->read_addr[s->read_addr_count++] = (uint8_t)value;
            return true;
        }""")
    s = one(s, "    if (s->mode == CRE_PARAM && s->cursor < 768) {",
        """    if (s->mode == CRE_DATA_READ && s->cursor < CRE_ONFI_DATA_BYTES) {
        *value = s->read_buffer[s->cursor++];
        return true;
    }
    if (s->mode == CRE_PARAM && s->cursor < 768) {""")
    return s

if __name__ == "__main__":
    p = Path(sys.argv[1])
    raw = p.read_bytes()
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
    if blob != PIN:
        raise SystemExit("unexpected ONFI producer blob")
    p.write_text(compose(raw.decode("utf-8")))
