/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "asc_tx.h"
#include <assert.h>
#include <string.h>

struct receiver { uint8_t bytes[4]; size_t count; bool deny; };

static bool emit(void *opaque, uint8_t b)
{
    struct receiver *r = opaque;
    if (r->deny || r->count == sizeof(r->bytes)) {
        return false;
    }
    r->bytes[r->count++] = b;
    return true;
}

int main(void)
{
    struct receiver r = {0};
    uint64_t value = 0;
    assert(cre_asc_tx_read(0x48, 4, &value) && value == 0x01000000);
    for (const char *p = "CRE\n"; *p; p++) {
        assert(cre_asc_tx_write(0x23, 1, (uint8_t)*p, emit, &r));
    }
    assert(r.count == 4 && !memcmp(r.bytes, "CRE\n", 4));
    assert(!cre_asc_tx_write(0x20, 1, 'X', emit, &r));
    assert(!cre_asc_tx_write(0x20, 4, 'X', emit, &r));
    assert(!cre_asc_tx_write(0x23, 1, 256, emit, &r));
    assert(!cre_asc_tx_write(0x23, 1, 1, NULL, &r));
    assert(!cre_asc_tx_write(0x23, 1, 'X', emit, &r));
    assert(r.count == 4 && !memcmp(r.bytes, "CRE\n", 4));
    r.deny = true;
    r.count = 0;
    assert(!cre_asc_tx_write(0x23, 1, 'X', emit, &r) && r.count == 0);
    assert(!cre_asc_tx_read(0x48, 1, &value) && value == 0);
    assert(!cre_asc_tx_read(0x40, 4, &value) && value == 0);
    assert(cre_asc_tx_read(0x48, 4, &value) && value == 0x01000000);
    return 0;
}
