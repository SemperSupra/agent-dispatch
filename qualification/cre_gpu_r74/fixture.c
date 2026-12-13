/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "channel.inc"

static uint64_t instance_address(unsigned id)
{
    return UINT64_C(0x00800000) + 8U * id;
}

static void write_word(CreR74Channel *channels, uint64_t addr, uint32_t value)
{
    assert(cre_r74_write(channels, true, addr, 4, value));
}

static uint64_t read_word(CreR74Channel *channels, uint64_t addr)
{
    uint64_t value = UINT64_MAX;

    assert(cre_r74_read(channels, true, addr, 4, &value));
    return value;
}

int main(void)
{
    CreR74Channel channels[R74_CHANNEL_COUNT] = { 0 };
    static const unsigned ids[] = { 0, 7, 127, 128, 511 };
    uint64_t observed = UINT64_MAX;

    assert(!cre_r74_write(channels, false, 0x00800000, 4, 0xa0080020));
    assert(!cre_r74_read(channels, false, 0x00800004, 4, &observed));
    assert(observed == UINT64_MAX);
    puts("PASS default_passthrough");

    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        uint64_t instance = instance_address(ids[i]);
        uint64_t command = instance + 4;
        uint32_t bound_word = UINT32_C(0xa0080020) + ids[i];

        assert(read_word(channels, instance) == 0);
        write_word(channels, command, 0x400);
        assert(read_word(channels, command) == 0);
        write_word(channels, instance, bound_word);
        assert(read_word(channels, instance) == bound_word);
        assert(read_word(channels, command) == 0);
        write_word(channels, command, 0x400);
        assert(read_word(channels, command) == 1);
        write_word(channels, command, 0x801);
        assert(read_word(channels, command) == 0);
        write_word(channels, command, 0x400);
        assert(read_word(channels, command) == 1);
    }
    puts("PASS fixed_slots_independent_bind_enable_disable");

    uint64_t instance = instance_address(7);
    uint64_t command = instance + 4;
    write_word(channels, command, 0x800);
    write_word(channels, command, 0xc00);
    write_word(channels, command, 0x01000001);
    write_word(channels, command, 1);
    assert(read_word(channels, command) == 0);
    write_word(channels, command, 0x400);
    write_word(channels, command, 0xc01);
    write_word(channels, command, 0x10000901);
    assert(read_word(channels, command) == 1);
    puts("PASS pulse_conflict_and_status_forgery");

    write_word(channels, instance, 0x80080027);
    write_word(channels, instance, 0xb0080027);
    write_word(channels, instance, 0xa0080020);
    write_word(channels, instance, 0x80000000);
    assert(read_word(channels, instance) == 0xa0080027);
    assert(read_word(channels, command) == 1);
    puts("PASS unsupported_rebind_refused");

    assert(cre_r74_write(channels, true, command, 2, 0x800));
    assert(cre_r74_write(channels, true, command + 1, 4, 0x800));
    assert(cre_r74_read(channels, true, command + 1, 1, &observed) && !observed);
    assert(read_word(channels, command) == 1);
    puts("PASS partial_and_unaligned_access");

    write_word(channels, instance, 0);
    write_word(channels, instance, 0);
    write_word(channels, command, 0x400);
    assert(!read_word(channels, instance) && !read_word(channels, command));
    assert(read_word(channels, instance_address(0)) == 0xa0080020);
    assert(read_word(channels, instance_address(127) + 4) == 1);
    assert(read_word(channels, instance_address(128) + 4) == 1);
    assert(read_word(channels, instance_address(511) + 4) == 1);
    assert(!cre_r74_write(channels, true, instance_address(1), 4, 0xa0080021));
    assert(!cre_r74_read(channels, true, instance_address(512), 4, &observed));
    puts("PASS unbind_and_neighbor_isolation");

    cre_r74_reset(channels);
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        assert(!read_word(channels, instance_address(ids[i])));
        assert(!read_word(channels, instance_address(ids[i]) + 4));
    }
    puts("PASS reset_clears_all_owned_slots");
    return 0;
}
