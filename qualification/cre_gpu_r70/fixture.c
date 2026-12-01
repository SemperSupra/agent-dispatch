/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>

typedef struct {
    uint32_t regs[0x20300 / 4];
    bool cre_r70_enabled, cre_r70_blocked, cre_r70_stall_level, cre_r70_legacy_level;
    uint32_t cre_r70_driver, cre_r70_legacy;
    struct { uint64_t addr; } iomem;
    int irq_stall, irq_nonstall;
} tegra_gpu;
static int levels[2], edges[2], rejects;
#define TRACE_IRQ_RAISE(a, irq) do { (void)(a); levels[irq] = 1; edges[irq]++; } while (0)
#define TRACE_IRQ_LOWER(a, irq) do { (void)(a); levels[irq] = 0; edges[irq]++; } while (0)
#define LOG_GUEST_ERROR 1
#define qemu_log_mask(...) do { rejects++; } while (0)
#include "runlist.inc"
static tegra_gpu s;
static void wr(unsigned a, uint32_t v) { assert(cre_r70_write(&s, a, v, 4)); }
static uint32_t rd(unsigned a) { return s.regs[a/4]; }
static void reset(void) {
    memset(s.regs, 0, sizeof(s.regs));
    cre_r70_reset(&s);
    edges[0] = edges[1] = rejects = 0;
}
static void enable(void) { wr(0x140, 1); wr(0x640, 0x100); wr(0x2140, 0x40000000); }
static void ack(void) { wr(0x2a00, 1); wr(0x2100, 0x40000000); }
int main(void) {
    s.irq_stall = 0; s.irq_nonstall = 1;
    assert(!cre_r70_write(&s, 0x2274, 0, 4));
    assert(cre_r70_pre_save(&s) == 0 && cre_r70_post_load(&s, 1) == 0);
    puts("PASS default_passthrough_and_migration_schema");
    s.cre_r70_enabled = true; reset();
    wr(0x2100, 0x40000000); assert(rd(0x2100) == 0);
    wr(0x100, 0x100); assert((rd(0x100) & 0x100) == 0);
    puts("PASS absent_ack_no_forgery");
    wr(0x2274, 0); assert(rd(0x2a00) == 1 && rd(0x2100) == 0x40000000 && !levels[0]);
    wr(0x140, 1); assert(!levels[0]); wr(0x640, 0x100); assert(!levels[0]);
    wr(0x2140, 0x40000000); assert(levels[0] && rd(0x100) == 0x100 && !levels[1]);
    puts("PASS three_gates_and_late_enable");
    wr(0x140, 0); assert(!levels[0] && rd(0x2100) == 0x40000000);
    wr(0x140, 1); assert(levels[0]);
    wr(0x640, 0); assert(!levels[0]); wr(0x640, 0x100); assert(levels[0]);
    wr(0x2140, 0); assert(!levels[0]); wr(0x2140, 0x40000000); assert(levels[0]);
    puts("PASS independent_mask_resume");
    wr(0x2100, 0x40000000); assert(levels[0] && rd(0x2100) == 0x40000000);
    wr(0x2a00, 1); assert(levels[0] && rd(0x2a00) == 0);
    wr(0x2100, 0x40000000); assert(!levels[0] && rd(0x2100) == 0 && rd(0x100) == 0);
    puts("PASS two_stage_ack_order");
    wr(0x2638, 3); wr(0x2274, 0); assert(levels[0] && levels[1] && rd(0x2a00) == 3);
    ack(); assert(!levels[0] && levels[1] && rd(0x2a00) == 2);
    wr(0x2a00, 2); assert(!levels[1]);
    puts("PASS mixed_legacy_driver_pending");
    assert(cre_r70_write(&s, 0x2274, 0, 2)); assert(rd(0x2a00) == 0);
    assert(cre_r70_write(&s, 0x2275, 0, 1)); assert(rd(0x2a00) == 0);
    puts("PASS partial_write_no_completion");
    wr(0x2274, 1); assert(rd(0x2284) & R70_PENDING); assert(!levels[0] && rd(0x2a00) == 0);
    wr(0x2284, 0); wr(0x2274, 0);
    assert(rd(0x2284) & R70_PENDING); assert(!levels[0] && rd(0x2a00) == 0 && rejects == 2);
    puts("PASS unsupported_sticky_block");
    reset(); enable(); wr(0x2274, 0); assert(levels[0] && !(rd(0x2284) & R70_PENDING)); ack();
    puts("PASS reset_recovery");
    reset(); enable(); wr(0x2274, 0x100000); assert(rd(0x2284) & R70_PENDING); assert(!levels[0]);
    puts("PASS other_engine_refused");
    assert(cre_r70_pre_save(&s) == -EINVAL && cre_r70_post_load(&s, 1) == -EINVAL);
    puts("PASS experimental_migration_refusal");
    return 0;
}
