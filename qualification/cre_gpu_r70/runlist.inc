/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Experimental GM20B driver-facing empty-runlist contract. This is a
 * source-derived hypothesis, not a physical timing/behavior claim.
 * Only engine 0, count 0, and a fresh/never-unsupported runlist are admitted.
 * The legacy synthetic event source stays independent.
 */
#define R70_FIFO_RUNLIST (1U << 30)
#define R70_MC_PFIFO (1U << 8)
#define R70_PENDING (1U << 20)
#define R70_REG(s, n) ((s)->regs[(n) / 4])

static void cre_r70_update(tegra_gpu *s)
{
    bool stall, legacy;
    R70_REG(s, 0x2a00) = s->cre_r70_legacy | s->cre_r70_driver;
    if (s->cre_r70_driver) {
        R70_REG(s, 0x2100) |= R70_FIFO_RUNLIST;
    }
    if (R70_REG(s, 0x2100) & R70_REG(s, 0x2140) & R70_FIFO_RUNLIST) {
        R70_REG(s, 0x100) |= R70_MC_PFIFO;
    } else {
        R70_REG(s, 0x100) &= ~R70_MC_PFIFO;
    }
    stall = (R70_REG(s, 0x100) & R70_REG(s, 0x640) & R70_MC_PFIFO)
            && ((R70_REG(s, 0x140) & 3U) == 1U);
    legacy = s->cre_r70_legacy != 0;
    if (stall != s->cre_r70_stall_level) {
        s->cre_r70_stall_level = stall;
        if (stall) {
            TRACE_IRQ_RAISE(s->iomem.addr, s->irq_stall);
        } else {
            TRACE_IRQ_LOWER(s->iomem.addr, s->irq_stall);
        }
    }
    if (legacy != s->cre_r70_legacy_level) {
        s->cre_r70_legacy_level = legacy;
        if (legacy) {
            TRACE_IRQ_RAISE(s->iomem.addr, s->irq_nonstall);
        } else {
            TRACE_IRQ_LOWER(s->iomem.addr, s->irq_nonstall);
        }
    }
}

static bool cre_r70_write(tegra_gpu *s, uint64_t offset,
                          uint64_t value, unsigned size)
{
    uint64_t word = offset & ~3ULL;
    uint32_t v = value;
    if (!s->cre_r70_enabled) {
        return false;
    }
    switch (word) {
    case 0x100: case 0x140: case 0x640: case 0x2100: case 0x2140:
    case 0x2274: case 0x2284: case 0x2638: case 0x2a00:
        /* Narrow owned register set; reject partial/unaligned writes. */
        if (size != 4 || offset != word) {
            return true;
        }
        break;
    default:
        return false;
    }

    switch (word) {
    case 0x100: /* Only the derived PFIFO bit is owned. */
        R70_REG(s, word) = (R70_REG(s, word) & R70_MC_PFIFO)
                          | (v & ~R70_MC_PFIFO);
        break;
    case 0x2100: /* W1C for the admitted FIFO runlist bit only. */
        R70_REG(s, word) &= ~(v & R70_FIFO_RUNLIST);
        break;
    case 0x2284: /* Driver may observe but not forge our pending state. */
        break;
    case 0x2274:
        R70_REG(s, word) = v;
        if (v == 0 && !s->cre_r70_blocked) {
            /* Bounded, synchronous empty command; no descriptor/DMA work. */
            s->cre_r70_driver |= 1U;
            R70_REG(s, 0x2100) |= R70_FIFO_RUNLIST;
            R70_REG(s, 0x2284) &= ~R70_PENDING;
        } else {
            /* Unsupported commands never acquire a successful completion.
             * Engine-0 status remains blocked until reset. Do not invent
             * a hardware error code or consume guest memory. */
            s->cre_r70_blocked = true;
            R70_REG(s, 0x2284) |= R70_PENDING;
            qemu_log_mask(LOG_GUEST_ERROR,
                          "CRE_R70_UNSUPPORTED_RUNLIST value=0x%08x\n", v);
        }
        break;
    case 0x2638: /* Preserve the legacy synthetic nonstall source. */
        R70_REG(s, word) = v;
        s->cre_r70_legacy |= v;
        R70_REG(s, 0x20290) = 0;
        break;
    case 0x2a00:
        s->cre_r70_driver &= ~v;
        s->cre_r70_legacy &= ~v;
        break;
    default: /* 0x140, 0x640, 0x2140: ordinary gate configuration. */
        R70_REG(s, word) = v;
        break;
    }
    cre_r70_update(s);
    return true;
}

static void cre_r70_reset(tegra_gpu *s)
{
    s->cre_r70_driver = 0;
    s->cre_r70_legacy = 0;
    s->cre_r70_blocked = false;
    s->cre_r70_stall_level = false;
    s->cre_r70_legacy_level = false;
    if (s->cre_r70_enabled) {
        TRACE_IRQ_LOWER(s->iomem.addr, s->irq_stall);
        TRACE_IRQ_LOWER(s->iomem.addr, s->irq_nonstall);
    }
}

/* Preserve the donor v1 register-only schema for default mode. Experimental
 * private state is deliberately NOT migration-qualified: reject save/load. */
static int cre_r70_pre_save(void *opaque)
{
    tegra_gpu *s = opaque;
    return s->cre_r70_enabled ? -EINVAL : 0;
}
static int cre_r70_post_load(void *opaque, int version_id)
{
    (void)version_id;
    return cre_r70_pre_save(opaque);
}
