/* SPDX-License-Identifier: GPL-2.0-or-later
 * Included by pinned hw/mips/mipssim.c only in disposable lab builds.
 * The test address is synthetic, not a recovered target physical address.
 */
#include "chardev/char-fe.h"
#include "chardev/char.h"
#include "qemu/log.h"
#include "cre_asc_tx.h"

#define CRE_ASC_LAB_BASE UINT64_C(0x1e000000)

typedef struct CreAscLab {
    MemoryRegion io;
    CharBackend chr;
} CreAscLab;

static bool cre_asc_lab_emit(void *opaque, uint8_t byte)
{
    CreAscLab *s = opaque;
    return qemu_chr_fe_write_all(&s->chr, &byte, 1) == 1;
}

static MemTxResult cre_asc_lab_read(void *opaque, hwaddr offset,
                                   uint64_t *data, unsigned size,
                                   MemTxAttrs attrs)
{
    if (cre_asc_tx_read(offset, size, data)) {
        return MEMTX_OK;
    }
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_ASC_REFUSED_READ\n");
    return MEMTX_ERROR;
}

static MemTxResult cre_asc_lab_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size,
                                    MemTxAttrs attrs)
{
    if (cre_asc_tx_write(offset, size, value, cre_asc_lab_emit, opaque)) {
        return MEMTX_OK;
    }
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_ASC_REFUSED_WRITE\n");
    return MEMTX_ERROR;
}

static const MemoryRegionOps cre_asc_lab_ops = {
    .read_with_attrs = cre_asc_lab_read,
    .write_with_attrs = cre_asc_lab_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void cre_asc_lab_init(MachineState *machine)
{
    CreAscLab *s = g_new0(CreAscLab, 1);
    Chardev *chr = qemu_chr_find("creasc");

    if (!chr) {
        error_report("cre-asc-lab requires a dedicated creasc chardev");
        exit(1);
    }
    /* Retain the existing MIPS reference machine, not a target board claim. */
    mips_mipssim_init(machine);
    qemu_chr_fe_init(&s->chr, chr, &error_fatal);
    memory_region_init_io(&s->io, OBJECT(machine), &cre_asc_lab_ops, s,
                          "cre-asc-lab.tx", 0x100);
    memory_region_add_subregion(get_system_memory(), CRE_ASC_LAB_BASE, &s->io);
}

static void cre_asc_lab_machine_init(MachineClass *mc)
{
    mips_mipssim_machine_init(mc);
    mc->desc = "CRE bounded ASC TX laboratory (synthetic address map)";
    mc->init = cre_asc_lab_init;
}

DEFINE_MACHINE("cre-asc-lab", cre_asc_lab_machine_init)
