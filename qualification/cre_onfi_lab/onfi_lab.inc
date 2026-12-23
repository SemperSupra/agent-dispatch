/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "cre_onfi_discovery.h"
#include "system/reset.h"
#define CRE_ONFI_LAB_BASE UINT64_C(0x1e001000)
typedef struct {
    MemoryRegion io;
    CreOnfi nand;
} CreOnfiLab;

static MemTxResult cre_onfi_lab_read(void *opaque, hwaddr offset,
                                   uint64_t *data, unsigned size,
                                   MemTxAttrs attrs)
{
    CreOnfiLab *s = opaque;
    if (cre_onfi_read(&s->nand, offset, size, data)) return MEMTX_OK;
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_ONFI_REFUSED_READ\n");
    return MEMTX_ERROR;
}

static MemTxResult cre_onfi_lab_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size,
                                    MemTxAttrs attrs)
{
    CreOnfiLab *s = opaque;
    if (cre_onfi_write(&s->nand, offset, size, value)) return MEMTX_OK;
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_ONFI_REFUSED_WRITE\n");
    return MEMTX_ERROR;
}

static const MemoryRegionOps cre_onfi_lab_ops = {
    .read_with_attrs = cre_onfi_lab_read,
    .write_with_attrs = cre_onfi_lab_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

/* Machine-lifetime lab state: reset callback installed once; process owns retirement. */
static void cre_onfi_lab_reset(void *opaque)
{
    CreOnfiLab *s = opaque;
    cre_onfi_init(&s->nand);
}

static void cre_onfi_lab_init(MachineState *machine)
{
    CreOnfiLab *s = g_new0(CreOnfiLab, 1);
    cre_onfi_init(&s->nand);
    memory_region_init_io(&s->io, OBJECT(machine), &cre_onfi_lab_ops, s,
                          "cre-onfi-lab.discovery", 0x100);
    memory_region_add_subregion(get_system_memory(), CRE_ONFI_LAB_BASE, &s->io);
    qemu_register_reset(cre_onfi_lab_reset, s);
}
