/* SPDX-License-Identifier: GPL-2.0-or-later
 * Included by pinned hw/mips/malta.c only in disposable lab builds.
 * The test address is synthetic, not a recovered target physical address.
 */
#include "chardev/char-fe.h"
#include "chardev/char.h"
#include "qemu/log.h"
#include "cre_asc_tx.h"

#define CRE_ASC_LAB_BASE UINT64_C(0x1e000000)

typedef struct CreAscLab {
    MemoryRegion io;
    CharFrontend chr;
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
    /* Dedicated minimal lab: no borrowed board devices or target map. */
    Clock *cpuclk = clock_new(OBJECT(machine), "cre-asc-cpu-clock");
    MemoryRegion *bios = g_new0(MemoryRegion, 1);
    MIPSCPU *cpu;

    clock_set_hz(cpuclk, 12000000);
    cpu = mips_cpu_create_with_clock(machine->cpu_type, cpuclk,
                                     TARGET_BIG_ENDIAN);
    cpu_mips_irq_init_cpu(cpu);
    cpu_mips_clock_init(cpu);
    memory_region_add_subregion(get_system_memory(), 0, machine->ram);
    /* Migratable ROM ownership requires a DeviceState or NULL. */
    memory_region_init_rom(bios, NULL, "cre-asc-lab.bios",
                           0x10000, &error_fatal);
    memory_region_add_subregion(get_system_memory(), 0x1fc00000, bios);
    if (!machine->firmware ||
        load_image_targphys(machine->firmware, 0x1fc00000, 0x10000, &error_fatal) <= 0) {
        error_report("cre-asc-lab requires a bounded source-known BIOS");
        exit(1);
    }
    qemu_chr_fe_init(&s->chr, chr, &error_fatal);
    memory_region_init_io(&s->io, OBJECT(machine), &cre_asc_lab_ops, s,
                          "cre-asc-lab.tx", 0x100);
    memory_region_add_subregion(get_system_memory(), CRE_ASC_LAB_BASE, &s->io);
}

static void cre_asc_lab_machine_init(MachineClass *mc)
{
    mc->default_cpu_type = MIPS_CPU_TYPE_NAME("24Kf");
    mc->default_ram_id = "cre-asc-lab.ram";
    mc->default_ram_size = 32 * MiB;
    mc->max_cpus = 1;
    mc->no_serial = 1;
    mc->no_parallel = 1;
    mc->no_floppy = 1;
    mc->no_cdrom = 1;
    mc->desc = "CRE bounded ASC TX laboratory (synthetic address map)";
    mc->init = cre_asc_lab_init;
}

DEFINE_MACHINE("cre-asc-lab", cre_asc_lab_machine_init)
