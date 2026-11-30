/* SPDX-License-Identifier: GPL-2.0-or-later
 * Include by pinned QEMU hw/mips/malta.c only in disposable public workcell.
 * Dedicated MIPS synthetic board: no original AVM address map or firmware.
 */
#include "qemu/log.h"
#include "chardev/char-fe.h"
#include "chardev/char.h"
#include "eip97_core.h"

#define CRE_EIP97_LAB_BASE UINT64_C(0x1c000000)
#define CRE_EIP97_LAB_APERTURE UINT64_C(0x20000)
#define CRE_EIP97_DIAG_BASE UINT64_C(0x1b000000)

typedef struct CreEIP97Model {
    MemoryRegion io;
    MemoryRegion diag;
    CharFrontend diagchr;
    CreEIP97LabState state;
} CreEIP97Model;

static MemTxResult cre_eip97_mmio_read(void *opaque, hwaddr offset,
                                       uint64_t *data, unsigned size,
                                       MemTxAttrs attrs)
{
    CreEIP97Model *s = opaque;
    if (cre_eip97_read(&s->state, offset, size, data)) {
        return MEMTX_OK;
    }
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_EIP97_V1 REFUSED_READ\n");
    return MEMTX_ERROR;
}

static MemTxResult cre_eip97_mmio_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size,
                                        MemTxAttrs attrs)
{
    CreEIP97Model *s = opaque;
    if (cre_eip97_write(&s->state, offset, size, value)) {
        qemu_log_mask(LOG_GUEST_ERROR,
             offset == CRE_EIP97_CLOCK_ON ?
             "CRE_EIP97_V1 SYNTH_CLOCK_ON\n" :
             "CRE_EIP97_V1 SYNTH_CLOCK_OFF\n");
        return MEMTX_OK;
    }
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_EIP97_V1 REFUSED_WRITE\n");
    return MEMTX_ERROR;
}

/* Original synthetic firmware writes a three-byte diagnostic witness here.
 * The diagnostic port is not part of the EIP97 or FRITZ target hardware. */
static MemTxResult cre_eip97_diag_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size,
                                         MemTxAttrs attrs)
{
    CreEIP97Model *s = opaque;
    uint8_t byte = value;
    if (offset != 0 || size != 1 || value > UINT8_MAX ||
        qemu_chr_fe_write_all(&s->diagchr, &byte, 1) != 1) {
        qemu_log_mask(LOG_GUEST_ERROR, "CRE_EIP97_DIAG_REFUSED\n");
        return MEMTX_ERROR;
    }
    return MEMTX_OK;
}
static MemTxResult cre_eip97_diag_read(void *opaque, hwaddr offset,
                                        uint64_t *data, unsigned size,
                                        MemTxAttrs attrs)
{
    return MEMTX_ERROR;
}
static const MemoryRegionOps cre_eip97_diag_ops = {
    .read_with_attrs = cre_eip97_diag_read,
    .write_with_attrs = cre_eip97_diag_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps cre_eip97_lab_ops = {
    .read_with_attrs = cre_eip97_mmio_read,
    .write_with_attrs = cre_eip97_mmio_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void cre_eip97_lab_init(MachineState *machine)
{
    CreEIP97Model *s = g_new0(CreEIP97Model, 1);
    Clock *cpuclk = clock_new(OBJECT(machine), "cre-eip97-cpu-clock");
    MemoryRegion *bios = g_new0(MemoryRegion, 1);
    Chardev *diag = qemu_chr_find("crediag");
    MIPSCPU *cpu;
    cre_eip97_reset(&s->state);
    if (!diag) {
        error_report("cre-eip97-lab needs a dedicated synthetic diagnostic chardev");
        exit(1);
    }

    clock_set_hz(cpuclk, 12000000);
    cpu = mips_cpu_create_with_clock(machine->cpu_type, cpuclk,
                                     TARGET_BIG_ENDIAN);
    cpu_mips_irq_init_cpu(cpu);
    cpu_mips_clock_init(cpu);
    memory_region_add_subregion(get_system_memory(), 0, machine->ram);

    /* ROM region owner NULL is required by QEMU 10.2 memory API. */
    memory_region_init_rom(bios, NULL, "cre-eip97-lab.bios",
                           0x10000, &error_fatal);
    memory_region_add_subregion(get_system_memory(), 0x1fc00000, bios);
    if (!machine->firmware ||
        load_image_targphys(machine->firmware, 0x1fc00000,
                            0x10000, &error_fatal) <= 0) {
        error_report("cre-eip97-lab requires a bounded synthetic BIOS");
        exit(1);
    }
    memory_region_init_io(&s->io, OBJECT(machine), &cre_eip97_lab_ops, s,
                          "cre-eip97-lab.synthetic", CRE_EIP97_LAB_APERTURE);
    memory_region_add_subregion(get_system_memory(), CRE_EIP97_LAB_BASE,
                                 &s->io);
    qemu_chr_fe_init(&s->diagchr, diag, &error_fatal);
    memory_region_init_io(&s->diag, OBJECT(machine), &cre_eip97_diag_ops, s,
                          "cre-eip97-lab.diag", 1);
    memory_region_add_subregion(get_system_memory(), CRE_EIP97_DIAG_BASE,
                                 &s->diag);
}

static void cre_eip97_lab_class_init(MachineClass *mc)
{
    mc->default_cpu_type = MIPS_CPU_TYPE_NAME("24Kf");
    mc->default_ram_id = "cre-eip97-lab.ram";
    mc->default_ram_size = 32 * MiB;
    mc->max_cpus = 1;
    mc->no_serial = 1;
    mc->no_parallel = 1;
    mc->no_floppy = 1;
    mc->no_cdrom = 1;
    mc->desc = "CRE bounded synthetic EIP97 register/vantage lab";
    mc->init = cre_eip97_lab_init;
}

DEFINE_MACHINE("cre-eip97-lab", cre_eip97_lab_class_init)
