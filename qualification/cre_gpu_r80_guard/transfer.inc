/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The diagnostic fixture uses a fixed synthetic page-table profile.
 * The general donor FIFO/GMMU paths are NOT secured by this helper. */
#include "cre_r80_policy.inc"

static bool cre_r80_ram_transfer(dma_addr_t pa, void *data, size_t size,
                                 DMADirection direction)
{
    MemoryRegionSection section;
    MemTxResult status;
    if (!data || !size || !bql_locked()) {
        return false;
    }
    section = memory_region_find(get_system_memory(), pa, size);
    if (!section.mr) {
        return false;
    }
    bool allowed = section.offset_within_address_space == pa &&
        int128_eq(section.size, int128_make64(size)) &&
        memory_region_is_ram(section.mr) && !section.readonly &&
        !section.nonvolatile && !memory_region_is_rom(section.mr) &&
        !memory_region_is_romd(section.mr) &&
        !memory_region_is_ram_device(section.mr) &&
        !memory_region_is_protected(section.mr) &&
        !strcmp(memory_region_name(section.mr), "tegra.dram");
    if (!allowed) {
        memory_region_unref(section.mr);
        return false;
    }
    status = dma_memory_rw(&address_space_memory, pa, data, size,
                           direction, (MemTxAttrs) { .memory = 1 });
    memory_region_unref(section.mr);
    return status == MEMTX_OK;
}

static bool cre_pcas_transfer(tegra_gpu *s, dma_addr_t va, dma_addr_t expected_pa,
                              dma_addr_t pdb, bool big_page_size, void *data,
                              size_t size, DMADirection direction)
{
    uint8_t pde[8], pte[8];
    bool write = direction == DMA_DIRECTION_FROM_DEVICE;
    (void)s;
    (void)big_page_size; /* This fixed VA range uses 4 KiB PTEs in either mode. */
    if ((direction != DMA_DIRECTION_TO_DEVICE && !write) ||
        !cre_r80_shape(pdb, va, expected_pa, size, write) ||
        !bql_locked()) {
        return false;
    }
    if (!cre_r80_ram_transfer(pdb, pde, sizeof(pde), DMA_DIRECTION_TO_DEVICE) ||
        !cre_r80_pde(ldl_le_p(pde), ldl_le_p(pde + 4))) {
        return false;
    }
    /* The PDE was checked against the exact admitted coherent table. */
    dma_addr_t entry = UINT64_C(0x80004000) + (va >> 12) * 8;
    if (!cre_r80_ram_transfer(entry, pte, sizeof(pte), DMA_DIRECTION_TO_DEVICE) ||
        !cre_r80_pte(va, expected_pa, ldl_le_p(pte), ldl_le_p(pte + 4), write)) {
        return false;
    }
    return cre_r80_ram_transfer(expected_pa, data, size, direction);
}
