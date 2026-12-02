/* SPDX-License-Identifier: GPL-2.0-or-later
 * Native adapter deliberately limited to an explicitly admitted diagnostic
 * page in ordinary Tegra DRAM. The system address space is not a GPU IOMMU.
 * BQL and exact flat section checks precede any memory access.
 */
static void cre_r72_observe(tegra_gpu *s, uint32_t command)
{
    uint64_t addr;
    size_t bytes;
    const char *why;
    MemoryRegionSection section;
    uint8_t buf[R72_LIMIT * R72_ENTRY_BYTES] = { 0 };
    MemTxResult result;

    if (!s->cre_r72_page) {
        return;
    }
    if (s->cre_r70_blocked) {
        why = "sticky";
        goto refused;
    }
    why = cre_r72_admit(s->cre_r72_page, s->regs[0x2270 / 4],
                       command, &addr, &bytes);
    if (why) {
        goto refused;
    }
    if (!bql_locked()) {
        why = "no_bql";
        goto refused;
    }
    section = memory_region_find(get_system_memory(), addr, bytes);
    if (!section.mr) {
        why = "region";
        goto refused;
    }
    bool allowed = section.offset_within_address_space == addr &&
        int128_eq(section.size, int128_make64(bytes)) &&
        memory_region_is_ram(section.mr) &&
        !section.readonly && !section.nonvolatile &&
        !memory_region_is_rom(section.mr) &&
        !memory_region_is_romd(section.mr) &&
        !memory_region_is_ram_device(section.mr) &&
        !memory_region_is_protected(section.mr) &&
        !strcmp(memory_region_name(section.mr), "tegra.dram");
    if (!allowed) {
        memory_region_unref(section.mr);
        why = "region";
        goto refused;
    }
    result = dma_memory_read(&address_space_memory, addr, buf, bytes,
                             (MemTxAttrs) { .memory = 1 });
    memory_region_unref(section.mr);
    if (result != MEMTX_OK) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "CRE_R72 dma_error bytes=%zu status=%u\n",
                      bytes, (unsigned)result);
        return;
    }
    qemu_log_mask(LOG_GUEST_ERROR,
                  "CRE_R72 fetched bytes=%zu shape=%s fingerprint=%016" PRIx64 "\n",
                  bytes, cre_r72_shape(buf, command) ? "valid" : "invalid",
                  cre_r72_fingerprint(buf, bytes));
    return;
refused:
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_R72 refused reason=%s\n", why);
}
