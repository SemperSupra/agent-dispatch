/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Source-pinned QTest-only fixture included by Tegra QEMU gpu.c. */

#include "sysemu/qtest.h"
#include "sysemu/runstate.h"

static void cre_pcas_log(const char *event, dma_addr_t address)
{
    qemu_log_mask(LOG_GUEST_ERROR, "CRE_PCAS_FIXTURE event=%s va=0x%" PRIx64 "\n",
                  event, (uint64_t)address);
}

/* Every transfer has a fixed extent and is confined to its pre-admitted
 * fixture RAM location. A mismatched translation produces no data access. */
static bool cre_pcas_transfer(tegra_gpu *s, dma_addr_t va, dma_addr_t expected_pa,
                              dma_addr_t pdb, bool big_page_size, void *data,
                              size_t size, DMADirection direction)
{
    dma_addr_t pa = 0;
    dma_addr_t offset = va & 0xfff;
    IOMMUAccessFlags access = direction == DMA_DIRECTION_TO_DEVICE ? IOMMU_RO : IOMMU_WO;

    if (offset + size > 0x1000 ||
        tegra_gpu_translate_gmmu(s, va - offset, &pa, access, pdb, big_page_size) != MEMTX_OK ||
        (pa | offset) != expected_pa) {
        return false;
    }
    return dma_memory_rw(&address_space_memory, expected_pa, data, size,
                         direction, MEMTXATTRS_UNSPECIFIED) == MEMTX_OK;
}

static void cre_pcas_compute(tegra_gpu *s, dma_addr_t pdb, bool big_page_size)
{
    static const uint8_t expected_qmd[256] = {
        [48] = 1, [52] = 1, [54] = 1, [72] = 0x17, [74] = 1, [76] = 1, [78] = 1,
    };
    uint8_t qmd[256];
    uint8_t instruction[8];
    uint8_t operands[8];
    uint8_t output[4];

    if (!cre_pcas_transfer(s, 0x5000, 0x80008000, pdb, big_page_size,
                           qmd, sizeof(qmd), DMA_DIRECTION_TO_DEVICE)) {
        cre_pcas_log("refused_descriptor_dma", 0x5000);
        return;
    }
    cre_pcas_log("descriptor_fetch", 0x5000);
    if (memcmp(qmd, expected_qmd, sizeof(qmd)) != 0) {
        cre_pcas_log("refused_descriptor", 0x5000);
        return;
    }
    if (!cre_pcas_transfer(s, 0x6008, 0x80009008, pdb, big_page_size,
                           instruction, sizeof(instruction), DMA_DIRECTION_TO_DEVICE)) {
        cre_pcas_log("refused_instruction_dma", 0x6008);
        return;
    }
    cre_pcas_log("instruction_fetch", 0x6008);
    /* Authentic IADD R1, R2, R3 encoding from the separately tested fixture.
     * The lane's register initialization and result export are fixture ABI. */
    if (ldq_le_p(instruction) != UINT64_C(0x5c10000000370201)) {
        cre_pcas_log("refused_instruction", 0x6008);
        return;
    }
    if (!cre_pcas_transfer(s, 0x7008, 0x8000a008, pdb, big_page_size,
                           operands, sizeof(operands), DMA_DIRECTION_TO_DEVICE)) {
        cre_pcas_log("refused_operand_dma", 0x7008);
        return;
    }
    cre_pcas_log("operand_fetch", 0x7008);
    stl_le_p(output, ldl_le_p(operands) + ldl_le_p(operands + 4));
    if (!cre_pcas_transfer(s, 0x7000, 0x8000a000, pdb, big_page_size,
                           output, sizeof(output), DMA_DIRECTION_FROM_DEVICE)) {
        cre_pcas_log("refused_result_dma", 0x7000);
        return;
    }
    cre_pcas_log("result_write", 0x7000);
}

static void cre_pcas_observe_packet(tegra_gpu *s, unsigned int *phase,
                                   tegra_gpu_cmdhdr header, const uint32_t *args,
                                   size_t count, dma_addr_t pdb, bool big_page_size)
{
    if (*phase == 0 && header.data == 0x20014000 && count == 1 && args[0] == 0xb1c0) {
        *phase = 1;
    } else if (*phase == 1 && header.data == 0x20024582 && count == 2 &&
               args[0] == 0 && args[1] == 0x6000) {
        *phase = 2;
    } else if (*phase == 2 && header.data == 0x200140ad && count == 1 && args[0] == 0x50) {
        *phase = 3;
    } else {
        if (*phase == 3) {
            if (header.data == 0x800340af && count == 0) {
                cre_pcas_compute(s, pdb, big_page_size);
            } else {
                cre_pcas_log("refused_signal", 0);
            }
        }
        /* Latch closed for the rest of this GPFIFO entry. */
        *phase = 4;
    }
}
