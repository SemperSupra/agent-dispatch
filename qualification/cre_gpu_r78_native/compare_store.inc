/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Fixed one-lane compare/add/store fixture, composed after pinned R05.
 * Uses the existing exact-address checked transfers. Default off.
 * No general shader, firmware, arbitrary guest program or hardware claim. */
static void cre_r78_compare_store(tegra_gpu *s, dma_addr_t pdb, bool big_page_size)
{
    static const uint8_t expected_qmd[256] = {
        [48] = 1, [52] = 1, [54] = 1, [72] = 0x17, [74] = 1, [76] = 1, [78] = 1,
    };
    static const struct {
        dma_addr_t va;
        dma_addr_t pa;
        uint64_t word;
    } code[] = {
        { 0x6010, 0x80009010, UINT64_C(0xeed4200000070002) },
        { 0x6018, 0x80009018, UINT64_C(0xeed4200000470003) },
        { 0x6028, 0x80009028, UINT64_C(0x5b62038000370207) },
        { 0x6030, 0x80009030, UINT64_C(0x5c10000000300202) },
        { 0x6038, 0x80009038, UINT64_C(0xeedc200000800002) },
    };
    uint8_t qmd[256], instruction[8], data[4], result[4];
    uint32_t r2, r3;
    bool p0;

    if (!cre_pcas_transfer(s, 0x5000, 0x80008000, pdb, big_page_size,
                           qmd, sizeof(qmd), DMA_DIRECTION_TO_DEVICE)) {
        cre_r05_log("refused_qmd_dma", 0x5000);
        return;
    }
    cre_r05_log("descriptor_fetch", 0x5000);
    if (memcmp(qmd, expected_qmd, sizeof(qmd)) != 0) {
        cre_r05_log("refused_descriptor", 0x5000);
        return;
    }
    /* Reject any unexpected instruction before reading data or issuing STG. */
    for (unsigned int i = 0; i < G_N_ELEMENTS(code); ++i) {
        if (!cre_pcas_transfer(s, code[i].va, code[i].pa, pdb, big_page_size,
                               instruction, sizeof(instruction), DMA_DIRECTION_TO_DEVICE)) {
            cre_r05_log("refused_code_dma", code[i].va);
            return;
        }
        if (ldq_le_p(instruction) != code[i].word) {
            cre_r05_log("refused_opcode", code[i].va);
            return;
        }
        cre_r05_log("instruction_fetch", code[i].va);
    }
    if (!cre_pcas_transfer(s, 0x7000, 0x8000a000, pdb, big_page_size,
                           data, sizeof(data), DMA_DIRECTION_TO_DEVICE)) {
        cre_r05_log("refused_ldg", 0x7000);
        return;
    }
    r2 = ldl_le_p(data);
    cre_r05_log("executed_ldg", 0x7000);
    if (!cre_pcas_transfer(s, 0x7004, 0x8000a004, pdb, big_page_size,
                           data, sizeof(data), DMA_DIRECTION_TO_DEVICE)) {
        cre_r05_log("refused_ldg", 0x7004);
        return;
    }
    r3 = ldl_le_p(data);
    cre_r05_log("executed_ldg", 0x7004);

    /* ISETP.LT.U32.AND P0,PT,R2,R3,PT. Output PT is discarded. */
    p0 = r2 < r3;
    cre_r05_log(p0 ? "executed_isetp_true" : "executed_isetp_false", 0x6028);
    if (!p0) {
        cre_r05_log("skipped_iadd", 0x6030);
        cre_r05_log("skipped_stg", 0x6038);
        return;
    }
    /* @P0 IADD R2,R2,R3; @P0 STG.E.32 [R0+8],R2. */
    r2 += r3;
    cre_r05_log("executed_iadd", 0x6030);
    stl_le_p(result, r2);
    if (!cre_pcas_transfer(s, 0x7008, 0x8000a008, pdb, big_page_size,
                           result, sizeof(result), DMA_DIRECTION_FROM_DEVICE)) {
        cre_r05_log("refused_stg", 0x7008);
        return;
    }
    cre_r05_log("executed_stg", 0x7008);
}
