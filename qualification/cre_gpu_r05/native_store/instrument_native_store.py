#!/usr/bin/env python3
"""Add bounded, source-pinned SM53 LDG/IADD/STG execution to the existing PCAS QTest fixture.

This deliberately extends only an opt-in, guest-CPU-stopped QTest fixture.
No claim of a general Maxwell ISA, scheduler, context switch, or Linux nvgpu driver.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess

BASE_FIXTURE_GIT_BLOB = "00aefda17413dd092952b16c73367a922b601e91"
DONOR = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
HELPER = r'''
/* CRE R05 exact SM53 compiler-witness four-operation program.
 * Only enabled in stopped QTest mode after the existing explicit fixture gate.
 * This is fixed instruction semantics, not an arbitrary guest shader executor. */
static void cre_r05_log(const char *event, dma_addr_t address)
{
    qemu_log_mask(LOG_GUEST_ERROR,
                  "CRE_R05_NATIVE event=%s va=0x%" PRIx64 "\n",
                  event, (uint64_t)address);
}

static void cre_r05_execute(tegra_gpu *s, dma_addr_t pdb, bool big_page_size)
{
    static const uint8_t expected_qmd[256] = {
        [48] = 1, [52] = 1, [54] = 1, [72] = 0x17, [74] = 1, [76] = 1, [78] = 1,
    };
    /* These exact UAM-emitted instruction words were independently
     * source-built and disassembled by the existing GPU R01 ISA workcell. */
    static const struct {
        dma_addr_t va;
        dma_addr_t pa;
        uint64_t encoding;
        const char *method;
    } code[] = {
        { 0x6010, 0x80009010, UINT64_C(0xeed4200000070002), "LDG_R2" },
        { 0x6018, 0x80009018, UINT64_C(0xeed4200000470003), "LDG_R3" },
        { 0x6028, 0x80009028, UINT64_C(0x5c10000000370202), "IADD_R2" },
        { 0x6030, 0x80009030, UINT64_C(0xeedc200000870002), "STG_R2" },
    };
    uint8_t qmd[256];
    uint8_t instruction[8];
    uint8_t datum[4];
    uint32_t registers[256] = {0};
    uint8_t result[4];
    unsigned int i;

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

    /* Transactional: validate all four original instruction words BEFORE
     * fetching operands or performing a guest-memory write. */
    for (i = 0; i < G_N_ELEMENTS(code); ++i) {
        if (!cre_pcas_transfer(s, code[i].va, code[i].pa, pdb, big_page_size,
                               instruction, sizeof(instruction),
                               DMA_DIRECTION_TO_DEVICE)) {
            cre_r05_log("refused_code_dma", code[i].va);
            return;
        }
        if (ldq_le_p(instruction) != code[i].encoding) {
            cre_r05_log("refused_opcode", code[i].va);
            return;
        }
        cre_r05_log("instruction_fetch", code[i].va);
    }

    /* Decode semantics of exact UAM LDG.E.B32 R2,[R0] and R3,[R0+4].
     * Program R0 is a fixture-defined one-lane base, not an emulated
     * c[0x140] LDC, warp scheduler or arbitrary register allocator. */
    if (!cre_pcas_transfer(s, 0x7000, 0x8000a000, pdb, big_page_size,
                           datum, sizeof(datum), DMA_DIRECTION_TO_DEVICE)) {
        cre_r05_log("refused_ldg", 0x7000);
        return;
    }
    registers[2] = ldl_le_p(datum);
    cre_r05_log("executed_ldg", 0x7000);
    if (!cre_pcas_transfer(s, 0x7004, 0x8000a004, pdb, big_page_size,
                           datum, sizeof(datum), DMA_DIRECTION_TO_DEVICE)) {
        cre_r05_log("refused_ldg", 0x7004);
        return;
    }
    registers[3] = ldl_le_p(datum);
    cre_r05_log("executed_ldg", 0x7004);

    registers[2] += registers[3]; /* native IADD UINT32 wraparound */
    cre_r05_log("executed_iadd", 0x6028);

    stl_le_p(result, registers[2]);
    /* Exactly one result store is performed by modeled native STG.E.B32
     * [R0+8],R2 through GMMU translation with a checked write permission.
     * No previous fixture-owned result export is reachable in this arm. */
    if (!cre_pcas_transfer(s, 0x7008, 0x8000a008, pdb, big_page_size,
                           result, sizeof(result), DMA_DIRECTION_FROM_DEVICE)) {
        cre_r05_log("refused_stg", 0x7008);
        return;
    }
    cre_r05_log("executed_stg", 0x7008);
}
'''

def gitblob(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()

def patch(donor: Path) -> tuple[str, str]:
    revision = subprocess.check_output(
        ["git", "-C", str(donor), "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != DONOR:
        raise RuntimeError("unapproved Tegra QEMU donor revision")
    target = donor / "hw/arm/tegra2/ahb/gpu/cre_pcas_fixture.inc"
    original = target.read_bytes()
    if gitblob(original) != BASE_FIXTURE_GIT_BLOB:
        raise RuntimeError("not exact GPU #1202 fixture or already patched")
    src = original.decode()
    marker = "static void cre_pcas_compute(tegra_gpu *s, dma_addr_t pdb, bool big_page_size)\n{"
    if src.count(marker) != 1:
        raise RuntimeError("PCAS function insertion point ambiguous")
    replaced = (
        HELPER + "\n" + marker + "\n"
        '    if (g_strcmp0(g_getenv("CRE_GPU_NATIVE_STG"), "1") == 0) {\n'
        "        cre_r05_execute(s, pdb, big_page_size);\n"
        "        return;\n"
        "    }"
    )
    src = src.replace(marker, replaced)
    target.write_bytes(src.encode())
    return hashlib.sha256(original).hexdigest(), hashlib.sha256(src.encode()).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("donor", type=Path)
    args = parser.parse_args()
    before, after = patch(args.donor)
    print(f"R05_NATIVE_OVERLAY_PASS source_before={before} source_after={after}")

if __name__ == "__main__":
    main()
