/* SPDX-License-Identifier: GPL-2.0-or-later
 * VP-TCG1: PUBLIC SYNTHETIC-only QEMU 8.2.2 translation vs actual execution.
 *
 * Read-only TCG callbacks: no guest memory writes, target firmware, network,
 * control-plane admission, disk or credentials. Guest kernel boot is external.
 * Translation is NOT execution; callback counters record only executions.
 */
#include "vendor/qemu-8.2.2/qemu-plugin.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t translated_tbs;
static uint64_t translated_insns;
static uint64_t executed_tbs;
static uint64_t executed_initial_pc;
static uint64_t executed_following_pc;
static uint64_t per_vcpu_tbs[4];

static void tb_exec(unsigned int cpu, void *arg)
{
    (void)arg;
    uint64_t count = __atomic_add_fetch(&executed_tbs, 1, __ATOMIC_RELAXED);
    if (count == 1 || count == UINT64_C(100000)) {
        fprintf(stderr, "VP_TCG1_TB_EXEC:{\"executed_tbs\":%" PRIu64
                ",\"translated_tbs\":%" PRIu64 "}\n",
                count, __atomic_load_n(&translated_tbs, __ATOMIC_RELAXED));
        fflush(stderr);
    }
    if (cpu < 4) {
        __atomic_fetch_add(&per_vcpu_tbs[cpu], 1, __ATOMIC_RELAXED);
    }
}

static void selected_insn_exec(unsigned int cpu, void *arg)
{
    (void)cpu;
    uint64_t pc = (uint64_t)(uintptr_t)arg;
    if (pc == UINT64_C(0x40000000)) {
        uint64_t prior = __atomic_fetch_add(&executed_initial_pc, 1, __ATOMIC_RELAXED);
        if (prior == 0) {
            fprintf(stderr, "VP_TCG1_PC_EXEC:0x40000000\n");
            fflush(stderr);
        }
    } else if (pc == UINT64_C(0x40000004)) {
        uint64_t prior = __atomic_fetch_add(&executed_following_pc, 1, __ATOMIC_RELAXED);
        if (prior == 0) {
            fprintf(stderr, "VP_TCG1_PC_EXEC:0x40000004\n");
            fflush(stderr);
        }
    }
}

static void tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    __atomic_fetch_add(&translated_tbs, 1, __ATOMIC_RELAXED);
    size_t count = qemu_plugin_tb_n_insns(tb);
    __atomic_fetch_add(&translated_insns, (uint64_t)count, __ATOMIC_RELAXED);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, tb_exec, QEMU_PLUGIN_CB_NO_REGS, NULL);
    for (size_t n = 0; n < count; ++n) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, n);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc == UINT64_C(0x40000000) || pc == UINT64_C(0x40000004)) {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, selected_insn_exec, QEMU_PLUGIN_CB_NO_REGS,
                (void *)(uintptr_t)pc);
        }
    }
}

static void vp_plugin_atexit(qemu_plugin_id_t id, void *userdata)
{
    (void)id; (void)userdata;
    char line[768];
    int n = snprintf(line, sizeof(line),
        "VP_TCG1_FINAL:{\"schema\":\"cre.tcg.exec-vs-translation/1\","
        "\"translated_tbs\":%" PRIu64 ",\"translated_insns\":%" PRIu64 ","
        "\"executed_tbs\":%" PRIu64 ","
        "\"executed_pc_0x40000000\":%" PRIu64 ","
        "\"executed_pc_0x40000004\":%" PRIu64 ","
        "\"cpu0_executed_tbs\":%" PRIu64 ","
        "\"cpu1_executed_tbs\":%" PRIu64 ","
        "\"scope\":\"synthetic ARM64 QEMU TCG, callback not silicon\"}\n",
        __atomic_load_n(&translated_tbs, __ATOMIC_RELAXED),
        __atomic_load_n(&translated_insns, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_tbs, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_initial_pc, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_following_pc, __ATOMIC_RELAXED),
        __atomic_load_n(&per_vcpu_tbs[0], __ATOMIC_RELAXED),
        __atomic_load_n(&per_vcpu_tbs[1], __ATOMIC_RELAXED));
    if (n > 0 && (size_t)n < sizeof(line)) {
        fprintf(stderr, "%s", line);
        fflush(stderr);
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
        const qemu_info_t *info, int argc, char **argv)
{
    (void)argc; (void)argv;
    if (!info || !info->system_emulation) {
        return -1;
    }
    fprintf(stderr, "VP_TCG1_PLUGIN_INSTALL:PASS arch=%s vcpus=%d\n",
            info->target_name ? info->target_name : "unknown", info->system.smp_vcpus);
    fflush(stderr);
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans);
    qemu_plugin_register_atexit_cb(id, vp_plugin_atexit, NULL);
    return 0;
}
