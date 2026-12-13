/* SPDX-License-Identifier: GPL-2.0-or-later
 * VP-GH2: public synthetic ARM64 QEMU TCG executed-PC witness only.
 * Reuses exact official QEMU 8.2.2 plugin API; no guest write/actuator.
 */
#include "vendor/qemu-8.2.2/qemu-plugin.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
static uint64_t target_pc;
static uint64_t executed_insns;
static uint64_t translated_target;
static uint64_t callback_tbs;

static void target_exec(unsigned int cpu, void *u)
{
    (void)cpu; (void)u;
    uint64_t n = __atomic_add_fetch(&executed_insns, 1, __ATOMIC_RELAXED);
    if (n == 1) {
        fprintf(stderr, "VP_GH2_TARGET_PC_EXEC:0x%" PRIx64 "\n", target_pc);
        fflush(stderr);
    }
}
static void tb_exec(unsigned int cpu, void *u)
{
    (void)cpu; (void)u;
    __atomic_fetch_add(&callback_tbs, 1, __ATOMIC_RELAXED);
}
static void tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    qemu_plugin_register_vcpu_tb_exec_cb(tb, tb_exec, QEMU_PLUGIN_CB_NO_REGS, NULL);
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; ++i) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        if (qemu_plugin_insn_vaddr(insn) == target_pc) {
            __atomic_fetch_add(&translated_target, 1, __ATOMIC_RELAXED);
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, target_exec, QEMU_PLUGIN_CB_NO_REGS, NULL);
        }
    }
}
static void vpgh2_exit(qemu_plugin_id_t id, void *u)
{
    (void)id; (void)u;
    fprintf(stderr,
        "VP_GH2_FINAL:{\"schema\":\"quest3.vpgh2.qemu-exec/1\","
        "\"target_pc\":%" PRIu64 ",\"translated_target\":%" PRIu64 ","
        "\"executed_target_insns\":%" PRIu64 ","
        "\"observed_tb_execution_callbacks\":%" PRIu64 ","
        "\"scope\":\"synthetic-full-system-TCG-not-silicon\"}\n",
        target_pc,
        __atomic_load_n(&translated_target, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_insns, __ATOMIC_RELAXED),
        __atomic_load_n(&callback_tbs, __ATOMIC_RELAXED));
    fflush(stderr);
}
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
        const qemu_info_t *info, int argc, char **argv)
{
    if (!info || !info->system_emulation || argc != 1 ||
        strncmp(argv[0], "target=0x", 9) != 0) {
        return -1;
    }
    char *end = NULL;
    target_pc = strtoull(argv[0] + 7, &end, 0);
    if (!end || *end != '\0' || target_pc < UINT64_C(0x40000000) ||
        target_pc >= UINT64_C(0x50000000) || (target_pc & 3)) {
        return -1;
    }
    fprintf(stderr, "VP_GH2_PLUGIN_INSTALL:target=0x%" PRIx64 "\n", target_pc);
    fflush(stderr);
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans);
    qemu_plugin_register_atexit_cb(id, vpgh2_exit, NULL);
    return 0;
}
