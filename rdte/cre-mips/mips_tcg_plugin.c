/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic MIPS BE QEMU 8.2.2 execution and successful-memory witness.
 * Read-only TCG plugin, no network/target access, no firmware bytes.
 * Reuses the qualified upstream QEMU 8.2.2 GPL header from VP-TCG1.
 */
#include "../quest3/vendor/qemu-8.2.2/qemu-plugin.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t expected_entry;
static uint64_t expected_word;
static uint64_t translated_tbs, translated_insns;
static uint64_t executed_tbs, executed_insns, executed_entry;
static uint64_t successful_word_loads, successful_word_stores;

static void on_tb_exec(unsigned int cpu, void *unused)
{
    (void)cpu; (void)unused;
    __atomic_fetch_add(&executed_tbs, 1, __ATOMIC_RELAXED);
}

static void on_insn_exec(unsigned int cpu, void *address)
{
    (void)cpu;
    __atomic_fetch_add(&executed_insns, 1, __ATOMIC_RELAXED);
    if ((uint64_t)(uintptr_t)address == expected_entry) {
        __atomic_fetch_add(&executed_entry, 1, __ATOMIC_RELAXED);
    }
}

/* The callback only reports SUCCESSFUL memory accesses, never a fault. */
static void on_mem(unsigned int cpu, qemu_plugin_meminfo_t info,
                   uint64_t vaddr, void *unused)
{
    (void)cpu; (void)unused;
    if (vaddr == expected_word) {
        if (qemu_plugin_mem_is_store(info)) {
            __atomic_fetch_add(&successful_word_stores, 1, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&successful_word_loads, 1, __ATOMIC_RELAXED);
        }
    }
}

static void on_translation(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    __atomic_fetch_add(&translated_tbs, 1, __ATOMIC_RELAXED);
    size_t n = qemu_plugin_tb_n_insns(tb);
    __atomic_fetch_add(&translated_insns, (uint64_t)n, __ATOMIC_RELAXED);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, on_tb_exec,
                                          QEMU_PLUGIN_CB_NO_REGS, NULL);
    for (size_t j = 0; j < n; ++j) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, j);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_cb(
            insn, on_insn_exec, QEMU_PLUGIN_CB_NO_REGS,
            (void *)(uintptr_t)pc);
        qemu_plugin_register_vcpu_mem_cb(
            insn, on_mem, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
    }
}

static void on_plugin_exit(qemu_plugin_id_t id, void *unused)
{
    (void)id; (void)unused;
    fprintf(stderr,
        "CRE_MIPS_TCG_FINAL:{\"schema\":\"cre.public.mips-tcg-memory/1\","
        "\"translated_tbs\":%" PRIu64 ",\"translated_insns\":%" PRIu64 ","
        "\"executed_tbs\":%" PRIu64 ",\"executed_insns\":%" PRIu64 ","
        "\"entry_executions\":%" PRIu64 ","
        "\"successful_word_loads\":%" PRIu64 ","
        "\"successful_word_stores\":%" PRIu64 ","
        "\"scope\":\"synthetic MIPS BE userspace TCG\"}\n",
        __atomic_load_n(&translated_tbs, __ATOMIC_RELAXED),
        __atomic_load_n(&translated_insns, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_tbs, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_insns, __ATOMIC_RELAXED),
        __atomic_load_n(&executed_entry, __ATOMIC_RELAXED),
        __atomic_load_n(&successful_word_loads, __ATOMIC_RELAXED),
        __atomic_load_n(&successful_word_stores, __ATOMIC_RELAXED));
    fflush(stderr);
}

static int parse_address(const char *arg, const char *prefix, uint64_t *value)
{
    size_t n = strlen(prefix);
    if (strncmp(arg, prefix, n) != 0 || !arg[n]) {
        return -1;
    }
    char *end = NULL;
    unsigned long long parsed = strtoull(arg + n, &end, 0);
    if (!end || *end != '\0' || parsed == 0 || parsed > UINT32_MAX) {
        return -1;
    }
    *value = (uint64_t)parsed;
    return 0;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(
    qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    if (!info || info->system_emulation || !info->target_name ||
        strcmp(info->target_name, "mips") != 0 ||
        argc != 2 || parse_address(argv[0], "start=", &expected_entry) != 0 ||
        parse_address(argv[1], "word=", &expected_word) != 0 ||
        expected_entry == expected_word || (expected_word & 3)) {
        return -1;
    }
    fprintf(stderr, "CRE_MIPS_TCG_INSTALL:PASS\n");
    fflush(stderr);
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translation);
    qemu_plugin_register_atexit_cb(id, on_plugin_exit, NULL);
    return 0;
}
