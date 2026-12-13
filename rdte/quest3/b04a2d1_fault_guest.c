/* Public synthetic B04A2-D1 guest: Linux signal/PC/maps/auxv diagnostic only.
 * Does not include or qualify Android, Horizon, stock firmware, or hardware.
 * This binary runs as /init in an ARM64 QEMU virt guest and as --once on Linux.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <unistd.h>
#include <ucontext.h>

static sigjmp_buf fault_return;
static volatile sig_atomic_t fault_seen;
static volatile sig_atomic_t fault_signal;
static volatile sig_atomic_t fault_code;
static volatile uintptr_t fault_address;
static volatile uintptr_t fault_pc;
static volatile int sink;

static void fault_handler(int signo, siginfo_t *si, void *context) {
    ucontext_t *ctx = (ucontext_t *)context;
    fault_seen = 1;
    fault_signal = signo;
    fault_code = si->si_code;
    fault_address = (uintptr_t)si->si_addr;
#if defined(__aarch64__)
    fault_pc = (uintptr_t)ctx->uc_mcontext.pc;
#elif defined(__x86_64__)
    fault_pc = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
#else
#error "Only x86_64 host and aarch64 guest supported"
#endif
    siglongjmp(fault_return, 1);
}

static int probe_fault(const char *name, int maperr, uintptr_t target, size_t pagesz) {
    fault_seen = 0;
    fault_signal = 0;
    fault_code = 0;
    fault_address = 0;
    fault_pc = 0;
    if (sigsetjmp(fault_return, 1) == 0) {
        volatile uint32_t *address = (volatile uint32_t *)target;
        *address = 0x1234;
        sink++;
    }
    int ok = fault_seen && fault_signal == SIGSEGV &&
             fault_code == (maperr ? SEGV_MAPERR : SEGV_ACCERR) &&
             fault_address == target && fault_pc != 0 && pagesz >= 4096;
    printf("B04A2_CASE name=%s code=%d pc=0x%lx addr=0x%lx expected=%d status=%s\n",
           name, (int)fault_code, (unsigned long)fault_pc,
           (unsigned long)fault_address, maperr ? SEGV_MAPERR : SEGV_ACCERR,
           ok ? "PASS" : "FAIL");
    return ok;
}

static int check_proc(size_t *map_count, size_t *auxv_len, unsigned long *pagesz) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    *map_count = 0;
    if (f != NULL) {
        while (fgets(line, sizeof(line), f) != NULL) ++*map_count;
        fclose(f);
    }
    unsigned char auxbuf[2048];
    FILE *a = fopen("/proc/self/auxv", "rb");
    *auxv_len = 0;
    if (a != NULL) {
        *auxv_len = fread(auxbuf, 1, sizeof(auxbuf), a);
        fclose(a);
    }
    *pagesz = getauxval(AT_PAGESZ);
    int ok = *map_count > 0 && *auxv_len >= 2 * sizeof(unsigned long) &&
             *pagesz >= 4096 && (*pagesz & (*pagesz - 1)) == 0;
    printf("B04A2_PROC maps=%lu auxv_bytes=%lu pagesz=%lu status=%s\n",
           (unsigned long)*map_count, (unsigned long)*auxv_len, *pagesz,
           ok ? "PASS" : "FAIL");
    return ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("B04A2_BEGIN scope=synthetic-linux-full-system version=1\n");
    if (access("/proc/self/maps", R_OK) != 0) {
        if (mount("proc", "/proc", "proc", 0, "") != 0) {
            printf("B04A2_MOUNT status=FAIL errno=%d\n", errno);
            return 3;
        }
    }
    size_t maps = 0, auxv = 0;
    unsigned long pagesz = 0;
    int ok = check_proc(&maps, &auxv, &pagesz);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        printf("B04A2_SIGNAL status=FAIL errno=%d\n", errno);
        return 4;
    }
    ok &= probe_fault("maperr", 1, 0x4000, (size_t)pagesz);
    void *page = mmap(NULL, (size_t)pagesz, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || mprotect(page, (size_t)pagesz, PROT_READ) != 0) {
        printf("B04A2_PROTECT status=FAIL errno=%d\n", errno);
        ok = 0;
    } else {
        ok &= probe_fault("accerr", 0, (uintptr_t)page, (size_t)pagesz);
        if (mprotect(page, (size_t)pagesz, PROT_READ | PROT_WRITE) != 0 ||
            munmap(page, (size_t)pagesz) != 0) {
            printf("B04A2_CLEANUP status=FAIL errno=%d\n", errno);
            ok = 0;
        }
    }
    printf("B04A2_DONE status=%s\n", ok ? "PASS" : "FAIL");
    /* In guest PID 1 remain alive for an independently observed QMP quit. */
    if (argc > 1 && strcmp(argv[1], "--once") == 0) return ok ? 0 : 1;
    for (;;) pause();
}
