/* Synthetic PID1 for the ARM64 cgroup/SELinux simultaneous effect test.
 * Derived from public SemperSupra/agent-dispatch fixtures:
 * rdte/quest3/b04b2_cgroup_native.py @ a4de526cc0dc2cacc5e22955a58718368f2eb65e
 * rdte/quest3/b04b2_selinux_policy_effect.py @ 60435079ef8d7885ff57556b1a4f53cddf544808
 * This program runs only as init inside the test guest.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static void verdict(const char *test, int good) {
    dprintf(1, "B04B2CG:%s:%s\n", test, good ? "PASS" : "FAIL");
    if (!good) failures++;
}
static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}
static int rd(const char *p, char *out, size_t z) {
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, z - 1);
    close(fd);
    if (n < 0) return -1;
    out[n] = 0;
    return 0;
}
static int in_group(const char *name) {
    char path[160], pid[40];
    snprintf(path, sizeof(path), "/sys/fs/cgroup/%s/cgroup.procs", name);
    snprintf(pid, sizeof(pid), "%ld", (long)getpid());
    return wr(path, pid);
}
static int exited_ok(pid_t pid) {
    int st;
    return pid > 0 && waitpid(pid, &st, 0) == pid &&
           WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static int pids_base(void) {
    pid_t pid = fork();
    if (pid == 0) {
        pid_t grand = fork();
        if (grand == 0) _exit(0);
        _exit(exited_ok(grand) ? 0 : 1);
    }
    return exited_ok(pid);
}
static int pids_limited(void) {
    const char *cg = "/sys/fs/cgroup/rdte-pids";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-pids/pids.max", "1") != 0) return 0;
    char b[80] = {0};
    int limit = rd("/sys/fs/cgroup/rdte-pids/pids.max", b, sizeof(b)) == 0 && atoi(b) == 1;
    int invalid = wr("/sys/fs/cgroup/rdte-pids/pids.max", "not-a-limit") != 0 &&
        rd("/sys/fs/cgroup/rdte-pids/pids.max", b, sizeof(b)) == 0 && atoi(b) == 1;
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-pids") != 0) _exit(21);
        errno = 0;
        pid_t grand = fork();
        if (grand == 0) _exit(22);
        if (grand > 0) { waitpid(grand, NULL, 0); _exit(23); }
        _exit(errno == EAGAIN ? 0 : 24);
    }
    int reached = exited_ok(pid);
    dprintf(1, "J3:PIDS:child_confirmed_eagain=%d\n", reached);
    limit = limit && reached;
    verdict("PIDS_LIMIT", limit);
    verdict("PIDS_INVALID", invalid);
    rmdir(cg);
    return limit && invalid;
}
static int cpuset_test(void) {
    const char *cg = "/sys/fs/cgroup/rdte-cpuset";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-cpuset/cpuset.cpus", "0") != 0) {
        verdict("CPUSET_LIMIT", 0); verdict("CPUSET_DENY", 0); return 0;
    }
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-cpuset") != 0) _exit(31);
        cpu_set_t got, only1, only0;
        CPU_ZERO(&got); CPU_ZERO(&only1); CPU_ZERO(&only0);
        CPU_SET(1, &only1); CPU_SET(0, &only0);
        int observed = sched_getaffinity(0, sizeof(got), &got) == 0 &&
            CPU_ISSET(0, &got) && !CPU_ISSET(1, &got);
        errno = 0;
        int denied = sched_setaffinity(0, sizeof(only1), &only1) < 0 && errno == EINVAL;
        int allowed = sched_setaffinity(0, sizeof(only0), &only0) == 0;
        _exit(observed && denied && allowed ? 0 : 32);
    }
    int ok = exited_ok(pid);
    dprintf(1, "J3:CPUSET:cpu0_allowed_cpu1_einval=%d\n", ok);
    verdict("CPUSET_LIMIT", ok);
    verdict("CPUSET_DENY", ok);
    rmdir(cg);
    return ok;
}
static int memory_test(void) {
    const char *cg = "/sys/fs/cgroup/rdte-memory";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-memory/memory.max", "16777216") != 0) {
        verdict("MEMORY_LIMIT", 0); verdict("MEMORY_INVALID", 0);
        verdict("MEMORY_OOM", 0); return 0;
    }
    char b[512] = {0};
    int limit = rd("/sys/fs/cgroup/rdte-memory/memory.max", b, sizeof(b)) == 0 &&
        strtoull(b, NULL, 10) == 16777216ULL;
    int invalid = wr("/sys/fs/cgroup/rdte-memory/memory.max", "-1") != 0 &&
        rd("/sys/fs/cgroup/rdte-memory/memory.max", b, sizeof(b)) == 0 &&
        strtoull(b, NULL, 10) == 16777216ULL;
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-memory") != 0) _exit(41);
        volatile unsigned char *p = mmap(NULL, 96UL * 1024 * 1024,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) _exit(42);
        for (size_t i = 0; i < 96UL * 1024 * 1024; i += 4096) p[i] = 0x5a;
        _exit(43);
    }
    int st = 0;
    int waited = pid > 0 && waitpid(pid, &st, 0) == pid;
    int killed = waited && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    int events_ok = rd("/sys/fs/cgroup/rdte-memory/memory.events", b, sizeof(b)) == 0;
    long kills = -1;
    if (events_ok) {
        const char *q = strstr(b, "oom_kill ");
        if (q) kills = strtol(q + strlen("oom_kill "), NULL, 10);
    }
    dprintf(1, "J3:MEM:limit=%d sigkill=%d oom_kills=%ld\n", limit, killed, kills);
    verdict("MEMORY_LIMIT", limit);
    verdict("MEMORY_INVALID", invalid);
    verdict("MEMORY_OOM", killed && kills > 0);
    rmdir(cg);
    return limit && invalid && killed && kills > 0;
}

#include <sys/xattr.h>

static int enforced(void) {
    char mode[16] = {0};
    return rd("/sys/fs/selinux/enforce",mode,sizeof(mode)) == 0 && mode[0]=='1';
}
static int controllers(void) {
    char b[1024] = {0};
    int cm = mount("none", "/sys/fs/cgroup", "cgroup2", 0, NULL) == 0;
    int listed = cm && rd("/sys/fs/cgroup/cgroup.controllers",b,sizeof(b)) == 0;
    b[strcspn(b,"\n")] = 0;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    dprintf(1,"J3:CONTROLLERS:mounted=%d listed=%d cpus=%ld names=%s\n",cm,listed,cpus,b);
    int ok = listed && cpus >= 2 && strstr(b,"pids") && strstr(b,"memory") &&
        strstr(b,"cpuset") && wr("/sys/fs/cgroup/cgroup.subtree_control",
                                  "+pids +memory +cpuset") == 0;
    verdict("CG2",ok);
    if (!ok) {
        dprintf(1,"J3:LIMITS:SKIPPED\n");
        return 0;
    }
    int base = pids_base();
    verdict("PIDS_BASE",base);
    int pids = pids_limited();
    int cpu = cpuset_test();
    int mem = memory_test();
    return base && pids && cpu && mem;
}
static void check(const char *id, int ok) {
    dprintf(1, "B04B2SEL:%s:%s\n", id, ok ? "PASS" : "FAIL");
    if (!ok) failures++;
}
static int read_some(const char *path) {
    char buf[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n > 0;
}
static int write_all(const char *path, const char *value) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t sz = strlen(value);
    ssize_t n = write(fd, value, sz);
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)sz;
}
static int load_policy(void) {
    static unsigned char payload[4 * 1024 * 1024];
    int fd = open("/policy.bin", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t size = 0;
    while (size < sizeof(payload)) {
        ssize_t n = read(fd, payload + size, sizeof(payload) - size);
        if (n < 0) { close(fd); return 0; }
        if (n == 0) break;
        size += (size_t)n;
    }
    close(fd);
    if (size == 0 || size == sizeof(payload)) return 0;
    fd = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t written = write(fd, payload, size);
    int saved = errno;
    close(fd);
    errno = saved;
    return written == (ssize_t)size;
}
static int expected_label(void) {
    char buf[512] = {0};
    ssize_t n = getxattr("/proc/version", "security.selinux", buf, sizeof(buf) - 1);
    if (n <= 0 || n >= (ssize_t)sizeof(buf)) return 0;
    buf[n] = 0;
    dprintf(1, "B04B2SEL:LABEL:%s\n", buf);
    return strstr(buf, ":probe_denied_t") != NULL;
}
static int read_denied(void) {
    char buf[128];
    int fd = open("/proc/version", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        /* SELinux file_open hook may deny O_RDONLY before read(2).
         * Exact EACCES is an enforced effect, distinct from ENOENT etc. */
        int saved = errno;
        dprintf(1, "B04B2SEL:DENY_ERRNO:open:%d\n", saved);
        return saved == EACCES;
    }
    errno = 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    int saved = errno;
    close(fd);
    dprintf(1, "B04B2SEL:DENY_ERRNO:read:%d\n", saved);
    return n == -1 && saved == EACCES;
}
int main(void) {
    if (getpid() != 1) return 125;
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) {
        dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
        if (fd > 2) close(fd);
    }
    check("BOOT", getpid() == 1);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    int proc_ok = mount("proc", "/proc", "proc", 0, NULL) == 0;
    check("PROC", proc_ok);
    int sys_ok = mount("sysfs", "/sys", "sysfs", 0, NULL) == 0;
    mkdir("/sys/fs/selinux", 0755);
    int sel_ok = sys_ok &&
        mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL) == 0;
    check("SELINUXFS", sel_ok);
    int baseline = proc_ok && read_some("/proc/version");
    check("BASELINE", baseline);
    int loaded = sel_ok && load_policy();
    check("POLICY_LOAD", loaded);
    int label = loaded && expected_label();
    check("POLICY_LABEL", label);
    /* One actual policy, same file: permissive read -> enforced deny -> rollback. */
    int permissive = loaded && write_all("/sys/fs/selinux/enforce", "0") &&
        read_some("/proc/version");
    check("PERMISSIVE", permissive);
    int enforcing = loaded && write_all("/sys/fs/selinux/enforce", "1");
    char mode[8] = {0};
    if (enforcing) {
        int f = open("/sys/fs/selinux/enforce", O_RDONLY);
        if (f >= 0) {
            ssize_t n = read(f, mode, sizeof(mode) - 1);
            close(f);
            enforcing = n > 0 && mode[0] == '1';
        } else enforcing = 0;
    }
    check("ENFORCING", enforcing);
    check("ALLOW", enforcing && read_some("/proc/cpuinfo"));
    int denied = enforcing && label && read_denied();
    check("DENY", denied);
    int start = denied && enforced();
    check("WINDOW_START", start);
    int passed = start && controllers();
    verdict("WINDOW",passed);
    int end = enforced();
    check("WINDOW_END",end);
    check("RECHECK_ALLOW",end && read_some("/proc/cpuinfo"));
    check("RECHECK_DENY",end && read_denied());
    int rollback = loaded && write_all("/sys/fs/selinux/enforce", "0") &&
        read_some("/proc/version");
    check("ROLLBACK", rollback);
    check("END", failures == 0);
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
