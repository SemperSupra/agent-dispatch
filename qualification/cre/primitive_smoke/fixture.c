/* Ordinary fixed Linux smoke. This is not a general sandbox launcher. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int fail(const char *stage, int blocked, int error, int abi) {
    printf("{\"status\":\"%s\",\"stage\":\"%s\",\"errno\":%d,\"landlock_abi\":%d}\n",
           blocked ? "BLOCKED" : "FAIL", stage, error, abi);
    return blocked ? 77 : 1;
}

static int limit(int kind, rlim_t value) {
    struct rlimit bound = {value, value};
    return setrlimit(kind, &bound);
}

static int common_controls(void) {
    if (limit(RLIMIT_CORE, 0) || limit(RLIMIT_CPU, 2) ||
        limit(RLIMIT_FSIZE, 4096) || limit(RLIMIT_NOFILE, 32) ||
        limit(RLIMIT_AS, 128 * 1024 * 1024)) return -1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
#if defined(__x86_64__)
    /* Only this native socket call is denied. This is intentionally NOT a
       complete syscall allowlist or a filesystem security policy. */
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = sizeof(instructions) / sizeof(instructions[0]),
        .filter = instructions,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

static int restrict_writes(const char *allowed, int *abi) {
    *abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
                   LANDLOCK_CREATE_RULESET_VERSION);
    if (*abi < 0) return 77;
    /* The fixed truncate check requires ABI 3. Never infer ABI from uname. */
    if (*abi < 3) { errno = ENOTSUP; return 77; }
    uint64_t rights = LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER |
        LANDLOCK_ACCESS_FS_TRUNCATE;
    struct landlock_ruleset_attr rules = {.handled_access_fs = rights};
    int fd = syscall(__NR_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (fd < 0) return -1;
    int directory = open(allowed, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) { close(fd); return -1; }
    struct landlock_path_beneath_attr path = {
        .allowed_access = rights, .parent_fd = directory,
    };
    int result = syscall(__NR_landlock_add_rule, fd,
                         LANDLOCK_RULE_PATH_BENEATH, &path, 0);
    int error = errno;
    close(directory);
    if (!result) {
        result = syscall(__NR_landlock_restrict_self, fd, 0);
        error = errno;
    }
    close(fd);
    errno = error;
    return result;
}

int main(int argc, char **argv) {
    if (argc != 5 || (strcmp(argv[1], "baseline") && strcmp(argv[1], "landlock")) ||
        (strcmp(argv[2], "exercise") && strcmp(argv[2], "hold"))) return 2;
    if (getuid() == 0 || geteuid() == 0) return fail("non_root", 1, EPERM, 0);
    if (common_controls()) return fail("common_controls", 1, errno, 0);
    int abi = 0;
    if (!strcmp(argv[1], "landlock")) {
        int result = restrict_writes(argv[3], &abi);
        if (result) return fail("landlock_setup", result == 77, errno, abi);
    }
    if (!strcmp(argv[2], "hold")) {
        pid_t child = fork();
        if (child < 0) return fail("fork", 0, errno, abi);
        if (child == 0) { for (;;) pause(); }
        printf("{\"status\":\"READY\",\"pid\":%d,\"child_pid\":%d,\"landlock_abi\":%d}\n",
               getpid(), child, abi);
        fflush(stdout);
        for (;;) pause();
    }
    char file[4096];
    if (snprintf(file, sizeof(file), "%s/allowed.txt", argv[3]) >= (int)sizeof(file)) return 2;
    errno = 0;
    int fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    int allowed_errno = fd < 0 ? errno : 0;
    ssize_t allowed_write = fd < 0 ? -1 : write(fd, "allowed\n", 8);
    if (fd >= 0) close(fd);
    errno = 0;
    fd = open(argv[4], O_WRONLY | O_APPEND | O_CLOEXEC);
    int outside_errno = fd < 0 ? errno : 0;
    ssize_t outside_write = fd < 0 ? -1 : write(fd, "outside\n", 8);
    if (fd >= 0) close(fd);
    errno = 0;
    int truncated = truncate(argv[4], 0);
    int truncate_errno = truncated < 0 ? errno : 0;
    errno = 0;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    int socket_errno = sock < 0 ? errno : 0;
    if (sock >= 0) close(sock);
    if (snprintf(file, sizeof(file), "%s/cap.bin", argv[3]) >= (int)sizeof(file)) return 2;
    fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return fail("cap_file", 0, errno, abi);
    signal(SIGXFSZ, SIG_IGN);
    char bytes[8192]; memset(bytes, 'x', sizeof(bytes));
    ssize_t cap_first = write(fd, bytes, sizeof(bytes));
    errno = 0;
    ssize_t cap_second = write(fd, bytes, 1);
    int cap_errno = cap_second < 0 ? errno : 0;
    close(fd);
    printf("{\"status\":\"OBSERVED\",\"uid\":%d,\"no_new_privs\":%d,\"seccomp\":%d,"
           "\"landlock_abi\":%d,\"allowed_open_errno\":%d,\"allowed_write\":%zd,"
           "\"outside_open_errno\":%d,\"outside_write\":%zd,\"truncate_result\":%d,"
           "\"truncate_errno\":%d,\"socket_result\":%d,\"socket_errno\":%d,"
           "\"cap_first\":%zd,\"cap_second\":%zd,\"cap_errno\":%d}\n",
           getuid(), prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), prctl(PR_GET_SECCOMP),
           abi, allowed_errno, allowed_write, outside_errno, outside_write,
           truncated, truncate_errno, sock, socket_errno, cap_first, cap_second, cap_errno);
    return 0;
}
