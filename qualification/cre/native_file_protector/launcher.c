/* Fixed synthetic file protector qualification, no host policy changes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
static const uint64_t rights = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
static void die(const char *s) { perror(s); exit(125); }
static int abi(void) {
    return syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
}
static void add(int fd, const char *path) {
    int p = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (p < 0) die("open rule");
    struct landlock_path_beneath_attr rule = { .allowed_access = rights, .parent_fd = p };
    if (syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0)
        die("add rule");
    close(p);
}
static void restrict_files(const char *a, const char *b) {
    struct landlock_ruleset_attr attr = { .handled_access_fs = rights };
    int fd = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr.handled_access_fs), 0);
    if (fd < 0) die("create ruleset");
    add(fd, a);
    if (b) add(fd, b);
    if (syscall(SYS_landlock_restrict_self, fd, 0) < 0) die("restrict self");
    close(fd);
}
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--probe")) {
        int v = abi();
        if (v < 0) { fprintf(stderr, "landlock ABI errno=%d\n", errno); return 77; }
        printf("%d\n", v);
        return v >= 3 ? 0 : 77;
    }
    if (argc != 5 || (strcmp(argv[1], "baseline") && strcmp(argv[1], "deny") &&
                      strcmp(argv[1], "replay"))) return 125;
    if (abi() < 3) return 77;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) die("no_new_privs");
    /* Immutable first layer: the sentinel is excluded in EVERY arm. */
    restrict_files(argv[2], argv[3]);
    /* Second layer narrows the pre-existing files; replay is a fresh process. */
    if (!strcmp(argv[1], "deny")) restrict_files(argv[2], NULL);
    if (!strcmp(argv[1], "replay")) restrict_files(argv[2], argv[3]);
    execl("/usr/bin/tee", "tee", "--", argv[4], (char *)NULL);
    die("exec tee");
}
