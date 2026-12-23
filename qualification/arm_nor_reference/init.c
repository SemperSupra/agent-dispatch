/* Read-only synthetic CFI discovery on a generic QEMU ARM reference guest. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <unistd.h>

static const char witness[] = "GENERIC-QEMU-NOR-READONLY-V1";
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (mount("proc", "/proc", "proc", 0, NULL) ||
        mount("sysfs", "/sys", "sysfs", 0, NULL) ||
        mount("devtmpfs", "/dev", "devtmpfs", 0, NULL)) {
        puts("NOR_DISCOVERY_HOLD mount");
        reboot(RB_POWER_OFF);
        for (;;) pause();
    }
    puts("NOR_GUEST_READY");
    int observed = 0, matches = 0, qualified = 0;
    for (int i = 0; i < 16; ++i) {
        char path[128], data[sizeof(witness) - 1];
        unsigned long long size = 0;
        snprintf(path, sizeof(path), "/sys/class/mtd/mtd%d/size", i);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        int n = fscanf(f, "%llu", &size);
        fclose(f);
        if (n != 1) continue;
        ++observed;
        printf("NOR_ENUM mtd%d %llu\n", i, size);
        if (size != 128ULL * 1024 * 1024) continue;
        snprintf(path, sizeof(path), "/dev/mtd%d", i);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int ok[2] = {0, 0}, hit[2] = {0, 0};
        for (int bank = 0; bank < 2; ++bank) {
            off_t offset = (off_t)bank * 64 * 1024 * 1024;
            ssize_t got = pread(fd, data, sizeof(data), offset);
            ok[bank] = got == (ssize_t)sizeof(data);
            hit[bank] = ok[bank] && !memcmp(data, witness, sizeof(data));
            matches += hit[bank];
            printf("NOR_BANK_CHECK mtd%d %d %d %d\n", i, bank, ok[bank], hit[bank]);
        }
        close(fd);
        if (ok[0] && ok[1] && !hit[0] && hit[1]) {
            ++qualified;
            printf("NOR_READONLY_WITNESS mtd%d %llu bank1\n", i, size);
        }
    }
    printf("NOR_DISCOVERY_COUNTS %d %d\n", observed, matches);
    if (observed == 1 && matches == 1 && qualified == 1) puts("NOR_DISCOVERY_PASS");
    else puts("NOR_DISCOVERY_HOLD no_unique_readonly_witness");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
