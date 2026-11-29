/* Original source-known MIPS read-only service fixture. No firmware dependency. */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return errno == EACCES ? 5 : errno == ENOENT ? 4 : 6;
    char buf[8];
    ssize_t n = read(fd, buf, sizeof buf);
    if (close(fd) != 0) return 7;
    return n == sizeof buf && memcmp(buf, "CRE-QEMU", 8) == 0 ? 0 : 8;
}
