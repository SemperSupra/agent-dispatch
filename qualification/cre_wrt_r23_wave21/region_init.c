/* Independent bounded region initialization. Not a vendor implementation.
 * Admission is checked before any write. Only word-aligned, word-sized
 * scratch regions are admitted; partial overlap is explicitly rejected.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int init_region(uint8_t *buf, size_t capacity, size_t src, size_t dst,
                size_t len, unsigned mode)
{
    if (!buf || mode > 1 || (dst & 3u) || (len & 3u) ||
        dst > capacity || len > capacity - dst)
        return -1;
    if (mode == 0) {
        memset(buf + dst, 0, len);
        return 0;
    }
    if ((src & 3u) || src > capacity || len > capacity - src)
        return -1;
    if (src == dst || len == 0)
        return 0;
    if (src < dst ? dst - src < len : src - dst < len)
        return -1;
    memcpy(buf + dst, buf + src, len);
    return 0;
}
