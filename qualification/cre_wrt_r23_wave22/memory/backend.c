/* Independently authored freestanding C byte-memory backend. */
#include "string.h"
void *memset(void *dst, int value, size_t len)
{
    unsigned char *p = dst;
    for (size_t i = 0; i < len; ++i) p[i] = (unsigned char)value;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t len)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < len; ++i) d[i] = s[i];
    return dst;
}
