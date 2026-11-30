/* SPDX-License-Identifier: MIT */
/* Original R04 numeric ioctl probe against immutable open GPL nvgpu.h.
 * This only compiles and executes Linux arm64 UAPI constants. No ioctl calls.
 */
#include <stdio.h>
#include <linux/ioctl.h>
#include <linux/nvgpu.h>

#define EMIT(x) do { \
    unsigned long v = (unsigned long)(x); \
    printf("%s %lu %u %u %u %u\n", #x, v, \
        (unsigned)_IOC_DIR(v), (unsigned)_IOC_TYPE(v), \
        (unsigned)_IOC_NR(v), (unsigned)_IOC_SIZE(v)); \
} while (0)

int main(void)
{
    EMIT(NVGPU_GPU_IOCTL_GET_CHARACTERISTICS);
    EMIT(NVGPU_GPU_IOCTL_OPEN_CHANNEL);
    EMIT(NVGPU_TSG_IOCTL_BIND_CHANNEL);
    EMIT(NVGPU_AS_IOCTL_MAP_BUFFER_EX);
    EMIT(NVGPU_IOCTL_CHANNEL_ALLOC_GPFIFO);
    EMIT(NVGPU_IOCTL_CHANNEL_SUBMIT_GPFIFO);
    return 0;
}
