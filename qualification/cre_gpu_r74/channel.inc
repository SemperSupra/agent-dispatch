/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Fixed synthetic CCSR register candidate. No context or execution state. */
#define R74_CCSR_FIRST UINT64_C(0x00800000)
#define R74_CCSR_COUNT 512U
#define R74_ENABLE_STATUS UINT32_C(0x1)
#define R74_ENABLE_SET UINT32_C(0x400)
#define R74_ENABLE_CLEAR UINT32_C(0x800)
#define R74_INSTANCE_BASE UINT32_C(0xa0080020)

static const unsigned int cre_r74_channels[] = { 0, 7, 127, 128, 511 };
#define R74_CHANNEL_COUNT (sizeof(cre_r74_channels) / sizeof(cre_r74_channels[0]))

typedef struct CreR74Channel {
    uint32_t instance;
    bool enabled;
} CreR74Channel;

static CreR74Channel *cre_r74_channel(CreR74Channel *channels, uint64_t offset)
{
    if (offset < R74_CCSR_FIRST || offset >= R74_CCSR_FIRST + 8U * R74_CCSR_COUNT) {
        return NULL;
    }
    uint64_t id = (offset - R74_CCSR_FIRST) / 8U;
    for (size_t i = 0; i < R74_CHANNEL_COUNT; i++) {
        if (id == cre_r74_channels[i]) {
            return &channels[i];
        }
    }
    return NULL;
}

static bool cre_r74_read(CreR74Channel *channels, bool active,
                         uint64_t offset, unsigned int size, uint64_t *value)
{
    CreR74Channel *channel = active ? cre_r74_channel(channels, offset) : NULL;

    if (!channel) {
        return false;
    }
    *value = 0;
    if (size == 4 && !(offset & 3U)) {
        *value = offset & 4U ? (channel->enabled ? R74_ENABLE_STATUS : 0U)
                            : channel->instance;
    }
    return true;
}

static bool cre_r74_write(CreR74Channel *channels, bool active,
                          uint64_t offset, unsigned int size, uint64_t value)
{
    CreR74Channel *channel = active ? cre_r74_channel(channels, offset) : NULL;

    if (!channel) {
        return false;
    }
    if (size != 4 || (offset & 3U) || value > UINT32_MAX) {
        return true;
    }
    if (!(offset & 4U)) {
        uint32_t id = (offset - R74_CCSR_FIRST) / 8U;

        if (!value) {
            *channel = (CreR74Channel) { 0 };
        } else if (value == R74_INSTANCE_BASE + id) {
            channel->instance = value;
        }
        return true;
    }

    /* Status is synthesized on reads. A driver's read-modify-write may
     * echo that bit, but only a single command can change the state. */
    if (value & ~(uint64_t)(R74_ENABLE_STATUS | R74_ENABLE_SET | R74_ENABLE_CLEAR)) {
        return true;
    }
    switch (value & (R74_ENABLE_SET | R74_ENABLE_CLEAR)) {
    case R74_ENABLE_SET:
        channel->enabled = channel->instance != 0;
        break;
    case R74_ENABLE_CLEAR:
        channel->enabled = false;
        break;
    default:
        /* Simultaneous commands have no effect in this candidate. */
        break;
    }
    return true;
}

static void cre_r74_reset(CreR74Channel *channels)
{
    for (size_t i = 0; i < R74_CHANNEL_COUNT; i++) {
        channels[i] = (CreR74Channel) { 0 };
    }
}
