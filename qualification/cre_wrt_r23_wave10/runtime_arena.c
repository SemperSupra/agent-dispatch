/* SPDX-License-Identifier: Apache-2.0 */
/* Independent experimental firmware runtime allocator.
 * The six buffer sizes are test-fixture parameters.
 * Alignment, logical offsets, zeroing, atomic validation and idempotence are
 * new design choices, not recovered native allocator behavior. No DMA or I/O.
 * Caller owns mapped, disjoint memory and serializes access. No device use.
 */
#include <stdint.h>
#include <stddef.h>

#define ARENA_COUNT 6u
#define ARENA_ALIGN 16u
#define ARENA_LIMIT 65536u
#define ARENA_READY 0x52444131u
#define ARENA_BYTES 29136u

struct arena_state {
    uintptr_t base;
    uint32_t capacity;
    uint32_t used;
    uint32_t ready;
    uint32_t offsets[ARENA_COUNT];
    uint32_t lengths[ARENA_COUNT];
};

/* 0 initializes; 1 reports already initialized; negative values refuse. */
enum arena_result { ARENA_INIT=0, ARENA_ALREADY=1, ARENA_ARGUMENT=-1,
                    ARENA_CAPACITY=-2, ARENA_OVERLAP=-3, ARENA_STATE=-4 };
static const uint32_t lengths[ARENA_COUNT]={11136u,4016u,4096u,4592u,1248u,4048u};

static int range_end(uintptr_t base, uintptr_t size, uintptr_t *end) {
    if (size>UINTPTR_MAX-base) return 0;
    *end=base+size;
    return 1;
}

static int cold(const struct arena_state *s) {
    unsigned i;
    if (s->base || s->capacity || s->used || s->ready) return 0;
    for (i=0;i<ARENA_COUNT;i++) if (s->offsets[i] || s->lengths[i]) return 0;
    return 1;
}

static int matches(const struct arena_state *s, uintptr_t base,
                   uint32_t capacity, const uint32_t *offsets, uint32_t used) {
    unsigned i;
    if (s->ready!=ARENA_READY || s->base!=base || s->capacity!=capacity || s->used!=used) return 0;
    for (i=0;i<ARENA_COUNT;i++) if (s->offsets[i]!=offsets[i] || s->lengths[i]!=lengths[i]) return 0;
    return 1;
}

int rdte_arena_init(struct arena_state *s, uint8_t *arena, uint32_t capacity) {
    uintptr_t base=(uintptr_t)arena, sb=(uintptr_t)s, end, se;
    uint32_t offsets[ARENA_COUNT], used=0, i;
    if (!s || !arena || base%ARENA_ALIGN || sb%_Alignof(struct arena_state)) return ARENA_ARGUMENT;
    if (capacity>ARENA_LIMIT || capacity<ARENA_BYTES) return ARENA_CAPACITY;
    if (!range_end(base,capacity,&end) || !range_end(sb,sizeof(*s),&se)) return ARENA_ARGUMENT;
    if (base<se && sb<end) return ARENA_OVERLAP;
    /* Plan in local state. All validation completes before mutating memory. */
    for (i=0;i<ARENA_COUNT;i++) {
        if (used>UINT32_MAX-(ARENA_ALIGN-1u)) return ARENA_CAPACITY;
        used=(used+(ARENA_ALIGN-1u))&~(ARENA_ALIGN-1u);
        if (used>capacity || lengths[i]>capacity-used) return ARENA_CAPACITY;
        offsets[i]=used; used+=lengths[i];
    }
    if (used!=ARENA_BYTES) return ARENA_STATE;
    if (!cold(s)) return matches(s,base,capacity,offsets,used)?ARENA_ALREADY:ARENA_STATE;
    /* The caller owns a valid arena. A fault during writes is out of scope. */
    for (i=0;i<used;i++) arena[i]=0;
    s->base=base; s->capacity=capacity; s->used=used;
    for (i=0;i<ARENA_COUNT;i++) { s->offsets[i]=offsets[i]; s->lengths[i]=lengths[i]; }
    s->ready=ARENA_READY; /* commit marker, under caller serialization */
    return ARENA_INIT;
}

