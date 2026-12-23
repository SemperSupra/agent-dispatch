/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic descriptor workcell, not AVM/EIP97 register behavior or DMA.
 * All indices are within this model's private 16-word scratch buffer.
 */
#ifndef CRE_EIP97_DESC_H
#define CRE_EIP97_DESC_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    CD_SRC=0x1000, CD_DST=0x1004, CD_COUNT=0x1008, CD_GO=0x100c,
    CD_STEP=0x1010, CD_ACK=0x1014, CD_STATUS=0x1018, CD_RESULT=0x101c,
    CD_BUFFER=0x1040, CD_WORDS=16, CD_LIMIT=0x1080
};
enum { CD_IDLE, CD_BUSY, CD_DONE, CD_FAULT };
typedef struct {
    uint32_t src, dst, count;
    uint32_t status, result;
    uint32_t words[CD_WORDS];
} CreDesc;
static inline void cre_desc_reset(CreDesc *d)
{
    memset(d, 0, sizeof(*d));
}
static inline bool cre_desc_in_range(uint64_t a)
{
    return a>=CD_SRC && a<CD_LIMIT;
}
static inline bool cre_desc_window(uint32_t src,uint32_t dst,uint32_t n)
{
    /* Subtraction only after validating indices; no wrapping addition. */
    return n && src<CD_WORDS && dst<CD_WORDS &&
           n<=CD_WORDS-src && n<=CD_WORDS-dst &&
           n<=(src<=dst ? dst-src : src-dst);
}
static inline bool cre_desc_read(CreDesc *d,uint64_t a,unsigned w,uint64_t *v)
{
    if (!v || w!=4 || (a&3u)) return false;
    *v=0;
    if (a>=CD_BUFFER && a<CD_LIMIT) {
        *v=d->words[(a-CD_BUFFER)/4];
        return true;
    }
    switch(a) {
    case CD_SRC: *v=d->src; return true;
    case CD_DST: *v=d->dst; return true;
    case CD_COUNT: *v=d->count; return true;
    case CD_STATUS: *v=d->status; return true;
    case CD_RESULT: *v=d->result; return true;
    default: return false;
    }
}
static inline bool cre_desc_write(CreDesc *d,uint64_t a,unsigned w,uint64_t v,bool clock)
{
    if (w!=4 || (a&3u) || v>UINT32_MAX || !clock) return false;
    if (d->status==CD_IDLE) {
        if (a>=CD_BUFFER && a<CD_LIMIT) {
            d->words[(a-CD_BUFFER)/4]=(uint32_t)v;
            return true;
        }
        switch(a) {
        case CD_SRC: d->src=(uint32_t)v; return true;
        case CD_DST: d->dst=(uint32_t)v; return true;
        case CD_COUNT: d->count=(uint32_t)v; return true;
        case CD_GO:
            if (v!=1) return false;
            d->result=0;
            d->status=cre_desc_window(d->src,d->dst,d->count)?CD_BUSY:CD_FAULT;
            return true;
        default: break;
        }
    }
    if (a==CD_STEP && v==1 && d->status==CD_BUSY) {
        /* Revalidate at completion, never address guest physical memory. */
        if (!cre_desc_window(d->src,d->dst,d->count)) {
            d->status=CD_FAULT;
            d->result=0;
        } else {
            for (uint32_t i=0;i<d->count;i++) d->words[d->dst+i]=d->words[d->src+i];
            d->result=d->count;
            d->status=CD_DONE;
        }
        return true;
    }
    if (a==CD_ACK && v==1 && (d->status==CD_DONE || d->status==CD_FAULT)) {
        d->status=CD_IDLE;
        d->result=0;
        return true;
    }
    return false;
}
#endif
