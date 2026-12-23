/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic control subset; public Lantiq driver offsets only, not silicon fidelity.
 * CLC 0x00, IRNREN 0xf4, IRNCR 0xf8, TX bit 1. No actual IRQ line.
 */
#ifndef CRE_ASC_CONTROL_H
#define CRE_ASC_CONTROL_H
#include <stdbool.h>
#include <stdint.h>
#define CRE_ASC_CLC 0x00u
#define CRE_ASC_IRNREN 0xf4u
#define CRE_ASC_IRNCR 0xf8u
#define CRE_ASC_RMC_ONE 0x100u
#define CRE_ASC_DISS 2u
#define CRE_ASC_TX_BIT 1u
typedef struct { bool enabled; bool tx_pending; bool tx_mask; } CreAscControl;
static inline void cre_asc_control_reset(CreAscControl *s) {
    *s = (CreAscControl){.enabled=true};
}
static inline bool cre_asc_control_read(const CreAscControl *s, uint64_t off, unsigned size, uint64_t *v) {
    if (size != 4) return false;
    switch (off) {
    case CRE_ASC_CLC: *v = s->enabled ? CRE_ASC_RMC_ONE : CRE_ASC_DISS; return true;
    case CRE_ASC_IRNREN: *v = s->tx_mask ? CRE_ASC_TX_BIT : 0; return true;
    case CRE_ASC_IRNCR: *v = s->tx_pending ? CRE_ASC_TX_BIT : 0; return true;
    default: return false;
    }
}
static inline bool cre_asc_control_write(CreAscControl *s, uint64_t off, unsigned size, uint64_t v) {
    if (size != 4) return false;
    switch (off) {
    case CRE_ASC_CLC:
        if (v != 0 && v != CRE_ASC_RMC_ONE) return false;
        s->enabled = v == CRE_ASC_RMC_ONE; return true;
    case CRE_ASC_IRNREN:
        if (v > CRE_ASC_TX_BIT) return false;
        s->tx_mask = v != 0; return true;
    case CRE_ASC_IRNCR:
        if (v != CRE_ASC_TX_BIT) return false;
        s->tx_pending = false; return true;
    default: return false;
    }
}
#endif
