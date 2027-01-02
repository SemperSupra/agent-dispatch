/* SPDX-License-Identifier: GPL-2.0-or-later
 * Minimal ASC TX console contract, not a complete UART.
 * Driver reference: Linux v6.12 drivers/tty/serial/lantiq.c.
 * Public offsets: FSTAT 0x48, TXFREE field [29:24],
 * big-endian byte TBUF 0x23. Single immediate transmit slot is a
 * lab assumption; no timing/FIFO/IRQ/clock-control equivalence claim.
 */
#ifndef CRE_ASC_TX_H
#define CRE_ASC_TX_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define CRE_ASC_TX_FSTAT UINT64_C(0x48)
#define CRE_ASC_TX_TBUF_BE UINT64_C(0x23)
#define CRE_ASC_TX_FREE UINT32_C(0x01000000)

typedef bool (*CreAscEmit)(void *opaque, uint8_t byte);

static inline bool cre_asc_tx_read(uint64_t offset, unsigned width,
                                  uint64_t *value)
{
    *value = 0;
    if (offset != CRE_ASC_TX_FSTAT || width != 4) {
        return false;
    }
    *value = CRE_ASC_TX_FREE;
    return true;
}

static inline bool cre_asc_tx_write(uint64_t offset, unsigned width,
                                   uint64_t value, CreAscEmit emit,
                                   void *opaque)
{
    if (offset != CRE_ASC_TX_TBUF_BE || width != 1 ||
        value > UINT8_MAX || !emit) {
        return false;
    }
    return emit(opaque, (uint8_t)value);
}
#endif
