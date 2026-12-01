/* SPDX-License-Identifier: MIT */
/* Test-only adapter; not secure firmware or a model of real MMIO.
 * The upstream handler and its real PMC and SoC constants are unmodified. */
#ifndef CRE_PMC_FIXTURE_ADAPTER_H
#define CRE_PMC_FIXTURE_ADAPTER_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define U(x) x##U
#define ULL(x) x##ULL
#define UL(x) x##UL
#define __dead2 __attribute__((noreturn))
#define CTX_GPREG_X1 1
#define SMC_UNK ((uint64_t)-1)
struct fixture_context { uint64_t x[4]; };
static inline unsigned int is_caller_non_secure(uint64_t f) {return (unsigned int)(f&1);}
static inline struct fixture_context *get_gpregs_ctx(void *h) {return h;}
static inline void write_ctx_reg(struct fixture_context *c, unsigned int i, uint64_t value) {c->x[i]=value;}
/* Translate the upstream macro's return-context effect to a fixture status.
 * The actual EL3 exception return and dispatcher are outside this test. */
#define SMC_RET1(h,v) do { ((struct fixture_context *)(h))->x[0]=(v); return (int)(v); } while(0)
#define ERROR(...) ((void)0)
uint32_t mmio_read_32(uintptr_t addr);
void mmio_write_32(uintptr_t addr,uint32_t value);
#endif
