#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>
typedef struct {int unused;} SysBusDevice, MemoryRegion;
typedef uint64_t hwaddr;
typedef int MemTxResult, MemTxAttrs, ResetType;
typedef void Object;
#define MEMTX_OK 0
#define MEMTX_ERROR 1
#define HWADDR_PRIx "llx"
#define LOG_GUEST_ERROR 1
#define qemu_log_mask(...) ((void)0)
/* Original bounded diagnostic model, not an electrical GPIO or IRQ controller. */
#define TYPE_RDTE_TLMM "rdte-tlmm"
#define RDTE_TLMM_PINS 224
typedef struct RDTETLMM {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    uint32_t ctl[RDTE_TLMM_PINS], io[RDTE_TLMM_PINS];
    bool ufs_enabled;
    uint32_t ufs_ctl, ufs_io;
} RDTETLMM;
static bool rdte_tlmm_reserved(unsigned pin)
{
    switch (pin) {
    case 3: case 5: case 14: case 43: case 54: case 55: case 115: case 136:
        return true;
    default: return false;
    }
}
static bool rdte_tlmm_decode(hwaddr off, unsigned *pin, unsigned *reg)
{
    if (off < 0x100000 || off >= 0x100000 + RDTE_TLMM_PINS * 0x1000) {
        return false;
    }
    *pin = (off - 0x100000) / 0x1000;
    *reg = off & 0xfff;
    return *reg == 0 || *reg == 4;
}
static MemTxResult rdte_tlmm_bad(hwaddr off, const char *why)
{
    qemu_log_mask(LOG_GUEST_ERROR, "rdte-tlmm: %s at 0x%" HWADDR_PRIx "\n", why, off);
    return MEMTX_ERROR;
}
static MemTxResult rdte_tlmm_read(void *opaque, hwaddr off, uint64_t *val,
                                  unsigned size, MemTxAttrs attrs)
{
    RDTETLMM *s = opaque;
    unsigned pin, reg;
    if (s->ufs_enabled && (off == 0x1ee000 || off == 0x1ee004)) {
        *val = off == 0x1ee000 ? s->ufs_ctl : s->ufs_io;
        return MEMTX_OK;
    }
    if (!rdte_tlmm_decode(off, &pin, &reg)) {
        return rdte_tlmm_bad(off, "unsupported read");
    }
    /* Synthetic input=0, no electrical feedback or external level. */
    *val = reg ? s->io[pin] : s->ctl[pin];
    return MEMTX_OK;
}
static MemTxResult rdte_tlmm_write(void *opaque, hwaddr off, uint64_t val,
                                   unsigned size, MemTxAttrs attrs)
{
    RDTETLMM *s = opaque;
    unsigned pin, reg;
    /* Synthetic pin-local register latch only: never signals a storage device. */
    if (s->ufs_enabled && off == 0x1ee000) {
        s->ufs_ctl = val & 0x1f;
        return MEMTX_OK;
    }
    if (s->ufs_enabled && off == 0x1ee004) {
        s->ufs_io = val & 1;
        return MEMTX_OK;
    }
    if (!rdte_tlmm_decode(off, &pin, &reg)) {
        return rdte_tlmm_bad(off, "unsupported write");
    }
    if (rdte_tlmm_reserved(pin)) {
        return rdte_tlmm_bad(off, "reserved write");
    }
    if (reg) {
        s->io[pin] = val & 2;
    } else {
        /* pull[1:0], mux[5:2], drive[8:6], OE[9]; EGPIO absent. */
        s->ctl[pin] = val & 0x3ff;
    }
    return MEMTX_OK;
}
static void rdte_tlmm_reset(Object *obj, ResetType type)
{
    RDTETLMM *s = (RDTETLMM *)obj;
    memset(s->ctl, 0, sizeof(s->ctl));
    memset(s->io, 0, sizeof(s->io));
    s->ufs_ctl = s->ufs_io = 0;
}

static unsigned count=0;
static void eq(uint64_t a,uint64_t b){assert(a==b);count++;}
static void rd(RDTETLMM *s,hwaddr addr,uint64_t want){uint64_t v=0xdeadbeef;eq(rdte_tlmm_read(s,addr,&v,4,0),MEMTX_OK);eq(v,want);}
static void wr(RDTETLMM *s,hwaddr addr,uint64_t v,MemTxResult want){eq(rdte_tlmm_write(s,addr,v,4,0),want);}
static void denyread(RDTETLMM *s,hwaddr addr){uint64_t v=0xdeadbeef;eq(rdte_tlmm_read(s,addr,&v,4,0),MEMTX_ERROR);eq(v,0xdeadbeef);}
int main(void){
  RDTETLMM s={0};
  for(int mode=0;mode<2;mode++){
    s.ufs_enabled=mode;rdte_tlmm_reset((Object*)&s,0);
    for(unsigned i=0;i<224;i++){
      hwaddr a=0x100000+0x1000*i;
      rd(&s,a,0);rd(&s,a+4,0);
      if(rdte_tlmm_reserved(i)){wr(&s,a,0xffffffff,MEMTX_ERROR);wr(&s,a+4,0xffffffff,MEMTX_ERROR);rd(&s,a,0);rd(&s,a+4,0);}
      else{wr(&s,a,i|0xf0000000,MEMTX_OK);wr(&s,a+4,0xffffffff,MEMTX_OK);rd(&s,a,i);rd(&s,a+4,2);}
      denyread(&s,a+8);wr(&s,a+8,1,MEMTX_ERROR);
    }
    if(mode){rd(&s,0x1ee000,0);rd(&s,0x1ee004,0);for(unsigned i=0;i<64;i++){wr(&s,0x1ee000,i,MEMTX_OK);rd(&s,0x1ee000,i&31);wr(&s,0x1ee004,i,MEMTX_OK);rd(&s,0x1ee004,i&1);}}
    else{denyread(&s,0x1ee000);denyread(&s,0x1ee004);wr(&s,0x1ee000,0xffffffff,MEMTX_ERROR);wr(&s,0x1ee004,0xffffffff,MEMTX_ERROR);}
    denyread(&s,0x1ee008);wr(&s,0x1ee008,1,MEMTX_ERROR);denyread(&s,0x1e4000);wr(&s,0x1e4000,1,MEMTX_ERROR);
    for(unsigned i=0;i<224;i++){hwaddr a=0x100000+0x1000*i;rd(&s,a,rdte_tlmm_reserved(i)?0:i);rd(&s,a+4,rdte_tlmm_reserved(i)?0:2);}
    rdte_tlmm_reset((Object*)&s,0);for(unsigned i=0;i<224;i++){hwaddr a=0x100000+0x1000*i;rd(&s,a,0);rd(&s,a+4,0);}
    eq(s.ufs_enabled,mode);if(mode){rd(&s,0x1ee000,0);rd(&s,0x1ee004,0);}
  }
  printf("%u assertions passed\n",count);return 0;
}
