/* SPDX-License-Identifier: MIT */
/* Test-only synthetic bus, no external devices, original donor snippets
 * compiled unmodified from exact public GPL source. */
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdio.h>
#include <inttypes.h>
#include <string.h>
typedef struct { int unused; } SysBusDevice;
typedef struct { int unused; } MemoryRegion;
typedef int *qemu_irq;
typedef uint64_t hwaddr;
typedef struct { bool busy; unsigned starts,stops,sends,receives; } I2CBus;
#define TEGRAX1_BOARD 1
static int tegra_board=TEGRAX1_BOARD;
#define BIT(x) (1U<<(x))
#define LOG_UNIMP 0
#define LOG_GUEST_ERROR 0
#define qemu_log_mask(...) ((void)0)
#define DPRINTF(...) ((void)0)
static void qemu_irq_raise(qemu_irq irq){*irq=1;}
static void qemu_irq_lower(qemu_irq irq){*irq=0;}
static bool i2c_bus_busy(I2CBus *b){return b->busy;}
static int i2c_start_transfer(I2CBus *b,uint32_t addr,bool read){
    assert(addr==0x42);(void)read;b->starts++;b->busy=true;return 0;
}
static void i2c_end_transfer(I2CBus *b){b->stops++;b->busy=false;}
static int i2c_send(I2CBus *b,uint8_t data){assert(b->busy);(void)data;b->sends++;return 0;}
static uint8_t i2c_recv(I2CBus *b){assert(b->busy);b->receives++;return 0x11;}
#include "original-declarations.inc"
#include "original-implementation.inc"
static void init(TegraI2CState *s,I2CBus *b,int *irq,uint32_t mask){
    memset(s,0,sizeof(*s));memset(b,0,sizeof(*b));*irq=0;s->bus=b;s->irq=irq;s->state=I2C_HEADER0;
    tegra_i2c_write(s,I2C_CNFG,I2C_CNFG_PACKET_MODE_EN,4);
    tegra_i2c_write(s,I2C_INT_MASK,mask,4);
}
static void packet(TegraI2CState *s,uint32_t flags){
    tegra_i2c_write(s,I2C_TX_FIFO,PACKET_HEADER0_PROTOCOL_I2C,4);
    tegra_i2c_write(s,I2C_TX_FIFO,0,4); /* one synthetic data byte */
    tegra_i2c_write(s,I2C_TX_FIFO,flags|(0x42u<<I2C_HEADER_SLAVE_ADDR_SHIFT),4);
}
int main(void){
    TegraI2CState s;I2CBus b;int irq;
    init(&s,&b,&irq,0xc1);
    packet(&s,I2C_HEADER_READ|I2C_HEADER_IE_ENABLE);
    assert(s.int_status==0xc1&&irq==1);
    assert(tegra_i2c_read(&s,I2C_RX_FIFO,4)==0x11&&s.int_status==0xc0);
    tegra_i2c_write(&s,I2C_INT_STATUS,0xc0,4);
    assert(s.int_status==0&&irq==0);
    puts("{\"case\":\"single_terminal_ie\",\"pass\":true}");
    init(&s,&b,&irq,0x3c); /* actual initial mask from R50 */
    packet(&s,I2C_HEADER_REPEAT_START);
    tegra_i2c_write(&s,I2C_TX_FIFO,0x58,4);
    assert(s.int_status==0&&irq==0&&b.stops==1);
    packet(&s,I2C_HEADER_READ);
    assert(s.int_status==0x41&&irq==0);
    tegra_i2c_write(&s,I2C_INT_MASK,0x7d,4);
    assert(irq==1);
    assert(tegra_i2c_read(&s,I2C_RX_FIFO,4)==0x11);
    assert(s.int_status==0x40&&irq==1&&b.stops==2);
    tegra_i2c_write(&s,I2C_INT_STATUS,0x40,4);
    assert(s.int_status==0&&irq==0);
    puts("{\"case\":\"terminal_multi_no_ie_late_mask\",\"pass\":true,\"repeat_start_stop_gap_retained\":true}");
    init(&s,&b,&irq,0xc0);
    packet(&s,I2C_HEADER_REPEAT_START|I2C_HEADER_IE_ENABLE);
    tegra_i2c_write(&s,I2C_TX_FIFO,0x12,4);
    assert(s.int_status==0x80&&irq==1);
    tegra_i2c_write(&s,I2C_INT_STATUS,0x80,4);
    assert(s.int_status==0&&irq==0);
    puts("{\"case\":\"intermediate_ie_not_all_complete\",\"pass\":true}");
    init(&s,&b,&irq,0xc0);
    packet(&s,BIT(15));
    tegra_i2c_write(&s,I2C_TX_FIFO,0x12,4);
    assert(s.int_status==0&&irq==0);
    puts("{\"case\":\"intermediate_continue_not_all_complete\",\"pass\":true}");
    init(&s,&b,&irq,0x49);
    tegra_i2c_update(&s,I2C_INT_NO_ACK,1); /* injected fixture error status */
    packet(&s,I2C_HEADER_READ);
    assert((s.int_status&0x40)==0&&(s.int_status&8)!=0);
    puts("{\"case\":\"no_new_terminal_completion_on_error\",\"pass\":true}");
    init(&s,&b,&irq,I2C_INT_BUS_CLEAR_DONE);
    tegra_i2c_write(&s,0x84,1,4);
    assert(s.int_status==0x800&&irq==0);
    tegra_i2c_write(&s,I2C_INT_STATUS,I2C_INT_BUS_CLEAR_DONE,4);
    assert(s.int_status==0x800);
    puts("{\"case\":\"unrelated_bus_clear_gap_retained\",\"pass\":true}");
    return 0;
}
