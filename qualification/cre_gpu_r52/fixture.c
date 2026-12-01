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
    uint32_t before=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    assert(before==0xc1&&irq==1&&b.starts==1&&b.stops==1&&b.receives==1);
    assert(tegra_i2c_read(&s,I2C_RX_FIFO,4)==0x11);
    uint32_t after=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    int before_ack=irq;
    tegra_i2c_write(&s,I2C_INT_STATUS,0xc0,4);
    uint32_t ack=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    assert(after==0xc0&&before_ack==1&&ack==0&&irq==0);
    printf("{\"case\":\"single_packet_ie\",\"status_before_drain\":%u,\"status_after_drain\":%u,\"status_after_ack\":%u,\"irq_before_ack\":%d}\n",before,after,ack,before_ack);
    init(&s,&b,&irq,0x41); /* original Linux multi-packet all-completion + RX mask */
    packet(&s,I2C_HEADER_REPEAT_START);
    tegra_i2c_write(&s,I2C_TX_FIFO,0x12,4); /* mock register selector */
    unsigned first_stops=b.stops;
    assert(first_stops==1&&b.sends==1&&s.int_status==0&&irq==0);
    packet(&s,I2C_HEADER_READ);
    before=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    assert(before==1&&irq==1&&b.starts==2&&b.stops==2);
    assert(tegra_i2c_read(&s,I2C_RX_FIFO,4)==0x11);
    after=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    assert(after==0&&irq==0);
    printf("{\"case\":\"multi_packet_no_ie\",\"first_packet_stops\":%u,\"total_stops\":%u,\"status_before_drain\":%u,\"status_after_drain\":%u,\"completion_irq_missing\":true}\n",first_stops,b.stops,before,after);
    init(&s,&b,&irq,I2C_INT_BUS_CLEAR_DONE);
    tegra_i2c_write(&s,0x84,1,4);
    before=tegra_i2c_read(&s,I2C_INT_STATUS,4);before_ack=irq;
    tegra_i2c_write(&s,I2C_INT_STATUS,I2C_INT_BUS_CLEAR_DONE,4);
    ack=tegra_i2c_read(&s,I2C_INT_STATUS,4);
    assert(before==0x800&&before_ack==0&&ack==0x800);
    printf("{\"case\":\"bus_clear_high_bit\",\"status\":%u,\"irq_asserted\":%d,\"status_after_ack\":%u}\n",before,before_ack,ack);
    return 0;
}
