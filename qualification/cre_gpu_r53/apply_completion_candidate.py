#!/usr/bin/env python3
"""Narrow candidate for terminal packet-chain completion, not a release.
No changes to bus lifecycle, NACK handling, bus clear, or hardware access.
"""
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1])
raw=p.read_bytes()
assert hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()=="b5fd8a72155aeb29d595a9e9cfe25b9f1d2af657"
s=raw.decode()
old="""    if (s->header_specific & I2C_HEADER_IE_ENABLE) {
        tegra_i2c_update(s, I2C_INT_PACKET_XFER_COMPLETE |
                            I2C_INT_ALL_PACKETS_XFER_COMPLETE, 1);
    }"""
new="""    if (!(s->config & I2C_CNFG_PACKET_MODE_EN)) {
        if (s->header_specific & I2C_HEADER_IE_ENABLE) {
            tegra_i2c_update(s, I2C_INT_PACKET_XFER_COMPLETE |
                                I2C_INT_ALL_PACKETS_XFER_COMPLETE, 1);
        }
    } else {
        uint32_t completion = 0;
        /* Linux uses per-packet IE for single-packet operation, but waits
         * for ALL_PACKETS after a terminal packet of a multi-packet chain.
         * Bit 15 is CONTINUE_XFER in the pinned Linux packet-header ABI.
         * Keep bus lifetime unchanged in this isolated experiment. */
        if (s->header_specific & I2C_HEADER_IE_ENABLE) {
            completion |= I2C_INT_PACKET_XFER_COMPLETE;
        }
        if (!(s->header_specific & (I2C_HEADER_REPEAT_START | BIT(15))) &&
            !(s->int_status & (I2C_INT_NO_ACK | I2C_INT_ARBITRATION_LOST |
                               I2C_INT_TX_FIFO_OVERFLOW |
                               I2C_INT_RX_FIFO_UNDERFLOW))) {
            completion |= I2C_INT_ALL_PACKETS_XFER_COMPLETE;
        }
        if (completion) {
            tegra_i2c_update(s, completion, 1);
        }
    }"""
assert s.count(old)==1
p.write_text(s.replace(old,new))
