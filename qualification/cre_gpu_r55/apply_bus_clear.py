#!/usr/bin/env python3
"""Isolate T210 bus-clear IRQ mask width and W1C handling."""
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1]);raw=p.read_bytes()
assert hashlib.sha1(("blob "+str(len(raw))+"\0").encode()+raw).hexdigest()=="b5fd8a72155aeb29d595a9e9cfe25b9f1d2af657"
s=raw.decode()
for a,b in (
("    uint8_t real_mask = s->int_mask |","    uint32_t real_mask = s->int_mask |"),
("    s->int_status &= ~(value & 0xfc);","    s->int_status &= ~(value & (0xfc |\n            (tegra_board >= TEGRAX1_BOARD ? I2C_INT_BUS_CLEAR_DONE : 0)));")
):
    assert s.count(a)==1,a
    s=s.replace(a,b)
p.write_text(s)
