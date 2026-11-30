// Package mdio implements an intentionally limited synthetic 88E6352 MDIO
// device. It uses source-verified SMI register addresses but is not a switch
// dataplane, and does not emulate VLAN/ATU forwarding or real IRQ behavior.
package mdio

import (
    "errors"
    "sync"
)

const (
    PortBase uint8 = 0x10
    PortCount uint8 = 7
    Global1 uint8 = 0x1b
    Global2 uint8 = 0x1c
    PortID uint8 = 0x03
    PortBaseVLAN uint8 = 0x06
    PortPVID uint8 = 0x07
    GlobalVTU uint8 = 0x05
    GlobalATU uint8 = 0x0b
    ProductID uint16 = 0x3520
)
var ErrDenied = errors.New("88e6352 simulated MDIO operation not admitted")
type Event struct {
    Sequence uint64 `json:"sequence"`
    Operation string `json:"operation"`
    SMI uint8 `json:"smi"`
    Register uint8 `json:"register"`
    Before uint16 `json:"before,omitempty"`
    After uint16 `json:"after,omitempty"`
    Denied bool `json:"denied"`
    Reason string `json:"reason,omitempty"`
}
type Device struct {
    mu sync.Mutex
    regs [7][2]uint16 // [port][baseVLAN,PVID], zeroes are fixture defaults only
    revision uint8
    count uint64
    events []Event
}
// New takes an explicit synthetic revision; it does not claim to know the
// revision of the user's board or that switch state starts with these values.
func New(rev uint8) (*Device,error) {
    if rev>0x0f {return nil,ErrDenied}
    return &Device{revision:rev},nil
}
func (d *Device) record(e Event) {
    d.count++;e.Sequence=d.count;d.events=append(d.events,e)
}
func (d *Device) Read(smi,reg uint8)(uint16,error){
    d.mu.Lock();defer d.mu.Unlock()
    e:=Event{Operation:"read",SMI:smi,Register:reg}
    if smi>=PortBase && smi<PortBase+PortCount {
        port:=smi-PortBase
        switch reg {
        case PortID:
            out:=ProductID | uint16(d.revision)
            e.After=out;d.record(e);return out,nil
        case PortBaseVLAN:
            out:=d.regs[port][0]
            e.After=out;d.record(e);return out,nil
        case PortPVID:
            out:=d.regs[port][1]
            e.After=out;d.record(e);return out,nil
        }
    }
    e.Denied=true
    e.Reason="register_or_SMI_unimplemented"
    d.record(e)
    return 0,ErrDenied
}
// Write permits ONLY bounded *synthetic* port VLAN-map/PVID registers.
// VTU/ATU operations and PHY/global registers are refused until behavioral
// models and exact source-backed side effects have been independently tested.
func (d *Device) Write(smi,reg uint8,value uint16)error{
    d.mu.Lock();defer d.mu.Unlock()
    e:=Event{Operation:"write",SMI:smi,Register:reg,After:value}
    if smi>=PortBase && smi<PortBase+PortCount {
        port:=smi-PortBase
        switch reg {
        case PortBaseVLAN:
            if value&^uint16(0x007f)==0 {
                e.Before=d.regs[port][0];d.regs[port][0]=value
                d.record(e);return nil
            }
        case PortPVID:
            if value&^uint16(0x0fff)==0{
                e.Before=d.regs[port][1];d.regs[port][1]=value
                d.record(e);return nil
            }
        }
    }
    e.Denied=true;e.Reason="read_only_unimplemented_or_outside_synthetic_mask"
    d.record(e)
    return ErrDenied
}
func (d *Device) Events()[]Event{
    d.mu.Lock();defer d.mu.Unlock()
    return append([]Event(nil),d.events...)
}
