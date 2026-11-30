// Package vdev provides a synthetic deterministic, capability-gated virtual register device.
// This is a CRE contract fixture, NOT a Marvell hardware implementation.
package vdev

import (
    "errors"
    "sync"
)

var ErrDenied = errors.New("virtual-device capability denied")

type Range struct { Start uint64; End uint64 } // inclusive
func (r Range) Contains(a uint64) bool { return r.Start<=r.End && a>=r.Start && a<=r.End }

type Capabilities struct {
    ReadRanges []Range
    WriteRanges []Range
    IRQs map[uint32]bool
    VirtualTime bool
}
type Event struct {
    Sequence uint64 `json:"sequence"`
    Tick uint64 `json:"tick"`
    Operation string `json:"operation"`
    Address uint64 `json:"address,omitempty"`
    Old uint32 `json:"old,omitempty"`
    New uint32 `json:"new,omitempty"`
    IRQ uint32 `json:"irq,omitempty"`
    Denied bool `json:"denied"`
}
type Snapshot struct {
    Tick uint64
    Registers map[uint64]uint32
}
type Device struct {
    mu sync.Mutex
    caps Capabilities
    registers map[uint64]uint32
    tick uint64
    seq uint64
    events []Event
}
func clone(m map[uint64]uint32) map[uint64]uint32 {
    c:=make(map[uint64]uint32,len(m));for k,v:=range m {c[k]=v};return c
}
func New(c Capabilities, initial map[uint64]uint32) *Device {
    // Copies protect authority from caller-side mutation after admission.
    cp:=Capabilities{ReadRanges:append([]Range(nil),c.ReadRanges...),WriteRanges:append([]Range(nil),c.WriteRanges...),IRQs:map[uint32]bool{},VirtualTime:c.VirtualTime}
    for k,v:=range c.IRQs {cp.IRQs[k]=v}
    return &Device{caps:cp,registers:clone(initial)}
}
func allowed(rs []Range, address uint64) bool {
    for _,r:=range rs {if r.Contains(address) {return true}}
    return false
}
func (d *Device) append(e Event) {d.seq++;e.Sequence=d.seq;e.Tick=d.tick;d.events=append(d.events,e)}
func (d *Device) Read(a uint64) (uint32,error) {
    d.mu.Lock();defer d.mu.Unlock()
    if a%4!=0 || !allowed(d.caps.ReadRanges,a) {
        d.append(Event{Operation:"read",Address:a,Denied:true});return 0,ErrDenied
    }
    v:=d.registers[a];d.append(Event{Operation:"read",Address:a,New:v});return v,nil
}
func (d *Device) Write(a uint64,v uint32) error {
    d.mu.Lock();defer d.mu.Unlock()
    if a%4!=0 || !allowed(d.caps.WriteRanges,a) {
        d.append(Event{Operation:"write",Address:a,New:v,Denied:true});return ErrDenied
    }
    old:=d.registers[a];d.registers[a]=v
    d.append(Event{Operation:"write",Address:a,Old:old,New:v});return nil
}
func (d *Device) Interrupt(irq uint32) error {
    d.mu.Lock();defer d.mu.Unlock()
    if !d.caps.IRQs[irq] {
        d.append(Event{Operation:"interrupt",IRQ:irq,Denied:true});return ErrDenied
    }
    d.append(Event{Operation:"interrupt",IRQ:irq});return nil
}
func (d *Device) Advance(delta uint64) error {
    d.mu.Lock();defer d.mu.Unlock()
    if !d.caps.VirtualTime || delta==0 || ^uint64(0)-d.tick<delta {
        d.append(Event{Operation:"advance",Denied:true});return ErrDenied
    }
    d.tick+=delta;d.append(Event{Operation:"advance"});return nil
}
func (d *Device) Snapshot() Snapshot {
    d.mu.Lock();defer d.mu.Unlock()
    d.append(Event{Operation:"snapshot"})
    return Snapshot{Tick:d.tick,Registers:clone(d.registers)}
}
func (d *Device) Restore(s Snapshot) error {
    d.mu.Lock();defer d.mu.Unlock()
    // In-memory only; a RESTORE cannot reach a physical device or disk.
    if s.Tick!=d.tick && !d.caps.VirtualTime {d.append(Event{Operation:"restore",Denied:true});return ErrDenied}
    for a,v:=range s.Registers {old,exists:=d.registers[a];if (!exists || old!=v) && (a%4!=0 || !allowed(d.caps.WriteRanges,a)) {d.append(Event{Operation:"restore",Address:a,Denied:true});return ErrDenied}}
    for a:=range d.registers {if _,exists:=s.Registers[a];!exists && (a%4!=0 || !allowed(d.caps.WriteRanges,a)) {d.append(Event{Operation:"restore",Address:a,Denied:true});return ErrDenied}}
    d.tick=s.Tick;d.registers=clone(s.Registers)
    d.append(Event{Operation:"restore"});return nil
}
func (d *Device) Events() []Event {
    d.mu.Lock();defer d.mu.Unlock()
    return append([]Event(nil),d.events...)
}
