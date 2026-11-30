package isa

import (
	"encoding/binary"
	"errors"
)

// DecodeComputeLaunch recognizes a complete PCAS pair for an already bound
// Maxwell Compute B subchannel. It returns the QMD GPU virtual address.
// The caller owns class binding, descriptor validation and effect admission.
func DecodeComputeLaunch(packets []byte, computeSubchannel uint8) (uint64, error) {
	if len(packets) != 12 || computeSubchannel > 7 {
		return 0, errors.New("expected a three-word PCAS pair and a valid compute subchannel")
	}

	const increasing uint32 = 1 << 29
	const inline uint32 = 4 << 29
	const sendPCASA uint32 = 0x0ad
	const sendSignalingPCASB uint32 = 0x0af
	const invalidateAndSchedule uint32 = 3 << 16
	subchannel := uint32(computeSubchannel) << 13
	if binary.LittleEndian.Uint32(packets) != increasing|1<<16|subchannel|sendPCASA {
		return 0, errors.New("expected one SEND_PCAS_A argument on the compute subchannel")
	}
	if binary.LittleEndian.Uint32(packets[8:]) != inline|invalidateAndSchedule|subchannel|sendSignalingPCASB {
		return 0, errors.New("expected inline SEND_SIGNALING_PCAS_B with invalidate and schedule")
	}
	return uint64(binary.LittleEndian.Uint32(packets[4:])) << 8, nil
}
