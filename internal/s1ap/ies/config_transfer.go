// Modified for the Lodestar Networks distribution of VectorCore MME.

package ies

import (
	"fmt"

	"github.com/vectorcore/mme/internal/asn1/aper"
)

// SONTransferENB identifies an endpoint of SONConfigurationTransfer. The
// selected TAI is a routing hint and may have a different PLMN in a MOCN RAN.
type SONTransferENB struct {
	GlobalID GlobalENBID
	TAI      TAI
}

type SONTransferRouting struct {
	Target SONTransferENB
	Source SONTransferENB
}

// DecodeSONTransferRouting reads the routing identities and checks the APER
// structure without interpreting or rewriting the RAN information. The caller
// must relay the original value bytes (TS 36.413 sections 8.15, 8.16 and 9.3.4).
// In particular SourceeNB-ID has no SEQUENCE extension marker, while
// TargeteNB-ID does, and the 20/28-bit eNB identities must not be rounded up
// before reading the following nested TAI header.
func DecodeSONTransferRouting(data []byte) (SONTransferRouting, error) {
	r := &sonTransferReader{BitReader: aper.NewBitReader(data)}
	ext, optional := r.bit(), r.bit()
	out := SONTransferRouting{Target: r.endpoint(true), Source: r.endpoint(false)}
	r.information()
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
	if err := r.finish(); err != nil {
		return SONTransferRouting{}, fmt.Errorf("ies: SONConfigurationTransfer: %w", err)
	}
	return out, nil
}

type sonTransferReader struct {
	*aper.BitReader
	err            error
	handoverTarget bool
}

func (r *sonTransferReader) finish() error {
	if r.err == nil {
		if r.Remaining() > 7 {
			return fmt.Errorf("trailing octets")
		}
		if n := r.Remaining(); n > 0 && r.bits(n) != 0 {
			return fmt.Errorf("nonzero trailing padding")
		}
	}
	return r.err
}

func (r *sonTransferReader) bit() uint64 { return r.bits(1) }

func (r *sonTransferReader) bits(n int) uint64 {
	if r.err != nil {
		return 0
	}
	v, err := r.ReadBits(n)
	r.err = err
	return v
}

func (r *sonTransferReader) align() {
	if padding := (8 - r.BitsRead()%8) % 8; padding != 0 && r.bits(padding) != 0 {
		r.err = fmt.Errorf("nonzero APER alignment padding")
	}
}

func (r *sonTransferReader) octets(n int) []byte {
	r.align()
	if r.err != nil {
		return nil
	}
	v, err := r.ReadOctets(n)
	r.err = err
	return v
}

func (r *sonTransferReader) number(lo, hi int64) int64 {
	if r.err != nil {
		return 0
	}
	v, err := aper.DecodeConstrainedWholeNumber(r.BitReader, lo, hi)
	r.err = err
	return v
}

func (r *sonTransferReader) small() int64 {
	if r.err != nil {
		return 0
	}
	v, err := aper.DecodeNormallySmallNonnegativeWholeNumber(r.BitReader)
	r.err = err
	if err == nil && v < 0 {
		r.err = fmt.Errorf("overflowed nonnegative extension index")
	}
	return v
}

func (r *sonTransferReader) open() {
	r.align()
	if r.err != nil {
		return
	}
	_, r.err = aper.ReadOpenType(r.BitReader)
}

func (r *sonTransferReader) plmn() (string, string, [3]byte) {
	raw := r.octets(3)
	var encoded [3]byte
	copy(encoded[:], raw)
	if r.err != nil {
		return "", "", encoded
	}
	mcc, mnc, err := DecodePLMN(raw)
	r.err = err
	if err == nil && r.handoverTarget && raw[1]>>4 != 0x0f {
		// TS 24.008 PLMN Identity places MNC digits 1 and 2 in the last
		// octet and digit 3 in the high nibble of the middle octet.
		// Existing SON/S1 Setup peers use the legacy DecodePLMN ordering.
		mnc = fmt.Sprintf("%d%d%d", raw[2]&0x0f, raw[2]>>4, raw[1]>>4)
	}
	return mcc, mnc, encoded
}

func (r *sonTransferReader) endpoint(extensible bool) SONTransferENB {
	var ext uint64
	if extensible {
		ext = r.bit()
	}
	optional := r.bit()
	id := r.globalID()
	tai := r.tai()
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
	return SONTransferENB{GlobalID: id, TAI: tai}
}

func (r *sonTransferReader) globalID() GlobalENBID {
	ext, optional := r.bit(), r.bit()
	mcc, mnc, raw := r.plmn()
	if r.bit() != 0 {
		r.err = fmt.Errorf("unsupported extended eNB-ID type")
		return GlobalENBID{}
	}
	kind, size := ENBIDTypeMacro, 20
	if r.bit() != 0 {
		kind, size = ENBIDTypeHome, 28
	}
	r.align()
	id := uint32(r.bits(size))
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
	return GlobalENBID{MCC: mcc, MNC: mnc, PLMNRaw: raw, ENB: ENBID{Type: kind, Value: id}}
}

func (r *sonTransferReader) tai() TAI {
	ext, optional := r.bit(), r.bit()
	mcc, mnc, _ := r.plmn()
	tac := uint16(r.bits(16))
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
	return TAI{MCC: mcc, MNC: mnc, TAC: tac}
}

func (r *sonTransferReader) information() {
	if r.bit() != 0 {
		r.small() // Unknown CHOICE extension is an opaque open type.
		r.open()
		return
	}
	if r.bit() == 0 { // SONInformationRequest, one root enumerator.
		if r.bit() != 0 {
			r.small()
		}
		return
	}
	ext, hasX2, optional := r.bit(), r.bit(), r.bit()
	if hasX2 != 0 {
		r.x2Information()
	}
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
}

func (r *sonTransferReader) x2Information() {
	ext, optional := r.bit(), r.bit()
	count := r.number(1, 2)
	for i := int64(0); i < count && r.err == nil; i++ {
		var size int64
		if r.bit() == 0 {
			size = r.number(1, 160)
		} else {
			r.align()
			if r.err == nil {
				var n int
				n, r.err = aper.DecodeUnconstrainedLength(r.BitReader)
				size = int64(n)
			}
		}
		r.align()
		for size > 0 && r.err == nil {
			n := min(size, 64)
			r.bits(int(n))
			size -= n
		}
	}
	if optional != 0 {
		r.extensions()
	}
	if ext != 0 {
		r.additions()
	}
}

// Unknown protocol extensions remain opaque. Reading their envelopes validates
// lengths and permits forwarding newer RAN information without re-encoding it.
func (r *sonTransferReader) extensions() {
	count := r.number(1, 65535)
	for i := int64(0); i < count && r.err == nil; i++ {
		id := r.number(0, 65535)
		criticality := r.number(0, 2)
		if r.err != nil {
			return
		}
		if r.handoverTarget && criticality == int64(aper.CriticalityReject) {
			r.err = fmt.Errorf("unsupported required extension %d", id)
			return
		}
		if criticality > 2 {
			r.err = fmt.Errorf("invalid extension criticality")
		}
		r.open()
	}
}

func (r *sonTransferReader) additions() {
	last := r.small()
	if r.err != nil {
		return
	}
	if last < 0 || last >= int64(r.Remaining()) {
		r.err = fmt.Errorf("truncated extension presence map")
		return
	}
	count := last + 1
	present := make([]bool, int(count))
	for i := range present {
		present[i] = r.bit() != 0
	}
	for _, yes := range present {
		if yes {
			r.open()
		}
	}
}
