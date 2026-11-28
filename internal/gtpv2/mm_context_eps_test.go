// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"
)

// TS 29.274 figure 8.38-5. These bytes contain synthetic keys. The independent
// GTPv2 dissector also reads the 24-bit counts, bit rates and native KSI.
func TestNativeEPSContextWire(t *testing.T) {
	p := MMContextParams{KSI: 3, IntAlg: 2, EncAlg: 1, NCC: 5,
		DLNASCount: 0x010203, ULNASCount: 0x040506,
		KASME: bytes.Repeat([]byte{0x11}, 32), NH: bytes.Repeat([]byte{0x22}, 32),
		UENetworkCapability: []byte{0xc0, 0x60}, MSNetworkCapability: []byte{0x01},
		SubscribedAMBR: &MMContextAMBR{128, 256}, UsedAMBR: &MMContextAMBR{64, 100}, AccessRestrictions: 0x0902}
	wireHex := "9302a1010203040506" +
		"1111111111111111111111111111111111111111111111111111111111111111" +
		"2222222222222222222222222222222222222222222222222222222222222222" +
		"0500000080000001000000004000000064" +
		"02c06001010002000000010900000000000001"
	expected, err := hex.DecodeString(wireHex)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeMMContext(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded.Value, expected) {
		t.Fatal("native mobility context differs from the wire fixture")
	}
	got, err := DecodeMMContext(&IE{Type: IETypeMMContext, Value: expected})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, &p) {
		t.Fatal("mobility state did not survive transfer")
	}
}

func TestNativeEPSContextRejectsUnrepresentableState(t *testing.T) {
	base := MMContextParams{KASME: make([]byte, 32), IntAlg: 2}
	for _, tc := range []struct {
		name   string
		change func(*MMContextParams)
	}{
		{"invalid equipment identity", func(p *MMContextParams) { p.MEI = []byte{0xa2} }},
		{"missing key", func(p *MMContextParams) { p.KASME = nil }},
		{"oversized NAS count", func(p *MMContextParams) { p.ULNASCount = 0x1000000 }},
		{"unavailable key set", func(p *MMContextParams) { p.KSI = 7 }},
		{"counter without next hop", func(p *MMContextParams) { p.NCC = 1 }},
		{"unrepresentable policy", func(p *MMContextParams) { p.AccessRestrictions = 0x8000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.change(&p)
			if _, err := EncodeMMContext(p); err == nil {
				t.Fatal("invalid context accepted")
			}
		})
	}
	ie, err := EncodeMMContext(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"obsolete private marker", 0, 1}, {"unhandled authentication vectors", 1, 4},
		{"declared optional capability missing", 41, 240}, {"mapped context", len(ie.Value) - 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := ie
			bad.Value = bytes.Clone(ie.Value)
			bad.Value[tc.offset] = tc.value
			if _, err := DecodeMMContext(&bad); err == nil {
				t.Fatal("unrepresentable transferred context accepted")
			}
		})
	}
}
