// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

// Values are independently specified TS 29.274 §8.14 wire vectors. The IPv6
// address deliberately has a nonzero interface identifier to detect masking.
func TestPAAAddressWireVectors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		address PDNAddressAllocation
		wire    string
	}{
		{"ipv4", PDNAddressAllocation{PDNType: PDNTypeIPv4, UEIPv4: net.ParseIP("198.51.100.138")}, "4f00050001c633648a"},
		{"ipv6", PDNAddressAllocation{PDNType: PDNTypeIPv6, UEIPv6: net.ParseIP("2001:db8:100::100"), IPv6PrefixLength: 64}, "4f001200024020010db8010000000000000000000100"},
		{"ipv4v6", PDNAddressAllocation{PDNType: PDNTypeIPv4v6, UEIPv4: net.ParseIP("198.51.100.138"), UEIPv6: net.ParseIP("2001:db8:100::100"), IPv6PrefixLength: 64}, "4f001600034020010db8010000000000000000000100c633648a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := hex.DecodeString(tc.wire)
			if err != nil {
				t.Fatal(err)
			}
			ie, err := EncodePAAAddress(tc.address)
			if err != nil {
				t.Fatal(err)
			}
			wire := EncodeIEs([]IE{ie})
			if !bytes.Equal(wire, want) {
				t.Fatalf("PAA got %x, want %x", wire, want)
			}
			address, err := DecodePAAAddress(&IE{Type: IETypePAA, Value: want[4:]})
			if err != nil {
				t.Fatal(err)
			}
			if address.PDNType != tc.address.PDNType || !address.UEIPv4.Equal(tc.address.UEIPv4) || !address.UEIPv6.Equal(tc.address.UEIPv6) || address.IPv6PrefixLength != tc.address.IPv6PrefixLength {
				t.Fatalf("decoded address got %+v, want %+v", address, tc.address)
			}
			// Session state must own its bytes rather than retain the packet buffer.
			for i := 4; i < len(want); i++ {
				want[i] = 0
			}
			if !address.UEIPv4.Equal(tc.address.UEIPv4) || !address.UEIPv6.Equal(tc.address.UEIPv6) {
				t.Fatal("decoded address aliases packet storage")
			}
		})
	}
}

func TestDecodePAAAddressRejectsMalformedAllocation(t *testing.T) {
	v6, _ := hex.DecodeString("024020010db8010000000000000000000100")
	dual := append([]byte{3}, v6[1:]...)
	dual = append(dual, 10, 45, 0, 2)
	for _, value := range [][]byte{{}, {0}, {4}, {1}, {1, 10, 45, 0}, {1, 10, 45, 0, 2, 3}, {2, 64}, {3, 64}} {
		if _, err := DecodePAAAddress(&IE{Type: IETypePAA, Value: value}); err == nil {
			t.Fatalf("accepted malformed PAA %x", value)
		}
	}
	for _, valid := range [][]byte{v6, dual} {
		for n := 1; n < len(valid); n++ {
			if _, err := DecodePAAAddress(&IE{Type: IETypePAA, Value: valid[:n]}); err == nil {
				t.Fatalf("accepted truncated PAA %x", valid[:n])
			}
		}
		extra := append(append([]byte(nil), valid...), 0)
		if _, err := DecodePAAAddress(&IE{Type: IETypePAA, Value: extra}); err == nil {
			t.Fatal("accepted oversized PAA")
		}
		badPrefix := append([]byte(nil), valid...)
		badPrefix[1] = 129
		if _, err := DecodePAAAddress(&IE{Type: IETypePAA, Value: badPrefix}); err == nil {
			t.Fatal("accepted invalid prefix length")
		}
	}
	if _, err := DecodePAAAddress(nil); err == nil {
		t.Fatal("accepted missing PAA")
	}
	if _, err := EncodePAAAddress(PDNAddressAllocation{PDNType: 3, UEIPv4: net.ParseIP("198.51.100.138")}); err == nil {
		t.Fatal("encoded dual-stack PAA without IPv6")
	}
	if _, err := EncodePAAAddress(PDNAddressAllocation{PDNType: 2, UEIPv6: net.ParseIP("::ffff:198.51.100.138"), IPv6PrefixLength: 64}); err == nil {
		t.Fatal("encoded IPv4-mapped address as IPv6")
	}
}

func TestCreateSessionRequestPAAFamilyAndDualAddressFlag(t *testing.T) {
	for _, pdnType := range []uint8{PDNTypeIPv4, PDNTypeIPv6, PDNTypeIPv4v6} {
		req := &CreateSessionRequest{PDNType: pdnType, LocalS11IP: net.ParseIP("127.0.0.2"), PGWIP: net.ParseIP("127.0.0.4")}
		msg, err := Decode(req.Encode(1))
		if err != nil {
			t.Fatal(err)
		}
		paa, err := DecodePAAAddress(FindIE(msg.IEs, IETypePAA, 0))
		if err != nil {
			t.Fatal(err)
		}
		if paa.PDNType != pdnType {
			t.Fatalf("request type %d has PAA type %d", pdnType, paa.PDNType)
		}
		indication := FindIE(msg.IEs, IETypeIndication, 0)
		daf := indication != nil && len(indication.Value) > 0 && indication.Value[0]&0x80 != 0
		if daf != (pdnType == PDNTypeIPv4v6) {
			t.Fatalf("type %d DAF=%v", pdnType, daf)
		}
		if paa.UEIPv4 != nil && !paa.UEIPv4.Equal(net.IPv4zero) {
			t.Fatal("request is not dynamic IPv4")
		}
		if paa.UEIPv6 != nil && !paa.UEIPv6.Equal(net.IPv6zero) {
			t.Fatal("request is not dynamic IPv6")
		}
	}
}

func acceptedSessionResponseWithPAA(paa IE) *Message {
	return &Message{Type: MsgCreateSessionResponse, IEs: []IE{
		{Type: IETypeCause, Value: []byte{CauseRequestAccepted, 0}},
		EncodeFTEID(IFTypeS11S4SGW, 1, net.ParseIP("127.0.0.3"), 0),
		paa,
		EncodeGrouped(IETypeBearerContext, 0, []IE{EncodeEBI(5, 0), EncodeFTEID(IFTypeS1USGW, 2, net.ParseIP("127.0.0.3"), 0)}),
	}}
}

func TestCreateSessionResponsePreservesDualStackAndRejectsMalformedPAA(t *testing.T) {
	value, _ := hex.DecodeString("034020010db8010000000000000000000100c633648a")
	resp, err := DecodeCreateSessionResponse(acceptedSessionResponseWithPAA(IE{Type: IETypePAA, Value: value}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.PDNType != PDNTypeIPv4v6 || resp.IPv6PrefixLength != 64 || !resp.UEIPv4.Equal(net.ParseIP("198.51.100.138")) || !resp.UEIPv6.Equal(net.ParseIP("2001:db8:100::100")) {
		t.Fatalf("lost dual-stack allocation: %+v", resp)
	}
	for _, paa := range []IE{{}, {Type: IETypePAA}, {Type: IETypePAA, Value: value[:len(value)-1]}} {
		partial, err := DecodeCreateSessionResponse(acceptedSessionResponseWithPAA(paa))
		if err == nil {
			t.Fatalf("accepted malformed/missing PAA %+v", paa)
		}
		if partial == nil || partial.Cause != CauseRequestAccepted || partial.SGWC_TEID != 1 || !partial.SGWC_IP.Equal(net.ParseIP("127.0.0.3")) {
			t.Fatalf("lost cleanup metadata on malformed PAA: %+v", partial)
		}
	}
	// A rejection has no allocated address and must not require PAA.
	_, err = DecodeCreateSessionResponse(&Message{Type: MsgCreateSessionResponse, IEs: []IE{{Type: IETypeCause, Value: []byte{64, 0}}}})
	if err != nil {
		t.Fatalf("rejection without PAA: %v", err)
	}
}
