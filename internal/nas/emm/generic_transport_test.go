// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm

import (
	"bytes"
	"testing"
)

func TestGenericNASTransportLPP(t *testing.T) {
	payload := []byte{1, 2, 3}
	routing := []byte{0, 0, 0, 1}
	w, e := EncodeDownlinkGenericNASTransport(GenericMessageContainerTypeLPP, routing, payload)
	if e != nil {
		t.Fatal(e)
	}
	if w[1] != MsgDownlinkGenericNASTransport || w[2] != GenericMessageContainerTypeLPP {
		t.Fatalf("header %x", w[:3])
	}
	typ, got, e := DecodeUplinkGenericNASTransport(w[2:])
	if e != nil || typ != GenericMessageContainerTypeLPP || !bytes.Equal(got, payload) {
		t.Fatalf("typ=%d got=%x err=%v", typ, got, e)
	}
}

// TestGenericNASTransportLPPWireVector fixes the complete TS 24.301 §8.2.31
// plain-NAS layout on the wire: one-octet container type, two-octet big-endian
// LV-E length, the LPP APDU, then IEI 0x65 carrying TS 29.171's four-octet
// Correlation-ID. The five-octet APDU is a real RequestCapabilities produced
// by the E-SMLC's independently-fixtured TS 37.355 UPER encoder.
func TestGenericNASTransportLPPWireVector(t *testing.T) {
	payload := []byte{0x90, 0x00, 0x00, 0x21, 0x00}
	routing := []byte{0x00, 0x00, 0x00, 0x01}
	w, err := EncodeDownlinkGenericNASTransport(GenericMessageContainerTypeLPP, routing, payload)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x07, 0x68, 0x01, 0x00, 0x05,
		0x90, 0x00, 0x00, 0x21, 0x00,
		0x65, 0x04, 0x00, 0x00, 0x00, 0x01,
	}
	if !bytes.Equal(w, want) {
		t.Fatalf("plain downlink generic NAS = %x, want %x", w, want)
	}
}

// TestGenericNASTransportLPPRoutingID guards the TS 24.171 §5.3.2.1.1 fix:
// an LPP-container Downlink Generic NAS Transport message must carry its
// SLs Correlation ID as a Routing Identifier in the Additional Information
// IE, or a real UE rejects the message with EMM cause #96 (Invalid
// mandatory information) — confirmed against a real Nokia eNB/UE.
func TestGenericNASTransportLPPRoutingID(t *testing.T) {
	payload := []byte{1, 2, 3}
	routing := []byte{0xde, 0xad, 0xbe, 0xef}
	w, e := EncodeDownlinkGenericNASTransport(GenericMessageContainerTypeLPP, routing, payload)
	if e != nil {
		t.Fatal(e)
	}
	wantTail := append([]byte{additionalInformationIEI, byte(len(routing))}, routing...)
	if !bytes.Equal(w[len(w)-len(wantTail):], wantTail) {
		t.Fatalf("additional information tail = %x, want %x", w[len(w)-len(wantTail):], wantTail)
	}
	// The UE echoing the Additional Information IE back in its Uplink
	// Generic NAS Transport response must still decode cleanly.
	typ, got, e := DecodeUplinkGenericNASTransport(w[2:])
	if e != nil || typ != GenericMessageContainerTypeLPP || !bytes.Equal(got, payload) {
		t.Fatalf("typ=%d got=%x err=%v", typ, got, e)
	}
}

// TestGenericNASTransportLCSOmitsRoutingID guards TS 24.171 §5.2.1.1.0's
// NOTE: the Additional Information IE must NOT be present for the
// LCS-notification container type.
func TestGenericNASTransportLCSOmitsRoutingID(t *testing.T) {
	payload := []byte{9}
	w, e := EncodeDownlinkGenericNASTransport(GenericMessageContainerTypeLCS, nil, payload)
	if e != nil {
		t.Fatal(e)
	}
	if len(w) != 6 {
		t.Fatalf("len(w) = %d, want 6 (no additional information)", len(w))
	}
}

func TestGenericNASTransportRejectsContainerSpecificRoutingViolations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		typ     uint8
		routing []byte
	}{
		{name: "LPP missing", typ: GenericMessageContainerTypeLPP},
		{name: "LPP short", typ: GenericMessageContainerTypeLPP, routing: []byte{1, 2, 3}},
		{name: "LPP long", typ: GenericMessageContainerTypeLPP, routing: []byte{1, 2, 3, 4, 5}},
		{name: "LCS present", typ: GenericMessageContainerTypeLCS, routing: []byte{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeDownlinkGenericNASTransport(tc.typ, tc.routing, []byte{1}); err == nil {
				t.Fatal("accepted invalid routing identifier")
			}
		})
	}
}

func TestGenericNASTransportRejectsMalformed(t *testing.T) {
	for _, b := range [][]byte{{}, {1, 0}, {2, 0, 0}, {1, 0, 2, 1}} {
		if _, _, e := DecodeUplinkGenericNASTransport(b); e == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}
