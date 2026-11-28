// Modified for the Lodestar Networks distribution of VectorCore MME.

package ies

import (
	"encoding/hex"
	"testing"
)

// Generated independently with pycrate 0.7.11's S1AP_IEs.TargetID.to_aper().
// All vectors use selected TAI 001/031, TAC 0x4567.
func TestDecodeTargetENBID(t *testing.T) {
	for _, test := range []struct {
		name string
		wire string
		mcc  string
		mnc  string
		enb  ENBID
	}{
		{"macro", "0000f11000abcde00011304567", "001", "01", ENBID{Type: ENBIDTypeMacro, Value: 0xabcde}},
		{"home", "0000f11040123456700011304567", "001", "01", ENBID{Type: ENBIDTypeHome, Value: 0x1234567}},
		{"three-digit MNC", "0013006200abcde00011304567", "310", "260", ENBID{Type: ENBIDTypeMacro, Value: 0xabcde}},
		{"ignore extension", "0800f11000abcde000113045670000c350400100", "001", "01", ENBID{Type: ENBIDTypeMacro, Value: 0xabcde}},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire, err := hex.DecodeString(test.wire)
			if err != nil {
				t.Fatal(err)
			}
			got, tai, err := DecodeTargetENBID(wire)
			if err != nil {
				t.Fatal(err)
			}
			if got.MCC != test.mcc || got.MNC != test.mnc || got.ENB != test.enb ||
				tai != (TAI{MCC: "001", MNC: "031", TAC: 0x4567}) {
				t.Fatalf("target %+v, selected TAI %+v", got, tai)
			}
		})
	}
}

func TestDecodeTargetENBIDNeedsCompleteLTETarget(t *testing.T) {
	for _, wire := range []string{
		"0800f11000abcde000113045670000c350000100", // Unhandled required extension.
		"4000f11000010002",                         // Valid CGI for a GERAN target.
		"0000f11000abcde0",                         // Selected TAI missing.
		"0000f11000abcde0001130456700",             // Unexpected trailing octet.
	} {
		data, err := hex.DecodeString(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := DecodeTargetENBID(data); err == nil {
			t.Errorf("accepted %s", wire)
		}
	}
}
