// Modified for the Lodestar Networks distribution of VectorCore MME.

package ies

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type sonGolden struct {
	Name string `json:"name"`
	SON  string `json:"son_hex"`
}

func sonGoldens(t *testing.T) []sonGolden {
	t.Helper()
	data, err := os.ReadFile("testdata/config_transfer.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []sonGolden
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func TestSONTransferRoutingIndependentAPER(t *testing.T) {
	macro := SONTransferENB{GlobalID: GlobalENBID{MCC: "001", MNC: "01", PLMNRaw: [3]byte{0, 0xf1, 0x10}, ENB: ENBID{Type: ENBIDTypeMacro, Value: 0x12345}}, TAI: TAI{MCC: "001", MNC: "01", TAC: 7}}
	home := SONTransferENB{GlobalID: GlobalENBID{MCC: "001", MNC: "01", PLMNRaw: [3]byte{0, 0xf1, 0x10}, ENB: ENBID{Type: ENBIDTypeHome, Value: 0x123456}}, TAI: TAI{MCC: "001", MNC: "01", TAC: 8}}
	for _, fixture := range sonGoldens(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			wire, err := hex.DecodeString(fixture.SON)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeSONTransferRouting(wire)
			if err != nil {
				t.Fatal(err)
			}
			want := SONTransferRouting{Target: macro, Source: home}
			if fixture.Name == "reply" {
				want = SONTransferRouting{Target: home, Source: macro}
			}
			if got != want {
				t.Fatalf("routing = %#v, want %#v", got, want)
			}
			for size := 0; size < len(wire); size++ {
				if _, err := DecodeSONTransferRouting(wire[:size]); err == nil {
					t.Fatalf("accepted truncated value of %d/%d bytes", size, len(wire))
				}
			}
			if _, err := DecodeSONTransferRouting(append(append([]byte(nil), wire...), 0)); err == nil {
				t.Fatal("accepted trailing octet")
			}
			badPadding := append([]byte(nil), wire...)
			badPadding[0] |= 1
			if _, err := DecodeSONTransferRouting(badPadding); err == nil {
				t.Fatal("accepted nonzero alignment padding")
			}
			badPLMN := append([]byte(nil), wire...)
			badPLMN[1] = 0xff
			if _, err := DecodeSONTransferRouting(badPLMN); err == nil {
				t.Fatal("accepted invalid routing PLMN")
			}
		})
	}
}

func FuzzSONTransferRouting(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0xf1, 0x10})
	f.Fuzz(func(t *testing.T, wire []byte) {
		_, _ = DecodeSONTransferRouting(wire)
	})
}
