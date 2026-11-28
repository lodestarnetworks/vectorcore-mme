// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func TestEmergencyNumberList999And112GoldenAndRoundTrip(t *testing.T) {
	wantNumbers := []emm.EmergencyNumber{
		{Digits: "999", Category: 0},
		{Digits: "112", Category: 0},
	}
	got, err := emm.EncodeEmergencyNumberList(wantNumbers)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x34, 0x08, 0x03, 0x00, 0x99, 0xf9, 0x03, 0x00, 0x11, 0xf2}
	if !bytes.Equal(got, want) {
		t.Fatalf("Emergency number list got %x, want %x", got, want)
	}

	decoded, err := emm.DecodeEmergencyNumberList(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(wantNumbers) {
		t.Fatalf("decoded %d numbers, want %d", len(decoded), len(wantNumbers))
	}
	for i := range wantNumbers {
		if decoded[i] != wantNumbers[i] {
			t.Fatalf("decoded[%d] got %+v, want %+v", i, decoded[i], wantNumbers[i])
		}
	}
}

func TestEmergencyNumberListEvenDigitsAndCategoryBitmask(t *testing.T) {
	got, err := emm.EncodeEmergencyNumberList([]emm.EmergencyNumber{{Digits: "9999", Category: 0x1f}})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x34, 0x04, 0x03, 0x1f, 0x99, 0x99}
	if !bytes.Equal(got, want) {
		t.Fatalf("Emergency number list got %x, want %x", got, want)
	}
}

func TestEmergencyNumberListValidation(t *testing.T) {
	tooMany := make([]emm.EmergencyNumber, emm.MaxEmergencyNumbers+1)
	for i := range tooMany {
		tooMany[i] = emm.EmergencyNumber{Digits: string(rune('0'+i%10)) + string(rune('0'+i/10))}
	}
	tooLong := strings.Repeat("1", 97)

	tests := []struct {
		name    string
		numbers []emm.EmergencyNumber
	}{
		{name: "empty number", numbers: []emm.EmergencyNumber{{Digits: ""}}},
		{name: "non decimal", numbers: []emm.EmergencyNumber{{Digits: "+999"}}},
		{name: "duplicate", numbers: []emm.EmergencyNumber{{Digits: "999"}, {Digits: "999", Category: 1}}},
		{name: "category spare bits", numbers: []emm.EmergencyNumber{{Digits: "999", Category: 0x20}}},
		{name: "too many", numbers: tooMany},
		{name: "encoded value too long", numbers: []emm.EmergencyNumber{{Digits: tooLong}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := emm.EncodeEmergencyNumberList(test.numbers); err == nil {
				t.Fatal("invalid list was accepted")
			}
		})
	}
}

func TestDecodeEmergencyNumberListRejectsMalformedWireValues(t *testing.T) {
	tests := [][]byte{
		{0x35, 0x03, 0x02, 0x00, 0xf9},             // wrong IEI
		{0x34, 0x04, 0x02, 0x00, 0xf9},             // outer length mismatch
		{0x34, 0x02, 0x01, 0x00},                   // entry has no digits
		{0x34, 0x03, 0x02, 0x20, 0xf9},             // category spare bit
		{0x34, 0x03, 0x02, 0x00, 0xfa},             // invalid low nibble
		{0x34, 0x04, 0x03, 0x00, 0xf9, 0x11},       // filler before final octet
		{0x34, 0x08, 0x03, 0x00, 0x99, 0xf9, 0x03}, // truncated second entry
	}
	for _, wire := range tests {
		if _, err := emm.DecodeEmergencyNumberList(wire); err == nil {
			t.Fatalf("malformed list was accepted: %x", wire)
		}
	}
}
