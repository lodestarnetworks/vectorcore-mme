// Modified for the Lodestar Networks distribution of VectorCore MME.

package esm

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

func TestPDNConnectivityAcceptAddressWireVectors(t *testing.T) {
	v4 := net.ParseIP("198.51.100.138")
	v6 := net.ParseIP("2001:db8:100::100")
	for _, tc := range []struct {
		name    string
		address PDNAddress
		wire    string
	}{
		{"ipv4", PDNAddress{PDNType: PDNTypeIPv4, IPv4: v4}, "5201c101090908696e7465726e65740501c633648a"},
		{"ipv6", PDNAddress{PDNType: PDNTypeIPv6, IPv6: v6}, "5201c101090908696e7465726e657409020000000000000100"},
		{"ipv4v6", PDNAddress{PDNType: PDNTypeIPv4v6, IPv4: v4, IPv6: v6}, "5201c101090908696e7465726e65740d030000000000000100c633648a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// TS 24.301 §9.9.4.9: NAS includes only the IPv6 IID, then IPv4.
			want, err := hex.DecodeString(tc.wire)
			if err != nil {
				t.Fatal(err)
			}
			got, err := EncodePDNConnectivityAcceptWithPDNAddress(1, "internet", 5, tc.address, 9, 0, 0, 0, nil, ActivateDefaultBearerOptionalIEs{})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("NAS got %x, want %x", got, want)
			}
			decoded, err := DecodeActivateDefaultEPSBearerContextRequest(want)
			if err != nil {
				t.Fatal(err)
			}
			if decoded.PDNType != tc.address.PDNType || !decoded.IPv4.Equal(tc.address.IPv4) {
				t.Fatalf("lost PDN family/IPv4: %+v", decoded)
			}
			if tc.address.IPv6 != nil && !bytes.Equal(decoded.IPv6InterfaceIdentifier, v6.To16()[8:]) {
				t.Fatalf("IPv6 IID got %x", decoded.IPv6InterfaceIdentifier)
			}
		})
	}
}

func TestPDNAddressIPv4KeepsIMSOptionalIEsUnchanged(t *testing.T) {
	v4 := net.ParseIP("198.51.100.138")
	options := IMSDefaultBearerInterworkingOptions(3850000, 1530000)
	pco := []byte{0x80, 0x00, 0x0d, 4, 1, 1, 1, 1}
	want := EncodePDNConnectivityAcceptWithQoSAndCauseAndOptionalIEs(2, "ims.mnc002.mcc001.gprs", 6, v4, 5, 3850000, 1530000, ESMCausePDNTypeIPv4OnlyAllowed, pco, options)
	got, err := EncodePDNConnectivityAcceptWithPDNAddress(2, "ims.mnc002.mcc001.gprs", 6, PDNAddress{PDNType: PDNTypeIPv4, IPv4: v4}, 5, 3850000, 1530000, ESMCausePDNTypeIPv4OnlyAllowed, pco, options)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("IMS IPv4 wire changed\n got %x\nwant %x", got, want)
	}
	decoded, err := DecodeActivateDefaultEPSBearerContextRequest(got)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.QCI != 5 || decoded.PDNType != PDNTypeIPv4 || len(decoded.IPv6InterfaceIdentifier) != 0 || decoded.ESMCause != ESMCausePDNTypeIPv4OnlyAllowed || !bytes.Equal(decoded.PCO, pco) {
		t.Fatalf("IMS bearer changed: %+v", decoded)
	}
}

func TestPDNConnectivityAcceptRejectsMissingSelectedAddresses(t *testing.T) {
	for _, address := range []PDNAddress{
		{},
		{PDNType: 4},
		{PDNType: PDNTypeIPv4},
		{PDNType: PDNTypeIPv6},
		{PDNType: PDNTypeIPv6, IPv6: net.ParseIP("198.51.100.138")},
		{PDNType: PDNTypeIPv4v6, IPv4: net.ParseIP("198.51.100.138")},
		{PDNType: PDNTypeIPv4v6, IPv6: net.ParseIP("2001:db8::1234")},
	} {
		if _, err := EncodePDNConnectivityAcceptWithPDNAddress(1, "internet", 5, address, 9, 0, 0, 0, nil, ActivateDefaultBearerOptionalIEs{}); err == nil {
			t.Fatalf("accepted invalid address %+v", address)
		}
	}
}

func TestDecodePDNAddressRejectsWrongFamilyLengths(t *testing.T) {
	base, _ := hex.DecodeString("5201c101090908696e7465726e65740501c633648a")
	for _, value := range [][]byte{{1}, {1, 1, 2, 3}, {2, 0, 1, 2, 3, 4, 5, 6}, {3, 0, 1, 2, 3, 4, 5, 6, 7}, {4, 1, 2, 3, 4}} {
		wire := append(append([]byte(nil), base[:15]...), byte(len(value)))
		wire = append(wire, value...)
		if _, err := DecodeActivateDefaultEPSBearerContextRequest(wire); err == nil {
			t.Fatalf("accepted invalid PDN address %x", value)
		}
	}
}
