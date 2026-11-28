// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

// TS 29.274 tables 7.3.6-2/3, independently encoded by pycrate 0.7.11
// ContextResp_MMESGSNAMFUEEPSPDNConnections in its documented IE order.
const testDefaultPDNValue = "4700090008696e7465726e65747f0001000080000100004a000400c000022c4a00100120010db80001000000000000000012344900010005570009008700000101c63364015d0039004900010005570009008100000202c6336402570009018500000303c633640350001600610900000000000000000000000000000000000000004800080000000a6a00004571"

func independentPDN(t *testing.T) IE {
	t.Helper()
	raw, err := hex.DecodeString(testDefaultPDNValue)
	if err != nil {
		t.Fatal(err)
	}
	return IE{Type: IETypePDNConnection, Value: raw}
}

func TestS10PDNIndependentDualStackWire(t *testing.T) {
	raw := independentPDN(t)
	p, err := DecodePDNConnection(&raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.APN != "internet" || p.EBI != 5 || p.PDNType != PDNTypeIPv4v6 ||
		!p.UEIPv4.Equal(net.ParseIP("192.0.2.44")) || !p.UEIPv6.Equal(net.ParseIP("2001:db8:1::1234")) || p.IPv6PrefixLength != 64 ||
		p.PGWC_FTEID.TEID != 0x101 || !p.PGWC_FTEID.IP.Equal(net.ParseIP("198.51.100.1")) ||
		p.SGWU_FTEID.TEID != 0x202 || !p.SGWU_FTEID.IP.Equal(net.ParseIP("198.51.100.2")) ||
		p.PGWU_FTEID.TEID != 0x303 || !p.PGWU_FTEID.IP.Equal(net.ParseIP("198.51.100.3")) ||
		p.APNAMBRUp != 2666 || p.APNAMBRDown != 17777 || p.APNRestriction == nil || *p.APNRestriction != 0 ||
		p.SelectionMode == nil || *p.SelectionMode != 0 || !bytes.Equal(p.BearerQoS, EncodeBearerQoS(9, 8, false, false).Value) {
		t.Fatalf("decoded different PDN: %+v", p)
	}
	out, err := EncodePDNConnection(*p)
	if err != nil || !bytes.Equal(raw.Value, out.Value) {
		t.Fatalf("re-encode %x: %v", out.Value, err)
	}
	p.IPv6PrefixLength = 56
	if _, err := EncodePDNConnection(*p); err == nil {
		t.Fatal("lost a non-/64 IPv6 allocation")
	}
}

func TestS10PDNDoesNotImportPartialContext(t *testing.T) {
	tests := map[string]func([]IE) []IE{
		"missing PGW":          func(v []IE) []IE { return append(v[:6], v[7:]...) },
		"two bearers":          func(v []IE) []IE { return append(v, v[7]) },
		"no limits":            func(v []IE) []IE { return v[:len(v)-1] },
		"foreign selection":    func(v []IE) []IE { v[2].Value = []byte{3}; return v },
		"other conditional IE": func(v []IE) []IE { return append(v, IE{Type: IETypeChargingChars, Value: []byte{0, 1}}) },
		"wrong PGW role":       func(v []IE) []IE { v[6].Value[0] = 0x81; return v },
		"unlinked default":     func(v []IE) []IE { v[5].Value[0] = 6; return v },
		"wrong bearer role": func(v []IE) []IE {
			b, _ := FindGroupedIEs(&v[7])
			b[2].Value[0] = 0x81
			v[7].Value = EncodeIEs(b)
			return v
		},
		"bearer TFT": func(v []IE) []IE {
			b, _ := FindGroupedIEs(&v[7])
			v[7].Value = EncodeIEs(append(b, IE{Type: IETypeTFT, Value: []byte{1}}))
			return v
		},
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			raw := independentPDN(t)
			fields, err := FindGroupedIEs(&raw)
			if err != nil {
				t.Fatal(err)
			}
			raw.Value = EncodeIEs(modify(fields))
			if _, err := DecodePDNConnection(&raw); err == nil {
				t.Fatal("incomplete or unsupported context decoded")
			}
		})
	}
}

func TestAcceptedSessionConfirmsOnlyReportedPGWEndpoints(t *testing.T) {
	control := EncodeFTEID(IFTypeS5S8PGWC, 0x101, net.ParseIP("198.51.100.1"), 1)
	user := EncodeFTEID(IFTypeS5S8PGWU, 0x303, net.ParseIP("198.51.100.3"), 2)
	badUser := user
	badUser.Value = append([]byte(nil), user.Value...)
	badUser.Value[0] = 0x81
	cases := []struct {
		name         string
		cp, up       []IE
		cause        uint8
		hasCP, hasUP bool
	}{
		{"accepted", []IE{control}, []IE{user}, CauseRequestAccepted, true, true},
		{"missing metadata", nil, nil, CauseRequestAccepted, false, false},
		{"ambiguous control", []IE{control, control}, []IE{user}, CauseRequestAccepted, false, true},
		{"wrong user role", []IE{control}, []IE{badUser}, CauseRequestAccepted, true, false},
		{"bearer not accepted", []IE{control}, []IE{user}, CauseContextNotFound, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			children := []IE{EncodeEBI(5, 0), EncodeCause(c.cause), EncodeFTEID(IFTypeS1USGW, 0x202, net.ParseIP("198.51.100.2"), 0)}
			fields := []IE{EncodeCause(CauseRequestAccepted), EncodeFTEID(IFTypeS11S4SGW, 0x444, net.ParseIP("198.51.100.4"), 0), EncodePAA(net.ParseIP("192.0.2.44")),
				EncodeGrouped(IETypeBearerContext, 0, append(children, c.up...)), EncodeAPNRestriction(0)}
			resp, err := DecodeCreateSessionResponse(&Message{Type: MsgCreateSessionResponse, IEs: append(fields, c.cp...)})
			if err != nil {
				t.Fatal(err)
			}
			if resp.SGWU_TEID != 0x202 || resp.SGWC_TEID != 0x444 || !resp.HasAPNRestriction || resp.APNRestriction != 0 ||
				(resp.PGWC_TEID == 0x101) != c.hasCP || (resp.PGWU_TEID == 0x303) != c.hasUP ||
				resp.PGWC_IP.Equal(net.ParseIP("198.51.100.1")) != c.hasCP || resp.PGWU_IP.Equal(net.ParseIP("198.51.100.3")) != c.hasUP {
				t.Fatalf("wrong gateway endpoints: %+v", resp)
			}
		})
	}
}
