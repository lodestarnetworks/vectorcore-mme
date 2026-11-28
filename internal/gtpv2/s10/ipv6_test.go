// Modified for the Lodestar Networks distribution of VectorCore MME.

package s10

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
)

func TestContextResponsePreservesPDNAddressFamilies(t *testing.T) {
	for _, pdnType := range []uint8{gtpv2.PDNTypeIPv4, gtpv2.PDNTypeIPv6, gtpv2.PDNTypeIPv4v6} {
		t.Run(map[uint8]string{1: "IPv4", 2: "IPv6", 3: "IPv4v6"}[pdnType], func(t *testing.T) {
			pdn := transferTestPDN()
			pdn.PDNType = pdnType
			pdn.UEIPv4 = nil
			if pdnType != gtpv2.PDNTypeIPv6 {
				pdn.UEIPv4 = net.ParseIP("198.51.100.170").To4()
			}
			if pdnType != gtpv2.PDNTypeIPv4 {
				pdn.UEIPv6 = net.ParseIP("2001:db8:abcd:1::1234")
				pdn.IPv6PrefixLength = 64
			}
			wire, encErr := EncodeContextResponse(&ContextResponse{
				Cause: gtpv2.CauseRequestAccepted, IMSI: "001010000000091",
				MMContext: gtpv2.MMContextParams{KASME: make([]byte, 32)}, PDNConnection: pdn,
			}, 99, 0x1234)
			if encErr != nil {
				t.Fatal(encErr)
			}
			msg, err := gtpv2.Decode(wire)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := DecodeContextResponse(msg)
			if err != nil {
				t.Fatal(err)
			}
			got := resp.PDNConnection
			if got.PDNType != pdnType || !got.UEIPv4.Equal(pdn.UEIPv4) || !got.UEIPv6.Equal(pdn.UEIPv6) || got.IPv6PrefixLength != pdn.IPv6PrefixLength {
				t.Fatalf("S10 changed PDN allocation: got %+v, want %+v", got, pdn)
			}
		})
	}
}
