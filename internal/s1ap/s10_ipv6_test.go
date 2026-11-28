// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
)

func TestS10ContextExportRetainsDualStackAllocation(t *testing.T) {
	srv, ue, guti := buildOldMMEServer()
	ue.Lock()
	ue.APN = "internet"
	ue.NetworkPDNType = gtpv2.PDNTypeIPv4v6
	ue.UEIPv4 = net.ParseIP("198.51.100.170").To4()
	ue.UEIPv6 = net.ParseIP("2001:db8:abcd:1::1234")
	ue.IPv6PrefixLength = 64
	pdn := ue.PDNs[ue.APN]
	pdn.NetworkPDNType, pdn.UEIPv4, pdn.UEIPv6, pdn.IPv6PrefixLength = ue.NetworkPDNType, ue.UEIPv4, ue.UEIPv6, ue.IPv6PrefixLength
	ue.Unlock()
	resp, _, ok := srv.prepareContextExport("192.0.2.38:2124", protectedS10Request(t, ue, guti, 1))
	if !ok || resp.PDNConnection.PDNType != gtpv2.PDNTypeIPv4v6 ||
		!resp.PDNConnection.UEIPv6.Equal(net.ParseIP("2001:db8:abcd:1::1234")) || resp.PDNConnection.IPv6PrefixLength != 64 {
		t.Fatalf("S10 exported incorrect dual-stack allocation: %+v", resp)
	}
	resp.PDNConnection.UEIPv6[0] ^= 1
	ue.Lock()
	defer ue.Unlock()
	if !ue.UEIPv6.Equal(net.ParseIP("2001:db8:abcd:1::1234")) {
		t.Fatal("exported S10 response aliases live UE IPv6 state")
	}
}

func TestS10ContextImportRetainsDualStackAllocation(t *testing.T) {
	s6a := &capturingS6a{ulrCalls: make(chan struct {
		imsi    string
		mmeUEID uint32
	}, 1)}
	srv := newS10TAUServer(NoopS10Client{}, s6a, NoopS11Client{})
	ue := addTempUE(srv, "192.0.2.104:36412", 50)
	resp := sampleContextResponse()
	resp.PDNConnection.PDNType = gtpv2.PDNTypeIPv4v6
	resp.PDNConnection.UEIPv6 = net.ParseIP("2001:db8:abcd:1::1234")
	resp.PDNConnection.IPv6PrefixLength = 64
	srv.importContextAndContinueTAU(ue, nil, "192.0.2.24:2124", resp, srv.log)
	ue.Lock()
	defer ue.Unlock()
	if ue.NetworkPDNType != gtpv2.PDNTypeIPv4v6 || !ue.UEIPv4.Equal(resp.PDNConnection.UEIPv4) ||
		!ue.UEIPv6.Equal(resp.PDNConnection.UEIPv6) || ue.IPv6PrefixLength != 64 {
		t.Fatalf("S10 import lost dual-stack allocation: IPv4=%v IPv6=%v type=%d prefix=%d", ue.UEIPv4, ue.UEIPv6, ue.NetworkPDNType, ue.IPv6PrefixLength)
	}
	resp.PDNConnection.UEIPv6[0] ^= 1
	if !ue.UEIPv6.Equal(net.ParseIP("2001:db8:abcd:1::1234")) {
		t.Fatal("imported S10 IPv6 state aliases the decoded response")
	}
}

func TestS10RejectsIPv6IMSImportBeforePublishingState(t *testing.T) {
	for _, pdnType := range []uint8{gtpv2.PDNTypeIPv6, gtpv2.PDNTypeIPv4v6} {
		t.Run(recoveryPDNTypeName(pdnType, nil, nil), func(t *testing.T) {
			srv := newS10TAUServer(NoopS10Client{}, NoopS6aClient{}, NoopS11Client{})
			ue := addTempUE(srv, "192.0.2.104:36412", 50)
			resp := sampleContextResponse()
			resp.MMContext.APN = "ims.mnc001.mcc001.gprs"
			// Also covers conflicting APN labels: the MM context's IMS APN
			// cannot be hidden behind an Internet PDN-connection label.
			resp.PDNConnection.APN = "internet"
			resp.PDNConnection.PDNType = pdnType
			resp.PDNConnection.UEIPv6 = net.ParseIP("2001:db8::1234")
			resp.PDNConnection.IPv6PrefixLength = 64
			srv.importContextAndContinueTAU(ue, nil, "192.0.2.24:2124", resp, srv.log)
			if srv.ueManager.Count() != 0 {
				t.Fatal("rejected IPv6 IMS import retained a UE context")
			}
			ue.Lock()
			defer ue.Unlock()
			if ue.APN != "" || len(ue.UEIPv6) != 0 || ue.NetworkPDNType != 0 {
				t.Fatal("rejected IPv6 IMS import published allocation state")
			}
		})
	}
}

func TestS10RejectsIPv6IMSExport(t *testing.T) {
	for _, pdnType := range []uint8{gtpv2.PDNTypeIPv6, gtpv2.PDNTypeIPv4v6} {
		t.Run(recoveryPDNTypeName(pdnType, nil, nil), func(t *testing.T) {
			srv, ue, guti := buildOldMMEServer()
			ue.Lock()
			pdn := ue.PDNs[ue.APN]
			delete(ue.PDNs, ue.APN)
			ue.APN = "ims"
			pdn.APN, pdn.QCI = ue.APN, 5
			ue.PDNs[ue.APN] = pdn
			ue.NetworkPDNType = pdnType
			ue.UEIPv6 = net.ParseIP("2001:db8::1234")
			ue.IPv6PrefixLength = 64
			if pdnType == gtpv2.PDNTypeIPv6 {
				ue.UEIPv4 = nil
			}
			pdn.NetworkPDNType, pdn.UEIPv4, pdn.UEIPv6, pdn.IPv6PrefixLength = pdnType, ue.UEIPv4, ue.UEIPv6, ue.IPv6PrefixLength
			ue.Unlock()
			resp, _, ok := srv.prepareContextExport("192.0.2.38:2124", protectedS10Request(t, ue, guti, 1))
			if ok || resp.Cause != gtpv2.CauseContextNotFound || len(resp.PDNConnection.UEIPv6) != 0 {
				t.Fatalf("IPv6 IMS export accepted: %+v", resp)
			}
		})
	}
}
