// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func TestIPv6PolicySelectFamilyMatrix(t *testing.T) {
	// HSS subscription policies use 0/1/2/3; NAS/GTP families use 1/2/3.
	for _, tc := range []struct {
		policy, requested, selected, reject uint8
	}{
		{0, 1, 1, 0}, {0, 2, 0, esm.ESMCausePDNTypeIPv4OnlyAllowed}, {0, 3, 1, 0},
		{1, 1, 0, esm.ESMCausePDNTypeIPv6OnlyAllowed}, {1, 2, 2, 0}, {1, 3, 2, 0},
		{2, 1, 1, 0}, {2, 2, 2, 0}, {2, 3, 3, 0},
		{3, 1, 1, 0}, {3, 2, 2, 0}, {3, 3, 1, 0},
		{2, 4, 0, esm.ESMCauseUnknownPDNType},
	} {
		t.Run(fmt.Sprintf("policy%d-request%d", tc.policy, tc.requested), func(t *testing.T) {
			selected, policy, reject := selectServicePDNType("internet", 9, tc.policy, 3, tc.requested)
			if selected != tc.selected || policy != tc.policy || reject != tc.reject {
				t.Fatalf("got selected=%d policy=%d reject=%d, want %d/%d/%d", selected, policy, reject, tc.selected, tc.policy, tc.reject)
			}
		})
	}
	for _, tc := range []struct {
		apn string
		qci uint8
	}{{"ims", 9}, {" IMS.mnc002.mcc001.gprs. ", 9}, {"internet", 1}, {"internet", 2}, {"internet", 5}} {
		for _, requested := range []uint8{1, 2, 3} {
			selected, policy, reject := selectServicePDNType(tc.apn, tc.qci, 2, 3, requested)
			if requested == 2 {
				if selected != 0 || reject != esm.ESMCausePDNTypeIPv4OnlyAllowed {
					t.Fatalf("IMS IPv6-only request accepted: %q QCI%d =>%d/%d", tc.apn, tc.qci, selected, reject)
				}
			} else if selected != gtpv2.PDNTypeIPv4 || policy != 0 || reject != 0 {
				t.Fatalf("IMS policy bypass %q QCI%d request%d => %d/%d/%d", tc.apn, tc.qci, requested, selected, policy, reject)
			}
		}
	}
}

func TestIPv6PolicyAssignedAllocationValidation(t *testing.T) {
	v4, v6 := net.ParseIP("198.51.100.138"), net.ParseIP("2001:db8:1001::1122")
	validDual := gtpv2.CreateSessionResponse{PDNType: 3, UEIPv4: v4, UEIPv6: v6, IPv6PrefixLength: 64}
	for _, tc := range []struct {
		name     string
		selected uint8
		response gtpv2.CreateSessionResponse
	}{
		{"ipv4", 1, gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: v4}},
		{"ipv6", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: v6, IPv6PrefixLength: 64}},
		{"dual", 3, validDual},
		{"dual-downselected-v4", 3, gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: v4}},
		{"dual-downselected-v6", 3, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: v6, IPv6PrefixLength: 64}},
		{"legacy-v4", 1, gtpv2.CreateSessionResponse{UEIPv4: v4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := assignedPDNAddress("internet", 9, tc.selected, &tc.response); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := assignedPDNAddress("internet", 9, 3, nil); err == nil {
		t.Fatal("accepted nil allocation")
	}
	for _, tc := range []struct {
		name     string
		selected uint8
		response gtpv2.CreateSessionResponse
	}{
		{"missing-addresses", 3, gtpv2.CreateSessionResponse{PDNType: 3}},
		{"unknown-type", 3, gtpv2.CreateSessionResponse{PDNType: 4, UEIPv4: v4}},
		{"selected-v4-received-dual", 1, validDual},
		{"selected-v6-received-v4", 2, gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: v4}},
		{"zero-v4", 1, gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: net.IPv4zero}},
		{"zero-v6", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: net.IPv6zero, IPv6PrefixLength: 64}},
		{"mapped-v6", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: v4, IPv6PrefixLength: 64}},
		{"prefix-not-assigned", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: v6}},
		{"wrong-prefix", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv6: v6, IPv6PrefixLength: 128}},
		{"extra-v6", 1, gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: v4, UEIPv6: v6}},
		{"extra-v4", 2, gtpv2.CreateSessionResponse{PDNType: 2, UEIPv4: v4, UEIPv6: v6, IPv6PrefixLength: 64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := assignedPDNAddress("internet", 9, tc.selected, &tc.response); err == nil {
				t.Fatalf("accepted malformed allocation %+v", tc.response)
			}
		})
	}
	for _, tc := range []struct {
		apn string
		qci uint8
	}{{"IMS.mnc002.mcc001.gprs", 5}, {"internet", 1}, {"internet", 2}, {"internet", 5}} {
		if _, err := assignedPDNAddress(tc.apn, tc.qci, 3, &validDual); err == nil {
			t.Fatalf("accepted IPv6 for IMS/VoLTE %q QCI%d", tc.apn, tc.qci)
		}
	}
}

func TestIPv6PolicyNegotiationCauseMatrix(t *testing.T) {
	for _, tc := range []struct{ requested, policy, granted, gtpCause, want uint8 }{
		{3, 0, 1, 16, esm.ESMCausePDNTypeIPv4OnlyAllowed},
		{3, 1, 2, 16, esm.ESMCausePDNTypeIPv6OnlyAllowed},
		{3, 2, 1, gtpv2.CauseNewPDNTypeDueToNetworkPref, esm.ESMCausePDNTypeIPv4OnlyAllowed},
		{3, 2, 2, gtpv2.CauseNewPDNTypeDueToNetworkPref, esm.ESMCausePDNTypeIPv6OnlyAllowed},
		{3, 2, 1, gtpv2.CauseNewPDNTypeDueToSingleAddr, esm.ESMCauseSingleAddressBearerOnly},
		{3, 2, 2, gtpv2.CauseNewPDNTypeDueToSingleAddr, esm.ESMCauseSingleAddressBearerOnly},
		{3, 2, 3, 16, 0}, {1, 2, 1, 16, 0}, {2, 2, 2, 16, 0},
	} {
		if got := pdnNegotiationCause(tc.requested, tc.policy, tc.granted, tc.gtpCause); got != tc.want {
			t.Fatalf("negotiation %+v got %d", tc, got)
		}
	}
}

func TestIPv6PolicyInitialIMSUnexpectedDualStackDeletesAcceptedSession(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	ue.Lock()
	ue.APN = "ims"
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{"ims": {PDNType: 3, PDNTypePolicy: 2, QCI: 5}}
	ue.Unlock()
	resp := &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, EBI: 5, SGWC_TEID: 0xabcdef, PDNType: 3, UEIPv4: net.ParseIP("198.51.100.138"), UEIPv6: net.ParseIP("2001:db8::1122"), IPv6PrefixLength: 64}
	deliverOwnedInitialCSRForTest(t, srv, ue, resp, nil)
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWC_TEID != resp.SGWC_TEID || dsr.EBI != 5 || dsr.LocalS11TEID != 0x101 || dsr.SGWAddress != "127.0.0.1:2123" {
			t.Fatalf("invalid exact cleanup request %+v", dsr)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted incompatible IMS session leaked without DSR")
	}
	if _, exists := srv.ueManager.GetByMMEID(ue.MMEUES1APID); exists {
		t.Fatal("invalid IMS attach retained UE context")
	}
}

func TestIPv6PolicySecondaryIMSUnexpectedDualStackCleansOnlyIMS(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	ue, internet := configureOwnedDSRPDN(t, srv, "internet", 5, 0x1111, 0x101)
	internet.State = "active"
	ims := &uecontext.PDNContext{APN: "ims", QCI: 5, PDNType: 1, DefaultEBI: 6, LocalS11TEID: 0x106, SGWAddress: "192.0.2.10:2123", ProcedureTransactionID: 2, State: "csr-sent"}
	ue.Lock()
	ue.PendingPDN = ims
	ue.Unlock()
	resp := &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, EBI: 6, SGWC_TEID: 0x2222, PDNType: 3, UEIPv4: net.ParseIP("198.51.100.139"), UEIPv6: net.ParseIP("2001:db8::2233"), IPv6PrefixLength: 64}
	srv.handlePendingPDNCSRResult(ue, resp, nil, zap.NewNop())
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWC_TEID != resp.SGWC_TEID || dsr.EBI != 6 || dsr.LocalS11TEID != ims.LocalS11TEID {
			t.Fatalf("wrong PDN deleted: %+v", dsr)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted incompatible secondary IMS session leaked without DSR")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingPDN != nil || internet.State != "active" || internet.SGWC_TEID != 0x1111 || ue.SGWC_TEID != 0x1111 {
		t.Fatal("IMS failure damaged established Internet session")
	}
	if len(ims.UEIPv6) != 0 || ims.SGWC_TEID != 0 || ue.PDNs["ims"] != nil {
		t.Fatalf("invalid IMS allocation activated: %+v", ims)
	}
}

func ipv6PolicyDedicatedBearerFixture(t *testing.T, dual bool) (*Server, *bearerResponderMock, *uecontext.Context, chan []byte) {
	t.Helper()
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, wire := newExactNetworkBearerUE(t, srv, "192.0.2.80:2123", "192.0.2.112:36412", 0x11112222, 0x33334444, 80)
	ue.Lock()
	pdn := ue.PDNs["ims"]
	pdn.PDNType = gtpv2.PDNTypeIPv4v6 // HSS request alone must not prohibit IPv4 voice.
	pdn.NetworkPDNType = gtpv2.PDNTypeIPv4
	pdn.UEIPv4 = net.ParseIP("198.51.100.138")
	if dual {
		delete(ue.PDNs, "ims")
		pdn.APN = "internet"
		ue.PDNs["internet"] = pdn
		ue.APN = "internet"
		pdn.NetworkPDNType = gtpv2.PDNTypeIPv4v6
		pdn.UEIPv6 = net.ParseIP("2001:db8::1122")
		pdn.IPv6PrefixLength = 64
	}
	ue.DedicatedBearers[9].QCI = 9
	ue.DedicatedBearers[9].BearerQoS = []byte{0x44, 9}
	ue.Unlock()
	return srv, mock, ue, wire
}

func TestIPv6PolicyDedicatedVoiceCreateDeniedOnDualInternet(t *testing.T) {
	for _, qci := range []uint8{1, 2, 5} {
		t.Run(fmt.Sprint(qci), func(t *testing.T) {
			srv, mock, ue, wire := ipv6PolicyDedicatedBearerFixture(t, true)
			srv.HandleCreateBearerRequest("192.0.2.80:2123", &gtpv2.CreateBearerRequest{TEID: 0x11112222, SeqNum: 0x12345, LinkedEBI: 6, Bearers: []gtpv2.CreateBearerBearer{{EBI: 10, QCI: qci, BearerQoS: []byte{0x44, qci}, SGWS1UTEID: 0x9876, SGWS1UIP: net.ParseIP("198.51.100.10"), TFT: []byte{0x21, 0x10}}}})
			if mock.createResponseCount() != 1 || mock.createResponseAt(0).Cause != gtpv2.CauseServiceNotSupported || mock.createResponseAt(0).TEID != 0x33334444 {
				t.Fatalf("voice Create Bearer accepted or wrong owner: %+v", mock.createResponsesSnapshot())
			}
			select {
			case raw := <-wire:
				t.Fatalf("denied voice emitted S1/NAS %x", raw)
			default:
			}
			ue.Lock()
			defer ue.Unlock()
			if len(ue.PendingBearerTransactions) != 0 || len(ue.EBIReservations) != 0 || ue.DedicatedBearers[10] != nil {
				t.Fatal("denied voice allocated bearer state")
			}
		})
	}
}

func TestIPv6PolicyDedicatedVoiceUpdateDeniedOnDualInternet(t *testing.T) {
	for _, tc := range []struct{ qci, existing uint8 }{{1, 9}, {2, 9}, {5, 9}, {0, 1}, {0, 2}, {0, 5}} {
		t.Run(fmt.Sprintf("qci%d-existing%d", tc.qci, tc.existing), func(t *testing.T) {
			srv, mock, ue, wire := ipv6PolicyDedicatedBearerFixture(t, true)
			ue.Lock()
			ue.DedicatedBearers[9].QCI = tc.existing
			ue.DedicatedBearers[9].BearerQoS = []byte{0x44, tc.existing}
			ue.Unlock()
			srv.HandleUpdateBearerRequest("192.0.2.80:2123", &gtpv2.UpdateBearerRequest{TEID: 0x11112222, SeqNum: 0x12345, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, QCI: tc.qci, TFT: []byte{0x05, 0xa4, 0x20, 0x80}}}})
			if len(mock.updateResponses) != 1 || mock.updateResponseAt(0).Cause != gtpv2.CauseServiceNotSupported || mock.updateResponseAt(0).TEID != 0x33334444 {
				t.Fatalf("voice Update Bearer accepted or wrong owner: %+v", mock.updateResponses)
			}
			select {
			case raw := <-wire:
				t.Fatalf("denied voice emitted S1/NAS %x", raw)
			default:
			}
			ue.Lock()
			defer ue.Unlock()
			if len(ue.PendingBearerTransactions) != 0 || ue.DedicatedBearers[9].QCI != tc.existing {
				t.Fatal("denied voice update changed bearer state")
			}
		})
	}
}

func TestIPv6PolicyDedicatedVoiceAllowedOnAssignedIPv4IMS(t *testing.T) {
	for _, qci := range []uint8{1, 2, 5} {
		t.Run(fmt.Sprint(qci), func(t *testing.T) {
			srv, mock, ue, wire := ipv6PolicyDedicatedBearerFixture(t, false)
			srv.HandleUpdateBearerRequest("192.0.2.80:2123", &gtpv2.UpdateBearerRequest{TEID: 0x11112222, SeqNum: 0x12345, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, QCI: qci, BearerQoS: []byte{0x44, qci}, TFT: []byte{0x05, 0xa4, 0x20, 0x80}}}})
			waitForPDU(t, wire, "IPv4 IMS voice Update Bearer NAS")
			if len(mock.updateResponses) != 0 {
				t.Fatal("IPv4 IMS voice rejected before NAS completion")
			}
			ue.Lock()
			pending := len(ue.PendingBearerTransactions)
			ue.Unlock()
			if pending != 1 {
				t.Fatalf("IPv4 IMS voice pending transactions=%d", pending)
			}
			srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9}, srv.log)
			waitForUpdateResponseCount(t, mock, 1)
			if mock.updateResponseAt(0).Cause != gtpv2.CauseRequestAccepted {
				t.Fatal("IPv4 IMS voice failed")
			}
		})
	}
}
