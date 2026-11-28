// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func localBreakoutServer(t *testing.T, allowed bool, requestTypes ...uint8) (*Server, *capturingCSRS11, *uecontext.Context) {
	t.Helper()
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	srv.log = zap.NewNop()
	const remote = "192.0.2.20:3223"
	configureGatewaySiteTest(t, srv, remote, 60, 7777)
	tac := uint16(423)
	home := plmn.PLMN{MCC: "001", MNC: "02"}
	cfg := config.Config{GatewaySelection: config.GatewaySelectionConfig{
		SGW: config.GatewaySelectionSGWConfig{SGWAddress: "127.0.0.3:2123"},
		PGW: config.GatewaySelectionPGWConfig{PGWAddress: "127.0.0.4:2123", S8PGWAddress: "127.0.0.4:2123"},
		Sites: []config.GatewaySelectionSiteConfig{{Name: "visited-test", MCC: "001", MNC: "03", TAC: &tac,
			GlobalENBID: "00103-1-7777", SGWAddress: "127.0.20.3:2123",
			PGWAddresses:  map[string]string{"ims": "127.0.0.4:2123"},
			LocalBreakout: []config.GatewayLocalBreakoutConfig{{HomePLMN: home, APN: "internet", PGWAddress: "192.0.2.100:2123"}},
		}},
	}}
	srv.gatewaySel = gateway.NewSelector(cfg, zap.NewNop())
	ue := allocateTestUE(srv, remote, 0, false)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.S1AssociationEpoch = 60
	ue.Roaming.ServingPLMN = plmn.PLMN{MCC: "001", MNC: "03"}
	ue.Roaming.HPLMN = home
	ue.Roaming.IsRoaming = true
	ue.Roaming.RoamingAllowed = true
	ue.TAI = &emm.TAI{TAC: tac}
	ue.ECGIECI = 7777
	ue.KNASint, ue.KNASenc = make([]byte, 16), make([]byte, 16)
	ue.KASME = make([]byte, 32)
	if len(requestTypes) != 0 {
		ue.PDNRequest = []byte{0x02, 0x01, esm.MsgPDNConnectivityRequest, (esm.PDNTypeIPv4 << 4) | requestTypes[0]}
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	t.Cleanup(func() { srv.removeUEContext(ue) })
	profile := gatewaySiteSubscriberProfile()
	apn := profile.APNs["internet"]
	apn.VPLMNAddressAllowed = allowed
	profile.APNs["internet"] = apn
	srv.HandleULAResultWithSubscriberProfile(mmeID, "15550001234", profile, nil)
	return srv, mock, ue
}

func TestLocalBreakoutAttachEnforcesHSSPermissionAndRetainsSelection(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "denied", true: "allowed"}[allowed], func(t *testing.T) {
			srv, mock, ue := localBreakoutServer(t, allowed)
			if !allowed {
				if len(mock.csrCalls) != 0 {
					t.Fatal("denied subscription sent Create Session")
				}
				return
			}
			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR count=%d", len(mock.csrCalls))
			}
			req := mock.csrCalls[0]
			if req.PGWIP.String() != "192.0.2.100" || req.SGWAddress != "127.0.20.3:2123" {
				t.Fatalf("wrong anchors: %+v", req)
			}
			ue.Lock()
			retained := ue.SubscriberAPNConfigs["internet"].VPLMNAddressAllowed
			logical := ue.Roaming.LogicalPGWInterface
			ue.Unlock()
			if !retained || logical != uecontext.LogicalPGWInterfaceS5 {
				t.Fatal("subscription/selection lost before response")
			}
			resp := &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, EBI: 5,
				SGWC_TEID: 0x6101, SGWC_IP: net.ParseIP("127.0.20.3").To4(), SGWU_TEID: 0x6102,
				SGWU_IP: net.ParseIP("192.0.2.101").To4(), PGWC_IP: net.ParseIP("192.0.2.100").To4(),
				UEIPv4: net.ParseIP("198.51.100.164").To4(), PDNType: gtpv2.PDNTypeIPv4}
			decorateCreateSessionResponseForTest(&req, 1, resp)
			srv.HandleCSRResult(ue.MMEUES1APID, req.CorrelationID, resp, nil)
			ue.Lock()
			defer ue.Unlock()
			pdn := ue.PDNs["internet"]
			if pdn == nil || pdn.LogicalPGWInterface != uecontext.LogicalPGWInterfaceS5 || pdn.PGWSelectionSource != gateway.SourceLocalBreakout {
				t.Fatalf("local breakout metadata lost on response: %+v", pdn)
			}
		})
	}
}

func TestLocalBreakoutAdditionalPDNUsesRetainedPermissionAndExistingSGW(t *testing.T) {
	srv, mock, ue := localBreakoutServer(t, true)
	first := mock.csrCalls[0]
	srv.pendingCreateSessions.Delete(first.CorrelationID)
	ue.Lock()
	ue.PendingPDN = nil
	ue.SGWC_TEID = 0x6201
	ue.LocalS11TEID = first.LocalS11TEID
	ue.DefaultEBI = 6
	ue.EMMState = emm.StateRegistered
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": {APN: "ims", DefaultEBI: 6, LocalS11TEID: first.LocalS11TEID, SGWC_TEID: 0x6201, SGWAddress: first.SGWAddress, State: "active"}}
	ue.Unlock()
	if err := srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 3, PDNType: esm.PDNTypeIPv4, RequestType: 1}, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if len(mock.csrCalls) != 2 {
		t.Fatalf("additional CSR count=%d", len(mock.csrCalls))
	}
	got := mock.csrCalls[1]
	if got.SGWAddress != first.SGWAddress || got.LocalS11TEID != first.LocalS11TEID || got.PGWIP.String() != "192.0.2.100" {
		t.Fatalf("wrong shared anchor: %+v", got)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingPDN == nil || ue.PendingPDN.LogicalPGWInterface != uecontext.LogicalPGWInterfaceS5 || ue.PendingPDN.PGWSelectionSource != gateway.SourceLocalBreakout {
		t.Fatal("additional PDN lost local selection")
	}
}

func TestLocalBreakoutRepeatedDeniedAdditionalPDNsDoNotLeakReservations(t *testing.T) {
	srv, mock, ue := localBreakoutServer(t, true)
	first := mock.csrCalls[0]
	srv.pendingCreateSessions.Delete(first.CorrelationID)
	ue.Lock()
	ue.PendingPDN = nil
	ue.SGWC_TEID = 0x6301
	ue.DefaultEBI = 6
	ue.EMMState = emm.StateRegistered
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": {APN: "ims", DefaultEBI: 6, LocalS11TEID: first.LocalS11TEID, SGWC_TEID: 0x6301, SGWAddress: first.SGWAddress, State: "active"}}
	policy := ue.SubscriberAPNConfigs["internet"]
	policy.VPLMNAddressAllowed = false
	ue.SubscriberAPNConfigs["internet"] = policy
	ue.Unlock()
	for pti := uint8(2); pti < 32; pti++ {
		_ = srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: pti, PDNType: esm.PDNTypeIPv4, RequestType: esm.RequestTypeInitial}, zap.NewNop())
		ue.Lock()
		leaked := len(ue.EBIReservations)
		pending := ue.PendingPDN
		ue.Unlock()
		if leaked != 0 || pending != nil || len(mock.csrCalls) != 1 {
			t.Fatalf("denial leaked ownership: reservations=%d pending=%+v CSRs=%d", leaked, pending, len(mock.csrCalls))
		}
	}
	ue.Lock()
	policy.VPLMNAddressAllowed = true
	ue.SubscriberAPNConfigs["internet"] = policy
	ue.Unlock()
	if err := srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 32, PDNType: esm.PDNTypeIPv4, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if len(mock.csrCalls) != 2 {
		t.Fatal("allowed PDN blocked after repeated denials")
	}
}

func TestLocalBreakoutESMInformationPreservesHandoverRestriction(t *testing.T) {
	srv, mock, ue := localBreakoutServer(t, true)
	first := mock.csrCalls[0]
	srv.pendingCreateSessions.Delete(first.CorrelationID)
	ue.Lock()
	ue.PendingPDN = nil
	ue.SGWC_TEID = 0x6401
	ue.EMMState = emm.StateRegistered
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": {APN: "ims", DefaultEBI: 6, LocalS11TEID: first.LocalS11TEID, SGWC_TEID: 0x6401, SGWAddress: first.SGWAddress, State: "active"}}
	ue.Unlock()
	_ = srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 4, PDNType: esm.PDNTypeIPv4, RequestType: esm.RequestTypeHandover, ESMInformationRequired: true}, zap.NewNop())
	ue.Lock()
	if ue.PendingPDN == nil || ue.PendingPDN.ConnectivityRequestType != esm.RequestTypeHandover {
		ue.Unlock()
		t.Fatal("handover type lost during information transfer")
	}
	ue.Unlock()
	_ = srv.handleESMInformationResponse(ue, &esm.ESMInformationResponse{APN: "internet", ProcedureTransactionID: 4}, zap.NewNop())
	ue.Lock()
	defer ue.Unlock()
	if len(mock.csrCalls) != 1 || len(ue.EBIReservations) != 0 || ue.PendingPDN != nil {
		t.Fatal("information transfer bypassed handover restriction")
	}
}

func TestLocalBreakoutInitialHandoverDoesNotSelectNewAnchor(t *testing.T) {
	_, mock, _ := localBreakoutServer(t, true, esm.RequestTypeHandover)
	if len(mock.csrCalls) != 0 {
		t.Fatal("initial handover selected a new local anchor")
	}
}
