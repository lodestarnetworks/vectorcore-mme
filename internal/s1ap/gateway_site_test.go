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
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func configureGatewaySiteTest(t *testing.T, srv *Server, remote string, epoch uint64, enbID uint32) {
	t.Helper()
	tac := uint16(423)
	cfg := config.Config{GatewaySelection: config.GatewaySelectionConfig{
		SGW:   config.GatewaySelectionSGWConfig{SGWAddress: "127.0.0.3:2123"},
		PGW:   config.GatewaySelectionPGWConfig{PGWAddress: "127.0.0.4:2123", S8PGWAddress: "127.0.0.4:2123"},
		Sites: []config.GatewaySelectionSiteConfig{{Name: "example-site", MCC: "001", MNC: "03", TAC: &tac, GlobalENBID: "00103-1-7777", SGWAddress: "127.0.20.3:2123", PGWAddresses: map[string]string{"internet": "127.0.20.4:2123", "ims": "127.0.0.4:2123"}}},
	}}
	srv.gatewaySel = gateway.NewSelector(cfg, zap.NewNop())
	srv.nfCfg = config.NFConfig{MCC: "001", MNC: "03"}
	srv.s11LocalIP = net.ParseIP("127.0.0.2").To4()
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 16), &epochTestWriter{}) {
		t.Fatal("association install failed")
	}
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: epoch, SetupComplete: true, GlobalENBID: ies.GlobalENBID{MCC: "001", MNC: "03", ENB: ies.ENBID{Type: ies.ENBIDTypeHome, Value: enbID}}})
}

func gatewaySiteSubscriberProfile() *gateway.SubscriberProfile {
	return &gateway.SubscriberProfile{DefaultContextID: 1, UEAMBRDown: 100000, UEAMBRUp: 50000, APNs: map[string]gateway.APNConfiguration{
		"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4, QCI: 9, ARPPriority: 8, APNAMBRDown: 100000, APNAMBRUp: 50000},
		"ims":      {ContextIdentifier: 2, ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1, APNAMBRDown: 10000, APNAMBRUp: 10000},
	}}
}

func gatewaySiteAttach(t *testing.T, srv *Server, mock *capturingCSRS11, remote string, epoch uint64) *uecontext.Context {
	t.Helper()
	ue := allocateTestUE(srv, remote, 0, false)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.S1AssociationEpoch = epoch
	ue.Roaming.ServingPLMN = plmn.PLMN{MCC: "001", MNC: "03"}
	ue.Roaming.HPLMN = plmn.PLMN{MCC: "001", MNC: "02"}
	ue.Roaming.IsRoaming = true
	ue.Roaming.RoamingAllowed = true
	ue.TAI = &emm.TAI{TAC: 423}
	ue.ECGIECI = 7777 // HeNB ECI is not a macro ID shifted by 8.
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	before := len(mock.csrCalls)
	srv.HandleULAResultWithSubscriberProfile(mmeID, "15550001234", gatewaySiteSubscriberProfile(), nil)
	if len(mock.csrCalls) != before+1 {
		t.Fatalf("Attach sent %d CSRs, want one", len(mock.csrCalls)-before)
	}
	return ue
}

func TestGatewaySiteAttachAndIMSCSRShareHomeSGW(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		enbID                 uint32
		wantSGW, wantInternet string
	}{
		{"home HeNB", 7777, "127.0.20.3:2123", "127.0.20.4"},
		{"other eNB same TAC", 7778, "127.0.0.3:2123", "127.0.0.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTestServer(mock)
			const remote = "192.0.2.10:3223"
			const epoch = uint64(20)
			configureGatewaySiteTest(t, srv, remote, epoch, tc.enbID)
			ue := gatewaySiteAttach(t, srv, mock, remote, epoch)
			first := mock.csrCalls[0]
			srv.pendingCreateSessions.Delete(first.CorrelationID) // Initial CSR callback has completed in the modeled active session.
			if first.SGWAddress != tc.wantSGW || first.PGWIP.String() != tc.wantInternet {
				t.Fatalf("Attach SGW=%s PGW=%s", first.SGWAddress, first.PGWIP)
			}
			// Model the successful initial CSR/default-bearer activation. The IMS PDN
			// must preserve the exact established shared S11 peer and TEIDs.
			ue.Lock()
			ue.PendingPDN = nil
			ue.SGWC_TEID = 0x2001
			ue.LocalS11TEID = first.LocalS11TEID
			ue.DefaultEBI = 5
			ue.EMMState = emm.StateRegistered
			ue.PDNs = map[string]*uecontext.PDNContext{"internet": {APN: "internet", DefaultEBI: 5, LocalS11TEID: first.LocalS11TEID, SGWC_TEID: 0x2001, SGWAddress: first.SGWAddress, State: "active"}}
			ue.Unlock()
			if err := srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "ims", ProcedureTransactionID: 2, PDNType: esm.PDNTypeIPv4, RequestType: 1}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if len(mock.csrCalls) != 2 {
				t.Fatalf("IMS CSR count=%d", len(mock.csrCalls))
			}
			ims := mock.csrCalls[1]
			if ims.SGWAddress != tc.wantSGW || ims.PGWIP.String() != "127.0.0.4" || ims.LocalS11TEID != first.LocalS11TEID || ims.SGWC_TEID != 0x2001 || ims.BearerQCI != 5 {
				t.Fatalf("IMS changed selected anchors/sharedS11/QCI: %+v", ims)
			}
		})
	}
}

func TestGatewaySiteIdentityIsScopedToAdmittedAssociation(t *testing.T) {
	srv := newTestServer(&capturingCSRS11{})
	const remote = "192.0.2.11:3223"
	configureGatewaySiteTest(t, srv, remote, 30, 7777)
	if got := srv.gatewayGlobalENBID(remote, 30); got != "00103-1-7777" {
		t.Fatalf("admitted ID=%q", got)
	}
	if got := srv.gatewayGlobalENBID(remote, 0); got != "" {
		t.Fatalf("identity accepted without epoch: %q", got)
	}
	if !srv.installAssociationTransport(remote, 31, make(chan []byte, 16), &epochTestWriter{}) {
		t.Fatal("reconnect failed")
	}
	if got := srv.gatewayGlobalENBID(remote, 30); got != "" {
		t.Fatalf("old association retained site authority: %q", got)
	}
	if got := srv.gatewayGlobalENBID(remote, 31); got != "" {
		t.Fatalf("new association inherited old S1 Setup: %q", got)
	}
	enb := srv.getENB(remote)
	enb.mu.Lock()
	enb.AssociationEpoch = 31
	enb.SetupComplete = true
	enb.mu.Unlock()
	if got := srv.gatewayGlobalENBID(remote, 31); got != "00103-1-7777" {
		t.Fatalf("re-admitted identity=%q", got)
	}
	srv.markAssociationTerminal(remote, 31)
	if got := srv.gatewayGlobalENBID(remote, 31); got != "" {
		t.Fatalf("terminal association selected home gateway: %q", got)
	}
}

func TestGatewaySitePDNAfterMobilityKeepsEstablishedLondonAnchor(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	const remote = "192.0.2.12:3223"
	const epoch = uint64(40)
	configureGatewaySiteTest(t, srv, remote, epoch, 7778)
	ue := gatewaySiteAttach(t, srv, mock, remote, epoch)
	first := mock.csrCalls[0]
	srv.pendingCreateSessions.Delete(first.CorrelationID) // Initial CSR callback has completed in the modeled active session.
	if first.SGWAddress != "127.0.0.3:2123" {
		t.Fatal("initial nonhome SGW changed")
	}
	enb := srv.getENB(remote)
	enb.mu.Lock()
	enb.GlobalENBID.ENB.Value = 7777
	enb.mu.Unlock()
	ue.Lock()
	ue.PendingPDN = nil
	ue.SGWC_TEID = 0x4001
	ue.LocalS11TEID = first.LocalS11TEID
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": {APN: "ims", DefaultEBI: 6, LocalS11TEID: first.LocalS11TEID, SGWC_TEID: 0x4001, SGWAddress: first.SGWAddress, State: "active"}}
	ue.DefaultEBI = 6
	ue.Unlock()
	if err := srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 3, PDNType: esm.PDNTypeIPv4, RequestType: 1}, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if len(mock.csrCalls) != 2 {
		t.Fatalf("CSR count=%d", len(mock.csrCalls))
	}
	got := mock.csrCalls[1]
	if got.SGWAddress != "127.0.0.3:2123" || got.PGWIP.String() != "127.0.0.4" {
		t.Fatalf("subsequent PDN silently changed anchor: %+v", got)
	}
}
