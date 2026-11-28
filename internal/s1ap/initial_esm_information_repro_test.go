// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
	"net"
	"testing"
)

func reproInitialInformationHarness(t *testing.T, flag bool) *ipv6IntegrationHarness {
	t.Helper()
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	capture := &ipv6IntegrationS11{}
	srv.s11 = capture
	srv.s11LocalIP = net.ParseIP("192.0.2.3").To4()
	srv.pgwIP = net.ParseIP("192.0.2.4").To4()
	const remote = "192.0.2.80:36412"
	out := setupSendCapture(srv, remote)
	ue := allocateTestUE(srv, remote, 0, false)
	ue.IMSI = "001010000000001"
	markConnectedS1BindingForTest(ue)
	ue.ENBS1APID = 80
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.AttachType = emm.AttachTypeEPSOnly
	ue.PDNRequestPTI = 7
	ue.PDNRequest = []byte{0x02, 7, esm.MsgPDNConnectivityRequest, 0x11}
	if flag {
		ue.PDNRequest = append(ue.PDNRequest, 0xd1)
	}
	ue.PCO = []byte{0x80, 0x00, 0x0d, 0x00}
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 1}
	ue.KASME, ue.KNASint, ue.KNASenc = make([]byte, 32), make([]byte, 16), make([]byte, 16)
	ue.IntAlg, ue.EncAlg = security.AlgIDEIA2, security.AlgIDEEA0
	t.Cleanup(func() { ue.Lock(); ue.StopAllTimers(); ue.Unlock() })
	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1, UEAMBRDown: 100000000, UEAMBRUp: 100000000,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4, PDNTypePolicy: 0, QCI: 9, ARPPriority: 8, APNAMBRDown: 50000000, APNAMBRUp: 50000000},
			"ims":      {ContextIdentifier: 2, ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, PDNTypePolicy: 0, QCI: 5, ARPPriority: 8, APNAMBRDown: 50000000, APNAMBRUp: 50000000},
		},
	}
	srv.HandleULAResultWithSubscriberProfile(ue.MMEUES1APID, "15555550101", profile, nil)
	return &ipv6IntegrationHarness{srv: srv, ue: ue, s11: capture, out: out}
}

func TestInitialESMInformationOriginalBehaviorRegression(t *testing.T) {
	h := reproInitialInformationHarness(t, true)
	if len(h.s11.csrCalls) != 0 {
		t.Fatalf("initial CSR sent before requested protected ESM information exchange: got %d CSR", len(h.s11.csrCalls))
	}
}
