// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// Exercise the destination-side commit point independently of the S10
// service gate. No acknowledgment may reach the UE or the previous MME while
// the gateway still owns the session on the old address.
func TestIdleTransferWaitsForExactGatewayReceipt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   uint8
		accept  bool
		stale   bool
		timeout bool
	}{
		{"accepted", gtpv2.CauseRequestAccepted, true, false, false},
		{"rejected", gtpv2.CauseContextNotFound, false, false, false},
		{"replaced radio binding", gtpv2.CauseRequestAccepted, false, true, false},
		{"no gateway receipt", 0, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, gateway := newMockS10(), newCapturingS11()
			srv := newS10TAUServer(peer, NoopS6aClient{}, gateway)
			const radio = "127.0.0.3:36412"
			ue := addTempUE(srv, radio, 4)
			radioMessages := setupSendCapture(srv, radio)
			ue.IMSI = "001010000000005"
			ue.EMMState = emm.StateTrackingAreaUpdating
			ue.SetECMState(emm.ECMConnected)
			ue.S1BindingState = uecontext.S1BindingActive
			ue.DefaultEBI = 5
			ue.KNASint = make([]byte, 16)
			ue.KNASenc = make([]byte, 16)
			ue.IntAlg = 2
			ue.EncAlg = 2
			ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 1}
			ue.SGWAddress = "127.0.0.9:2123"
			ue.SGWC_TEID = 100
			ue.ENBU_TEID = 44
			ue.ENBU_IP = net.ParseIP("192.0.2.89").To4()
			ue.S10OldMMEAddr = "127.0.0.7:2124"
			ue.S10OldMMETEID = 77
			ue.GUTI = srv.gutiAlloc.Allocate()
			srv.ueManager.Register(ue)
			t.Cleanup(func() { ue.Lock(); ue.StopAllTimers(); ue.Unlock() })
			srv.finishInterMMETAU(ue, srv.log, ue.S10OldMMEAddr, ue.S10OldMMETEID)
			var req *gtpv2.ModifyBearerRequest
			select {
			case req = <-gateway.mbrCalls:
			default:
				t.Fatal("missing idle gateway move")
			}
			if !req.IdleMMERelocation || req.ENBU_TEID != 0 || len(req.Bearers) != 0 || req.ExpectedMMES11TEID == 0 {
				t.Fatal("radio tunnel leaked into an idle ownership update")
			}
			noAccept := func() {
				t.Helper()
				if len(peer.ackCh) != 0 || len(radioMessages) != 0 || ue.LocalS11TEID != 0 {
					t.Fatal("transfer completed without an exact accepted gateway receipt")
				}
			}
			noAccept()
			exact := gtpv2.ModifyBearerResponse{Cause: tc.cause, Peer: req.SGWAddress, SeqNum: 3, RequestedSGWCTEID: req.SGWC_TEID, ExpectedMMES11TEID: req.MMEC_TEID, ResponseHeaderTEID: req.MMEC_TEID}
			other := exact
			other.Peer = "127.0.0.10:2123"
			srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, &other, nil)
			noAccept()
			if tc.stale {
				ue.Lock()
				ue.S1BindingGeneration++
				ue.Unlock()
			}
			if tc.timeout {
				srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, nil, errors.New("no response"))
			} else {
				srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, &exact, nil)
			}
			if !tc.accept {
				noAccept()
				return
			}
			if ue.LocalS11TEID != req.MMEC_TEID || len(radioMessages) != 1 {
				t.Fatal("exact receipt did not commit the new ownership and UE response")
			}
			select {
			case ack := <-peer.ackCh:
				if ack.peerTEID != 77 || ack.cause != gtpv2.CauseRequestAccepted {
					t.Fatal("incorrect old-MME acknowledgement")
				}
			default:
				t.Fatal("no old-MME acknowledgement")
			}
			srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, &exact, nil)
			if len(radioMessages) != 1 || len(peer.ackCh) != 0 {
				t.Fatal("duplicate gateway receipt repeated the transfer")
			}
		})
	}
}
