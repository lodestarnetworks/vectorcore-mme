// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestPreservedRABRRetiresOnlyAfterMatchingReleaseComplete(t *testing.T) {
	for _, outcome := range []string{"accepted", "peer failure", "timeout", "local send failure"} {
		t.Run(outcome, func(t *testing.T) {
			mock := &releaseAccessMockS11{}
			if outcome == "local send failure" {
				mock.rabrErr = fmt.Errorf("synthetic local validation failure")
			}
			srv := newTestServer(mock)
			const addr = "192.0.2.20:36412"
			ch := setupSendCapture(srv, addr)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.ENBGlobalID = addr
			ue.ENBS1APID = 2
			ue.S1BindingGeneration = 7
			ue.EMMState = emm.StateRegistered
			ue.ECMState = emm.ECMConnected
			ue.SGWAddress = "192.0.2.30:2123"
			ue.SGWC_TEID = 0x1234
			ue.DefaultEBI = 5
			id := ue.MMEUES1APID
			ue.Unlock()
			ids := []pdu.ProtocolIE{{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(id)}, {ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(2)}}
			srv.handleUEContextReleaseRequest(addr, nil, ids)
			if len(mock.rabrCalls) != 1 {
				t.Fatalf("RABR calls=%d", len(mock.rabrCalls))
			}
			req := mock.rabrCalls[0]
			result := &gtpv2.ReleaseAccessBearersResult{Peer: req.SGWAddress, RequestedSGWCTEID: req.SGWC_TEID, TransactionID: req.TransactionID, Cause: gtpv2.CauseRequestAccepted}
			switch outcome {
			case "accepted":
				srv.HandleRABRResult(id, result, nil)
			case "peer failure":
				result.Cause = gtpv2.CauseContextNotFound
				srv.HandleRABRResult(id, result, nil)
			case "timeout":
				srv.handleS1ReleaseRABRTimeout(id, req.TransactionID)
			}
			readCapturedPDU(t, ch)
			ue.Lock()
			tx := ue.S1ReleaseRABR
			pending := ue.S1ReleasePending
			ue.Unlock()
			if tx == nil || !tx.CommandSent || !pending {
				t.Fatal("owner retired before exact S1 Release Complete")
			}
			srv.handleUEContextReleaseComplete(addr, nil, ids)
			ue.Lock()
			retained := ue.S1ReleaseRABR
			pending = ue.S1ReleasePending
			idle := ue.ECMState == emm.ECMIdle
			ue.Unlock()
			if retained != nil || pending || !idle {
				t.Fatalf("completed owner remains: tx=%v pending=%v idle=%v", retained != nil, pending, idle)
			}
			if ue.HasTimer(s1ReleaseRABRTimerName) {
				t.Fatal("completed owner retains timer")
			}
			if got := ue.S1RuntimeInvariantSnapshot().S1ReleaseRABROperations; got != 0 {
				t.Fatalf("runtime retains %d completed operations", got)
			}
			// Already runnable callbacks are harmless after retirement.
			srv.HandleRABRResult(id, result, nil)
			srv.handleS1ReleaseRABRTimeout(id, req.TransactionID)
			select {
			case got := <-ch:
				t.Fatalf("late callback emitted PDU %x", got)
			default:
			}
		})
	}
}

func TestPreservedRABRDelayedCallbacksCannotSettleNewRelease(t *testing.T) {
	mock := &releaseAccessMockS11{}
	srv := newTestServer(mock)
	const addr = "192.0.2.20:36412"
	ch := setupSendCapture(srv, addr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 2
	ue.S1BindingGeneration = 7
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.SGWAddress = "192.0.2.30:2123"
	ue.SGWC_TEID = 0x1234
	ue.DefaultEBI = 5
	id := ue.MMEUES1APID
	ue.Unlock()
	ids := []pdu.ProtocolIE{{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(id)}, {ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(2)}}
	srv.handleUEContextReleaseRequest(addr, nil, ids)
	old := mock.rabrCalls[0]
	result := &gtpv2.ReleaseAccessBearersResult{Peer: old.SGWAddress, RequestedSGWCTEID: old.SGWC_TEID, TransactionID: old.TransactionID, Cause: gtpv2.CauseRequestAccepted}
	srv.HandleRABRResult(id, result, nil)
	readCapturedPDU(t, ch)
	srv.handleUEContextReleaseComplete(addr, nil, ids)
	// Establish a newer logical binding with the same SGW peer and TEID.
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 2
	ue.S1BindingGeneration++
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ECMState = emm.ECMConnected
	ue.Unlock()
	srv.handleUEContextReleaseRequest(addr, nil, ids)
	current := mock.rabrCalls[1]
	if current.TransactionID == old.TransactionID {
		t.Fatal("release cycle reused transaction ID")
	}
	srv.HandleRABRResult(id, result, nil)
	srv.handleS1ReleaseRABRTimeout(id, old.TransactionID)
	ue.Lock()
	tx := ue.S1ReleaseRABR
	terminal := tx == nil || tx.CommandSent
	var session uecontext.RABRSessionResult
	if tx != nil {
		if tracked := tx.Sessions[rabrSessionKey(current.SGWAddress, current.SGWC_TEID)]; tracked != nil {
			session = tracked.Result
		}
	}
	ue.Unlock()
	if terminal || session != uecontext.RABRSessionPending {
		t.Fatalf("old callback settled current transaction: terminal=%v state=%v", terminal, session)
	}
	select {
	case got := <-ch:
		t.Fatalf("old callback emitted PDU %x", got)
	default:
	}
	result.TransactionID = current.TransactionID
	srv.HandleRABRResult(id, result, nil)
	readCapturedPDU(t, ch)
	srv.handleUEContextReleaseComplete(addr, nil, ids)
}
