// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type inactiveTAUDeferredDDNS11 struct {
	*replacementOwnedS11
	postAcceptRABR chan replacementOwnedRABRCall
}

func (m *inactiveTAUDeferredDDNS11) SendRABR(mmeID uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	seq := m.nextSequence()
	m.postAcceptRABR <- replacementOwnedRABRCall{mmeUEID: mmeID, seq: seq, req: *req}
	return seq, nil
}

func TestInactiveTAUCollisionDeferredDDNPagesAfterPostAcceptRelease(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t, 71)
	s11 := &inactiveTAUDeferredDDNS11{replacementOwnedS11: f.s11, postAcceptRABR: make(chan replacementOwnedRABRCall, 4)}
	f.srv.s11 = s11
	f.srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}
	f.ue.Lock()
	plmn, _ := ies.EncodePLMN("001", "01")
	f.ue.TAI = &emm.TAI{TAC: 77}
	copy(f.ue.TAI.PLMN[:], plmn)
	f.ue.ReachabilityState = "reachable"
	f.ue.Unlock()
	t.Cleanup(func() { f.ue.Lock(); f.ue.StopAllTimers(); f.ue.Unlock() })
	pages := registerENBWithTAC(f.srv, "192.0.2.249:36412", 77)
	ebi := uint8(5)
	f.srv.HandleDownlinkDataNotification(f.rabr.req.SGWAddress, &gtpv2.DownlinkDataNotification{
		TEID: f.rabr.req.MMES11TEID, SeqNum: 701, EBI: &ebi,
	})
	f.ue.Lock()
	wake := f.ue.DDNPaging
	if wake == nil || !wake.AckAccepted || !wake.WakeDeferred || wake.Status != uecontext.DDNPagingPending || wake.BindingGeneration != 60 {
		f.ue.Unlock()
		t.Fatalf("collision did not retain accepted deferred DDN: %+v", wake)
	}
	wakeID, wakeGeneration := wake.ID, wake.Generation
	f.ue.Unlock()
	f.acceptRABR(t)
	f.completeOld()
	accept := mustReceiveReplacementTest(t, f.writes, "continued inactive TAU Accept")
	if _, _, msg := decodeAssociatedS1APIDsForReplacementTest(t, accept); msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("TAU continuation got procedure=%d, want DownlinkNAS", msg.ProcedureCode)
	}
	postAcceptRABR := mustReceiveReplacementTest(t, s11.postAcceptRABR, "post-Accept signalling-release RABR")
	f.ue.Lock()
	if f.ue.DDNPaging != wake || wake.ID != wakeID || wake.Generation != wakeGeneration ||
		wake.BindingGeneration != f.ue.S1BindingGeneration || wake.BindingGeneration != 61 ||
		!wake.WakeDeferred || !wake.AckAccepted || wake.Status != uecontext.DDNPagingPending {
		f.ue.Unlock()
		t.Fatalf("inactive TAU did not transfer exact deferred wake to signalling generation: %+v", wake)
	}
	f.ue.Unlock()
	select {
	case raw := <-pages:
		t.Fatalf("deferred DDN paged before inactive TAU signalling release: %x", raw)
	default:
	}
	f.s11.completeRABR(postAcceptRABR, gtpv2.CauseRequestAccepted, postAcceptRABR.req.MMES11TEID, nil)
	requireBBMRelease(t, f.writes, f.oldMMEID, 28, "post-Accept signalling Release Command")
	select {
	case raw := <-pages:
		t.Fatalf("deferred DDN paged before exact post-Accept Release Complete: %x", raw)
	default:
	}
	f.srv.ddnBeforePagingDispatch = func(ue *uecontext.Context, txID string) {
		ue.Lock()
		defer ue.Unlock()
		if txID != wakeID || ue.S1AssociationOperations != 1 || ue.S1DDNDispatchOperations != 1 {
			t.Errorf("paging crossed ReleaseComplete operation: wake=%s assoc_ops=%d ddn_ops=%d", txID, ue.S1AssociationOperations, ue.S1DDNDispatchOperations)
		}
	}
	complete := func() {
		f.srv.handleUEContextReleaseComplete(f.remote, &pdu.PDU{AssociationEpoch: f.epoch}, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.oldMMEID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(28)},
		})
	}
	complete()
	page, err := pdu.Decode(mustReceiveReplacementTest(t, pages, "deferred DDN page after post-Accept release"))
	if err != nil || page.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("post-release DDN PDU=%+v error=%v, want Paging", page, err)
	}
	f.ue.Lock()
	if f.ue.DDNPaging != wake || wake.ID != wakeID || wake.Generation != wakeGeneration ||
		wake.WakeDeferred || wake.Status != uecontext.DDNPagingPagingSent || wake.PagingAttemptCount != 1 ||
		!wake.RetryTimerActive || !wake.TimeoutTimerActive {
		t.Errorf("post-release paging lost exact bounded wake: %+v", wake)
	}
	f.ue.Unlock()
	complete()
	select {
	case raw := <-pages:
		t.Fatalf("duplicate Release Complete emitted a duplicate page: %x", raw)
	default:
	}
	f.s11.mu.Lock()
	defer f.s11.mu.Unlock()
	if len(f.s11.ackCalls) != 1 || f.s11.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("deferred wake acknowledgement changed during continuation: %+v", f.s11.ackCalls)
	}
}
