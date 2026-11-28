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

// Record ordinary source RABRs alongside the handover's owned MBRs.
type handoverReleaseCapture struct {
	*replacementOwnedMBRCaptureS11
	ordinary normalReleaseBearerS11
}

func (c *handoverReleaseCapture) SendRABR(mmeID uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	return c.ordinary.SendRABR(mmeID, req)
}

func TestS1HandoverPreservesDeferredPagingInTargetTrackingArea(t *testing.T) {
	f := beginMultipleSessionHandover(t)
	ue := f.ue
	interleaved := &handoverReleaseCapture{replacementOwnedMBRCaptureS11: f.s11}
	f.srv.s11 = interleaved
	t.Cleanup(func() {
		ue.Lock()
		defer ue.Unlock()
		ue.StopAllTimers()
	})
	// Only the target serves TAC 423. The phone is in the source area until Notify.
	source := f.srv.getENB(f.source)
	source.mu.Lock()
	source.AcceptedTAs[0].TAC = 422
	source.mu.Unlock()
	ue.Lock()
	ue.TAI.TAC = 422
	for _, pdn := range ue.PDNs {
		pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
	}
	ue.GUTI = &emm.GUTI{PLMN: ue.TAI.PLMN, MMEGI: 1, MMEC: 1, MTMSI: 100}
	mmeID, sourceID, localTEID, peer := ue.MMEUES1APID, ue.ENBS1APID, ue.LocalS11TEID, ue.SGWAddress
	ue.Unlock()
	f.srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}

	acknowledgeMultipleSessionHandover(f, 5, 6, 7)
	mustReceiveReplacementTest(t, f.sourceWriter.writes, "handover command")
	ids := func(radioID uint32) []pdu.ProtocolIE {
		return []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(radioID)},
		}
	}
	notify := ids(200)
	for _, ie := range x2CompleteRequest(t, mmeID, 200, 8128) {
		if ie.ID == pdu.IETAI || ie.ID == pdu.IECGI {
			notify = append(notify, ie)
		}
	}
	f.srv.handleHandoverNotify(f.target, &pdu.PDU{AssociationEpoch: 12}, notify)
	first := mustReceiveReplacementTest(t, f.s11.mbrCalls, "first gateway path update")
	second := mustReceiveReplacementTest(t, f.s11.mbrCalls, "second gateway path update")
	f.srv.HandleMBRResult(mmeID, first.CorrelationID, x2MBRResponse(first), nil)
	f.srv.handleUEContextReleaseRequest(f.source, &pdu.PDU{AssociationEpoch: 11}, ids(sourceID))
	f.srv.handleUEContextReleaseComplete(f.source, &pdu.PDU{AssociationEpoch: 11}, ids(sourceID))
	if len(interleaved.ordinary.rabrCalls) != 0 || len(f.sourceWriter.writes) != 0 {
		t.Fatal("early source release competed with the unsettled target path")
	}
	f.srv.HandleMBRResult(mmeID, second.CorrelationID, x2MBRResponse(second), nil)
	mustReceiveReplacementTest(t, f.sourceWriter.writes, "source context release")
	m := &releasePendingDDNS11{}
	f.srv.s11 = m
	f.srv.handleUEContextReleaseRequest(f.target, &pdu.PDU{AssociationEpoch: 12}, ids(200))
	if len(m.rabrCalls) != 2 {
		t.Fatalf("target release reached %d gateway sessions, want two", len(m.rabrCalls))
	}
	for i, call := range m.rabrCalls {
		f.srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
			Peer: call.SGWAddress, SeqNum: uint32(i + 1),
			RequestedSGWCTEID: call.SGWC_TEID, RequestedMMES11TEID: call.MMES11TEID,
			ResponseHeaderTEID: call.MMES11TEID, APN: call.APN, DefaultEBI: call.DefaultEBI,
			TransactionID: call.TransactionID, Cause: gtpv2.CauseRequestAccepted,
		}, nil)
	}
	mustReceiveReplacementTest(t, f.targetWriter.writes, "target context release")
	ebi := uint8(5)
	f.srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 71, EBI: &ebi})
	acks, _ := m.snapshot()
	if len(acks) != 1 || acks[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("gateway wake request was not accepted: %+v", acks)
	}
	// The older source release can arrive during the new site's release window.
	f.srv.handleUEContextReleaseComplete(f.source, &pdu.PDU{AssociationEpoch: 11}, ids(sourceID))
	if len(f.targetWriter.writes) != 0 || len(f.sourceWriter.writes) != 0 {
		t.Fatal("old source release prematurely triggered paging")
	}
	f.srv.handleUEContextReleaseComplete(f.target, &pdu.PDU{AssociationEpoch: 12}, ids(200))
	got, err := pdu.Decode(mustReceiveReplacementTest(t, f.targetWriter.writes, "deferred page in target tracking area"))
	if err != nil || got.ProcedureCode != pdu.ProcPaging || len(f.sourceWriter.writes) != 0 {
		t.Fatal("expected a single page in the target tracking area", err)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.DDNPaging == nil || ue.DDNPaging.WakeDeferred || ue.DDNPaging.Status != uecontext.DDNPagingPagingSent || ue.DDNPaging.PagingAttemptCount != 1 {
		t.Fatal("deferred wake did not advance once on the target")
	}
}

func TestS1SourceReleaseBeforeNotifyCancelsRadioAllocation(t *testing.T) {
	for _, phase := range []string{"preparing", "executing"} {
		t.Run(phase, func(t *testing.T) {
			f := beginMultipleSessionHandover(t)
			ue := f.ue
			t.Cleanup(func() {
				ue.Lock()
				defer ue.Unlock()
				ue.StopAllTimers()
			})
			if phase == "executing" {
				acknowledgeMultipleSessionHandover(f, 5, 6, 7)
				mustReceiveReplacementTest(t, f.sourceWriter.writes, "handover command")
			}
			m := &releasePendingDDNS11{}
			f.srv.s11 = m
			ue.Lock()
			id, radioID := ue.MMEUES1APID, ue.ENBS1APID
			for _, pdn := range ue.PDNs {
				pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
			}
			ue.Unlock()
			ids := []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(id)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(radioID)},
			}
			f.srv.handleUEContextReleaseRequest(f.source, &pdu.PDU{AssociationEpoch: 11}, ids)
			raw := mustReceiveReplacementTest(t, f.targetWriter.writes, "cancelled target allocation release")
			msg, err := pdu.Decode(raw)
			if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease || len(m.rabrCalls) != 2 {
				t.Fatal("did not release the target allocation and preserve both source sessions", err)
			}
			ue.Lock()
			defer ue.Unlock()
			if ue.HOState != uecontext.HOStateNone || !ue.S1ReleasePending || ue.S1PathSwitchPending {
				t.Fatal("source release left handover ownership behind")
			}
		})
	}
}
