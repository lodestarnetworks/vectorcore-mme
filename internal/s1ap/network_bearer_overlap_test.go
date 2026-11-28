// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
)

func TestDeleteBearerRetransmissionCollapsesAndDifferentSequenceOverlapIsDenied(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.150:2123"
		localTEID = 0x15000001
		sgwTEID   = 0x15000002
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.145:36412", localTEID, sgwTEID, 150)
	first := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x70101, EBIs: []uint8{9}}

	srv.HandleDeleteBearerRequest(peer, first)
	waitForPDU(t, wire, "first Delete Bearer NAS")
	ue.Lock()
	countAfterFirst := uint32(ue.DLNASCount)
	ue.Unlock()

	// An exact pending retransmission shares the first owner. It neither emits
	// another NAS copy nor consumes another COUNT.
	srv.HandleDeleteBearerRequest(peer, first)
	assertNoCapturedPDU(t, wire)
	if got := mock.deleteResponseCount(); got != 0 {
		t.Fatalf("pending retransmission produced an early response: %d", got)
	}
	ue.Lock()
	if got := uint32(ue.DLNASCount); got != countAfterFirst {
		ue.Unlock()
		t.Fatalf("pending retransmission consumed NAS COUNT: got %d want %d", got, countAfterFirst)
	}
	ue.Unlock()

	// A different S11 sequence is a distinct procedure but cannot be admitted
	// for EBI 9 while the PTI-zero first procedure owns its NAS response.
	second := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x70102, EBIs: []uint8{9}}
	srv.HandleDeleteBearerRequest(peer, second)
	waitForDeleteResponseCount(t, mock, 1)
	denied := mock.deleteResponseAt(0)
	if denied.Seq != second.SeqNum || denied.TEID != sgwTEID || denied.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("overlapping DBRsp got seq=%#x TEID=%#x cause=%d", denied.Seq, denied.TEID, denied.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	if got := len(ue.PendingBearerTransactions); got != 1 {
		ue.Unlock()
		t.Fatalf("overlap changed pending transaction count: %d", got)
	}
	if got := uint32(ue.DLNASCount); got != countAfterFirst {
		ue.Unlock()
		t.Fatalf("overlap consumed NAS COUNT: got %d want %d", got, countAfterFirst)
	}
	ue.Unlock()

	firstKey := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, localTEID, first.SeqNum)
	srv.failDeleteBearerTransaction(ue, firstKey, gtpv2.CauseRequestDenied)
	waitForDeleteResponseCount(t, mock, 2)
	firstFinal := mock.deleteResponseAt(1)
	if firstFinal.Seq != first.SeqNum || firstFinal.TEID != sgwTEID || firstFinal.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("owned DBRsp got seq=%#x TEID=%#x cause=%d", firstFinal.Seq, firstFinal.TEID, firstFinal.Cause)
	}

	// Once the first owner clears, a retransmission of the rejected second
	// request must replay its immutable rejection rather than send fresh NAS.
	srv.HandleDeleteBearerRequest(peer, second)
	waitForDeleteResponseCount(t, mock, 3)
	replay := mock.deleteResponseAt(2)
	if replay.Seq != second.SeqNum || replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("replayed overlap DBRsp got seq=%#x TEID=%#x cause=%d", replay.Seq, replay.TEID, replay.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	if got := uint32(ue.DLNASCount); got != countAfterFirst {
		ue.Unlock()
		t.Fatalf("replayed overlap consumed NAS COUNT: got %d want %d", got, countAfterFirst)
	}
	ue.Unlock()
}

func TestUpdateBearerDifferentSequenceOverlapReplaysDenialAfterOwnerClears(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.153:2123"
		localTEID = 0x15300001
		sgwTEID   = 0x15300002
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.148:36412", localTEID, sgwTEID, 153)
	first := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x70401,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x61}}},
	}
	second := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x70402,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x62}}},
	}
	srv.HandleUpdateBearerRequest(peer, first)
	waitForPDU(t, wire, "first Update Bearer NAS")
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()

	srv.HandleUpdateBearerRequest(peer, second)
	waitForUpdateResponseCount(t, mock, 1)
	denied := mock.updateResponseAt(0)
	if denied.Seq != second.SeqNum || denied.TEID != sgwTEID || denied.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("overlapping UBRsp got %+v", denied)
	}
	assertNoCapturedPDU(t, wire)

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 2)
	srv.HandleUpdateBearerRequest(peer, second)
	waitForUpdateResponseCount(t, mock, 3)
	replay := mock.updateResponseAt(2)
	if replay.Seq != second.SeqNum || replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("replayed overlap UBRsp got %+v", replay)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	if got := uint32(ue.DLNASCount); got != count {
		ue.Unlock()
		t.Fatalf("replayed overlap consumed NAS COUNT: got %d want %d", got, count)
	}
	ue.Unlock()
}

func TestNetworkBearerCrossKindOverlapIsDeniedWithoutSecondNAS(t *testing.T) {
	t.Run("update owns EBI before delete", func(t *testing.T) {
		mock := &bearerResponderMock{}
		srv := newTestServer(mock)
		const (
			peer      = "192.0.2.151:2123"
			localTEID = 0x15100001
			sgwTEID   = 0x15100002
		)
		ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.146:36412", localTEID, sgwTEID, 151)
		update := &gtpv2.UpdateBearerRequest{
			TEID: localTEID, SeqNum: 0x70201,
			Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x51}}},
		}
		srv.HandleUpdateBearerRequest(peer, update)
		waitForPDU(t, wire, "Update Bearer NAS")
		ue.Lock()
		count := uint32(ue.DLNASCount)
		ue.Unlock()

		deleteReq := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x70202, EBIs: []uint8{9}}
		srv.HandleDeleteBearerRequest(peer, deleteReq)
		waitForDeleteResponseCount(t, mock, 1)
		resp := mock.deleteResponseAt(0)
		if resp.Seq != deleteReq.SeqNum || resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseRequestDenied {
			t.Fatalf("overlapping DBRsp got %+v", resp)
		}
		assertNoCapturedPDU(t, wire)
		ue.Lock()
		if got := uint32(ue.DLNASCount); got != count {
			ue.Unlock()
			t.Fatalf("cross-kind overlap consumed NAS COUNT: got %d want %d", got, count)
		}
		ue.Unlock()

		srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
			MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
		}, srv.log)
		waitForUpdateResponseCount(t, mock, 1)
		srv.HandleDeleteBearerRequest(peer, deleteReq)
		waitForDeleteResponseCount(t, mock, 2)
		replay := mock.deleteResponseAt(1)
		if replay.Seq != deleteReq.SeqNum || replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseRequestDenied {
			t.Fatalf("replayed cross-kind DBRsp got %+v", replay)
		}
		assertNoCapturedPDU(t, wire)
		ue.Lock()
		if got := uint32(ue.DLNASCount); got != count {
			ue.Unlock()
			t.Fatalf("replayed cross-kind DBR consumed NAS COUNT: got %d want %d", got, count)
		}
		ue.Unlock()
	})

	t.Run("delete owns EBI before update", func(t *testing.T) {
		mock := &bearerResponderMock{}
		srv := newTestServer(mock)
		const (
			peer      = "192.0.2.152:2123"
			localTEID = 0x15200001
			sgwTEID   = 0x15200002
		)
		ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.147:36412", localTEID, sgwTEID, 152)
		deleteReq := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x70301, EBIs: []uint8{9}}
		srv.HandleDeleteBearerRequest(peer, deleteReq)
		waitForPDU(t, wire, "Delete Bearer NAS")
		ue.Lock()
		count := uint32(ue.DLNASCount)
		ue.Unlock()

		update := &gtpv2.UpdateBearerRequest{
			TEID: localTEID, SeqNum: 0x70302,
			Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x52}}},
		}
		srv.HandleUpdateBearerRequest(peer, update)
		waitForUpdateResponseCount(t, mock, 1)
		resp := mock.updateResponseAt(0)
		if resp.Seq != update.SeqNum || resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseRequestDenied {
			t.Fatalf("overlapping UBRsp got %+v", resp)
		}
		assertNoCapturedPDU(t, wire)
		ue.Lock()
		if got := uint32(ue.DLNASCount); got != count {
			ue.Unlock()
			t.Fatalf("cross-kind overlap consumed NAS COUNT: got %d want %d", got, count)
		}
		ue.Unlock()

		deleteKey := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, localTEID, deleteReq.SeqNum)
		srv.failDeleteBearerTransaction(ue, deleteKey, gtpv2.CauseRequestDenied)
		waitForDeleteResponseCount(t, mock, 1)
		srv.HandleUpdateBearerRequest(peer, update)
		waitForUpdateResponseCount(t, mock, 2)
		replay := mock.updateResponseAt(1)
		if replay.Seq != update.SeqNum || replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseRequestDenied {
			t.Fatalf("replayed cross-kind UBRsp got %+v", replay)
		}
		assertNoCapturedPDU(t, wire)
		ue.Lock()
		if got := uint32(ue.DLNASCount); got != count {
			ue.Unlock()
			t.Fatalf("replayed cross-kind UBR consumed NAS COUNT: got %d want %d", got, count)
		}
		ue.Unlock()
	})
}
