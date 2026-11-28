// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestDeleteBearerOverallTimeoutIsBoundedAndKeepsExactResponseOwner(t *testing.T) {
	if networkBearerOverallTimeout <= 5*8*time.Second {
		t.Fatalf("overall guard %s preempts the five-expiry T3495 window", networkBearerOverallTimeout)
	}
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.160:2123"
		localTEID = 0x16000001
		sgwTEID   = 0x16000002
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.159:36412", localTEID, sgwTEID, 160)
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x80101, EBIs: []uint8{9}}
	key := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, localTEID, req.SeqNum)

	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, wire, "Delete Bearer NAS before overall timeout")
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("Delete Bearer transaction was not published")
	}
	generation := tx.TimeoutGeneration
	window := tx.Deadline.Sub(tx.CreatedAt)
	ue.Unlock()
	if window != networkBearerOverallTimeout {
		t.Fatalf("Delete Bearer deadline window got %s want %s", window, networkBearerOverallTimeout)
	}
	if !ue.HasTimer(uecontext.TimerDeleteBearerPrefix + key) {
		t.Fatal("Delete Bearer overall timer was not armed")
	}

	srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.Seq != req.SeqNum || resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("timed-out DBRsp got %+v", resp)
	}
	ue.Lock()
	_, bearerStillActive := ue.DedicatedBearers[9]
	pending, operations := len(ue.PendingBearerTransactions), ue.S1AssociationOperations
	ue.Unlock()
	if !bearerStillActive || pending != 0 || operations != 0 || ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key) {
		t.Fatalf("timeout cleanup active=%v pending=%d operations=%d timer=%v",
			bearerStillActive, pending, operations, ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key))
	}

	// A callback which was already runnable cannot publish a second response.
	srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
	time.Sleep(10 * time.Millisecond)
	if got := mock.deleteResponseCount(); got != 1 {
		t.Fatalf("stale timeout callback sent %d responses, want one", got)
	}
}

func TestDeleteBearerOverallTimeoutSuppressesStaleSessionAndAllowsReusedKey(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer       = "192.0.2.161:2123"
		localTEID  = 0x16100001
		oldSGWTEID = 0x16100002
		newSGWTEID = 0x16100003
	)
	oldUE, oldWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.162:36412", localTEID, oldSGWTEID, 161)
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x80201, EBIs: []uint8{9}}
	key := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, localTEID, req.SeqNum)
	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, oldWire, "old-session Delete Bearer NAS")
	oldUE.Lock()
	oldTx := oldUE.PendingBearerTransactions[key]
	generation := oldTx.TimeoutGeneration
	oldUE.Unlock()

	retireExactNetworkBearerUE(t, srv, oldUE)
	expireS11TerminalReplayFenceForTest(t, srv, peer, localTEID)
	newUE, newWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.163:36412", localTEID, newSGWTEID, 162)
	srv.onNetworkBearerOverallTimeoutOwned(oldUE, key, oldTx, generation)
	time.Sleep(10 * time.Millisecond)
	if got := mock.deleteResponseCount(); got != 0 {
		t.Fatalf("stale-session timeout emitted %d DBRsp", got)
	}
	oldUE.Lock()
	oldPending := len(oldUE.PendingBearerTransactions)
	oldUE.Unlock()
	if oldPending != 0 || oldUE.HasTimer(uecontext.TimerDeleteBearerPrefix+key) {
		t.Fatalf("stale-session timeout leaked pending=%d timer=%v", oldPending, oldUE.HasTimer(uecontext.TimerDeleteBearerPrefix+key))
	}

	// The same S11 receiver key and sequence now belongs to a new generation.
	// No stale final cache may hide its fresh NAS procedure.
	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, newWire, "reused-session Delete Bearer NAS")
	srv.handleDedicatedBearerNASResponse(newUE, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForDeleteResponseCount(t, mock, 1)
	if got := mock.deleteResponseAt(0).TEID; got != newSGWTEID {
		t.Fatalf("reused-session DBRsp TEID got %#x want %#x", got, newSGWTEID)
	}
}
