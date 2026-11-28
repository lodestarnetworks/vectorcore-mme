// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
)

func receivePlainDedicatedBearerNAS(t *testing.T, wire <-chan []byte) []byte {
	t.Helper()
	select {
	case raw := <-wire:
		nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
		if len(nasPDU) < 9 {
			t.Fatalf("protected NAS too short: %x", nasPDU)
		}
		return nasPDU[6:]
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for dedicated-bearer NAS")
		return nil
	}
}

func TestUpdateBearerPreservesPTIIntoNASAndExactFingerprint(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.151:2123"
		localTEID = 0x15100001
		sgwTEID   = 0x15100002
		seq       = 0x15101
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.146:36412", localTEID, sgwTEID, 151)
	req := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: seq, PTI: 37, PTIPresent: true,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x80}}},
	}

	srv.HandleUpdateBearerRequest(peer, req)
	plain := receivePlainDedicatedBearerNAS(t, wire)
	if got, want := plain[1], uint8(37); got != want || plain[2] != esm.MsgModifyEPSBearerContextRequest {
		t.Fatalf("Modify bearer NAS got %x (PTI %d), want PTI %d/type %#x", plain, got, want, esm.MsgModifyEPSBearerContextRequest)
	}
	ue.Lock()
	for _, tx := range ue.PendingBearerTransactions {
		if proc := tx.Bearers[9]; proc == nil || proc.PTI != 37 {
			ue.Unlock()
			t.Fatalf("pending Update Bearer lost PTI: %+v", proc)
		}
	}
	count := uint32(ue.DLNASCount)
	ue.Unlock()

	// Same GTP key with a different PTI is not an equivalent retransmission.
	altered := *req
	altered.PTI = 38
	srv.HandleUpdateBearerRequest(peer, &altered)
	waitForUpdateResponseCount(t, mock, 1)
	if got := mock.updateResponseAt(0); got.TEID != sgwTEID || got.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("altered-PTI collision response got %+v", got)
	}
	assertNoCapturedPDU(t, wire)

	// TS 24.301 requires the UE's EPS-bearer-context response PTI to be zero,
	// even when the network request carried the originating UE PTI.
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9, ProcedureTransactionID: 0,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 2)
	if got := mock.updateResponseAt(1); got.TEID != sgwTEID || got.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Update Bearer final got %+v", got)
	}
	srv.HandleUpdateBearerRequest(peer, req)
	waitForUpdateResponseCount(t, mock, 3)
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.DLNASCount); got != count {
		t.Fatalf("exact PTI replay consumed NAS COUNT: got %d want %d", got, count)
	}
}

func TestDeleteBearerPreservesPTIIntoNASAndAcceptsZeroResponsePTI(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.152:2123"
		localTEID = 0x15200001
		sgwTEID   = 0x15200002
		seq       = 0x15201
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.147:36412", localTEID, sgwTEID, 152)
	req := &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: seq, PTI: 73, PTIPresent: true, EBIs: []uint8{9},
	}

	srv.HandleDeleteBearerRequest(peer, req)
	plain := receivePlainDedicatedBearerNAS(t, wire)
	if got, want := plain[1], uint8(73); got != want || plain[2] != esm.MsgDeactivateEPSBearerContextRequest {
		t.Fatalf("Deactivate bearer NAS got %x (PTI %d), want PTI %d/type %#x", plain, got, want, esm.MsgDeactivateEPSBearerContextRequest)
	}
	if got := plain[3]; got != esm.ESMCauseRegularDeactivation {
		t.Fatalf("Deactivate bearer ESM cause got %d, want regular deactivation", got)
	}
	ue.Lock()
	for _, tx := range ue.PendingBearerTransactions {
		if proc := tx.Bearers[9]; proc == nil || proc.PTI != 73 {
			ue.Unlock()
			t.Fatalf("pending Delete Bearer lost PTI: %+v", proc)
		}
	}
	ue.Unlock()

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9, ProcedureTransactionID: 0,
	}, srv.log)
	waitForDeleteResponseCount(t, mock, 1)
	if got := mock.deleteResponseAt(0); got.TEID != sgwTEID || got.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Delete Bearer final got %+v", got)
	}
}

func TestCauseBearingDedicatedDeleteFailsClosedWithExactReplay(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.153:2123"
		localTEID = 0x15300001
		sgwTEID   = 0x15300002
		seq       = 0x15301
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.148:36412", localTEID, sgwTEID, 153)
	req := &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: seq, EBIs: []uint8{9},
		Cause: gtpv2.CauseNetworkFailure, CausePresent: true,
	}

	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)
	if first.TEID != sgwTEID || first.Cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("Cause-bearing dedicated DBR got %+v, want exact-owner ServiceNotSupported", first)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	count := uint32(ue.DLNASCount)
	if len(ue.PendingBearerTransactions) != 0 {
		ue.Unlock()
		t.Fatalf("unsupported DBR retained pending transaction")
	}
	ue.Unlock()

	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 2)
	if replay := mock.deleteResponseAt(1); replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("exact Cause replay got %+v", replay)
	}
	altered := *req
	altered.Cause = gtpv2.CauseReactivationRequested
	srv.HandleDeleteBearerRequest(peer, &altered)
	waitForDeleteResponseCount(t, mock, 3)
	if collision := mock.deleteResponseAt(2); collision.TEID != sgwTEID || collision.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("altered-Cause collision got %+v", collision)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.DLNASCount); got != count {
		t.Fatalf("Cause rejection/replay consumed NAS COUNT: got %d want %d", got, count)
	}
}
