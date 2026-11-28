// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

func waitForResetSettlement(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("S1 Reset settlement did not complete")
	}
}

func TestS1ResetPublishesExactNetworkBearerFinalBeforeClearingOwner(t *testing.T) {
	for _, tc := range []struct {
		name       string
		kind       string
		request    func(*Server, string, uint32, uint32)
		responses  func(*bearerResponderMock) int
		response   func(*bearerResponderMock, int) (uint32, uint32, uint8)
		timerName  func(string) string
		invokeLate func(*Server, *uecontext.Context, string, *uecontext.DedicatedBearerTransaction, uint64)
	}{
		{
			name: "update", kind: bearerTxUpdate,
			request: func(s *Server, peer string, teid, seq uint32) {
				s.HandleUpdateBearerRequest(peer, &gtpv2.UpdateBearerRequest{TEID: teid, SeqNum: seq,
					Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x31}}}})
			},
			responses: func(m *bearerResponderMock) int { return len(m.updateResponses) },
			response: func(m *bearerResponderMock, i int) (uint32, uint32, uint8) {
				r := m.updateResponses[i]
				return r.TEID, r.Seq, r.Cause
			},
			timerName: func(key string) string { return uecontext.TimerUpdateBearerPrefix + key },
			invokeLate: func(s *Server, ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction, generation uint64) {
				s.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
			},
		},
		{
			name: "delete", kind: bearerTxDelete,
			request: func(s *Server, peer string, teid, seq uint32) {
				s.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{TEID: teid, SeqNum: seq, EBIs: []uint8{9}})
			},
			responses: func(m *bearerResponderMock) int { return len(m.deleteResponses) },
			response: func(m *bearerResponderMock, i int) (uint32, uint32, uint8) {
				r := m.deleteResponses[i]
				return r.TEID, r.Seq, r.Cause
			},
			timerName: func(key string) string { return uecontext.TimerDeleteBearerPrefix + key },
			invokeLate: func(s *Server, ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction, generation uint64) {
				s.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &bearerResponderMock{}
			srv := newTestServer(mock)
			const (
				peer      = "192.0.2.170:2123"
				localTEID = 0x17000001
				sgwTEID   = 0x17000002
				seq       = 0x90101
			)
			ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.164:36412", localTEID, sgwTEID, 170)
			tc.request(srv, peer, localTEID, seq)
			waitForPDU(t, wire, tc.name+" NAS before Reset")
			key := bearerTxKey(peer, map[string]uint8{bearerTxUpdate: gtpv2.MsgUpdateBearerRequest, bearerTxDelete: gtpv2.MsgDeleteBearerRequest}[tc.kind], localTEID, seq)
			ue.Lock()
			tx := ue.PendingBearerTransactions[key]
			if tx == nil {
				ue.Unlock()
				t.Fatal("network bearer transaction not published before Reset")
			}
			generation := tx.TimeoutGeneration
			mmeID, enbID, addr, epoch := ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID, ue.S1AssociationEpoch
			ue.Unlock()

			matched, _, done := srv.queueCurrentS1Reset(ue, addr, epoch, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID,
			}, "network-bearer-final-test")
			if !matched || done == nil {
				t.Fatalf("Reset admission got matched=%v done=%v", matched, done != nil)
			}
			waitForResetSettlement(t, done)
			mock.mu.Lock()
			if got := tc.responses(mock); got != 1 {
				mock.mu.Unlock()
				t.Fatalf("Reset final response count got %d want 1", got)
			}
			teid, gotSeq, cause := tc.response(mock, 0)
			mock.mu.Unlock()
			if teid != sgwTEID || gotSeq != seq || cause != gtpv2.CauseSystemFailure {
				t.Fatalf("Reset final got TEID=%#x seq=%#x cause=%d", teid, gotSeq, cause)
			}
			ue.Lock()
			pending := len(ue.PendingBearerTransactions)
			_, bearerStillActive := ue.DedicatedBearers[9]
			count := uint32(ue.DLNASCount)
			ue.Unlock()
			if pending != 0 || !bearerStillActive || ue.HasTimer(tc.timerName(key)) {
				t.Fatalf("Reset cleanup pending=%d active=%v timer=%v", pending, bearerStillActive, ue.HasTimer(tc.timerName(key)))
			}

			// A timeout which became runnable before Reset and a later exact
			// retransmission both converge on the one immutable final owner.
			tc.invokeLate(srv, ue, key, tx, generation)
			time.Sleep(5 * time.Millisecond)
			mock.mu.Lock()
			if got := tc.responses(mock); got != 1 {
				mock.mu.Unlock()
				t.Fatalf("late timeout changed final response count to %d", got)
			}
			mock.mu.Unlock()
			tc.request(srv, peer, localTEID, seq)
			deadline := time.Now().Add(250 * time.Millisecond)
			for {
				mock.mu.Lock()
				got := tc.responses(mock)
				mock.mu.Unlock()
				if got == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("cached Reset final was not replayed; responses=%d", got)
				}
				time.Sleep(5 * time.Millisecond)
			}
			assertNoCapturedPDU(t, wire)
			ue.Lock()
			defer ue.Unlock()
			if got := uint32(ue.DLNASCount); got != count {
				t.Fatalf("Reset-final replay consumed NAS COUNT: got %d want %d", got, count)
			}
		})
	}
}

func TestTerminalRemovalPublishesExactPendingDeleteBearerFinal(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.171:2123"
		localTEID = 0x17100001
		sgwTEID   = 0x17100002
		seq       = 0x90201
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.165:36412", localTEID, sgwTEID, 171)
	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, EBIs: []uint8{9}})
	waitForPDU(t, wire, "Delete Bearer NAS before terminal removal")
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal removal did not claim exact UE")
	}
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.TEID != sgwTEID || resp.Seq != seq || resp.Cause != gtpv2.CauseSystemFailure {
		t.Fatalf("terminal DBRsp got %+v", resp)
	}
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("terminal removal retained Manager owner")
	}
	ue.Lock()
	defer ue.Unlock()
	if len(ue.PendingBearerTransactions) != 0 || ue.DedicatedBearers[9] == nil {
		t.Fatalf("terminal settlement pending=%d bearer=%v", len(ue.PendingBearerTransactions), ue.DedicatedBearers[9])
	}
}

func TestTerminalRemovalKeepsPendingDeleteBearerFinalReplayable(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.172:2123"
		localTEID = 0x17200001
		sgwTEID   = 0x17200002
		seq       = 0x90301
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.166:36412", localTEID, sgwTEID, 172)
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, EBIs: []uint8{9}}
	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, wire, "Delete Bearer NAS before terminal removal")
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal removal did not claim exact UE")
	}
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)

	// GTP retransmission after local terminal teardown is still the same
	// request. It must receive the immutable final rather than falling through
	// to a fresh unknown-tunnel response.
	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 2)
	replay := mock.deleteResponseAt(1)
	if replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
		t.Fatalf("terminal retransmission changed exact final: first=%+v replay=%+v", first, replay)
	}
}

func TestTerminalRemovalKeepsPreviouslyCompletedDeleteBearerFinalReplayable(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.173:2123"
		localTEID = 0x17300001
		sgwTEID   = 0x17300002
		seq       = 0x90401
	)
	ue, _ := newExactNetworkBearerUE(t, srv, peer, "192.0.2.167:36412", localTEID, sgwTEID, 173)
	// Linked/default DBR is terminal immediately, so its immutable final is in
	// the ordinary exact-session cache before terminal teardown begins.
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, LinkedEBIs: []uint8{6}}
	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)
	if first.TEID != sgwTEID || first.Cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("pre-terminal DBRsp got %+v", first)
	}
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal removal did not claim exact UE")
	}

	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 2)
	replay := mock.deleteResponseAt(1)
	if replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
		t.Fatalf("pre-completed terminal retransmission changed exact final: first=%+v replay=%+v", first, replay)
	}
}
