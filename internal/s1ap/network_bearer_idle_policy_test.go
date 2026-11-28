// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func newIdleNetworkBearerPolicyUE(t *testing.T, srv *Server, enbAddr string) (*uecontext.Context, *uecontext.PDNContext, chan []byte) {
	t.Helper()
	ue, wire := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	pdn := publishExactIdleCreateBearerSession(t, srv, ue)
	ue.Lock()
	pdn.QCI = 5
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		TransactionID: "active-9", AssignedEBI: 9, LinkedEBI: pdn.DefaultEBI,
		QCI: 5, ARP: 0x20, BearerQoS: []byte{0x20, 0x05}, TFT: []byte{0x01, 0x80},
		NASAccepted: true, ERABEstablished: false, State: "active",
	}
	ue.Unlock()
	return ue, pdn, wire
}

func TestIdleARPOnlyUpdateBearerSkipsPagingAndCachesBeforeLocalApply(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, "192.0.2.182:36412")
	req := &gtpv2.UpdateBearerRequest{
		TEID: pdn.LocalS11TEID, SeqNum: 0x18101,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, QCI: 5, ARP: 0x10, BearerQoS: []byte{0x10, 0x05}}},
	}

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.TEID != pdn.SGWC_TEID || resp.Seq != req.SeqNum || resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("idle ARP-only UBRsp got TEID=%#x seq=%#x cause=%d", resp.TEID, resp.Seq, resp.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	updated := ue.DedicatedBearers[9]
	pending := len(ue.PendingBearerTransactions)
	attempts := ue.PagingAttempts
	ue.Unlock()
	if updated == nil || updated.ARP != 0x10 || pending != 0 || attempts != 0 {
		t.Fatalf("idle ARP-only apply got bearer=%+v pending=%d paging_attempts=%d", updated, pending, attempts)
	}
	key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgUpdateBearerRequest, pdn.LocalS11TEID, req.SeqNum)
	if _, ok := srv.completedUpdateBearerResponses.Load(key); !ok {
		t.Fatal("idle ARP-only result was not published in exact replay cache")
	}

	// The exact retransmission replays the immutable result and still cannot
	// trigger paging or consume a NAS count.
	ue.Lock()
	beforeCount := uint32(ue.DLNASCount)
	ue.Unlock()
	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 2)
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	afterCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if afterCount != beforeCount {
		t.Fatalf("ARP-only replay consumed NAS COUNT %d->%d", beforeCount, afterCount)
	}
}

func TestIdleNoOpUpdateBearerSkipsPagingAndCachesWithoutMutation(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, "192.0.2.186:36412")
	req := &gtpv2.UpdateBearerRequest{
		TEID: pdn.LocalS11TEID, SeqNum: 0x18501,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9}},
	}

	ue.Lock()
	beforeBearer := ue.DedicatedBearers[9]
	beforeTransactionID := beforeBearer.TransactionID
	beforeState := beforeBearer.State
	beforeCount := uint32(ue.DLNASCount)
	ue.Unlock()

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.TEID != pdn.SGWC_TEID || resp.Seq != req.SeqNum || resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("idle no-op UBRsp got TEID=%#x seq=%#x cause=%d", resp.TEID, resp.Seq, resp.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	afterBearer := ue.DedicatedBearers[9]
	pending := len(ue.PendingBearerTransactions)
	attempts := ue.PagingAttempts
	afterCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if afterBearer != beforeBearer || afterBearer.TransactionID != beforeTransactionID || afterBearer.State != beforeState {
		t.Fatalf("idle no-op rewrote bearer: before=%p/%q/%q after=%p/%q/%q",
			beforeBearer, beforeTransactionID, beforeState, afterBearer, afterBearer.TransactionID, afterBearer.State)
	}
	if pending != 0 || attempts != 0 || afterCount != beforeCount {
		t.Fatalf("idle no-op side effects pending=%d paging_attempts=%d NAS_COUNT=%d->%d", pending, attempts, beforeCount, afterCount)
	}
	key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgUpdateBearerRequest, pdn.LocalS11TEID, req.SeqNum)
	if _, ok := srv.completedUpdateBearerResponses.Load(key); !ok {
		t.Fatal("idle no-op result was not published in exact replay cache")
	}

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 2)
	replay := mock.updateResponseAt(1)
	if replay.TEID != pdn.SGWC_TEID || replay.Seq != req.SeqNum || replay.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("idle no-op replay got TEID=%#x seq=%#x cause=%d", replay.TEID, replay.Seq, replay.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	replayBearer := ue.DedicatedBearers[9]
	replayPending := len(ue.PendingBearerTransactions)
	replayAttempts := ue.PagingAttempts
	replayCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if replayBearer != beforeBearer || replayPending != 0 || replayAttempts != 0 || replayCount != beforeCount {
		t.Fatalf("idle no-op replay side effects bearer=%p want=%p pending=%d paging_attempts=%d NAS_COUNT=%d->%d",
			replayBearer, beforeBearer, replayPending, replayAttempts, beforeCount, replayCount)
	}
}

func TestIdleDefaultBearerNoOpWithUnchangedAMBRSkipsPagingAndCaches(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, "192.0.2.188:36412")
	const ambrKbps = uint32(100_000)
	ue.Lock()
	pdn.APNAMBRUp = ambrKbps
	pdn.APNAMBRDown = ambrKbps
	beforePDN := ue.PDNs[pdn.APN]
	beforeCount := uint32(ue.DLNASCount)
	ue.Unlock()
	ambr := gtpv2.EncodeAMBR(ambrKbps, ambrKbps).Value
	req := &gtpv2.UpdateBearerRequest{
		TEID: pdn.LocalS11TEID, SeqNum: 0x18701, AMBR: append([]byte(nil), ambr...),
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: pdn.DefaultEBI}},
	}

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 1)
	first := mock.updateResponseAt(0)
	if first.TEID != pdn.SGWC_TEID || first.Seq != req.SeqNum || first.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("idle default no-op UBRsp got TEID=%#x seq=%#x cause=%d", first.TEID, first.Seq, first.Cause)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	afterPDN := ue.PDNs[pdn.APN]
	pending := len(ue.PendingBearerTransactions)
	attempts := ue.PagingAttempts
	afterCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if afterPDN == nil {
		t.Fatal("idle default no-op removed PDN")
	}
	if afterPDN != beforePDN || afterPDN.APNAMBRUp != ambrKbps || afterPDN.APNAMBRDown != ambrKbps ||
		pending != 0 || attempts != 0 || afterCount != beforeCount {
		t.Fatalf("idle default no-op side effects pdn=%p->%p AMBR=%d/%d pending=%d paging_attempts=%d NAS_COUNT=%d->%d",
			beforePDN, afterPDN, afterPDN.APNAMBRUp, afterPDN.APNAMBRDown, pending, attempts, beforeCount, afterCount)
	}
	key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgUpdateBearerRequest, pdn.LocalS11TEID, req.SeqNum)
	if _, ok := srv.completedUpdateBearerResponses.Load(key); !ok {
		t.Fatal("idle default no-op result missing exact replay cache")
	}

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForUpdateResponseCount(t, mock, 2)
	replay := mock.updateResponseAt(1)
	if replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
		t.Fatalf("idle default no-op replay changed owner: first=%+v replay=%+v", first, replay)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	defer ue.Unlock()
	if ue.PDNs[pdn.APN] != beforePDN || len(ue.PendingBearerTransactions) != 0 ||
		ue.PagingAttempts != 0 || uint32(ue.DLNASCount) != beforeCount {
		t.Fatal("idle default no-op replay mutated local state")
	}
}

func TestIdleNonARPUpdateBearerPagesThenResumesOnNewBindingOnce(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const enbAddr = "192.0.2.183:36412"
	ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, enbAddr)
	req := &gtpv2.UpdateBearerRequest{
		TEID: pdn.LocalS11TEID, SeqNum: 0x18201,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x31}}},
	}

	srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
	waitForPDU(t, wire, "idle Update Bearer paging")
	mock.mu.Lock()
	gotResponses := len(mock.updateResponses)
	mock.mu.Unlock()
	if gotResponses != 0 {
		t.Fatalf("idle non-ARP Update Bearer responded before UE resume: %d", gotResponses)
	}
	key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgUpdateBearerRequest, pdn.LocalS11TEID, req.SeqNum)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil || tx.State != "paging" || tx.NASProcedures[9] == nil {
		ue.Unlock()
		t.Fatalf("idle Update Bearer owner not held for paging: %+v", tx)
	}
	originalDeadline := tx.Deadline
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 182
	ue.S1BindingGeneration++
	newBinding := ue.S1BindingGeneration
	ue.DedicatedBearers[9].ERABEstablished = true
	ue.Unlock()

	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, wire, "resumed Update Bearer NAS")
	srv.ResumePendingNetworkBearerProcedures(ue)
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	resumed := ue.PendingBearerTransactions[key]
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if resumed != tx || resumed.State != "waiting_results" || resumed.OwnerS1BindingGeneration != newBinding {
		t.Fatalf("resumed owner got %+v binding=%d want tx=%p binding=%d", resumed, resumed.OwnerS1BindingGeneration, tx, newBinding)
	}
	if !resumed.Deadline.Equal(originalDeadline) || time.Until(resumed.Deadline) > networkBearerOverallTimeout {
		t.Fatalf("resume extended absolute deadline: before=%v after=%v", originalDeadline, resumed.Deadline)
	}
	if count != 1 {
		t.Fatalf("resumed Update Bearer consumed NAS COUNT %d, want 1", count)
	}
	mock.mu.Lock()
	gotResponses = len(mock.updateResponses)
	mock.mu.Unlock()
	if gotResponses != 0 {
		t.Fatalf("resumed Update Bearer responded before NAS completion: %d", gotResponses)
	}
}

func TestIdleUpdateResumeBarrierLeavesExactOwnerForTerminalSettlement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		set   func(*Server, *uecontext.Context)
		clear func(*Server, *uecontext.Context)
	}{
		{
			name: "reset",
			set: func(_ *Server, ue *uecontext.Context) {
				ue.S1ResetPending = true
			},
			clear: func(_ *Server, ue *uecontext.Context) {
				ue.S1ResetPending = false
			},
		},
		{
			name: "terminal-removal",
			set: func(_ *Server, ue *uecontext.Context) {
				ue.S1TerminalRemovalPending = true
			},
			clear: func(_ *Server, ue *uecontext.Context) {
				ue.S1TerminalRemovalPending = false
			},
		},
		{
			name: "replacement",
			set: func(s *Server, ue *uecontext.Context) {
				if s.s1Replacements == nil {
					s.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
				}
				s.s1Replacements[ue] = &s1ReplacementTransaction{UE: ue}
			},
			clear: func(s *Server, ue *uecontext.Context) {
				delete(s.s1Replacements, ue)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &bearerResponderMock{}
			srv := newTestServer(mock)
			const enbAddr = "192.0.2.185:36412"
			ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, enbAddr)
			req := &gtpv2.UpdateBearerRequest{
				TEID: pdn.LocalS11TEID, SeqNum: 0x18401,
				Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x31}}},
			}
			key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgUpdateBearerRequest, pdn.LocalS11TEID, req.SeqNum)

			srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
			waitForPDU(t, wire, "idle Update Bearer paging")
			srv.s1ReplacementMu.Lock()
			ue.Lock()
			tx := ue.PendingBearerTransactions[key]
			if tx == nil {
				ue.Unlock()
				srv.s1ReplacementMu.Unlock()
				t.Fatal("idle Update Bearer owner missing before resume barrier")
			}
			ue.SetECMState(emm.ECMConnected)
			ue.S1BindingState = uecontext.S1BindingActive
			ue.ENBGlobalID = enbAddr
			ue.ENBS1APID = 184
			ue.S1BindingGeneration++
			ue.DedicatedBearers[9].ERABEstablished = true
			tc.set(srv, ue)
			ue.Unlock()
			srv.s1ReplacementMu.Unlock()

			srv.resumeUpdateBearerTransaction(ue, key)
			assertNoCapturedPDU(t, wire)
			ue.Lock()
			retained := ue.PendingBearerTransactions[key]
			ue.Unlock()
			if retained != tx {
				t.Fatalf("resume barrier stole exact owner: got %p want %p", retained, tx)
			}
			mock.mu.Lock()
			responsesBeforeSettlement := len(mock.updateResponses)
			mock.mu.Unlock()
			if responsesBeforeSettlement != 0 {
				t.Fatalf("resume barrier sent premature final: %d", responsesBeforeSettlement)
			}

			// Model the ordered Reset/removal/replacement resolver. It must still
			// find the exact request and transfer it to one immutable final/cache.
			srv.s1ReplacementMu.Lock()
			ue.Lock()
			finals := srv.settlePendingNetworkBearerTransactionsLocked(ue, gtpv2.CauseSystemFailure)
			tc.clear(srv, ue)
			ue.Unlock()
			srv.s1ReplacementMu.Unlock()
			finals.send(srv)
			waitForUpdateResponseCount(t, mock, 1)
			resp := mock.updateResponseAt(0)
			if resp.TEID != pdn.SGWC_TEID || resp.Seq != req.SeqNum || resp.Cause != gtpv2.CauseSystemFailure {
				t.Fatalf("settled resume barrier final got TEID=%#x seq=%#x cause=%d", resp.TEID, resp.Seq, resp.Cause)
			}
			if _, ok := srv.completedUpdateBearerResponses.Load(key); !ok {
				t.Fatal("settled resume barrier final missing exact replay cache")
			}

			srv.HandleUpdateBearerRequest(pdn.SGWAddress, req)
			waitForUpdateResponseCount(t, mock, 2)
			replay := mock.updateResponseAt(1)
			if replay.TEID != pdn.SGWC_TEID || replay.Seq != req.SeqNum || replay.Cause != gtpv2.CauseSystemFailure {
				t.Fatalf("settled resume barrier replay got TEID=%#x seq=%#x cause=%d", replay.TEID, replay.Seq, replay.Cause)
			}
			assertNoCapturedPDU(t, wire)
		})
	}
}

func TestIdleDedicatedDeleteBearerSkipsPagingAndLocallySynchronises(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, "192.0.2.184:36412")
	req := &gtpv2.DeleteBearerRequest{TEID: pdn.LocalS11TEID, SeqNum: 0x18301, EBIs: []uint8{9}}

	srv.HandleDeleteBearerRequest(pdn.SGWAddress, req)
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.TEID != pdn.SGWC_TEID || resp.Seq != req.SeqNum || resp.Cause != gtpv2.CauseRequestAccepted ||
		len(resp.Content.Bearers) != 1 || resp.Content.Bearers[0].EBI != 9 {
		t.Fatalf("idle dedicated DBRsp got %+v", resp)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	_, active := ue.DedicatedBearers[9]
	pending := len(ue.PendingBearerTransactions)
	attempts := ue.PagingAttempts
	beforeCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if active || pending != 0 || attempts != 0 {
		t.Fatalf("idle DBR local sync active=%v pending=%d paging_attempts=%d", active, pending, attempts)
	}

	srv.HandleDeleteBearerRequest(pdn.SGWAddress, req)
	waitForDeleteResponseCount(t, mock, 2)
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	afterCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if afterCount != beforeCount {
		t.Fatalf("idle DBR replay consumed NAS COUNT %d->%d", beforeCount, afterCount)
	}
}

func TestIdlePDNLifecycleDeleteBearerFailsClosedWithoutLocalMutation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		request       func(*uecontext.PDNContext) *gtpv2.DeleteBearerRequest
		assertContent func(*testing.T, deleteBearerResponseCall, uint8)
	}{
		{
			name: "linked-last-pdn",
			request: func(pdn *uecontext.PDNContext) *gtpv2.DeleteBearerRequest {
				return &gtpv2.DeleteBearerRequest{TEID: pdn.LocalS11TEID, SeqNum: 0x18601, LinkedEBIs: []uint8{pdn.DefaultEBI}}
			},
			assertContent: func(t *testing.T, resp deleteBearerResponseCall, defaultEBI uint8) {
				t.Helper()
				if len(resp.Content.LinkedEBIs) != 1 || resp.Content.LinkedEBIs[0] != defaultEBI || len(resp.Content.Bearers) != 0 {
					t.Fatalf("linked last-PDN response lost wire form: %+v", resp.Content)
				}
			},
		},
		{
			name: "default-ebi-in-dedicated-form",
			request: func(pdn *uecontext.PDNContext) *gtpv2.DeleteBearerRequest {
				return &gtpv2.DeleteBearerRequest{TEID: pdn.LocalS11TEID, SeqNum: 0x18602, EBIs: []uint8{pdn.DefaultEBI}}
			},
			assertContent: func(t *testing.T, resp deleteBearerResponseCall, defaultEBI uint8) {
				t.Helper()
				if len(resp.Content.LinkedEBIs) != 0 || len(resp.Content.Bearers) != 1 ||
					resp.Content.Bearers[0].EBI != defaultEBI || resp.Content.Bearers[0].Cause != gtpv2.CauseServiceNotSupported {
					t.Fatalf("default-EBI response lost request wire form: %+v", resp.Content)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &bearerResponderMock{}
			srv := newTestServer(mock)
			ue, pdn, wire := newIdleNetworkBearerPolicyUE(t, srv, "192.0.2.187:36412")
			req := tc.request(pdn)

			ue.Lock()
			beforePDN := ue.PDNs[pdn.APN]
			beforeDedicated := ue.DedicatedBearers[9]
			beforeCount := uint32(ue.DLNASCount)
			ue.Unlock()

			srv.HandleDeleteBearerRequest(pdn.SGWAddress, req)
			waitForDeleteResponseCount(t, mock, 1)
			first := mock.deleteResponseAt(0)
			if first.TEID != pdn.SGWC_TEID || first.Seq != req.SeqNum || first.Cause != gtpv2.CauseServiceNotSupported {
				t.Fatalf("PDN-lifecycle DBRsp got TEID=%#x seq=%#x cause=%d", first.TEID, first.Seq, first.Cause)
			}
			tc.assertContent(t, first, pdn.DefaultEBI)
			assertNoCapturedPDU(t, wire)
			ue.Lock()
			afterPDN := ue.PDNs[pdn.APN]
			afterDedicated := ue.DedicatedBearers[9]
			pending := len(ue.PendingBearerTransactions)
			attempts := ue.PagingAttempts
			afterCount := uint32(ue.DLNASCount)
			ue.Unlock()
			if afterPDN != beforePDN || afterDedicated != beforeDedicated || pending != 0 || attempts != 0 || afterCount != beforeCount {
				t.Fatalf("PDN-lifecycle DBR mutated state pdn=%p->%p bearer=%p->%p pending=%d paging_attempts=%d NAS_COUNT=%d->%d",
					beforePDN, afterPDN, beforeDedicated, afterDedicated, pending, attempts, beforeCount, afterCount)
			}

			key := bearerTxKey(pdn.SGWAddress, gtpv2.MsgDeleteBearerRequest, pdn.LocalS11TEID, req.SeqNum)
			if _, ok := srv.completedDeleteBearerResponses.Load(key); !ok {
				t.Fatal("PDN-lifecycle fail-closed result missing exact replay cache")
			}
			srv.HandleDeleteBearerRequest(pdn.SGWAddress, req)
			waitForDeleteResponseCount(t, mock, 2)
			replay := mock.deleteResponseAt(1)
			if replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
				t.Fatalf("PDN-lifecycle replay changed owner: first=%+v replay=%+v", first, replay)
			}
			tc.assertContent(t, replay, pdn.DefaultEBI)
			assertNoCapturedPDU(t, wire)
			ue.Lock()
			defer ue.Unlock()
			if ue.PDNs[pdn.APN] != beforePDN || ue.DedicatedBearers[9] != beforeDedicated ||
				len(ue.PendingBearerTransactions) != 0 || ue.PagingAttempts != 0 || uint32(ue.DLNASCount) != beforeCount {
				t.Fatal("PDN-lifecycle exact replay mutated local state")
			}
		})
	}
}
