// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type ownedCSRCapture struct {
	NoopS11Client
	nextSeq    uint32
	nextDSRSeq uint32
	sendErr    error
	reqs       chan *gtpv2.CreateSessionRequest
	dsrs       chan *gtpv2.DeleteSessionRequest
}

func (c *ownedCSRCapture) SendOwnedDSR(_ uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	c.nextDSRSeq++
	if c.nextDSRSeq == 0 {
		c.nextDSRSeq++
	}
	if register != nil {
		if err := register(c.nextDSRSeq); err != nil {
			return err
		}
	}
	if c.dsrs != nil {
		copyReq := *req
		copyReq.LocalS11IP = append(net.IP(nil), req.LocalS11IP...)
		c.dsrs <- &copyReq
	}
	return nil
}

func (c *ownedCSRCapture) SendOwnedCSR(_ uint32, req *gtpv2.CreateSessionRequest, register func(uint32) error) error {
	c.nextSeq++
	if c.nextSeq == 0 {
		c.nextSeq++
	}
	if register != nil {
		if err := register(c.nextSeq); err != nil {
			return err
		}
	}
	if c.sendErr != nil {
		return c.sendErr
	}
	if c.reqs != nil {
		copyReq := *req
		c.reqs <- &copyReq
	}
	return nil
}

func decorateCreateSessionResponseForTest(req *gtpv2.CreateSessionRequest, seq uint32, resp *gtpv2.CreateSessionResponse) *gtpv2.CreateSessionResponse {
	if resp == nil {
		resp = &gtpv2.CreateSessionResponse{}
	}
	resp.Peer = req.SGWAddress
	resp.SeqNum = seq
	resp.RequestedSGWCTEID = req.SGWC_TEID
	resp.ExpectedMMES11TEID = req.LocalS11TEID
	resp.ResponseHeaderTEID = req.LocalS11TEID
	return resp
}

// deliverOwnedInitialCSRForTest creates the same immutable owner and exact
// callback envelope as the production ULA -> S11 path for tests which exercise
// HandleCSRResult directly.
func deliverOwnedInitialCSRForTest(t *testing.T, srv *Server, ue *uecontext.Context, resp *gtpv2.CreateSessionResponse, callbackErr error) {
	t.Helper()
	ue.Lock()
	if ue.AttachAttemptGeneration == 0 {
		ue.AttachAttemptGeneration = 1
	}
	if ue.APN == "" {
		ue.APN = "internet"
	}
	if ue.DefaultEBI == 0 {
		ue.DefaultEBI = 5
	}
	if ue.LocalS11TEID == 0 {
		ue.LocalS11TEID = 1
	}
	if ue.SGWAddress == "" {
		ue.SGWAddress = "127.0.0.1:2123"
	}
	// A live Attach Request owns an active logical S1 connection before its
	// asynchronous Create Session response can arrive. Keep direct CSR tests
	// faithful to that production invariant.
	if ue.ENBGlobalID != "" {
		ue.ECMState = emm.ECMConnected
		ue.S1BindingState = uecontext.S1BindingActive
	}
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	req := &gtpv2.CreateSessionRequest{
		SGWAddress: ue.SGWAddress, SGWC_TEID: 0, LocalS11TEID: ue.LocalS11TEID,
		APN: ue.APN, DefaultEBI: ue.DefaultEBI,
	}
	ue.Unlock()

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	owner, err := srv.publishCreateSessionLocked(ue, nil, req)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if err != nil {
		t.Fatalf("publish initial Create Session owner: %v", err)
	}
	if err := srv.registerCreateSessionSequence(owner, 1); err != nil {
		t.Fatalf("register initial Create Session sequence: %v", err)
	}
	if resp == nil {
		resp = &gtpv2.CreateSessionResponse{}
	}
	if resp.SGWC_IP == nil {
		resp.SGWC_IP = net.ParseIP("127.0.0.1").To4()
	}
	decorateCreateSessionResponseForTest(req, 1, resp)
	srv.HandleCSRResult(ue.MMEUES1APID, owner.CorrelationID, resp, callbackErr)
}

func prepareInitialCSROwnerTestUE(srv *Server) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.AttachAttemptGeneration = 1
	ue.S1BindingGeneration = 7
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	ue.APN = "internet"
	ue.DefaultEBI = 5
	ue.LocalS11TEID = 0x101
	ue.SGWAddress = "127.0.0.1:2123"
	ue.Unlock()
	return ue
}

func initialCSRRequestForOwnerTest(ue *uecontext.Context) *gtpv2.CreateSessionRequest {
	ue.Lock()
	defer ue.Unlock()
	return &gtpv2.CreateSessionRequest{
		SGWAddress: ue.SGWAddress, SGWC_TEID: 0, LocalS11TEID: ue.LocalS11TEID,
		APN: ue.APN, DefaultEBI: ue.DefaultEBI,
	}
}

func TestCreateSessionOwnerDelayedOldAttemptCannotClaimNewAttempt(t *testing.T) {
	capture := &ownedCSRCapture{reqs: make(chan *gtpv2.CreateSessionRequest, 2)}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)

	oldReq := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, oldReq); err != nil {
		t.Fatalf("dispatch old CSR: %v", err)
	}
	oldSeq := capture.nextSeq
	oldCorrelation := oldReq.CorrelationID

	if got := srv.beginAttachAttempt(ue); got != 2 {
		t.Fatalf("new attach generation got %d want 2", got)
	}
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	ue.LocalS11TEID = 0x202
	ue.S1BindingGeneration++
	ue.Unlock()
	newReq := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, newReq); err != nil {
		t.Fatalf("dispatch new CSR: %v", err)
	}
	newSeq := capture.nextSeq

	oldResp := decorateCreateSessionResponseForTest(oldReq, oldSeq, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, EBI: 5})
	if owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, oldCorrelation, oldResp, nil); !consumed || owner == nil || !owner.CleanupOnly {
		t.Fatalf("old callback claim got owner=%+v consumed=%v, want detached cleanup owner", owner, consumed)
	} else {
		srv.finishCreateSessionResult(owner)
	}
	if current, ok := srv.pendingCreateSessions.Load(newReq.CorrelationID); !ok || current == nil {
		t.Fatal("delayed old callback removed the new Create Session owner")
	}
	ue.Lock()
	if ue.LocalS11TEID != 0x202 || ue.AttachAttemptGeneration != 2 || ue.S1BindingGeneration != 8 {
		t.Fatalf("delayed old callback mutated new attempt: local=%#x attach=%d binding=%d", ue.LocalS11TEID, ue.AttachAttemptGeneration, ue.S1BindingGeneration)
	}
	ue.Unlock()

	newResp := decorateCreateSessionResponseForTest(newReq, newSeq, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, EBI: 5})
	owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, newReq.CorrelationID, newResp, nil)
	if !consumed || owner == nil || owner.AttachAttemptGeneration != 2 || owner.BindingGeneration != 8 {
		t.Fatalf("new exact callback claim got owner=%+v consumed=%v", owner, consumed)
	}
	srv.finishCreateSessionResult(owner)
}

func acceptedDetachedDSRResult(req *gtpv2.DeleteSessionRequest, seq uint32) *gtpv2.DeleteSessionResult {
	return &gtpv2.DeleteSessionResult{
		Peer: req.SGWAddress, SeqNum: seq, RequestedSGWCTEID: req.SGWC_TEID,
		ExpectedMMES11TEID: req.LocalS11TEID, ResponseHeaderTEID: req.LocalS11TEID,
		LinkedEBI: req.EBI, Cause: gtpv2.CauseRequestAccepted,
	}
}

func TestResetHandoffLateAcceptedCSRDispatchesPointerFreeExactDSR(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	value, ok := srv.pendingCreateSessions.Load(req.CorrelationID)
	owner, ownerOK := value.(*pendingCreateSession)
	if !ok || !ownerOK || owner == nil {
		t.Fatal("missing published CSR owner")
	}

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	if !srv.preparePendingCreateSessionsForResetLocked(ue) {
		ue.Unlock()
		srv.s1ReplacementMu.Unlock()
		t.Fatal("Reset handoff rejected idle CSR")
	}
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if !owner.CleanupOnly || owner.UE != nil || owner.PendingPDN != nil || owner.resultLifetime != nil {
		t.Fatalf("Reset CSR tombstone retained UE/S1 state: %+v", owner)
	}

	// Reuse the same Context fields before the old response arrives. The
	// cleanup callback must not observe or mutate any of them.
	ue.Lock()
	ue.AttachAttemptGeneration = 99
	ue.S1BindingGeneration = 101
	ue.APN = "new-apn"
	ue.LocalS11TEID = 0x999
	ue.DefaultEBI = 12
	ue.Unlock()
	resp := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: 5, SGWC_TEID: 0xabcddcba,
	})
	wrong := *resp
	wrong.Peer = "127.0.0.2:2123"
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, &wrong, nil)
	if current, exists := srv.pendingCreateSessions.Load(owner.CorrelationID); !exists || current != owner {
		t.Fatal("wrong cleanup-only envelope consumed exact CSR tombstone")
	}
	select {
	case got := <-capture.dsrs:
		t.Fatalf("wrong cleanup-only envelope dispatched DSR: %+v", got)
	default:
	}
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, resp, nil)

	var dsr *gtpv2.DeleteSessionRequest
	select {
	case dsr = <-capture.dsrs:
	case <-time.After(time.Second):
		t.Fatal("late accepted CSR did not dispatch cleanup DSR")
	}
	if dsr.SGWAddress != req.SGWAddress || dsr.SGWC_TEID != resp.SGWC_TEID ||
		dsr.LocalS11TEID != req.LocalS11TEID || dsr.EBI != req.DefaultEBI {
		t.Fatalf("late CSR cleanup DSR lost exact envelope: %+v", dsr)
	}
	if _, exists := srv.pendingCreateSessions.Load(owner.CorrelationID); exists {
		t.Fatal("late CSR cleanup left Create Session owner")
	}
	ue.Lock()
	if ue.AttachAttemptGeneration != 99 || ue.S1BindingGeneration != 101 || ue.APN != "new-apn" ||
		ue.LocalS11TEID != 0x999 || ue.DefaultEBI != 12 {
		ue.Unlock()
		t.Fatal("pointer-free late CSR cleanup mutated reused Context")
	}
	ue.Unlock()
	srv.HandleDSRResult(owner.MMEUEID, dsr.CorrelationID, acceptedDetachedDSRResult(dsr, capture.nextDSRSeq), nil)
	if _, exists := srv.pendingDeleteSessions.Load(dsr.CorrelationID); exists {
		t.Fatal("detached cleanup DSR callback left owner")
	}
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, resp, nil)
	select {
	case got := <-capture.dsrs:
		t.Fatalf("duplicate late CSR dispatched second DSR: %+v", got)
	default:
	}
}

func TestResetHandoffLateRejectedAndTimeoutCSRRetireWithoutDSR(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp func(*gtpv2.CreateSessionRequest, uint32) *gtpv2.CreateSessionResponse
		err  error
	}{
		{name: "rejected", resp: func(req *gtpv2.CreateSessionRequest, seq uint32) *gtpv2.CreateSessionResponse {
			return decorateCreateSessionResponseForTest(req, seq, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestDenied})
		}},
		{name: "timeout", resp: func(req *gtpv2.CreateSessionRequest, seq uint32) *gtpv2.CreateSessionResponse {
			resp := decorateCreateSessionResponseForTest(req, seq, &gtpv2.CreateSessionResponse{})
			resp.ResponseHeaderTEID = 0
			return resp
		}, err: errors.New("timeout")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
			srv := newTestServer(capture)
			ue := prepareInitialCSROwnerTestUE(srv)
			req := initialCSRRequestForOwnerTest(ue)
			if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
				t.Fatalf("dispatch CSR: %v", err)
			}
			srv.s1ReplacementMu.Lock()
			ue.Lock()
			prepared := srv.preparePendingCreateSessionsForResetLocked(ue)
			ue.Unlock()
			srv.s1ReplacementMu.Unlock()
			if !prepared {
				t.Fatal("Reset handoff rejected idle CSR")
			}
			srv.HandleCSRResult(ue.MMEUES1APID, req.CorrelationID, tc.resp(req, capture.nextSeq), tc.err)
			if _, exists := srv.pendingCreateSessions.Load(req.CorrelationID); exists {
				t.Fatal("terminal cleanup-only CSR left owner")
			}
			select {
			case got := <-capture.dsrs:
				t.Fatalf("non-accepted cleanup-only CSR dispatched DSR: %+v", got)
			default:
			}
		})
	}
}

func TestQueueCurrentS1ResetHandsRawCSRToCleanupBeforeCompletion(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	const remote = "192.0.2.230:36412"
	ue.Lock()
	ue.ENBGlobalID = remote
	ue.ENBS1APID = 230
	ue.S1AssociationEpoch = 4
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	value, _ := srv.pendingCreateSessions.Load(req.CorrelationID)
	owner := value.(*pendingCreateSession)

	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 4, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 230,
	}, "csr-reset-handoff")
	if !matched || deferred || resetDone == nil {
		t.Fatalf("Reset admission got matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset completion waited for raw S11 CSR")
	}
	if !owner.CleanupOnly || owner.UE != nil || owner.PendingPDN != nil || owner.resultLifetime != nil {
		t.Fatalf("Reset call site retained UE/S1 CSR owner: %+v", owner)
	}
	if current, ok := srv.pendingCreateSessions.Load(owner.CorrelationID); !ok || current != owner {
		t.Fatal("Reset call site discarded exact late-response correlation")
	}
	ue.Lock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1AssociationOperations != 0 {
		ue.Unlock()
		t.Fatal("Reset did not synchronously retire the exact current S1 binding")
	}
	ue.Unlock()

	resp := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: req.DefaultEBI, SGWC_TEID: 0x23002300,
	})
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, resp, nil)
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWAddress != req.SGWAddress || dsr.SGWC_TEID != resp.SGWC_TEID ||
			dsr.LocalS11TEID != req.LocalS11TEID || dsr.EBI != req.DefaultEBI {
			t.Fatalf("late CSR cleanup DSR lost exact owner: %+v", dsr)
		}
	case <-time.After(time.Second):
		t.Fatal("late accepted CSR did not dispatch detached DSR")
	}
}

func TestQueueCurrentS1ResetWaitsForAlreadyApplyingCSR(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	const remote = "192.0.2.231:36412"
	ue.Lock()
	ue.ENBGlobalID = remote
	ue.ENBS1APID = 231
	ue.S1AssociationEpoch = 5
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	timeout := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
	if !consumed || owner == nil || !owner.Applying {
		t.Fatalf("CSR claim got owner=%+v consumed=%v", owner, consumed)
	}

	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 5, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 231,
	}, "csr-applying-reset")
	if !matched || !deferred || resetDone == nil {
		t.Fatalf("Reset did not join applying CSR: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	if owner.CleanupOnly || owner.UE != ue || !owner.Applying {
		t.Fatalf("Reset partially detached applying CSR owner: %+v", owner)
	}
	select {
	case <-resetDone:
		t.Fatal("Reset crossed applying CSR operation")
	default:
	}
	srv.finishCreateSessionResult(owner)
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete after applying CSR released operation")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.S1AssociationOperations != 0 || ue.S1ResetPending || ue.ECMState != emm.ECMIdle {
		t.Fatalf("post-CSR Reset state ops=%d pending=%v ecm=%s", ue.S1AssociationOperations, ue.S1ResetPending, ue.ECMState)
	}
}

func TestS1ReplacementPartialResetHandsRawCSRToCleanupBeforePreAckRelease(t *testing.T) {
	const remote = "192.0.2.226:51388"
	srv, ue, writes, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv.s11 = capture
	ue.Lock()
	owner := &pendingCreateSession{
		CorrelationID: "s1-create-session/reset-bbm/a77/g59", UE: ue, MMEUEID: mmeID,
		ManagerLifetimeEpoch: ue.ManagerLifetimeEpoch(), AttachAttemptGeneration: 77,
		BindingGeneration: ue.S1BindingGeneration, APN: "ims", DefaultEBI: 6,
		SGWAddress: "192.0.2.9:2123", MMES11TEID: 0x77000006, Sequence: 77,
	}
	ue.Unlock()
	srv.pendingCreateSessions.Store(owner.CorrelationID, owner)

	beforeAck := make(chan struct{})
	resumeAck := make(chan struct{})
	srv.beforeS1ResetAcknowledge = func(gotRemote string, gotEpoch uint64) {
		if gotRemote != remote || gotEpoch != 0 {
			t.Fatalf("Reset Ack tuple=(%q,%d), want (%q,0)", gotRemote, gotEpoch, remote)
		}
		close(beforeAck)
		<-resumeAck
	}
	done := make(chan struct{})
	go func() {
		srv.handleReset(remote, &pdu.PDU{
			ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
			Criticality: aper.CriticalityReject,
		}, replacementPartialResetIEs(t, resetConnectionItem{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
		}))
		close(done)
	}()
	select {
	case <-beforeAck:
	case <-time.After(time.Second):
		t.Fatal("replacement Reset did not reach pre-Ack boundary")
	}
	if !owner.CleanupOnly || owner.UE != nil || owner.PendingPDN != nil || owner.resultLifetime != nil {
		t.Fatalf("replacement Reset retained raw CSR S1 owner: %+v", owner)
	}
	tx := srv.replacementForUE(ue)
	if tx == nil || !tx.ResetPreAckReleased || !tx.ResetAckPending {
		t.Fatalf("replacement Reset did not publish two-stage pre-Ack release: %+v", tx)
	}
	select {
	case raw := <-writes:
		t.Fatalf("S1 signalling crossed blocked Reset Acknowledge: %x", raw)
	default:
	}
	resp := &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: owner.DefaultEBI, SGWC_TEID: 0x77007700,
		Peer: owner.SGWAddress, SeqNum: owner.Sequence, RequestedSGWCTEID: owner.RequestedSGWCTEID,
		ExpectedMMES11TEID: owner.MMES11TEID, ResponseHeaderTEID: owner.MMES11TEID,
	}
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, resp, nil)
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWC_TEID != resp.SGWC_TEID || dsr.LocalS11TEID != owner.MMES11TEID || dsr.EBI != owner.DefaultEBI {
			t.Fatalf("pre-Ack late CSR cleanup DSR lost exact owner: %+v", dsr)
		}
	case <-time.After(time.Second):
		t.Fatal("pre-Ack late accepted CSR did not dispatch detached DSR")
	}
	close(resumeAck)
	ack := mustReceiveReplacementTest(t, writes, "Reset Acknowledge")
	msg, err := pdu.Decode(ack)
	if err != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("Reset Ack got %+v err=%v", msg, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("replacement Reset did not settle after Acknowledge")
	}
}

func TestResetHandoffIsAllOrNothingWhenCSRAlreadyApplying(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	firstValue, _ := srv.pendingCreateSessions.Load(req.CorrelationID)
	first := firstValue.(*pendingCreateSession)
	second := *first
	second.CorrelationID += "/second"
	second.Sequence++
	srv.pendingCreateSessions.Store(second.CorrelationID, &second)
	timeout := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	claimed, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
	if !consumed || claimed != first || !first.Applying {
		t.Fatalf("failed to create applying CSR owner: claimed=%+v consumed=%v", claimed, consumed)
	}

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	got := srv.preparePendingCreateSessionsForResetLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if got {
		t.Fatal("Reset handoff accepted while one CSR was applying")
	}
	if first.CleanupOnly || first.UE != ue || second.CleanupOnly || second.UE != ue {
		t.Fatalf("failed all-or-nothing handoff partially detached owners: first=%+v second=%+v", first, second)
	}
	srv.pendingCreateSessions.Delete(second.CorrelationID)
	srv.finishCreateSessionResult(first)
}

func TestResetBetweenCSRPublicationAndSequenceRegistrationFailsWireOwnerSafely(t *testing.T) {
	srv := newTestServer(&ownedCSRCapture{})
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	owner, err := srv.publishCreateSessionLocked(ue, nil, req)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if err != nil {
		t.Fatalf("publish CSR: %v", err)
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	prepared := srv.preparePendingCreateSessionsForResetLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if !prepared || !owner.CleanupOnly || owner.UE != nil {
		t.Fatalf("Reset did not detach pre-wire CSR: prepared=%v owner=%+v", prepared, owner)
	}
	if err := srv.registerCreateSessionSequence(owner, 1); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Fatalf("detached CSR sequence registration got %v", err)
	}
	srv.forgetCreateSessionOwner(owner)
}

func TestBeginAttachAttemptCannotDeleteApplyingCSROwner(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	timeout := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
	if !consumed || owner == nil || !owner.Applying {
		t.Fatalf("failed to claim CSR result: owner=%+v consumed=%v", owner, consumed)
	}
	ue.Lock()
	generation := ue.AttachAttemptGeneration
	ue.Unlock()
	if got := srv.beginAttachAttempt(ue); got != 0 {
		t.Fatalf("new attach crossed applying CSR owner: generation=%d", got)
	}
	ue.Lock()
	if ue.AttachAttemptGeneration != generation || ue.S1AssociationOperations != 1 {
		ue.Unlock()
		t.Fatalf("blocked attach mutated applying owner state: attach=%d ops=%d", ue.AttachAttemptGeneration, ue.S1AssociationOperations)
	}
	ue.Unlock()
	if current, ok := srv.pendingCreateSessions.Load(req.CorrelationID); !ok || current != owner {
		t.Fatal("blocked attach deleted applying CSR owner")
	}
	srv.finishCreateSessionResult(owner)
}

func TestTerminalRemovalBeforeCSRCallbackStillCleansLateAcceptedSession(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal Manager removal lost ownership")
	}
	value, exists := srv.pendingCreateSessions.Load(req.CorrelationID)
	owner, ownerOK := value.(*pendingCreateSession)
	if !exists || !ownerOK || !owner.CleanupOnly || owner.UE != nil {
		t.Fatalf("terminal removal did not retain pointer-free CSR tombstone: %+v", value)
	}
	resp := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: req.DefaultEBI, SGWC_TEID: 0xdecafbad,
	})
	srv.HandleCSRResult(owner.MMEUEID, owner.CorrelationID, resp, nil)
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWC_TEID != resp.SGWC_TEID || dsr.SGWAddress != req.SGWAddress || dsr.LocalS11TEID != req.LocalS11TEID {
			t.Fatalf("terminal late-CSR DSR lost exact owner: %+v", dsr)
		}
		srv.HandleDSRResult(owner.MMEUEID, dsr.CorrelationID, acceptedDetachedDSRResult(dsr, capture.nextDSRSeq), nil)
	case <-time.After(time.Second):
		t.Fatal("terminal late accepted CSR did not issue DSR")
	}
}

func TestAcceptedInitialCSRWithoutEBIPublishesExactDetachedDSR(t *testing.T) {
	capture := &ownedCSRCapture{dsrs: make(chan *gtpv2.DeleteSessionRequest, 1)}
	srv := newTestServer(capture)
	const remoteAddr = "192.0.2.212:36412"
	writes := setupSendCapture(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.ENBS1APID = 23
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	deliverOwnedInitialCSRForTest(t, srv, ue, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: 0, SGWC_TEID: 0xfeedbeef,
		SGWC_IP: net.ParseIP("127.0.0.1").To4(),
	}, nil)
	msg := readCapturedPDU(t, writes)
	nasPDU := decodeNASPDUFromPDU(t, msg)
	if len(nasPDU) < 3 || nasPDU[1] != emm.MsgAttachReject || nasPDU[2] != emm.CauseNetworkFailure {
		t.Fatalf("invalid accepted CSR NAS got %x", nasPDU)
	}
	select {
	case dsr := <-capture.dsrs:
		if dsr.SGWC_TEID != 0xfeedbeef || dsr.EBI != 5 || dsr.LocalS11TEID != 0x10000001 || dsr.SGWAddress != "192.0.2.1:2123" {
			t.Fatalf("invalid accepted CSR cleanup DSR got %+v", dsr)
		}
		srv.HandleDSRResult(ue.MMEUES1APID, dsr.CorrelationID, acceptedDetachedDSRResult(dsr, capture.nextDSRSeq), nil)
	case <-time.After(time.Second):
		t.Fatal("invalid accepted CSR did not dispatch cleanup DSR")
	}
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("invalid accepted CSR left UE indexed")
	}
}

func TestCreateSessionOwnerWrongEnvelopePreservedThenExactTimeoutClaims(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	seq := capture.nextSeq
	wrong := decorateCreateSessionResponseForTest(req, seq, &gtpv2.CreateSessionResponse{})
	wrong.Peer = "127.0.0.2:2123"
	if owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, wrong, errors.New("decode")); !consumed || owner != nil {
		t.Fatalf("wrong envelope claim got owner=%+v consumed=%v", owner, consumed)
	}
	if _, ok := srv.pendingCreateSessions.Load(req.CorrelationID); !ok {
		t.Fatal("wrong callback envelope consumed pending owner")
	}
	timeout := decorateCreateSessionResponseForTest(req, seq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	owner, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
	if !consumed || owner == nil {
		t.Fatalf("exact timeout claim got owner=%+v consumed=%v", owner, consumed)
	}
	srv.finishCreateSessionResult(owner)
}

func TestSecondaryPDNCreateSessionOwnerIsVisibleToBBMAndExactTimeoutClears(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := srv.ueManager.Allocate()
	pdn := &uecontext.PDNContext{
		APN: "ims", ProcedureTransactionID: 3, DefaultEBI: 6, State: "csr-sent",
		SGWAddress: "127.0.0.1:2123", SGWC_TEID: 0x303, LocalS11TEID: 0x404,
	}
	ue.Lock()
	ue.AttachAttemptGeneration = 4
	ue.S1BindingGeneration = 9
	ue.PendingPDN = pdn
	ue.Unlock()
	req := &gtpv2.CreateSessionRequest{
		SGWAddress: pdn.SGWAddress, SGWC_TEID: pdn.SGWC_TEID, LocalS11TEID: pdn.LocalS11TEID,
		APN: pdn.APN, DefaultEBI: pdn.DefaultEBI,
	}
	if err := srv.dispatchOwnedCreateSession(ue, pdn, req); err != nil {
		t.Fatalf("dispatch secondary CSR: %v", err)
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, reason := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || !strings.Contains(reason, "create-session") {
		t.Fatalf("BBM inventory got stable=%v reason=%q, want owned CSR block", stable, reason)
	}
	timeout := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	srv.HandleCSRResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingPDN != nil {
		t.Fatalf("secondary CSR timeout left PendingPDN %+v", ue.PendingPDN)
	}
	if _, exists := srv.pendingCreateSessions.Load(req.CorrelationID); exists {
		t.Fatal("secondary CSR timeout left immutable owner")
	}
}

func TestCreateSessionSendFailureRemovesOwner(t *testing.T) {
	capture := &ownedCSRCapture{sendErr: errors.New("blocked writer")}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err == nil || !strings.Contains(err.Error(), "blocked writer") {
		t.Fatalf("dispatch error got %v", err)
	}
	if _, exists := srv.pendingCreateSessions.Load(req.CorrelationID); exists {
		t.Fatal("send failure left Create Session owner")
	}
}

func TestCreateSessionClaimRemainsBBMVisibleUntilCallbackFinishes(t *testing.T) {
	capture := &ownedCSRCapture{}
	srv := newTestServer(capture)
	ue := prepareInitialCSROwnerTestUE(srv)
	req := initialCSRRequestForOwnerTest(ue)
	if err := srv.dispatchOwnedCreateSession(ue, nil, req); err != nil {
		t.Fatalf("dispatch CSR: %v", err)
	}
	timeout := decorateCreateSessionResponseForTest(req, capture.nextSeq, &gtpv2.CreateSessionResponse{})
	timeout.ResponseHeaderTEID = 0
	claimed := make(chan struct{})
	resume := make(chan struct{})
	srv.csrAfterResultClaim = func(*pendingCreateSession) {
		close(claimed)
		<-resume
	}
	done := make(chan struct{})
	go func() {
		srv.HandleCSRResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout"))
		close(done)
	}()
	mustReceiveReplacementTest(t, claimed, "exact CSR callback claim")
	current, ok := srv.pendingCreateSessions.Load(req.CorrelationID)
	owner, ownerOK := current.(*pendingCreateSession)
	if !ok || !ownerOK || owner == nil || !owner.Applying {
		t.Fatalf("claimed CSR owner disappeared before callback effects: %+v", current)
	}
	ue.Lock()
	operations := ue.S1AssociationOperations
	ue.Unlock()
	if operations != 1 {
		t.Fatalf("claimed CSR result owns %d S1 operations, want exactly one", operations)
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, reason := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || !strings.Contains(reason, "create-session") {
		t.Fatalf("BBM admitted during claimed CSR callback: stable=%v reason=%q", stable, reason)
	}
	if duplicate, consumed := srv.claimCreateSessionResult(ue.MMEUES1APID, req.CorrelationID, timeout, errors.New("timeout")); !consumed || duplicate != nil {
		t.Fatalf("duplicate callback stole applying owner: owner=%+v consumed=%v", duplicate, consumed)
	}
	if current, ok := srv.pendingCreateSessions.Load(req.CorrelationID); !ok || current != owner {
		t.Fatal("duplicate callback removed applying CSR owner")
	}
	ue.Lock()
	operations = ue.S1AssociationOperations
	ue.Unlock()
	if operations != 1 {
		t.Fatalf("duplicate callback changed CSR operation count to %d, want one", operations)
	}
	close(resume)
	mustReceiveReplacementTest(t, done, "CSR callback completion")
	if _, ok := srv.pendingCreateSessions.Load(req.CorrelationID); ok {
		t.Fatal("completed CSR callback leaked persistent owner")
	}
}

func TestCreateSessionResultOperationMakesTerminalRemovalWait(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.211:36412"
	writes := setupSendCapture(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.ENBS1APID = 22
	ue.AttachAttemptGeneration = 1
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	ue.APN = "internet"
	ue.DefaultEBI = 5
	ue.LocalS11TEID = 0x211
	ue.SGWAddress = "127.0.0.1:2123"
	ue.Unlock()
	markConnectedS1BindingForTest(ue)

	req := initialCSRRequestForOwnerTest(ue)
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	owner, err := srv.publishCreateSessionLocked(ue, nil, req)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if err != nil {
		t.Fatalf("publish Create Session owner: %v", err)
	}
	if err := srv.registerCreateSessionSequence(owner, 1); err != nil {
		t.Fatalf("register Create Session sequence: %v", err)
	}
	resp := decorateCreateSessionResponseForTest(req, 1, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted,
		EBI:   0,
	})

	claimed := make(chan struct{})
	resume := make(chan struct{})
	srv.csrAfterResultClaim = func(*pendingCreateSession) {
		close(claimed)
		<-resume
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.HandleCSRResult(ue.MMEUES1APID, owner.CorrelationID, resp, nil)
		close(callbackDone)
	}()
	mustReceiveReplacementTest(t, claimed, "Create Session result operation claim")

	ue.Lock()
	operations := ue.S1AssociationOperations
	ue.Unlock()
	if operations != 1 {
		t.Fatalf("claimed CSR result owns %d S1 operations, want one", operations)
	}
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.HandleNetworkDetach(ue) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("terminal removal did not publish while CSR result was admitted")
	}
	select {
	case <-removeDone:
		t.Fatal("terminal removal crossed admitted CSR result operation")
	default:
	}

	close(resume)
	msg := readCapturedPDU(t, writes)
	nasPDU := decodeNASPDUFromPDU(t, msg)
	if len(nasPDU) < 3 || nasPDU[1] != emm.MsgAttachReject || nasPDU[2] != emm.CauseNetworkFailure {
		t.Fatalf("terminal CSR result NAS got %x, want Attach Reject/network failure", nasPDU)
	}
	mustReceiveReplacementTest(t, callbackDone, "Create Session result completion")
	if !mustReceiveReplacementTest(t, removeDone, "terminal Manager removal") {
		t.Fatal("terminal Manager removal lost ownership")
	}
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("terminal Manager removal left CSR owner indexed")
	}
	ue.Lock()
	operations = ue.S1AssociationOperations
	ue.Unlock()
	if operations != 0 {
		t.Fatalf("completed CSR result leaked %d S1 operations", operations)
	}
	if _, ok := srv.pendingCreateSessions.Load(owner.CorrelationID); ok {
		t.Fatal("completed CSR result leaked immutable owner")
	}
}
