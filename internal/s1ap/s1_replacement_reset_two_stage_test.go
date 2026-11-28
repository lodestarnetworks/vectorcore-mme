// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func replacementPartialResetIEs(t *testing.T, item resetConnectionItem) []pdu.ProtocolIE {
	t.Helper()
	value, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{item}})
	if err != nil {
		t.Fatal(err)
	}
	return []pdu.ProtocolIE{
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: value},
	}
}

func TestS1ReplacementPartialResetReleasesExactResourcesBeforeAckAndFinalizesAfterAck(t *testing.T) {
	const remote = "192.0.2.226:51388"
	srv, ue, writes, mmeID, _, _ := startObservedServiceRequestReplacement(t)

	// A same-address newer association and reused eNB ID must not inherit the E1
	// Reset transition.
	e2 := srv.ueManager.Allocate()
	e2.Lock()
	e2.SetEMMState(emm.StateRegistered)
	e2.SetECMState(emm.ECMConnected)
	e2.ENBGlobalID = remote
	e2.S1AssociationEpoch = 1
	e2.ENBS1APID = 26
	e2.S1BindingGeneration = 91
	e2.S1BindingState = uecontext.S1BindingActive
	e2.Unlock()

	beforeAck := make(chan struct{})
	resumeAck := make(chan struct{})
	srv.beforeS1ResetAcknowledge = func(gotRemote string, gotEpoch uint64) {
		if gotRemote == remote && gotEpoch == 0 {
			close(beforeAck)
			<-resumeAck
		}
	}
	resetIEs := replacementPartialResetIEs(t, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
	})
	done := make(chan struct{})
	go func() {
		srv.handleReset(remote, &pdu.PDU{
			ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
			Criticality: aper.CriticalityReject, AssociationEpoch: 0,
		}, resetIEs)
		close(done)
	}()
	select {
	case <-beforeAck:
	case <-time.After(time.Second):
		t.Fatal("partial Reset did not reach the pre-Ack boundary")
	}

	select {
	case raw := <-writes:
		t.Fatalf("S1 signalling crossed the blocked Reset Acknowledge: %x", raw)
	default:
	}
	ue.Lock()
	preAckReleased := ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle &&
		ue.ENBGlobalID == "" && ue.S1AssociationEpoch == 0 && ue.ENBS1APID == 0 &&
		ue.S1BindingGeneration == 60 && ue.S1BindingState == uecontext.S1BindingReleased &&
		ueAccessPathsClearedLocked(ue)
	ue.Unlock()
	if !preAckReleased {
		t.Fatal("old S1 resources were not retired before Reset Acknowledge")
	}
	tx := srv.replacementForUE(ue)
	if tx == nil || tx.Phase != s1ReplacementOldTerminalDeferred || !tx.ResetAckPending ||
		!tx.ResetPreAckReleased || tx.Lifetime == nil {
		t.Fatalf("pre-Ack continuation owner not retained: %+v", tx)
	}
	if snapshot := srv.S1TupleInvariantSnapshot(); snapshot.PartialResetReservations != 1 {
		t.Fatalf("pre-Ack exact tuple reservation count=%d, want 1", snapshot.PartialResetReservations)
	}
	e2.Lock()
	e2Intact := e2.ENBGlobalID == remote && e2.S1AssociationEpoch == 1 && e2.ENBS1APID == 26 &&
		e2.S1BindingGeneration == 91 && e2.S1BindingState == uecontext.S1BindingActive
	e2.Unlock()
	if !e2Intact {
		t.Fatal("E1 partial Reset mutated same-address E2 owner")
	}

	close(resumeAck)
	raw := mustReceiveReplacementTest(t, writes, "Reset Acknowledge")
	msg, err := pdu.Decode(raw)
	if err != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("post-barrier PDU got %+v err=%v, want Reset Acknowledge", msg, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("partial Reset did not finalize after confirmed Acknowledge")
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("confirmed Reset Acknowledge left replacement phase %d", tx.Phase)
	}
	if snapshot := srv.S1TupleInvariantSnapshot(); snapshot.PartialResetReservations != 0 {
		t.Fatalf("confirmed Reset Acknowledge left reservations: %+v", snapshot)
	}
	if lease, ok := srv.ueManager.AcquireLifetime(ue); !ok {
		t.Fatal("post-Ack retained context still has a replacement lifetime owner")
	} else {
		lease.Release()
	}
}

func TestS1ReplacementPartialResetAckFailureTerminallySettlesAfterReservationRelease(t *testing.T) {
	const remote = "192.0.2.226:51388"
	srv, ue, writes, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	preAckObserved := false
	srv.beforeS1ResetAcknowledge = func(gotRemote string, gotEpoch uint64) {
		if gotRemote != remote || gotEpoch != 0 {
			t.Fatalf("pre-Ack hook tuple=(%q,%d), want (%q,0)", gotRemote, gotEpoch, remote)
		}
		ue.Lock()
		preAckObserved = ue.ENBGlobalID == "" && ue.S1AssociationEpoch == 0 && ue.ENBS1APID == 0 &&
			ue.S1BindingGeneration == 60 && ueAccessPathsClearedLocked(ue)
		ue.Unlock()
		// Force the exact confirmed Acknowledge submission to fail after the
		// pre-Ack resource transition has linearised.
		srv.sends.Delete(remote)
	}
	srv.handleReset(remote, &pdu.PDU{
		ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
		Criticality: aper.CriticalityReject, AssociationEpoch: 0,
	}, replacementPartialResetIEs(t, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
	}))
	if !preAckObserved {
		t.Fatal("failed Reset Acknowledge path did not release exact S1 resources first")
	}
	select {
	case raw := <-writes:
		t.Fatalf("failed Reset Acknowledge path emitted unexpected PDU: %x", raw)
	default:
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("failed Reset Acknowledge left replacement phase %d", tx.Phase)
	}
	if snapshot := srv.S1TupleInvariantSnapshot(); snapshot.PartialResetReservations != 0 {
		t.Fatalf("failed Reset Acknowledge left exact reservation: %+v", snapshot)
	}
	ue.Lock()
	terminal := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" && ue.S1AssociationEpoch == 0 &&
		ue.ENBS1APID == 0 && ue.S1BindingState == uecontext.S1BindingReleased &&
		ue.EMMState == emm.StateDeregisteredInitiated
	ue.Unlock()
	if !terminal {
		t.Fatal("failed Reset Acknowledge did not enter exact terminal cleanup")
	}
}

func TestS1ReplacementPartialResetAckHandsOffToPendingRABR(t *testing.T) {
	const remote = "192.0.2.226:51388"
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	writes := setupSendCapture(srv, remote)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, remote)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 28
	temp.ENBGlobalID = remote
	temp.Unlock()
	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	t.Cleanup(func() { srv.abortS1ReplacementsForAssociation(remote, "test-cleanup") })
	if raw := mustReceiveReplacementTest(t, writes, "temporary tuple release"); func() bool {
		msg, err := pdu.Decode(raw)
		return err == nil && msg.ProcedureCode == pdu.ProcUEContextRelease
	}() == false {
		t.Fatalf("first collision PDU was not temporary Release: %x", raw)
	}
	call := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR request")
	if tx := srv.replacementForUE(ue); tx == nil || tx.Phase != s1ReplacementWaitingRABR {
		t.Fatalf("replacement not waiting for exact RABR: %+v", tx)
	}

	beforeAck := make(chan struct{})
	resumeAck := make(chan struct{})
	srv.beforeS1ResetAcknowledge = func(string, uint64) {
		close(beforeAck)
		<-resumeAck
	}
	resetDone := make(chan struct{})
	resetIEs := replacementPartialResetIEs(t, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
	})
	go func() {
		srv.handleReset(remote, &pdu.PDU{
			ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
			Criticality: aper.CriticalityReject,
		}, resetIEs)
		close(resetDone)
	}()
	select {
	case <-beforeAck:
	case <-time.After(time.Second):
		t.Fatal("pending-RABR Reset did not reach Ack boundary")
	}
	ue.Lock()
	preAckReleased := ue.ENBGlobalID == "" && ue.ENBS1APID == 0 && ue.S1BindingGeneration == 60 &&
		ueAccessPathsClearedLocked(ue)
	ue.Unlock()
	tx := srv.replacementForUE(ue)
	if !preAckReleased || tx == nil || tx.Phase != s1ReplacementWaitingRABR ||
		!tx.ResetAckPending || !tx.ResetPreAckReleased {
		t.Fatalf("pending-RABR pre-Ack state released=%v tx=%+v", preAckReleased, tx)
	}

	close(resumeAck)
	ack := mustReceiveReplacementTest(t, writes, "pending-RABR Reset Acknowledge")
	msg, err := pdu.Decode(ack)
	if err != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("pending-RABR Ack got %+v err=%v", msg, err)
	}
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset handler did not return after Ack")
	}
	tx = srv.replacementForUE(ue)
	if tx == nil || tx.Phase != s1ReplacementWaitingRABR || tx.ResetAckPending {
		t.Fatalf("Ack did not hand continuation to pending RABR: %+v", tx)
	}

	mock.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
	deadline := time.After(time.Second)
	for srv.replacementForUE(ue) != nil {
		select {
		case <-deadline:
			t.Fatal("accepted post-Ack RABR did not finalize retained idle")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	ue.Lock()
	retained := ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle &&
		ue.ENBGlobalID == "" && ue.ENBS1APID == 0 && ue.S1BindingGeneration == 60 &&
		ueAccessPathsClearedLocked(ue)
	ue.Unlock()
	if !retained {
		t.Fatal("post-Ack accepted RABR did not preserve retained idle state")
	}
}

func TestS1ReplacementResetFailCloseIsStickyAcrossDuplicateAssociationDisconnect(t *testing.T) {
	const remote = "192.0.2.226:51388"
	tests := []struct {
		name       string
		item       func(uint32) resetConnectionItem
		failAck    bool
		expectAck  bool
		failClosed bool
	}{
		{
			name: "ack-failure",
			item: func(mmeID uint32) resetConnectionItem {
				return resetConnectionItem{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26}
			},
			failAck: true, failClosed: true,
		},
		{
			name: "ambiguous-mme-only",
			item: func(mmeID uint32) resetConnectionItem {
				return resetConnectionItem{HasMMEUEID: true, MMEUEID: mmeID}
			},
			expectAck: true, failClosed: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := newReplacementOwnedS11(srv)
			mock.autoRABR = false
			srv.s11 = mock
			writes := setupSendCapture(srv, remote)
			ue, mmec, mtmsi := makeRegisteredIdleUE(srv, remote)
			configureReplacementPDN(t, srv, ue)
			ue.Lock()
			ue.SetECMState(emm.ECMConnected)
			ue.ENBS1APID = 26
			ue.S1BindingGeneration = 59
			ue.S1BindingState = uecontext.S1BindingActive
			mmeID := ue.MMEUES1APID
			ue.Unlock()

			// Same-address E2 deliberately reuses the numeric eNB ID. E1 Reset and
			// duplicate E1 disconnect processing must never mutate this owner.
			e2 := srv.ueManager.Allocate()
			e2.Lock()
			e2.SetEMMState(emm.StateRegistered)
			e2.SetECMState(emm.ECMConnected)
			e2.ENBGlobalID = remote
			e2.S1AssociationEpoch = 1
			e2.ENBS1APID = 26
			e2.S1BindingGeneration = 91
			e2.S1BindingState = uecontext.S1BindingActive
			e2.Unlock()

			temp := srv.ueManager.Allocate()
			temp.Lock()
			temp.ENBS1APID = 28
			temp.ENBGlobalID = remote
			temp.Unlock()
			srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
			if raw := mustReceiveReplacementTest(t, writes, "temporary tuple release"); func() bool {
				msg, err := pdu.Decode(raw)
				return err == nil && msg.ProcedureCode == pdu.ProcUEContextRelease
			}() == false {
				t.Fatalf("first collision PDU was not temporary Release: %x", raw)
			}
			call := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR request")

			if tc.failAck {
				srv.beforeS1ResetAcknowledge = func(string, uint64) {
					// Lose the exact legacy test transport after pre-Ack release so
					// confirmed Reset Acknowledge submission fails deterministically.
					srv.sends.Delete(remote)
				}
			}
			srv.handleReset(remote, &pdu.PDU{
				ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
				Criticality: aper.CriticalityReject,
			}, replacementPartialResetIEs(t, tc.item(mmeID)))
			if tc.expectAck {
				ack := mustReceiveReplacementTest(t, writes, "Reset Acknowledge")
				msg, err := pdu.Decode(ack)
				if err != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
					t.Fatalf("Reset Acknowledge got %+v err=%v", msg, err)
				}
			} else {
				select {
				case raw := <-writes:
					t.Fatalf("failed Reset Acknowledge emitted unexpected PDU: %x", raw)
				default:
				}
			}

			srv.s1ReplacementMu.Lock()
			tx := srv.s1Replacements[ue]
			beforeDuplicateSticky := tx != nil && !tx.ResetAckPending && tx.ResetAckFailed &&
				(!tc.failClosed || tx.ResetFailClosed)
			srv.s1ReplacementMu.Unlock()
			if !beforeDuplicateSticky {
				t.Fatalf("Reset did not publish sticky terminal outcome before duplicate disconnect: %+v", tx)
			}

			// Repeated socket teardown used to clear ResetAckFailed here. A late
			// accepted RABR would then incorrectly converge the UE to retained idle.
			srv.abortS1ReplacementsForAssociationEpoch(remote, 0, "duplicate-disconnect-one")
			srv.abortS1ReplacementsForAssociationEpoch(remote, 0, "duplicate-disconnect-two")
			srv.s1ReplacementMu.Lock()
			tx = srv.s1Replacements[ue]
			afterDuplicateSticky := tx != nil && tx.ResetAckFailed &&
				(!tc.failClosed || tx.ResetFailClosed)
			srv.s1ReplacementMu.Unlock()
			if !afterDuplicateSticky {
				t.Fatalf("duplicate disconnect cleared sticky Reset failure: %+v", tx)
			}

			mock.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
			deadline := time.After(time.Second)
			for srv.replacementForUE(ue) != nil {
				select {
				case <-deadline:
					t.Fatal("late accepted RABR did not enter terminal cleanup")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			_ = mustReceiveReplacementTest(t, mock.dsrCalls, "fail-closed owned DSR")
			ue.Lock()
			terminal := ue.EMMState == emm.StateDeregisteredInitiated && ue.ECMState == emm.ECMIdle &&
				ue.ENBGlobalID == "" && ue.S1AssociationEpoch == 0 && ue.ENBS1APID == 0 &&
				ue.S1BindingState == uecontext.S1BindingReleased && ue.ImplicitDetachCleanupStarted
			ue.Unlock()
			if !terminal {
				t.Fatal("sticky Reset failure was converted into retained idle")
			}
			e2.Lock()
			e2Intact := e2.ENBGlobalID == remote && e2.S1AssociationEpoch == 1 && e2.ENBS1APID == 26 &&
				e2.S1BindingGeneration == 91 && e2.S1BindingState == uecontext.S1BindingActive
			e2.Unlock()
			if !e2Intact {
				t.Fatal("duplicate E1 disconnect mutated same-address E2 owner")
			}
		})
	}
}

func TestS1ReplacementReleasedAccessOwnerRequiresZeroReleaseCause(t *testing.T) {
	ue := &uecontext.Context{}
	ue.SetECMState(emm.ECMIdle)
	ue.MMEUES1APID = 41
	ue.S1BindingGeneration = 8
	ue.S1BindingState = uecontext.S1BindingReleased
	tx := &s1ReplacementTransaction{
		Old: s1AccessTuple{MMEID: 41}, Incoming: s1AccessTuple{Generation: 8},
	}
	if !s1ReplacementReleasedAccessOwnedLocked(ue, tx) {
		t.Fatal("canonical released-access owner was rejected")
	}
	for _, test := range []struct {
		name  string
		group uint8
		value uint8
	}{
		{name: "stale-group", group: uint8(ies.CauseGroupNAS)},
		{name: "stale-value", value: ies.CauseNASDetach},
		{name: "stale-pair", group: uint8(ies.CauseGroupNAS), value: ies.CauseNASDetach},
	} {
		t.Run(test.name, func(t *testing.T) {
			ue.S1ReleaseCauseGroup = test.group
			ue.S1ReleaseCauseValue = test.value
			if s1ReplacementReleasedAccessOwnedLocked(ue, tx) {
				t.Fatal("released-access owner accepted stale Release cause")
			}
			ue.S1ReleaseCauseGroup = 0
			ue.S1ReleaseCauseValue = 0
		})
	}
}

func TestS1ReplacementStickyResetFailureBlocksAssociationTerminalRetainedIdle(t *testing.T) {
	const remote = "192.0.2.226:51388"
	srv, ue, _, _, _, _ := startObservedServiceRequestReplacement(t)
	tx := srv.replacementForUE(ue)
	if tx == nil || tx.Phase != s1ReplacementWaitingOldTerminal {
		t.Fatalf("replacement not waiting for old terminal: %+v", tx)
	}

	// Model the narrow ordering after a failed Reset Ack has latched but before
	// a duplicate association-disconnect observes the old tuple. The disconnect
	// drives phase Committing and invokes the sole retained-idle finalizer.
	srv.s1ReplacementMu.Lock()
	tx.ResetAckFailed = true
	srv.s1ReplacementMu.Unlock()
	srv.abortS1ReplacementsForAssociationEpoch(remote, 0, "post-reset-duplicate-disconnect")

	if got := srv.replacementForUE(ue); got != nil {
		t.Fatalf("sticky Reset failure left replacement owner: %+v", got)
	}
	_ = mustReceiveReplacementTest(t, srv.s11.(*replacementOwnedS11).dsrCalls, "sticky-failure owned DSR")
	ue.Lock()
	terminal := ue.EMMState == emm.StateDeregisteredInitiated && ue.ECMState == emm.ECMIdle &&
		ue.S1BindingState == uecontext.S1BindingReleased && ue.ImplicitDetachCleanupStarted
	ue.Unlock()
	if !terminal {
		t.Fatal("association terminal converted a sticky Reset failure into retained idle")
	}
}
