// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func configureBBMConnectedOwner(t *testing.T, srv *Server, addr string, enbID uint32, generation uint64) (*uecontext.Context, uint8, uint32) {
	t.Helper()
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDNWithLocalTEID(t, srv, ue, 0x11000000|enbID)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = enbID
	ue.ENBGlobalID = addr
	ue.S1AssociationEpoch = srv.currentAssociationEpoch(addr)
	ue.S1BindingGeneration = generation
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	return ue, mmec, mtmsi
}

func requireBBMRelease(t *testing.T, ch <-chan []byte, wantMME, wantENB uint32, what string) {
	t.Helper()
	raw := mustReceiveReplacementTest(t, ch, what)
	msg, err := pdu.Decode(raw)
	if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("%s got msg=%+v err=%v, want UE Context Release", what, msg, err)
	}
	gotMME, gotENB := decodeUES1APIDsFromReleaseCommand(t, msg)
	if gotMME != wantMME || gotENB != wantENB {
		t.Fatalf("%s IDs=(%d,%d), want (%d,%d)", what, gotMME, gotENB, wantMME, wantENB)
	}
}

// A cause-16 DDN Ack for an ECM-connected UE is a delivery promise. Keep the
// connected access path owned until that Ack has actually been submitted, so
// BBM cannot clear the same S1-U endpoints in the validation-to-send window.
func TestBBMWaitsForConnectedDDNAcceptedAckDispatch(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	srv.s11 = mock
	const addr = "192.0.2.235:36412"
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 31, 58)
	ue.Lock()
	pdn := ue.PDNs["internet"]
	pdn.ENBU_TEID = 0x31313131
	pdn.ENBU_IP = net.ParseIP("192.0.2.31").To4()
	localTEID := pdn.LocalS11TEID
	ebi := pdn.DefaultEBI
	peer := pdn.SGWAddress
	ue.Unlock()

	reached := make(chan struct{})
	resume := make(chan struct{})
	srv.ddnBeforeConnectedAckDispatch = func(*uecontext.Context) {
		close(reached)
		<-resume
	}
	done := make(chan struct{})
	go func() {
		srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
			TEID: localTEID, SeqNum: 0x005501, EBI: &ebi,
		})
		close(done)
	}()
	mustReceiveReplacementTest(t, reached, "connected DDN acknowledgement admission")
	ue.Lock()
	if got := ue.S1DDNDispatchOperations; got != 1 {
		ue.Unlock()
		t.Fatalf("connected DDN dispatch operations got %d, want 1", got)
	}
	ue.Unlock()

	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 0, addr
	temp.Unlock()
	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             ue,
		TempUE:         temp,
		NASPDU:         []byte{1, 2, 3},
		Bearers:        []BearerInfo{{EBI: ebi}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err == nil || reserved || duplicate {
		t.Fatalf("BBM crossed connected DDN Ack dispatch: reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("blocked connected DDN Ack left a replacement owner")
	}
	select {
	case call := <-mock.rabrCalls:
		t.Fatalf("blocked connected DDN Ack allowed RABR: %+v", call)
	default:
	}

	close(resume)
	mustReceiveReplacementTest(t, done, "connected DDN acknowledgement completion")
	ue.Lock()
	if got := ue.S1DDNDispatchOperations; got != 0 {
		ue.Unlock()
		t.Fatalf("connected DDN dispatch admission leaked: %d", got)
	}
	ue.Unlock()
	mock.mu.Lock()
	acks := append([]ddnAckCall(nil), mock.ackCalls...)
	mock.mu.Unlock()
	if len(acks) != 1 || acks[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("connected DDN acknowledgement got %+v", acks)
	}
}

// A Release Complete can race the unlocked submission window after the last
// owned RABR accepts. The terminal event must cancel the claimed command, even
// when an exact eNB Release Request joins the same transaction in that window.
// This reproduces the production cause-21 ordering without relying on sleeps.
func TestBBMExactOldTerminalCancelsClaimedReleaseAfterJoinedRequest(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.236:36412"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 0, 59)
	ue.Lock()
	oldMME := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	tempMME := temp.MMEUES1APID
	temp.ENBS1APID, temp.ENBGlobalID = 28, addr
	temp.Unlock()

	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             ue,
		TempUE:         temp,
		NASPDU:         []byte{1, 2, 3},
		Bearers:        []BearerInfo{{EBI: ue.DefaultEBI}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved || duplicate {
		t.Fatalf("reserve replacement: reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	requireBBMRelease(t, ch, tempMME, 28, "temporary collision release")
	rabr := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR")

	claimed := make(chan struct{})
	resume := make(chan struct{})
	srv.s1ReplacementBeforeOldReleaseDispatch = func(*s1ReplacementTransaction) {
		close(claimed)
		<-resume
	}
	callbackDone := make(chan struct{})
	go func() {
		mock.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
		close(callbackDone)
	}()
	mustReceiveReplacementTest(t, claimed, "claimed old release dispatch")

	// The eNB's exact request joins but cannot create a second sender or bypass
	// the already-linearized RABR barrier.
	srv.handleUEContextReleaseRequest(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(oldMME)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 21)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("joined request emitted Release Command before dispatch owner resumed: %x", raw)
	default:
	}

	old := s1AccessTuple{Remote: addr, MMEID: oldMME, HasMMEID: true, ENBID: 0, HasENBID: true, Generation: 59}
	if !srv.noteS1ReplacementOldTerminal(old, "release-complete", false) {
		t.Fatal("exact present-zero old terminal was not consumed")
	}
	close(resume)
	mustReceiveReplacementTest(t, callbackDone, "cancelled release dispatcher")
	select {
	case raw := <-ch:
		t.Fatalf("stale old Release Command escaped after terminal convergence: %x", raw)
	default:
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("terminal convergence left BBM transaction: %+v", tx)
	}
	ue.Lock()
	ecm, remote, enb, binding := ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingState
	ue.Unlock()
	if ecm != emm.ECMIdle || remote != "" || enb != 0 || binding != uecontext.S1BindingReleased {
		t.Fatalf("terminal winner did not publish retained idle state: ecm=%s remote=%q enb=%d binding=%s",
			ecm, remote, enb, binding)
	}
}

func TestBBMOldReleaseSubmissionWinsBeforeExactTerminal(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.237:36412"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 31, 61)
	ue.Lock()
	oldMME := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	tempMME := temp.MMEUES1APID
	temp.ENBS1APID, temp.ENBGlobalID = 0, addr
	temp.Unlock()
	reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             ue,
		TempUE:         temp,
		NASPDU:         []byte{4, 5, 6},
		Bearers:        []BearerInfo{{EBI: ue.DefaultEBI}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved {
		t.Fatalf("reserve replacement: reserved=%v err=%v", reserved, err)
	}
	requireBBMRelease(t, ch, tempMME, 0, "present-zero temporary release")
	rabr := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR")

	sending := make(chan struct{})
	allowSend := make(chan struct{})
	terminalAtFence := make(chan struct{})
	srv.s1ReplacementOldReleaseSending = func(*s1ReplacementTransaction) {
		close(sending)
		<-allowSend
	}
	srv.s1ReplacementBeforeOldTerminalFence = func(*s1ReplacementTransaction) {
		close(terminalAtFence)
	}
	callbackDone := make(chan struct{})
	go func() {
		mock.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
		close(callbackDone)
	}()
	mustReceiveReplacementTest(t, sending, "old release wire-fence owner")
	terminalDone := make(chan bool, 1)
	go func() {
		terminalDone <- srv.noteS1ReplacementOldTerminal(s1AccessTuple{
			Remote: addr, MMEID: oldMME, HasMMEID: true,
			ENBID: 31, HasENBID: true, Generation: 61,
		}, "release-complete", false)
	}()
	mustReceiveReplacementTest(t, terminalAtFence, "terminal waiting behind release submission")
	if tx := srv.replacementForUE(ue); tx == nil || tx.Phase != s1ReplacementWaitingOldTerminal {
		t.Fatalf("terminal crossed active release submission fence: %+v", tx)
	}
	close(allowSend)
	mustReceiveReplacementTest(t, callbackDone, "old release submission")
	requireBBMRelease(t, ch, oldMME, 31, "old release before terminal")
	if !mustReceiveReplacementTest(t, terminalDone, "exact terminal after release submission") {
		t.Fatal("exact terminal was not consumed")
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("post-send terminal left BBM transaction: %+v", tx)
	}
}

func TestBBMOldReleaseSubmissionFailureForcesOwnedCleanAttach(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.238:36412"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 32, 63)
	temp := srv.ueManager.Allocate()
	temp.Lock()
	tempMME := temp.MMEUES1APID
	temp.ENBS1APID, temp.ENBGlobalID = 33, addr
	temp.Unlock()
	reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             ue,
		TempUE:         temp,
		NASPDU:         []byte{7, 8, 9},
		Bearers:        []BearerInfo{{EBI: ue.DefaultEBI}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved {
		t.Fatalf("reserve replacement: reserved=%v err=%v", reserved, err)
	}
	requireBBMRelease(t, ch, tempMME, 33, "temporary release")
	rabr := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR")
	// Fail the exact post-RABR old-command submission. The transaction must
	// take its bounded DSR/clean-attach terminal, never restore old active state.
	srv.sends.Delete(addr)
	mock.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("release submission failure left BBM barrier: %+v", tx)
	}
	ue.Lock()
	state, ecm, remote, enb := ue.S1BindingState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID
	cleanup := ue.ImplicitDetachCleanupStarted
	ue.Unlock()
	if state != uecontext.S1BindingReleased || ecm != emm.ECMIdle || remote != "" || enb != 0 || !cleanup {
		t.Fatalf("release failure did not force clean attach: binding=%s ecm=%s remote=%q enb=%d cleanup=%v",
			state, ecm, remote, enb, cleanup)
	}
	_ = mustReceiveReplacementTest(t, mock.dsrCalls, "release-failure owned DSR")
}

func TestBBMAuthenticatedServiceRequestContainsSameNumericENBIDIncludingZero(t *testing.T) {
	for _, enbID := range []uint32{0, 26} {
		t.Run(fmt.Sprintf("enb-id-%d", enbID), func(t *testing.T) {
			srv := newTAUTestServer()
			mock := newReplacementOwnedS11(srv)
			srv.s11 = mock
			const addr = "192.0.2.234:36412"
			ch := setupSendCapture(srv, addr)
			ue, mmec, mtmsi := configureBBMConnectedOwner(t, srv, addr, enbID, 9)
			temp := srv.ueManager.Allocate()
			temp.Lock()
			tempMME := temp.MMEUES1APID
			temp.ENBS1APID, temp.ENBGlobalID = enbID, addr
			temp.Unlock()

			srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
			requireBBMRelease(t, ch, tempMME, enbID, "temporary same-ID release")
			ue.Lock()
			oldMME := ue.MMEUES1APID
			ue.Unlock()
			requireBBMRelease(t, ch, oldMME, enbID, "post-RABR old release")
			if tempMME == oldMME {
				t.Fatal("temporary and retained MME IDs unexpectedly alias")
			}
			if tx := srv.replacementForUE(ue); tx == nil || tx.Phase != s1ReplacementWaitingOldTerminal {
				t.Fatalf("same numeric eNB ID bypassed BBM: %+v", tx)
			}
			srv.abortS1ReplacementsForAssociation(addr, "test-cleanup")
		})
	}
}

func TestBBMAuthenticatedTAUContainsSameNumericENBIDIncludingZero(t *testing.T) {
	for _, enbID := range []uint32{0, 44} {
		t.Run(fmt.Sprintf("enb-id-%d", enbID), func(t *testing.T) {
			srv := newTAUTestServer()
			mock := newReplacementOwnedS11(srv)
			srv.s11 = mock
			const addr = "192.0.2.235:36412"
			ch := setupSendCapture(srv, addr)
			ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
			ue.Lock()
			ue.SGWC_TEID = 0x4205
			ue.SGWU_TEID = 0x5205
			ue.SGWU_IP = net.ParseIP("198.51.100.42").To4()
			ue.ENBS1APID = enbID
			ue.S1BindingGeneration = 11
			ue.S1BindingState = uecontext.S1BindingActive
			ue.Unlock()
			configureReplacementPDN(t, srv, ue)
			temp := srv.ueManager.Allocate()
			temp.Lock()
			tempMME := temp.MMEUES1APID
			temp.ENBS1APID, temp.ENBGlobalID = enbID, addr
			temp.Unlock()
			nasPDU := buildProtectedNullTAUNASPDU(t, ue, emm.EPSUpdateTypePeriodic, false, guti, 1)

			srv.handleIdleTAUMessage(temp, nil, nasPDU)
			requireBBMRelease(t, ch, tempMME, enbID, "authenticated TAU temporary release")
			ue.Lock()
			oldMME := ue.MMEUES1APID
			ulCount := uint32(ue.ULNASCount)
			ue.Unlock()
			requireBBMRelease(t, ch, oldMME, enbID, "authenticated TAU old release")
			if ulCount != 0 {
				t.Fatalf("BBM lower-layer containment consumed UL COUNT: %d", ulCount)
			}
			if tx := srv.replacementForUE(ue); tx == nil || tx.Phase != s1ReplacementWaitingOldTerminal {
				t.Fatalf("authenticated same-ID TAU bypassed BBM: %+v", tx)
			}
			srv.abortS1ReplacementsForAssociation(addr, "test-cleanup")
		})
	}
}

func TestBBMPlainAndBadMACTAUCannotMutateConnectedOwner(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protected bool
	}{
		{name: "plain"},
		{name: "bad-mac", protected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := newReplacementOwnedS11(srv)
			mock.autoRABR = false
			srv.s11 = mock
			const addr = "192.0.2.236:36412"
			ch := setupSendCapture(srv, addr)
			ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
			ue.Lock()
			ue.ENBS1APID = 31
			ue.S1BindingGeneration = 60
			ue.S1BindingState = uecontext.S1BindingActive
			oldMME := ue.MMEUES1APID
			oldUL, oldDL := ue.ULNASCount, ue.DLNASCount
			ue.Unlock()
			temp := srv.ueManager.Allocate()
			temp.Lock()
			tempMME := temp.MMEUES1APID
			temp.ENBS1APID, temp.ENBGlobalID = 0, addr
			temp.Unlock()
			nasPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti)
			if tc.protected {
				nasPDU = buildProtectedNullTAUNASPDU(t, ue, emm.EPSUpdateTypePeriodic, false, guti, 1)
				nasPDU[1] ^= 0x80
			}

			srv.handleIdleTAUMessage(temp, nil, nasPDU)
			requireBBMRelease(t, ch, tempMME, 0, tc.name+" temporary release")
			select {
			case extra := <-ch:
				t.Fatalf("%s TAU emitted extra NAS/S1 PDU: %x", tc.name, extra)
			default:
			}
			select {
			case call := <-mock.rabrCalls:
				t.Fatalf("%s TAU started RABR without authentication: %+v", tc.name, call)
			default:
			}
			ue.Lock()
			defer ue.Unlock()
			if ue.MMEUES1APID != oldMME || ue.ENBS1APID != 31 || ue.ENBGlobalID != addr ||
				ue.S1BindingGeneration != 60 || ue.ECMState != emm.ECMConnected ||
				ue.ULNASCount != oldUL || ue.DLNASCount != oldDL {
				t.Fatalf("%s TAU mutated retained owner: mme=%d enb=%d remote=%q generation=%d ecm=%s ul=%d dl=%d",
					tc.name, ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID, ue.S1BindingGeneration,
					ue.ECMState, ue.ULNASCount, ue.DLNASCount)
			}
		})
	}
}

func TestBBMReleaseFailureWithAdoptedWakeForcesCleanAttachWithoutRABR(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.237:36412"
	full := make(chan []byte, 1)
	full <- []byte("occupy-send-queue")
	srv.enbs.Store(addr, &ENBContext{RemoteAddr: addr, SetupComplete: true})
	srv.sends.Store(addr, (chan<- []byte)(full))
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 31, 60)
	ue.Lock()
	wake := &uecontext.DDNPagingTransaction{ID: "wake-before-bbm", Status: uecontext.DDNPagingPagingSent, FirstDDNAt: time.Now()}
	ue.DDNPaging = wake
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 0, addr
	tempMME := temp.MMEUES1APID
	temp.Unlock()

	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
		NASPDU: []byte{1, 2, 3}, Bearers: []BearerInfo{{EBI: 5}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved || duplicate {
		t.Fatalf("release-failure reservation got reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	select {
	case call := <-mock.rabrCalls:
		t.Fatalf("temporary release failure still emitted RABR: %+v", call)
	default:
	}
	_ = mustReceiveReplacementTest(t, mock.dsrCalls, "owned terminal DSR")
	if _, ok := srv.ueManager.GetByMMEID(tempMME); !ok {
		t.Fatal("failed temporary release removed its tracked Manager owner")
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("temporary release failure left replacement barrier")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateDeregisteredInitiated || ue.ECMState != emm.ECMIdle ||
		ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || !ue.ImplicitDetachCleanupStarted {
		t.Fatalf("temporary release failure did not force clean attach: emm=%s ecm=%s remote=%q enb=%d cleanup=%v",
			ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.ImplicitDetachCleanupStarted)
	}
	if wake.Status != uecontext.DDNPagingFailed || wake.WakeDeferred {
		t.Fatalf("adopted wake not terminally failed: status=%s deferred=%v", wake.Status, wake.WakeDeferred)
	}
}

func TestBuildBBMRABRIncludesOwnedTunnelAcrossDisconnectStates(t *testing.T) {
	states := []string{
		"pdn-disconnect-requested",
		"pdn-disconnect-deactivate-sent",
		"pdn-disconnect-deactivate-accepted",
		"pdn-disconnect-erab-release-pending",
		"pdn-disconnect-erab-release-complete",
		"pdn-disconnect-delete-session-pending",
	}
	for _, state := range states {
		t.Run(state, func(t *testing.T) {
			ue := uecontext.NewContext(7)
			ue.LocalS11TEID = 0x7001
			ue.PDNs["ims"] = &uecontext.PDNContext{
				APN: "ims", DefaultEBI: 6, LocalS11TEID: 0x7001,
				SGWAddress: "192.0.2.70:2123", SGWC_TEID: 0x7006, State: state,
			}
			sessions, err := buildS1ReplacementRABRSessionsLocked(ue, nil)
			if err != nil {
				t.Fatalf("disconnect state %q lost owned RABR: %v", state, err)
			}
			if got := sessions[rabrSessionKey("192.0.2.70:2123", 0x7006)]; got == nil || got.DefaultEBI != 6 {
				t.Fatalf("disconnect state %q session got %+v", state, got)
			}
		})
	}
}

func TestDDNDispatchCompletionBelongsToAdmissionNotCurrentWake(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	srv.s11 = mock
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}
	const ownerAddr = "192.0.2.238:36412"
	ue, _, _ := makeRegisteredIdleUE(srv, ownerAddr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	plmn, _ := ies.EncodePLMN("001", "01")
	ue.TAI = &emm.TAI{TAC: 45}
	copy(ue.TAI.PLMN[:], plmn)
	ue.ReachabilityState = "reachable"
	pdn := ue.PDNs["internet"]
	ue.Unlock()
	_ = registerENBWithTAC(srv, "198.51.100.12:36412", 45)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv.ddnBeforePagingDispatch = func(_ *uecontext.Context, _ string) {
		once.Do(func() { close(entered); <-release })
	}
	done := make(chan struct{})
	ebi := pdn.DefaultEBI
	go func() {
		srv.HandleDownlinkDataNotification(pdn.SGWAddress, &gtpv2.DownlinkDataNotification{TEID: pdn.LocalS11TEID, SeqNum: 701, EBI: &ebi})
		close(done)
	}()
	mustReceiveReplacementTest(t, entered, "blocked paging dispatch")

	// The admitted paging send performs no work under the global replacement
	// mutex: an unrelated UE on the same server must be able to reserve its BBM
	// owner while UE A's transport is deliberately blocked.
	const otherAddr = "198.51.100.13:36412"
	otherCh := setupSendCapture(srv, otherAddr)
	otherUE, _, _ := configureBBMConnectedOwner(t, srv, otherAddr, 61, 3)
	otherTemp := srv.ueManager.Allocate()
	otherTemp.Lock()
	otherTempMME := otherTemp.MMEUES1APID
	otherTemp.ENBS1APID, otherTemp.ENBGlobalID = 62, otherAddr
	otherTemp.S1AssociationEpoch = srv.currentAssociationEpoch(otherAddr)
	otherTemp.Unlock()
	otherDone := make(chan error, 1)
	go func() {
		reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
			Procedure: s1ReplacementServiceRequest, UE: otherUE, TempUE: otherTemp,
			NASPDU: []byte{0x62}, Bearers: []BearerInfo{{EBI: 5}},
			Authentication: replacementAuthenticationSnapshotForTest(otherUE),
		}, srv.log)
		if err == nil && !reserved {
			err = fmt.Errorf("unrelated BBM was not reserved")
		}
		otherDone <- err
	}()
	if err := mustReceiveReplacementTest(t, otherDone, "unrelated UE BBM while paging blocked"); err != nil {
		t.Fatal(err)
	}
	requireBBMRelease(t, otherCh, otherTempMME, 62, "unrelated temporary release")
	otherUE.Lock()
	otherMME := otherUE.MMEUES1APID
	otherUE.Unlock()
	requireBBMRelease(t, otherCh, otherMME, 61, "unrelated old release")

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	wakeA := ue.DDNPaging
	// The exact ingress owner spans the accepted Ack and its Paging dispatch.
	// It must remain visible until the blocked transport returns and must not be
	// confused with the replacement wake installed below.
	if wakeA == nil || ue.S1DDNDispatchOperations != 1 {
		ue.Unlock()
		srv.s1ReplacementMu.Unlock()
		t.Fatalf("dispatch admission missing wake=%+v operations=%d", wakeA, ue.S1DDNDispatchOperations)
	}
	wakeA.Status = uecontext.DDNPagingFailed
	wakeB := &uecontext.DDNPagingTransaction{ID: "wake-b", Status: uecontext.DDNPagingPending, FirstDDNAt: time.Now()}
	ue.DDNPaging = wakeB
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	close(release)
	mustReceiveReplacementTest(t, done, "blocked paging completion")

	ue.Lock()
	defer ue.Unlock()
	if ue.S1DDNDispatchOperations != 0 {
		t.Fatalf("wake replacement leaked dispatch operations: %d", ue.S1DDNDispatchOperations)
	}
	if ue.DDNPaging != wakeB || wakeB.Status != uecontext.DDNPagingPending {
		t.Fatalf("wake A completion mutated replacement wake B: current=%+v B=%+v", ue.DDNPaging, wakeB)
	}
	srv.abortS1ReplacementsForAssociation(otherAddr, "test-cleanup")
}

func TestTemporaryReleaseTombstoneConsumesArbitrarilyLateExactTerminal(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.239:36412"
	ch := setupSendCapture(srv, addr)
	temp := srv.ueManager.Allocate()
	temp.Lock()
	tuple := s1AccessTuple{Remote: addr, MMEID: temp.MMEUES1APID, ENBID: 0, HasMMEID: true, HasENBID: true}
	temp.ENBGlobalID, temp.ENBS1APID = addr, 0
	temp.Unlock()
	if err := srv.releaseTemporaryS1Context(temp); err != nil {
		t.Fatal(err)
	}
	requireBBMRelease(t, ch, tuple.MMEID, 0, "temporary release")
	if !srv.noteS1ReplacementIncomingTerminal(tuple, "late-release-complete") ||
		!srv.noteS1ReplacementIncomingTerminal(tuple, "later-error-indication") {
		t.Fatal("process-lifetime temporary tuple quarantine did not consume exact late terminals")
	}
	wrong := tuple
	wrong.ENBID = 1
	if srv.noteS1ReplacementIncomingTerminal(wrong, "wrong-id") {
		t.Fatal("temporary tuple quarantine wildcard-matched wrong eNB ID")
	}
}

func TestBBMTwoUEOwnedRABRCallbacksDoNotCross(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.240:36412"
	ch := setupSendCapture(srv, addr)
	ue1, _, _ := configureBBMConnectedOwner(t, srv, addr, 11, 1)
	ue2, _, _ := configureBBMConnectedOwner(t, srv, addr, 12, 1)
	ue2.Lock()
	ue2.IMSI = "001010099900002"
	ue2.Unlock()

	reserve := func(ue *uecontext.Context, incoming uint32, marker byte) uint32 {
		temp := srv.ueManager.Allocate()
		temp.Lock()
		tempMME := temp.MMEUES1APID
		temp.ENBS1APID, temp.ENBGlobalID = incoming, addr
		temp.Unlock()
		ok, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
			Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
			NASPDU: []byte{marker}, Bearers: []BearerInfo{{EBI: 5}},
			Authentication: replacementAuthenticationSnapshotForTest(ue),
		}, srv.log)
		if err != nil || !ok {
			t.Fatalf("reserve UE marker %d: ok=%v err=%v", marker, ok, err)
		}
		requireBBMRelease(t, ch, tempMME, incoming, "interleaved temporary release")
		return tempMME
	}
	reserve(ue1, 21, 1)
	call1 := mustReceiveReplacementTest(t, mock.rabrCalls, "UE1 RABR")
	reserve(ue2, 22, 2)
	call2 := mustReceiveReplacementTest(t, mock.rabrCalls, "UE2 RABR")
	// The fixture deliberately models malformed/colliding inventory: peer plus
	// SGW-C TEID alone must not cross logical owners. The local UE, published
	// wire sequence, MME S11 TEID and private transaction namespace must all
	// remain distinct.
	if call1.mmeUEID == call2.mmeUEID || call1.seq == call2.seq ||
		call1.req.MMES11TEID == call2.req.MMES11TEID ||
		call1.req.TransactionID == call2.req.TransactionID {
		t.Fatalf("two UE owners not distinct: call1=%+v call2=%+v", call1, call2)
	}

	mock.completeRABR(call2, gtpv2.CauseRequestAccepted, call2.req.MMES11TEID, nil)
	ue2.Lock()
	ue2MME := ue2.MMEUES1APID
	ue2.Unlock()
	requireBBMRelease(t, ch, ue2MME, 12, "UE2 old release")
	if tx := srv.replacementForUE(ue1); tx == nil || tx.Phase != s1ReplacementWaitingRABR {
		t.Fatalf("UE2 callback crossed into UE1: %+v", tx)
	}
	mock.completeRABR(call1, gtpv2.CauseRequestAccepted, call1.req.MMES11TEID, nil)
	ue1.Lock()
	ue1MME := ue1.MMEUES1APID
	ue1.Unlock()
	requireBBMRelease(t, ch, ue1MME, 11, "UE1 old release")
	if tx := srv.replacementForUE(ue2); tx == nil || tx.Phase != s1ReplacementWaitingOldTerminal {
		t.Fatalf("UE1 callback crossed into UE2: %+v", tx)
	}
	srv.abortS1ReplacementsForAssociation(addr, "test-cleanup")
}

func TestBBMPartialResetFinalRABRWaitsForAcknowledgement(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.241:36412"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 48, 8)
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	tempMME := temp.MMEUES1APID
	temp.ENBS1APID, temp.ENBGlobalID = 49, addr
	temp.Unlock()
	ok, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
		NASPDU: []byte{9}, Bearers: []BearerInfo{{EBI: 5}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !ok {
		t.Fatalf("reserve: ok=%v err=%v", ok, err)
	}
	requireBBMRelease(t, ch, tempMME, 49, "temporary release")
	call := mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR")
	items := []resetConnectionItem{{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 48}}
	completions := srv.handlePartialENBReset(addr, 0, items)
	if len(completions) != 0 {
		t.Fatalf("replacement Reset unexpectedly exposed pre-Ack completions: %+v", completions)
	}
	mock.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
	select {
	case raw := <-ch:
		t.Fatalf("final RABR overtook Reset Acknowledge: %x", raw)
	default:
	}
	if tx := srv.replacementForUE(ue); tx == nil || !tx.ResetAckPending || !tx.OldTerminalObserved {
		t.Fatalf("Reset/RABR barrier state got %+v", tx)
	}
	// Simulate confirmed Reset Acknowledge enqueue, which is the production
	// call ordering immediately before commitDeferredS1Replacements.
	srv.commitDeferredS1Replacements(addr, 0)
	if srv.replacementForUE(ue) != nil {
		t.Fatal("confirmed Reset Acknowledge did not converge BBM idle")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 {
		t.Fatalf("post-Reset BBM state got emm=%s ecm=%s remote=%q enb=%d", ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID)
	}
}
