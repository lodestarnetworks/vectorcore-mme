// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// Old radio termination and the S11 result can both arrive before the RABR
// send returns. Dispatch completion must not replay the saved TAU while its
// reservation still owns the same per-UE dispatch mutex.
func TestInactiveTAUCollisionOldTerminalDuringRABRDispatchDoesNotDeadlock(t *testing.T) {
	srv := newTAUTestServer()
	remote := "192.0.2.226:51388"
	writes := setupSendCapture(srv, remote)
	ue, _, _ := makeRegisteredIdleUE(srv, remote)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	ue.NASKSI = 7
	guti := *ue.GUTI
	old := s1AccessTuple{Remote: remote, MMEID: ue.MMEUES1APID, ENBID: 26, HasMMEID: true, HasENBID: true}
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 28, remote
	temp.Unlock()
	mock := newReplacementOwnedS11(srv)
	mock.afterRABRRegister = func() {
		if !srv.noteS1ReplacementOldTerminal(old, "test-terminal-during-rabr-dispatch", false) {
			t.Error("exact old terminal was not owned during RABR dispatch")
		}
	}
	srv.s11 = mock
	request := buildProtectedNullTAUNASPDU(t, ue, emm.EPSUpdateTypePeriodic, false, &guti, 1)
	done := make(chan struct{})
	go func() {
		srv.handleIdleTAUMessage(temp, nil, request)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("inactive TAU continuation deadlocked when old terminal preceded RABR dispatch completion")
	}
	raw := mustReceiveReplacementTest(t, writes, "continued TAU Accept after early old terminal")
	mmeID, enbID, msg := decodeAssociatedS1APIDsForReplacementTest(t, raw)
	if msg.ProcedureCode != pdu.ProcDownlinkNASTransport || mmeID != old.MMEID || enbID != 28 {
		t.Fatalf("early-terminal continuation got procedure=%d tuple=(%d,%d), want TAU Accept on (%d,28)", msg.ProcedureCode, mmeID, enbID, old.MMEID)
	}
	if nasPDU := decodeDownlinkNASFromRawPDU(t, raw); len(nasPDU) < 8 || nasPDU[7] != emm.MsgTrackingAreaUpdateAccept {
		t.Fatalf("early-terminal continuation did not send TAU Accept: %x", nasPDU)
	}
	ue.Lock()
	ue.StopAllTimers()
	ue.Unlock()
}

func TestInactiveTAUCollisionIncomingReleaseRequestCancelsContinuation(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t, 71)
	f.assertWaiting(t, "before incoming Release Request")
	f.srv.handleUEContextReleaseRequest(f.remote, &pdu.PDU{AssociationEpoch: f.epoch}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.tempID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(28)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUserInactivity)},
	})
	requireBBMRelease(t, f.writes, f.tempID, 28, "requested incoming release")
	f.acceptRABR(t)
	f.completeOld()
	select {
	case raw := <-f.writes:
		t.Fatalf("incoming release-pending carrier received stale TAU continuation: %x", raw)
	default:
	}
	if owner, ok := f.srv.ueManager.GetByMMEID(f.tempID); !ok || owner != f.temp {
		t.Fatal("release-pending incoming owner was removed before terminal confirmation")
	}
	f.ue.Lock()
	if f.ue.ULNASCount != 10 || f.ue.DLNASCount != 20 || f.ue.ECMState != emm.ECMIdle {
		t.Errorf("cancelled continuation changed retained state: ul=%d dl=%d ecm=%s", f.ue.ULNASCount, f.ue.DLNASCount, f.ue.ECMState)
	}
	f.ue.StopAllTimers()
	f.ue.Unlock()
	f.srv.handleUEContextReleaseComplete(f.remote, &pdu.PDU{AssociationEpoch: f.epoch}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.tempID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(28)},
	})
	if _, ok := f.srv.ueManager.GetByMMEID(f.tempID); ok {
		t.Fatal("confirmed incoming release left temporary manager owner")
	}
}
