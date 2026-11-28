// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestResumeReleaseCompleteRetiresPendingResumeAndAllowsNextServiceRequest(t *testing.T) {
	for _, enbID := range []uint32{0, 42} {
		t.Run(fmt.Sprintf("enb-id-%d", enbID), func(t *testing.T) {
			srv := newTAUTestServer()
			const addr = "192.0.2.205:36412"
			ch := setupSendCapture(srv, addr)
			ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
			temp := srv.ueManager.Allocate()
			temp.ENBGlobalID, temp.ENBS1APID = addr, enbID
			srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
			first := readCapturedPDU(t, ch)
			if first.ProcedureCode != pdu.ProcInitialContextSetup {
				t.Fatal("first Service Request did not send ICS")
			}

			ue.Lock()
			mmeID, generation := ue.MMEUES1APID, ue.S1BindingGeneration
			ulCount, dlCount := ue.ULNASCount, ue.DLNASCount
			nasInt, nasEnc, kasme := append([]byte(nil), ue.KNASint...), append([]byte(nil), ue.KNASenc...), append([]byte(nil), ue.KASME...)
			snapshot, snapshotCount, snapshotGeneration := append([]byte(nil), ue.KeNB...), ue.KeNBULCount, ue.KeNBSnapshotGeneration
			sgwc, sgwu := ue.SGWC_TEID, ue.SGWU_TEID
			ue.Unlock()
			// Reproduce an accepted resume whose ICS outcome never completed,
			// followed by terminal Release Complete for that exact radio tuple.
			srv.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbID)},
			})
			ue.Lock()
			if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.AttachStep != uecontext.AttachStepNone || ue.ENBGlobalID != "" || ue.S1BindingState != uecontext.S1BindingReleased {
				ue.Unlock()
				t.Fatal("terminal Release Complete retained a dead pending resume")
			}
			if ue.ULNASCount != ulCount || ue.DLNASCount != dlCount || !bytes.Equal(ue.KNASint, nasInt) || !bytes.Equal(ue.KNASenc, nasEnc) || !bytes.Equal(ue.KASME, kasme) {
				ue.Unlock()
				t.Fatal("terminal release changed retained NAS security")
			}
			if !bytes.Equal(ue.KeNB, snapshot) || ue.KeNBULCount != snapshotCount || ue.KeNBSnapshotGeneration != snapshotGeneration || ue.S1BindingGeneration != generation || ue.SGWC_TEID != sgwc || ue.SGWU_TEID != sgwu {
				ue.Unlock()
				t.Fatal("terminal release changed the snapshot, binding generation, or EPS session")
			}
			ue.Unlock()
			next := srv.ueManager.Allocate()
			next.ENBGlobalID, next.ENBS1APID = addr, enbID+1
			srv.handleServiceRequest(next, mmec, mtmsi, nil, true, nil, buildSRPDU(2))
			second := readCapturedPDU(t, ch)
			if second.ProcedureCode != pdu.ProcInitialContextSetup {
				t.Fatal("next authenticated Service Request did not send ICS")
			}
			ue.Lock()
			defer ue.Unlock()
			if ue.AttachStep != uecontext.AttachStepWaitingICSRespSR || ue.EMMState != emm.StateServiceRequestInitiated || ue.S1BindingGeneration != generation+1 || ue.ENBS1APID != enbID+1 || ue.ENBGlobalID != addr || ue.KeNBSnapshotGeneration != ue.S1BindingGeneration {
				t.Fatal("next Service Request did not own a fresh resume and AS security snapshot")
			}
		})
	}
}

func TestResumeReleaseCompleteDoesNotClearNewerPendingResume(t *testing.T) {
	for _, variant := range []string{"wrong-pair", "old-generation", "old-epoch"} {
		t.Run(variant, func(t *testing.T) {
			srv := newTAUTestServer()
			const addr = "192.0.2.206:36412"
			ch := setupSendCapture(srv, addr)
			ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
			temp := srv.ueManager.Allocate()
			temp.ENBGlobalID, temp.ENBS1APID = addr, 42
			srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
			_ = readCapturedPDU(t, ch)
			ue.Lock()
			mmeID, generation := ue.MMEUES1APID, ue.S1BindingGeneration
			snapshot, snapshotCount, snapshotGeneration := append([]byte(nil), ue.KeNB...), ue.KeNBULCount, ue.KeNBSnapshotGeneration
			ulCount, dlCount := ue.ULNASCount, ue.DLNASCount
			var incoming *pdu.PDU
			if variant != "wrong-pair" {
				ue.S1ReleasePending = true
				ue.S1ReleaseENBAddr, ue.S1ReleaseENBID = addr, 41
				ue.S1ReleaseGeneration = generation - 1
				// Use a nonzero older generation even when this is the first resume.
				ue.S1BindingGeneration += 2
				generation = ue.S1BindingGeneration
				ue.S1ReleaseGeneration = generation - 1
			}
			if variant == "old-epoch" {
				ue.S1AssociationEpoch, ue.S1ReleaseAssociationEpoch = 2, 1
				incoming = &pdu.PDU{AssociationEpoch: 1}
			}
			epoch := ue.S1AssociationEpoch
			ue.Unlock()
			srv.handleUEContextReleaseComplete(addr, incoming, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(41)},
			})
			ue.Lock()
			defer ue.Unlock()
			if ue.EMMState != emm.StateServiceRequestInitiated || ue.ECMState != emm.ECMConnected || ue.AttachStep != uecontext.AttachStepWaitingICSRespSR || ue.ENBGlobalID != addr || ue.ENBS1APID != 42 || ue.S1BindingGeneration != generation || ue.S1AssociationEpoch != epoch {
				t.Fatal("stale Release Complete cleared the newer pending resume")
			}
			if ue.ULNASCount != ulCount || ue.DLNASCount != dlCount || !bytes.Equal(ue.KeNB, snapshot) || ue.KeNBULCount != snapshotCount || ue.KeNBSnapshotGeneration != snapshotGeneration {
				t.Fatal("stale Release Complete changed NAS count or the winning AS security snapshot")
			}
		})
	}
}

// Hold an actual counted DDN dispatch while a complete ICS response waits.
// The hook makes the collision deterministic without sleeps or packet timing.
func heldDDNResumeOutcome(t *testing.T) (*Server, *uecontext.Context, *initialAccessMBRS11, <-chan struct{}, func(), func()) {
	t.Helper()
	srv := newTAUTestServer()
	mock := &initialAccessMBRS11{calls: make(chan gtpv2.ModifyBearerRequest, 2)}
	srv.s11 = mock
	const remote = "192.0.2.207:36412"
	setupSendCapture(srv, remote)
	ue := initialAccessTestUE(srv, true, false)
	ue.Lock()
	ue.ENBGlobalID, ue.ENBS1APID = remote, 0
	ue.EMMState, ue.AttachStep = emm.StateServiceRequestInitiated, uecontext.AttachStepWaitingICSRespSR
	ue.ENBU_TEID, ue.ENBU_IP = 0, nil
	ue.PDNs["internet"].ENBU_TEID, ue.PDNs["internet"].ENBU_IP = 0, nil
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	lease, ok, _ := srv.beginS1DDNDispatch(ue)
	if !ok {
		t.Fatal("DDN dispatch was not admitted")
	}
	var releaseOnce, continueOnce sync.Once
	releaseDDN := func() { releaseOnce.Do(func() { srv.finishS1DDNDispatchWithLifetime(ue, lease) }) }
	waiting, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	continueICS := func() { continueOnce.Do(func() { close(proceed) }) }
	t.Cleanup(releaseDDN)
	t.Cleanup(continueICS)
	srv.beforeInitialContextSetupDDNWait = func(got *uecontext.Context, _ uint64) {
		if got != ue {
			t.Error("queued a different UE")
		}
		close(waiting)
		<-proceed
	}
	go func() {
		srv.handleInitialContextSetupResponse(remote, &pdu.PDU{}, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
			{ID: pdu.IEERABSetupListCtxtSURes, Value: encodeICSResponseSetupListForTest([]ERABSetupSuccess{{EBI: 5, ENBS1UAddr: net.ParseIP("192.0.2.242").To4(), ENBS1UTEID: 0xf2000005}})},
		})
		close(done)
	}()
	select {
	case <-waiting:
	case <-done:
		t.Fatal("ICS outcome was discarded instead of queued behind DDN")
	case <-time.After(time.Second):
		t.Fatal("ICS outcome did not reach the bounded DDN wait")
	}
	return srv, ue, mock, done, releaseDDN, continueICS
}

func TestResumeICSOutcomeWaitsForDDNAndRestoresAccess(t *testing.T) {
	_, ue, mock, done, releaseDDN, continueICS := heldDDNResumeOutcome(t)
	ue.Lock()
	ulCount, dlCount, generation := ue.ULNASCount, ue.DLNASCount, ue.S1BindingGeneration
	if ue.S1AssociationOperations != 1 || ue.S1DDNDispatchOperations != 1 || ue.ENBU_TEID != 0 {
		ue.Unlock()
		t.Fatal("queued ICS crossed DDN ownership")
	}
	ue.Unlock()
	releaseDDN()
	continueICS()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ICS did not resume after DDN drained")
	}
	select {
	case <-mock.calls:
	case <-time.After(time.Second):
		t.Fatal("resumed ICS did not start Modify Bearer")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.AttachStep != uecontext.AttachStepNone || ue.EMMState != emm.StateRegistered || ue.ENBU_TEID != 0xf2000005 || !ue.ENBU_IP.Equal(net.ParseIP("192.0.2.242")) || ue.S1AssociationOperations != 0 || ue.S1DDNDispatchOperations != 0 {
		t.Fatal("deferred ICS did not finish the original exact resume")
	}
	if ue.ULNASCount != ulCount || ue.DLNASCount != dlCount || ue.S1BindingGeneration != generation {
		t.Fatal("ICS deferral changed NAS counts or binding generation")
	}
}

func TestResumeICSOutcomeDDNWaitCancelsOnResetOrRebind(t *testing.T) {
	for _, variant := range []string{"reset", "rebind"} {
		t.Run(variant, func(t *testing.T) {
			srv, ue, mock, done, releaseDDN, continueICS := heldDDNResumeOutcome(t)
			if variant == "reset" {
				srv.handlePartialENBReset("192.0.2.207:36412", 0, []resetConnectionItem{{HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0}})
				ue.Lock()
				resetPending := ue.S1ResetPending
				ue.Unlock()
				if !resetPending {
					t.Fatal("Reset did not own its barrier while DDN was held")
				}
			} else {
				srv.s1ReplacementMu.Lock()
				ue.Lock()
				ue.S1BindingGeneration++
				ue.ENBS1APID = 1
				ue.Unlock()
				srv.s1ReplacementMu.Unlock()
			}
			continueICS()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("stale queued ICS did not cancel")
			}
			select {
			case <-mock.calls:
				t.Fatal("stale queued ICS started Modify Bearer")
			default:
			}
			ue.Lock()
			if ue.ENBU_TEID != 0 || ue.PDNs["internet"].ENBU_TEID != 0 || ue.S1AssociationOperations != 1 || ue.S1DDNDispatchOperations != 1 {
				ue.Unlock()
				t.Fatal("stale queued ICS mutated access or stole the DDN operation")
			}
			ue.Unlock()
			releaseDDN()
		})
	}
}

func TestResumeICSOutcomeDDNWaitTimeoutReleasesItsLease(t *testing.T) {
	srv, ue, mock, done, releaseDDN, continueICS := heldDDNResumeOutcome(t)
	continueICS()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ICS DDN wait was not bounded")
	}
	select {
	case <-mock.calls:
		t.Fatal("timed out ICS started Modify Bearer")
	default:
	}
	ue.Lock()
	if ue.ENBU_TEID != 0 || ue.AttachStep != uecontext.AttachStepWaitingICSRespSR || ue.S1AssociationOperations != 1 || ue.S1DDNDispatchOperations != 1 {
		ue.Unlock()
		t.Fatal("timed out ICS changed access or DDN ownership")
	}
	ue.Unlock()
	releaseDDN()
	removed := make(chan struct{})
	go func() { srv.ueManager.Remove(ue); close(removed) }()
	select {
	case <-removed:
	case <-time.After(time.Second):
		t.Fatal("timed out ICS leaked its Manager lifetime lease")
	}
}
