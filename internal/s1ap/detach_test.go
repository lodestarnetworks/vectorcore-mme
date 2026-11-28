// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

func buildProtectedDetachPDU(t *testing.T, guti *emm.GUTI, detachType uint8, count uint32) []byte {
	t.Helper()
	gutiLV := guti.Encode()
	body := []byte{detachType}
	body = append(body, gutiLV...)
	plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgDetachRequest}, body...)
	protected, err := nas.EncodeIntegrityProtected(plain, 0, nil, count)
	if err != nil {
		t.Fatalf("EncodeIntegrityProtected detach: %v", err)
	}
	return protected
}

func buildInitialUEWithDetach(t *testing.T, enbUEID uint32, nasPDU []byte) []byte {
	t.Helper()
	stmsi := mustHexS1AP(t, "004000000002")
	taiValue, err := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 1})
	if err != nil {
		t.Fatal(err)
	}
	ecgiValue, err := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: 0x12345})
	if err != nil {
		t.Fatal(err)
	}
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
		{ID: pdu.IETAI, Criticality: aper.CriticalityReject, Value: taiValue},
		{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: ecgiValue},
		{ID: pdu.IERRCEstablishmentCause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeRRCEstablishmentCause(3)},
		{ID: pdu.IESTMSI, Criticality: aper.CriticalityReject, Value: stmsi},
	}
	return pdu.BuildInitiatingMessage(pdu.ProcInitialUEMessage, aper.CriticalityIgnore, ieList)
}

func startSGsDeferredDetachTest(t *testing.T, remote string, enbUEID uint32) (*Server, *uecontext.Context, chan []byte) {
	t.Helper()
	srv, _ := sgsTestServer()
	srv.sgsCfg.RequestTimeout = time.Hour
	ch := setupSendCapture(srv, remote)
	srv.s11 = &mockS11{}
	realUE, _, _ := makeRegisteredIdleUE(srv, remote)
	realUE.Lock()
	realUE.SGsState = uecontext.SGsUEAssociated
	realUE.SGsVLRName = "vlr-1"
	realUE.Unlock()
	srv.ueManager.Register(realUE)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeIMSIDetach, 1)
	srv.handleMessage(remote, buildInitialUEWithDetach(t, enbUEID, nasPDU))
	realUE.Lock()
	pending := realUE.SGsPendingDetachAccept
	realUE.Unlock()
	if pending == nil || pending.Generation == 0 {
		t.Fatal("SGs deferred Detach owner was not installed")
	}
	return srv, realUE, ch
}

func TestInitialUEDetachNonSwitchOffDeletesSession(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.84:36412"
	setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 1)

	before := srv.ueManager.Count()
	srv.handleMessage(addr, buildInitialUEWithDetach(t, 3, nasPDU))

	if len(mock.dsrCalls) != 1 {
		t.Fatalf("DSR calls got %d, want 1", len(mock.dsrCalls))
	}
	if got := mock.dsrCalls[0].EBI; got != 5 {
		t.Fatalf("DSR EBI got %d, want 5", got)
	}
	if srv.ueManager.Count() != before {
		t.Fatalf("manager count before DSR result got %d, want %d", srv.ueManager.Count(), before)
	}
	realUE.Lock()
	emmState := realUE.EMMState
	enbUEID := realUE.ENBS1APID
	realUE.Unlock()
	if emmState != emm.StateDeregisteredInitiated {
		t.Fatalf("EMM state got %s, want DEREGISTERED-INITIATED", emmState)
	}
	if enbUEID != 3 {
		t.Fatalf("eNB UE ID got %d, want 3", enbUEID)
	}

	completeOwnedDSRForTest(t, srv, realUE.MMEUES1APID, 5, nil)
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); ok {
		t.Fatal("UE still active after DSR success")
	}
}

func TestInitialUEDetachAbortsSLgPositioning(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.85:36412"
	setupSendCapture(srv, addr)
	srv.s11 = &mockS11{}
	s6a := &capturingS6a{abortCalls: make(chan uint32, 1)}
	srv.s6a = s6a

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.Lock()
	realUE.IMSI = "001010123456789"
	mmeUEID := realUE.MMEUES1APID
	realUE.Unlock()
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 3, nasPDU))

	select {
	case got := <-s6a.abortCalls:
		if got != mmeUEID {
			t.Fatalf("AbortSLgPositioning mmeUEID: got %d, want %d", got, mmeUEID)
		}
	case <-time.After(time.Second):
		t.Fatal("AbortSLgPositioning was not called on detach")
	}
}

func TestInitialUEDetachSwitchOffSuppressesDetachAccept(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.85:36412"
	ch := setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 4, nasPDU))

	if len(mock.dsrCalls) != 1 {
		t.Fatalf("DSR calls got %d, want 1", len(mock.dsrCalls))
	}
	select {
	case got := <-ch:
		if hex.EncodeToString(got) == "" {
			t.Fatal("empty S1AP PDU")
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected UE Context Release Command after switch-off detach")
	}
}

func TestInitialUEDetachTransfersExactEpochAndValidZeroThenReleaseCompletes(t *testing.T) {
	for _, enbUEID := range []uint32{0, 0x3456} {
		t.Run(fmt.Sprintf("enb-%d", enbUEID), func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.134:36412"
			const epoch uint64 = 77
			writer := &replacementCaptureWriter{writes: make(chan []byte, 4)}
			if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
				t.Fatal("install association transport")
			}
			srv.s11 = &mockS11{}

			realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, remote)
			realUE.Lock()
			realUE.ENBGlobalID = ""
			realUE.S1AssociationEpoch = 0
			realUE.S1BindingGeneration = 9
			realUE.S1BindingState = uecontext.S1BindingReleased
			realUE.Unlock()
			guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: mmec, MTMSI: mtmsi}

			tempUE := srv.ueManager.Allocate()
			tempUE.Lock()
			tempUE.ENBS1APID = enbUEID
			tempUE.ENBGlobalID = remote
			tempUE.S1AssociationEpoch = epoch
			tempMMEID := tempUE.MMEUES1APID
			tempUE.Unlock()
			realMMEID := realUE.MMEUES1APID

			transferred := make(chan struct{})
			srv.afterUEDetachTerminalPublished = func(got *uecontext.Context) {
				if got != realUE {
					return
				}
				got.Lock()
				if got.ENBGlobalID != remote || got.S1AssociationEpoch != epoch || got.ENBS1APID != enbUEID ||
					got.S1BindingGeneration != 10 || got.S1BindingState != uecontext.S1BindingActive {
					state := fmt.Sprintf("remote=%q epoch=%d enb=%d gen=%d state=%s", got.ENBGlobalID,
						got.S1AssociationEpoch, got.ENBS1APID, got.S1BindingGeneration, got.S1BindingState)
					got.Unlock()
					t.Errorf("transferred tuple: %s", state)
					return
				}
				got.Unlock()
				close(transferred)
			}

			nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)
			srv.handleInitialUEDetach(tempUE, mmec, mtmsi, nil, true, nil, nasPDU)
			select {
			case <-transferred:
			default:
				t.Fatal("temporary association tuple was not transferred")
			}
			if _, ok := srv.ueManager.GetByMMEID(tempMMEID); ok {
				t.Fatal("temporary InitialUE Context survived successful transfer")
			}

			var releaseRaw []byte
			select {
			case releaseRaw = <-writer.writes:
			case <-time.After(time.Second):
				t.Fatal("exact Release Command was not written")
			}
			gotMME, hasMME, gotENB, hasENB, procedure := replacementTestUEIDs(t, releaseRaw)
			if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || gotMME != realMMEID || gotENB != enbUEID {
				t.Fatalf("release tuple proc=%d mme=%d/%v enb=%d/%v, want release %d/%d",
					procedure, gotMME, hasMME, gotENB, hasENB, realMMEID, enbUEID)
			}

			srv.handleUEContextReleaseComplete(remote, &pdu.PDU{AssociationEpoch: epoch}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(realMMEID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbUEID)},
			})
			if _, ok := srv.ueManager.GetByMMEID(realMMEID); ok {
				t.Fatal("exact Release Complete did not remove detached Context")
			}
		})
	}
}

func TestInitialUEDetachActiveCollisionReleasesOnlyTemporaryTuple(t *testing.T) {
	for _, enbUEID := range []uint32{0, 44} {
		t.Run(fmt.Sprintf("enb-%d", enbUEID), func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.135:36412"
			const oldEpoch uint64 = 18
			const incomingEpoch uint64 = 19
			writer := &replacementCaptureWriter{writes: make(chan []byte, 4)}
			if !srv.installAssociationTransport(remote, incomingEpoch, make(chan []byte, 4), writer) {
				t.Fatal("install association transport")
			}
			mock := &mockS11{}
			srv.s11 = mock

			realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, remote)
			realUE.Lock()
			realUE.SetECMState(emm.ECMConnected)
			realUE.ENBS1APID = 31
			realUE.S1AssociationEpoch = oldEpoch
			realUE.S1BindingGeneration = 12
			realUE.S1BindingState = uecontext.S1BindingActive
			oldULCount := realUE.ULNASCount
			realMMEID := realUE.MMEUES1APID
			realUE.Unlock()
			guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: mmec, MTMSI: mtmsi}

			tempUE := srv.ueManager.Allocate()
			tempUE.Lock()
			tempUE.ENBS1APID = enbUEID
			tempUE.ENBGlobalID = remote
			tempUE.S1AssociationEpoch = incomingEpoch
			tempMMEID := tempUE.MMEUES1APID
			tempUE.Unlock()

			nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)
			srv.handleInitialUEDetach(tempUE, mmec, mtmsi, nil, true, nil, nasPDU)

			realUE.Lock()
			unchanged := realUE.MMEUES1APID == realMMEID && realUE.ENBS1APID == 31 &&
				realUE.S1AssociationEpoch == oldEpoch && realUE.S1BindingGeneration == 12 &&
				realUE.S1BindingState == uecontext.S1BindingActive && realUE.ECMState == emm.ECMConnected &&
				realUE.ULNASCount == oldULCount
			realUE.Unlock()
			if !unchanged {
				t.Fatal("authenticated colliding Detach mutated retained active binding")
			}
			if len(mock.dsrCalls) != 0 {
				t.Fatalf("colliding Detach sent %d DSRs for retained UE", len(mock.dsrCalls))
			}
			select {
			case raw := <-writer.writes:
				gotMME, hasMME, gotENB, hasENB, procedure := replacementTestUEIDs(t, raw)
				if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || gotMME != tempMMEID || gotENB != enbUEID {
					t.Fatalf("temporary release proc=%d mme=%d/%v enb=%d/%v, want %d/%d",
						procedure, gotMME, hasMME, gotENB, hasENB, tempMMEID, enbUEID)
				}
			case <-time.After(time.Second):
				t.Fatal("colliding temporary tuple was not released")
			}
			if _, ok := srv.ueManager.GetByMMEID(tempMMEID); ok {
				t.Fatal("colliding temporary Context survived containment")
			}
		})
	}
}

func TestInitialUEDetachResetBetweenAuthenticationAndCommitFailsClosed(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.136:36412"
	const epoch uint64 = 25
	writer := &replacementCaptureWriter{writes: make(chan []byte, 4)}
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association transport")
	}
	mock := &mockS11{}
	srv.s11 = mock
	realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, remote)
	realUE.Lock()
	realUE.ENBS1APID = 55
	realUE.S1AssociationEpoch = epoch
	realUE.S1BindingGeneration = 6
	realUE.S1BindingState = uecontext.S1BindingReleased
	realMMEID := realUE.MMEUES1APID
	realUE.Unlock()
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: mmec, MTMSI: mtmsi}
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 0
	tempUE.ENBGlobalID = remote
	tempUE.S1AssociationEpoch = epoch
	tempMMEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	srv.afterInitialUEDetachAuthenticated = func(got, _ *uecontext.Context, _ *uecontext.LifetimeLease) {
		if got != realUE {
			return
		}
		matched, deferred, _ := srv.queueCurrentS1Reset(realUE, remote, epoch, resetConnectionItem{
			HasMMEUEID: true, MMEUEID: realMMEID, HasENBUEID: true, ENBUEID: 55,
		}, "test-reset")
		if !matched || deferred {
			t.Fatalf("Reset matched=%v deferred=%v, want immediate exact reset", matched, deferred)
		}
	}
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)
	srv.handleInitialUEDetach(tempUE, mmec, mtmsi, nil, true, nil, nasPDU)

	realUE.Lock()
	state := realUE.EMMState
	ecmState := realUE.ECMState
	gotGeneration := realUE.S1BindingGeneration
	gotRemote := realUE.ENBGlobalID
	realUE.Unlock()
	if state != emm.StateRegistered || ecmState != emm.ECMIdle || gotGeneration != 7 || gotRemote != "" {
		t.Fatalf("post-Reset retained state emm=%s ecm=%s gen=%d remote=%q", state, ecmState, gotGeneration, gotRemote)
	}
	if len(mock.dsrCalls) != 0 {
		t.Fatal("Reset-racing InitialUE Detach reached S11 cleanup")
	}
	select {
	case raw := <-writer.writes:
		gotMME, _, gotENB, _, _ := replacementTestUEIDs(t, raw)
		if gotMME != tempMMEID || gotENB != 0 {
			t.Fatalf("Reset race released %d/%d, want temporary %d/0", gotMME, gotENB, tempMMEID)
		}
	case <-time.After(time.Second):
		t.Fatal("Reset-racing temporary tuple was not released")
	}
}

func TestInitialUEDetachAndReplacementCommitUseTupleBeforeReplacementLockOrder(t *testing.T) {
	srv, replacementUE, _, _, _, _ := startObservedServiceRequestReplacement(t)
	tx := srv.replacementForUE(replacementUE)
	if tx == nil {
		t.Fatal("replacement transaction absent")
	}
	srv.s1ReplacementMu.Lock()
	if tx.Timer != nil {
		tx.Timer.Stop()
	}
	tx.Phase = s1ReplacementCommitting
	tx.OldTerminalObserved = true
	for _, session := range tx.RABRSessions {
		session.Result = s1ReplacementS11Accepted
	}
	srv.s1ReplacementMu.Unlock()

	// Build a second authenticated InitialUE Detach on the same Server. It is
	// intentionally a different UE and tuple: only the global tuple registry
	// and replacement registry are shared, exactly the former lock inversion.
	const detachRemote = "192.0.2.144:36412"
	setupSendCapture(srv, detachRemote)
	srv.s11 = &mockS11{}
	detachUE, mmec, mtmsi := makeRegisteredIdleUE(srv, detachRemote)
	detachUE.Lock()
	detachUE.ENBGlobalID = ""
	detachUE.S1AssociationEpoch = 0
	detachUE.S1BindingState = uecontext.S1BindingReleased
	detachUE.Unlock()
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 0
	tempUE.ENBGlobalID = detachRemote
	tempUE.S1AssociationEpoch = 0
	tempUE.Unlock()
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: mmec, MTMSI: mtmsi}
	detachNAS := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)

	replacementOwnsTuple := make(chan struct{})
	releaseReplacementTuple := make(chan struct{})
	detachReachedTuple := make(chan struct{})
	var replacementHookOnce, detachHookOnce sync.Once
	srv.afterS1TupleMutationLocked = func(ue *uecontext.Context, _ string, _ uint64, _ uint32) {
		if ue == replacementUE {
			replacementHookOnce.Do(func() { close(replacementOwnsTuple) })
			<-releaseReplacementTuple
		}
	}
	srv.beforeS1TupleMutationLock = func(ue *uecontext.Context, _ string, _ uint64, _ uint32) {
		if ue == detachUE {
			detachHookOnce.Do(func() { close(detachReachedTuple) })
		}
	}

	commitDone := make(chan struct{})
	go func() {
		srv.completeS1ReplacementBreakBeforeMake(tx, "lock-order-test")
		close(commitDone)
	}()
	select {
	case <-replacementOwnsTuple:
	case <-time.After(time.Second):
		t.Fatal("replacement commit did not acquire tuple mutation lock")
	}

	detachDone := make(chan struct{})
	go func() {
		srv.handleInitialUEDetach(tempUE, mmec, mtmsi, nil, true, nil, detachNAS)
		close(detachDone)
	}()
	select {
	case <-detachReachedTuple:
	case <-time.After(time.Second):
		t.Fatal("InitialUE Detach did not reach tuple mutation admission")
	}

	// If Detach acquired replacementMu before waiting for the tuple lock, this
	// release creates the exact historical tuple<->replacement deadlock. With
	// the declared tuple->dispatch->replacement->UE order, commit can proceed,
	// then Detach acquires the tuple and both terminate.
	close(releaseReplacementTuple)
	for name, done := range map[string]<-chan struct{}{
		"replacement commit": commitDone,
		"InitialUE Detach":   detachDone,
	} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s deadlocked across tuple/replacement lock order", name)
		}
	}
}

func TestInitialUEDetachInvalidatesGenericPagingBeforeTupleTransfer(t *testing.T) {
	for _, tc := range []struct {
		name          string
		install       func(*Server, *uecontext.Context, chan struct{}, chan struct{})
		pageSentFirst bool
	}{
		{
			name: "page-admitted-before-transmit",
			install: func(s *Server, ue *uecontext.Context, reached, release chan struct{}) {
				s.afterGenericPagingDispatchAdmitted = func(got *uecontext.Context, _ uint64, _ uint8) {
					if got == ue {
						close(reached)
						<-release
					}
				}
			},
		},
		{
			name: "page-sent-before-timer-arm",
			install: func(s *Server, ue *uecontext.Context, reached, release chan struct{}) {
				s.beforeGenericPagingTimerArm = func(got *uecontext.Context, _ uint64, _ uint8) {
					if got == ue {
						close(reached)
						<-release
					}
				}
			},
			pageSentFirst: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.137:36412"
			ch := registerENBWithTAC(srv, remote, 1)
			srv.s11 = &mockS11{}
			realUE, mmec, mtmsi := makeIdleRegisteredUE(srv, remote, 1)
			guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: mmec, MTMSI: mtmsi}
			tempUE := srv.ueManager.Allocate()
			tempUE.Lock()
			tempUE.ENBS1APID = 73
			tempUE.ENBGlobalID = remote
			tempUE.S1AssociationEpoch = 0
			tempUE.Unlock()

			reached, release := make(chan struct{}), make(chan struct{})
			tc.install(srv, realUE, reached, release)
			pageDone := make(chan error, 1)
			go func() { pageDone <- srv.PageUE(realUE.IMSI) }()
			<-reached
			if tc.pageSentFirst {
				if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcPaging {
					t.Fatalf("first PDU procedure=%d, want Paging", got.ProcedureCode)
				}
			}

			detachDone := make(chan struct{})
			go func() {
				nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeSwitchOff|emm.DetachTypeNormal, 1)
				srv.handleInitialUEDetach(tempUE, mmec, mtmsi, nil, true, nil, nasPDU)
				close(detachDone)
			}()
			if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcUEContextRelease {
				t.Fatalf("post-owner PDU procedure=%d, want exact UE Context Release", got.ProcedureCode)
			}
			<-detachDone
			close(release)
			if err := <-pageDone; err != nil {
				t.Fatalf("invalidated PageUE returned unexpected error: %v", err)
			}
			select {
			case raw := <-ch:
				t.Fatalf("generic Paging/timer callback crossed authenticated Detach: %x", raw)
			default:
			}
			realUE.Lock()
			active, attempts, enbID := realUE.GenericPagingActive, realUE.PagingAttempts, realUE.ENBS1APID
			realUE.Unlock()
			if active || attempts != 0 || enbID != 73 {
				t.Fatalf("Detach transfer/paging state active=%v attempts=%d enb=%d", active, attempts, enbID)
			}
		})
	}
}

func TestInitialUEDetachDeletesAllActivePDNSessions(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.86:36412"
	setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.Lock()
	realUE.APN = "internet"
	realUE.SGWAddress = "198.51.100.146:2123"
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:        "internet",
			DefaultEBI: 5,
			SGWAddress: "198.51.100.146:2123",
			SGWC_TEID:  0xCCDD3344,
			State:      "active",
		},
		"ims": {
			APN:        "ims",
			DefaultEBI: 6,
			SGWAddress: "198.51.100.146:2123",
			SGWC_TEID:  0x11223344,
			State:      "active",
		},
	}
	realUE.Unlock()

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 5, nasPDU))

	if len(mock.dsrCalls) != 2 {
		t.Fatalf("DSR calls got %d, want 2", len(mock.dsrCalls))
	}
	seen := map[uint8]gtpv2.DeleteSessionRequest{}
	for _, call := range mock.dsrCalls {
		seen[call.EBI] = call
	}
	if _, ok := seen[5]; !ok {
		t.Fatal("missing internet DSR for EBI 5")
	}
	if _, ok := seen[6]; !ok {
		t.Fatal("missing IMS DSR for EBI 6")
	}

	completeOwnedDSRForTest(t, srv, realUE.MMEUES1APID, 6, nil)
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); !ok {
		t.Fatal("UE removed after first DSR result, want retained until all PDNs are deleted")
	}

	completeOwnedDSRForTest(t, srv, realUE.MMEUES1APID, 5, nil)
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); ok {
		t.Fatal("UE still active after all DSR results")
	}
}

func TestInitialUEDetachDeletesAllActivePDNSessionsOutOfOrderResponses(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.87:36412"
	setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.Lock()
	realUE.APN = "internet"
	realUE.SGWAddress = "198.51.100.146:2123"
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:        "internet",
			DefaultEBI: 5,
			SGWAddress: "198.51.100.146:2123",
			SGWC_TEID:  0xCCDD3344,
			State:      "active",
		},
		"ims": {
			APN:        "ims",
			DefaultEBI: 6,
			SGWAddress: "198.51.100.146:2123",
			SGWC_TEID:  0x11223344,
			State:      "active",
		},
	}
	realUE.Unlock()

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 6, nasPDU))

	completeOwnedDSRForTest(t, srv, realUE.MMEUES1APID, 6, nil)

	remaining, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID)
	if !ok || remaining == nil {
		t.Fatal("UE removed after first out-of-order DSR result, want retained")
	}
	remaining.Lock()
	if _, ok := remaining.PDNs["ims"]; ok {
		remaining.Unlock()
		t.Fatal("IMS PDN still present after IMS DSR result")
	}
	if _, ok := remaining.PDNs["internet"]; !ok {
		remaining.Unlock()
		t.Fatal("internet PDN removed by wrong DSR correlation")
	}
	remaining.Unlock()

	completeOwnedDSRForTest(t, srv, realUE.MMEUES1APID, 5, nil)
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); ok {
		t.Fatal("UE still active after both out-of-order DSR results")
	}
}

func TestInitialUEDetachEPSOnlySendsEPSDetachIndicationAndAcceptsImmediately(t *testing.T) {
	srv, fake := sgsTestServer()
	const addr = "192.0.2.89:36412"
	ch := setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.SGsState = uecontext.SGsUEAssociated
	realUE.SGsVLRName = "vlr-1"
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 7, nasPDU))

	fake.mu.Lock()
	gotEPS := fake.lastEPSDetach
	fake.mu.Unlock()
	if gotEPS == nil || gotEPS.IMSI != realUE.IMSI || gotEPS.DetachType != sgsap.EPSDetachUEInitiated {
		t.Fatalf("expected EPS-DETACH-INDICATION sent, got %+v", gotEPS)
	}

	realUE.Lock()
	sgsState := realUE.SGsState
	realUE.Unlock()
	if sgsState != uecontext.SGsUENull {
		t.Fatalf("SGs state after EPS detach = %v, want SGs-NULL", sgsState)
	}

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected Detach Accept sent immediately for an EPS-only detach")
	}
}

func TestInitialUEDetachIMSIOnlyWithholdsDetachAcceptUntilAck(t *testing.T) {
	srv, fake := sgsTestServer()
	srv.sgsCfg.RequestTimeout = 5 * time.Second
	const addr = "192.0.2.95:36412"
	ch := setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.SGsState = uecontext.SGsUEAssociated
	realUE.SGsVLRName = "vlr-1"
	srv.ueManager.Register(realUE)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeIMSIDetach, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 8, nasPDU))

	fake.mu.Lock()
	gotIMSI := fake.lastIMSIDetach
	fake.mu.Unlock()
	if gotIMSI == nil || gotIMSI.IMSI != realUE.IMSI || gotIMSI.DetachType != sgsap.NonEPSDetachExplicitUEInitiated {
		t.Fatalf("expected IMSI-DETACH-INDICATION sent, got %+v", gotIMSI)
	}

	select {
	case <-ch:
		t.Fatal("Detach Accept must not be sent before SGsAP-IMSI-DETACH-ACK")
	case <-time.After(150 * time.Millisecond):
	}

	srv.HandleIMSIDetachAck("vlr-1", realUE.IMSI)

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected Detach Accept sent after SGsAP-IMSI-DETACH-ACK arrived")
	}
}

func TestInitialUEDetachCombinedTimesOutAndSendsDetachAcceptAnyway(t *testing.T) {
	srv, _ := sgsTestServer()
	srv.sgsCfg.RequestTimeout = 50 * time.Millisecond
	const addr = "192.0.2.96:36412"
	ch := setupSendCapture(srv, addr)
	mock := &mockS11{}
	srv.s11 = mock

	realUE, _, _ := makeRegisteredIdleUE(srv, addr)
	realUE.SGsState = uecontext.SGsUEAssociated
	realUE.SGsVLRName = "vlr-1"
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2}
	srv.ueManager.UpdateGUTI(realUE, guti)
	nasPDU := buildProtectedDetachPDU(t, guti, emm.DetachTypeEPSAndIMSI, 1)

	srv.handleMessage(addr, buildInitialUEWithDetach(t, 9, nasPDU))

	select {
	case <-ch:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected Detach Accept sent once the SGs request timeout elapsed without an ack")
	}
}

func TestSGsDeferredDetachAckAndTimeoutHaveOneImmutableWinner(t *testing.T) {
	const remote = "192.0.2.138:36412"
	srv, ue, ch := startSGsDeferredDetachTest(t, remote, 10)
	ue.Lock()
	generation := ue.SGsPendingDetachAccept.Generation
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	admitted, release := make(chan struct{}), make(chan struct{})
	srv.afterSGsDeferredDetachAdmitted = func(got *uecontext.Context, gotGeneration uint64, _ *uecontext.LifetimeLease) {
		if got == ue && gotGeneration == generation {
			close(admitted)
			<-release
		}
	}
	firstDone := make(chan struct{})
	go func() { srv.completeDeferredDetachOwned(mmeID, ue, generation, "timeout", srv.log); close(firstDone) }()
	<-admitted
	// The ACK path races the already-started timeout. The pending owner was
	// atomically consumed by the first claimant, so this is an immediate no-op.
	srv.HandleIMSIDetachAck("vlr-1", ue.IMSI)
	close(release)
	<-firstDone
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("first winner PDU procedure=%d, want Downlink NAS", got.ProcedureCode)
	}
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("second winner PDU procedure=%d, want UE Context Release", got.ProcedureCode)
	}
	select {
	case raw := <-ch:
		t.Fatalf("losing SGs completion emitted a third PDU: %x", raw)
	default:
	}
}

func TestSGsDeferredDetachOperationWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	const remote = "192.0.2.139:36412"
	srv, ue, ch := startSGsDeferredDetachTest(t, remote, 11)
	admitted, release := make(chan struct{}), make(chan struct{})
	srv.afterSGsDeferredDetachAdmitted = func(got *uecontext.Context, _ uint64, _ *uecontext.LifetimeLease) {
		if got == ue {
			close(admitted)
			<-release
		}
	}
	ackDone := make(chan struct{})
	go func() { srv.HandleIMSIDetachAck("vlr-1", ue.IMSI); close(ackDone) }()
	<-admitted
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	for !srv.ueManager.RemovalPending(ue) {
		runtime.Gosched()
	}
	select {
	case <-removeDone:
		t.Fatal("Manager.Remove overtook admitted SGs completion")
	default:
	}
	close(release)
	<-ackDone
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("admitted operation first PDU=%d", got.ProcedureCode)
	}
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("admitted operation second PDU=%d", got.ProcedureCode)
	}
	if removed := <-removeDone; !removed {
		t.Fatal("Manager.Remove lost ownership after SGs operation released")
	}
}

func TestResetAbortsClaimedSGsDeferredDetachBeforeNASAndAcknowledge(t *testing.T) {
	const remote = "192.0.2.143:36412"
	srv, ue, ch := startSGsDeferredDetachTest(t, remote, 12)
	ue.Lock()
	dlBefore := ue.DLNASCount
	ue.Unlock()
	preNAS, release := make(chan struct{}), make(chan struct{})
	srv.beforeSGsDeferredDetachNAS = func(got *uecontext.Context, _ uint64) {
		if got == ue {
			close(preNAS)
			<-release
		}
	}
	ackDone := make(chan struct{})
	go func() { srv.HandleIMSIDetachAck("vlr-1", ue.IMSI); close(ackDone) }()
	<-preNAS
	resetDone := make(chan struct{})
	go func() { runFullResetForPagingTest(srv, remote); close(resetDone) }()
	waitForResetGate(t, ue)
	close(release)
	<-ackDone
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcReset {
		t.Fatalf("first post-reset PDU procedure=%d, want Reset Acknowledge", got.ProcedureCode)
	}
	<-resetDone
	select {
	case raw := <-ch:
		t.Fatalf("deferred Detach emitted after Reset gate: %x", raw)
	default:
	}
	ue.Lock()
	dlAfter := ue.DLNASCount
	ue.Unlock()
	if dlAfter != dlBefore {
		t.Fatalf("Reset-aborted SGs callback consumed DL NAS COUNT: before=%d after=%d", dlBefore, dlAfter)
	}
}

func TestReconstructFullULNASCountFirstProtectedSequenceZero(t *testing.T) {
	raw := []byte{0x47, 0, 0, 0, 0, 0, 0x07, emm.MsgSecurityModeComplete}
	count, seq, err := reconstructFullULNASCount(raw, 0)
	if err != nil {
		t.Fatalf("reconstructFullULNASCount: %v", err)
	}
	if seq != 0 {
		t.Fatalf("seq got %d, want 0", seq)
	}
	if count != 0 {
		t.Fatalf("count got %d, want 0", count)
	}
}

func TestReconstructFullULNASCountWrapsOnlyWhenCandidateBelowStored(t *testing.T) {
	raw := []byte{0x27, 0, 0, 0, 0, 1, 0x07, emm.MsgAttachComplete}
	count, _, err := reconstructFullULNASCount(raw, 255)
	if err != nil {
		t.Fatalf("reconstructFullULNASCount: %v", err)
	}
	if count != 257 {
		t.Fatalf("count got %d, want 257", count)
	}
}

func mustHexS1AP(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}
