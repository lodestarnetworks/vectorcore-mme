// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type terminalOrderingS11 struct {
	dsrCalls atomic.Int32
	dsrSent  chan struct{}
}

func (s *terminalOrderingS11) SendCSR(uint32, *gtpv2.CreateSessionRequest) error { return nil }
func (s *terminalOrderingS11) SendMBR(uint32, *gtpv2.ModifyBearerRequest) error  { return nil }
func (s *terminalOrderingS11) SendDSR(uint32, *gtpv2.DeleteSessionRequest) error {
	s.dsrCalls.Add(1)
	select {
	case s.dsrSent <- struct{}{}:
	default:
	}
	return nil
}

func (s *terminalOrderingS11) SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	const seq = uint32(0x701)
	if err := register(seq); err != nil {
		return err
	}
	s.dsrCalls.Add(1)
	select {
	case s.dsrSent <- struct{}{}:
	default:
	}
	return nil
}

func TestUEOriginatedDetachQuiescesAdmittedAsyncCallbackBeforeS11Cleanup(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.190:36412"
	setupSendCapture(srv, remote)
	s11 := &terminalOrderingS11{dsrSent: make(chan struct{}, 2)}
	srv.s11 = s11

	ue := allocateTestUE(srv, remote, 0x10203040, true)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x12345678}
	ue.Lock()
	ue.ENBS1APID = 77
	ue.S1BindingState = uecontext.S1BindingActive
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.GUTI = guti
	ue.Unlock()
	requestGeneration, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR)
	if err != nil || requestGeneration != 1 {
		t.Fatalf("reserve AIR owner: generation=%d err=%v", requestGeneration, err)
	}
	finishWire, admitted := srv.BeginS6aRequestWire(ue.MMEUES1APID, s6aProcedureAIR, requestGeneration)
	if !admitted || !finishWire(true) {
		t.Fatalf("publish AIR wire owner: admitted=%t", admitted)
	}

	asyncAdmitted := make(chan struct{})
	releaseAsync := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "aia-result" && got == ue {
			close(asyncAdmitted)
			<-releaseAsync
		}
	}
	asyncDone := make(chan struct{})
	go func() {
		srv.HandleAIAResultGeneration(ue.MMEUES1APID, requestGeneration, make([]byte, 16), make([]byte, 8), make([]byte, 16), make([]byte, 32), nil)
		close(asyncDone)
	}()
	select {
	case <-asyncAdmitted:
	case <-time.After(time.Second):
		t.Fatal("AIA result did not claim the published wire owner")
	}

	// Model the Uplink NAS dispatcher admission which owns processDetach.
	_, releaseDetach, ok := srv.beginUEAssociatedOperation(remote, nil, ue.MMEUES1APID, 77)
	if !ok {
		t.Fatal("Detach callback was not admitted")
	}
	terminalPublished := make(chan struct{})
	srv.afterUEDetachTerminalPublished = func(got *uecontext.Context) {
		if got == ue {
			close(terminalPublished)
		}
	}
	detachDone := make(chan error, 1)
	body := append([]byte{emm.DetachTypeSwitchOff | emm.DetachTypeNormal}, guti.Encode()...)
	go func() {
		err := srv.processDetach(ue, body, srv.log)
		releaseDetach()
		detachDone <- err
	}()
	select {
	case <-terminalPublished:
	case <-time.After(time.Second):
		t.Fatal("UE Detach did not publish its terminal gate")
	}

	select {
	case <-s11.dsrSent:
		t.Fatal("Delete Session escaped before the admitted async callback drained")
	default:
	}
	if _, _, lateRelease, admitted := srv.beginAsyncUEOperation(ue.MMEUES1APID, "late-callback", nil); admitted {
		lateRelease()
		t.Fatal("new async callback admitted after UE Detach terminal gate")
	}

	close(releaseAsync)
	select {
	case <-asyncDone:
	case <-time.After(time.Second):
		t.Fatal("admitted async callback did not finish")
	}
	select {
	case <-s11.dsrSent:
	case <-time.After(time.Second):
		t.Fatal("Detach did not perform S11 cleanup after callback quiescence")
	}
	select {
	case err := <-detachDone:
		if err != nil {
			t.Fatalf("processDetach: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Detach did not complete after quiescence")
	}

	// Final terminal removal owns SMS/LPP/persistence cleanup but must not emit
	// a second DSR for the session already released by the Detach procedure.
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("final terminal removal did not claim Context")
	}
	if got := s11.dsrCalls.Load(); got != 1 {
		t.Fatalf("Delete Session calls = %d, want exactly one", got)
	}
}

func TestAsyncDiameterGenerationAndPhaseHaveSingleWinner(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.191:36412"
	ch := setupSendCapture(srv, remote)
	ue := allocateTestUE(srv, remote, 0, false)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	ue.ENBS1APID = 88
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.S6aULRGeneration = 4
	ue.Unlock()
	firstGeneration, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR)
	if err != nil {
		t.Fatalf("reserve old AIR owner: %v", err)
	}
	srv.CancelS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR, firstGeneration)
	requestGeneration, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR)
	if err != nil || requestGeneration != firstGeneration+1 {
		t.Fatalf("reserve current AIR owner: generation=%d err=%v", requestGeneration, err)
	}
	finishWire, admitted := srv.BeginS6aRequestWire(ue.MMEUES1APID, s6aProcedureAIR, requestGeneration)
	if !admitted || !finishWire(true) {
		t.Fatalf("publish current AIR wire owner: admitted=%t", admitted)
	}

	// A delayed answer from the preceding request generation must not claim a
	// later cycle of the same AttachStep or emit any NAS PDU.
	srv.HandleAIAResultGeneration(ue.MMEUES1APID, firstGeneration, make([]byte, 16), make([]byte, 8), make([]byte, 16), make([]byte, 32), nil)
	ue.Lock()
	step := ue.AttachStep
	ue.Unlock()
	if step != uecontext.AttachStepWaitingAIA {
		t.Fatalf("stale AIA changed AttachStep to %d", step)
	}
	select {
	case <-ch:
		t.Fatal("stale AIA emitted downlink NAS")
	default:
	}

	winnerAdmitted := make(chan struct{})
	releaseWinner := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "aia-result" && got == ue {
			close(winnerAdmitted)
			<-releaseWinner
		}
	}
	winnerDone := make(chan struct{})
	go func() {
		srv.HandleAIAResultGeneration(ue.MMEUES1APID, requestGeneration, make([]byte, 16), make([]byte, 8), make([]byte, 16), make([]byte, 32), nil)
		close(winnerDone)
	}()
	select {
	case <-winnerAdmitted:
	case <-time.After(time.Second):
		t.Fatal("winning AIA did not claim the published wire owner")
	}
	// The first answer atomically changes WaitingAIA to ProcessingAIA before
	// the hook; an exact duplicate cannot acquire a second operation owner.
	srv.HandleAIAResultGeneration(ue.MMEUES1APID, requestGeneration, make([]byte, 16), make([]byte, 8), make([]byte, 16), make([]byte, 32), nil)
	close(releaseWinner)
	select {
	case <-winnerDone:
	case <-time.After(time.Second):
		t.Fatal("winning AIA did not finish after hook release")
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("winning AIA did not emit Authentication Request")
	}
	select {
	case <-ch:
		t.Fatal("duplicate AIA emitted a second Authentication Request")
	default:
	}

	// The same request-generation check applies to ULA before it can create an
	// S11 session. Reset the explicit test phase without issuing network I/O.
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.Unlock()
	ulaGeneration, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureULR)
	if err != nil {
		t.Fatalf("reserve ULR owner: %v", err)
	}
	defer srv.CancelS6aRequestOwner(ue.MMEUES1APID, s6aProcedureULR, ulaGeneration)
	srv.HandleULAResultWithSubscriberProfileGeneration(ue.MMEUES1APID, ulaGeneration-1, "", nil, errors.New("stale ULA"))
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); !ok {
		t.Fatal("stale ULA terminalised the current Context")
	}
	ue.Lock()
	step = ue.AttachStep
	ue.Unlock()
	if step != uecontext.AttachStepWaitingULA {
		t.Fatalf("stale ULA changed AttachStep to %d", step)
	}
}

func TestStaleULAGenerationCannotCommitSMSRegistrationStateOrMetric(t *testing.T) {
	srv := newTAUTestServer()
	ue := allocateTestUE(srv, "192.0.2.192:36412", 0, false)
	fixedAt := time.Date(2026, 9, 5, 16, 30, 0, 0, time.UTC)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.S6aULRGeneration = 1
	ue.SMSRegistrationState = uecontext.SMSRegistrationPending
	ue.SMSRegistrationCause = "current-generation-pending"
	ue.SMSRegistrationAt = fixedAt
	ue.Unlock()
	requestGeneration, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureULR)
	if err != nil || requestGeneration != 2 {
		t.Fatalf("reserve current ULR owner: generation=%d err=%v", requestGeneration, err)
	}
	defer srv.CancelS6aRequestOwner(ue.MMEUES1APID, s6aProcedureULR, requestGeneration)

	metricBefore := &dto.Metric{}
	if err := metrics.SMSRegistrationSuccessTotal.Write(metricBefore); err != nil {
		t.Fatalf("read SMS success metric: %v", err)
	}
	before := metricBefore.GetCounter().GetValue()
	registered := true
	srv.HandleULAResultWithSubscriberProfileGenerationAndSMS(ue.MMEUES1APID, requestGeneration-1, "", nil, &registered, nil)

	ue.Lock()
	state := ue.SMSRegistrationState
	cause := ue.SMSRegistrationCause
	at := ue.SMSRegistrationAt
	step := ue.AttachStep
	ue.Unlock()
	if state != uecontext.SMSRegistrationPending || cause != "current-generation-pending" || !at.Equal(fixedAt) {
		t.Fatalf("stale ULA changed SMS registration state=%q cause=%q at=%s", state, cause, at)
	}
	if step != uecontext.AttachStepWaitingULA {
		t.Fatalf("stale ULA changed AttachStep to %d", step)
	}
	metricAfter := &dto.Metric{}
	if err := metrics.SMSRegistrationSuccessTotal.Write(metricAfter); err != nil {
		t.Fatalf("read SMS success metric after stale ULA: %v", err)
	}
	if after := metricAfter.GetCounter().GetValue(); after != before {
		t.Fatalf("stale ULA incremented SMS success metric: before=%v after=%v", before, after)
	}
}

func TestS6aWireAdmissionMakesExternalRemoveWaitAndDrainsExactlyOnce(t *testing.T) {
	srv := newTAUTestServer()
	ue := allocateTestUE(srv, "192.0.2.193:36412", 0, false)
	ue.Lock()
	ue.ENBS1APID = 19
	ue.S1AssociationEpoch = 44
	ue.S1BindingState = uecontext.S1BindingActive
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.Unlock()
	generation, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR)
	if err != nil {
		t.Fatalf("reserve AIR owner: %v", err)
	}
	finishWire, admitted := srv.BeginS6aRequestWire(ue.MMEUES1APID, s6aProcedureAIR, generation)
	if !admitted {
		t.Fatal("AIR wire was not admitted")
	}
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("external Remove did not publish while admitted wire was blocked")
	}
	select {
	case <-removeDone:
		t.Fatal("external Remove overtook admitted S6a wire owner")
	default:
	}
	if finishWire(false) {
		t.Fatal("failed wire retained an answer owner")
	}
	select {
	case removed := <-removeDone:
		if !removed {
			t.Fatal("external Remove lost terminal ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("external Remove did not converge after wire settlement")
	}
	if got := srv.pendingS6aRequestCount(); got != 0 {
		t.Fatalf("pending S6a owners = %d, want 0", got)
	}
}

func TestS6aWireAdmissionAndResetHaveOneOrderedWinner(t *testing.T) {
	for _, tc := range []struct {
		name       string
		resetFirst bool
	}{
		{name: "reset-before-wire", resetFirst: true},
		{name: "wire-before-reset", resetFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const (
				remote = "192.0.2.194:36412"
				epoch  = uint64(45)
				enbID  = uint32(0)
			)
			ue := allocateTestUE(srv, remote, 0, false)
			ue.Lock()
			ue.ENBS1APID = enbID
			ue.S1AssociationEpoch = epoch
			ue.S1BindingState = uecontext.S1BindingActive
			ue.AttachStep = uecontext.AttachStepWaitingULA
			ue.Unlock()
			generation, err := srv.BeginS6aRequestOwner(ue.MMEUES1APID, s6aProcedureULR)
			if err != nil {
				t.Fatalf("reserve ULR owner: %v", err)
			}
			item := resetConnectionItem{HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: enbID}
			if tc.resetFirst {
				matched, _, done := srv.queueCurrentS1Reset(ue, remote, epoch, item, "s6a-wire-test")
				if !matched || done == nil {
					t.Fatal("Reset did not claim exact owner")
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("Reset did not settle pre-wire request owner")
				}
				if finish, admitted := srv.BeginS6aRequestWire(ue.MMEUES1APID, s6aProcedureULR, generation); admitted {
					finish(false)
					t.Fatal("wire admitted after exact Reset won")
				}
			} else {
				finishWire, admitted := srv.BeginS6aRequestWire(ue.MMEUES1APID, s6aProcedureULR, generation)
				if !admitted {
					t.Fatal("wire did not win initial admission")
				}
				matched, deferred, done := srv.queueCurrentS1Reset(ue, remote, epoch, item, "s6a-wire-test")
				if !matched || !deferred || done == nil {
					t.Fatalf("Reset claim = matched=%t deferred=%t done=%v", matched, deferred, done != nil)
				}
				select {
				case <-done:
					t.Fatal("Reset completed before admitted wire settled")
				default:
				}
				if finishWire(true) {
					t.Fatal("wire retained answer owner after Reset published")
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("deferred Reset did not complete after wire settlement")
				}
			}
			if got := srv.pendingS6aRequestCount(); got != 0 {
				t.Fatalf("pending S6a owners = %d, want 0", got)
			}
		})
	}
}
