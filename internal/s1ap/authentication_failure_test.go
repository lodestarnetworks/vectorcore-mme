// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

type authResyncS6a struct {
	s           *Server
	calls       atomic.Int32
	mu          sync.Mutex
	payload     []byte
	routed      roaming.S6aRequest
	visited     [3]byte
	generation  uint64
	fail        bool
	wireStarted chan struct{}
	wireRelease chan struct{}
}

func (f *authResyncS6a) SendAIR(string, [3]byte, uint32) error {
	return errors.New("unexpected legacy AIR")
}
func (f *authResyncS6a) SendULR(string, [3]byte, uint32) error { return nil }
func (f *authResyncS6a) SendPUR(string) error                  { return nil }
func (f *authResyncS6a) AbortSLgPositioning(uint32)            {}
func (f *authResyncS6a) SendResynchronizationAIR(_ string, p [3]byte, id uint32, b []byte) error {
	f.mu.Lock()
	f.visited = p
	f.mu.Unlock()
	return f.request(id, b)
}
func (f *authResyncS6a) SendResynchronizationAIRToHSS(r roaming.S6aRequest, id uint32, b []byte) error {
	f.mu.Lock()
	f.routed = r
	f.mu.Unlock()
	return f.request(id, b)
}
func (f *authResyncS6a) request(id uint32, b []byte) error {
	f.calls.Add(1)
	f.mu.Lock()
	f.payload = append([]byte{}, b...)
	f.mu.Unlock()
	if f.fail {
		return errors.New("injected request failure")
	}
	generation, err := f.s.BeginS6aRequestOwner(id, s6aProcedureAIR)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.generation = generation
	f.mu.Unlock()
	finish, ok := f.s.BeginS6aRequestWire(id, s6aProcedureAIR, generation)
	if !ok {
		f.s.CancelS6aRequestOwner(id, s6aProcedureAIR, generation)
		return errors.New("wire refused")
	}
	if f.wireStarted != nil {
		close(f.wireStarted)
		<-f.wireRelease
	}
	if !finish(true) {
		return errors.New("wire invalidated")
	}
	return nil
}
func authResyncFixture(t *testing.T) (*Server, *uecontext.Context, *authResyncS6a, chan []byte) {
	t.Helper()
	s := newTAUTestServer()
	ch := setupSendCapture(s, "192.0.2.77:36412")
	ue := allocateTestUE(s, "192.0.2.77:36412", 0, false)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	ue.ENBS1APID = 77
	ue.AttachStep = uecontext.AttachStepWaitingAuthResp
	ue.S6aAIRGeneration = 1
	ue.StoreAuthChallenge(bytes.Repeat([]byte{0x11}, 16), bytes.Repeat([]byte{0x22}, 8), bytes.Repeat([]byte{0x33}, 16), bytes.Repeat([]byte{0x44}, 32))
	ue.Unlock()
	f := &authResyncS6a{s: s}
	s.s6a = f
	t.Cleanup(func() {
		f.mu.Lock()
		g := f.generation
		f.mu.Unlock()
		if g != 0 {
			s.CancelS6aRequestOwner(ue.MMEUES1APID, s6aProcedureAIR, g)
		}
		s.removeUEContext(ue)
	})
	return s, ue, f, ch
}
func authResyncPDU() []byte {
	return append([]byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationFailure, emm.CauseSynchFailure, 0x30, 14}, bytes.Repeat([]byte{0x55}, 14)...)
}
func authResyncDispatch(s *Server, ue *uecontext.Context, raw []byte) error {
	result, err := nas.Decode(raw, 0, 0, nil, nil, 0)
	if err != nil {
		return err
	}
	return s.processEMM(ue, result, uecontext.AttachStepWaitingAuthResp)
}
func TestAuthResyncPriorRANDAndFreshAIA(t *testing.T) {
	s, ue, f, ch := authResyncFixture(t)
	if err := authResyncDispatch(s, ue, authResyncPDU()); err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 1 || !bytes.Equal(f.payload, append(bytes.Repeat([]byte{0x11}, 16), bytes.Repeat([]byte{0x55}, 14)...)) {
		t.Fatal("wrong standard RAND||AUTS")
	}
	ue.Lock()
	empty := ue.RAND == nil && ue.XRES == nil && ue.AUTN == nil && ue.KASME == nil
	phase, attempts := ue.AttachStep, ue.AuthResyncAttempts
	ue.Unlock()
	if !empty || phase != uecontext.AttachStepWaitingAIA || attempts != 1 {
		t.Fatal("old challenge retained or wrong phase")
	}
	if err := s.processAuthResponse(ue, append([]byte{8}, bytes.Repeat([]byte{0x22}, 8)...), s.log); err == nil {
		t.Fatal("accepted old RES while waiting AIA")
	}
	s.HandleAIAResultGeneration(ue.MMEUES1APID, 1, bytes.Repeat([]byte{0xaa}, 16), bytes.Repeat([]byte{0xbb}, 8), bytes.Repeat([]byte{0xcc}, 16), bytes.Repeat([]byte{0xdd}, 32), nil)
	select {
	case <-ch:
		t.Fatal("stale AIA sent NAS")
	default:
	}
	s.HandleAIAResultGeneration(ue.MMEUES1APID, f.generation, bytes.Repeat([]byte{0xa1}, 16), bytes.Repeat([]byte{0xb1}, 8), bytes.Repeat([]byte{0xc1}, 16), bytes.Repeat([]byte{0xd1}, 32), nil)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("replacement Authentication Request absent")
	}
	ue.Lock()
	phase = ue.AttachStep
	fresh := bytes.Equal(ue.RAND, bytes.Repeat([]byte{0xa1}, 16))
	ue.Unlock()
	if phase != uecontext.AttachStepWaitingAuthResp || !fresh {
		t.Fatal("new AIA was not installed")
	}
	if err := authResyncDispatch(s, ue, authResyncPDU()); err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 1 {
		t.Fatal("second consecutive sync failure retried")
	}
	if _, exists := s.ueManager.GetByMMEID(ue.MMEUES1APID); exists {
		t.Fatal("second failure retained UE")
	}
}
func TestAuthResyncTerminalAndMalformedCauses(t *testing.T) {
	for _, cause := range []byte{emm.CauseMACFailure, emm.CauseNonEPSAuthenticationUnacceptable} {
		t.Run(emm.CauseName(cause), func(t *testing.T) {
			s, ue, f, ch := authResyncFixture(t)
			if err := authResyncDispatch(s, ue, []byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationFailure, cause}); err != nil {
				t.Fatal(err)
			}
			if f.calls.Load() != 0 {
				t.Fatal("terminal cause requested vectors")
			}
			select {
			case <-ch:
			case <-time.After(time.Second):
				t.Fatal("Authentication Reject absent")
			}
			if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
				t.Fatal("terminal cause retained UE")
			}
		})
	}
	for _, raw := range [][]byte{authResyncPDU()[:8], append(authResyncPDU(), 0), {emm.PDEPSMobilityMgmt, emm.MsgAuthenticationFailure, 0xff}} {
		s, ue, f, _ := authResyncFixture(t)
		if err := authResyncDispatch(s, ue, raw); err == nil {
			t.Fatal("accepted malformed NAS failure")
		}
		ue.Lock()
		phase := ue.AttachStep
		ue.Unlock()
		if f.calls.Load() != 0 || phase != uecontext.AttachStepWaitingAuthResp {
			t.Fatal("malformed failure mutated/requested")
		}
	}
}
func TestAuthResyncDuplicateFailureRace(t *testing.T) {
	s, ue, f, _ := authResyncFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = authResyncDispatch(s, ue, authResyncPDU()) }()
	}
	wg.Wait()
	if f.calls.Load() != 1 {
		t.Fatalf("requests=%d", f.calls.Load())
	}
}
func TestAuthResyncFailureWinsLateResponseRace(t *testing.T) {
	s, ue, f, _ := authResyncFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s.afterAsyncUEOperationAdmitted = func(name string, _ *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "authentication-failure" {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- authResyncDispatch(s, ue, authResyncPDU()) }()
	<-entered
	if err := s.processAuthResponse(ue, append([]byte{8}, bytes.Repeat([]byte{0x22}, 8)...), s.log); err == nil {
		t.Fatal("late response won")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 1 {
		t.Fatal("resynchronization missing")
	}
}
func TestAuthResyncRemovalDuringWire(t *testing.T) {
	s, ue, f, ch := authResyncFixture(t)
	f.wireStarted = make(chan struct{})
	f.wireRelease = make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- authResyncDispatch(s, ue, authResyncPDU()) }()
	<-f.wireStarted
	if !s.removeUEContext(ue) {
		t.Fatal("terminal intent refused")
	}
	close(f.wireRelease)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wire owner failed to settle")
	}
	if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("terminal UE survived wire settlement")
	}
	select {
	case <-ch:
		t.Fatal("terminal operation emitted NAS")
	default:
	}
}
func TestAuthResyncUnavailableAndInvalidChallenge(t *testing.T) {
	for _, mode := range []int{0, 1, 2} {
		s, ue, f, _ := authResyncFixture(t)
		switch mode {
		case 0:
			f.fail = true
		case 1:
			ue.Lock()
			ue.RAND = nil
			ue.Unlock()
		case 2:
			ue.Lock()
			ue.S1ResetPending = true
			ue.Unlock()
		}
		err := authResyncDispatch(s, ue, authResyncPDU())
		if mode == 2 {
			if err == nil || f.calls.Load() != 0 {
				t.Fatal("reset accepted failure")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
			t.Fatal("failure retained UE")
		}
	}
}
func TestAuthResyncPreservesVerifiedRoamingDestination(t *testing.T) {
	s, ue, f, _ := authResyncFixture(t)
	home, _ := plmn.New("001", "01")
	serving, _ := plmn.New("235", "88")
	s.roamingConfigured = true
	ue.Lock()
	ue.Roaming = uecontext.RoamingState{HPLMN: home, ServingPLMN: serving, SelectedHSSRealm: "hss.example.test", SelectedHSSHost: "subscriber-hss.example.test"}
	ue.Unlock()
	if err := authResyncDispatch(s, ue, authResyncPDU()); err != nil {
		t.Fatal(err)
	}
	if f.routed.DestinationRealm != "hss.example.test" || f.routed.DestinationHost != "subscriber-hss.example.test" || f.routed.VisitedPLMN != serving {
		t.Fatal("resync bypassed verified route")
	}
}

func TestAuthResyncResponseWinsFailureRace(t *testing.T) {
	s, ue, f, _ := authResyncFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s.afterAsyncUEOperationAdmitted = func(name string, _ *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "authentication-response" {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.processAuthResponse(ue, append([]byte{8}, bytes.Repeat([]byte{0x22}, 8)...), s.log) }()
	<-entered
	if err := authResyncDispatch(s, ue, authResyncPDU()); err == nil {
		t.Fatal("failure crossed response owner")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("response owner failed to release")
	}
	if f.calls.Load() != 0 {
		t.Fatal("race requested replacement vectors after response won")
	}
}

func TestAuthResyncWrongRESIsAuthenticationReject(t *testing.T) {
	s, ue, f, ch := authResyncFixture(t)
	if err := s.processAuthResponse(ue, append([]byte{8}, bytes.Repeat([]byte{0xff}, 8)...), s.log); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-ch:
		if !bytes.Equal(decodeDownlinkNASFromRawPDU(t, raw), emm.EncodeAuthenticationReject()) {
			t.Fatal("wrong RES did not send Authentication Reject")
		}
	case <-time.After(time.Second):
		t.Fatal("wrong RES emitted no terminal reject")
	}
	if f.calls.Load() != 0 {
		t.Fatal("wrong RES requested replacement vectors")
	}
	if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("wrong RES retained UE")
	}
}

type authResyncRecoveryStore struct {
	noopStore
	ueWrites      atomic.Int32
	sessionWrites atomic.Int32
}

func (r *authResyncRecoveryStore) UpsertUERecoveryRecord(context.Context, *models.UERecoveryRecord) error {
	r.ueWrites.Add(1)
	return nil
}
func (r *authResyncRecoveryStore) UpsertSessionRecoveryRecord(context.Context, *models.SessionRecoveryRecord) error {
	r.sessionWrites.Add(1)
	return nil
}
func TestAuthResyncFailedTemporaryIMSIDoesNotPersistOrReplaceRegistered(t *testing.T) {
	for _, cause := range []byte{emm.CauseMACFailure, emm.CauseNonEPSAuthenticationUnacceptable} {
		t.Run(emm.CauseName(cause), func(t *testing.T) {
			s, temporary, _, _ := authResyncFixture(t)
			registered := allocateTestUE(s, "192.0.2.88:36412", 0, true)
			registered.Lock()
			registered.KASME = bytes.Repeat([]byte{0x77}, 32)
			registered.KNASint = bytes.Repeat([]byte{0x88}, 16)
			registered.Unlock()
			s.ueManager.UpdateIMSI(registered, temporary.IMSI)
			store := &authResyncRecoveryStore{}
			s.store = store
			s.recoveryPersistent = true
			before, _ := s.buildRecoveryRecordsLocked(registered, models.RecoveryStateActiveSnapshot, "ACTIVE")
			// Competing new registered ownership may be installed after the
			// temporary failure is admitted, before terminal persistence.
			replacement := allocateTestUE(s, "192.0.2.99:36412", 0, true)
			replacement.Lock()
			replacement.KASME = bytes.Repeat([]byte{0x99}, 32)
			replacement.Unlock()
			entered, release := make(chan struct{}), make(chan struct{})
			s.afterAsyncUEOperationAdmitted = func(name string, _ *uecontext.Context, _ *uecontext.LifetimeLease) {
				if name == "authentication-failure" {
					close(entered)
					<-release
				}
			}
			done := make(chan error, 1)
			go func() {
				done <- authResyncDispatch(s, temporary, []byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationFailure, cause})
			}()
			<-entered
			s.ueManager.UpdateIMSI(replacement, temporary.IMSI)
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			after, _ := s.buildRecoveryRecordsLocked(registered, models.RecoveryStateActiveSnapshot, "ACTIVE")
			if !bytes.Equal(before.KASME, after.KASME) || before.ContextID != after.ContextID || before.LastEMMState != after.LastEMMState {
				t.Fatal("registered EPS context was changed by failed temporary AKA")
			}
			owner, ok := s.ueManager.GetByIMSI(temporary.IMSI)
			if !ok || owner != replacement {
				t.Fatal("temporary removal changed registered IMSI owner")
			}
			if rec, sess := s.buildRecoveryRecordsLocked(temporary, models.RecoveryStateDisconnected, "TERMINAL_REMOVE"); rec != nil || sess != nil {
				t.Fatal("unconfirmed temporary context generated a recovery snapshot")
			}
			if store.ueWrites.Load() != 0 || store.sessionWrites.Load() != 0 {
				t.Fatal("failed temporary context queued a DB write")
			}
			// Disable the fixture's remaining unrelated cleanup persistence.
			s.recoveryPersistent = false
			s.removeUEContext(registered)
			s.removeUEContext(replacement)
		})
	}
}
