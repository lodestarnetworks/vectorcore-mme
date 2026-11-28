// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func newReachabilityTestServer() *Server {
	s := newTestServer(&mockS11{})
	s.nasCfg.Timers.T3412 = 2 // smallest representable GPRS timer duration
	s.emmTimersCfg = config.EMMTimersConfig{MobileReachableGuardSeconds: 0, ImplicitDetachSeconds: 1}
	return s
}

func TestMobileReachableUsesExactUEEffectiveT3412PlusGuard(t *testing.T) {
	s := newTestServer(&mockS11{})
	s.nasCfg.Timers.T3412 = 540
	s.emmTimersCfg = config.EMMTimersConfig{MobileReachableGuardSeconds: 240, ImplicitDetachSeconds: 60}
	ue := s.ueManager.Allocate()
	ue.Lock()
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.Unlock()
	selection, err := s.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	ue.Lock()
	if err := commitEffectiveT3412Locked(ue, selection); err != nil {
		ue.Unlock()
		t.Fatalf("commitEffectiveT3412Locked: %v", err)
	}
	ue.Unlock()
	if got := int(selection.T3412&0x1f) * 60; got != 600 {
		t.Fatalf("encoded T3412 got %d, want 600", got)
	}
	before := time.Now().UTC()
	s.armReachabilityForIdle(ue, "subscribed-t3412")
	ue.Lock()
	deadline := ue.MobileReachableDeadline
	ue.StopTimer(uecontext.TimerMobileReachable)
	ue.Unlock()
	got := deadline.Sub(before)
	if got < 839*time.Second || got > 841*time.Second {
		t.Fatalf("mobile-reachable duration got %v, want exact 600s + 240s guard", got)
	}
}

func TestMobileReachableRecoveredFallbackUsesSubscribedAndRoamingPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		roaming    bool
		subscribed uint32
		want       time.Duration
	}{
		{name: "home-subscribed", subscribed: 600, want: 600 * time.Second},
		{name: "roaming-local", roaming: true, subscribed: 600, want: 540 * time.Second},
		{name: "unencodable-subscribed-fallback", subscribed: 601, want: 540 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(&mockS11{})
			s.nasCfg.Timers.T3412 = 540
			s.emmTimersCfg = config.EMMTimersConfig{MobileReachableGuardSeconds: 0, ImplicitDetachSeconds: 60}
			ue := s.ueManager.Allocate()
			ue.Lock()
			ue.SubscribedPeriodicRAUTAUTimer = tc.subscribed
			ue.Roaming.IsRoaming = tc.roaming
			ue.EffectiveT3412Seconds = 0 // recovered pre-.21 context
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMIdle)
			ue.Unlock()
			before := time.Now().UTC()
			s.armReachabilityForIdle(ue, "recovered-policy")
			ue.Lock()
			deadline := ue.MobileReachableDeadline
			effective := ue.EffectiveT3412Seconds
			ue.StopTimer(uecontext.TimerMobileReachable)
			ue.Unlock()
			got := deadline.Sub(before)
			if got < tc.want-time.Second || got > tc.want+time.Second {
				t.Fatalf("duration got %v, want %v", got, tc.want)
			}
			if effective != uint32(tc.want/time.Second) {
				t.Fatalf("effective fallback got %d, want %d", effective, tc.want/time.Second)
			}
		})
	}
}

func TestMobileReachableExpiryPreservesPDNsAndStartsImplicitDetach(t *testing.T) {
	s := newReachabilityTestServer()
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000001"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMIdle
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: 100}
	s.armReachabilityForIdle(ue, "test")
	time.Sleep(2100 * time.Millisecond)
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered || len(ue.PDNs) != 1 {
		t.Fatalf("mobile expiry changed registration/session: state=%s pdns=%d", ue.EMMState, len(ue.PDNs))
	}
	if ue.ReachabilityState != "implicit-detach-pending" || !ue.ImplicitDetachTimerActive {
		t.Fatalf("unexpected reachability state: %q active=%v", ue.ReachabilityState, ue.ImplicitDetachTimerActive)
	}
}

func TestReachabilityRefreshCancelsPendingImplicitDetach(t *testing.T) {
	s := newReachabilityTestServer()
	ue := s.ueManager.Allocate()
	ue.EMMState, ue.ECMState = emm.StateRegistered, emm.ECMIdle
	ue.ReachabilityState = "implicit-detach-pending"
	ue.ImplicitDetachTimerActive = true
	ue.ImplicitDetachDeadline = time.Now().Add(time.Hour)
	ue.StartTimer(uecontext.TimerImplicitDetach, time.Hour, func() { t.Fatal("cancelled implicit timer fired") })
	s.refreshReachability(ue, "verified-tau")
	ue.Lock()
	defer ue.Unlock()
	if ue.ReachabilityState != "reachable" || ue.ImplicitDetachTimerActive || !ue.MobileReachableTimerActive {
		t.Fatalf("refresh did not restore reachability: %+v", ue)
	}
}

func TestImplicitDetachCleanupTimeoutFinalizesStuckPDN(t *testing.T) {
	s := newReachabilityTestServer()
	s.emmTimersCfg.ImplicitDetachCleanupTimeoutSeconds = 1
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000002"
	ue.EMMState, ue.ECMState = emm.StateRegistered, emm.ECMIdle
	ue.ImplicitDetachGeneration = 1
	ue.ImplicitDetachTimerActive = true
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: 100, SGWAddress: "192.0.2.1:2123"}
	s.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 1)
	if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); !ok {
		t.Fatal("UE finalized before bounded cleanup deadline")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("UE remained after implicit-detach cleanup timeout")
	}
}

// ── RestoreReachability tests ───────────────────────────────────────────────

func TestRestoreReachability_NoopWhenNotPersistent(t *testing.T) {
	s := newReachabilityTestServer()
	s.recoveryPersistent = false
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000010"
	rec := models.UERecoveryRecord{IMSI: ue.IMSI, MobileReachableDeadline: futureTime(time.Hour)}

	s.RestoreReachability(ue, rec)

	ue.Lock()
	defer ue.Unlock()
	if ue.MobileReachableTimerActive {
		t.Fatal("RestoreReachability armed a timer while recovery persistence is disabled")
	}
}

func TestRestoreReachability_ArmsMobileReachableFromFutureDeadline(t *testing.T) {
	s := newReachabilityTestServer()
	s.recoveryPersistent = true
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000011"
	deadline := time.Now().Add(time.Hour)
	rec := models.UERecoveryRecord{IMSI: ue.IMSI, MobileReachableDeadline: &deadline}

	s.RestoreReachability(ue, rec)

	ue.Lock()
	defer ue.Unlock()
	if !ue.MobileReachableTimerActive || ue.ReachabilityState != "reachable" {
		t.Fatalf("expected an armed mobile-reachable timer, got active=%v state=%q", ue.MobileReachableTimerActive, ue.ReachabilityState)
	}
	if !ue.MobileReachableDeadline.Equal(deadline) {
		t.Fatalf("deadline not preserved: got %v, want %v", ue.MobileReachableDeadline, deadline)
	}
}

func TestRestoreReachability_ArmsImplicitDetachFromFutureDeadline(t *testing.T) {
	s := newReachabilityTestServer()
	s.recoveryPersistent = true
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000012"
	deadline := time.Now().Add(time.Hour)
	rec := models.UERecoveryRecord{IMSI: ue.IMSI, ImplicitDetachDeadline: &deadline}

	s.RestoreReachability(ue, rec)

	ue.Lock()
	defer ue.Unlock()
	if !ue.ImplicitDetachTimerActive || ue.ReachabilityState != "implicit-detach-pending" {
		t.Fatalf("expected an armed implicit-detach timer, got active=%v state=%q", ue.ImplicitDetachTimerActive, ue.ReachabilityState)
	}
}

func TestRestoreReachability_ExpiredMobileReachableConvergesToImplicitDetach(t *testing.T) {
	s := newReachabilityTestServer()
	s.recoveryPersistent = true
	s.emmTimersCfg.ImplicitDetachSeconds = 1
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000013"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMIdle
	past := time.Now().Add(-time.Minute)
	rec := models.UERecoveryRecord{IMSI: ue.IMSI, MobileReachableDeadline: &past}

	s.RestoreReachability(ue, rec)

	// A deadline already in the past fires the expiry goroutine asynchronously.
	deadlineAt := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineAt) {
		ue.Lock()
		state := ue.ReachabilityState
		ue.Unlock()
		if state == "implicit-detach-pending" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expired mobile-reachable deadline did not converge to implicit-detach-pending")
}

func TestRestoreReachability_TerminalCleanupActiveResendsDeleteSessions(t *testing.T) {
	mock := &mockS11{}
	s := newTestServer(mock)
	s.nasCfg.Timers.T3412 = 2
	s.emmTimersCfg = config.EMMTimersConfig{MobileReachableGuardSeconds: 0, ImplicitDetachSeconds: 1, ImplicitDetachCleanupTimeoutSeconds: 5}
	s.recoveryPersistent = true
	ue := s.ueManager.Allocate()
	ue.IMSI = "001010000000014"
	ue.SGWC_TEID = 0x99887766
	ue.SGWAddress = "192.0.2.1:2123"
	ue.LocalS11TEID = 0x88776655
	ue.DefaultEBI = 5
	deadline := time.Now().Add(time.Hour)
	rec := models.UERecoveryRecord{IMSI: ue.IMSI, TerminalCleanupActive: true, TerminalCleanupDeadline: &deadline}

	s.RestoreReachability(ue, rec)

	ue.Lock()
	cleanupStarted := ue.ImplicitDetachCleanupStarted
	emmState := ue.EMMState
	ue.Unlock()
	if !cleanupStarted || emmState != emm.StateDeregisteredInitiated {
		t.Fatalf("expected terminal cleanup resumed, got started=%v emm=%s", cleanupStarted, emmState)
	}
	if len(mock.dsrCalls) != 1 {
		t.Fatalf("expected 1 re-driven DSR for the in-flight terminal cleanup, got %d", len(mock.dsrCalls))
	}
}

func TestResetAbortsReachabilityCallbacksBeforeRearmOrDeleteSession(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		prepare   func(*uecontext.Context)
		invoke    func(*Server, *uecontext.Context)
	}{
		{
			name: "mobile-reachable", operation: "mobile-reachable-expiry",
			prepare: func(ue *uecontext.Context) {
				ue.SetEMMState(emm.StateRegistered)
				ue.SetECMState(emm.ECMIdle)
				ue.MobileReachableGeneration = 3
				ue.MobileReachableTimerActive = true
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onMobileReachableExpiry(ue.MMEUES1APID, ue, 3) },
		},
		{
			name: "implicit-detach", operation: "implicit-detach-expiry",
			prepare: func(ue *uecontext.Context) {
				ue.SetEMMState(emm.StateRegistered)
				ue.SetECMState(emm.ECMIdle)
				ue.ImplicitDetachGeneration = 3
				ue.ImplicitDetachTimerActive = true
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 3) },
		},
		{
			name: "implicit-cleanup", operation: "implicit-cleanup",
			prepare: func(ue *uecontext.Context) {
				ue.SetEMMState(emm.StateDeregisteredInitiated)
				ue.SetECMState(emm.ECMConnected)
				ue.ImplicitDetachCleanupStarted = true
				ue.ImplicitDetachCleanupGeneration = 3
				ue.ImplicitDetachCleanupTimerActive = true
				ue.S1TerminalRemovalPending = true
				ue.S1TerminalAwaitReleaseComplete = true
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onImplicitDetachCleanupTimeout(ue.MMEUES1APID, ue, 3) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockS11{}
			srv := newTestServer(mock)
			const remote = "192.0.2.166:36412"
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.ENBGlobalID = remote
			ue.S1AssociationEpoch = 0
			ue.ENBS1APID = 0
			ue.S1BindingState = uecontext.S1BindingActive
			ue.S1BindingGeneration = 5
			if tc.operation != "implicit-cleanup" {
				ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: 0x1234, SGWAddress: "192.0.2.1:2123"}
			}
			tc.prepare(ue)
			ue.Unlock()

			admitted := make(chan struct{})
			resume := make(chan struct{})
			if tc.operation == "implicit-cleanup" {
				srv.afterImplicitDetachCleanupAdmitted = func(got *uecontext.Context, generation uint64, _ *uecontext.LifetimeLease) {
					if got == ue && generation == 3 {
						close(admitted)
						<-resume
					}
				}
			} else {
				srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
					if name == tc.operation && got == ue {
						close(admitted)
						<-resume
					}
				}
			}
			callbackDone := make(chan struct{})
			go func() {
				tc.invoke(srv, ue)
				close(callbackDone)
			}()
			<-admitted
			matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
			}, "reachability-race")
			if !matched || !deferred || resetDone == nil {
				t.Fatalf("Reset did not own callback seam: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
			}
			close(resume)
			<-callbackDone
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset did not complete after reachability callback aborted")
			}
			if len(mock.dsrCalls) != 0 {
				t.Fatalf("reachability callback emitted DSR after Reset publication: %+v", mock.dsrCalls)
			}
			ue.Lock()
			staleImplicit := ue.ImplicitDetachTimerActive && ue.ImplicitDetachGeneration == 3
			staleCleanup := ue.ImplicitDetachCleanupTimerActive && ue.ImplicitDetachCleanupGeneration == 3
			ue.Unlock()
			if staleImplicit || staleCleanup {
				t.Fatalf("Reset left exact old reachability timer owner live: implicit=%v cleanup=%v", staleImplicit, staleCleanup)
			}
		})
	}
}

func TestMobileReachableOperationWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	srv := newReachabilityTestServer()
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.MobileReachableGeneration = 7
	ue.MobileReachableTimerActive = true
	ue.Unlock()
	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "mobile-reachable-expiry" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.onMobileReachableExpiry(ue.MMEUES1APID, ue, 7)
		close(callbackDone)
	}()
	<-admitted
	removed := make(chan bool, 1)
	go func() { removed <- srv.ueManager.Remove(ue) }()
	deadline := time.After(time.Second)
	for !srv.ueManager.RemovalPending(ue) {
		select {
		case <-deadline:
			t.Fatal("Manager removal did not reach operation-lifetime drain")
		default:
		}
	}
	snapshot := srv.ueManager.InvariantSnapshot()
	if snapshot.RemovalPendingContexts != 1 || snapshot.ActiveOperationLeases == 0 {
		t.Fatalf("Manager did not retain admitted reachability operation: %+v", snapshot)
	}
	close(resume)
	<-callbackDone
	if !<-removed {
		t.Fatal("Manager removal lost ownership")
	}
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("UE remained indexed after reachability callback drained")
	}
}

func futureTime(d time.Duration) *time.Time {
	t := time.Now().Add(d)
	return &t
}
