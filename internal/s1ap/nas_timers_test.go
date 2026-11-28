// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"testing"

	"github.com/vectorcore/mme/internal/nas/timer"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestNasEMMTimers_UsesSubscribedT3412WhenNotRoaming(t *testing.T) {
	srv := newTestServer(nil)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.Unlock()

	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	if got := timer.DecodeGPRSTimer(selection.T3412); got != 600 {
		t.Fatalf("T3412 got %d seconds, want 600 (subscribed value)", got)
	}
	ue.Lock()
	effective := ue.EffectiveT3412Seconds
	ue.Unlock()
	if effective != 0 {
		t.Fatalf("timer derivation published effective T3412 %d before confirmed send", effective)
	}
	ue.Lock()
	if err := commitEffectiveT3412Locked(ue, selection); err != nil {
		ue.Unlock()
		t.Fatalf("commit effective T3412: %v", err)
	}
	effective = ue.EffectiveT3412Seconds
	ue.Unlock()
	if effective != 600 {
		t.Fatalf("committed effective T3412 got %d seconds, want 600", effective)
	}
}

func TestEffectiveT3412PublishesOnlyInConfirmedAcceptCommit(t *testing.T) {
	writer := &protectedNASEgressWriter{}
	srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
	ue.Lock()
	ue.EffectiveT3412Seconds = 540
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.Unlock()
	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	ue.Lock()
	if got := ue.EffectiveT3412Seconds; got != 540 {
		ue.Unlock()
		t.Fatalf("pure Accept build changed effective T3412 to %d", got)
	}
	ue.Unlock()
	if err := srv.sendPreparedProtectedNASOwnedAndCommit(ue, []byte{0x27, 0x42}, 0, "TAU Accept", func(owner *uecontext.Context) error {
		return commitEffectiveT3412Locked(owner, selection)
	}); err != nil {
		t.Fatalf("confirmed Accept send: %v", err)
	}
	ue.Lock()
	effective := ue.EffectiveT3412Seconds
	ue.Unlock()
	if effective != 600 {
		t.Fatalf("confirmed Accept committed effective T3412 %d, want 600", effective)
	}
}

func TestEffectiveT3412PreservesLastDeliveredValueOnEveryFailedSendClass(t *testing.T) {
	for _, tc := range []struct {
		name      string
		writerErr error
		preReject bool
		wantCount uint32
	}{
		{name: "pre-admission-owner-rejection", preReject: true, wantCount: 0},
		{name: "admitted-ambiguous-write-error", writerErr: errors.New("injected SCTP error"), wantCount: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &protectedNASEgressWriter{err: tc.writerErr}
			srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
			ue.Lock()
			ue.EffectiveT3412Seconds = 540
			ue.SubscribedPeriodicRAUTAUTimer = 600
			if tc.preReject {
				ue.S1AssociationOperations = 0
			}
			ue.Unlock()
			selection, err := srv.nasEMMTimers(ue)
			if err != nil {
				t.Fatalf("nasEMMTimers: %v", err)
			}
			err = srv.sendPreparedProtectedNASOwnedAndCommit(ue, []byte{0x27, 0x42}, 0, "TAU Accept", func(owner *uecontext.Context) error {
				return commitEffectiveT3412Locked(owner, selection)
			})
			if err == nil {
				t.Fatal("failed Accept send returned success")
			}
			ue.Lock()
			effective := ue.EffectiveT3412Seconds
			count := uint32(ue.DLNASCount)
			ue.Unlock()
			if effective != 540 || count != tc.wantCount {
				t.Fatalf("failed send state effective=%d count=%d, want 540/%d", effective, count, tc.wantCount)
			}
		})
	}
}

func TestEffectiveT3412RejectsStalePolicyAtConfirmedCommit(t *testing.T) {
	writer := &protectedNASEgressWriter{}
	srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
	ue.Lock()
	ue.EffectiveT3412Seconds = 540
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.Unlock()
	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	ue.Lock()
	ue.Roaming.IsRoaming = true
	ue.Unlock()
	err = srv.sendPreparedProtectedNASOwnedAndCommit(ue, []byte{0x27, 0x42}, 0, "TAU Accept", func(owner *uecontext.Context) error {
		return commitEffectiveT3412Locked(owner, selection)
	})
	if err == nil {
		t.Fatal("stale timer policy committed after confirmed send")
	}
	ue.Lock()
	effective := ue.EffectiveT3412Seconds
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if effective != 540 || count != 1 {
		t.Fatalf("stale policy outcome effective=%d count=%d, want 540/1", effective, count)
	}
}

func TestDeliveredEMMAcceptMovesSGsTMSIOnlyWithConfirmedExactCommit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		writerErr error
		preReject bool
		success   bool
		wantCount uint32
	}{
		{name: "confirmed-success", success: true, wantCount: 1},
		{name: "pre-admission-rejection", preReject: true, wantCount: 0},
		{name: "admitted-write-error", writerErr: errors.New("injected ambiguous SCTP failure"), wantCount: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &protectedNASEgressWriter{err: tc.writerErr}
			srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
			pending := uint32(0xaabbccdd)
			priorSent := uint32(0x11223344)
			ue.Lock()
			ue.EffectiveT3412Seconds = 540
			ue.SubscribedPeriodicRAUTAUTimer = 600
			ue.SGsPendingNewTMSI = &pending
			ue.SGsSentNewTMSI = &priorSent
			if tc.preReject {
				ue.S1AssociationOperations = 0
			}
			ue.Unlock()
			selection, err := srv.nasEMMTimers(ue)
			if err != nil {
				t.Fatalf("nasEMMTimers: %v", err)
			}
			err = srv.sendPreparedProtectedNASOwnedAndCommit(ue, []byte{0x27, 0x42}, 0, "EMM Accept", func(owner *uecontext.Context) error {
				return commitDeliveredEMMAcceptLocked(owner, selection, &pending)
			})
			if tc.success && err != nil {
				t.Fatalf("confirmed Accept: %v", err)
			}
			if !tc.success && err == nil {
				t.Fatal("failed Accept returned success")
			}
			ue.Lock()
			count := uint32(ue.DLNASCount)
			effective := ue.EffectiveT3412Seconds
			gotPending, gotSent := ue.SGsPendingNewTMSI, ue.SGsSentNewTMSI
			ue.Unlock()
			if count != tc.wantCount {
				t.Fatalf("DL COUNT=%d, want %d", count, tc.wantCount)
			}
			if tc.success {
				if effective != 600 || gotPending != nil || gotSent != &pending {
					t.Fatalf("confirmed delivery state effective=%d pending=%p sent=%p, want 600/nil/%p",
						effective, gotPending, gotSent, &pending)
				}
			} else if effective != 540 || gotPending != &pending || gotSent != &priorSent {
				t.Fatalf("failed delivery mutated state effective=%d pending=%p sent=%p",
					effective, gotPending, gotSent)
			}
		})
	}
}

func TestDeliveredEMMAcceptRejectsReplacedTMSIOwnerWithoutPartialCommit(t *testing.T) {
	writer := &protectedNASEgressWriter{}
	srv, ue, remote, epoch := installProtectedNASEgressFixture(t, writer)
	original := uint32(0xaabbccdd)
	replacement := uint32(0x55667788)
	priorSent := uint32(0x11223344)
	ue.Lock()
	ue.EffectiveT3412Seconds = 540
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.SGsPendingNewTMSI = &replacement
	ue.SGsSentNewTMSI = &priorSent
	ue.Unlock()
	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	err = srv.sendPreparedProtectedNASOwnedAndCommit(ue, []byte{0x27, 0x42}, 0, "stale TMSI Accept", func(owner *uecontext.Context) error {
		return commitDeliveredEMMAcceptLocked(owner, selection, &original)
	})
	if err == nil {
		t.Fatal("replaced pending TMSI owner committed")
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	effective := ue.EffectiveT3412Seconds
	gotPending, gotSent := ue.SGsPendingNewTMSI, ue.SGsSentNewTMSI
	ue.Unlock()
	if count != 1 || effective != 540 || gotPending != &replacement || gotSent != &priorSent {
		t.Fatalf("stale TMSI commit partially mutated count=%d effective=%d pending=%p sent=%p",
			count, effective, gotPending, gotSent)
	}
	if !srv.associationTerminal(remote, epoch) || writer.closed.Load() == 0 {
		t.Fatal("post-receipt TMSI owner rejection did not fail-close exact association")
	}
}

func TestNasEMMTimers_IgnoresSubscribedT3412WhenRoaming(t *testing.T) {
	srv := newTestServer(nil)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SubscribedPeriodicRAUTAUTimer = 600
	ue.Roaming.IsRoaming = true
	ue.Unlock()

	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	if got, want := timer.DecodeGPRSTimer(selection.T3412), timer.DefaultT3412; got != want {
		t.Fatalf("T3412 got %d seconds, want %d (configured default, roaming UE)", got, want)
	}
	if selection.EffectiveT3412Seconds != uint32(timer.DefaultT3412) {
		t.Fatalf("roaming effective T3412 selection got %d, want %d", selection.EffectiveT3412Seconds, timer.DefaultT3412)
	}
}

func TestNasEMMTimers_FallsBackWhenSubscribedValueNotEncodable(t *testing.T) {
	srv := newTestServer(nil)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SubscribedPeriodicRAUTAUTimer = 601 // not a multiple of any valid GPRS-timer granularity
	ue.Unlock()

	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	if got, want := timer.DecodeGPRSTimer(selection.T3412), timer.DefaultT3412; got != want {
		t.Fatalf("T3412 got %d seconds, want %d (configured default, unencodable subscribed value)", got, want)
	}
	if selection.EffectiveT3412Seconds != uint32(timer.DefaultT3412) {
		t.Fatalf("fallback effective T3412 selection got %d, want %d", selection.EffectiveT3412Seconds, timer.DefaultT3412)
	}
}

func TestNasEMMTimers_UsesConfiguredDefaultWhenNoSubscribedValue(t *testing.T) {
	srv := newTestServer(nil)
	ue := srv.ueManager.Allocate()

	selection, err := srv.nasEMMTimers(ue)
	if err != nil {
		t.Fatalf("nasEMMTimers: %v", err)
	}
	if got, want := timer.DecodeGPRSTimer(selection.T3412), timer.DefaultT3412; got != want {
		t.Fatalf("T3412 got %d seconds, want %d (configured default)", got, want)
	}
}
