// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1replacementprototype

import (
	"reflect"
	"testing"
)

func observedServiceRequestCollision() Input {
	return Input{
		TransactionID:      "sr-mme2-g59-enb26-to-enb28",
		Procedure:          ProcedureServiceRequest,
		Old:                AccessTuple{Remote: "192.0.2.226:51388", HasMMEID: true, MMEID: 2, HasENBID: true, ENBID: 26},
		Temp:               AccessTuple{Remote: "192.0.2.226:51388", HasMMEID: true, MMEID: 60, HasENBID: true, ENBID: 28},
		OldGeneration:      59,
		Authenticated:      true,
		ECMConnected:       true,
		RequestFingerprint: "sr-count61-shortmac-f053",
		PDNSessions:        []string{"internet|f2b398bf", "ims|f2b398bf"},
	}
}

func kinds(actions []Action) []ActionKind {
	out := make([]ActionKind, len(actions))
	for i := range actions {
		out[i] = actions[i].Kind
	}
	return out
}

func TestObserved26To28ServiceRequestRequiresOldTerminalBeforeICS(t *testing.T) {
	in := observedServiceRequestCollision()
	b, actions, err := New(in)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := kinds(actions), []ActionKind{ActionRABRDrop, ActionRABRDrop}; !reflect.DeepEqual(got, want) {
		t.Fatalf("initial actions %v, want %v", got, want)
	}
	if actions[0].SessionKey != "ims|f2b398bf" || actions[1].SessionKey != "internet|f2b398bf" {
		t.Fatalf("RABR order is not deterministic: %+v", actions)
	}

	oldToken := Token{TransactionID: in.TransactionID, BindingGeneration: 59}
	if got := b.RABRResult(oldToken, "ims|f2b398bf", true); len(got) != 0 {
		t.Fatalf("old release overtook pending RABR: %+v", got)
	}
	actions = b.RABRResult(oldToken, "internet|f2b398bf", true)
	if got, want := kinds(actions), []ActionKind{ActionReleaseOldS1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("post-RABR actions %v, want %v", got, want)
	}
	if !actions[0].Tuple.Exact(in.Old) {
		t.Fatalf("release did not target exact retained pair: %+v", actions[0])
	}
	if snapshot := b.Snapshot(); snapshot.Replacement.ENBID != 28 || snapshot.Replacement.MMEID != 2 || snapshot.Phase != PhaseWaitOldS1Terminal {
		t.Fatalf("unexpected pending replacement: %+v", snapshot)
	}

	// This is the `.20` failure boundary: an immediate ICS here would reuse
	// MME UE ID 2 while the eNB still owns pair 2/26.  The model emits none.
	for _, action := range b.Snapshot().History {
		if action.Kind == ActionBindReplacement || action.Kind == ActionSendResumeICS {
			t.Fatalf("replacement escaped before old release terminal: %+v", action)
		}
	}

	wrong := in.Old
	wrong.ENBID = 28
	if got := b.OldAccessTerminal(oldToken, wrong, OldTerminalReleaseComplete); len(got) != 0 {
		t.Fatalf("wrong tuple opened barrier: %+v", got)
	}
	actions = b.OldAccessTerminal(oldToken, in.Old, OldTerminalReleaseComplete)
	if got, want := kinds(actions), []ActionKind{ActionBindReplacement, ActionSendResumeICS}; !reflect.DeepEqual(got, want) {
		t.Fatalf("old terminal actions %v, want %v", got, want)
	}
	if actions[0].Token.BindingGeneration != 60 || actions[0].Tuple.MMEID != 2 || actions[0].Tuple.ENBID != 28 {
		t.Fatalf("replacement tuple/generation wrong: %+v", actions[0])
	}

	newToken := Token{TransactionID: in.TransactionID, BindingGeneration: 60}
	actions = b.ICSResult(newToken, actions[0].Tuple, true)
	if got, want := kinds(actions), []ActionKind{ActionMBRForward, ActionMBRForward}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ICS actions %v, want %v", got, want)
	}
	if got := b.MBRResult(newToken, "internet|f2b398bf", true); len(got) != 0 {
		t.Fatalf("completed after only one MBR: %+v", got)
	}
	if got := b.MBRResult(newToken, "ims|f2b398bf", true); len(got) != 0 {
		t.Fatalf("unexpected terminal action: %+v", got)
	}
	if got := b.Snapshot().Phase; got != PhaseComplete {
		t.Fatalf("phase %s, want complete", got)
	}
}

func TestActiveTAUUsesSameBarrier(t *testing.T) {
	in := observedServiceRequestCollision()
	in.Procedure = ProcedureActiveTAU
	in.TransactionID = "tau-mme2-g28-enb27-to-enb28"
	in.Old.ENBID = 27
	in.OldGeneration = 28
	b, actions, err := New(in)
	if err != nil {
		t.Fatal(err)
	}
	if b.Snapshot().Procedure != ProcedureActiveTAU || len(actions) != 2 {
		t.Fatalf("active TAU did not enter common barrier: %+v %+v", b.Snapshot(), actions)
	}
}

func TestStaleCallbacksCannotMutateNewerReplacement(t *testing.T) {
	in := observedServiceRequestCollision()
	b, _, _ := New(in)
	old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
	staleTx := old
	staleTx.TransactionID = "previous-transaction"
	staleGeneration := old
	staleGeneration.BindingGeneration--
	if got := b.RABRResult(staleTx, "ims|f2b398bf", true); len(got) != 0 {
		t.Fatalf("stale transaction emitted %+v", got)
	}
	if got := b.RABRResult(staleGeneration, "ims|f2b398bf", true); len(got) != 0 {
		t.Fatalf("stale generation emitted %+v", got)
	}
	if got := b.OldAccessTerminal(staleTx, in.Old, OldTerminalReleaseComplete); len(got) != 0 {
		t.Fatalf("stale terminal callback emitted %+v", got)
	}
	if b.Snapshot().IgnoredCallbacks < 3 {
		t.Fatalf("ignored callback counter %d, want >=3", b.Snapshot().IgnoredCallbacks)
	}
}

func TestPartialResetBeforeRABRCompletionCannotOvertakeS11(t *testing.T) {
	in := observedServiceRequestCollision()
	b, _, _ := New(in)
	old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
	if got := b.PartialReset(old, in.Old); len(got) != 0 {
		t.Fatalf("early reset opened barrier before RABR: %+v", got)
	}
	if !b.Snapshot().OldTerminalSeen {
		t.Fatal("exact old reset was not retained")
	}
	if got := b.RABRResult(old, "ims|f2b398bf", true); len(got) != 0 {
		t.Fatalf("one RABR opened barrier: %+v", got)
	}
	actions := b.RABRResult(old, "internet|f2b398bf", true)
	if got, want := kinds(actions), []ActionKind{ActionBindReplacement, ActionSendResumeICS}; !reflect.DeepEqual(got, want) {
		t.Fatalf("actions %v, want %v", got, want)
	}
}

func TestFailurePathsNeverReuseMMEIDOrForwardBearer(t *testing.T) {
	tests := []struct {
		name string
		run  func(*Barrier, Input)
	}{
		{
			name: "rabr-failure",
			run: func(b *Barrier, in Input) {
				b.RABRResult(Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}, "ims|f2b398bf", false)
			},
		},
		{
			name: "release-timeout",
			run: func(b *Barrier, in Input) {
				old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
				b.RABRResult(old, "ims|f2b398bf", true)
				b.RABRResult(old, "internet|f2b398bf", true)
				b.OldReleaseTimeout(old)
			},
		},
		{
			name: "replacement-ics-failure",
			run: func(b *Barrier, in Input) {
				old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
				b.RABRResult(old, "ims|f2b398bf", true)
				b.RABRResult(old, "internet|f2b398bf", true)
				actions := b.OldAccessTerminal(old, in.Old, OldTerminalReleaseComplete)
				b.ICSResult(Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration + 1}, actions[0].Tuple, false)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := observedServiceRequestCollision()
			b, _, _ := New(in)
			tc.run(b, in)
			if b.Snapshot().Phase != PhaseTerminalFault {
				t.Fatalf("phase %s, want terminal fault", b.Snapshot().Phase)
			}
			seenFault := false
			for _, action := range b.Snapshot().History {
				if action.Kind == ActionRaiseTerminalFault {
					seenFault = true
				}
				if tc.name != "replacement-ics-failure" && (action.Kind == ActionBindReplacement || action.Kind == ActionSendResumeICS || action.Kind == ActionMBRForward) {
					t.Fatalf("unsafe action after %s: %+v", tc.name, action)
				}
				if tc.name == "replacement-ics-failure" && action.Kind == ActionMBRForward {
					t.Fatalf("MBR emitted after ICS failure: %+v", action)
				}
			}
			if !seenFault {
				t.Fatal("terminal fault action absent")
			}
		})
	}
}

func TestDuplicateAndCompetingInitialUEContainment(t *testing.T) {
	in := observedServiceRequestCollision()
	b, _, _ := New(in)
	old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
	duplicate := in.Temp
	duplicate.MMEID = 61
	actions := b.DuplicateInitialUE(old, duplicate, in.RequestFingerprint)
	if got, want := kinds(actions), []ActionKind{ActionDiscardDuplicateTemp}; !reflect.DeepEqual(got, want) {
		t.Fatalf("duplicate actions %v, want %v", got, want)
	}
	competing := duplicate
	competing.ENBID = 29
	actions = b.DuplicateInitialUE(old, competing, "sr-count62-shortmac-369a")
	if got, want := kinds(actions), []ActionKind{ActionRejectCompetingTemp, ActionReleaseCompetingTemp}; !reflect.DeepEqual(got, want) {
		t.Fatalf("competing actions %v, want %v", got, want)
	}
	if b.Snapshot().Phase != PhaseReleaseAccessBearers {
		t.Fatalf("containment changed transaction phase to %s", b.Snapshot().Phase)
	}
}

func TestDDNIsNotFalselyAcceptedDuringAnyIncompletePhase(t *testing.T) {
	in := observedServiceRequestCollision()
	b, _, _ := New(in)
	assertFailure := func(name string) {
		t.Helper()
		actions := b.DDN("ims|f2b398bf")
		if got, want := kinds(actions), []ActionKind{ActionDDNSystemFailure}; !reflect.DeepEqual(got, want) || actions[0].Cause != GTPv2CauseSystemFailure {
			t.Fatalf("%s DDN actions %+v", name, actions)
		}
	}
	old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
	newToken := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration + 1}
	assertFailure("rabr")
	b.RABRResult(old, "ims|f2b398bf", true)
	b.RABRResult(old, "internet|f2b398bf", true)
	assertFailure("release")
	actions := b.OldAccessTerminal(old, in.Old, OldTerminalReleaseComplete)
	assertFailure("ics")
	b.ICSResult(newToken, actions[0].Tuple, true)
	assertFailure("mbr")
	b.MBRResult(newToken, "ims|f2b398bf", true)
	b.MBRResult(newToken, "internet|f2b398bf", true)
	if got := b.DDN("ims|f2b398bf"); len(got) != 0 {
		t.Fatalf("completed transaction intercepted DDN: %+v", got)
	}
}

func TestZeroIDsRequirePresenceAndRemainExactlyCorrelated(t *testing.T) {
	in := observedServiceRequestCollision()
	in.Old.MMEID = 0
	in.Old.ENBID = 0
	in.Temp.MMEID = 0
	in.Temp.ENBID = 28
	b, _, err := New(in)
	if err != nil {
		t.Fatalf("present zero IDs rejected: %v", err)
	}
	old := Token{TransactionID: in.TransactionID, BindingGeneration: in.OldGeneration}
	b.RABRResult(old, "ims|f2b398bf", true)
	b.RABRResult(old, "internet|f2b398bf", true)
	absent := in.Old
	absent.HasMMEID = false
	if got := b.OldAccessTerminal(old, absent, OldTerminalReleaseComplete); len(got) != 0 {
		t.Fatalf("absent ID matched present zero: %+v", got)
	}
	if got := b.OldAccessTerminal(old, in.Old, OldTerminalReleaseComplete); len(got) != 2 {
		t.Fatalf("present zero pair did not open barrier: %+v", got)
	}
}

func TestNonCollisionsAreRejectedByModel(t *testing.T) {
	cases := []Input{
		func() Input { in := observedServiceRequestCollision(); in.Authenticated = false; return in }(),
		func() Input { in := observedServiceRequestCollision(); in.ECMConnected = false; return in }(),
		func() Input { in := observedServiceRequestCollision(); in.Temp.ENBID = in.Old.ENBID; return in }(),
		func() Input { in := observedServiceRequestCollision(); in.Temp.Remote = "192.0.2.226:60000"; return in }(),
	}
	for i, in := range cases {
		if _, _, err := New(in); err != ErrNotCollision {
			t.Fatalf("case %d error %v, want %v", i, err, ErrNotCollision)
		}
	}
}
