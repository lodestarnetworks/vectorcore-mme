// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// The eNB sends UE Context Release Complete once and does not repeat it
// (TS 36.413 clause 8.3.3). One that arrives while a DDN operation for the same
// UE is still in flight must wait for that bounded operation. Answering it with
// an Error Indication and dropping it left the UE ECM-CONNECTED and release
// pending with no eNB context, so it could not be paged.
func TestReleaseCompleteWaitsForInFlightDDNOperation(t *testing.T) {
	mock := &releasePendingDDNS11{ackEntered: make(chan struct{}, 1), ackRelease: make(chan struct{})}
	f := newReleasePendingFixture(t, mock)

	ddnDone := make(chan struct{})
	go func() {
		defer close(ddnDone)
		f.ddn(0x211002)
	}()
	mustReceiveReplacementTest(t, mock.ackEntered, "DDN Ack send while its operation is in flight")

	completeDone := make(chan struct{})
	go func() {
		defer close(completeDone)
		f.releaseComplete()
	}()
	select {
	case raw := <-f.wire:
		msg, err := pdu.Decode(raw)
		t.Fatalf("Release Complete during an in-flight DDN produced S1AP %+v (err %v) instead of waiting", msg, err)
	case <-completeDone:
		t.Fatal("Release Complete returned while a DDN operation was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(mock.ackRelease)
	mustReceiveReplacementTest(t, ddnDone, "DDN operation completion")
	mustReceiveReplacementTest(t, completeDone, "Release Complete after the DDN operation finished")
	page, err := pdu.Decode(mustReceiveReplacementTest(t, f.wire, "deferred DDN page after the waited Release Complete"))
	if err != nil || page.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("post-release PDU=%+v err=%v, want Paging", page, err)
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ECMState != emm.ECMIdle || f.ue.S1BindingState != uecontext.S1BindingReleased || f.ue.S1ReleasePending ||
		f.ue.S1AssociationOperations != 0 || f.ue.S1DDNDispatchOperations != 0 {
		t.Fatalf("waited Release Complete left ECM=%v binding=%v pending=%v ops=%d/%d",
			f.ue.ECMState, f.ue.S1BindingState, f.ue.S1ReleasePending, f.ue.S1AssociationOperations, f.ue.S1DDNDispatchOperations)
	}
	if acks, _ := mock.snapshot(); len(acks) != 1 || acks[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN acks %+v, want one Request accepted", acks)
	}
}

// The wait is bounded so that a DDN operation which never finishes cannot hold
// the eNB association: the Release Complete then gets the previous
// fail-closed answer.
func TestReleaseCompleteDDNWaitIsBounded(t *testing.T) {
	mock := &releasePendingDDNS11{ackEntered: make(chan struct{}, 1), ackRelease: make(chan struct{})}
	f := newReleasePendingFixture(t, mock)
	f.srv.releaseCompleteDDNWait = 50 * time.Millisecond

	ddnDone := make(chan struct{})
	go func() {
		defer close(ddnDone)
		f.ddn(0x211003)
	}()
	mustReceiveReplacementTest(t, mock.ackEntered, "DDN Ack send while its operation is in flight")

	started := time.Now()
	f.releaseComplete()
	if elapsed := time.Since(started); elapsed < 40*time.Millisecond {
		t.Fatalf("Release Complete gave up after %v, before its bound", elapsed)
	}
	msg, err := pdu.Decode(mustReceiveReplacementTest(t, f.wire, "Error Indication after the bounded wait"))
	if err != nil || msg.ProcedureCode != pdu.ProcErrorIndication {
		t.Fatalf("bounded wait produced PDU=%+v err=%v, want Error Indication", msg, err)
	}
	close(mock.ackRelease)
	mustReceiveReplacementTest(t, ddnDone, "DDN operation completion")
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.S1DDNDrained != nil {
		select {
		case <-f.ue.S1DDNDrained:
		default:
			t.Fatal("finished DDN operation left the drain signal open")
		}
	}
}
