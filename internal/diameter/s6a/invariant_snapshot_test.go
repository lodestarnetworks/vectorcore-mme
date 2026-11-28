// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestS6AInvariantSnapshotStartsAtGenerationOneAndTracksExactOwnerTransfer(t *testing.T) {
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), nil, zap.NewNop())
	initial := h.InvariantSnapshot()
	if initial.Generation != 1 {
		t.Fatalf("initial generation = %d, want 1", initial.Generation)
	}
	if initial.PendingAIR != 0 || initial.PendingULR != 0 || initial.PendingECR != 0 ||
		initial.ActiveRequestTimers != 0 || initial.ActiveAnswerCallbacks != 0 ||
		initial.ActiveTimeoutCallbacks != 0 || initial.ActiveOwnerLeases != 0 {
		t.Fatalf("initial snapshot is not quiescent: %+v", initial)
	}

	const mmeID = uint32(515)
	h.registerAsyncInvariantOwner(mmeID, "AIR", 7)
	reserved := h.InvariantSnapshot()
	if reserved.Generation <= initial.Generation || reserved.PendingAIR != 1 ||
		reserved.ActiveRequestTimers != 1 || reserved.ActiveOwnerLeases != 1 {
		t.Fatalf("reserved AIR snapshot = %+v", reserved)
	}
	if !h.publishAsyncInvariantPending(mmeID, "AIR", 7) {
		t.Fatal("publish exact AIR owner failed")
	}
	published := h.InvariantSnapshot()
	if published.Generation <= reserved.Generation || published.PendingAIR != 1 ||
		published.ActiveRequestTimers != 1 || published.ActiveOwnerLeases != 1 {
		t.Fatalf("published AIR snapshot = %+v", published)
	}
	finishWire, ok := h.beginAsyncRequestWire(mmeID, "AIR", 7)
	if !ok {
		t.Fatal("admit exact AIR wire owner failed")
	}
	duringWire := h.InvariantSnapshot()
	if duringWire.Generation <= published.Generation || duringWire.PendingAIR != 1 ||
		duringWire.ActiveRequestTimers != 1 || duringWire.ActiveOwnerLeases != 1 ||
		duringWire.ActiveRequestWireSends != 1 {
		t.Fatalf("admitted AIR wire snapshot = %+v", duringWire)
	}
	if !finishWire(true) {
		t.Fatal("successful AIR wire did not retain response owner")
	}
	wireSettled := h.InvariantSnapshot()
	if wireSettled.Generation <= duringWire.Generation || wireSettled.ActiveRequestWireSends != 0 ||
		wireSettled.PendingAIR != 1 || wireSettled.ActiveRequestTimers != 1 || wireSettled.ActiveOwnerLeases != 1 {
		t.Fatalf("settled AIR wire snapshot = %+v", wireSettled)
	}
	finish, ok := h.beginAsyncInvariantCallback(mmeID, "AIR", 7, false)
	if !ok {
		t.Fatal("claim exact AIR answer failed")
	}
	claimed := h.InvariantSnapshot()
	if claimed.Generation <= wireSettled.Generation || claimed.PendingAIR != 0 ||
		claimed.ActiveRequestTimers != 0 || claimed.ActiveAnswerCallbacks != 1 ||
		claimed.ActiveTimeoutCallbacks != 0 || claimed.ActiveOwnerLeases != 1 {
		t.Fatalf("claimed AIR callback snapshot = %+v", claimed)
	}
	finish()
	final := h.InvariantSnapshot()
	if final.Generation <= claimed.Generation || final.PendingAIR != 0 ||
		final.ActiveRequestTimers != 0 || final.ActiveAnswerCallbacks != 0 ||
		final.ActiveTimeoutCallbacks != 0 || final.ActiveOwnerLeases != 0 {
		t.Fatalf("settled AIR snapshot = %+v", final)
	}
}

func TestS6AInvariantSnapshotTracksEveryProcedureAndTimeoutCancellation(t *testing.T) {
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), nil, zap.NewNop())
	for i, procedure := range []string{"AIR", "ULR", "ECR"} {
		h.registerAsyncInvariantOwner(uint32(600+i), procedure, uint64(i+1))
		if !h.publishAsyncInvariantPending(uint32(600+i), procedure, uint64(i+1)) {
			t.Fatalf("publish %s owner failed", procedure)
		}
	}
	snapshot := h.InvariantSnapshot()
	if snapshot.PendingAIR != 1 || snapshot.PendingULR != 1 || snapshot.PendingECR != 1 ||
		snapshot.ActiveRequestTimers != 3 || snapshot.ActiveOwnerLeases != 3 {
		t.Fatalf("all-procedure snapshot = %+v", snapshot)
	}

	finish, ok := h.beginAsyncInvariantCallback(601, "ULR", 2, true)
	if !ok {
		t.Fatal("claim ULR timeout failed")
	}
	duringTimeout := h.InvariantSnapshot()
	if duringTimeout.PendingULR != 0 || duringTimeout.ActiveTimeoutCallbacks != 1 ||
		duringTimeout.ActiveOwnerLeases != 3 || duringTimeout.ActiveRequestTimers != 2 {
		t.Fatalf("timeout callback snapshot = %+v", duringTimeout)
	}
	finish()
	h.cancelAsyncInvariantOwner(600, "AIR", 1)
	h.cancelAsyncInvariantOwner(602, "ECR", 3)
	settled := h.InvariantSnapshot()
	if settled.PendingAIR != 0 || settled.PendingULR != 0 || settled.PendingECR != 0 ||
		settled.ActiveRequestTimers != 0 || settled.ActiveAnswerCallbacks != 0 ||
		settled.ActiveTimeoutCallbacks != 0 || settled.ActiveOwnerLeases != 0 {
		t.Fatalf("settled all-procedure snapshot = %+v", settled)
	}
}
