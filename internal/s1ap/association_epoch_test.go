// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type epochTestWriter struct {
	closed atomic.Int32
	writes atomic.Int32
}

type blockedOrderedEpochWriter struct {
	mu        sync.Mutex
	submitted [][]byte
	streams   []uint16
	started   chan struct{}
	release   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

// controlledAssociationWriter lets tests independently settle receipt-bearing
// writes. It deliberately does not couple Close to receipts which have already
// succeeded: this exercises the lifecycle lease's obligation to join a
// successful pre-terminal state commit before publishing terminal state.
type controlledAssociationWriter struct {
	mu          sync.Mutex
	submitted   [][]byte
	streams     []uint16
	receipts    map[byte]chan error
	submittedCh chan byte
	closed      atomic.Int32
}

func newControlledAssociationWriter() *controlledAssociationWriter {
	return &controlledAssociationWriter{
		receipts:    make(map[byte]chan error),
		submittedCh: make(chan byte, 16),
	}
}

func (w *controlledAssociationWriter) Enqueue(data []byte, stream uint16) error {
	w.mu.Lock()
	w.submitted = append(w.submitted, append([]byte(nil), data...))
	w.streams = append(w.streams, stream)
	w.mu.Unlock()
	return nil
}

func (w *controlledAssociationWriter) SubmitContext(_ context.Context, data []byte, stream uint16) (<-chan error, error) {
	if len(data) == 0 {
		return nil, errors.New("empty controlled write")
	}
	receipt := make(chan error, 1)
	w.mu.Lock()
	w.submitted = append(w.submitted, append([]byte(nil), data...))
	w.streams = append(w.streams, stream)
	w.receipts[data[0]] = receipt
	w.mu.Unlock()
	w.submittedCh <- data[0]
	return receipt, nil
}

func (w *controlledAssociationWriter) WriteContextOnStream(ctx context.Context, data []byte, stream uint16) error {
	receipt, err := w.SubmitContext(ctx, data, stream)
	if err != nil {
		return err
	}
	select {
	case err := <-receipt:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *controlledAssociationWriter) WriteContext(ctx context.Context, data []byte) error {
	return w.WriteContextOnStream(ctx, data, 0)
}

func (w *controlledAssociationWriter) DrainContext(context.Context) error { return nil }
func (w *controlledAssociationWriter) OutboundStreams() uint16            { return 2 }
func (w *controlledAssociationWriter) Close() error {
	w.closed.Add(1)
	return nil
}

func (w *controlledAssociationWriter) settle(t *testing.T, id byte, err error) {
	t.Helper()
	w.mu.Lock()
	receipt := w.receipts[id]
	w.mu.Unlock()
	if receipt == nil {
		t.Fatalf("controlled write %x has no receipt", id)
	}
	receipt <- err
}

func newBlockedOrderedEpochWriter() *blockedOrderedEpochWriter {
	return &blockedOrderedEpochWriter{
		started: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{}),
	}
}

func (w *blockedOrderedEpochWriter) submit(data []byte, stream uint16, result chan error) error {
	w.mu.Lock()
	w.submitted = append(w.submitted, append([]byte(nil), data...))
	w.streams = append(w.streams, stream)
	first := len(w.submitted) == 1
	w.mu.Unlock()
	if first {
		w.startOnce.Do(func() { close(w.started) })
		go func() {
			select {
			case <-w.release:
				if result != nil {
					result <- nil
				}
			case <-w.closed:
				if result != nil {
					result <- errors.New("closed")
				}
			}
		}()
	} else if result != nil {
		result <- nil
	}
	return nil
}

func (w *blockedOrderedEpochWriter) Enqueue(data []byte, stream uint16) error {
	return w.submit(data, stream, nil)
}

func (w *blockedOrderedEpochWriter) SubmitContext(_ context.Context, data []byte, stream uint16) (<-chan error, error) {
	result := make(chan error, 1)
	return result, w.submit(data, stream, result)
}

func (w *blockedOrderedEpochWriter) WriteContextOnStream(ctx context.Context, data []byte, stream uint16) error {
	result, err := w.SubmitContext(ctx, data, stream)
	if err != nil {
		return err
	}
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *blockedOrderedEpochWriter) WriteContext(ctx context.Context, data []byte) error {
	return w.WriteContextOnStream(ctx, data, 0)
}

func (w *blockedOrderedEpochWriter) DrainContext(ctx context.Context) error {
	select {
	case <-w.release:
		return nil
	case <-w.closed:
		return errors.New("closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *blockedOrderedEpochWriter) OutboundStreams() uint16 { return 2 }

func (w *blockedOrderedEpochWriter) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

type blockingResetAckFailureWriter struct {
	started chan struct{}
	release chan struct{}
	closed  atomic.Int32
}

func waitForResetGate(t *testing.T, ue *uecontext.Context) {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		ue.Lock()
		pending := ue.S1ResetPending
		ue.Unlock()
		if pending {
			return
		}
		select {
		case <-deadline:
			t.Fatal("Reset gate was not published")
		default:
			runtime.Gosched()
		}
	}
}

func TestResetAbortsAdmittedObsoleteBindingCleanup(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.obsoleteS1CleanupRetryOverride = time.Millisecond
	const remote = "192.0.2.190:36412"
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.ENBS1APID = 0
	ue.S1AssociationEpoch = 0
	ue.S1BindingGeneration = 22
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()

	dispatched := make(chan struct{})
	resume := make(chan struct{})
	var firstDispatch sync.Once
	srv.afterObsoleteS1CleanupDispatched = func(got *uecontext.Context, generation uint64) {
		if got == ue && generation == 21 {
			firstDispatch.Do(func() {
				close(dispatched)
				<-resume
			})
		}
	}
	srv.s1TupleMutationMu.Lock()
	ue.Lock()
	srv.addObsoleteS1ReleaseLocked(ue, &uecontext.ObsoleteS1BindingRelease{
		MMEUES1APID: ue.MMEUES1APID, ENBAddr: remote, ENBS1APID: 91,
		AssociationEpoch: 0, BindingGeneration: 21, CleanupGeneration: 22,
		Deadline: time.Now().Add(time.Millisecond),
	})
	ue.Unlock()
	srv.s1TupleMutationMu.Unlock()

	armed := srv.S1TupleInvariantSnapshot()
	if armed.ObsoleteReleaseOwners != 1 || armed.ActiveObsoleteReleaseTimers != 1 || armed.ActiveObsoleteReleaseDispatches != 0 {
		t.Fatalf("armed cleanup snapshot=%+v, want one timer-owned cleanup", armed)
	}
	<-dispatched
	active := srv.S1TupleInvariantSnapshot()
	if active.ObsoleteReleaseOwners != 1 || active.ActiveObsoleteReleaseTimers != 0 || active.ActiveObsoleteReleaseDispatches != 1 || active.Generation <= armed.Generation {
		t.Fatalf("dispatched cleanup snapshot=%+v, armed=%+v", active, armed)
	}
	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
	}, "obsolete-cleanup-race")
	if !matched || deferred || resetDone == nil {
		t.Fatalf("metadata-only cleanup incorrectly blocked Reset: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete while obsolete metadata cleanup was dispatched")
	}
	close(resume)
	deadline := time.After(time.Second)
	for {
		ue.Lock()
		remaining := len(ue.ObsoleteS1Releases)
		ue.Unlock()
		settled := srv.S1TupleInvariantSnapshot()
		if remaining == 0 && settled.ObsoleteReleaseOwners == 0 && settled.ActiveObsoleteReleaseTimers == 0 && settled.ActiveObsoleteReleaseDispatches == 0 {
			if settled.Generation <= active.Generation {
				t.Fatalf("cleanup settlement did not advance generation: active=%+v settled=%+v", active, settled)
			}
			if !srv.isReleasedTemporaryS1Tuple(remote, 0, ue.MMEUES1APID, 91) {
				t.Fatal("cleanup settlement did not retain exact late-completion tombstone")
			}
			break
		}
		select {
		case <-deadline:
			t.Fatalf("blocked cleanup did not converge: remaining=%d snapshot=%+v", remaining, settled)
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func addObsoleteCleanupTestOwner(t *testing.T, srv *Server, ue *uecontext.Context, remote string, epoch uint64, enbID uint32, generation uint64) {
	t.Helper()
	srv.s1TupleMutationMu.Lock()
	ue.Lock()
	srv.addObsoleteS1ReleaseLocked(ue, &uecontext.ObsoleteS1BindingRelease{
		MMEUES1APID:       ue.MMEUES1APID,
		ENBS1APID:         enbID,
		ENBAddr:           remote,
		AssociationEpoch:  epoch,
		BindingGeneration: generation,
		CleanupGeneration: generation + 1,
		Deadline:          time.Now().Add(30 * time.Second),
	})
	ue.Unlock()
	srv.s1TupleMutationMu.Unlock()
}

func waitForObsoleteCleanupSettled(t *testing.T, srv *Server, ue *uecontext.Context) S1TupleInvariantSnapshot {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		ue.Lock()
		remaining := len(ue.ObsoleteS1Releases)
		ue.Unlock()
		snapshot := srv.S1TupleInvariantSnapshot()
		if remaining == 0 && snapshot.ObsoleteReleaseOwners == 0 &&
			snapshot.ActiveObsoleteReleaseTimers == 0 && snapshot.ActiveObsoleteReleaseDispatches == 0 {
			return snapshot
		}
		select {
		case <-deadline:
			t.Fatalf("obsolete cleanup did not settle: records=%d snapshot=%+v", remaining, snapshot)
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func TestObsoleteBindingCleanupSettlesAcrossUnrelatedAdmissionGates(t *testing.T) {
	tests := []struct {
		name string
		gate func(*Server, *uecontext.Context, string, uint64)
	}{
		{name: "reset", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.S1ResetPending = true
			ue.Unlock()
		}},
		{name: "initial-ue-owner", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.S1InitialUEOwnerPending = true
			ue.Unlock()
		}},
		{name: "path-switch", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.S1PathSwitchPending = true
			ue.Unlock()
		}},
		{name: "handover", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.HOState = uecontext.HOStatePreparing
			ue.Unlock()
		}},
		{name: "ddn-dispatch", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.S1DDNDispatchOperations = 1
			ue.Unlock()
		}},
		{name: "disconnect", gate: func(_ *Server, ue *uecontext.Context, _ string, _ uint64) {
			ue.Lock()
			ue.S1DisconnectPending = true
			ue.Unlock()
		}},
		{name: "replacement", gate: func(srv *Server, ue *uecontext.Context, _ string, _ uint64) {
			srv.s1ReplacementMu.Lock()
			if srv.s1Replacements == nil {
				srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
			}
			srv.s1Replacements[ue] = &s1ReplacementTransaction{}
			srv.s1ReplacementMu.Unlock()
		}},
		{name: "old-association-terminal", gate: func(srv *Server, _ *uecontext.Context, remote string, epoch uint64) {
			srv.markAssociationTerminal(remote, epoch)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			srv.obsoleteS1CleanupRetryOverride = 2 * time.Millisecond
			ue := allocateTestUE(srv, "192.0.2.196:36412", 0, true)
			ue.Lock()
			ue.ENBS1APID = 77
			ue.S1AssociationEpoch = 12
			ue.S1BindingGeneration = 44
			ue.Unlock()
			const oldRemote = "192.0.2.195:36412"
			const oldEpoch uint64 = 11
			tc.gate(srv, ue, oldRemote, oldEpoch)
			addObsoleteCleanupTestOwner(t, srv, ue, oldRemote, oldEpoch, 8, 43)
			settled := waitForObsoleteCleanupSettled(t, srv, ue)
			if settled.ObsoleteReleaseOwners != settled.ActiveObsoleteReleaseTimers+settled.ActiveObsoleteReleaseDispatches {
				t.Fatalf("cleanup owner conservation failed: %+v", settled)
			}
			if !srv.isReleasedTemporaryS1Tuple(oldRemote, oldEpoch, ue.MMEUES1APID, 8) {
				t.Fatal("exact obsolete tuple was not tombstoned")
			}
			ue.Lock()
			if ue.ENBGlobalID != "192.0.2.196:36412" || ue.S1AssociationEpoch != 12 || ue.ENBS1APID != 77 || ue.S1BindingGeneration != 44 {
				state := fmt.Sprintf("remote=%q epoch=%d enb=%d generation=%d", ue.ENBGlobalID, ue.S1AssociationEpoch, ue.ENBS1APID, ue.S1BindingGeneration)
				ue.Unlock()
				t.Fatalf("metadata cleanup mutated authoritative binding behind %s gate: %s", tc.name, state)
			}
			ue.Unlock()
		})
	}
}

func TestTerminalRemoveCancelsObsoleteCleanupAndStaleCallbackCannotHitNewContext(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.obsoleteS1CleanupRetryOverride = time.Hour
	const remote = "192.0.2.202:36412"
	const oldEpoch uint64 = 31
	ue := allocateTestUE(srv, "192.0.2.203:36412", 0, true)
	addObsoleteCleanupTestOwner(t, srv, ue, remote, oldEpoch, 9, 51)
	armed := srv.S1TupleInvariantSnapshot()
	if armed.ObsoleteReleaseOwners != 1 || armed.ActiveObsoleteReleaseTimers != 1 || armed.ActiveObsoleteReleaseDispatches != 0 {
		t.Fatalf("armed terminal-removal cleanup snapshot=%+v", armed)
	}
	oldMMEID := ue.MMEUES1APID
	key := obsoleteS1CleanupKey{ue: ue, bindingGeneration: 51}
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal RemoveWithCleanup did not claim UE")
	}
	settled := srv.S1TupleInvariantSnapshot()
	if settled.ObsoleteReleaseOwners != 0 || settled.ActiveObsoleteReleaseTimers != 0 || settled.ActiveObsoleteReleaseDispatches != 0 || settled.Generation <= armed.Generation {
		t.Fatalf("terminal removal did not settle cleanup owner: armed=%+v settled=%+v", armed, settled)
	}
	if !srv.isReleasedTemporaryS1Tuple(remote, oldEpoch, oldMMEID, 9) {
		t.Fatal("terminal removal did not preserve exact obsolete tuple tombstone")
	}

	newUE := allocateTestUE(srv, remote, 0, true)
	newUE.Lock()
	newUE.ENBS1APID = 9
	newUE.S1AssociationEpoch = oldEpoch + 1
	newUE.S1BindingGeneration = 1
	newUE.Unlock()
	// Simulate an already-runnable old timer after Stop returned false. Its
	// immutable key has been deleted, so it cannot use either numeric ID.
	srv.dispatchObsoleteS1BindingCleanup(key, 1)
	newUE.Lock()
	if newUE.ENBS1APID != 9 || newUE.S1AssociationEpoch != oldEpoch+1 || newUE.S1BindingGeneration != 1 {
		newUE.Unlock()
		t.Fatal("stale removed-context cleanup mutated replacement Context")
	}
	newUE.Unlock()
}

func TestObsoleteBindingTimeoutTombstoneConsumesLateCompleteAndDoesNotPoisonE2(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.obsoleteS1CleanupRetryOverride = time.Millisecond
	const remote = "192.0.2.204:36412"
	const epoch1 uint64 = 41
	const epoch2 uint64 = 42
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.ENBS1APID = 0
	ue.S1AssociationEpoch = epoch2
	ue.S1BindingGeneration = 62
	ue.Unlock()
	addObsoleteCleanupTestOwner(t, srv, ue, remote, epoch1, 0, 61)
	waitForObsoleteCleanupSettled(t, srv, ue)
	if !srv.isReleasedTemporaryS1Tuple(remote, epoch1, ue.MMEUES1APID, 0) {
		t.Fatal("expired E1 owner did not become an exact tombstone")
	}

	e2Writes := make(chan []byte, 4)
	e2Writer := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, epoch2, e2Writes, e2Writer) {
		t.Fatal("install E2")
	}
	srv.handleUEContextReleaseComplete(remote, &pdu.PDU{AssociationEpoch: epoch1}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(ue.MMEUES1APID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
	})
	if len(e2Writes) != 0 || e2Writer.writes.Load() != 0 {
		t.Fatal("late tombstoned E1 Release Complete emitted signalling on E2")
	}
	ue.Lock()
	if ue.ENBGlobalID != remote || ue.S1AssociationEpoch != epoch2 || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 62 {
		ue.Unlock()
		t.Fatal("late E1 Release Complete mutated authoritative E2 binding")
	}
	ue.Unlock()

	e1Lookup := srv.reservePartialResetENBOnly(remote, epoch1, 0)
	if e1Lookup.ownerCount != 0 || e1Lookup.released != 1 || e1Lookup.token == 0 {
		t.Fatalf("E1 tombstone lookup=%+v, want exact tombstone reservation", e1Lookup)
	}
	srv.releasePartialResetENBOnlyReservation(e1Lookup.key, e1Lookup.token)
	e2Lookup := srv.reservePartialResetENBOnly(remote, epoch2, 0)
	if e2Lookup.owner != ue || e2Lookup.ownerCount != 1 || e2Lookup.released != 0 || e2Lookup.ambiguous {
		t.Fatalf("E1 tombstone poisoned E2 exact owner lookup: %+v", e2Lookup)
	}
	srv.releasePartialResetENBOnlyReservation(e2Lookup.key, e2Lookup.token)
}

func TestReleaseCompleteAtomicClassificationJoinsConcurrentTimeoutOrTerminalRemove(t *testing.T) {
	for _, terminalRemove := range []bool{false, true} {
		name := "timeout"
		if terminalRemove {
			name = "terminal-remove"
		}
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			srv.obsoleteS1CleanupRetryOverride = time.Hour
			const remote = "192.0.2.205:36412"
			const epoch1 uint64 = 51
			const epoch2 uint64 = 52
			ue := allocateTestUE(srv, remote, 0, true)
			ue.Lock()
			ue.ENBS1APID = 13
			ue.S1AssociationEpoch = epoch2
			ue.S1BindingGeneration = 72
			ue.Unlock()
			oldMMEID := ue.MMEUES1APID
			addObsoleteCleanupTestOwner(t, srv, ue, remote, epoch1, 13, 71)

			e2Writes := make(chan []byte, 8)
			e2Writer := &epochTestWriter{}
			if !srv.installAssociationTransport(remote, epoch2, e2Writes, e2Writer) {
				t.Fatal("install E2")
			}
			atClassification := make(chan struct{})
			resume := make(chan struct{})
			var once sync.Once
			srv.beforeObsoleteReleaseCompleteClassification = func(gotRemote string, gotEpoch uint64, mmeID, enbID uint32) {
				if gotRemote == remote && gotEpoch == epoch1 && mmeID == oldMMEID && enbID == 13 {
					once.Do(func() {
						close(atClassification)
						<-resume
					})
				}
			}
			done := make(chan struct{})
			go func() {
				srv.handleUEContextReleaseComplete(remote, &pdu.PDU{AssociationEpoch: epoch1}, []pdu.ProtocolIE{
					{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(oldMMEID)},
					{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(13)},
				})
				close(done)
			}()
			<-atClassification
			if terminalRemove {
				if !srv.HandleNetworkDetach(ue) {
					t.Fatal("terminal removal did not win")
				}
				newUE := allocateTestUE(srv, remote, 0, true)
				newUE.Lock()
				newUE.ENBS1APID = 13
				newUE.S1AssociationEpoch = epoch2
				newUE.S1BindingGeneration = 1
				newUE.Unlock()
			} else {
				srv.cleanupObsoleteS1BindingOwned(ue, oldMMEID, 72, 71)
			}
			close(resume)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("Release Complete did not join atomic tombstone classification")
			}
			if len(e2Writes) != 0 || e2Writer.writes.Load() != 0 {
				t.Fatal("classification race emitted Error Indication/other signalling on E2")
			}
			snapshot := srv.S1TupleInvariantSnapshot()
			if snapshot.ObsoleteReleaseOwners != 0 || snapshot.ActiveObsoleteReleaseTimers != 0 || snapshot.ActiveObsoleteReleaseDispatches != 0 {
				t.Fatalf("classification race leaked cleanup ownership: %+v", snapshot)
			}
			if !srv.isReleasedTemporaryS1Tuple(remote, epoch1, oldMMEID, 13) {
				t.Fatal("classification race lost exact E1 tombstone")
			}
		})
	}
}

func TestTemporaryReleaseReservationBridgesReceiptToTombstoneAndBlocksTupleReuse(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.213:36412"
	const epoch1 uint64 = 61
	const epoch2 uint64 = 62
	const enbID uint32 = 0
	w1 := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch1, make(chan []byte, 8), w1) {
		t.Fatal("install E1")
	}
	temp := allocateTestUE(srv, remote, 0, false)
	temp.Lock()
	temp.ENBS1APID = enbID
	temp.S1AssociationEpoch = epoch1
	temp.S1BindingGeneration = 1
	temp.S1BindingState = uecontext.S1BindingActive
	temp.Unlock()

	atCommit := make(chan struct{})
	resumeCommit := make(chan struct{})
	var once sync.Once
	srv.beforeTemporaryReleaseTombstoneCommit = func(gotRemote string, gotEpoch uint64, mmeID, gotENBID uint32) {
		if gotRemote == remote && gotEpoch == epoch1 && mmeID == temp.MMEUES1APID && gotENBID == enbID {
			once.Do(func() {
				close(atCommit)
				<-resumeCommit
			})
		}
	}
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.sendTemporaryInitialUEReleaseConfirmed(temp, remote, epoch1, temp.MMEUES1APID, enbID)
	}()
	var writeID byte
	select {
	case writeID = <-w1.submittedCh:
	case <-time.After(time.Second):
		t.Fatal("temporary Release Command did not enter E1 FIFO")
	}
	w1.settle(t, writeID, nil)
	<-atCommit
	pending := srv.S1TupleInvariantSnapshot()
	if pending.TemporaryReleaseReservations != 1 || pending.TemporaryReleaseTombstones != 0 {
		t.Fatalf("receipt/pre-commit owner snapshot=%+v", pending)
	}

	contender := allocateTestUE(srv, "", 0, true)
	if unlock, err := srv.lockS1TupleMutation(contender, remote, epoch1, enbID); err == nil {
		unlock()
		t.Fatal("same exact tuple publication crossed pending temporary Release commit")
	}
	resetView := srv.reservePartialResetENBOnly(remote, epoch1, enbID)
	if resetView.ownerCount != 0 || resetView.released != 1 || resetView.token == 0 ||
		resetView.temporaryReleaseDone == nil || resetView.ambiguous {
		t.Fatalf("pending exact temporary release was misclassified by Reset: %+v", resetView)
	}
	srv.releasePartialResetENBOnlyReservation(resetView.key, resetView.token)
	close(resumeCommit)
	select {
	case err := <-sendDone:
		if err != nil {
			t.Fatalf("temporary Release Command failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("temporary Release Command did not finish commit")
	}
	committed := srv.S1TupleInvariantSnapshot()
	if committed.TemporaryReleaseReservations != 0 || committed.TemporaryReleaseTombstones != 1 || committed.Generation <= pending.Generation {
		t.Fatalf("temporary release commit did not atomically hand off reservation: pending=%+v committed=%+v", pending, committed)
	}

	if _, ok := srv.ueManager.GetByMMEID(temp.MMEUES1APID); ok {
		t.Fatal("temporary Context remained indexed after release reservation")
	}
	e2Writes := make(chan []byte, 8)
	e2Writer := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, epoch2, e2Writes, e2Writer) {
		t.Fatal("install E2")
	}
	newUE := allocateTestUE(srv, remote, 0, true)
	newUE.Lock()
	newUE.ENBS1APID = enbID
	newUE.S1AssociationEpoch = epoch2
	newUE.S1BindingGeneration = 1
	newUE.Unlock()
	srv.handleUEContextReleaseComplete(remote, &pdu.PDU{AssociationEpoch: epoch1}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(temp.MMEUES1APID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbID)},
	})
	if len(e2Writes) != 0 || e2Writer.writes.Load() != 0 {
		t.Fatal("late temporary E1 Release Complete leaked onto E2")
	}
	newUE.Lock()
	if newUE.ENBS1APID != enbID || newUE.S1AssociationEpoch != epoch2 || newUE.S1BindingGeneration != 1 {
		newUE.Unlock()
		t.Fatal("late temporary E1 Release Complete mutated E2 owner")
	}
	newUE.Unlock()
}

func TestTemporaryReleasePreAdmissionFailureCancelsReservationWithoutFalseTombstone(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.214:36412"
	const epoch uint64 = 71
	err := srv.sendTemporaryInitialUEReleaseConfirmed(nil, remote, epoch, 920, 8)
	if err == nil {
		t.Fatal("temporary release without exact association unexpectedly succeeded")
	}
	admitted, classified := associationWriteOutcome(err)
	if !classified || admitted {
		t.Fatalf("pre-admission release failure outcome admitted=%v classified=%v err=%v", admitted, classified, err)
	}
	snapshot := srv.S1TupleInvariantSnapshot()
	if snapshot.TemporaryReleaseReservations != 0 || snapshot.TemporaryReleaseTombstones != 0 {
		t.Fatalf("pre-admission failure leaked/false-committed release owner: %+v", snapshot)
	}
	if srv.isReleasedTemporaryS1Tuple(remote, epoch, 920, 8) {
		t.Fatal("pre-admission release failure published a false tombstone")
	}
}

func resetIEsForTemporaryReleaseOrderingTest(t *testing.T, kind resetTypeKind, items []resetConnectionItem) []pdu.ProtocolIE {
	t.Helper()
	value, err := encodeResetType(resetType{Kind: kind, Items: items})
	if err != nil {
		t.Fatal(err)
	}
	return []pdu.ProtocolIE{
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: value},
	}
}

func controlledWriterPDUs(t *testing.T, writer *controlledAssociationWriter) []*pdu.PDU {
	t.Helper()
	writer.mu.Lock()
	raw := make([][]byte, len(writer.submitted))
	for i := range writer.submitted {
		raw[i] = append([]byte(nil), writer.submitted[i]...)
	}
	writer.mu.Unlock()
	out := make([]*pdu.PDU, 0, len(raw))
	for _, data := range raw {
		msg, err := pdu.Decode(data)
		if err != nil {
			t.Fatalf("decode controlled writer PDU %x: %v", data, err)
		}
		out = append(out, msg)
	}
	return out
}

func waitForTupleInvariant(t *testing.T, srv *Server, accept func(S1TupleInvariantSnapshot) bool) S1TupleInvariantSnapshot {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		snapshot := srv.S1TupleInvariantSnapshot()
		if accept(snapshot) {
			return snapshot
		}
		if time.Now().After(deadline) {
			t.Fatalf("tuple invariant did not reach expected state; last=%+v", snapshot)
		}
		runtime.Gosched()
	}
}

func TestResetCancelsPreAdmissionTemporaryReleaseAndNeverAcknowledgesBeforeSettlement(t *testing.T) {
	tests := []struct {
		name  string
		kind  resetTypeKind
		item  func(uint32, uint32) resetConnectionItem
		enbID uint32
	}{
		{name: "enb-only-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(_, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "both-id", kind: resetTypePartOfS1Interface, enbID: 8, item: func(mme, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme, HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "mme-only", kind: resetTypePartOfS1Interface, enbID: 9, item: func(mme, _ uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme}
		}},
		{name: "full", kind: resetTypeS1Interface, enbID: 10, item: func(_, _ uint32) resetConnectionItem { return resetConnectionItem{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.log = zap.NewNop()
			const remote = "192.0.2.215:36412"
			const epoch uint64 = 81
			writer := newControlledAssociationWriter()
			if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 8), writer) {
				t.Fatal("install association")
			}
			temp := allocateTestUE(srv, remote, 0, false)
			temp.Lock()
			temp.ENBS1APID = tc.enbID
			temp.S1AssociationEpoch = epoch
			temp.S1BindingGeneration = 1
			temp.S1BindingState = uecontext.S1BindingActive
			mmeID := temp.MMEUES1APID
			temp.Unlock()

			atAdmission := make(chan struct{})
			resumeAdmission := make(chan struct{})
			var blockOnce sync.Once
			srv.beforeAssociationWriteAdmission = func(gotRemote string, gotEpoch uint64) {
				if gotRemote == remote && gotEpoch == epoch {
					blockOnce.Do(func() {
						close(atAdmission)
						<-resumeAdmission
					})
				}
			}
			releaseDone := make(chan error, 1)
			go func() {
				releaseDone <- srv.sendTemporaryInitialUEReleaseConfirmed(temp, remote, epoch, mmeID, tc.enbID)
			}()
			<-atAdmission

			items := []resetConnectionItem(nil)
			if tc.kind == resetTypePartOfS1Interface {
				items = []resetConnectionItem{tc.item(mmeID, tc.enbID)}
			}
			resetIEs := resetIEsForTemporaryReleaseOrderingTest(t, tc.kind, items)
			resetDone := make(chan struct{})
			go func() {
				srv.handleReset(remote, &pdu.PDU{AssociationEpoch: epoch}, resetIEs)
				close(resetDone)
			}()
			waitForTupleInvariant(t, srv, func(snapshot S1TupleInvariantSnapshot) bool {
				if tc.kind == resetTypeS1Interface {
					return snapshot.AssociationResetAdmissions == 1 && snapshot.TemporaryReleaseReservations == 1
				}
				return snapshot.PartialResetReservations == 1 && snapshot.TemporaryReleaseReservations == 1
			})
			select {
			case id := <-writer.submittedCh:
				t.Fatalf("Reset/release wrote %x while pre-admission owner was cancelled but unsettled", id)
			default:
			}

			close(resumeAdmission)
			if err := <-releaseDone; err == nil {
				t.Fatal("Reset-cancelled pre-admission Release unexpectedly succeeded")
			}
			var ackID byte
			select {
			case ackID = <-writer.submittedCh:
			case <-time.After(time.Second):
				t.Fatal("Reset Acknowledge was not submitted after cancelled owner settled")
			}
			writer.settle(t, ackID, nil)
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset did not return")
			}
			messages := controlledWriterPDUs(t, writer)
			if len(messages) != 1 || messages[0].ProcedureCode != pdu.ProcReset || messages[0].Type != pdu.PDUTypeSuccessfulOutcome {
				t.Fatalf("wire procedures=%v, want only Reset Acknowledge", messages)
			}
			settled := srv.S1TupleInvariantSnapshot()
			if settled.AssociationResetAdmissions != 0 || settled.PartialResetReservations != 0 ||
				settled.TemporaryReleaseReservations != 0 || settled.TemporaryReleaseTombstones != 0 {
				t.Fatalf("Reset/pre-admission settlement leaked tuple owner: %+v", settled)
			}
		})
	}
}

func TestAdmittedTemporaryReleaseWirePrecedesPartialOrFullResetAcknowledge(t *testing.T) {
	tests := []struct {
		name  string
		kind  resetTypeKind
		item  func(uint32, uint32) resetConnectionItem
		enbID uint32
	}{
		{name: "enb-only-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(_, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "both-id-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(mme, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme, HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "both-id", kind: resetTypePartOfS1Interface, enbID: 18, item: func(mme, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme, HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "mme-only-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(mme, _ uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme}
		}},
		{name: "mme-only", kind: resetTypePartOfS1Interface, enbID: 19, item: func(mme, _ uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme}
		}},
		{name: "full-present-zero", kind: resetTypeS1Interface, enbID: 0, item: func(_, _ uint32) resetConnectionItem { return resetConnectionItem{} }},
		{name: "full", kind: resetTypeS1Interface, enbID: 20, item: func(_, _ uint32) resetConnectionItem { return resetConnectionItem{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.log = zap.NewNop()
			const remote = "192.0.2.216:36412"
			const epoch uint64 = 82
			writer := newControlledAssociationWriter()
			if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 8), writer) {
				t.Fatal("install association")
			}
			temp := allocateTestUE(srv, remote, 0, false)
			temp.Lock()
			temp.ENBS1APID = tc.enbID
			temp.S1AssociationEpoch = epoch
			temp.S1BindingGeneration = 1
			temp.S1BindingState = uecontext.S1BindingActive
			mmeID := temp.MMEUES1APID
			temp.Unlock()
			releaseDone := make(chan error, 1)
			go func() {
				releaseDone <- srv.sendTemporaryInitialUEReleaseConfirmed(temp, remote, epoch, mmeID, tc.enbID)
			}()
			var releaseID byte
			select {
			case releaseID = <-writer.submittedCh:
			case <-time.After(time.Second):
				t.Fatal("temporary Release was not FIFO-admitted")
			}
			items := []resetConnectionItem(nil)
			if tc.kind == resetTypePartOfS1Interface {
				items = []resetConnectionItem{tc.item(mmeID, tc.enbID)}
			}
			resetIEs := resetIEsForTemporaryReleaseOrderingTest(t, tc.kind, items)
			resetDone := make(chan struct{})
			go func() {
				srv.handleReset(remote, &pdu.PDU{AssociationEpoch: epoch}, resetIEs)
				close(resetDone)
			}()
			waitForTupleInvariant(t, srv, func(snapshot S1TupleInvariantSnapshot) bool {
				if tc.kind == resetTypeS1Interface {
					return snapshot.AssociationResetAdmissions == 1
				}
				return snapshot.PartialResetReservations == 1
			})
			select {
			case id := <-writer.submittedCh:
				t.Fatalf("Reset Ack %x overtook admitted Release receipt", id)
			default:
			}
			writer.settle(t, releaseID, nil)
			if err := <-releaseDone; err != nil {
				t.Fatalf("admitted temporary Release: %v", err)
			}
			var ackID byte
			select {
			case ackID = <-writer.submittedCh:
			case <-time.After(time.Second):
				t.Fatal("Reset Ack did not follow admitted Release")
			}
			writer.settle(t, ackID, nil)
			<-resetDone
			messages := controlledWriterPDUs(t, writer)
			if len(messages) != 2 || messages[0].ProcedureCode != pdu.ProcUEContextRelease ||
				messages[1].ProcedureCode != pdu.ProcReset || messages[1].Type != pdu.PDUTypeSuccessfulOutcome {
				t.Fatalf("wire order=%v, want Release then Reset Acknowledge", messages)
			}
			settled := srv.S1TupleInvariantSnapshot()
			if settled.AssociationResetAdmissions != 0 || settled.PartialResetReservations != 0 ||
				settled.TemporaryReleaseReservations != 0 || settled.TemporaryReleaseTombstones != 1 {
				t.Fatalf("admitted Release/Reset settlement=%+v", settled)
			}
		})
	}
}

func TestResetFirstAdmissionFenceBlocksExactReleaseThroughAckAndScopesPartialReset(t *testing.T) {
	tests := []struct {
		name  string
		kind  resetTypeKind
		item  func(uint32, uint32) resetConnectionItem
		enbID uint32
	}{
		{name: "enb-only-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(_, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "both-id-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(mme, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme, HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "both-id", kind: resetTypePartOfS1Interface, enbID: 28, item: func(mme, enb uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme, HasENBUEID: true, ENBUEID: enb}
		}},
		{name: "mme-only-present-zero", kind: resetTypePartOfS1Interface, enbID: 0, item: func(mme, _ uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme}
		}},
		{name: "mme-only", kind: resetTypePartOfS1Interface, enbID: 29, item: func(mme, _ uint32) resetConnectionItem {
			return resetConnectionItem{HasMMEUEID: true, MMEUEID: mme}
		}},
		{name: "full-present-zero", kind: resetTypeS1Interface, enbID: 0, item: func(_, _ uint32) resetConnectionItem { return resetConnectionItem{} }},
		{name: "full", kind: resetTypeS1Interface, enbID: 30, item: func(_, _ uint32) resetConnectionItem { return resetConnectionItem{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.log = zap.NewNop()
			const remote = "192.0.2.217:36412"
			const epoch uint64 = 83
			writer := newControlledAssociationWriter()
			if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 8), writer) {
				t.Fatal("install association")
			}
			current := allocateTestUE(srv, remote, 0, true)
			current.Lock()
			current.ENBS1APID = tc.enbID
			current.S1AssociationEpoch = epoch
			current.S1BindingGeneration = 3
			current.S1BindingState = uecontext.S1BindingActive
			current.SetEMMState(emm.StateRegistered)
			mmeID := current.MMEUES1APID
			current.Unlock()
			e2 := allocateTestUE(srv, remote, 0, true)
			e2.Lock()
			e2.ENBS1APID = tc.enbID
			e2.S1AssociationEpoch = epoch + 1
			e2.S1BindingGeneration = 7
			e2.S1BindingState = uecontext.S1BindingActive
			e2.Unlock()

			reserved := make(chan struct{})
			resumeReservation := make(chan struct{})
			if tc.kind == resetTypeS1Interface {
				srv.afterAssociationResetAdmission = func(gotRemote string, gotEpoch uint64) {
					if gotRemote == remote && gotEpoch == epoch {
						close(reserved)
						<-resumeReservation
					}
				}
			} else {
				srv.afterPartialResetTupleReserved = func(gotRemote string, gotEpoch uint64, gotENBID uint32) {
					if gotRemote == remote && gotEpoch == epoch && gotENBID == tc.enbID {
						close(reserved)
						<-resumeReservation
					}
				}
			}
			beforeAck := make(chan struct{})
			resumeAck := make(chan struct{})
			srv.beforeS1ResetAcknowledge = func(gotRemote string, gotEpoch uint64) {
				if gotRemote == remote && gotEpoch == epoch {
					close(beforeAck)
					<-resumeAck
				}
			}
			items := []resetConnectionItem(nil)
			if tc.kind == resetTypePartOfS1Interface {
				items = []resetConnectionItem{tc.item(mmeID, tc.enbID)}
			}
			resetIEs := resetIEsForTemporaryReleaseOrderingTest(t, tc.kind, items)
			resetDone := make(chan struct{})
			go func() {
				srv.handleReset(remote, &pdu.PDU{AssociationEpoch: epoch}, resetIEs)
				close(resetDone)
			}()
			<-reserved

			if err := srv.sendTemporaryInitialUEReleaseConfirmed(nil, remote, epoch, mmeID, tc.enbID); err == nil {
				t.Fatal("temporary Release crossed Reset-first admission fence")
			}
			contender := allocateTestUE(srv, "", 0, true)
			if unlock, err := srv.lockS1TupleMutation(contender, remote, epoch, tc.enbID+100); tc.kind == resetTypeS1Interface {
				if err == nil {
					unlock()
					t.Fatal("unrelated tuple crossed full Reset association fence")
				}
			} else if err != nil {
				t.Fatalf("partial Reset incorrectly fenced unrelated same-association tuple: %v", err)
			} else {
				unlock()
			}
			if unlock, err := srv.lockS1TupleMutation(contender, remote, epoch+1, tc.enbID); err != nil {
				t.Fatalf("E1 Reset fenced same-address E2: %v", err)
			} else {
				unlock()
			}
			close(resumeReservation)
			select {
			case <-beforeAck:
			case <-time.After(time.Second):
				t.Fatal("Reset did not reach pre-Acknowledge seam")
			}
			snapshot := srv.S1TupleInvariantSnapshot()
			if tc.kind == resetTypeS1Interface {
				if snapshot.AssociationResetAdmissions != 1 {
					t.Fatalf("full Reset admission not retained through Ack: %+v", snapshot)
				}
			} else if snapshot.PartialResetReservations != 1 || snapshot.AssociationResetAdmissions != 0 {
				t.Fatalf("partial exact reservation scope through Ack=%+v", snapshot)
			}
			if err := srv.sendTemporaryInitialUEReleaseConfirmed(nil, remote, epoch, mmeID, tc.enbID); err == nil {
				t.Fatal("temporary Release crossed cleanup-to-Acknowledge fence")
			}
			close(resumeAck)
			var ackID byte
			select {
			case ackID = <-writer.submittedCh:
			case <-time.After(time.Second):
				t.Fatal("Reset Ack not submitted")
			}
			writer.settle(t, ackID, nil)
			<-resetDone
			settled := srv.S1TupleInvariantSnapshot()
			if settled.AssociationResetAdmissions != 0 || settled.PartialResetReservations != 0 || settled.TemporaryReleaseReservations != 0 {
				t.Fatalf("Reset-first fence did not settle after Ack: %+v", settled)
			}
			if unlock, err := srv.lockS1TupleMutation(contender, remote, epoch, tc.enbID); err != nil {
				t.Fatalf("exact tuple remained fenced after Ack: %v", err)
			} else {
				unlock()
			}
			e2.Lock()
			e2Intact := e2.ENBGlobalID == remote && e2.S1AssociationEpoch == epoch+1 && e2.ENBS1APID == tc.enbID && e2.S1BindingGeneration == 7
			e2.Unlock()
			if !e2Intact {
				t.Fatal("E1 Reset admission mutated E2")
			}
		})
	}
}

func (w *blockingResetAckFailureWriter) WriteContext(ctx context.Context, _ []byte) error {
	select {
	case <-w.started:
	default:
		close(w.started)
	}
	select {
	case <-w.release:
		return errors.New("injected Reset Acknowledge write failure")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *blockingResetAckFailureWriter) Close() error {
	w.closed.Add(1)
	return nil
}

func (w *epochTestWriter) WriteContext(context.Context, []byte) error {
	w.writes.Add(1)
	return nil
}
func (w *epochTestWriter) Close() error {
	w.closed.Add(1)
	return nil
}

func TestInstallAssociationTransportMonotonicAndSingleOwner(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.104:36412"
	ch1 := make(chan []byte, 1)
	ch2 := make(chan []byte, 1)
	w1 := &epochTestWriter{}
	w2 := &epochTestWriter{}

	if !srv.installAssociationTransport(remote, 2, ch2, w2) {
		t.Fatal("newer association was not installed")
	}
	if srv.installAssociationTransport(remote, 1, ch1, w1) {
		t.Fatal("out-of-order older association regressed current owner")
	}
	if got := srv.currentAssociationEpoch(remote); got != 2 {
		t.Fatalf("current association epoch got %d, want 2", got)
	}
	if w1.closed.Load() == 0 {
		t.Fatal("out-of-order older association was not closed")
	}
	if w2.closed.Load() != 0 {
		t.Fatal("current association was closed")
	}
	if err := srv.sendToAddr(remote, []byte{9}); err != nil {
		t.Fatalf("sendToAddr: %v", err)
	}
	select {
	case got := <-ch2:
		if len(got) != 1 || got[0] != 9 {
			t.Fatalf("current channel payload got %x", got)
		}
	default:
		t.Fatal("generic send did not use monotonic current association record")
	}
	select {
	case got := <-ch1:
		t.Fatalf("generic send leaked to old association: %x", got)
	default:
	}
}

func TestAssociationSendAdmissionDoesNotDropBehindBlockedConfirmedWriter(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.103:36412"
	writer := newBlockedOrderedEpochWriter()
	if !srv.installAssociationTransport(remote, 49, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}
	ueA := pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, nil)
	ueB := pdu.BuildInitiatingMessage(pdu.ProcUEContextModification, aper.CriticalityReject, nil)
	nonUE := pdu.BuildInitiatingMessage(pdu.ProcPaging, aper.CriticalityIgnore, nil)

	confirmedDone := make(chan error, 1)
	go func() {
		confirmedDone <- srv.sendToAssociationConfirmed(remote, 49, ueA, time.Second)
	}()
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("confirmed UE1 write did not enter ordered writer")
	}
	if err := srv.sendToAssociation(remote, 49, ueB); err != nil {
		t.Fatalf("ordinary UE2 send was dropped behind confirmed UE1: %v", err)
	}
	if err := srv.sendToAssociation(remote, 49, nonUE); err != nil {
		t.Fatalf("ordinary non-UE send was dropped behind confirmed UE1: %v", err)
	}
	close(writer.release)
	if err := <-confirmedDone; err != nil {
		t.Fatalf("confirmed UE1 write: %v", err)
	}

	writer.mu.Lock()
	defer writer.mu.Unlock()
	if len(writer.submitted) != 3 {
		t.Fatalf("ordered submissions=%d, want 3", len(writer.submitted))
	}
	wantStreams := []uint16{1, 1, 0}
	for i, stream := range wantStreams {
		if writer.streams[i] != stream {
			t.Fatalf("submission[%d] stream=%d, want %d", i, writer.streams[i], stream)
		}
	}
}

func TestAssociationLifecycleCommitDoesNotBlockUnrelatedFIFOAdmission(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.102:36412"
		epoch  = uint64(48)
	)
	writer := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}

	commitStarted := make(chan struct{})
	releaseCommit := make(chan struct{})
	confirmedDone := make(chan error, 1)
	go func() {
		confirmedDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch, []byte{0xa1}, time.Second, func() error {
			close(commitStarted)
			<-releaseCommit
			return nil
		})
	}()
	select {
	case id := <-writer.submittedCh:
		if id != 0xa1 {
			t.Fatalf("first controlled write=%x, want a1", id)
		}
	case <-time.After(time.Second):
		t.Fatal("confirmed write was not submitted")
	}
	writer.settle(t, 0xa1, nil)
	select {
	case <-commitStarted:
	case <-time.After(time.Second):
		t.Fatal("state commit did not start after successful receipt")
	}

	// The lifecycle receipt/commit lease is shared. An unrelated UE PDU and a
	// non-UE PDU must still enter the one OrderedWriter FIFO promptly.
	uePDU := pdu.BuildInitiatingMessage(pdu.ProcUEContextModification, aper.CriticalityReject, nil)
	nonUEPDU := pdu.BuildInitiatingMessage(pdu.ProcPaging, aper.CriticalityIgnore, nil)
	admitted := make(chan error, 2)
	go func() { admitted <- srv.sendToAssociation(remote, epoch, uePDU) }()
	go func() { admitted <- srv.sendToAssociation(remote, epoch, nonUEPDU) }()
	for i := 0; i < 2; i++ {
		select {
		case err := <-admitted:
			if err != nil {
				t.Fatalf("unrelated FIFO admission failed: %v", err)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("unrelated FIFO admission blocked behind state commit")
		}
	}

	close(releaseCommit)
	if err := <-confirmedDone; err != nil {
		t.Fatalf("confirmed stateful send: %v", err)
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if len(writer.submitted) != 3 {
		t.Fatalf("FIFO submissions=%d, want 3", len(writer.submitted))
	}
	if writer.submitted[0][0] != 0xa1 {
		t.Fatalf("stateful write lost FIFO precedence: first=%x", writer.submitted[0])
	}
	seenUE, seenNonUE := false, false
	for i := 1; i < len(writer.streams); i++ {
		seenUE = seenUE || writer.streams[i] == 1
		seenNonUE = seenNonUE || writer.streams[i] == 0
	}
	if !seenUE || !seenNonUE {
		t.Fatalf("unrelated stream classes not preserved: streams=%v", writer.streams)
	}
}

func TestSuccessfulReceiptCommitLinearizesBeforeDisconnectTerminal(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.97:36412"
		epoch  = uint64(47)
	)
	writer := newControlledAssociationWriter()
	sendCh := make(chan []byte, 4)
	if !srv.installAssociationTransport(remote, epoch, sendCh, writer) {
		t.Fatal("install association")
	}

	commitStarted := make(chan struct{})
	releaseCommit := make(chan struct{})
	var committed atomic.Bool
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch, []byte{0xb1}, time.Second, func() error {
			close(commitStarted)
			<-releaseCommit
			if srv.associationTerminal(remote, epoch) {
				return errors.New("terminal marker overtook admitted commit")
			}
			committed.Store(true)
			return nil
		})
	}()
	<-writer.submittedCh
	writer.settle(t, 0xb1, nil)
	<-commitStarted

	disconnectDone := make(chan struct{})
	go func() {
		srv.handleAssociationDisconnect(remote, epoch, sendCh, writer)
		close(disconnectDone)
	}()
	deadline := time.After(time.Second)
	for !srv.associationUnavailable(remote, epoch) {
		select {
		case <-deadline:
			t.Fatal("disconnect did not close association admission")
		default:
			runtime.Gosched()
		}
	}
	if srv.associationTerminal(remote, epoch) {
		t.Fatal("terminal marker published before admitted commit drained")
	}
	select {
	case <-disconnectDone:
		t.Fatal("disconnect cleanup overtook admitted commit")
	default:
	}
	if err := srv.sendToAssociation(remote, epoch, []byte{0xb2}); err == nil {
		t.Fatal("new send admitted after disconnect closing gate")
	}

	close(releaseCommit)
	if err := <-sendDone; err != nil {
		t.Fatalf("successful receipt commit: %v", err)
	}
	select {
	case <-disconnectDone:
	case <-time.After(time.Second):
		t.Fatal("disconnect did not complete after commit")
	}
	if !committed.Load() || !srv.associationTerminal(remote, epoch) {
		t.Fatalf("linearized state: committed=%t terminal=%t", committed.Load(), srv.associationTerminal(remote, epoch))
	}
}

func TestConcurrentConfirmedFailureJoinsSuccessfulPreTerminalCommit(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.96:36412"
		epoch  = uint64(46)
	)
	writer := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}

	commitStarted := make(chan struct{})
	releaseCommit := make(chan struct{})
	var committed atomic.Bool
	successDone := make(chan error, 1)
	go func() {
		successDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch, []byte{0xc2}, time.Second, func() error {
			close(commitStarted)
			<-releaseCommit
			if srv.associationTerminal(remote, epoch) {
				return errors.New("failure terminalised association before successful reader committed")
			}
			committed.Store(true)
			return nil
		})
	}()
	<-writer.submittedCh
	writer.settle(t, 0xc2, nil)
	<-commitStarted

	failureDone := make(chan error, 1)
	go func() {
		failureDone <- srv.sendToAssociationConfirmed(remote, epoch, []byte{0xc1}, time.Second)
	}()
	select {
	case id := <-writer.submittedCh:
		if id != 0xc1 {
			t.Fatalf("failure write=%x, want c1", id)
		}
	case <-time.After(time.Second):
		t.Fatal("failure write was not submitted")
	}
	writer.settle(t, 0xc1, errors.New("injected syscall failure"))

	deadline := time.After(time.Second)
	for writer.closed.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("failed confirmed receipt did not close exact writer")
		default:
			runtime.Gosched()
		}
	}
	if srv.associationTerminal(remote, epoch) {
		t.Fatal("failed reader published terminal before successful commit drained")
	}
	select {
	case err := <-failureDone:
		t.Fatalf("failed reader returned before successful commit drained: %v", err)
	default:
	}

	close(releaseCommit)
	if err := <-successDone; err != nil {
		t.Fatalf("successful reader: %v", err)
	}
	if err := <-failureDone; err == nil {
		t.Fatal("injected confirmed failure returned nil")
	}
	if !committed.Load() || !srv.associationTerminal(remote, epoch) {
		t.Fatalf("failure ordering: committed=%t terminal=%t", committed.Load(), srv.associationTerminal(remote, epoch))
	}
}

func TestPostReceiptCommitFailureTerminalisesExactEpochAfterOtherReadersDrain(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.89:36412"
		epoch  = uint64(44)
	)
	writer := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}

	// Reader B has already received a successful kernel receipt, but its tiny
	// state commit is deliberately paused. Reader A then receives successfully
	// and fails only its post-receipt commit. A may close admission immediately,
	// but it must not publish the terminal epoch until B's admitted commit drains.
	otherCommitStarted := make(chan struct{})
	releaseOtherCommit := make(chan struct{})
	var otherCommitted atomic.Bool
	otherDone := make(chan error, 1)
	go func() {
		otherDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch, []byte{0xe2}, time.Second, func() error {
			close(otherCommitStarted)
			<-releaseOtherCommit
			if srv.associationTerminal(remote, epoch) {
				return errors.New("commit-error reader terminalised before admitted reader drained")
			}
			otherCommitted.Store(true)
			return nil
		})
	}()
	select {
	case id := <-writer.submittedCh:
		if id != 0xe2 {
			t.Fatalf("other write=%x, want e2", id)
		}
	case <-time.After(time.Second):
		t.Fatal("other confirmed write was not submitted")
	}
	writer.settle(t, 0xe2, nil)
	select {
	case <-otherCommitStarted:
	case <-time.After(time.Second):
		t.Fatal("other post-receipt commit did not start")
	}

	commitFailure := errors.New("injected post-receipt generation mismatch")
	failureDone := make(chan error, 1)
	go func() {
		failureDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch, []byte{0xe1}, time.Second, func() error {
			return commitFailure
		})
	}()
	select {
	case id := <-writer.submittedCh:
		if id != 0xe1 {
			t.Fatalf("commit-failure write=%x, want e1", id)
		}
	case <-time.After(time.Second):
		t.Fatal("commit-failure write was not submitted")
	}
	writer.settle(t, 0xe1, nil)

	deadline := time.After(time.Second)
	for writer.closed.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("post-receipt commit failure did not close exact writer")
		default:
			runtime.Gosched()
		}
	}
	if srv.associationTerminal(remote, epoch) {
		t.Fatal("terminal marker published before prior successful reader committed")
	}
	select {
	case err := <-failureDone:
		t.Fatalf("commit-failure reader returned before prior reader drained: %v", err)
	default:
	}

	close(releaseOtherCommit)
	if err := <-otherDone; err != nil {
		t.Fatalf("prior successful reader: %v", err)
	}
	if err := <-failureDone; !errors.Is(err, commitFailure) {
		t.Fatalf("post-receipt commit error=%v, want wrapped %v", err, commitFailure)
	}
	if !otherCommitted.Load() || !srv.associationTerminal(remote, epoch) {
		t.Fatalf("commit-error ordering: other_committed=%t terminal=%t",
			otherCommitted.Load(), srv.associationTerminal(remote, epoch))
	}
}

func TestPostReceiptCommitFailureDoesNotPoisonSameRemoteNewEpoch(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.87:36412"
		epoch1 = uint64(43)
		epoch2 = uint64(44)
	)
	oldWriter := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch1, make(chan []byte, 4), oldWriter) {
		t.Fatal("install E1")
	}

	commitErr := errors.New("forced E1 post-receipt commit rejection")
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch1, []byte{0xf1}, time.Second, func() error {
			return commitErr
		})
	}()
	select {
	case id := <-oldWriter.submittedCh:
		if id != 0xf1 {
			t.Fatalf("E1 write=%x, want f1", id)
		}
	case <-time.After(time.Second):
		t.Fatal("E1 write was not submitted")
	}
	oldWriter.settle(t, 0xf1, nil)
	if err := <-sendDone; !errors.Is(err, commitErr) {
		t.Fatalf("E1 commit result=%v, want wrapped %v", err, commitErr)
	}
	if !srv.associationTerminal(remote, epoch1) || oldWriter.closed.Load() == 0 {
		t.Fatalf("E1 not fail-closed: terminal=%t closes=%d",
			srv.associationTerminal(remote, epoch1), oldWriter.closed.Load())
	}

	newWriter := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch2, make(chan []byte, 4), newWriter) {
		t.Fatal("install same-address E2 after E1 commit failure")
	}
	if srv.associationTerminal(remote, epoch2) {
		t.Fatal("E1 commit failure poisoned E2 terminal state")
	}
	if err := srv.sendToAssociation(remote, epoch1, []byte{0xf2}); err == nil {
		t.Fatal("stale E1 admitted after E2 publication")
	}
	if err := srv.sendToAssociation(remote, epoch2, []byte{0xf3}); err != nil {
		t.Fatalf("E2 send: %v", err)
	}
	newWriter.mu.Lock()
	defer newWriter.mu.Unlock()
	if len(newWriter.submitted) != 1 || newWriter.submitted[0][0] != 0xf3 {
		t.Fatalf("E2 submissions=%x, want only f3", newWriter.submitted)
	}
}

func TestSameRemoteReplacementWaitsForReceiptCommitAndNeverLeaksOldPayload(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.95:36412"
		epoch1 = uint64(45)
		epoch2 = uint64(46)
	)
	oldWriter := newControlledAssociationWriter()
	if !srv.installAssociationTransport(remote, epoch1, make(chan []byte, 4), oldWriter) {
		t.Fatal("install E1")
	}
	commitStarted := make(chan struct{})
	releaseCommit := make(chan struct{})
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.sendToAssociationConfirmedAndCommit(remote, epoch1, []byte{0xd1}, time.Second, func() error {
			close(commitStarted)
			<-releaseCommit
			if srv.associationTerminal(remote, epoch1) {
				return errors.New("E1 terminal overtook admitted commit")
			}
			return nil
		})
	}()
	<-oldWriter.submittedCh
	oldWriter.settle(t, 0xd1, nil)
	<-commitStarted

	newWriter := newControlledAssociationWriter()
	installDone := make(chan bool, 1)
	go func() {
		installDone <- srv.installAssociationTransport(remote, epoch2, make(chan []byte, 4), newWriter)
	}()
	deadline := time.After(time.Second)
	for !srv.associationUnavailable(remote, epoch1) {
		select {
		case <-deadline:
			t.Fatal("replacement did not close E1 admission")
		default:
			runtime.Gosched()
		}
	}
	select {
	case ok := <-installDone:
		t.Fatalf("E2 publication overtook E1 commit: installed=%t", ok)
	default:
	}
	close(releaseCommit)
	if err := <-sendDone; err != nil {
		t.Fatalf("E1 admitted send: %v", err)
	}
	select {
	case ok := <-installDone:
		if !ok {
			t.Fatal("E2 install failed after E1 commit drained")
		}
	case <-time.After(time.Second):
		t.Fatal("E2 install did not complete")
	}
	if got := srv.currentAssociationEpoch(remote); got != epoch2 {
		t.Fatalf("current epoch=%d, want %d", got, epoch2)
	}
	if err := srv.sendToAssociation(remote, epoch1, []byte{0xd2}); err == nil {
		t.Fatal("old E1 payload admitted after E2 publication")
	}
	if err := srv.sendToAssociation(remote, epoch2, []byte{0xd3}); err != nil {
		t.Fatalf("E2 payload rejected: %v", err)
	}
	newWriter.mu.Lock()
	defer newWriter.mu.Unlock()
	if len(newWriter.submitted) != 1 || newWriter.submitted[0][0] != 0xd3 {
		t.Fatalf("E2 submissions=%x, want only d3", newWriter.submitted)
	}
}

func TestS1APOutboundStreamSeparatesNonUEAndUEProcedures(t *testing.T) {
	if got := s1APOutboundStream(pdu.BuildSuccessfulOutcome(pdu.ProcS1Setup, aper.CriticalityReject, nil)); got != 0 {
		t.Fatalf("S1 Setup Response stream=%d, want reserved non-UE stream 0", got)
	}
	if got := s1APOutboundStream(pdu.BuildInitiatingMessage(pdu.ProcPaging, aper.CriticalityIgnore, nil)); got != 0 {
		t.Fatalf("Paging stream=%d, want reserved non-UE stream 0", got)
	}
	if got := s1APOutboundStream(pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, nil)); got != 1 {
		t.Fatalf("Downlink NAS stream=%d, want stable UE stream 1", got)
	}
	if got := s1APOutboundStream(pdu.BuildInitiatingMessage(pdu.ProcErrorIndication, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
	})); got != 0 {
		t.Fatalf("connectionless Error Indication stream=%d, want 0", got)
	}
	if got := s1APOutboundStream(pdu.BuildInitiatingMessage(pdu.ProcErrorIndication, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(7)},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
	})); got != 1 {
		t.Fatalf("UE-associated Error Indication stream=%d, want 1", got)
	}
}

func TestExactAssociationSendCannotEnqueueAfterSameRemoteSupersede(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.158:36412"
	oldCh := make(chan []byte, 2)
	newCh := make(chan []byte, 2)
	oldWriter := &epochTestWriter{}
	newWriter := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, 41, oldCh, oldWriter) {
		t.Fatal("failed to install old association")
	}
	lookupReached := make(chan struct{})
	resume := make(chan struct{})
	srv.beforeAssociationWriteAdmission = func(gotRemote string, epoch uint64) {
		if gotRemote == remote && epoch == 41 {
			close(lookupReached)
			<-resume
		}
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.sendToAssociation(remote, 41, []byte{0x41}) }()
	<-lookupReached
	if !srv.installAssociationTransport(remote, 42, newCh, newWriter) {
		t.Fatal("same-remote newer association was not installed")
	}
	close(resume)
	if err := <-errCh; err == nil {
		t.Fatal("stale exact send reported success after same-remote supersede")
	}
	select {
	case got := <-oldCh:
		t.Fatalf("stale payload was enqueued on old association: %x", got)
	default:
	}
	select {
	case got := <-newCh:
		t.Fatalf("stale payload leaked onto new association: %x", got)
	default:
	}
}

func TestConfirmedAssociationWriteSerialisesSameRemoteHandoff(t *testing.T) {
	srv := newTAUTestServer()
	srv.associationHandoffTimeoutOverride = 20 * time.Millisecond
	const remote = "192.0.2.159:36412"
	writer := &blockingResetAckFailureWriter{started: make(chan struct{}), release: make(chan struct{})}
	if !srv.installAssociationTransport(remote, 50, make(chan []byte, 1), writer) {
		t.Fatal("failed to install current association")
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- srv.sendToAssociationConfirmed(remote, 50, []byte{0x50}, time.Second)
	}()
	<-writer.started
	replacement := &epochTestWriter{}
	if srv.installAssociationTransport(remote, 51, make(chan []byte, 1), replacement) {
		t.Fatal("handoff crossed a confirmed write which still owns the old association")
	}
	if replacement.closed.Load() == 0 {
		t.Fatal("rejected replacement association was not closed")
	}
	close(writer.release)
	if err := <-writeDone; err == nil {
		t.Fatal("injected old writer failure was not reported")
	}
}

func TestClosedCurrentAssociationRejectsQueuedAndConfirmedSends(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.162:36412"
	const epoch = uint64(61)
	writer := &epochTestWriter{}
	out := make(chan []byte, 2)
	if !srv.installAssociationTransport(remote, epoch, out, writer) {
		t.Fatal("failed to install association")
	}
	if err := srv.closeS1Association(remote, epoch); err != nil {
		t.Fatalf("closeS1Association: %v", err)
	}
	if err := srv.sendToAssociation(remote, epoch, []byte{1}); err == nil {
		t.Fatal("queued send succeeded on terminal association")
	}
	if err := srv.sendToAssociationConfirmed(remote, epoch, []byte{2}, time.Second); err == nil {
		t.Fatal("confirmed send succeeded on terminal association")
	}
	select {
	case got := <-out:
		t.Fatalf("terminal association accepted payload %x", got)
	default:
	}
}

func TestENBOnlyPartialResetDuplicateExactOwnersFailsClosedWithoutArbitraryMutation(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{false: "forward-insertion", true: "reverse-insertion"}[reverse], func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.226:51388"
			const epoch = uint64(91)
			makeOwner := func(imsi string) *uecontext.Context {
				ue := allocateTestUE(srv, remote, 0, true)
				ue.Lock()
				ue.IMSI = imsi
				ue.ENBS1APID = 21
				ue.S1AssociationEpoch = epoch
				ue.S1BindingGeneration = 7
				ue.S1BindingState = uecontext.S1BindingActive
				ue.Unlock()
				return ue
			}
			var a, b *uecontext.Context
			if reverse {
				b, a = makeOwner("001010000000002"), makeOwner("001010000000001")
			} else {
				a, b = makeOwner("001010000000001"), makeOwner("001010000000002")
			}
			completions := srv.handlePartialENBReset(remote, epoch, []resetConnectionItem{{
				HasENBUEID: true, ENBUEID: 21,
			}})
			if len(completions) != 0 {
				t.Fatalf("ambiguous Reset created %d cleanup completions", len(completions))
			}
			for _, ue := range []*uecontext.Context{a, b} {
				ue.Lock()
				allSafelyCleared := ue.ENBGlobalID == "" && ue.S1AssociationEpoch == 0 &&
					ue.ECMState == emm.ECMIdle && !ue.S1ResetPending
				ue.Unlock()
				if !allSafelyCleared {
					t.Fatal("duplicate eNB-only Reset did not deterministically clear every owner on the terminal association")
				}
			}
			if got := srv.duplicatePartialResetOwners.Load(); got != 1 {
				t.Fatalf("duplicate Reset counter=%d, want 1", got)
			}
			if !srv.associationTerminal(remote, epoch) {
				t.Fatal("duplicate exact owner did not terminalise the exact association epoch")
			}
			srv.s1TupleMutationMu.Lock()
			remainingReservations := len(srv.s1TupleResetReservations)
			srv.s1TupleMutationMu.Unlock()
			if remainingReservations != 0 {
				t.Fatalf("duplicate exact-owner Reset leaked %d tuple reservations", remainingReservations)
			}
		})
	}
}

func TestENBOnlyPartialResetReservationRejectsConcurrentExactTuplePublication(t *testing.T) {
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	initialSnapshot := srv.S1TupleInvariantSnapshot()
	if initialSnapshot.Generation != 1 || initialSnapshot.PartialResetReservations != 0 {
		t.Fatalf("fresh tuple snapshot=%+v, want generation 1 and no reservation", initialSnapshot)
	}
	const (
		remote = "192.0.2.226/198.51.100.184/198.51.100.162:3223"
		epoch  = uint64(119)
		enbID  = uint32(0)
	)
	current := allocateTestUE(srv, remote, 0, true)
	current.Lock()
	current.ENBS1APID = enbID
	current.S1AssociationEpoch = epoch
	current.S1BindingGeneration = 9
	current.S1BindingState = uecontext.S1BindingActive
	current.Unlock()
	contender := allocateTestUE(srv, "", 0, true)

	reserved := make(chan struct{})
	resume := make(chan struct{})
	srv.afterPartialResetTupleReserved = func(gotRemote string, gotEpoch uint64, gotENBID uint32) {
		if gotRemote != remote || gotEpoch != epoch || gotENBID != enbID {
			t.Errorf("reserved tuple = (%q,%d,%d), want (%q,%d,%d)", gotRemote, gotEpoch, gotENBID, remote, epoch, enbID)
		}
		close(reserved)
		<-resume
	}
	resetDone := make(chan []<-chan struct{}, 1)
	go func() {
		resetDone <- srv.handlePartialENBReset(remote, epoch, []resetConnectionItem{{
			HasENBUEID: true, ENBUEID: enbID,
		}})
	}()
	<-reserved
	reservedSnapshot := srv.S1TupleInvariantSnapshot()
	if reservedSnapshot.PartialResetReservations != 1 || reservedSnapshot.Generation <= initialSnapshot.Generation {
		t.Fatalf("blocked Reset reservation snapshot=%+v, initial=%+v", reservedSnapshot, initialSnapshot)
	}

	// This is the exact former scan->queue seam. Publication cannot cross the
	// immutable Reset token, including when zero is a present valid eNB ID.
	if unlock, err := srv.lockS1TupleMutation(contender, remote, epoch, enbID); err == nil {
		unlock()
		t.Fatal("concurrent exact-tuple publication crossed Reset reservation")
	}
	contender.Lock()
	contenderUnchanged := contender.ENBGlobalID == "" && contender.S1AssociationEpoch == 0 && contender.ENBS1APID == 0
	contender.Unlock()
	if !contenderUnchanged {
		t.Fatal("rejected tuple publisher mutated contender")
	}

	close(resume)
	completions := <-resetDone
	if !srv.waitForS1ResetCompletions(completions, time.Second) {
		t.Fatal("reserved exact Reset did not complete")
	}
	current.Lock()
	currentCleared := current.ENBGlobalID == "" && current.S1AssociationEpoch == 0 && current.ECMState == emm.ECMIdle
	current.Unlock()
	if !currentCleared {
		t.Fatal("unique owner did not observe the Reset which won tuple reservation")
	}
	srv.s1TupleMutationMu.Lock()
	remainingReservations := len(srv.s1TupleResetReservations)
	srv.s1TupleMutationMu.Unlock()
	if remainingReservations != 0 {
		t.Fatalf("completed Reset leaked %d tuple reservations", remainingReservations)
	}
	settledSnapshot := srv.S1TupleInvariantSnapshot()
	if settledSnapshot.PartialResetReservations != 0 || settledSnapshot.Generation <= reservedSnapshot.Generation {
		t.Fatalf("settled Reset reservation snapshot=%+v, reserved=%+v", settledSnapshot, reservedSnapshot)
	}
	unlock, err := srv.lockS1TupleMutation(contender, remote, epoch, enbID)
	if err != nil {
		t.Fatalf("legal tuple reuse remained fenced after exact Reset completion: %v", err)
	}
	unlock()
}

func TestENBOnlyPartialResetUsesExactRemoteAndEpochNotSharedAddressText(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remoteE1 = "192.0.2.226:51388"
		remoteE2 = "192.0.2.226/198.51.100.184/198.51.100.162:3223"
		epochE1  = uint64(101)
		epochE2  = uint64(102)
	)
	owner := func(remote string, epoch uint64) *uecontext.Context {
		ue := allocateTestUE(srv, remote, 0, true)
		ue.Lock()
		ue.ENBS1APID = 17
		ue.S1AssociationEpoch = epoch
		ue.S1BindingGeneration = 3
		ue.S1BindingState = uecontext.S1BindingActive
		ue.Unlock()
		return ue
	}
	e1 := owner(remoteE1, epochE1)
	e2 := owner(remoteE2, epochE2)
	completions := srv.handlePartialENBReset(remoteE1, epochE1, []resetConnectionItem{{
		HasENBUEID: true, ENBUEID: 17,
	}})
	if !srv.waitForS1ResetCompletions(completions, time.Second) {
		t.Fatal("exact E1 Reset did not complete")
	}
	e1.Lock()
	e1Cleared := e1.ECMState == emm.ECMIdle && e1.ENBGlobalID == ""
	e1.Unlock()
	if !e1Cleared {
		t.Fatal("exact E1 owner was not cleared")
	}
	e2.Lock()
	e2Unchanged := e2.ECMState == emm.ECMConnected && e2.ENBGlobalID == remoteE2 &&
		e2.S1AssociationEpoch == epochE2 && e2.ENBS1APID == 17
	e2.Unlock()
	if !e2Unchanged {
		t.Fatal("Reset matched a different remote/epoch sharing address text")
	}
}

func TestRepeatedUnknownENBOnlyPartialResetHasNoMutation(t *testing.T) {
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	const remote = "192.0.2.226:51388"
	const epoch = uint64(111)
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.ENBS1APID = 11
	ue.S1AssociationEpoch = epoch
	ue.S1BindingGeneration = 5
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	for i := 0; i < 399; i++ {
		if completions := srv.handlePartialENBReset(remote, epoch, []resetConnectionItem{{
			HasENBUEID: true, ENBUEID: uint32(1000 + i),
		}}); len(completions) != 0 {
			t.Fatalf("unknown Reset %d created cleanup completion", i)
		}
	}
	ue.Lock()
	unchanged := ue.ECMState == emm.ECMConnected && ue.ENBGlobalID == remote &&
		ue.S1AssociationEpoch == epoch && ue.ENBS1APID == 11 && !ue.S1ResetPending
	ue.Unlock()
	if !unchanged || srv.duplicatePartialResetOwners.Load() != 0 {
		t.Fatalf("unknown Reset storm mutated owner or duplicate counter: unchanged=%t duplicates=%d",
			unchanged, srv.duplicatePartialResetOwners.Load())
	}
}

func TestReleasedTemporaryTupleAndLiveReuseFailCloseOnlyExactEpoch(t *testing.T) {
	for _, enbID := range []uint32{0, 8} {
		t.Run(fmt.Sprintf("enb-%d", enbID), func(t *testing.T) {
			srv := newTAUTestServer()
			srv.log = zap.NewNop()
			const remote = "192.0.2.226:51388"
			const epoch = uint64(121)
			srv.recordReleasedTemporaryS1Tuple(remote, epoch, 920, enbID)
			tombstoneSnapshot := srv.S1TupleInvariantSnapshot()
			if tombstoneSnapshot.TemporaryReleaseTombstones != 1 || tombstoneSnapshot.Generation <= 1 {
				t.Fatalf("released tuple snapshot=%+v", tombstoneSnapshot)
			}

			realUE := allocateTestUE(srv, remote, 0, true)
			realUE.Lock()
			realUE.ENBS1APID = enbID
			realUE.S1AssociationEpoch = epoch
			realUE.S1BindingGeneration = 17
			realUE.S1BindingState = uecontext.S1BindingActive
			realUE.DLNASCount = 9
			realUE.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{AssignedEBI: 7, State: "active"}
			realUE.Unlock()
			newEpochUE := allocateTestUE(srv, remote, 0, true)
			newEpochUE.Lock()
			newEpochUE.ENBS1APID = enbID
			newEpochUE.S1AssociationEpoch = epoch + 1
			newEpochUE.S1BindingGeneration = 23
			newEpochUE.S1BindingState = uecontext.S1BindingActive
			newEpochUE.DLNASCount = 4
			newEpochUE.Unlock()

			if completions := srv.handlePartialENBReset(remote, epoch, []resetConnectionItem{{
				HasENBUEID: true, ENBUEID: enbID,
			}}); len(completions) != 0 {
				t.Fatalf("ambiguous released/current Reset created %d completions", len(completions))
			}
			realUE.Lock()
			failClosed := realUE.ENBGlobalID == "" && realUE.S1AssociationEpoch == 0 &&
				realUE.S1BindingGeneration == 18 && realUE.ECMState == emm.ECMIdle &&
				uint32(realUE.DLNASCount) == 9 && !realUE.S1ResetPending
			e1State := fmt.Sprintf("remote=%q epoch=%d enb=%d generation=%d ecm=%s dl=%d reset=%t",
				realUE.ENBGlobalID, realUE.S1AssociationEpoch, realUE.ENBS1APID,
				realUE.S1BindingGeneration, realUE.ECMState, realUE.DLNASCount, realUE.S1ResetPending)
			realUE.Unlock()
			if !failClosed || !srv.associationTerminal(remote, epoch) {
				t.Fatalf("live+tombstone ambiguity left an exact-E1 split-brain binding: %s terminal=%t",
					e1State, srv.associationTerminal(remote, epoch))
			}
			newEpochUE.Lock()
			e2Unchanged := newEpochUE.ENBGlobalID == remote && newEpochUE.S1AssociationEpoch == epoch+1 &&
				newEpochUE.ENBS1APID == enbID && newEpochUE.S1BindingGeneration == 23 &&
				newEpochUE.ECMState == emm.ECMConnected && uint32(newEpochUE.DLNASCount) == 4
			newEpochUE.Unlock()
			if !e2Unchanged || srv.associationTerminal(remote, epoch+1) {
				t.Fatal("exact-E1 ambiguity terminalisation poisoned same-address E2")
			}
			if got := srv.duplicatePartialResetOwners.Load(); got != 1 {
				t.Fatalf("ambiguous tombstone/current counter=%d, want 1", got)
			}
			ambiguousSnapshot := srv.S1TupleInvariantSnapshot()
			if ambiguousSnapshot.PartialResetReservations != 0 || ambiguousSnapshot.TemporaryReleaseTombstones != 1 ||
				ambiguousSnapshot.DuplicatePartialResetOwnerEvents != 1 || ambiguousSnapshot.Generation <= tombstoneSnapshot.Generation {
				t.Fatalf("settled tombstone/live snapshot=%+v, before=%+v", ambiguousSnapshot, tombstoneSnapshot)
			}
			srv.s1TupleMutationMu.Lock()
			remainingReservations := len(srv.s1TupleResetReservations)
			srv.s1TupleMutationMu.Unlock()
			if remainingReservations != 0 {
				t.Fatalf("tombstone/current ambiguity leaked %d tuple reservations", remainingReservations)
			}

			// Supplying both identifiers still disambiguates the old released
			// tuple. It cannot mutate E2 even after E1 was fail-closed.
			if completions := srv.handlePartialENBReset(remote, epoch, []resetConnectionItem{{
				HasMMEUEID: true, MMEUEID: 920, HasENBUEID: true, ENBUEID: enbID,
			}}); len(completions) != 0 {
				t.Fatalf("exact released tuple created %d completions", len(completions))
			}
			newEpochUE.Lock()
			e2StillCurrent := newEpochUE.ENBGlobalID == remote && newEpochUE.S1AssociationEpoch == epoch+1 && newEpochUE.ENBS1APID == enbID
			newEpochUE.Unlock()
			if !e2StillCurrent {
				t.Fatal("exact released tuple Reset mutated a different-epoch current owner")
			}
		})
	}
}

func TestReleasedTemporaryTupleDoesNotPoisonSameRemoteNewEpoch(t *testing.T) {
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	const remote = "192.0.2.226:51388"
	srv.recordReleasedTemporaryS1Tuple(remote, 130, 920, 0)
	current := allocateTestUE(srv, remote, 0, true)
	current.Lock()
	current.ENBS1APID = 0
	current.S1AssociationEpoch = 131
	current.S1BindingGeneration = 4
	current.S1BindingState = uecontext.S1BindingActive
	current.Unlock()
	completions := srv.handlePartialENBReset(remote, 131, []resetConnectionItem{{HasENBUEID: true, ENBUEID: 0}})
	if !srv.waitForS1ResetCompletions(completions, time.Second) {
		t.Fatal("new-epoch exact Reset did not complete")
	}
	current.Lock()
	cleared := current.ENBGlobalID == "" && current.ECMState == emm.ECMIdle
	current.Unlock()
	if !cleared {
		t.Fatal("old-epoch temporary tombstone poisoned the new association epoch")
	}
}

func TestTemporaryInitialUEReleasePublishesResetTombstoneAfterConfirmation(t *testing.T) {
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	const remote = "192.0.2.226:51388"
	out := setupSendCapture(srv, remote)
	temp := allocateTestUE(srv, remote, 0, false)
	temp.Lock()
	temp.ENBS1APID = 8
	temp.S1BindingState = uecontext.S1BindingActive
	tempMMEID := temp.MMEUES1APID
	temp.Unlock()
	srv.releaseTemporaryInitialUE(temp, remote, 0, tempMMEID, 8)
	select {
	case <-out:
	case <-time.After(time.Second):
		t.Fatal("temporary Release Command was not confirmed on the test transport")
	}
	if _, ok := srv.ueManager.GetByMMEID(tempMMEID); ok {
		t.Fatal("released temporary Context remained indexed")
	}
	if !srv.isReleasedTemporaryS1Tuple(remote, 0, tempMMEID, 8) {
		t.Fatal("confirmed temporary release did not publish its Reset tombstone")
	}
}

func TestOldDisconnectAfterSameRemoteReconnectOnlyCleansOldEpoch(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.105:36412"
	ch1 := make(chan []byte, 1)
	ch2 := make(chan []byte, 1)
	w1 := &epochTestWriter{}
	w2 := &epochTestWriter{}
	srv.installAssociationTransport(remote, 1, ch1, w1)

	oldUE := srv.ueManager.Allocate()
	unlockOldTuple, err := srv.lockS1TupleMutation(oldUE, remote, 1, 10)
	if err != nil {
		t.Fatalf("publish old-epoch S1 tuple: %v", err)
	}
	oldUE.Lock()
	oldUE.ENBGlobalID = remote
	oldUE.S1AssociationEpoch = 1
	oldUE.ENBS1APID = 10
	oldUE.S1BindingGeneration = 1
	oldUE.S1BindingState = uecontext.S1BindingActive
	oldUE.SetEMMState(emm.StateRegistered)
	oldUE.SetECMState(emm.ECMConnected)
	oldUE.Unlock()
	unlockOldTuple()

	srv.installAssociationTransport(remote, 2, ch2, w2)
	newUE := srv.ueManager.Allocate()
	unlockNewTuple, err := srv.lockS1TupleMutation(newUE, remote, 2, 20)
	if err != nil {
		t.Fatalf("publish new-epoch S1 tuple: %v", err)
	}
	newUE.Lock()
	newUE.ENBGlobalID = remote
	newUE.S1AssociationEpoch = 2
	newUE.ENBS1APID = 20
	newUE.S1BindingGeneration = 1
	newUE.S1BindingState = uecontext.S1BindingActive
	newUE.SetEMMState(emm.StateRegistered)
	newUE.SetECMState(emm.ECMConnected)
	newUE.Unlock()
	unlockNewTuple()
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: 2, SetupComplete: true})

	srv.handleAssociationDisconnect(remote, 1, ch1, w1)
	if got := srv.currentAssociationEpoch(remote); got != 2 {
		t.Fatalf("old disconnect removed new current association, epoch=%d", got)
	}
	oldUE.Lock()
	oldIdle := oldUE.ECMState == emm.ECMIdle && oldUE.ENBGlobalID == "" && oldUE.S1AssociationEpoch == 0
	oldUE.Unlock()
	if !oldIdle {
		t.Fatal("old disconnect did not retire old-epoch UE access binding")
	}
	newUE.Lock()
	newIntact := newUE.ECMState == emm.ECMConnected && newUE.ENBGlobalID == remote &&
		newUE.S1AssociationEpoch == 2 && newUE.ENBS1APID == 20
	newUE.Unlock()
	if !newIntact {
		t.Fatal("old disconnect mutated new-epoch UE binding")
	}
	if value, ok := srv.enbs.Load(remote); !ok || value.(*ENBContext).AssociationEpoch != 2 {
		t.Fatal("old disconnect removed new-epoch eNB context")
	}
}

func TestAssociationDisconnectLifetimeExcludesRemoveAndPreservesOtherEpochUE(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.146:36412"
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: 2, SetupComplete: true})

	oldUE := srv.ueManager.Allocate()
	oldUE.Lock()
	oldUE.ENBGlobalID = remote
	oldUE.S1AssociationEpoch = 1
	oldUE.ENBS1APID = 10
	oldUE.SetEMMState(emm.StateRegistered)
	oldUE.SetECMState(emm.ECMConnected)
	oldMMEID := oldUE.MMEUES1APID
	oldUE.Unlock()

	newUE := srv.ueManager.Allocate()
	newUE.Lock()
	newUE.ENBGlobalID = remote
	newUE.S1AssociationEpoch = 2
	newUE.ENBS1APID = 20
	newUE.SetEMMState(emm.StateRegistered)
	newUE.SetECMState(emm.ECMConnected)
	newMMEID := newUE.MMEUES1APID
	newUE.Unlock()

	reached := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAssociationDisconnectUEAdmitted = func(got *uecontext.Context, lease *uecontext.LifetimeLease) {
		if got != oldUE {
			return
		}
		if !lease.Valid() {
			t.Error("disconnect lifetime invalid immediately after admission")
		}
		close(reached)
		<-resume
	}
	disconnectDone := make(chan struct{})
	go func() {
		srv.handleDisconnectedAssociationState(remote, 1)
		close(disconnectDone)
	}()
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("old-epoch disconnect did not admit its exact UE")
	}

	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(oldUE) }()
	pendingObserved := make(chan struct{})
	go func() {
		for !srv.ueManager.RemovalPending(oldUE) {
			runtime.Gosched()
		}
		close(pendingObserved)
	}()
	select {
	case <-pendingObserved:
	case <-time.After(time.Second):
		t.Fatal("Manager.Remove did not reach the disconnect lifetime")
	}
	select {
	case removed := <-removeDone:
		t.Fatalf("Manager.Remove completed across admitted disconnect: %v", removed)
	default:
	}
	if owner, ok := srv.ueManager.GetByMMEID(oldMMEID); !ok || owner != oldUE {
		t.Fatal("old UE primary owner disappeared before disconnect operation released")
	}
	newUE.Lock()
	newIntact := newUE.ENBGlobalID == remote && newUE.S1AssociationEpoch == 2 &&
		newUE.ENBS1APID == 20 && newUE.ECMState == emm.ECMConnected
	newUE.Unlock()
	if !newIntact {
		t.Fatal("old-epoch disconnect or unrelated Remove touched new-epoch UE")
	}

	close(resume)
	select {
	case <-disconnectDone:
	case <-time.After(time.Second):
		t.Fatal("disconnect did not finish after operation seam released")
	}
	select {
	case removed := <-removeDone:
		if !removed {
			t.Fatal("Manager.Remove lost old UE ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("Manager.Remove remained blocked after disconnect lifetime released")
	}
	if _, ok := srv.ueManager.GetByMMEID(oldMMEID); ok {
		t.Fatal("old UE remained indexed after terminal Remove")
	}
	if owner, ok := srv.ueManager.GetByMMEID(newMMEID); !ok || owner != newUE {
		t.Fatal("new-epoch negative-control UE was removed")
	}
	newUE.Lock()
	newIntact = newUE.ENBGlobalID == remote && newUE.S1AssociationEpoch == 2 &&
		newUE.ENBS1APID == 20 && newUE.ECMState == emm.ECMConnected
	newUE.Unlock()
	if !newIntact {
		t.Fatal("new-epoch negative-control UE changed after old operation completed")
	}
}

func TestAssociationTerminalFencePrecedesTwoUECleanupAndDoesNotPoisonReconnect(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		remote = "192.0.2.147:36412"
		epoch1 = uint64(71)
		epoch2 = uint64(72)
		peer   = "192.0.2.71:2123"
	)
	oldWriter := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, epoch1, make(chan []byte, 8), oldWriter) {
		t.Fatal("install old association")
	}

	makeConnected := func(enbID, localTEID uint32) *uecontext.Context {
		ue := srv.ueManager.Allocate()
		ue.Lock()
		ue.ENBGlobalID = remote
		ue.S1AssociationEpoch = epoch1
		ue.ENBS1APID = enbID
		ue.S1BindingGeneration = 9
		ue.S1BindingState = uecontext.S1BindingActive
		ue.ReachabilityState = "reachable"
		ue.SetEMMState(emm.StateRegistered)
		ue.SetECMState(emm.ECMConnected)
		ue.PDNs = map[string]*uecontext.PDNContext{
			"ims": {
				APN: "ims", DefaultEBI: 5, LocalS11TEID: localTEID,
				SGWAddress: peer, SGWC_TEID: 0x70000000 + enbID, State: "active",
			},
		}
		ue.Unlock()
		return ue
	}
	ueA := makeConnected(11, 0x71000001)
	ueB := makeConnected(12, 0x71000002)

	firstAdmitted := make(chan *uecontext.Context, 1)
	resume := make(chan struct{})
	var blocked atomic.Bool
	srv.afterAssociationDisconnectUEAdmitted = func(ue *uecontext.Context, _ *uecontext.LifetimeLease) {
		if blocked.CompareAndSwap(false, true) {
			firstAdmitted <- ue
			<-resume
		}
	}
	disconnectDone := make(chan struct{})
	go func() {
		srv.handleDisconnectedAssociationState(remote, epoch1)
		close(disconnectDone)
	}()
	var first *uecontext.Context
	select {
	case first = <-firstAdmitted:
	case <-time.After(time.Second):
		t.Fatal("disconnect did not reserve its first UE")
	}
	second := ueA
	if first == ueA {
		second = ueB
	}

	// The second UE has not yet been visited by the per-UE loop. Nevertheless
	// the association-wide epoch fence must already reject every entry class.
	second.Lock()
	secondID := second.MMEUES1APID
	secondTEID := second.PDNs["ims"].LocalS11TEID
	second.Unlock()
	ebi := uint8(5)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: secondTEID, SeqNum: 0x717171, EBI: &ebi,
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause == gtpv2.CauseRequestAccepted {
		t.Fatalf("dead E1 DDN got calls=%+v; want one non-accepted Ack", mock.ackCalls)
	}
	initialLifetime, ok := srv.ueManager.AcquireOperationLifetime(second)
	if !ok {
		t.Fatal("second UE lifetime unexpectedly unavailable")
	}
	if srv.beginInitialUEOwnerOperation(second, initialLifetime) {
		srv.finishInitialUEOwnerOperationWithLifetime(second, initialLifetime)
		t.Fatal("InitialUE owner admitted on terminal E1")
	}
	initialLifetime.Release()
	if _, _, release, ok := srv.beginAsyncUEOperation(secondID, "terminal-e1-test", nil); ok {
		release()
		t.Fatal("async owner admitted on terminal E1")
	}
	if err := srv.sendToAssociationConfirmed(remote, epoch1, []byte{0x71}, 100*time.Millisecond); err == nil {
		t.Fatal("confirmed egress succeeded on terminal E1")
	}
	if got := oldWriter.writes.Load(); got != 0 {
		t.Fatalf("terminal E1 writer received %d writes", got)
	}

	// A same-address reconnect owns a new epoch and is independent of E1's
	// monotonic terminal marker.
	newWriter := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, epoch2, make(chan []byte, 8), newWriter) {
		t.Fatal("same-address E2 reconnect was poisoned by E1 terminal marker")
	}
	e2UE := srv.ueManager.Allocate()
	e2UE.Lock()
	e2UE.ENBGlobalID = remote
	e2UE.S1AssociationEpoch = epoch2
	e2UE.ENBS1APID = 21
	e2UE.S1BindingState = uecontext.S1BindingActive
	e2UE.SetEMMState(emm.StateRegistered)
	e2UE.SetECMState(emm.ECMConnected)
	e2ID := e2UE.MMEUES1APID
	e2UE.Unlock()
	if _, _, release, ok := srv.beginAsyncUEOperation(e2ID, "live-e2-test", nil); !ok {
		t.Fatal("new E2 async owner was rejected by old E1 gate")
	} else {
		release()
	}
	if err := srv.sendToAssociationConfirmed(remote, epoch2, []byte{0x72}, 100*time.Millisecond); err != nil {
		t.Fatalf("new E2 confirmed egress: %v", err)
	}
	if got := newWriter.writes.Load(); got != 1 {
		t.Fatalf("new E2 writer got %d writes, want 1", got)
	}

	close(resume)
	select {
	case <-disconnectDone:
	case <-time.After(time.Second):
		t.Fatal("disconnect did not finish")
	}
	e2UE.Lock()
	e2Intact := e2UE.ENBGlobalID == remote && e2UE.S1AssociationEpoch == epoch2 &&
		e2UE.ECMState == emm.ECMConnected
	e2UE.Unlock()
	if !e2Intact {
		t.Fatal("E1 per-UE cleanup mutated independent E2 UE")
	}
}

func TestConfirmedResetOrdersBehindAdmittedCallbackAndKeepsGateThroughCompletion(t *testing.T) {
	for _, tc := range []struct {
		name string
		full bool
	}{
		{name: "partial", full: false},
		{name: "full", full: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const (
				remote      = "192.0.2.147:36412"
				otherRemote = "192.0.2.148:36412"
				targetENB   = uint32(41)
				otherENB    = uint32(42)
			)
			ch := setupSendCapture(srv, remote)
			target := allocateTestUE(srv, remote, 0, true)
			target.Lock()
			target.ENBS1APID = targetENB
			target.S1BindingGeneration = 8
			target.S1BindingState = uecontext.S1BindingActive
			targetMME := target.MMEUES1APID
			target.Unlock()

			negativeRemote := remote
			if tc.full {
				negativeRemote = otherRemote
			}
			negative := allocateTestUE(srv, negativeRemote, 0, true)
			negative.Lock()
			negative.ENBS1APID = otherENB
			negative.S1BindingGeneration = 9
			negative.S1BindingState = uecontext.S1BindingActive
			negativeMME := negative.MMEUES1APID
			negative.Unlock()

			firstAdmitted := make(chan struct{})
			resumeFirst := make(chan struct{})
			var admissions atomic.Int32
			srv.afterUEAssociatedOperationAdmitted = func(got *uecontext.Context) {
				if got == target && admissions.Add(1) == 1 {
					close(firstAdmitted)
					<-resumeFirst
				}
			}
			completionStarted := make(chan struct{})
			resumeCompletion := make(chan struct{})
			srv.duringS1ResetCompletion = func(got *uecontext.Context, evict bool) {
				if got != target {
					return
				}
				if evict {
					t.Error("registered target unexpectedly selected Reset eviction")
				}
				close(completionStarted)
				<-resumeCompletion
			}

			capability1 := []byte{0xa1, 0xb1}
			capability2 := []byte{0xa2, 0xb2}
			capabilityIEs := func(capability []byte) []pdu.ProtocolIE {
				return []pdu.ProtocolIE{
					{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(targetMME)},
					{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(targetENB)},
					{ID: pdu.IEUERadioCapability, Criticality: aper.CriticalityIgnore, Value: ies.EncodeUERadioCapability(capability)},
				}
			}
			callbackDone := make(chan struct{})
			go func() {
				srv.handleUECapabilityInfoIndication(remote, &pdu.PDU{}, capabilityIEs(capability1))
				close(callbackDone)
			}()
			select {
			case <-firstAdmitted:
			case <-time.After(time.Second):
				t.Fatal("capability callback was not admitted")
			}

			reset := resetType{Kind: resetTypeS1Interface}
			if !tc.full {
				reset = resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
					HasMMEUEID: true, MMEUEID: targetMME, HasENBUEID: true, ENBUEID: targetENB,
				}}}
			}
			resetValue, err := encodeResetType(reset)
			if err != nil {
				t.Fatal(err)
			}
			resetDone := make(chan struct{})
			go func() {
				srv.handleReset(remote, &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
					{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
					{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: resetValue},
				})
				close(resetDone)
			}()
			waitForResetGate(t, target)
			select {
			case raw := <-ch:
				t.Fatalf("Reset Acknowledge preceded callback abort/resource release: %x", raw)
			default:
			}
			target.Lock()
			pending, operations := target.S1ResetPending, target.S1AssociationOperations
			stillBound := target.ENBGlobalID == remote && target.ENBS1APID == targetENB
			target.Unlock()
			if !pending || operations != 1 || !stillBound {
				t.Fatalf("confirmed Reset did not defer behind callback: pending=%v operations=%d bound=%v", pending, operations, stillBound)
			}

			// A callback arriving after Reset ownership was published must not be
			// admitted, mutate capability state, or increase the operation count.
			srv.handleUECapabilityInfoIndication(remote, &pdu.PDU{}, capabilityIEs(capability2))
			target.Lock()
			if len(target.UERadioCapability) != 0 || target.S1AssociationOperations != 1 {
				state := append([]byte(nil), target.UERadioCapability...)
				ops := target.S1AssociationOperations
				target.Unlock()
				t.Fatalf("post-Reset callback crossed gate: capability=%x operations=%d", state, ops)
			}
			target.Unlock()

			close(resumeFirst)
			select {
			case <-completionStarted:
			case <-time.After(time.Second):
				t.Fatal("Reset completion did not follow admitted callback")
			}
			target.Lock()
			completionGated := target.S1ResetPending && target.S1AssociationOperations == 0 &&
				target.ENBGlobalID == "" && target.ECMState == emm.ECMIdle
			firstCapabilityAborted := len(target.UERadioCapability) == 0
			target.Unlock()
			if !completionGated || !firstCapabilityAborted {
				t.Fatalf("Reset completion seam gate=%v first_callback_aborted=%v", completionGated, firstCapabilityAborted)
			}
			ownerLifetime, ok := srv.ueManager.AcquireOperationLifetime(target)
			if !ok {
				t.Fatal("Reset completion should still own an indexed target")
			}
			if srv.beginInitialUEOwnerOperation(target, ownerLifetime) {
				srv.finishInitialUEOwnerOperationWithLifetime(target, ownerLifetime)
				t.Fatal("InitialUE owner operation crossed Reset completion gate")
			}
			ownerLifetime.Release()

			close(resumeCompletion)
			select {
			case <-callbackDone:
			case <-time.After(time.Second):
				t.Fatal("callback/Reset completion did not finish")
			}
			ack := readCapturedPDU(t, ch)
			if ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
				t.Fatalf("post-cleanup Reset response got procedure=%d type=%d", ack.ProcedureCode, ack.Type)
			}
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset handler did not return after confirmed Acknowledge")
			}
			target.Lock()
			targetDone := !target.S1ResetPending && target.S1AssociationOperations == 0 &&
				target.ENBGlobalID == "" && target.ECMState == emm.ECMIdle
			target.Unlock()
			if !targetDone {
				t.Fatal("target did not converge to an idle completed Reset")
			}
			negative.Lock()
			negativeIntact := negative.MMEUES1APID == negativeMME && negative.ENBGlobalID == negativeRemote &&
				negative.ENBS1APID == otherENB && negative.ECMState == emm.ECMConnected && !negative.S1ResetPending
			negative.Unlock()
			if !negativeIntact {
				t.Fatal("Reset mutated negative-control UE")
			}
		})
	}
}

func TestOrdinaryICSOutcomeCannotCrossConfirmedReset(t *testing.T) {
	t.Run("response does not restore access endpoint or start MBR", func(t *testing.T) {
		mock := &initialAccessMBRS11{calls: make(chan gtpv2.ModifyBearerRequest, 1)}
		srv := newTAUTestServer()
		srv.s11 = mock
		const remote = "192.0.2.149:36412"
		ch := setupSendCapture(srv, remote)
		ue := initialAccessTestUE(srv, true, false)
		ue.Lock()
		ue.ENBGlobalID = remote
		ue.ENBS1APID = 51
		ue.SetEMMState(emm.StateRegistered)
		mmeID := ue.MMEUES1APID
		ue.Unlock()

		admitted := make(chan struct{})
		resume := make(chan struct{})
		srv.afterInitialContextSetupAdmitted = func(got *uecontext.Context, _ uint64) {
			if got == ue {
				close(admitted)
				<-resume
			}
		}
		setupList := encodeICSResponseSetupListForTest([]ERABSetupSuccess{{
			EBI: 5, ENBS1UAddr: net.ParseIP("192.0.2.51").To4(), ENBS1UTEID: 0x51000005,
		}})
		responseDone := make(chan struct{})
		go func() {
			srv.handleInitialContextSetupResponse(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(51)},
				{ID: pdu.IEERABSetupListCtxtSURes, Value: setupList},
			})
			close(responseDone)
		}()
		select {
		case <-admitted:
		case <-time.After(time.Second):
			t.Fatal("ICS Response was not admitted")
		}

		resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 51,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		resetDone := make(chan struct{})
		go func() {
			srv.handleReset(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
				{ID: pdu.IEResetType, Value: resetValue},
			})
			close(resetDone)
		}()
		waitForResetGate(t, ue)
		close(resume)
		select {
		case <-responseDone:
		case <-time.After(time.Second):
			t.Fatal("ICS Response did not converge behind Reset")
		}
		ack := readCapturedPDU(t, ch)
		if ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
			t.Fatalf("got procedure=%d type=%d, want Reset Acknowledge", ack.ProcedureCode, ack.Type)
		}
		<-resetDone
		requireNoInitialAccessMBR(t, mock.calls)
		ue.Lock()
		pdn := ue.PDNs["internet"]
		clean := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" && !ue.S1ResetPending &&
			ue.ENBU_TEID == 0 && len(ue.ENBU_IP) == 0 && pdn != nil && !pdn.ERABEstablished &&
			pdn.ENBU_TEID == 0 && len(pdn.ENBU_IP) == 0
		ue.Unlock()
		if !clean {
			t.Fatal("stale ICS Response restored access state across confirmed Reset")
		}
	})

	t.Run("failure cannot terminalise owner across Reset", func(t *testing.T) {
		srv := newTAUTestServer()
		const remote = "192.0.2.154:36412"
		ch := setupSendCapture(srv, remote)
		ue := allocateTestUE(srv, remote, 0x12345678, true)
		ue.Lock()
		ue.ENBS1APID = 52
		ue.S1BindingGeneration = 3
		ue.S1BindingState = uecontext.S1BindingActive
		mmeID := ue.MMEUES1APID
		ue.Unlock()
		admitted := make(chan struct{})
		resume := make(chan struct{})
		srv.afterInitialContextSetupAdmitted = func(got *uecontext.Context, _ uint64) {
			if got == ue {
				close(admitted)
				<-resume
			}
		}
		failureDone := make(chan struct{})
		go func() {
			srv.handleInitialContextSetupFailure(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(52)},
			})
			close(failureDone)
		}()
		select {
		case <-admitted:
		case <-time.After(time.Second):
			t.Fatal("ICS Failure was not admitted")
		}
		resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 52,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		resetDone := make(chan struct{})
		go func() {
			srv.handleReset(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
				{ID: pdu.IEResetType, Value: resetValue},
			})
			close(resetDone)
		}()
		waitForResetGate(t, ue)
		close(resume)
		select {
		case <-failureDone:
		case <-time.After(time.Second):
			t.Fatal("ICS Failure did not converge behind Reset")
		}
		_ = readCapturedPDU(t, ch)
		<-resetDone
		if owner, ok := srv.ueManager.GetByMMEID(mmeID); !ok || owner != ue {
			t.Fatal("stale ICS Failure removed the Reset-preserved owner")
		}
		ue.Lock()
		idle := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" && !ue.S1ResetPending
		ue.Unlock()
		if !idle {
			t.Fatal("ICS Failure/Reset did not converge to preserved ECM-IDLE")
		}
	})

	t.Run("Error Indication rollback cannot cross Reset", func(t *testing.T) {
		srv := newTAUTestServer()
		const remote = "192.0.2.156:36412"
		ch := setupSendCapture(srv, remote)
		ue := allocateTestUE(srv, remote, 0x12345678, true)
		ue.Lock()
		ue.ENBS1APID = 53
		ue.S1BindingGeneration = 4
		ue.S1BindingState = uecontext.S1BindingActive
		ue.SetEMMState(emm.StateServiceRequestInitiated)
		ue.SetECMState(emm.ECMConnected)
		ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
		ue.ENBU_TEID = 0x53000005
		ue.ENBU_IP = net.ParseIP("192.0.2.53").To4()
		mmeID := ue.MMEUES1APID
		ue.Unlock()

		admitted := make(chan struct{})
		resume := make(chan struct{})
		srv.afterInitialContextSetupAdmitted = func(got *uecontext.Context, _ uint64) {
			if got == ue {
				close(admitted)
				<-resume
			}
		}
		errorDone := make(chan struct{})
		go func() {
			srv.handleErrorIndication(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(53)},
				{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUserInactivity)},
			})
			close(errorDone)
		}()
		select {
		case <-admitted:
		case <-time.After(time.Second):
			t.Fatal("Error Indication rollback was not admitted")
		}

		resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 53,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		resetDone := make(chan struct{})
		go func() {
			srv.handleReset(remote, &pdu.PDU{}, []pdu.ProtocolIE{
				{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
				{ID: pdu.IEResetType, Value: resetValue},
			})
			close(resetDone)
		}()
		waitForResetGate(t, ue)
		close(resume)
		select {
		case <-errorDone:
		case <-time.After(time.Second):
			t.Fatal("Error Indication rollback did not converge behind Reset")
		}
		_ = readCapturedPDU(t, ch)
		<-resetDone
		if owner, ok := srv.ueManager.GetByMMEID(mmeID); !ok || owner != ue {
			t.Fatal("stale Error Indication rollback removed the Reset-preserved owner")
		}
		ue.Lock()
		clean := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" && !ue.S1ResetPending &&
			ue.S1AssociationOperations == 0 && ue.ENBU_TEID == 0 && len(ue.ENBU_IP) == 0 &&
			ue.AttachStep == uecontext.AttachStepNone
		ue.Unlock()
		if !clean {
			t.Fatal("Error Indication rollback/Reset did not converge exactly once to clean ECM-IDLE")
		}
	})
}

func TestReleaseCompleteOperationLifetimeOrdersExternalRemoveIncludingZeroENBID(t *testing.T) {
	for _, tc := range []struct {
		name     string
		emmState emm.EMMState
		enbID    uint32
	}{
		{name: "registered-present-zero", emmState: emm.StateRegistered, enbID: 0},
		{name: "deregistered-self-remove", emmState: emm.StateDeregisteredInitiated, enbID: 61},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.155:36412"
			ue := allocateTestUE(srv, remote, 0x12345678, false)
			ue.Lock()
			ue.ENBS1APID = tc.enbID
			ue.S1BindingGeneration = 6
			ue.S1BindingState = uecontext.S1BindingActive
			ue.SetEMMState(tc.emmState)
			ue.SetECMState(emm.ECMConnected)
			mmeID := ue.MMEUES1APID
			ue.Unlock()

			admitted := make(chan struct{})
			resume := make(chan struct{})
			srv.afterReleaseCompleteAdmitted = func(got *uecontext.Context, lease *uecontext.LifetimeLease) {
				if got != ue {
					return
				}
				if !lease.Valid() {
					t.Error("Release Complete operation lifetime invalid at admission")
				}
				close(admitted)
				<-resume
			}
			handlerDone := make(chan struct{})
			go func() {
				srv.handleUEContextReleaseComplete(remote, &pdu.PDU{}, []pdu.ProtocolIE{
					{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
					{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(tc.enbID)},
				})
				close(handlerDone)
			}()
			select {
			case <-admitted:
			case <-time.After(time.Second):
				t.Fatal("Release Complete was not admitted")
			}

			removeDone := make(chan bool, 1)
			go func() { removeDone <- srv.ueManager.Remove(ue) }()
			deadline := time.Now().Add(time.Second)
			for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
				runtime.Gosched()
			}
			if !srv.ueManager.RemovalPending(ue) {
				t.Fatal("external Remove did not wait on Release Complete lifetime")
			}
			if owner, ok := srv.ueManager.GetByMMEID(mmeID); !ok || owner != ue {
				t.Fatal("Manager owner disappeared while Release Complete was admitted")
			}
			select {
			case result := <-removeDone:
				t.Fatalf("external Remove completed across admitted Release Complete: %v", result)
			default:
			}

			close(resume)
			select {
			case <-handlerDone:
			case <-time.After(time.Second):
				t.Fatal("Release Complete did not finish")
			}
			select {
			case removed := <-removeDone:
				if !removed {
					t.Fatal("external Remove lost terminal ownership")
				}
			case <-time.After(time.Second):
				t.Fatal("external Remove remained blocked after Release Complete")
			}
			if _, ok := srv.ueManager.GetByMMEID(mmeID); ok {
				t.Fatal("UE remained indexed after ordered terminal outcome")
			}
			ue.Lock()
			if ue.S1AssociationOperations != 0 {
				ops := ue.S1AssociationOperations
				ue.Unlock()
				t.Fatalf("Release Complete leaked association operation count %d", ops)
			}
			if tc.enbID == 0 && ue.ENBGlobalID != "" {
				bound := ue.ENBGlobalID
				ue.Unlock()
				t.Fatalf("present-zero Release Complete failed to clear binding %q", bound)
			}
			ue.Unlock()
		})
	}
}

func TestSameRemoteReconnectCannotPublishAcrossAdmittedOldCallback(t *testing.T) {
	srv := newTAUTestServer()
	srv.associationHandoffTimeoutOverride = 10 * time.Millisecond
	const remote = "192.0.2.106:36412"
	ch1 := make(chan []byte, 1)
	ch2 := make(chan []byte, 1)
	w1 := &epochTestWriter{}
	w2 := &epochTestWriter{}
	srv.installAssociationTransport(remote, 1, ch1, w1)
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: 1, SetupComplete: true})

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = 1
	ue.ENBS1APID = 0 // explicit zero is a valid eNB UE S1AP ID
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	validated := make(chan struct{})
	resume := make(chan struct{})
	srv.postAssociationMessageValidation = func(gotRemote string, epoch uint64) {
		if gotRemote == remote && epoch == 1 {
			close(validated)
			<-resume
		}
	}
	releaseComplete := pdu.BuildSuccessfulOutcome(pdu.ProcUEContextRelease, aper.CriticalityReject, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(0)},
	})
	done := make(chan struct{})
	go func() {
		srv.handleAssociationMessage(remote, 1, releaseComplete)
		close(done)
	}()
	<-validated
	if srv.installAssociationTransport(remote, 2, ch2, w2) {
		t.Fatal("same-remote reconnect published while old callback lease was active")
	}
	if got := srv.currentAssociationEpoch(remote); got != 1 {
		t.Fatalf("rejected reconnect changed current epoch to %d", got)
	}
	if w2.closed.Load() == 0 {
		t.Fatal("rejected reconnect did not close the new association")
	}
	close(resume)
	select {
	case <-done:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("old association callback did not return")
	}
	ch3 := make(chan []byte, 1)
	w3 := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, 3, ch3, w3) {
		t.Fatal("reconnect was not accepted after old callback drained")
	}
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: 3, SetupComplete: true})
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = 3
	ue.ENBS1APID = 22
	ue.S1BindingGeneration++
	ue.Unlock()
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMConnected || ue.S1AssociationEpoch != 3 || ue.ENBS1APID != 22 {
		t.Fatalf("old epoch callback mutated new binding: ecm=%s epoch=%d enb=%d",
			ue.ECMState, ue.S1AssociationEpoch, ue.ENBS1APID)
	}
}

func TestDelayedOldS1SetupCannotOverwriteNewEpoch(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.107:36412"
	ch1 := make(chan []byte, 2)
	ch2 := make(chan []byte, 2)
	w1 := &epochTestWriter{}
	w2 := &epochTestWriter{}
	srv.installAssociationTransport(remote, 1, ch1, w1)

	oldAtCommit := make(chan struct{})
	resumeOld := make(chan struct{})
	srv.preS1SetupCommit = func(gotRemote string, epoch uint64) {
		if gotRemote == remote && epoch == 1 {
			close(oldAtCommit)
			<-resumeOld
		}
	}
	oldDone := make(chan struct{})
	go func() {
		srv.handleMessageOnAssociation(remote, 1, buildS1SetupRequestForTest(t, "001", "01", 1, 1))
		close(oldDone)
	}()
	<-oldAtCommit
	srv.installAssociationTransport(remote, 2, ch2, w2)
	srv.handleMessageOnAssociation(remote, 2, buildS1SetupRequestForTest(t, "001", "01", 2, 1))
	close(resumeOld)
	select {
	case <-oldDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("delayed old S1 Setup did not return")
	}
	value, ok := srv.enbs.Load(remote)
	if !ok {
		t.Fatal("new S1 Setup was not retained")
	}
	enb := value.(*ENBContext)
	if enb.AssociationEpoch != 2 || enb.GlobalENBID.ENB.Value != 2 {
		t.Fatalf("delayed old S1 Setup overwrote new owner: epoch=%d enb=%d",
			enb.AssociationEpoch, enb.GlobalENBID.ENB.Value)
	}
}

func TestDelayedOldS1SetupCannotOverwriteNewTrackerSideEffects(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.108:36412"
	ch1 := make(chan []byte, 2)
	ch2 := make(chan []byte, 2)
	w1 := &epochTestWriter{}
	w2 := &epochTestWriter{}
	srv.installAssociationTransport(remote, 1, ch1, w1)

	oldStored := make(chan struct{})
	resumeOld := make(chan struct{})
	srv.postS1SetupENBStore = func(gotRemote string, epoch uint64) {
		if gotRemote == remote && epoch == 1 {
			close(oldStored)
			<-resumeOld
		}
	}
	oldDone := make(chan struct{})
	go func() {
		defer close(oldDone)
		srv.handleMessageOnAssociation(remote, 1, buildS1SetupRequestForTest(t, "001", "01", 11, 1))
	}()
	<-oldStored

	srv.installAssociationTransport(remote, 2, ch2, w2)
	srv.handleMessageOnAssociation(remote, 2, buildS1SetupRequestForTest(t, "001", "01", 22, 1))
	close(resumeOld)
	select {
	case <-oldDone:
	case <-time.After(time.Second):
		t.Fatal("delayed old S1 Setup side-effect callback did not return")
	}

	peer, ok := srv.enbTracker.Get(remote)
	if !ok {
		t.Fatal("new association tracker entry missing")
	}
	if got, want := peer.GlobalENBID, "00101-0-22"; got != want {
		t.Fatalf("old S1 Setup overwrote tracker metadata: got %q, want %q", got, want)
	}
}

func TestLateReleaseRequestCannotInheritClearedENBIDZero(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.109:36412"
		epoch  = uint64(7)
		oldENB = uint32(11)
	)
	out := make(chan []byte, 2)
	writer := &epochTestWriter{}
	if !srv.installAssociationTransport(remote, epoch, out, writer) {
		t.Fatal("failed to install test association")
	}
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: epoch, SetupComplete: true})
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.ENBS1APID = 0
	ue.S1BindingGeneration = 60
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(oldENB)},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 0)},
	}
	trigger := &pdu.PDU{
		Type: pdu.PDUTypeInitiatingMessage, ProcedureCode: pdu.ProcUEContextReleaseRequest,
		Criticality: aper.CriticalityIgnore, Value: pdu.EncodeProcedureIEContainer(ieList), AssociationEpoch: epoch,
	}
	srv.handleUEContextReleaseRequest(remote, trigger, ieList)

	select {
	case raw := <-out:
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if msg.ProcedureCode != pdu.ProcErrorIndication {
			t.Fatalf("late ReleaseRequest emitted procedure %d, want ErrorIndication", msg.ProcedureCode)
		}
		gotIEs, err := pdu.DecodeProcedureIEContainer(msg.Value)
		if err != nil {
			t.Fatal(err)
		}
		gotMME, gotENB := extractUEIDsFromIEList(gotIEs)
		if gotMME != mmeID || gotENB != oldENB {
			t.Fatalf("ErrorIndication IDs got {%d,%d}, want exact wire {%d,%d}", gotMME, gotENB, mmeID, oldENB)
		}
		for _, ie := range gotIEs {
			if ie.ID != pdu.IECause {
				continue
			}
			group, cause, decodeErr := ies.DecodeCause(ie.Value)
			if decodeErr != nil || group != ies.CauseGroupRadioNetwork || cause != ies.CauseRadioNetworkUnknownPairUES1APID {
				t.Fatalf("ErrorIndication cause got group=%v cause=%d err=%v", group, cause, decodeErr)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("late ReleaseRequest produced no response")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("late ReleaseRequest mutated idle owner: ecm=%s remote=%q enb=%d generation=%d",
			ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestResetReleasesBindingBeforeAcknowledgeAndWriteFailureCannotResurrect(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.111:36412"
		epoch  = uint64(9)
		enbID  = uint32(42)
	)
	writer := &blockingResetAckFailureWriter{started: make(chan struct{}), release: make(chan struct{})}
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 1), writer) {
		t.Fatal("failed to install test association")
	}
	srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: epoch, SetupComplete: true})
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = epoch
	ue.ENBS1APID = enbID
	ue.S1BindingGeneration = 12
	ue.Unlock()

	resetValue, err := encodeResetType(resetType{Kind: resetTypeS1Interface})
	if err != nil {
		t.Fatal(err)
	}
	trigger := &pdu.PDU{
		Type: pdu.PDUTypeInitiatingMessage, ProcedureCode: pdu.ProcReset,
		Criticality: aper.CriticalityReject, AssociationEpoch: epoch,
	}
	done := make(chan struct{})
	go func() {
		srv.handleReset(remote, trigger, []pdu.ProtocolIE{
			{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
			{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: resetValue},
		})
		close(done)
	}()
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("Reset Acknowledge write did not start")
	}
	ue.Lock()
	releasedBeforeAck := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" &&
		ue.S1AssociationEpoch == 0 && ue.ENBS1APID == 0 && ue.S1BindingGeneration == 13
	ue.Unlock()
	if !releasedBeforeAck {
		t.Fatal("Reset did not release exact S1 resources before Acknowledge write")
	}

	close(writer.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("failed Reset Acknowledge path did not converge")
	}
	if writer.closed.Load() == 0 {
		t.Fatal("Reset Acknowledge failure did not terminalise exact association")
	}
	ue.Lock()
	idleAfterFailure := ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" &&
		ue.S1AssociationEpoch == 0 && ue.ENBS1APID == 0
	ue.Unlock()
	if !idleAfterFailure {
		t.Fatal("association-terminal Reset failure did not retire exact access binding")
	}
}

func TestDeferredResetFromOldEpochCannotClearReboundSameRemotePresentZeroTuple(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote   = "192.0.2.157:36412"
		oldEpoch = uint64(31)
		newEpoch = uint64(32)
	)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = oldEpoch
	ue.ENBS1APID = 0 // present, valid eNB UE S1AP ID zero
	ue.S1BindingGeneration = 70
	ue.S1BindingState = uecontext.S1BindingActive
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	_, releaseOperation, ok := srv.beginUEAssociatedOperation(remote, &pdu.PDU{AssociationEpoch: oldEpoch}, mmeID, 0)
	if !ok {
		t.Fatal("old-epoch callback was not admitted")
	}
	matched, deferred, done := srv.queueCurrentS1Reset(ue, remote, oldEpoch, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 0,
	}, "old-epoch-reset")
	if !matched || !deferred || done == nil {
		t.Fatalf("old reset queue matched=%v deferred=%v done_nil=%v", matched, deferred, done == nil)
	}

	// Model a newer, independently validated association owner winning before
	// the already-admitted old callback releases. The old Reset completion may
	// close its waiter, but must not treat same remote/numeric IDs as the same
	// association generation.
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	ue.S1AssociationEpoch = newEpoch
	ue.S1BindingGeneration = 71
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	releaseOperation()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stale Reset completion did not close")
	}
	ue.Lock()
	intact := ue.ENBGlobalID == remote && ue.S1AssociationEpoch == newEpoch &&
		ue.ENBS1APID == 0 && ue.S1BindingGeneration == 71 &&
		ue.S1BindingState == uecontext.S1BindingActive && ue.ECMState == emm.ECMConnected && !ue.S1ResetPending
	ue.Unlock()
	if !intact {
		t.Fatal("old-epoch Reset cleared or altered rebound present-zero tuple")
	}
}
