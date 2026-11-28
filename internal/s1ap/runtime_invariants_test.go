// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/peertracker"
	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

type runtimeInvariantWriter struct {
	snapshot s1sctp.WriterInvariantSnapshot
	hook     func()
}

func (w *runtimeInvariantWriter) WriteContext(context.Context, []byte) error { return nil }
func (w *runtimeInvariantWriter) Close() error                               { return nil }
func (w *runtimeInvariantWriter) InvariantSnapshot() s1sctp.WriterInvariantSnapshot {
	return w.snapshot
}
func (w *runtimeInvariantWriter) SetInvariantMutationHook(hook func()) { w.hook = hook }

func newRuntimeInvariantTestServer() *Server {
	manager := uecontext.NewManager()
	return NewServer(
		config.S1APConfig{},
		config.NFConfig{MCC: "001", MNC: "01", MMEGI: 1, MMEC: 1},
		config.SecurityConfig{}, config.S10Config{}, config.NASConfig{},
		config.EMMTimersConfig{}, config.PagingConfig{}, config.OperatorConfig{},
		noopStore{}, manager, peertracker.New(), NoopS6aClient{}, NoopS10Client{},
		NoopS11Client{}, nil, nil, zap.NewNop(),
	)
}

func TestS1RuntimeInvariantSnapshotReportsEveryOwnedLayerAndConverges(t *testing.T) {
	srv := newRuntimeInvariantTestServer()
	initial, ok := srv.RuntimeInvariantSnapshot()
	if !ok || initial.Generation == 0 {
		t.Fatalf("initial snapshot = %+v, %v", initial, ok)
	}

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.S1AssociationOperations = 3
	ue.S1DDNDispatchOperations = 2
	ue.S1InitialUEOwnerPending = true
	ue.S1TerminalRemovalPending = true
	ue.S1TerminalNetworkDetachPending = true
	ue.S1DisconnectPending = true
	ue.S1ReleasePending = true
	ue.S1ReleaseRABR = &uecontext.S1ReleaseRABRTransaction{}
	ue.S1ResetPending = true
	ue.TAUCompletePending = true
	ue.SGsTMSICompletionDispatch = true
	ue.GenericPagingActive = true
	ue.StartTimer(uecontext.TimerT3413, 0, func() {})
	ue.PendingBearerTransactions["create"] = &uecontext.DedicatedBearerTransaction{}
	ue.PendingERABProcedures["erab"] = &uecontext.PendingERABProcedure{}
	ue.DDNPaging = &uecontext.DDNPagingTransaction{
		Status: uecontext.DDNPagingPending, AckDispatchOperations: 2,
		RetryTimerActive: true, TimeoutTimerActive: true,
	}
	ue.Unlock()

	srv.s1ReplacementMu.Lock()
	srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
	srv.s1DisconnectRABRs = make(map[*uecontext.Context]*s1DisconnectRABRTransaction)
	srv.s1Replacements[ue] = &s1ReplacementTransaction{UE: ue}
	srv.s1DisconnectRABRs[ue] = &s1DisconnectRABRTransaction{UE: ue}
	srv.pendingCreateSessions.Store("csr", &pendingCreateSession{UE: ue})
	srv.pendingAccessMBRs.Store("mbr", &pendingAccessModifyBearer{UE: ue})
	srv.pendingProcedureMBRs.Store("procedure", &pendingProcedureModifyBearer{UE: ue})
	srv.pendingDeleteSessions.Store("dsr", &pendingDeleteSession{UE: ue})
	srv.pendingLinkedDefaultAdvances.Store(uint64(1), &pendingLinkedDefaultBearerAdvance{UE: ue})
	tx := &uecontext.DedicatedBearerTransaction{OwnerUE: ue}
	srv.pendingCreateBearerFinalResponses.Store(tx, &pendingCreateBearerFinalResponse{UE: ue, Transaction: tx})
	srv.pendingERABModificationInds.Store("erab-mod", &pendingERABModificationIndication{UE: ue})
	srv.s1ReplacementMu.Unlock()

	writer := &runtimeInvariantWriter{snapshot: s1sctp.WriterInvariantSnapshot{
		Generation: 2, PendingConfirmedWrites: 1, QueuedWrites: 2, ActiveKernelWrites: 1,
	}}
	if !srv.installAssociationTransport("192.0.2.10:36412", 1, make(chan<- []byte), writer) {
		t.Fatal("install invariant writer")
	}

	active, ok := srv.RuntimeInvariantSnapshot()
	if !ok {
		t.Fatal("active snapshot was unstable")
	}
	if active.Generation <= initial.Generation || active.ReplacementOperations != 1 ||
		active.GenericPagingCycles != 1 || active.DDNPagingCycles != 1 ||
		active.DDNWakeIntents != 1 || active.DDNDispatches != 2 ||
		active.UEAssociationOperations != 3 || active.UEDDNDispatchOperations != 2 ||
		active.InitialUEOwnerPending != 1 || active.TerminalRemovalPending != 1 ||
		active.TerminalNetworkDetachPending != 1 || active.AssociationLossBarriers != 1 ||
		active.AssociationLossRABROperations != 1 || active.S1ReleaseOperations != 1 ||
		active.S1ReleaseRABROperations != 1 || active.PendingConfirmedWrites != 1 ||
		active.AssociationQueuedWrites != 2 || active.ActiveKernelWrites != 1 ||
		active.CreateBearerOwners != 1 || active.ERABProcedureOwners != 2 ||
		active.CreateBearerFinalOwners != 1 || active.CSROwners != 1 ||
		active.AccessMBROwners != 1 || active.ProcedureMBROwners != 1 ||
		active.DSROwners != 1 || active.LinkedDefaultOwners != 1 ||
		active.ResetGates != 1 || active.PendingTAUCompletionOwners != 1 ||
		active.ActiveSGsTMSICompletionDispatches != 1 || active.ActiveOperationTimers < 4 {
		t.Fatalf("active ownership omitted from snapshot: %+v", active)
	}

	// A second unchanged sample must be byte-for-byte stable, including its
	// monotonic observation generation.
	again, ok := srv.RuntimeInvariantSnapshot()
	if !ok || again != active {
		t.Fatalf("stable snapshot = %+v, %v; want %+v", again, ok, active)
	}
}

func TestS1RuntimeInvariantSnapshotContextMutationAdvancesGeneration(t *testing.T) {
	srv := newRuntimeInvariantTestServer()
	ue := srv.ueManager.Allocate()
	before, ok := srv.RuntimeInvariantSnapshot()
	if !ok {
		t.Fatal("initial snapshot unstable")
	}
	ue.Lock()
	ue.S1AssociationOperations++
	ue.Unlock()
	after, ok := srv.RuntimeInvariantSnapshot()
	if !ok || after.Generation <= before.Generation || after.UEAssociationOperations != 1 {
		t.Fatalf("context mutation snapshot = %+v, %v; before=%+v", after, ok, before)
	}
}
