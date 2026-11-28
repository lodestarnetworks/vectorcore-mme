// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"sync"

	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/uecontext"
)

const s1RuntimeSnapshotAttempts = 8

// S1RuntimeInvariantSnapshot is the complete identifiers-free ownership view
// consumed by the production OAM adapter. Generation is process-monotonic and
// changes whenever any observed source generation or count changes.
type S1RuntimeInvariantSnapshot struct {
	Generation                        uint64
	ReplacementOperations             int
	GenericPagingCycles               int
	DDNPagingCycles                   int
	DDNWakeIntents                    int
	DDNDispatches                     int
	DDNFailureDispatches              int
	UEAssociationOperations           int
	UEDDNDispatchOperations           int
	InitialUEOwnerPending             int
	TerminalRemovalPending            int
	TerminalNetworkDetachPending      int
	AssociationLossBarriers           int
	AssociationLossRABROperations     int
	S1ReleaseOperations               int
	S1ReleaseRABROperations           int
	PendingConfirmedWrites            int
	AssociationQueuedWrites           int
	ActiveKernelWrites                int
	ClosingAssociationEpochs          int
	CreateBearerOwners                int
	ERABProcedureOwners               int
	CreateBearerFinalOwners           int
	CSROwners                         int
	AccessMBROwners                   int
	ProcedureMBROwners                int
	DSROwners                         int
	LinkedDefaultOwners               int
	ObsoleteS1Releases                int
	ActiveObsoleteReleaseTimers       int
	ActiveObsoleteReleaseDispatches   int
	ResetGates                        int
	AssociationResetAdmissions        int
	PartialResetReservations          int
	TemporaryReleaseReservations      int
	ActiveOperationTimers             int
	PendingTAUCompletionOwners        int
	ActiveSGsTMSICompletionDispatches int
	TemporaryReleaseTombstones        int
	DuplicatePartialResetOwnerEvents  uint64
}

type s1RuntimeSourceStamp struct {
	manager   uint64
	tuple     uint64
	session   uint64
	transport uint64
}

type s1RuntimeObservation struct {
	snapshot S1RuntimeInvariantSnapshot
	sources  s1RuntimeSourceStamp
}

// RuntimeInvariantSnapshot obtains two equal bounded samples. No subsystem
// lock is held while entering another subsystem, and no network I/O is
// performed. A moving owner returns false rather than fabricating a partial or
// zero snapshot.
func (s *Server) RuntimeInvariantSnapshot() (S1RuntimeInvariantSnapshot, bool) {
	if s == nil || s.ueManager == nil {
		return S1RuntimeInvariantSnapshot{}, false
	}
	for range s1RuntimeSnapshotAttempts {
		first, ok := s.sampleRuntimeInvariants()
		if !ok {
			continue
		}
		second, ok := s.sampleRuntimeInvariants()
		if !ok || first != second {
			continue
		}

		s.s1RuntimeObservationMu.Lock()
		if !s.s1RuntimeLastObservationSet || first != s.s1RuntimeLastObservation {
			s.s1RuntimeObservationGeneration++
			if s.s1RuntimeObservationGeneration == 0 {
				s.s1RuntimeObservationGeneration++
			}
			s.s1RuntimeLastObservation = first
			s.s1RuntimeLastObservationSet = true
		}
		first.snapshot.Generation = s.s1RuntimeObservationGeneration
		s.s1RuntimeObservationMu.Unlock()
		return first.snapshot, true
	}
	return S1RuntimeInvariantSnapshot{}, false
}

func (s *Server) sampleRuntimeInvariants() (s1RuntimeObservation, bool) {
	managerGeneration := s.ueManager.InvariantGeneration()
	if managerGeneration == 0 {
		return s1RuntimeObservation{}, false
	}
	tuple := s.S1TupleInvariantSnapshot()
	session := s.S11SessionInvariantSnapshot()
	transportGeneration := s.s1TransportInvariantGeneration.Load()
	if tuple.Generation == 0 || session.Generation == 0 || transportGeneration == 0 {
		return s1RuntimeObservation{}, false
	}

	var snapshot S1RuntimeInvariantSnapshot
	for _, ue := range s.ueManager.List() {
		addUERuntimeInvariantSnapshot(&snapshot, ue.S1RuntimeInvariantSnapshot())
	}
	if s.ueManager.InvariantGeneration() != managerGeneration {
		return s1RuntimeObservation{}, false
	}

	// Regular replacement/RABR maps and normal high-level S11 owner
	// publication are serialized by this mutex. The outer equal-sample gate
	// also catches a defensive malformed sync.Map deletion.
	s.s1ReplacementMu.Lock()
	snapshot.ReplacementOperations = len(s.s1Replacements)
	snapshot.AssociationLossRABROperations = len(s.s1DisconnectRABRs)
	for _, replacement := range s.s1Replacements {
		if replacement != nil && replacement.Timer != nil {
			snapshot.ActiveOperationTimers++
		}
	}
	for _, disconnect := range s.s1DisconnectRABRs {
		if disconnect != nil && disconnect.Timer != nil {
			snapshot.ActiveOperationTimers++
		}
	}
	snapshot.CreateBearerFinalOwners = countInvariantSyncMap(&s.pendingCreateBearerFinalResponses)
	snapshot.CSROwners = countInvariantSyncMap(&s.pendingCreateSessions)
	snapshot.AccessMBROwners = countInvariantSyncMap(&s.pendingAccessMBRs)
	snapshot.ProcedureMBROwners = countInvariantSyncMap(&s.pendingProcedureMBRs)
	snapshot.DSROwners = countInvariantSyncMap(&s.pendingDeleteSessions)
	snapshot.LinkedDefaultOwners = countInvariantSyncMap(&s.pendingLinkedDefaultAdvances)
	snapshot.ERABProcedureOwners += countInvariantSyncMap(&s.pendingERABModificationInds)
	// Each linked-default owner owns one bounded settle timer until callback
	// claim/removal.
	snapshot.ActiveOperationTimers += snapshot.LinkedDefaultOwners
	s.s1ReplacementMu.Unlock()

	s.associationMu.Lock()
	s.sctpAssociations.Range(func(_, value any) bool {
		record, ok := value.(*s1AssociationTransport)
		if !ok || record == nil {
			return true
		}
		if record.closing.Load() || record.closed {
			snapshot.ClosingAssociationEpochs++
		}
		if writer, ok := record.Writer.(s1sctp.InvariantWriter); ok {
			writerSnapshot := writer.InvariantSnapshot()
			snapshot.PendingConfirmedWrites += writerSnapshot.PendingConfirmedWrites
			snapshot.AssociationQueuedWrites += writerSnapshot.QueuedWrites
			snapshot.ActiveKernelWrites += writerSnapshot.ActiveKernelWrites
		}
		return true
	})
	s.associationMu.Unlock()

	snapshot.DDNFailureDispatches = int(s.s1DDNFailureDispatches.Load())
	snapshot.AssociationResetAdmissions = tuple.AssociationResetAdmissions
	snapshot.PartialResetReservations = tuple.PartialResetReservations
	snapshot.TemporaryReleaseReservations = tuple.TemporaryReleaseReservations
	snapshot.TemporaryReleaseTombstones = tuple.TemporaryReleaseTombstones
	snapshot.ObsoleteS1Releases = tuple.ObsoleteReleaseOwners
	snapshot.ActiveObsoleteReleaseTimers = tuple.ActiveObsoleteReleaseTimers
	snapshot.ActiveObsoleteReleaseDispatches = tuple.ActiveObsoleteReleaseDispatches
	snapshot.ActiveOperationTimers += tuple.ActiveObsoleteReleaseTimers
	snapshot.DuplicatePartialResetOwnerEvents = tuple.DuplicatePartialResetOwnerEvents

	if s.ueManager.InvariantGeneration() != managerGeneration ||
		s.S1TupleInvariantSnapshot().Generation != tuple.Generation ||
		s.S11SessionInvariantSnapshot().Generation != session.Generation ||
		s.s1TransportInvariantGeneration.Load() != transportGeneration {
		return s1RuntimeObservation{}, false
	}
	return s1RuntimeObservation{
		snapshot: snapshot,
		sources: s1RuntimeSourceStamp{
			manager: managerGeneration, tuple: tuple.Generation,
			session: session.Generation, transport: transportGeneration,
		},
	}, true
}

func addUERuntimeInvariantSnapshot(dst *S1RuntimeInvariantSnapshot, src uecontext.S1RuntimeInvariantSnapshot) {
	dst.GenericPagingCycles += src.GenericPagingCycles
	dst.DDNPagingCycles += src.DDNPagingCycles
	dst.DDNWakeIntents += src.DDNWakeIntents
	dst.DDNDispatches += src.DDNDispatches
	dst.UEAssociationOperations += src.UEAssociationOperations
	dst.UEDDNDispatchOperations += src.UEDDNDispatchOperations
	dst.InitialUEOwnerPending += src.InitialUEOwnerPending
	dst.TerminalRemovalPending += src.TerminalRemovalPending
	dst.TerminalNetworkDetachPending += src.TerminalNetworkDetachPending
	dst.AssociationLossBarriers += src.AssociationLossBarriers
	dst.S1ReleaseOperations += src.S1ReleaseOperations
	dst.S1ReleaseRABROperations += src.S1ReleaseRABROperations
	dst.CreateBearerOwners += src.CreateBearerOwners
	dst.ERABProcedureOwners += src.ERABProcedureOwners
	dst.ResetGates += src.ResetGates
	dst.ActiveOperationTimers += src.ActiveOperationTimers
	dst.PendingTAUCompletionOwners += src.PendingTAUCompletionOwners
	dst.ActiveSGsTMSICompletionDispatches += src.ActiveSGsTMSICompletionDispatches
}

func countInvariantSyncMap(table *sync.Map) int {
	count := 0
	table.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}
