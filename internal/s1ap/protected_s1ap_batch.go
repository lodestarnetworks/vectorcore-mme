// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"

	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/uecontext"
)

// protectedS1APBatchBuilder runs while the exact UE binding and the per-UE
// protected-NAS dispatch owner are held. It must be pure: it may inspect the
// already-locked UE and the freshly protected NAS PDUs, but it must not take
// locks, perform I/O, or publish procedure state.
type protectedS1APBatchBuilder func(*uecontext.Context, [][]byte) (remote string, associationEpoch uint64, wire []byte, err error)

// protectedS1APBatchAdmit publishes the exact procedure owner at the last
// current-association gate, immediately before FIFO submission. It runs under
// replacementMu -> UE and must not perform I/O.
type protectedS1APBatchAdmit func(*uecontext.Context, [][]byte) error

// protectedS1APBatchCommit runs after the exact SCTP association has accepted
// the wire PDU, under replacementMu -> UE while the per-UE dispatch owner is
// still held. It must perform only bounded, no-I/O state publication.
type protectedS1APBatchCommit func(*uecontext.Context, [][]byte) error

// sendProtectedS1APBatch is the single top-level owner for an S1AP message
// carrying one or more freshly protected NAS PDUs. It serialises the complete
// plain->COUNT->protection->S1 FIFO receipt sequence with every other protected
// downlink for this UE.
func (s *Server) sendProtectedS1APBatch(
	mmeUEID uint32,
	expected *uecontext.Context,
	operation string,
	plains [][]byte,
	build protectedS1APBatchBuilder,
	admit protectedS1APBatchAdmit,
	commit protectedS1APBatchCommit,
) error {
	if expected == nil {
		return fmt.Errorf("%s: nil UE", operation)
	}
	owner, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, operation, func(candidate *uecontext.Context) bool {
		return candidate == expected && hasActiveS1BindingLocked(candidate)
	})
	if !ok {
		return fmt.Errorf("%s: UE %d has no live S1 operation owner", operation, mmeUEID)
	}
	defer release()
	return s.sendProtectedS1APBatchWithinOperation(owner, bindingGeneration, operation, plains, build, admit, commit)
}

// sendProtectedS1APBatchWithinOperation is for callers that already hold an
// admitted UE operation. The caller must not hold S1ProcedureDispatchMu.
func (s *Server) sendProtectedS1APBatchWithinOperation(
	owner *uecontext.Context,
	bindingGeneration uint64,
	operation string,
	plains [][]byte,
	build protectedS1APBatchBuilder,
	admit protectedS1APBatchAdmit,
	commit protectedS1APBatchCommit,
) error {
	if owner == nil || len(plains) == 0 || build == nil {
		return fmt.Errorf("%s: invalid protected S1AP batch", operation)
	}
	for i, plain := range plains {
		if len(plain) == 0 {
			return fmt.Errorf("%s: empty plain NAS PDU at index %d", operation, i)
		}
	}

	owner.S1ProcedureDispatchMu.Lock()
	defer owner.S1ProcedureDispatchMu.Unlock()

	s.s1ReplacementMu.Lock()
	owner.Lock()
	mmeUEID := owner.MMEUES1APID
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	if !indexedOK || indexed != owner || owner.S1AssociationOperations == 0 ||
		owner.S1BindingGeneration != bindingGeneration || owner.S1ResetPending ||
		owner.S1TerminalRemovalPending || !hasActiveS1BindingLocked(owner) {
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("%s: UE %d binding changed before egress", operation, mmeUEID)
	}

	baseCount := uint32(owner.DLNASCount)
	protected := make([][]byte, len(plains))
	for i, plain := range plains {
		pdu, err := nas.EncodeIntegrityAndCiphered(
			plain,
			owner.IntAlg,
			owner.EncAlg,
			owner.KNASint,
			owner.KNASenc,
			baseCount+uint32(i),
		)
		if err != nil {
			owner.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("%s: protect NAS index %d: %w", operation, i, err)
		}
		protected[i] = pdu
	}

	remote, associationEpoch, wire, err := build(owner, protected)
	// Association epoch zero is a valid legacy/test-seam generation. Exactness
	// comes from matching the tuple returned by the builder to the UE below,
	// not from assuming generations are one-based.
	if err == nil && (remote == "" || len(wire) == 0) {
		err = fmt.Errorf("builder returned an incomplete exact-association PDU")
	}
	if err == nil && (owner.ENBGlobalID != remote || owner.S1AssociationEpoch != associationEpoch) {
		err = fmt.Errorf("builder returned a stale association tuple")
	}
	if err != nil {
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("%s: %w", operation, err)
	}

	expectedCount := baseCount + uint32(len(protected))
	owner.Unlock()
	s.s1ReplacementMu.Unlock()

	return s.sendToAssociationConfirmedWithAdmissionCallbacksAndCommit(remote, associationEpoch, wire, s1ReplacementSCTPWriteTimeout, func() error {
		s.s1ReplacementMu.Lock()
		owner.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(mmeUEID)
		valid := indexedOK && indexed == owner && owner.S1AssociationOperations > 0 &&
			owner.S1BindingGeneration == bindingGeneration && owner.ENBGlobalID == remote &&
			owner.S1AssociationEpoch == associationEpoch && uint32(owner.DLNASCount) == baseCount &&
			!owner.S1ResetPending && !owner.S1TerminalRemovalPending
		if !valid {
			owner.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("%s: UE %d changed before exact FIFO admission", operation, mmeUEID)
		}
		if admit != nil {
			if admitErr := admit(owner, protected); admitErr != nil {
				owner.Unlock()
				s.s1ReplacementMu.Unlock()
				return fmt.Errorf("%s: pre-FIFO owner admission: %w", operation, admitErr)
			}
		}
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	}, func() error {
		s.s1ReplacementMu.Lock()
		owner.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(mmeUEID)
		// Reset/removal can publish pending after the pre-FIFO check, but their
		// cleanup must join this admitted operation. The PDU is already queued,
		// so consume its counts and let that ordered cleanup cancel the owner.
		valid := indexedOK && indexed == owner && owner.S1AssociationOperations > 0 &&
			owner.S1BindingGeneration == bindingGeneration && owner.ENBGlobalID == remote &&
			owner.S1AssociationEpoch == associationEpoch && uint32(owner.DLNASCount) == baseCount
		if !valid {
			owner.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("%s: UE %d changed at exact FIFO admission", operation, mmeUEID)
		}
		// The complete protected batch has reached the exact-association FIFO.
		// Retire every COUNT now and never roll it back: any later syscall or
		// receipt failure can be delivery-ambiguous.
		for range protected {
			owner.DLNASCount.Increment()
		}
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	}, func() error {
		s.s1ReplacementMu.Lock()
		owner.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(mmeUEID)
		valid := indexedOK && indexed == owner && owner.S1AssociationOperations > 0 &&
			owner.S1BindingGeneration == bindingGeneration && owner.ENBGlobalID == remote &&
			owner.S1AssociationEpoch == associationEpoch && uint32(owner.DLNASCount) == expectedCount &&
			!owner.S1ResetPending && !owner.S1TerminalRemovalPending
		if valid && commit != nil {
			if commitErr := commit(owner, protected); commitErr != nil {
				owner.Unlock()
				s.s1ReplacementMu.Unlock()
				return fmt.Errorf("%s: post-receipt commit: %w", operation, commitErr)
			}
		}
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		if !valid {
			return fmt.Errorf("%s: UE %d changed after confirmed egress", operation, mmeUEID)
		}
		return nil
	})
}
