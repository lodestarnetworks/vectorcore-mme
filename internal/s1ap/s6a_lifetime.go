// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"sync"

	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	s6aProcedureAIR = "AIR"
	s6aProcedureULR = "ULR"
	s6aProcedureECR = "ECR"
)

type pendingS6aRequestKey struct {
	MMEID     uint32
	Procedure string
}

type pendingS6aRequestOwner struct {
	key               pendingS6aRequestKey
	ue                *uecontext.Context
	lifetime          *uecontext.LifetimeLease
	generation        uint64
	bindingGeneration uint64
	// wireDispatch is the short, bounded request-write phase. Its Manager
	// lifetime has been promoted to a non-cancellable operation, so terminal
	// removal waits and Reset records cancelAfterWire instead of deleting the
	// owner beneath a Diameter syscall. wireAdmitted means the request reached
	// the peer and now owns the bounded response timer/callback lifecycle.
	wireDispatch    bool
	resultDispatch  bool
	wireAdmitted    bool
	cancelAfterWire bool
}

// BeginS6aRequestOwner is called by the runtime Diameter client immediately
// before publishing an AIR, ULR, or ECR transaction. It atomically reserves a
// non-replacement S1 operation and a cancellable Manager lifetime, so Reset,
// BBM, disconnect, and terminal removal cannot cross an outstanding request.
// The exact answer promotes this same lease in beginS6aResultOperation; there
// is no pending-map-delete/new-lease gap.
func (s *Server) BeginS6aRequestOwner(mmeUEID uint32, procedure string) (uint64, error) {
	if !validS6aProcedure(procedure) {
		return 0, fmt.Errorf("s1ap: unsupported S6a request procedure %q", procedure)
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return 0, fmt.Errorf("s1ap: %s UE %d not found", procedure, mmeUEID)
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return 0, fmt.Errorf("s1ap: %s UE %d is terminal", procedure, mmeUEID)
	}

	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: procedure}
	s.s1ReplacementMu.Lock()
	if s.pendingS6aRequests == nil {
		s.pendingS6aRequests = make(map[pendingS6aRequestKey]*pendingS6aRequestOwner)
	}
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1DDNDispatchOperations == 0 && !s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch) &&
		s.pendingS6aRequests[key] == nil && s6aRequestPhaseMatchesLocked(ue, procedure)
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return 0, fmt.Errorf("s1ap: %s UE %d has no stable request owner", procedure, mmeUEID)
	}
	generation := s6aRequestGenerationLocked(ue, procedure)
	if generation == nil || *generation == ^uint64(0) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return 0, fmt.Errorf("s1ap: %s UE %d request generation exhausted", procedure, mmeUEID)
	}
	*generation++
	requestGeneration := *generation
	requestOwner := &pendingS6aRequestOwner{
		key:               key,
		ue:                ue,
		lifetime:          lifetime,
		generation:        requestGeneration,
		bindingGeneration: ue.S1BindingGeneration,
	}
	ue.S1AssociationOperations++
	s.pendingS6aRequests[key] = requestOwner
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	// Manager.Remove closes Done for this cancellable request before waiting.
	// The watcher consumes the exact owner, asks Diameter to remove its bounded
	// pending transaction, and releases the S1 operation so removal converges.
	go func() {
		<-lifetime.Done()
		if s.cancelPendingS6aRequestOwner(mmeUEID, procedure, requestGeneration) {
			if canceler, ok := s.s6a.(interface {
				CancelAsyncRequestOwner(uint32, string, uint64)
			}); ok {
				canceler.CancelAsyncRequestOwner(mmeUEID, procedure, requestGeneration)
			}
		}
	}()
	return requestGeneration, nil
}

// CancelS6aRequestOwner settles an exact request which failed before it could
// be transmitted (or was explicitly cancelled by the Diameter layer).
func (s *Server) CancelS6aRequestOwner(mmeUEID uint32, procedure string, generation uint64) {
	s.cancelPendingS6aRequestOwner(mmeUEID, procedure, generation)
}

// S6aRequestOwnerValid closes the small publication seam between reserving
// the S1AP owner and inserting the Diameter pending entry. If terminal removal
// cancelled the owner before Diameter could publish, the client deletes its
// just-inserted entry and emits no request.
func (s *Server) S6aRequestOwnerValid(mmeUEID uint32, procedure string, generation uint64) bool {
	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: procedure}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	owner := s.pendingS6aRequests[key]
	if owner == nil || owner.generation != generation || owner.ue == nil || !owner.lifetime.Valid() {
		return false
	}
	owner.ue.Lock()
	defer owner.ue.Unlock()
	registryOwner, ok := s.ueManager.GetByMMEID(mmeUEID)
	return ok && registryOwner == owner.ue && !owner.ue.S1ResetPending &&
		!owner.ue.S1TerminalRemovalPending && !owner.ue.S1DisconnectPending &&
		s6aRequestGenerationMatchesLocked(owner.ue, procedure, generation)
}

// BeginS6aRequestWire atomically transfers the cancellable request owner into
// one bounded, non-cancellable Diameter write operation. The returned finish
// function must be called exactly once with whether the wire write succeeded;
// it returns true only when the exact request may remain pending for an answer.
//
// Terminal removal/Reset either wins before this admission (no wire write), or
// waits/defers behind it. No Manager, replacement, or UE lock is held over I/O.
func (s *Server) BeginS6aRequestWire(mmeUEID uint32, procedure string, generation uint64) (func(bool) bool, bool) {
	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: procedure}
	s.s1ReplacementMu.Lock()
	owner := s.pendingS6aRequests[key]
	if owner == nil || owner.generation != generation || owner.ue == nil || owner.wireDispatch || owner.resultDispatch || owner.wireAdmitted {
		s.s1ReplacementMu.Unlock()
		return nil, false
	}
	ue := owner.ue
	ue.Lock()
	registryOwner, registryOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := registryOK && registryOwner == ue && owner.lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1BindingGeneration == owner.bindingGeneration &&
		!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch) &&
		s6aRequestGenerationMatchesLocked(ue, procedure, generation)
	if valid {
		// Claim the exact high-level owner while it remains visible. Reset can
		// now mark cancelAfterWire, but it cannot delete or replace this owner.
		// Manager promotion deliberately happens only after every S1/UE lock is
		// released, preserving the Manager -> replacement -> UE lock order.
		owner.wireDispatch = true
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		return nil, false
	}

	promoted := s.ueManager.PromoteLifetimeToOperation(owner.lifetime)
	finishOwner := false
	s.s1ReplacementMu.Lock()
	current := s.pendingS6aRequests[key]
	if current == owner && owner.wireDispatch {
		ue.Lock()
		registryOwner, registryOK = s.ueManager.GetByMMEID(mmeUEID)
		valid = promoted && registryOK && registryOwner == ue && owner.lifetime.Valid() &&
			s.s1Replacements[ue] == nil && !owner.cancelAfterWire &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
			!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
			ue.S1BindingGeneration == owner.bindingGeneration &&
			!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch) &&
			s6aRequestGenerationMatchesLocked(ue, procedure, generation)
		if !valid {
			delete(s.pendingS6aRequests, key)
			owner.wireDispatch = false
			finishOwner = true
		}
		ue.Unlock()
	} else {
		valid = false
	}
	s.s1ReplacementMu.Unlock()
	if finishOwner {
		s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
	}
	if !valid {
		return nil, false
	}

	var once sync.Once
	kept := false
	finish := func(written bool) bool {
		once.Do(func() {
			removeOwner := false
			s.s1ReplacementMu.Lock()
			current := s.pendingS6aRequests[key]
			if current == owner && owner.wireDispatch {
				ue.Lock()
				owner.wireDispatch = false
				terminal := owner.cancelAfterWire || ue.S1ResetPending || ue.S1TerminalRemovalPending ||
					ue.S1DisconnectPending || !owner.lifetime.Valid()
				if written && !terminal {
					owner.wireAdmitted = true
					kept = true
				} else {
					delete(s.pendingS6aRequests, key)
					removeOwner = true
				}
				ue.Unlock()
			}
			s.s1ReplacementMu.Unlock()
			if removeOwner {
				s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
			}
		})
		return kept
	}
	return finish, true
}

func (s *Server) cancelPendingS6aRequestOwner(mmeUEID uint32, procedure string, generation uint64) bool {
	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: procedure}
	s.s1ReplacementMu.Lock()
	owner := s.pendingS6aRequests[key]
	if owner == nil || owner.generation != generation {
		s.s1ReplacementMu.Unlock()
		return false
	}
	delete(s.pendingS6aRequests, key)
	s.s1ReplacementMu.Unlock()
	s.finishUEAssociationOperationWithLifetime(owner.ue, owner.lifetime)
	return true
}

// beginS6aResultOperation atomically transfers the request's cancellable
// lifetime/S1 operation into a non-cancellable bounded result callback. A
// terminal Remove either invalidates the request before promotion, or waits
// for the callback release; deleting a Diameter pending entry never creates an
// unowned mutation window.
func (s *Server) beginS6aResultOperation(mmeUEID uint32, procedure string, requestGeneration uint64, name string, stateOK func(*uecontext.Context) bool) (*uecontext.Context, uint64, func(), bool) {
	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: procedure}
	s.s1ReplacementMu.Lock()
	owner := s.pendingS6aRequests[key]
	if owner == nil {
		s.s1ReplacementMu.Unlock()
		// Generation-zero direct callbacks are retained only for legacy package
		// tests which do not originate a real Diameter request.
		if requestGeneration == 0 {
			return s.beginAsyncUEOperation(mmeUEID, name, stateOK)
		}
		return nil, 0, nil, false
	}
	if requestGeneration != 0 && owner.generation != requestGeneration {
		s.s1ReplacementMu.Unlock()
		return nil, 0, nil, false
	}
	if owner.wireDispatch || owner.resultDispatch {
		s.s1ReplacementMu.Unlock()
		return nil, 0, nil, false
	}
	ue := owner.ue
	ue.Lock()
	registryOwner, registryOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := registryOK && registryOwner == ue && owner.lifetime.Valid() && s.s1Replacements[ue] == nil &&
		owner.wireAdmitted &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1BindingGeneration == owner.bindingGeneration &&
		!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch) &&
		s6aRequestGenerationMatchesLocked(ue, procedure, owner.generation)
	if valid {
		// Leave the exact request owner published while the cancellable Manager
		// lease is promoted outside every S1/UE lock. This is the response-side
		// owner-claim phase; Reset observes it and waits through the retained S1
		// operation rather than opening a pending-delete/callback gap.
		owner.resultDispatch = true
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		// This callback is the only claimant, but the request owner is no longer
		// executable (for example Reset won after the Diameter answer). Settle the
		// retained lease instead of leaving a permanently pending S1 operation.
		s.s1ReplacementMu.Lock()
		if s.pendingS6aRequests[key] == owner && !owner.wireDispatch && !owner.resultDispatch {
			delete(s.pendingS6aRequests, key)
			s.s1ReplacementMu.Unlock()
			s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
		} else {
			s.s1ReplacementMu.Unlock()
		}
		return nil, 0, nil, false
	}

	promoted := s.ueManager.PromoteLifetimeToOperation(owner.lifetime)
	finishOwner := false
	s.s1ReplacementMu.Lock()
	current := s.pendingS6aRequests[key]
	if current == owner && owner.resultDispatch {
		ue.Lock()
		registryOwner, registryOK = s.ueManager.GetByMMEID(mmeUEID)
		valid = promoted && registryOK && registryOwner == ue && owner.lifetime.Valid() &&
			s.s1Replacements[ue] == nil && !owner.cancelAfterWire &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
			!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
			ue.S1BindingGeneration == owner.bindingGeneration &&
			!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch) &&
			s6aRequestGenerationMatchesLocked(ue, procedure, owner.generation)
		if valid && stateOK != nil {
			valid = stateOK(ue)
		}
		delete(s.pendingS6aRequests, key)
		owner.resultDispatch = false
		finishOwner = !valid
		ue.Unlock()
	} else {
		valid = false
	}
	s.s1ReplacementMu.Unlock()
	if finishOwner {
		s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
	}
	if !valid {
		return nil, 0, nil, false
	}

	if s.afterAsyncUEOperationAdmitted != nil {
		s.afterAsyncUEOperationAdmitted(name, ue, owner.lifetime)
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	registryOwner, registryOK = s.ueManager.GetByMMEID(mmeUEID)
	stillCurrent := registryOK && registryOwner == ue && owner.lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1BindingGeneration == owner.bindingGeneration &&
		!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !stillCurrent {
		s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
		return nil, 0, nil, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.finishUEAssociationOperationWithLifetime(ue, owner.lifetime)
		})
	}
	return ue, owner.bindingGeneration, release, true
}

func validS6aProcedure(procedure string) bool {
	return procedure == s6aProcedureAIR || procedure == s6aProcedureULR || procedure == s6aProcedureECR
}

func s6aRequestGenerationLocked(ue *uecontext.Context, procedure string) *uint64 {
	switch procedure {
	case s6aProcedureAIR:
		return &ue.S6aAIRGeneration
	case s6aProcedureULR:
		return &ue.S6aULRGeneration
	case s6aProcedureECR:
		return &ue.S13RequestGeneration
	default:
		return nil
	}
}

func s6aRequestGenerationMatchesLocked(ue *uecontext.Context, procedure string, generation uint64) bool {
	current := s6aRequestGenerationLocked(ue, procedure)
	return current != nil && *current == generation
}

func s6aRequestPhaseMatchesLocked(ue *uecontext.Context, procedure string) bool {
	switch procedure {
	case s6aProcedureAIR:
		return ue.AttachStep == uecontext.AttachStepWaitingAIA
	case s6aProcedureULR:
		return ue.AttachStep == uecontext.AttachStepWaitingULA || ue.AttachStep == uecontext.AttachStepWaitingULAInterMMETAU
	case s6aProcedureECR:
		return ue.AttachStep == uecontext.AttachStepWaitingS13ECA
	default:
		return false
	}
}

func (s *Server) pendingS6aRequestCount() int {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	return len(s.pendingS6aRequests)
}

// abortPendingS6aRequestsLocked removes request ownership before Reset decides
// whether older operations remain. Caller holds s1ReplacementMu and ue.mu.
// Diameter map/timer cancellation and lifetime release happen after unlock.
func (s *Server) abortPendingS6aRequestsLocked(ue *uecontext.Context) []*pendingS6aRequestOwner {
	if ue == nil {
		return nil
	}
	owners := make([]*pendingS6aRequestOwner, 0, 3)
	for _, procedure := range []string{s6aProcedureAIR, s6aProcedureULR, s6aProcedureECR} {
		key := pendingS6aRequestKey{MMEID: ue.MMEUES1APID, Procedure: procedure}
		owner := s.pendingS6aRequests[key]
		if owner == nil || owner.ue != ue {
			continue
		}
		if owner.wireDispatch || owner.resultDispatch {
			// The request write already won admission. Reset publishes its gate
			// now, then the bounded writer settles and releases this operation;
			// no answer/timer owner survives the write.
			owner.cancelAfterWire = true
			continue
		}
		delete(s.pendingS6aRequests, key)
		if ue.S1AssociationOperations > 0 {
			ue.S1AssociationOperations--
		}
		owners = append(owners, owner)
	}
	signalTerminalQuiesceLocked(ue)
	return owners
}

func (s *Server) finishAbortedS6aRequests(owners []*pendingS6aRequestOwner) {
	for _, owner := range owners {
		if owner == nil {
			continue
		}
		if canceler, ok := s.s6a.(interface {
			CancelAsyncRequestOwner(uint32, string, uint64)
		}); ok {
			canceler.CancelAsyncRequestOwner(owner.key.MMEID, owner.key.Procedure, owner.generation)
		}
		owner.lifetime.Release()
	}
}
