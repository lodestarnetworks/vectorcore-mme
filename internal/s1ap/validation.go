// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type procedureValidationIssue struct {
	Kind     string
	IEID     uint16
	Name     string
	Expected aper.Criticality
	Actual   aper.Criticality
}

func (s *Server) validateInboundProcedureIEs(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) bool {
	if p == nil {
		return true
	}
	issues := validateProcedureIEs(p.ProcedureCode, p.Type, ieList)
	if len(issues) == 0 {
		return true
	}
	mmeUEID, enbUEID := extractUEIDsFromIEList(ieList)
	fields := []zap.Field{
		zap.String("remote", remoteAddr),
		zap.Uint8("procedure_code", p.ProcedureCode),
		zap.String("triggering_message", p.Type.String()),
	}
	for _, issue := range issues {
		fields = append(fields,
			zap.String("validation_issue", issue.Kind),
			zap.Uint16("ie_id", issue.IEID),
			zap.String("ie_name", issue.Name))
		if issue.Kind == "unexpected-criticality" {
			fields = append(fields,
				zap.String("actual_criticality", issue.Actual.String()),
				zap.String("expected_criticality", issue.Expected.String()))
		}
	}
	s.log.Warn("s1ap: inbound procedure IE validation failed", fields...)
	if p.Type != pdu.PDUTypeInitiatingMessage {
		return false
	}
	fatalIssues := make([]procedureValidationIssue, 0, len(issues))
	notifyOnlyIssues := make([]procedureValidationIssue, 0, len(issues))
	for _, issue := range issues {
		if issue.Kind == "unknown-ie-notify" {
			notifyOnlyIssues = append(notifyOnlyIssues, issue)
			continue
		}
		fatalIssues = append(fatalIssues, issue)
	}
	if len(notifyOnlyIssues) > 0 {
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolAbstractSyntaxErrorIgnoreAndNotify, validationIssuesToDiagnostics(notifyOnlyIssues)...)
	}
	if len(fatalIssues) == 0 {
		return true
	}
	cause := ies.CauseProtocolSemanticError
	for _, issue := range fatalIssues {
		if issue.Kind == "duplicate-ie" || issue.Kind == "out-of-order-ie" {
			cause = ies.CauseProtocolFalselyConstructedMessage
			break
		}
	}
	s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupProtocol, cause, validationIssuesToDiagnostics(fatalIssues)...)
	return false
}

func validateProcedureIEs(procCode uint8, pduType pdu.PDUType, ieList []pdu.ProtocolIE) []procedureValidationIssue {
	expected := map[uint16]pdu.IEInfo{}
	for key, info := range pdu.Phase1ProcedureIEs {
		if key.ProcedureCode == procCode && key.PDUType == pduType {
			expected[key.IEID] = info
		}
	}
	if len(expected) == 0 {
		return nil
	}

	seen := make(map[uint16]struct{}, len(ieList))
	issues := make([]procedureValidationIssue, 0)
	ordering := procedureIEOrder(procCode, pduType)
	lastOrder := -1
	for _, ie := range ieList {
		info, ok := expected[ie.ID]
		if !ok {
			if ie.Criticality == aper.CriticalityReject {
				issues = append(issues, procedureValidationIssue{
					Kind:     "unknown-ie-reject",
					IEID:     ie.ID,
					Name:     fmt.Sprintf("unknown-%d", ie.ID),
					Expected: aper.CriticalityReject,
					Actual:   ie.Criticality,
				})
			} else if ie.Criticality == aper.CriticalityNotify {
				issues = append(issues, procedureValidationIssue{
					Kind:     "unknown-ie-notify",
					IEID:     ie.ID,
					Name:     fmt.Sprintf("unknown-%d", ie.ID),
					Expected: aper.CriticalityNotify,
					Actual:   ie.Criticality,
				})
			}
			continue
		}
		if _, ok := seen[ie.ID]; ok {
			issues = append(issues, procedureValidationIssue{
				Kind:     "duplicate-ie",
				IEID:     ie.ID,
				Name:     info.Name,
				Expected: info.Criticality,
				Actual:   ie.Criticality,
			})
			continue
		}
		seen[ie.ID] = struct{}{}
		if len(ordering) > 0 {
			orderIdx, ok := ordering[ie.ID]
			if ok {
				if orderIdx < lastOrder {
					issues = append(issues, procedureValidationIssue{
						Kind:     "out-of-order-ie",
						IEID:     ie.ID,
						Name:     info.Name,
						Expected: info.Criticality,
						Actual:   ie.Criticality,
					})
				} else {
					lastOrder = orderIdx
				}
			}
		}
		if ie.Criticality != info.Criticality {
			issues = append(issues, procedureValidationIssue{
				Kind:     "unexpected-criticality",
				IEID:     ie.ID,
				Name:     info.Name,
				Expected: info.Criticality,
				Actual:   ie.Criticality,
			})
		}
	}
	for ieID, info := range expected {
		if info.Presence != pdu.IEPresenceMandatory {
			continue
		}
		if _, ok := seen[ieID]; ok {
			continue
		}
		issues = append(issues, procedureValidationIssue{
			Kind:     "missing-mandatory-ie",
			IEID:     ieID,
			Name:     info.Name,
			Expected: info.Criticality,
		})
	}
	return issues
}

func validationIssuesToDiagnostics(issues []procedureValidationIssue) []criticalityDiagnosticItem {
	items := make([]criticalityDiagnosticItem, 0, len(issues))
	for _, issue := range issues {
		item := criticalityDiagnosticItem{
			Criticality: issue.Expected,
			IEID:        issue.IEID,
			TypeOfError: typeOfErrorNotUnderstood,
		}
		switch issue.Kind {
		case "missing-mandatory-ie":
			item.TypeOfError = typeOfErrorMissing
		default:
			item.TypeOfError = typeOfErrorNotUnderstood
		}
		items = append(items, item)
	}
	return items
}

func procedureIEOrder(procCode uint8, pduType pdu.PDUType) map[uint16]int {
	key := pdu.ProcedureIEKey{ProcedureCode: procCode, PDUType: pduType}
	if seq, ok := pdu.Phase1ProcedureIEOrder[key]; ok {
		ordering := make(map[uint16]int, len(seq))
		for idx, ieID := range seq {
			ordering[ieID] = idx
		}
		return ordering
	}
	return nil
}

func extractUEIDsFromIEList(ieList []pdu.ProtocolIE) (uint32, uint32) {
	var mmeUEID uint32
	var enbUEID uint32
	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			if id, err := ies.DecodeMMEUEApID(ie.Value); err == nil {
				mmeUEID = id
			}
		case pdu.IEENBS1APID:
			if id, err := ies.DecodeENBUEApID(ie.Value); err == nil {
				enbUEID = id
			}
		}
	}
	return mmeUEID, enbUEID
}

// beginUEAssociatedOperation atomically validates and leases an exact current
// S1 tuple against replacement reservation. The returned release function
// must be deferred for the whole handler. It holds no mutex while the handler
// performs NAS, S11, SCTP, timer, or repository work.
func (s *Server) beginUEAssociatedOperation(remoteAddr string, p *pdu.PDU, mmeUEID, enbUEID uint32) (*uecontext.Context, func(), bool) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	resolvedByENB := false
	if mmeUEID == 0 {
		if enbUEID != 0 {
			if ue, ok := s.findUEByS1APIDsOnAssociation(remoteAddr, associationEpoch, 0, enbUEID); ok {
				mmeUEID = ue.MMEUES1APID
				resolvedByENB = true
				return s.admitUEAssociatedOperation(remoteAddr, p, associationEpoch, mmeUEID, enbUEID, ue, resolvedByENB)
			}
		}
		s.sendErrorIndication(remoteAddr, p, 0, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError)
		return nil, nil, false
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		return nil, nil, false
	}
	return s.admitUEAssociatedOperation(remoteAddr, p, associationEpoch, mmeUEID, enbUEID, ue, resolvedByENB)
}

func (s *Server) admitUEAssociatedOperation(remoteAddr string, p *pdu.PDU, associationEpoch uint64, mmeUEID, enbUEID uint32, ue *uecontext.Context, resolvedByENB bool) (*uecontext.Context, func(), bool) {
	lifetime, lifetimeOK := s.ueManager.AcquireOperationLifetime(ue)
	if !lifetimeOK {
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		return nil, nil, false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending ||
		ue.S1InitialUEOwnerPending || ue.S1DDNDispatchOperations != 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		s.log.Debug("s1ap: UE-associated procedure ignored behind replacement barrier",
			zap.String("remote", remoteAddr), zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID))
		return nil, nil, false
	}
	boundRemote := ue.ENBGlobalID
	boundAssociationEpoch := ue.S1AssociationEpoch
	boundENBID := ue.ENBS1APID
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	validOwner := ownerOK && owner == ue && ue.MMEUES1APID == mmeUEID && lifetime.Valid()
	validAssociation := boundRemote != "" && boundRemote == remoteAddr &&
		(associationEpoch == 0 || boundAssociationEpoch == associationEpoch) &&
		!s.associationUnavailable(boundRemote, boundAssociationEpoch)
	validPair := boundENBID == enbUEID
	if validOwner && validAssociation && validPair {
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !validOwner {
		lifetime.Release()
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		return nil, nil, false
	}
	if !validAssociation {
		lifetime.Release()
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
		return nil, nil, false
	}
	// eNB-UE-S1AP-ID is INTEGER (0..2^24-1), so zero is a valid ID rather
	// than an absence sentinel. Mandatory-IE presence is checked by
	// validateInboundProcedureIEs before dispatch. A non-empty bound remote
	// marks an established access binding, making the stored ID (including zero)
	// authoritative for the pair check.
	if !validPair {
		lifetime.Release()
		s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
		return nil, nil, false
	}
	if s.afterUEAssociatedOperationAdmitted != nil {
		s.afterUEAssociatedOperationAdmitted(ue)
	}
	// Reset has stricter semantics than terminal Manager removal: it aborts an
	// older ongoing S1 procedure rather than merely waiting for it. Revalidate
	// after the deterministic/scheduler seam and before the handler receives a
	// mutable Context. The operation count keeps Reset cleanup deferred until
	// this loser releases it.
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK = s.ueManager.GetByMMEID(mmeUEID)
	stillCurrent := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == associationEpoch &&
		ue.MMEUES1APID == mmeUEID && ue.ENBS1APID == enbUEID &&
		!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !stillCurrent {
		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		return nil, nil, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		})
	}
	_ = resolvedByENB // documents that MME-ID zero was resolved only by exact eNB tuple
	return ue, release, true
}

// finishUEAssociationOperation releases one callback/timer operation admitted
// under replacementMu -> UE. It is shared by inbound callbacks and async timer
// owners so collision reservation cannot cross either kind of mutation.
func (s *Server) finishUEAssociationOperation(ue *uecontext.Context) (bool, bool, *s1ResetCompletion) {
	if ue == nil {
		return false, false, nil
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if ue.S1AssociationOperations > 0 {
		ue.S1AssociationOperations--
	}
	signalTerminalQuiesceLocked(ue)
	remove, networkDetach, reset := s.claimPostS1OperationLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return remove, networkDetach, reset
}

func signalTerminalQuiesceLocked(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	if ue.S1TerminalRemovalPending && ue.S1TerminalAwaitReleaseComplete &&
		ue.S1AssociationOperations <= 1 && ue.S1TerminalQuiesce != nil && !ue.S1TerminalQuiesceSignalled {
		close(ue.S1TerminalQuiesce)
		ue.S1TerminalQuiesceSignalled = true
	}
	if ue.S1DisconnectPending && ue.S1AssociationOperations <= 1 &&
		ue.S1DisconnectQuiesce != nil && !ue.S1DisconnectQuiesceSignalled {
		close(ue.S1DisconnectQuiesce)
		ue.S1DisconnectQuiesceSignalled = true
	}
	if ue.S1DDNDrained != nil && ue.S1DDNDispatchOperations == 0 {
		close(ue.S1DDNDrained)
		ue.S1DDNDrained = nil
	}
	if ue.S1OperationsDrained != nil && ue.S1AssociationOperations <= ue.S1DDNDispatchOperations {
		close(ue.S1OperationsDrained)
		ue.S1OperationsDrained = nil
	}
}

// beginUEDetachTerminal publishes the UE-originated Detach gate before any
// Detach Accept, PUR, DSR or Release Command is emitted.  Operations which
// already won admission drain normally; no new S1/DDN/InitialUE/async owner
// may enter.  The returned channel closes when only the Detach callback itself
// remains (or immediately for a direct unit-test invocation).
func (s *Server) beginUEDetachTerminal(ue *uecontext.Context) (<-chan struct{}, bool) {
	if ue == nil {
		return nil, false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil, false
	}
	ue.S1TerminalRemovalPending = true
	ue.S1TerminalNetworkDetachPending = true
	ue.S1TerminalAwaitReleaseComplete = true
	ue.S1TerminalQuiesce = make(chan struct{})
	ue.S1TerminalQuiesceSignalled = false
	signalTerminalQuiesceLocked(ue)
	quiesced := ue.S1TerminalQuiesce
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return quiesced, true
}

func (s *Server) ueDetachTerminalStillOwned(ue *uecontext.Context) bool {
	if ue == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && ue.S1TerminalRemovalPending &&
		ue.S1TerminalNetworkDetachPending && ue.S1TerminalAwaitReleaseComplete &&
		ue.S1AssociationOperations <= 1
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return valid
}

func (s *Server) failUEDetachTerminal(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ue.S1TerminalAwaitReleaseComplete = false
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
}

// claimPostS1OperationLocked claims terminal or Reset completion only after
// every ordinary and DDN operation has left. Caller holds replacementMu -> UE.
func (s *Server) claimPostS1OperationLocked(ue *uecontext.Context) (bool, bool, *s1ResetCompletion) {
	if ue.S1AssociationOperations != 0 || ue.S1DDNDispatchOperations != 0 {
		return false, false, nil
	}
	// S1 Reset has protocol precedence over a terminal procedure which was
	// still waiting for an exact Release Complete or a deferred SGs Detach
	// Accept. Reset aborts that procedure, releases the S1 resources, and only
	// then permits its Acknowledge; applyPendingS1ResetLocked marks a
	// deregistering Context for terminal eviction.
	if ue.S1ResetPending {
		return false, false, s.applyPendingS1ResetLocked(ue)
	}
	remove := ue.S1TerminalRemovalPending
	networkDetach := remove && ue.S1TerminalNetworkDetachPending
	if remove {
		if ue.S1TerminalAwaitReleaseComplete {
			// A UE-originated Detach has completed S11 cleanup and deliberately
			// retains only the exact S1 release tuple. Release Complete is the
			// sole admission allowed to turn this into Manager removal.
			return false, false, nil
		}
		// Keep the terminal gate published across lifetime.Release ->
		// Manager.Remove. Clearing it here would briefly permit another
		// operation to acquire the still-indexed Context before Manager has
		// marked its lifetime removing.
		clearPendingS1ResetLocked(ue)
		return remove, networkDetach, nil
	}
	return false, false, nil
}

func (s *Server) finishUEAssociationOperationWithLifetime(ue *uecontext.Context, lifetime *uecontext.LifetimeLease) {
	remove, networkDetach, reset := s.finishUEAssociationOperation(ue)
	s.completePostS1Operation(ue, lifetime, remove, networkDetach, reset)
}

func (s *Server) completePostS1Operation(ue *uecontext.Context, lifetime *uecontext.LifetimeLease, remove, networkDetach bool, reset *s1ResetCompletion) {
	if reset != nil {
		s.completeS1Reset(reset)
		s.finishS1ResetCompletion(reset)
	}
	if lifetime != nil {
		lifetime.Release()
	}
	if remove && s.beforeTerminalManagerRemove != nil {
		s.beforeTerminalManagerRemove(ue)
	}
	if remove || (reset != nil && reset.evict) {
		// Every S1AP-owned terminal removal uses the same idempotent network
		// cleanup. This makes a racing generic remove and network-detach request
		// equivalent: whichever claims Manager ownership cannot skip S11/SMS.
		s.ueManager.RemoveWithCleanup(ue, s.cleanupNetworkDetach)
	}
}

// beginInitialUEOwnerOperation admits an authenticated InitialUE procedure
// which is about to mutate an existing authoritative Context. InitialUE does
// not yet own the current S1 tuple, so the normal UE-associated tuple helper
// cannot be used; nevertheless it must participate in the same replacement
// barrier and operation count. Failure is contained by releasing only the
// temporary InitialUE tuple.
func (s *Server) beginInitialUEOwnerOperation(ue *uecontext.Context, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || lifetime == nil {
		return false
	}
	// Serialise the authoritative InitialUE transfer with the last generic/DDN
	// Paging action and Reset publication. If this owner wins, invalidate the
	// exact generic page generation before releasing the dispatch mutex; if a
	// Reset won first the normal gate below rejects the temporary tuple.
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		ue.S1AssociationOperations == 0 && ue.S1DDNDispatchOperations == 0 &&
		!ue.S1InitialUEOwnerPending && ue.HOState == uecontext.HOStateNone && !ue.S1PathSwitchPending &&
		!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch)
	if valid {
		if ue.GenericPagingActive {
			ue.PagingGeneration++
			ue.GenericPagingActive = false
			ue.PagingAttempts = 0
			ue.StopTimer(uecontext.TimerT3413)
		}
		ue.S1AssociationOperations++
		ue.S1InitialUEOwnerPending = true
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return valid
}

// finishInitialUEOwnerOperationWithLifetime atomically drops the exclusive
// InitialUE gate and its shared operation count. Keeping both transitions in
// the same replacementMu -> UE critical section avoids a reopen gap before a
// deferred Reset or terminal removal is claimed.
func (s *Server) finishInitialUEOwnerOperationWithLifetime(ue *uecontext.Context, lifetime *uecontext.LifetimeLease) {
	if ue == nil {
		if lifetime != nil {
			lifetime.Release()
		}
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ue.S1InitialUEOwnerPending = false
	if ue.S1AssociationOperations > 0 {
		ue.S1AssociationOperations--
	}
	signalTerminalQuiesceLocked(ue)
	remove, networkDetach, reset := s.claimPostS1OperationLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.completePostS1Operation(ue, lifetime, remove, networkDetach, reset)
}

// beginAsyncUEOperation pins one asynchronous control-plane answer (for
// example AIA, ULA, ECA or CSRsp) to the Context and attach step which issued
// the request.  The operation lifetime linearises ahead of external terminal
// removal, while S1AssociationOperations makes Reset/replacement/terminal
// cleanup wait until the bounded callback has finished.  stateOK is evaluated
// with replacementMu -> UE held and must not perform I/O or take locks.
func (s *Server) beginAsyncUEOperation(mmeUEID uint32, name string, stateOK func(*uecontext.Context) bool) (*uecontext.Context, uint64, func(), bool) {
	return s.beginAsyncUEOperationWithAssociationPolicy(mmeUEID, name, true, stateOK)
}

// beginTimerUEOperation admits a bounded UE procedure callback even when its
// previous S1 association is already terminal. A NAS timer still has to
// advance/rearm/terminate while access is unavailable; Reset, replacement and
// Manager removal must nevertheless join it through S1AssociationOperations.
func (s *Server) beginTimerUEOperation(mmeUEID uint32, name string, stateOK func(*uecontext.Context) bool) (*uecontext.Context, uint64, func(), bool) {
	return s.beginAsyncUEOperationWithAssociationPolicy(mmeUEID, name, false, stateOK)
}

func (s *Server) beginAsyncUEOperationWithAssociationPolicy(mmeUEID uint32, name string, requireAvailableAssociation bool, stateOK func(*uecontext.Context) bool) (*uecontext.Context, uint64, func(), bool) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return nil, 0, nil, false
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return nil, 0, nil, false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	generation := ue.S1BindingGeneration
	associationEligible := !requireAvailableAssociation || !s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		!ue.S1InitialUEOwnerPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1DDNDispatchOperations == 0 && associationEligible &&
		(stateOK == nil || stateOK(ue))
	if valid {
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		lifetime.Release()
		return nil, 0, nil, false
	}
	if s.afterAsyncUEOperationAdmitted != nil {
		s.afterAsyncUEOperationAdmitted(name, ue, lifetime)
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK = s.ueManager.GetByMMEID(mmeUEID)
	associationEligible = !requireAvailableAssociation || !s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch)
	stillCurrent := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1BindingGeneration == generation && associationEligible
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !stillCurrent {
		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		return nil, 0, nil, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		})
	}
	return ue, generation, release, true
}

// beginResumeICSOperation transfers a synchronous InitialUE owner operation
// into a bounded delayed-ICS callback. It revalidates the exact binding
// generation under replacementMu -> UE and increments the shared operation
// count before the caller can release its own admission.
func (s *Server) beginResumeICSOperation(ue *uecontext.Context, expectedGeneration uint64, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || lifetime == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		ue.S1DDNDispatchOperations == 0 &&
		ue.S1BindingGeneration == expectedGeneration &&
		ue.AttachStep == uecontext.AttachStepWaitingICSRespSR
	if valid {
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return valid
}

const resumeICSOutcomeDDNWaitTimeout = 250 * time.Millisecond

// beginInitialContextSetupOutcomeOperation admits an ordinary (non-replacement)
// Initial Context Setup Response, Failure, or exact Error Indication against
// one immutable association tuple and binding generation. ICS outcomes can
// update access endpoints and start S11 work, so they cannot share a generation
// with Reset, terminal removal, handover, path switch, InitialUE ownership
// transfer, or another UE-associated callback.
func (s *Server) beginInitialContextSetupOutcomeOperation(remoteAddr string, p *pdu.PDU, mmeUEID uint32, mmePresent bool, enbUEID uint32, enbPresent bool) (*uecontext.Context, uint64, func(), bool) {
	if !mmePresent || !enbPresent {
		return nil, 0, nil, false
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return nil, 0, nil, false
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return nil, 0, nil, false
	}
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	s.s1ReplacementMu.Lock()
	ue.Lock()
	generation := ue.S1BindingGeneration
	resumeStep := ue.AttachStep
	var deadline time.Time
	var ticker *time.Ticker
	for {
		owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
		current := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1PathSwitchPending &&
			ue.HOState == uecontext.HOStateNone && ue.S1BindingGeneration == generation &&
			ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == epoch &&
			ue.MMEUES1APID == mmeUEID && ue.ENBS1APID == enbUEID
		waiting := !deadline.IsZero()
		if waiting {
			// A queued outcome belongs to the original pending resume only.
			// A completed duplicate, Reset, release or rebind cannot be retried.
			current = current && ue.AttachStep == resumeStep && !ue.S1InitialUEOwnerPending &&
				ue.S1BindingState == uecontext.S1BindingActive && time.Now().Before(deadline)
		}
		valid := current && ue.S1AssociationOperations == 0 && ue.S1DDNDispatchOperations == 0
		if valid {
			ue.S1AssociationOperations++
		}
		// DDN dispatch holds both counters. Wait only when those exact DDN
		// operations are the sole blocker; no unrelated S1 owner is crossed.
		waitDDN := current && isResumeICSAttachStep(resumeStep) && ue.AttachStep == resumeStep &&
			!ue.S1InitialUEOwnerPending && ue.S1BindingState == uecontext.S1BindingActive &&
			ue.S1DDNDispatchOperations > 0 && ue.S1AssociationOperations == ue.S1DDNDispatchOperations
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if valid {
			break
		}
		if !waitDDN {
			if waiting && !time.Now().Before(deadline) {
				s.log.Warn("s1ap: resume ICS outcome DDN wait expired", zap.Duration("timeout", resumeICSOutcomeDDNWaitTimeout))
			}
			lifetime.Release()
			return nil, 0, nil, false
		}
		if ticker == nil {
			deadline = time.Now().Add(resumeICSOutcomeDDNWaitTimeout)
			ticker = time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			if s.beforeInitialContextSetupDDNWait != nil {
				s.beforeInitialContextSetupDDNWait(ue, generation)
			}
		}
		select {
		case <-ticker.C:
		case <-lifetime.Done():
			lifetime.Release()
			return nil, 0, nil, false
		}
		s.s1ReplacementMu.Lock()
		ue.Lock()
	}
	if s.afterInitialContextSetupAdmitted != nil {
		s.afterInitialContextSetupAdmitted(ue, generation)
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	stillCurrent := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1PathSwitchPending &&
		ue.HOState == uecontext.HOStateNone && ue.S1BindingGeneration == generation &&
		ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == epoch &&
		ue.MMEUES1APID == mmeUEID && ue.ENBS1APID == enbUEID
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !stillCurrent {
		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		return nil, 0, nil, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		})
	}
	return ue, generation, release, true
}

// removeUEContext transfers a self-removal requested by an admitted callback
// to the callback's release path. Manager.Remove waits for operation leases;
// calling it synchronously from protected NAS/capability/release handlers
// would otherwise deadlock on their own lease.
func (s *Server) removeUEContext(ue *uecontext.Context) bool {
	if ue == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	// Publish terminal intent before dropping the S1 locks even when there are
	// currently no operations. Manager removal is a separate linearisation
	// point; without this gate a new callback could acquire an operation lease
	// in the unlock-to-RemoveWithCleanup window and emit signalling for a
	// Context whose terminal cleanup has already been chosen.
	ue.S1TerminalRemovalPending = true
	ue.S1TerminalAwaitReleaseComplete = false
	if ue.S1AssociationOperations != 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return true
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return s.ueManager.RemoveWithCleanup(ue, s.cleanupNetworkDetach)
}

// requestNetworkDetach transfers terminal network cleanup requested by an
// already-admitted callback to its release path. This closes the historical
// interval where Delete Session ran before terminal admission was published.
func (s *Server) requestNetworkDetach(ue *uecontext.Context) bool {
	if ue == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ue.S1TerminalRemovalPending = true
	ue.S1TerminalNetworkDetachPending = true
	ue.S1TerminalAwaitReleaseComplete = false
	runNow := ue.S1AssociationOperations == 0
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if runNow {
		return s.ueManager.RemoveWithCleanup(ue, s.cleanupNetworkDetach)
	}
	return true
}

// defaultReleaseCompleteDDNWait bounds how long a UE Context Release Complete
// waits for an in-flight DDN operation on the same UE. DDN operations finish
// in milliseconds; paging writes are themselves bounded by
// s1ReplacementSCTPWriteTimeout.
const defaultReleaseCompleteDDNWait = 3 * time.Second

func (s *Server) releaseCompleteDDNDrainTimeout() time.Duration {
	if s.releaseCompleteDDNWait > 0 {
		return s.releaseCompleteDDNWait
	}
	return defaultReleaseCompleteDDNWait
}

// beginReleaseCompleteOperation admits either the exact current binding or an
// exact release-pending binding as one atomic replacement-barrier operation.
// Release Complete may request terminal removal, so it uses the bounded
// non-cancellable operation lease and transfers self-removal through
// removeUEContext to this helper's release closure.
func (s *Server) beginReleaseCompleteOperation(remoteAddr string, p *pdu.PDU, mmeUEID uint32, mmePresent bool, enbUEID uint32, enbPresent bool) (*uecontext.Context, func(), bool) {
	if !mmePresent || !enbPresent {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError)
		}
		return nil, nil, false
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		}
		return nil, nil, false
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return nil, nil, false
	}
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	var (
		owner   *uecontext.Context
		ownerOK bool
		valid   bool
	)
	deadline := time.Now().Add(s.releaseCompleteDDNDrainTimeout())
	for {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owner, ownerOK = s.ueManager.GetByMMEID(mmeUEID)
		exactCurrent := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == epoch && ue.ENBS1APID == enbUEID
		exactRelease := ue.S1ReleasePending && ue.S1ReleaseENBAddr == remoteAddr &&
			ue.S1ReleaseAssociationEpoch == epoch && ue.S1ReleaseENBID == enbUEID
		terminalRelease := !ue.S1TerminalRemovalPending || ue.S1TerminalAwaitReleaseComplete
		guarded := exactCurrent && handoverTargetReleaseGuardedLocked(ue, remoteAddr, epoch, enbUEID)
		commandOwned := !guarded || (ue.HOReleaseCommandGeneration != nil && *ue.HOReleaseCommandGeneration == ue.S1BindingGeneration)
		admissible := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
			!ue.S1ResetPending && terminalRelease && commandOwned && (exactCurrent || exactRelease)
		valid = admissible && ue.S1DDNDispatchOperations == 0
		var drained chan struct{}
		if admissible && !valid {
			// The eNB sends Release Complete once (TS 36.413 clause 8.3.3).
			// A DDN operation in flight is bounded, so wait for it to leave
			// instead of dropping the only completion of this release.
			if ue.S1DDNDrained == nil {
				ue.S1DDNDrained = make(chan struct{})
			}
			drained = ue.S1DDNDrained
		}
		if valid {
			if guarded {
				ue.HOReleaseCommandGeneration = nil
			}
			ue.S1AssociationOperations++
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if drained == nil {
			break
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			s.log.Warn("s1ap: UE Context Release Complete still behind a DDN operation; rejecting",
				zap.String("remote", remoteAddr), zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID))
			break
		}
		timer := time.NewTimer(remaining)
		select {
		case <-drained:
		case <-timer.C:
		}
		timer.Stop()
	}
	if !ownerOK || owner != ue {
		lifetime.Release()
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		}
		return nil, nil, false
	}
	if !valid {
		lifetime.Release()
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
		}
		return nil, nil, false
	}
	if s.afterReleaseCompleteAdmitted != nil {
		s.afterReleaseCompleteAdmitted(ue, lifetime)
	}
	var once sync.Once
	return ue, func() { once.Do(func() { s.finishUEAssociationOperationWithLifetime(ue, lifetime) }) }, true
}
