// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/uecontext"
)

const deleteSessionCorrelationPrefix = "s1-dsr/"

type pendingDeleteSession struct {
	CorrelationID       string
	ID                  uint64
	UE                  *uecontext.Context
	MMEUEID             uint32
	BindingGeneration   uint64
	CleanupGeneration   uint64
	OperationGeneration uint64
	SGWAddress          string
	SGWCTEID            uint32
	MMES11TEID          uint32
	LinkedEBI           uint8
	PDNs                []*uecontext.PDNContext
	PDNSnapshots        []deleteSessionPDNSnapshot
	LegacySGWCTEID      uint32
	TerminalCleanup     bool
	// Detached is an S11-only cleanup owner created for a Create Session which
	// completed after its UE/S1 owner was reset, removed, or superseded. It has
	// no Context/PDN pointer and its callback may only retire this correlation.
	Detached                  bool
	CleanupGenerationRequired bool
	SequenceNum               uint32
	Sent                      bool
	// Dispatching bridges sequence registration to the return from the exact
	// S11 send API. A response/timeout that wins in this interval is retained
	// here and applied only after WireSubmitted is known, so it cannot be
	// mistaken for a local pre-wire failure.
	Dispatching      bool
	WireSubmitted    bool
	DeferredCallback bool
	DeferredResult   *gtpv2.DeleteSessionResult
	DeferredError    error
	// AssociationOperation is retained before this child is published and is
	// released only after the exact callback has finished all local mutation.
	// It is non-nil for RABR -> terminal DSR ownership transfer.
	AssociationOperation *ownedAssociationOperation
	operationFinish      sync.Once
}

type deleteSessionPDNSnapshot struct {
	PDN       *uecontext.PDNContext
	SGWCTEID  uint32
	State     string
	WasLegacy bool
}

func (s *Server) hasPendingDeleteSessionLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingDeleteSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingDeleteSession)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}

// publishDeleteSessionLocked installs the immutable high-level owner before
// S11 can allocate/publish a wire transaction. The caller holds
// s1ReplacementMu -> ue.Lock.
func (s *Server) publishDeleteSessionLocked(ue *uecontext.Context, pdns []*uecontext.PDNContext, req *gtpv2.DeleteSessionRequest, terminal bool, operation *ownedAssociationOperation) (*pendingDeleteSession, error) {
	if ue == nil || req == nil || req.SGWAddress == "" || req.SGWC_TEID == 0 || req.LocalS11TEID == 0 || req.EBI == 0 {
		return nil, errors.New("incomplete Delete Session owner")
	}
	for _, pdn := range pdns {
		if pdn == nil {
			return nil, errors.New("nil PDN in Delete Session owner")
		}
		if pdn.DeleteSessionCorrelationID != "" {
			return nil, fmt.Errorf("PDN %q already has Delete Session owner", pdn.APN)
		}
	}
	if operation != nil && !operation.retain() {
		return nil, errors.New("Delete Session association operation is not retainable")
	}
	s.nextDeleteSessionID++
	if s.nextDeleteSessionID == 0 {
		s.nextDeleteSessionID++
	}
	ue.DeleteSessionGeneration++
	if ue.DeleteSessionGeneration == 0 {
		ue.DeleteSessionGeneration++
	}
	owner := &pendingDeleteSession{
		ID: s.nextDeleteSessionID, UE: ue, MMEUEID: ue.MMEUES1APID,
		BindingGeneration:   ue.S1BindingGeneration,
		CleanupGeneration:   ue.ImplicitDetachCleanupGeneration,
		OperationGeneration: ue.DeleteSessionGeneration,
		SGWAddress:          req.SGWAddress, SGWCTEID: req.SGWC_TEID,
		MMES11TEID: req.LocalS11TEID, LinkedEBI: req.EBI,
		PDNs: append([]*uecontext.PDNContext(nil), pdns...), TerminalCleanup: terminal,
		CleanupGenerationRequired: ue.ImplicitDetachCleanupStarted,
		LegacySGWCTEID:            ue.SGWC_TEID,
		Dispatching:               true,
		AssociationOperation:      operation,
	}
	owner.PDNSnapshots = make([]deleteSessionPDNSnapshot, 0, len(owner.PDNs))
	for _, pdn := range owner.PDNs {
		owner.PDNSnapshots = append(owner.PDNSnapshots, deleteSessionPDNSnapshot{
			PDN: pdn, SGWCTEID: pdn.SGWC_TEID, State: pdn.State,
			WasLegacy: ue.DefaultEBI != 0 && ue.DefaultEBI == pdn.DefaultEBI && ue.SGWC_TEID == pdn.SGWC_TEID,
		})
	}
	owner.CorrelationID = fmt.Sprintf("%s%d/g%d", deleteSessionCorrelationPrefix, owner.ID, owner.OperationGeneration)
	req.CorrelationID = owner.CorrelationID
	for _, pdn := range owner.PDNs {
		pdn.DeleteSessionCorrelationID = owner.CorrelationID
		pdn.DeleteSessionGeneration = owner.OperationGeneration
	}
	s.pendingDeleteSessions.Store(owner.CorrelationID, owner)
	return owner, nil
}

func (s *Server) finishDeleteSessionAssociationOperation(owner *pendingDeleteSession) {
	if owner == nil {
		return
	}
	owner.operationFinish.Do(func() {
		operation := owner.AssociationOperation
		owner.AssociationOperation = nil
		operation.release()
	})
}

func (s *Server) registerDeleteSessionSequence(owner *pendingDeleteSession, seq uint32) error {
	if owner == nil || seq == 0 {
		return errors.New("invalid Delete Session sequence owner")
	}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	current, ok := s.pendingDeleteSessions.Load(owner.CorrelationID)
	if !ok || current != owner || owner.Sent || owner.SequenceNum != 0 {
		return errors.New("Delete Session owner changed before sequence registration")
	}
	if owner.Detached {
		owner.SequenceNum = seq
		owner.Sent = true
		return nil
	}
	if owner.UE == nil {
		return errors.New("Delete Session owner lost UE before sequence registration")
	}
	owner.UE.Lock()
	defer owner.UE.Unlock()
	if owner.UE.MMEUES1APID != owner.MMEUEID || owner.UE.DeleteSessionGeneration < owner.OperationGeneration {
		return errors.New("Delete Session UE owner changed before sequence registration")
	}
	owner.SequenceNum = seq
	owner.Sent = true
	return nil
}

func deleteSessionResultFromOwner(owner *pendingDeleteSession) *gtpv2.DeleteSessionResult {
	if owner == nil || owner.SequenceNum == 0 {
		return nil
	}
	return &gtpv2.DeleteSessionResult{
		Peer: owner.SGWAddress, SeqNum: owner.SequenceNum,
		RequestedSGWCTEID: owner.SGWCTEID, ExpectedMMES11TEID: owner.MMES11TEID,
		LinkedEBI: owner.LinkedEBI,
	}
}

func (s *Server) sendOwnedDeleteSession(owner *pendingDeleteSession, req *gtpv2.DeleteSessionRequest) error {
	if owner == nil || req == nil {
		return errors.New("nil owned Delete Session")
	}
	client, ok := s.s11.(S11OwnedDSRClient)
	if !ok {
		err := errors.New("S11 client cannot own Delete Session transaction")
		s.finishDeleteSessionDispatch(owner, false, nil, err)
		return err
	}
	err := client.SendOwnedDSR(owner.MMEUEID, req, func(seq uint32) error {
		return s.registerDeleteSessionSequence(owner, seq)
	})
	s.finishDeleteSessionDispatch(owner, err == nil, deleteSessionResultFromOwner(owner), err)
	return err
}

func (s *Server) finishDeleteSessionDispatch(owner *pendingDeleteSession, wireSubmitted bool, localResult *gtpv2.DeleteSessionResult, localErr error) {
	if owner == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	current, ok := s.pendingDeleteSessions.Load(owner.CorrelationID)
	if !ok || current != owner || !owner.Dispatching {
		s.s1ReplacementMu.Unlock()
		return
	}
	owner.Dispatching = false
	owner.WireSubmitted = wireSubmitted
	deferred := owner.DeferredCallback
	result, callbackErr := owner.DeferredResult, owner.DeferredError
	owner.DeferredCallback = false
	owner.DeferredResult = nil
	owner.DeferredError = nil
	s.s1ReplacementMu.Unlock()
	if deferred {
		s.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, result, callbackErr)
		return
	}
	if localErr != nil {
		s.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, localResult, localErr)
	}
}

func deleteSessionEnvelopeExact(owner *pendingDeleteSession, result *gtpv2.DeleteSessionResult, callbackErr error) bool {
	if owner == nil {
		return false
	}
	if result == nil {
		return callbackErr != nil && !owner.Sent && owner.SequenceNum == 0
	}
	if !owner.Sent || owner.SequenceNum == 0 || result.Peer != owner.SGWAddress ||
		result.SeqNum != owner.SequenceNum || result.RequestedSGWCTEID != owner.SGWCTEID ||
		result.ExpectedMMES11TEID != owner.MMES11TEID || result.LinkedEBI != owner.LinkedEBI {
		return false
	}
	if callbackErr != nil {
		return result.ResponseHeaderTEID == 0 || result.ResponseHeaderTEID == owner.MMES11TEID
	}
	return result.ResponseHeaderTEID == owner.MMES11TEID
}

func deleteSessionAccepted(result *gtpv2.DeleteSessionResult, callbackErr error) bool {
	return callbackErr == nil && result != nil && gtpv2.IsAcceptedCause(result.Cause)
}

func clearLinkedBearerStateLocked(ue *uecontext.Context, linkedEBI uint8) {
	for ebi, proc := range ue.DedicatedBearers {
		if proc != nil && proc.LinkedEBI == linkedEBI {
			delete(ue.DedicatedBearers, ebi)
		}
	}
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.LinkedEBI != linkedEBI {
			continue
		}
		for _, proc := range tx.Bearers {
			stopDedicatedT3485Locked(ue, proc)
		}
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
}

func (s *Server) handlePendingDeleteSessionResult(mmeUEID uint32, correlationID string, result *gtpv2.DeleteSessionResult, callbackErr error) bool {
	if !strings.HasPrefix(correlationID, deleteSessionCorrelationPrefix) {
		return false
	}
	value, ok := s.pendingDeleteSessions.Load(correlationID)
	if !ok {
		return true
	}
	owner, ok := value.(*pendingDeleteSession)
	if !ok || owner == nil {
		s.pendingDeleteSessions.CompareAndDelete(correlationID, value)
		return true
	}
	if owner.MMEUEID != mmeUEID {
		return true
	}

	s.s1ReplacementMu.Lock()
	current, stillOwned := s.pendingDeleteSessions.Load(correlationID)
	if !stillOwned || current != owner || !deleteSessionEnvelopeExact(owner, result, callbackErr) {
		s.s1ReplacementMu.Unlock()
		return true
	}
	if owner.Dispatching {
		if !owner.DeferredCallback {
			owner.DeferredCallback = true
			owner.DeferredResult = result
			owner.DeferredError = callbackErr
		}
		s.s1ReplacementMu.Unlock()
		return true
	}
	if owner.Detached {
		s.pendingDeleteSessions.CompareAndDelete(correlationID, owner)
		s.s1ReplacementMu.Unlock()
		defer s.finishDeleteSessionAssociationOperation(owner)
		if callbackErr != nil {
			s.log.Warn("s1ap: detached late-CSR Delete Session result failed",
				zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("linked_ebi", owner.LinkedEBI),
				zap.String("correlation_id", correlationID), zap.Error(callbackErr))
		} else {
			s.log.Info("s1ap: detached late-CSR Delete Session response consumed",
				zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("linked_ebi", owner.LinkedEBI),
				zap.String("correlation_id", correlationID), zap.Uint8("cause", result.Cause))
		}
		return true
	}
	accepted := deleteSessionAccepted(result, callbackErr)
	ue := owner.UE
	ue.Lock()
	exactUE := ue.MMEUES1APID == owner.MMEUEID && ue.DeleteSessionGeneration >= owner.OperationGeneration
	terminalGenerationExact := !owner.CleanupGenerationRequired ||
		(ue.ImplicitDetachCleanupStarted && ue.ImplicitDetachCleanupGeneration == owner.CleanupGeneration)
	localSendFailure := callbackErr != nil && !owner.WireSubmitted
	explicitPeerRejection := callbackErr != nil && owner.WireSubmitted && result != nil && result.Cause != 0
	// A timeout/decode failure after at least one successful wire submission is
	// terminally ambiguous: the SGW may have deleted the session even though its
	// response was lost. Remove local state rather than resurrecting an uncertain
	// tunnel. A known pre-wire failure or explicit negative response restores a
	// nonterminal PDN exactly so its owning procedure can retry safely.
	unconfirmedAfterWire := callbackErr != nil && owner.WireSubmitted && !explicitPeerRejection
	restoreNonterminal := !owner.TerminalCleanup && (localSendFailure || explicitPeerRejection)
	removePDNs := accepted || unconfirmedAfterWire || (owner.TerminalCleanup && terminalGenerationExact)
	removedAny := false
	registryRestoreFailed := false
	if exactUE {
		for _, snapshot := range owner.PDNSnapshots {
			ownedPDN := snapshot.PDN
			if ownedPDN == nil || ownedPDN.DeleteSessionCorrelationID != owner.CorrelationID ||
				ownedPDN.DeleteSessionGeneration != owner.OperationGeneration {
				continue
			}
			ownedPDN.DeleteSessionCorrelationID = ""
			ownedPDN.DeleteSessionGeneration = 0
			if restoreNonterminal {
				ownedPDN.SGWC_TEID = snapshot.SGWCTEID
				ownedPDN.State = snapshot.State
				if publishErr := s.publishS11SessionLocked(ue, ownedPDN); publishErr != nil {
					// The session cannot safely re-enter inbound ownership. Keep its
					// exact tunnel snapshot for terminal DSR reconciliation and close
					// all new UE admission after this callback drops its locks.
					ownedPDN.State = "terminal-s11-owner-restore-conflict"
					ue.S1TerminalRemovalPending = true
					ue.S1TerminalNetworkDetachPending = true
					registryRestoreFailed = true
					s.log.Error("s1ap: nonterminal DSR could not restore exact S11 owner",
						zap.Uint32("mme_ue_id", mmeUEID), zap.String("apn", ownedPDN.APN),
						zap.Error(publishErr))
				}
				if snapshot.WasLegacy && ue.SGWC_TEID == 0 {
					ue.SGWC_TEID = owner.LegacySGWCTEID
				}
				continue
			}
			if !removePDNs {
				continue
			}
			for apn, currentPDN := range ue.PDNs {
				if currentPDN != ownedPDN {
					continue
				}
				stopDefaultT3485Locked(ue, ownedPDN)
				s.retireS11SessionLocked(ue, ownedPDN)
				delete(ue.PDNs, apn)
				clearLinkedBearerStateLocked(ue, ownedPDN.DefaultEBI)
				removedAny = true
				break
			}
		}
	}
	s.pendingDeleteSessions.CompareAndDelete(correlationID, owner)
	imsi := ue.IMSI
	shouldFinishDetach := exactUE && owner.TerminalCleanup && terminalGenerationExact
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	defer s.finishDeleteSessionAssociationOperation(owner)

	if callbackErr != nil {
		metrics.ImplicitDetachCleanupFailuresTotal.Inc()
		s.log.Warn("s1ap: exact DSR terminal result failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("linked_ebi", owner.LinkedEBI),
			zap.String("correlation_id", correlationID), zap.Error(callbackErr))
	} else {
		s.log.Info("s1ap: exact DSR response accepted",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("linked_ebi", owner.LinkedEBI),
			zap.String("correlation_id", correlationID))
	}
	if localSendFailure && owner.TerminalCleanup {
		metrics.S1ReplacementOutcomesTotal.WithLabelValues("delete_session", "terminal_local_send_orphan_risk").Inc()
		s.log.Error("s1ap: terminal Delete Session failed before wire; SGW inventory reconciliation required",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("correlation_id", correlationID),
			zap.String("peer", owner.SGWAddress), zap.Uint32("sgwc_teid", owner.SGWCTEID))
	}
	if removedAny {
		s.log.Info("s1ap: exact DSR owner removed PDN context",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi),
			zap.Uint8("linked_ebi", owner.LinkedEBI), zap.Bool("accepted", accepted))
	}
	if registryRestoreFailed {
		s.requestNetworkDetach(ue)
	}
	if shouldFinishDetach && s.detachedUEDeleteSessionsComplete(ue) {
		reason := "s11-delete-session"
		if callbackErr != nil {
			reason = "implicit-detach-dsr-failed"
		}
		s.cleanupDetachedUE(ue, reason)
	}
	return true
}

// HandleDSRResult is called when an exact Delete Session transaction reaches a
// terminal response, decode error, send error, or timeout.
func (s *Server) HandleDSRResult(mmeUEID uint32, correlationID string, result *gtpv2.DeleteSessionResult, err error) {
	if s.handlePendingDeleteSessionResult(mmeUEID, correlationID, result, err) {
		return
	}
	s.log.Warn("s1ap: uncorrelated DSR callback consumed without UE/PDN mutation",
		zap.Uint32("mme_ue_id", mmeUEID), zap.String("correlation_id", correlationID), zap.Error(err))
}
