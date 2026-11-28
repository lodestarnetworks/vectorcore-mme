// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// The physical association and radio UE identifier form the lookup key.
// Generation makes each allocation and its eventual deletion exact.
type handoverTargetReservation struct {
	mmeID      uint32
	generation uint64
}

type handoverCallbacksBusy struct{ drained <-chan struct{} }

func (handoverCallbacksBusy) Error() string { return "waiting for an admitted UE-associated callback" }

func handoverNotifyRequest(ue *uecontext.Context, remote string, epoch uint64, targetID uint32, fields []pdu.ProtocolIE) (x2PathSwitchRequest, uint64, error) {
	req := x2PathSwitchRequest{ENBID: targetID}
	if err := validateHandoverFields(fields, pdu.IEMMEUES1APID, pdu.IEENBS1APID, pdu.IETAI, pdu.IECGI); err != nil {
		return req, 0, err
	}
	var haveTAI, haveECGI bool
	for _, ie := range fields {
		var err error
		switch ie.ID {
		case pdu.IETAI:
			if haveTAI || len(ie.Value) != 6 || ie.Value[0] != 0 {
				return req, 0, fmt.Errorf("invalid Notify TAI")
			}
			haveTAI = true
			req.TAI, err = ies.DecodeTAI(ie.Value[1:])
		case pdu.IECGI:
			if haveECGI || len(ie.Value) != 8 || ie.Value[0] != 0 || ie.Value[7]&15 != 0 {
				return req, 0, fmt.Errorf("invalid Notify ECGI")
			}
			haveECGI = true
			req.ECGI, err = ies.DecodeECGI(ie.Value[1:])
		}
		if err != nil {
			return req, 0, err
		}
	}
	if !haveTAI || !haveECGI || req.TAI.MCC != req.ECGI.MCC || req.TAI.MNC != req.ECGI.MNC || len(req.TAI.MNC) != 2 {
		return req, 0, fmt.Errorf("missing or inconsistent handover location")
	}
	ue.Lock()
	defer ue.Unlock()
	req.MMEID = ue.MMEUES1APID
	req.ExpectedTargetGlobalID = ue.HOTargetGlobalID
	if ue.HOState != uecontext.HOStateExecuting || ue.HOTargetENBAddr != remote || ue.HOTargetAssociationEpoch != epoch || ue.HOTargetENBUEID != targetID || ue.HOTargetTAI != *emmTAIFromS1AP(&req.TAI) || len(ue.HOAdmitted) == 0 {
		return req, 0, fmt.Errorf("handover target, tracking area or generation mismatch")
	}
	for _, b := range ue.HOAdmitted {
		req.Bearers = append(req.Bearers, pathSwitchBearer{EBI: b.EBI, TEID: b.TEID, IP: append(net.IP(nil), b.IP...)})
	}
	return req, ue.HOGeneration, nil
}

// Notify is the radio's positive delivery event. Only after every gateway
// has accepted its own exact update can the target be published as active.
func (s *Server) completeS1HandoverPath(tx *x2PathSwitchTransaction) {
	ue := tx.UE
	if tx.Failed || s.validateX2Target(tx.TargetRemote, tx.TargetEpoch, tx.Request) != nil {
		s.failX2PathSwitch(tx)
		return
	}
	unlock, err := s.lockS1TupleMutation(ue, tx.TargetRemote, tx.TargetEpoch, tx.Request.ENBID)
	if err != nil {
		s.failX2PathSwitch(tx)
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owned := s.x2PathSwitchOwnedLocked(tx) && !ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
		s.associationIsCurrent(tx.SourceRemote, tx.SourceEpoch) && s.associationIsCurrent(tx.TargetRemote, tx.TargetEpoch)
	var oldSource *uecontext.ObsoleteS1BindingRelease
	if owned {
		oldSource = &uecontext.ObsoleteS1BindingRelease{MMEUES1APID: tx.Request.MMEID, ENBS1APID: tx.SourceENBID, ENBAddr: tx.SourceRemote, AssociationEpoch: tx.SourceEpoch, BindingGeneration: tx.BindingGeneration, CleanupGeneration: tx.BindingGeneration}
		s.addObsoleteS1ReleaseLocked(ue, oldSource)
		ue.ENBGlobalID = tx.TargetRemote
		ue.S1AssociationEpoch = tx.TargetEpoch
		ue.ENBS1APID = tx.Request.ENBID
		ue.S1BindingGeneration++
		ue.S1BindingState = uecontext.S1BindingActive
		applyPathSwitchBearersLocked(ue, tx.Request.Bearers)
		s.applyS1APLocationToUELocked(ue, &tx.Request.TAI, &tx.Request.ECGI)
		ue.SetECMState(emm.ECMConnected)
		clearPathSwitchReservationLocked(ue)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	unlock()
	if !owned {
		s.failX2PathSwitch(tx)
		return
	}
	s.releaseHandoverSource(ue, oldSource)
	s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	metrics.HandoverTotal.WithLabelValues("execution", "success").Inc()
	s.log.Info("s1ap: intra-MME S1 handover completed", zap.Uint32("mme_ue_id", tx.Request.MMEID), zap.Int("gateway_sessions", len(tx.Owners)), zap.Duration("gateway_update", time.Since(tx.StartedAt)))
	s.finishX2PathSwitch(tx)
}

func (s *Server) dispatchPathUpdates(mmeID uint32, dispatches []x2PathSwitchDispatch) {
	for _, d := range dispatches {
		go func(d x2PathSwitchDispatch) {
			if err := s.s11.SendMBR(mmeID, d.Request); err != nil {
				s.HandleMBRResult(mmeID, d.Owner.CorrelationID, nil, err)
			}
		}(d)
	}
}

// Extra reject-critical information must be handled before these procedures
// can be extended. A nonempty optional failed E-RAB list is incompatible
// with the all-bearers admission policy.
func validateHandoverFields(fields []pdu.ProtocolIE, required ...uint16) error {
	seen := make(map[uint16]bool, len(fields))
	for _, ie := range fields {
		if seen[ie.ID] || len(ie.Value) == 0 {
			return fmt.Errorf("duplicate or empty handover IE %d", ie.ID)
		}
		seen[ie.ID] = true
		switch ie.ID {
		case pdu.IECause:
			if _, _, err := ies.DecodeCause(ie.Value); err != nil {
				return fmt.Errorf("invalid handover cause: %w", err)
			}
		case pdu.IEMMEUES1APID:
			if id, err := ies.DecodeMMEUEApID(ie.Value); err != nil || id == 0 {
				return fmt.Errorf("invalid MME UE identifier")
			}
		case pdu.IEENBS1APID:
			if _, err := ies.DecodeENBUEApID(ie.Value); err != nil {
				return fmt.Errorf("invalid eNB UE identifier")
			}
		}
		if !slices.Contains(required, ie.ID) && (ie.Criticality == aper.CriticalityReject || ie.ID == 19) {
			return fmt.Errorf("unsupported handover IE %d", ie.ID)
		}
	}
	for _, id := range required {
		if !seen[id] {
			return fmt.Errorf("missing mandatory handover IE %d", id)
		}
	}
	return nil
}

// A pre-Ack target has an MME identifier but no allocated eNB identifier.
// The eNB identifier 0 is valid after allocation.
func handoverTargetEndpointLocked(ue *uecontext.Context) (string, uint64, uint32, bool) {
	if ue.S1PathSwitchPending {
		return ue.S1PathSwitchRemote, ue.S1PathSwitchAssociationEpoch, ue.S1PathSwitchENBID, true
	}
	if ue.HOState == uecontext.HOStatePreparing || ue.HOState == uecontext.HOStateExecuting {
		return ue.HOTargetENBAddr, ue.HOTargetAssociationEpoch, ue.HOTargetENBUEID, ue.HOState == uecontext.HOStateExecuting
	}
	return "", 0, 0, false
}

// The tuple lock serializes this acknowledgement against other publishers.
func (s *Server) checkHandoverTargetTupleLocked(remote string, epoch uint64, id uint32) error {
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: id}
	if len(s.releasedTemporaryS1Tuples[key]) != 0 {
		return fmt.Errorf("target radio connection has a previous release")
	}
	for _, u := range s.ueManager.List() {
		u.Lock()
		target, generation, enbID, known := handoverTargetEndpointLocked(u)
		conflict := (u.ENBGlobalID == remote && u.S1AssociationEpoch == epoch && u.ENBS1APID == id) ||
			(known && target == remote && generation == epoch && enbID == id)
		for _, old := range u.ObsoleteS1Releases {
			if old != nil && old.ENBAddr == remote && old.AssociationEpoch == epoch && old.ENBS1APID == id {
				conflict = true
				break
			}
		}
		u.Unlock()
		if conflict {
			return fmt.Errorf("target radio connection already owned or awaiting release")
		}
	}
	return nil
}

func markUnsettledHandoverLocked(ue *uecontext.Context) {
	if ue.HOUnsettledTargets == nil {
		ue.HOUnsettledTargets = make(map[string]uecontext.UnsettledHandoverTarget)
	}
	ue.HOUnsettledTargets[ue.HOTargetENBAddr] = uecontext.UnsettledHandoverTarget{Epoch: ue.HOTargetAssociationEpoch, ENBID: ue.HOTargetENBUEID, HasENBID: ue.HOState == uecontext.HOStateExecuting}
}

// A paired completion can settle an allocated target. A previously settled
// pair can subsequently be reused by X2, InitialUE or S1 with the same MME ID.
// Only a release command admitted for the new binding may retire it.
func (s *Server) consumeHandoverTargetRelease(remote string, epoch uint64, mmeID, enbID uint32) bool {
	ue, ok := s.ueManager.GetByMMEID(mmeID)
	if !ok {
		return false
	}
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	old, pending := ue.HOUnsettledTargets[remote]
	pending = pending && old.Epoch == epoch && old.HasENBID && old.ENBID == enbID
	released := handoverTargetWasReleasedLocked(ue, remote, epoch, enbID)
	if (!pending && !released) || !s.associationIsCurrent(remote, epoch) {
		return false
	}
	current := ue.ENBGlobalID == remote && ue.S1AssociationEpoch == epoch && ue.ENBS1APID == enbID
	if current {
		if ue.HOReleaseCommandGeneration != nil && *ue.HOReleaseCommandGeneration == ue.S1BindingGeneration {
			return false // the current binding's normal Release Complete owner handles it
		}
		return true // unsolicited or duplicate, leave both generations untouched
	}
	if pending {
		delete(ue.HOUnsettledTargets, remote)
		if ue.HOReleasedTargets == nil {
			ue.HOReleasedTargets = make(map[string]uecontext.UnsettledHandoverTarget)
		}
		// Bound history to one small record per connected site and UE. Where
		// several IDs have been reused, require command ownership at that site.
		if previous, found := ue.HOReleasedTargets[remote]; found && previous.Epoch == epoch && (!previous.HasENBID || previous.ENBID != enbID) {
			old.HasENBID = false
		}
		ue.HOReleasedTargets[remote] = old
	}
	return true
}

func handoverTargetWasReleasedLocked(ue *uecontext.Context, remote string, epoch uint64, enbID uint32) bool {
	old, ok := ue.HOReleasedTargets[remote]
	return ok && old.Epoch == epoch && (!old.HasENBID || old.ENBID == enbID)
}

func handoverTargetReleaseGuardedLocked(ue *uecontext.Context, remote string, epoch uint64, enbID uint32) bool {
	old, ok := ue.HOUnsettledTargets[remote]
	return (ok && old.Epoch == epoch && old.HasENBID && old.ENBID == enbID) || handoverTargetWasReleasedLocked(ue, remote, epoch, enbID)
}

func (s *Server) reusedHandoverReleaseAdmission(remote string, epoch uint64, mmeID, enbID uint32) func() error {
	if !s.s1HandoverAllowed() {
		return nil
	}
	ue, ok := s.ueManager.GetByMMEID(mmeID)
	if !ok {
		return nil
	}
	ue.Lock()
	generation := ue.S1BindingGeneration
	matches := ue.ENBGlobalID == remote && ue.S1AssociationEpoch == epoch && ue.ENBS1APID == enbID && handoverTargetReleaseGuardedLocked(ue, remote, epoch, enbID)
	ue.Unlock()
	if !matches {
		return nil
	}
	return func() error {
		ue.Lock()
		defer ue.Unlock()
		if ue.S1BindingGeneration != generation || ue.ENBGlobalID != remote || ue.S1AssociationEpoch != epoch || ue.ENBS1APID != enbID {
			return fmt.Errorf("reused UE binding changed before Release Command admission")
		}
		ue.HOReleaseCommandGeneration = &generation
		return nil
	}
}

func (s *Server) handoverWriteAdmission(ue *uecontext.Context, generation uint64, expected uecontext.HOState) func() error {
	return func() error {
		s.s1TupleMutationMu.Lock()
		defer s.s1TupleMutationMu.Unlock()
		s.s1ReplacementMu.Lock()
		defer s.s1ReplacementMu.Unlock()
		ue.Lock()
		defer ue.Unlock()
		sourceReset := s.s1AssociationResetAdmissions[s1AssociationKey{Remote: ue.HOSrcENBAddr, Epoch: ue.HOSrcAssociationEpoch}]
		targetReset := s.s1AssociationResetAdmissions[s1AssociationKey{Remote: ue.HOTargetENBAddr, Epoch: ue.HOTargetAssociationEpoch}]
		if sourceReset != nil || targetReset != nil || ue.HOGeneration != generation || ue.HOState != expected || ue.S1ResetPending || ue.S1TerminalRemovalPending || ue.S1DisconnectPending ||
			!s.associationIsCurrent(ue.HOSrcENBAddr, ue.HOSrcAssociationEpoch) || !s.associationIsCurrent(ue.HOTargetENBAddr, ue.HOTargetAssociationEpoch) {
			return fmt.Errorf("handover changed before radio write")
		}
		target := s.getENB(ue.HOTargetENBAddr)
		if target == nil {
			return fmt.Errorf("target radio registration has ended")
		}
		target.mu.Lock()
		defer target.mu.Unlock()
		if !target.SetupComplete || target.AssociationEpoch != ue.HOTargetAssociationEpoch || target.GlobalENBID.Serialise() != ue.HOTargetGlobalID {
			return fmt.Errorf("target registration changed before radio write")
		}
		return nil
	}
}

func (s *Server) releaseAbortedHandoverTarget(state uecontext.HOState, remote string, epoch uint64, mmeID, enbID uint32) {
	if state == uecontext.HOStatePreparing {
		s.releasePreparingHandover(remote, epoch, mmeID)
		return
	}
	if err := s.sendUEContextReleaseCommandCauseOnAssociation(remote, epoch, mmeID, enbID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled); err != nil {
		s.log.Warn("s1ap: cancelled handover target release failed", zap.Error(err))
	}
}

// Before the target acknowledges preparation, only the MME UE ID exists.
func (s *Server) releasePreparingHandover(target string, epoch uint64, mmeID uint32) {
	w := aper.NewBitWriter()
	w.WriteBits(1, 2) // root CHOICE mME-UE-S1AP-ID
	_ = aper.EncodeConstrainedWholeNumber(w, int64(mmeID), 0, 4294967295)
	msg := pdu.BuildInitiatingMessage(pdu.ProcUEContextRelease, aper.CriticalityReject, []pdu.ProtocolIE{
		{ID: pdu.IEUES1APIDs, Criticality: aper.CriticalityReject, Value: w.Bytes()},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled)},
	})
	if err := s.sendToAssociationConfirmed(target, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Debug("s1ap: target handover cancellation write failed", zap.Error(err))
	}
}
