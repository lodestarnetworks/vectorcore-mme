// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type handoverAssociationRole uint8

const (
	handoverSourceAssociation handoverAssociationRole = iota + 1
	handoverTargetAssociation
)

// beginHandoverCallback pins one exact handover generation and association.
// The callback operation count keeps logical-S1 replacement fenced even if a
// completion clears HOState before its final response has been queued.
func (s *Server) beginHandoverCallback(remoteAddr string, p *pdu.PDU, mmeUEID uint32, role handoverAssociationRole, states ...uecontext.HOState) (*uecontext.Context, uint64, *uecontext.LifetimeLease, func(), bool) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return nil, 0, nil, nil, false
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return nil, 0, nil, nil, false
	}
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	stateOK := false
	for _, state := range states {
		if ue.HOState == state {
			stateOK = true
			break
		}
	}
	associationOK := false
	switch role {
	case handoverSourceAssociation:
		associationOK = ue.HOSrcENBAddr == remoteAddr && ue.HOSrcAssociationEpoch == epoch
	case handoverTargetAssociation:
		associationOK = ue.HOTargetENBAddr == remoteAddr && ue.HOTargetAssociationEpoch == epoch
	}
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
		!ue.S1PathSwitchPending && stateOK && associationOK && s.associationIsCurrent(remoteAddr, epoch)
	generation := ue.HOGeneration
	if valid {
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		lifetime.Release()
		return nil, 0, nil, nil, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		})
	}
	return ue, generation, lifetime, release, true
}

// handleHandoverRequired handles an S1AP Handover Required from the source eNB.
// This is step 1 of the intra-MME S1 handover (TS 23.401 §5.5.1.2).
func (s *Server) handleHandoverRequired(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var enbUEID uint32
	var causeBytes []byte
	var targetIDBytes []byte
	var srcToTgtBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enbUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IECause:
			causeBytes = ie.Value
		case pdu.IETargetID:
			targetIDBytes = ie.Value
		case pdu.IESourceToTargetTransparentContainer:
			srcToTgtBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequired"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)
	inboundAssociationEpoch := s.inboundAssociationEpoch(remoteAddr, p)

	metrics.HandoverTotal.WithLabelValues("preparation", "attempt").Inc()
	if !s.s1HandoverAllowed() {
		log.Debug("s1ap: S1 handover disabled")
		metrics.HandoverTotal.WithLabelValues("preparation", "unsupported").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, inboundAssociationEpoch, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}

	if _, exists := s.ueManager.GetByMMEID(mmeUEID); !exists {
		log.Warn("s1ap: HandoverRequired: UE not found")
		metrics.HandoverTotal.WithLabelValues("preparation", "ue_not_found").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	ue, releaseOperation, ok := s.beginUEAssociatedOperation(remoteAddr, p, mmeUEID, enbUEID)
	if !ok {
		log.Warn("s1ap: HandoverRequired: exact UE binding not found or replacement active")
		metrics.HandoverTotal.WithLabelValues("preparation", "ue_not_found").Inc()
		return
	}
	defer releaseOperation()
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return
	}
	defer lifetime.Release()

	fail := func(reason string) {
		log.Warn("s1ap: S1 handover preparation rejected", zap.String("reason", reason))
		metrics.HandoverTotal.WithLabelValues("preparation", "rejected").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, inboundAssociationEpoch, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
	}
	intraLTE := false
	for _, ie := range ieList {
		if ie.ID == pdu.IEHandoverType {
			intraLTE = bytes.Equal(ie.Value, ies.EncodeHandoverType(0))
		}
	}
	targetID, targetTA, err := ies.DecodeTargetENBID(targetIDBytes)
	if packetErr := validateHandoverFields(ieList, pdu.IEMMEUES1APID, pdu.IEENBS1APID, pdu.IEHandoverType, pdu.IECause, pdu.IETargetID, pdu.IESourceToTargetTransparentContainer); packetErr != nil {
		fail(packetErr.Error())
		return
	}
	if err != nil || !intraLTE || len(srcToTgtBytes) == 0 {
		fail("intra-LTE target and source container required")
		return
	}
	source := s.getENB(remoteAddr)
	targetAddr, found := s.findENBByGlobalID(targetID)
	target := s.getENB(targetAddr)
	if !found || source == nil || target == nil || targetAddr == remoteAddr {
		fail("distinct registered source and target eNBs required")
		return
	}
	source.mu.Lock()
	allowedSource := source.SetupComplete && source.AssociationEpoch == inboundAssociationEpoch && len(source.GlobalENBID.MNC) == 2
	source.mu.Unlock()
	target.mu.Lock()
	targetAssociationEpoch := target.AssociationEpoch
	allowedTarget := target.SetupComplete && target.GlobalENBID.Serialise() == targetID.Serialise() && len(targetID.MNC) == 2 &&
		len(targetTA.MNC) == 2 && handoverTAAdmitted(target.AcceptedTAs, targetTA)
	target.mu.Unlock()
	if !allowedSource || !allowedTarget || !s.associationIsCurrent(targetAddr, targetAssociationEpoch) {
		fail("target tracking area or eNB association not admitted; two-digit MNCs required")
		return
	}
	effectiveAMBR := s.logEffectiveUEAMBR(ue, "handover-request")
	if effectiveAMBR.Downlink == 0 || effectiveAMBR.Uplink == 0 {
		fail("missing subscribed aggregate bit rates")
		return
	}
	s.s1TupleMutationMu.Lock()
	if s.s1AssociationResetAdmissions[s1AssociationKey{Remote: targetAddr, Epoch: targetAssociationEpoch}] != nil ||
		s.s1AssociationResetAdmissions[s1AssociationKey{Remote: remoteAddr, Epoch: inboundAssociationEpoch}] != nil {
		s.s1TupleMutationMu.Unlock()
		fail("source or target Reset in progress")
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	stable, reason := s.s1ReplacementAccessStableLocked(ue)
	for remote, old := range ue.HOUnsettledTargets {
		enb := s.getENB(remote)
		if enb == nil || enb.AssociationEpoch != old.Epoch || !s.associationIsCurrent(remote, old.Epoch) {
			delete(ue.HOUnsettledTargets, remote)
		}
	}
	for remote, old := range ue.HOReleasedTargets {
		enb := s.getENB(remote)
		if enb == nil || enb.AssociationEpoch != old.Epoch || !s.associationIsCurrent(remote, old.Epoch) {
			delete(ue.HOReleasedTargets, remote)
		}
	}
	_, uncertain := ue.HOUnsettledTargets[targetAddr]
	targetBlocked := uncertain || len(ue.HOUnsettledTargets) >= 32
	if targetBlocked || !ownerOK || owner != ue || !lifetime.Valid() || !stable || s.s1Replacements[ue] != nil ||
		ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMConnected || ue.S1BindingState != uecontext.S1BindingActive ||
		ue.S1ResetPending || ue.S1TerminalRemovalPending || ue.S1DisconnectPending || ue.S1ReleasePending ||
		ue.S1PathSwitchPending || ue.S1InitialUEOwnerPending || ue.S1AssociationOperations != 1 || ue.S1DDNDispatchOperations != 0 ||
		ue.ENBGlobalID != remoteAddr || ue.S1AssociationEpoch != inboundAssociationEpoch || ue.ENBS1APID != enbUEID ||
		ue.S1BindingGeneration == ^uint64(0) || ue.HOGeneration == ^uint64(0) || len(ue.UENetworkCapability) < 2 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.s1TupleMutationMu.Unlock()
		if targetBlocked {
			fail("previous target allocation has not settled on this association")
		} else {
			fail("source context unavailable " + reason)
		}
		return
	}
	bearerList, requestedMask, sessionOwners, err := handoverBearerSetLocked(ue)
	nh, nhErr := security.DeriveNH(ue.KASME, ue.NH)
	if err != nil || nhErr != nil || len(ue.NH) != 32 || ue.NCC > 7 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.s1TupleMutationMu.Unlock()
		fail("incomplete bearer or security context")
		return
	}
	ncc := (ue.NCC + 1) % 8
	// Once the request may reach another radio, this NH is spent even if
	// preparation fails or the source cancels the move.
	ue.NH, ue.NCC = nh, ncc
	ueNetCap := append([]byte(nil), ue.UENetworkCapability...)
	accessRestriction := ue.AccessRestrictionData
	servingTAI := emmTAIFromS1AP(&targetTA)
	srcENBAddr, srcENBS1APID := remoteAddr, enbUEID
	ue.HOTargetTAI = *servingTAI
	ue.HOTargetGlobalID = targetID.Serialise()
	ue.HORequestedEBIs = requestedMask
	ue.HORequestBearerList, ue.HORequestSessionOwners = bearerList, sessionOwners
	ue.HOGeneration++
	hoGeneration := ue.HOGeneration
	ue.HOState = uecontext.HOStatePreparing
	ue.HOSrcENBAddr = srcENBAddr
	ue.HOSrcENBS1APID = srcENBS1APID
	ue.HOSrcAssociationEpoch = ue.S1AssociationEpoch
	ue.HOSrcBindingGeneration = ue.S1BindingGeneration
	ue.HOTargetENBAddr = targetAddr
	ue.HOTargetAssociationEpoch = targetAssociationEpoch
	ue.HOSrcToTgtContainer = srcToTgtBytes
	ue.StartTimer("T_HO_PREP", 2*time.Second, func() {
		s.handoverPrepTimeoutOwned(mmeUEID, enbUEID, hoGeneration)
	})
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.s1TupleMutationMu.Unlock()

	if err := s.sendHandoverRequestOnAssociation(ue, hoGeneration, targetAddr, targetAssociationEpoch, mmeUEID, bearerList, effectiveAMBR.Downlink, effectiveAMBR.Uplink, nh, ncc, causeBytes, srcToTgtBytes, ueNetCap, accessRestriction, servingTAI); err != nil {
		log.Warn("s1ap: Handover Request exact write failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "sctp_error").Inc()
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owned := ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStatePreparing && !ue.S1ResetPending && !ue.S1DisconnectPending && !ue.S1TerminalRemovalPending
		if owned {
			ue.StopTimer("T_HO_PREP")
			markUnsettledHandoverLocked(ue)
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if !owned {
			return
		}
		s.releasePreparingHandover(targetAddr, targetAssociationEpoch, mmeUEID)
		s.sendHandoverPrepFailureOnAssociation(srcENBAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, srcENBS1APID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
	}
}

// handleHandoverRequestAck handles S1AP Handover Request Acknowledge from the target eNB.
// This is step 3 — complete preparation phase, send Handover Command to source.
func (s *Server) handleHandoverRequestAck(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var tgtENBUEID uint32
	var admittedListBytes []byte
	var tgtToSrcBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			tgtENBUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IEERABAdmittedList:
			admittedListBytes = ie.Value
		case pdu.IETargetToSourceTransparentContainer:
			tgtToSrcBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequestAck"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("tgt_enb_ue_id", tgtENBUEID),
	)

	ue, hoGeneration, _, releaseOperation, ok := s.beginHandoverCallback(remoteAddr, p, mmeUEID, handoverTargetAssociation, uecontext.HOStatePreparing)
	if !ok {
		log.Warn("s1ap: HandoverRequestAck: stale generation or association")
		return
	}
	defer releaseOperation()

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	srcAddr := ue.HOSrcENBAddr
	srcEpoch := ue.HOSrcAssociationEpoch
	srcENBUEID := ue.HOSrcENBS1APID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing {
		log.Warn("s1ap: HandoverRequestAck: UE not in HOStatePreparing", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverRequestAck: unexpected sender",
			zap.String("expected", tgtAddr))
		return
	}

	admitted, mask, err := parseHandoverAdmittedBearers(admittedListBytes)
	ue.Lock()
	expectedMask := ue.HORequestedEBIs
	ue.Unlock()
	rejectAck := func(reason error) {
		log.Warn("s1ap: target handover allocation rejected", zap.Error(reason))
		ue.Lock()
		owned := ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStatePreparing && !ue.S1ResetPending && !ue.S1DisconnectPending && !ue.S1TerminalRemovalPending
		if owned {
			ue.StopTimer("T_HO_PREP")
			markUnsettledHandoverLocked(ue)
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		if owned {
			metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()
			s.releasePreparingHandover(tgtAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID)
			s.sendHandoverPrepFailureOnAssociation(srcAddr, srcEpoch, mmeUEID, srcENBUEID, ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		}
	}
	if packetErr := validateHandoverFields(ieList, pdu.IEMMEUES1APID, pdu.IEENBS1APID, pdu.IEERABAdmittedList, pdu.IETargetToSourceTransparentContainer); packetErr != nil {
		rejectAck(packetErr)
		return
	}
	if err != nil || mask != expectedMask || len(tgtToSrcBytes) == 0 {
		rejectAck(fmt.Errorf("expected bearer mask %x, received %x, container length %d: %v", expectedMask, mask, len(tgtToSrcBytes), err))
		return
	}
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	unlockTuple, err := s.lockS1TupleMutation(ue, remoteAddr, epoch, tgtENBUEID)
	if err != nil {
		rejectAck(err)
		return
	}
	if err := s.checkHandoverTargetTupleLocked(remoteAddr, epoch, tgtENBUEID); err != nil {
		unlockTuple()
		rejectAck(err)
		return
	}
	if !s.associationIsCurrent(remoteAddr, epoch) {
		unlockTuple()
		return
	}
	ue.Lock()
	if ue.HOGeneration != hoGeneration || ue.HOState != uecontext.HOStatePreparing || ue.S1ResetPending || ue.S1DisconnectPending || ue.S1TerminalRemovalPending ||
		ue.HOTargetENBAddr != remoteAddr || ue.HOTargetAssociationEpoch != s.inboundAssociationEpoch(remoteAddr, p) {
		ue.Unlock()
		unlockTuple()
		return
	}
	if !handoverSessionsUnchangedLocked(ue) {
		ue.Unlock()
		unlockTuple()
		rejectAck(fmt.Errorf("source bearer or gateway changed since S1 preparation"))
		return
	}
	ue.StopTimer("T_HO_PREP")
	ue.HOTargetENBUEID = tgtENBUEID
	reservation := handoverTargetReservation{mmeID: mmeUEID, generation: hoGeneration}
	key := releasedTemporaryS1Key{Remote: remoteAddr, Epoch: epoch, ENBID: tgtENBUEID}
	if _, occupied := s.handoverTargets.LoadOrStore(key, reservation); occupied {
		ue.Unlock()
		unlockTuple()
		rejectAck(fmt.Errorf("target identifier reserved"))
		return
	}
	ue.HOReleaseTargetReservation = func() { s.handoverTargets.CompareAndDelete(key, reservation) }
	ue.HOAdmitted = admitted
	ue.HOTargetENBU_TEID = admitted[0].TEID
	ue.HOTargetENBU_IP = admitted[0].IP
	ue.HOState = uecontext.HOStateExecuting
	ue.StartTimer("T_HO_EXEC", 10*time.Second, func() {
		s.handoverExecTimeoutOwned(mmeUEID, tgtAddr, tgtENBUEID, hoGeneration)
	})
	ue.Unlock()

	unlockTuple()

	if err := s.sendHandoverCommandOnAssociation(ue, hoGeneration, srcAddr, srcEpoch, mmeUEID, srcENBUEID, tgtToSrcBytes); err != nil {
		log.Warn("s1ap: Handover Command exact write failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "sctp_error").Inc()
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owned := ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStateExecuting && !ue.S1ResetPending && !ue.S1DisconnectPending && !ue.S1TerminalRemovalPending
		if owned {
			ue.StopTimer("T_HO_EXEC")
			markUnsettledHandoverLocked(ue)
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if !owned {
			return
		}
		if releaseErr := s.sendUEContextReleaseCommandCauseOnAssociation(tgtAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, tgtENBUEID,
			ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified); releaseErr != nil {
			log.Warn("s1ap: failed to release target after Handover Command write failure", zap.Error(releaseErr))
		}
		return
	}
	metrics.HandoverTotal.WithLabelValues("preparation", "success").Inc()
}

// handleHandoverRequestFailure handles S1AP Handover Request Failure (target rejected).
func (s *Server) handleHandoverRequestFailure(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	if err := validateHandoverFields(ieList, pdu.IEMMEUES1APID, pdu.IECause); err != nil {
		s.log.Warn("s1ap: invalid handover message", zap.Error(err))
		return
	}
	var mmeUEID uint32

	for _, ie := range ieList {
		if ie.ID == pdu.IEMMEUES1APID {
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequestFailure"),
		zap.Uint32("mme_ue_id", mmeUEID),
	)

	ue, hoGeneration, _, releaseOperation, ok := s.beginHandoverCallback(remoteAddr, p, mmeUEID, handoverTargetAssociation, uecontext.HOStatePreparing)
	if !ok {
		log.Warn("s1ap: HandoverRequestFailure: stale generation or association")
		return
	}
	defer releaseOperation()

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	srcAddr := ue.HOSrcENBAddr
	srcENBUEID := ue.HOSrcENBS1APID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing {
		log.Warn("s1ap: HandoverRequestFailure: UE not in HOStatePreparing")
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverRequestFailure: unexpected sender")
		return
	}

	log.Info("s1ap: HandoverRequestFailure: sending Prep Failure to source")
	metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()

	ue.Lock()
	if ue.HOGeneration != hoGeneration || ue.HOState != uecontext.HOStatePreparing {
		ue.Unlock()
		return
	}
	ue.StopTimer("T_HO_PREP")
	srcEpoch := ue.HOSrcAssociationEpoch
	clearHandoverStateLocked(ue)
	ue.Unlock()

	s.sendHandoverPrepFailureOnAssociation(srcAddr, srcEpoch, mmeUEID, srcENBUEID,
		ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled))
}

// handleHandoverCancel handles S1AP Handover Cancel from the source eNB
// (TS 23.401 §5.5.1.2.4). The source eNB can cancel at any point between
// sending Handover Required and the UE completing the move, i.e. while the
// UE context is in HOStatePreparing or HOStateExecuting. The MME tears down
// whatever it has set up so far (releasing the target eNB's UE context if a
// Handover Request was already sent) and acknowledges the cancellation.
func (s *Server) handleHandoverCancel(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	if err := validateHandoverFields(ieList, pdu.IEMMEUES1APID, pdu.IEENBS1APID, pdu.IECause); err != nil {
		s.log.Warn("s1ap: invalid handover message", zap.Error(err))
		return
	}
	var mmeUEID uint32
	var enbUEID uint32
	var causeBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enbUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IECause:
			causeBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverCancel"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)

	ue, hoGeneration, _, releaseOperation, ok := s.beginHandoverCallback(remoteAddr, p, mmeUEID, handoverSourceAssociation, uecontext.HOStatePreparing, uecontext.HOStateExecuting)
	if !ok {
		log.Warn("s1ap: HandoverCancel: stale generation or association")
		return
	}
	defer releaseOperation()

	ue.Lock()
	hoState := ue.HOState
	srcAddr := ue.HOSrcENBAddr
	sourceENBID := ue.HOSrcENBS1APID
	tgtAddr := ue.HOTargetENBAddr
	tgtENBUEID := ue.HOTargetENBUEID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing && hoState != uecontext.HOStateExecuting {
		log.Warn("s1ap: HandoverCancel: UE not in an active handover", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != srcAddr || sourceENBID != enbUEID {
		log.Warn("s1ap: HandoverCancel: unexpected sender", zap.String("ue_src_enb_addr", srcAddr))
		return
	}

	log.Info("s1ap: HandoverCancel: tearing down handover", zap.String("cause_hex", fmt.Sprintf("%x", causeBytes)))
	metrics.HandoverTotal.WithLabelValues("preparation", "cancelled").Inc()

	ue.Lock()
	if ue.HOGeneration != hoGeneration || (ue.HOState != uecontext.HOStatePreparing && ue.HOState != uecontext.HOStateExecuting) {
		ue.Unlock()
		return
	}
	ue.StopTimer("T_HO_PREP")
	ue.StopTimer("T_HO_EXEC")
	tgtEpoch := ue.HOTargetAssociationEpoch
	srcEpoch := ue.HOSrcAssociationEpoch
	hoState, tgtENBUEID = ue.HOState, ue.HOTargetENBUEID
	markUnsettledHandoverLocked(ue)
	clearHandoverStateLocked(ue)
	ue.Unlock()

	if hoState == uecontext.HOStatePreparing {
		s.releasePreparingHandover(tgtAddr, tgtEpoch, mmeUEID)
	} else if tgtAddr != "" {
		if err := s.sendUEContextReleaseCommandCauseOnAssociation(tgtAddr, tgtEpoch, mmeUEID, tgtENBUEID,
			ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled); err != nil {
			log.Warn("s1ap: HandoverCancel target release failed", zap.Error(err))
		}
	}

	s.sendHandoverCancelAcknowledgeOnAssociation(remoteAddr, srcEpoch, mmeUEID, enbUEID)
}

// sendHandoverCancelAcknowledge sends S1AP Handover Cancel Acknowledge to the source eNB.
func (s *Server) sendHandoverCancelAcknowledge(enbAddr string, mmeUEID, enbUEID uint32) {
	s.sendHandoverCancelAcknowledgeOnAssociation(enbAddr, 0, mmeUEID, enbUEID)
}

func (s *Server) sendHandoverCancelAcknowledgeOnAssociation(enbAddr string, epoch uint64, mmeUEID, enbUEID uint32) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
	}
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverCancel, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmed(enbAddr, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Warn("s1ap: Handover Cancel Acknowledge write failed",
			zap.String("remote", enbAddr), zap.Uint64("association_epoch", epoch), zap.Error(err))
		return
	}
	metrics.S1APMessagesTotal.WithLabelValues("HandoverCancelAcknowledge", "outbound", "sent").Inc()
}

// handleENBStatusTransfer handles S1AP eNB Status Transfer from the source
// eNB (TS 23.401 §5.5.1.2.2 step 10, TS 36.413 §9.1.5.13). It carries the
// PDCP/HFN status for E-RABs needing PDCP status preservation as an opaque,
// eNB-generated transparent container — the MME never parses it, only
// relays it to the target eNB as MME Status Transfer. The source eNB may
// omit sending this entirely if no E-RAB needs PDCP status preservation,
// so its absence is normal, not an error.
func (s *Server) handleENBStatusTransfer(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	if err := validateHandoverFields(ieList, pdu.IEMMEUES1APID, pdu.IEENBS1APID, pdu.IEENBStatusTransferTransparentContainer); err != nil {
		s.log.Warn("s1ap: invalid handover message", zap.Error(err))
		return
	}
	var mmeUEID uint32
	var container []byte
	var enbUEID uint32

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enbUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IEENBStatusTransferTransparentContainer:
			container = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "ENBStatusTransfer"),
		zap.Uint32("mme_ue_id", mmeUEID),
	)

	ue, hoGeneration, _, releaseOperation, ok := s.beginHandoverCallback(remoteAddr, p, mmeUEID, handoverSourceAssociation, uecontext.HOStateExecuting)
	if !ok {
		log.Warn("s1ap: ENBStatusTransfer: stale generation or association")
		return
	}
	defer releaseOperation()

	ue.Lock()
	srcAddr := ue.HOSrcENBAddr
	tgtAddr := ue.HOTargetENBAddr
	tgtENBUEID := ue.HOTargetENBUEID
	tgtEpoch := ue.HOTargetAssociationEpoch
	sourceID := ue.HOSrcENBS1APID
	currentGeneration := ue.HOGeneration
	ue.Unlock()
	if currentGeneration != hoGeneration || sourceID != enbUEID {
		return
	}

	if remoteAddr != srcAddr {
		log.Warn("s1ap: ENBStatusTransfer: unexpected sender", zap.String("ue_src_enb_addr", srcAddr))
		return
	}
	if tgtAddr == "" {
		log.Warn("s1ap: ENBStatusTransfer: no target eNB known for this UE")
		return
	}

	log.Info("s1ap: ENBStatusTransfer: relaying to target as MMEStatusTransfer")
	s.sendMMEStatusTransferOnAssociation(tgtAddr, tgtEpoch, mmeUEID, tgtENBUEID, container, s.handoverWriteAdmission(ue, hoGeneration, uecontext.HOStateExecuting))
}

func (s *Server) sendMMEStatusTransferOnAssociation(enbAddr string, epoch uint64, mmeUEID, enbUEID uint32, container []byte, admit func() error) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEENBStatusTransferTransparentContainer, Criticality: aper.CriticalityReject, Value: container},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcMMEStatusTransfer, aper.CriticalityIgnore, ieList)
	if err := s.sendToAssociationConfirmedWithFIFOAdmissionAndCommit(enbAddr, epoch, msg, s1ReplacementSCTPWriteTimeout, admit, nil); err != nil {
		s.log.Warn("s1ap: MME Status Transfer write failed",
			zap.String("remote", enbAddr), zap.Uint64("association_epoch", epoch), zap.Error(err))
		return
	}
	metrics.S1APMessagesTotal.WithLabelValues("MMEStatusTransfer", "outbound", "sent").Inc()
}

// handleHandoverNotify handles S1AP Handover Notify from the target eNB.
// The UE has arrived at the target. Commit the S11 path update and release the source.
func (s *Server) handleHandoverNotify(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var tgtENBUEID uint32

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			tgtENBUEID, _ = ies.DecodeENBUEApID(ie.Value)
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverNotify"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("tgt_enb_ue_id", tgtENBUEID),
	)

	metrics.HandoverTotal.WithLabelValues("execution", "attempt").Inc()
	if !s.s1HandoverAllowed() {
		// Without a handover owner, these numeric IDs may already have been reused.
		log.Debug("s1ap: ignoring Handover Notify while S1 handover is disabled")
		metrics.HandoverTotal.WithLabelValues("execution", "unsupported").Inc()
		return
	}

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	req, generation, err := handoverNotifyRequest(ue, remoteAddr, epoch, tgtENBUEID, ieList)
	if err != nil {
		log.Warn("s1ap: handover notification rejected", zap.Error(err))
		return
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return
	}
	// A very fast target can notify before the source command or status transfer
	// callback has left. Join that operation, then repeat every ownership check.
	deadline := time.NewTimer(s.associationHandoffTimeout())
	defer deadline.Stop()
	for {
		_, sends, err := s.reserveMobilityPathSwitch(ue, lifetime, remoteAddr, epoch, req, generation)
		if err == nil {
			s.dispatchPathUpdates(mmeUEID, sends)
			return
		}
		if busy, ok := err.(handoverCallbacksBusy); ok {
			select {
			case <-busy.drained:
				continue
			case <-deadline.C:
			}
		}
		lifetime.Release()
		log.Warn("s1ap: handover path update rejected", zap.Error(err))
		return
	}
}

// handoverPrepTimeout fires when T_HO_PREP expires. Sends Prep Failure to source and clears HO state.
func (s *Server) handoverPrepTimeout(mmeUEID, srcENBUEID uint32) {
	s.handoverPrepTimeoutOwned(mmeUEID, srcENBUEID, 0)
}

func (s *Server) handoverPrepTimeoutOwned(mmeUEID, srcENBUEID uint32, generation uint64) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return
	}
	if s.afterHandoverTimeoutLifetimeAcquire != nil {
		s.afterHandoverTimeoutLifetimeAcquire(ue, generation)
	}

	// Timer.Stop may lose to a callback which has already started. Claim the
	// exact handover generation under the same replacementMu -> UE order used
	// by collision reservation, and keep an operation token until the exact
	// association response has been submitted.
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
		ue.HOState == uecontext.HOStatePreparing && (generation == 0 || ue.HOGeneration == generation) &&
		ue.HOSrcENBS1APID == srcENBUEID
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return
	}
	srcAddr := ue.HOSrcENBAddr
	srcEpoch := ue.HOSrcAssociationEpoch
	tgtAddr, tgtEpoch := ue.HOTargetENBAddr, ue.HOTargetAssociationEpoch
	markUnsettledHandoverLocked(ue)
	clearHandoverStateLocked(ue)
	ue.S1AssociationOperations++
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	defer s.finishUEAssociationOperationWithLifetime(ue, lifetime)
	if !lifetime.Valid() {
		return
	}

	s.log.Warn("s1ap: T_HO_PREP expired, sending Prep Failure",
		zap.Uint32("mme_ue_id", mmeUEID))
	metrics.HandoverTotal.WithLabelValues("preparation", "timeout").Inc()

	s.releasePreparingHandover(tgtAddr, tgtEpoch, mmeUEID)
	s.sendHandoverPrepFailureOnAssociation(srcAddr, srcEpoch, mmeUEID, srcENBUEID,
		ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
}

// handoverExecTimeout fires when T_HO_EXEC expires. Releases the target eNB UE context.
func (s *Server) handoverExecTimeout(mmeUEID uint32, tgtAddr string, tgtENBUEID uint32) {
	s.handoverExecTimeoutOwned(mmeUEID, tgtAddr, tgtENBUEID, 0)
}

func (s *Server) handoverExecTimeoutOwned(mmeUEID uint32, tgtAddr string, tgtENBUEID uint32, generation uint64) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return
	}
	if s.afterHandoverTimeoutLifetimeAcquire != nil {
		s.afterHandoverTimeoutLifetimeAcquire(ue, generation)
	}

	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
		ue.HOState == uecontext.HOStateExecuting && (generation == 0 || ue.HOGeneration == generation) &&
		ue.HOTargetENBAddr == tgtAddr && ue.HOTargetENBUEID == tgtENBUEID
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return
	}
	tgtEpoch := ue.HOTargetAssociationEpoch
	markUnsettledHandoverLocked(ue)
	clearHandoverStateLocked(ue)
	ue.S1AssociationOperations++
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	defer s.finishUEAssociationOperationWithLifetime(ue, lifetime)
	if !lifetime.Valid() {
		return
	}

	s.log.Warn("s1ap: T_HO_EXEC expired, releasing target eNB UE context",
		zap.Uint32("mme_ue_id", mmeUEID))
	metrics.HandoverTotal.WithLabelValues("execution", "timeout").Inc()

	if err := s.sendUEContextReleaseCommandCauseOnAssociation(tgtAddr, tgtEpoch, mmeUEID, tgtENBUEID,
		ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified); err != nil {
		s.log.Warn("s1ap: timed-out handover target release failed", zap.Error(err))
	}
}

func clearHandoverStateLocked(ue *uecontext.Context) {
	if ue.HOReleaseTargetReservation != nil {
		ue.HOReleaseTargetReservation()
		ue.HOReleaseTargetReservation = nil
	}
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOSrcAssociationEpoch = 0
	ue.HOSrcBindingGeneration = 0
	ue.HOTargetENBAddr = ""
	ue.HOTargetAssociationEpoch = 0
	ue.HOTargetENBUEID = 0
	ue.HOTargetENBU_TEID = 0
	ue.HOTargetENBU_IP = nil
	ue.HOSrcToTgtContainer = nil
	ue.HOAdmitted = nil
	ue.HORequestedEBIs = 0
	ue.HORequestBearerList, ue.HORequestSessionOwners = nil, nil
	ue.HOTargetTAI = emm.TAI{}
	ue.HOTargetGlobalID = ""
}

func (s *Server) sendHandoverRequestOnAssociation(
	ue *uecontext.Context, generation uint64,
	targetAddr string,
	targetEpoch uint64,
	mmeUEID uint32,
	erabListValue []byte,
	ueAMBRDown uint64,
	ueAMBRUp uint64,
	nh []byte,
	ncc uint8,
	causeBytes []byte,
	srcToTgt []byte,
	ueNetCap []byte,
	accessRestriction gateway.AccessRestrictionData,
	servingTAI *emm.TAI,
) error {
	if causeBytes == nil {
		causeBytes = ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
	}

	secCtxValue := encodeSecurityContextIE(nh, ncc)

	if len(ueNetCap) < 2 {
		return fmt.Errorf("missing UE security capabilities")
	}
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)}, // intralte
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeBytes},
		{ID: pdu.IEUEAggregateMaxBitrate, Criticality: aper.CriticalityReject, Value: ies.EncodeUEAggregateMaxBitrate(ueAMBRDown, ueAMBRUp)},
		{ID: pdu.IEERABToBeSetupListHOReq, Criticality: aper.CriticalityReject, Value: erabListValue},
		{ID: pdu.IESourceToTargetTransparentContainer, Criticality: aper.CriticalityReject, Value: srcToTgt},
		{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityReject, Value: ies.EncodeUESecurityCapabilities(ueNetCap[0], ueNetCap[1])},
		{ID: pdu.IESecurityContext, Criticality: aper.CriticalityReject, Value: secCtxValue},
	}
	// Handover Restriction List (TS 36.413 §9.2.1.22): carry the HSS's
	// NR-as-secondary-RAT-in-E-UTRAN restriction to the target eNB so it
	// doesn't add an NR SCG for a UE that's moving under an active
	// restriction.
	if servingTAI != nil && accessRestriction.NRAsSecondaryRATInEUTRANNotAllowed() {
		ieList = append(ieList, pdu.ProtocolIE{
			ID:          pdu.IEHandoverRestrictionList,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeHandoverRestrictionList(servingTAI.PLMN, true),
		})
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcHandoverResourceAllocation, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmedWithAdmissionAndCommit(targetAddr, targetEpoch, msg, s1ReplacementSCTPWriteTimeout, s.handoverWriteAdmission(ue, generation, uecontext.HOStatePreparing), nil); err != nil {
		return err
	}
	metrics.S1APMessagesTotal.WithLabelValues("HandoverRequest", "outbound", "sent").Inc()
	return nil
}

func (s *Server) sendHandoverCommandOnAssociation(ue *uecontext.Context, generation uint64, srcAddr string, epoch uint64, mmeUEID, srcENBUEID uint32, tgtToSrc []byte) error {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(srcENBUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)},
		{ID: pdu.IETargetToSourceTransparentContainer, Criticality: aper.CriticalityReject, Value: tgtToSrc},
	}
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverPreparation, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmedWithAdmissionAndCommit(srcAddr, epoch, msg, s1ReplacementSCTPWriteTimeout, s.handoverWriteAdmission(ue, generation, uecontext.HOStateExecuting), nil); err != nil {
		return err
	}
	metrics.S1APMessagesTotal.WithLabelValues("HandoverCommand", "outbound", "sent").Inc()
	return nil
}

// sendHandoverPrepFailure sends S1AP Handover Preparation Failure to the source eNB.
func (s *Server) sendHandoverPrepFailure(srcAddr string, mmeUEID, srcENBUEID uint32, causeBytes []byte) {
	s.sendHandoverPrepFailureOnAssociation(srcAddr, 0, mmeUEID, srcENBUEID, causeBytes)
}

func (s *Server) sendHandoverPrepFailureOnAssociation(srcAddr string, epoch uint64, mmeUEID, srcENBUEID uint32, causeBytes []byte) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(srcENBUEID)},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeBytes},
	}
	msg := pdu.BuildUnsuccessfulOutcome(pdu.ProcHandoverPreparation, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmed(srcAddr, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Warn("s1ap: Handover Preparation Failure write failed",
			zap.String("remote", srcAddr), zap.Uint64("association_epoch", epoch), zap.Error(err))
		return
	}
	metrics.S1APMessagesTotal.WithLabelValues("HandoverPrepFailure", "outbound", "sent").Inc()
}
