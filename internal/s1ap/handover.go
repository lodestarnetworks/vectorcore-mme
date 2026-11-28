// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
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
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		!ue.S1PathSwitchPending && stateOK && associationOK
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
	if !s.s1AccessMobilityAllowed() {
		log.Warn("s1ap: S1 handover is fail-closed in .21 pending exact S11 ownership")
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

	ue.Lock()
	emmState := ue.EMMState
	ecmState := ue.ECMState
	sgwcTEID := ue.SGWC_TEID
	defaultEBI := ue.DefaultEBI
	srcENBAddr := ue.ENBGlobalID
	srcENBS1APID := ue.ENBS1APID
	hoState := ue.HOState
	nh := append([]byte(nil), ue.NH...)
	ncc := ue.NCC
	sgwuTEID := ue.SGWU_TEID
	sgwuIP := append([]byte(nil), ue.SGWU_IP...)
	ueNetCap := ue.UENetworkCapability
	intAlg := ue.IntAlg
	encAlg := ue.EncAlg
	apn := ue.APN
	apnCfg, haveAPNCfg := subscriberAPNConfigForResumeLocked(ue, ue.APN)
	accessRestriction := ue.AccessRestrictionData
	servingTAI := ue.TAI
	ue.Unlock()

	if emmState != emm.StateRegistered {
		log.Warn("s1ap: HandoverRequired: UE not EMM-REGISTERED", zap.Stringer("emm_state", emmState))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if ecmState != emm.ECMConnected {
		log.Warn("s1ap: HandoverRequired: UE not ECM-CONNECTED")
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if sgwcTEID == 0 || defaultEBI == 0 {
		log.Warn("s1ap: HandoverRequired: no active bearer")
		metrics.HandoverTotal.WithLabelValues("preparation", "no_bearer").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if srcENBAddr != remoteAddr {
		log.Warn("s1ap: HandoverRequired: remote addr does not match UE source eNB",
			zap.String("ue_enb_addr", srcENBAddr))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if hoState != uecontext.HOStateNone {
		log.Warn("s1ap: HandoverRequired: UE already in handover", zap.Uint8("ho_state", uint8(hoState)))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	effectiveAMBR := s.logEffectiveUEAMBR(ue, "handover-request")
	if effectiveAMBR.Downlink == 0 || effectiveAMBR.Uplink == 0 {
		log.Warn("s1ap: HandoverRequired: missing UE AMBR",
			zap.Uint64("ue_ambr_down", effectiveAMBR.Downlink),
			zap.Uint64("ue_ambr_up", effectiveAMBR.Uplink))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if !haveAPNCfg {
		log.Warn("s1ap: HandoverRequired: missing subscriber APN policy",
			zap.String("apn", apn))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if missing := validateSubscriberAPNPolicy(&apnCfg); len(missing) != 0 {
		log.Warn("s1ap: HandoverRequired: incomplete subscriber APN policy",
			zap.String("apn", apn),
			zap.Strings("missing_fields", missing))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}

	targetGlobalID, err := decodeTargetID(targetIDBytes)
	if err != nil {
		log.Warn("s1ap: HandoverRequired: TargetID decode failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_target_enb").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownTargetID))
		return
	}

	targetAddr, found := s.findENBByGlobalID(targetGlobalID)
	if !found {
		log.Warn("s1ap: HandoverRequired: target eNB not found",
			zap.String("target_global_enb_id", targetGlobalID.Serialise()))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_target_enb").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownTargetID))
		return
	}
	targetENB := s.getENB(targetAddr)
	if targetENB == nil {
		log.Warn("s1ap: HandoverRequired: target eNB association disappeared")
		metrics.HandoverTotal.WithLabelValues("preparation", "no_target_enb").Inc()
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownTargetID))
		return
	}
	targetAssociationEpoch := targetENB.AssociationEpoch

	log = log.With(zap.String("target_addr", targetAddr))
	log.Info("s1ap: HandoverRequired: sending Handover Request to target")

	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	if !ownerOK || owner != ue || !lifetime.Valid() || s.s1Replacements[ue] != nil ||
		ue.S1ResetPending || ue.S1TerminalRemovalPending ||
		ue.S1PathSwitchPending || ue.HOState != uecontext.HOStateNone ||
		ue.ENBGlobalID != srcENBAddr || ue.S1AssociationEpoch != s.inboundAssociationEpoch(remoteAddr, p) ||
		ue.ENBS1APID != srcENBS1APID || ue.S1BindingGeneration == ^uint64(0) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		log.Warn("s1ap: HandoverRequired: ownership changed before handover reservation")
		s.sendHandoverPrepFailureOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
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

	b := &BearerInfo{
		EBI:                     defaultEBI,
		QCI:                     apnCfg.QCI,
		ARPPriority:             apnCfg.ARPPriority,
		PreemptionCapability:    apnCfg.PreemptionCapability,
		PreemptionVulnerability: apnCfg.PreemptionVulnerability,
		SGWU_TEID:               sgwuTEID,
		SGWU_IP:                 sgwuIP,
	}
	if err := s.sendHandoverRequestOnAssociation(targetAddr, targetAssociationEpoch, mmeUEID, b, effectiveAMBR.Downlink, effectiveAMBR.Uplink, nh, ncc, causeBytes, srcToTgtBytes, ueNetCap, intAlg, encAlg, accessRestriction, servingTAI); err != nil {
		log.Warn("s1ap: Handover Request exact write failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "sctp_error").Inc()
		s.s1ReplacementMu.Lock()
		ue.Lock()
		if ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStatePreparing {
			ue.StopTimer("T_HO_PREP")
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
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

	ebi, teid, ip, err := decodeERABAdmittedList(admittedListBytes)
	if err != nil {
		log.Warn("s1ap: HandoverRequestAck: E-RABAdmittedList decode failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()
		ue.Lock()
		if ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStatePreparing {
			ue.StopTimer("T_HO_PREP")
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		s.sendHandoverPrepFailureOnAssociation(srcAddr, srcEpoch, mmeUEID, srcENBUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}

	log.Info("s1ap: HandoverRequestAck: sending Handover Command",
		zap.Uint8("ebi", ebi), zap.Uint32("tgt_teid", teid), zap.Stringer("tgt_ip", ip))

	ue.Lock()
	if ue.HOGeneration != hoGeneration || ue.HOState != uecontext.HOStatePreparing ||
		ue.HOTargetENBAddr != remoteAddr || ue.HOTargetAssociationEpoch != s.inboundAssociationEpoch(remoteAddr, p) {
		ue.Unlock()
		return
	}
	ue.StopTimer("T_HO_PREP")
	ue.HOTargetENBUEID = tgtENBUEID
	ue.HOTargetENBU_TEID = teid
	ue.HOTargetENBU_IP = append(net.IP(nil), ip...)
	ue.HOState = uecontext.HOStateExecuting
	ue.StartTimer("T_HO_EXEC", 10*time.Second, func() {
		s.handoverExecTimeoutOwned(mmeUEID, tgtAddr, tgtENBUEID, hoGeneration)
	})
	ue.Unlock()

	if err := s.sendHandoverCommandOnAssociation(srcAddr, srcEpoch, mmeUEID, srcENBUEID, tgtToSrcBytes); err != nil {
		log.Warn("s1ap: Handover Command exact write failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "sctp_error").Inc()
		s.s1ReplacementMu.Lock()
		ue.Lock()
		if ue.HOGeneration == hoGeneration && ue.HOState == uecontext.HOStateExecuting {
			ue.StopTimer("T_HO_EXEC")
			clearHandoverStateLocked(ue)
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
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
	tgtAddr := ue.HOTargetENBAddr
	tgtENBUEID := ue.HOTargetENBUEID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing && hoState != uecontext.HOStateExecuting {
		log.Warn("s1ap: HandoverCancel: UE not in an active handover", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != srcAddr {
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
	clearHandoverStateLocked(ue)
	ue.Unlock()

	if tgtAddr != "" {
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
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverCancel, aper.CriticalityIgnore, ieList)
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
	var mmeUEID uint32
	var container []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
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
	currentGeneration := ue.HOGeneration
	ue.Unlock()
	if currentGeneration != hoGeneration {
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
	s.sendMMEStatusTransferOnAssociation(tgtAddr, tgtEpoch, mmeUEID, tgtENBUEID, container)
}

// sendMMEStatusTransfer sends S1AP MME Status Transfer to the target eNB,
// relaying the PDCP/HFN transparent container received from the source eNB
// unmodified.
func (s *Server) sendMMEStatusTransfer(enbAddr string, mmeUEID, enbUEID uint32, container []byte) {
	s.sendMMEStatusTransferOnAssociation(enbAddr, 0, mmeUEID, enbUEID, container)
}

func (s *Server) sendMMEStatusTransferOnAssociation(enbAddr string, epoch uint64, mmeUEID, enbUEID uint32, container []byte) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEENBStatusTransferTransparentContainer, Criticality: aper.CriticalityReject, Value: container},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcMMEStatusTransfer, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmed(enbAddr, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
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
	if !s.s1AccessMobilityAllowed() {
		// `.21` never creates a handover owner, so a Notify cannot be safely
		// associated with a current logical S1 connection. Consume it without a
		// release: numeric UE IDs may already have been reused by the peer.
		log.Warn("s1ap: orphan Handover Notify consumed because S1 handover is fail-closed in .21")
		metrics.HandoverTotal.WithLabelValues("execution", "unsupported").Inc()
		return
	}

	ue, hoGeneration, _, releaseOperation, ok := s.beginHandoverCallback(remoteAddr, p, mmeUEID, handoverTargetAssociation, uecontext.HOStateExecuting)
	if !ok {
		log.Warn("s1ap: HandoverNotify: stale generation or association")
		metrics.HandoverTotal.WithLabelValues("execution", "ue_not_found").Inc()
		return
	}

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	newTEID := ue.HOTargetENBU_TEID
	newIP := append(net.IP(nil), ue.HOTargetENBU_IP...)
	currentGeneration := ue.HOGeneration
	ue.Unlock()

	if hoState != uecontext.HOStateExecuting || currentGeneration != hoGeneration {
		log.Warn("s1ap: HandoverNotify: UE not in HOStateExecuting", zap.Uint8("ho_state", uint8(hoState)))
		releaseOperation()
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverNotify: unexpected sender", zap.String("expected", tgtAddr))
		releaseOperation()
		return
	}

	ue.Lock()
	ue.StopTimer("T_HO_EXEC")
	ue.Unlock()

	log.Info("s1ap: HandoverNotify: sending Modify Bearer Request",
		zap.Uint32("new_teid", newTEID), zap.Stringer("new_ip", newIP))
	owner, mbr, ownerErr := s.publishHandoverMBR(ue, remoteAddr, tgtENBUEID)
	if ownerErr != nil {
		log.Warn("s1ap: HandoverNotify: access owner rejected", zap.Error(ownerErr))
		metrics.HandoverTotal.WithLabelValues("execution", "s11_error").Inc()
		s.handoverExecTimeout(mmeUEID, tgtAddr, tgtENBUEID)
		return
	}

	go func() {
		if err := s.s11.SendMBR(mmeUEID, mbr); err != nil {
			log.Warn("s1ap: HandoverNotify: MBR failed", zap.Error(err))
			s.HandleMBRResult(mmeUEID, owner.CorrelationID, nil, err)
		}
	}()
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
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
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
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		ue.HOState == uecontext.HOStateExecuting && (generation == 0 || ue.HOGeneration == generation) &&
		ue.HOTargetENBAddr == tgtAddr && ue.HOTargetENBUEID == tgtENBUEID
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return
	}
	tgtEpoch := ue.HOTargetAssociationEpoch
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
}

// decodeTargetID decodes the TargetID IE value to a GlobalENBID.
//
// Wire format for TargeteNB-ID (intra-LTE):
//
//	Byte 0: ext(0,1b) + CHOICE index(2b, 0=targetENB-ID) + 5 padding bits
//	Byte 1: TargeteNB-ID SEQUENCE ext(0,1b) + iE-Extensions opt(0,1b) + 6 padding bits
//	Bytes 2+: Global-ENB-ID = PLMN(3B) + eNB-ID CHOICE + BIT STRING
func decodeTargetID(data []byte) (ies.GlobalENBID, error) {
	if len(data) < 2 {
		return ies.GlobalENBID{}, fmt.Errorf("s1ap: TargetID too short: %d bytes", len(data))
	}
	// Skip 2 preamble bytes; Global-ENB-ID starts at offset 2.
	return ies.DecodeGlobalENBID(data[2:])
}

// findENBByGlobalID searches s.enbs for an eNB whose GlobalENBID matches g.
// Returns the remote address (map key) if found.
func (s *Server) findENBByGlobalID(g ies.GlobalENBID) (string, bool) {
	target := g.Serialise()
	var foundAddr string
	s.enbs.Range(func(k, v any) bool {
		enb := v.(*ENBContext)
		if enb.GlobalENBID.Serialise() == target {
			foundAddr = k.(string)
			return false // stop iteration
		}
		return true
	})
	return foundAddr, foundAddr != ""
}

// decodeERABAdmittedList parses the E-RABAdmittedList IE value (IE 18) and returns
// the first item's E-RAB-ID, downlink S1-U GTP-TEID, and IP address.
//
// Wire format (SEQUENCE OF, each item is an IE container):
//
//	count (1..256), align
//	[id:2B][crit:2bits][opentype] for each item
//	Inner E-RABAdmittedItem SEQUENCE:
//	  ext(0,1b) | dL-transportLayerAddress opt(1b) | dL-gTP-TEID opt(1b) |
//	  uL-TransportLayerAddress opt(1b) | uL-GTP-TEID opt(1b) | iE-Extensions opt(1b)  — 6 bits total
//	  E-RAB-ID (0..15, 4b) — no alignment before this
//	  transportLayerAddress BIT STRING (1..160,...)
//	  GTP-TEID OCTET STRING (SIZE 4)
func decodeERABAdmittedList(data []byte) (ebi uint8, teid uint32, ip net.IP, err error) {
	if len(data) < 2 {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedList: too short")
	}
	r := aper.NewBitReader(data)

	count, decErr := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if decErr != nil || count == 0 {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedList: bad count")
	}
	r.AlignToByte()

	// IE wrapper.
	if _, decErr = aper.DecodeConstrainedWholeNumber(r, 0, 65535); decErr != nil {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedList: IE ID decode failed")
	}
	if _, decErr = aper.DecodeCriticality(r); decErr != nil {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedList: criticality decode failed")
	}
	itemBytes, decErr := aper.ReadOpenType(r)
	if decErr != nil {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedList: open type read failed")
	}

	// Decode inner E-RABAdmittedItem SEQUENCE.
	ir := aper.NewBitReader(itemBytes)
	// 6 preamble bits: ext + 5 optionals (all 0 for minimal case)
	for i := 0; i < 6; i++ {
		if _, decErr = ir.ReadBit(); decErr != nil {
			return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedItem: preamble bit %d: %w", i, decErr)
		}
	}

	// E-RAB-ID (0..15, 4 bits) — immediately after preamble bits, no alignment.
	erabID, decErr := aper.DecodeConstrainedWholeNumber(ir, 0, 15)
	if decErr != nil {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedItem: E-RAB-ID: %w", decErr)
	}

	// transportLayerAddress BIT STRING (1..160,...).
	extBit, _ := ir.ReadBit()
	var addrBits int64
	if extBit == 0 {
		addrBits, _ = aper.DecodeConstrainedWholeNumber(ir, 1, 160)
	} else {
		addrBits, _ = aper.DecodeConstrainedWholeNumber(ir, 0, 65535)
	}
	ir.AlignToByte()
	numBytes := int((addrBits + 7) / 8)
	addrData, decErr := ir.ReadOctets(numBytes)
	if decErr != nil || numBytes < 4 {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedItem: transport address: %w", decErr)
	}
	parsedIP := net.IP(addrData[:4]).To4()

	// GTP-TEID OCTET STRING (SIZE 4) — fixed, no length prefix.
	ir.AlignToByte()
	teidBytes, decErr := ir.ReadOctets(4)
	if decErr != nil {
		return 0, 0, nil, fmt.Errorf("s1ap: E-RABAdmittedItem: GTP-TEID: %w", decErr)
	}

	return uint8(erabID), binary.BigEndian.Uint32(teidBytes), parsedIP, nil
}

// encodeHOERABList encodes an E-RABToBeSetupListHOReq (IE 53) with one item (IE 27).
// The item body is identical to encodeERABList with no NAS-PDU; only the IE IDs differ.
func encodeHOERABList(b *BearerInfo) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("s1ap: handover E-RAB requires bearer info")
	}
	if b.QCI == 0 {
		return nil, fmt.Errorf("s1ap: handover E-RAB missing bearer QCI")
	}
	if b.ARPPriority == 0 {
		return nil, fmt.Errorf("s1ap: handover E-RAB missing bearer ARP priority")
	}
	w := aper.NewBitWriter()

	// E-RABToBeSetupItemHOReq preamble: ext=0, data-fwd-not-possible opt=0, iE-Ext opt=0
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // data-Forwarding-Not-Possible absent
	w.WriteBit(0) // iE-Extensions absent

	// E-RAB-ID (0..15)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.EBI), 0, 15)

	// E-RABLevelQoSParameters SEQUENCE
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // gbrQosInformation absent
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.QCI), 0, 255)
	// AllocationAndRetentionPriority SEQUENCE
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.ARPPriority), 0, 15)
	if b.PreemptionCapability {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}
	if b.PreemptionVulnerability {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}

	// transportLayerAddress BIT STRING (SIZE 1..160)
	w.WriteBit(0) // no extension
	_ = aper.EncodeConstrainedWholeNumber(w, 32, 1, 160)
	w.AlignToByte()
	if len(b.SGWU_IP) >= 4 {
		w.WriteOctets(b.SGWU_IP[:4])
	} else {
		w.WriteOctets([]byte{0, 0, 0, 0})
	}

	// GTP-TEID OCTET STRING (SIZE 4)
	w.AlignToByte()
	w.WriteOctet(byte(b.SGWU_TEID >> 24))
	w.WriteOctet(byte(b.SGWU_TEID >> 16))
	w.WriteOctet(byte(b.SGWU_TEID >> 8))
	w.WriteOctet(byte(b.SGWU_TEID))

	itemBody := w.Bytes()

	// Wrap in inner IE container (IE 27, criticality=reject).
	innerContainer := pdu.EncodeIEContainer([]pdu.ProtocolIE{
		{ID: pdu.IEERABToBeSetupItemHOReq, Criticality: aper.CriticalityReject, Value: itemBody},
	})
	if len(innerContainer) >= 2 {
		innerContainer = innerContainer[2:] // strip count prefix
	}

	// Outer: SEQUENCE OF count=1
	ow := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(ow, 1, 1, 256)
	ow.AlignToByte()
	ow.WriteOctets(innerContainer)
	return ow.Bytes(), nil
}

// sendHandoverRequest sends an S1AP Handover Request to the target eNB.
func (s *Server) sendHandoverRequest(
	targetAddr string,
	mmeUEID uint32,
	b *BearerInfo,
	ueAMBRDown uint64,
	ueAMBRUp uint64,
	nh []byte,
	ncc uint8,
	causeBytes []byte,
	srcToTgt []byte,
	ueNetCap []byte,
	intAlg, encAlg uint8,
	accessRestriction gateway.AccessRestrictionData,
	servingTAI *emm.TAI,
) error {
	return s.sendHandoverRequestOnAssociation(targetAddr, 0, mmeUEID, b, ueAMBRDown, ueAMBRUp, nh, ncc, causeBytes, srcToTgt, ueNetCap, intAlg, encAlg, accessRestriction, servingTAI)
}

func (s *Server) sendHandoverRequestOnAssociation(
	targetAddr string,
	targetEpoch uint64,
	mmeUEID uint32,
	b *BearerInfo,
	ueAMBRDown uint64,
	ueAMBRUp uint64,
	nh []byte,
	ncc uint8,
	causeBytes []byte,
	srcToTgt []byte,
	ueNetCap []byte,
	intAlg, encAlg uint8,
	accessRestriction gateway.AccessRestrictionData,
	servingTAI *emm.TAI,
) error {
	if causeBytes == nil {
		causeBytes = ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
	}

	erabListValue, err := encodeHOERABList(b)
	if err != nil {
		s.log.Error("s1ap: failed to encode handover E-RAB list", zap.Error(err), zap.Uint32("mme_ue_id", mmeUEID))
		return err
	}
	secCtxValue := encodeSecurityContextIE(nh, ncc)

	// UESecurityCapabilities: extract EEA/EIA bytes from stored UE network capability.
	// Byte 0 of UE network capability is the EEA octet; byte 1 is the EIA octet.
	var encAlgsByte, intAlgsByte uint8
	encAlgsByte = 1 << (7 - encAlg) // bit for the selected algorithm (EEA0=bit7, EEA1=bit6, EEA2=bit5)
	intAlgsByte = 1 << (7 - intAlg) // bit for the selected algorithm

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)}, // intralte
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeBytes},
		{ID: pdu.IEUEAggregateMaxBitrate, Criticality: aper.CriticalityReject, Value: ies.EncodeUEAggregateMaxBitrate(ueAMBRDown, ueAMBRUp)},
		{ID: pdu.IEERABToBeSetupListHOReq, Criticality: aper.CriticalityReject, Value: erabListValue},
		{ID: pdu.IESourceToTargetTransparentContainer, Criticality: aper.CriticalityReject, Value: srcToTgt},
		{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityReject, Value: ies.EncodeUESecurityCapabilities(encAlgsByte, intAlgsByte)},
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
	if err := s.sendToAssociationConfirmed(targetAddr, targetEpoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		return err
	}
	metrics.S1APMessagesTotal.WithLabelValues("HandoverRequest", "outbound", "sent").Inc()
	return nil
}

// sendHandoverCommand sends S1AP Handover Command to the source eNB.
func (s *Server) sendHandoverCommand(srcAddr string, mmeUEID, srcENBUEID uint32, tgtToSrc []byte) error {
	return s.sendHandoverCommandOnAssociation(srcAddr, 0, mmeUEID, srcENBUEID, tgtToSrc)
}

func (s *Server) sendHandoverCommandOnAssociation(srcAddr string, epoch uint64, mmeUEID, srcENBUEID uint32, tgtToSrc []byte) error {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(srcENBUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)},
		{ID: pdu.IETargetToSourceTransparentContainer, Criticality: aper.CriticalityReject, Value: tgtToSrc},
	}
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverPreparation, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmed(srcAddr, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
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
