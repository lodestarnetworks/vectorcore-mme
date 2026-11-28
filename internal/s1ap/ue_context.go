// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	s1ReleaseRABRTimerName = "S1ReleaseRABR"
	s1ReleaseRABRTimeout   = 2 * time.Second
)

type s1ReleaseRABRAction struct {
	ENBAddr          string
	AssociationEpoch uint64
	ENBUEID          uint32
	CauseGroup       ies.CauseGroup
	Cause            uint8
	LogFields        []zap.Field
}

// handleUEContextReleaseRequest handles an eNB-initiated UE Context Release Request.
func (s *Server) handleUEContextReleaseRequest(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	var mmeUEID uint32
	var enbUEID uint32
	var mmePresent bool
	var enbPresent bool
	causeGroup := ies.CauseGroupNAS
	causeValue := ies.CauseNASNormalRelease
	causePresent := false

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			id, err := ies.DecodeMMEUEApID(ie.Value)
			if err != nil {
				s.log.Warn("s1ap: UE Context Release Request MME UE S1AP ID decode error",
					zap.String("remote", remoteAddr),
					zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, 0, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			mmeUEID = id
			mmePresent = true
		case pdu.IEENBS1APID:
			id, err := ies.DecodeENBUEApID(ie.Value)
			if err != nil {
				s.log.Warn("s1ap: UE Context Release Request eNB UE S1AP ID decode error",
					zap.String("remote", remoteAddr),
					zap.Uint32("mme_ue_id", mmeUEID),
					zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, mmeUEID, 0, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			enbUEID = id
			enbPresent = true
		case pdu.IECause:
			if group, value, err := ies.DecodeCause(ie.Value); err == nil {
				causeGroup = group
				causeValue = value
				causePresent = true
			}
		}
	}

	s.log.Info("s1ap: UE Context Release Request",
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.Bool("cause_present", causePresent),
		zap.String("cause_group_name", ies.CauseGroupName(causeGroup)),
		zap.Uint8("cause_group", uint8(causeGroup)),
		zap.Uint8("cause", causeValue),
		zap.String("cause_name", ies.CauseName(causeGroup, causeValue)))

	// The old eNB may initiate release while an authenticated InitialUE is
	// waiting behind the replacement barrier. Record the exact request, but do
	// not answer it until every pre-release RABR is accepted.
	oldTuple := s1AccessTuple{Remote: remoteAddr, AssociationEpoch: associationEpoch, MMEID: mmeUEID, ENBID: enbUEID, HasMMEID: mmePresent, HasENBID: enbPresent}
	if s.joinS1ReplacementOldReleaseRequest(oldTuple, causeGroup, causeValue) {
		s.log.Info("s1ap: old-binding Release Request joined S1 replacement barrier",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID))
		return
	}

	ue, releaseOperation, ok := s.beginUEAssociatedOperation(remoteAddr, p, mmeUEID, enbUEID)
	if !ok {
		return
	}
	defer releaseOperation()
	s.logPostICSDebugWindow(ue, "ue_context_release_request",
		zap.String("remote", remoteAddr),
		zap.String("release_cause_name", ies.CauseName(causeGroup, causeValue)))

	if ue != nil {
		ue.Lock()
		// The request may legally identify the logical connection by eNB ID
		// alone. Resolve only the missing MME ID from the exact current owner;
		// never replace the decoded eNB ID with the Context's cleared zero.
		if !mmePresent {
			mmeUEID = ue.MMEUES1APID
		}
		// Release Request is UE-associated and must name the exact current
		// binding. An idle/unbound UE found by MME ID is not a match: copying its
		// stored zero eNB ID over the validated wire ID produced the live
		// {MME,0} Release Command storm after a late old request.
		if ue.ENBGlobalID == "" || ue.ENBGlobalID != remoteAddr ||
			ue.S1AssociationEpoch != associationEpoch || ue.MMEUES1APID != mmeUEID || ue.ENBS1APID != enbUEID {
			ue.Unlock()
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID,
				ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
			return
		}
		// After target Notify, the gateway transactions own source release.
		// Both settlement outcomes release this exact source. Starting an
		// independent RABR here could clear a tunnel just installed at the target.
		if (ue.S1PathSwitchPending && ue.S1PathSwitchFromS1Handover &&
			ue.S1PathSwitchBindingGeneration == ue.S1BindingGeneration) ||
			disconnectOwnerMatchesLocked(ue, remoteAddr, associationEpoch) {
			ue.Unlock()
			return
		}
		if ue.HOState != uecontext.HOStateNone {
			// No gateway update has started. Cancel the target allocation and
			// let the source's ordinary, session-preserving release proceed.
			state, target, targetEpoch, targetID := ue.HOState, ue.HOTargetENBAddr, ue.HOTargetAssociationEpoch, ue.HOTargetENBUEID
			ue.StopTimer("T_HO_PREP")
			ue.StopTimer("T_HO_EXEC")
			markUnsettledHandoverLocked(ue)
			clearHandoverStateLocked(ue)
			defer s.releaseAbortedHandoverTarget(state, target, targetEpoch, mmeUEID, targetID)
		}
		emmState := ue.EMMState
		currentENB := ue.ENBGlobalID
		imsi := ue.IMSI
		preserveEPS := emmState == emm.StateRegistered ||
			emmState == emm.StateTrackingAreaUpdating ||
			emmState == emm.StateServiceRequestInitiated
		if preserveEPS && currentENB == remoteAddr &&
			(associationEpoch == 0 || ue.S1AssociationEpoch == associationEpoch) && ue.ENBS1APID == enbUEID {
			if emmState != emm.StateTrackingAreaUpdating {
				s.stopS1AccessTimersLocked(ue)
			}
			ue.LastReleaseCause = ies.CauseName(causeGroup, causeValue)
			ue.S1ReleasePending = true
			ue.S1ReleaseENBID = enbUEID
			ue.S1ReleaseENBAddr = remoteAddr
			ue.S1ReleaseAssociationEpoch = associationEpoch
			ue.S1ReleaseGeneration = ue.S1BindingGeneration
			ue.S1ReleaseCauseGroup = uint8(causeGroup)
			ue.S1ReleaseCauseValue = causeValue
			ue.S1BindingState = uecontext.S1BindingReleasePending
			bindingGeneration := ue.S1BindingGeneration
			ue.Unlock()

			s.log.Info("s1ap: UE S1 release pending",
				zap.String("remote", remoteAddr),
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.Uint32("enb_ue_id", enbUEID),
				zap.String("imsi", imsi),
				zap.Uint64("binding_generation", bindingGeneration),
				zap.String("binding_state", uecontext.S1BindingReleasePending.String()),
				zap.Bool("binding_preserved", true))
			s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "S1_RELEASED")
			s.terminateIncompleteIMSActivationForS1Release(ue)
			if s.startPreservedS1ReleaseRABR(ue) {
				return
			}
		} else {
			// Even an allocation-only InitialUE carrier is no longer usable
			// once its release has been requested. A queued inactive TAU must
			// not publish this tuple between Release Command and completion.
			ue.S1ReleasePending = true
			ue.S1ReleaseENBID = enbUEID
			ue.S1ReleaseENBAddr = remoteAddr
			ue.S1ReleaseAssociationEpoch = associationEpoch
			ue.S1ReleaseGeneration = ue.S1BindingGeneration
			ue.S1ReleaseCauseGroup = uint8(causeGroup)
			ue.S1ReleaseCauseValue = causeValue
			ue.S1BindingState = uecontext.S1BindingReleasePending
			ue.Unlock()
		}
	}
	if err := s.sendUEContextReleaseCommandCauseOnAssociation(remoteAddr, associationEpoch, mmeUEID, enbUEID, causeGroup, causeValue); err != nil {
		s.log.Warn("s1ap: exact UE Context Release Request response failed",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID), zap.Error(err))
	}
}

// handleUEContextReleaseComplete handles an eNB confirmation of context release.
func (s *Server) handleUEContextReleaseComplete(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	var mmeUEID uint32
	var enbUEID uint32
	var mmePresent bool
	var enbPresent bool

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			id, err := ies.DecodeMMEUEApID(ie.Value)
			if err != nil {
				s.log.Warn("s1ap: UE Context Release Complete MME UE S1AP ID decode error",
					zap.String("remote", remoteAddr),
					zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, 0, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			mmeUEID = id
			mmePresent = true
		case pdu.IEENBS1APID:
			id, err := ies.DecodeENBUEApID(ie.Value)
			if err != nil {
				s.log.Warn("s1ap: UE Context Release Complete eNB UE S1AP ID decode error",
					zap.String("remote", remoteAddr),
					zap.Uint32("mme_ue_id", mmeUEID),
					zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, mmeUEID, 0, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			enbUEID = id
			enbPresent = true
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID))
	log.Info("s1ap: UE Context Release Complete")
	if s.noteS1ReplacementIncomingTerminal(s1AccessTuple{
		Remote: remoteAddr, AssociationEpoch: associationEpoch, MMEID: mmeUEID, ENBID: enbUEID,
		HasMMEID: mmePresent, HasENBID: enbPresent,
	}, "temporary-release-complete") {
		return
	}
	if s.noteS1ReplacementOldTerminal(s1AccessTuple{
		Remote: remoteAddr, AssociationEpoch: associationEpoch, MMEID: mmeUEID, ENBID: enbUEID,
		HasMMEID: mmePresent, HasENBID: enbPresent,
	}, "release-complete", false) {
		return
	}
	// Cleanup expiry/terminal removal and live obsolete owners share one atomic
	// tuple decision. Retire only that logical connection; never enter normal
	// ECM/RABR release or emit Unknown-Pair for a concurrently tombstoned owner.
	if mmePresent && enbPresent {
		if s.beforeObsoleteReleaseCompleteClassification != nil {
			s.beforeObsoleteReleaseCompleteClassification(remoteAddr, associationEpoch, mmeUEID, enbUEID)
		}
		obsolete, tombstoned := s.classifyObsoleteS1ReleaseComplete(remoteAddr, associationEpoch, mmeUEID, enbUEID)
		if tombstoned {
			log.Info("s1ap: tombstoned logical S1 binding Release Complete consumed",
				zap.String("action", "released-binding-tombstone-match"))
			return
		}
		if obsolete != nil {
			log.Info("s1ap: obsolete replacement binding Release Complete",
				zap.Uint64("old_binding_generation", obsolete.BindingGeneration), zap.String("action", "old-binding-release-complete"))
			return
		}
	}

	if mmePresent && enbPresent && s.s1HandoverAllowed() && s.consumeHandoverTargetRelease(remoteAddr, associationEpoch, mmeUEID, enbUEID) {
		log.Debug("s1ap: consumed handover target cleanup or duplicate completion")
		return
	}

	ue, releaseOperation, ok := s.beginReleaseCompleteOperation(remoteAddr, p, mmeUEID, mmePresent, enbUEID, enbPresent)
	if !ok {
		return
	}
	reconsiderDeferredDDN := false
	defer func() {
		releaseOperation()
		if reconsiderDeferredDDN {
			// Paging admission cannot cross the Release Complete operation.
			// Revalidate the exact accepted wake after this operation retires.
			s.startOwnedDDNWakeAfterAcceptedAck(ue, "s1-release-deferred-ddn")
		}
	}()
	s.logPostICSDebugWindow(ue, "ue_context_release_complete",
		zap.String("remote", remoteAddr))

	ue.Lock()
	currentTuple := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == associationEpoch && ue.ENBS1APID == enbUEID
	releasingTuple := ue.S1ReleasePending && ue.S1ReleaseENBAddr == remoteAddr &&
		ue.S1ReleaseAssociationEpoch == associationEpoch && ue.S1ReleaseENBID == enbUEID
	if (!currentTuple && !releasingTuple) || (!releasingTuple && !ue.S1TerminalAwaitReleaseComplete &&
		(ue.HOState != uecontext.HOStateNone || ue.S1PathSwitchFromS1Handover)) {
		// Mobility can publish the target after this callback's initial tuple
		// lookup. A completion without a Release Command cannot release it.
		ue.Unlock()
		return
	}
	emmState := ue.EMMState
	imsi := ue.IMSI
	if emmState != emm.StateTrackingAreaUpdating {
		s.stopS1AccessTimersLocked(ue)
	}

	switch emmState {
	case emm.StateRegistered, emm.StateTrackingAreaUpdating, emm.StateServiceRequestInitiated:
		if ue.S1ReleaseGeneration != 0 && ue.S1ReleaseGeneration != ue.S1BindingGeneration {
			releaseGeneration := ue.S1ReleaseGeneration
			currentGeneration := ue.S1BindingGeneration
			currentENB := ue.ENBGlobalID
			currentENBUEID := ue.ENBS1APID
			ue.S1ReleasePending = false
			ue.S1ReleaseENBID = 0
			ue.S1ReleaseENBAddr = ""
			ue.S1ReleaseAssociationEpoch = 0
			ue.S1ReleaseGeneration = 0
			ue.S1ReleaseCauseGroup = 0
			ue.S1ReleaseCauseValue = 0
			ue.Unlock()
			s.logStaleBindingMutationRejected(ue, enbUEID, releaseGeneration, "ue-context-release-complete")
			log.Info("s1ap: stale UE Context Release Complete ignored for old S1 binding",
				zap.Uint64("release_generation", releaseGeneration),
				zap.Uint64("binding_generation", currentGeneration),
				zap.String("current_enb", currentENB),
				zap.Uint32("current_enb_ue_id", currentENBUEID))
			return
		}
		if ue.S1ReleasePending &&
			ue.S1ReleaseENBAddr == remoteAddr &&
			ue.S1ReleaseAssociationEpoch == associationEpoch &&
			(!enbPresent || ue.S1ReleaseENBID == enbUEID) {
			ue.S1ReleasePending = false
			ue.S1ReleaseENBID = 0
			ue.S1ReleaseENBAddr = ""
			ue.S1ReleaseAssociationEpoch = 0
			ue.S1ReleaseGeneration = 0
			ue.S1ReleaseCauseGroup = 0
			ue.S1ReleaseCauseValue = 0
			if ue.ENBGlobalID != "" && (ue.ENBGlobalID != remoteAddr || ue.S1AssociationEpoch != associationEpoch ||
				(enbPresent && ue.ENBS1APID != enbUEID)) {
				currentENB := ue.ENBGlobalID
				currentENBUEID := ue.ENBS1APID
				currentGeneration := ue.S1BindingGeneration
				ue.Unlock()
				s.logStaleBindingMutationRejected(ue, enbUEID, currentGeneration, "release-complete-old-access-context")
				log.Info("s1ap: stale UE Context Release Complete acknowledged old access context",
					zap.String("current_enb", currentENB),
					zap.Uint32("current_enb_ue_id", currentENBUEID))
				return
			}
		}
		// If the release arrived from a different eNB than the UE's current eNB, this is
		// a stale release from the old source after a successful S1 handover. The UE is
		// already connected to the target — clobbering ENBGlobalID here would break DL NAS
		// and make PageUE think the UE is idle while it's actually connected to the target.
		if ue.ENBGlobalID != "" && (ue.ENBGlobalID != remoteAddr || ue.S1AssociationEpoch != associationEpoch) {
			currentENB := ue.ENBGlobalID
			currentGeneration := ue.S1BindingGeneration
			ue.Unlock()
			s.logStaleBindingMutationRejected(ue, enbUEID, currentGeneration, "release-complete-post-handover-source")
			log.Info("s1ap: stale UE Context Release Complete (post-HO source), ignoring",
				zap.String("current_enb", currentENB),
				zap.String("release_from", remoteAddr))
			return
		}
		// Retire only the completed RABR owner of this exact acknowledged
		// binding. Its timer is stopped and all sessions are terminal. Every
		// response/timeout also checks the immutable transaction ID, so a
		// runnable old callback cannot acquire a subsequent release cycle.
		if tx := ue.S1ReleaseRABR; tx != nil && tx.CommandSent &&
			tx.BindingGeneration == ue.S1BindingGeneration && tx.ENBAddr == remoteAddr &&
			tx.AssociationEpoch == associationEpoch && tx.ENBUEID == enbUEID {
			ue.StopTimer(s1ReleaseRABRTimerName)
			ue.S1ReleaseRABR = nil
		}
		// A terminal release also ends a pending resume for this exact binding.
		// Otherwise the cleared S1 tuple keeps WaitingICSRespSR and every later
		// authenticated Service Request is rejected behind a nonexistent owner.
		if isServiceRequestResumeStep(ue.AttachStep) {
			ue.AttachStep = uecontext.AttachStepNone
			ue.SetEMMState(emm.StateRegistered)
		}
		// UE released S1 without detaching — keep context as ECM-IDLE so it can be paged.
		ue.SetECMState(emm.ECMIdle)
		bindingGeneration := ue.S1BindingGeneration
		releaseCause := ue.LastReleaseCause
		ue.ENBS1APID = 0
		ue.ENBGlobalID = "" // must be cleared: handleDisconnect matches on this field
		ue.S1AssociationEpoch = 0
		ue.ENBU_TEID = 0
		ue.ENBU_IP = nil
		ue.S1ReleasePending = false
		ue.S1ReleaseENBID = 0
		ue.S1ReleaseENBAddr = ""
		ue.S1ReleaseAssociationEpoch = 0
		ue.S1ReleaseGeneration = 0
		ue.S1ReleaseCauseGroup = 0
		ue.S1ReleaseCauseValue = 0
		ue.S1BindingState = uecontext.S1BindingReleased
		reconsiderDeferredDDN = ue.DDNPaging != nil && ue.DDNPaging.WakeDeferred
		ue.Unlock()

		s.settleIdleDeleteBearersAfterS1Release(ue, bindingGeneration)
		ue.Lock()
		bearerStatus, activeBearers, skippedBearers := tauMMEBearerContextStatusSnapshotLocked(ue)
		ue.Unlock()

		log.Info("s1ap: UE going ECM-IDLE (registered)",
			zap.String("imsi", imsi),
			zap.String("emm_state", emm.StateRegistered.String()),
			zap.String("last_release_cause", releaseCause),
			zap.String("eps_bearer_status_hex", tauBearerStatusHex(bearerStatus)),
			zap.String("active_bearers", activeBearers),
			zap.String("skipped_bearers", skippedBearers),
			zap.Bool("s1_connected", false))
		metrics.S1APMessagesTotal.WithLabelValues("UEContextRelease", "inbound", "idle").Inc()
		s.terminateIncompleteIMSActivationForS1Release(ue)
		s.failCreateBearersWaitingForLinkedBearer(ue, gtpv2.CauseRequestRejected, "ue_ecm_idle")

		s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "S1_RELEASED")
		s.armReachabilityForIdle(ue, "ue-context-release-complete")
		return

	case emm.StateDeregisteredInitiated:
		ue.Unlock()
		s.removeUEContext(ue)
		metrics.AttachedUEs.Dec()
		metrics.S1APMessagesTotal.WithLabelValues("UEContextRelease", "inbound", "detach").Inc()

	default:
		ue.Unlock()
		s.removeUEContext(ue)
		metrics.S1APMessagesTotal.WithLabelValues("UEContextRelease", "inbound", "complete").Inc()
	}

	_ = mmeUEID
}

// addObsoleteS1ReleaseLocked publishes the immutable correlation record and
// its bounded cleanup owner in one tuple-barrier critical section. Callers
// must hold s1TupleMutationMu and ue.Lock(), in that order.
func (s *Server) addObsoleteS1ReleaseLocked(ue *uecontext.Context, rel *uecontext.ObsoleteS1BindingRelease) {
	if ue == nil || rel == nil {
		return
	}
	if rel.Deadline.IsZero() {
		rel.Deadline = time.Now().Add(30 * time.Second)
	}
	ue.AddObsoleteS1Release(rel)
	s.bumpS1TupleInvariantGenerationLocked()
	s.armObsoleteS1CleanupLocked(ue, rel)
}

// scheduleObsoleteS1BindingCleanup is idempotent. Production publishers arm
// the owner atomically via addObsoleteS1ReleaseLocked; this entry point also
// supports restored contexts and focused tests which predate that helper.
func (s *Server) scheduleObsoleteS1BindingCleanup(ue *uecontext.Context, generation uint64) {
	if ue == nil {
		return
	}
	s.s1TupleMutationMu.Lock()
	ue.Lock()
	rel := ue.FindObsoleteS1Release(func(candidate *uecontext.ObsoleteS1BindingRelease) bool {
		return candidate != nil && candidate.BindingGeneration == generation
	})
	if rel != nil {
		s.armObsoleteS1CleanupLocked(ue, rel)
	}
	ue.Unlock()
	s.s1TupleMutationMu.Unlock()
}

// armObsoleteS1CleanupLocked installs exactly one timer for an immutable
// Context-pointer/generation owner. Callers hold tuple -> UE. There is no
// retry loop: expiry performs only local correlation retirement, so unrelated
// Reset/replacement/DDN/InitialUE gates cannot strand the owner.
func (s *Server) armObsoleteS1CleanupLocked(ue *uecontext.Context, rel *uecontext.ObsoleteS1BindingRelease) {
	key := obsoleteS1CleanupKey{ue: ue, bindingGeneration: rel.BindingGeneration}
	if existing := s.obsoleteS1CleanupOwners[key]; existing != nil {
		return
	}
	if s.obsoleteS1CleanupOwners == nil {
		s.obsoleteS1CleanupOwners = make(map[obsoleteS1CleanupKey]*obsoleteS1CleanupOwner)
	}
	owner := &obsoleteS1CleanupOwner{
		mmeUEID:           rel.MMEUES1APID,
		remote:            rel.ENBAddr,
		associationEpoch:  rel.AssociationEpoch,
		enbUEID:           rel.ENBS1APID,
		bindingGeneration: rel.BindingGeneration,
		cleanupGeneration: rel.CleanupGeneration,
		armGeneration:     1,
	}
	delay := time.Until(rel.Deadline)
	if s.obsoleteS1CleanupRetryOverride > 0 {
		delay = s.obsoleteS1CleanupRetryOverride
	}
	if delay < 0 {
		delay = 0
	}
	armGeneration := owner.armGeneration
	owner.timer = time.AfterFunc(delay, func() {
		s.dispatchObsoleteS1BindingCleanup(key, armGeneration)
	})
	s.obsoleteS1CleanupOwners[key] = owner
	s.bumpS1TupleInvariantGenerationLocked()
}

// dispatchObsoleteS1BindingCleanup atomically transfers timer ownership to a
// single active dispatch. The dispatch then takes the tuple barrier and only
// retires the exact obsolete correlation record; it never sends, waits, or
// mutates the authoritative S1 binding. This specialized operation is safe
// while unrelated access procedures are active and cannot be rejected by a
// transient generic-operation predicate.
func (s *Server) dispatchObsoleteS1BindingCleanup(key obsoleteS1CleanupKey, armGeneration uint64) {
	s.s1TupleMutationMu.Lock()
	owner := s.obsoleteS1CleanupOwners[key]
	if owner == nil || owner.armGeneration != armGeneration || owner.timer == nil || owner.dispatching {
		s.s1TupleMutationMu.Unlock()
		return
	}
	owner.timer = nil
	owner.dispatching = true
	s.bumpS1TupleInvariantGenerationLocked()
	s.s1TupleMutationMu.Unlock()

	if s.afterObsoleteS1CleanupDispatched != nil {
		s.afterObsoleteS1CleanupDispatched(key.ue, key.bindingGeneration)
	}
	s.cleanupObsoleteS1BindingOwned(key.ue, owner.mmeUEID, 0, key.bindingGeneration)
}

// cleanupObsoleteS1BindingOwned retains its historical signature for focused
// timer tests. expectedBindingGeneration is intentionally irrelevant: only
// the immutable Context pointer and obsolete generation own this metadata.
func (s *Server) cleanupObsoleteS1BindingOwned(ue *uecontext.Context, mmeUEID uint32, expectedBindingGeneration, obsoleteGeneration uint64) {
	_ = expectedBindingGeneration
	if ue == nil {
		return
	}
	key := obsoleteS1CleanupKey{ue: ue, bindingGeneration: obsoleteGeneration}
	s.s1TupleMutationMu.Lock()
	registryOwner := s.obsoleteS1CleanupOwners[key]
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	var old *uecontext.ObsoleteS1BindingRelease
	if indexedOK && indexed == ue {
		ue.Lock()
		old = ue.TakeObsoleteS1Release(func(rel *uecontext.ObsoleteS1BindingRelease) bool {
			return rel != nil && rel.BindingGeneration == obsoleteGeneration && rel.MMEUES1APID == mmeUEID
		})
		if old != nil {
			s.recordReleasedTemporaryS1TupleLocked(old.ENBAddr, old.AssociationEpoch, old.MMEUES1APID, old.ENBS1APID)
			s.bumpS1TupleInvariantGenerationLocked()
		}
		ue.Unlock()
	}
	if registryOwner != nil {
		if registryOwner.timer != nil {
			registryOwner.timer.Stop()
		}
		delete(s.obsoleteS1CleanupOwners, key)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	s.s1TupleMutationMu.Unlock()
	if old == nil {
		return
	}
	s.log.Info("s1ap: obsolete replacement binding release timeout",
		zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", old.ENBS1APID),
		zap.Uint64("binding_generation", obsoleteGeneration), zap.String("action", "old-binding-release-timeout-tombstoned"))
}

// takeObsoleteS1ReleaseOwned atomically settles a live cleanup timer/dispatch
// and leaves a process-lifetime epoch tombstone for duplicate/late Release
// Complete and eNB-ID-only Reset correlation.
func (s *Server) takeObsoleteS1ReleaseOwned(ue *uecontext.Context, match func(*uecontext.ObsoleteS1BindingRelease) bool) *uecontext.ObsoleteS1BindingRelease {
	if ue == nil {
		return nil
	}
	s.s1TupleMutationMu.Lock()
	ue.Lock()
	rel := ue.TakeObsoleteS1Release(match)
	if rel != nil {
		key := obsoleteS1CleanupKey{ue: ue, bindingGeneration: rel.BindingGeneration}
		if owner := s.obsoleteS1CleanupOwners[key]; owner != nil {
			if owner.timer != nil {
				owner.timer.Stop()
			}
			delete(s.obsoleteS1CleanupOwners, key)
			s.bumpS1TupleInvariantGenerationLocked()
		}
		s.recordReleasedTemporaryS1TupleLocked(rel.ENBAddr, rel.AssociationEpoch, rel.MMEUES1APID, rel.ENBS1APID)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	ue.Unlock()
	s.s1TupleMutationMu.Unlock()
	return rel
}

// classifyObsoleteS1ReleaseComplete atomically decides whether an exact
// Release Complete belongs to a retained epoch tombstone or one live obsolete
// owner. Timeout and terminal removal use the same tuple mutex, so neither can
// publish a tombstone in a check->Manager-lookup gap and trigger a false
// Unknown-MME/Unknown-Pair response.
func (s *Server) classifyObsoleteS1ReleaseComplete(remote string, epoch uint64, mmeUEID, enbUEID uint32) (*uecontext.ObsoleteS1BindingRelease, bool) {
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbUEID}
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	if s.isReleasedTemporaryS1TupleLocked(key, mmeUEID) {
		return nil, true
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return nil, false
	}
	ue.Lock()
	rel := ue.TakeObsoleteS1Release(func(candidate *uecontext.ObsoleteS1BindingRelease) bool {
		return candidate != nil && candidate.ENBAddr == remote && candidate.AssociationEpoch == epoch &&
			candidate.MMEUES1APID == mmeUEID && candidate.ENBS1APID == enbUEID
	})
	if rel != nil {
		ownerKey := obsoleteS1CleanupKey{ue: ue, bindingGeneration: rel.BindingGeneration}
		if owner := s.obsoleteS1CleanupOwners[ownerKey]; owner != nil {
			if owner.timer != nil {
				owner.timer.Stop()
			}
			delete(s.obsoleteS1CleanupOwners, ownerKey)
			s.bumpS1TupleInvariantGenerationLocked()
		}
		s.recordReleasedTemporaryS1TupleLocked(rel.ENBAddr, rel.AssociationEpoch, rel.MMEUES1APID, rel.ENBS1APID)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	ue.Unlock()
	return rel, false
}

// cancelObsoleteS1CleanupOwnersForUE is terminal-removal settlement. It is
// safe when a timer callback has already started: tuple serialization makes
// exactly one side remove the registry entry, and the stale callback can only
// observe a missing exact pointer/generation owner.
func (s *Server) cancelObsoleteS1CleanupOwnersForUE(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	s.s1TupleMutationMu.Lock()
	ue.Lock()
	for _, rel := range ue.ObsoleteS1Releases {
		if rel != nil {
			s.recordReleasedTemporaryS1TupleLocked(rel.ENBAddr, rel.AssociationEpoch, rel.MMEUES1APID, rel.ENBS1APID)
		}
	}
	hadRecords := len(ue.ObsoleteS1Releases) != 0
	ue.ObsoleteS1Releases = nil
	ue.Unlock()
	for key, owner := range s.obsoleteS1CleanupOwners {
		if key.ue != ue {
			continue
		}
		if owner != nil && owner.timer != nil {
			owner.timer.Stop()
		}
		delete(s.obsoleteS1CleanupOwners, key)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	if hadRecords {
		s.bumpS1TupleInvariantGenerationLocked()
	}
	s.s1TupleMutationMu.Unlock()
}

func (s *Server) findUEForReleaseComplete(remoteAddr string, p *pdu.PDU, mmeUEID uint32, mmePresent bool, enbUEID uint32, enbPresent bool) (*uecontext.Context, bool) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	if !mmePresent {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError)
		}
		return nil, false
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		}
		return nil, false
	}
	ue.Lock()
	boundRemote := ue.ENBGlobalID
	boundAssociationEpoch := ue.S1AssociationEpoch
	boundENBID := ue.ENBS1APID
	releasePending := ue.S1ReleasePending
	releaseRemote := ue.S1ReleaseENBAddr
	releaseAssociationEpoch := ue.S1ReleaseAssociationEpoch
	releaseENBID := ue.S1ReleaseENBID
	ue.Unlock()

	if mmePresent && enbPresent && releasePending && releaseRemote == remoteAddr &&
		releaseAssociationEpoch == associationEpoch && releaseENBID == enbUEID {
		return ue, true
	}
	if boundRemote == "" {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
		}
		return nil, false
	}
	if boundRemote != remoteAddr || (associationEpoch != 0 && boundAssociationEpoch != associationEpoch) {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)
		}
		return nil, false
	}
	if !enbPresent || boundENBID != enbUEID {
		if p != nil {
			s.sendErrorIndication(remoteAddr, p, mmeUEID, enbUEID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
		}
		return nil, false
	}
	return ue, true
}

// handleInitialContextSetupResponse handles a successful Initial Context Setup response.
// If an E-RAB setup list is present it extracts the eNB S1-U TEID/IP and sends a Modify Bearer Request.
func (s *Server) handleInitialContextSetupResponse(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	var mmeUEID uint32
	var enbUEID uint32
	var mmePresent bool
	var enbPresent bool
	var erabSetupList []byte
	var erabFailedList []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			if id, err := ies.DecodeMMEUEApID(ie.Value); err == nil {
				mmeUEID, mmePresent = id, true
			}
		case pdu.IEENBS1APID:
			if id, err := ies.DecodeENBUEApID(ie.Value); err == nil {
				enbUEID, enbPresent = id, true
			}
		case pdu.IEERABSetupListCtxtSURes:
			erabSetupList = append([]byte(nil), ie.Value...)
		case pdu.IEERABFailedToSetupListCtxtSURes:
			erabFailedList = append([]byte(nil), ie.Value...)
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID))
	log.Info("s1ap: Initial Context Setup Response",
		zap.Int("erab_setup_list_len", len(erabSetupList)),
		zap.Int("erab_failed_to_setup_list_len", len(erabFailedList)),
	)

	// Try to extract the eNB S1-U TEIDs from the E-RAB setup list (IE 51).
	var erabSetups []icsResponseERABSetup
	if len(erabSetupList) > 0 {
		setups, err := decodeICSResponseERABSetups(erabSetupList)
		if err != nil {
			log.Warn("s1ap: Initial Context Setup Response E-RAB setup decode failed",
				zap.Error(err))
		} else {
			erabSetups = setups
			for _, setup := range setups {
				log.Info("s1ap: Initial Context Setup Response E-RAB setup item",
					zap.Uint8("erab_id", setup.ERABID),
					zap.String("enb_s1u_ipv4", setup.ENBUIP.String()),
					zap.Uint32("enb_s1u_teid", setup.ENBUTEID))
			}
		}
	}
	var erabFailures []ERABSetupFailure
	if len(erabFailedList) > 0 {
		failures, err := decodeERABFailedToSetupList(erabFailedList)
		if err != nil {
			log.Warn("s1ap: Initial Context Setup Response E-RAB failure decode failed",
				zap.Error(err),
				zap.String("erab_failed_to_setup_list_hex", truncateHex(erabFailedList, 128)))
		} else {
			erabFailures = failures
			for _, failure := range failures {
				log.Info("s1ap: Initial Context Setup Response E-RAB failed item",
					zap.Uint8("erab_id", failure.EBI),
					zap.Uint8("cause_group", failure.CauseGroup),
					zap.Uint32("cause", failure.Cause))
			}
		}
	}

	ue, ordinaryBindingGeneration, releaseOperation, ok := s.beginInitialContextSetupOutcomeOperation(
		remoteAddr, p, mmeUEID, mmePresent, enbUEID, enbPresent,
	)
	if !ok {
		return
	}
	defer releaseOperation()
	s.s1ReplacementMu.Lock()

	ue.Lock()
	attachStep := ue.AttachStep
	bindingOwnerValid := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == associationEpoch && ue.ENBS1APID == enbUEID
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	bindingOwnerValid = bindingOwnerValid && ownerOK && owner == ue &&
		s.s1Replacements[ue] == nil && !ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1BindingGeneration == ordinaryBindingGeneration
	if !bindingOwnerValid {
		bindingGeneration := ue.S1BindingGeneration
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		log.Debug("s1ap: Initial Context Setup Response ignored for stale S1 binding",
			zap.Uint64("s1_binding_generation", bindingGeneration))
		return
	}
	ue.SetECMState(emm.ECMConnected)
	for _, setup := range erabSetups {
		if setup.ENBUTEID == 0 {
			continue
		}
		if setup.ERABID == ue.DefaultEBI {
			ue.ENBU_TEID = setup.ENBUTEID
			ue.ENBU_IP = setup.ENBUIP
		}
		for _, pdn := range ue.PDNs {
			if pdn == nil || pdn.DefaultEBI != setup.ERABID {
				continue
			}
			pdn.ENBU_TEID = setup.ENBUTEID
			pdn.ENBU_IP = append(net.IP(nil), setup.ENBUIP...)
			pdn.ERABEstablished = true
			if pdn.ModifyBearerAccepted {
				pdn.State = "active"
			} else {
				pdn.State = "access-established"
			}
		}
		if proc := ue.DedicatedBearers[setup.ERABID]; proc != nil {
			proc.ENBS1UTEID = setup.ENBUTEID
			proc.ENBS1UIP = append(net.IP(nil), setup.ENBUIP...)
			proc.ERABEstablished = true
			proc.ERABFailed = false
		}
	}
	for _, failure := range erabFailures {
		if failure.EBI == ue.DefaultEBI {
			ue.ENBU_TEID = 0
			ue.ENBU_IP = nil
		}
		for _, pdn := range ue.PDNs {
			if pdn == nil || pdn.DefaultEBI != failure.EBI {
				continue
			}
			pdn.ENBU_TEID = 0
			pdn.ENBU_IP = nil
			pdn.ERABEstablished = false
			pdn.State = "erab-setup-failed"
		}
		if proc := ue.DedicatedBearers[failure.EBI]; proc != nil {
			proc.ENBS1UTEID = 0
			proc.ENBS1UIP = nil
			proc.ERABEstablished = false
			proc.ERABFailed = true
			proc.State = "erab-setup-failed"
		}
	}
	if !isResumeICSAttachStep(attachStep) {
		ue.AttachStep = uecontext.AttachStepWaitingAttachCplt
	}
	ue.Unlock()
	// The replacement transaction (or ordinary exact-outcome admission)
	// remains owned while local E-RAB state is applied, but the global mutex
	// must never be held across S11/SCTP/timer/repository work.
	s.s1ReplacementMu.Unlock()

	metrics.S1APMessagesTotal.WithLabelValues("InitialContextSetup", "inbound", "success").Inc()
	s.armPostICSDebugWindow(ue, "initial_context_setup_response")
	s.logPostICSDebugWindow(ue, "initial_context_setup_response_applied",
		zap.Int("erab_setup_count", len(erabSetups)),
		zap.Int("erab_failure_count", len(erabFailures)))
	if isServiceRequestResumeStep(attachStep) {
		s.handleServiceRequestReestablished(ue, log)
	} else if isTAUActiveResumeStep(attachStep) {
		s.handleActiveTAUReestablished(ue, log)
	} else {
		// Attach Complete and this response are independent events. If NAS
		// activation arrived first, this successful E-RAB result is the final
		// prerequisite for the initial access Modify Bearer procedure.
		s.tryStartInitialAccessModifyBearer(ue, "initial-context-setup-response")
	}
}

type icsResponseERABSetup struct {
	ERABID    uint8
	ENBUTEID  uint32
	ENBUIP    net.IP
	ItemValue []byte
}

// decodeICSResponseERABs parses the E-RABSetupListCtxtSURes IE value to extract
// the eNB S1-U TEID and IP from the first E-RABSetupItemCtxtSURes.
//
// Wire format of the IE value:
//
//	SEQUENCE OF (count constrained 1..256): items follow
//	Each item: inner IE container with IE 50 (E-RABSetupItemCtxtSURes)
//	IE 50 value APER-encodes E-RABSetupItemCtxtSURes SEQUENCE:
//	  ext=0, optional bits, E-RAB-ID(0..15), transportLayerAddress BIT STRING (1..160,...), GTP-TEID(SIZE 4)
func decodeICSResponseERABs(data []byte) (uint32, net.IP) {
	setup, err := decodeICSResponseERABSetup(data)
	if err != nil {
		return 0, nil
	}
	return setup.ENBUTEID, setup.ENBUIP
}

func decodeICSResponseERABSetup(data []byte) (*icsResponseERABSetup, error) {
	setups, err := decodeICSResponseERABSetups(data)
	if err != nil {
		return nil, err
	}
	return &setups[0], nil
}

func decodeICSResponseERABSetups(data []byte) ([]icsResponseERABSetup, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("short E-RABSetupListCtxtSURes")
	}
	r := aper.NewBitReader(data)

	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count == 0 {
		if err != nil {
			return nil, fmt.Errorf("decode E-RAB setup list count: %w", err)
		}
		return nil, fmt.Errorf("empty E-RAB setup list")
	}
	r.AlignToByte()

	setups := make([]icsResponseERABSetup, 0, int(count))
	for i := 0; i < int(count); i++ {
		ieID, err := aper.DecodeConstrainedWholeNumber(r, 0, 65535)
		if err != nil {
			return nil, fmt.Errorf("decode E-RAB setup item IE ID: %w", err)
		}
		if uint16(ieID) != pdu.IEERABSetupItemCtxtSURes {
			return nil, fmt.Errorf("unexpected E-RAB setup item IE ID %d", ieID)
		}
		if _, err = aper.DecodeCriticality(r); err != nil {
			return nil, fmt.Errorf("decode E-RAB setup item criticality: %w", err)
		}
		itemBytes, err := aper.ReadOpenType(r)
		if err != nil {
			return nil, fmt.Errorf("read E-RAB setup item open type: %w", err)
		}
		setup, err := decodeICSResponseERABSetupItem(itemBytes)
		if err != nil {
			return nil, err
		}
		setups = append(setups, *setup)
	}
	return setups, nil
}

func decodeICSResponseERABSetupItem(itemBytes []byte) (*icsResponseERABSetup, error) {
	ir := aper.NewBitReader(itemBytes)
	if _, err := ir.ReadBit(); err != nil {
		return nil, fmt.Errorf("decode E-RAB setup item extension bit: %w", err)
	}
	if _, err := ir.ReadBit(); err != nil {
		return nil, fmt.Errorf("decode E-RAB setup item optional bitmap: %w", err)
	}
	erabIDExt, err := ir.ReadBit()
	if err != nil {
		return nil, fmt.Errorf("decode E-RAB ID extension bit: %w", err)
	}
	if erabIDExt != 0 {
		return nil, fmt.Errorf("decode E-RAB ID: extension value not supported")
	}
	erabID, err := aper.DecodeConstrainedWholeNumber(ir, 0, 15)
	if err != nil {
		return nil, fmt.Errorf("decode E-RAB ID: %w", err)
	}
	extBit, err := ir.ReadBit()
	if err != nil {
		return nil, fmt.Errorf("decode transportLayerAddress extension bit: %w", err)
	}
	ir.AlignToByte()
	var addrBits int64
	if extBit == 0 {
		addrBits, err = aper.DecodeConstrainedWholeNumber(ir, 1, 160)
	} else {
		addrBits, err = aper.DecodeConstrainedWholeNumber(ir, 0, 65535)
	}
	if err != nil {
		return nil, fmt.Errorf("decode transportLayerAddress length: %w", err)
	}
	ir.AlignToByte()
	numBytes := int((addrBits + 7) / 8)
	addrBytes, err := ir.ReadOctets(numBytes)
	if err != nil || numBytes < 4 {
		if err != nil {
			return nil, fmt.Errorf("read transportLayerAddress: %w", err)
		}
		return nil, fmt.Errorf("transportLayerAddress too short: %d bits", addrBits)
	}
	ip := net.IP(addrBytes[:4]).To4()
	ir.AlignToByte()
	teidBytes, err := ir.ReadOctets(4)
	if err != nil {
		return nil, fmt.Errorf("read GTP-TEID: %w", err)
	}
	teid := binary.BigEndian.Uint32(teidBytes)
	return &icsResponseERABSetup{
		ERABID:    uint8(erabID),
		ENBUTEID:  teid,
		ENBUIP:    ip,
		ItemValue: append([]byte(nil), itemBytes...),
	}, nil
}

// handleInitialContextSetupFailure handles an unsuccessful Initial Context Setup.
func (s *Server) handleInitialContextSetupFailure(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	var mmeUEID uint32
	var enbUEID uint32
	var mmePresent bool
	var enbPresent bool
	var causePresent, causeDecoded bool
	var causeGroup ies.CauseGroup
	var causeValue uint8

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			if id, err := ies.DecodeMMEUEApID(ie.Value); err == nil {
				mmeUEID, mmePresent = id, true
			}
		case pdu.IEENBS1APID:
			if id, err := ies.DecodeENBUEApID(ie.Value); err == nil {
				enbUEID, enbPresent = id, true
			}
		case pdu.IECause:
			causePresent = true
			if group, value, err := ies.DecodeCause(ie.Value); err == nil {
				causeGroup, causeValue, causeDecoded = group, value, true
			}
		}
	}

	fields := []zap.Field{
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.Bool("cause_present", causePresent),
		zap.Bool("cause_decoded", causeDecoded),
	}
	if causeDecoded {
		fields = append(fields, zap.String("cause_group_name", ies.CauseGroupName(causeGroup)),
			zap.Uint8("cause_group", uint8(causeGroup)), zap.Uint8("cause", causeValue),
			zap.String("cause_name", ies.CauseName(causeGroup, causeValue)))
	}
	s.log.Warn("s1ap: Initial Context Setup Failure", fields...)

	ue, ordinaryBindingGeneration, releaseOperation, ok := s.beginInitialContextSetupOutcomeOperation(
		remoteAddr, p, mmeUEID, mmePresent, enbUEID, enbPresent,
	)
	if !ok {
		return
	}
	defer releaseOperation()

	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	if !ownerOK || owner != ue || s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending ||
		ue.S1PathSwitchPending || ue.HOState != uecontext.HOStateNone ||
		ue.ENBGlobalID != remoteAddr || ue.S1AssociationEpoch != associationEpoch || ue.ENBS1APID != enbUEID ||
		ue.S1BindingGeneration != ordinaryBindingGeneration {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	attachStep := ue.AttachStep
	ue.StopAllTimers()
	if isResumeICSAttachStep(attachStep) {
		ue.SetEMMState(emm.StateRegistered)
		ue.SetECMState(emm.ECMIdle)
		ue.AttachStep = uecontext.AttachStepNone
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	if !isResumeICSAttachStep(attachStep) {
		// Release any S-GW session that was established before the ICS failure.
		// sendDeleteSession is idempotent (checks SGWC_TEID before sending).
		s.sendDeleteSession(ue)
		s.removeUEContext(ue)
	} else {
		s.failDDNPagingIfPending(ue, "initial_context_setup_failure")
		// For Service Request / active-flag TAU resume ICS failure: keep UE and S-GW session; UE stays in idle mode.
		if isServiceRequestResumeStep(attachStep) {
			metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
		}
	}
	metrics.S1APMessagesTotal.WithLabelValues("InitialContextSetup", "inbound", "failure").Inc()
}

// handleErrorIndication handles an S1AP Error Indication from an eNB.
func (s *Server) handleErrorIndication(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	fields := []zap.Field{zap.String("remote", remoteAddr)}
	if p != nil {
		fields = append(fields,
			zap.Uint8("procedure_code", p.ProcedureCode),
			zap.String("triggering_message", p.Type.String()),
			zap.String("criticality", p.Criticality.String()),
			zap.String("raw_pdu_hex", hex.EncodeToString(p.Raw)))
	}
	var mmeUEID uint32
	var enbUEID uint32
	var causeGroup ies.CauseGroup
	var cause uint8
	var causePresent bool
	var mmePresent bool
	var enbPresent bool
	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			if id, err := ies.DecodeMMEUEApID(ie.Value); err == nil {
				mmeUEID = id
				mmePresent = true
				fields = append(fields, zap.Uint32("mme_ue_id", id))
			}
		case pdu.IEENBS1APID:
			if id, err := ies.DecodeENBUEApID(ie.Value); err == nil {
				enbUEID = id
				enbPresent = true
				fields = append(fields, zap.Uint32("enb_ue_id", id))
			}
		case pdu.IECause:
			if group, decodedCause, err := ies.DecodeCause(ie.Value); err == nil {
				causeGroup, cause, causePresent = group, decodedCause, true
				fields = append(fields,
					zap.String("cause_raw_hex", hex.EncodeToString(ie.Value)),
					zap.String("cause_group_name", ies.CauseGroupName(group)),
					zap.Uint8("cause_group", uint8(group)),
					zap.Uint8("cause", decodedCause),
					zap.String("cause_name", ies.CauseName(group, decodedCause)))
			}
		case pdu.IECriticalityDiagnostics:
			fields = append(fields, decodeCriticalityDiagnosticsFields(ie.Value)...)
		}
	}
	s.log.Warn("s1ap: ErrorIndication received", fields...)
	if causePresent && causeGroup == ies.CauseGroupProtocol && cause == ies.CauseProtocolTransferSyntaxError {
		s.failDDNPagingForSyntaxError(remoteAddr)
	}
	if causePresent && classifyUnknownIDTerminal(causeGroup, cause) && mmePresent && enbPresent {
		if s.noteS1ReplacementIncomingTerminal(s1AccessTuple{
			Remote: remoteAddr, AssociationEpoch: associationEpoch,
			MMEID: mmeUEID, ENBID: enbUEID,
			HasMMEID: true, HasENBID: true,
		}, "temporary-unknown-id-error-indication") {
			metrics.S1APMessagesTotal.WithLabelValues("ErrorIndication", "inbound", "ok").Inc()
			return
		}
	}
	if causePresent && classifyUnknownIDTerminal(causeGroup, cause) &&
		s.noteS1ReplacementOldTerminal(s1AccessTuple{
			Remote: remoteAddr, AssociationEpoch: associationEpoch, MMEID: mmeUEID, ENBID: enbUEID,
			HasMMEID: mmePresent, HasENBID: enbPresent,
		}, "unknown-id-error-indication", false) {
		metrics.S1APMessagesTotal.WithLabelValues("ErrorIndication", "inbound", "ok").Inc()
		return
	}
	s.rollbackResumeICSOnErrorIndication(remoteAddr, associationEpoch, mmeUEID, enbUEID, mmePresent, enbPresent)
	metrics.S1APMessagesTotal.WithLabelValues("ErrorIndication", "inbound", "ok").Inc()
}

// failDDNPagingForSyntaxError correlates a connectionless ErrorIndication with
// an active DDN paging transaction by its selected eNB association.  Paging
// ErrorIndications do not carry UE-associated IDs, so the remote association
// and current TAI targets are the only reliable correlation keys.
func (s *Server) failDDNPagingForSyntaxError(remoteAddr string) {
	for _, ue := range s.ueManager.List() {
		ue.Lock()
		tx := ue.DDNPaging
		if tx == nil || ddnPagingTerminal(tx.Status) {
			ue.Unlock()
			continue
		}
		txID := tx.ID
		targets := s.findStrictENBsForTAILocked(ue)
		ue.Unlock()
		for _, target := range targets {
			if target.Remote != remoteAddr {
				continue
			}
			s.log.Warn("s1ap: eNB rejected DDN Paging PDU",
				zap.String("event", "ddn_paging_rejected"),
				zap.String("transaction_id", txID),
				zap.String("target_enb", remoteAddr),
				zap.String("reason", "transfer_syntax_error"))
			s.failDDNPaging(ue, txID, gtpv2.CauseSystemFailure, "enb_transfer_syntax_error")
			break
		}
	}
}

func (s *Server) rollbackResumeICSOnErrorIndication(remoteAddr string, associationEpoch uint64, mmeUEID, enbUEID uint32, mmePresent, enbPresent bool) {
	if !mmePresent || !enbPresent {
		return
	}
	ue, bindingGeneration, releaseOperation, ok := s.beginInitialContextSetupOutcomeOperation(
		remoteAddr, &pdu.PDU{AssociationEpoch: associationEpoch}, mmeUEID, mmePresent, enbUEID, enbPresent,
	)
	if !ok {
		return
	}
	defer releaseOperation()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	exactCurrentBinding := ownerOK && owner == ue && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1PathSwitchPending &&
		ue.HOState == uecontext.HOStateNone && ue.ENBGlobalID == remoteAddr &&
		ue.S1AssociationEpoch == associationEpoch && ue.ENBS1APID == enbUEID &&
		ue.S1BindingGeneration == bindingGeneration
	if !exactCurrentBinding {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.log.Debug("s1ap: stale Error Indication ignored for non-current exact S1 pair",
			zap.String("remote", remoteAddr), zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID))
		return
	}
	attachStep := ue.AttachStep
	if !isResumeICSAttachStep(attachStep) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	resolvedMMEID := ue.MMEUES1APID
	resolvedENBID := ue.ENBS1APID
	imsi := ue.IMSI
	var rollbackOldGUTI, rollbackPendingGUTI *emm.GUTI
	if isTAUActiveResumeStep(attachStep) && ue.TAUCompletePending {
		rollbackOldGUTI, rollbackPendingGUTI = abortPendingTAUCompleteLocked(ue)
	}
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.AttachStep = uecontext.AttachStepNone
	s.invalidateASSecuritySnapshotLoggedLocked(ue, "resume-rollback")
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.ENBU_TEID = 0
	ue.ENBU_IP = nil
	ue.S1ReleasePending = false
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseAssociationEpoch = 0
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if rollbackPendingGUTI != nil {
		s.ueManager.RemoveGUTIAlias(ue, rollbackPendingGUTI)
	}
	if rollbackOldGUTI != nil {
		s.ueManager.AddGUTIAlias(ue, rollbackOldGUTI)
	}
	s.logPostICSDebugWindow(ue, "resume_ics_error_indication",
		zap.String("remote", remoteAddr),
		zap.Uint32("error_enb_ue_id", enbUEID))
	s.failDDNPagingIfPending(ue, "resume_error_indication")

	logMsg := "s1ap: access resume failed; UE restored to ECM-IDLE"
	if isServiceRequestResumeStep(attachStep) {
		logMsg = "s1ap: ServiceRequest resume failed; UE restored to ECM-IDLE"
		metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
	} else if isTAUActiveResumeStep(attachStep) {
		logMsg = "s1ap: active-flag TAU resume failed; UE restored to ECM-IDLE"
	}
	s.log.Warn(logMsg,
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", resolvedMMEID),
		zap.Uint32("enb_ue_id", resolvedENBID),
		zap.String("imsi", imsi))
}

func decodeCriticalityDiagnosticsFields(data []byte) []zap.Field {
	fields := []zap.Field{
		zap.Bool("criticality_diagnostics_present", true),
		zap.String("criticality_diagnostics_hex", hex.EncodeToString(data)),
	}
	r := aper.NewBitReader(data)
	if ext, err := r.ReadBit(); err == nil {
		fields = append(fields, zap.Uint8("criticality_diagnostics_extension", uint8(ext)))
	}
	var present [5]uint64
	for i := range present {
		bit, err := r.ReadBit()
		if err != nil {
			return fields
		}
		present[i] = uint64(bit)
	}
	if present[0] == 1 {
		r.AlignToByte()
		proc, err := r.ReadOctet()
		if err != nil {
			return fields
		}
		fields = append(fields, zap.Uint8("diagnostic_procedure_code", proc))
	}
	if present[1] == 1 {
		v, err := r.ReadBits(2)
		if err != nil {
			return fields
		}
		fields = append(fields,
			zap.Uint8("diagnostic_triggering_message", uint8(v)),
			zap.String("diagnostic_triggering_message_name", pdu.PDUType(v).String()))
	}
	if present[2] == 1 {
		crit, err := aper.DecodeCriticality(r)
		if err != nil {
			return fields
		}
		fields = append(fields, zap.String("diagnostic_procedure_criticality", crit.String()))
	}
	if present[3] == 1 {
		fields = append(fields, zap.Bool("diagnostic_ie_list_present", true))
	}
	if present[4] == 1 {
		fields = append(fields, zap.Bool("diagnostic_ie_extensions_present", true))
	}
	return fields
}

// sendUEContextReleaseCommand sends a UE Context Release Command with NAS/normal-release cause.
func (s *Server) sendUEContextReleaseCommand(enbAddr string, mmeUEID, enbUEID uint32) error {
	return s.sendUEContextReleaseCommandCause(enbAddr, mmeUEID, enbUEID, ies.CauseGroupNAS, 0)
}

func (s *Server) sendUEContextReleaseCommandConfirmed(enbAddr string, associationEpoch uint64, mmeUEID, enbUEID uint32, timeout time.Duration) error {
	return s.sendUEContextReleaseCommandCauseWithSender(enbAddr, mmeUEID, enbUEID, ies.CauseGroupNAS, 0,
		func(remote string, msg []byte) error {
			return s.sendToAssociationConfirmedWithFIFOAdmissionAndCommit(remote, associationEpoch, msg, timeout, s.reusedHandoverReleaseAdmission(remote, associationEpoch, mmeUEID, enbUEID), nil)
		})
}

// sendUEContextReleaseCommandCause sends a UE Context Release Command with a caller-specified cause.
func (s *Server) sendUEContextReleaseCommandCause(enbAddr string, mmeUEID, enbUEID uint32, group ies.CauseGroup, cause uint8) error {
	return s.sendUEContextReleaseCommandCauseWithSender(enbAddr, mmeUEID, enbUEID, group, cause, s.sendToAddr)
}

func (s *Server) sendUEContextReleaseCommandCauseOnAssociation(enbAddr string, associationEpoch uint64, mmeUEID, enbUEID uint32, group ies.CauseGroup, cause uint8) error {
	return s.sendUEContextReleaseCommandCauseWithSender(enbAddr, mmeUEID, enbUEID, group, cause,
		func(remote string, msg []byte) error {
			return s.sendToAssociationConfirmedWithFIFOAdmissionAndCommit(remote, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, s.reusedHandoverReleaseAdmission(remote, associationEpoch, mmeUEID, enbUEID), nil)
		})
}

func (s *Server) sendUEContextReleaseCommandCauseWithSender(enbAddr string, mmeUEID, enbUEID uint32, group ies.CauseGroup, cause uint8, sender func(string, []byte) error) error {
	idsValue := encodeUES1APIDs(mmeUEID, enbUEID)
	causeValue := ies.EncodeCause(group, cause)
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEUES1APIDs, Criticality: aper.CriticalityReject, Value: idsValue},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeValue},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcUEContextRelease, aper.CriticalityReject, ieList)
	err := sender(enbAddr, msg)
	if err != nil {
		s.log.Warn("s1ap: UE Context Release Command write failed",
			zap.String("remote", enbAddr),
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.Error(err))
		return err
	}
	s.log.Info("s1ap: UE Context Release Command sent",
		zap.String("remote", enbAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.String("cause_group_name", ies.CauseGroupName(group)),
		zap.Uint8("cause_group", uint8(group)),
		zap.Uint8("cause", cause),
		zap.String("cause_name", ies.CauseName(group, cause)),
		zap.String("ue_s1ap_ids_hex", hex.EncodeToString(idsValue)))
	metrics.S1APMessagesTotal.WithLabelValues("UEContextRelease", "outbound", "command").Inc()
	return nil
}

// HandleRABRResult is called when a Release Access Bearers Response arrives.
func (s *Server) HandleRABRResult(mmeUEID uint32, result *gtpv2.ReleaseAccessBearersResult, err error) {
	if s.handleS1ReplacementRABRResult(mmeUEID, result, err) {
		return
	}
	if s.handleS1DisconnectRABRResult(mmeUEID, result, err) {
		return
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}

	ue.Lock()
	if !ue.S1ReleasePending {
		ue.Unlock()
		return
	}
	tx := ue.S1ReleaseRABR
	if tx == nil || tx.CommandSent || result == nil || result.TransactionID != tx.ID ||
		tx.BindingGeneration != ue.S1BindingGeneration || tx.BindingGeneration != ue.S1ReleaseGeneration {
		ue.Unlock()
		return
	}
	{
		if session := tx.Sessions[rabrSessionKey(result.Peer, result.RequestedSGWCTEID)]; session != nil && session.Result == uecontext.RABRSessionPending {
			session.ResponseAt = time.Now()
			session.ResponseHeaderTEID = result.ResponseHeaderTEID
			session.Cause = result.Cause
			session.Result = classifyRABRSessionResult(result.Cause, err)
		}
	}
	action := s.maybeFinalizePreservedS1ReleaseLocked(ue)
	ue.Unlock()
	if action == nil {
		return
	}
	if err != nil {
		action.LogFields = append(action.LogFields, zap.Error(err))
	}
	s.log.Info("s1ap: RABR release transaction completed", action.LogFields...)
	if err := s.sendUEContextReleaseCommandCauseOnAssociation(action.ENBAddr, action.AssociationEpoch,
		mmeUEID, action.ENBUEID, action.CauseGroup, action.Cause); err != nil {
		s.log.Warn("s1ap: exact post-RABR Release Command failed", append(action.LogFields, zap.Error(err))...)
	}
}

func clearUEAccessPathsLocked(ue *uecontext.Context) {
	ue.ENBU_TEID = 0
	ue.ENBU_IP = nil
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		pdn.ENBU_TEID = 0
		pdn.ENBU_IP = nil
		pdn.ERABEstablished = false
		// A Release Access Bearers transition invalidates the previous MBR
		// acceptance. A later ICS must establish a fresh, correlated S11 FORW
		// result before this PDN can return to active.
		pdn.ModifyBearerSent = false
		pdn.ModifyBearerAccepted = false
		pdn.ModifyBearerFailed = false
		pdn.ModifyBearerDeferred = false
		pdn.ModifyBearerFallbackSent = false
		pdn.ModifyBearerRetryAttempts = 0
		if pdn.State != "pdn-disconnect-delete-session-pending" {
			pdn.State = "idle"
		}
	}
	for _, bearer := range ue.DedicatedBearers {
		if bearer == nil {
			continue
		}
		bearer.ENBS1UTEID = 0
		bearer.ENBS1UIP = nil
		bearer.ERABEstablished = false
		if bearer.State != "tau-suspended" {
			bearer.State = "idle"
		}
	}
}

// ueAccessPathsClearedLocked proves that an ECM-IDLE Context has no local
// eNB transport address/TEID or established E-RAB left to destroy. InitialUE
// TAU may use the rollback-to-idle path only from this pre-procedure state;
// clearing a previously active access path requires owned S11 RABR instead.
func ueAccessPathsClearedLocked(ue *uecontext.Context) bool {
	if ue == nil || ue.ENBU_TEID != 0 || len(ue.ENBU_IP) != 0 {
		return false
	}
	for _, pdn := range ue.PDNs {
		if pdn != nil && (pdn.ENBU_TEID != 0 || len(pdn.ENBU_IP) != 0 || pdn.ERABEstablished) {
			return false
		}
	}
	for _, bearer := range ue.DedicatedBearers {
		if bearer != nil && (bearer.ENBS1UTEID != 0 || len(bearer.ENBS1UIP) != 0 || bearer.ERABEstablished) {
			return false
		}
	}
	return true
}

func (s *Server) beginPreservedS1Release(ue *uecontext.Context, remoteAddr string, associationEpoch uint64, enbUEID uint32, causeGroup ies.CauseGroup, causeValue uint8) {
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	emmState := ue.EMMState
	imsi := ue.IMSI
	if emmState != emm.StateTrackingAreaUpdating {
		s.stopS1AccessTimersLocked(ue)
	}
	ue.LastReleaseCause = ies.CauseName(causeGroup, causeValue)
	ue.S1ReleasePending = true
	ue.S1ReleaseENBID = enbUEID
	ue.S1ReleaseENBAddr = remoteAddr
	ue.S1ReleaseAssociationEpoch = associationEpoch
	ue.S1ReleaseGeneration = ue.S1BindingGeneration
	ue.S1ReleaseCauseGroup = uint8(causeGroup)
	ue.S1ReleaseCauseValue = causeValue
	ue.S1BindingState = uecontext.S1BindingReleasePending
	bindingGeneration := ue.S1BindingGeneration
	ue.Unlock()

	s.log.Info("s1ap: UE S1 release pending",
		zap.String("remote", remoteAddr),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.String("imsi", imsi),
		zap.Uint64("binding_generation", bindingGeneration),
		zap.String("binding_state", uecontext.S1BindingReleasePending.String()),
		zap.Bool("binding_preserved", true))
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "S1_RELEASED")
	if s.startPreservedS1ReleaseRABR(ue) {
		return
	}
	if err := s.sendUEContextReleaseCommandCauseOnAssociation(remoteAddr, associationEpoch, mmeUEID, enbUEID, causeGroup, causeValue); err != nil {
		s.log.Warn("s1ap: exact preserved Release Command failed",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID), zap.Error(err))
	}
}

func rabrSessionKey(peer string, teid uint32) string {
	return fmt.Sprintf("%s|%08x", peer, teid)
}

func classifyRABRSessionResult(cause uint8, err error) uecontext.RABRSessionResult {
	if err == nil && cause == gtpv2.CauseRequestAccepted {
		return uecontext.RABRSessionAccepted
	}
	if cause == gtpv2.CauseContextNotFound {
		return uecontext.RABRSessionContextNotFound
	}
	return uecontext.RABRSessionPeerError
}

func (s *Server) buildS1ReleaseRABRTransactionLocked(ue *uecontext.Context) *uecontext.S1ReleaseRABRTransaction {
	tx := &uecontext.S1ReleaseRABRTransaction{
		ID:                fmt.Sprintf("rabr-%d-%d", ue.MMEUES1APID, time.Now().UnixNano()),
		BindingGeneration: ue.S1ReleaseGeneration,
		ENBAddr:           ue.S1ReleaseENBAddr,
		AssociationEpoch:  ue.S1ReleaseAssociationEpoch,
		ENBUEID:           ue.S1ReleaseENBID,
		StartedAt:         time.Now(),
		ReleaseCause:      ue.LastReleaseCause,
		Sessions:          make(map[string]*uecontext.S1ReleaseRABRSession),
	}
	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || pdn.SGWAddress == "" || pdn.SGWC_TEID == 0 || pdnDisconnectInProgress(pdn) {
			continue
		}
		key := rabrSessionKey(pdn.SGWAddress, pdn.SGWC_TEID)
		if _, exists := tx.Sessions[key]; exists {
			continue
		}
		tx.Sessions[key] = &uecontext.S1ReleaseRABRSession{
			Key:                        key,
			APN:                        pdn.APN,
			DefaultEBI:                 pdn.DefaultEBI,
			MMES11TEID:                 pdn.LocalS11TEID,
			SGWS11TEID:                 pdn.SGWC_TEID,
			SGWS11Addr:                 pdn.SGWAddress,
			SessionState:               pdn.State,
			LastSuccessfulS11Procedure: pdn.LastSuccessfulS11Procedure,
			Result:                     uecontext.RABRSessionPending,
		}
	}
	if ue.SGWAddress != "" && ue.SGWC_TEID != 0 {
		key := rabrSessionKey(ue.SGWAddress, ue.SGWC_TEID)
		if _, exists := tx.Sessions[key]; !exists {
			tx.Sessions[key] = &uecontext.S1ReleaseRABRSession{
				Key:                        key,
				APN:                        ue.APN,
				DefaultEBI:                 ue.DefaultEBI,
				MMES11TEID:                 ue.LocalS11TEID,
				SGWS11TEID:                 ue.SGWC_TEID,
				SGWS11Addr:                 ue.SGWAddress,
				SessionState:               "legacy",
				LastSuccessfulS11Procedure: "",
				Result:                     uecontext.RABRSessionPending,
			}
		}
	}
	if len(tx.Sessions) == 0 {
		return nil
	}
	return tx
}

func (s *Server) startPreservedS1ReleaseRABR(ue *uecontext.Context) bool {
	rabClient, ok := s.s11.(S11RABClient)
	if !ok {
		return false
	}

	ue.Lock()
	tx := s.buildS1ReleaseRABRTransactionLocked(ue)
	if tx == nil {
		ue.Unlock()
		return false
	}
	ue.S1ReleaseRABR = tx
	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	ecmState := ue.ECMState.String()
	emmState := ue.EMMState.String()
	selectedSessions := make([]*uecontext.S1ReleaseRABRSession, 0, len(tx.Sessions))
	selectedKeys := make([]string, 0, len(tx.Sessions))
	for _, session := range tx.Sessions {
		selectedSessions = append(selectedSessions, session)
		selectedKeys = append(selectedKeys, session.Key)
	}
	ue.StartTimer(s1ReleaseRABRTimerName, s1ReleaseRABRTimeout, func() {
		s.handleS1ReleaseRABRTimeout(mmeUEID, tx.ID)
	})
	ue.Unlock()

	s.log.Info("s1ap: preparing Release Access Bearers requests",
		zap.String("event", "rabr_prepare"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.Int("pdn_count", len(selectedSessions)),
		zap.Int("active_session_count", len(selectedSessions)),
		zap.Strings("selected_sessions", selectedKeys),
		zap.String("ecm_state", ecmState),
		zap.String("emm_state", emmState),
		zap.String("release_cause", tx.ReleaseCause))

	for _, session := range selectedSessions {
		req := &gtpv2.ReleaseAccessBearersRequest{
			SGWAddress:       session.SGWS11Addr,
			SGWC_TEID:        session.SGWS11TEID,
			OriginatingNode:  gtpv2.NodeTypeMME,
			MMES11TEID:       session.MMES11TEID,
			APN:              session.APN,
			DefaultEBI:       session.DefaultEBI,
			SessionState:     session.SessionState,
			LastS11Procedure: session.LastSuccessfulS11Procedure,
			TransactionID:    tx.ID,
		}
		seq, err := rabClient.SendRABR(mmeUEID, req)
		ue.Lock()
		if current := ue.S1ReleaseRABR; current != nil && current.ID == tx.ID {
			if tracked := current.Sessions[session.Key]; tracked != nil {
				if err != nil {
					tracked.ResponseAt = time.Now()
					tracked.Result = uecontext.RABRSessionLocalValidationFailed
				} else {
					tracked.Sequence = seq
					tracked.SentAt = time.Now()
				}
			}
		}
		action := s.maybeFinalizePreservedS1ReleaseLocked(ue)
		ue.Unlock()
		if err != nil {
			s.log.Warn("s1ap: Release Access Bearers Request send failed",
				zap.String("event", "rabr_send_failed"),
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("imsi", imsi),
				zap.String("apn", session.APN),
				zap.Uint8("ebi", session.DefaultEBI),
				zap.String("peer", session.SGWS11Addr),
				zap.Uint32("sgw_s11_teid", session.SGWS11TEID),
				zap.Error(err))
			if action != nil {
				s.log.Warn("s1ap: finalizing S1 release with local RABR send failures", action.LogFields...)
				if releaseErr := s.sendUEContextReleaseCommandCauseOnAssociation(action.ENBAddr, action.AssociationEpoch,
					mmeUEID, action.ENBUEID, action.CauseGroup, action.Cause); releaseErr != nil {
					s.log.Warn("s1ap: exact local-RABR-failure Release Command failed", append(action.LogFields, zap.Error(releaseErr))...)
				}
			}
		}
	}
	return true
}

func (s *Server) handleS1ReleaseRABRTimeout(mmeUEID uint32, transactionID string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	tx := ue.S1ReleaseRABR
	if tx == nil || tx.CommandSent || tx.ID != transactionID || !ue.S1ReleasePending ||
		tx.BindingGeneration != ue.S1BindingGeneration || tx.BindingGeneration != ue.S1ReleaseGeneration {
		ue.Unlock()
		return
	}
	for _, session := range tx.Sessions {
		if session != nil && session.Result == uecontext.RABRSessionPending {
			session.Result = uecontext.RABRSessionTimedOut
			session.ResponseAt = time.Now()
		}
	}
	action := s.maybeFinalizePreservedS1ReleaseLocked(ue)
	ue.Unlock()
	if action != nil {
		s.log.Warn("s1ap: RABR transaction timed out", action.LogFields...)
		if err := s.sendUEContextReleaseCommandCauseOnAssociation(action.ENBAddr, action.AssociationEpoch,
			mmeUEID, action.ENBUEID, action.CauseGroup, action.Cause); err != nil {
			s.log.Warn("s1ap: exact timed-out RABR Release Command failed", append(action.LogFields, zap.Error(err))...)
		}
	}
}

func (s *Server) maybeFinalizePreservedS1ReleaseLocked(ue *uecontext.Context) *s1ReleaseRABRAction {
	tx := ue.S1ReleaseRABR
	if tx == nil || tx.CommandSent {
		return nil
	}
	var accepted, failed, timedOut int
	failedPDNs := make([]string, 0)
	failedTEIDs := make([]uint32, 0)
	causes := make([]uint8, 0)
	for _, session := range tx.Sessions {
		if session == nil {
			continue
		}
		switch session.Result {
		case uecontext.RABRSessionPending:
			return nil
		case uecontext.RABRSessionAccepted:
			accepted++
		case uecontext.RABRSessionTimedOut:
			timedOut++
			failed++
			failedPDNs = append(failedPDNs, session.APN)
			failedTEIDs = append(failedTEIDs, session.SGWS11TEID)
		default:
			failed++
			failedPDNs = append(failedPDNs, session.APN)
			failedTEIDs = append(failedTEIDs, session.SGWS11TEID)
			causes = append(causes, session.Cause)
		}
	}
	if failed == 0 {
		tx.PolicyApplied = "all_accepted"
	} else if accepted == 0 {
		tx.PolicyApplied = "all_failed_continue_s1_release"
	} else {
		tx.PolicyApplied = "partial_failure_continue_s1_release"
	}
	tx.CommandSent = true
	ue.StopTimer(s1ReleaseRABRTimerName)
	clearUEAccessPathsLocked(ue)
	enbAddr := ue.S1ReleaseENBAddr
	enbUEID := ue.S1ReleaseENBID
	group := ies.CauseGroup(ue.S1ReleaseCauseGroup)
	cause := ue.S1ReleaseCauseValue
	fields := []zap.Field{
		zap.String("event", "ecm_idle_transition"),
		zap.Uint32("mme_ue_id", ue.MMEUES1APID),
		zap.String("imsi", ue.IMSI),
		zap.Int("rabr_total", len(tx.Sessions)),
		zap.Int("rabr_accepted", accepted),
		zap.Int("rabr_failed", failed),
		zap.Int("rabr_timed_out", timedOut),
		zap.String("policy_applied", tx.PolicyApplied),
		zap.Strings("failed_pdns", failedPDNs),
		zap.Uint32s("failed_teids", failedTEIDs),
		zap.Uint8s("causes", causes),
	}
	return &s1ReleaseRABRAction{
		ENBAddr:          enbAddr,
		AssociationEpoch: ue.S1ReleaseAssociationEpoch,
		ENBUEID:          enbUEID,
		CauseGroup:       group,
		Cause:            cause,
		LogFields:        fields,
	}
}

// encodeUES1APIDs encodes the UE-S1AP-IDs CHOICE (pair form) per APER X.691.
// CHOICE and SEQUENCE preamble bits are packed continuously; do not byte-align
// between the CHOICE selector and the selected UE-S1AP-ID-pair value.
func encodeUES1APIDs(mmeUEID, enbUEID uint32) []byte {
	return ies.EncodeUES1APIDPair(mmeUEID, enbUEID)
}
