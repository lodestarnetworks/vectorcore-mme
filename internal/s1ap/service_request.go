// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const serviceRequestReleaseWaitTimeout = 500 * time.Millisecond

type resumeBearerSelectionRecord struct {
	EBI                    uint8  `json:"ebi"`
	BearerType             string `json:"bearer_type"`
	LinkedEBI              uint8  `json:"linked_ebi"`
	APN                    string `json:"apn"`
	QCI                    uint8  `json:"qci"`
	ARPPriority            uint8  `json:"arp"`
	State                  string `json:"state"`
	NASAccepted            bool   `json:"nas_accepted"`
	ERABEstablished        bool   `json:"erab_established"`
	ModifyBearerSent       bool   `json:"modify_bearer_sent"`
	ModifyBearerAccepted   bool   `json:"modify_bearer_accepted"`
	SGWS1UIP               string `json:"sgw_s1u_ip"`
	SGWS1UTEID             uint32 `json:"sgw_s1u_teid"`
	PreviousENBS1UTEID     uint32 `json:"previous_enb_s1u_teid"`
	PendingTransactionType string `json:"pending_transaction_type"`
	PendingTransactionID   string `json:"pending_transaction_id"`
	SelectedForResume      bool   `json:"selected_for_resume"`
	SelectionReason        string `json:"selection_reason"`
}

// handleServiceRequest handles a NAS Service Request arriving via Initial UE Message
// (ECM-IDLE UE re-establishing S1 connectivity).
//
// tempUE is the freshly allocated context from handleInitialUEMessage; it holds
// the new S1AP IDs and TAI from the Initial UE Message.  The real UE context is
// found by constructing a GUTI from the S-TMSI carried in the S1AP message.
func (s *Server) handleServiceRequest(
	tempUE *uecontext.Context,
	mmec uint8, mtmsi uint32, stmsiRaw []byte, stmsiPresent bool,
	tai *ies.TAI, nasPDU []byte,
) {
	tempUE.Lock()
	enbUEID := tempUE.ENBS1APID
	enbAddr := tempUE.ENBGlobalID
	tempAssociationEpoch := tempUE.S1AssociationEpoch
	tempMmeUEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	log := s.log.With(
		zap.String("remote", enbAddr),
		zap.String("procedure", "ServiceRequest"),
		zap.Uint32("tmp_mme_ue_id", tempMmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)
	log.Info("s1ap: ServiceRequest received",
		zap.String("nas_hex", hex.EncodeToString(nasPDU)),
		zap.String("stmsi_raw", hex.EncodeToString(stmsiRaw)),
		zap.Bool("stmsi_present", stmsiPresent),
		zap.Uint8("decoded_mmec", mmec),
		zap.Uint32("decoded_mtmsi", mtmsi),
		zap.String("decoded_mtmsi_hex", fmt.Sprintf("0x%08x", mtmsi)))

	reject := func(cause uint8) {
		log.Warn("s1ap: ServiceRequest rejected",
			zap.Uint8("emm_cause", cause),
			zap.String("nas_hex", hex.EncodeToString(nasPDU)),
			zap.String("stmsi_raw", hex.EncodeToString(stmsiRaw)),
			zap.Uint8("decoded_mmec", mmec),
			zap.Uint32("decoded_mtmsi", mtmsi))
		if err := s.sendServiceReject(tempMmeUEID, enbUEID, enbAddr, tempAssociationEpoch, cause); err != nil {
			log.Warn("s1ap: temporary Service Reject exact send failed", zap.Error(err))
		}
		s.removeUEContext(tempUE)
		metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
	}
	rejectMissingContext := func() {
		log.Warn("s1ap: ServiceRequest rejected after context miss",
			zap.Uint8("emm_cause", emm.CauseImplicitlyDetached))
		if err := s.sendServiceReject(tempMmeUEID, enbUEID, enbAddr, tempAssociationEpoch, emm.CauseImplicitlyDetached); err != nil {
			log.Warn("s1ap: missing-context Service Reject exact send failed", zap.Error(err))
		}
		// Cause 10 asks the UE to start a fresh attach. Close this temporary S1
		// binding so that attach necessarily arrives as a new InitialUE message.
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
	}

	if !stmsiPresent {
		log.Warn("s1ap: ServiceRequest: no S-TMSI in Initial UE Message")
		rejectMissingContext()
		return
	}

	// Construct GUTI from S-TMSI + our own PLMN + MMEGI. GUTI uses the NAS/EMM
	// TBCD PLMN layout, not the S1AP PLMNIdentity helper.
	plmn, err := security.EncodePLMN(s.nfCfg.MCC, s.nfCfg.MNC)
	if err != nil {
		log.Error("s1ap: ServiceRequest: failed to encode PLMN", zap.Error(err))
		reject(emm.CauseNetworkFailure)
		return
	}
	lookupGUTI := &emm.GUTI{
		MMEGI: s.nfCfg.MMEGI,
		MMEC:  mmec,
		MTMSI: mtmsi,
	}
	copy(lookupGUTI.PLMN[:], plmn)
	gutiStr := uecontext.SerialiseGUTI(lookupGUTI)

	realUE, ok := s.ueManager.GetByGUTI(gutiStr)
	if !ok {
		// Not in memory: the usual cause is an MME restart. Try to rehydrate
		// the context from the persisted recovery record before rejecting.
		realUE, ok = s.recoverUEFromStore(gutiStr)
	}
	if !ok {
		log.Warn("s1ap: ServiceRequest: GUTI not found",
			zap.String("lookup_result", "miss"),
			zap.String("lookup_guti", gutiStr),
			zap.Uint8("mmec", mmec),
			zap.Uint32("mtmsi", mtmsi),
			zap.String("mtmsi_hex", fmt.Sprintf("0x%08x", mtmsi)))
		rejectMissingContext()
		return
	}
	// Pin the authoritative owner before reading its security context. The
	// short-MAC check may be relatively expensive, but the operation is bounded;
	// terminal removal either wins before this point or waits for the verified
	// InitialUE decision and its exact S1 handoff to finish.
	operationLifetime, live := s.ueManager.AcquireOperationLifetime(realUE)
	if !live {
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	operationTransferred := false
	defer func() {
		if !operationTransferred {
			operationLifetime.Release()
		}
	}()
	// Snapshot fields under the real UE lock.
	realUE.Lock()
	intAlg := realUE.IntAlg
	encAlg := realUE.EncAlg
	nasKSI := realUE.NASKSI
	knasInt := append([]byte(nil), realUE.KNASint...)
	knasEnc := append([]byte(nil), realUE.KNASenc...)
	ulCount := uint32(realUE.ULNASCount)
	defaultEBI := realUE.DefaultEBI
	sgwUTEID := realUE.SGWU_TEID
	sgwUIP := append(net.IP(nil), realUE.SGWU_IP...)
	emmState := realUE.EMMState
	ecmState := realUE.ECMState
	releasePending := realUE.S1ReleasePending
	releaseENBID := realUE.S1ReleaseENBID
	boundENBUEID := realUE.ENBS1APID
	boundENBAddr := realUE.ENBGlobalID
	boundAssociationEpoch := realUE.S1AssociationEpoch
	bindingGeneration := realUE.S1BindingGeneration
	bindingState := realUE.S1BindingState
	obsoleteReleaseCount := len(realUE.ObsoleteS1Releases)
	realMmeUEID := realUE.MMEUES1APID
	imsi := realUE.IMSI
	attachStep := realUE.AttachStep
	realUE.Unlock()
	authentication := s1ReplacementAuthenticationSnapshot{
		Old: s1AccessTuple{
			Remote: boundENBAddr, AssociationEpoch: boundAssociationEpoch,
			MMEID: realMmeUEID, ENBID: boundENBUEID,
			HasMMEID: true, HasENBID: boundENBAddr != "", Generation: bindingGeneration,
		},
		NASKSI: nasKSI, IntAlg: intAlg, EncAlg: encAlg,
		KNASint: append([]byte(nil), knasInt...), KNASenc: append([]byte(nil), knasEnc...),
	}

	log = log.With(zap.Uint32("mme_ue_id", realMmeUEID))
	log.Info("s1ap: ServiceRequest lookup result",
		zap.String("lookup_result", "hit"),
		zap.String("lookup_guti", gutiStr),
		zap.String("imsi", imsi),
		zap.Stringer("emm_state", emmState),
		zap.Stringer("ecm_state", ecmState),
		zap.Uint8("default_ebi", defaultEBI),
		zap.Uint32("sgw_s1u_teid", sgwUTEID),
		zap.String("sgw_s1u_teid_hex", fmt.Sprintf("0x%08x", sgwUTEID)),
		zap.String("sgw_s1u_ipv4", sgwUIP.String()),
		zap.Uint32("ul_nas_count", ulCount),
		zap.Uint8("attach_step", attachStep),
		zap.Bool("s1_release_pending", releasePending),
		zap.Uint32("s1_release_enb_ue_id", releaseENBID))

	resumePending := attachStep == uecontext.AttachStepWaitingICSRespSR
	incomingAssociationEpoch := tempAssociationEpoch
	incomingDifferentBinding := boundENBUEID != enbUEID || boundENBAddr != enbAddr || boundAssociationEpoch != incomingAssociationEpoch

	// Validate UE state.
	if emmState != emm.StateRegistered && !resumePending {
		log.Warn("s1ap: ServiceRequest: UE not in Registered state", zap.Stringer("state", emmState))
		reject(emm.CauseImplicitlyDetached)
		return
	}
	if ecmState != emm.ECMIdle && !resumePending && !incomingDifferentBinding {
		// A fresh InitialUE is a distinct logical connection even when an eNB
		// reuses the same numeric eNB UE ID. Continue through short-MAC
		// verification, then put the authenticated request behind BBM.
		log.Info("s1ap: ServiceRequest reused current numeric eNB UE ID; authentication required before collision containment")
	}
	if ecmState == emm.ECMConnected && incomingDifferentBinding {
		log.Info("s1ap: ServiceRequest arrived on different S1 binding",
			zap.Uint32("old_enb_ue_id", boundENBUEID),
			zap.Uint32("new_enb_ue_id", enbUEID),
			zap.String("old_remote", boundENBAddr),
			zap.String("new_remote", enbAddr),
			zap.Uint64("old_binding_generation", bindingGeneration))
	}
	if defaultEBI == 0 || sgwUTEID == 0 {
		log.Warn("s1ap: ServiceRequest: no active bearer")
		reject(emm.CauseNoEPSBearerContextActivated)
		return
	}

	// Verify short MAC.
	ok, macDetails := emm.VerifyShortMACDetailed(nasPDU, intAlg, knasInt, ulCount)
	var reconstructedCount uint32
	if macDetails != nil {
		reconstructedCount = macDetails.ReconstructedCount
	}
	if macDetails == nil || macDetails.KSI != nasKSI {
		ok = false
	}
	if !ok {
		log.Warn("s1ap: ServiceRequest: short MAC verification failed",
			zap.Uint32("stored_ul_nas_count", ulCount),
			zap.String("nas_hex_full", hex.EncodeToString(nasPDU)),
			zap.String("nas_hex_used_for_mac", serviceRequestMACInputHex(macDetails)),
			zap.String("extracted_short_mac_hex", serviceRequestExpectedShortMACHex(macDetails)),
			zap.Uint8("ksi", serviceRequestKSI(macDetails)),
			zap.Uint8("sequence_number_raw", serviceRequestSequenceNumber(macDetails)),
			zap.Uint32("reconstructed_count", reconstructedCount),
			zap.Uint32("overflow", serviceRequestOverflow(macDetails)),
			zap.Uint8("bearer", serviceRequestBearer(macDetails)),
			zap.Uint8("direction", serviceRequestDirection(macDetails)),
			zap.String("knas_int_prefix_hex", truncateHex(knasInt, 8)),
			zap.String("computed_mac_hex", serviceRequestComputedMACHex(macDetails)),
			zap.String("computed_short_mac_hex", serviceRequestComputedShortMACHex(macDetails)),
			zap.String("expected_short_mac_hex", serviceRequestExpectedShortMACHex(macDetails)))
		reject(emm.CauseUEIdentityCannotBeDerived)
		return
	}
	log.Info("s1ap: ServiceRequest short MAC verified",
		zap.Uint32("stored_ul_nas_count", ulCount),
		zap.Uint32("reconstructed_ul_nas_count", reconstructedCount),
		zap.String("nas_hex_used_for_mac", serviceRequestMACInputHex(macDetails)),
		zap.String("computed_short_mac_hex", serviceRequestComputedShortMACHex(macDetails)),
		zap.String("expected_short_mac_hex", serviceRequestExpectedShortMACHex(macDetails)))
	if s.afterServiceRequestAuthenticated != nil {
		s.afterServiceRequestAuthenticated(realUE, tempUE, operationLifetime)
	}
	if s.containInitialUEBehindDisconnectRABR(realUE, tempUE, log) {
		return
	}

	// Every authenticated InitialUE arriving while a different connected S1
	// tuple is authoritative is a collision, even if the eNB happens to reuse
	// the same numeric eNB-UE-S1AP-ID. It must enter the exact-terminal BBM
	// transaction or be contained by releasing only the temporary tuple; the
	// ordinary path below is for a stable idle owner only.
	if ecmState == emm.ECMConnected && !resumePending {
		if s.beginServiceRequestS1Replacement(realUE, tempUE, tai, nasPDU, ulCount, reconstructedCount, authentication, log) {
			return
		}
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}

	if !s.beginInitialUEOwnerOperation(realUE, operationLifetime) {
		log.Warn("s1ap: authenticated ServiceRequest contained behind active owner or terminal gate")
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	operationTransferred = true
	defer s.finishInitialUEOwnerOperationWithLifetime(realUE, operationLifetime)
	if s.afterServiceRequestOwnerAdmitted != nil {
		s.afterServiceRequestOwnerAdmitted(realUE, tempUE, operationLifetime)
	}

	// Revalidate every security/identity/state input used above after acquiring
	// the exclusive InitialUE gate. A Reset, NAS callback, or an earlier resume
	// which won during short-MAC verification makes this request stale without
	// consuming UL COUNT or changing either logical S1 tuple.
	realUE.Lock()
	stableOwner := operationLifetime.Valid() && realUE.MMEUES1APID == realMmeUEID &&
		realUE.S1BindingGeneration == bindingGeneration && uint32(realUE.ULNASCount) == ulCount &&
		realUE.ENBS1APID == boundENBUEID && realUE.ENBGlobalID == boundENBAddr &&
		realUE.S1AssociationEpoch == boundAssociationEpoch && realUE.NASKSI == nasKSI &&
		realUE.IntAlg == intAlg && realUE.EncAlg == encAlg &&
		bytes.Equal(realUE.KNASint, knasInt) && bytes.Equal(realUE.KNASenc, knasEnc) &&
		!realUE.S1ResetPending && !realUE.S1TerminalRemovalPending &&
		realUE.EMMState == emmState && realUE.ECMState == ecmState && realUE.AttachStep == attachStep &&
		realUE.DefaultEBI == defaultEBI && realUE.SGWU_TEID == sgwUTEID &&
		realUE.S1ReleasePending == releasePending && realUE.S1ReleaseENBID == releaseENBID &&
		realUE.S1BindingState == bindingState && len(realUE.ObsoleteS1Releases) == obsoleteReleaseCount
	if !resumePending {
		stableOwner = stableOwner && ecmState == emm.ECMIdle && !releasePending &&
			bindingState == uecontext.S1BindingReleased && obsoleteReleaseCount == 0
	}
	realUE.Unlock()
	if !stableOwner {
		log.Warn("s1ap: authenticated ServiceRequest owner changed before atomic S1 transfer")
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	// Short-MAC verification plus the exclusive owner gate binds this return to
	// the retained EPS context; a bare Initial UE Message never refreshes reachability.
	s.refreshReachability(realUE, "service-request-short-mac")

	if resumePending {
		realUE.Lock()
		currentENBUEID := realUE.ENBS1APID
		currentENBAddr := realUE.ENBGlobalID
		currentAssociationEpoch := realUE.S1AssociationEpoch
		currentGeneration := realUE.S1BindingGeneration
		realUE.Unlock()
		if currentENBUEID != enbUEID || currentENBAddr != enbAddr || currentAssociationEpoch != incomingAssociationEpoch {
			log.Warn("s1ap: ServiceRequest ignored; another binding resume is already in progress",
				zap.Uint32("winning_enb_ue_id", currentENBUEID),
				zap.String("winning_remote", currentENBAddr),
				zap.Uint64("winning_binding_generation", currentGeneration))
			s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
			metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
			return
		}
		s.removeUEContext(tempUE)
		log.Info("s1ap: duplicate ServiceRequest ignored; ICS resume already pending",
			zap.Uint64("binding_generation", currentGeneration))
		return
	}

	// Transfer S1AP context from tempUE to the real UE.
	unlockTuple, tupleErr := s.lockS1TupleMutation(realUE, enbAddr, incomingAssociationEpoch, enbUEID)
	if tupleErr != nil {
		log.Warn("s1ap: authenticated ServiceRequest tuple publication blocked by exact Reset reservation", zap.Error(tupleErr))
		s.releaseTemporaryInitialUE(tempUE, enbAddr, tempAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	realUE.Lock()
	realUE.StopTimer(uecontext.TimerT3413)
	oldENBUEID := realUE.ENBS1APID
	oldENBAddr := realUE.ENBGlobalID
	oldBindingGeneration := realUE.S1BindingGeneration
	oldAssociationEpoch := realUE.S1AssociationEpoch
	bindingReplaced := realUE.S1BindingState == uecontext.S1BindingActive && oldENBAddr != "" &&
		(oldENBUEID != enbUEID || oldENBAddr != enbAddr || oldAssociationEpoch != incomingAssociationEpoch)
	// Legacy/restored contexts can have no association epoch. If an older
	// Release Command is already outstanding, an equal zero epoch does not
	// prove the new Initial UE message uses that same SCTP association. Keep
	// the existing Release Complete debounce authoritative in that case.
	legacyReleaseBarrier := releasePending && (oldAssociationEpoch == 0 || incomingAssociationEpoch == 0)
	// A new InitialUE on the same SCTP association already identifies the
	// replacement logical S1 connection.  Releasing the old eNB UE ID on that
	// association before sending the replacement ICS can make an eNB discard
	// the shared MME UE ID and reject the ICS as unknown.  Only a replacement
	// on a different association needs an explicit old-binding release.
	obsoleteRelease := bindingReplaced && !legacyReleaseBarrier &&
		(oldENBAddr != enbAddr || oldAssociationEpoch != incomingAssociationEpoch)
	if obsoleteRelease {
		// A UE that reconnects faster than the eNB acknowledges a release can
		// leave more than one superseded binding outstanding at once; each is
		// tracked and retired independently as its own Release Complete arrives.
		s.addObsoleteS1ReleaseLocked(realUE, &uecontext.ObsoleteS1BindingRelease{
			MMEUES1APID:       realUE.MMEUES1APID,
			ENBS1APID:         oldENBUEID,
			ENBAddr:           oldENBAddr,
			AssociationEpoch:  oldAssociationEpoch,
			BindingGeneration: oldBindingGeneration,
			CleanupGeneration: oldBindingGeneration + 1,
			Deadline:          time.Now().Add(30 * time.Second),
		})
	}
	// PagingAttempts is NOT cleared here — handleServiceRequestReestablished reads it
	// to increment the paging-success metric, then clears it.
	realUE.ENBS1APID = enbUEID
	realUE.ENBGlobalID = enbAddr
	realUE.S1AssociationEpoch = incomingAssociationEpoch
	realUE.S1BindingGeneration++
	realUE.S1BindingState = uecontext.S1BindingActive
	realUE.SetECMState(emm.ECMConnected)
	if bindingReplaced && !legacyReleaseBarrier {
		// A release that belongs to the superseded access context must not
		// delay or mutate this authenticated replacement binding.
		realUE.S1ReleasePending = false
		realUE.S1ReleaseENBID = 0
		realUE.S1ReleaseENBAddr = ""
		realUE.S1ReleaseAssociationEpoch = 0
		realUE.S1ReleaseGeneration = 0
	}
	if tai != nil {
		realUE.TAI = emmTAIFromS1AP(tai)
	}
	realUE.ULNASCount = security.NASCount(reconstructedCount)
	realUE.SetEMMState(emm.StateServiceRequestInitiated)
	realUE.AttachStep = uecontext.AttachStepWaitingICSRespSR
	resumeBearers, resumeErr := s.serviceRequestResumeBearersLocked(realUE)
	if resumeErr == nil && len(resumeBearers) > 0 {
		if err := s.createASSecuritySnapshotLocked(realUE, "service_request"); err != nil {
			realUE.AttachStep = uecontext.AttachStepNone
			realUE.Unlock()
			unlockTuple()
			log.Warn("s1ap: Service Request AS security snapshot failed", zap.Error(err))
			s.removeUEContext(tempUE)
			if failErr := s.sendServiceRejectAndResolveDDN(realUE, realMmeUEID, enbUEID, enbAddr,
				incomingAssociationEpoch, emm.CauseNetworkFailure, "service_request_as_security_failed"); failErr != nil {
				log.Warn("s1ap: Service Request fail-closed reject/release failed", zap.Error(failErr))
			}
			metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
			return
		}
	}
	if resumeErr == nil {
		s.logServiceRequestResumeSelectionLocked(realUE, "accepted_resume", resumeBearers)
	}
	newBindingGeneration := realUE.S1BindingGeneration
	realUE.Unlock()
	unlockTuple()
	s.noteDDNServiceRequest(realUE, enbUEID, newBindingGeneration)
	if obsoleteRelease {
		log.Info("s1ap: authenticated S1 binding replacement reserved",
			zap.Uint32("old_enb_ue_id", oldENBUEID), zap.Uint32("new_enb_ue_id", enbUEID),
			zap.String("old_remote", oldENBAddr), zap.String("new_remote", enbAddr),
			zap.Uint64("old_binding_generation", oldBindingGeneration),
			zap.Uint64("new_binding_generation", newBindingGeneration))
		if err := s.sendUEContextReleaseCommandConfirmed(oldENBAddr, oldAssociationEpoch, realMmeUEID, oldENBUEID, s1ReplacementSCTPWriteTimeout); err != nil {
			log.Warn("s1ap: authenticated exact old-binding Release Command failed",
				zap.Uint64("old_association_epoch", oldAssociationEpoch), zap.Error(err))
		} else {
			s.scheduleObsoleteS1BindingCleanup(realUE, oldBindingGeneration)
		}
		releasePending = false
	} else if bindingReplaced && !legacyReleaseBarrier {
		log.Info("s1ap: authenticated same-association S1 binding replacement reserved without old release",
			zap.Uint32("old_enb_ue_id", oldENBUEID), zap.Uint32("new_enb_ue_id", enbUEID),
			zap.String("remote", enbAddr),
			zap.Uint64("old_binding_generation", oldBindingGeneration),
			zap.Uint64("new_binding_generation", newBindingGeneration),
			zap.String("action", "old-binding-release-suppressed-same-association"))
		releasePending = false
	}

	// Remove the temporary UE — its only purpose was to carry the S1AP IDs.
	s.removeUEContext(tempUE)
	if resumeErr != nil {
		log.Warn("s1ap: Service Request rejected due to incomplete retained bearer policy", zap.Error(resumeErr))
		if failErr := s.sendServiceRejectAndResolveDDN(realUE, realMmeUEID, enbUEID, enbAddr,
			incomingAssociationEpoch, emm.CauseNetworkFailure, "service_request_resume_policy_rejected"); failErr != nil {
			log.Warn("s1ap: Service Request fail-closed reject/release failed", zap.Error(failErr))
		}
		metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
		return
	}

	metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "attempt").Inc()
	log.Info("s1ap: Service Request accepted, sending ICS resume",
		zap.Uint8("ebi", defaultEBI),
		zap.Int("resume_bearer_count", len(resumeBearers)),
		zap.Uint32("sgw_s1u_teid", sgwUTEID),
		zap.String("sgw_s1u_teid_hex", fmt.Sprintf("0x%08x", sgwUTEID)),
		zap.String("sgw_s1u_ipv4", sgwUIP.String()),
		zap.Bool("s1_release_pending", releasePending))

	sendResumeICS := func() {
		if err := s.SendInitialContextSetupWithBearers(realMmeUEID, nil, resumeBearers); err != nil {
			log.Error("s1ap: ServiceRequest: SendInitialContextSetup failed", zap.Error(err))
			realUE.Lock()
			realUE.SetEMMState(emm.StateRegistered)
			realUE.SetECMState(emm.ECMIdle)
			realUE.AttachStep = uecontext.AttachStepNone
			realUE.Unlock()
			metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "reject").Inc()
			return
		}
		log.Info("s1ap: ServiceRequest ICS resume sent",
			zap.Uint32("mme_ue_id", realMmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.Uint8("ebi", defaultEBI),
			zap.Bool("delayed_for_release_complete", releasePending))
	}

	// EPS has no NAS Service Accept message. Open5GS accepts a normal LTE
	// Service Request by sending InitialContextSetupRequest without NAS-PDU.
	// If a previous UE Context Release is still pending, wait for the release
	// to clear rather than relying on a fixed sleep.
	s.sendResumeICSWhenReleaseClears(realUE, releasePending, releaseENBID, enbUEID, newBindingGeneration, sendResumeICS, log)
}

func (s *Server) handleInitialUEExtendedServiceRequest(
	tempUE *uecontext.Context,
	tai *ies.TAI,
	body []byte,
	nasPDU []byte,
) {
	tempUE.Lock()
	enbUEID := tempUE.ENBS1APID
	enbAddr := tempUE.ENBGlobalID
	associationEpoch := tempUE.S1AssociationEpoch
	tempMmeUEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	log := s.log.With(
		zap.String("remote", enbAddr),
		zap.String("procedure", "ExtendedServiceRequest"),
		zap.Uint32("tmp_mme_ue_id", tempMmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)

	reject := func(cause uint8) {
		log.Warn("s1ap: Extended Service Request rejected",
			zap.Uint8("emm_cause", cause),
			zap.String("nas_hex", hex.EncodeToString(nasPDU)))
		if err := s.sendServiceReject(tempMmeUEID, enbUEID, enbAddr, associationEpoch, cause); err != nil {
			log.Warn("s1ap: temporary Extended Service Reject exact send failed", zap.Error(err))
		}
		s.removeUEContext(tempUE)
		metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "reject").Inc()
	}
	rejectMissingContext := func() {
		log.Warn("s1ap: Extended Service Request rejected after context miss",
			zap.Uint8("emm_cause", emm.CauseImplicitlyDetached))
		if err := s.sendServiceReject(tempMmeUEID, enbUEID, enbAddr, associationEpoch, emm.CauseImplicitlyDetached); err != nil {
			log.Warn("s1ap: missing-context Extended Service Reject exact send failed", zap.Error(err))
		}
		s.releaseTemporaryInitialUE(tempUE, enbAddr, associationEpoch, tempMmeUEID, enbUEID)
		metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "reject").Inc()
	}

	req, err := emm.DecodeExtendedServiceRequest(body)
	if err != nil {
		log.Warn("s1ap: Extended Service Request decode error",
			zap.String("message_body_hex", hex.EncodeToString(body)),
			zap.Error(err))
		reject(emm.CauseUEIdentityCannotBeDerived)
		return
	}

	var lookupGUTI *emm.GUTI
	if req.GUTI != nil {
		lookupGUTI = req.GUTI
	} else {
		plmn, err := security.EncodePLMN(s.nfCfg.MCC, s.nfCfg.MNC)
		if err != nil {
			log.Error("s1ap: Extended Service Request: failed to encode PLMN", zap.Error(err))
			reject(emm.CauseNetworkFailure)
			return
		}
		lookupGUTI = &emm.GUTI{
			MMEGI: s.nfCfg.MMEGI,
			MMEC:  s.nfCfg.MMEC,
			MTMSI: req.MTMSI,
		}
		copy(lookupGUTI.PLMN[:], plmn)
	}
	gutiStr := uecontext.SerialiseGUTI(lookupGUTI)

	log.Info("s1ap: Extended Service Request received",
		zap.String("nas_hex", hex.EncodeToString(nasPDU)),
		zap.String("message_body_hex", hex.EncodeToString(body)),
		zap.Uint8("service_type", req.ServiceType),
		zap.Uint8("identity_type", req.IdentityType),
		zap.Uint32("mtmsi", req.MTMSI),
		zap.String("mtmsi_hex", fmt.Sprintf("0x%08x", req.MTMSI)),
		zap.String("lookup_guti", gutiStr))

	realUE, ok := s.ueManager.GetByGUTI(gutiStr)
	if !ok {
		// Not in memory: the usual cause is an MME restart. Try to rehydrate
		// the context from the persisted recovery record before rejecting.
		realUE, ok = s.recoverUEFromStore(gutiStr)
	}
	if !ok {
		log.Warn("s1ap: Extended Service Request: GUTI not found",
			zap.String("lookup_result", "miss"),
			zap.String("lookup_guti", gutiStr))
		rejectMissingContext()
		return
	}

	secHdr, _, _ := emm.DecodeSecurityHeader(nasPDU)
	if secHdr != emm.SecurityHeaderIntegrityProtected {
		log.Warn("s1ap: Extended Service Request for live context is not integrity protected")
		s.removeUEContext(tempUE)
		return
	}
	{
		realUE.Lock()
		intAlg := realUE.IntAlg
		encAlg := realUE.EncAlg
		knasInt := append([]byte(nil), realUE.KNASint...)
		knasEnc := append([]byte(nil), realUE.KNASenc...)
		storedCount := uint32(realUE.ULNASCount)
		nasKSI := realUE.NASKSI
		registeredMMEID := realUE.MMEUES1APID
		registeredIMSI := realUE.IMSI
		realUE.Unlock()
		count, _, countErr := reconstructFullULNASCount(nasPDU, storedCount)
		if intAlg == security.AlgIDEIA0 || nasKSI > 6 || req.NASKeySetTSC != 0 ||
			req.NASKeySetIdentifier != nasKSI || countErr != nil || count <= storedCount {
			log.Warn("s1ap: Extended Service Request security context mismatch")
			s.removeUEContext(tempUE)
			return
		}
		verified, verifyErr := nas.Decode(nasPDU, intAlg, encAlg, knasInt, knasEnc, count)
		if verifyErr != nil || verified.PD != emm.PDEPSMobilityMgmt || verified.MsgType != emm.MsgExtendedServiceRequest {
			log.Warn("s1ap: Extended Service Request integrity verification failed", zap.Error(verifyErr))
			s.removeUEContext(tempUE)
			return
		}
		verifiedReq, decodeErr := emm.DecodeExtendedServiceRequest(verified.Inner)
		if decodeErr != nil || verifiedReq.NASKeySetTSC != 0 || verifiedReq.NASKeySetIdentifier != nasKSI {
			log.Warn("s1ap: Extended Service Request verified body mismatch", zap.Error(decodeErr))
			s.removeUEContext(tempUE)
			return
		}
		verifiedGUTI := verifiedReq.GUTI
		if verifiedGUTI == nil {
			verifiedGUTI = &emm.GUTI{MMEGI: s.nfCfg.MMEGI, MMEC: s.nfCfg.MMEC, MTMSI: verifiedReq.MTMSI}
			plmn, encodeErr := security.EncodePLMN(s.nfCfg.MCC, s.nfCfg.MNC)
			if encodeErr != nil {
				s.removeUEContext(tempUE)
				return
			}
			copy(verifiedGUTI.PLMN[:], plmn)
		}
		if uecontext.SerialiseGUTI(verifiedGUTI) != gutiStr {
			log.Warn("s1ap: Extended Service Request verified identity mismatch")
			s.removeUEContext(tempUE)
			return
		}
		if s.postInitialESRVerification != nil {
			s.postInitialESRVerification()
		}
		// Pin the authoritative registry owner from the final security commit
		// through binding publication and the ICS handoff. The expensive crypto
		// verification intentionally runs before this bounded operation lease.
		// Remove therefore either wins before acquisition, or waits until this
		// authenticated ESR has completed all context mutations and transferred
		// any delayed ICS work to its own bounded lifetime owner.
		operationLifetime, live := s.ueManager.AcquireOperationLifetime(realUE)
		if !live {
			log.Warn("s1ap: Extended Service Request owner lifetime ended before security commit")
			s.removeUEContext(tempUE)
			return
		}
		if !s.beginInitialUEOwnerOperation(realUE, operationLifetime) {
			operationLifetime.Release()
			log.Warn("s1ap: Extended Service Request contained behind active UE operation or replacement barrier")
			s.releaseTemporaryInitialUE(tempUE, enbAddr, associationEpoch, tempMmeUEID, enbUEID)
			return
		}
		defer s.finishInitialUEOwnerOperationWithLifetime(realUE, operationLifetime)
		realUE.Lock()
		securityUnchanged := realUE.IntAlg == intAlg && realUE.EncAlg == encAlg &&
			realUE.NASKSI == nasKSI && uint32(realUE.ULNASCount) < count &&
			bytes.Equal(realUE.KNASint, knasInt) && bytes.Equal(realUE.KNASenc, knasEnc)
		identityUnchanged := realUE.MMEUES1APID == registeredMMEID && realUE.IMSI == registeredIMSI &&
			operationLifetime.Valid() && s.ueManager.OwnsContextIdentifiers(realUE, registeredMMEID, registeredIMSI, gutiStr)
		if !securityUnchanged || !identityUnchanged {
			realUE.Unlock()
			log.Warn("s1ap: Extended Service Request context changed before security commit")
			s.removeUEContext(tempUE)
			return
		}
		realUE.ULNASCount = security.NASCount(count)
		realUE.Unlock()
		if s.afterInitialESRCountCommit != nil {
			s.afterInitialESRCountCommit(realUE, operationLifetime)
		}
	}
	if req.ServiceType == emm.ServiceTypeMobileOriginatingCSFallbackEmergency {
		if err := s.sendProtectedServiceRejectForUE(realUE, tempMmeUEID, enbUEID, enbAddr, associationEpoch, emm.CauseCSDomainNotAvailable, "idle emergency MO-CSFB Extended Service Request"); err != nil {
			log.Warn("s1ap: emergency Extended Service Request reject send failed", zap.Error(err))
		}
		log.Warn("s1ap: emergency MO-CSFB rejected: CS emergency service unsupported",
			zap.Uint8("emm_cause", emm.CauseCSDomainNotAvailable))
		s.removeUEContext(tempUE)
		metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "emergency_reject").Inc()
		return
	}
	if req.ServiceType == emm.ServiceTypeMobileOriginatingCSFallback {
		if err := s.sendProtectedServiceRejectForUE(realUE, tempMmeUEID, enbUEID, enbAddr, associationEpoch, emm.CauseCSDomainNotAvailable, "idle MO-CSFB Extended Service Request"); err != nil {
			log.Warn("s1ap: Extended Service Request CSFB reject send failed", zap.Error(err))
		}
		// The temporary InitialUE context has served only as the current S1
		// route. The authoritative EPS context and all PDNs remain untouched.
		s.removeUEContext(tempUE)
		metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "csfb_reject").Inc()
		return
	}

	realUE.Lock()
	defaultEBI := realUE.DefaultEBI
	sgwUTEID := realUE.SGWU_TEID
	emmState := realUE.EMMState
	ecmState := realUE.ECMState
	imsi := realUE.IMSI
	attachStep := realUE.AttachStep
	realUE.Unlock()

	log = log.With(zap.Uint32("mme_ue_id", realUE.MMEUES1APID))
	log.Info("s1ap: Extended Service Request lookup result",
		zap.String("lookup_result", "hit"),
		zap.String("lookup_guti", gutiStr),
		zap.String("imsi", imsi),
		zap.Stringer("emm_state", emmState),
		zap.Stringer("ecm_state", ecmState),
		zap.Uint8("attach_step", attachStep),
		zap.Uint8("default_ebi", defaultEBI),
		zap.Uint32("sgw_s1u_teid", sgwUTEID))

	resumePending := attachStep == uecontext.AttachStepWaitingICSRespSR
	if emmState != emm.StateRegistered && !resumePending {
		log.Warn("s1ap: Extended Service Request: UE not in Registered state", zap.Stringer("state", emmState))
		reject(emm.CauseImplicitlyDetached)
		return
	}
	if ecmState != emm.ECMIdle && !resumePending {
		log.Warn("s1ap: Extended Service Request: UE already ECM-Connected")
		reject(emm.CauseUEIdentityCannotBeDerived)
		return
	}
	if defaultEBI == 0 || sgwUTEID == 0 {
		log.Warn("s1ap: Extended Service Request: no active bearer")
		reject(emm.CauseNoEPSBearerContextActivated)
		return
	}

	s.resumeIdleUEFromInitialUE(tempUE, realUE, tai, log)
	metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "attempt").Inc()
}

func (s *Server) resumeIdleUEFromInitialUE(
	tempUE *uecontext.Context,
	realUE *uecontext.Context,
	tai *ies.TAI,
	log *zap.Logger,
) {
	tempUE.Lock()
	enbUEID := tempUE.ENBS1APID
	enbAddr := tempUE.ENBGlobalID
	associationEpoch := tempUE.S1AssociationEpoch
	tempMmeUEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	unlockTuple, tupleErr := s.lockS1TupleMutation(realUE, enbAddr, associationEpoch, enbUEID)
	if tupleErr != nil {
		log.Warn("s1ap: Extended Service Request tuple publication blocked by exact Reset reservation", zap.Error(tupleErr))
		s.releaseTemporaryInitialUE(tempUE, enbAddr, associationEpoch, tempMmeUEID, enbUEID)
		return
	}
	realUE.Lock()
	realUE.StopTimer(uecontext.TimerT3413)
	releasePending := realUE.S1ReleasePending
	releaseENBID := realUE.S1ReleaseENBID
	realUE.ENBS1APID = enbUEID
	realUE.ENBGlobalID = enbAddr
	realUE.S1AssociationEpoch = associationEpoch
	realUE.S1BindingGeneration++
	realUE.S1BindingState = uecontext.S1BindingActive
	realUE.SetECMState(emm.ECMConnected)
	if tai != nil {
		realUE.TAI = emmTAIFromS1AP(tai)
	}
	realUE.SetEMMState(emm.StateServiceRequestInitiated)
	realUE.AttachStep = uecontext.AttachStepWaitingICSRespSR
	realMmeUEID := realUE.MMEUES1APID
	defaultEBI := realUE.DefaultEBI
	resumeBearers, resumeErr := s.serviceRequestResumeBearersLocked(realUE)
	if resumeErr == nil && len(resumeBearers) > 0 {
		if err := s.createASSecuritySnapshotLocked(realUE, "service_request"); err != nil {
			realUE.AttachStep = uecontext.AttachStepNone
			realUE.Unlock()
			unlockTuple()
			s.removeUEContext(tempUE)
			log.Warn("s1ap: resume AS security snapshot failed", zap.Error(err))
			if failErr := s.sendServiceRejectAndResolveDDN(realUE, realMmeUEID, enbUEID, enbAddr,
				associationEpoch, emm.CauseNetworkFailure, "service_request_as_security_failed"); failErr != nil {
				log.Warn("s1ap: Extended Service Request fail-closed reject/release failed", zap.Error(failErr))
			}
			metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "reject").Inc()
			return
		}
	}
	newBindingGeneration := realUE.S1BindingGeneration
	realUE.Unlock()
	unlockTuple()
	s.noteDDNServiceRequest(realUE, enbUEID, newBindingGeneration)

	s.removeUEContext(tempUE)
	if resumeErr != nil {
		log.Warn("s1ap: resume rejected due to incomplete retained bearer policy", zap.Error(resumeErr))
		if failErr := s.sendServiceRejectAndResolveDDN(realUE, realMmeUEID, enbUEID, enbAddr,
			associationEpoch, emm.CauseNetworkFailure, "service_request_resume_policy_rejected"); failErr != nil {
			log.Warn("s1ap: Extended Service Request fail-closed reject/release failed", zap.Error(failErr))
		}
		metrics.NASProceduresTotal.WithLabelValues("ExtendedServiceRequest", "reject").Inc()
		return
	}

	sendResumeICS := func() {
		if err := s.SendInitialContextSetupWithBearers(realMmeUEID, nil, resumeBearers); err != nil {
			log.Error("s1ap: resume InitialContextSetup failed", zap.Error(err))
			realUE.Lock()
			realUE.SetEMMState(emm.StateRegistered)
			realUE.SetECMState(emm.ECMIdle)
			realUE.AttachStep = uecontext.AttachStepNone
			realUE.Unlock()
			return
		}
		log.Info("s1ap: resume ICS sent",
			zap.Uint32("mme_ue_id", realMmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.Uint8("ebi", defaultEBI),
			zap.Bool("delayed_for_release_complete", releasePending))
	}

	log.Info("s1ap: resume accepted, sending ICS resume",
		zap.Uint8("ebi", defaultEBI),
		zap.Int("resume_bearer_count", len(resumeBearers)),
		zap.Bool("s1_release_pending", releasePending))
	if s.beforeInitialESRResumeICS != nil {
		s.beforeInitialESRResumeICS(realUE)
	}

	s.sendResumeICSWhenReleaseClears(realUE, releasePending, releaseENBID, enbUEID, newBindingGeneration, sendResumeICS, log)
}

func (s *Server) serviceRequestResumeBearersLocked(ue *uecontext.Context) ([]BearerInfo, error) {
	return retainedResumeBearersLocked(ue, true)
}

func retainedResumeBearersLocked(ue *uecontext.Context, includeDedicated bool) ([]BearerInfo, error) {
	defaultsByEBI := make(map[uint8]BearerInfo, len(ue.PDNs)+1)
	dedicatedByLinkedEBI := make(map[uint8][]BearerInfo, len(ue.DedicatedBearers))
	if includeDedicated {
		for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
			proc := ue.DedicatedBearers[ebi]
			if proc == nil || proc.SGWS1UTEID == 0 || len(proc.SGWS1UIP) == 0 {
				continue
			}
			if tauDedicatedBearerInactive(proc) {
				continue
			}
			if dedicatedBearerHasPendingResumeBlockingTransactionLocked(ue, proc.AssignedEBI) {
				continue
			}
			if !proc.NASAccepted && !proc.ERABEstablished {
				continue
			}
			item := BearerInfo{
				EBI:                     proc.AssignedEBI,
				QCI:                     proc.QCI,
				ARPPriority:             arpPriority(proc.ARP),
				PreemptionCapability:    preemptionCapability(proc.ARP),
				PreemptionVulnerability: preemptionVulnerability(proc.ARP),
				BearerQoS:               append([]byte(nil), proc.BearerQoS...),
				SGWU_TEID:               proc.SGWS1UTEID,
				SGWU_IP:                 append([]byte(nil), proc.SGWS1UIP.To4()...),
			}
			if proc.LinkedEBI == 0 {
				continue
			}
			dedicatedByLinkedEBI[proc.LinkedEBI] = append(dedicatedByLinkedEBI[proc.LinkedEBI], item)
		}
	}

	pdns := sortedPDNContextsLocked(ue)
	for _, pdn := range pdns {
		if pdn == nil || pdn.DefaultEBI == 0 || pdn.SGWU_TEID == 0 || len(pdn.SGWU_IP) == 0 {
			continue
		}
		if pdnDisconnectInProgress(pdn) {
			continue
		}
		if tauPDNIsInactiveForStatusSync(pdn) || pdn.ModifyBearerFailed {
			continue
		}
		cfg, ok := subscriberAPNConfigForResumeLocked(ue, pdn.APN)
		if !ok {
			return nil, fmt.Errorf("s1ap: missing subscriber APN policy for resumed PDN %q", pdn.APN)
		}
		if missing := validateSubscriberAPNPolicy(&cfg); len(missing) != 0 {
			return nil, fmt.Errorf("s1ap: incomplete subscriber APN policy for resumed PDN %q: %s", pdn.APN, strings.Join(missing, ","))
		}
		defaultsByEBI[pdn.DefaultEBI] = BearerInfo{
			EBI:                     pdn.DefaultEBI,
			QCI:                     cfg.QCI,
			ARPPriority:             cfg.ARPPriority,
			PreemptionCapability:    cfg.PreemptionCapability,
			PreemptionVulnerability: cfg.PreemptionVulnerability,
			SGWU_TEID:               pdn.SGWU_TEID,
			SGWU_IP:                 append([]byte(nil), pdn.SGWU_IP.To4()...),
		}
	}

	if ue.DefaultEBI != 0 && ue.SGWU_TEID != 0 && len(ue.SGWU_IP) != 0 {
		if _, ok := defaultsByEBI[ue.DefaultEBI]; !ok {
			cfg, ok := subscriberAPNConfigForResumeLocked(ue, ue.APN)
			if !ok {
				return nil, fmt.Errorf("s1ap: missing subscriber APN policy for retained default bearer %q", ue.APN)
			}
			if missing := validateSubscriberAPNPolicy(&cfg); len(missing) != 0 {
				return nil, fmt.Errorf("s1ap: incomplete subscriber APN policy for retained default bearer %q: %s", ue.APN, strings.Join(missing, ","))
			}
			defaultsByEBI[ue.DefaultEBI] = BearerInfo{
				EBI:                     ue.DefaultEBI,
				QCI:                     cfg.QCI,
				ARPPriority:             cfg.ARPPriority,
				PreemptionCapability:    cfg.PreemptionCapability,
				PreemptionVulnerability: cfg.PreemptionVulnerability,
				SGWU_TEID:               ue.SGWU_TEID,
				SGWU_IP:                 append([]byte(nil), ue.SGWU_IP.To4()...),
			}
		}
	}

	appendLinked := func(out []BearerInfo, linkedEBI uint8) []BearerInfo {
		items := dedicatedByLinkedEBI[linkedEBI]
		sort.Slice(items, func(i, j int) bool { return items[i].EBI < items[j].EBI })
		out = append(out, items...)
		delete(dedicatedByLinkedEBI, linkedEBI)
		return out
	}

	legacyDefaultEBI := ue.DefaultEBI
	nonLegacyDefaultEBIs := make([]uint8, 0, len(defaultsByEBI))
	for ebi := range defaultsByEBI {
		if ebi == legacyDefaultEBI {
			continue
		}
		nonLegacyDefaultEBIs = append(nonLegacyDefaultEBIs, ebi)
	}
	sort.Slice(nonLegacyDefaultEBIs, func(i, j int) bool { return nonLegacyDefaultEBIs[i] < nonLegacyDefaultEBIs[j] })

	out := make([]BearerInfo, 0, len(defaultsByEBI)+len(ue.DedicatedBearers))
	for _, ebi := range nonLegacyDefaultEBIs {
		out = append(out, defaultsByEBI[ebi])
		out = appendLinked(out, ebi)
	}

	if legacy, ok := defaultsByEBI[legacyDefaultEBI]; ok {
		if len(nonLegacyDefaultEBIs) == 0 {
			out = append(out, legacy)
			out = appendLinked(out, legacyDefaultEBI)
		} else {
			out = appendLinked(out, legacyDefaultEBI)
			out = append(out, legacy)
		}
		delete(defaultsByEBI, legacyDefaultEBI)
	}

	return out, nil
}

func dedicatedBearerHasPendingResumeBlockingTransactionLocked(ue *uecontext.Context, assignedEBI uint8) bool {
	for _, tx := range ue.PendingBearerTransactions {
		if tx == nil {
			continue
		}
		switch tx.Kind {
		case bearerTxDelete, bearerTxUpdate, bearerTxLocalUpdate:
			if _, ok := tx.Bearers[assignedEBI]; ok {
				return true
			}
		}
	}
	return false
}

func (s *Server) logServiceRequestResumeSelectionLocked(ue *uecontext.Context, phase string, selected []BearerInfo) {
	selectedByEBI := make(map[uint8]struct{}, len(selected))
	selectedEBIs := make([]uint8, 0, len(selected))
	for _, bearer := range selected {
		selectedByEBI[bearer.EBI] = struct{}{}
		selectedEBIs = append(selectedEBIs, bearer.EBI)
	}

	records := make([]resumeBearerSelectionRecord, 0, len(ue.PDNs)+len(ue.DedicatedBearers))
	skippedEBIs := make([]uint8, 0, len(ue.PDNs)+len(ue.DedicatedBearers))

	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || pdn.DefaultEBI == 0 {
			continue
		}
		_, isSelected := selectedByEBI[pdn.DefaultEBI]
		reason := "selected_default_bearer"
		if !isSelected {
			reason = defaultResumeSkipReasonLocked(ue, pdn)
			skippedEBIs = append(skippedEBIs, pdn.DefaultEBI)
		}
		records = append(records, resumeBearerSelectionRecord{
			EBI:                  pdn.DefaultEBI,
			BearerType:           "default",
			APN:                  pdn.APN,
			QCI:                  pdnQCIForResumeLocked(ue, pdn),
			ARPPriority:          pdnARPPriorityForResumeLocked(ue, pdn),
			State:                pdn.State,
			NASAccepted:          pdn.NASAccepted,
			ERABEstablished:      pdn.ERABEstablished,
			ModifyBearerSent:     pdn.ModifyBearerSent,
			ModifyBearerAccepted: pdn.ModifyBearerAccepted,
			SGWS1UIP:             ipString(pdn.SGWU_IP),
			SGWS1UTEID:           pdn.SGWU_TEID,
			PreviousENBS1UTEID:   pdn.ENBU_TEID,
			SelectedForResume:    isSelected,
			SelectionReason:      reason,
		})
	}

	for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
		proc := ue.DedicatedBearers[ebi]
		if proc == nil {
			continue
		}
		pendingType, pendingID := dedicatedBearerResumeBlockingTransactionLocked(ue, ebi)
		_, isSelected := selectedByEBI[ebi]
		reason := "selected_dedicated_bearer"
		if !isSelected {
			reason = dedicatedResumeSkipReasonLocked(proc, pendingType, true)
			skippedEBIs = append(skippedEBIs, ebi)
		}
		records = append(records, resumeBearerSelectionRecord{
			EBI:                    proc.AssignedEBI,
			BearerType:             "dedicated",
			LinkedEBI:              proc.LinkedEBI,
			APN:                    apnForLinkedEBILocked(ue, proc.LinkedEBI),
			QCI:                    proc.QCI,
			ARPPriority:            arpPriority(proc.ARP),
			State:                  proc.State,
			NASAccepted:            proc.NASAccepted,
			ERABEstablished:        proc.ERABEstablished,
			SGWS1UIP:               ipString(proc.SGWS1UIP),
			SGWS1UTEID:             proc.SGWS1UTEID,
			PreviousENBS1UTEID:     proc.ENBS1UTEID,
			PendingTransactionType: pendingType,
			PendingTransactionID:   pendingID,
			SelectedForResume:      isSelected,
			SelectionReason:        reason,
		})
	}

	sort.Slice(records, func(i, j int) bool { return records[i].EBI < records[j].EBI })
	sort.Slice(skippedEBIs, func(i, j int) bool { return skippedEBIs[i] < skippedEBIs[j] })

	s.log.Info("s1ap: ServiceRequest resume bearer selection",
		zap.Uint32("mme_ue_id", ue.MMEUES1APID),
		zap.Uint32("enb_ue_id", ue.ENBS1APID),
		zap.String("imsi", ue.IMSI),
		zap.String("phase", phase),
		zap.Uint8s("resume_ics_ebis", selectedEBIs),
		zap.Uint8s("resume_skipped_ebis", skippedEBIs),
		zap.Any("resume_selection_records", records))
}

func defaultResumeSkipReasonLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) string {
	if pdn == nil {
		return "missing_pdn_context"
	}
	if pdn.DefaultEBI == 0 {
		return "missing_default_ebi"
	}
	if pdn.SGWU_TEID == 0 || len(pdn.SGWU_IP) == 0 {
		return "missing_sgw_s1u_transport"
	}
	if pdnDisconnectInProgress(pdn) {
		return "pdn_disconnect_in_progress"
	}
	if tauPDNIsInactiveForStatusSync(pdn) {
		return "inactive_pdn_state"
	}
	if pdn.ModifyBearerFailed {
		return "modify_bearer_failed"
	}
	return "not_selected"
}

func dedicatedResumeSkipReasonLocked(proc *uecontext.DedicatedBearerContext, pendingType string, defaultOnly bool) string {
	if proc == nil {
		return "missing_dedicated_bearer"
	}
	if defaultOnly {
		return "default_only_resume_policy"
	}
	if proc.SGWS1UTEID == 0 || len(proc.SGWS1UIP) == 0 {
		return "missing_sgw_s1u_transport"
	}
	if tauDedicatedBearerInactive(proc) {
		return "inactive_dedicated_state"
	}
	if pendingType != "" {
		return "pending_transaction_" + pendingType
	}
	if !proc.NASAccepted && !proc.ERABEstablished {
		return "nas_and_erab_not_accepted"
	}
	return "not_selected"
}

func dedicatedBearerResumeBlockingTransactionLocked(ue *uecontext.Context, assignedEBI uint8) (string, string) {
	for _, tx := range ue.PendingBearerTransactions {
		if tx == nil {
			continue
		}
		switch tx.Kind {
		case bearerTxDelete, bearerTxUpdate, bearerTxLocalUpdate:
			if _, ok := tx.Bearers[assignedEBI]; ok {
				return tx.Kind, tx.ID
			}
		}
	}
	return "", ""
}

func apnForLinkedEBILocked(ue *uecontext.Context, linkedEBI uint8) string {
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI == linkedEBI {
			return pdn.APN
		}
	}
	if ue.DefaultEBI == linkedEBI {
		return ue.APN
	}
	return ""
}

func pdnQCIForResumeLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) uint8 {
	if pdn == nil {
		return 0
	}
	if cfg, ok := subscriberAPNConfigForResumeLocked(ue, pdn.APN); ok {
		return cfg.QCI
	}
	if pdn.DefaultEBI == ue.DefaultEBI {
		if cfg, ok := subscriberAPNConfigForResumeLocked(ue, ue.APN); ok {
			return cfg.QCI
		}
	}
	return 0
}

func pdnARPPriorityForResumeLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) uint8 {
	if pdn == nil {
		return 0
	}
	if cfg, ok := subscriberAPNConfigForResumeLocked(ue, pdn.APN); ok {
		return cfg.ARPPriority
	}
	if pdn.DefaultEBI == ue.DefaultEBI {
		if cfg, ok := subscriberAPNConfigForResumeLocked(ue, ue.APN); ok {
			return cfg.ARPPriority
		}
	}
	return 0
}

type serviceRequestMBRGroup struct {
	sgwAddr    string
	sgwcTEID   uint32
	mmeS11TEID uint32
	bearers    []gtpv2.ModifyBearer
}

func serviceRequestMBRGroupsLocked(ue *uecontext.Context) []serviceRequestMBRGroup {
	// A Modify Bearer Request can carry multiple Bearer Contexts to be
	// modified. Coalesce every bearer that targets the same S11 control-plane
	// tunnel so the SGW never sees overlapping transactions for that tunnel.
	type groupKey struct {
		sgwAddr  string
		sgwcTEID uint32
	}

	groups := make(map[groupKey]*serviceRequestMBRGroup, len(ue.PDNs)+1)
	seen := make(map[uint8]struct{}, len(ue.PDNs)+len(ue.DedicatedBearers)+1)

	ensureGroup := func(sgwAddr string, sgwcTEID, mmeS11TEID uint32) *serviceRequestMBRGroup {
		key := groupKey{sgwAddr: sgwAddr, sgwcTEID: sgwcTEID}
		if grp, ok := groups[key]; ok {
			if grp.mmeS11TEID != mmeS11TEID {
				// Zero is an explicit invalid marker consumed by the publication
				// gate. One SGW-C tunnel cannot have two local MME owners.
				grp.mmeS11TEID = 0
			}
			return grp
		}
		grp := &serviceRequestMBRGroup{sgwAddr: sgwAddr, sgwcTEID: sgwcTEID, mmeS11TEID: mmeS11TEID}
		groups[key] = grp
		return grp
	}

	pdnByDefaultEBI := make(map[uint8]*uecontext.PDNContext, len(ue.PDNs))
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI == 0 {
			continue
		}
		pdnByDefaultEBI[pdn.DefaultEBI] = pdn
	}

	for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
		proc := ue.DedicatedBearers[ebi]
		if proc == nil || !proc.ERABEstablished || proc.SGWS1UTEID == 0 || len(proc.SGWS1UIP) == 0 || proc.ENBS1UTEID == 0 || len(proc.ENBS1UIP) == 0 {
			continue
		}

		sgwAddr := ue.SGWAddress
		sgwcTEID := ue.SGWC_TEID
		mmeS11TEID := ue.LocalS11TEID
		if pdn := pdnByDefaultEBI[proc.LinkedEBI]; pdn != nil {
			sgwAddr = pdn.SGWAddress
			sgwcTEID = pdn.SGWC_TEID
			mmeS11TEID = pdn.LocalS11TEID
		}
		if sgwcTEID == 0 {
			continue
		}

		seen[ebi] = struct{}{}
		grp := ensureGroup(sgwAddr, sgwcTEID, mmeS11TEID)
		grp.bearers = append(grp.bearers, gtpv2.ModifyBearer{
			EBI:       proc.AssignedEBI,
			ENBU_TEID: proc.ENBS1UTEID,
			ENBU_IP:   append(net.IP(nil), proc.ENBS1UIP...),
		})
	}

	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || pdn.DefaultEBI == 0 || !pdn.ERABEstablished || pdn.ModifyBearerFailed || pdnDisconnectInProgress(pdn) {
			continue
		}
		if pdn.SGWC_TEID == 0 || pdn.ENBU_TEID == 0 || len(pdn.ENBU_IP) == 0 {
			continue
		}
		if _, ok := seen[pdn.DefaultEBI]; ok {
			continue
		}
		seen[pdn.DefaultEBI] = struct{}{}
		grp := ensureGroup(pdn.SGWAddress, pdn.SGWC_TEID, pdn.LocalS11TEID)
		grp.bearers = append(grp.bearers, gtpv2.ModifyBearer{
			EBI:       pdn.DefaultEBI,
			ENBU_TEID: pdn.ENBU_TEID,
			ENBU_IP:   append(net.IP(nil), pdn.ENBU_IP...),
		})
	}

	if ue.DefaultEBI != 0 {
		if _, ok := seen[ue.DefaultEBI]; !ok && ue.SGWC_TEID != 0 && ue.ENBU_TEID != 0 && len(ue.ENBU_IP) != 0 {
			grp := ensureGroup(ue.SGWAddress, ue.SGWC_TEID, ue.LocalS11TEID)
			grp.bearers = append(grp.bearers, gtpv2.ModifyBearer{
				EBI:       ue.DefaultEBI,
				ENBU_TEID: ue.ENBU_TEID,
				ENBU_IP:   append(net.IP(nil), ue.ENBU_IP...),
			})
		}
	}

	out := make([]serviceRequestMBRGroup, 0, len(groups))
	for _, grp := range groups {
		sort.Slice(grp.bearers, func(i, j int) bool { return grp.bearers[i].EBI < grp.bearers[j].EBI })
		if len(grp.bearers) == 0 {
			continue
		}
		out = append(out, *grp)
	}
	sort.Slice(out, func(i, j int) bool {
		leftLegacy := false
		rightLegacy := false
		if len(out[i].bearers) != 0 {
			leftLegacy = out[i].bearers[0].EBI == ue.DefaultEBI
		}
		if len(out[j].bearers) != 0 {
			rightLegacy = out[j].bearers[0].EBI == ue.DefaultEBI
		}
		if leftLegacy != rightLegacy {
			return !leftLegacy && rightLegacy
		}
		return out[i].bearers[0].EBI < out[j].bearers[0].EBI
	})
	return out
}

func (s *Server) sendResumeICSWhenReleaseClears(
	ue *uecontext.Context,
	releasePending bool,
	oldENBUEID uint32,
	newENBUEID uint32,
	expectedGeneration uint64,
	send func(),
	log *zap.Logger,
) {
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok || !s.beginResumeICSOperation(ue, expectedGeneration, lifetime) {
		if ok {
			lifetime.Release()
		}
		log.Info("s1ap: resume ICS cancelled because UE lifetime is ending",
			zap.Uint32("new_enb_ue_id", newENBUEID),
			zap.Uint64("expected_binding_generation", expectedGeneration))
		return
	}
	if !releasePending {
		defer s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		send()
		return
	}
	log.Info("s1ap: resume ICS waiting for UE Context Release Complete",
		zap.Uint32("old_enb_ue_id", oldENBUEID),
		zap.Uint32("new_enb_ue_id", newENBUEID),
		zap.Duration("timeout", serviceRequestReleaseWaitTimeout))
	go func() {
		defer s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		deadline := time.Now().Add(serviceRequestReleaseWaitTimeout)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			ue.Lock()
			stillPending := ue.S1ReleasePending
			attachStep := ue.AttachStep
			currentGeneration := ue.S1BindingGeneration
			ue.Unlock()

			// attachStep alone can't distinguish "this resume is still
			// pending" from "a newer resume has since taken its place" —
			// both look identical (WaitingICSRespSR). A UE that reconnects
			// faster than this wait's timeout would otherwise cause this
			// stale goroutine to fire an ICS built from this resume's own
			// captured (and by now outdated) bearer snapshot on top of the
			// newer, current binding. The generation check closes that gap.
			if attachStep != uecontext.AttachStepWaitingICSRespSR || currentGeneration != expectedGeneration {
				log.Info("s1ap: resume ICS cancelled before release cleared",
					zap.Uint32("old_enb_ue_id", oldENBUEID),
					zap.Uint32("new_enb_ue_id", newENBUEID),
					zap.Uint8("attach_step", attachStep),
					zap.Uint64("expected_binding_generation", expectedGeneration),
					zap.Uint64("current_binding_generation", currentGeneration))
				return
			}
			if !stillPending {
				break
			}
			if time.Now().After(deadline) {
				log.Warn("s1ap: resume ICS proceeding after release wait timeout",
					zap.Uint32("old_enb_ue_id", oldENBUEID),
					zap.Uint32("new_enb_ue_id", newENBUEID),
					zap.Duration("timeout", serviceRequestReleaseWaitTimeout))
				break
			}
			<-ticker.C
		}
		send()
	}()
}

func sortedDedicatedBearerEBIsLocked(ue *uecontext.Context) []uint8 {
	out := make([]uint8, 0, len(ue.DedicatedBearers))
	for ebi := range ue.DedicatedBearers {
		out = append(out, ebi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedPDNContextsLocked(ue *uecontext.Context) []*uecontext.PDNContext {
	out := make([]*uecontext.PDNContext, 0, len(ue.PDNs))
	keys := make([]string, 0, len(ue.PDNs))
	for apn := range ue.PDNs {
		keys = append(keys, apn)
	}
	sort.Strings(keys)
	for _, apn := range keys {
		out = append(out, ue.PDNs[apn])
	}
	return out
}

func subscriberAPNConfigForResumeLocked(ue *uecontext.Context, apn string) (uecontext.SubscriberAPNConfig, bool) {
	if ue.SubscriberAPNConfigs == nil {
		return uecontext.SubscriberAPNConfig{}, false
	}
	if cfg, ok := ue.SubscriberAPNConfigs[apn]; ok {
		return cfg, true
	}
	for candidateAPN, cfg := range ue.SubscriberAPNConfigs {
		if strings.EqualFold(candidateAPN, apn) {
			return cfg, true
		}
	}
	return uecontext.SubscriberAPNConfig{}, false
}

func serviceRequestKSI(d *emm.ServiceRequestMACDetails) uint8 {
	if d == nil {
		return 0
	}
	return d.KSI
}

func serviceRequestSequenceNumber(d *emm.ServiceRequestMACDetails) uint8 {
	if d == nil {
		return 0
	}
	return d.SequenceNumber
}

func serviceRequestOverflow(d *emm.ServiceRequestMACDetails) uint32 {
	if d == nil {
		return 0
	}
	return d.Overflow
}

func serviceRequestBearer(d *emm.ServiceRequestMACDetails) uint8 {
	if d == nil {
		return 0
	}
	return d.Bearer
}

func serviceRequestDirection(d *emm.ServiceRequestMACDetails) uint8 {
	if d == nil {
		return 0
	}
	return d.Direction
}

func serviceRequestMACInputHex(d *emm.ServiceRequestMACDetails) string {
	if d == nil {
		return ""
	}
	return hex.EncodeToString(d.MessageForMAC)
}

func serviceRequestComputedMACHex(d *emm.ServiceRequestMACDetails) string {
	if d == nil {
		return ""
	}
	return hex.EncodeToString(d.ComputedMAC)
}

func serviceRequestComputedShortMACHex(d *emm.ServiceRequestMACDetails) string {
	if d == nil {
		return ""
	}
	return hex.EncodeToString(d.ComputedShortMAC)
}

func isServiceRequestResumeStep(step uint8) bool {
	return step == uecontext.AttachStepWaitingICSRespSR
}

func isTAUActiveResumeStep(step uint8) bool {
	return step == uecontext.AttachStepWaitingICSRespTAU
}

func isResumeICSAttachStep(step uint8) bool {
	return isServiceRequestResumeStep(step) || isTAUActiveResumeStep(step)
}

func serviceRequestExpectedShortMACHex(d *emm.ServiceRequestMACDetails) string {
	if d == nil {
		return ""
	}
	return hex.EncodeToString(d.ExpectedShortMAC)
}

// handleServiceRequestReestablished is called from handleInitialContextSetupResponse
// when the ICS was triggered by a Service Request (attachStep == WaitingICSRespSR).
// It sends a Modify Bearer Request and persists the updated UE context.
func (s *Server) handleServiceRequestReestablished(ue *uecontext.Context, log *zap.Logger) {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.AttachStep = uecontext.AttachStepNone
	wasPaging := ue.PagingAttempts > 0
	ue.PagingAttempts = 0

	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	mbrGroups := serviceRequestMBRGroupsLocked(ue)
	dispatches, publishErr := s.publishResumeAccessModifyBearersLocked(ue, mbrGroups)

	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	metrics.NASProceduresTotal.WithLabelValues("ServiceRequest", "accept").Inc()
	if wasPaging {
		metrics.PagingTotal.WithLabelValues("success").Inc()
	}
	log.Info("s1ap: Service Request re-established", zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi))
	// A context recovered after an MME restart has no new Attach Complete or
	// secondary IMS bearer Accept. The successful resume ICS is its first safe,
	// deterministic opportunity to deliver the one-shot operator name.
	s.trySendPendingAttachEMMInformation(ue, "service-request", log)
	s.noteDDNResumeInProgress(ue)
	s.logPostICSDebugWindow(ue, "service_request_reestablished")

	s.persistUERecoverySnapshot(ue, models.RecoveryStateRecovered, "ESTABLISHED")
	s.ResumePendingNetworkBearerProcedures(ue)
	s.deliverPendingMTSMS(ue)
	s.deliverPendingSGsMT(ue)
	// Fallback completion for an SGs paging cycle answered by a plain
	// Service Request rather than an MT CSFB Extended Service Request (e.g.
	// paging for an SMS-indicator, not a CS call). completeSGsPaging is a
	// no-op if processExtendedServiceRequest already completed it.
	s.completeSGsPaging(ue)
	if publishErr != nil {
		s.log.Warn("s1ap: ServiceRequest: access MBR ownership failed closed", zap.Error(publishErr))
		s.failDDNPagingIfPending(ue, "service_request_mbr_ownership_failed")
		return
	}
	s.dispatchResumeAccessModifyBearers(mmeUEID, "service-request", dispatches)
}

func (s *Server) handleActiveTAUReestablished(ue *uecontext.Context, log *zap.Logger) {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	completionPending := ue.TAUCompletePending
	if completionPending {
		// The ICS response and TAU Complete are independent prerequisites. If
		// access setup won first, retain the completion phase and T3450 owner.
		ue.SetEMMState(emm.StateTrackingAreaUpdating)
		ue.AttachStep = uecontext.AttachStepWaitingTAUComplete
	} else {
		ue.SetEMMState(emm.StateRegistered)
		ue.AttachStep = uecontext.AttachStepNone
	}

	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	mbrGroups := serviceRequestMBRGroupsLocked(ue)
	dispatches, publishErr := s.publishResumeAccessModifyBearersLocked(ue, mbrGroups)

	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	log.Info("s1ap: Active-flag TAU access re-established", zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi), zap.Bool("tau_complete_pending", completionPending))
	if !completionPending {
		s.sendPostTAUEMMInformation(ue, log)
	}
	s.logPostICSDebugWindow(ue, "tau_active_reestablished")

	if publishErr != nil {
		s.log.Warn("s1ap: ActiveTAU: access MBR ownership failed closed", zap.Error(publishErr))
		return
	}
	s.dispatchResumeAccessModifyBearers(mmeUEID, "active-tau", dispatches)
}

// sendServiceReject sends a plain NAS Service Reject on the immutable InitialUE
// association. It does not resolve the route again by address or MME ID: a
// same-address reconnect cannot inherit this temporary logical connection.
func (s *Server) sendServiceReject(mmeUEID, enbUEID uint32, enbAddr string, associationEpoch uint64, cause uint8) error {
	reject := emm.EncodeServiceReject(cause)
	msg := pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(reject)},
	})
	if err := s.sendToAssociationConfirmed(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Warn("s1ap: Service Reject exact write failed",
			zap.Uint32("route_mme_ue_id", mmeUEID),
			zap.Uint32("route_enb_ue_id", enbUEID),
			zap.Uint64("association_epoch", associationEpoch),
			zap.Uint8("emm_message_type", reject[1]),
			zap.Uint8("emm_cause", cause),
			zap.Error(err))
		return err
	}
	s.log.Info("s1ap: Service Reject sent",
		zap.Uint32("route_mme_ue_id", mmeUEID),
		zap.Uint32("route_enb_ue_id", enbUEID),
		zap.Uint64("association_epoch", associationEpoch),
		zap.Uint8("emm_message_type", reject[1]),
		zap.Uint8("emm_cause", cause))
	return nil
}

// sendServiceRejectAndResolveDDN linearises the exact UE-facing reject before
// any SGW-facing DDN Failure Indication, then closes the newly published S1
// tuple and transfers terminal network cleanup to the already-admitted owner.
// A failed reject still settles the local wake and terminalises the context,
// but is never reported to the SGW as a rejection delivered to the UE.
func (s *Server) sendServiceRejectAndResolveDDN(ue *uecontext.Context, mmeUEID, enbUEID uint32,
	enbAddr string, associationEpoch uint64, cause uint8, reason string,
) error {
	rejectErr := s.sendServiceReject(mmeUEID, enbUEID, enbAddr, associationEpoch, cause)
	if rejectErr != nil {
		s.failDDNPagingWithoutFailureIndication(ue, reason+"_service_reject_submission_failed")
	} else {
		s.failDDNPagingForServiceReject(ue, reason)
	}
	releaseErr := s.sendUEContextReleaseCommandConfirmed(enbAddr, associationEpoch, mmeUEID, enbUEID, s1ReplacementSCTPWriteTimeout)
	if releaseErr != nil {
		s.log.Warn("s1ap: fail-closed UE Context Release exact write failed",
			zap.Uint32("route_mme_ue_id", mmeUEID), zap.Uint32("route_enb_ue_id", enbUEID),
			zap.String("remote", enbAddr), zap.Uint64("association_epoch", associationEpoch),
			zap.String("reason", reason), zap.Error(releaseErr))
	}
	s.requestNetworkDetach(ue)
	if rejectErr != nil {
		return rejectErr
	}
	return releaseErr
}

// sendProtectedServiceRejectForUE completes an ESR using the authoritative
// UE NAS security context while allowing InitialUE ESR to route over its
// temporary S1 context. Reserving the DL COUNT under the UE lock prevents a
// concurrent ESM activation from reusing the Service Reject sequence number.
func (s *Server) sendProtectedServiceRejectForUE(ue *uecontext.Context, routeMMEID, routeENBID uint32, routeENBAddr string, routeAssociationEpoch uint64, cause uint8, name string) error {
	if ue == nil {
		return fmt.Errorf("protect Service Reject: nil UE")
	}
	plain := emm.EncodeServiceReject(cause)
	// Every production caller is already inside the authenticated InitialUE or
	// UE-associated operation which won Manager lifetime ownership. Do not
	// acquire a nested lease here: an external Remove may already be waiting on
	// that winning outer operation and must not suppress its bounded terminal
	// response.
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	indexed, indexedOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if !indexedOK || indexed != ue || ue.S1AssociationOperations == 0 || ue.S1ResetPending || ue.S1TerminalRemovalPending {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("protect Service Reject: UE owner is no longer active")
	}
	dlCount := uint32(ue.DLNASCount)
	protected, err := nas.EncodeIntegrityAndCiphered(plain, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
	var msg []byte
	if err == nil {
		msg = pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(routeMMEID)},
			{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(routeENBID)},
			{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(protected)},
		})
		// A protected PDU that reached the exact-send boundary permanently
		// consumes its COUNT.  A later SCTP error may be ambiguous; reusing the
		// same count/key stream would violate NAS security.
		ue.DLNASCount.Increment()
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		return fmt.Errorf("protect Service Reject: %w", err)
	}
	if err := s.sendToAssociationConfirmedAndCommit(routeENBAddr, routeAssociationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(ue.MMEUES1APID)
		if !indexedOK || indexed != ue || ue.S1AssociationOperations == 0 || uint32(ue.DLNASCount) != dlCount+1 ||
			ue.S1ResetPending || ue.S1TerminalRemovalPending {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("send Service Reject: UE owner changed after confirmed write")
		}
		ue.LastDownlinkNASMessage = name
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	}); err != nil {
		return fmt.Errorf("send Service Reject: %w", err)
	}
	s.log.Info("s1ap: protected Service Reject sent",
		zap.Uint32("route_mme_ue_id", routeMMEID),
		zap.Uint32("route_enb_ue_id", routeENBID),
		zap.Uint8("emm_message_type", plain[1]),
		zap.Uint8("emm_cause", cause),
		zap.Uint32("dl_nas_count", dlCount),
		zap.String("message", name))
	return nil
}
