// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

// validateTAI returns true if tai is in the configured TAI list.
// An empty TAI list permits all TAIs (permissive mode for unconfigured deployments).
func (s *Server) validateTAI(tai *emm.TAI) bool {
	if len(s.nfCfg.TAIList) == 0 {
		return true
	}
	for _, item := range s.nfCfg.TAIList {
		if item.TAC != tai.TAC {
			continue
		}
		plmn, err := encodeNASPLMN(item.MCC, item.MNC)
		if err != nil {
			continue
		}
		if plmn == tai.PLMN {
			return true
		}
	}
	return false
}

// taiFromIE converts an S1AP TAI IE to an EMM TAI.
func taiFromIE(t *ies.TAI) *emm.TAI {
	return emmTAIFromS1AP(t)
}

// handleIdleTAUMessage handles a TAU Request that arrived via Initial UE Message
// (ECM-IDLE path). tempUE is a freshly allocated context that must be removed
// before this function returns.
func (s *Server) handleIdleTAUMessage(tempUE *uecontext.Context, tai *ies.TAI, nasPDU []byte) {
	s.handleIdleTAUMessageWithContinuation(tempUE, tai, nasPDU, nil)
}

func (s *Server) handleIdleTAUMessageWithContinuation(tempUE *uecontext.Context, tai *ies.TAI, nasPDU []byte, continuation *s1ReplacementTransaction) {
	tempUE.Lock()
	remoteAddr := tempUE.ENBGlobalID
	incomingAssociationEpoch := tempUE.S1AssociationEpoch
	tempMmeUEID := tempUE.MMEUES1APID
	enbUEID := tempUE.ENBS1APID
	tempUE.Unlock()

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "IdleTAU"),
	)

	// Peek into the NAS PDU to get the TAU Request body without verifying MAC yet.
	secHdr, _, _ := emm.DecodeSecurityHeader(nasPDU)
	protected := secHdr == emm.SecurityHeaderIntegrityProtected ||
		secHdr == emm.SecurityHeaderIntegrityAndCipher

	var tauBody []byte
	if protected {
		_, _, innerNAS, err := emm.ParseSecurityProtected(nasPDU)
		if err != nil {
			log.Warn("nas: idle TAU: parse security-protected failed", zap.Error(err))
			s.removeUEContext(tempUE)
			return
		}
		_, payload, err := emm.ParsePlainNASMessage(innerNAS)
		if err != nil {
			log.Warn("nas: idle TAU: parse inner NAS failed", zap.Error(err))
			s.removeUEContext(tempUE)
			return
		}
		tauBody = payload
	} else {
		if len(nasPDU) < 2 {
			s.removeUEContext(tempUE)
			return
		}
		tauBody = nasPDU[2:]
	}

	tauReq, err := emm.DecodeTAURequest(tauBody)
	if err != nil {
		log.Warn("nas: idle TAU: decode failed", zap.Error(err))
		s.sendTAUReject(tempMmeUEID, emm.CauseProtocolError)
		s.removeUEContext(tempUE)
		return
	}

	if continuation == nil {
		metrics.NASProceduresTotal.WithLabelValues("TAU", "request").Inc()
	}
	log = log.With(
		zap.Uint8("update_type", tauReq.EPSUpdateType),
		zap.Bool("active_flag", tauReq.ActiveFlag),
		zap.Bool("security_protected", protected),
	)

	if tauReq.OldGUTI == nil {
		log.Warn("nas: idle TAU: no GUTI in TAU Request")
		s.sendTAUReject(tempMmeUEID, emm.CauseImplicitlyDetached)
		s.removeUEContext(tempUE)
		return
	}

	// Validate TAI
	if emmTAI := taiFromIE(tai); emmTAI != nil {
		if !s.validateTAI(emmTAI) {
			log.Warn("nas: idle TAU: TAI not in configured list", zap.Uint16("tac", emmTAI.TAC))
			s.sendTAUReject(tempMmeUEID, emm.CauseTrackingAreaNotAllowed)
			s.removeUEContext(tempUE)
			return
		}
	}

	// Find UE by old GUTI
	gutiStr := uecontext.SerialiseGUTI(tauReq.OldGUTI)
	ue, ok := s.ueManager.GetByGUTI(gutiStr)
	if continuation != nil && (!ok || ue != continuation.UE) {
		// A new attach/removal won after old retirement. The saved request is
		// not authority to recover or replace that newer subscriber owner.
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	if !ok {
		// Not in memory: the usual cause is an MME restart. Try to rehydrate
		// the context from the persisted recovery record before falling back
		// to inter-MME TAU resolution or rejecting outright.
		if recovered, recOK := s.recoverUEFromStore(gutiStr); recOK {
			ue, ok = recovered, true
		} else if s.s10Cfg.Enabled {
			// Try inter-MME TAU: resolve the old MME from the GUTI MMEC.
			if peerAddr, found := s.resolveOldMME(tauReq.OldGUTI); found {
				go s.handleInterMMETAU(tempUE, tauReq.OldGUTI, peerAddr, tai, nasPDU)
				return
			}
		}
	}
	if !ok {
		log.Warn("nas: idle TAU: UE not found by GUTI", zap.String("guti", gutiStr))
		s.sendTAUReject(tempMmeUEID, emm.CauseImplicitlyDetached)
		// A cause-10 response requires a fresh attach. Release the temporary
		// access binding so the UE cannot race Attach on this now-removed UE ID.
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	operationLifetime, live := s.ueManager.AcquireOperationLifetime(ue)
	if !live {
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	operationTransferred := false
	defer func() {
		if !operationTransferred {
			operationLifetime.Release()
		}
	}()

	ue.Lock()
	preEMM := ue.EMMState
	preEMMState := ue.EMMState.String()
	preECMState := ue.ECMState.String()
	preECM := ue.ECMState
	preMMEUEID := ue.MMEUES1APID
	preBoundENBID := ue.ENBS1APID
	preBoundENBAddr := ue.ENBGlobalID
	preAssociationEpoch := ue.S1AssociationEpoch
	preBindingGeneration := ue.S1BindingGeneration
	preBindingState := ue.S1BindingState
	preObsoleteReleaseCount := len(ue.ObsoleteS1Releases)
	preAttachStep := fmt.Sprintf("%d", ue.AttachStep)
	preAttachStepValue := ue.AttachStep
	preTAUCompletePending := ue.TAUCompletePending
	preTAUCompleteGeneration := ue.TAUCompleteGeneration
	preTAURequestHash := ue.PendingTAURequestHash
	preTAURequestSet := ue.PendingTAURequestSet
	preAccessPathsCleared := ueAccessPathsClearedLocked(ue)
	resumePending := tauReq.ActiveFlag &&
		ue.ECMState == emm.ECMConnected &&
		isResumeICSAttachStep(ue.AttachStep)
	preReleasePending := ue.S1ReleasePending
	preReleaseENBID := ue.S1ReleaseENBID
	preReleaseENBAddr := ue.S1ReleaseENBAddr
	preNASKSI := ue.NASKSI
	preIntAlg := ue.IntAlg
	preEncAlg := ue.EncAlg
	preKNASint := append([]byte(nil), ue.KNASint...)
	preKNASenc := append([]byte(nil), ue.KNASenc...)
	preULCount := uint32(ue.ULNASCount)
	preBearerStatus, preActiveBearers, preSkippedBearers := tauMMEBearerContextStatusSnapshotLocked(ue)
	ue.Unlock()
	if continuation != nil && (preECM != emm.ECMIdle || preEMM != emm.StateRegistered ||
		preBindingGeneration != continuation.Incoming.Generation || preULCount != continuation.OldULCount) {
		// A competing procedure already owns access or NAS COUNT. Do not replay
		// the held request into another collision or mutate that newer owner.
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	authentication := s1ReplacementAuthenticationSnapshot{
		Old: s1AccessTuple{
			Remote: preBoundENBAddr, AssociationEpoch: preAssociationEpoch,
			MMEID: preMMEUEID, ENBID: preBoundENBID,
			HasMMEID: true, HasENBID: preBoundENBAddr != "", Generation: preBindingGeneration,
		},
		NASKSI: preNASKSI, IntAlg: preIntAlg, EncAlg: preEncAlg,
		KNASint: append([]byte(nil), preKNASint...), KNASenc: append([]byte(nil), preKNASenc...),
	}
	log.Info("nas: idle TAU: matched retained UE context",
		zap.String("guti", gutiStr),
		zap.String("pre_emm_state", preEMMState),
		zap.String("pre_ecm_state", preECMState),
		zap.String("pre_attach_step", preAttachStep),
		zap.Bool("pre_s1_release_pending", preReleasePending),
		zap.Uint32("pre_s1_release_enb_ue_id", preReleaseENBID),
		zap.String("pre_s1_release_enb_addr", preReleaseENBAddr),
		zap.String("pre_eps_bearer_status_hex", tauBearerStatusHex(preBearerStatus)),
		zap.String("pre_active_bearers", preActiveBearers),
		zap.String("pre_skipped_bearers", preSkippedBearers))

	// GUTI lookup alone is not authority to disturb a connected retained S1
	// binding. A plain InitialUE TAU cannot be authenticated with the live NAS
	// security context, so contain only its temporary tuple and leave every
	// retained UE/S11/count field byte-stable.
	if preECM == emm.ECMConnected && !protected {
		if releaseErr := s.releaseTemporaryS1Context(tempUE); releaseErr != nil {
			log.Warn("nas: unauthenticated colliding TAU temporary release failed; context retained for association cleanup", zap.Error(releaseErr))
		}
		return
	}

	// Verify NAS MAC if security-protected.  The verified COUNT is reserved
	// locally and is committed below with the chosen logical S1 binding; a
	// colliding InitialUE must not advance the retained EPS context before its
	// exact old connection has terminated.
	var verifiedULCount uint32
	var verifiedBaseULCount uint32
	var hasVerifiedULCount bool
	if protected {
		sn := nasPDU[5]
		count := (preULCount & 0xFFFFFF00) | uint32(sn)
		if count <= preULCount {
			count += 0x100
		}

		if tauReq.NASKeySetIdentifier != preNASKSI {
			log.Warn("nas: idle TAU: NAS key set identifier does not match retained security context",
				zap.Uint8("request_nas_ksi", tauReq.NASKeySetIdentifier), zap.Uint8("retained_nas_ksi", preNASKSI))
			s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
			return
		}
		if _, decErr := nas.Decode(nasPDU, preIntAlg, preEncAlg, preKNASint, preKNASenc, count); decErr != nil {
			log.Warn("nas: idle TAU: MAC verification failed", zap.Error(decErr))
			s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
			return
		}

		verifiedULCount = count
		verifiedBaseULCount = preULCount
		hasVerifiedULCount = true
	} else {
		// A plain InitialUE TAU is only a routing hint. It cannot claim or mutate
		// a retained authenticated Context; release the temporary tuple and let
		// the UE retry/attach through the normal security procedure.
		log.Warn("nas: idle TAU: unprotected request cannot own retained context")
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	if s.afterIdleTAUAuthenticated != nil {
		s.afterIdleTAUAuthenticated(ue, tempUE, operationLifetime)
	}
	incomingTAURequestHash := sha256.Sum256(tauBody)
	if preTAUCompletePending && (!preTAURequestSet || preTAURequestHash != incomingTAURequestHash) {
		if !s.abortPriorTAUCompletionForNewInitialUE(ue, preTAUCompleteGeneration, preTAURequestHash, preTAURequestSet) {
			log.Warn("nas: differing InitialUE TAU could not atomically abort prior completion owner")
			s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
			return
		}
	}
	if protected && s.containInitialUEBehindDisconnectRABR(ue, tempUE, log) {
		return
	}

	// Same-association InitialUE is a new logical S1 connection, not an
	// implicit rebind.  Both active and inactive authenticated TAUs use the
	// same exact-terminal barrier; active TAU later carries TAU Accept in ICS,
	// while inactive TAU continues through its normal Accept/release path.
	if preECM == emm.ECMConnected && !resumePending {
		if s.beginTAUS1Replacement(ue, tempUE, tai, nasPDU, tauBody, tauReq, hasVerifiedULCount, verifiedBaseULCount, verifiedULCount, authentication, log) {
			log.Info("nas: idle TAU entered logical S1 replacement barrier",
				zap.Uint32("old_enb_ue_id", preBoundENBID), zap.Uint32("new_enb_ue_id", enbUEID),
				zap.Uint64("old_binding_generation", preBindingGeneration))
			return
		}
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}

	if resumePending {
		// An earlier active TAU already owns this attach phase. Do not consume a
		// second NAS COUNT or rebind its MME ID; contain this temporary InitialUE.
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}

	if !s.beginInitialUEOwnerOperation(ue, operationLifetime) {
		log.Warn("nas: authenticated idle TAU contained behind active owner or terminal gate")
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	operationTransferred = true
	defer s.finishInitialUEOwnerOperationWithLifetime(ue, operationLifetime)
	if s.afterIdleTAUOwnerAdmitted != nil {
		s.afterIdleTAUOwnerAdmitted(ue, tempUE, operationLifetime)
	}
	ue.Lock()
	stableOwner := operationLifetime.Valid() && ue.EMMState == preEMM && ue.ECMState == preECM &&
		ue.MMEUES1APID == preMMEUEID && ue.ENBS1APID == preBoundENBID &&
		ue.ENBGlobalID == preBoundENBAddr && ue.S1AssociationEpoch == preAssociationEpoch &&
		ue.AttachStep == preAttachStepValue && ue.S1BindingGeneration == preBindingGeneration &&
		ue.S1BindingState == preBindingState && len(ue.ObsoleteS1Releases) == preObsoleteReleaseCount &&
		uint32(ue.ULNASCount) == verifiedBaseULCount && ue.S1ReleasePending == preReleasePending &&
		ue.S1ReleaseENBID == preReleaseENBID && ue.S1ReleaseENBAddr == preReleaseENBAddr &&
		ue.NASKSI == preNASKSI && ue.IntAlg == preIntAlg && ue.EncAlg == preEncAlg &&
		bytes.Equal(ue.KNASint, preKNASint) && bytes.Equal(ue.KNASenc, preKNASenc) &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		preEMM == emm.StateRegistered && preECM == emm.ECMIdle && preAttachStepValue == uecontext.AttachStepNone &&
		preBindingState == uecontext.S1BindingReleased && !preReleasePending && preObsoleteReleaseCount == 0 &&
		preAccessPathsCleared && ueAccessPathsClearedLocked(ue)
	ue.Unlock()
	if !stableOwner {
		log.Warn("nas: authenticated idle TAU owner changed before atomic S1 transfer")
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}

	// Update UE context with new S1AP IDs, TAI, and state.
	// ECMConnected must be set here: the Initial UE Message opened a new S1 connection
	// so the UE is physically connected even before TAU Accept is sent. Without this,
	// handleDisconnect silently skips the UE (ECMIdle guard) and the S11 session leaks.
	unlockTuple, tupleErr := s.lockS1TupleMutation(ue, remoteAddr, incomingAssociationEpoch, enbUEID)
	if tupleErr != nil {
		log.Warn("nas: authenticated TAU tuple publication blocked by exact Reset reservation", zap.Error(tupleErr))
		s.releaseTemporaryInitialUE(tempUE, remoteAddr, incomingAssociationEpoch, tempMmeUEID, enbUEID)
		return
	}
	// A queued TAU can outlive an incoming Reset/removal. Pin the exact
	// temporary owner for this short publication commit, under the tuple gate,
	// so a dead InitialUE carrier cannot be rebound as retained access.
	tempLifetime, tempLive := s.ueManager.AcquireCommitLifetime(tempUE)
	if !tempLive {
		unlockTuple()
		return
	}
	s.s1ReplacementMu.Lock()
	tempUE.Lock()
	exactTemp := tempUE.MMEUES1APID == tempMmeUEID && tempUE.ENBS1APID == enbUEID &&
		tempUE.ENBGlobalID == remoteAddr && tempUE.S1AssociationEpoch == incomingAssociationEpoch &&
		!tempUE.S1ResetPending && !tempUE.S1TerminalRemovalPending && !tempUE.S1DisconnectPending &&
		!tempUE.S1ReleasePending && tempUE.S1AssociationOperations == 0 &&
		!s.associationUnavailable(remoteAddr, incomingAssociationEpoch)
	if exactTemp {
		// Transfer the carrier atomically with retained publication below.
		// No new associated operation may enter its temporary manager owner
		// in the interval before removeUEContext completes that transfer.
		tempUE.S1TerminalRemovalPending = true
	}
	tempUE.Unlock()
	if !exactTemp {
		s.s1ReplacementMu.Unlock()
		tempLifetime.Release()
		unlockTuple()
		// Keep a carrier already owned by Reset/release/terminal cleanup.
		// Other failed continuation admissions need a confirmed release so
		// the saved request cannot remain stranded after its owner is gone.
		if continuation != nil {
			s.finishS1ReplacementInactiveTAU(continuation, false)
		}
		return
	}
	ue.Lock()
	oldENBUEID := ue.ENBS1APID
	oldENBAddr := ue.ENBGlobalID
	oldBindingGeneration := ue.S1BindingGeneration
	oldMMEUEID := ue.MMEUES1APID
	oldAssociationEpoch := ue.S1AssociationEpoch
	bindingReplaced := ue.S1BindingState == uecontext.S1BindingActive && oldENBAddr != "" &&
		(oldENBUEID != enbUEID || oldENBAddr != remoteAddr || oldAssociationEpoch != incomingAssociationEpoch)
	// Do not release a superseded eNB UE ID on the same SCTP association before
	// sending TAU Accept / replacement ICS.  Some eNBs key the logical context
	// by the shared MME UE ID and interpret that release as removing the newly
	// arrived binding too.  Cross-association replacements still need explicit
	// cleanup of the old peer.
	obsoleteRelease := bindingReplaced && (oldENBAddr != remoteAddr || oldAssociationEpoch != incomingAssociationEpoch)
	if obsoleteRelease {
		// A UE that reconnects faster than the eNB acknowledges a release can
		// leave more than one superseded binding outstanding at once; each is
		// tracked and retired independently as its own Release Complete arrives.
		s.addObsoleteS1ReleaseLocked(ue, &uecontext.ObsoleteS1BindingRelease{
			MMEUES1APID:       oldMMEUEID,
			ENBS1APID:         oldENBUEID,
			ENBAddr:           oldENBAddr,
			AssociationEpoch:  oldAssociationEpoch,
			BindingGeneration: oldBindingGeneration,
			CleanupGeneration: oldBindingGeneration + 1,
			Deadline:          time.Now().Add(30 * time.Second),
		})
	}
	ue.ENBS1APID = enbUEID
	ue.ENBGlobalID = remoteAddr
	ue.S1AssociationEpoch = incomingAssociationEpoch
	ue.S1BindingGeneration++
	if continuation != nil {
		// Inactive TAU establishes signalling only. Carry its exact deferred
		// downlink wake across this generation so it can page once that
		// signalling connection has positively released after TAU Accept.
		if wake := ue.DDNPaging; wake != nil && wake.WakeDeferred &&
			wake.Status == uecontext.DDNPagingPending && wake.BindingGeneration == oldBindingGeneration {
			wake.BindingGeneration = ue.S1BindingGeneration
		}
	}
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1ReleasePending = false
	if hasVerifiedULCount {
		ue.ULNASCount = security.NASCount(verifiedULCount)
	}
	// This is a new InitialUE-originated binding.  A deferred release from an
	// older TAU Complete must never be applied to this replacement binding.
	ue.IdleTAUReleaseAfterComplete = false
	if emmTAI := taiFromIE(tai); emmTAI != nil {
		ue.TAI = emmTAI
		ue.IsNBIoT = s.isNBIoTTAI(tai.MCC, tai.MNC, tai.TAC)
	}
	if tauReq.UENetworkCapability != nil {
		ue.UENetworkCapability = tauReq.UENetworkCapability
	}
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	ue.SetECMState(emm.ECMConnected)
	mmeUEID := ue.MMEUES1APID
	newBindingGeneration := ue.S1BindingGeneration
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	tempLifetime.Release()
	unlockTuple()

	// The exact new binding is now authoritative; removing the allocation-only
	// temporary Context cannot release or otherwise mutate that S1 tuple.
	s.removeUEContext(tempUE)

	if s.rejectTAUIfAccessRestrictedWithinOperation(ue, log) {
		return
	}

	if obsoleteRelease {
		log.Info("nas: idle TAU replacement binding old release sent",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("old_enb_ue_id", oldENBUEID), zap.String("old_enb_addr", oldENBAddr),
			zap.Uint64("old_binding_generation", oldBindingGeneration), zap.Uint32("new_enb_ue_id", enbUEID),
			zap.String("new_enb_addr", remoteAddr), zap.Uint64("new_binding_generation", newBindingGeneration),
			zap.String("action", "old-binding-release-sent"))
		if err := s.sendUEContextReleaseCommandConfirmed(oldENBAddr, oldAssociationEpoch, oldMMEUEID, oldENBUEID, s1ReplacementSCTPWriteTimeout); err != nil {
			log.Warn("nas: idle TAU exact old-binding Release Command failed",
				zap.Uint64("old_association_epoch", oldAssociationEpoch), zap.Error(err))
		} else {
			s.scheduleObsoleteS1BindingCleanup(ue, oldBindingGeneration)
		}
	} else if bindingReplaced {
		log.Info("nas: idle TAU same-association binding replacement reserved without old release",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("old_enb_ue_id", oldENBUEID),
			zap.Uint32("new_enb_ue_id", enbUEID), zap.String("remote", remoteAddr),
			zap.Uint64("old_binding_generation", oldBindingGeneration),
			zap.Uint64("new_binding_generation", newBindingGeneration),
			zap.String("action", "old-binding-release-suppressed-same-association"))
	}

	log.Info("nas: idle TAU: UE found, sending TAU Accept",
		zap.Uint32("mme_ue_id", mmeUEID))

	if tauReq.ActiveFlag && !s.operCfg.TAU.ReallocateGUTI {
		if err := s.sendIdleActiveTAUAcceptAndResume(ue, log, tauReq, tauBody); err != nil {
			log.Warn("nas: idle TAU: active-flag TAU resume failed", zap.Error(err))
			s.recoverInitialUETAUAfterEgressFailure(ue, remoteAddr, incomingAssociationEpoch,
				mmeUEID, enbUEID, newBindingGeneration, err, log)
			return
		}
	} else {
		if err := s.sendTAUAcceptForRequest(ue, log, tauReq, tauBody); err != nil {
			log.Warn("nas: idle TAU: sendTAUAccept failed", zap.Error(err))
			s.recoverInitialUETAUAfterEgressFailure(ue, remoteAddr, incomingAssociationEpoch,
				mmeUEID, enbUEID, newBindingGeneration, err, log)
			return
		}
		if tauReq.ActiveFlag {
			s.resumeIdleTAUUserPlane(ue, tauReq.EPSBearerStatus, nil, nil, nil, nil, log)
		}
	}
	// When no GUTI realloc is pending the UE is immediately StateRegistered;
	// processTAUComplete never fires, so send EMM Information here.
	ue.Lock()
	step := ue.AttachStep
	ue.Unlock()
	if step == uecontext.AttachStepNone {
		s.sendPostTAUEMMInformation(ue, log)
	}
	// InitialUE created this S1 signalling connection even if the retained
	// context says ECM-CONNECTED. An inactive TAU without a pending TAU Complete
	// must release that new access binding explicitly. Any configured EMM
	// Information was synchronously queued above, before release begins.
	if !tauReq.ActiveFlag {
		if step == uecontext.AttachStepNone {
			s.beginIdleTAUPostAcceptRelease(ue, log)
		} else if step == uecontext.AttachStepWaitingTAUComplete {
			ue.Lock()
			ue.IdleTAUReleaseAfterComplete = true
			ue.Unlock()
		}
	}
}

// recoverInitialUETAUAfterEgressFailure retires the exact InitialUE binding
// which was published for a TAU whose Accept/ICS could not be delivered. The
// caller still owns S1InitialUEOwnerPending and the Manager operation lifetime,
// so Reset/removal/replacement either won before this exact tuple mutation or
// waits for the safe Registered/ECM-IDLE state below.
//
// A protected DL COUNT consumed before FIFO admission is deliberately never
// rolled back. A classified pre-admission failure may still use the exact
// inbound tuple for one bounded Release Command; an admitted/ambiguous failure
// has already terminalised that exact association epoch and emits no further
// PDU on it.
func (s *Server) recoverInitialUETAUAfterEgressFailure(
	ue *uecontext.Context,
	remote string,
	associationEpoch uint64,
	mmeUEID, enbUEID uint32,
	bindingGeneration uint64,
	sendErr error,
	log *zap.Logger,
) bool {
	if ue == nil {
		return false
	}
	writeAdmitted, outcomeClassified := associationWriteOutcome(sendErr)
	// Errors produced before entering the confirmed transport helper are also
	// definitely pre-admission. Every transport-side outcome is typed.
	definitelyNoWire := !outcomeClassified || !writeAdmitted

	unlockTuple, tupleErr := s.lockS1TupleMutation(ue, "", 0, 0)
	if tupleErr != nil {
		log.Warn("nas: failed InitialUE TAU egress is already owned by exact Reset reservation",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID), zap.Error(tupleErr))
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	exact := ownerOK && owner == ue && ue.S1InitialUEOwnerPending &&
		s.s1Replacements[ue] == nil && !ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		ue.MMEUES1APID == mmeUEID && ue.ENBS1APID == enbUEID && ue.ENBGlobalID == remote &&
		ue.S1AssociationEpoch == associationEpoch && ue.S1BindingGeneration == bindingGeneration
	if !exact {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		unlockTuple()
		return false
	}
	var rollbackOldGUTI, rollbackPendingGUTI *emm.GUTI
	if ue.TAUCompletePending || ue.GUTIReallocPending {
		rollbackOldGUTI, rollbackPendingGUTI = abortPendingTAUCompleteLocked(ue)
	}
	// Publish the exact released logical-connection owner before clearing the
	// authoritative binding. Release Complete and partial Reset can therefore
	// correlate throughout the clear -> Release Command interval.
	s.addObsoleteS1ReleaseLocked(ue, &uecontext.ObsoleteS1BindingRelease{
		MMEUES1APID:       mmeUEID,
		ENBS1APID:         enbUEID,
		ENBAddr:           remote,
		AssociationEpoch:  associationEpoch,
		BindingGeneration: bindingGeneration,
		CleanupGeneration: bindingGeneration + 1,
		Deadline:          time.Now().Add(30 * time.Second),
	})
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.AttachStep = uecontext.AttachStepNone
	ue.IdleTAUReleaseAfterComplete = false
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.S1BindingGeneration++
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.S1ReleasePending = false
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseAssociationEpoch = 0
	ue.S1ReleaseGeneration = 0
	ue.S1ReleaseCauseGroup = 0
	ue.S1ReleaseCauseValue = 0
	ue.LastReleaseCause = "idle-tau-egress-failed"
	clearUEAccessPathsLocked(ue)
	s.invalidateASSecuritySnapshotLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	unlockTuple()

	if rollbackPendingGUTI != nil {
		s.ueManager.RemoveGUTIAlias(ue, rollbackPendingGUTI)
	}
	if rollbackOldGUTI != nil {
		s.ueManager.AddGUTIAlias(ue, rollbackOldGUTI)
	}
	s.failDDNPagingIfPending(ue, "idle_tau_egress_failed")
	s.refreshReachability(ue, "idle-tau-egress-failed")
	if definitelyNoWire {
		if err := s.sendUEContextReleaseCommandConfirmed(remote, associationEpoch, mmeUEID, enbUEID, s1ReplacementSCTPWriteTimeout); err != nil {
			log.Warn("nas: failed InitialUE TAU exact Release Command could not be confirmed",
				zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID),
				zap.Uint64("association_epoch", associationEpoch), zap.Error(err))
			// A failed release of an already-cleared logical connection cannot
			// leave its transport reusable. The obsolete owner remains available
			// until bounded cleanup for any already-in-flight completion/reset.
			_ = s.closeS1Association(remote, associationEpoch)
		}
	}
	s.scheduleObsoleteS1BindingCleanup(ue, bindingGeneration)
	log.Warn("nas: failed InitialUE TAU restored retained EPS context to Registered/ECM-IDLE",
		zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID),
		zap.Uint64("failed_binding_generation", bindingGeneration),
		zap.Bool("sctp_fifo_admitted", writeAdmitted), zap.Bool("outcome_classified", outcomeClassified))
	return true
}

func (s *Server) abortPriorTAUCompletionForNewInitialUE(ue *uecontext.Context, generation uint64, requestHash [sha256.Size]byte, requestSet bool) bool {
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
		ue.TAUCompletePending && ue.TAUCompleteGeneration == generation &&
		ue.PendingTAURequestSet == requestSet && (!requestSet || ue.PendingTAURequestHash == requestHash) &&
		ue.AttachStep == uecontext.AttachStepWaitingTAUComplete
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return false
	}
	oldGUTI, pendingGUTI := abortPendingTAUCompleteLocked(ue)
	ue.AttachStep = uecontext.AttachStepNone
	ue.SetEMMState(emm.StateRegistered)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if pendingGUTI != nil {
		s.ueManager.RemoveGUTIAlias(ue, pendingGUTI)
	}
	if oldGUTI != nil {
		s.ueManager.AddGUTIAlias(ue, oldGUTI)
	}
	return true
}

// processTrackingAreaUpdate handles a TAU Request from a connected UE.
func (s *Server) processTrackingAreaUpdate(ue *uecontext.Context, inner []byte, log *zap.Logger) error {
	tauReq, err := emm.DecodeTAURequest(inner)
	if err != nil {
		return fmt.Errorf("processTrackingAreaUpdate: decode: %w", err)
	}

	metrics.NASProceduresTotal.WithLabelValues("TAU", "request").Inc()

	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	tai := ue.TAI
	releaseWasPending := ue.S1ReleasePending
	ue.Unlock()

	if tai != nil && !s.validateTAI(tai) {
		log.Warn("nas: connected TAU: TAI not in configured list",
			zap.Uint32("mme_ue_id", mmeUEID))
		s.sendTAUReject(mmeUEID, emm.CauseTrackingAreaNotAllowed)
		return nil
	}

	ue.Lock()
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	if tauReq.UENetworkCapability != nil {
		ue.UENetworkCapability = tauReq.UENetworkCapability
	}
	if ue.S1ReleasePending {
		oldGeneration := ue.S1BindingGeneration
		ue.S1BindingGeneration++
		ue.S1BindingState = uecontext.S1BindingActive
		ue.S1ReleasePending = false
		log.Info("nas: connected TAU received during S1 release; preserving binding",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint64("old_binding_generation", oldGeneration),
			zap.Uint64("binding_generation", ue.S1BindingGeneration),
			zap.String("selected_resolution", "release_cancelled_process_tau"),
			zap.Bool("release_cancelled", true),
			zap.Bool("binding_preserved", true))
	}
	ue.Unlock()

	log.Info("nas: connected TAU: sending TAU Accept",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint8("update_type", tauReq.EPSUpdateType))

	if err := s.sendTAUAcceptForRequest(ue, log, tauReq, inner); err != nil {
		ue.Lock()
		ue.SetEMMState(emm.StateRegistered)
		ue.AttachStep = uecontext.AttachStepNone
		ue.Unlock()
		return err
	}
	ue.Lock()
	step := ue.AttachStep
	ue.Unlock()
	if step == uecontext.AttachStepNone && !releaseWasPending {
		s.sendPostTAUEMMInformation(ue, log)
	}
	return nil
}

func (s *Server) sendIdleActiveTAUAcceptAndResume(ue *uecontext.Context, log *zap.Logger, req *emm.TAURequest, requestBody []byte) error {
	opts := s.tauAcceptOptionsForRequest(ue, log, req)
	setTAURequestOwner(&opts, requestBody)
	return s.sendIdleActiveTAUAcceptAndResumeWithOptions(ue, log, req, opts)
}

func (s *Server) sendIdleActiveTAUAcceptAndResumeWithOptions(ue *uecontext.Context, log *zap.Logger, req *emm.TAURequest, opts tauAcceptOptions) error {
	ue.S1ProcedureDispatchMu.Lock()
	if handled, err := s.resolvePendingTAURequestUnderDispatch(ue, opts, log); handled || err != nil {
		ue.S1ProcedureDispatchMu.Unlock()
		return err
	}
	ue.Lock()
	resumeBearers, resumeErr := tauResumeBearersLocked(ue, req.EPSBearerStatus)
	dlCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if resumeErr != nil {
		ue.S1ProcedureDispatchMu.Unlock()
		return fmt.Errorf("nas: active TAU retained bearer policy: %w", resumeErr)
	}
	if len(resumeBearers) == 0 {
		// No user-plane bearer exists to carry an Initial Context Setup. Deliver
		// TAU Accept as exact protected NAS instead of consuming a COUNT for an
		// ICS helper which would send nothing.
		ue.S1ProcedureDispatchMu.Unlock()
		log.Info("nas: active TAU has no retained bearer; delivering TAU Accept without ICS")
		return s.sendTAUAcceptWithOptions(ue, log, opts)
	}
	defer ue.S1ProcedureDispatchMu.Unlock()
	nasPDU, plainTAUAccept, timerSelection, err := s.buildTAUAcceptNAS(ue, log, opts)
	if err != nil {
		return err
	}
	// The protected TAU Accept is now immutable. Retire its COUNT before the
	// state-critical ICS send; an SCTP error can be ambiguous and the same
	// COUNT/key stream must never be reused.
	ue.Lock()
	if uint32(ue.DLNASCount) != dlCount {
		ue.Unlock()
		return fmt.Errorf("sendTAUAccept: DL NAS COUNT changed before active resume")
	}
	ue.DLNASCount.Increment()
	ue.Unlock()
	if err := s.resumeIdleTAUUserPlane(ue, req.EPSBearerStatus, nasPDU, plainTAUAccept, &timerSelection, &opts, log); err != nil {
		return err
	}
	metrics.NASProceduresTotal.WithLabelValues("TAU", "accept").Inc()
	log.Info("nas: TAU Accept sent",
		zap.Uint32("mme_ue_id", ue.MMEUES1APID),
		zap.Bool("guti_realloc", false),
		zap.Bool("send_success", true),
		zap.String("delivery", "initial_context_setup"))
	return nil
}

// resolvePendingTAURequestUnderDispatch implements TS 24.301
// §5.5.3.2.7(d). The caller owns S1ProcedureDispatchMu and an admitted UE
// operation. An identical authenticated request retransmits the immutable
// plaintext Accept with a fresh protected COUNT and restarts T3450 without
// advancing its retry counter. A differing request atomically aborts the old
// completion owner (including optional GUTI aliases/TMSI delivery state) and
// returns false so the caller can progress the new procedure.
func (s *Server) resolvePendingTAURequestUnderDispatch(ue *uecontext.Context, opts tauAcceptOptions, log *zap.Logger) (bool, error) {
	if ue == nil {
		return false, fmt.Errorf("nas: nil TAU owner")
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if !ue.TAUCompletePending {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return false, nil
	}
	currentReplacement := s.s1Replacements[ue]
	if currentReplacement != nil && currentReplacement != opts.ReplacementOwner {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return true, fmt.Errorf("nas: TAU completion collides with unrelated replacement owner")
	}
	identical := opts.HasRequestHash && ue.PendingTAURequestSet && opts.RequestHash == ue.PendingTAURequestHash
	if !identical {
		if ue.AttachStep == uecontext.AttachStepWaitingICSRespTAU {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return true, fmt.Errorf("nas: differing TAU request arrived before active-resume ICS outcome")
		}
		oldGUTI, pendingGUTI := abortPendingTAUCompleteLocked(ue)
		if ue.AttachStep == uecontext.AttachStepWaitingTAUComplete {
			ue.AttachStep = uecontext.AttachStepNone
			ue.SetEMMState(emm.StateRegistered)
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if pendingGUTI != nil {
			s.ueManager.RemoveGUTIAlias(ue, pendingGUTI)
		}
		if oldGUTI != nil {
			s.ueManager.AddGUTIAlias(ue, oldGUTI)
		}
		return false, nil
	}

	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && !ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		!ue.S1DisconnectPending && !ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		(currentReplacement == nil || currentReplacement == opts.ReplacementOwner) &&
		len(ue.PendingTAUAcceptNAS) != 0 && hasActiveS1BindingLocked(ue)
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return true, fmt.Errorf("nas: identical TAU retry has no exact live owner")
	}
	mmeUEID := ue.MMEUES1APID
	bindingGeneration := ue.S1BindingGeneration
	generation := ue.TAUCompleteGeneration
	timerGeneration := ue.TAUCompleteTimerGeneration
	retry := ue.TAUCompleteRetry
	dlCount := uint32(ue.DLNASCount)
	plain := append([]byte(nil), ue.PendingTAUAcceptNAS...)
	protected := plain
	var err error
	if len(ue.KNASint) > 0 {
		protected, err = nas.EncodeIntegrityAndCiphered(plain, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
	}
	var remote string
	var associationEpoch uint64
	var msg []byte
	if err == nil {
		remote, associationEpoch, msg, err = s.buildDownlinkNASForUELocked(ue, protected)
	}
	if err == nil {
		// This is a new protected transmission, even though it carries the same
		// plaintext Accept. Consume COUNT before the possibly-ambiguous write.
		ue.DLNASCount.Increment()
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		return true, err
	}
	err = s.sendToAssociationConfirmedAndCommit(remote, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owner, ownerOK = s.ueManager.GetByMMEID(mmeUEID)
		currentReplacement = s.s1Replacements[ue]
		exact := ownerOK && owner == ue && ue.S1BindingGeneration == bindingGeneration &&
			ue.ENBGlobalID == remote && ue.S1AssociationEpoch == associationEpoch &&
			uint32(ue.DLNASCount) == dlCount+1 && ue.TAUCompletePending &&
			ue.TAUCompleteGeneration == generation && ue.TAUCompleteTimerGeneration == timerGeneration &&
			ue.TAUCompleteRetry == retry &&
			ue.PendingTAURequestSet && ue.PendingTAURequestHash == opts.RequestHash &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
			(currentReplacement == nil || currentReplacement == opts.ReplacementOwner)
		if !exact {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("nas: identical TAU retry owner changed after confirmed write")
		}
		ue.TAUCompleteTimerGeneration++
		nextTimerGeneration := ue.TAUCompleteTimerGeneration
		ue.StartTimer(uecontext.TimerT3450, s.t3450Duration(), func() {
			s.retransmitPendingTAUAcceptOwned(ue, generation, nextTimerGeneration, log)
		})
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	})
	if err != nil {
		s.abortPendingTAUCompleteOwned(ue, generation, timerGeneration, "identical-tau-retransmission-send-failed")
		return true, err
	}
	log.Info("nas: identical TAU Request retransmitted pending Accept without advancing T3450 retry",
		zap.Uint32("mme_ue_id", mmeUEID), zap.Int("t3450_retry_count", retry), zap.Uint32("dl_count", dlCount))
	return true, nil
}

func (s *Server) resumeIdleTAUUserPlane(ue *uecontext.Context, requestStatus *emm.EPSBearerContextStatus, nasPDU, plainTAUAccept []byte, timerSelection *nasEMMTimerSelection, completionOpts *tauAcceptOptions, log *zap.Logger) error {
	ue.Lock()
	resumeBearers, resumeErr := tauResumeBearersLocked(ue, requestStatus)
	mmeUEID := ue.MMEUES1APID
	defaultEBI := ue.DefaultEBI
	enbUEID := ue.ENBS1APID
	ue.AttachStep = uecontext.AttachStepWaitingICSRespTAU
	if resumeErr == nil && len(resumeBearers) > 0 {
		if err := s.createASSecuritySnapshotLocked(ue, "active_flag_tau"); err != nil {
			ue.AttachStep = uecontext.AttachStepNone
			ue.Unlock()
			log.Warn("nas: idle TAU active-flag AS security snapshot failed",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.Error(err))
			return err
		}
	}
	ue.Unlock()

	if resumeErr != nil {
		ue.Lock()
		ue.AttachStep = uecontext.AttachStepNone
		ue.Unlock()
		log.Warn("nas: idle TAU active-flag resume skipped due to incomplete retained bearer policy",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Error(resumeErr))
		return nil
	}
	if len(resumeBearers) == 0 {
		ue.Lock()
		ue.AttachStep = uecontext.AttachStepNone
		ue.Unlock()
		log.Info("nas: idle TAU active-flag resume skipped because no retained bearers were found",
			zap.Uint32("mme_ue_id", mmeUEID))
		return nil
	}

	log.Info("nas: idle TAU active-flag triggering Initial Context Setup",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.Uint8("default_ebi", defaultEBI),
		zap.String("ue_eps_bearer_status_hex", tauBearerStatusHex(requestStatus)),
		zap.String("ue_active_ebis", tauBearerStatusEBIString(requestStatus)),
		zap.Int("resume_bearer_count", len(resumeBearers)))

	if err := s.sendInitialContextSetupWithBearersAndCommit(mmeUEID, nasPDU, resumeBearers, func(owner *uecontext.Context) error {
		var pendingTMSI *uint32
		if completionOpts != nil {
			pendingTMSI = completionOpts.NewTMSI
		}
		if timerSelection == nil {
			if pendingTMSI != nil || len(plainTAUAccept) != 0 {
				return fmt.Errorf("nas: active TAU completion delivery has no timer selection")
			}
			return nil
		}
		if pendingTMSI != nil && len(plainTAUAccept) == 0 {
			return fmt.Errorf("nas: active TAU TMSI delivery has no plaintext Accept")
		}
		if owner.TAUCompletePending {
			return fmt.Errorf("nas: active TAU completion owner already pending")
		}
		if err := commitDeliveredEMMAcceptLocked(owner, *timerSelection, pendingTMSI); err != nil {
			return err
		}
		if pendingTMSI == nil {
			owner.SetEMMState(emm.StateRegistered)
			return nil
		}
		// TS 24.301 requires TAU Complete when the Accept carries a TMSI even
		// without a GUTI. Keep the ICS outcome phase until its response arrives,
		// while the independent completion owner retains the plaintext Accept
		// for fresh-COUNT T3450 retransmissions.
		owner.TAUCompleteGeneration++
		owner.TAUCompletePending = true
		owner.TAUCompleteTimerGeneration++
		owner.TAUCompleteRetry = 0
		owner.TAUCompleteStartedAt = time.Now()
		owner.PendingTAURequestHash = completionOpts.RequestHash
		owner.PendingTAURequestSet = completionOpts.HasRequestHash
		owner.PendingOldGUTI = nil
		owner.PendingGUTI = nil
		owner.PendingTAUAcceptNAS = append(owner.PendingTAUAcceptNAS[:0], plainTAUAccept...)
		generation := owner.TAUCompleteGeneration
		timerGeneration := owner.TAUCompleteTimerGeneration
		owner.StartTimer(uecontext.TimerT3450, s.t3450Duration(), func() {
			s.retransmitPendingTAUAcceptOwned(owner, generation, timerGeneration, log)
		})
		return nil
	}); err != nil {
		ue.Lock()
		ue.AttachStep = uecontext.AttachStepNone
		ue.Unlock()
		log.Warn("nas: idle TAU active-flag Initial Context Setup failed",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Error(err))
		return err
	}
	return nil
}

func tauResumeBearersLocked(ue *uecontext.Context, requestStatus *emm.EPSBearerContextStatus) ([]BearerInfo, error) {
	resumeBearers, err := retainedResumeBearersLocked(ue, true)
	if err != nil || requestStatus == nil {
		return resumeBearers, err
	}

	filtered := make([]BearerInfo, 0, len(resumeBearers))
	for _, bearer := range resumeBearers {
		if requestStatus.HasEBI(bearer.EBI) {
			filtered = append(filtered, bearer)
		}
	}
	return filtered, nil
}

// processTAUComplete handles the TAU Complete required after a TAU Accept
// carrying a new GUTI, a new SGs TMSI, or both. A completion can race the
// active-TAU ICS response; those two prerequisites are independent and the
// remaining ICS phase is preserved when the NAS completion arrives first.
func (s *Server) processTAUComplete(ue *uecontext.Context, log *zap.Logger) error {
	// If this completion also owns an SGs TMSI acknowledgement, reserve the
	// exact VLR epoch before clearing the NAS owner. This prevents a Reset/loss
	// or a later Location Update from turning an old TAU Complete into a VLR
	// acknowledgement for a newer TMSI.
	ue.Lock()
	vlrName := ue.SGsVLRName
	hasSentTMSI := ue.SGsSentNewTMSI != nil
	ue.Unlock()
	var vlrLifecycle *sgsVLRLifecycle
	if hasSentTMSI && vlrName != "" {
		vlrLifecycle = s.sgsVLRLifecycle(vlrName)
		vlrLifecycle.mu.RLock()
	}
	// Total lock order for SGs completion paths is lifecycle R -> per-UE
	// dispatch -> replacement registry -> UE. VLR Reset/loss takes lifecycle W
	// only to advance its epoch, then releases it before walking UE contexts.
	// This avoids the RWMutex writer-preference cycle between a concurrent LU
	// answer, TAU Complete, and VLR Reset.
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()

	s.s1ReplacementMu.Lock()
	ue.Lock()
	step := ue.AttachStep
	indexed, indexedOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if !indexedOK || indexed != ue || ue.S1ResetPending || ue.S1TerminalRemovalPending ||
		!ue.TAUCompletePending || (step != uecontext.AttachStepWaitingTAUComplete && step != uecontext.AttachStepWaitingICSRespTAU) {
		mmeUEID := ue.MMEUES1APID
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if vlrLifecycle != nil {
			vlrLifecycle.mu.RUnlock()
		}
		log.Debug("nas: duplicate or stale TAU Complete ignored", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("attach_step", step))
		return nil
	}
	var sgsCompletion *sgsTMSICompletionOwner
	if vlrLifecycle != nil {
		sgsCompletion = s.claimSGsTMSICompletionLocked(ue, vlrLifecycle)
	}
	oldGUTI := ue.PendingOldGUTI
	pendingGUTI := ue.PendingGUTI
	waitingICS := step == uecontext.AttachStepWaitingICSRespTAU
	ue.SetEMMState(emm.StateRegistered)
	if !waitingICS {
		ue.AttachStep = uecontext.AttachStepNone
	}
	ue.StopTimer(uecontext.TimerT3450)
	ue.TAUCompletePending = false
	ue.TAUCompleteRetry = 0
	ue.TAUCompleteStartedAt = time.Time{}
	ue.TAUCompleteGeneration++
	ue.TAUCompleteTimerGeneration++
	ue.PendingTAURequestHash = [sha256.Size]byte{}
	ue.PendingTAURequestSet = false
	ue.PendingOldGUTI = nil
	ue.PendingGUTI = nil
	ue.GUTIReallocPending = false
	ue.GUTIReallocRetry = 0
	ue.GUTIReallocStartedAt = time.Time{}
	ue.PendingTAUAcceptNAS = nil

	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI

	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if vlrLifecycle != nil && sgsCompletion == nil {
		vlrLifecycle.mu.RUnlock()
	}

	if pendingGUTI != nil {
		s.ueManager.UpdateGUTI(ue, pendingGUTI)
		s.ueManager.RemoveGUTIAlias(ue, oldGUTI)
		log.Info("nas: TAU GUTI reallocation committed",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("old_guti", serialiseGUTIForLog(oldGUTI)),
			zap.String("new_guti", serialiseGUTIForLog(pendingGUTI)),
			zap.Bool("database_updated", true))
	}

	metrics.NASProceduresTotal.WithLabelValues("TAU", "complete").Inc()
	s.finishSGsTMSICompletion(sgsCompletion)
	log.Info("nas: TAU Complete: UE re-registered",
		zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi), zap.Bool("ics_response_pending", waitingICS))
	if waitingICS {
		// The ICS result owns access-path publication and post-TAU follow-ons.
		// Completing them here would race that independently admitted outcome.
		return nil
	}

	s.refreshReachability(ue, "tau-complete")
	s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")

	s.sendPostTAUEMMInformation(ue, log)
	ue.Lock()
	releaseAfterComplete := ue.IdleTAUReleaseAfterComplete
	ue.IdleTAUReleaseAfterComplete = false
	ue.Unlock()
	if releaseAfterComplete {
		s.beginIdleTAUPostAcceptRelease(ue, log)
	}

	return nil
}

func (s *Server) beginIdleTAUPostAcceptRelease(ue *uecontext.Context, log *zap.Logger) {
	ue.Lock()
	remote, associationEpoch, enbID, pending := ue.ENBGlobalID, ue.S1AssociationEpoch, ue.ENBS1APID, ue.S1ReleasePending
	ue.Unlock()
	// eNB-UE-S1AP-ID zero is a valid, present identifier. The non-empty remote
	// is the binding-presence proof; treating numeric zero as absent strands an
	// inactive InitialUE TAU in ECM-CONNECTED state without its Release Command.
	if remote == "" || pending {
		return
	}
	log.Info("nas: idle TAU: releasing inactive InitialUE signalling connection", zap.Uint32("enb_ue_id", enbID))
	s.beginPreservedS1Release(ue, remote, associationEpoch, enbID, ies.CauseGroupNAS, ies.CauseNASNormalRelease)
}

type tauAcceptOptions struct {
	ReallocateGUTI     bool
	ReallocationReason string
	UpdateResult       uint8
	EPSBearerStatus    *emm.EPSBearerContextStatus
	LAI                *emm.LAI
	NewTMSI            *uint32
	AdditionalResult   *uint8
	EMMCause           *uint8
	RequestHash        [sha256.Size]byte
	HasRequestHash     bool
	ReplacementOwner   *s1ReplacementTransaction
}

// sendTAUAccept builds and sends a security-protected TAU Accept to the UE.
// Same-MME TAU does not reallocate GUTI by default; when no GUTI is included,
// TAU completes when the TAU Accept is sent and no TAU Complete is expected.
func (s *Server) sendTAUAccept(ue *uecontext.Context, log *zap.Logger) error {
	return s.sendTAUAcceptWithOptions(ue, log, tauAcceptOptions{
		ReallocateGUTI:     s.operCfg.TAU.ReallocateGUTI,
		ReallocationReason: "same_mme_policy",
		UpdateResult:       emm.EPSUpdateResultTAUpdated,
	})
}

func (s *Server) sendTAUAcceptWithGUTIReallocation(ue *uecontext.Context, log *zap.Logger, reason string) error {
	if reason == "" {
		reason = "explicit"
	}
	return s.sendTAUAcceptWithOptions(ue, log, tauAcceptOptions{
		ReallocateGUTI:     true,
		ReallocationReason: reason,
		UpdateResult:       emm.EPSUpdateResultTAUpdated,
	})
}

func (s *Server) sendTAUAcceptForRequest(ue *uecontext.Context, log *zap.Logger, req *emm.TAURequest, requestBody []byte) error {
	opts := s.tauAcceptOptionsForRequest(ue, log, req)
	setTAURequestOwner(&opts, requestBody)
	if err := s.sendTAUAcceptWithOptions(ue, log, opts); err != nil {
		return err
	}
	if req != nil {
		smsOnly := req.AdditionalUpdateType != nil && *req.AdditionalUpdateType&emm.AdditionalUpdateTypeSMSOnlyBit != 0
		s.maybeSendSGsLocationUpdateRequest(ue, req.EPSUpdateType == emm.EPSUpdateTypeCombined || req.EPSUpdateType == emm.EPSUpdateTypeCombinedIMSIAttach, smsOnly, sgsap.EPSLocationUpdateTypeNormal)
	}
	return nil
}

func setTAURequestOwner(opts *tauAcceptOptions, requestBody []byte) {
	if opts == nil || len(requestBody) == 0 {
		return
	}
	opts.RequestHash = sha256.Sum256(requestBody)
	opts.HasRequestHash = true
}

func (s *Server) tauAcceptOptionsForRequest(ue *uecontext.Context, log *zap.Logger, req *emm.TAURequest) tauAcceptOptions {
	updateResult := emm.EPSUpdateResultTAUpdated
	var nonEPSCause *uint8
	var lai *emm.LAI
	var newTMSI *uint32
	var additionalResult *uint8
	var requestStatus *emm.EPSBearerContextStatus
	reconcileRequestStatus := true
	if req != nil {
		updateResult, nonEPSCause, lai, additionalResult, newTMSI = s.tauAcceptResultForRequest(ue, req.EPSUpdateType)
		requestStatus = req.EPSBearerStatus
		// Reconcile the bearer-status view for active-flag TAU, where the UE is
		// explicitly requesting resume for its currently active bearers, and for
		// periodic TAU, where the bitmap represents the retained context.
		reconcileRequestStatus = req.ActiveFlag || req.EPSUpdateType == emm.EPSUpdateTypePeriodic
	}
	var reconciledDetails string
	if requestStatus != nil && reconcileRequestStatus {
		ue.Lock()
		reconciledDetails = tauReconcileBearerStatusLocked(ue, requestStatus)
		ue.Unlock()
	}
	ue.Lock()
	mmeStatus, activeDetails, skippedDetails := tauMMEBearerContextStatusSnapshotLocked(ue)
	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	ue.Unlock()

	if requestStatus != nil {
		log.Info("nas: TAU EPS bearer context status evaluated",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("ue_eps_bearer_status_hex", tauBearerStatusHex(requestStatus)),
			zap.String("ue_active_ebis", tauBearerStatusEBIString(requestStatus)),
			zap.String("mme_eps_bearer_status_hex", tauBearerStatusHex(mmeStatus)),
			zap.String("mme_active_ebis", tauBearerStatusEBIString(mmeStatus)),
			zap.String("mme_active_bearer_sources", activeDetails),
			zap.String("mme_skipped_bearers", skippedDetails),
			zap.String("tau_reconciled_bearers", reconciledDetails))
	}

	responseStatus := mmeStatus
	if requestStatus == nil {
		log.Info("nas: TAU Accept including MME EPS bearer context status",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("mme_eps_bearer_status_hex", tauBearerStatusHex(mmeStatus)),
			zap.String("mme_active_ebis", tauBearerStatusEBIString(mmeStatus)),
			zap.String("mme_active_bearer_sources", activeDetails),
			zap.String("mme_skipped_bearers", skippedDetails),
			zap.String("reason", "default_mme_status_sync"))
	} else if !tauBearerStatusesEqual(requestStatus, mmeStatus) {
		if reconcileRequestStatus {
			responseStatus = tauIntersectBearerStatuses(requestStatus, mmeStatus)
			log.Info("nas: TAU EPS bearer context status mismatch",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("ue_eps_bearer_status_hex", tauBearerStatusHex(requestStatus)),
				zap.String("mme_eps_bearer_status_hex", tauBearerStatusHex(mmeStatus)),
				zap.String("tau_accept_eps_bearer_status_hex", tauBearerStatusHex(responseStatus)),
				zap.String("ue_active_ebis", tauBearerStatusEBIString(requestStatus)),
				zap.String("mme_active_ebis", tauBearerStatusEBIString(mmeStatus)),
				zap.String("tau_accept_active_ebis", tauBearerStatusEBIString(responseStatus)),
				zap.String("mme_active_bearer_sources", activeDetails),
				zap.String("mme_skipped_bearers", skippedDetails),
				zap.Bool("tau_accept_eps_bearer_status_included", true),
				zap.String("tau_accept_status_source", "intersection"))
		} else {
			log.Info("nas: TAU EPS bearer context status mismatch",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("ue_eps_bearer_status_hex", tauBearerStatusHex(requestStatus)),
				zap.String("mme_eps_bearer_status_hex", tauBearerStatusHex(mmeStatus)),
				zap.String("tau_accept_eps_bearer_status_hex", tauBearerStatusHex(responseStatus)),
				zap.String("ue_active_ebis", tauBearerStatusEBIString(requestStatus)),
				zap.String("mme_active_ebis", tauBearerStatusEBIString(mmeStatus)),
				zap.String("tau_accept_active_ebis", tauBearerStatusEBIString(responseStatus)),
				zap.String("mme_active_bearer_sources", activeDetails),
				zap.String("mme_skipped_bearers", skippedDetails),
				zap.Bool("tau_accept_eps_bearer_status_included", true),
				zap.String("tau_accept_status_source", "mme-retained"))
		}
	} else {
		log.Info("nas: TAU EPS bearer context status aligned",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("ue_eps_bearer_status_hex", tauBearerStatusHex(requestStatus)),
			zap.String("mme_eps_bearer_status_hex", tauBearerStatusHex(mmeStatus)),
			zap.String("mme_active_ebis", tauBearerStatusEBIString(mmeStatus)),
			zap.Bool("tau_accept_eps_bearer_status_included", true))
	}

	return tauAcceptOptions{
		ReallocateGUTI:     s.operCfg.TAU.ReallocateGUTI,
		ReallocationReason: "same_mme_policy",
		UpdateResult:       updateResult,
		EPSBearerStatus:    responseStatus,
		LAI:                lai,
		NewTMSI:            newTMSI,
		AdditionalResult:   additionalResult,
		EMMCause:           nonEPSCause,
	}
}

// registeredTAIList returns the per-UE registration area carried in TAU
// Accept. nf.tai_list is the MME's admission set and can be much larger than
// the NAS TAI-list IE; copying it into the response would silently truncate
// the list and can omit the UE's current TAI. A one-TAI registration area is
// valid and matches the Attach Accept behaviour used by this MME.
func (s *Server) registeredTAIList(current *emm.TAI) []emm.TAI {
	if current != nil {
		return []emm.TAI{*current}
	}

	// Administrative/test contexts can lack a current TAI. Preserve a bounded
	// fallback using the first valid configured entry rather than the full
	// admission set.
	for _, item := range s.nfCfg.TAIList {
		plmn, err := encodeNASPLMN(item.MCC, item.MNC)
		if err == nil {
			return []emm.TAI{{PLMN: plmn, TAC: item.TAC}}
		}
	}
	return nil
}

func (s *Server) buildTAUAcceptNAS(ue *uecontext.Context, log *zap.Logger, opts tauAcceptOptions) ([]byte, []byte, nasEMMTimerSelection, error) {
	ue.Lock()
	intAlg := ue.IntAlg
	encAlg := ue.EncAlg
	knasInt := append([]byte(nil), ue.KNASint...)
	knasEnc := append([]byte(nil), ue.KNASenc...)
	tai := ue.TAI
	mmeUEID := ue.MMEUES1APID
	dlCount := uint32(ue.DLNASCount)
	ue.Unlock()

	taiList := s.registeredTAIList(tai)

	timerSelection, timerErr := s.nasEMMTimers(ue)
	if timerErr != nil {
		return nil, nil, nasEMMTimerSelection{}, fmt.Errorf("sendTAUAccept: timers: %w", timerErr)
	}
	tauAcceptPDU := emm.EncodeTAUAcceptWithParams(emm.TAUAcceptParams{
		UpdateResult:             opts.UpdateResult,
		T3412:                    timerSelection.T3412,
		T3402:                    timerSelection.T3402,
		T3423:                    timerSelection.T3423,
		TAIList:                  taiList,
		IncludeGUTI:              false,
		EPSBearerStatus:          opts.EPSBearerStatus,
		EPSNetworkFeatureSupport: s.epsNetworkFeatureSupport(ue),
		EmergencyNumberListIE:    s.nasCfg.EncodedEmergencyNumberList,
		LAI:                      opts.LAI,
		NewTMSI:                  opts.NewTMSI,
		AdditionalUpdateResult:   opts.AdditionalResult,
		EMMCause:                 opts.EMMCause,
	})

	toSend := tauAcceptPDU
	if len(knasInt) > 0 {
		var encErr error
		toSend, encErr = nas.EncodeIntegrityAndCiphered(
			tauAcceptPDU, intAlg, encAlg, knasInt, knasEnc, dlCount)
		if encErr != nil {
			return nil, nil, nasEMMTimerSelection{}, fmt.Errorf("sendTAUAccept: encode: %w", encErr)
		}
	}

	log.Info("nas: TAU Accept encoded",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint8("update_result", opts.UpdateResult),
		zap.Bool("guti_included", false),
		zap.String("reallocation_reason", opts.ReallocationReason),
		zap.Bool("ims_voice_over_ps_configured", s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS),
		zap.Bool("ims_voice_over_ps_advertised", s.epsNetworkFeatureSupport(ue) != nil),
		zap.Bool("eps_bearer_status_included", opts.EPSBearerStatus != nil),
		zap.String("eps_bearer_status_hex", tauBearerStatusHex(opts.EPSBearerStatus)),
		zap.String("eps_bearer_status_ebis", tauBearerStatusEBIString(opts.EPSBearerStatus)),
		zap.String("eps_network_feature_support_hex", fmt.Sprintf("%x", encodeFeatureSupportForLog(s.epsNetworkFeatureSupport(ue)))),
		zap.String("plain_tau_accept_hex", fmt.Sprintf("%x", tauAcceptPDU)),
		zap.String("protected_tau_accept_hex", fmt.Sprintf("%x", toSend)),
		zap.Uint32("dl_count", dlCount),
		zap.Bool("t3450_started", false))
	return toSend, tauAcceptPDU, timerSelection, nil
}

func tauIntersectBearerStatuses(a, b *emm.EPSBearerContextStatus) *emm.EPSBearerContextStatus {
	if a == nil && b == nil {
		return nil
	}
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return &emm.EPSBearerContextStatus{Bitmap: a.Bitmap & b.Bitmap}
}

func tauReconcileBearerStatusLocked(ue *uecontext.Context, requestStatus *emm.EPSBearerContextStatus) string {
	if ue == nil || requestStatus == nil {
		return "none"
	}

	changes := make([]string, 0, len(ue.PDNs)+len(ue.DedicatedBearers))

	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || pdn.DefaultEBI == 0 {
			continue
		}
		if requestStatus.HasEBI(pdn.DefaultEBI) {
			continue
		}
		if tauPDNIsInactiveForStatusSync(pdn) {
			continue
		}
		changes = append(changes, fmt.Sprintf("pdn(apn=%s,ebi=%d,state=%s->tau-suspended)", pdn.APN, pdn.DefaultEBI, pdn.State))
		pdn.NASAccepted = false
		pdn.ERABEstablished = false
		pdn.ModifyBearerSent = false
		pdn.ModifyBearerAccepted = false
		pdn.ModifyBearerFailed = false
		pdn.ModifyBearerDeferred = false
		pdn.ModifyBearerFallbackSent = false
		pdn.ModifyBearerGeneration++
		pdn.ENBU_TEID = 0
		pdn.ENBU_IP = nil
		pdn.State = "tau-suspended"
	}

	for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
		proc := ue.DedicatedBearers[ebi]
		if proc == nil || proc.AssignedEBI == 0 {
			continue
		}
		if requestStatus.HasEBI(proc.AssignedEBI) {
			continue
		}
		if tauDedicatedBearerInactive(proc) {
			continue
		}
		changes = append(changes, fmt.Sprintf("dedicated(ebi=%d,linked=%d,state=%s->tau-suspended)", proc.AssignedEBI, proc.LinkedEBI, proc.State))
		proc.NASAccepted = false
		proc.ERABEstablished = false
		proc.ERABFailed = false
		proc.ENBS1UTEID = 0
		proc.ENBS1UIP = nil
		proc.State = "tau-suspended"
	}

	if len(changes) == 0 {
		return "none"
	}
	return strings.Join(changes, "; ")
}

func (s *Server) sendTAUAcceptWithOptions(ue *uecontext.Context, log *zap.Logger, opts tauAcceptOptions) error {
	if ue == nil {
		return fmt.Errorf("sendTAUAccept: nil UE")
	}
	operationLifetime, live := s.ueManager.AcquireOperationLifetime(ue)
	if !live {
		return fmt.Errorf("sendTAUAccept: UE lifetime ended")
	}
	defer operationLifetime.Release()
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	if handled, err := s.resolvePendingTAURequestUnderDispatch(ue, opts, log); handled || err != nil {
		return err
	}

	ue.Lock()
	hasKeys := len(ue.KNASint) > 0
	tai := ue.TAI
	mmeUEID := ue.MMEUES1APID
	oldGUTI := cloneGUTI(ue.GUTI)
	existingPending := cloneGUTI(ue.PendingGUTI)
	ue.Unlock()

	// Allocate a new GUTI only when policy/procedure explicitly requests it.
	// A same-MME TAU does not require GUTI reallocation, and forcing it causes
	// unnecessary TAU Complete dependency on ordinary idle returns.
	var newGUTI *emm.GUTI
	if opts.ReallocateGUTI && s.gutiAlloc != nil && hasKeys {
		if existingPending != nil {
			newGUTI = existingPending
		} else {
			allocated, err := s.gutiAlloc.AllocateUnique(func(g *emm.GUTI) bool {
				_, ok := s.ueManager.GetByGUTI(uecontext.SerialiseGUTI(g))
				return ok
			})
			if err != nil {
				return fmt.Errorf("sendTAUAccept: allocate GUTI: %w", err)
			}
			newGUTI = allocated
		}
	}

	taiList := s.registeredTAIList(tai)

	timerSelection, timerErr := s.nasEMMTimers(ue)
	if timerErr != nil {
		return fmt.Errorf("sendTAUAccept: timers: %w", timerErr)
	}
	featureSupport := s.epsNetworkFeatureSupport(ue)
	tauAcceptPDU := emm.EncodeTAUAcceptWithParams(emm.TAUAcceptParams{
		UpdateResult:             opts.UpdateResult,
		T3412:                    timerSelection.T3412,
		T3402:                    timerSelection.T3402,
		T3423:                    timerSelection.T3423,
		TAIList:                  taiList,
		IncludeGUTI:              newGUTI != nil,
		GUTI:                     newGUTI,
		EPSBearerStatus:          opts.EPSBearerStatus,
		EPSNetworkFeatureSupport: featureSupport,
		EmergencyNumberListIE:    s.nasCfg.EncodedEmergencyNumberList,
		LAI:                      opts.LAI,
		NewTMSI:                  opts.NewTMSI,
		AdditionalUpdateResult:   opts.AdditionalResult,
		EMMCause:                 opts.EMMCause,
	})

	var oldAlias *emm.GUTI
	var pendingAlias *emm.GUTI
	var retry int
	completionRequired := newGUTI != nil || opts.NewTMSI != nil
	s.s1ReplacementMu.Lock()
	ue.Lock()
	current, stillRegistered := s.ueManager.GetByMMEID(mmeUEID)
	if !stillRegistered || current != ue || !operationLifetime.Valid() ||
		ue.S1ResetPending || ue.S1TerminalRemovalPending || !hasActiveS1BindingLocked(ue) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("sendTAUAccept: UE %d no longer registered", mmeUEID)
	}
	bindingGeneration := ue.S1BindingGeneration
	dlCount := uint32(ue.DLNASCount)
	toSend := tauAcceptPDU
	if len(ue.KNASint) > 0 {
		var encErr error
		toSend, encErr = nas.EncodeIntegrityAndCiphered(
			tauAcceptPDU, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
		if encErr != nil {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("sendTAUAccept: encode: %w", encErr)
		}
	}
	enbAddr, associationEpoch, msg, buildErr := s.buildDownlinkNASForUELocked(ue, toSend)
	if buildErr != nil {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("sendTAUAccept: build: %w", buildErr)
	}
	completionPending := ue.TAUCompletePending
	reallocPending := ue.GUTIReallocPending
	// Retire the protected NAS COUNT before exact SCTP submission. A failed
	// or timed-out write can be ambiguous and must never permit reuse.
	ue.DLNASCount.Increment()
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err := s.sendToAssociationConfirmedAndCommit(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		current, stillRegistered = s.ueManager.GetByMMEID(mmeUEID)
		if !stillRegistered || current != ue || !operationLifetime.Valid() ||
			ue.S1BindingGeneration != bindingGeneration || ue.ENBGlobalID != enbAddr ||
			ue.S1AssociationEpoch != associationEpoch || uint32(ue.DLNASCount) != dlCount+1 ||
			ue.S1ResetPending || ue.S1TerminalRemovalPending {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("sendTAUAccept: UE %d changed after confirmed write", mmeUEID)
		}
		if ue.TAUCompletePending != completionPending || ue.GUTIReallocPending != reallocPending {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("sendTAUAccept: TAU completion owner changed after confirmed write")
		}
		if completionRequired && len(tauAcceptPDU) == 0 {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("sendTAUAccept: missing plaintext TAU Accept for completion owner")
		}
		if err := commitDeliveredEMMAcceptLocked(ue, timerSelection, opts.NewTMSI); err != nil {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return err
		}
		if completionRequired {
			if !completionPending {
				ue.TAUCompleteGeneration++
				ue.TAUCompletePending = true
				ue.TAUCompleteTimerGeneration++
				ue.TAUCompleteRetry = 0
				ue.TAUCompleteStartedAt = time.Now()
				ue.PendingTAURequestHash = opts.RequestHash
				ue.PendingTAURequestSet = opts.HasRequestHash
			} else {
				ue.TAUCompleteRetry++
			}
			if newGUTI != nil && !reallocPending {
				ue.GUTIReallocGeneration++
				if newGUTI != nil {
					ue.PendingOldGUTI = cloneGUTI(oldGUTI)
					ue.PendingGUTI = cloneGUTI(newGUTI)
				}
				ue.GUTIReallocPending = true
				ue.GUTIReallocRetry = 0
				ue.GUTIReallocStartedAt = time.Now()
			} else if newGUTI != nil {
				ue.GUTIReallocRetry++
			}
			ue.AttachStep = uecontext.AttachStepWaitingTAUComplete
			// TS 24.301 requires TAU Complete when either GUTI or TMSI is
			// included. Store plaintext so every T3450 retransmission receives a
			// fresh NAS sequence number/count; the original protected key stream
			// must never be reused.
			ue.PendingTAUAcceptNAS = append(ue.PendingTAUAcceptNAS[:0], tauAcceptPDU...)
			generation := ue.TAUCompleteGeneration
			timerGeneration := ue.TAUCompleteTimerGeneration
			ue.StartTimer(uecontext.TimerT3450, s.t3450Duration(), func() {
				s.retransmitPendingTAUAcceptOwned(ue, generation, timerGeneration, log)
			})
			oldAlias = cloneGUTI(ue.PendingOldGUTI)
			pendingAlias = cloneGUTI(ue.PendingGUTI)
			retry = ue.TAUCompleteRetry
		} else {
			ue.SetEMMState(emm.StateRegistered)
			ue.AttachStep = uecontext.AttachStepNone
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	}); err != nil {
		return fmt.Errorf("sendTAUAccept: send: %w", err)
	}

	log.Info("nas: TAU Accept encoded",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint8("update_result", opts.UpdateResult),
		zap.Bool("guti_included", newGUTI != nil),
		zap.String("old_guti", serialiseGUTIForLog(oldGUTI)),
		zap.String("pending_new_guti", serialiseGUTIForLog(newGUTI)),
		zap.String("reallocation_reason", opts.ReallocationReason),
		zap.Bool("ims_voice_over_ps_configured", s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS),
		zap.Bool("ims_voice_over_ps_advertised", featureSupport != nil),
		zap.Bool("eps_bearer_status_included", opts.EPSBearerStatus != nil),
		zap.String("eps_bearer_status_hex", tauBearerStatusHex(opts.EPSBearerStatus)),
		zap.String("eps_bearer_status_ebis", tauBearerStatusEBIString(opts.EPSBearerStatus)),
		zap.String("eps_network_feature_support_hex", fmt.Sprintf("%x", encodeFeatureSupportForLog(featureSupport))),
		zap.String("plain_tau_accept_hex", fmt.Sprintf("%x", tauAcceptPDU)),
		zap.String("protected_tau_accept_hex", fmt.Sprintf("%x", toSend)),
		zap.Uint32("dl_count", dlCount),
		zap.Bool("t3450_started", completionRequired),
		zap.Bool("tmsi_included", opts.NewTMSI != nil))

	if newGUTI != nil {
		s.ueManager.AddGUTIAlias(ue, oldAlias)
		s.ueManager.AddGUTIAlias(ue, pendingAlias)
		log.Info("nas: TAU GUTI reallocation pending",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("old_guti", serialiseGUTIForLog(oldAlias)),
			zap.String("pending_new_guti", serialiseGUTIForLog(pendingAlias)),
			zap.String("primary_guti", serialiseGUTIForLog(oldAlias)),
			zap.Bool("old_alias_present", s.ueManager.GUTIAliasPresent(ue, oldAlias)),
			zap.Bool("new_alias_present", s.ueManager.GUTIAliasPresent(ue, pendingAlias)),
			zap.String("tau_state", "waiting_tau_complete"),
			zap.Int("t3450_retry_count", retry))
	}

	metrics.NASProceduresTotal.WithLabelValues("TAU", "accept").Inc()
	log.Info("nas: TAU Accept sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Bool("guti_realloc", newGUTI != nil),
		zap.Bool("tmsi_realloc", opts.NewTMSI != nil),
		zap.Bool("send_success", true),
		zap.Bool("t3450_started", completionRequired))
	return nil
}

func (s *Server) tauAcceptResultForRequest(ue *uecontext.Context, updateType uint8) (uint8, *uint8, *emm.LAI, *uint8, *uint32) {
	// TS 24.301 v16.9.0 §5.5.3.3.4.2 permits combined TAU success for EPS and
	// SMS only.  SGd is not SGs/VLR registration, so this is available only
	// after the actual SMS-in-MME registration outcome is authoritative.
	if updateType == emm.EPSUpdateTypeCombined || updateType == emm.EPSUpdateTypeCombinedIMSIAttach {
		ue.Lock()
		sgsAssociated := ue.SGsState == uecontext.SGsUEAssociated
		sgsLAI := ue.SGsLAI
		pendingTMSI := ue.SGsPendingNewTMSI
		smsRegistered := ue.SMSRegistrationState == uecontext.SMSRegistrationRegistered
		ue.Unlock()
		if s.sgsCfg.Enabled && sgsAssociated && sgsLAI != nil {
			// A genuine SGs Location Update already succeeded for this UE
			// (typically triggered by an earlier Attach or TAU - see
			// maybeSendSGsLocationUpdateRequest). Report the real LAI.
			return emm.EPSUpdateResultCombinedTALAUpdated, nil, sgsLAI, nil, pendingTMSI
		}
		if s.sgdCfg.Enabled && smsRegistered {
			if lai := s.sgdSMSOnlyLAI(); lai != nil {
				smsOnly := uint8(2) // TS 24.301 9.9.3.0A; encoded as F2.
				return emm.EPSUpdateResultCombinedTALAUpdated, nil, lai, &smsOnly, nil
			}
			// Cisco's captured successful SGd flow uses periodic TAU. If a UE
			// does send a combined TAU, keep the result consistent with its
			// successful combined Attach without synthesising LAI/F2/CS state.
			return emm.EPSUpdateResultCombinedTALAUpdated, nil, nil, nil, nil
		}
		// No operational SMS-in-MME outcome exists for this UE.  This remains
		// EPS-only rather than falsely reporting an SGs/VLR registration.
		cause := uint8(emm.CauseCSDomainNotAvailable)
		return emm.EPSUpdateResultTAUpdated, &cause, nil, nil, nil
	}
	return emm.EPSUpdateResultTAUpdated, nil, nil, nil, nil
}

func tauMMEBearerContextStatusLocked(ue *uecontext.Context) *emm.EPSBearerContextStatus {
	status, _, _ := tauMMEBearerContextStatusSnapshotLocked(ue)
	return status
}

func tauMMEBearerContextStatusSnapshotLocked(ue *uecontext.Context) (*emm.EPSBearerContextStatus, string, string) {
	if ue == nil {
		return nil, "", ""
	}
	var bitmap uint16
	active := make([]string, 0, 8)
	skipped := make([]string, 0, 8)
	if ue.DefaultEBI >= 5 && ue.DefaultEBI <= 15 && ue.SGWC_TEID != 0 && ue.SGWU_TEID != 0 {
		bitmap |= 1 << ue.DefaultEBI
		active = append(active, fmt.Sprintf("legacy-default(ebi=%d,sgwc=0x%08x,sgwu=0x%08x)", ue.DefaultEBI, ue.SGWC_TEID, ue.SGWU_TEID))
	} else if ue.DefaultEBI != 0 || ue.SGWC_TEID != 0 || ue.SGWU_TEID != 0 {
		skipped = append(skipped, fmt.Sprintf("legacy-default(ebi=%d,sgwc=0x%08x,sgwu=0x%08x)", ue.DefaultEBI, ue.SGWC_TEID, ue.SGWU_TEID))
	}
	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil {
			continue
		}
		if pdn.DefaultEBI < 5 || pdn.DefaultEBI > 15 || tauPDNIsInactiveForStatusSync(pdn) {
			skipped = append(skipped, fmt.Sprintf("pdn(apn=%s,ebi=%d,state=%s,disconnect=%t)", pdn.APN, pdn.DefaultEBI, pdn.State, pdn.DisconnectRequested))
			continue
		}
		if pdn.SGWC_TEID == 0 || pdn.SGWU_TEID == 0 {
			skipped = append(skipped, fmt.Sprintf("pdn(apn=%s,ebi=%d,state=%s,sgwc=0x%08x,sgwu=0x%08x)", pdn.APN, pdn.DefaultEBI, pdn.State, pdn.SGWC_TEID, pdn.SGWU_TEID))
			continue
		}
		bitmap |= 1 << pdn.DefaultEBI
		active = append(active, fmt.Sprintf("pdn(apn=%s,ebi=%d,state=%s,sgwc=0x%08x,sgwu=0x%08x,nas=%t,erab=%t,mbr=%t/%t)",
			pdn.APN, pdn.DefaultEBI, pdn.State, pdn.SGWC_TEID, pdn.SGWU_TEID, pdn.NASAccepted, pdn.ERABEstablished, pdn.ModifyBearerSent, pdn.ModifyBearerAccepted))
	}
	for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
		proc := ue.DedicatedBearers[ebi]
		if proc == nil || proc.AssignedEBI < 5 || proc.AssignedEBI > 15 {
			continue
		}
		if tauDedicatedBearerInactive(proc) {
			skipped = append(skipped, fmt.Sprintf("dedicated(ebi=%d,linked=%d,state=%s,nas_accepted=%t,nas_rejected=%t,erab_established=%t,erab_failed=%t)",
				proc.AssignedEBI, proc.LinkedEBI, proc.State, proc.NASAccepted, proc.NASRejected, proc.ERABEstablished, proc.ERABFailed))
			continue
		}
		bitmap |= 1 << proc.AssignedEBI
		active = append(active, fmt.Sprintf("dedicated(ebi=%d,linked=%d,state=%s,qci=%d,nas_accepted=%t,erab_established=%t,sgw_teid=0x%08x,enb_teid=0x%08x)",
			proc.AssignedEBI, proc.LinkedEBI, proc.State, proc.QCI, proc.NASAccepted, proc.ERABEstablished, proc.SGWS1UTEID, proc.ENBS1UTEID))
	}
	return &emm.EPSBearerContextStatus{Bitmap: bitmap}, tauBearerDetailString(active), tauBearerDetailString(skipped)
}

func tauDedicatedBearerInactive(proc *uecontext.DedicatedBearerContext) bool {
	if proc == nil || proc.AssignedEBI == 0 || proc.NASRejected {
		return true
	}
	switch proc.State {
	case "deleting", "erab-setup-failed", "release-failed", "release-missing", "waiting_erab_release", "tau-suspended":
		return true
	default:
		return false
	}
}

func tauPDNIsInactiveForStatusSync(pdn *uecontext.PDNContext) bool {
	if pdn == nil || pdn.DefaultEBI == 0 {
		return true
	}
	if pdn.DisconnectRequested || pdn.DisconnectNASAccepted {
		return true
	}
	switch pdn.State {
	case "", "inactive", "disconnecting", "disconnected", "erab-setup-failed", "tau-suspended":
		return true
	default:
		return !pdn.NASAccepted && !pdn.ERABEstablished && !pdn.ModifyBearerAccepted
	}
}

func tauBearerStatusesEqual(a, b *emm.EPSBearerContextStatus) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Bitmap == b.Bitmap
}

func tauBearerStatusHex(status *emm.EPSBearerContextStatus) string {
	if status == nil {
		return ""
	}
	return fmt.Sprintf("%04x", status.Bitmap)
}

func tauBearerStatusEBIString(status *emm.EPSBearerContextStatus) string {
	if status == nil {
		return ""
	}
	active := status.ActiveEBIs()
	if len(active) == 0 {
		return "none"
	}
	out := make([]string, 0, len(active))
	for _, ebi := range active {
		out = append(out, fmt.Sprintf("%d", ebi))
	}
	return strings.Join(out, ",")
}

func tauBearerDetailString(parts []string) string {
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

func (s *Server) retransmitPendingTAUAccept(ue *uecontext.Context, log *zap.Logger) {
	if ue == nil {
		return
	}
	ue.Lock()
	generation := ue.TAUCompleteGeneration
	timerGeneration := ue.TAUCompleteTimerGeneration
	pending := ue.TAUCompletePending && len(ue.PendingTAUAcceptNAS) != 0
	ue.Unlock()
	if !pending {
		return
	}
	s.retransmitPendingTAUAcceptOwned(ue, generation, timerGeneration, log)
}

// abortPendingTAUCompleteLocked invalidates one exact T3450/TAU Complete
// owner. A TMSI was carried on the wire but never acknowledged by TAU
// Complete, so it is returned to the pending-delivery slot and must not be
// reported complete to the VLR. The caller holds ue.mu.
func abortPendingTAUCompleteLocked(ue *uecontext.Context) (oldGUTI, pendingGUTI *emm.GUTI) {
	if ue == nil {
		return nil, nil
	}
	oldGUTI = cloneGUTI(ue.PendingOldGUTI)
	pendingGUTI = cloneGUTI(ue.PendingGUTI)
	if ue.SGsSentNewTMSI != nil {
		if ue.SGsPendingNewTMSI == nil {
			ue.SGsPendingNewTMSI = ue.SGsSentNewTMSI
		}
		ue.SGsSentNewTMSI = nil
	}
	ue.SGsTMSICompletionGeneration++
	ue.SGsTMSICompletionDispatch = false
	ue.TAUCompleteGeneration++
	ue.TAUCompleteTimerGeneration++
	ue.TAUCompletePending = false
	ue.TAUCompleteRetry = 0
	ue.TAUCompleteStartedAt = time.Time{}
	ue.PendingTAURequestHash = [sha256.Size]byte{}
	ue.PendingTAURequestSet = false
	ue.PendingTAUAcceptNAS = nil
	ue.GUTIReallocGeneration++
	ue.GUTIReallocPending = false
	ue.GUTIReallocRetry = 0
	ue.GUTIReallocStartedAt = time.Time{}
	ue.PendingOldGUTI = nil
	ue.PendingGUTI = nil
	ue.StopTimer(uecontext.TimerT3450)
	return oldGUTI, pendingGUTI
}

func (s *Server) abortPendingTAUCompleteOwned(ue *uecontext.Context, generation, timerGeneration uint64, reason string) bool {
	if ue == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	exact := ownerOK && owner == ue && ue.TAUCompletePending &&
		ue.TAUCompleteGeneration == generation && ue.TAUCompleteTimerGeneration == timerGeneration
	if !exact {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return false
	}
	oldGUTI, pendingGUTI := abortPendingTAUCompleteLocked(ue)
	ue.SetEMMState(emm.StateRegistered)
	ue.AttachStep = uecontext.AttachStepNone
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if pendingGUTI != nil {
		s.ueManager.RemoveGUTIAlias(ue, pendingGUTI)
	}
	if oldGUTI != nil {
		s.ueManager.AddGUTIAlias(ue, oldGUTI)
	}
	s.log.Warn("nas: TAU completion owner aborted",
		zap.Uint32("mme_ue_id", ue.MMEUES1APID), zap.String("reason", reason),
		zap.Uint64("completion_generation", generation), zap.Uint64("timer_generation", timerGeneration))
	return true
}

// retransmitPendingTAUAcceptOwned claims one immutable T3450 generation under
// the Manager/S1 operation lifetime. Reset, terminal removal, InitialUE
// transfer and binding replacement therefore either precede this callback or
// wait for its bounded exact-association dispatch; a stopped old callback can
// never re-arm itself against a later GUTI procedure.
func (s *Server) retransmitPendingTAUAcceptOwned(ue *uecontext.Context, generation, timerGeneration uint64, log *zap.Logger) {
	if ue == nil {
		return
	}
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	owner, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, "t3450-expiry", func(candidate *uecontext.Context) bool {
		return candidate == ue && candidate.TAUCompletePending && candidate.TAUCompleteGeneration == generation &&
			candidate.TAUCompleteTimerGeneration == timerGeneration && len(candidate.PendingTAUAcceptNAS) != 0
	})
	if !ok {
		return
	}
	defer release()

	owner.S1ProcedureDispatchMu.Lock()
	defer owner.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	owner.Lock()
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	if !indexedOK || indexed != owner || owner != ue || owner.S1BindingGeneration != bindingGeneration ||
		owner.S1ResetPending || owner.S1TerminalRemovalPending || !owner.TAUCompletePending ||
		owner.TAUCompleteGeneration != generation || owner.TAUCompleteTimerGeneration != timerGeneration ||
		len(owner.PendingTAUAcceptNAS) == 0 {
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	s.s1ReplacementMu.Unlock()
	imsi := owner.IMSI
	enbAddr := owner.ENBGlobalID
	bindingState := owner.S1BindingState
	if enbAddr == "" {
		oldGUTI, pendingGUTI := abortPendingTAUCompleteLocked(owner)
		owner.SetEMMState(emm.StateRegistered)
		owner.AttachStep = uecontext.AttachStepNone
		owner.Unlock()
		s.ueManager.RemoveGUTIAlias(owner, pendingGUTI)
		s.ueManager.AddGUTIAlias(owner, oldGUTI)
		log.Warn("nas: T3450 expired without valid S1 binding; TAU GUTI reallocation rolled back",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("old_guti", serialiseGUTIForLog(oldGUTI)),
			zap.String("pending_new_guti", serialiseGUTIForLog(pendingGUTI)),
			zap.Bool("valid_s1_binding", false),
			zap.Uint64("binding_generation", bindingGeneration),
			zap.String("binding_state", bindingState.String()),
			zap.Bool("retransmission_attempted", false),
			zap.String("rollback_reason", "no_s1_binding"),
			zap.Bool("s11_delete_required", false))
		return
	}
	retry := owner.TAUCompleteRetry + 1
	plainNAS := append([]byte(nil), owner.PendingTAUAcceptNAS...)
	oldGUTI := cloneGUTI(owner.PendingOldGUTI)
	pendingGUTI := cloneGUTI(owner.PendingGUTI)
	if retry >= 5 {
		oldGUTI, pendingGUTI = abortPendingTAUCompleteLocked(owner)
		owner.SetEMMState(emm.StateRegistered)
		owner.AttachStep = uecontext.AttachStepNone
		owner.Unlock()
		s.ueManager.RemoveGUTIAlias(owner, pendingGUTI)
		s.ueManager.AddGUTIAlias(owner, oldGUTI)
		log.Warn("nas: T3450 retry exhausted; TAU GUTI reallocation rolled back",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("old_guti", serialiseGUTIForLog(oldGUTI)),
			zap.String("pending_new_guti", serialiseGUTIForLog(pendingGUTI)),
			zap.Bool("s11_delete_required", false))
		return
	}
	dlCount := uint32(owner.DLNASCount)
	nasPDU := plainNAS
	var sendErr error
	if len(owner.KNASint) > 0 {
		nasPDU, sendErr = nas.EncodeIntegrityAndCiphered(
			plainNAS, owner.IntAlg, owner.EncAlg, owner.KNASint, owner.KNASenc, dlCount)
	}
	var associationEpoch uint64
	var msg []byte
	if sendErr == nil {
		enbAddr, associationEpoch, msg, sendErr = s.buildDownlinkNASForUELocked(owner, nasPDU)
	}
	if sendErr == nil {
		// A new protected retransmission consumes a fresh COUNT before exact
		// SCTP submission, including ambiguous failure outcomes.
		owner.DLNASCount.Increment()
	}
	owner.Unlock()
	if sendErr == nil {
		sendErr = s.sendToAssociationConfirmedAndCommit(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
			s.s1ReplacementMu.Lock()
			owner.Lock()
			indexed, indexedOK = s.ueManager.GetByMMEID(mmeUEID)
			if !indexedOK || indexed != owner || owner.S1BindingGeneration != bindingGeneration ||
				owner.ENBGlobalID != enbAddr || owner.S1AssociationEpoch != associationEpoch ||
				uint32(owner.DLNASCount) != dlCount+1 ||
				owner.S1ResetPending || owner.S1TerminalRemovalPending || !owner.TAUCompletePending ||
				owner.TAUCompleteGeneration != generation || owner.TAUCompleteTimerGeneration != timerGeneration ||
				len(owner.PendingTAUAcceptNAS) == 0 {
				owner.Unlock()
				s.s1ReplacementMu.Unlock()
				return fmt.Errorf("nas: T3450 owner changed after confirmed retransmission")
			}
			owner.TAUCompleteRetry = retry
			if owner.GUTIReallocPending {
				owner.GUTIReallocRetry = retry
			}
			owner.TAUCompleteTimerGeneration++
			nextTimerGeneration := owner.TAUCompleteTimerGeneration
			owner.StartTimer(uecontext.TimerT3450, s.t3450Duration(), func() {
				s.retransmitPendingTAUAcceptOwned(owner, generation, nextTimerGeneration, log)
			})
			owner.Unlock()
			s.s1ReplacementMu.Unlock()
			return nil
		})
	}
	if sendErr != nil {
		s.abortPendingTAUCompleteOwned(owner, generation, timerGeneration, "t3450-retransmission-send-failed")
		log.Warn("nas: T3450 expired: TAU Accept retransmission failed",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.Int("t3450_retry_count", retry),
			zap.Error(sendErr))
		return
	}
	log.Warn("nas: T3450 expired: TAU Accept retransmitted",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("old_guti", serialiseGUTIForLog(oldGUTI)),
		zap.String("pending_new_guti", serialiseGUTIForLog(pendingGUTI)),
		zap.Int("t3450_retry_count", retry))
}

func cloneGUTI(g *emm.GUTI) *emm.GUTI {
	if g == nil {
		return nil
	}
	c := *g
	return &c
}

func serialiseGUTIForLog(g *emm.GUTI) string {
	if g == nil {
		return ""
	}
	return uecontext.SerialiseGUTI(g)
}

// sendTAUReject sends a plain TAU Reject to the UE identified by mmeUEID.
func (s *Server) sendTAUReject(mmeUEID uint32, cause uint8) {
	rejectPDU := emm.EncodeTAUReject(cause)
	if err := s.SendDownlinkNAS(mmeUEID, rejectPDU); err != nil {
		s.log.Warn("nas: sendTAUReject: send failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
	}
	metrics.NASProceduresTotal.WithLabelValues("TAU", "reject").Inc()
}

// rejectTAUIfAccessRestricted checks Access-Restriction-Data (WB-E-UTRAN,
// NB-IoT, LTE-M, WB-E-UTRAN-Except-LTE-M) against ue's current TAI/LTE-M
// state and, if violated, sends a TAU Reject and removes the UE context.
// Returns true if the TAU was rejected — callers must return immediately.
//
// This mirrors the equivalent checks already applied on fresh Attach
// (HandleULAResultWithSubscriberProfile in nas.go) and inter-MME TAU
// (importContextAndContinueTAU / HandleULAResultWithSubscriberProfile's
// inter-MME-TAU branch): TS 23.401 §4.3.5.7 names Attach and TAU side by
// side (clauses 5.3.2.1 / 5.3.3.1-2) as Access Restriction enforcement
// points, so a same-MME TAU — e.g. onto a newly NB-IoT-designated TAC, or
// after an HSS-pushed restriction the subscriber's cached context hasn't
// been re-validated against yet — must not bypass a restriction that would
// block a fresh Attach.
func (s *Server) rejectTAUIfAccessRestricted(ue *uecontext.Context, log *zap.Logger) bool {
	return s.rejectTAUIfAccessRestrictedWithSender(ue, log, func(mmeUEID uint32, cause uint8) {
		s.sendTAUReject(mmeUEID, cause)
	})
}

// rejectTAUIfAccessRestrictedWithinOperation is used after an authenticated
// InitialUE owner has already acquired the Context lifetime and
// S1AssociationOperations admission. Taking the public SendDownlinkNAS path
// here would attempt a nested admission and incorrectly discard the reject.
func (s *Server) rejectTAUIfAccessRestrictedWithinOperation(ue *uecontext.Context, log *zap.Logger) bool {
	return s.rejectTAUIfAccessRestrictedWithSender(ue, log, func(mmeUEID uint32, cause uint8) {
		if err := s.sendDownlinkNASForAdmittedOperation(ue, emm.EncodeTAUReject(cause)); err != nil {
			s.log.Warn("nas: sendTAUReject: owned send failed",
				zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
		}
		metrics.NASProceduresTotal.WithLabelValues("TAU", "reject").Inc()
	})
}

func (s *Server) rejectTAUIfAccessRestrictedWithSender(ue *uecontext.Context, log *zap.Logger, send func(uint32, uint8)) bool {
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	restricted := ue.LTEAccessRestricted() || ue.NBIoTAccessRestricted() ||
		ue.LTEMAccessRestricted() || ue.WBEUTRANExceptLTEMAccessRestricted()
	ue.Unlock()
	if !restricted {
		return false
	}
	log.Warn("nas: idle TAU: access restricted by HSS, rejecting",
		zap.Uint32("mme_ue_id", mmeUEID))
	metrics.NASProceduresTotal.WithLabelValues("TAU", "access_restricted").Inc()
	send(mmeUEID, emm.CauseEPSServicesNotAllowed)
	s.removeUEContext(ue)
	return true
}
