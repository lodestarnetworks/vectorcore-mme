// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/diameter/s13"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	s11teid "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/nas/security"
	nastimer "github.com/vectorcore/mme/internal/nas/timer"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

// HandleS13Result resumes a per-UE attach after the asynchronous EIR check.
func (s *Server) HandleS13Result(mmeUEID uint32, result s13.Result) {
	s.HandleS13ResultGeneration(mmeUEID, 0, result)
}

// HandleS13ResultGeneration resumes only the exact ECR generation which is
// still pending on this Context. Generation zero is reserved for legacy unit
// fixtures which invoke the S1AP result callback directly.
func (s *Server) HandleS13ResultGeneration(mmeUEID uint32, requestGeneration uint64, result s13.Result) {
	ue, _, releaseOperation, ok := s.beginS6aResultOperation(mmeUEID, s6aProcedureECR, requestGeneration, "s13-result", func(candidate *uecontext.Context) bool {
		if candidate.AttachStep != uecontext.AttachStepWaitingS13ECA ||
			(requestGeneration != 0 && candidate.S13RequestGeneration != requestGeneration) {
			return false
		}
		candidate.AttachStep = uecontext.AttachStepProcessingS13ECA
		return true
	})
	if !ok {
		return
	}
	defer releaseOperation()
	ue.Lock()
	imsi, enbID := ue.IMSI, ue.ENBS1APID
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.Unlock()
	if !result.Allowed {
		cause := emm.CauseNetworkFailure
		reason := "s13-check-failed"
		if result.Verified && result.Status == s13.Blacklisted {
			// TS 24.301 §9.9.3.9 cause #5 is the explicit equipment rejection.
			cause = emm.CauseIMEINotAccepted
			reason = "s13-equipment-blacklisted"
			s.log.Warn("s13: equipment blacklisted", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbID), zap.Uint32("equipment_status", uint32(result.Status)), zap.String("masked_imei", s13.MaskIMEI(result.IMEI)))
			s.log.Debug("s13: blacklist identity", zap.Uint32("mme_ue_id", mmeUEID), zap.String("imei", result.IMEI), zap.String("imeisv", result.IMEISV))
		}
		s.log.Info("s1ap: Attach Reject sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbID), zap.Uint8("emm_cause", cause), zap.String("emm_cause_name", emm.CauseName(cause)), zap.String("reason", reason), zap.Uint8("security_header_type", emm.SecurityHeaderPlain))
		metrics.S13AttachRejectsTotal.WithLabelValues(reason).Inc()
		s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(cause), "S13 Attach Reject")
		s.removeUEContext(ue)
		return
	}
	_ = imsi
	if err := s.sendULRForUE(ue); err != nil {
		s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(emm.CauseNetworkFailure), "S13 ULR failure Attach Reject")
		s.removeUEContext(ue)
	}
}

// S6aClient is the interface the S1AP layer uses to initiate Diameter requests.
// Implemented by internal/diameter/s6a.Handlers.
type S6aClient interface {
	// SendAIR triggers an Authentication-Information-Request to the HSS.
	// The response arrives asynchronously via Server.HandleAIAResult.
	SendAIR(imsi string, plmn [3]byte, mmeUEID uint32) error

	// SendULR triggers an Update-Location-Request to the HSS.
	// The response arrives asynchronously via Server.HandleULAResult.
	SendULR(imsi string, plmn [3]byte, mmeUEID uint32) error

	// SendPUR triggers a Purge-UE-Request to the HSS on detach.
	SendPUR(imsi string) error

	// AbortSLgPositioning cancels any SLs positioning transaction active for
	// mmeUEID (TS 29.171 §7.3.3 Location-Abort-Request), so a detached UE's
	// in-flight PLR doesn't run out its full timeout with no one left to
	// deliver the answer to. Fire-and-forget: no error path, mirrors
	// ClearPendingLPP's shape.
	AbortSLgPositioning(mmeUEID uint32)
}

// HandleSMSRegistrationPending records that the normal ULR is also carrying
// an SMS-in-MME registration request. It never changes EPS attach outcome.
func (s *Server) HandleSMSRegistrationPending(mmeUEID uint32) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	ue.SMSRegistrationState = uecontext.SMSRegistrationPending
	ue.SMSRegistrationCause = ""
	ue.SMSRegistrationAt = time.Now().UTC()
	ue.Unlock()
	s.log.Info("sms: registration requested", zap.Uint32("mme_ue_id", mmeUEID))
	metrics.SMSRegistrationRequestsTotal.Inc()
}

// HandleSMSRegistrationPendingGeneration updates SMS registration state only
// while the exact ULR request owner is still published. It deliberately does
// not claim/finish that owner; the ULA, timeout, Reset, or removal does so.
func (s *Server) HandleSMSRegistrationPendingGeneration(mmeUEID uint32, requestGeneration uint64) {
	key := pendingS6aRequestKey{MMEID: mmeUEID, Procedure: s6aProcedureULR}
	s.s1ReplacementMu.Lock()
	owner := s.pendingS6aRequests[key]
	if owner == nil || owner.generation != requestGeneration {
		s.s1ReplacementMu.Unlock()
		return
	}
	ue := owner.ue
	ue.Lock()
	registryOwner, registryOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := registryOK && registryOwner == ue && owner.lifetime.Valid() &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
		ue.S6aULRGeneration == requestGeneration && s6aRequestPhaseMatchesLocked(ue, s6aProcedureULR)
	if valid {
		ue.SMSRegistrationState = uecontext.SMSRegistrationPending
		ue.SMSRegistrationCause = ""
		ue.SMSRegistrationAt = time.Now().UTC()
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if valid {
		s.log.Info("sms: registration requested", zap.Uint32("mme_ue_id", mmeUEID))
		metrics.SMSRegistrationRequestsTotal.Inc()
	}
}

// HandleSMSRegistrationResult records the SMS-specific ULA outcome without
// turning a valid EPS ULA into an attach failure.
func (s *Server) HandleSMSRegistrationResult(mmeUEID uint32, registered bool, cause string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	if registered {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
		ue.SMSRegistrationCause = ""
	} else {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRejected
		ue.SMSRegistrationCause = cause
	}
	ue.SMSRegistrationAt = time.Now().UTC()
	ue.Unlock()
	if registered {
		metrics.SMSRegistrationSuccessTotal.Inc()
		s.log.Info("sms: registration accepted", zap.Uint32("mme_ue_id", mmeUEID))
		return
	}
	metrics.SMSRegistrationFailuresTotal.WithLabelValues("hss").Inc()
	s.log.Warn("sms: registration rejected", zap.Uint32("mme_ue_id", mmeUEID), zap.String("cause", cause))
}

// HandleAIAResult is called by the S6a layer when an AIA (auth vectors) arrives.
// It stores the challenge and sends a NAS Authentication Request to the UE.
func (s *Server) HandleAIAResult(mmeUEID uint32, rand, xres, autn, kasme []byte, aiaErr error) {
	s.HandleAIAResultGeneration(mmeUEID, 0, rand, xres, autn, kasme, aiaErr)
}

func (s *Server) HandleAIAResultGeneration(mmeUEID uint32, requestGeneration uint64, rand, xres, autn, kasme []byte, aiaErr error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))

	ue, _, releaseOperation, ok := s.beginS6aResultOperation(mmeUEID, s6aProcedureAIR, requestGeneration, "aia-result", func(candidate *uecontext.Context) bool {
		if candidate.AttachStep != uecontext.AttachStepWaitingAIA ||
			(requestGeneration != 0 && candidate.S6aAIRGeneration != requestGeneration) {
			return false
		}
		candidate.AttachStep = uecontext.AttachStepProcessingAIA
		return true
	})
	if !ok {
		log.Warn("s1ap: HandleAIAResult: stale or terminal UE transaction")
		return
	}
	defer releaseOperation()

	ue.Lock()
	if aiaErr != nil {
		log.Warn("s1ap: AIA error, rejecting attach", zap.Error(aiaErr))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		ue.Unlock()
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "AIA failure Attach Reject")
		s.removeUEContext(ue)
		return
	}

	if len(ue.KeNB) > 0 {
		s.invalidateASSecuritySnapshotLoggedLocked(ue, "security-context-replaced")
	}
	ue.StoreAuthChallenge(rand, xres, autn, kasme)
	ue.AttachStep = uecontext.AttachStepWaitingAuthResp
	nasKSI := ue.NASKSI
	ue.Unlock()
	if nasKSI > 6 {
		nasKSI = 0
	}

	authReq, err := emm.EncodeAuthenticationRequest(nasKSI, rand, autn)
	if err != nil {
		log.Error("s1ap: failed to encode Auth Request", zap.Error(err))
		return
	}
	if err := s.sendDownlinkNASForAdmittedOperation(ue, authReq); err != nil {
		log.Warn("s1ap: Authentication Request exact send failed", zap.Error(err))
		return
	}
	metrics.NASProceduresTotal.WithLabelValues("Authentication", "sent").Inc()
	log.Info("s1ap: Authentication Request sent")
}

// HandleULAResult is called by the S6a layer when a ULA (subscription data) arrives.
// Runtime MME sends a Create Session Request over S11. A no-op S11 path remains
// only for unit tests that exercise NAS/S1AP without a GTPv2-C client.
func (s *Server) HandleULAResult(mmeUEID uint32, msisdn, apn string, ulaErr error) {
	var apnCfg *gateway.APNConfiguration
	if apn != "" {
		apnCfg = &gateway.APNConfiguration{ServiceSelection: apn}
	}
	s.HandleULAResultWithAPNConfig(mmeUEID, msisdn, apnCfg, ulaErr)
}

func (s *Server) HandleULAResultWithAPNConfig(mmeUEID uint32, msisdn string, apnConfig *gateway.APNConfiguration, ulaErr error) {
	var profile *gateway.SubscriberProfile
	if apnConfig != nil && apnConfig.ServiceSelection != "" {
		profile = &gateway.SubscriberProfile{
			DefaultContextID: apnConfig.ContextIdentifier,
			APNs: map[string]gateway.APNConfiguration{
				apnConfig.ServiceSelection: *apnConfig,
			},
		}
	}
	s.HandleULAResultWithSubscriberProfile(mmeUEID, msisdn, profile, ulaErr)
}

func (s *Server) HandleULAResultWithSubscriberProfile(mmeUEID uint32, msisdn string, profile *gateway.SubscriberProfile, ulaErr error) {
	s.HandleULAResultWithSubscriberProfileGeneration(mmeUEID, 0, msisdn, profile, ulaErr)
}

func (s *Server) HandleULAResultWithSubscriberProfileGeneration(mmeUEID uint32, requestGeneration uint64, msisdn string, profile *gateway.SubscriberProfile, ulaErr error) {
	s.HandleULAResultWithSubscriberProfileGenerationAndSMS(mmeUEID, requestGeneration, msisdn, profile, nil, ulaErr)
}

// HandleULAResultWithSubscriberProfileGenerationAndSMS commits the optional
// SMS-in-MME registration outcome only after the exact ULR generation and
// AttachStep have atomically claimed the authoritative UE operation. A stale
// ULA therefore cannot alter SMS state, timestamp, or metrics before the main
// ULA callback rejects it.
func (s *Server) HandleULAResultWithSubscriberProfileGenerationAndSMS(mmeUEID uint32, requestGeneration uint64, msisdn string, profile *gateway.SubscriberProfile, smsRegistered *bool, ulaErr error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))
	apnConfig := profile.DefaultAPNConfiguration()
	apn := ""
	if apnConfig != nil {
		apn = apnConfig.ServiceSelection
	}
	subscribedAPNs := subscriberAPNNames(profile)

	interMMETAU := false
	ue, _, releaseOperation, ok := s.beginS6aResultOperation(mmeUEID, s6aProcedureULR, requestGeneration, "ula-result", func(candidate *uecontext.Context) bool {
		if requestGeneration != 0 && candidate.S6aULRGeneration != requestGeneration {
			return false
		}
		switch candidate.AttachStep {
		case uecontext.AttachStepWaitingULA:
			candidate.AttachStep = uecontext.AttachStepProcessingULA
			return true
		case uecontext.AttachStepWaitingULAInterMMETAU:
			interMMETAU = true
			candidate.AttachStep = uecontext.AttachStepProcessingULAInterMMETAU
			return true
		default:
			return false
		}
	})
	if !ok {
		log.Warn("s1ap: HandleULAResult: stale or terminal UE transaction")
		return
	}
	defer releaseOperation()
	if smsRegistered != nil && ulaErr == nil {
		s.commitSMSRegistrationResult(ue, *smsRegistered)
	}

	ue.Lock()
	// Inter-MME TAU path: context already imported, just waiting for subscription data.
	if interMMETAU {
		if ulaErr == nil {
			if missing := validateDefaultSubscriberPolicy(profile); len(missing) != 0 {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: incomplete subscriber policy during inter-MME TAU, rejecting",
					zap.Strings("missing_fields", missing))
				metrics.InterMMETAUTotal.WithLabelValues("subscriber_policy_missing").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.removeUEContext(ue)
				return
			}
			if profile.AccessRestrictionData.WBEUTRANNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: WB-E-UTRAN access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("wb_eutran_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.removeUEContext(ue)
				return
			}
			// NB-IoT / LTE-M restrictions (TS 29.272 §7.3.31 bits 6/11/12) must be
			// enforced on TAU exactly like WB-E-UTRAN above: TS 23.401 §4.3.5.7
			// names Attach and TAU side by side (clauses 5.3.2.1 / 5.3.3.1-2) as
			// the points where Access Restriction is signalled/enforced, and
			// explicitly calls out TAU as where a restriction can be freshly
			// obtained from the HSS (e.g. after inter-RAT handover) — so a
			// restriction that blocks a fresh Attach must not be bypassable via
			// inter-MME TAU. ue.IsNBIoT/LTEMIndicated/UECapabilityReported reflect
			// this UE's imported context, independent of profile (the HSS
			// subscription data being validated here).
			if ue.IsNBIoT && profile.AccessRestrictionData.NBIoTNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: NB-IoT access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("nbiot_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.removeUEContext(ue)
				return
			}
			if ue.LTEMIndicated && profile.AccessRestrictionData.LTEMNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: LTE-M access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("ltem_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.removeUEContext(ue)
				return
			}
			if ue.UECapabilityReported && !ue.LTEMIndicated && profile.AccessRestrictionData.WBEUTRANExceptLTEMNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: WB-E-UTRAN-except-LTE-M access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("wb_eutran_except_ltem_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.removeUEContext(ue)
				return
			}
			ue.MSISDN = msisdn
			ue.APN = apn
			ue.UEAMBRDown = profile.UEAMBRDown
			ue.UEAMBRUp = profile.UEAMBRUp
			ue.SubscriberAPNs = subscribedAPNs
			ue.SubscriberAPNConfigs = cloneSubscriberAPNConfigs(profile)
			ue.AccessRestrictionData = profile.AccessRestrictionData
			ue.NetworkAccessMode = profile.NetworkAccessMode
			ue.SubscribedPeriodicRAUTAUTimer = profile.SubscribedPeriodicRAUTAUTimer
			ue.RATFrequencySelectionPriorityID = profile.RATFrequencySelectionPriorityID
			ue.SubscriberAPNOIReplacement = profile.APNOIReplacement
			ue.MPSPriority = profile.MPSPriority
			ue.RegionalSubscriptionZoneCodes = profile.RegionalSubscriptionZoneCodes
		}
		s10Addr := ue.S10OldMMEAddr
		s10TEID := ue.S10OldMMETEID
		ue.Unlock()

		if ulaErr != nil {
			log.Warn("s1ap: ULA error during inter-MME TAU, rejecting", zap.Error(ulaErr))
			metrics.InterMMETAUTotal.WithLabelValues("ulr_error").Inc()
			s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
			_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
			s.removeUEContext(ue)
			return
		}
		s.finishInterMMETAU(ue, log, s10Addr, s10TEID)
		return
	}

	if ulaErr != nil {
		log.Warn("s1ap: ULA error, rejecting attach", zap.Error(ulaErr))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		ue.Unlock()
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "ULA failure Attach Reject")
		s.removeUEContext(ue)
		return
	}

	ue.MSISDN = msisdn
	ue.APN = apn
	ue.UEAMBRDown = profile.UEAMBRDown
	ue.UEAMBRUp = profile.UEAMBRUp
	ue.SubscriberAPNs = subscribedAPNs
	ue.SubscriberAPNConfigs = cloneSubscriberAPNConfigs(profile)
	ue.AccessRestrictionData = profile.AccessRestrictionData
	ue.NetworkAccessMode = profile.NetworkAccessMode
	ue.SubscribedPeriodicRAUTAUTimer = profile.SubscribedPeriodicRAUTAUTimer
	ue.SubscriberStatus = profile.SubscriberStatus
	ue.OperatorDeterminedBarring = profile.OperatorDeterminedBarring
	ue.RATFrequencySelectionPriorityID = profile.RATFrequencySelectionPriorityID
	ue.SubscriberAPNOIReplacement = profile.APNOIReplacement
	ue.MPSPriority = profile.MPSPriority
	ue.RegionalSubscriptionZoneCodes = profile.RegionalSubscriptionZoneCodes

	imsi := ue.IMSI
	if ue.Barred() {
		pti := ue.PDNRequestPTI
		ue.Unlock()
		log.Warn("s1ap: subscriber operator-determined-barred, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "operator_determined_barring").Inc()
		esmReject := esm.EncodePDNConnectivityReject(pti, esm.ESMCauseOperatorDetermined)
		rejectPDU := emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esmReject)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "operator-barring Attach Reject")
		s.removeUEContext(ue)
		return
	}
	if ue.LTEAccessRestricted() {
		ue.Unlock()
		log.Warn("s1ap: WB-E-UTRAN access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "wb_eutran_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "LTE restriction Attach Reject")
		s.removeUEContext(ue)
		return
	}
	if ue.NBIoTAccessRestricted() {
		ue.Unlock()
		log.Warn("s1ap: NB-IoT access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "nbiot_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "NB-IoT restriction Attach Reject")
		s.removeUEContext(ue)
		return
	}
	// LTE-M (bit 11) / WB-E-UTRAN-Except-LTE-M (bit 12): usually not yet
	// known at this point (LTE-M status arrives later via UE Capability Info
	// Indication — see enforceLTEMAccessRestriction), so these only fire here
	// when the UE context already carries evidence from earlier in its
	// lifetime (e.g. TAU / re-attach without a fresh context).
	if ue.LTEMAccessRestricted() {
		ue.Unlock()
		log.Warn("s1ap: LTE-M access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "ltem_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "LTE-M restriction Attach Reject")
		s.removeUEContext(ue)
		return
	}
	if ue.WBEUTRANExceptLTEMAccessRestricted() {
		ue.Unlock()
		log.Warn("s1ap: WB-E-UTRAN-except-LTE-M access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "wb_eutran_except_ltem_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "WB-E-UTRAN restriction Attach Reject")
		s.removeUEContext(ue)
		return
	}
	if missing := validateDefaultSubscriberPolicy(profile); len(missing) != 0 {
		ue.Unlock()
		log.Warn("s1ap: incomplete subscriber policy, rejecting attach",
			zap.String("imsi", imsi),
			zap.String("default_apn", apn),
			zap.Strings("missing_fields", missing))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "subscriber-policy Attach Reject")
		s.removeUEContext(ue)
		return
	}

	if s.deferInitialAttachESMInformationLocked(ue, log) {
		return
	}
	if req := esm.DecodePDNConnectivityRequest(ue.PDNRequest); req != nil && req.RequestType == esm.RequestTypeInitial && ordinaryAPNRequest(req.APN) && isAuthorizedHomeUE(ue) {
		name, _, allowed := canonicalizeRequestedAPN(req.APN, ue)
		selected, subscribed := profile.APNs[name]
		cause := uint8(0)
		if !allowed || !subscribed {
			cause = esm.ESMCauseMissingOrUnknownAPN
		} else if len(validateSubscriberAPNPolicyConfig(&selected)) != 0 {
			cause = esm.ESMCauseServiceOptionNotSupported
		}
		if cause != 0 {
			ue.Unlock()
			reject := esm.EncodePDNConnectivityReject(req.ProcedureTransactionID, cause)
			s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, reject), "initial home APN Attach Reject")
			s.removeUEContext(ue)
			return
		}
		ue.APN, apnConfig = name, &selected
	}
	s.continueInitialAttachLocked(ue, apnConfig, log)
}

// continueInitialAttachLocked resumes the validated initial Attach path. The
// caller owns an admitted UE operation and holds UE; every exit releases UE.
func (s *Server) continueInitialAttachLocked(ue *uecontext.Context, apnConfig *gateway.APNConfiguration, log *zap.Logger) {
	imsi, mmeID, msisdn, apn := ue.IMSI, ue.MMEUES1APID, ue.MSISDN, ue.APN
	subscribedAPNs := append([]string(nil), ue.SubscriberAPNs...)
	// Unit-test no-op path: build Attach Accept with PDN Connectivity Reject
	// directly when tests construct the server without a GTPv2-C client.
	_, isNoop := s.s11.(NoopS11Client)
	if isNoop {
		// No S-GW: build Attach Accept with PDN Connectivity Reject (Phase 1 backward compat).
		if s.gutiAlloc != nil && ue.GUTI == nil {
			newGUTI, err := s.allocateAttachGUTI(log)
			if err != nil {
				ue.Unlock()
				rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
				s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "GUTI allocation Attach Reject")
				s.removeUEContext(ue)
				return
			}
			ue.GUTI = newGUTI
			ue.Unlock()
			s.ueManager.UpdateGUTI(ue, newGUTI)
			logAssignedGUTI(log, "s1ap: assigned GUTI", mmeID, imsi, newGUTI)
			ue.Lock()
		}
		pti := ue.PDNRequestPTI
		tai := ue.TAI
		guti := ue.GUTI
		attachType := ue.AttachType
		requestedSMSOnly := ue.RequestedSMSOnly
		smsRegistrationState := ue.SMSRegistrationState
		intAlg := ue.IntAlg
		encAlg := ue.EncAlg
		knasInt := make([]byte, len(ue.KNASint))
		copy(knasInt, ue.KNASint)
		knasEnc := make([]byte, len(ue.KNASenc))
		copy(knasEnc, ue.KNASenc)
		dlCount := uint32(ue.DLNASCount)
		ue.AttachStep = uecontext.AttachStepWaitingICSResp
		ue.Unlock()

		t3396, timerErr := s.esmBackoffTimer()
		if timerErr != nil {
			log.Error("s1ap: failed to derive PDN Connectivity Reject T3396", zap.Error(timerErr))
			s.sendDeleteSession(ue)
			return
		}
		esmReject := esm.EncodePDNConnectivityRejectWithBackoff(pti, esm.ESMCauseServiceOptionNotSupported, t3396)
		var taiList []emm.TAI
		if tai != nil {
			taiList = []emm.TAI{*tai}
		}
		registration := s.attachAcceptRegistration(ue, attachType, smsRegistrationState)
		featureSupport := s.epsNetworkFeatureSupport(ue)
		timerSelection, timerErr := s.nasEMMTimers(ue)
		if timerErr != nil {
			log.Error("s1ap: failed to derive Attach Accept timers", zap.Error(timerErr))
			s.sendDeleteSession(ue)
			return
		}
		attachAccept := emm.EncodeAttachAcceptWithParams(emm.AttachAcceptParams{
			AttachResult:             registration.AttachResult,
			T3412:                    timerSelection.T3412,
			T3402:                    timerSelection.T3402,
			T3423:                    timerSelection.T3423,
			TAIList:                  taiList,
			GUTI:                     guti,
			ESMContainer:             esmReject,
			EPSNetworkFeatureSupport: featureSupport,
			EmergencyNumberListIE:    s.nasCfg.EncodedEmergencyNumberList,
			AdditionalUpdateResult:   registration.AdditionalResult,
			LAI:                      registration.LAI,
			NewTMSI:                  registration.NewTMSI,
			EMMCause:                 registration.EMMCause,
		})

		// TS 24.301 §4.4.5 and TS 33.401 §8.2 regard EEA0 as ciphering.
		// The null cipher leaves the payload unchanged, but the NAS security header
		// must still indicate integrity protected and ciphered (type 2).
		protected, err := nas.EncodeIntegrityAndCiphered(attachAccept, intAlg, encAlg, knasInt, knasEnc, dlCount)
		if err != nil {
			log.Error("s1ap: failed to encode Attach Accept (noop)", zap.Error(err))
			return
		}
		if err := s.sendPreparedProtectedNASOwnedAndCommit(ue, protected, dlCount, "Attach Accept (no bearer)", func(owner *uecontext.Context) error {
			return commitDeliveredEMMAcceptLocked(owner, timerSelection, registration.NewTMSI)
		}); err != nil {
			log.Error("s1ap: failed to send Attach Accept (noop)", zap.Error(err))
			s.removeUEContext(ue)
			return
		}
		metrics.NASProceduresTotal.WithLabelValues("Attach", "accept_noop").Inc()
		log.Info("s1ap: Attach Accept sent without ICS (noop S11, no bearer)")
		s.maybeSendSGsLocationUpdateRequest(ue, attachType == emm.AttachTypeCombinedEPSAndIMSI, requestedSMSOnly, sgsap.EPSLocationUpdateTypeIMSIAttach)
		return
	}

	requestedType := initialRequestedPDNTypeLocked(ue, apnConfig.PDNType)
	selectedType, _, rejectCause := selectServicePDNType(apn, apnConfig.QCI, apnConfig.PDNTypePolicy, apnConfig.PDNType, requestedType)
	if rejectCause != 0 || (requestedType == 0 && len(ue.PDNRequest) != 0) {
		if rejectCause == 0 {
			rejectCause = esm.ESMCauseUnknownPDNType
		}
		pti := ue.PDNRequestPTI
		ue.Unlock()
		esmReject := esm.EncodePDNConnectivityReject(pti, rejectCause)
		s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esmReject), "PDN family Attach Reject")
		s.removeUEContext(ue)
		return
	}

	// S11 enabled: send Create Session Request, wait for CSRsp in HandleCSRResult.
	localTEID := s11teid.AllocateTEID()
	ue.LocalS11TEID = localTEID
	ue.DefaultEBI = 5
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	preselectedSGWAddr := ue.SGWAddress
	ecgieci := ue.ECGIECI
	pco := append([]byte(nil), ue.PCO...)
	roamingState := ue.Roaming
	handoverRequest := false
	if request := esm.DecodePDNConnectivityRequest(ue.PDNRequest); request != nil {
		handoverRequest = request.RequestType == esm.RequestTypeHandover
	}
	gatewayRemote, gatewayEpoch := ue.ENBGlobalID, ue.S1AssociationEpoch
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	ue.Unlock()

	plmn := s.buildPLMN()
	if roamingState.IsRoaming {
		encoded, err := security.EncodePLMN(roamingState.ServingPLMN.MCC, roamingState.ServingPLMN.MNC)
		if err != nil {
			s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(emm.CauseNetworkFailure), "roaming PLMN Attach Reject")
			s.removeUEContext(ue)
			return
		}
		copy(plmn[:], encoded)
	}
	localIP := net.IP(s.s11LocalIP)
	sgwAddr := preselectedSGWAddr
	pgwIP := net.IP(s.pgwIP)
	gatewayENBID := s.gatewayGlobalENBID(gatewayRemote, gatewayEpoch)
	if s.gatewaySel != nil {
		selCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sgwRequest := gateway.SGWRequest{ServingTAC: ulitac, ServingPLMN: roamingState.ServingPLMN, GlobalENBID: gatewayENBID}
		if !roamingState.IsRoaming && !handoverRequest {
			sgwRequest.InitialAttachIMSI = imsi
			sgwRequest.InitialAPN = apn
		}
		sgwSel, err := s.gatewaySel.SelectSGWForSite(selCtx, sgwRequest)
		if err != nil {
			log.Error("s1ap: SGW selection failed", zap.Error(err))
			rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
			s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "SGW selection Attach Reject")
			s.removeUEContext(ue)
			return
		}
		iface := gateway.LogicalInterfaceS5
		if roamingState.IsRoaming {
			if !roamingState.RoamingAllowed || roamingState.HPLMN.MCC == "" || roamingState.ServingPLMN.MCC == "" {
				log.Warn("s1ap: invalid roaming state prevents S5 fallback")
				s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(emm.CauseNetworkFailure), "roaming state Attach Reject")
				s.removeUEContext(ue)
				return
			}
			iface = gateway.LogicalInterfaceS8
		}
		pgwSel, err := s.gatewaySel.SelectPGWFor(selCtx, gateway.PGWRequest{APN: apn, HPLMN: roamingState.HPLMN, ServingPLMN: roamingState.ServingPLMN, ServingTAC: ulitac, GlobalENBID: gatewayENBID, SGWAddress: sgwSel.UDPAddr(), Interface: iface, APNConfig: apnConfig, APNOIReplacement: apnConfig.APNOIReplacement, Handover: handoverRequest})
		if err != nil {
			log.Error("s1ap: PGW selection failed", zap.Error(err))
			rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
			s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "PGW selection Attach Reject")
			s.removeUEContext(ue)
			return
		}
		sgwAddr = sgwSel.UDPAddr()
		pgwIP = pgwSel.Address
		ue.Lock()
		ue.SGWAddress = sgwAddr
		if roamingState.IsRoaming {
			ue.Roaming.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS8
			if pgwSel.Source == gateway.SourceLocalBreakout {
				iface = gateway.LogicalInterfaceS5
				ue.Roaming.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
			}
		}
		if ue.PendingPDN != nil {
			ue.PendingPDN.SelectedPGW = append(net.IP(nil), pgwSel.Address...)
			ue.PendingPDN.PGWSelectionSource = pgwSel.Source
			if iface == gateway.LogicalInterfaceS8 {
				ue.PendingPDN.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS8
				ue.PendingPDN.PGWHPLMN = roamingState.HPLMN
				ue.PendingPDN.APNOIReplacement = apnConfig.APNOIReplacement
			} else {
				ue.PendingPDN.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
			}
		}
		ue.Unlock()
	}
	// GTPv2-C ULI TAI/ECGI PLMN uses the TS 29.274 digit layout
	// MCC2|MCC1, MNC3|MCC3, MNC2|MNC1. S1AP stores PLMN bytes in a
	// different layout, so use the serving PLMN built from MME config here.
	uliPLMN := plmn
	cfg := uecontext.SubscriberAPNConfig{
		PDNType:                 apnConfig.PDNType,
		PDNTypePolicy:           apnConfig.PDNTypePolicy,
		QCI:                     apnConfig.QCI,
		ARPPriority:             apnConfig.ARPPriority,
		PreemptionCapability:    apnConfig.PreemptionCapability,
		PreemptionVulnerability: apnConfig.PreemptionVulnerability,
		APNAMBRUp:               apnConfig.APNAMBRUp,
		APNAMBRDown:             apnConfig.APNAMBRDown,
	}

	csr := &gtpv2.CreateSessionRequest{
		SGWAddress:              sgwAddr,
		IMSI:                    imsi,
		MSISDN:                  msisdn,
		APN:                     apn,
		RATType:                 gtpv2.RATTypeEUTRAN,
		ServingNetwork:          plmn,
		LocalS11TEID:            localTEID,
		LocalS11IP:              localIP,
		PGWIP:                   pgwIP,
		ULIPLMN:                 uliPLMN,
		ULITAC:                  ulitac,
		ULIECI:                  ecgieci,
		PCO:                     pco,
		PDNType:                 selectedType,
		DefaultEBI:              5,
		BearerQCI:               cfg.QCI,
		BearerPriorityLevel:     cfg.ARPPriority,
		PreemptionCapability:    cfg.PreemptionCapability,
		PreemptionVulnerability: cfg.PreemptionVulnerability,
		UplinkAMBRKbps:          cfg.APNAMBRUp,
		DownlinkAMBRKbps:        cfg.APNAMBRDown,
	}
	if err := s.dispatchOwnedCreateSession(ue, nil, csr); err != nil {
		log.Error("s1ap: SendCSR failed", zap.Error(err))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		ue, ok2 := s.ueManager.GetByMMEID(mmeID)
		if ok2 {
			s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "CSR submission Attach Reject")
			s.removeUEContext(ue)
		}
		return
	}
	metrics.S11MessagesTotal.WithLabelValues("csr", "initiated").Inc()
	log.Info("s1ap: CSR sent to S-GW",
		zap.String("imsi", imsi),
		zap.String("default_apn", apn),
		zap.Strings("subscribed_apns", subscribedAPNs),
		zap.Uint32("local_teid", localTEID),
		zap.String("serving_network_hex", hex.EncodeToString(plmn[:])),
		zap.String("uli_plmn_hex", hex.EncodeToString(uliPLMN[:])),
		zap.Uint16("uli_tac", ulitac),
		zap.Uint32("uli_eci", ecgieci),
		zap.String("csr_pco_hex", hex.EncodeToString(pco)))
}

func (s *Server) commitSMSRegistrationResult(ue *uecontext.Context, registered bool) {
	if ue == nil {
		return
	}
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	if registered {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
		ue.SMSRegistrationCause = ""
	} else {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRejected
		ue.SMSRegistrationCause = "hss-not-registered"
	}
	ue.SMSRegistrationAt = time.Now().UTC()
	ue.Unlock()
	if registered {
		metrics.SMSRegistrationSuccessTotal.Inc()
		s.log.Info("sms: registration accepted", zap.Uint32("mme_ue_id", mmeUEID))
		return
	}
	metrics.SMSRegistrationFailuresTotal.WithLabelValues("hss").Inc()
	s.log.Warn("sms: registration rejected", zap.Uint32("mme_ue_id", mmeUEID), zap.String("cause", "hss-not-registered"))
}

// HandleCSRResult is called by the S11 client when a Create Session Response arrives.
func (s *Server) HandleCSRResult(mmeUEID uint32, correlationID string, resp *gtpv2.CreateSessionResponse, err error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))
	owner, consumed := s.claimCreateSessionResult(mmeUEID, correlationID, resp, err)
	if !consumed || owner == nil {
		if !consumed {
			log.Warn("s1ap: HandleCSRResult: unowned callback", zap.String("correlation_id", correlationID))
		}
		return
	}
	ownerFinished := false
	finishOwner := func() {
		if ownerFinished {
			return
		}
		ownerFinished = true
		s.finishCreateSessionResult(owner)
	}
	defer finishOwner()
	if hook := s.csrAfterResultClaim; hook != nil {
		hook(owner)
	}
	if owner.CleanupOnly {
		cleanup := s.prepareDetachedCreateSessionCleanup(owner, resp)
		finishOwner()
		s.dispatchDetachedCreateSessionCleanup(cleanup)
		return
	}
	ue := owner.UE
	if resp == nil && err == nil {
		err = fmt.Errorf("missing Create Session response")
	}
	if owner.PendingPDN != nil {
		var cleanup *detachedCreateSessionCleanup
		if err == nil && resp != nil && gtpv2.IsAcceptedCause(resp.Cause) {
			_, err = assignedPendingPDNAddress(owner.PendingPDN, resp)
		}
		if resp != nil && gtpv2.IsAcceptedCause(resp.Cause) && (err != nil || resp.EBI == 0) {
			cleanup = s.prepareDetachedCreateSessionCleanup(owner, resp)
		}
		s.handlePendingPDNCSRResult(ue, resp, err, log)
		if cleanup != nil {
			finishOwner()
			s.dispatchDetachedCreateSessionCleanup(cleanup)
		}
		return
	}

	if err != nil {
		cleanup := s.prepareDetachedCreateSessionCleanup(owner, resp)
		log.Warn("s1ap: CSRsp error, rejecting attach", zap.Error(err))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "CSR error Attach Reject")
		s.removeUEContext(ue)
		finishOwner()
		s.dispatchDetachedCreateSessionCleanup(cleanup)
		return
	}

	if !gtpv2.IsAcceptedCause(resp.Cause) {
		log.Warn("s1ap: CSRsp rejected",
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "CSR rejected Attach Reject")
		s.removeUEContext(ue)
		return
	}
	if resp.EBI == 0 {
		log.Warn("s1ap: CSRsp accepted without valid bearer EBI, rejecting attach")
		cleanup := s.prepareDetachedCreateSessionCleanup(owner, resp)
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendAdmittedDownlinkNASOrLog(ue, rejectPDU, "CSR invalid-bearer Attach Reject")
		s.removeUEContext(ue)
		finishOwner()
		s.dispatchDetachedCreateSessionCleanup(cleanup)
		return
	}

	ue.Lock()
	imsi := ue.IMSI
	apnPolicy := uecontext.SubscriberAPNConfig{PDNType: gtpv2.PDNTypeIPv4, QCI: 9}
	for configuredAPN, cfg := range ue.SubscriberAPNConfigs {
		if strings.EqualFold(configuredAPN, ue.APN) {
			apnPolicy = cfg
			break
		}
	}
	fallbackType := apnPolicy.PDNType
	if fallbackType == 0 {
		fallbackType = gtpv2.PDNTypeIPv4
	}
	requestedType := initialRequestedPDNTypeLocked(ue, fallbackType)
	selectedType, effectivePolicy, rejectCause := selectServicePDNType(ue.APN, apnPolicy.QCI, apnPolicy.PDNTypePolicy, fallbackType, requestedType)
	address, addressErr := assignedPDNAddress(ue.APN, apnPolicy.QCI, selectedType, resp)
	if addressErr != nil || rejectCause != 0 {
		ue.Unlock()
		log.Warn("s1ap: refusing incompatible assigned PDN address", zap.Error(addressErr))
		cleanup := s.prepareDetachedCreateSessionCleanup(owner, resp)
		s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(emm.CauseNetworkFailure), "invalid PDN address Attach Reject")
		s.removeUEContext(ue)
		finishOwner()
		s.dispatchDetachedCreateSessionCleanup(cleanup)
		return
	}
	ue.SGWC_TEID = resp.SGWC_TEID
	ue.SGWC_IP = resp.SGWC_IP
	ue.SGWU_TEID = resp.SGWU_TEID
	ue.SGWU_IP = resp.SGWU_IP
	ue.UEIPv4 = append(net.IP(nil), resp.UEIPv4...)
	ue.UEIPv6 = append(net.IP(nil), resp.UEIPv6...)
	ue.IPv6PrefixLength = resp.IPv6PrefixLength
	ue.NetworkPDNType = address.PDNType
	ue.DefaultEBI = resp.EBI
	ue.PGWPCO = append(ue.PGWPCO[:0], resp.PCO...)
	if s.gutiAlloc != nil && ue.GUTI == nil {
		newGUTI, err := s.allocateAttachGUTI(log)
		if err != nil {
			ue.Unlock()
			s.sendDeleteSession(ue)
			s.removeUEContext(ue)
			return
		}
		ue.GUTI = newGUTI
		ue.Unlock()
		s.ueManager.UpdateGUTI(ue, newGUTI)
		logAssignedGUTI(log, "s1ap: assigned GUTI", mmeUEID, imsi, newGUTI)
		ue.Lock()
	}

	pti := ue.PDNRequestPTI
	tai := ue.TAI
	guti := ue.GUTI
	attachType := ue.AttachType
	requestedSMSOnly := ue.RequestedSMSOnly
	smsRegistrationState := ue.SMSRegistrationState
	ue.AttachStep = uecontext.AttachStepWaitingICSResp
	mmeID := ue.MMEUES1APID
	ueIPv4 := ue.UEIPv4
	apn := ue.APN
	nasHomePLMN := ue.Roaming.HPLMN
	ebi := ue.DefaultEBI
	sgwuTEID := ue.SGWU_TEID
	sgwuIP := ue.SGWU_IP
	pgwPCO := append([]byte(nil), ue.PGWPCO...)
	pdn := &uecontext.PDNContext{
		APN:                        apn,
		ProcedureTransactionID:     pti,
		PDNType:                    selectedType,
		RequestedPDNType:           requestedType,
		SubscribedPDNType:          apnPolicy.PDNType,
		SubscribedPDNTypePolicy:    effectivePolicy,
		NetworkPDNType:             address.PDNType,
		DefaultEBI:                 ebi,
		QCI:                        apnPolicy.QCI,
		ARPPriority:                apnPolicy.ARPPriority,
		PreemptionCapability:       apnPolicy.PreemptionCapability,
		PreemptionVulnerability:    apnPolicy.PreemptionVulnerability,
		APNAMBRDown:                apnPolicy.APNAMBRDown,
		APNAMBRUp:                  apnPolicy.APNAMBRUp,
		LocalS11TEID:               ue.LocalS11TEID,
		SGWAddress:                 ue.SGWAddress,
		SGWC_TEID:                  ue.SGWC_TEID,
		SGWC_IP:                    append(net.IP(nil), ue.SGWC_IP...),
		SGWU_TEID:                  ue.SGWU_TEID,
		SGWU_IP:                    append(net.IP(nil), ue.SGWU_IP...),
		UEIPv4:                     append(net.IP(nil), ue.UEIPv4...),
		UEIPv6:                     append(net.IP(nil), ue.UEIPv6...),
		IPv6PrefixLength:           ue.IPv6PrefixLength,
		UEPCO:                      append([]byte(nil), ue.PCO...),
		PGWPCO:                     append([]byte(nil), ue.PGWPCO...),
		State:                      "activating",
		SessionCreatedAt:           time.Now(),
		LastSuccessfulS11Procedure: "create-session-response",
	}
	recordPDNGatewayEndpoints(pdn, resp)
	if ue.Roaming.IsRoaming {
		pdn.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS8
		if ue.Roaming.LogicalPGWInterface == uecontext.LogicalPGWInterfaceS5 {
			pdn.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
		}
		pdn.PGWHPLMN = ue.Roaming.HPLMN
		pdn.APNOIReplacement = apnPolicy.APNOIReplacement
		pdn.SelectedPGW = append(net.IP(nil), resp.PGWC_IP...)
		pdn.PGWSelectionSource = "s8"
		if pdn.LogicalPGWInterface == uecontext.LogicalPGWInterfaceS5 {
			pdn.PGWSelectionSource = gateway.SourceLocalBreakout
		}
	} else {
		pdn.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
	}
	if publishErr := s.installS11PDNLocked(ue, apn, pdn); publishErr != nil {
		// Keep the exact accepted SGW session visible only to terminal cleanup;
		// it is deliberately absent from the inbound S11 owner registry.
		if ue.PDNs == nil {
			ue.PDNs = make(map[string]*uecontext.PDNContext)
		}
		ue.PDNs[apn] = pdn
		ue.Unlock()
		log.Error("s1ap: accepted Create Session conflicts with exact S11 owner; forcing clean attach",
			zap.Error(publishErr), zap.String("peer", pdn.SGWAddress), zap.Uint32("local_teid", pdn.LocalS11TEID))
		s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAttachReject(emm.CauseNetworkFailure), "S11 owner collision Attach Reject")
		s.requestNetworkDetach(ue)
		return
	}
	ue.Unlock()

	// Build ESM Activate Default EPS Bearer Context Request
	esmAPN := s.apnForNAS(apn, nasHomePLMN)
	downgradeCause := pdnNegotiationCause(requestedType, effectivePolicy, address.PDNType, resp.Cause)
	esmAccept, encodeErr := esm.EncodePDNConnectivityAcceptWithPDNAddress(pti, esmAPN, ebi, address, apnPolicy.QCI, apnPolicy.APNAMBRUp, apnPolicy.APNAMBRDown, downgradeCause, pgwPCO, esm.ActivateDefaultBearerOptionalIEs{})
	if encodeErr != nil {
		log.Error("s1ap: cannot encode assigned PDN address", zap.Error(encodeErr))
		s.sendDeleteSession(ue)
		s.removeUEContext(ue)
		return
	}

	var taiList []emm.TAI
	if tai != nil {
		taiList = []emm.TAI{*tai}
	}
	registration := s.attachAcceptRegistration(ue, attachType, smsRegistrationState)
	featureSupport := s.epsNetworkFeatureSupport(ue)
	timerSelection, timerErr := s.nasEMMTimers(ue)
	if timerErr != nil {
		log.Error("s1ap: failed to derive Attach Accept timers", zap.Error(timerErr))
		s.sendDeleteSession(ue)
		return
	}
	attachAccept := emm.EncodeAttachAcceptWithParams(emm.AttachAcceptParams{
		AttachResult:             registration.AttachResult,
		T3412:                    timerSelection.T3412,
		T3402:                    timerSelection.T3402,
		T3423:                    timerSelection.T3423,
		TAIList:                  taiList,
		GUTI:                     guti,
		ESMContainer:             esmAccept,
		EPSNetworkFeatureSupport: featureSupport,
		EmergencyNumberListIE:    s.nasCfg.EncodedEmergencyNumberList,
		AdditionalUpdateResult:   registration.AdditionalResult,
		LAI:                      registration.LAI,
		NewTMSI:                  registration.NewTMSI,
		EMMCause:                 registration.EMMCause,
	})

	// Serialize plaintext -> current COUNT -> protected Attach Accept -> exact
	// ICS FIFO receipt as one per-UE operation. Building the Accept above is
	// intentionally side-effect free; no COUNT is sampled or consumed until
	// this dispatch owner has excluded every other protected downlink.
	dispatchOwner, bindingGeneration, releaseDispatch, dispatchOK := s.beginAsyncUEOperation(mmeID, "attach-accept-ics-egress", func(candidate *uecontext.Context) bool {
		return candidate == ue && candidate.AttachAttemptGeneration == owner.AttachAttemptGeneration &&
			candidate.AttachStep == uecontext.AttachStepWaitingICSResp && candidate.PDNs[apn] == pdn &&
			hasActiveS1BindingLocked(candidate)
	})
	if !dispatchOK {
		log.Error("s1ap: Attach Accept lost exact S1 dispatch owner")
		s.sendDeleteSession(ue)
		return
	}
	dispatchOwner.S1ProcedureDispatchMu.Lock()
	var intAlg, encAlg uint8
	var dlCount uint32
	var protected []byte
	s.s1ReplacementMu.Lock()
	dispatchOwner.Lock()
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeID)
	exactDispatch := indexedOK && indexed == dispatchOwner && dispatchOwner == ue &&
		dispatchOwner.S1AssociationOperations > 0 && dispatchOwner.S1BindingGeneration == bindingGeneration &&
		dispatchOwner.AttachAttemptGeneration == owner.AttachAttemptGeneration &&
		dispatchOwner.AttachStep == uecontext.AttachStepWaitingICSResp && dispatchOwner.PDNs[apn] == pdn &&
		!dispatchOwner.S1ResetPending && !dispatchOwner.S1TerminalRemovalPending && hasActiveS1BindingLocked(dispatchOwner)
	var encErr error
	if exactDispatch {
		intAlg = dispatchOwner.IntAlg
		encAlg = dispatchOwner.EncAlg
		dlCount = uint32(dispatchOwner.DLNASCount)
		// EEA0 is a null cipher, not an integrity-only procedure. It uses
		// security header type 2 just like every non-null cipher.
		protected, encErr = nas.EncodeIntegrityAndCiphered(
			attachAccept, intAlg, encAlg, dispatchOwner.KNASint, dispatchOwner.KNASenc, dlCount)
	}
	dispatchOwner.Unlock()
	s.s1ReplacementMu.Unlock()
	if !exactDispatch || encErr != nil {
		dispatchOwner.S1ProcedureDispatchMu.Unlock()
		releaseDispatch()
		if encErr == nil {
			encErr = fmt.Errorf("exact Attach Accept owner changed before protection")
		}
		log.Error("s1ap: failed to protect Attach Accept", zap.Error(encErr))
		s.sendDeleteSession(ue)
		return
	}

	t3412ConfiguredSeconds := s.nasCfg.Timers.T3412
	if t3412ConfiguredSeconds <= 0 {
		t3412ConfiguredSeconds = nastimer.DefaultT3412
	}
	log.Debug("s1ap: Attach Accept NAS constructed",
		zap.String("nas_message", "AttachAccept"),
		zap.Uint32("mme_ue_id", mmeID),
		zap.Uint8("ebi", ebi),
		zap.Uint8("attach_result", registration.AttachResult),
		zap.Uint8p("non_eps_emm_cause", registration.EMMCause),
		zap.String("apn", apn),
		zap.String("paa_ipv4", ueIPv4.String()),
		zap.Bool("ims_voice_over_ps_configured", s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS),
		zap.Bool("ims_voice_over_ps_advertised", featureSupport != nil && featureSupport.IMSVoiceOverPSSessionInS1Mode),
		zap.String("eps_network_feature_support_hex", hex.EncodeToString(encodeFeatureSupportForLog(featureSupport))),
		zap.String("integrity_algorithm", nasIntegrityAlgorithmName(intAlg)),
		zap.String("ciphering_algorithm", nasCipheringAlgorithmName(encAlg)),
		zap.Bool("eea0_null_cipher", encAlg == security.AlgIDEEA0),
		zap.Uint32("dl_nas_count", dlCount),
		zap.Uint8("nas_sequence_number", protected[5]),
		zap.Uint8("security_header_type", protected[0]>>4),
		zap.String("security_header_name", nasSecurityHeaderName(protected[0]>>4)),
		zap.Uint8("protocol_discriminator", protected[0]&0x0f),
		zap.String("esm_apn", esmAPN),
		zap.Int("esm_container_len", len(esmAccept)),
		zap.Int("attach_accept_len", len(attachAccept)),
		zap.Int("protected_nas_pdu_len", len(protected)),
		zap.String("plain_nas_hex", hex.EncodeToString(attachAccept)),
		zap.String("protected_nas_hex", hex.EncodeToString(protected)),
		zap.Int("t3412_configured_seconds", t3412ConfiguredSeconds),
		zap.String("t3412_encoded_octet", fmt.Sprintf("0x%02x", timerSelection.T3412)),
		zap.Uint32("t3412_effective_seconds", timerSelection.EffectiveT3412Seconds))

	bearer := &BearerInfo{
		EBI:       ebi,
		SGWU_TEID: sgwuTEID,
		SGWU_IP:   sgwuIP.To4(),
	}
	sendErr := s.sendInitialContextSetupWithBearersAdmissionAndCommit(mmeID, protected, []BearerInfo{*bearer}, func() error {
		s.s1ReplacementMu.Lock()
		dispatchOwner.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(mmeID)
		valid := indexedOK && indexed == dispatchOwner && dispatchOwner == ue &&
			dispatchOwner.S1AssociationOperations > 0 && dispatchOwner.S1BindingGeneration == bindingGeneration &&
			dispatchOwner.AttachAttemptGeneration == owner.AttachAttemptGeneration &&
			dispatchOwner.AttachStep == uecontext.AttachStepWaitingICSResp && dispatchOwner.PDNs[apn] == pdn &&
			uint32(dispatchOwner.DLNASCount) == dlCount && !dispatchOwner.S1ResetPending &&
			!dispatchOwner.S1TerminalRemovalPending
		dispatchOwner.Unlock()
		s.s1ReplacementMu.Unlock()
		if !valid {
			return fmt.Errorf("Attach Accept owner changed before exact ICS FIFO admission")
		}
		return nil
	}, func() error {
		s.s1ReplacementMu.Lock()
		dispatchOwner.Lock()
		indexed, indexedOK = s.ueManager.GetByMMEID(mmeID)
		valid := indexedOK && indexed == dispatchOwner && dispatchOwner == ue &&
			dispatchOwner.S1AssociationOperations > 0 && dispatchOwner.S1BindingGeneration == bindingGeneration &&
			dispatchOwner.AttachAttemptGeneration == owner.AttachAttemptGeneration &&
			dispatchOwner.AttachStep == uecontext.AttachStepWaitingICSResp && dispatchOwner.PDNs[apn] == pdn &&
			uint32(dispatchOwner.DLNASCount) == dlCount
		if valid {
			dispatchOwner.DLNASCount.Increment()
		}
		dispatchOwner.Unlock()
		s.s1ReplacementMu.Unlock()
		if !valid {
			return fmt.Errorf("Attach Accept owner changed at exact ICS FIFO admission")
		}
		return nil
	}, func(current *uecontext.Context) error {
		if current != dispatchOwner || uint32(current.DLNASCount) != dlCount+1 ||
			current.AttachAttemptGeneration != owner.AttachAttemptGeneration || current.PDNs[apn] != pdn {
			return fmt.Errorf("Attach Accept owner changed before confirmed ICS commit")
		}
		current.LastDownlinkNASMessage = "Attach Accept"
		return commitDeliveredEMMAcceptLocked(current, timerSelection, registration.NewTMSI)
	})
	dispatchOwner.S1ProcedureDispatchMu.Unlock()
	releaseDispatch()
	if sendErr != nil {
		log.Error("s1ap: SendInitialContextSetup failed", zap.Error(sendErr))
		s.sendDeleteSession(ue)
		return
	}
	metrics.NASProceduresTotal.WithLabelValues("Attach", "accept").Inc()
	log.Info("s1ap: ICS sent with E-RAB", zap.Uint8("ebi", ebi),
		zap.String("ue_ipv4", ueIPv4.String()))
	s.maybeSendSGsLocationUpdateRequest(ue, attachType == emm.AttachTypeCombinedEPSAndIMSI, requestedSMSOnly, sgsap.EPSLocationUpdateTypeIMSIAttach)
}

// HandleMBRResult is called when a Modify Bearer Response arrives.
func (s *Server) HandleMBRResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error) {
	if correlationID != "" {
		if s.handlePendingProcedureModifyBearerResult(mmeUEID, correlationID, resp, err) {
			return
		}
		if s.handlePendingERABModificationMBRResult(mmeUEID, correlationID, resp, err) {
			return
		}
		if s.handlePendingAccessModifyBearerResult(mmeUEID, correlationID, resp, err) {
			return
		}
		s.log.Warn("s1ap: MBR callback has unknown correlation; consumed without access mutation",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("correlation_id", correlationID))
		return
	}
	// No access-enabling MBR is permitted to depend on this compatibility path.
	s.log.Debug("s1ap: uncorrelated MBR callback consumed without PDN mutation",
		zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
}

func (s *Server) cleanupDisconnectedPDN(mmeUEID uint32, linkedEBI uint8, reason string) bool {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return false
	}
	ue.Lock()
	var targetAPN string
	var removedLinkedEBI uint8
	for apn, pdn := range ue.PDNs {
		if pdn == nil || pdn.State != "pdn-disconnect-delete-session-pending" {
			continue
		}
		if linkedEBI != 0 && pdn.DefaultEBI != linkedEBI {
			continue
		}
		targetAPN = apn
		removedLinkedEBI = pdn.DefaultEBI
		stopDefaultT3485Locked(ue, pdn)
		s.retireS11SessionLocked(ue, pdn)
		delete(ue.PDNs, apn)
		break
	}
	if targetAPN == "" {
		ue.Unlock()
		return false
	}
	for ebi, proc := range ue.DedicatedBearers {
		if proc != nil && proc.LinkedEBI == removedLinkedEBI {
			delete(ue.DedicatedBearers, ebi)
		}
	}
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.LinkedEBI != removedLinkedEBI {
			continue
		}
		for _, proc := range tx.Bearers {
			stopDedicatedT3485Locked(ue, proc)
		}
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	imsi := ue.IMSI
	ue.Unlock()
	s.log.Info("s1ap: PDN context removed after DSRsp",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("apn", targetAPN),
		zap.Uint8("linked_ebi", removedLinkedEBI),
		zap.String("reason", reason))
	return true
}

// cleanupDetachedUE consumes the exact Context owner retained by the terminal
// procedure.  It deliberately never resolves a numeric MME ID: an old DSR,
// replacement timeout, or cleanup timer must not mutate a newer Context which
// happens to reuse the same identifier.
func (s *Server) cleanupDetachedUE(ue *uecontext.Context, reason string) bool {
	if ue == nil {
		return false
	}
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	emmState := ue.EMMState
	imsi := ue.IMSI
	if emmState != emm.StateDeregisteredInitiated {
		ue.Unlock()
		s.log.Debug("s1ap: DSRsp cleanup skipped, UE is not detaching",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("emm_state", emmState.String()),
			zap.String("reason", reason))
		return false
	}
	ue.ImplicitDetachCleanupGeneration++
	ue.ImplicitDetachCleanupTimerActive = false
	ue.ImplicitDetachCleanupDeadline = time.Time{}
	ue.StopTimer(uecontext.TimerImplicitDetachCleanup)
	ue.Unlock()

	if !s.removeUEContext(ue) {
		s.log.Debug("s1ap: detached UE cleanup lost ownership race",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("reason", reason))
		return false
	}
	s.cleanupUEOwnedSMS(ue)
	metrics.AttachedUEs.Dec()
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDetached, "DELETED")
	s.log.Info("s1ap: detached UE context removed",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("reason", reason))
	return true
}

// detachedUEDeleteSessionsComplete inspects only the exact Context retained by
// its caller.  In particular, a late DSR callback cannot adopt a replacement
// Context through a reused numeric ID.
func (s *Server) detachedUEDeleteSessionsComplete(ue *uecontext.Context) bool {
	if ue == nil {
		return false
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateDeregisteredInitiated {
		return false
	}
	if ue.SGWC_TEID != 0 {
		return false
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.State == "pdn-disconnect-delete-session-pending" || pdn.SGWC_TEID != 0 {
			return false
		}
	}
	return true
}

// sendDeleteSession sends a GTPv2-C Delete Session Request to the S-GW for the given UE.
// It resolves the linked default bearer from the authoritative PDN context when
// present and clears the selected control-plane TEID under lock so repeated calls
// stay idempotent across detach and UE context release cleanup.
func (s *Server) sendDeleteSession(ue *uecontext.Context) {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ownedPDN := resolvePDNForDeleteSessionLocked(ue, ue.SGWC_TEID)
	sgwcTEID, sgwAddr, ebi, imsi, mmeID, apn := resolveDeleteSessionTargetLocked(ue)
	localS11TEID := ue.LocalS11TEID
	if ownedPDN != nil && ownedPDN.LocalS11TEID != 0 {
		localS11TEID = ownedPDN.LocalS11TEID
	}
	ecgieci := ue.ECGIECI
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	if sgwcTEID == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return // no session established, or DSR already sent
	}
	req := s.buildDeleteSessionRequest(sgwAddr, sgwcTEID, ebi, localS11TEID, ulitac, ecgieci)
	pdns := make([]*uecontext.PDNContext, 0, 1)
	if ownedPDN != nil {
		pdns = append(pdns, ownedPDN)
	}
	terminal := ue.ImplicitDetachCleanupStarted || ue.EMMState == emm.StateDeregisteredInitiated
	owner, ownerErr := s.publishDeleteSessionLocked(ue, pdns, req, terminal, nil)
	if ownerErr == nil {
		if ownedPDN != nil {
			s.retireS11SessionLocked(ue, ownedPDN)
			ownedPDN.SGWC_TEID = 0
			ownedPDN.State = "pdn-disconnect-delete-session-pending"
		}
		ue.SGWC_TEID = 0
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if ownerErr != nil {
		s.log.Warn("s1ap: Delete Session owner rejected", zap.Uint32("mme_ue_id", mmeID), zap.Error(ownerErr))
		return
	}
	s.log.Info("s1ap: sending Delete Session Request",
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeID),
		zap.String("apn", apn),
		zap.Uint8("ebi", ebi),
		zap.Uint32("sgwc_teid", sgwcTEID))
	if err := s.sendOwnedDeleteSession(owner, req); err != nil {
		s.log.Warn("s1ap: SendDSR failed", zap.Uint32("mme_ue_id", mmeID), zap.Error(err))
	}
}

func (s *Server) sendDeleteSessionsForDetach(ue *uecontext.Context) {
	s.abortS1ReplacementForTerminalUE(ue, "nas-detach-delete-sessions")
	type deleteGroup struct {
		peer     string
		sgwcTEID uint32
		mmeTEID  uint32
		pdns     []*uecontext.PDNContext
	}
	type deleteDispatch struct {
		owner *pendingDeleteSession
		req   *gtpv2.DeleteSessionRequest
	}

	s.s1ReplacementMu.Lock()
	ue.Lock()
	groups := make(map[string]*deleteGroup)
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI == 0 || pdn.SGWC_TEID == 0 {
			continue
		}
		mmeTEID := pdn.LocalS11TEID
		if mmeTEID == 0 {
			mmeTEID = ue.LocalS11TEID
		}
		peer := pdn.SGWAddress
		if peer == "" {
			peer = ue.SGWAddress
		}
		// A shared S11 tunnel can carry several PDN connections. The linked
		// default EBI identifies the PDN deleted by one DSR (TS 29.274 7.2.9.1),
		// so a response for one EBI must never retire another PDN on that tunnel.
		key := fmt.Sprintf("%s|%08x|%08x|%02x", peer, pdn.SGWC_TEID, mmeTEID, pdn.DefaultEBI)
		group := groups[key]
		if group == nil {
			group = &deleteGroup{peer: peer, sgwcTEID: pdn.SGWC_TEID, mmeTEID: mmeTEID}
			groups[key] = group
		}
		group.pdns = append(group.pdns, pdn)
	}
	legacyPending := ue.SGWC_TEID != 0
	if len(groups) == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if legacyPending {
			s.sendDeleteSession(ue)
		}
		return
	}
	var uliTAC uint16
	if ue.TAI != nil {
		uliTAC = ue.TAI.TAC
	}
	ecgiECI := ue.ECGIECI
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	dispatches := make([]deleteDispatch, 0, len(keys))
	for _, key := range keys {
		group := groups[key]
		linkedEBI := group.pdns[0].DefaultEBI
		req := s.buildDeleteSessionRequest(group.peer, group.sgwcTEID, linkedEBI, group.mmeTEID, uliTAC, ecgiECI)
		owner, err := s.publishDeleteSessionLocked(ue, group.pdns, req, true, nil)
		if err != nil {
			s.log.Warn("s1ap: detach Delete Session owner rejected", zap.String("session_key", key), zap.Error(err))
			continue
		}
		for _, pdn := range group.pdns {
			s.retireS11SessionLocked(ue, pdn)
			pdn.SGWC_TEID = 0
			pdn.State = "pdn-disconnect-delete-session-pending"
			if ue.DefaultEBI == pdn.DefaultEBI {
				ue.SGWC_TEID = 0
			}
		}
		dispatches = append(dispatches, deleteDispatch{owner: owner, req: req})
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	for _, dispatch := range dispatches {
		if err := s.sendOwnedDeleteSession(dispatch.owner, dispatch.req); err != nil {
			s.log.Warn("s1ap: detach SendDSR failed",
				zap.Uint32("mme_ue_id", dispatch.owner.MMEUEID),
				zap.String("correlation_id", dispatch.owner.CorrelationID), zap.Error(err))
		}
	}
}

func resolveDeleteSessionTargetLocked(ue *uecontext.Context) (uint32, string, uint8, string, uint32, string) {
	sgwcTEID := ue.SGWC_TEID
	sgwAddr := ue.SGWAddress
	ebi := ue.DefaultEBI
	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	apn := ue.APN
	if sgwcTEID == 0 {
		return 0, sgwAddr, ebi, imsi, mmeID, apn
	}
	if pdn := resolvePDNForDeleteSessionLocked(ue, sgwcTEID); pdn != nil {
		if pdn.DefaultEBI != 0 {
			ebi = pdn.DefaultEBI
		}
		if pdn.SGWAddress != "" {
			sgwAddr = pdn.SGWAddress
		}
		if pdn.APN != "" {
			apn = pdn.APN
		}
	}
	return sgwcTEID, sgwAddr, ebi, imsi, mmeID, apn
}

func resolvePDNForDeleteSessionLocked(ue *uecontext.Context, sgwcTEID uint32) *uecontext.PDNContext {
	if ue == nil || sgwcTEID == 0 {
		return nil
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.SGWC_TEID == sgwcTEID {
			return pdn
		}
	}
	if ue.APN != "" {
		if pdn := ue.PDNs[ue.APN]; pdn != nil && pdn.SGWC_TEID != 0 {
			return pdn
		}
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.SGWC_TEID == 0 {
			continue
		}
		return pdn
	}
	return nil
}

func (s *Server) sendDeleteSessionForPDN(ue *uecontext.Context, linkedEBI uint8, log *zap.Logger) {
	// A PDN terminal procedure must not race replacement ICS/MBR against a
	// session whose S11 ownership is being deleted.
	s.abortS1ReplacementForTerminalUE(ue, "pdn-delete-session")
	s.s1ReplacementMu.Lock()
	ue.Lock()
	pdn := findPDNByLinkedEBILocked(ue, linkedEBI)
	if pdn == nil {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	sgwcTEID := pdn.SGWC_TEID
	sgwAddr := pdn.SGWAddress
	apn := pdn.APN
	mmeID := ue.MMEUES1APID
	imsi := ue.IMSI
	localS11TEID := pdn.LocalS11TEID
	if localS11TEID == 0 {
		localS11TEID = ue.LocalS11TEID
	}
	ecgieci := ue.ECGIECI
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	if sgwcTEID == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		log.Info("s1ap: PDN disconnect completed without DSR",
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("imsi", imsi),
			zap.String("apn", apn),
			zap.Uint8("linked_ebi", linkedEBI))
		s.cleanupDisconnectedPDN(mmeID, linkedEBI, "no-s11-session")
		return
	}
	req := s.buildDeleteSessionRequest(sgwAddr, sgwcTEID, linkedEBI, localS11TEID, ulitac, ecgieci)
	terminal := ue.ImplicitDetachCleanupStarted || ue.EMMState == emm.StateDeregisteredInitiated
	owner, ownerErr := s.publishDeleteSessionLocked(ue, []*uecontext.PDNContext{pdn}, req, terminal, nil)
	if ownerErr == nil {
		s.retireS11SessionLocked(ue, pdn)
		pdn.SGWC_TEID = 0
		pdn.State = "pdn-disconnect-delete-session-pending"
		// Multiple PDNs for one UE share the same S11 control-plane tunnel.
		if ue.DefaultEBI == linkedEBI {
			ue.SGWC_TEID = 0
		}
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if ownerErr != nil {
		log.Warn("s1ap: PDN Delete Session owner rejected",
			zap.Uint32("mme_ue_id", mmeID), zap.String("apn", apn), zap.Error(ownerErr))
		return
	}
	log.Info("s1ap: sending PDN Delete Session Request",
		zap.Uint32("mme_ue_id", mmeID),
		zap.String("imsi", imsi),
		zap.String("apn", apn),
		zap.Uint8("linked_ebi", linkedEBI),
		zap.Uint32("sgwc_teid", sgwcTEID))
	if err := s.sendOwnedDeleteSession(owner, req); err != nil {
		log.Warn("s1ap: PDN SendDSR failed",
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("apn", apn),
			zap.Error(err))
	}
}

func (s *Server) buildDeleteSessionRequest(sgwAddr string, sgwcTEID uint32, ebi uint8, localS11TEID uint32, ulitac uint16, ecgieci uint32) *gtpv2.DeleteSessionRequest {
	req := &gtpv2.DeleteSessionRequest{
		SGWAddress:          sgwAddr,
		SGWC_TEID:           sgwcTEID,
		EBI:                 ebi,
		LocalS11TEID:        localS11TEID,
		LocalS11IP:          net.IP(s.s11LocalIP),
		IncludeIndicationOI: true,
	}
	if ulitac != 0 || ecgieci != 0 {
		req.IncludeULI = true
		req.ULIPLMN = s.buildPLMN()
		req.ULITAC = ulitac
		req.ULIECI = ecgieci
		req.IncludeULITimestamp = true
		req.ULITimestamp = uint32(time.Now().UTC().Unix()) + 2208988800
	}
	return req
}

// buildPLMN builds the 3-byte PLMN BCD from the NF config (MCC+MNC).
func (s *Server) buildPLMN() [3]byte {
	mcc := s.nfCfg.MCC
	mnc := s.nfCfg.MNC
	var plmn [3]byte
	if len(mcc) == 3 && len(mnc) >= 2 {
		// byte 0: MCC digit 2 | MCC digit 1
		// byte 1: MNC digit 3 (0xF if 2-digit MNC) | MCC digit 3
		// byte 2: MNC digit 2 | MNC digit 1
		plmn[0] = (digit(mcc[1]) << 4) | digit(mcc[0])
		if len(mnc) == 2 {
			plmn[1] = 0xF0 | digit(mcc[2])
		} else {
			plmn[1] = (digit(mnc[2]) << 4) | digit(mcc[2])
		}
		plmn[2] = (digit(mnc[1]) << 4) | digit(mnc[0])
	}
	return plmn
}

func (s *Server) apnForNAS(apn string, homePLMN plmn.PLMN) string {
	apn = strings.TrimSpace(apn)
	if apn == "" {
		return apn
	}
	apn = strings.TrimSuffix(apn, ".")
	// A short IMS service selection is encoded as its canonical network APN.
	// Keep already-qualified APNs intact. During roaming, derive the operator
	// identifier from the verified subscriber HPLMN; otherwise use the NF PLMN.
	if strings.EqualFold(apn, "ims") {
		mcc, mnc := strings.TrimSpace(s.nfCfg.MCC), strings.TrimSpace(s.nfCfg.MNC)
		if homePLMN.Validate() == nil {
			mcc, mnc = homePLMN.MCC, homePLMN.MNC
		}
		if mcc == "" || mnc == "" {
			return apn
		}
		for len(mnc) < 3 {
			mnc = "0" + mnc
		}
		for len(mcc) < 3 {
			mcc = "0" + mcc
		}
		return "ims.mnc" + mnc + ".mcc" + mcc + ".gprs"
	}
	return apn
}

// apnForIMSDefaultBearerNAS is presentation-only. Internal APN state remains
// normalized ("ims") for subscription, DNS, and session correlation, while
// the default IMS bearer APN IE retains the Cisco-compatible label case.
func (s *Server) apnForIMSDefaultBearerNAS(apn string, homePLMN plmn.PLMN) string {
	canonical := s.apnForNAS(apn, homePLMN)
	if strings.EqualFold(strings.TrimSpace(apn), "ims") && strings.HasPrefix(strings.ToLower(canonical), "ims.") {
		return "IMS" + canonical[3:]
	}
	return canonical
}

func logAssignedGUTI(log *zap.Logger, msg string, mmeUEID uint32, imsi string, guti *emm.GUTI) {
	if guti == nil {
		return
	}
	log.Info(msg,
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("guti_plmn_hex", hex.EncodeToString(guti.PLMN[:])),
		zap.Uint16("mmegi", guti.MMEGI),
		zap.Uint8("mmec", guti.MMEC),
		zap.Uint32("mtmsi", guti.MTMSI),
		zap.String("full_guti_lookup_key", uecontext.SerialiseGUTI(guti)))
}

// attachAcceptRegistration uses the completed, per-UE registration outcome
// rather than temporary Diameter/SGs peer state. A genuine SGs association
// takes priority. SGd with an explicit non-broadcast LAI advertises combined
// Attach success for SMS only with F2 and that LAI, without SGs/CS TMSI state.
// Without that opt-in, the legacy Cisco reference behavior uses combined
// result 2 plus explicit F0 and no LAI. A fresh Attach's SGs association is
// essentially never already up at
// this point - HandleLocationUpdateAccept/Reject and the SGs Location
// Update itself only run after Attach Accept is sent (see
// maybeSendSGsLocationUpdateRequest), so SGs-assigned LAIs normally first
// appear on the UE's next TAU.
type attachAcceptRegistrationResult struct {
	AttachResult     uint8
	AdditionalResult *uint8
	LAI              *emm.LAI
	NewTMSI          *uint32
	EMMCause         *uint8
}

func (s *Server) attachAcceptRegistration(ue *uecontext.Context, attachType uint8, smsState uecontext.SMSRegistrationState) attachAcceptRegistrationResult {
	if attachType != emm.AttachTypeCombinedEPSAndIMSI {
		return attachAcceptRegistrationResult{AttachResult: emm.AttachTypeEPSOnly}
	}
	ue.Lock()
	sgsAssociated := ue.SGsState == uecontext.SGsUEAssociated
	sgsLAI := ue.SGsLAI
	pendingTMSI := ue.SGsPendingNewTMSI
	ue.Unlock()
	if s.sgsCfg.Enabled && sgsAssociated && sgsLAI != nil {
		return attachAcceptRegistrationResult{
			AttachResult: emm.AttachTypeCombinedEPSAndIMSI,
			LAI:          sgsLAI,
			NewTMSI:      pendingTMSI,
		}
	}
	if s.sgdCfg.Enabled && smsState == uecontext.SMSRegistrationRegistered {
		if lai := s.sgdSMSOnlyLAI(); lai != nil {
			smsOnly := uint8(2) // TS 24.301 9.9.3.0A; encoded as F2.
			return attachAcceptRegistrationResult{
				AttachResult:     emm.AttachTypeCombinedEPSAndIMSI,
				AdditionalResult: &smsOnly,
				LAI:              lai,
			}
		}
		noAdditionalInfo := uint8(0)
		return attachAcceptRegistrationResult{
			AttachResult:     emm.AttachTypeCombinedEPSAndIMSI,
			AdditionalResult: &noAdditionalInfo,
		}
	}
	cause := uint8(emm.CauseCSDomainNotAvailable)
	return attachAcceptRegistrationResult{
		AttachResult: emm.AttachTypeEPSOnly,
		EMMCause:     &cause,
	}
}

// sgdSMSOnlyLAI returns the explicitly reserved SMS-in-MME location area.
// It is NAS advertising only: it never creates an SGs association or TMSI,
// and does not require TAU Complete/T3450 ownership.
func (s *Server) sgdSMSOnlyLAI() *emm.LAI {
	cfg := s.sgdCfg.NonBroadcastLAI
	if cfg == nil {
		return nil
	}
	encoded, err := security.EncodePLMN(cfg.MCC, cfg.MNC)
	if err != nil {
		return nil // Config.Load rejects invalid explicit LAIs before startup.
	}
	return &emm.LAI{PLMN: [3]byte{encoded[0], encoded[1], encoded[2]}, LAC: cfg.LAC}
}

// epsNetworkFeatureSupport builds the EPS Network Feature Support IE for
// Attach/TAU Accept. RestrictDCNR is only set when the UE itself declared
// DCNR support (TS 24.301 §9.9.3.12A: "If the UE indicates support for dual
// connectivity with NR... and the MME decides to restrict... the MME shall
// set the RestrictDCNR bit"), gated on the HSS's Access-Restriction-Data
// bit 8 (NR as secondary RAT in E-UTRAN not allowed).
func (s *Server) epsNetworkFeatureSupport(ue *uecontext.Context) *emm.EPSNetworkFeatureSupport {
	imsVoPS := s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS
	restrictDCNR := !ue.LTEAccessRestricted() && ue.DCNRSupported() && ue.AccessRestrictionData.NRAsSecondaryRATInEUTRANNotAllowed()
	return &emm.EPSNetworkFeatureSupport{
		IMSVoiceOverPSSessionInS1Mode:   imsVoPS,
		EmergencyBearerServicesInS1Mode: false,
		RestrictDCNR:                    restrictDCNR,
	}
}

func encodeFeatureSupportForLog(support *emm.EPSNetworkFeatureSupport) []byte {
	if support == nil {
		return nil
	}
	return emm.EncodeEPSNetworkFeatureSupport(*support)
}

type nasEMMTimerSelection struct {
	T3412                 uint8
	T3402                 *uint8
	T3423                 *uint8
	EffectiveT3412Seconds uint32
	policyIsRoaming       bool
	policySubscribedT3412 uint32
}

// nasEMMTimers derives a pure, immutable timer selection. It deliberately
// does not publish EffectiveT3412Seconds: that value describes the most
// recently delivered Attach/TAU Accept and is committed only alongside a
// confirmed exact-association write.
func (s *Server) nasEMMTimers(ue *uecontext.Context) (selection nasEMMTimerSelection, err error) {
	timers := s.nasCfg.Timers
	if timers.T3412 <= 0 {
		timers.T3402 = nastimer.DefaultT3402
		timers.T3396 = nastimer.DefaultT3396
		timers.T3412 = nastimer.DefaultT3412
		timers.T3423 = nastimer.DefaultT3423
	}
	// TS 29.272 §5.2.1.1: for a non-roaming subscriber, if the HSS sent
	// Subscribed-Periodic-RAU-TAU-Timer, the MME shall allocate that value
	// as the UE's periodic TAU timer instead of the locally configured one.
	if ue == nil {
		return nasEMMTimerSelection{}, fmt.Errorf("t3412: nil UE context")
	}
	ue.Lock()
	selection.policyIsRoaming = ue.Roaming.IsRoaming
	selection.policySubscribedT3412 = ue.SubscribedPeriodicRAUTAUTimer
	ue.Unlock()
	if !selection.policyIsRoaming && selection.policySubscribedT3412 > 0 {
		if encoded, encErr := nastimer.EncodeGPRSTimer(int(selection.policySubscribedT3412)); encErr == nil {
			selection.T3412 = encoded
		} else {
			s.log.Warn("s1ap: HSS-subscribed T3412 value not encodable, falling back to configured default",
				zap.Uint32("subscribed_seconds", selection.policySubscribedT3412), zap.Error(encErr))
			selection.T3412, err = nastimer.EncodeGPRSTimer(timers.T3412)
		}
	} else {
		selection.T3412, err = nastimer.EncodeGPRSTimer(timers.T3412)
	}
	if err != nil {
		return nasEMMTimerSelection{}, fmt.Errorf("t3412: %w", err)
	}
	selection.EffectiveT3412Seconds = uint32(nastimer.DecodeGPRSTimer(selection.T3412))
	if timers.T3402 > 0 {
		value, convErr := nastimer.EncodeGPRSTimer(timers.T3402)
		if convErr != nil {
			return nasEMMTimerSelection{}, fmt.Errorf("t3402: %w", convErr)
		}
		selection.T3402 = &value
	}
	if timers.T3423 > 0 {
		value, convErr := nastimer.EncodeGPRSTimer(timers.T3423)
		if convErr != nil {
			return nasEMMTimerSelection{}, fmt.Errorf("t3423: %w", convErr)
		}
		selection.T3423 = &value
	}
	return selection, nil
}

// commitEffectiveT3412Locked publishes exactly the timer policy encoded in a
// confirmed Accept. The caller holds the UE lock and an exact association
// lifecycle commit lease. A concurrent IDR/roaming policy change rejects the
// stale commit instead of recording a timer the current policy did not choose.
func commitEffectiveT3412Locked(ue *uecontext.Context, selection nasEMMTimerSelection) error {
	if err := validateEffectiveT3412PolicyLocked(ue, selection); err != nil {
		return err
	}
	ue.EffectiveT3412Seconds = selection.EffectiveT3412Seconds
	return nil
}

func validateEffectiveT3412PolicyLocked(ue *uecontext.Context, selection nasEMMTimerSelection) error {
	if ue.Roaming.IsRoaming != selection.policyIsRoaming ||
		ue.SubscribedPeriodicRAUTAUTimer != selection.policySubscribedT3412 {
		return fmt.Errorf("t3412: subscriber timer policy changed before confirmed delivery")
	}
	return nil
}

// commitDeliveredEMMAcceptLocked atomically publishes every UE-local fact
// whose truth depends on the confirmed Attach/TAU Accept. Validation precedes
// mutation so a stale timer policy or replaced SGs TMSI owner cannot leave a
// partially committed delivery record.
func commitDeliveredEMMAcceptLocked(ue *uecontext.Context, selection nasEMMTimerSelection, pendingTMSI *uint32) error {
	if err := validateEffectiveT3412PolicyLocked(ue, selection); err != nil {
		return err
	}
	if pendingTMSI != nil && ue.SGsPendingNewTMSI != pendingTMSI {
		return fmt.Errorf("sgs: pending TMSI owner changed before confirmed EMM Accept delivery")
	}
	ue.EffectiveT3412Seconds = selection.EffectiveT3412Seconds
	if pendingTMSI != nil {
		ue.SGsPendingNewTMSI = nil
		ue.SGsSentNewTMSI = pendingTMSI
	}
	return nil
}

func (s *Server) esmBackoffTimer() (*uint8, error) {
	t3396 := s.nasCfg.Timers.T3396
	if s.nasCfg.Timers.T3412 <= 0 {
		t3396 = nastimer.DefaultT3396
	}
	if t3396 <= 0 {
		return nil, nil
	}
	value, err := nastimer.EncodeGPRSTimer3(t3396)
	if err != nil {
		return nil, fmt.Errorf("t3396: %w", err)
	}
	return &value, nil
}

func subscriberAPNNames(profile *gateway.SubscriberProfile) []string {
	if profile == nil || len(profile.APNs) == 0 {
		return nil
	}
	names := make([]string, 0, len(profile.APNs))
	for name := range profile.APNs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func cloneSubscriberAPNConfigs(profile *gateway.SubscriberProfile) map[string]uecontext.SubscriberAPNConfig {
	if profile == nil || len(profile.APNs) == 0 {
		return nil
	}
	out := make(map[string]uecontext.SubscriberAPNConfig, len(profile.APNs))
	for name, cfg := range profile.APNs {
		out[name] = uecontext.SubscriberAPNConfig{
			ContextIdentifier:       cfg.ContextIdentifier,
			ServiceSelection:        cfg.ServiceSelection,
			MIPHomeAgentAddress:     append(net.IP(nil), cfg.MIPHomeAgentAddress...),
			MIPHomeAgentHost:        cfg.MIPHomeAgentHost,
			APNOIReplacement:        cfg.APNOIReplacement,
			PDNGWAllocationType:     cloneInt32Ptr(cfg.PDNGWAllocationType),
			VPLMNAddressAllowed:     cfg.VPLMNAddressAllowed,
			PDNType:                 cfg.PDNType,
			PDNTypePolicy:           cfg.PDNTypePolicy,
			QCI:                     cfg.QCI,
			ARPPriority:             cfg.ARPPriority,
			PreemptionCapability:    cfg.PreemptionCapability,
			PreemptionVulnerability: cfg.PreemptionVulnerability,
			APNAMBRDown:             cfg.APNAMBRDown,
			APNAMBRUp:               cfg.APNAMBRUp,
		}
	}
	return out
}

func validateDefaultSubscriberPolicy(profile *gateway.SubscriberProfile) []string {
	if profile == nil {
		return []string{"subscriber_profile", "default_apn"}
	}
	cfg := profile.DefaultAPNConfiguration()
	missing := validateSubscriberAPNPolicyConfig(cfg)
	if cfg == nil || strings.TrimSpace(cfg.ServiceSelection) == "" {
		missing = appendMissingField(missing, "default_apn")
	}
	if profile.UEAMBRUp == 0 {
		missing = appendMissingField(missing, "ue_ambr_ul")
	}
	if profile.UEAMBRDown == 0 {
		missing = appendMissingField(missing, "ue_ambr_dl")
	}
	return missing
}

func validateSubscriberAPNPolicy(cfg *uecontext.SubscriberAPNConfig) []string {
	if cfg == nil {
		return []string{"pdn_type", "qci", "arp_priority", "apn_ambr_ul", "apn_ambr_dl"}
	}
	var missing []string
	if cfg.PDNType == 0 {
		missing = append(missing, "pdn_type")
	}
	if cfg.QCI == 0 {
		missing = append(missing, "qci")
	}
	if cfg.ARPPriority == 0 {
		missing = append(missing, "arp_priority")
	}
	if cfg.APNAMBRUp == 0 {
		missing = append(missing, "apn_ambr_ul")
	}
	if cfg.APNAMBRDown == 0 {
		missing = append(missing, "apn_ambr_dl")
	}
	return missing
}

func validateSubscriberAPNPolicyConfig(cfg *gateway.APNConfiguration) []string {
	if cfg == nil {
		return validateSubscriberAPNPolicy(nil)
	}
	apnCfg := uecontext.SubscriberAPNConfig{
		ServiceSelection:        cfg.ServiceSelection,
		PDNType:                 cfg.PDNType,
		PDNTypePolicy:           cfg.PDNTypePolicy,
		QCI:                     cfg.QCI,
		ARPPriority:             cfg.ARPPriority,
		PreemptionCapability:    cfg.PreemptionCapability,
		PreemptionVulnerability: cfg.PreemptionVulnerability,
		APNAMBRDown:             cfg.APNAMBRDown,
		APNAMBRUp:               cfg.APNAMBRUp,
	}
	return validateSubscriberAPNPolicy(&apnCfg)
}

func appendMissingField(fields []string, field string) []string {
	for _, existing := range fields {
		if existing == field {
			return fields
		}
	}
	return append(fields, field)
}

func subscriberPDNType(cfg *uecontext.SubscriberAPNConfig, fallback uint8) uint8 {
	if cfg != nil && cfg.PDNType != 0 {
		return cfg.PDNType
	}
	if fallback != 0 {
		return fallback
	}
	return gtpv2.PDNTypeIPv4
}

func subscriberBearerQCI(cfg *uecontext.SubscriberAPNConfig, apn string) uint8 {
	if cfg != nil && cfg.QCI != 0 {
		return cfg.QCI
	}
	return 0
}

func subscriberARPProfile(cfg *uecontext.SubscriberAPNConfig) (uint8, bool, bool) {
	if cfg != nil && cfg.ARPPriority != 0 {
		return cfg.ARPPriority, cfg.PreemptionCapability, cfg.PreemptionVulnerability
	}
	return 8, false, true
}

func subscriberAPNAMBR(cfg *uecontext.SubscriberAPNConfig) (uint32, uint32) {
	if cfg != nil && (cfg.APNAMBRUp != 0 || cfg.APNAMBRDown != 0) {
		return cfg.APNAMBRUp, cfg.APNAMBRDown
	}
	return 100_000, 100_000
}

func subscriberUEAMBR(ue *uecontext.Context) (uint64, uint64, error) {
	if ue == nil {
		return 0, 0, fmt.Errorf("s1ap: missing UE context for UE AMBR")
	}
	effective := effectiveUEAMBR(ue)
	downlink := effective.Downlink
	uplink := effective.Uplink
	if downlink == 0 || uplink == 0 {
		return 0, 0, fmt.Errorf("s1ap: missing UE AMBR in UE context (down=%d up=%d)", downlink, uplink)
	}
	return downlink, uplink, nil
}

func cloneInt32Ptr(v *int32) *int32 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func (s *Server) allocateAttachGUTI(log *zap.Logger) (*emm.GUTI, error) {
	if s.gutiAlloc == nil {
		return nil, fmt.Errorf("s1ap: GUTI allocator unavailable")
	}
	guti, err := s.gutiAlloc.AllocateUnique(func(g *emm.GUTI) bool {
		_, ok := s.ueManager.GetByGUTI(uecontext.SerialiseGUTI(g))
		return ok
	})
	if err != nil {
		log.Warn("s1ap: GUTI allocation failed",
			zap.Error(err),
			zap.String("allocation_source", "random-unique"))
		return nil, err
	}
	log.Debug("s1ap: GUTI allocated",
		zap.String("allocated_guti", uecontext.SerialiseGUTI(guti)),
		zap.Uint32("mtmsi", guti.MTMSI),
		zap.String("allocation_source", "random-unique"),
		zap.String("collision_checks", "active-guti-index"))
	return guti, nil
}

func digit(b byte) byte {
	if b >= '0' && b <= '9' {
		return b - '0'
	}
	return 0
}

// unused ensures imports used only in noop path are not flagged.
var _ = fmt.Sprintf

// sendDownlinkNASTransport sends a plain (not-yet-security-wrapped) NAS PDU via DL NAS Transport.
func (s *Server) sendDownlinkNASTransport(enbAddr string, mmeUEID, enbUEID uint32, nasPDU []byte) error {
	if len(nasPDU) > 0 {
		secHdr, pd, _ := emm.DecodeSecurityHeader(nasPDU)
		s.log.Debug("s1ap: sending downlink NAS",
			zap.String("direction", "downlink"),
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.Uint8("sec_hdr", secHdr),
			zap.Uint8("pd", pd),
			zap.Int("nas_len", len(nasPDU)))
	}
	if err := s.SendDownlinkNAS(mmeUEID, nasPDU); err != nil {
		// Fall back to direct send if the UE context no longer has a route
		s.log.Warn("s1ap: sendDownlinkNASTransport via SendDownlinkNAS failed, trying direct",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
		_ = enbAddr
		_ = enbUEID
		return err
	}
	return nil
}

// algName converts a numeric algorithm ID to a name for PreferredAlgorithm.
func intAlgNames(cap emm.UENetworkCapability) []string {
	return cap.SupportedIntegrityAlgs()
}

func encAlgNames(cap emm.UENetworkCapability) []string {
	return cap.SupportedCipheringAlgs()
}
