// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"time"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// TS 24.301 table 10.3.2 (normal WB-S1) and clause 6.6.1.2.6:
// two retransmissions, then reject with ESM information not received (#53).
const initialESMInformationDuration = 4 * time.Second
const initialESMInformationMaxAttempts uint8 = 3
const initialESMInformationNotReceived uint8 = 53

// deferInitialAttachESMInformationLocked is called only after authenticated NAS
// security and successful ULA policy validation. It releases UE only when it
// takes ownership of the continuation; false leaves UE locked for normal CSR.
func (s *Server) deferInitialAttachESMInformationLocked(ue *uecontext.Context, log *zap.Logger) bool {
	req := esm.DecodePDNConnectivityRequest(ue.PDNRequest)
	if req == nil || !req.ESMInformationRequired {
		return false
	}
	info := &uecontext.InitialAttachESMInformation{
		PTI: req.ProcedureTransactionID, RequestedAPN: req.APN,
		AttachGeneration:  ue.AttachAttemptGeneration,
		BindingGeneration: ue.S1BindingGeneration, AssociationEpoch: ue.S1AssociationEpoch,
		Attempts: 1,
	}
	ue.InitialESMInformation = info
	ue.AttachStep = uecontext.AttachStepProcessingInitialESMInformation
	ue.Unlock()
	if err := s.sendInitialAttachESMInformationRequest(ue, info, log); err != nil {
		log.Warn("s1ap: initial Attach ESM Information Request failed", zap.Error(err))
		s.abortInitialAttachESMInformation(ue, info, esm.ESMCauseProtocolError, uecontext.AttachStepProcessingInitialESMInformation, log)
	}
	return true
}

func initialESMInformationCurrentLocked(ue *uecontext.Context, info *uecontext.InitialAttachESMInformation) bool {
	return info != nil && ue.InitialESMInformation == info &&
		ue.AttachAttemptGeneration == info.AttachGeneration && ue.S1BindingGeneration == info.BindingGeneration &&
		ue.S1AssociationEpoch == info.AssociationEpoch &&
		(ue.AttachStep == uecontext.AttachStepWaitingInitialESMInformation || ue.AttachStep == uecontext.AttachStepProcessingInitialESMInformation || ue.AttachStep == uecontext.AttachStepProcessingInitialESMInformationResponse)
}

func (s *Server) sendInitialAttachESMInformationRequest(ue *uecontext.Context, info *uecontext.InitialAttachESMInformation, log *zap.Logger) error {
	ue.Lock()
	current := initialESMInformationCurrentLocked(ue, info)
	ue.Unlock()
	if !current {
		return fmt.Errorf("initial ESM Information owner superseded")
	}
	if err := s.sendProtectedNASWithGuard(ue, esm.EncodeESMInformationRequest(info.PTI), "initial Attach ESM Information Request", func(candidate *uecontext.Context) bool {
		return initialESMInformationCurrentLocked(candidate, info) && candidate.AttachStep == uecontext.AttachStepProcessingInitialESMInformation
	}); err != nil {
		ue.Lock()
		requestOwner := initialESMInformationCurrentLocked(ue, info) && ue.AttachStep == uecontext.AttachStepProcessingInitialESMInformation
		ue.Unlock()
		if !requestOwner {
			return nil
		} // A valid response or new owner won before egress.
		return err
	}
	if s.afterInitialESMInformationRequestSent != nil {
		s.afterInitialESMInformationRequestSent(ue)
	}
	ue.Lock()
	if initialESMInformationCurrentLocked(ue, info) && ue.AttachStep == uecontext.AttachStepProcessingInitialESMInformation {
		ue.AttachStep = uecontext.AttachStepWaitingInitialESMInformation
		info.TimerGeneration++
		timerGeneration := info.TimerGeneration
		ue.StartTimer(uecontext.TimerT3489, initialESMInformationDuration, func() {
			s.onInitialAttachESMInformationTimeout(ue, info, timerGeneration, log)
		})
		log.Info("s1ap: initial Attach ESM Information Request sent", zap.Uint8("pti", info.PTI), zap.Uint8("attempt", info.Attempts))
	}
	ue.Unlock()
	return nil
}

func (s *Server) onInitialAttachESMInformationTimeout(ue *uecontext.Context, info *uecontext.InitialAttachESMInformation, timerGeneration uint64, log *zap.Logger) {
	owner, _, release, ok := s.beginTimerUEOperation(ue.MMEUES1APID, "initial-esm-information-timeout", func(candidate *uecontext.Context) bool {
		if candidate != ue || !initialESMInformationCurrentLocked(candidate, info) ||
			candidate.AttachStep != uecontext.AttachStepWaitingInitialESMInformation || info.TimerGeneration != timerGeneration {
			return false
		}
		candidate.StopTimer(uecontext.TimerT3489)
		candidate.AttachStep = uecontext.AttachStepProcessingInitialESMInformation
		return true
	})
	if !ok {
		return
	}
	defer release()
	owner.Lock()
	exhausted := info.Attempts >= initialESMInformationMaxAttempts
	if !exhausted {
		info.Attempts++
	}
	owner.Unlock()
	if exhausted {
		log.Warn("s1ap: initial Attach ESM Information Response timed out", zap.Uint8("pti", info.PTI))
		s.abortInitialAttachESMInformation(owner, info, initialESMInformationNotReceived, uecontext.AttachStepProcessingInitialESMInformation, log)
		return
	}
	if err := s.sendInitialAttachESMInformationRequest(owner, info, log); err != nil {
		s.abortInitialAttachESMInformation(owner, info, esm.ESMCauseProtocolError, uecontext.AttachStepProcessingInitialESMInformation, log)
	}
}

func (s *Server) abortInitialAttachESMInformation(ue *uecontext.Context, info *uecontext.InitialAttachESMInformation, cause uint8, expectedStep uint8, log *zap.Logger) {
	ue.Lock()
	if !initialESMInformationCurrentLocked(ue, info) || ue.AttachStep != expectedStep {
		ue.Unlock()
		return
	}
	ue.StopTimer(uecontext.TimerT3489)
	ue.InitialESMInformation = nil
	ue.AttachStep = uecontext.AttachStepNone
	ue.Unlock()
	reject := emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esm.EncodePDNConnectivityReject(info.PTI, cause))
	if err := s.sendProtectedNAS(ue, reject, "initial Attach ESM Information failure"); err != nil {
		log.Warn("s1ap: initial Attach ESM failure could not be delivered", zap.Error(err))
	}
	s.removeUEContext(ue)
}

// A true handled result consumes even a mismatched/unprotected initial response,
// so it can never fall through to the standalone PendingPDN procedure.
func (s *Server) handleInitialAttachESMInformationResponse(ue *uecontext.Context, resp *esm.ESMInformationResponse, securityHeader uint8, log *zap.Logger) (bool, error) {
	ue.Lock()
	info := ue.InitialESMInformation
	if info == nil {
		ue.Unlock()
		return false, nil
	}
	initialPending := initialESMInformationCurrentLocked(ue, info)
	ue.Unlock()
	if !initialPending {
		return true, nil
	}
	if securityHeader != emm.SecurityHeaderIntegrityProtected && securityHeader != emm.SecurityHeaderIntegrityAndCipher {
		return true, fmt.Errorf("initial ESM Information Response requires established NAS integrity protection")
	}
	// Wait for any submitted request's exact egress commit, then claim the
	// response before another request can encode or enter the FIFO. This also
	// accepts the first response in the post-egress/pre-timer-arm interval.
	ue.S1ProcedureDispatchMu.Lock()
	owner, _, release, ok := s.beginAsyncUEOperation(ue.MMEUES1APID, "initial-esm-information-response", func(candidate *uecontext.Context) bool {
		if candidate != ue || !initialESMInformationCurrentLocked(candidate, info) ||
			(candidate.AttachStep != uecontext.AttachStepWaitingInitialESMInformation && candidate.AttachStep != uecontext.AttachStepProcessingInitialESMInformation) ||
			resp.ProcedureTransactionID != info.PTI || resp.EPSBearerID != 0 {
			return false
		}
		candidate.AttachStep = uecontext.AttachStepProcessingInitialESMInformationResponse
		candidate.StopTimer(uecontext.TimerT3489)
		return true
	})
	ue.S1ProcedureDispatchMu.Unlock()
	if !ok {
		return true, nil
	}
	defer release()
	owner.Lock()
	requestedAPN := info.RequestedAPN
	if resp.APN != "" {
		requestedAPN = resp.APN
	}
	if requestedAPN == "" {
		requestedAPN = owner.APN
	}
	apn, cfg, authorized := canonicalizeRequestedAPN(requestedAPN, owner)
	if !authorized {
		owner.Unlock()
		s.abortInitialAttachESMInformation(owner, info, esm.ESMCauseMissingOrUnknownAPN, uecontext.AttachStepProcessingInitialESMInformationResponse, log)
		return true, nil
	}
	if missing := validateSubscriberAPNPolicy(&cfg); len(missing) != 0 {
		owner.Unlock()
		log.Warn("s1ap: initial Attach ESM APN policy incomplete", zap.Strings("missing_fields", missing))
		s.abortInitialAttachESMInformation(owner, info, esm.ESMCauseServiceOptionNotSupported, uecontext.AttachStepProcessingInitialESMInformationResponse, log)
		return true, nil
	}
	owner.APN = apn
	if len(resp.PCO) > 0 {
		owner.PCO = append([]byte(nil), resp.PCO...)
	}
	owner.InitialESMInformation = nil
	owner.AttachStep = uecontext.AttachStepProcessingULA
	log.Info("s1ap: initial Attach ESM Information Response accepted", zap.Uint8("pti", resp.ProcedureTransactionID), zap.String("apn", apn), zap.Int("pco_len", len(owner.PCO)))
	apnConfig := gateway.APNConfiguration{
		ContextIdentifier: cfg.ContextIdentifier, ServiceSelection: cfg.ServiceSelection,
		MIPHomeAgentAddress: cfg.MIPHomeAgentAddress, MIPHomeAgentHost: cfg.MIPHomeAgentHost,
		APNOIReplacement: cfg.APNOIReplacement, PDNGWAllocationType: cfg.PDNGWAllocationType,
		VPLMNAddressAllowed: cfg.VPLMNAddressAllowed, PDNType: cfg.PDNType, PDNTypePolicy: cfg.PDNTypePolicy,
		QCI: cfg.QCI, ARPPriority: cfg.ARPPriority, PreemptionCapability: cfg.PreemptionCapability,
		PreemptionVulnerability: cfg.PreemptionVulnerability, APNAMBRDown: cfg.APNAMBRDown, APNAMBRUp: cfg.APNAMBRUp,
	}
	s.continueInitialAttachLocked(owner, &apnConfig, log)
	return true, nil
}
