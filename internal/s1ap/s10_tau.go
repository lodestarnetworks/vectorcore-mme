// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"math"
	"net"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/gtpv2/s10"
	s11teid "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

// Resolve a unique configured old GUMMEI. Omitted PLMN means the local PLMN.
func (s *Server) resolveOldMME(guti *emm.GUTI) (string, bool) {
	if guti == nil {
		return "", false
	}
	address := ""
	for _, peer := range s.s10Cfg.Peers {
		if peer.MMEC != guti.MMEC || (peer.MMEGI != 0 && peer.MMEGI != guti.MMEGI) || peer.Address == "" {
			continue
		}
		mcc, mnc := peer.MCC, peer.MNC
		if mcc == "" && mnc == "" {
			mcc, mnc = s.nfCfg.MCC, s.nfCfg.MNC
		}
		plmn, err := ies.EncodePLMN(mcc, mnc)
		if err != nil || !bytes.Equal(plmn, guti.PLMN[:]) {
			continue
		}
		if address != "" && address != peer.Address {
			return "", false
		}
		address = peer.Address
	}
	return address, address != ""
}

// handleInterMMETAU is the new-MME goroutine for inter-MME TAU. tempUE is the
// freshly allocated context from handleIdleTAUMessage; this goroutine takes ownership.
func (s *Server) handleInterMMETAU(tempUE *uecontext.Context, oldGUTI *emm.GUTI,
	peerAddr string, tai *ies.TAI, nasPDU []byte) {

	metrics.InterMMETAUTotal.WithLabelValues("attempt").Inc()

	tempUE.Lock()
	mmeUEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	log := s.log.With(
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("peer_mme", peerAddr),
		zap.String("procedure", "InterMMETAU"),
	)
	if !s.interMMETAUAllowed() {
		log.Warn("s10: inter-MME TAU is fail-closed in .21 pending exact S11 ownership")
		// EMM cause 10 explicitly tells the UE that its retained network
		// context is no longer usable and drives a clean Attach. Cause 17
		// would instead put TAU into T3411/T3402 retry backoff, which is the
		// wrong recovery policy for deliberately unsupported inter-MME
		// context transfer (3GPP TS 24.301, 5.5.3.2.5/5.5.3.2.6).
		s.sendTAUReject(mmeUEID, emm.CauseImplicitlyDetached)
		if err := s.releaseTemporaryS1Context(tempUE); err != nil {
			log.Warn("s10: failed to release unsupported inter-MME TAU context", zap.Error(err))
		}
		metrics.InterMMETAUTotal.WithLabelValues("unsupported").Inc()
		return
	}

	// Build Sender F-TEID: IP from our S10 local address; TEID is filled by SendContextRequest.
	localFTEID, err := s10.BuildSenderFTEID(s.s10.LocalAddr(), 0)
	if err != nil {
		log.Warn("s10: cannot build Sender F-TEID", zap.Error(err))
		s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	req := &s10.ContextRequest{
		OldGUTI:       *oldGUTI,
		SenderFTEID:   localFTEID,
		RawTAURequest: nasPDU,
	}

	ch, err := s.s10.SendContextRequest(peerAddr, req)
	if err != nil {
		log.Warn("s10: SendContextRequest failed", zap.Error(err))
		s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	var result s10.ContextResult
	select {
	case result = <-ch:
	case <-timer.C:
		log.Warn("s10: Context Request timed out")
		s.sendTAUReject(mmeUEID, emm.CauseImplicitlyDetached)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_timeout").Inc()
		return
	}

	if result.Err != nil {
		log.Warn("s10: Context Response error", zap.Error(result.Err))
		s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	resp := result.Resp
	if resp.Cause != gtpv2.CauseRequestAccepted {
		log.Warn("s10: Context Response rejected", zap.Uint8("cause", resp.Cause))
		s.sendTAUReject(mmeUEID, emm.CauseImplicitlyDetached)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	log.Info("s10: Context Response accepted", zap.String("imsi", resp.IMSI))
	s.importContextAndContinueTAU(tempUE, tai, peerAddr, resp, log)
}

// importContextAndContinueTAU fills tempUE from the Context Response and resumes the TAU flow.
// peerAddr is the old MME's "ip:port" (from peer config), used for the Context Acknowledge.
func (s *Server) importContextAndContinueTAU(tempUE *uecontext.Context, tai *ies.TAI,
	oldMMEAddr string, resp *s10.ContextResponse, log *zap.Logger) {

	mm := resp.MMContext
	pdn := resp.PDNConnection
	apn := mm.APN
	if apn == "" {
		apn = pdn.APN
	}
	importedPDN := &uecontext.PDNContext{
		APN: apn, UEIPv4: bytes.Clone(pdn.UEIPv4), UEIPv6: bytes.Clone(pdn.UEIPv6),
		NetworkPDNType: recoveryPDNType(pdn.PDNType, pdn.UEIPv4, pdn.UEIPv6),
	}
	if (ipv4OnlyIMSService(apn, 0) || ipv4OnlyIMSService(pdn.APN, 0)) && pdnHasIPv6(importedPDN) {
		log.Warn("s10: refusing imported IPv6 IMS/VoLTE session")
		tempUE.Lock()
		mmeUEID := tempUE.MMEUES1APID
		tempUE.Unlock()
		s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	// The first eleven restriction bits have corresponding S6a and S10
	// meanings. Later bits have different assignments in the two interfaces.
	imei, imeisv, equipmentOK := decodeS10Equipment(mm.MEI)
	if !equipmentOK || mm.AccessRestrictions > 0x07ff || mm.UsedAMBR != nil ||
		(mm.SubscribedAMBR != nil && (mm.SubscribedAMBR.UplinkKbps > math.MaxUint32/1000 || mm.SubscribedAMBR.DownlinkKbps > math.MaxUint32/1000)) {
		s.sendTAUReject(tempUE.MMEUES1APID, emm.CauseImplicitlyDetached)
		s.removeUEContext(tempUE)
		return
	}
	qos, err := gtpv2.ParseBearerQoS(pdn.BearerQoS)
	if err != nil || pdn.APNAMBRUp > math.MaxUint32/1000 || pdn.APNAMBRDown > math.MaxUint32/1000 ||
		mm.IntAlg == 0 || mm.IntAlg > 2 || mm.EncAlg > 2 || qos.UplinkMBR != 0 || qos.DownlinkMBR != 0 || qos.UplinkGBR != 0 || qos.DownlinkGBR != 0 {
		s.sendTAUReject(tempUE.MMEUES1APID, emm.CauseImplicitlyDetached)
		s.removeUEContext(tempUE)
		return
	}
	// Derive NAS keys from the imported KASME.
	knasInt, knasEnc, err := security.DeriveNASKeys(mm.KASME, mm.IntAlg, mm.EncAlg)
	if err != nil {
		log.Error("s10: DeriveNASKeys failed after context import", zap.Error(err))
		tempUE.Lock()
		mmeUEID := tempUE.MMEUES1APID
		tempUE.Unlock()
		s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
		s.removeUEContext(tempUE)
		metrics.InterMMETAUTotal.WithLabelValues("ctx_not_found").Inc()
		return
	}

	tempUE.Lock()
	mmeUEID := tempUE.MMEUES1APID

	// Import security context.
	tempUE.IMEI, tempUE.IMEISV = imei, imeisv
	tempUE.AccessRestrictionData = gateway.AccessRestrictionData(mm.AccessRestrictions)
	if mm.SubscribedAMBR != nil {
		tempUE.UEAMBRUp = mm.SubscribedAMBR.UplinkKbps * 1000
		tempUE.UEAMBRDown = mm.SubscribedAMBR.DownlinkKbps * 1000
	}
	tempUE.NASKSI = mm.KSI
	tempUE.UENetworkCapability = append([]byte(nil), mm.UENetworkCapability...)
	tempUE.MSNetworkCapability = append([]byte(nil), mm.MSNetworkCapability...)
	tempUE.KASME = make([]byte, len(mm.KASME))
	copy(tempUE.KASME, mm.KASME)
	tempUE.KNASint = knasInt
	tempUE.KNASenc = knasEnc
	tempUE.IntAlg = mm.IntAlg
	tempUE.EncAlg = mm.EncAlg
	tempUE.ULNASCount = security.NASCount(mm.ULNASCount)
	tempUE.DLNASCount = security.NASCount(mm.DLNASCount)
	if len(mm.NH) == 32 {
		tempUE.NH = make([]byte, 32)
		copy(tempUE.NH, mm.NH)
	}
	tempUE.NCC = mm.NCC
	tempUE.MSISDN = mm.MSISDN
	tempUE.APN = mm.APN

	// Import bearer context.
	tempUE.DefaultEBI = pdn.EBI
	tempUE.SGWC_TEID = pdn.SGWC_FTEID.TEID
	tempUE.SGWC_IP = bytes.Clone(pdn.SGWC_FTEID.IP)
	tempUE.SGWU_TEID = pdn.SGWU_FTEID.TEID
	tempUE.SGWU_IP = bytes.Clone(pdn.SGWU_FTEID.IP)
	tempUE.ENBU_TEID = 0
	tempUE.ENBU_IP = nil
	tempUE.UEIPv4 = append(net.IP(nil), pdn.UEIPv4...)
	tempUE.UEIPv6 = append(net.IP(nil), pdn.UEIPv6...)
	tempUE.IPv6PrefixLength = pdn.IPv6PrefixLength
	tempUE.NetworkPDNType = recoveryPDNType(pdn.PDNType, pdn.UEIPv4, pdn.UEIPv6)
	if pdn.APN != "" && tempUE.APN == "" {
		tempUE.APN = pdn.APN
	}

	tempUE.SGWAddress = net.JoinHostPort(pdn.SGWC_FTEID.IP.String(), "2123")
	importedPDN.SGWAddress = tempUE.SGWAddress
	importedPDN.SGWC_TEID = pdn.SGWC_FTEID.TEID
	importedPDN.SGWC_IP = bytes.Clone(pdn.SGWC_FTEID.IP)
	importedPDN.SGWU_TEID = pdn.SGWU_FTEID.TEID
	importedPDN.SGWU_IP = bytes.Clone(pdn.SGWU_FTEID.IP)
	importedPDN.ConfirmedPGWTEID = pdn.PGWC_FTEID.TEID
	importedPDN.ConfirmedPGWControl = bytes.Clone(pdn.PGWC_FTEID.IP)
	importedPDN.ConfirmedPGWUserTEID = pdn.PGWU_FTEID.TEID
	importedPDN.ConfirmedPGWUser = bytes.Clone(pdn.PGWU_FTEID.IP)
	importedPDN.APNAMBRUp = pdn.APNAMBRUp * 1000
	importedPDN.APNAMBRDown = pdn.APNAMBRDown * 1000
	importedPDN.APNRestriction = copyS10Octet(pdn.APNRestriction)
	importedPDN.SelectionMode = copyS10Octet(pdn.SelectionMode)
	importedPDN.IPv6PrefixLength = pdn.IPv6PrefixLength
	importedPDN.DefaultEBI = pdn.EBI
	importedPDN.QCI = qos.QCI
	importedPDN.ARPPriority = qos.PriorityLevel
	importedPDN.PreemptionCapability = qos.PreemptionCapability
	importedPDN.PreemptionVulnerability = qos.PreemptionVulnerability
	importedPDN.NASAccepted = true
	importedPDN.State = "active"
	tempUE.PDNs[apn] = importedPDN
	// Store S10 transient state for the Context Acknowledge after ULA (if S6a enabled).
	tempUE.S10OldMMEAddr = oldMMEAddr
	tempUE.S10OldMMETEID = resp.SenderFTEID.TEID

	// Update TAI. IsNBIoT must be set here too (not just in
	// applyS1APLocationToUELocked) — this inter-MME TAU import path sets TAI
	// directly rather than going through that helper, and the new-MME's own
	// NB-IoT/LTE-M restriction checks in HandleULAResultWithSubscriberProfile
	// depend on it.
	if tai != nil {
		tempUE.IsNBIoT = s.isNBIoTTAI(tai.MCC, tai.MNC, tai.TAC)
	}
	if emmTAI := taiFromIE(tai); emmTAI != nil {
		tempUE.TAI = emmTAI
	}
	tempUE.SetEMMState(emm.StateTrackingAreaUpdating)
	// Mark connected: the Initial UE Message opened an S1 association for this TAU.
	// Without ECMConnected, handleDisconnect skips this UE and leaks the S11 session.
	tempUE.SetECMState(emm.ECMConnected)
	tempUE.Unlock()

	// Register by IMSI.
	s.ueManager.UpdateIMSI(tempUE, resp.IMSI)

	// Allocate a new GUTI for this MME if an allocator is available.
	if s.gutiAlloc != nil {
		newGUTI := s.gutiAlloc.Allocate()
		s.ueManager.UpdateGUTI(tempUE, newGUTI)
		tempUE.Lock()
		tempUE.GUTI = newGUTI
		tempUE.Unlock()
	}

	log.Info("s10: UE context imported", zap.String("imsi", resp.IMSI),
		zap.Uint32("mme_ue_id", mmeUEID))

	// If S6a is a real client, send ULR and wait for ULA before completing TAU.
	_, s6aNoop := s.s6a.(NoopS6aClient)
	if !s6aNoop {
		tempUE.Lock()
		tempUE.AttachStep = uecontext.AttachStepWaitingULAInterMMETAU
		tempUE.Unlock()

		if err := s.sendULRForUE(tempUE); err != nil {
			log.Error("s10: SendULR after context import failed", zap.Error(err))
			s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
			_ = s.s10.SendContextAcknowledge(oldMMEAddr, resp.SenderFTEID.TEID,
				gtpv2.CauseRequestDenied)
			s.removeUEContext(tempUE)
			metrics.InterMMETAUTotal.WithLabelValues("ulr_error").Inc()
		}
		return
	}

	// S6a disabled: complete TAU immediately.
	s.finishInterMMETAU(tempUE, log, oldMMEAddr, resp.SenderFTEID.TEID)
}

// finishInterMMETAU requests a control-plane transfer. The radio path on the
// old site is never sent to the gateway by an idle tracking-area update.
func (s *Server) finishInterMMETAU(ue *uecontext.Context, log *zap.Logger, oldPeer string, oldTEID uint32) {
	if log == nil {
		log = s.log
	}
	owner, req, err := s.publishInterMMETAUMBR(ue, s11teid.AllocateTEID(), oldPeer, oldTEID)
	if err != nil {
		log.Warn("s10: idle gateway transfer not admitted", zap.Error(err))
		return
	}
	if err := s.s11.SendMBR(owner.MMEUEID, req); err != nil {
		s.HandleMBRResult(owner.MMEUEID, owner.CorrelationID, nil, err)
	}
}

// Called only for the exact correlated peer, tunnel, UE and radio generation.
// Silence on an ambiguous gateway result prevents the old MME from treating a
// timeout as authority to discard the only copy of the subscriber state.
func (s *Server) finishInterMMEGatewayResult(owner *pendingProcedureModifyBearer, accepted bool, callbackErr error) {
	if !accepted || callbackErr != nil {
		metrics.InterMMETAUTotal.WithLabelValues("s11_error").Inc()
		return
	}
	ue, _, release, ok := s.beginAsyncUEOperation(owner.MMEUEID, "inter-mme-gateway-result", func(candidate *uecontext.Context) bool {
		return candidate == owner.UE && candidate.S1BindingGeneration == owner.BindingGeneration &&
			candidate.LocalS11TEID == owner.MMES11TEID && candidate.S10OldMMEAddr == owner.OldMMEPeer &&
			candidate.S10OldMMETEID == owner.OldMMETEID && candidate.EMMState == emm.StateTrackingAreaUpdating
	})
	if !ok {
		return
	}
	defer release()
	if err := s.sendTAUAcceptWithGUTIReallocation(ue, s.log, "inter_mme_tau"); err != nil {
		s.log.Warn("s10: TAU Accept could not be sent after gateway transfer", zap.Error(err))
		return
	}
	if err := s.s10.SendContextAcknowledge(owner.OldMMEPeer, owner.OldMMETEID, gtpv2.CauseRequestAccepted); err != nil {
		s.log.Warn("s10: transfer acknowledgement could not be sent", zap.Error(err))
		return
	}
	metrics.AttachedUEs.Inc()
	ue.Lock()
	if ue.S10OldMMEAddr == owner.OldMMEPeer && ue.S10OldMMETEID == owner.OldMMETEID {
		ue.S10OldMMEAddr = ""
		ue.S10OldMMETEID = 0
	}
	step := ue.AttachStep
	ue.Unlock()
	if step == uecontext.AttachStepNone {
		s.sendPostTAUEMMInformation(ue, s.log)
	}
	s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	metrics.InterMMETAUTotal.WithLabelValues("success").Inc()
}

// HandleContextRequest implements ContextRequestHandler (old MME role).
// It finds the UE by the GUTI decoded from the TAU Request and returns the context.
func (s *Server) HandleContextRequest(srcAddr string, req *s10.ContextRequest) (
	*s10.ContextResponse, uint32, bool) {

	if !s.interMMETAUAllowed() {
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	return s.prepareContextExport(srcAddr, req)
}

// prepareContextExport verifies the complete UE request before copying any key
// material. The transport separately restricts peers and binds the transaction.
func (s *Server) prepareContextExport(srcAddr string, req *s10.ContextRequest) (*s10.ContextResponse, uint32, bool) {
	log := s.log.With(zap.String("src", srcAddr), zap.String("role", "old_mme"))
	if req == nil {
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	gutiStr := uecontext.SerialiseGUTI(&req.OldGUTI)
	ue, ok := s.ueManager.GetByGUTI(gutiStr)
	if !ok {
		log.Warn("s10: UE not found by GUTI", zap.String("guti", gutiStr))
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}

	lease, admitted := s.ueManager.AcquireOperationLifetime(ue)
	if !admitted {
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	defer lease.Release()
	ue.Lock()
	count, verified := verifiedS10TAUCountLocked(ue, req)
	if !verified {
		ue.Unlock()
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	primary := ue.PDNs[ue.APN]
	if primary == nil || len(ue.PDNs) != 1 || primary.State != "active" || primary.APN != ue.APN || primary.DefaultEBI != ue.DefaultEBI ||
		primary.NetworkPDNType != ue.NetworkPDNType || !primary.UEIPv4.Equal(ue.UEIPv4) || !primary.UEIPv6.Equal(ue.UEIPv6) || primary.IPv6PrefixLength != ue.IPv6PrefixLength ||
		ue.Roaming.IsRoaming || primary.LogicalPGWInterface == uecontext.LogicalPGWInterfaceS8 || primary.APNOIReplacement != "" || ue.SubscriberAPNOIReplacement != "" ||
		primary.SGWC_TEID != ue.SGWC_TEID || !primary.SGWC_IP.Equal(ue.SGWC_IP) || primary.SGWU_TEID != ue.SGWU_TEID || !primary.SGWU_IP.Equal(ue.SGWU_IP) ||
		primary.APNAMBRUp%1000 != 0 || primary.APNAMBRDown%1000 != 0 ||
		primary.ConfirmedPGWTEID == 0 || primary.ConfirmedPGWUserTEID == 0 ||
		primary.ConfirmedPGWControl.To4() == nil || primary.ConfirmedPGWUser.To4() == nil ||
		(ipv4OnlyIMSService(ue.APN, primary.QCI) && pdnHasIPv6(primary)) {
		ue.Unlock()
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	// Do not silently truncate a session, equipment identity or a policy
	// that this single-PDN export profile cannot reconstruct at its peer.
	mei, equipmentOK := encodeS10Equipment(ue.IMEI, ue.IMEISV)
	if !equipmentOK || s10.ValidateTransferIdentities(imsi, ue.MSISDN) != nil || !ue.SGWC_IP.To4().IsGlobalUnicast() || ue.SGWC_TEID == 0 || ue.AuthChallengeUnconfirmed || ue.PendingPDN != nil || len(ue.PendingERABProcedures) != 0 ||
		ue.TAUCompletePending || ue.SGsState == uecontext.SGsUEAssociated || ue.SGsState == uecontext.SGsUELAUpdateRequested ||
		ue.SMSRegistrationState == uecontext.SMSRegistrationPending || ue.SMSRegistrationState == uecontext.SMSRegistrationRegistered ||
		len(ue.DedicatedBearers) > 0 || len(ue.PendingBearerTransactions) > 0 || ue.AccessRestrictionData > 0x07ff || ue.S1ResetPending || ue.S1ReleasePending || ue.S1DisconnectPending || ue.S1TerminalRemovalPending {
		ue.Unlock()
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	var subscribed *gtpv2.MMContextAMBR
	if ue.UEAMBRUp != 0 || ue.UEAMBRDown != 0 {
		if ue.UEAMBRUp%1000 != 0 || ue.UEAMBRDown%1000 != 0 {
			ue.Unlock()
			return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
		}
		subscribed = &gtpv2.MMContextAMBR{UplinkKbps: ue.UEAMBRUp / 1000, DownlinkKbps: ue.UEAMBRDown / 1000}
	}
	resp := &s10.ContextResponse{
		Cause: gtpv2.CauseRequestAccepted,
		IMSI:  imsi,
		MMContext: gtpv2.MMContextParams{
			MEI:                 mei,
			AccessRestrictions:  uint16(ue.AccessRestrictionData),
			SubscribedAMBR:      subscribed,
			IntAlg:              ue.IntAlg,
			EncAlg:              ue.EncAlg,
			NCC:                 ue.NCC,
			KSI:                 ue.NASKSI,
			UENetworkCapability: append([]byte(nil), ue.UENetworkCapability...),
			MSNetworkCapability: append([]byte(nil), ue.MSNetworkCapability...),
			ULNASCount:          count,
			DLNASCount:          uint32(ue.DLNASCount),
			KASME:               append([]byte(nil), ue.KASME...),
			NH:                  append([]byte(nil), ue.NH...),
			MSISDN:              ue.MSISDN,
			APN:                 ue.APN,
		},
		PDNConnection: gtpv2.PDNParams{
			EBI: ue.DefaultEBI,
			SGWC_FTEID: gtpv2.FTEID{
				InterfaceType: gtpv2.IFTypeS11S4SGW,
				TEID:          ue.SGWC_TEID,
				IP:            bytes.Clone(ue.SGWC_IP),
			},
			SGWU_FTEID: gtpv2.FTEID{
				InterfaceType: gtpv2.IFTypeS1USGW,
				TEID:          ue.SGWU_TEID,
				IP:            bytes.Clone(ue.SGWU_IP),
			},
			PGWC_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS5S8PGWC, TEID: primary.ConfirmedPGWTEID, IP: bytes.Clone(primary.ConfirmedPGWControl)},
			PGWU_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS5S8PGWU, TEID: primary.ConfirmedPGWUserTEID, IP: bytes.Clone(primary.ConfirmedPGWUser)},
			BearerQoS:  gtpv2.EncodeBearerQoS(primary.QCI, primary.ARPPriority, primary.PreemptionCapability, primary.PreemptionVulnerability).Value,
			APNAMBRUp:  primary.APNAMBRUp / 1000, APNAMBRDown: primary.APNAMBRDown / 1000,
			SelectionMode: copyS10Octet(primary.SelectionMode), APNRestriction: copyS10Octet(primary.APNRestriction),
			PDNType:          recoveryPDNType(ue.NetworkPDNType, ue.UEIPv4, ue.UEIPv6),
			UEIPv4:           append(net.IP(nil), ue.UEIPv4...),
			UEIPv6:           append(net.IP(nil), ue.UEIPv6...),
			IPv6PrefixLength: ue.IPv6PrefixLength,
			APN:              ue.APN,
		},
	}
	if _, err := gtpv2.EncodePDNConnection(resp.PDNConnection); err != nil {
		ue.Unlock()
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	if _, err := gtpv2.EncodeMMContext(resp.MMContext); err != nil {
		ue.Unlock()
		return &s10.ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	ue.ULNASCount = security.NASCount(count)
	ue.Unlock()

	log.Info("s10: sending Context Response", zap.String("imsi", imsi), zap.Uint32("mme_ue_id", mmeUEID))
	metrics.S10MessagesTotal.WithLabelValues("ctx_response", "prepared").Inc()
	return resp, mmeUEID, true
}

// HandleContextAcknowledge implements ContextRequestHandler (old MME role).
// On successful acknowledge: release S1 connection if connected and remove the UE locally.
// The S11 bearer is NOT deleted — the new MME now owns it.
func (s *Server) HandleContextAcknowledge(mmeUEID uint32, cause uint8) {
	if !s.interMMETAUAllowed() {
		return
	}
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("cause", cause))

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s10: HandleContextAcknowledge: UE not found")
		return
	}

	if cause != gtpv2.CauseRequestAccepted {
		// New MME aborted the transfer — leave the UE in place.
		log.Warn("s10: Context Acknowledge denied, keeping local UE context")
		return
	}

	ue.Lock()
	enbAddr := ue.ENBGlobalID
	associationEpoch := ue.S1AssociationEpoch
	enbUEID := ue.ENBS1APID
	ecmState := ue.ECMState
	wasAttached := ue.EMMState == emm.StateRegistered
	imsi := ue.IMSI
	ue.StopAllTimers()
	// Zero SGWC_TEID so sendDeleteSession is a no-op if accidentally invoked.
	ue.SGWC_TEID = 0
	ue.Unlock()

	log.Info("s10: context transferred, releasing local S1 context", zap.String("imsi", imsi))

	// Release the S1 signalling connection if the UE was ECM-CONNECTED.
	if ecmState == emm.ECMConnected && enbAddr != "" {
		if err := s.sendUEContextReleaseCommandCauseOnAssociation(enbAddr, associationEpoch, mmeUEID, enbUEID,
			ies.CauseGroupNAS, ies.CauseNASDetach); err != nil {
			log.Warn("s10: exact transferred-context Release Command failed",
				zap.Uint64("association_epoch", associationEpoch), zap.Error(err))
		}
	}

	// Remove from all manager indexes. Do NOT send a Delete Session Request —
	// the S11 bearer is transferred to the new MME, not torn down.
	s.removeUEContext(ue)
	if wasAttached {
		metrics.AttachedUEs.Dec()
	}
}

func copyS10Octet(v *uint8) *uint8 {
	if v == nil {
		return nil
	}
	n := *v
	return &n
}

// verifiedS10TAUCountLocked returns the next authenticated uplink counter. An
// unauthenticated NAS body or the outer GUTI alone cannot authorize export.
func verifiedS10TAUCountLocked(ue *uecontext.Context, req *s10.ContextRequest) (uint32, bool) {
	if ue.GUTI == nil || *ue.GUTI != req.OldGUTI || ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle ||
		ue.IntAlg == 0 || ue.NASKSI > 6 || len(ue.KNASint) != 16 || len(ue.KASME) != 32 || len(req.RawTAURequest) < 8 {
		return 0, false
	}
	wire := req.RawTAURequest
	header, pd, err := emm.DecodeSecurityHeader(wire)
	if err != nil || pd != emm.PDEPSMobilityMgmt || (header != emm.SecurityHeaderIntegrityProtected && header != emm.SecurityHeaderIntegrityAndCipher) {
		return 0, false
	}
	last := uint32(ue.ULNASCount)
	count := (last & 0xffff00) | uint32(wire[5])
	if count <= last {
		count += 256
	}
	if count <= last || count > 0xffffff {
		return 0, false
	}
	decoded, err := nas.Decode(wire, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, count)
	if err != nil || decoded.Plain[0] != emm.PDEPSMobilityMgmt || decoded.MsgType != emm.MsgTrackingAreaUpdateRequest {
		return 0, false
	}
	tau, err := emm.DecodeTAURequest(decoded.Inner)
	if err != nil || tau.OldGUTI == nil || *tau.OldGUTI != req.OldGUTI || tau.NASKeySetIdentifier != ue.NASKSI || decoded.Inner[0]&0x80 != 0 {
		return 0, false
	}
	if tau.ActiveFlag || (tau.EPSUpdateType != emm.EPSUpdateTypeTA && tau.EPSUpdateType != emm.EPSUpdateTypePeriodic) || tau.AdditionalUpdateType != nil || (tau.EPSBearerStatus != nil && tau.EPSBearerStatus.Bitmap != 1<<ue.DefaultEBI) {
		return 0, false
	}
	return count, true
}
