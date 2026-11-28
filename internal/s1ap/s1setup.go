// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/peertracker"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

func (s *Server) handleS1SetupRequest(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	start := time.Now()
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	log := s.log.With(zap.String("remote", remoteAddr), zap.String("procedure", "S1Setup"))

	// Extract mandatory IEs
	var globalENBID *ies.GlobalENBID
	var enbName string
	var supportedTAs []SupportedTA
	var supportedTAsPresent bool
	var defaultPagingDRXPresent bool

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEGlobal_ENB_ID:
			g, err := ies.DecodeGlobalENBID(ie.Value)
			if err != nil {
				log.Error("s1ap: GlobalENBID decode error", zap.Error(err))
				s.sendS1SetupFailure(remoteAddr, p, ies.CauseGroupProtocol, ies.CauseProtocolTransferSyntaxError,
					criticalityDiagnosticItem{Criticality: aper.CriticalityReject, IEID: pdu.IEGlobal_ENB_ID, TypeOfError: typeOfErrorNotUnderstood},
				)
				return
			}
			globalENBID = &g

		case pdu.IEeNBname:
			// VisibleString (optional) — raw APER encoded, just extract if we can
			r := aper.NewBitReader(ie.Value)
			name, err := aper.DecodeVisibleStringExt(r, 1, 150)
			if err == nil {
				enbName = name
			}

		case pdu.IESupportedTAs:
			decoded, err := decodeSupportedTAsStrict(ie.Value)
			if err != nil {
				log.Warn("s1ap: SupportedTAs decode error",
					zap.Error(err),
					zap.String("supported_tas_hex", hex.EncodeToString(ie.Value)))
				s.sendS1SetupFailure(remoteAddr, p, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage,
					criticalityDiagnosticItem{Criticality: aper.CriticalityReject, IEID: pdu.IESupportedTAs, TypeOfError: typeOfErrorNotUnderstood},
				)
				return
			}
			supportedTAs = decoded
			supportedTAsPresent = true
		case pdu.IEDefaultPagingDRX:
			if _, err := ies.DecodePagingDRX(ie.Value); err != nil {
				log.Error("s1ap: DefaultPagingDRX decode error", zap.Error(err))
				s.sendS1SetupFailure(remoteAddr, p, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage,
					criticalityDiagnosticItem{Criticality: aper.CriticalityIgnore, IEID: pdu.IEDefaultPagingDRX, TypeOfError: typeOfErrorNotUnderstood},
				)
				return
			}
			defaultPagingDRXPresent = true
		}
	}

	if globalENBID == nil || !supportedTAsPresent || !defaultPagingDRXPresent {
		log.Warn("s1ap: S1Setup missing mandatory IE",
			zap.Bool("global_enb_id_present", globalENBID != nil),
			zap.Bool("supported_tas_present", supportedTAsPresent),
			zap.Bool("default_paging_drx_present", defaultPagingDRXPresent))
		diagItems := make([]criticalityDiagnosticItem, 0, 3)
		if globalENBID == nil {
			diagItems = append(diagItems, criticalityDiagnosticItem{Criticality: aper.CriticalityReject, IEID: pdu.IEGlobal_ENB_ID, TypeOfError: typeOfErrorMissing})
		}
		if !supportedTAsPresent {
			diagItems = append(diagItems, criticalityDiagnosticItem{Criticality: aper.CriticalityReject, IEID: pdu.IESupportedTAs, TypeOfError: typeOfErrorMissing})
		}
		if !defaultPagingDRXPresent {
			diagItems = append(diagItems, criticalityDiagnosticItem{Criticality: aper.CriticalityIgnore, IEID: pdu.IEDefaultPagingDRX, TypeOfError: typeOfErrorMissing})
		}
		s.sendS1SetupFailure(remoteAddr, p, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError, diagItems...)
		return
	}
	acceptedTAs := s.acceptedSupportedTAs(supportedTAs)
	if len(acceptedTAs) == 0 {
		log.Warn("s1ap: S1 Setup rejected: no served Broadcast PLMN/TAI",
			zap.String("global_enb_id", globalENBID.Serialise()),
			zap.Any("advertised_tais", topologySummary(supportedTAs)),
			zap.String("rejection_cause", "misc:unknown-PLMN"))
		// TS 36.413 CauseMisc explicitly defines unknown-PLMN. It has no
		// "unknown TAI" alternative, so a TAC-only mismatch is not fabricated.
		s.sendS1SetupFailure(remoteAddr, p, ies.CauseGroupMisc, ies.CauseMiscUnknownPLMN)
		return
	}

	log = log.With(
		zap.String("global_enb_id", globalENBID.Serialise()),
		zap.String("global_enb_plmn_raw", fmt.Sprintf("%02X%02X%02X", globalENBID.PLMNRaw[0], globalENBID.PLMNRaw[1], globalENBID.PLMNRaw[2])),
		zap.String("enb_name", enbName),
		zap.Any("advertised_tais", topologySummary(supportedTAs)),
		zap.Any("accepted_tais", topologySummary(acceptedTAs)),
	)
	log.Info("s1ap: S1 Setup Request")

	// Register the eNB connection
	enb := &ENBContext{
		GlobalENBID:      *globalENBID,
		ENBName:          enbName,
		SupportedTAs:     supportedTAs,
		AcceptedTAs:      acceptedTAs,
		RemoteAddr:       remoteAddr,
		AssociationEpoch: associationEpoch,
		SetupComplete:    true,
	}
	if s.preS1SetupCommit != nil {
		s.preS1SetupCommit(remoteAddr, associationEpoch)
	}
	// We need a Conn — but in handleMessage we only have remoteAddr.
	// The Conn is created during the SCTP accept loop. For now, we'll wire this up
	// in the SCTP layer by having the server also act as a send dispatcher.
	if !s.storeENBIfAssociationCurrent(remoteAddr, associationEpoch, enb) {
		log.Info("s1ap: stale S1 Setup dropped after same-remote association replacement",
			zap.Uint64("association_epoch", associationEpoch))
		return
	}
	if s.postS1SetupENBStore != nil {
		s.postS1SetupENBStore(remoteAddr, associationEpoch)
	}

	tasJSON := encodeSupportedTAsJSON(supportedTAs)
	now := time.Now().UTC()

	registration := peertracker.Peer{
		Name:         enbName,
		GlobalENBID:  globalENBID.Serialise(),
		SupportedTAs: string(tasJSON),
		RemoteAddr:   remoteAddr,
		Transport:    "sctp",
		LastSeen:     now,
	}
	if !s.publishENBTrackerIfCurrent(remoteAddr, associationEpoch, registration) {
		log.Info("s1ap: stale S1 Setup side effects dropped after association replacement",
			zap.Uint64("association_epoch", associationEpoch))
		return
	}

	// Persist eNB registration
	go func() {
		reg := &models.ENBRegistration{
			GlobalENBID:  globalENBID.Serialise(),
			ENBName:      enbName,
			SupportedTAs: string(tasJSON),
			RemoteAddr:   remoteAddr,
			LastSeen:     now.Format(time.RFC3339),
			LastModified: now.Format(time.RFC3339),
		}
		s.persistENBRegistrationIfCurrent(remoteAddr, associationEpoch, reg, log)
	}()

	// Build S1 Setup Response
	resp := pdu.Encode(&pdu.PDU{
		Type:          pdu.PDUTypeSuccessfulOutcome,
		ProcedureCode: pdu.ProcS1Setup,
		Criticality:   aper.CriticalityReject,
		Value:         pdu.EncodeProcedureIEContainer(s.buildS1SetupResponseIEs()),
	})
	if err := s.sendToAssociation(remoteAddr, associationEpoch, resp); err != nil {
		log.Warn("s1ap: S1 Setup Response submission failed",
			zap.Uint64("association_epoch", associationEpoch), zap.Error(err))
		_ = s.closeS1Association(remoteAddr, associationEpoch)
		return
	}

	log.Info("s1ap: sent S1 Setup Response",
		zap.Duration("duration", time.Since(start)))
	metrics.S1APMessagesTotal.WithLabelValues("S1Setup", "inbound", "success").Inc()
}

func (s *Server) enbRegistrationLock(remoteAddr string) *sync.Mutex {
	value, _ := s.enbRegistrationLocks.LoadOrStore(remoteAddr, &sync.Mutex{})
	return value.(*sync.Mutex)
}

// publishENBTrackerIfCurrent prevents a delayed S1Setup callback from
// overwriting peer metadata after a newer association at the same remote has
// become authoritative. The per-remote lock also orders this publication with
// the repository writer below without ever holding associationMu over I/O.
func (s *Server) publishENBTrackerIfCurrent(remoteAddr string, associationEpoch uint64, registration peertracker.Peer) bool {
	mu := s.enbRegistrationLock(remoteAddr)
	mu.Lock()
	defer mu.Unlock()
	if !s.associationIsCurrent(remoteAddr, associationEpoch) {
		return false
	}
	value, ok := s.enbs.Load(remoteAddr)
	if !ok || value.(*ENBContext).AssociationEpoch != associationEpoch {
		return false
	}
	s.enbTracker.Add(registration)
	metrics.S1APConnectedENBs.Set(float64(s.enbTracker.Count()))
	return true
}

func (s *Server) persistENBRegistrationIfCurrent(remoteAddr string, associationEpoch uint64, reg *models.ENBRegistration, log *zap.Logger) {
	mu := s.enbRegistrationLock(remoteAddr)
	mu.Lock()
	defer mu.Unlock()
	if !s.associationIsCurrent(remoteAddr, associationEpoch) {
		return
	}
	value, ok := s.enbs.Load(remoteAddr)
	if !ok || value.(*ENBContext).AssociationEpoch != associationEpoch {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.store.UpsertENBRegistration(ctx, reg); err != nil {
		log.Warn("s1ap: ENB registration store error", zap.Error(err))
	}
}

func encodeSupportedTAsJSON(tas []SupportedTA) string {
	if tas == nil {
		tas = []SupportedTA{}
	}
	b, err := json.Marshal(tas)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func (s *Server) buildS1SetupResponseIEs() []pdu.ProtocolIE {
	// ServedGUMMEIs (mandatory): list of GUMMEIs served by this MME
	// Global-MME-ID, ServedGroupIDs, ServedMMECs, ServedPLMNs
	gummeiValue := s.encodeServedGUMMEIs()
	ieList := make([]pdu.ProtocolIE, 0, 3)
	if s.nfCfg.MMEName != "" {
		w := aper.NewBitWriter()
		_ = aper.EncodeVisibleStringExt(w, s.nfCfg.MMEName, 1, 150)
		ieList = append(ieList, pdu.ProtocolIE{
			ID:          pdu.IEMMEname,
			Criticality: aper.CriticalityIgnore,
			Value:       w.Bytes(),
		})
	}
	ieList = append(ieList,
		pdu.ProtocolIE{
			ID:          pdu.IEServedGUMMEIs,
			Criticality: aper.CriticalityReject,
			Value:       gummeiValue,
		},
		pdu.ProtocolIE{
			ID:          pdu.IERelativeMMECapacity,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeRelativeMMECapacity(s.nfCfg.RelativeMMECapacity),
		},
	)
	return ieList
}

func (s *Server) encodeServedGUMMEIs() []byte {
	plmn, _ := ies.EncodePLMN(s.nfCfg.MCC, s.nfCfg.MNC)

	w := aper.NewBitWriter()
	// ServedGUMMEIs ::= SEQUENCE (SIZE (1..8)) OF ServedGUMMEIsItem
	_ = aper.EncodeConstrainedWholeNumber(w, 1, 1, 8)

	w.WriteBit(0) // ServedGUMMEIsItem SEQUENCE extension = 0
	w.WriteBit(0) // iE-Extensions absent

	// ServedPLMNs ::= SEQUENCE (SIZE (1..32)) OF OCTET STRING (SIZE (3))
	_ = aper.EncodeConstrainedWholeNumber(w, 1, 1, 32)
	_ = aper.EncodeOctetString(w, plmn, 3, 3)

	// ServedGroupIDs ::= SEQUENCE (SIZE (1..65535)) OF OCTET STRING (SIZE (2))
	_ = aper.EncodeConstrainedWholeNumber(w, 1, 1, 65535)
	_ = aper.EncodeOctetString(w, []byte{byte(s.nfCfg.MMEGI >> 8), byte(s.nfCfg.MMEGI)}, 2, 2)

	// ServedMMECs ::= SEQUENCE (SIZE (1..256)) OF OCTET STRING (SIZE (1))
	_ = aper.EncodeConstrainedWholeNumber(w, 1, 1, 256)
	_ = aper.EncodeOctetString(w, []byte{s.nfCfg.MMEC}, 1, 1)

	return w.Bytes()
}

func (s *Server) sendS1SetupFailure(remoteAddr string, p *pdu.PDU, group ies.CauseGroup, value uint8, items ...criticalityDiagnosticItem) {
	failureIEs := []pdu.ProtocolIE{
		{
			ID:          pdu.IECause,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeCause(group, value),
		},
		{
			ID:          pdu.IETimeToWait,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeTimeToWait(ies.TimeToWaitV10s),
		},
	}
	if p != nil && len(items) > 0 {
		failureIEs = append(failureIEs, pdu.ProtocolIE{
			ID:          pdu.IECriticalityDiagnostics,
			Criticality: aper.CriticalityIgnore,
			Value:       encodeCriticalityDiagnostics(p.ProcedureCode, p.Type, p.Criticality, items),
		})
	}
	resp := pdu.Encode(&pdu.PDU{
		Type:          pdu.PDUTypeUnsuccessfulOutcome,
		ProcedureCode: pdu.ProcS1Setup,
		Criticality:   aper.CriticalityReject,
		Value:         pdu.EncodeProcedureIEContainer(failureIEs),
	})
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	if err := s.sendToAssociation(remoteAddr, associationEpoch, resp); err != nil {
		s.log.Warn("s1ap: S1 Setup Failure submission failed",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch), zap.Error(err))
		_ = s.closeS1Association(remoteAddr, associationEpoch)
	}
	metrics.S1APMessagesTotal.WithLabelValues("S1Setup", "inbound", "error").Inc()
}

// handleReset handles an S1AP Reset message from an eNB.
func (s *Server) handleReset(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	log := s.log.With(zap.String("remote", remoteAddr), zap.String("procedure", "Reset"))
	associationEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	var causePresent bool
	var resetTypePresent bool
	var causeGroup ies.CauseGroup
	var causeValue uint8
	var decodedReset resetType
	resetTypeRawHex := ""
	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IECause:
			group, cause, err := ies.DecodeCause(ie.Value)
			if err != nil {
				log.Warn("s1ap: Reset Cause decode error", zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, 0, 0, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			causeGroup = group
			causeValue = cause
			causePresent = true
		case pdu.IEResetType:
			decoded, err := decodeResetType(ie.Value)
			if err != nil {
				log.Warn("s1ap: Reset ResetType decode error", zap.Error(err))
				s.sendErrorIndication(remoteAddr, p, 0, 0, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
				return
			}
			decodedReset = decoded
			resetTypeRawHex = hex.EncodeToString(ie.Value)
			resetTypePresent = true
		}
	}
	if !causePresent || !resetTypePresent {
		log.Warn("s1ap: Reset missing mandatory IE",
			zap.Bool("cause_present", causePresent),
			zap.Bool("reset_type_present", resetTypePresent))
		diagItems := make([]criticalityDiagnosticItem, 0, 2)
		if !causePresent {
			diagItems = append(diagItems, criticalityDiagnosticItem{Criticality: aper.CriticalityIgnore, IEID: pdu.IECause, TypeOfError: typeOfErrorMissing})
		}
		if !resetTypePresent {
			diagItems = append(diagItems, criticalityDiagnosticItem{Criticality: aper.CriticalityReject, IEID: pdu.IEResetType, TypeOfError: typeOfErrorMissing})
		}
		s.sendErrorIndication(remoteAddr, p, 0, 0, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError, diagItems...)
		return
	}
	log.Info("s1ap: Reset received",
		zap.String("reset_type", decodedReset.Kind.String()),
		zap.String("reset_type_raw_hex", resetTypeRawHex),
		zap.String("cause_group_name", ies.CauseGroupName(causeGroup)),
		zap.Uint8("cause_group", uint8(causeGroup)),
		zap.Uint8("cause", causeValue),
		zap.String("cause_name", ies.CauseName(causeGroup, causeValue)))
	var ackItems []resetConnectionItem
	if decodedReset.Kind == resetTypePartOfS1Interface {
		ackItems = make([]resetConnectionItem, 0, len(decodedReset.Items))
		for _, item := range decodedReset.Items {
			if item.HasMMEUEID || item.HasENBUEID {
				ackItems = append(ackItems, item)
			}
		}
	}
	ackIEs := []pdu.ProtocolIE(nil)
	if decodedReset.Kind == resetTypePartOfS1Interface && len(ackItems) != 0 {
		value, err := encodeResetAcknowledgeList(ackItems)
		if err != nil {
			log.Error("s1ap: Reset Acknowledge list encode error", zap.Error(err))
			s.sendErrorIndication(remoteAddr, p, 0, 0, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
			_ = s.closeS1Association(remoteAddr, associationEpoch)
			s.handleDisconnectedAssociationState(remoteAddr, associationEpoch)
			return
		}
		ackIEs = append(ackIEs, pdu.ProtocolIE{ID: pdu.IEUEAssociatedLogicalS1ConnectionListResAck, Criticality: aper.CriticalityIgnore, Value: value})
	}
	resp := pdu.BuildSuccessfulOutcome(pdu.ProcReset, aper.CriticalityReject, ackIEs)

	// TS 36.413 8.7.1.2.2 orders Reset processing as: abort every other
	// ongoing procedure for the indicated logical connection(s), release the
	// associated S1 resources and identifiers, then send Reset Acknowledge.
	// Publish each per-UE Reset gate before waiting for older callbacks. New
	// callbacks and all connectionless paging dispatches then fail admission.
	var completions []<-chan struct{}
	var partialReservations []s1TupleResetReservationHandle
	partialReservationsReleased := true
	releasePartialReservations := func() {
		if partialReservationsReleased {
			return
		}
		s.releasePartialResetReservationsAfterAck(partialReservations)
		partialReservationsReleased = true
	}
	defer releasePartialReservations()
	if decodedReset.Kind == resetTypeS1Interface {
		resetAdmissionToken, precedingReleaseCompletions, err := s.reserveS1AssociationResetAdmission(remoteAddr, associationEpoch)
		if err != nil {
			log.Error("s1ap: could not publish exact association Reset admission; terminalising exact association", zap.Error(err))
			_ = s.closeS1Association(remoteAddr, associationEpoch)
			s.handleDisconnectedAssociationState(remoteAddr, associationEpoch)
			return
		}
		defer s.releaseS1AssociationResetAdmission(remoteAddr, associationEpoch, resetAdmissionToken)
		if s.afterAssociationResetAdmission != nil {
			s.afterAssociationResetAdmission(remoteAddr, associationEpoch)
		}
		completions = append(completions, precedingReleaseCompletions...)
		s.abortS1ReplacementsForAssociationEpoch(remoteAddr, associationEpoch, "full-s1-reset")
		completions = append(completions, s.handleENBResetOnAssociation(remoteAddr, associationEpoch)...)
	} else {
		s.noteS1ReplacementIncomingReset(remoteAddr, associationEpoch, decodedReset.Items)
		partialWork := s.handlePartialENBResetForAck(remoteAddr, associationEpoch, decodedReset.Items)
		partialReservations = partialWork.reservations
		partialReservationsReleased = false
		completions = append(completions, partialWork.completions...)
	}
	if !s.waitForS1ResetCompletions(completions, s1ReplacementSCTPWriteTimeout) {
		log.Warn("s1ap: Reset cleanup did not quiesce before deadline; terminalising exact association")
		_ = s.closeS1Association(remoteAddr, associationEpoch)
		s.handleDisconnectedAssociationState(remoteAddr, associationEpoch)
		if decodedReset.Kind == resetTypePartOfS1Interface {
			releasePartialReservations()
			s.abortDeferredS1Replacements(remoteAddr, associationEpoch, "partial-reset-cleanup-timeout")
		}
		return
	}
	if s.beforeS1ResetAcknowledge != nil {
		s.beforeS1ResetAcknowledge(remoteAddr, associationEpoch)
	}
	if err := s.sendToAssociationConfirmed(remoteAddr, associationEpoch, resp, s1ReplacementSCTPWriteTimeout); err != nil {
		log.Warn("s1ap: Reset Acknowledge write failed after local release; terminalising exact association", zap.Error(err))
		_ = s.closeS1Association(remoteAddr, associationEpoch)
		s.handleDisconnectedAssociationState(remoteAddr, associationEpoch)
		if decodedReset.Kind == resetTypePartOfS1Interface {
			releasePartialReservations()
			s.abortDeferredS1Replacements(remoteAddr, associationEpoch, "partial-reset-ack-failed")
		}
		return
	}
	if decodedReset.Kind == resetTypePartOfS1Interface {
		releasePartialReservations()
		s.commitDeferredS1Replacements(remoteAddr, associationEpoch)
	}
}

func (s *Server) waitForS1ResetCompletions(completions []<-chan struct{}, timeout time.Duration) bool {
	if len(completions) == 0 {
		return true
	}
	if timeout <= 0 {
		return false
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for _, done := range completions {
		if done == nil {
			continue
		}
		select {
		case <-done:
		case <-deadline.C:
			return false
		}
	}
	return true
}

type s1ResetCompletion struct {
	ue                  *uecontext.Context
	remote              string
	epoch               uint64
	reason              string
	mmeID               uint32
	enbID               uint32
	imsi                string
	apn                 string
	emmState            emm.EMMState
	preserve            bool
	evict               bool
	skip                bool
	rollbackOldGUTI     *emm.GUTI
	rollbackPendingGUTI *emm.GUTI
	handoverCleanup     func()
	networkBearerFinals networkBearerTerminalFinals
}

func clearPendingS1ResetLocked(ue *uecontext.Context) {
	if ue.S1ResetDone != nil && !ue.S1ResetDoneSignalled {
		close(ue.S1ResetDone)
		ue.S1ResetDoneSignalled = true
	}
	ue.S1ResetPending = false
	ue.S1ResetRemote = ""
	ue.S1ResetAssociationEpoch = 0
	ue.S1ResetMMEID = 0
	ue.S1ResetENBID = 0
	ue.S1ResetENBIDUnknown = false
	ue.S1ResetReason = ""
	ue.S1ResetOtherRemote = ""
	ue.S1ResetOtherAssociationEpoch = 0
	ue.S1ResetOtherENBID = 0
	ue.S1ResetOtherENBIDUnknown = false
}

// pendingS1ResetEndpointLocked resolves either exact endpoint retained by an
// unfinished Reset. RABR may already have cleared both the authoritative S1
// tuple and the X2 reservation; repeated or opposite-endpoint Reset must still
// join the same completion instead of acknowledging outstanding cleanup.
// Caller holds ue.Lock().
func pendingS1ResetEndpointLocked(ue *uecontext.Context, remote string, epoch uint64, item resetConnectionItem) (uint32, bool) {
	if !ue.S1ResetPending || remote == "" || ue.S1ResetMMEID != ue.MMEUES1APID ||
		(item.HasMMEUEID && item.MMEUEID != ue.S1ResetMMEID) {
		return 0, false
	}
	if ue.S1ResetRemote == remote && ue.S1ResetAssociationEpoch == epoch &&
		(!item.HasENBUEID || (!ue.S1ResetENBIDUnknown && item.ENBUEID == ue.S1ResetENBID)) {
		return ue.S1ResetENBID, true
	}
	if ue.S1ResetOtherRemote == remote && ue.S1ResetOtherAssociationEpoch == epoch &&
		(!item.HasENBUEID || (!ue.S1ResetOtherENBIDUnknown && item.ENBUEID == ue.S1ResetOtherENBID)) {
		return ue.S1ResetOtherENBID, true
	}
	return 0, false
}

// abortPagingForS1ResetLocked invalidates every connectionless paging owner
// before Reset Acknowledge. Caller holds S1ProcedureDispatchMu and Context.mu
// (and normally replacementMu). Stopping a timer is not treated as proof that
// its callback has not started: generation/transaction state makes any such
// callback fail its exact revalidation when it later reaches the dispatch
// mutex.
func (s *Server) abortPagingForS1ResetLocked(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	if ue.PagingGeneration != ^uint64(0) {
		ue.PagingGeneration++
	}
	ue.GenericPagingActive = false
	ue.PagingAttempts = 0
	ue.StopTimer(uecontext.TimerT3413)
	ue.StopTimer(ddnPagingRetryTimerName)
	ue.StopTimer(ddnPagingTimeoutTimerName)
	if tx := ue.DDNPaging; tx != nil && !ddnPagingTerminal(tx.Status) {
		tx.Status = uecontext.DDNPagingFailed
		tx.FailureCause = gtpv2.CauseSystemFailure
		tx.FailureReason = "s1_reset"
		s.releaseDDNWakeS11OwnerLocked(tx)
	}
}

// applyPendingS1ResetLocked is called only under replacementMu -> UE after
// the last older UE-associated operation has left. S1ResetPending remains
// published while completeS1Reset performs bounded out-of-lock persistence,
// timer and S11 work; Reset Acknowledge waits for this completion channel.
func (s *Server) applyPendingS1ResetLocked(ue *uecontext.Context) *s1ResetCompletion {
	if ue == nil || !ue.S1ResetPending {
		return nil
	}
	completion := &s1ResetCompletion{
		ue: ue, remote: ue.S1ResetRemote, epoch: ue.S1ResetAssociationEpoch,
		reason: ue.S1ResetReason, mmeID: ue.MMEUES1APID, enbID: ue.S1ResetENBID,
		imsi: ue.IMSI, apn: ue.APN, emmState: ue.EMMState,
	}
	exact := ue.ENBGlobalID == ue.S1ResetRemote &&
		ue.S1AssociationEpoch == ue.S1ResetAssociationEpoch &&
		ue.MMEUES1APID == ue.S1ResetMMEID && ue.ENBS1APID == ue.S1ResetENBID
	if ue.HOState == uecontext.HOStatePreparing || ue.HOState == uecontext.HOStateExecuting {
		targetReset := ue.HOTargetENBAddr == ue.S1ResetRemote && ue.HOTargetAssociationEpoch == ue.S1ResetAssociationEpoch
		if targetReset || exact {
			source, sourceEpoch, sourceID := ue.HOSrcENBAddr, ue.HOSrcAssociationEpoch, ue.HOSrcENBS1APID
			target, targetEpoch := ue.HOTargetENBAddr, ue.HOTargetAssociationEpoch
			mmeID := ue.MMEUES1APID
			if !targetReset {
				completion.handoverCleanup = func() { s.releasePreparingHandover(target, targetEpoch, mmeID) }
			} else if ue.HOState == uecontext.HOStatePreparing {
				completion.handoverCleanup = func() {
					s.sendHandoverPrepFailureOnAssociation(source, sourceEpoch, mmeID, sourceID, ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
				}
			}
			ue.StopTimer("T_HO_PREP")
			ue.StopTimer("T_HO_EXEC")
			markUnsettledHandoverLocked(ue)
			clearHandoverStateLocked(ue)
			if targetReset && !exact {
				// The source still owns all gateway tunnels before Notify.
				completion.skip = true
				return completion
			}
		}
	}
	if !exact {
		completion.skip = true
		// A failed X2 cleanup can leave a terminal source context while Reset
		// names the former target. Reset still closes its barrier, but must not
		// swallow the terminal removal that the last admitted operation owns.
		completion.evict = ue.S1TerminalRemovalPending && !ue.S1TerminalAwaitReleaseComplete
		clearPendingS1ResetLocked(ue)
		return completion
	}
	// Publish exact immutable S11 finals before clearing the S1 tuple. Merely
	// stopping their timers would strand SGW retransmissions and leave the
	// transaction fence live after Reset Acknowledge.
	completion.networkBearerFinals = s.settlePendingNetworkBearerTransactionsLocked(ue, gtpv2.CauseSystemFailure)
	// RESET aborts every ongoing procedure for the affected logical S1
	// connection before its Acknowledge. StopAllTimers alone is insufficient
	// because an AfterFunc may already be runnable; these generations and
	// active flags make all default/dedicated T3485 callbacks fail exact claim.
	ue.CancelActivationTimers()
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		pdn.InitialERABAggregationPending = false
		pdn.InitialERABActivationNAS = nil
		pdn.InitialERABAggregationGeneration++
		ue.StopTimer(imsInitialERABAggregationTimerName(pdn.DefaultEBI))
		pdn.ModifyBearerGeneration++
		ue.StopTimer(imsModifyBearerTimerName(pdn.DefaultEBI))
		ue.StopTimer(imsModifyBearerSettleTimerName(pdn.DefaultEBI))
		ue.StopTimer(imsModifyBearerRetryTimerName(pdn.DefaultEBI))
	}
	ue.MobileReachableGeneration++
	ue.ImplicitDetachGeneration++
	ue.ImplicitDetachCleanupGeneration++
	ue.MobileReachableTimerActive = false
	ue.ImplicitDetachTimerActive = false
	ue.ImplicitDetachCleanupTimerActive = false
	ue.MobileReachableDeadline = time.Time{}
	ue.ImplicitDetachDeadline = time.Time{}
	ue.ImplicitDetachCleanupDeadline = time.Time{}
	ue.StopTimer(uecontext.TimerMobileReachable)
	ue.StopTimer(uecontext.TimerImplicitDetach)
	ue.StopTimer(uecontext.TimerImplicitDetachCleanup)
	if ue.SGsState == uecontext.SGsUELAUpdateRequested {
		ue.SGsLocationUpdateGeneration++
		ue.SGsState = uecontext.SGsUENull
		ue.SGsRejectCause = 0
		ue.StopTimer(sgsLocationUpdateTimerName)
	}
	if ue.TAUCompletePending || ue.GUTIReallocPending {
		completion.rollbackOldGUTI, completion.rollbackPendingGUTI = abortPendingTAUCompleteLocked(ue)
		if ue.AttachStep == uecontext.AttachStepWaitingTAUComplete {
			ue.AttachStep = uecontext.AttachStepNone
			ue.SetEMMState(emm.StateRegistered)
		}
	}
	completion.preserve = ue.EMMState == emm.StateRegistered ||
		ue.EMMState == emm.StateTrackingAreaUpdating ||
		ue.EMMState == emm.StateServiceRequestInitiated
	if !completion.preserve {
		ue.StopAllTimers()
		completion.evict = true
		// Eviction owns the Context through Manager.Remove. Keep this terminal
		// gate set after Reset completion is finalised so no operation can enter
		// the release-to-Remove seam.
		ue.S1TerminalRemovalPending = true
		ue.SetECMState(emm.ECMIdle)
		ue.ENBS1APID = 0
		ue.ENBGlobalID = ""
		ue.S1AssociationEpoch = 0
		ue.S1ReleasePending = false
		ue.S1ReleaseENBID = 0
		ue.S1ReleaseENBAddr = ""
		ue.S1ReleaseAssociationEpoch = 0
		ue.S1ReleaseGeneration = 0
		ue.S1ReleaseCauseGroup = 0
		ue.S1ReleaseCauseValue = 0
		ue.S1BindingGeneration++
		ue.S1BindingState = uecontext.S1BindingReleased
		clearUEAccessPathsLocked(ue)
		s.invalidateASSecuritySnapshotLocked(ue)
		return completion
	}
	if ue.LastReleaseCause == "" {
		ue.LastReleaseCause = "s1-reset"
	}
	if isResumeICSAttachStep(ue.AttachStep) {
		ue.AttachStep = uecontext.AttachStepNone
		ue.SetEMMState(emm.StateRegistered)
	}
	ue.SetECMState(emm.ECMIdle)
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.S1ReleasePending = false
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseAssociationEpoch = 0
	ue.S1ReleaseGeneration = 0
	ue.S1ReleaseCauseGroup = 0
	ue.S1ReleaseCauseValue = 0
	ue.S1BindingGeneration++
	ue.S1BindingState = uecontext.S1BindingReleased
	clearUEAccessPathsLocked(ue)
	s.invalidateASSecuritySnapshotLocked(ue)
	return completion
}

func (s *Server) completeS1Reset(completion *s1ResetCompletion) {
	if completion == nil || completion.ue == nil {
		return
	}
	if completion.handoverCleanup != nil {
		completion.handoverCleanup()
	}
	if completion.skip {
		return
	}
	completion.networkBearerFinals.send(s)
	if s.duringS1ResetCompletion != nil {
		s.duringS1ResetCompletion(completion.ue, completion.evict)
	}
	// RESET aborts NAS procedures on the released logical S1 connection.
	// Complete the exact pending SMS owners before Acknowledge so no SGd
	// result or final CP retry can emit on a later binding.
	s.cleanupUEOwnedSMS(completion.ue)
	if completion.rollbackPendingGUTI != nil {
		s.ueManager.RemoveGUTIAlias(completion.ue, completion.rollbackPendingGUTI)
	}
	if completion.rollbackOldGUTI != nil {
		s.ueManager.AddGUTIAlias(completion.ue, completion.rollbackOldGUTI)
	}
	if completion.preserve {
		s.log.Info("s1ap: preserving UE EPS context on ordered eNB reset",
			zap.String("imsi", completion.imsi), zap.Uint32("mme_ue_id", completion.mmeID),
			zap.Uint32("old_enb_ue_id", completion.enbID), zap.String("apn", completion.apn),
			zap.String("remote", completion.remote), zap.Uint64("association_epoch", completion.epoch),
			zap.String("reset_reason", completion.reason), zap.String("emm_state", completion.emmState.String()),
			zap.String("ecm_state", emm.ECMIdle.String()), zap.Bool("s11_delete_required", false))
		s.persistUERecoverySnapshot(completion.ue, models.RecoveryStateDisconnected, "ENB_RESET")
		s.armReachabilityForIdle(completion.ue, "enb-reset")
		s.failCreateBearersWaitingForLinkedBearer(completion.ue, 94, "s1_reset")
		return
	}
	s.log.Info("s1ap: evicting UE after ordered eNB reset",
		zap.String("imsi", completion.imsi), zap.Uint32("mme_ue_id", completion.mmeID),
		zap.String("apn", completion.apn), zap.String("remote", completion.remote),
		zap.Uint64("association_epoch", completion.epoch), zap.String("reset_reason", completion.reason))
	s.sendDeleteSession(completion.ue)
	s.persistUERecoverySnapshot(completion.ue, models.RecoveryStateDisconnected, "ENB_RESET")
}

// finishS1ResetCompletion closes the Reset operation only after every bounded
// side effect has completed. For an evicted Context the Reset fields can be
// cleared, but S1TerminalRemovalPending remains set until/after Manager.Remove.
func (s *Server) finishS1ResetCompletion(completion *s1ResetCompletion) {
	if completion == nil || completion.ue == nil {
		return
	}
	ue := completion.ue
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if ue.S1ResetPending && ue.S1ResetRemote == completion.remote &&
		ue.S1ResetAssociationEpoch == completion.epoch && ue.S1ResetMMEID == completion.mmeID &&
		ue.S1ResetENBID == completion.enbID && ue.S1ResetReason == completion.reason {
		clearPendingS1ResetLocked(ue)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.releasePartialResetReservationForCompletion(completion)
}

// queueCurrentS1Reset serialises a confirmed Reset with callbacks already
// admitted for the exact current tuple. If none exist, it installs a synthetic
// one-operation owner and immediately completes through the same release path.
// If callbacks exist, the last one applies the Reset. No locks are held over
// repository, timer or S11 work.
func (s *Server) queueCurrentS1Reset(ue *uecontext.Context, remoteAddr string, associationEpoch uint64, item resetConnectionItem, reason string) (matched, deferred bool, done <-chan struct{}) {
	if ue == nil {
		return false, false, nil
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return false, false, nil
	}
	// This is the Reset linearization point against generic/DDN Paging and an
	// authenticated InitialUE transfer. Once S1ResetPending is visible, every
	// later dispatch revalidation fails and all exact page timers are invalid.
	ue.S1ProcedureDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	exact := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == associationEpoch &&
		(!item.HasMMEUEID || ue.MMEUES1APID == item.MMEUEID) &&
		(!item.HasENBUEID || ue.ENBS1APID == item.ENBUEID)
	targetRemote, targetEpoch, targetID, hasTargetID := handoverTargetEndpointLocked(ue)
	pathSwitchTarget := targetRemote != "" && targetRemote == remoteAddr && targetEpoch == associationEpoch &&
		(!item.HasMMEUEID || ue.MMEUES1APID == item.MMEUEID) &&
		(!item.HasENBUEID || (hasTargetID && targetID == item.ENBUEID))
	resetENBID := ue.ENBS1APID
	if pathSwitchTarget {
		resetENBID = targetID
	}
	pendingENBID, pendingMatch := pendingS1ResetEndpointLocked(ue, remoteAddr, associationEpoch, item)
	if pendingMatch {
		resetENBID = pendingENBID
	}
	matched = ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil && (exact || pathSwitchTarget || pendingMatch)
	runNow := false
	var abortedS6a []*pendingS6aRequestOwner
	if matched {
		if ue.S1ResetPending {
			// A confirmed Reset for the same exact binding joins the operation
			// which already owns cleanup; it must not overwrite that operation's
			// completion identity or add another synthetic owner.
			matched = pendingMatch
			deferred = matched
			done = ue.S1ResetDone
		} else {
			// Reset does not wait for an S11 Create Session transaction, whose
			// retransmission envelope may outlive the bounded Reset-Ack window.
			// Transfer every not-yet-applying owner to pointer-free cleanup now.
			// If a callback already owns an admitted S1 operation, that operation
			// is the completion barrier and performs its own exact settlement.
			csrPrepared := s.preparePendingCreateSessionsForResetLocked(ue)
			ue.S1ResetPending = true
			ue.S1ResetRemote = remoteAddr
			ue.S1ResetAssociationEpoch = associationEpoch
			ue.S1ResetMMEID = ue.MMEUES1APID
			ue.S1ResetENBID = resetENBID
			ue.S1ResetENBIDUnknown = pathSwitchTarget && !hasTargetID
			ue.S1ResetReason = reason
			if targetRemote != "" {
				if pathSwitchTarget {
					ue.S1ResetOtherRemote = ue.ENBGlobalID
					ue.S1ResetOtherAssociationEpoch = ue.S1AssociationEpoch
					ue.S1ResetOtherENBID = ue.ENBS1APID
				} else {
					ue.S1ResetOtherRemote = targetRemote
					ue.S1ResetOtherAssociationEpoch = targetEpoch
					ue.S1ResetOtherENBID = targetID
					ue.S1ResetOtherENBIDUnknown = !hasTargetID
				}
			}
			ue.S1ResetDone = make(chan struct{})
			ue.S1ResetDoneSignalled = false
			done = ue.S1ResetDone
			s.abortPagingForS1ResetLocked(ue)
			abortedS6a = s.abortPendingS6aRequestsLocked(ue)
			deferred = !csrPrepared || ue.S1AssociationOperations != 0
			if !deferred {
				ue.S1AssociationOperations++
				runNow = true
			}
		}
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	ue.S1ProcedureDispatchMu.Unlock()
	s.finishAbortedS6aRequests(abortedS6a)
	if !matched {
		lifetime.Release()
		return false, false, nil
	}
	if runNow {
		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
	} else {
		// The already-admitted callback owns the Manager lifetime through the
		// pending reset. Its final release applies the reset atomically.
		lifetime.Release()
	}
	return true, deferred, done
}

// handlePartialENBReset is deliberately independent of handleENBReset: a
// malformed, unknown, contradictory, or stale item can never widen into an
// association-wide cleanup.
func (s *Server) handlePartialENBReset(remoteAddr string, associationEpoch uint64, items []resetConnectionItem) []<-chan struct{} {
	return s.handlePartialENBResetWork(remoteAddr, associationEpoch, items, false).completions
}

type partialS1ResetWork struct {
	completions  []<-chan struct{}
	reservations []s1TupleResetReservationHandle
}

func (s *Server) handlePartialENBResetForAck(remoteAddr string, associationEpoch uint64, items []resetConnectionItem) partialS1ResetWork {
	return s.handlePartialENBResetWork(remoteAddr, associationEpoch, items, true)
}

func (s *Server) handlePartialENBResetWork(remoteAddr string, associationEpoch uint64, items []resetConnectionItem, holdThroughAck bool) partialS1ResetWork {
	// Atomic tuple reservations close the historical scan->queue TOCTOU: every
	// authoritative binding publisher shares s1TupleMutationMu and rejects a
	// conflicting reservation until the exact Reset completes. A released
	// temporary tuple shadows a reused live eNB ID only on the same epoch.
	tupleReservations := make(map[int]partialResetENBOnlyReservation)
	reservationHandles := make([]s1TupleResetReservationHandle, 0, len(items))
	seenReservation := make(map[s1TupleResetReservationHandle]struct{})
	for i, item := range items {
		var reservation partialResetENBOnlyReservation
		if item.HasENBUEID {
			reservation = s.reservePartialResetTupleForAck(remoteAddr, associationEpoch, item, holdThroughAck)
		} else if item.HasMMEUEID {
			reservation = s.reservePartialResetMMEOnly(remoteAddr, associationEpoch, item.MMEUEID, holdThroughAck)
		} else {
			continue
		}
		tupleKnown := reservation.token != 0 || reservation.owner != nil || reservation.released != 0 ||
			reservation.ambiguous || reservation.temporaryReleaseDone != nil
		if tupleKnown {
			tupleReservations[i] = reservation
		}
		if reservation.token != 0 {
			handle := s1TupleResetReservationHandle{key: reservation.key, token: reservation.token}
			if _, exists := seenReservation[handle]; !exists {
				seenReservation[handle] = struct{}{}
				reservationHandles = append(reservationHandles, handle)
			}
		}
		if s.afterPartialResetTupleReserved != nil && reservation.key.Remote != "" {
			s.afterPartialResetTupleReserved(remoteAddr, associationEpoch, reservation.key.ENBID)
		}
		if reservation.ambiguous {
			s.noteDuplicatePartialResetOwnerEvent()
			s.log.Error("s1ap: partial Reset has ambiguous exact tuple ownership; suppressing arbitrary mutation",
				zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
				zap.Uint32("mme_ue_id", item.MMEUEID), zap.Bool("mme_ue_id_present", item.HasMMEUEID),
				zap.Uint32("enb_ue_id", item.ENBUEID), zap.Int("owner_count", reservation.ownerCount),
				zap.Int("released_temporary_owner_count", reservation.released))
			// Neither a duplicate live owner nor a live+tombstone reuse can prove
			// which logical S1 connection the eNB has released. Selecting one is
			// arbitrary; acknowledging while retaining the live path risks split
			// brain. Fail-close only this exact association epoch. A same-address
			// newer epoch remains independent.
			if holdThroughAck {
				s.deferFailClosedS1ReplacementsUntilResetAck(remoteAddr, associationEpoch, "ambiguous-partial-reset-tuple-owner")
			}
			s.failClosedS1ReplacementsForAssociationEpoch(remoteAddr, associationEpoch, "ambiguous-partial-reset-tuple-owner")
			// Neither ambiguity branch transfers the token to a per-UE Reset
			// completion. Settle it now so a later epoch or legitimate reuse
			// cannot be permanently fenced.
			s.releasePartialResetENBOnlyReservation(reservation.key, reservation.token)
		}
	}
	var completions []<-chan struct{}
	for i, item := range items {
		// TS 36.413 Reset Acknowledge mirrors every syntactically valid,
		// non-empty requested logical connection in request order. Whether an
		// item is current only controls local mutation, never acknowledgement.
		acknowledged := item.HasMMEUEID || item.HasENBUEID
		reservation, tupleReserved := tupleReservations[i]
		if tupleReserved && reservation.temporaryReleaseDone != nil {
			completions = append(completions, reservation.temporaryReleaseDone)
		}
		if tupleReserved && reservation.ambiguous {
			s.log.Info("s1ap: partial Reset item",
				zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID),
				zap.Bool("requested_mme_present", false), zap.Uint32("requested_enb_ue_id", item.ENBUEID),
				zap.Bool("requested_enb_present", true), zap.String("match_outcome", "ambiguous_exact_tuple_owner"),
				zap.Int("current_owner_count", reservation.ownerCount),
				zap.Int("released_temporary_owner_count", reservation.released), zap.String("mutation_action", "none"),
				zap.Bool("acknowledgement_included", acknowledged))
			continue
		}
		if tupleReserved && reservation.released > 0 {
			outcome := "released_temporary_match"
			s.log.Info("s1ap: partial Reset item",
				zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID),
				zap.Bool("requested_mme_present", item.HasMMEUEID), zap.Uint32("requested_enb_ue_id", item.ENBUEID),
				zap.Bool("requested_enb_present", item.HasENBUEID), zap.String("match_outcome", outcome),
				zap.Int("released_temporary_owner_count", reservation.released), zap.String("mutation_action", "none"),
				zap.Bool("acknowledgement_included", acknowledged))
			s.releasePartialResetENBOnlyReservation(reservation.key, reservation.token)
			continue
		}
		if item.HasMMEUEID && !item.HasENBUEID &&
			s.ownsAmbiguousS1ReplacementMMEOnlyReset(remoteAddr, associationEpoch, item) {
			csrPrepared := s.preparePendingCreateSessionsForReset(reservation.owner)
			prepared := !holdThroughAck && csrPrepared
			if holdThroughAck && tupleReserved {
				prepared = csrPrepared && s.prepareS1ReplacementResetPreAckRelease(reservation, true)
			}
			if holdThroughAck && !prepared {
				s.log.Error("s1ap: MME-ID-only replacement Reset could not publish pre-Ack release; terminalising association",
					zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
					zap.Uint32("mme_ue_id", item.MMEUEID))
			}
			if holdThroughAck {
				s.deferFailClosedS1ReplacementsUntilResetAck(remoteAddr, associationEpoch, "ambiguous-mme-only-partial-reset")
			}
			s.failClosedS1ReplacementsForAssociationEpoch(remoteAddr, associationEpoch, "ambiguous-mme-only-partial-reset")
			s.log.Info("s1ap: partial Reset item",
				zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID),
				zap.Bool("requested_mme_present", true), zap.Uint32("requested_enb_ue_id", 0),
				zap.Bool("requested_enb_present", false), zap.String("match_outcome", "replacement_ambiguous_mme_only"),
				zap.String("mutation_action", "terminalise_association"), zap.Bool("acknowledgement_included", acknowledged))
			continue
		}
		var candidate *uecontext.Context
		if tupleReserved {
			candidate = reservation.owner
		} else if item.HasMMEUEID {
			candidate, _ = s.ueManager.GetByMMEID(item.MMEUEID)
		}
		outcome, action := "not_found", "none"
		var resolvedMME, resolvedENB uint32
		var generation uint64
		replacementMatch, ambiguous := s.noteS1ReplacementOldResetTerminal(remoteAddr, associationEpoch, item)
		if ambiguous {
			if holdThroughAck {
				s.deferFailClosedS1ReplacementsUntilResetAck(remoteAddr, associationEpoch, "ambiguous-enb-only-partial-reset")
			}
			s.failClosedS1ReplacementsForAssociationEpoch(remoteAddr, associationEpoch, "ambiguous-enb-only-partial-reset")
			outcome, action = "replacement_ambiguous_enb_only", "terminalise_association"
			s.log.Info("s1ap: partial Reset item", zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID), zap.Bool("requested_mme_present", item.HasMMEUEID), zap.Uint32("requested_enb_ue_id", item.ENBUEID), zap.Bool("requested_enb_present", item.HasENBUEID), zap.Uint32("resolved_mme_ue_id", resolvedMME), zap.Uint32("resolved_enb_ue_id", resolvedENB), zap.Uint64("binding_generation", generation), zap.String("match_outcome", outcome), zap.String("mutation_action", action), zap.Bool("acknowledgement_included", acknowledged))
			continue
		}
		if replacementMatch {
			outcome, action = "replacement_old_match", "release_old_s1_before_reset_ack"
			resolvedMME, resolvedENB = item.MMEUEID, item.ENBUEID
			csrPrepared := s.preparePendingCreateSessionsForReset(reservation.owner)
			if !csrPrepared {
				s.log.Error("s1ap: exact replacement Reset raced an applying Create Session callback; terminalising association",
					zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
					zap.Uint32("mme_ue_id", item.MMEUEID), zap.Bool("mme_ue_id_present", item.HasMMEUEID),
					zap.Uint32("enb_ue_id", item.ENBUEID), zap.Bool("enb_ue_id_present", item.HasENBUEID))
			}
			if holdThroughAck && (!csrPrepared || !tupleReserved || !s.prepareS1ReplacementResetPreAckRelease(reservation, false)) {
				s.log.Error("s1ap: exact replacement Reset could not publish pre-Ack release; terminalising association",
					zap.String("remote", remoteAddr), zap.Uint64("association_epoch", associationEpoch),
					zap.Uint32("mme_ue_id", item.MMEUEID), zap.Bool("mme_ue_id_present", item.HasMMEUEID),
					zap.Uint32("enb_ue_id", item.ENBUEID), zap.Bool("enb_ue_id_present", item.HasENBUEID))
				s.deferFailClosedS1ReplacementsUntilResetAck(remoteAddr, associationEpoch, "replacement-reset-pre-ack-release-failed")
				s.failClosedS1ReplacementsForAssociationEpoch(remoteAddr, associationEpoch, "replacement-reset-pre-ack-release-failed")
				action = "terminalise_association"
			}
			s.log.Info("s1ap: partial Reset item", zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID), zap.Bool("requested_mme_present", item.HasMMEUEID), zap.Uint32("requested_enb_ue_id", item.ENBUEID), zap.Bool("requested_enb_present", item.HasENBUEID), zap.Uint32("resolved_mme_ue_id", resolvedMME), zap.Uint32("resolved_enb_ue_id", resolvedENB), zap.Uint64("binding_generation", generation), zap.String("match_outcome", outcome), zap.String("mutation_action", action), zap.Bool("acknowledgement_included", acknowledged))
			if tupleReserved && !holdThroughAck {
				s.releasePartialResetENBOnlyReservation(reservation.key, reservation.token)
			}
			continue
		}
		reservationTransferred := false
		if candidate != nil {
			candidate.Lock()
			resolvedMME, resolvedENB, generation = candidate.MMEUES1APID, candidate.ENBS1APID, candidate.S1BindingGeneration
			candidate.Unlock()
			if matched, deferred, done := s.queueCurrentS1Reset(candidate, remoteAddr, associationEpoch, item, "partial-s1-reset"); matched {
				if done != nil {
					completions = append(completions, done)
				}
				outcome = "current_match"
				reservationTransferred = tupleReserved
				action = "clear_s1_binding"
				if deferred {
					action = "defer_until_admitted_operation_complete"
				}
			} else {
				obsolete := s.takeObsoleteS1ReleaseOwned(candidate, func(rel *uecontext.ObsoleteS1BindingRelease) bool {
					return rel.ENBAddr == remoteAddr && rel.AssociationEpoch == associationEpoch &&
						(!item.HasMMEUEID || rel.MMEUES1APID == item.MMEUEID) &&
						(!item.HasENBUEID || rel.ENBS1APID == item.ENBUEID)
				})
				if obsolete != nil {
					outcome, action = "obsolete_match", "retire_obsolete_binding"
				} else {
					outcome = "stale_or_contradictory"
				}
			}
		}
		if tupleReserved && !reservationTransferred {
			s.releasePartialResetENBOnlyReservation(reservation.key, reservation.token)
		}
		s.log.Info("s1ap: partial Reset item", zap.Int("item_index", i), zap.Uint32("requested_mme_ue_id", item.MMEUEID), zap.Bool("requested_mme_present", item.HasMMEUEID), zap.Uint32("requested_enb_ue_id", item.ENBUEID), zap.Bool("requested_enb_present", item.HasENBUEID), zap.Uint32("resolved_mme_ue_id", resolvedMME), zap.Uint32("resolved_enb_ue_id", resolvedENB), zap.Uint64("binding_generation", generation), zap.String("match_outcome", outcome), zap.String("mutation_action", action), zap.Bool("acknowledgement_included", acknowledged))
	}
	return partialS1ResetWork{completions: completions, reservations: reservationHandles}
}

func (s *Server) handleENBReset(remoteAddr string) {
	s.handleENBResetOnAssociation(remoteAddr, s.currentAssociationEpoch(remoteAddr))
}

func (s *Server) handleENBResetOnAssociation(remoteAddr string, associationEpoch uint64) []<-chan struct{} {
	queued := 0
	deferred := 0
	var completions []<-chan struct{}
	for _, ue := range s.ueManager.List() {
		ue.Lock()
		currentMatch := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == associationEpoch
		target, targetEpoch, targetID, hasTargetID := handoverTargetEndpointLocked(ue)
		targetMatch := target != "" && target == remoteAddr && targetEpoch == associationEpoch
		pendingENBID, pendingMatch := pendingS1ResetEndpointLocked(ue, remoteAddr, associationEpoch, resetConnectionItem{})
		if !currentMatch && !targetMatch && !pendingMatch {
			ue.Unlock()
			continue
		}
		mmeID := ue.MMEUES1APID
		enbID := ue.ENBS1APID
		if targetMatch {
			enbID = targetID
		}
		hasENBID := !targetMatch || hasTargetID
		if pendingMatch {
			enbID = pendingENBID
			_, hasENBID = pendingS1ResetEndpointLocked(ue, remoteAddr, associationEpoch, resetConnectionItem{HasENBUEID: true, ENBUEID: enbID})
		}
		ue.Unlock()
		matched, wasDeferred, done := s.queueCurrentS1Reset(ue, remoteAddr, associationEpoch, resetConnectionItem{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: hasENBID, ENBUEID: enbID,
		}, "full-s1-reset")
		if !matched {
			continue
		}
		queued++
		if done != nil {
			completions = append(completions, done)
		}
		if wasDeferred {
			deferred++
		}
	}

	if queued > 0 {
		s.log.Info("s1ap: eNB reset state ordered",
			zap.String("remote", remoteAddr),
			zap.Uint64("association_epoch", associationEpoch),
			zap.Int("queued_ues", queued),
			zap.Int("deferred_ues", deferred))
	}
	return completions
}

func validateResetType(data []byte) error {
	r := aper.NewBitReader(data)
	ext, err := r.ReadBit()
	if err != nil {
		return err
	}
	if ext != 0 {
		return fmt.Errorf("ies: ResetType extension not supported")
	}
	choice, err := r.ReadBit()
	if err != nil {
		return err
	}
	switch choice {
	case 0:
		innerExt, err := r.ReadBit()
		if err != nil {
			return err
		}
		if innerExt != 0 {
			return fmt.Errorf("ies: ResetAll extension not supported")
		}
		if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 0); err != nil {
			return err
		}
	case 1:
		if r.Remaining() == 0 {
			return fmt.Errorf("ies: partOfS1-Interface list missing")
		}
	default:
		return fmt.Errorf("ies: unsupported ResetType choice %d", choice)
	}
	return nil
}

func decodeResetTypeName(data []byte) string {
	r := aper.NewBitReader(data)
	ext, err := r.ReadBit()
	if err != nil || ext != 0 {
		return "decode_error"
	}
	choice, err := r.ReadBit()
	if err != nil {
		return "decode_error"
	}
	if choice == 0 {
		return "s1_interface"
	}
	return "part_of_s1_interface"
}

// decodeSupportedTAs is a best-effort decoder for the SupportedTAs IE.
func decodeSupportedTAs(data []byte) []SupportedTA {
	if tas, ok := decodeSupportedTAsWithItemHeader(data); ok {
		return tas
	}
	tas, _ := decodeSupportedTAsBareItem(data)
	if len(tas) > 0 {
		return tas
	}
	if tas, ok := decodeSupportedTAsWithItemHeaderPackedTAC(data); ok {
		return tas
	}
	tas, _ = decodeSupportedTAsBareItemPackedTAC(data)
	return tas
}

func decodeSupportedTAsStrict(data []byte) ([]SupportedTA, error) {
	// A SupportedTAs-Item starts with its extension and optional-field bits.
	// In aligned PER, the fixed two-octet TAC that follows remains packed at
	// that bit offset. Prefer that standards-conformant form before the
	// compatibility decoders: a headerless decoder can otherwise accept the
	// same payload two bits late and silently turn TAC 6076 into TAC 1519.
	if tas, ok := decodeSupportedTAsWithItemHeaderPackedTAC(data); ok {
		return tas, nil
	}
	if tas, ok := decodeSupportedTAsWithItemHeader(data); ok {
		return tas, nil
	}
	if tas, ok := decodeSupportedTAsBareItem(data); ok {
		return tas, nil
	}
	if tas, ok := decodeSupportedTAsBareItemPackedTAC(data); ok {
		return tas, nil
	}
	if tas := decodeSupportedTAs(data); len(tas) > 0 {
		valid := true
		for _, ta := range tas {
			if len(ta.BroadcastPLMNs) == 0 {
				valid = false
				break
			}
		}
		if valid {
			return tas, nil
		}
	}
	return nil, fmt.Errorf("ies: SupportedTAs decode failed")
}

func decodeSupportedTAsWithItemHeader(data []byte) ([]SupportedTA, bool) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count < 1 {
		return nil, false
	}
	out := make([]SupportedTA, 0, int(count))
	for i := 0; i < int(count); i++ {
		ext, err := r.ReadBit()
		if err != nil || ext != 0 {
			return nil, false
		}
		if _, err := r.ReadBit(); err != nil { // iE-Extensions absent/present
			return nil, false
		}
		ta, err := decodeSupportedTAItemFields(r)
		if err != nil {
			return nil, false
		}
		out = append(out, ta)
	}
	if !supportedTAsDecodeComplete(r) {
		return nil, false
	}
	return out, true
}

func decodeSupportedTAsBareItem(data []byte) ([]SupportedTA, bool) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count < 1 {
		return nil, false
	}
	out := make([]SupportedTA, 0, int(count))
	for i := 0; i < int(count); i++ {
		ta, err := decodeSupportedTAItemFields(r)
		if err != nil {
			return nil, false
		}
		out = append(out, ta)
	}
	if !supportedTAsDecodeComplete(r) {
		return nil, false
	}
	return out, true
}

func decodeSupportedTAsWithItemHeaderPackedTAC(data []byte) ([]SupportedTA, bool) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count < 1 {
		return nil, false
	}
	out := make([]SupportedTA, 0, int(count))
	for i := 0; i < int(count); i++ {
		ext, err := r.ReadBit()
		if err != nil || ext != 0 {
			return nil, false
		}
		if _, err := r.ReadBit(); err != nil {
			return nil, false
		}
		ta, err := decodeSupportedTAItemFieldsPackedTAC(r)
		if err != nil {
			return nil, false
		}
		out = append(out, ta)
	}
	if !supportedTAsDecodeComplete(r) {
		return nil, false
	}
	return out, true
}

func decodeSupportedTAsBareItemPackedTAC(data []byte) ([]SupportedTA, bool) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count < 1 {
		return nil, false
	}
	out := make([]SupportedTA, 0, int(count))
	for i := 0; i < int(count); i++ {
		ta, err := decodeSupportedTAItemFieldsPackedTAC(r)
		if err != nil {
			return nil, false
		}
		out = append(out, ta)
	}
	if !supportedTAsDecodeComplete(r) {
		return nil, false
	}
	return out, true
}

func supportedTAsDecodeComplete(r *aper.BitReader) bool {
	// Each decoded item ends with an octet-aligned PLMN, so a complete open
	// type has no trailing bits. This rejects plausible-but-shifted fallbacks.
	return r.Remaining() == 0
}

func decodeSupportedTAItemFields(r *aper.BitReader) (SupportedTA, error) {
	tacBytes, err := aper.DecodeOctetString(r, 2, 2)
	if err != nil {
		return SupportedTA{}, err
	}
	plmnCount, err := aper.DecodeConstrainedWholeNumber(r, 1, 6)
	if err != nil {
		return SupportedTA{}, err
	}
	ta := SupportedTA{TAC: uint16(tacBytes[0])<<8 | uint16(tacBytes[1])}
	for i := 0; i < int(plmnCount); i++ {
		plmn, err := aper.DecodeOctetString(r, 3, 3)
		if err != nil {
			return SupportedTA{}, err
		}
		mcc, mnc, err := ies.DecodePLMN(plmn)
		if err != nil {
			return SupportedTA{}, err
		}
		ta.BroadcastPLMNs = append(ta.BroadcastPLMNs, BroadcastPLMN{MCC: mcc, MNC: mnc})
	}
	return ta, nil
}

func decodeSupportedTAItemFieldsPackedTAC(r *aper.BitReader) (SupportedTA, error) {
	tacBits, err := r.ReadBits(16)
	if err != nil {
		return SupportedTA{}, err
	}
	plmnCount, err := aper.DecodeConstrainedWholeNumber(r, 1, 6)
	if err != nil {
		return SupportedTA{}, err
	}
	ta := SupportedTA{TAC: uint16(tacBits)}
	for i := 0; i < int(plmnCount); i++ {
		plmn, err := aper.DecodeOctetString(r, 3, 3)
		if err != nil {
			return SupportedTA{}, err
		}
		mcc, mnc, err := ies.DecodePLMN(plmn)
		if err != nil {
			return SupportedTA{}, err
		}
		ta.BroadcastPLMNs = append(ta.BroadcastPLMNs, BroadcastPLMN{MCC: mcc, MNC: mnc})
	}
	return ta, nil
}

// sendToAddr preserves the ordinary non-blocking S1AP path. Ordering-critical
// replacement procedures use sendToAddrConfirmed below instead.
func (s *Server) sendToAddr(remoteAddr string, data []byte) error {
	if remoteAddr == "" {
		err := fmt.Errorf("s1ap: sendToAddr: empty remote")
		s.log.Warn("s1ap: sendToAddr: no send channel for", zap.String("remote", remoteAddr), zap.Error(err))
		return err
	}
	s.associationMu.Lock()
	value, production := s.sctpWriters.Load(remoteAddr)
	var legacy chan<- []byte
	if !production {
		if value, ok := s.sends.Load(remoteAddr); ok {
			legacy = value.(chan<- []byte)
		}
	}
	s.associationMu.Unlock()
	if production {
		return s.sendToAssociation(remoteAddr, value.(*s1AssociationTransport).Epoch, data)
	}
	if legacy == nil {
		err := fmt.Errorf("s1ap: sendToAddr: no send channel for %q", remoteAddr)
		s.log.Warn("s1ap: sendToAddr: no send channel for", zap.String("remote", remoteAddr), zap.Error(err))
		return err
	}
	select {
	case legacy <- data:
		return nil
	default:
		err := fmt.Errorf("s1ap: sendToAddr: send buffer full for %q", remoteAddr)
		s.log.Warn("s1ap: sendToAddr: send buffer full", zap.String("remote", remoteAddr), zap.Error(err))
		return err
	}
}

func (s *Server) sendToAssociation(remoteAddr string, epoch uint64, data []byte) error {
	if epoch == 0 {
		return s.sendToAddr(remoteAddr, data)
	}
	if s.beforeAssociationWriteAdmission != nil {
		s.beforeAssociationWriteAdmission(remoteAddr, epoch)
	}
	s.associationMu.Lock()
	value, ok := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	s.associationMu.Unlock()
	if !ok {
		return fmt.Errorf("s1ap: send has no association %q epoch %d", remoteAddr, epoch)
	}
	record := value.(*s1AssociationTransport)
	if record.closing.Load() || !record.lifecycleMu.TryRLock() {
		return fmt.Errorf("s1ap: association %q epoch %d is closing", remoteAddr, epoch)
	}
	defer record.lifecycleMu.RUnlock()
	s.associationMu.Lock()
	exact, exactOK := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	current, currentOK := s.sctpWriters.Load(remoteAddr)
	valid := exactOK && exact == record && currentOK && current == record && !record.closed && !record.closing.Load() &&
		!s.associationUnavailable(remoteAddr, epoch)
	ch := record.SendCh
	s.associationMu.Unlock()
	if !valid {
		return fmt.Errorf("s1ap: association %q epoch %d is stale or terminal", remoteAddr, epoch)
	}
	if ordered, ok := record.Writer.(s1sctp.OrderedWriter); ok {
		return ordered.Enqueue(data, s1APOutboundStream(data))
	}
	if ch == nil {
		return fmt.Errorf("s1ap: association %q epoch %d has no ordered writer or legacy channel", remoteAddr, epoch)
	}
	select {
	case ch <- data:
		return nil
	default:
		return fmt.Errorf("s1ap: association send buffer full for %q epoch %d", remoteAddr, epoch)
	}
}

// sendToAddrConfirmed waits for one bounded SCTPWrite completion. It must not
// be called while holding a UE, replacement, or Manager lifetime lock. Unit
// tests which use only the legacy channel seam fall back to queue insertion;
// dedicated writer tests cover blocked/error/short/close completion semantics.
func (s *Server) sendToAddrConfirmed(remoteAddr string, data []byte, timeout time.Duration) error {
	if timeout <= 0 {
		return fmt.Errorf("s1ap: confirmed write requires a positive timeout")
	}
	s.associationMu.Lock()
	value, ok := s.sctpWriters.Load(remoteAddr)
	s.associationMu.Unlock()
	if ok {
		return s.sendToAssociationConfirmed(remoteAddr, value.(*s1AssociationTransport).Epoch, data, timeout)
	}
	return s.sendToAddr(remoteAddr, data)
}

func (s *Server) sendToAssociationConfirmed(remoteAddr string, epoch uint64, data []byte, timeout time.Duration) error {
	return s.sendToAssociationConfirmedAndCommit(remoteAddr, epoch, data, timeout, nil)
}

// associationWriteOutcomeError distinguishes a failure before the exact
// association FIFO accepted a PDU from a failure after admission. Callers must
// never infer this boundary from error strings: an admitted write may have
// reached the kernel/peer and any protected NAS COUNT is permanently consumed.
type associationWriteOutcomeError struct {
	err      error
	admitted bool
}

func (e *associationWriteOutcomeError) Error() string { return e.err.Error() }
func (e *associationWriteOutcomeError) Unwrap() error { return e.err }

func associationWriteOutcome(err error) (admitted, classified bool) {
	if err == nil {
		return false, false
	}
	var outcome *associationWriteOutcomeError
	if !errors.As(err, &outcome) {
		return false, false
	}
	return outcome.admitted, true
}

func associationWriteFailure(admitted bool, err error) error {
	if err == nil {
		return nil
	}
	return &associationWriteOutcomeError{err: err, admitted: admitted}
}

// sendToAssociationConfirmedAndCommit retains the exact-association admission
// lease from the final current-epoch check through the kernel receipt and a
// bounded, no-I/O state commit. Disconnect/reconnect first closes admission,
// then takes lifecycleMu exclusively, so cleanup cannot overtake a successful write's
// generation-checked publication.
//
// The lifecycle read lease is not a mutex held by application code: concurrent
// UEs still submit to the OrderedWriter FIFO. commit may take replacementMu ->
// UE, but must not do network I/O, wait for callbacks, remove a Context, or
// acquire associationMu/lifecycleMu.
func (s *Server) sendToAssociationConfirmedAndCommit(remoteAddr string, epoch uint64, data []byte, timeout time.Duration, commit func() error) error {
	return s.sendToAssociationConfirmedWithAdmissionAndCommit(remoteAddr, epoch, data, timeout, nil, commit)
}

// sendToAssociationConfirmedWithAdmissionAndCommit adds a tiny no-I/O
// pre-FIFO admission callback to the exact lifecycle lease. It is used when a
// protocol owner (notably temporary Release versus Reset) must distinguish a
// cancellable reservation from a bounded write which Reset must join.
func (s *Server) sendToAssociationConfirmedWithAdmissionAndCommit(remoteAddr string, epoch uint64, data []byte, timeout time.Duration, admit func() error, commit func() error) error {
	return s.sendToAssociationConfirmedWithAdmissionCallbacksAndCommit(remoteAddr, epoch, data, timeout, admit, nil, commit)
}

// sendToAssociationConfirmedWithFIFOAdmissionAndCommit publishes state whose
// ownership starts only once the exact OrderedWriter FIFO has accepted the
// PDU. Protected NAS COUNT retirement belongs at this boundary: a failed FIFO
// submission proves the PDU was not transmitted, whereas any later receipt
// failure is delivery-ambiguous and the COUNT must remain consumed.
//
// Legacy synchronous writers cannot expose a separate FIFO receipt. For them
// fifoAdmit runs immediately before the bounded write and the outcome is
// conservatively classified as admitted.
func (s *Server) sendToAssociationConfirmedWithFIFOAdmissionAndCommit(remoteAddr string, epoch uint64, data []byte, timeout time.Duration, fifoAdmit func() error, commit func() error) error {
	return s.sendToAssociationConfirmedWithAdmissionCallbacksAndCommit(remoteAddr, epoch, data, timeout, nil, fifoAdmit, commit)
}

func (s *Server) sendToAssociationConfirmedWithAdmissionCallbacksAndCommit(remoteAddr string, epoch uint64, data []byte, timeout time.Duration, preAdmit func() error, fifoAdmit func() error, commit func() error) error {
	if timeout <= 0 {
		return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed write requires a positive timeout"))
	}
	if s.beforeAssociationWriteAdmission != nil {
		s.beforeAssociationWriteAdmission(remoteAddr, epoch)
	}
	started := time.Now()
	s.associationMu.Lock()
	value, ok := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	s.associationMu.Unlock()
	if ok {
		record := value.(*s1AssociationTransport)
		if record.closing.Load() || !record.lifecycleMu.TryRLock() {
			return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed association %q epoch %d is closing", remoteAddr, epoch))
		}
		leaseHeld := true
		releaseLease := func() {
			if leaseHeld {
				record.lifecycleMu.RUnlock()
				leaseHeld = false
			}
		}
		defer releaseLease()
		s.associationMu.Lock()
		exact, exactOK := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
		current, currentOK := s.sctpWriters.Load(remoteAddr)
		valid := exactOK && exact == record && currentOK && current == record && !record.closed && !record.closing.Load() &&
			!s.associationUnavailable(remoteAddr, epoch)
		s.associationMu.Unlock()
		if !valid {
			return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed association %q epoch %d is stale or terminal", remoteAddr, epoch))
		}
		remaining := timeout - time.Since(started)
		if remaining <= 0 {
			return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed writer deadline exhausted for %q epoch %d", remoteAddr, epoch))
		}
		if preAdmit != nil {
			if err := preAdmit(); err != nil {
				return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed SCTP admission owner for %q epoch %d: %w", remoteAddr, epoch, err))
			}
			remaining = timeout - time.Since(started)
			if remaining <= 0 {
				return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed writer deadline exhausted after owner admission for %q epoch %d", remoteAddr, epoch))
			}
		}
		if ordered, orderedOK := record.Writer.(s1sctp.OrderedWriter); orderedOK {
			ctx, cancel := context.WithTimeout(context.Background(), remaining)
			receipt, submitErr := ordered.SubmitContext(ctx, data, s1APOutboundStream(data))
			if submitErr != nil {
				cancel()
				return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed SCTP submission to %q epoch %d: %w", remoteAddr, epoch, submitErr))
			}
			if fifoAdmit != nil {
				if err := fifoAdmit(); err != nil {
					cancel()
					s.closeFailedAssociationWriterUnderLease(record)
					releaseLease()
					s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
					return associationWriteFailure(true, fmt.Errorf("s1ap: confirmed SCTP FIFO admission owner for %q epoch %d: %w", remoteAddr, epoch, err))
				}
			}
			err := waitAssociationWriteReceipt(ctx, record.Writer, receipt)
			cancel()
			if err != nil {
				// Submission reached the exact association's FIFO. Any syscall
				// error/timeout is terminal and may be delivery-ambiguous; prevent
				// subsequent stateful traffic from using this epoch.
				s.closeFailedAssociationWriterUnderLease(record)
				releaseLease()
				s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
				return associationWriteFailure(true, fmt.Errorf("s1ap: confirmed SCTP write to %q epoch %d: %w", remoteAddr, epoch, err))
			}
			if commit != nil {
				if err := commit(); err != nil {
					if epoch != 0 {
						s.closeFailedAssociationWriterUnderLease(record)
						releaseLease()
						s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
					}
					return associationWriteFailure(true, fmt.Errorf("s1ap: confirmed SCTP post-receipt commit for %q epoch %d: %w", remoteAddr, epoch, err))
				}
			}
			return nil
		}
		// Legacy writers do not expose split submit/receipt. Keep the exact
		// transport closed to replacement for the bounded synchronous write.
		if fifoAdmit != nil {
			if err := fifoAdmit(); err != nil {
				s.closeFailedAssociationWriterUnderLease(record)
				releaseLease()
				s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
				return associationWriteFailure(true, fmt.Errorf("s1ap: confirmed SCTP legacy admission owner for %q epoch %d: %w", remoteAddr, epoch, err))
			}
		}
		err := s.writeAssociationConfirmed(remoteAddr, record, data, remaining)
		if err != nil {
			s.closeFailedAssociationWriterUnderLease(record)
			releaseLease()
			s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
			return associationWriteFailure(true, err)
		}
		if commit != nil {
			if err := commit(); err != nil {
				if epoch != 0 {
					s.closeFailedAssociationWriterUnderLease(record)
					releaseLease()
					s.publishFailedAssociationTerminal(remoteAddr, epoch, record)
				}
				return associationWriteFailure(true, fmt.Errorf("s1ap: confirmed SCTP post-receipt commit for %q epoch %d: %w", remoteAddr, epoch, err))
			}
		}
		return nil
	}
	// Legacy unit tests have no association epochs/writers. Epoch zero retains
	// the existing deterministic channel seam; production epochs never fall
	// back to a remote-only writer.
	if epoch == 0 {
		if preAdmit != nil {
			if err := preAdmit(); err != nil {
				return associationWriteFailure(false, err)
			}
		}
		fifoAdmitted := false
		if fifoAdmit != nil {
			if err := fifoAdmit(); err != nil {
				return associationWriteFailure(true, err)
			}
			fifoAdmitted = true
		}
		if err := s.sendToAddr(remoteAddr, data); err != nil {
			return associationWriteFailure(fifoAdmitted, err)
		}
		if commit != nil {
			if err := commit(); err != nil {
				return associationWriteFailure(true, err)
			}
		}
		return nil
	}
	return associationWriteFailure(false, fmt.Errorf("s1ap: confirmed write has no association %q epoch %d", remoteAddr, epoch))
}

// closeFailedAssociationWriterUnderLease stops admission and unblocks all
// receipt readers. Terminal publication is deliberately deferred until this
// goroutine releases its read lease and every other reader has drained.
func (s *Server) closeFailedAssociationWriterUnderLease(record *s1AssociationTransport) {
	if record == nil {
		return
	}
	record.closing.Store(true)
	s.s1TransportInvariantGeneration.Add(1)
	if record.Writer != nil {
		_ = record.Writer.Close()
	}
}

func (s *Server) publishFailedAssociationTerminal(remoteAddr string, epoch uint64, record *s1AssociationTransport) {
	if record == nil {
		return
	}
	// Closing the writer forces every bounded receipt waiter to finish; commit
	// callbacks are no-I/O. Exclusive acquisition therefore joins all readers
	// before the terminal marker becomes visible.
	record.lifecycleMu.Lock()
	s.associationMu.Lock()
	record.closed = true
	s.associationMu.Unlock()
	s.markAssociationTerminal(remoteAddr, epoch)
	record.lifecycleMu.Unlock()
}

func waitAssociationWriteReceipt(ctx context.Context, writer s1sctp.Writer, receipt <-chan error) error {
	select {
	case err := <-receipt:
		return err
	case <-ctx.Done():
		// A timeout is never reported while the syscall could later succeed.
		// Closing the exact writer cannot affect a same-address newer epoch.
		_ = writer.Close()
		join := time.NewTimer(time.Second)
		defer join.Stop()
		select {
		case err := <-receipt:
			if err != nil {
				return err
			}
			return ctx.Err()
		case <-join.C:
			return fmt.Errorf("%w; exact writer did not join after close", ctx.Err())
		}
	}
}

func (s *Server) writeAssociationConfirmed(remoteAddr string, association *s1AssociationTransport, data []byte, timeout time.Duration) error {
	if association == nil || association.Writer == nil {
		return fmt.Errorf("s1ap: confirmed write has invalid writer for %q", remoteAddr)
	}
	writer := association.Writer
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var err error
	if ordered, ok := writer.(s1sctp.OrderedWriter); ok {
		err = ordered.WriteContextOnStream(ctx, data, s1APOutboundStream(data))
	} else {
		err = writer.WriteContext(ctx, data)
	}
	if err != nil {
		return fmt.Errorf("s1ap: confirmed SCTP write to %q epoch %d: %w", remoteAddr, association.Epoch, err)
	}
	return nil
}

// s1APOutboundStream implements the TS 36.412 stream split used by live
// associations: stream 0 is reserved for non-UE-associated signalling and
// stream 1 is the stable UE-associated stream. Live SCTP admission requires at
// least two negotiated outbound streams.
func s1APOutboundStream(data []byte) uint16 {
	decoded, err := pdu.Decode(data)
	if err != nil {
		return 0
	}
	switch decoded.ProcedureCode {
	case pdu.ProcPaging,
		pdu.ProcReset,
		pdu.ProcS1Setup,
		pdu.ProcENBConfigurationUpdate,
		pdu.ProcMMEConfigurationUpdate,
		pdu.ProcOverloadStart,
		pdu.ProcOverloadStop,
		pdu.ProcWriteReplaceWarning,
		pdu.ProcENBDirectInformationTransfer,
		pdu.ProcMMEDirectInformationTransfer,
		pdu.ProcPrivateMessage,
		pdu.ProcENBConfigurationTransfer,
		pdu.ProcMMEConfigurationTransfer,
		pdu.ProcKill,
		pdu.ProcDownlinkNonUEAssociatedLPPaTransport,
		pdu.ProcUplinkNonUEAssociatedLPPaTransport,
		pdu.ProcPWSRestartIndication,
		pdu.ProcPWSFailureIndication:
		return 0
	case pdu.ProcErrorIndication:
		ieList, decodeErr := pdu.DecodeIEContainer(decoded.Value)
		if decodeErr != nil {
			return 0
		}
		for _, ie := range ieList {
			if ie.ID == pdu.IEMMEUES1APID || ie.ID == pdu.IEENBS1APID || ie.ID == pdu.IEUES1APIDs {
				return 1
			}
		}
		return 0
	default:
		return 1
	}
}

func (s *Server) closeS1Association(remoteAddr string, epoch uint64) error {
	s.associationMu.Lock()
	value, ok := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	s.associationMu.Unlock()
	if !ok {
		return fmt.Errorf("s1ap: no exact association %q epoch %d", remoteAddr, epoch)
	}
	association := value.(*s1AssociationTransport)
	// Stop new admission immediately. The actual terminal mutation and socket
	// close wait for every receipt+commit lifecycle reader which already won.
	association.closing.Store(true)
	s.s1TransportInvariantGeneration.Add(1)
	association.lifecycleMu.Lock()
	defer association.lifecycleMu.Unlock()
	s.markAssociationTerminal(remoteAddr, epoch)
	s.associationMu.Lock()
	association.closed = true
	s.associationMu.Unlock()
	if association.Writer == nil {
		return fmt.Errorf("s1ap: exact association %q epoch %d has no writer", remoteAddr, epoch)
	}
	return association.Writer.Close()
}

// SendDownlinkNAS sends a Downlink NAS Transport PDU to a UE.
// This implements the NASTransport interface.
func (s *Server) SendDownlinkNAS(mmeUEID uint32, nasPDU []byte) error {
	ue, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, "downlink-nas-egress", func(candidate *uecontext.Context) bool {
		return hasActiveS1BindingLocked(candidate)
	})
	if !ok {
		return fmt.Errorf("s1ap: UE %d has no live S1 egress owner", mmeUEID)
	}
	defer release()
	return s.sendDownlinkNASWithinOperation(ue, bindingGeneration, nasPDU)
}

// sendDownlinkNASWithinOperation performs an exact, confirmed NAS egress for
// a callback which already owns a Manager lifetime and
// S1AssociationOperations admission. It is deliberately separate from the
// public SendDownlinkNAS entry point: taking a nested admission would reject
// legitimate InitialUE/async owners, while silently borrowing some unrelated
// callback's count would reopen the removal/reset race.
func (s *Server) sendDownlinkNASWithinOperation(ue *uecontext.Context, expectedGeneration uint64, nasPDU []byte) error {
	if ue == nil {
		return fmt.Errorf("s1ap: nil UE for owned NAS egress")
	}
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()

	s.s1ReplacementMu.Lock()
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	owner, ownerOK := s.ueManager.GetByMMEID(mmeUEID)
	if !ownerOK || owner != ue || ue.S1AssociationOperations == 0 ||
		ue.S1BindingGeneration != expectedGeneration || ue.S1ResetPending ||
		ue.S1TerminalRemovalPending || !hasActiveS1BindingLocked(ue) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return fmt.Errorf("s1ap: UE %d owned binding changed before NAS egress", mmeUEID)
	}
	enbAddr, associationEpoch, msg, err := s.buildDownlinkNASForUELocked(ue, nasPDU)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		return err
	}
	return s.sendToAssociationConfirmed(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout)
}

// sendDownlinkNASForAdmittedOperation is for synchronous NAS handlers whose
// dispatcher/async callback already owns the UE operation but whose legacy
// function signature does not carry the admitted generation. Replacement,
// Reset and binding transfer all wait for S1AssociationOperations to reach
// zero, so the generation sampled here remains immutable until this confirmed
// write returns. Callers must not use this helper without owning that count.
func (s *Server) sendDownlinkNASForAdmittedOperation(ue *uecontext.Context, nasPDU []byte) error {
	if ue == nil {
		return fmt.Errorf("s1ap: nil UE for admitted NAS egress")
	}
	ue.Lock()
	generation := ue.S1BindingGeneration
	ue.Unlock()
	return s.sendDownlinkNASWithinOperation(ue, generation, nasPDU)
}

// sendAdmittedDownlinkNASOrLog is for terminal NAS responses whose caller has
// no success-dependent state to publish (for example Attach Reject immediately
// followed by Context removal). The exact confirmed-write outcome is still
// observed and logged; a delivery-ambiguous error terminalises the association
// inside sendToAssociationConfirmed, while the caller continues its already
// selected local terminal cleanup.
func (s *Server) sendAdmittedDownlinkNASOrLog(ue *uecontext.Context, nasPDU []byte, name string) {
	if err := s.sendDownlinkNASForAdmittedOperation(ue, nasPDU); err != nil {
		mmeUEID := uint32(0)
		if ue != nil {
			ue.Lock()
			mmeUEID = ue.MMEUES1APID
			ue.Unlock()
		}
		s.log.Warn("s1ap: terminal NAS response exact send failed",
			zap.String("message", name), zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
	}
}

// buildDownlinkNASForUELocked builds a Downlink NAS Transport against one
// authoritative S1 binding snapshot. Callers must hold ue.Lock. Keeping this
// separate from SendDownlinkNAS lets protected NAS senders reserve DL COUNT
// and enqueue the corresponding S1AP PDU while the release path is excluded by
// the same UE lock.
func (s *Server) buildDownlinkNASForUELocked(ue *uecontext.Context, nasPDU []byte) (string, uint64, []byte, error) {
	mmeUEID := ue.MMEUES1APID
	enbAddr := ue.ENBGlobalID
	associationEpoch := ue.S1AssociationEpoch
	enbS1APID := ue.ENBS1APID
	bindingGeneration := ue.S1BindingGeneration
	bindingState := ue.S1BindingState
	if enbAddr == "" {
		return "", 0, nil, fmt.Errorf("s1ap: UE %d has no active S1 binding remote=%q enb_ue_id=%d state=%s generation=%d",
			mmeUEID, enbAddr, enbS1APID, bindingState.String(), bindingGeneration)
	}

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbS1APID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
	}
	// Handover Restriction List (TS 36.413 §9.2.1.22): opportunistically
	// refresh the eNB's NR-as-secondary-RAT-in-E-UTRAN restriction state on
	// every downlink NAS message, covering mid-session HSS updates (e.g.
	// via IDR) without a dedicated push procedure — the IE is optional,
	// criticality ignore, and idempotent (the eNB just overwrites its
	// stored restriction on receipt).
	if ue.TAI != nil && ue.AccessRestrictionData.NRAsSecondaryRATInEUTRANNotAllowed() {
		ieList = append(ieList, pdu.ProtocolIE{
			ID:          pdu.IEHandoverRestrictionList,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeHandoverRestrictionList(ue.TAI.PLMN, true),
		})
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, ieList)
	return enbAddr, associationEpoch, msg, nil
}

// SendInitialContextSetup sends an Initial Context Setup Request to the eNB.
// The bearer path is mandatory because Rel-16 requires a non-empty
// E-RABToBeSetupListCtxtSUReq.
func (s *Server) SendInitialContextSetup(mmeUEID uint32, nasPDU []byte, bearer *BearerInfo) error {
	if bearer == nil {
		return fmt.Errorf("s1ap: InitialContextSetup requires at least one bearer")
	}
	return s.SendInitialContextSetupWithBearers(mmeUEID, nasPDU, []BearerInfo{*bearer})
}

func (s *Server) SendInitialContextSetupWithBearers(mmeUEID uint32, nasPDU []byte, bearers []BearerInfo) error {
	return s.sendInitialContextSetupWithBearersAndCommit(mmeUEID, nasPDU, bearers, nil)
}

// sendInitialContextSetupWithBearersAndCommit performs a tiny no-I/O commit
// after the exact association confirms the ICS write. Association disconnect
// and same-remote replacement cannot cross this receipt/commit boundary.
func (s *Server) sendInitialContextSetupWithBearersAndCommit(mmeUEID uint32, nasPDU []byte, bearers []BearerInfo, commit func(*uecontext.Context) error) error {
	return s.sendInitialContextSetupWithBearersAdmissionAndCommit(mmeUEID, nasPDU, bearers, nil, nil, commit)
}

// sendInitialContextSetupWithBearersAdmissionAndCommit lets a protected-NAS
// owner retire its COUNT and publish its procedure at the exact FIFO boundary.
// fifoAdmit and commit are bounded no-I/O callbacks; each must do its own UE
// locking and exact-owner validation.
func (s *Server) sendInitialContextSetupWithBearersAdmissionAndCommit(mmeUEID uint32, nasPDU []byte, bearers []BearerInfo, preAdmit func() error, fifoAdmit func() error, commit func(*uecontext.Context) error) error {
	if len(bearers) == 0 {
		return fmt.Errorf("s1ap: InitialContextSetup requires at least one bearer")
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return fmt.Errorf("s1ap: UE %d not found", mmeUEID)
	}
	ue.Lock()
	enbAddr := ue.ENBGlobalID
	associationEpoch := ue.S1AssociationEpoch
	enbS1APID := ue.ENBS1APID
	bindingGeneration := ue.S1BindingGeneration
	bindingState := ue.S1BindingState
	attachStep := ue.AttachStep
	currentULNASCount := uint32(ue.ULNASCount)
	ueCap := append([]byte(nil), ue.UENetworkCapability...)
	ueRadioCapability := append([]byte(nil), ue.UERadioCapability...)
	kenb := append([]byte(nil), ue.KeNB...)
	kenbULNASCount := ue.KeNBULCount
	sgsPendingPaging := ue.SGsPendingPaging
	accessRestriction := ue.AccessRestrictionData
	servingTAI := ue.TAI
	ratFrequencySelectionPriorityID := ue.RATFrequencySelectionPriorityID
	kenbSource := "stored_snapshot"
	if len(kenb) == 0 {
		var err error
		kenb, kenbULNASCount, err = deriveAndStoreASContextLocked(ue)
		if err != nil {
			ue.Unlock()
			s.log.Error("s1ap: DeriveKeNB failed", zap.Error(err))
			return fmt.Errorf("DeriveKeNB: %w", err)
		}
		kenbSource = "derived_fallback"
	}
	ue.Unlock()
	procedure := resumeProcedureName(attachStep)
	if enbAddr == "" {
		return fmt.Errorf("s1ap: UE %d has no active S1 binding remote=%q enb_ue_id=%d state=%s generation=%d",
			mmeUEID, enbAddr, enbS1APID, bindingState.String(), bindingGeneration)
	}
	effectiveAMBR := s.logEffectiveUEAMBR(ue, "initial-context-setup")
	if kenbSource == "stored_snapshot" {
		s.logASSecuritySnapshotReused(ue)
	}
	comparisonKeNB := s.maybeComparisonKeNB(ue)
	s.logICSSecurityKeySelected(ue, procedure, map[bool]string{true: "snapshot", false: "fresh_derivation"}[kenbSource == "stored_snapshot"], kenb, comparisonKeNB)

	// Echo the UE's actual EEA/EIA bitmasks received in the Attach Request.
	// UENetworkCapability byte 0 = EEA bitmap, byte 1 = EIA bitmap.
	var eeaByte, eiaByte uint8
	if len(ueCap) >= 2 {
		eeaByte = ueCap[0]
		eiaByte = ueCap[1]
	}
	secCapValue := ies.EncodeUESecurityCapabilities(eeaByte, eiaByte)
	encAlgBits := uint16(eeaByte<<1) << 8
	intAlgBits := uint16(eiaByte<<1) << 8

	var erabValue []byte
	var ieList []pdu.ProtocolIE

	if len(bearers) > 0 {
		erabValue = encodeERABList(bearers, nasPDU)
		if effectiveAMBR.Downlink == 0 || effectiveAMBR.Uplink == 0 {
			return fmt.Errorf("s1ap: UE %d missing effective UE AMBR for Initial Context Setup (down=%d up=%d)", mmeUEID, effectiveAMBR.Downlink, effectiveAMBR.Uplink)
		}
		downlink := effectiveAMBR.Downlink
		uplink := effectiveAMBR.Uplink
		ambrValue := ies.EncodeUEAggregateMaxBitrate(downlink, uplink)
		ieList = []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
			{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbS1APID)},
			{ID: pdu.IEUEAggregateMaxBitrate, Criticality: aper.CriticalityReject, Value: ambrValue},
			{ID: pdu.IEERABToBeSetupListCtxtSUReq, Criticality: aper.CriticalityReject, Value: erabValue},
			{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityReject, Value: secCapValue},
			{ID: pdu.IESecurityKey, Criticality: aper.CriticalityReject, Value: ies.EncodeSecurityKey(kenb)},
		}
		// CS Fallback Indicator (TS 36.413 §9.2.3.21): this ICS is resuming a
		// NAS signalling connection the UE established in answer to a VLR
		// CS-call page (SGsAP-PAGING-REQUEST, service indicator = CS call).
		// sgs.smsonly is a network policy override: even if a VLR somehow
		// pages for a CS call, this MME never signals CSFB when smsonly is
		// set (see docs/sgs-ap.md).
		if sgsPendingPaging != nil && sgsPendingPaging.ServiceIndicator == uint8(sgsap.ServiceIndicatorCSCall) && !s.sgsCfg.SMSOnly {
			ieList = append(ieList, pdu.ProtocolIE{
				ID:          pdu.IECSFallbackIndicator,
				Criticality: aper.CriticalityIgnore,
				Value:       ies.EncodeCSFallbackIndicator(),
			})
		}
		// Handover Restriction List (TS 36.413 §9.2.1.22): conveys the HSS's
		// NR-as-secondary-RAT-in-E-UTRAN restriction (Access-Restriction-Data
		// bit 8) to the eNB, independent of what the UE declared over NAS —
		// the eNB may discover NR capability out-of-band via RRC regardless.
		// Appended before UERadioCapability to match the IE order declared
		// for InitialContextSetupRequestIEs in TS 36.413 §9.3.3 — some eNB
		// S1AP stacks (observed: Nokia) reject the message when optional IEs
		// arrive out of that order.
		if servingTAI != nil && accessRestriction.NRAsSecondaryRATInEUTRANNotAllowed() {
			ieList = append(ieList, pdu.ProtocolIE{
				ID:          pdu.IEHandoverRestrictionList,
				Criticality: aper.CriticalityIgnore,
				Value:       ies.EncodeHandoverRestrictionList(servingTAI.PLMN, true),
			})
		}
		if len(ueRadioCapability) > 0 {
			ieList = append(ieList, pdu.ProtocolIE{
				ID:          pdu.IEUERadioCapability,
				Criticality: aper.CriticalityIgnore,
				Value:       ies.EncodeUERadioCapability(ueRadioCapability),
			})
		}
		// Subscriber Profile ID for RAT/Frequency priority (TS 36.413
		// §9.2.1.39): forwards the HSS-subscribed value verbatim to drive the
		// eNB's idle-mode camp priority / inter-RAT handover decisions.
		if ratFrequencySelectionPriorityID > 0 {
			ieList = append(ieList, pdu.ProtocolIE{
				ID:          pdu.IESubscriberProfileIDforRFP,
				Criticality: aper.CriticalityIgnore,
				Value:       ies.EncodeSubscriberProfileIDforRFP(uint16(ratFrequencySelectionPriorityID)),
			})
		}
	}

	msg := pdu.BuildInitiatingMessage(pdu.ProcInitialContextSetup, aper.CriticalityReject, ieList)
	logFields := []zap.Field{
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbS1APID),
		zap.Strings("ie_list", describeS1APIEList(ieList)),
		zap.Uint64("ue_ambr_downlink", effectiveAMBR.Downlink),
		zap.Uint64("ue_ambr_uplink", effectiveAMBR.Uplink),
		zap.String("nas_ue_security_capability", hex.EncodeToString(ueCap)),
		zap.String("kenb_source", kenbSource),
		zap.Uint32("kenb_ul_nas_count", kenbULNASCount),
		zap.Uint32("current_ul_nas_count", currentULNASCount),
		zap.String("derived_s1ap_encryption_algorithms_bits", fmt.Sprintf("%016b", encAlgBits)),
		zap.String("derived_s1ap_integrity_algorithms_bits", fmt.Sprintf("%016b", intAlgBits)),
		zap.Int("encoded_ue_security_capabilities_len", len(secCapValue)),
		zap.Int("ics_len", len(msg)),
	}
	if len(bearers) > 0 {
		resumeICSebis := make([]uint8, 0, len(bearers))
		for _, bearer := range bearers {
			resumeICSebis = append(resumeICSebis, bearer.EBI)
		}
		logFields = append(logFields,
			zap.Uint8s("resume_ics_ebis", resumeICSebis),
			zap.String("erab_item_optional_bitmap", fmt.Sprintf("nas_pdu_present=%t ie_extensions_present=false", len(nasPDU) > 0)),
			zap.Int("erab_item_count", len(bearers)),
			zap.String("erab_id_encoded_bits", fmt.Sprintf("integer_extension=0 value=%04b", bearers[0].EBI&0x0f)),
			zap.String("qos_encoded_summary", fmt.Sprintf("qci=%d arp_priority=%d preemption_capability=%t preemption_vulnerability=%t", effectiveBearerQCI(bearers[0]), effectiveBearerARP(bearers[0]), bearers[0].PreemptionCapability, effectivePreemptionVulnerability(bearers[0]))),
			zap.String("transport_layer_address", fmt.Sprintf("extension=0 bits=32 ipv4=%s encoded_bitstring=%s", hex.EncodeToString(firstIPv4Bytes(bearers[0].SGWU_IP)), hex.EncodeToString(firstIPv4Bytes(bearers[0].SGWU_IP)))),
			zap.Int("nas_pdu_len", len(nasPDU)),
		)
	}
	if len(ueRadioCapability) > 0 {
		logFields = append(logFields,
			zap.Int("ue_radio_capability_len", len(ueRadioCapability)),
			zap.String("ue_radio_capability_hex", hex.EncodeToString(ueRadioCapability)),
		)
	}
	s.log.Debug("s1ap: Initial Context Setup Request encoded", logFields...)
	return s.sendToAssociationConfirmedWithAdmissionCallbacksAndCommit(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, preAdmit, fifoAdmit, func() error {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
		valid := indexedOK && indexed == ue && ue.S1BindingGeneration == bindingGeneration &&
			ue.ENBGlobalID == enbAddr && ue.S1AssociationEpoch == associationEpoch &&
			ue.ENBS1APID == enbS1APID && !ue.S1ResetPending && !ue.S1TerminalRemovalPending
		if valid && commit != nil {
			if err := commit(ue); err != nil {
				ue.Unlock()
				s.s1ReplacementMu.Unlock()
				return err
			}
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if !valid {
			return fmt.Errorf("s1ap: UE %d changed after confirmed Initial Context Setup", mmeUEID)
		}
		return nil
	})
}

func deriveAndStoreASContextLocked(ue *uecontext.Context) ([]byte, uint32, error) {
	if ue == nil {
		return nil, 0, fmt.Errorf("nil UE context")
	}
	ulNASCount := uint32(ue.ULNASCount)
	kenb, err := security.DeriveKeNB(ue.KASME, ulNASCount)
	if err != nil {
		return nil, 0, err
	}
	ue.KeNB = append([]byte(nil), kenb...)
	ue.KeNBULCount = ulNASCount
	ue.KeNBSnapshotGeneration = ue.S1BindingGeneration
	if nh, nhErr := security.DeriveNH(ue.KASME, kenb); nhErr == nil {
		ue.NH = nh
		ue.NCC = 1
	}
	return append([]byte(nil), kenb...), ulNASCount, nil
}

func (s *Server) armPostICSDebugWindow(ue *uecontext.Context, trigger string) {
	if ue == nil {
		return
	}
	ue.Lock()
	ue.PostICSDebugUntil = time.Now().Add(15 * time.Second)
	ue.PostICSDebugGeneration = ue.S1BindingGeneration
	ue.Unlock()
	s.logPostICSMutation(ue, "post_ics_watch_armed", "", "", zap.String("trigger", trigger))
}

func (s *Server) logPostICSDebugWindow(ue *uecontext.Context, event string, extra ...zap.Field) {
	s.logPostICSMutation(ue, event, "", "", extra...)
}

func describeS1APIEList(ieList []pdu.ProtocolIE) []string {
	out := make([]string, 0, len(ieList))
	for _, ie := range ieList {
		out = append(out, fmt.Sprintf("id=%d criticality=%d len=%d", ie.ID, ie.Criticality, len(ie.Value)))
	}
	return out
}

func findS1APIEValue(ieList []pdu.ProtocolIE, id uint16) []byte {
	for _, ie := range ieList {
		if ie.ID == id {
			return ie.Value
		}
	}
	return nil
}

func firstERABItemValue(erabList []byte) []byte {
	r := aper.NewBitReader(erabList)
	if _, err := aper.DecodeConstrainedWholeNumber(r, 1, 256); err != nil {
		return nil
	}
	r.AlignToByte()
	if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 65535); err != nil {
		return nil
	}
	if _, err := aper.DecodeCriticality(r); err != nil {
		return nil
	}
	item, err := aper.ReadOpenType(r)
	if err != nil {
		return nil
	}
	return item
}

func firstIPv4Bytes(ip []byte) []byte {
	if len(ip) >= 4 {
		return ip[:4]
	}
	return []byte{0, 0, 0, 0}
}

func uint64OrDefault(v uint32, fallback uint64) uint64 {
	if v == 0 {
		return fallback
	}
	return uint64(v)
}

// encodeEmptyERABList encodes an empty E-RAB-To-Be-Setup list (count=0).
// encodeERABList encodes an E-RABToBeSetupListCtxtSUReq with one or more items.
//
// The outer structure is an inner IE container (IE 52) wrapping an APER-encoded
// E-RABToBeSetupItemCtxtSUReq SEQUENCE per TS 36.413 §9.2.1.2.
//
// APER layout of E-RABToBeSetupItemCtxtSUReq:
//
//	ext=0 | nAS-PDU-present=0|1 | iE-Extensions-present=0
//	E-RAB-ID (0..15,...): extension bit + 4 bits constrained
//	E-RABLevelQoSParameters SEQUENCE: ext=0, QCI(0..255), ARP
//	transportLayerAddress BIT STRING (SIZE 1..160,...): ext=0, constrained-len=32, 4-byte IP
//	GTP-TEID OCTET STRING (SIZE 4): 4 bytes big-endian
//	nAS-PDU OCTET STRING (unconstrained): length+bytes  [only when present]
//
// When multiple bearers are encoded, only the first item can carry NAS-PDU and
// callers should normally pass nil for resume/service-request flows.
func encodeERABList(bearers []BearerInfo, nasPDU []byte) []byte {
	ow := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(ow, int64(len(bearers)), 1, 256)
	ow.AlignToByte()
	for i, bearer := range bearers {
		itemNAS := []byte(nil)
		if i == 0 && len(nasPDU) > 0 {
			itemNAS = nasPDU
		}
		itemBody := encodeERABItemBody(bearer, itemNAS)
		innerContainer := pdu.EncodeIEContainer([]pdu.ProtocolIE{
			{ID: pdu.IEERABToBeSetupItemCtxtSUReq, Criticality: aper.CriticalityReject, Value: itemBody},
		})
		if len(innerContainer) >= 2 {
			innerContainer = innerContainer[2:]
		}
		ow.WriteOctets(innerContainer)
	}
	return ow.Bytes()
}

func encodeERABItemBody(b BearerInfo, nasPDU []byte) []byte {
	nasPDUPresent := len(nasPDU) > 0
	gbrInfo, gbrPresent := deriveGBRQosInformation(b.BearerQoS)

	w := aper.NewBitWriter()

	w.WriteBit(0) // extension marker
	if nasPDUPresent {
		w.WriteBit(1)
	} else {
		w.WriteBit(0)
	}
	w.WriteBit(0)

	w.WriteBit(0)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.EBI), 0, 15)

	w.WriteBit(0) // extension marker
	if gbrPresent {
		w.WriteBit(1)
	} else {
		w.WriteBit(0)
	}
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(effectiveBearerQCI(b)), 0, 255)
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(effectiveBearerARP(b)), 0, 15)
	if b.PreemptionCapability {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}
	if effectivePreemptionVulnerability(b) {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}
	if gbrPresent {
		w.WriteBit(0) // extension marker
		w.WriteBit(0) // iE-Extensions absent
		encodeBitRateForERABSetup(w, gbrInfo.MaxBitrateDL)
		encodeBitRateForERABSetup(w, gbrInfo.MaxBitrateUL)
		encodeBitRateForERABSetup(w, gbrInfo.GuaranteedBitrateDL)
		encodeBitRateForERABSetup(w, gbrInfo.GuaranteedBitrateUL)
	}

	w.WriteBit(0) // no extension
	_ = aper.EncodeConstrainedWholeNumber(w, 32, 1, 160)
	w.AlignToByte()
	if len(b.SGWU_IP) >= 4 {
		w.WriteOctets(b.SGWU_IP[:4])
	} else {
		w.WriteOctets([]byte{0, 0, 0, 0})
	}

	w.AlignToByte()
	w.WriteOctet(byte(b.SGWU_TEID >> 24))
	w.WriteOctet(byte(b.SGWU_TEID >> 16))
	w.WriteOctet(byte(b.SGWU_TEID >> 8))
	w.WriteOctet(byte(b.SGWU_TEID))

	if nasPDUPresent {
		w.AlignToByte()
		_ = aper.EncodeLength(w, len(nasPDU), 0, -1)
		w.WriteOctets(nasPDU)
	}

	return w.Bytes()
}

func effectiveBearerQCI(b BearerInfo) uint8 {
	if b.QCI != 0 {
		return b.QCI
	}
	return 9
}

func effectiveBearerARP(b BearerInfo) uint8 {
	if b.ARPPriority != 0 {
		return b.ARPPriority
	}
	return 8
}

func effectivePreemptionVulnerability(b BearerInfo) bool {
	return b.PreemptionVulnerability
}
