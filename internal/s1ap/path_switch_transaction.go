// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

type x2PathSwitchRequest struct {
	MMEID, ENBID           uint32
	Bearers                []pathSwitchBearer
	TAI                    ies.TAI
	ECGI                   ies.ECGI
	Capabilities           []byte
	ExpectedTargetGlobalID string
}

// The transaction is guarded by s1ReplacementMu -> UE. Each session remains
// visible in pendingProcedureMBRs until its exact S11 callback is terminal.
// No independent timeout may erase an owner while S11 is still retransmitting.
type x2PathSwitchTransaction struct {
	S1Handover                    bool
	ReleaseHandoverTarget         func()
	StartedAt                     time.Time
	UE                            *uecontext.Context
	Lifetime                      *uecontext.LifetimeLease
	Request                       x2PathSwitchRequest
	Generation, BindingGeneration uint64
	SourceRemote                  string
	SourceEpoch                   uint64
	SourceENBID                   uint32
	TargetRemote                  string
	TargetEpoch                   uint64
	Owners                        []*pendingProcedureModifyBearer
	Remaining                     int
	Failed                        bool
	Completed                     bool
	Finish                        sync.Once
}

type x2PathSwitchDispatch struct {
	Owner   *pendingProcedureModifyBearer
	Request *gtpv2.ModifyBearerRequest
}

func parseX2PathSwitchRequest(ieList []pdu.ProtocolIE) (x2PathSwitchRequest, error) {
	var out x2PathSwitchRequest
	seen := make(map[uint16]bool)
	var decodeErr error
	for _, ie := range ieList {
		if seen[ie.ID] {
			return out, fmt.Errorf("duplicate IE %d", ie.ID)
		}
		seen[ie.ID] = true
		switch ie.ID {
		case pdu.IESourceMMEUES1APID:
			out.MMEID, decodeErr = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			out.ENBID, decodeErr = ies.DecodeENBUEApID(ie.Value)
		case pdu.IEERABToBeSwitchedInDownlinkList:
			out.Bearers, decodeErr = decodePathSwitchERABList(ie.Value)
		case pdu.IETAI:
			if len(ie.Value) != 6 || ie.Value[0] != 0 {
				return out, fmt.Errorf("invalid TAI sequence")
			}
			out.TAI, decodeErr = ies.DecodeTAI(ie.Value[1:])
		case pdu.IECGI:
			if len(ie.Value) != 8 || ie.Value[0] != 0 || ie.Value[7]&15 != 0 {
				return out, fmt.Errorf("invalid ECGI sequence")
			}
			out.ECGI, decodeErr = ies.DecodeECGI(ie.Value[1:])
		case pdu.IEUESecurityCapabilities:
			// Root SEQUENCE and the two extensible SIZE(16) bit strings.
			if len(ie.Value) != 5 || ie.Value[0]&0xe0 != 0 || ie.Value[2]&0x10 != 0 || ie.Value[4]&15 != 0 {
				return out, fmt.Errorf("unsupported UE security capabilities")
			}
			out.Capabilities = append([]byte(nil), ie.Value...)
		default:
			if ie.Criticality == aper.CriticalityReject {
				return out, fmt.Errorf("unsupported reject-critical IE %d", ie.ID)
			}
		}
		if decodeErr != nil {
			return out, fmt.Errorf("IE %d: %w", ie.ID, decodeErr)
		}
	}
	for _, id := range []uint16{pdu.IESourceMMEUES1APID, pdu.IEENBS1APID, pdu.IEERABToBeSwitchedInDownlinkList, pdu.IETAI, pdu.IECGI, pdu.IEUESecurityCapabilities} {
		if !seen[id] {
			return out, fmt.Errorf("missing mandatory IE %d", id)
		}
	}
	if out.MMEID == 0 || len(out.Bearers) == 0 || out.TAI.MCC != out.ECGI.MCC || out.TAI.MNC != out.ECGI.MNC {
		return out, fmt.Errorf("invalid identity or inconsistent location")
	}
	return out, nil
}

func (s *Server) validateX2Target(remote string, epoch uint64, req x2PathSwitchRequest) error {
	if !s.associationIsCurrent(remote, epoch) {
		return fmt.Errorf("target association is stale")
	}
	enb := s.getENB(remote)
	if enb == nil {
		if epoch == 0 {
			return nil
		} // direct unit-test channel seam only
		return fmt.Errorf("target has not completed S1 setup")
	}
	enb.mu.Lock()
	defer enb.mu.Unlock()
	if !enb.SetupComplete || enb.AssociationEpoch != epoch || (req.ExpectedTargetGlobalID != "" && enb.GlobalENBID.Serialise() != req.ExpectedTargetGlobalID) {
		return fmt.Errorf("target setup/epoch mismatch")
	}
	cellENB := req.ECGI.ECGI >> 8
	if enb.GlobalENBID.ENB.Type == ies.ENBIDTypeHome {
		cellENB = req.ECGI.ECGI
	}
	if enb.GlobalENBID.ENB.Value != cellENB {
		return fmt.Errorf("target cell does not belong to eNB")
	}
	for _, ta := range enb.AcceptedTAs {
		if ta.TAC != req.TAI.TAC {
			continue
		}
		for _, plmn := range ta.BroadcastPLMNs {
			if plmn.MCC == req.TAI.MCC && plmn.MNC == req.TAI.MNC {
				return nil
			}
		}
	}
	return fmt.Errorf("target TAI is not served by this MME/eNB association")
}

func buildX2PathSwitchGroupsLocked(ue *uecontext.Context, requested []pathSwitchBearer) ([]serviceRequestMBRGroup, error) {
	defaultOwners := make(map[uint8]*uecontext.PDNContext)
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI == 0 {
			continue
		}
		if previous, ok := defaultOwners[pdn.DefaultEBI]; ok && previous != pdn {
			return nil, fmt.Errorf("duplicate default EBI owner %d", pdn.DefaultEBI)
		}
		defaultOwners[pdn.DefaultEBI] = pdn
	}
	for _, bearer := range ue.DedicatedBearers {
		if bearer == nil || !bearer.ERABEstablished {
			continue
		}
		if _, ok := defaultOwners[bearer.LinkedEBI]; !ok && bearer.LinkedEBI != ue.DefaultEBI {
			return nil, fmt.Errorf("dedicated EBI %d has no linked PDN", bearer.AssignedEBI)
		}
	}
	updates, err := pathSwitchMBRBearersFromContextLocked(ue, requested)
	if err != nil {
		return nil, err
	}
	// Build ownership from the live PDN registry rather than copying all EBIs
	// into the first PDN's S11 tunnel. Dedicated bearers follow their LinkedEBI.
	oldGroups := serviceRequestMBRGroupsLocked(ue)
	groupForEBI := make(map[uint8]int)
	for i, group := range oldGroups {
		if group.sgwAddr == "" || group.sgwcTEID == 0 || group.mmeS11TEID == 0 {
			return nil, fmt.Errorf("incomplete S11 session owner")
		}
		for _, bearer := range group.bearers {
			if _, exists := groupForEBI[bearer.EBI]; exists {
				return nil, fmt.Errorf("ambiguous EBI %d", bearer.EBI)
			}
			groupForEBI[bearer.EBI] = i
		}
		oldGroups[i].bearers = nil
	}
	// This initial same-MME implementation requires all established bearers.
	// Rejecting a missing voice bearer is safer than acknowledging a silent call.
	if len(updates) != len(groupForEBI) {
		return nil, fmt.Errorf("incomplete handover bearer set")
	}
	for _, bearer := range updates {
		i, ok := groupForEBI[bearer.EBI]
		if !ok {
			return nil, fmt.Errorf("EBI %d has no exact S11 owner", bearer.EBI)
		}
		oldGroups[i].bearers = append(oldGroups[i].bearers, bearer)
	}
	sort.Slice(oldGroups, func(i, j int) bool {
		if oldGroups[i].sgwAddr != oldGroups[j].sgwAddr {
			return oldGroups[i].sgwAddr < oldGroups[j].sgwAddr
		}
		return oldGroups[i].sgwcTEID < oldGroups[j].sgwcTEID
	})
	return oldGroups, nil
}

func (s *Server) reserveX2PathSwitch(ue *uecontext.Context, lifetime *uecontext.LifetimeLease, remote string, epoch uint64, req x2PathSwitchRequest) (*x2PathSwitchTransaction, []x2PathSwitchDispatch, error) {
	return s.reserveMobilityPathSwitch(ue, lifetime, remote, epoch, req, 0)
}

func (s *Server) reserveMobilityPathSwitch(ue *uecontext.Context, lifetime *uecontext.LifetimeLease, remote string, epoch uint64, req x2PathSwitchRequest, hoGeneration uint64) (*x2PathSwitchTransaction, []x2PathSwitchDispatch, error) {
	if err := s.validateX2Target(remote, epoch, req); err != nil {
		return nil, nil, err
	}
	// Tuple reservation order is tuple -> replacement -> UE everywhere.
	unlockTuple, err := s.lockS1TupleMutation(ue, remote, epoch, req.ENBID)
	if err != nil {
		return nil, nil, err
	}
	defer unlockTuple()
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	current, ok := s.ueManager.GetByMMEID(req.MMEID)
	if !ok || current != ue || !lifetime.Valid() || s.s1Replacements[ue] != nil ||
		ue.S1PathSwitchPending || ue.S1ResetPending || ue.S1TerminalRemovalPending || ue.S1DisconnectPending ||
		ue.S1ReleasePending || ue.S1InitialUEOwnerPending || ue.S1DDNDispatchOperations != 0 ||
		ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMConnected || ue.S1BindingState != uecontext.S1BindingActive ||
		ue.ENBGlobalID == "" || ue.S1BindingGeneration == ^uint64(0) || ue.S1PathSwitchGeneration == ^uint64(0) ||
		!s.associationIsCurrent(remote, epoch) || !s.associationIsCurrent(ue.ENBGlobalID, ue.S1AssociationEpoch) {
		return nil, nil, fmt.Errorf("UE binding is not available for X2 handover")
	}
	if hoGeneration == 0 {
		if ue.HOState != uecontext.HOStateNone {
			return nil, nil, fmt.Errorf("another handover is in progress")
		}
	} else if ue.HOState != uecontext.HOStateExecuting || ue.HOGeneration != hoGeneration ||
		ue.HOSrcBindingGeneration != ue.S1BindingGeneration || ue.HOSrcENBAddr != ue.ENBGlobalID || ue.HOSrcAssociationEpoch != ue.S1AssociationEpoch ||
		ue.HOSrcENBS1APID != ue.ENBS1APID || ue.HOTargetENBAddr != remote || ue.HOTargetAssociationEpoch != epoch || ue.HOTargetENBUEID != req.ENBID {
		return nil, nil, fmt.Errorf("S1 handover generation or endpoint no longer owns notification")
	}
	if ue.S1AssociationOperations != 0 {
		if hoGeneration != 0 {
			if ue.S1OperationsDrained == nil {
				ue.S1OperationsDrained = make(chan struct{})
			}
			return nil, nil, handoverCallbacksBusy{drained: ue.S1OperationsDrained}
		}
		return nil, nil, fmt.Errorf("UE-associated operation in progress")
	}
	if stable, why := s.accessSessionStableLocked(ue); !stable {
		return nil, nil, fmt.Errorf("access mutation pending: %s", why)
	}
	if hoGeneration != 0 && !handoverSessionsUnchangedLocked(ue) {
		return nil, nil, fmt.Errorf("radio bearer, QoS or gateway ownership changed since S1 preparation")
	}
	if len(ue.KASME) != 32 || len(ue.NH) != 32 {
		return nil, nil, fmt.Errorf("missing AS security context")
	}
	groups, err := buildX2PathSwitchGroupsLocked(ue, req.Bearers)
	if err != nil || len(groups) == 0 {
		return nil, nil, fmt.Errorf("handover sessions: %v", err)
	}
	if !s.ueManager.PromoteLifetimeToOperation(lifetime) {
		return nil, nil, fmt.Errorf("UE lifetime cancelled")
	}
	var releaseTarget func()
	if hoGeneration != 0 {
		releaseTarget, ue.HOReleaseTargetReservation = ue.HOReleaseTargetReservation, nil
		ue.StopTimer("T_HO_EXEC")
		clearHandoverStateLocked(ue)
	}
	ue.S1PathSwitchGeneration++
	tx := &x2PathSwitchTransaction{S1Handover: hoGeneration != 0, ReleaseHandoverTarget: releaseTarget, StartedAt: time.Now(), UE: ue, Lifetime: lifetime, Request: req,
		Generation: ue.S1PathSwitchGeneration, BindingGeneration: ue.S1BindingGeneration,
		SourceRemote: ue.ENBGlobalID, SourceEpoch: ue.S1AssociationEpoch, SourceENBID: ue.ENBS1APID,
		TargetRemote: remote, TargetEpoch: epoch, Remaining: len(groups)}
	ue.S1PathSwitchPending = true
	ue.S1PathSwitchFromS1Handover = tx.S1Handover
	ue.S1PathSwitchBindingGeneration = ue.S1BindingGeneration
	ue.S1PathSwitchRemote = remote
	ue.S1PathSwitchAssociationEpoch = epoch
	ue.S1PathSwitchENBID = req.ENBID
	ue.S1AssociationOperations++
	dispatches := make([]x2PathSwitchDispatch, 0, len(groups))
	for _, group := range groups {
		owner := &pendingProcedureModifyBearer{X2: tx, Kind: procedureModifyBearerPathSwitch,
			UE: ue, MMEUEID: req.MMEID, BindingGeneration: ue.S1BindingGeneration,
			SGWAddress: group.sgwAddr, SGWCTEID: group.sgwcTEID, MMES11TEID: group.mmeS11TEID,
			Bearers: cloneModifyBearers(group.bearers), OldRemote: tx.SourceRemote, OldENBID: tx.SourceENBID,
			TargetRemote: remote, TargetENBID: req.ENBID}
		owner.CorrelationID = s.nextProcedureMBRCorrelationLocked(owner.Kind, ue)
		tx.Owners = append(tx.Owners, owner)
		s.pendingProcedureMBRs.Store(owner.CorrelationID, owner)
		dispatches = append(dispatches, x2PathSwitchDispatch{Owner: owner, Request: &gtpv2.ModifyBearerRequest{
			SGWAddress: group.sgwAddr, SGWC_TEID: group.sgwcTEID, ExpectedMMES11TEID: group.mmeS11TEID,
			Bearers: cloneModifyBearers(group.bearers), RATType: gtpv2.RATTypeEUTRAN, CorrelationID: owner.CorrelationID}})
	}
	return tx, dispatches, nil
}

func (s *Server) x2PathSwitchOwnedLocked(tx *x2PathSwitchTransaction) bool {
	ue := tx.UE
	current, ok := s.ueManager.GetByMMEID(tx.Request.MMEID)
	return ok && current == ue && tx.Lifetime.Valid() && s.s1Replacements[ue] == nil &&
		ue.S1PathSwitchPending && ue.S1PathSwitchGeneration == tx.Generation &&
		ue.S1PathSwitchBindingGeneration == tx.BindingGeneration && ue.S1BindingGeneration == tx.BindingGeneration &&
		ue.ENBGlobalID == tx.SourceRemote && ue.S1AssociationEpoch == tx.SourceEpoch && ue.ENBS1APID == tx.SourceENBID &&
		ue.S1PathSwitchRemote == tx.TargetRemote && ue.S1PathSwitchAssociationEpoch == tx.TargetEpoch && ue.S1PathSwitchENBID == tx.Request.ENBID
}

func (s *Server) handleX2PathSwitchMBRResult(owner *pendingProcedureModifyBearer, resp *gtpv2.ModifyBearerResponse, callbackErr error) {
	tx := owner.X2
	s.s1ReplacementMu.Lock()
	tx.UE.Lock()
	current, ok := s.pendingProcedureMBRs.Load(owner.CorrelationID)
	if !ok || current != owner || tx.Completed {
		tx.UE.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	s.pendingProcedureMBRs.Delete(owner.CorrelationID)
	tx.Remaining--
	if !procedureModifyBearerAccepted(owner, resp, callbackErr) {
		tx.Failed = true
	}
	final := tx.Remaining == 0
	if final {
		tx.Completed = true
	}
	tx.UE.Unlock()
	s.s1ReplacementMu.Unlock()
	if final {
		if tx.S1Handover {
			if tx.ReleaseHandoverTarget != nil {
				defer tx.ReleaseHandoverTarget()
			}
			s.completeS1HandoverPath(tx)
			return
		}
		s.completeX2PathSwitch(tx)
	}
}

func (s *Server) completeX2PathSwitch(tx *x2PathSwitchTransaction) {
	ue := tx.UE
	s.s1ReplacementMu.Lock()
	ue.Lock()
	eligible := !tx.Failed && s.x2PathSwitchOwnedLocked(tx) && !ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending
	nextNH, nhErr := security.DeriveNH(ue.KASME, ue.NH)
	nextNCC := (ue.NCC + 1) % 8
	restriction := ue.AccessRestrictionData
	tai := emmTAIFromS1AP(&tx.Request.TAI)
	var capability []byte
	if len(ue.UENetworkCapability) >= 2 {
		capability = ies.EncodeUESecurityCapabilities(ue.UENetworkCapability[0], ue.UENetworkCapability[1])
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !eligible || nhErr != nil {
		s.failX2PathSwitch(tx)
		return
	}
	ack := buildPathSwitchAck(tx.Request.MMEID, tx.Request.ENBID, encodeSecurityContextIE(nextNH, nextNCC), restriction, tai)
	// TS33.401: the MME's stored capabilities are authoritative on mismatch.
	if len(capability) != 0 && !bytes.Equal(capability, tx.Request.Capabilities) {
		decoded, _ := pdu.Decode(ack)
		list, _ := pdu.DecodeProcedureIEContainer(decoded.Value)
		list = append(list, pdu.ProtocolIE{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityIgnore, Value: capability})
		ack = pdu.BuildSuccessfulOutcome(pdu.ProcPathSwitchRequest, aper.CriticalityReject, list)
	}
	check := func() error {
		unlockTuple, err := s.lockS1TupleMutation(ue, tx.TargetRemote, tx.TargetEpoch, tx.Request.ENBID)
		if err != nil {
			return err
		}
		defer unlockTuple()
		s.s1ReplacementMu.Lock()
		defer s.s1ReplacementMu.Unlock()
		ue.Lock()
		defer ue.Unlock()
		if !s.x2PathSwitchOwnedLocked(tx) || ue.S1ResetPending || ue.S1TerminalRemovalPending || ue.S1DisconnectPending {
			return fmt.Errorf("X2 owner changed before ACK")
		}
		return nil
	}
	commit := func() error {
		unlockTuple, err := s.lockS1TupleMutation(ue, tx.TargetRemote, tx.TargetEpoch, tx.Request.ENBID)
		if err != nil {
			return err
		}
		defer unlockTuple()
		s.s1ReplacementMu.Lock()
		defer s.s1ReplacementMu.Unlock()
		ue.Lock()
		defer ue.Unlock()
		if !s.x2PathSwitchOwnedLocked(tx) || ue.S1ResetPending || ue.S1TerminalRemovalPending || ue.S1DisconnectPending {
			return fmt.Errorf("X2 owner changed after ACK")
		}
		ue.ENBGlobalID = tx.TargetRemote
		ue.S1AssociationEpoch = tx.TargetEpoch
		ue.ENBS1APID = tx.Request.ENBID
		ue.S1BindingGeneration++
		ue.S1BindingState = uecontext.S1BindingActive
		applyPathSwitchBearersLocked(ue, tx.Request.Bearers)
		s.applyS1APLocationToUELocked(ue, &tx.Request.TAI, &tx.Request.ECGI)
		ue.NH = nextNH
		ue.NCC = nextNCC
		ue.SetECMState(emm.ECMConnected)
		clearPathSwitchReservationLocked(ue)
		return nil
	}
	err := s.sendToAssociationConfirmedWithAdmissionAndCommit(tx.TargetRemote, tx.TargetEpoch, ack, s1ReplacementSCTPWriteTimeout, check, commit)
	if err != nil {
		s.log.Warn("s1ap: PathSwitch: acknowledge failed", zap.Error(err))
		s.failX2PathSwitch(tx)
		return
	}
	metrics.PathSwitchTotal.WithLabelValues("success").Inc()
	s.log.Info("s1ap: PathSwitch: success, acknowledged target",
		zap.Uint32("mme_ue_id", tx.Request.MMEID), zap.String("source", tx.SourceRemote), zap.String("target", tx.TargetRemote),
		zap.Int("sessions", len(tx.Owners)), zap.Int("bearers", len(tx.Request.Bearers)), zap.Int64("elapsed_ms", time.Since(tx.StartedAt).Milliseconds()))
	s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	s.finishX2PathSwitch(tx)
}

func (s *Server) finishX2PathSwitch(tx *x2PathSwitchTransaction) {
	tx.Finish.Do(func() { s.finishUEAssociationOperationWithLifetime(tx.UE, tx.Lifetime) })
}

// Every MBR has reached a terminal S11 result before this path runs. Therefore
// releasing all access tunnels cannot be overtaken by a late MBR retransmission.
func (s *Server) failX2PathSwitch(tx *x2PathSwitchTransaction) {
	if tx.S1Handover {
		metrics.HandoverTotal.WithLabelValues("execution", "s11_error").Inc()
	} else {
		metrics.PathSwitchTotal.WithLabelValues("s11_error").Inc()
	}
	ue := tx.UE
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owned := s.x2PathSwitchOwnedLocked(tx)
	ownReset := !ue.S1ResetPending ||
		(ue.S1ResetRemote == tx.SourceRemote && ue.S1ResetAssociationEpoch == tx.SourceEpoch && ue.S1ResetENBID == tx.SourceENBID) ||
		(ue.S1ResetRemote == tx.TargetRemote && ue.S1ResetAssociationEpoch == tx.TargetEpoch && ue.S1ResetENBID == tx.Request.ENBID)
	targetDisconnect := disconnectOwnerMatchesLocked(ue, tx.TargetRemote, tx.TargetEpoch) &&
		(tx.TargetRemote != tx.SourceRemote || tx.TargetEpoch != tx.SourceEpoch)
	recoverAccess := owned && ownReset && !ue.S1TerminalRemovalPending && (!ue.S1DisconnectPending || targetDisconnect)
	if owned {
		clearPathSwitchReservationLocked(ue)
	}
	if recoverAccess {
		if targetDisconnect {
			// The target walker owns a separate counted operation and is waiting
			// for this X2 operation. Cancel only its exact target reservation,
			// wake it, and let it release its own operation after revalidation.
			// The X2 lease transfers to source-session RABR without an owner gap.
			if ue.S1DisconnectQuiesce != nil && !ue.S1DisconnectQuiesceSignalled {
				close(ue.S1DisconnectQuiesce)
				ue.S1DisconnectQuiesceSignalled = true
			}
			clearDisconnectOwnerLocked(ue)
		}
		// Transfer the existing operation/lifetime to the already tested
		// all-session Release Access Bearers owner. Its existing policy retains
		// non-GBR EPS sessions; retained GBR follows exact terminal DSR cleanup.
		ue.S1DisconnectPending = true
		ue.S1DisconnectRemote = tx.SourceRemote
		ue.S1DisconnectAssociationEpoch = tx.SourceEpoch
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	// A stale result must never send an outcome for a later logical S1 owner.
	if owned {
		if tx.S1Handover {
			_ = s.sendUEContextReleaseCommandCauseOnAssociation(tx.TargetRemote, tx.TargetEpoch, tx.Request.MMEID, tx.Request.ENBID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
			_ = s.sendUEContextReleaseCommandCauseOnAssociation(tx.SourceRemote, tx.SourceEpoch, tx.Request.MMEID, tx.SourceENBID, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
		} else {
			s.sendPathSwitchFailureOnAssociation(tx.TargetRemote, tx.TargetEpoch, tx.Request.MMEID, tx.Request.ENBID)
		}
	}
	if recoverAccess {
		_, _, _, consumed := s.beginDisconnectedAssociationRABR(ue, tx.SourceRemote, tx.SourceEpoch, tx.Lifetime)
		if consumed {
			tx.Finish.Do(func() {})
			return
		}
		s.s1ReplacementMu.Lock()
		ue.Lock()
		if disconnectOwnerMatchesLocked(ue, tx.SourceRemote, tx.SourceEpoch) {
			clearDisconnectOwnerLocked(ue)
			ue.S1TerminalRemovalPending = true
			ue.S1TerminalNetworkDetachPending = true
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
	}
	s.finishX2PathSwitch(tx)
}
