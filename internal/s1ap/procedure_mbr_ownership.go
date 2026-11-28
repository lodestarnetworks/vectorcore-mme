// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"strings"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

const procedureMBRCorrelationPrefix = "s1-procedure-mbr/"

type procedureModifyBearerKind uint8

const (
	procedureModifyBearerPathSwitch procedureModifyBearerKind = iota + 1
	procedureModifyBearerHandover
	procedureModifyBearerInterMMETAU
)

// pendingProcedureModifyBearer is the immutable owner for a non-ICS S11 MBR
// which can change either the S1-U endpoint or the SGW's MME control endpoint.
// It stays published until the S11 client's exact response/timeout owner has
// stopped retransmitting, so BBM can never RABR and then be overtaken by a
// delayed access-enabling MBR.
type pendingProcedureModifyBearer struct {
	X2                *x2PathSwitchTransaction
	CorrelationID     string
	Kind              procedureModifyBearerKind
	UE                *uecontext.Context
	MMEUEID           uint32
	BindingGeneration uint64
	SGWAddress        string
	SGWCTEID          uint32
	MMES11TEID        uint32
	Bearers           []gtpv2.ModifyBearer

	OldRemote string
	OldENBID  uint32

	TargetRemote string
	TargetENBID  uint32
	PathBearers  []pathSwitchBearer

	HOSourceRemote string
	HOSourceENBID  uint32
	HOTargetTEID   uint32
	HOTargetIP     net.IP
}

type procedureModifyBearerOutcome struct {
	kind          procedureModifyBearerKind
	accepted      bool
	stale         bool
	ue            *uecontext.Context
	mmeUEID       uint32
	targetRemote  string
	targetENBID   uint32
	sourceRemote  string
	sourceENBID   uint32
	ackNH         []byte
	ackNCC        uint8
	servingTAI    *emm.TAI
	correlationID string
}

func cloneModifyBearers(in []gtpv2.ModifyBearer) []gtpv2.ModifyBearer {
	out := make([]gtpv2.ModifyBearer, 0, len(in))
	for _, bearer := range in {
		bearer.ENBU_IP = append(net.IP(nil), bearer.ENBU_IP...)
		out = append(out, bearer)
	}
	return out
}

func (s *Server) nextProcedureMBRCorrelationLocked(kind procedureModifyBearerKind, ue *uecontext.Context) string {
	s.nextProcedureMBRID++
	if s.nextProcedureMBRID == 0 {
		s.nextProcedureMBRID++
	}
	return fmt.Sprintf("%s%d/%d/g%d", procedureMBRCorrelationPrefix, kind, s.nextProcedureMBRID, ue.S1BindingGeneration)
}

func mmeS11TEIDForOwnerLocked(ue *uecontext.Context, peer string, sgwcTEID uint32) uint32 {
	if ue.LocalS11TEID != 0 && ue.SGWAddress == peer && ue.SGWC_TEID == sgwcTEID {
		return ue.LocalS11TEID
	}
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.SGWAddress == peer && pdn.SGWC_TEID == sgwcTEID && pdn.LocalS11TEID != 0 {
			return pdn.LocalS11TEID
		}
	}
	return 0
}

func (s *Server) publishPathSwitchMBR(ue *uecontext.Context, remote string, enbID uint32, bearers []pathSwitchBearer, wireBearers []gtpv2.ModifyBearer) (*pendingProcedureModifyBearer, *gtpv2.ModifyBearerRequest, error) {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	if s.s1Replacements[ue] != nil || s.hasPendingProcedureModifyBearerLocked(ue) || s.hasPendingAccessModifyBearerLocked(ue) {
		return nil, nil, fmt.Errorf("another S1 access owner is active")
	}
	if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMConnected || ue.ENBGlobalID == "" || ue.SGWC_TEID == 0 || ue.SGWAddress == "" {
		return nil, nil, fmt.Errorf("path switch owner state changed")
	}
	mmeTEID := mmeS11TEIDForOwnerLocked(ue, ue.SGWAddress, ue.SGWC_TEID)
	if mmeTEID == 0 {
		return nil, nil, fmt.Errorf("path switch requires expected MME S11 TEID")
	}
	owner := &pendingProcedureModifyBearer{
		Kind: procedureModifyBearerPathSwitch, UE: ue, MMEUEID: ue.MMEUES1APID,
		BindingGeneration: ue.S1BindingGeneration, SGWAddress: ue.SGWAddress,
		SGWCTEID: ue.SGWC_TEID, MMES11TEID: mmeTEID,
		Bearers: cloneModifyBearers(wireBearers), OldRemote: ue.ENBGlobalID, OldENBID: ue.ENBS1APID,
		TargetRemote: remote, TargetENBID: enbID,
	}
	for _, bearer := range bearers {
		owner.PathBearers = append(owner.PathBearers, pathSwitchBearer{EBI: bearer.EBI, TEID: bearer.TEID, IP: append(net.IP(nil), bearer.IP...)})
	}
	owner.CorrelationID = s.nextProcedureMBRCorrelationLocked(owner.Kind, ue)
	req := &gtpv2.ModifyBearerRequest{
		SGWAddress: owner.SGWAddress, SGWC_TEID: owner.SGWCTEID,
		Bearers: cloneModifyBearers(owner.Bearers), RATType: gtpv2.RATTypeEUTRAN,
		CorrelationID: owner.CorrelationID, ExpectedMMES11TEID: owner.MMES11TEID,
	}
	s.pendingProcedureMBRs.Store(owner.CorrelationID, owner)
	return owner, req, nil
}

func (s *Server) publishHandoverMBR(ue *uecontext.Context, targetRemote string, targetENBID uint32) (*pendingProcedureModifyBearer, *gtpv2.ModifyBearerRequest, error) {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	if s.s1Replacements[ue] != nil || s.hasPendingProcedureModifyBearerLocked(ue) || s.hasPendingAccessModifyBearerLocked(ue) {
		return nil, nil, fmt.Errorf("another S1 access owner is active")
	}
	if ue.HOState != uecontext.HOStateExecuting || ue.HOTargetENBAddr != targetRemote || ue.HOTargetENBUEID != targetENBID ||
		ue.SGWAddress == "" || ue.SGWC_TEID == 0 || ue.HOTargetENBU_TEID == 0 || len(ue.HOTargetENBU_IP) == 0 {
		return nil, nil, fmt.Errorf("handover owner state changed")
	}
	mmeTEID := mmeS11TEIDForOwnerLocked(ue, ue.SGWAddress, ue.SGWC_TEID)
	if mmeTEID == 0 {
		return nil, nil, fmt.Errorf("handover requires expected MME S11 TEID")
	}
	bearer := gtpv2.ModifyBearer{EBI: ue.DefaultEBI, ENBU_TEID: ue.HOTargetENBU_TEID, ENBU_IP: append(net.IP(nil), ue.HOTargetENBU_IP...)}
	owner := &pendingProcedureModifyBearer{
		Kind: procedureModifyBearerHandover, UE: ue, MMEUEID: ue.MMEUES1APID,
		BindingGeneration: ue.S1BindingGeneration, SGWAddress: ue.SGWAddress,
		SGWCTEID: ue.SGWC_TEID, MMES11TEID: mmeTEID, Bearers: []gtpv2.ModifyBearer{bearer},
		OldRemote: ue.ENBGlobalID, OldENBID: ue.ENBS1APID,
		TargetRemote: targetRemote, TargetENBID: targetENBID,
		HOSourceRemote: ue.HOSrcENBAddr, HOSourceENBID: ue.HOSrcENBS1APID,
		HOTargetTEID: ue.HOTargetENBU_TEID, HOTargetIP: append(net.IP(nil), ue.HOTargetENBU_IP...),
	}
	owner.CorrelationID = s.nextProcedureMBRCorrelationLocked(owner.Kind, ue)
	req := &gtpv2.ModifyBearerRequest{
		SGWAddress: owner.SGWAddress, SGWC_TEID: owner.SGWCTEID,
		Bearers: cloneModifyBearers(owner.Bearers), RATType: gtpv2.RATTypeEUTRAN,
		CorrelationID: owner.CorrelationID, ExpectedMMES11TEID: owner.MMES11TEID,
	}
	s.pendingProcedureMBRs.Store(owner.CorrelationID, owner)
	return owner, req, nil
}

func (s *Server) publishInterMMETAUMBR(ue *uecontext.Context, localTEID uint32) (*pendingProcedureModifyBearer, *gtpv2.ModifyBearerRequest, error) {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	if s.s1Replacements[ue] != nil || s.hasPendingProcedureModifyBearerLocked(ue) || s.hasPendingAccessModifyBearerLocked(ue) {
		return nil, nil, fmt.Errorf("another S1 access owner is active")
	}
	sgwAddress := ue.SGWAddress
	if sgwAddress == "" && len(ue.SGWC_IP) != 0 {
		sgwAddress = net.JoinHostPort(ue.SGWC_IP.String(), "2123")
	}
	if localTEID == 0 || sgwAddress == "" || ue.SGWC_TEID == 0 || ue.DefaultEBI == 0 || ue.ENBU_TEID == 0 || len(ue.ENBU_IP) == 0 {
		return nil, nil, fmt.Errorf("inter-MME TAU MBR owner is incomplete")
	}
	ue.SGWAddress = sgwAddress
	ue.LocalS11TEID = localTEID
	bearer := gtpv2.ModifyBearer{EBI: ue.DefaultEBI, ENBU_TEID: ue.ENBU_TEID, ENBU_IP: append(net.IP(nil), ue.ENBU_IP...)}
	owner := &pendingProcedureModifyBearer{
		Kind: procedureModifyBearerInterMMETAU, UE: ue, MMEUEID: ue.MMEUES1APID,
		BindingGeneration: ue.S1BindingGeneration, SGWAddress: sgwAddress,
		SGWCTEID: ue.SGWC_TEID, MMES11TEID: localTEID, Bearers: []gtpv2.ModifyBearer{bearer},
		OldRemote: ue.ENBGlobalID, OldENBID: ue.ENBS1APID,
	}
	owner.CorrelationID = s.nextProcedureMBRCorrelationLocked(owner.Kind, ue)
	req := &gtpv2.ModifyBearerRequest{
		SGWAddress: owner.SGWAddress, SGWC_TEID: owner.SGWCTEID,
		Bearers: cloneModifyBearers(owner.Bearers), RATType: gtpv2.RATTypeEUTRAN,
		MMEC_TEID: localTEID, MMEC_IP: net.IP(s.s11LocalIP),
		CorrelationID: owner.CorrelationID, ExpectedMMES11TEID: owner.MMES11TEID,
	}
	s.pendingProcedureMBRs.Store(owner.CorrelationID, owner)
	return owner, req, nil
}

func procedureModifyBearerAccepted(owner *pendingProcedureModifyBearer, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if owner == nil || callbackErr != nil || resp == nil || !gtpv2.IsAcceptedCause(resp.Cause) {
		return false
	}
	expected := make(map[uint8]struct{}, len(owner.Bearers))
	for _, bearer := range owner.Bearers {
		expected[bearer.EBI] = struct{}{}
	}
	seen := make(map[uint8]struct{}, len(resp.ModifiedBearers))
	for _, result := range resp.ModifiedBearers {
		if _, ok := expected[result.EBI]; !ok || result.Cause == 0 || !gtpv2.IsAcceptedCause(result.Cause) {
			return false
		}
		if _, duplicate := seen[result.EBI]; duplicate {
			return false
		}
		seen[result.EBI] = struct{}{}
	}
	if len(resp.RemovedBearers) != 0 || len(seen) != len(expected) {
		return false
	}
	return true
}

func procedureModifyBearerEnvelopeExact(owner *pendingProcedureModifyBearer, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if owner == nil {
		return false
	}
	if resp == nil {
		return callbackErr != nil
	}
	if resp.Peer != owner.SGWAddress || resp.SeqNum == 0 || resp.RequestedSGWCTEID != owner.SGWCTEID ||
		resp.ExpectedMMES11TEID != owner.MMES11TEID {
		return false
	}
	if resp.ResponseHeaderTEID != 0 && resp.ResponseHeaderTEID != owner.MMES11TEID {
		return false
	}
	return callbackErr != nil || resp.ResponseHeaderTEID == owner.MMES11TEID
}

func (s *Server) handlePendingProcedureModifyBearerResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if !strings.HasPrefix(correlationID, procedureMBRCorrelationPrefix) {
		return false
	}
	value, ok := s.pendingProcedureMBRs.Load(correlationID)
	if !ok {
		return true
	}
	owner, ok := value.(*pendingProcedureModifyBearer)
	if !ok || owner == nil {
		s.pendingProcedureMBRs.CompareAndDelete(correlationID, value)
		return true
	}
	if owner.MMEUEID != mmeUEID || !procedureModifyBearerEnvelopeExact(owner, resp, callbackErr) {
		return true
	}

	if owner.X2 != nil {
		s.handleX2PathSwitchMBRResult(owner, resp, callbackErr)
		return true
	}

	accepted := procedureModifyBearerAccepted(owner, resp, callbackErr)
	ue := owner.UE
	s.s1ReplacementMu.Lock()
	current, stillOwned := s.pendingProcedureMBRs.Load(correlationID)
	if !stillOwned || current != owner {
		s.s1ReplacementMu.Unlock()
		return true
	}
	ue.Lock()
	exact := ue.MMEUES1APID == owner.MMEUEID && ue.S1BindingGeneration == owner.BindingGeneration && s.s1Replacements[ue] == nil
	if exact {
		switch owner.Kind {
		case procedureModifyBearerPathSwitch:
			exact = ue.ENBGlobalID == owner.OldRemote && ue.ENBS1APID == owner.OldENBID
		case procedureModifyBearerHandover:
			exact = ue.HOState == uecontext.HOStateExecuting && ue.HOTargetENBAddr == owner.TargetRemote &&
				ue.HOTargetENBUEID == owner.TargetENBID && ue.HOSrcENBAddr == owner.HOSourceRemote &&
				ue.HOSrcENBS1APID == owner.HOSourceENBID && ue.HOTargetENBU_TEID == owner.HOTargetTEID &&
				ue.HOTargetENBU_IP.Equal(owner.HOTargetIP)
		case procedureModifyBearerInterMMETAU:
			exact = ue.LocalS11TEID == owner.MMES11TEID && ue.SGWAddress == owner.SGWAddress && ue.SGWC_TEID == owner.SGWCTEID
		default:
			exact = false
		}
	}
	s.pendingProcedureMBRs.CompareAndDelete(correlationID, owner)
	if !exact {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return true
	}

	var ackNH []byte
	var ackNCC uint8
	var accessRestriction = ue.AccessRestrictionData
	servingTAI := ue.TAI
	if owner.Kind == procedureModifyBearerPathSwitch && accepted {
		currentNH := append([]byte(nil), ue.NH...)
		currentNCC := ue.NCC
		ue.ENBS1APID = owner.TargetENBID
		ue.ENBGlobalID = owner.TargetRemote
		applyPathSwitchBearersLocked(ue, owner.PathBearers)
		ue.SetECMState(emm.ECMConnected)
		ue.S1BindingGeneration++
		if len(currentNH) == 32 {
			if nextNH, err := security.DeriveNH(ue.KASME, currentNH); err == nil {
				ue.NH = nextNH
				ue.NCC = (currentNCC + 1) % 8
			}
		}
		ackNH, ackNCC = currentNH, currentNCC
	}
	if owner.Kind == procedureModifyBearerHandover {
		// The Handover Notify proves the UE reached the target. Preserve the
		// established behavior on an exact S11 terminal result, while keeping the
		// S11 retransmit owner visible until that result is final.
		ue.ENBS1APID = owner.TargetENBID
		ue.ENBGlobalID = owner.TargetRemote
		ue.ENBU_TEID = owner.HOTargetTEID
		ue.ENBU_IP = append(net.IP(nil), owner.HOTargetIP...)
		ue.HOState = uecontext.HOStateNone
		ue.HOSrcENBAddr = ""
		ue.HOSrcENBS1APID = 0
		ue.HOTargetENBAddr = ""
		ue.HOTargetENBUEID = 0
		ue.HOTargetENBU_TEID = 0
		ue.HOTargetENBU_IP = nil
		ue.HOSrcToTgtContainer = nil
		ue.SetECMState(emm.ECMConnected)
		ue.S1BindingGeneration++
		if len(ue.NH) == 32 {
			if nextNH, err := security.DeriveNH(ue.KASME, ue.NH); err == nil {
				ue.NH = nextNH
				ue.NCC = (ue.NCC + 1) % 8
			}
		}
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	switch owner.Kind {
	case procedureModifyBearerPathSwitch:
		if !accepted {
			metrics.PathSwitchTotal.WithLabelValues("s11_error").Inc()
			s.sendPathSwitchFailure(owner.TargetRemote, owner.MMEUEID, owner.TargetENBID)
			return true
		}
		metrics.PathSwitchTotal.WithLabelValues("success").Inc()
		secCtxValue := encodeSecurityContextIE(ackNH, ackNCC)
		s.sendPathSwitchAck(owner.TargetRemote, owner.MMEUEID, owner.TargetENBID, secCtxValue, accessRestriction, servingTAI)
		s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	case procedureModifyBearerHandover:
		if !accepted {
			metrics.HandoverTotal.WithLabelValues("execution", "s11_error").Inc()
		}
		metrics.HandoverTotal.WithLabelValues("execution", "success").Inc()
		s.sendUEContextReleaseCommandCause(owner.HOSourceRemote, owner.MMEUEID, owner.HOSourceENBID,
			ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkSuccessfulHandover)
		s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	case procedureModifyBearerInterMMETAU:
		if !accepted {
			metrics.InterMMETAUTotal.WithLabelValues("s11_error").Inc()
			s.log.Warn("s10: exact inter-MME TAU Modify Bearer failed",
				zap.Uint32("mme_ue_id", owner.MMEUEID), zap.String("correlation_id", correlationID), zap.Error(callbackErr))
		}
	}
	return true
}
