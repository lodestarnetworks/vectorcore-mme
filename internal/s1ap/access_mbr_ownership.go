// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

const accessMBRCorrelationPrefix = "s1-access-mbr/"

// pendingAccessModifyBearer is the immutable local owner for an S11 Modify
// Bearer which can enable an eNB forwarding path.  A correlation identifies
// one UE lifetime, S1 binding generation and PDN; it is never inferred from Go
// map iteration order.
type pendingAccessModifyBearer struct {
	CorrelationID     string
	UE                *uecontext.Context
	MMEUEID           uint32
	BindingGeneration uint64
	SGWAddress        string
	SGWCTEID          uint32
	MMES11TEID        uint32
	Members           []pendingAccessModifyBearerPDN
	Bearers           []gtpv2.ModifyBearer
}

type pendingAccessModifyBearerPDN struct {
	PDN          *uecontext.PDNContext
	Legacy       bool
	APN          string
	DefaultEBI   uint8
	ENBUTEID     uint32
	ENBUIP       net.IP
	ExpectedEBIs []uint8
}

type accessModifyBearerDispatch struct {
	Owner   *pendingAccessModifyBearer
	Request *gtpv2.ModifyBearerRequest
}

// publishAccessModifyBearerLocked publishes the callback owner in the same
// replacementMu -> UE critical section which marks the PDN pending.  Callers
// must hold both locks and must perform S11 I/O only after releasing them.
func (s *Server) publishAccessModifyBearerLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, req *gtpv2.ModifyBearerRequest) (*pendingAccessModifyBearer, error) {
	if ue == nil || pdn == nil || req == nil {
		return nil, fmt.Errorf("nil access Modify Bearer owner")
	}
	if s.s1Replacements[ue] != nil {
		return nil, fmt.Errorf("S1 replacement owns UE")
	}
	return s.publishAccessModifyBearerMembersLocked(ue, []*uecontext.PDNContext{pdn}, false, req)
}

// publishAccessModifyBearerGroupLocked owns every default PDN represented by a
// grouped resume MBR. Dedicated EBIs are mapped to their linked default PDN;
// all members share one wire response and one immutable correlation owner.
func (s *Server) publishAccessModifyBearerGroupLocked(ue *uecontext.Context, req *gtpv2.ModifyBearerRequest) (*pendingAccessModifyBearer, error) {
	if ue == nil || req == nil {
		return nil, fmt.Errorf("nil grouped access Modify Bearer owner")
	}
	byDefault := make(map[uint8]*uecontext.PDNContext, len(ue.PDNs))
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI != 0 {
			byDefault[pdn.DefaultEBI] = pdn
		}
	}
	seen := make(map[*uecontext.PDNContext]struct{})
	members := make([]*uecontext.PDNContext, 0, len(req.Bearers))
	includeLegacy := false
	for _, bearer := range req.Bearers {
		pdn := byDefault[bearer.EBI]
		if pdn == nil {
			if dedicated := ue.DedicatedBearers[bearer.EBI]; dedicated != nil {
				pdn = byDefault[dedicated.LinkedEBI]
			}
		}
		if pdn == nil {
			linkedEBI := bearer.EBI
			if dedicated := ue.DedicatedBearers[bearer.EBI]; dedicated != nil {
				linkedEBI = dedicated.LinkedEBI
			}
			if linkedEBI == ue.DefaultEBI && ue.DefaultEBI != 0 {
				includeLegacy = true
				continue
			}
			return nil, fmt.Errorf("grouped access Modify Bearer EBI %d has no retained PDN owner", bearer.EBI)
		}
		if _, duplicate := seen[pdn]; duplicate {
			continue
		}
		seen[pdn] = struct{}{}
		members = append(members, pdn)
	}
	if len(req.Bearers) == 0 {
		found := false
		for _, pdn := range byDefault {
			if pdn.DefaultEBI == req.EBI {
				members = append(members, pdn)
				found = true
				break
			}
		}
		if !found && req.EBI == ue.DefaultEBI && ue.DefaultEBI != 0 {
			includeLegacy = true
		}
	}
	if len(members) == 0 && !includeLegacy {
		return nil, fmt.Errorf("grouped access Modify Bearer has no PDN members")
	}
	return s.publishAccessModifyBearerMembersLocked(ue, members, includeLegacy, req)
}

func (s *Server) publishAccessModifyBearerMembersLocked(ue *uecontext.Context, members []*uecontext.PDNContext, includeLegacy bool, req *gtpv2.ModifyBearerRequest) (*pendingAccessModifyBearer, error) {
	if ue == nil || req == nil {
		return nil, fmt.Errorf("nil access Modify Bearer owner")
	}
	if s.s1Replacements[ue] != nil {
		return nil, fmt.Errorf("S1 replacement owns UE")
	}
	if strings.TrimSpace(req.SGWAddress) == "" || req.SGWC_TEID == 0 {
		return nil, fmt.Errorf("access Modify Bearer requires exact SGW S11 owner")
	}
	if len(members) == 0 && !includeLegacy {
		return nil, fmt.Errorf("access Modify Bearer requires at least one PDN member")
	}
	if req.ExpectedMMES11TEID == 0 {
		for _, pdn := range members {
			if pdn != nil && pdn.LocalS11TEID != 0 {
				req.ExpectedMMES11TEID = pdn.LocalS11TEID
				break
			}
		}
		if req.ExpectedMMES11TEID == 0 {
			req.ExpectedMMES11TEID = ue.LocalS11TEID
		}
	}
	if req.ExpectedMMES11TEID == 0 {
		return nil, fmt.Errorf("access Modify Bearer requires expected MME S11 TEID")
	}
	for _, pdn := range members {
		if pdn == nil {
			return nil, fmt.Errorf("nil access Modify Bearer PDN member")
		}
		if pdn.SGWAddress != req.SGWAddress || pdn.SGWC_TEID != req.SGWC_TEID {
			return nil, fmt.Errorf("PDN EBI %d S11 owner differs from grouped request", pdn.DefaultEBI)
		}
		if pdn.LocalS11TEID != 0 && pdn.LocalS11TEID != req.ExpectedMMES11TEID {
			return nil, fmt.Errorf("PDN EBI %d MME S11 owner differs from grouped request", pdn.DefaultEBI)
		}
		if pdn.ModifyBearerCorrelationID != "" {
			return nil, fmt.Errorf("PDN EBI %d already has access Modify Bearer owner %q", pdn.DefaultEBI, pdn.ModifyBearerCorrelationID)
		}
	}
	if includeLegacy {
		if ue.DefaultEBI == 0 || ue.SGWAddress != req.SGWAddress || ue.SGWC_TEID != req.SGWC_TEID ||
			(ue.LocalS11TEID != 0 && ue.LocalS11TEID != req.ExpectedMMES11TEID) {
			return nil, fmt.Errorf("legacy default EBI %d S11 owner differs from grouped request", ue.DefaultEBI)
		}
	}
	s.nextAccessMBRID++
	if s.nextAccessMBRID == 0 {
		s.nextAccessMBRID++
	}
	correlationID := fmt.Sprintf("%s%d/g%d", accessMBRCorrelationPrefix, s.nextAccessMBRID, ue.S1BindingGeneration)
	bearers := make([]gtpv2.ModifyBearer, 0, len(req.Bearers))
	for _, bearer := range req.Bearers {
		bearer.ENBU_IP = append(net.IP(nil), bearer.ENBU_IP...)
		bearers = append(bearers, bearer)
	}
	owner := &pendingAccessModifyBearer{
		CorrelationID:     correlationID,
		UE:                ue,
		MMEUEID:           ue.MMEUES1APID,
		BindingGeneration: ue.S1BindingGeneration,
		SGWAddress:        req.SGWAddress,
		SGWCTEID:          req.SGWC_TEID,
		MMES11TEID:        req.ExpectedMMES11TEID,
		Bearers:           bearers,
	}
	if len(owner.Bearers) == 0 {
		owner.Bearers = []gtpv2.ModifyBearer{{EBI: req.EBI, ENBU_TEID: req.ENBU_TEID, ENBU_IP: append(net.IP(nil), req.ENBU_IP...)}}
	}
	for _, pdn := range members {
		owner.Members = append(owner.Members, pendingAccessModifyBearerPDN{
			PDN: pdn, APN: pdn.APN, DefaultEBI: pdn.DefaultEBI,
			ENBUTEID: pdn.ENBU_TEID, ENBUIP: append(net.IP(nil), pdn.ENBU_IP...),
		})
	}
	if includeLegacy {
		owner.Members = append(owner.Members, pendingAccessModifyBearerPDN{
			Legacy: true, APN: ue.APN, DefaultEBI: ue.DefaultEBI,
			ENBUTEID: ue.ENBU_TEID, ENBUIP: append(net.IP(nil), ue.ENBU_IP...),
		})
	}
	seenBearer := make(map[uint8]struct{}, len(owner.Bearers))
	for _, bearer := range owner.Bearers {
		if bearer.EBI == 0 || bearer.ENBU_TEID == 0 || len(bearer.ENBU_IP) == 0 {
			return nil, fmt.Errorf("access Modify Bearer has incomplete EBI %d endpoint", bearer.EBI)
		}
		if _, duplicate := seenBearer[bearer.EBI]; duplicate {
			return nil, fmt.Errorf("access Modify Bearer repeats EBI %d", bearer.EBI)
		}
		seenBearer[bearer.EBI] = struct{}{}
		mapped := 0
		for index := range owner.Members {
			member := &owner.Members[index]
			if bearer.EBI == member.DefaultEBI {
				member.ExpectedEBIs = append(member.ExpectedEBIs, bearer.EBI)
				mapped++
				continue
			}
			if dedicated := ue.DedicatedBearers[bearer.EBI]; dedicated != nil && dedicated.LinkedEBI == member.DefaultEBI {
				member.ExpectedEBIs = append(member.ExpectedEBIs, bearer.EBI)
				mapped++
			}
		}
		if mapped != 1 {
			return nil, fmt.Errorf("access Modify Bearer EBI %d maps to %d PDN members", bearer.EBI, mapped)
		}
	}
	for index := range owner.Members {
		if len(owner.Members[index].ExpectedEBIs) == 0 {
			return nil, fmt.Errorf("access Modify Bearer PDN EBI %d has no expected bearer result", owner.Members[index].DefaultEBI)
		}
	}
	req.CorrelationID = correlationID
	for _, member := range owner.Members {
		if member.PDN != nil {
			member.PDN.ModifyBearerCorrelationID = correlationID
			member.PDN.ModifyBearerBindingGeneration = owner.BindingGeneration
		}
	}
	s.pendingAccessMBRs.Store(correlationID, owner)
	return owner, nil
}

// publishResumeAccessModifyBearersLocked publishes every per-session owner
// before any grouped MBR is sent. Thus a collision cannot reserve in the gap
// between two PDN/session requests. Callers hold replacementMu -> UE.
func (s *Server) publishResumeAccessModifyBearersLocked(ue *uecontext.Context, groups []serviceRequestMBRGroup) ([]accessModifyBearerDispatch, error) {
	dispatches := make([]accessModifyBearerDispatch, 0, len(groups))
	for _, group := range groups {
		if group.sgwcTEID == 0 || len(group.bearers) == 0 {
			continue
		}
		bearers := make([]gtpv2.ModifyBearer, 0, len(group.bearers))
		for _, bearer := range group.bearers {
			bearer.ENBU_IP = append(net.IP(nil), bearer.ENBU_IP...)
			bearers = append(bearers, bearer)
		}
		req := &gtpv2.ModifyBearerRequest{
			SGWAddress:         group.sgwAddr,
			SGWC_TEID:          group.sgwcTEID,
			Bearers:            bearers,
			RATType:            gtpv2.RATTypeEUTRAN,
			ExpectedMMES11TEID: group.mmeS11TEID,
		}
		owner, err := s.publishAccessModifyBearerGroupLocked(ue, req)
		if err != nil {
			for _, dispatch := range dispatches {
				s.pendingAccessMBRs.CompareAndDelete(dispatch.Owner.CorrelationID, dispatch.Owner)
				for index := range dispatch.Owner.Members {
					pdn := dispatch.Owner.Members[index].PDN
					if pdn != nil && pdn.ModifyBearerCorrelationID == dispatch.Owner.CorrelationID {
						pdn.ModifyBearerCorrelationID = ""
						pdn.ModifyBearerBindingGeneration = 0
					}
				}
			}
			return nil, err
		}
		dispatches = append(dispatches, accessModifyBearerDispatch{Owner: owner, Request: req})
	}
	for _, dispatch := range dispatches {
		for index := range dispatch.Owner.Members {
			pdn := dispatch.Owner.Members[index].PDN
			if pdn == nil {
				continue
			}
			pdn.ModifyBearerSent = true
			pdn.ModifyBearerAccepted = false
			pdn.ModifyBearerFailed = false
			pdn.State = "modify-bearer-pending"
		}
	}
	return dispatches, nil
}

func (s *Server) dispatchResumeAccessModifyBearers(mmeUEID uint32, kind string, dispatches []accessModifyBearerDispatch) {
	for _, dispatch := range dispatches {
		if err := s.s11.SendMBR(mmeUEID, dispatch.Request); err != nil {
			s.log.Warn("s1ap: resume access SendMBR failed",
				zap.String("kind", kind), zap.String("correlation_id", dispatch.Owner.CorrelationID), zap.Error(err))
			s.HandleMBRResult(mmeUEID, dispatch.Owner.CorrelationID, nil, err)
		}
	}
}

func (s *Server) hasPendingAccessModifyBearerLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingAccessMBRs.Range(func(_, value any) bool {
		owner, ok := value.(*pendingAccessModifyBearer)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}

func (s *Server) hasPendingProcedureModifyBearerLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingProcedureMBRs.Range(func(_, value any) bool {
		owner, ok := value.(*pendingProcedureModifyBearer)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}

func (s *Server) hasPendingERABModificationLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingERABModificationInds.Range(func(_, value any) bool {
		owner, ok := value.(*pendingERABModificationIndication)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}

// s1ReplacementAccessStableLocked is the fail-closed reservation inventory.
// It is called with replacementMu -> UE held.  Any operation which can add an
// S11 session or mutate an access TEID keeps the collision on its temporary S1
// tuple; it may not overlap the all-session RABR snapshot.
func (s *Server) s1ReplacementAccessStableLocked(ue *uecontext.Context) (bool, string) {
	if ue.HOState != uecontext.HOStateNone {
		return false, "handover"
	}
	return s.accessSessionStableLocked(ue)
}

func (s *Server) accessSessionStableLocked(ue *uecontext.Context) (bool, string) {
	if s.hasPendingCreateSessionLocked(ue) {
		return false, "owned-create-session"
	}
	if ue.PendingPDN != nil {
		return false, "pending-pdn"
	}
	if len(ue.PendingBearerTransactions) != 0 {
		return false, "pending-bearer-transaction"
	}
	if s.hasPendingCreateBearerFinalResponseLocked(ue) {
		return false, "owned-create-bearer-final-response"
	}
	if len(ue.PendingERABProcedures) != 0 {
		return false, "pending-erab-procedure"
	}
	if s.hasPendingAccessModifyBearerLocked(ue) {
		return false, "owned-access-modify-bearer"
	}
	if s.hasPendingProcedureModifyBearerLocked(ue) {
		return false, "owned-procedure-modify-bearer"
	}
	if s.hasPendingERABModificationLocked(ue) {
		return false, "owned-erab-modification"
	}
	if s.hasPendingDeleteSessionLocked(ue) {
		return false, "owned-delete-session"
	}
	if s.hasPendingLinkedDefaultAdvanceLocked(ue) {
		return false, "owned-linked-default-advance"
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.ModifyBearerCorrelationID != "" || pdn.State == "modify-bearer-pending" ||
			(pdn.ModifyBearerSent && !pdn.ModifyBearerAccepted && !pdn.ModifyBearerFailed) {
			return false, fmt.Sprintf("pdn-%d-modify-bearer", pdn.DefaultEBI)
		}
		if pdnDisconnectInProgress(pdn) {
			return false, fmt.Sprintf("pdn-%d-disconnect", pdn.DefaultEBI)
		}
	}
	return true, ""
}

func accessModifyBearerMemberAccepted(member *pendingAccessModifyBearerPDN, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if member == nil || callbackErr != nil || resp == nil || !gtpv2.IsAcceptedCause(resp.Cause) {
		return false
	}
	results := make(map[uint8]gtpv2.ModifyBearerBearerResult, len(resp.ModifiedBearers))
	duplicates := make(map[uint8]bool)
	for _, result := range resp.ModifiedBearers {
		if _, exists := results[result.EBI]; exists {
			duplicates[result.EBI] = true
		}
		results[result.EBI] = result
	}
	removed := make(map[uint8]struct{}, len(resp.RemovedBearers))
	for _, result := range resp.RemovedBearers {
		removed[result.EBI] = struct{}{}
	}
	if len(member.ExpectedEBIs) == 0 {
		return false
	}
	for _, ebi := range member.ExpectedEBIs {
		result, ok := results[ebi]
		_, wasRemoved := removed[ebi]
		if !ok || duplicates[ebi] || wasRemoved || result.Cause == 0 || !gtpv2.IsAcceptedCause(result.Cause) {
			return false
		}
	}
	return true
}

// accessModifyBearerResponseSetExact rejects ambiguous duplicate or
// unrequested bearer results before any member is marked accepted. Missing or
// explicitly failed expected EBIs are handled per PDN by
// accessModifyBearerMemberAccepted so a partial response records truthful
// outcomes for every member in the single atomic callback application.
func accessModifyBearerResponseSetExact(owner *pendingAccessModifyBearer, resp *gtpv2.ModifyBearerResponse) bool {
	if owner == nil || resp == nil {
		return false
	}
	expected := make(map[uint8]struct{}, len(owner.Bearers))
	for _, bearer := range owner.Bearers {
		if bearer.EBI == 0 {
			return false
		}
		expected[bearer.EBI] = struct{}{}
	}
	if len(expected) == 0 {
		return false
	}
	seenModified := make(map[uint8]struct{}, len(resp.ModifiedBearers))
	for _, result := range resp.ModifiedBearers {
		if _, ok := expected[result.EBI]; !ok {
			return false
		}
		if _, duplicate := seenModified[result.EBI]; duplicate {
			return false
		}
		seenModified[result.EBI] = struct{}{}
	}
	seenRemoved := make(map[uint8]struct{}, len(resp.RemovedBearers))
	for _, result := range resp.RemovedBearers {
		if _, ok := expected[result.EBI]; !ok {
			return false
		}
		// A bearer cannot be both modified and removed by the same response.
		// Treat the whole response as malformed instead of letting the two
		// independently-built sets produce an order-dependent PDN outcome.
		if _, modified := seenModified[result.EBI]; modified {
			return false
		}
		if _, duplicate := seenRemoved[result.EBI]; duplicate {
			return false
		}
		seenRemoved[result.EBI] = struct{}{}
	}
	return true
}

func accessModifyBearerEnvelopeExact(owner *pendingAccessModifyBearer, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if owner == nil {
		return false
	}
	// A synchronous local SendMBR error has no wire envelope. The immutable
	// correlation owner is sufficient to fail it before any datagram exists.
	if resp == nil {
		return callbackErr != nil
	}
	if resp.Peer != owner.SGWAddress || resp.SeqNum == 0 ||
		resp.RequestedSGWCTEID != owner.SGWCTEID ||
		resp.ExpectedMMES11TEID != owner.MMES11TEID {
		return false
	}
	// Timeouts have no response header; decoded success/rejection/error does.
	if resp.ResponseHeaderTEID != 0 && resp.ResponseHeaderTEID != owner.MMES11TEID {
		return false
	}
	if callbackErr == nil && resp.ResponseHeaderTEID != owner.MMES11TEID {
		return false
	}
	return true
}

type accessModifyBearerPDNOutcome struct {
	APN             string
	EBI             uint8
	NASAccepted     bool
	ERABEstablished bool
	Accepted        bool
	Retry           bool
	RetryAttempt    uint8
	Failure         error
}

type accessModifyBearerDDNResolution struct {
	TransactionID string
	Generation    uint64
	Completed     bool
	Failed        bool
	ResumeEBIs    []uint8
	Attempts      uint8
	Elapsed       time.Duration
}

// accessModifyBearerDDNResolutionLocked reduces a complete access-MBR owner
// result into at most one UE-wide paging outcome. A grouped response may carry
// several PDNs, while a DDN wake may name one or several default/dedicated
// bearers. Resolving once per PDN makes the terminal result depend on Go/member
// iteration order; instead, inspect every wake-owned bearer after all PDN
// outcomes have been applied and after the current owner has been removed.
//
// The caller holds replacementMu -> UE. Other per-session MBR owners remain
// visible in pendingAccessMBRs, so a wake spanning distinct S11 sessions waits
// for the final exact owner rather than completing on an unrelated first
// response.
func (s *Server) accessModifyBearerDDNResolutionLocked(ue *uecontext.Context, outcomes []accessModifyBearerPDNOutcome) accessModifyBearerDDNResolution {
	var resolution accessModifyBearerDDNResolution
	if ue == nil || ue.DDNPaging == nil || ddnPagingTerminal(ue.DDNPaging.Status) {
		return resolution
	}
	tx := ue.DDNPaging
	requested := make(map[uint8]struct{}, len(tx.JoinedBearers)+1)
	if tx.InitialBearerEBI != 0 {
		requested[tx.InitialBearerEBI] = struct{}{}
	}
	for ebi := range tx.JoinedBearers {
		if ebi != 0 {
			requested[ebi] = struct{}{}
		}
	}

	// A DDN without an EBI identifies only the control session. Conservatively
	// require every resumed PDN in this UE to have settled successfully.
	if len(requested) == 0 {
		for _, pdn := range ue.PDNs {
			if pdn != nil && pdn.DefaultEBI != 0 && (pdn.ModifyBearerSent || pdn.ERABEstablished) {
				requested[pdn.DefaultEBI] = struct{}{}
			}
		}
		if len(requested) == 0 && ue.DefaultEBI != 0 {
			requested[ue.DefaultEBI] = struct{}{}
		}
	}
	if len(requested) == 0 {
		return resolution
	}
	settled := make(map[uint8]accessModifyBearerPDNOutcome, len(outcomes))
	for _, outcome := range outcomes {
		settled[outcome.EBI] = outcome
	}

	allReady := true
	for bearerEBI := range requested {
		defaultEBI := bearerEBI
		if dedicated := ue.DedicatedBearers[bearerEBI]; dedicated != nil {
			defaultEBI = dedicated.LinkedEBI
		}
		var pdn *uecontext.PDNContext
		for _, candidate := range ue.PDNs {
			if candidate != nil && candidate.DefaultEBI == defaultEBI {
				pdn = candidate
				break
			}
		}
		if pdn == nil {
			// Legacy single-PDN state has no PDN map entry.
			outcome, settledNow := settled[defaultEBI]
			if defaultEBI != ue.DefaultEBI || !settledNow || !outcome.Accepted || ue.ENBU_TEID == 0 || len(ue.ENBU_IP) == 0 {
				allReady = false
			}
			continue
		}
		if pdn.ModifyBearerCorrelationID != "" {
			if _, pending := s.pendingAccessMBRs.Load(pdn.ModifyBearerCorrelationID); pending {
				return resolution
			}
		}
		ready := pdn.ModifyBearerAccepted && !pdn.ModifyBearerFailed && pdn.ERABEstablished &&
			pdn.ENBU_TEID != 0 && len(pdn.ENBU_IP) != 0
		if dedicated := ue.DedicatedBearers[bearerEBI]; dedicated != nil {
			ready = ready && dedicated.ERABEstablished && dedicated.ENBS1UTEID != 0 && len(dedicated.ENBS1UIP) != 0
		}
		if !ready {
			allReady = false
		}
	}

	resolution.TransactionID = tx.ID
	resolution.Generation = tx.Generation
	resolution.ResumeEBIs = make([]uint8, 0, len(requested))
	for ebi := range requested {
		resolution.ResumeEBIs = append(resolution.ResumeEBIs, ebi)
	}
	sort.Slice(resolution.ResumeEBIs, func(i, j int) bool { return resolution.ResumeEBIs[i] < resolution.ResumeEBIs[j] })
	resolution.Attempts = tx.PagingAttemptCount
	resolution.Elapsed = time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	stopDDNPagingTimersLocked(ue, tx)
	if allReady {
		tx.Status = uecontext.DDNPagingCompleted
		tx.LastDDNAt = time.Now()
		resolution.Completed = true
	} else {
		tx.Status = uecontext.DDNPagingFailed
		tx.WakeDeferred = false
		tx.FailureCause = gtpv2.CauseSystemFailure
		tx.FailureReason = "modify_bearer_failed"
		resolution.Failed = true
	}
	s.releaseDDNWakeS11OwnerLocked(tx)
	return resolution
}

// handlePendingAccessModifyBearerResult consumes only the exact immutable
// owner.  Publication/removal and PDN mutation share replacementMu, so BBM
// cannot snapshot between "no pending owner" and the final endpoint write.
func (s *Server) handlePendingAccessModifyBearerResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, callbackErr error) bool {
	if !strings.HasPrefix(correlationID, accessMBRCorrelationPrefix) {
		return false
	}
	value, ok := s.pendingAccessMBRs.Load(correlationID)
	if !ok {
		// A late/duplicate callback for a once-owned correlation is consumed and
		// may never fall through to an unrelated PDN.
		return true
	}
	owner, ok := value.(*pendingAccessModifyBearer)
	if !ok || owner == nil {
		s.pendingAccessMBRs.CompareAndDelete(correlationID, value)
		return true
	}
	if owner.MMEUEID != mmeUEID {
		s.log.Warn("s1ap: access Modify Bearer callback MME owner mismatch",
			zap.String("correlation_id", correlationID),
			zap.Uint32("expected_mme_ue_id", owner.MMEUEID),
			zap.Uint32("received_mme_ue_id", mmeUEID))
		return true
	}
	if !accessModifyBearerEnvelopeExact(owner, resp, callbackErr) {
		s.log.Warn("s1ap: access Modify Bearer callback envelope mismatch; owner preserved",
			zap.String("correlation_id", correlationID),
			zap.String("expected_peer", owner.SGWAddress), zap.Uint32("expected_sgwc_teid", owner.SGWCTEID),
			zap.Uint32("expected_mme_s11_teid", owner.MMES11TEID))
		return true
	}

	ue := owner.UE
	s.s1ReplacementMu.Lock()
	current, stillOwned := s.pendingAccessMBRs.Load(correlationID)
	if !stillOwned || current != owner {
		s.s1ReplacementMu.Unlock()
		return true
	}
	ue.Lock()
	exact := ue.MMEUES1APID == owner.MMEUEID && ue.S1BindingGeneration == owner.BindingGeneration
	for index := range owner.Members {
		member := &owner.Members[index]
		if member.Legacy {
			if member.PDN != nil || ue.DefaultEBI != member.DefaultEBI ||
				!strings.EqualFold(ue.APN, member.APN) || ue.SGWAddress != owner.SGWAddress ||
				ue.SGWC_TEID != owner.SGWCTEID {
				exact = false
				break
			}
			continue
		}
		current := false
		for _, pdn := range ue.PDNs {
			if pdn == member.PDN {
				current = true
				break
			}
		}
		if !current || member.PDN.DefaultEBI != member.DefaultEBI ||
			!strings.EqualFold(member.PDN.APN, member.APN) ||
			member.PDN.ModifyBearerCorrelationID != owner.CorrelationID ||
			member.PDN.ModifyBearerBindingGeneration != owner.BindingGeneration ||
			member.PDN.SGWAddress != owner.SGWAddress || member.PDN.SGWC_TEID != owner.SGWCTEID {
			exact = false
			break
		}
	}
	for _, expected := range owner.Bearers {
		current, ok := desiredOrCurrentBearerTransportLocked(ue, expected.EBI, nil)
		if !ok || current.TEID != expected.ENBU_TEID || !current.IP.Equal(expected.ENBU_IP) {
			exact = false
			break
		}
	}
	if !exact || s.s1Replacements[ue] != nil {
		// The result belongs to an older lifetime/binding.  Consume it without
		// changing either the current forwarding endpoint or a newer PDN owner.
		s.pendingAccessMBRs.CompareAndDelete(correlationID, owner)
		for index := range owner.Members {
			pdn := owner.Members[index].PDN
			if pdn != nil && pdn.ModifyBearerCorrelationID == correlationID {
				pdn.ModifyBearerCorrelationID = ""
				pdn.ModifyBearerBindingGeneration = 0
			}
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return true
	}

	outcomes := make([]accessModifyBearerPDNOutcome, 0, len(owner.Members))
	responseSetExact := accessModifyBearerResponseSetExact(owner, resp)
	for index := range owner.Members {
		member := &owner.Members[index]
		pdn := member.PDN
		if member.Legacy {
			outcomes = append(outcomes, accessModifyBearerPDNOutcome{
				APN: member.APN, EBI: member.DefaultEBI,
				NASAccepted: true, ERABEstablished: true,
				Accepted: responseSetExact && accessModifyBearerMemberAccepted(member, resp, callbackErr),
			})
			continue
		}
		outcome := accessModifyBearerPDNOutcome{
			APN: pdn.APN, EBI: pdn.DefaultEBI,
			NASAccepted: pdn.NASAccepted, ERABEstablished: pdn.ERABEstablished,
			Accepted: responseSetExact && accessModifyBearerMemberAccepted(member, resp, callbackErr),
		}
		if outcome.Accepted {
			pdn.ModifyBearerAccepted = true
			pdn.ModifyBearerFailed = false
			pdn.ModifyBearerDeferred = false
			pdn.ModifyBearerFallbackSent = false
			pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
			if pdn.NASAccepted && pdn.ERABEstablished {
				pdn.State = "active"
			} else {
				pdn.State = "access-established"
			}
		} else {
			pdn.ModifyBearerAccepted = false
			pdn.ModifyBearerFailed = true
			pdn.ModifyBearerDeferred = false
			pdn.ModifyBearerFallbackSent = false
			pdn.State = "modify-bearer-failed"
			if callbackErr != nil {
				outcome.Failure = callbackErr
			} else if resp == nil {
				outcome.Failure = fmt.Errorf("S11 Modify Bearer returned no response")
			} else {
				outcome.Failure = fmt.Errorf("S11 Modify Bearer rejected or incomplete: cause=%d (%s)", resp.Cause, gtpv2.CauseName(resp.Cause))
			}
		}
		pdn.ModifyBearerCorrelationID = ""
		pdn.ModifyBearerBindingGeneration = 0
		ue.StopTimer(imsModifyBearerSettleTimerName(pdn.DefaultEBI))
		ue.StopTimer(imsModifyBearerTimerName(pdn.DefaultEBI))
		outcomes = append(outcomes, outcome)
	}
	s.pendingAccessMBRs.CompareAndDelete(correlationID, owner)
	ddnResolution := s.accessModifyBearerDDNResolutionLocked(ue, outcomes)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	if ddnResolution.Completed {
		s.log.Info("s1ap: DDN paging completed",
			zap.String("event", "ddn_paging_completed"),
			zap.String("transaction_id", ddnResolution.TransactionID),
			zap.Int64("elapsed_ms", ddnResolution.Elapsed.Milliseconds()),
			zap.Any("resume_ics_ebis", ddnResolution.ResumeEBIs),
			zap.String("trigger", "modify_bearer_group_accepted"))
	} else if ddnResolution.Failed {
		s.log.Warn("s1ap: DDN paging failed",
			zap.String("event", "ddn_paging_failed"),
			zap.String("transaction_id", ddnResolution.TransactionID),
			zap.String("reason", "modify_bearer_failed"),
			zap.Uint8("attempts", ddnResolution.Attempts),
			zap.Int64("elapsed_ms", ddnResolution.Elapsed.Milliseconds()))
	}

	for _, outcome := range outcomes {
		if !outcome.Accepted {
			s.log.Warn("s1ap: PDN Modify Bearer failed",
				zap.Uint32("mme_ue_id", mmeUEID), zap.String("apn", outcome.APN), zap.Uint8("ebi", outcome.EBI),
				zap.Bool("nas_accepted", outcome.NASAccepted), zap.Bool("erab_established", outcome.ERABEstablished),
				zap.String("correlation_id", correlationID), zap.Error(outcome.Failure))
			s.logPostICSDebugWindow(ue, "modify_bearer_failed", zap.String("apn", outcome.APN), zap.Uint8("ebi", outcome.EBI))
			s.failPendingCreateBearersForLinkedEBI(ue, outcome.EBI, gtpv2.CauseRequestRejected, "modify_bearer_failed")
			continue
		}
		s.log.Info("s1ap: PDN Modify Bearer accepted",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("apn", outcome.APN), zap.Uint8("ebi", outcome.EBI),
			zap.Bool("nas_accepted", outcome.NASAccepted), zap.Bool("erab_established", outcome.ERABEstablished),
			zap.String("correlation_id", correlationID))
		s.logPostICSDebugWindow(ue, "modify_bearer_accepted", zap.String("apn", outcome.APN), zap.Uint8("ebi", outcome.EBI))
		s.maybeAdvanceDefaultBearer(ue, outcome.EBI, "modify-bearer-accepted", s.log)
	}
	return true
}
