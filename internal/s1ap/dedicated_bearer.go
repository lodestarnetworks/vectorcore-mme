// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	bearerTxCreate      = "create"
	bearerTxUpdate      = "update"
	bearerTxLocalUpdate = "local_update"
	bearerTxDelete      = "delete"

	createBearerOverallTimeout    = 30 * time.Second
	maxPendingCreateBearersPerUE  = 4
	networkBearerResponseCacheTTL = 30 * time.Second
)

type cachedCreateBearerResponse struct {
	Peer    string
	TEID    uint32
	Seq     uint32
	Cause   uint8
	Bearers []gtpv2.CreateBearerBearer
	Meta    *gtpv2.CreateBearerResponseMeta
}

type cachedUpdateBearerResponse struct {
	OwnerLifetimeEpoch     uint64
	OwnerSessionGeneration uint64
	OwnerResponseTEID      uint32
	RequestFingerprint     string
	Peer                   string
	TEID                   uint32
	Seq                    uint32
	Cause                  uint8
	Bearers                []gtpv2.UpdateBearerBearer
	Meta                   *gtpv2.UpdateBearerResponseMeta
}

type cachedDeleteBearerResponse struct {
	OwnerLifetimeEpoch     uint64
	OwnerSessionGeneration uint64
	OwnerResponseTEID      uint32
	RequestFingerprint     string
	Peer                   string
	TEID                   uint32
	Seq                    uint32
	Cause                  uint8
	Content                gtpv2.DeleteBearerResponseContent
	Meta                   *gtpv2.DeleteBearerResponseMeta
}

type createBearerS11OwnerSnapshot struct {
	pdn               *uecontext.PDNContext
	lifetimeEpoch     uint64
	sessionGeneration uint64
	sourcePeer        string
	mmeS11TEID        uint32
	sgwResponseTEID   uint32
}

// captureCreateBearerS11OwnerLocked pins the non-access owner of a Create
// Bearer parent. The caller owns ue.Lock. A published production session must
// match the canonical receiver registry; generation zero is retained only as
// an explicit compatibility path for legacy unit fixtures and may not later
// cross an S1 binding generation.
func (s *Server) captureCreateBearerS11OwnerLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, peer string, localTEID uint32, linkedEBI uint8) (createBearerS11OwnerSnapshot, bool) {
	if ue == nil || pdn == nil || localTEID == 0 || linkedEBI == 0 {
		return createBearerS11OwnerSnapshot{}, false
	}
	currentPDN := findPDNByLinkedEBILocked(ue, linkedEBI)
	legacyPendingPDN := pdn.NetworkBearerSessionGeneration == 0 &&
		ue.PendingPDN == pdn && pdn.DefaultEBI == linkedEBI
	if currentPDN != pdn && !legacyPendingPDN {
		return createBearerS11OwnerSnapshot{}, false
	}
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	epoch := ue.ManagerLifetimeEpoch()
	if !primaryOK || primary != ue || epoch == 0 || pdn.LocalS11TEID != localTEID {
		return createBearerS11OwnerSnapshot{}, false
	}
	canonicalPeer, err := canonicalS11SessionPeer(peer)
	if err != nil {
		return createBearerS11OwnerSnapshot{}, false
	}
	snapshot := createBearerS11OwnerSnapshot{
		pdn: pdn, lifetimeEpoch: epoch,
		sessionGeneration: pdn.NetworkBearerSessionGeneration,
		sourcePeer:        canonicalPeer,
		mmeS11TEID:        localTEID,
		sgwResponseTEID:   pdn.SGWC_TEID,
	}
	if snapshot.sessionGeneration == 0 {
		// Old deterministic fixtures predate the canonical S11 registry. They
		// remain usable on one unchanged access binding, but promotion rejects
		// them rather than treating a zero generation as production ownership.
		if pdn.SGWAddress != "" {
			configuredPeer, peerErr := canonicalS11SessionPeer(pdn.SGWAddress)
			if peerErr != nil || configuredPeer != canonicalPeer {
				return createBearerS11OwnerSnapshot{}, false
			}
		}
		return snapshot, true
	}
	key := s11SessionKey{Peer: canonicalPeer, LocalTEID: localTEID}
	s.s11SessionMu.Lock()
	group := s.s11SessionGroups[key]
	member := (*s11SessionMember)(nil)
	if group != nil {
		member = group.Members[pdn]
	}
	valid := group != nil && group.UE == ue && group.LifetimeEpoch == epoch &&
		group.Generation == snapshot.sessionGeneration && group.SGWControlTEID == snapshot.sgwResponseTEID &&
		pdn.NetworkBearerSessionPeer == canonicalPeer && pdn.NetworkBearerSessionLocalTEID == localTEID &&
		s11SessionMemberCurrentLocked(ue, group, member)
	s.s11SessionMu.Unlock()
	if !valid {
		return createBearerS11OwnerSnapshot{}, false
	}
	return snapshot, true
}

// createBearerS11OwnerCurrentLocked validates the immutable S11 parent before
// the transaction adopts a newer access binding. The caller owns
// s1ReplacementMu -> ue.Lock; this helper adds s11SessionMu last.
func (s *Server) createBearerS11OwnerCurrentLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || tx == nil || tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerLifetimeEpoch == 0 || tx.OwnerLifetimeEpoch != ue.ManagerLifetimeEpoch() ||
		lifetime == nil || !lifetime.Valid() || lifetime.Epoch() != tx.OwnerLifetimeEpoch ||
		tx.OwnerPDN == nil || tx.OwnerSessionGeneration == 0 || tx.OwnerSourcePeer == "" ||
		tx.OwnerMMES11TEID == 0 || tx.OwnerSGWResponseTEID == 0 ||
		findPDNByLinkedEBILocked(ue, tx.LinkedEBI) != tx.OwnerPDN ||
		s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending {
		return false
	}
	primary, primaryOK := s.ueManager.GetByMMEID(tx.OwnerMMEUEID)
	if !primaryOK || primary != ue {
		return false
	}
	key := s11SessionKey{Peer: tx.OwnerSourcePeer, LocalTEID: tx.OwnerMMES11TEID}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	group := s.s11SessionGroups[key]
	if group == nil {
		return false
	}
	member := group.Members[tx.OwnerPDN]
	return group.UE == ue && group.LifetimeEpoch == tx.OwnerLifetimeEpoch &&
		group.Generation == tx.OwnerSessionGeneration && group.SGWControlTEID == tx.OwnerSGWResponseTEID &&
		tx.OwnerPDN.NetworkBearerSessionGeneration == tx.OwnerSessionGeneration &&
		tx.OwnerPDN.NetworkBearerSessionPeer == tx.OwnerSourcePeer &&
		tx.OwnerPDN.NetworkBearerSessionLocalTEID == tx.OwnerMMES11TEID &&
		s11SessionMemberCurrentLocked(ue, group, member)
}

// promoteCreateBearerPendingS11OwnerLocked closes the narrow handler-ordering
// window where a linked CBR is decoded after the CSR wire response but before
// the CSR callback publishes that same PendingPDN. Only the exact immutable
// pending pointer may adopt its first non-zero registry generation/SGW TEID.
// The caller owns s1ReplacementMu -> ue.Lock; this helper adds
// s11SessionMu last.
func (s *Server) promoteCreateBearerPendingS11OwnerLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || tx == nil || tx.OwnerSessionGeneration != 0 || tx.OwnerSGWResponseTEID != 0 ||
		tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerLifetimeEpoch == 0 || tx.OwnerLifetimeEpoch != ue.ManagerLifetimeEpoch() ||
		lifetime == nil || !lifetime.Valid() || lifetime.Epoch() != tx.OwnerLifetimeEpoch ||
		tx.OwnerPDN == nil || findPDNByLinkedEBILocked(ue, tx.LinkedEBI) != tx.OwnerPDN ||
		tx.OwnerSourcePeer == "" || tx.OwnerMMES11TEID == 0 ||
		tx.OwnerS1BindingGeneration != ue.S1BindingGeneration ||
		s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending {
		return false
	}
	primary, primaryOK := s.ueManager.GetByMMEID(tx.OwnerMMEUEID)
	if !primaryOK || primary != ue {
		return false
	}
	key := s11SessionKey{Peer: tx.OwnerSourcePeer, LocalTEID: tx.OwnerMMES11TEID}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	group := s.s11SessionGroups[key]
	if group == nil || group.UE != ue || group.LifetimeEpoch != tx.OwnerLifetimeEpoch ||
		group.Generation == 0 || group.SGWControlTEID == 0 {
		return false
	}
	member := group.Members[tx.OwnerPDN]
	if tx.OwnerPDN.NetworkBearerSessionGeneration != group.Generation ||
		tx.OwnerPDN.NetworkBearerSessionPeer != tx.OwnerSourcePeer ||
		tx.OwnerPDN.NetworkBearerSessionLocalTEID != tx.OwnerMMES11TEID ||
		!s11SessionMemberCurrentLocked(ue, group, member) {
		return false
	}
	tx.OwnerSessionGeneration = group.Generation
	tx.OwnerSGWResponseTEID = group.SGWControlTEID
	return true
}

// promotePendingCreateBearerS11OwnersForPDN handles the successful CSR
// publication side of the same-pointer pending-owner transition before an
// aggregation path can dispatch the linked CBR without visiting resume.
func (s *Server) promotePendingCreateBearerS11OwnersForPDN(ue *uecontext.Context, pdn *uecontext.PDNContext) {
	if s == nil || ue == nil || pdn == nil {
		return
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return
	}
	defer lifetime.Release()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	for _, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.Kind != bearerTxCreate || isCreateBearerTerminal(tx.CreateState) ||
			tx.OwnerPDN != pdn || tx.OwnerSessionGeneration != 0 {
			continue
		}
		s.promoteCreateBearerPendingS11OwnerLocked(ue, tx, lifetime)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
}

func createBearerUnpublishedS11OwnerCurrentLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || tx == nil || tx.OwnerSessionGeneration != 0 || tx.OwnerSGWResponseTEID != 0 ||
		tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerLifetimeEpoch == 0 || tx.OwnerLifetimeEpoch != ue.ManagerLifetimeEpoch() ||
		lifetime == nil || !lifetime.Valid() || lifetime.Epoch() != tx.OwnerLifetimeEpoch ||
		tx.OwnerPDN == nil || tx.OwnerPDN.NetworkBearerSessionGeneration != 0 ||
		tx.OwnerPDN.LocalS11TEID != tx.OwnerMMES11TEID {
		return false
	}
	return ue.PendingPDN == tx.OwnerPDN || findPDNByLinkedEBILocked(ue, tx.LinkedEBI) == tx.OwnerPDN
}

func dedicatedBearerQoSLogFields(raw []byte, fallbackQCI uint8) []zap.Field {
	debug := esm.InspectDedicatedBearerQoSForDebug(raw, fallbackQCI)
	fields := []zap.Field{
		zap.String("bearer_qos_raw_hex", hex.EncodeToString(raw)),
		zap.Uint8("bearer_qos_fallback_qci", debug.FallbackQCI),
		zap.Bool("bearer_qos_raw_parse_ok", debug.RawParseOK),
		zap.Uint8("bearer_qos_raw_qci", debug.RawQCI),
		zap.Uint8("bearer_qos_effective_qci", debug.EffectiveQCI),
		zap.Uint64("bearer_qos_raw_ul_mbr_bps", debug.RawUplinkMBR),
		zap.Uint64("bearer_qos_raw_dl_mbr_bps", debug.RawDownlinkMBR),
		zap.Uint64("bearer_qos_raw_ul_gbr_bps", debug.RawUplinkGBR),
		zap.Uint64("bearer_qos_raw_dl_gbr_bps", debug.RawDownlinkGBR),
		zap.Uint64("bearer_qos_normalized_ul_mbr_bps", debug.NormalizedUplinkMBR),
		zap.Uint64("bearer_qos_normalized_dl_mbr_bps", debug.NormalizedDownlinkMBR),
		zap.Uint64("bearer_qos_normalized_ul_gbr_bps", debug.NormalizedUplinkGBR),
		zap.Uint64("bearer_qos_normalized_dl_gbr_bps", debug.NormalizedDownlinkGBR),
		zap.Bool("bearer_qos_normalized_fields_filled", debug.NormalizedFieldsFilled),
		zap.Bool("bearer_qos_fallback_to_qci_only", debug.FallbackToQCIOnly),
		zap.Uint8("bearer_qos_encoded_length", debug.EncodedLength),
		zap.String("bearer_qos_encoded_hex", debug.EncodedHex),
	}
	if debug.RawParseError != "" {
		fields = append(fields, zap.String("bearer_qos_raw_parse_error", debug.RawParseError))
	}
	return fields
}

func bearerTxKey(peer string, msgType uint8, teid uint32, seq uint32) string {
	return fmt.Sprintf("%s|%d|%08x|%06x", peer, msgType, teid, seq)
}

func pinNetworkBearerTransactionOwner(tx *uecontext.DedicatedBearerTransaction, ingress networkBearerSessionIngress) {
	if tx == nil {
		return
	}
	tx.OwnerLifetimeEpoch = ingress.LifetimeEpoch
	tx.OwnerPDN = ingress.PDN
	tx.OwnerSessionGeneration = ingress.SessionGeneration
	tx.OwnerSourcePeer = ingress.SourcePeer
	tx.OwnerMMES11TEID = ingress.LocalTEID
	tx.OwnerSGWResponseTEID = ingress.ResponseTEID
	tx.OwnerULIPresent = ingress.ULIPresent
	tx.OwnerULIPLMN = ingress.ULIPLMN
	tx.OwnerULITAC = ingress.ULITAC
	tx.OwnerULIECI = ingress.ULIECI
}

// rejectedNetworkBearerTransaction snapshots a terminal request owner which
// never enters PendingBearerTransactions. Conflict rejection is still a final
// S11 result: publishing it in the ordinary exact-session replay cache prevents
// a retransmission from becoming admissible after the older EBI owner clears.
func rejectedNetworkBearerTransaction(ue *uecontext.Context, kind, peer string, seq uint32, fingerprint string, ingress networkBearerSessionIngress) *uecontext.DedicatedBearerTransaction {
	tx := &uecontext.DedicatedBearerTransaction{
		OwnerUE:       ue,
		ID:            fmt.Sprintf("%s-rejected-%08x-%06x", kind, ingress.LocalTEID, seq),
		Kind:          kind,
		PeerAddress:   peer,
		LocalTEID:     ingress.LocalTEID,
		SequenceNum:   seq,
		Fingerprint:   fingerprint,
		CreatedAt:     time.Now(),
		Bearers:       map[uint8]*uecontext.DedicatedBearerContext{},
		ResponseCause: gtpv2.CauseRequestDenied,
	}
	if ue != nil {
		ue.Lock()
		tx.OwnerMMEUEID = ue.MMEUES1APID
		tx.OwnerS1BindingGeneration = ue.S1BindingGeneration
		ue.Unlock()
	}
	pinNetworkBearerTransactionOwner(tx, ingress)
	return tx
}

func cloneUpdateBearerResponseMeta(meta *gtpv2.UpdateBearerResponseMeta) *gtpv2.UpdateBearerResponseMeta {
	if meta == nil {
		return nil
	}
	clone := *meta
	return &clone
}

func cloneDeleteBearerResponseMeta(meta *gtpv2.DeleteBearerResponseMeta) *gtpv2.DeleteBearerResponseMeta {
	if meta == nil {
		return nil
	}
	clone := *meta
	return &clone
}

func cloneDeleteBearerResponseContent(content gtpv2.DeleteBearerResponseContent) gtpv2.DeleteBearerResponseContent {
	clone := gtpv2.DeleteBearerResponseContent{LinkedEBIs: append([]uint8(nil), content.LinkedEBIs...)}
	clone.Bearers = append([]gtpv2.DeleteBearerResponseBearer(nil), content.Bearers...)
	return clone
}

func dedicatedDeleteBearerResponseContent(ebis []uint8, cause uint8) gtpv2.DeleteBearerResponseContent {
	content := gtpv2.DeleteBearerResponseContent{Bearers: make([]gtpv2.DeleteBearerResponseBearer, 0, len(ebis))}
	for _, ebi := range ebis {
		content.Bearers = append(content.Bearers, gtpv2.DeleteBearerResponseBearer{EBI: ebi, Cause: cause})
	}
	return content
}

func (s *Server) replayCachedUpdateBearerResponse(ingress networkBearerSessionIngress, req *gtpv2.UpdateBearerRequest) bool {
	if req == nil || ingress.SessionGeneration == 0 {
		return false
	}
	responseTEID := ingress.ResponseTEID
	detached := ingress.TerminalReplayClaim != nil
	if detached {
		if !s.s11TerminalReplayClaimCurrent(ingress.TerminalReplayClaim) {
			return false
		}
		responseTEID = ingress.DetachedReplayTEID
	}
	key := bearerTxKey(ingress.SourcePeer, gtpv2.MsgUpdateBearerRequest, ingress.LocalTEID, req.SeqNum)
	value, ok := s.completedUpdateBearerResponses.Load(key)
	if !ok {
		return false
	}
	cached, ok := value.(*cachedUpdateBearerResponse)
	cachedPeer := ""
	if ok && cached != nil {
		cachedPeer, _ = canonicalS11SessionPeer(cached.Peer)
	}
	if !ok || cached == nil || cachedPeer != ingress.SourcePeer || cached.TEID != responseTEID ||
		cached.Seq != req.SeqNum || cached.OwnerLifetimeEpoch != ingress.LifetimeEpoch ||
		cached.OwnerSessionGeneration != ingress.SessionGeneration ||
		cached.OwnerResponseTEID != responseTEID {
		if !detached {
			s.completedUpdateBearerResponses.CompareAndDelete(key, value)
		}
		return false
	}
	if cached.RequestFingerprint != updateBearerFingerprint(req) {
		if detached {
			return false
		}
		s.sendUpdateBearerResponseWithMeta(ingress.SourcePeer, ingress.ResponseTEID, req.SeqNum,
			gtpv2.CauseRequestDenied, req.Bearers, networkBearerUpdateIngressMeta(ingress))
		return true
	}
	s.sendUpdateBearerResponseWithMeta(cached.Peer, cached.TEID, cached.Seq, cached.Cause,
		cloneUpdateBearerBearers(cached.Bearers), cloneUpdateBearerResponseMeta(cached.Meta))
	return true
}

func (s *Server) replayCachedDeleteBearerResponse(ingress networkBearerSessionIngress, req *gtpv2.DeleteBearerRequest) bool {
	if req == nil || ingress.SessionGeneration == 0 {
		return false
	}
	responseTEID := ingress.ResponseTEID
	detached := ingress.TerminalReplayClaim != nil
	if detached {
		if !s.s11TerminalReplayClaimCurrent(ingress.TerminalReplayClaim) {
			return false
		}
		responseTEID = ingress.DetachedReplayTEID
	}
	key := bearerTxKey(ingress.SourcePeer, gtpv2.MsgDeleteBearerRequest, ingress.LocalTEID, req.SeqNum)
	value, ok := s.completedDeleteBearerResponses.Load(key)
	if !ok {
		return false
	}
	cached, ok := value.(*cachedDeleteBearerResponse)
	cachedPeer := ""
	if ok && cached != nil {
		cachedPeer, _ = canonicalS11SessionPeer(cached.Peer)
	}
	if !ok || cached == nil || cachedPeer != ingress.SourcePeer || cached.TEID != responseTEID ||
		cached.Seq != req.SeqNum || cached.OwnerLifetimeEpoch != ingress.LifetimeEpoch ||
		cached.OwnerSessionGeneration != ingress.SessionGeneration ||
		cached.OwnerResponseTEID != responseTEID {
		if !detached {
			s.completedDeleteBearerResponses.CompareAndDelete(key, value)
		}
		return false
	}
	if cached.RequestFingerprint != deleteBearerFingerprint(req) {
		if detached {
			return false
		}
		s.sendDeleteBearerResponseContentWithMeta(ingress.SourcePeer, ingress.ResponseTEID, req.SeqNum,
			gtpv2.CauseRequestDenied, req.ResponseContent(gtpv2.CauseRequestDenied), networkBearerDeleteIngressMeta(ingress))
		return true
	}
	s.sendDeleteBearerResponseContentWithMeta(cached.Peer, cached.TEID, cached.Seq, cached.Cause,
		cloneDeleteBearerResponseContent(cached.Content), cloneDeleteBearerResponseMeta(cached.Meta))
	return true
}

func (s *Server) HandleCreateBearerRequest(peer string, req *gtpv2.CreateBearerRequest) {
	ue, linked := s.findUEByLocalS11TEID(req.TEID, req.LinkedEBI)
	if ue == nil || linked == nil {
		s.log.Warn("s1ap: Create Bearer Request for unknown linked bearer",
			zap.String("peer", peer),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("local_teid", req.TEID),
			zap.Uint8("linked_ebi", req.LinkedEBI))
		s.sendCreateBearerResponse(peer, 0, req.SeqNum, gtpv2.CauseContextNotFound, req.Bearers)
		return
	}

	key := bearerTxKey(peer, gtpv2.MsgCreateBearerRequest, req.TEID, req.SeqNum)
	if cached, ok := s.completedCreateBearerResponses.Load(key); ok {
		resp := cached.(*cachedCreateBearerResponse)
		s.log.Info("s11: retransmitted Create Bearer Request matched cached final response",
			zap.String("peer", peer),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("local_teid", req.TEID),
			zap.Uint8("cause", resp.Cause))
		s.sendCreateBearerResponseWithMeta(resp.Peer, resp.TEID, resp.Seq, resp.Cause, append([]gtpv2.CreateBearerBearer(nil), resp.Bearers...), resp.Meta)
		return
	}
	fingerprint := createBearerFingerprint(req)
	var shouldPage bool
	var shouldResume bool
	var shouldAggregate bool
	var aggregateItems []ERABSetupItem
	var transactionID string
	var assignedEBIs []uint8
	var pageIMSI string
	ue.Lock()
	s11Owner, ownerOK := s.captureCreateBearerS11OwnerLocked(ue, linked, peer, req.TEID, req.LinkedEBI)
	if !ownerOK {
		ue.Unlock()
		s.log.Warn("s11: Create Bearer Request did not match the current canonical S11 owner",
			zap.String("peer", peer), zap.Uint32("local_teid", req.TEID), zap.Uint8("linked_ebi", req.LinkedEBI))
		s.sendCreateBearerResponse(peer, 0, req.SeqNum, gtpv2.CauseContextNotFound, req.Bearers)
		return
	}
	if pdnHasIPv6(linked) {
		for _, bearer := range req.Bearers {
			if voiceBearerRequiresIPv4ForPDN(linked, bearer.QCI) {
				ue.Unlock()
				s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers)
				return
			}
		}
	}
	if ue.PendingBearerTransactions == nil {
		ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{}
	}
	if ue.EBIReservations == nil {
		ue.EBIReservations = map[uint8]uecontext.EBIReservation{}
	}
	if linked != nil && linked.ModifyBearerDeferred {
		linked.ModifyBearerGeneration++
		linked.ModifyBearerDeferred = false
		ue.StopTimer(imsModifyBearerSettleTimerName(req.LinkedEBI))
		s.log.Info("s1ap: deferred IMS Modify Bearer cancelled due to new linked Create Bearer activity",
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.Uint32("sequence_number", req.SeqNum))
	}
	// Exact GTPv2-C transaction identity is authoritative while a transaction
	// is pending. A same-sequence retransmission must never reset NAS/S1AP
	// procedure state or rewrite its SGW transport information.
	if _, exists := ue.PendingBearerTransactions[key]; exists {
		ue.Unlock()
		s.log.Info("s11: Create Bearer exact pending retransmission collapsed",
			zap.String("peer", peer), zap.Uint32("seq", req.SeqNum), zap.Uint32("local_teid", req.TEID),
			zap.String("transaction_classification", "exact_retransmission"), zap.String("response_action", "pending_no_replay"))
		return
	}
	for _, existing := range ue.PendingBearerTransactions {
		if existing.Kind != bearerTxCreate || existing.Fingerprint != fingerprint || isCreateBearerTerminal(existing.CreateState) {
			continue
		}
		// A different sequence is a distinct GTP transaction, even when its
		// policy fingerprint matches. Preserve the original transaction and
		// respond explicitly to the conflicting request.
		s.log.Warn("s11: conflicting new Create Bearer while equivalent activation pending",
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.String("existing_transaction_id", existing.ID),
			zap.Uint32("existing_sequence_number", existing.SequenceNum),
			zap.Uint32("new_sequence_number", req.SeqNum),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.String("bearer_fingerprint", fingerprint),
			zap.String("transaction_classification", "conflicting_new_transaction"),
			zap.String("response_action", "request_rejected"))
		ue.Unlock()
		s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseRequestRejected, req.Bearers)
		return
	}
	pendingCreates := 0
	for _, tx := range ue.PendingBearerTransactions {
		if tx.Kind == bearerTxCreate && !isCreateBearerTerminal(tx.CreateState) {
			pendingCreates++
		}
	}
	if pendingCreates >= maxPendingCreateBearersPerUE {
		ue.Unlock()
		s.log.Warn("s11: Create Bearer pending limit exceeded",
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.Int("pending_create_bearers", pendingCreates))
		s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseRequestDenied, req.Bearers)
		return
	}
	if err := assignDedicatedEBIsLocked(ue, req.Bearers); err != nil {
		ue.Unlock()
		s.log.Warn("s1ap: Create Bearer EBI allocation failed",
			zap.String("peer", peer), zap.Uint32("seq", req.SeqNum), zap.Error(err))
		s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseAllDynamicAddressesOccupied, req.Bearers)
		return
	}

	now := time.Now()
	transactionID = fmt.Sprintf("cbr-%d-%08x-%06x", ue.MMEUES1APID, req.TEID, req.SeqNum)
	tx := &uecontext.DedicatedBearerTransaction{
		ID:                       transactionID,
		Kind:                     bearerTxCreate,
		PeerAddress:              peer,
		LocalTEID:                req.TEID,
		SequenceNum:              req.SeqNum,
		LinkedEBI:                req.LinkedEBI,
		Fingerprint:              fingerprint,
		Bearers:                  map[uint8]*uecontext.DedicatedBearerContext{},
		CreateState:              uecontext.CreateBearerReceived,
		State:                    string(uecontext.CreateBearerReceived),
		CreatedAt:                now,
		Deadline:                 now.Add(createBearerOverallTimeout),
		OwnerUE:                  ue,
		OwnerMMEUEID:             ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		OwnerLifetimeEpoch:       s11Owner.lifetimeEpoch,
		OwnerPDN:                 s11Owner.pdn,
		OwnerSessionGeneration:   s11Owner.sessionGeneration,
		OwnerSourcePeer:          s11Owner.sourcePeer,
		OwnerMMES11TEID:          s11Owner.mmeS11TEID,
		OwnerSGWResponseTEID:     s11Owner.sgwResponseTEID,
	}
	for i := range req.Bearers {
		b := &req.Bearers[i]
		assigned := b.AssignedEBI
		if assigned == 0 {
			assigned = b.EBI
		}
		qci := b.QCI
		if qci == 0 {
			qci = 9
		}
		legacyTransactionIdentifier := uint8(0)
		if strings.EqualFold(linked.APN, "ims") && (qci == 1 || qci == 2) {
			legacyTransactionIdentifier = allocateDedicatedLegacyTransactionIdentifierLocked(ue, tx)
			if legacyTransactionIdentifier == 0 {
				ue.Unlock()
				s.log.Warn("s1ap: no legacy transaction identifier available for IMS dedicated bearer",
					zap.String("imsi", ue.IMSI), zap.Uint8("qci", qci))
				s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseRequestDenied, req.Bearers)
				return
			}
		}
		proc := &uecontext.DedicatedBearerContext{
			TransactionID:               transactionID,
			RequestedEBI:                b.RequestedEBI,
			AssignedEBI:                 assigned,
			LinkedEBI:                   req.LinkedEBI,
			PTI:                         0,
			LegacyTransactionIdentifier: legacyTransactionIdentifier,
			QCI:                         qci,
			ARP:                         b.ARP,
			BearerQoS:                   append([]byte(nil), b.BearerQoS...),
			TFT:                         append([]byte(nil), b.TFT...),
			SGWS1UTEID:                  b.SGWS1UTEID,
			SGWS1UIP:                    append(net.IP(nil), b.SGWS1UIP...),
			State:                       "create-pending",
		}
		tx.Bearers[assigned] = proc
		tx.EBIs = append(tx.EBIs, assigned)
		ue.EBIReservations[assigned] = uecontext.EBIReservation{
			EBI:           assigned,
			TransactionID: transactionID,
			ReservedAt:    now,
		}
		assignedEBIs = append(assignedEBIs, assigned)
		fields := []zap.Field{
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.Uint8("requested_ebi", b.RequestedEBI),
			zap.Uint8("assigned_ebi", assigned),
			zap.Uint8("pti", 0),
			zap.Uint8("qci", qci),
			zap.Uint8("arp", b.ARP),
			zap.String("tft_hex", hex.EncodeToString(b.TFT)),
			zap.String("sgw_s1u_ip", net.IP(b.SGWS1UIP).String()),
			zap.Uint32("sgw_s1u_teid", b.SGWS1UTEID),
			zap.String("transaction_state", tx.State),
		}
		fields = append(fields, dedicatedBearerQoSLogFields(b.BearerQoS, qci)...)
		s.log.Debug("s1ap: Create Bearer procedure started", fields...)
	}
	sort.Slice(tx.EBIs, func(i, j int) bool { return tx.EBIs[i] < tx.EBIs[j] })
	ue.PendingBearerTransactions[key] = tx
	mmeID := ue.MMEUES1APID
	imsi := ue.IMSI
	emmState := ue.EMMState
	ecmState := ue.ECMState
	activeS1 := hasActiveS1BindingLocked(ue)
	if activeS1 && ecmState == emm.ECMConnected && linked.InitialERABAggregationPending {
		plan, err := s.maybeFlushInitialIMSBearerSetupLocked(ue, linked, "create-bearer-request", false)
		if err != nil {
			delete(ue.PendingBearerTransactions, key)
			releaseCreateBearerReservationsLocked(ue, tx)
			ue.Unlock()
			s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseRequestDenied, req.Bearers)
			return
		}
		if plan != nil {
			aggregateItems = plan.Items
			shouldAggregate = plan.Aggregated
		}
	} else if !linkedBearerReadyLocked(ue, req.LinkedEBI) {
		tx.CreateState = uecontext.CreateBearerWaitingForLink
		tx.State = string(tx.CreateState)
		s.log.Debug("s11: Create Bearer Request waiting for linked bearer readiness",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.String("transaction_id", transactionID),
			zap.String("state", tx.State))
	} else if !activeS1 && emmState == emm.StateRegistered && ecmState == emm.ECMIdle {
		tx.CreateState = uecontext.CreateBearerWaitingForUE
		tx.State = string(tx.CreateState)
		pageIMSI = imsi
		shouldPage = ue.PagingAttempts == 0
		tx.PagingAttempts = ue.PagingAttempts
		s.log.Debug("s11: Create Bearer Request held for idle UE",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.Int("bearer_count", len(req.Bearers)),
			zap.Uint8s("assigned_ebis", assignedEBIs),
			zap.Stringer("ecm_state", ecmState),
			zap.Stringer("emm_state", emmState),
			zap.String("transaction_id", transactionID),
			zap.String("state", tx.State))
	} else if activeS1 && ecmState == emm.ECMConnected {
		shouldResume = true
	} else {
		delete(ue.PendingBearerTransactions, key)
		releaseCreateBearerReservationsLocked(ue, tx)
		ue.Unlock()
		s.sendCreateBearerResponse(peer, s11Owner.sgwResponseTEID, req.SeqNum, gtpv2.CauseRequestDenied, req.Bearers)
		return
	}
	ue.Unlock()

	s.startCreateBearerTimeout(ue, key)
	if shouldAggregate {
		if err := s.SendERABSetupRequestTracked(mmeID, aggregateItems, "ims_initial_aggregate", transactionID); err != nil {
			s.log.Warn("s1ap: aggregated initial IMS E-RAB Setup Request failed",
				zap.Uint32("mme_ue_id", mmeID), zap.String("transaction_id", transactionID), zap.Error(err))
			s.failCreateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
		return
	}
	if shouldPage {
		if err := s.PageUE(pageIMSI); err != nil && err != ErrAlreadyPaging && err != ErrAlreadyConnected {
			s.log.Warn("s1ap: paging UE for pending Create Bearer failed",
				zap.String("imsi", pageIMSI),
				zap.Uint32("mme_ue_id", mmeID),
				zap.String("transaction_id", transactionID),
				zap.Error(err))
			s.failCreateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
		ue.Lock()
		if tx := ue.PendingBearerTransactions[key]; tx != nil {
			tx.CreateState = uecontext.CreateBearerPaging
			tx.State = string(tx.CreateState)
			tx.PagingAt = time.Now()
			tx.PagingAttempts = ue.PagingAttempts
		}
		pagingAttempt := ue.PagingAttempts
		taiCount := 0
		if ue.TAI != nil {
			taiCount = 1
		}
		ue.Unlock()
		s.log.Info("s1ap: paging UE for pending Create Bearer",
			zap.String("imsi", pageIMSI),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", transactionID),
			zap.Uint8("paging_attempt", pagingAttempt),
			zap.Int("tai_count", taiCount))
		return
	}
	if shouldResume {
		s.resumeCreateBearerTransaction(ue, key)
	}
}

func (s *Server) ResumePendingNetworkBearerProcedures(ue *uecontext.Context) {
	s.ResumePendingLPP(ue)
	s.ResumePendingLPPa(ue)
	ue.Lock()
	var createKeys []string
	var updateKeys []string
	var imsi string
	var mmeID uint32
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil {
			continue
		}
		switch tx.Kind {
		case bearerTxCreate:
			switch tx.CreateState {
			case uecontext.CreateBearerWaitingForUE, uecontext.CreateBearerPaging, uecontext.CreateBearerWaitingForLink:
				createKeys = append(createKeys, key)
			}
		case bearerTxUpdate:
			if tx.State == "waiting_for_ue" || tx.State == "paging" {
				updateKeys = append(updateKeys, key)
			}
		}
	}
	imsi = ue.IMSI
	mmeID = ue.MMEUES1APID
	ue.Unlock()
	for _, key := range createKeys {
		s.log.Info("s1ap: resuming pending Create Bearer after S1 binding restored",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", txIDForLog(ue, key)),
			zap.String("transaction_key", key))
		s.resumeCreateBearerTransaction(ue, key)
	}
	for _, key := range updateKeys {
		s.log.Info("s1ap: resuming pending Update Bearer after S1 binding restored",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", txIDForLog(ue, key)),
			zap.String("transaction_key", key))
		s.resumeUpdateBearerTransaction(ue, key)
	}
}

// buildCreateBearerERABItemsLocked builds the network-initiated dedicated
// activation payloads while the EBI reservations are stable. It deliberately
// stores plaintext only; the actual E-RAB send owner protects every item with
// consecutive current NAS COUNTs immediately before exact FIFO submission.
// The caller owns ue.Lock().
func buildCreateBearerERABItemsLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction) ([]ERABSetupItem, error) {
	items := make([]ERABSetupItem, 0, len(tx.EBIs))
	for _, ebi := range tx.EBIs {
		proc := tx.Bearers[ebi]
		if proc == nil {
			continue
		}
		res, ok := ue.EBIReservations[ebi]
		if !ok || res.TransactionID != tx.ID {
			return nil, fmt.Errorf("dedicated EBI %d reservation is not owned by %s", ebi, tx.ID)
		}
		optionalIEs := esm.ActivateDedicatedBearerOptionalIEs{}
		if proc.LegacyTransactionIdentifier != 0 {
			optionalIEs = esm.IMSDedicatedBearerInterworkingOptions(proc.LegacyTransactionIdentifier, proc.BearerQoS, proc.QCI)
		}
		plain := esm.EncodeActivateDedicatedEPSBearerContextRequestWithOptionalIEs(proc.AssignedEBI, proc.LinkedEBI, proc.PTI, proc.BearerQoS, proc.QCI, proc.TFT, optionalIEs, proc.PCO)
		proc.State = "nas-pending-dispatch"
		proc.ActivationNAS = nil
		proc.ActivationPlainNAS = append([]byte(nil), plain...)
		items = append(items, ERABSetupItem{
			EBI:                     proc.AssignedEBI,
			QCI:                     proc.QCI,
			ARPPriority:             arpPriority(proc.ARP),
			PreemptionCapability:    preemptionCapability(proc.ARP),
			PreemptionVulnerability: preemptionVulnerability(proc.ARP),
			BearerQoS:               append([]byte(nil), proc.BearerQoS...),
			SGWS1UIPv4:              proc.SGWS1UIP.To4(),
			SGWS1UTEID:              proc.SGWS1UTEID,
			PlainNASPDU:             append([]byte(nil), plain...),
		})
	}
	return items, nil
}

func (s *Server) resumeCreateBearerTransaction(ue *uecontext.Context, key string) {
	if ue == nil {
		return
	}
	// Pin the original Manager owner from the S11/access-generation validation
	// through the subsequent tracked S1 dispatch. The tracked sender acquires
	// its own exact S1 operation; this outer lease closes the validation-to-
	// admission lifetime gap without holding a protocol lock across I/O.
	lifetime, lifetimeOK := s.ueManager.AcquireOperationLifetime(ue)
	if !lifetimeOK {
		return
	}
	defer lifetime.Release()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	locked := true
	unlock := func() {
		if locked {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			locked = false
		}
	}
	tx := ue.PendingBearerTransactions[key]
	if tx == nil || tx.Kind != bearerTxCreate || isCreateBearerTerminal(tx.CreateState) {
		unlock()
		return
	}
	if !hasActiveS1BindingLocked(ue) || ue.ECMState != emm.ECMConnected {
		tx.CreateState = uecontext.CreateBearerWaitingForUE
		tx.State = string(tx.CreateState)
		unlock()
		return
	}
	if tx.OwnerSessionGeneration == 0 {
		s.promoteCreateBearerPendingS11OwnerLocked(ue, tx, lifetime)
	}
	ownerCurrent := false
	if tx.OwnerSessionGeneration != 0 {
		ownerCurrent = s.createBearerS11OwnerCurrentLocked(ue, tx, lifetime)
	} else if tx.OwnerS1BindingGeneration == ue.S1BindingGeneration {
		// Compatibility is restricted to the same access generation and exact
		// still-unpublished pointer. A zero-generation owner can never cross a
		// Service Request rebind.
		ownerCurrent = createBearerUnpublishedS11OwnerCurrentLocked(ue, tx, lifetime)
	}
	if !ownerCurrent {
		oldBinding := tx.OwnerS1BindingGeneration
		newBinding := ue.S1BindingGeneration
		transactionID := tx.ID
		bearers := createBearersFromTx(tx)
		responseOwner := s.publishCreateBearerFinalResponseLocked(ue, tx)
		ue.StopTimer(uecontext.TimerCreateBearerPrefix + key)
		tx.TimeoutGeneration++
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
		releaseCreateBearerReservationsLocked(ue, tx)
		tx.CreateState = uecontext.CreateBearerFailed
		tx.State = string(tx.CreateState)
		unlock()
		s.log.Warn("s11: pending Create Bearer resume rejected because its immutable owner changed",
			zap.String("transaction_id", transactionID),
			zap.Uint64("old_binding_generation", oldBinding),
			zap.Uint64("new_binding_generation", newBinding))
		s.sendOwnedFinalCreateBearerResponse(responseOwner, gtpv2.CauseRequestDenied, bearers,
			time.Since(tx.CreatedAt), 0, len(bearers))
		return
	}
	if tx.OwnerS1BindingGeneration != ue.S1BindingGeneration {
		tx.OwnerS1BindingGeneration = ue.S1BindingGeneration
		expired, mmeID, bindingGeneration, timeoutGeneration := s.armCreateBearerTimeoutLocked(ue, key, tx)
		if expired {
			unlock()
			s.onCreateBearerTimeoutOwned(ue, key, tx, mmeID, bindingGeneration, timeoutGeneration)
			return
		}
	}
	if !linkedBearerActiveLocked(ue, tx.LinkedEBI) {
		bearers := createBearersFromTx(tx)
		responseOwner := s.publishCreateBearerFinalResponseLocked(ue, tx)
		ue.StopTimer(uecontext.TimerCreateBearerPrefix + key)
		tx.TimeoutGeneration++
		delete(ue.PendingBearerTransactions, key)
		releaseCreateBearerReservationsLocked(ue, tx)
		tx.CreateState = uecontext.CreateBearerFailed
		tx.State = string(tx.CreateState)
		unlock()
		s.sendOwnedFinalCreateBearerResponse(responseOwner, gtpv2.CauseContextNotFound, bearers,
			time.Since(tx.CreatedAt), 0, len(bearers))
		return
	}
	if !linkedBearerReadyLocked(ue, tx.LinkedEBI) {
		tx.CreateState = uecontext.CreateBearerWaitingForLink
		tx.State = string(tx.CreateState)
		unlock()
		return
	}
	tx.CreateState = uecontext.CreateBearerActivatingNAS
	tx.State = string(tx.CreateState)
	assignedEBIs := append([]uint8(nil), tx.EBIs...)
	erabItems, err := buildCreateBearerERABItemsLocked(ue, tx)
	if err != nil {
		unlock()
		s.log.Warn("s1ap: failed to build resumed dedicated E-RAB Setup Request",
			zap.String("transaction_id", tx.ID), zap.Error(err))
		s.failCreateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
		return
	}
	tx.CreateState = uecontext.CreateBearerSettingUpERAB
	tx.State = string(tx.CreateState)
	mmeID := ue.MMEUES1APID
	imsi := ue.IMSI
	transactionID := tx.ID
	sequence := tx.SequenceNum
	unlock()

	s.log.Debug("s1ap: resuming pending Create Bearer after S1 binding restored",
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeID),
		zap.String("transaction_id", transactionID),
		zap.Uint32("sequence_number", sequence),
		zap.Uint8s("assigned_ebis", assignedEBIs))
	if err := s.SendERABSetupRequestTracked(mmeID, erabItems, "dedicated_create_bearer", transactionID); err != nil {
		s.log.Warn("s1ap: E-RAB Setup Request for resumed dedicated bearer failed",
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", transactionID),
			zap.Error(err))
		s.failCreateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
		return
	}
}

// updateBearerRequestChangesOnlyARP recognises the one ECM-IDLE optimisation
// required by TS 23.401 5.4.2.1: when ARP is the only modified QoS parameter,
// the MME updates its local bearer context and responds without paging the UE.
// Be deliberately conservative when the stored raw Bearer QoS cannot prove
// that every non-ARP octet is unchanged; the ordinary paged procedure is safe
// in that case.
func updateBearerRequestChangesOnlyARP(req *gtpv2.UpdateBearerRequest, active *uecontext.DedicatedBearerContext, bearer gtpv2.UpdateBearerBearer) bool {
	if req == nil || active == nil || bearer.ARP == 0 || len(req.AMBR) != 0 || len(bearer.AMBR) != 0 ||
		len(bearer.TFT) != 0 || len(bearer.PCO) != 0 {
		return false
	}
	if bearer.QCI != 0 && bearer.QCI != active.QCI {
		return false
	}
	if len(bearer.BearerQoS) != 0 {
		if len(active.BearerQoS) != len(bearer.BearerQoS) || len(bearer.BearerQoS) < 2 ||
			!bytes.Equal(active.BearerQoS[1:], bearer.BearerQoS[1:]) {
			return false
		}
	}
	return true
}

// updateBearerRequestHasNoUEFacingChange recognises the mandatory ECM-IDLE
// no-op in TS 23.401 5.4.3.  An absent TFT and PCO, unchanged APN-AMBR and no
// effective bearer-QoS change prove that the request carries nothing which
// must be delivered to the UE.  The selected PDN also lets this cover its
// default bearer, which has no DedicatedBearerContext entry.
func updateBearerRequestHasNoUEFacingChange(req *gtpv2.UpdateBearerRequest, pdn *uecontext.PDNContext, active *uecontext.DedicatedBearerContext, bearer gtpv2.UpdateBearerBearer) bool {
	if req == nil || pdn == nil || len(bearer.TFT) != 0 || len(bearer.PCO) != 0 ||
		!updateBearerAMBRMatchesPDN(req.AMBR, pdn) || !updateBearerAMBRMatchesPDN(bearer.AMBR, pdn) {
		return false
	}
	if active == nil {
		return bearer.EBI == pdn.DefaultEBI && bearer.QCI == 0 && bearer.ARP == 0 && len(bearer.BearerQoS) == 0
	}
	if bearer.QCI != 0 && bearer.QCI != active.QCI {
		return false
	}
	if bearer.ARP != 0 && bearer.ARP != active.ARP {
		return false
	}
	return len(bearer.BearerQoS) == 0 || bytes.Equal(bearer.BearerQoS, active.BearerQoS)
}

func updateBearerAMBRMatchesPDN(ambr []byte, pdn *uecontext.PDNContext) bool {
	if len(ambr) == 0 {
		return true
	}
	return pdn != nil && len(ambr) == 8 &&
		binary.BigEndian.Uint32(ambr[0:4]) == pdn.APNAMBRUp &&
		binary.BigEndian.Uint32(ambr[4:8]) == pdn.APNAMBRDown
}

// deleteBearerRequestRequiresPDNLifecycleLocked identifies requests which can
// release a default bearer and therefore a whole PDN.  The normal wire form is
// a linked EBI (instance 0), but also reject an instance-1 EBI which resolves
// to a default bearer instead of accidentally treating malformed semantics as
// a harmless dedicated-bearer delete.
func deleteBearerRequestRequiresPDNLifecycleLocked(ue *uecontext.Context, req *gtpv2.DeleteBearerRequest) bool {
	if ue == nil || req == nil {
		return false
	}
	if len(req.LinkedEBIs) != 0 {
		return true
	}
	for _, ebi := range req.EBIs {
		if ebi == ue.DefaultEBI || findPDNByLinkedEBILocked(ue, ebi) != nil {
			return true
		}
	}
	return false
}

func idleDedicatedDeleteCanSynchronizeLocallyLocked(ue *uecontext.Context, req *gtpv2.DeleteBearerRequest, tx *uecontext.DedicatedBearerTransaction) bool {
	if ue == nil || req == nil || tx == nil || len(req.LinkedEBIs) != 0 || len(req.EBIs) == 0 ||
		deleteBearerRequestRequiresPDNLifecycleLocked(ue, req) || len(tx.Bearers) != len(req.EBIs) {
		return false
	}
	return ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle && !hasActiveS1BindingLocked(ue)
}

// resumeUpdateBearerTransaction promotes only the access-generation part of
// an immutable S11-owned Update Bearer after the network-triggered Service
// Request has established a new S1 binding.  The Manager lifetime and exact
// peer/local-TEID/session generation remain unchanged.
func (s *Server) resumeUpdateBearerTransaction(ue *uecontext.Context, key string) {
	if s == nil || ue == nil {
		return
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return
	}
	defer lifetime.Release()

	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil || tx.Kind != bearerTxUpdate || (tx.State != "waiting_for_ue" && tx.State != "paging") {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if !hasActiveS1BindingLocked(ue) || ue.ECMState != emm.ECMConnected {
		tx.State = "waiting_for_ue"
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	// Reset, terminal removal and S1 replacement own the next state transition.
	// Leave the exact S11 transaction visible so their ordered settlement can
	// publish/cache the one final response before clearing the access owner.
	// Deleting it here would steal that owner and leave the SGW retransmitting.
	if s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if !lifetime.Valid() || lifetime.Epoch() != tx.OwnerLifetimeEpoch ||
		!s.networkBearerTransactionS11OwnerCurrentLocked(ue, tx) {
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		tx.TryMarkResponseSent()
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if !tx.Deadline.IsZero() && !time.Now().Before(tx.Deadline) {
		// The already-armed absolute owner guard decides the final result.  Never
		// extend its deadline merely because paging restored access late.
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}

	tx.OwnerS1BindingGeneration = ue.S1BindingGeneration
	tx.State = "dispatching"
	mmeID := ue.MMEUES1APID
	var standalone [][]byte
	var erabItems []ERABModifyItem
	for _, ebi := range sortedTxBearerEBIs(tx) {
		proposed := tx.Bearers[ebi]
		nasProc := tx.NASProcedures[ebi]
		active := ue.DedicatedBearers[ebi]
		if proposed == nil || nasProc == nil || len(nasProc.PlainNAS) == 0 || active == nil {
			continue
		}
		if nasProc.ERABRequired && active.ERABEstablished {
			proposed.ERABEstablished = false
			proposed.ERABFailed = false
			erabItems = append(erabItems, ERABModifyItem{
				EBI:                     ebi,
				QCI:                     proposed.QCI,
				ARPPriority:             arpPriority(proposed.ARP),
				PreemptionCapability:    preemptionCapability(proposed.ARP),
				PreemptionVulnerability: preemptionVulnerability(proposed.ARP),
				BearerQoS:               append([]byte(nil), proposed.BearerQoS...),
				PlainNASPDU:             append([]byte(nil), nasProc.PlainNAS...),
			})
		} else {
			standalone = append(standalone, append([]byte(nil), nasProc.PlainNAS...))
		}
	}
	if len(standalone)+len(erabItems) != len(tx.Bearers) {
		tx.State = "waiting_for_ue"
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
		return
	}
	transactionID := tx.ID
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	for _, plain := range standalone {
		if err := s.sendProtectedNAS(ue, plain, "Modify EPS Bearer Context Request"); err != nil {
			s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
	}
	if len(erabItems) != 0 {
		if err := s.SendERABModifyRequestTracked(mmeID, erabItems, "dedicated_update_bearer", transactionID); err != nil {
			s.log.Warn("s1ap: resumed E-RAB Modify Request for Update Bearer failed",
				zap.Uint32("mme_ue_id", mmeID), zap.String("transaction_id", transactionID), zap.Error(err))
			s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
	}
	ue.Lock()
	if ue.PendingBearerTransactions[key] == tx && tx.State == "dispatching" {
		tx.State = "waiting_results"
	}
	ue.Unlock()
}

func (s *Server) HandleUpdateBearerRequest(peer string, req *gtpv2.UpdateBearerRequest) {
	if req == nil {
		return
	}
	requestedEBIs := make([]uint8, 0, len(req.Bearers))
	for _, bearer := range req.Bearers {
		requestedEBIs = append(requestedEBIs, bearer.EBI)
	}
	ingress := s.beginNetworkBearerSessionIngress(peer, req.TEID, requestedEBIs)
	if ingress.Lifetime != nil || ingress.TerminalReplayClaim != nil {
		defer s.finishNetworkBearerSessionIngress(ingress)
	}
	if s.replayCachedUpdateBearerResponse(ingress, req) {
		return
	}
	if ingress.Lifetime == nil {
		s.sendUpdateBearerResponseWithMeta(peer, ingress.ResponseTEID, req.SeqNum, ingress.Cause, req.Bearers, networkBearerUpdateIngressMeta(ingress))
		return
	}
	pti := uint8(0)
	if req.PTIPresent {
		pti = req.PTI
	}
	ue := ingress.UE
	key := bearerTxKey(ingress.SourcePeer, gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum)
	ue.Lock()
	if pdnHasIPv6(ingress.PDN) {
		for _, bearer := range req.Bearers {
			effectiveQCI := bearer.QCI
			if effectiveQCI == 0 {
				if active := ue.DedicatedBearers[bearer.EBI]; active != nil {
					effectiveQCI = active.QCI
				} else if bearer.EBI == ingress.PDN.DefaultEBI {
					effectiveQCI = ingress.PDN.QCI
				}
			}
			if voiceBearerRequiresIPv4ForPDN(ingress.PDN, effectiveQCI) {
				ue.Unlock()
				s.sendUpdateBearerResponseWithMeta(peer, ingress.ResponseTEID, req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers, networkBearerUpdateIngressMeta(ingress))
				return
			}
		}
	}
	if ue.PendingBearerTransactions == nil {
		ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{}
	}
	if existing, exists := ue.PendingBearerTransactions[key]; exists {
		ue.Unlock()
		if existing != nil && existing.Fingerprint != updateBearerFingerprint(req) {
			s.sendUpdateBearerResponseWithMeta(peer, ingress.ResponseTEID, req.SeqNum,
				gtpv2.CauseRequestDenied, req.Bearers, networkBearerUpdateIngressMeta(ingress))
		}
		return
	}
	if existingTx, existingEBI, conflict := findConflictingPendingNetworkBearerLocked(ue, requestedEBIs); conflict {
		imsi := ue.IMSI
		mmeUEID := ue.MMEUES1APID
		ue.Unlock()
		s.log.Warn("s11: overlapping network bearer request rejected",
			zap.String("request_kind", bearerTxUpdate),
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("assigned_ebi", existingEBI),
			zap.String("conflicting_transaction_id", existingTx.ID),
			zap.String("conflicting_transaction_kind", existingTx.Kind))
		rejected := rejectedNetworkBearerTransaction(ue, bearerTxUpdate, peer, req.SeqNum, updateBearerFingerprint(req), ingress)
		s.sendPublishedUpdateBearerResponse(s.publishFinalUpdateBearerResponse(rejected, gtpv2.CauseRequestDenied, req.Bearers))
		return
	}
	tx := &uecontext.DedicatedBearerTransaction{
		OwnerUE:                  ue,
		OwnerMMEUEID:             ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		ID:                       fmt.Sprintf("ubr-%d-%08x-%06x", ue.MMEUES1APID, req.TEID, req.SeqNum),
		Kind:                     bearerTxUpdate,
		PeerAddress:              peer,
		LocalTEID:                req.TEID,
		SequenceNum:              req.SeqNum,
		Bearers:                  map[uint8]*uecontext.DedicatedBearerContext{},
		NASProcedures:            map[uint8]*uecontext.NetworkBearerNASProcedure{},
		State:                    "modifying",
		CreatedAt:                time.Now(),
		Fingerprint:              updateBearerFingerprint(req),
	}
	pinNetworkBearerTransactionOwner(tx, ingress)
	mmeID := ue.MMEUES1APID
	var standaloneNASToSend [][]byte
	var erabItems []ERABModifyItem
	erabModifyPossible := hasActiveS1BindingLocked(ue)
	idleRegistered := ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle && !erabModifyPossible
	arpOnly := idleRegistered
	noUEFacingChange := idleRegistered
	for _, b := range req.Bearers {
		active := ue.DedicatedBearers[b.EBI]
		if active == nil {
			arpOnly = false
			noUEFacingChange = noUEFacingChange && updateBearerRequestHasNoUEFacingChange(req, ingress.PDN, nil, b)
			continue
		}
		arpOnly = arpOnly && updateBearerRequestChangesOnlyARP(req, active, b)
		noUEFacingChange = noUEFacingChange && updateBearerRequestHasNoUEFacingChange(req, ingress.PDN, active, b)
		next := *active
		next.TransactionID = tx.ID
		next.PTI = pti
		next.NASAccepted = false
		next.NASRejected = false
		next.FailureCause = 0
		applyUpdateBearerRequestToDedicatedBearer(&next, b)
		erabConfigurationChange := updateBearerChangesERABConfiguration(active, &next, b)
		erabModifyRequired := erabModifyPossible && active.ERABEstablished && erabConfigurationChange
		if erabModifyRequired {
			next.ERABEstablished = false
			next.ERABFailed = false
		}
		next.State = "update-pending"
		tx.Bearers[b.EBI] = &next
		tx.EBIs = append(tx.EBIs, b.EBI)
		apnAMBRUpBps, apnAMBRDownBps := updateBearerAPNAMBRBps(req, b)
		plain := esm.EncodeModifyEPSBearerContextRequestWithAPNAMBR(b.EBI, pti, next.QCI, b.BearerQoS, b.TFT, apnAMBRUpBps, apnAMBRDownBps, b.PCO)
		tx.NASProcedures[b.EBI] = &uecontext.NetworkBearerNASProcedure{
			EBI: b.EBI, PlainNAS: append([]byte(nil), plain...), ERABRequired: erabConfigurationChange,
		}
		if erabModifyRequired {
			erabItems = append(erabItems, ERABModifyItem{
				EBI:                     b.EBI,
				QCI:                     next.QCI,
				ARPPriority:             arpPriority(next.ARP),
				PreemptionCapability:    preemptionCapability(next.ARP),
				PreemptionVulnerability: preemptionVulnerability(next.ARP),
				BearerQoS:               append([]byte(nil), next.BearerQoS...),
				PlainNASPDU:             append([]byte(nil), plain...),
			})
		} else {
			standaloneNASToSend = append(standaloneNASToSend, append([]byte(nil), plain...))
		}
		fields := []zap.Field{
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", mmeID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("assigned_ebi", b.EBI),
			zap.Uint8("pti", pti),
			zap.Bool("pti_present", req.PTIPresent),
			zap.Uint8("qci", next.QCI),
			zap.String("tft_hex", hex.EncodeToString(b.TFT)),
		}
		fields = append(fields, dedicatedBearerQoSLogFields(b.BearerQoS, next.QCI)...)
		s.log.Debug("s1ap: Update Bearer NAS Modify sent", fields...)
	}
	if idleRegistered && noUEFacingChange && len(req.Bearers) != 0 {
		// Publish before returning, but do not install the proposed transaction
		// copies: a true no-op must not rewrite bearer state merely to acknowledge
		// the request.  Exact retransmissions are then cache-only as well.
		final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestAccepted, req.Bearers)
		ue.Unlock()
		s.sendPublishedUpdateBearerResponse(final)
		return
	}
	if len(tx.Bearers) == 0 {
		ue.Unlock()
		s.sendUpdateBearerResponseWithMeta(peer, ingress.ResponseTEID, req.SeqNum, gtpv2.CauseContextNotFound, req.Bearers, networkBearerUpdateIngressMeta(ingress))
		return
	}
	if idleRegistered && arpOnly && len(tx.Bearers) == len(req.Bearers) {
		// Publish the immutable final before changing local bearer state.  An
		// exact SGW retransmission can therefore never start a NAS procedure in
		// the mutation-to-response window.
		final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestAccepted, req.Bearers)
		if final != nil {
			for ebi, proposed := range tx.Bearers {
				proposed.State = "active"
				ue.DedicatedBearers[ebi] = proposed
			}
		}
		ue.Unlock()
		s.sendPublishedUpdateBearerResponse(final)
		return
	}
	tx.Deadline = tx.CreatedAt.Add(networkBearerOverallTimeout)
	ue.PendingBearerTransactions[key] = tx
	s.startNetworkBearerOverallTimerLocked(ue, key, tx)
	if idleRegistered {
		tx.State = "waiting_for_ue"
		pageIMSI := ue.IMSI
		shouldPage := ue.PagingAttempts == 0
		ue.Unlock()
		if shouldPage {
			err := s.PageUE(pageIMSI)
			switch err {
			case nil, ErrAlreadyPaging:
				ue.Lock()
				if ue.PendingBearerTransactions[key] == tx && tx.State == "waiting_for_ue" {
					tx.State = "paging"
					tx.PagingAt = time.Now()
					tx.PagingAttempts = ue.PagingAttempts
				}
				ue.Unlock()
			case ErrAlreadyConnected:
				s.resumeUpdateBearerTransaction(ue, key)
			default:
				s.log.Warn("s1ap: paging UE for pending Update Bearer failed",
					zap.String("imsi", pageIMSI), zap.Uint32("mme_ue_id", mmeID),
					zap.String("transaction_id", tx.ID), zap.Error(err))
				s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			}
		}
		return
	}
	if !erabModifyPossible {
		final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestDenied, req.Bearers)
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		delete(ue.PendingBearerTransactions, key)
		ue.Unlock()
		s.sendPublishedUpdateBearerResponse(final)
		return
	}
	ue.LastDownlinkNASMessage = "Modify EPS Bearer Context Request"
	ue.Unlock()
	for _, plain := range standaloneNASToSend {
		if err := s.sendProtectedNAS(ue, plain, "Modify EPS Bearer Context Request"); err != nil {
			s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
	}
	if len(erabItems) > 0 {
		if err := s.SendERABModifyRequestTracked(mmeID, erabItems, "dedicated_update_bearer", tx.ID); err != nil {
			s.log.Warn("s1ap: E-RAB Modify Request for Update Bearer failed",
				zap.Uint32("mme_ue_id", mmeID),
				zap.String("transaction_id", tx.ID),
				zap.Error(err))
			s.failUpdateBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
	}
}

func (s *Server) HandleLocalBearerResourceModification(ue *uecontext.Context, req *esm.BearerResourceModificationRequest) error {
	ue.Lock()
	if ue.PendingBearerTransactions == nil {
		ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{}
	}
	active := ue.DedicatedBearers[req.LinkedEPSBearerID]
	if active == nil {
		ue.Unlock()
		return fmt.Errorf("linked bearer %d not active", req.LinkedEPSBearerID)
	}
	key := fmt.Sprintf("brm|%d|%d|%d", ue.MMEUES1APID, req.LinkedEPSBearerID, req.ProcedureTransactionID)
	if _, exists := ue.PendingBearerTransactions[key]; exists {
		ue.Unlock()
		return nil
	}
	next := *active
	next.TransactionID = fmt.Sprintf("brm-%d-%02x-%02x", ue.MMEUES1APID, req.LinkedEPSBearerID, req.ProcedureTransactionID)
	next.PTI = req.ProcedureTransactionID
	if len(req.TFA) > 0 {
		next.TFT = append([]byte(nil), req.TFA...)
	}
	tx := &uecontext.DedicatedBearerTransaction{
		OwnerUE:                  ue,
		OwnerMMEUEID:             ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		ID:                       next.TransactionID,
		Kind:                     bearerTxLocalUpdate,
		LinkedEBI:                active.LinkedEBI,
		EBIs:                     []uint8{req.LinkedEPSBearerID},
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			req.LinkedEPSBearerID: &next,
		},
		State:     "ue-initiated-modifying",
		CreatedAt: time.Now(),
	}
	plain := esm.EncodeModifyEPSBearerContextRequest(active.AssignedEBI, req.ProcedureTransactionID, next.QCI, next.BearerQoS, next.TFT, next.PCO)
	protected, _, err := protectNASLocked(ue, plain)
	if err != nil {
		ue.Unlock()
		return err
	}
	ue.DLNASCount.Increment()
	ue.PendingBearerTransactions[key] = tx
	ue.LastDownlinkNASMessage = "Modify EPS Bearer Context Request"
	mmeID := ue.MMEUES1APID
	imsi := ue.IMSI
	assignedEBI := active.AssignedEBI
	linkedEBI := active.LinkedEBI
	qci := next.QCI
	bearerQoS := append([]byte(nil), next.BearerQoS...)
	tft := append([]byte(nil), next.TFT...)
	ue.Unlock()

	fields := []zap.Field{
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeID),
		zap.Uint8("assigned_ebi", assignedEBI),
		zap.Uint8("linked_ebi", linkedEBI),
		zap.Uint8("pti", req.ProcedureTransactionID),
		zap.Uint8("qci", qci),
		zap.String("tft_hex", hex.EncodeToString(tft)),
	}
	fields = append(fields, dedicatedBearerQoSLogFields(bearerQoS, qci)...)
	s.log.Debug("s1ap: Bearer Resource Modification NAS Modify sent", fields...)

	if err := s.SendDownlinkNAS(mmeID, protected); err != nil {
		ue.Lock()
		delete(ue.PendingBearerTransactions, key)
		ue.Unlock()
		return err
	}
	return nil
}

func (s *Server) HandleDeleteBearerRequest(peer string, req *gtpv2.DeleteBearerRequest) {
	if req == nil {
		return
	}
	requestedEBIs := req.RequestedEBIs()
	ingress := s.beginNetworkBearerSessionIngress(peer, req.TEID, requestedEBIs)
	if ingress.Lifetime != nil || ingress.TerminalReplayClaim != nil {
		defer s.finishNetworkBearerSessionIngress(ingress)
	}
	if s.replayCachedDeleteBearerResponse(ingress, req) {
		return
	}
	if ingress.Lifetime == nil {
		s.sendDeleteBearerResponseContentWithMeta(peer, ingress.ResponseTEID, req.SeqNum, ingress.Cause, req.ResponseContent(ingress.Cause), networkBearerDeleteIngressMeta(ingress))
		return
	}
	pti := uint8(0)
	if req.PTIPresent {
		pti = req.PTI
	}
	ue := ingress.UE
	key := bearerTxKey(ingress.SourcePeer, gtpv2.MsgDeleteBearerRequest, req.TEID, req.SeqNum)
	ue.Lock()
	if ue.PendingBearerTransactions == nil {
		ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{}
	}
	if existing, exists := ue.PendingBearerTransactions[key]; exists {
		ue.Unlock()
		if existing != nil && existing.Fingerprint != deleteBearerFingerprint(req) {
			s.sendDeleteBearerResponseContentWithMeta(peer, ingress.ResponseTEID, req.SeqNum,
				gtpv2.CauseRequestDenied, req.ResponseContent(gtpv2.CauseRequestDenied), networkBearerDeleteIngressMeta(ingress))
		}
		return
	}
	if existingTx, existingEBI, conflict := findConflictingPendingNetworkBearerLocked(ue, req.EBIs); conflict {
		imsi := ue.IMSI
		mmeUEID := ue.MMEUES1APID
		ue.Unlock()
		s.log.Warn("s11: overlapping network bearer request rejected",
			zap.String("request_kind", bearerTxDelete),
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("assigned_ebi", existingEBI),
			zap.String("conflicting_transaction_id", existingTx.ID),
			zap.String("conflicting_transaction_kind", existingTx.Kind))
		rejected := rejectedNetworkBearerTransaction(ue, bearerTxDelete, peer, req.SeqNum, deleteBearerFingerprint(req), ingress)
		s.sendPublishedDeleteBearerResponse(s.publishFinalDeleteBearerResponseContent(rejected, gtpv2.CauseRequestDenied, req.ResponseContent(gtpv2.CauseRequestDenied)))
		return
	}
	// The current bearer transaction model represents only dedicated bearer
	// deletion. A linked/default bearer request can delete the entire PDN and,
	// when it is the last PDN or carries reactivation semantics, requires
	// paging/detach ownership that this path cannot yet safely infer. Fail every
	// PDN-lifecycle form closed, preserving its distinct wire shape and exact
	// replay owner.
	if deleteBearerRequestRequiresPDNLifecycleLocked(ue, req) {
		ue.Unlock()
		rejected := rejectedNetworkBearerTransaction(ue, bearerTxDelete, peer, req.SeqNum, deleteBearerFingerprint(req), ingress)
		s.sendPublishedDeleteBearerResponse(s.publishFinalDeleteBearerResponseContent(rejected, gtpv2.CauseServiceNotSupported, req.ResponseContent(gtpv2.CauseServiceNotSupported)))
		return
	}
	// TS 29.274 Annex C defines request-Cause to NAS mappings for deletion of
	// a default/LBI bearer. This transaction model supports dedicated bearer
	// deletion only; silently translating a Cause-bearing dedicated request to
	// ESM "regular deactivation" would discard its semantics. Fail that shape
	// closed under the exact immutable response owner.
	if req.CausePresent {
		ue.Unlock()
		rejected := rejectedNetworkBearerTransaction(ue, bearerTxDelete, peer, req.SeqNum, deleteBearerFingerprint(req), ingress)
		s.sendPublishedDeleteBearerResponse(s.publishFinalDeleteBearerResponseContent(rejected, gtpv2.CauseServiceNotSupported, req.ResponseContent(gtpv2.CauseServiceNotSupported)))
		return
	}
	tx := &uecontext.DedicatedBearerTransaction{
		OwnerUE:                  ue,
		OwnerMMEUEID:             ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		ID:                       fmt.Sprintf("dbr-%d-%08x-%06x", ue.MMEUES1APID, req.TEID, req.SeqNum),
		Kind:                     bearerTxDelete,
		PeerAddress:              peer,
		LocalTEID:                req.TEID,
		SequenceNum:              req.SeqNum,
		EBIs:                     append([]uint8(nil), req.EBIs...),
		Bearers:                  map[uint8]*uecontext.DedicatedBearerContext{},
		State:                    "deleting",
		CreatedAt:                time.Now(),
		Fingerprint:              deleteBearerFingerprint(req),
	}
	pinNetworkBearerTransactionOwner(tx, ingress)
	mmeID := ue.MMEUES1APID
	var plainNASToSend [][]byte
	for _, ebi := range req.EBIs {
		active := ue.DedicatedBearers[ebi]
		if active == nil {
			continue
		}
		copyBearer := *active
		copyBearer.TransactionID = tx.ID
		copyBearer.PTI = pti
		copyBearer.State = "delete-pending"
		tx.Bearers[ebi] = &copyBearer
		plain := esm.EncodeDeactivateEPSBearerContextRequest(ebi, pti, esm.ESMCauseRegularDeactivation)
		plainNASToSend = append(plainNASToSend, append([]byte(nil), plain...))
		s.log.Info("s1ap: Delete Bearer NAS Deactivate sent",
			zap.String("imsi", ue.IMSI),
			zap.Uint32("mme_ue_id", mmeID),
			zap.Uint32("sequence_number", req.SeqNum),
			zap.Uint8("assigned_ebi", ebi),
			zap.Uint8("pti", pti),
			zap.Bool("pti_present", req.PTIPresent))
	}
	if len(tx.Bearers) == 0 {
		ue.Unlock()
		rejected := rejectedNetworkBearerTransaction(ue, bearerTxDelete, peer, req.SeqNum, deleteBearerFingerprint(req), ingress)
		s.sendPublishedDeleteBearerResponse(s.publishFinalDeleteBearerResponseContent(rejected, gtpv2.CauseRequestAccepted, req.ResponseContent(gtpv2.CauseRequestAccepted)))
		return
	}
	if idleDedicatedDeleteCanSynchronizeLocallyLocked(ue, req, tx) {
		// TS 23.401 5.4.4.1 skips UE/eNodeB signalling for an ECM-IDLE
		// dedicated/non-last-PDN deletion.  Publish the exact final first, then
		// update MME state; bearer-status reconciliation on a later TAU/idle to
		// connected transition removes any stale UE-side view.
		final := s.publishFinalDeleteBearerResponseContent(tx, gtpv2.CauseRequestAccepted,
			req.ResponseContent(gtpv2.CauseRequestAccepted))
		if final != nil {
			for ebi := range tx.Bearers {
				delete(ue.DedicatedBearers, ebi)
			}
		}
		ue.Unlock()
		s.sendPublishedDeleteBearerResponse(final)
		return
	}
	tx.Deadline = tx.CreatedAt.Add(networkBearerOverallTimeout)
	ue.PendingBearerTransactions[key] = tx
	s.startNetworkBearerOverallTimerLocked(ue, key, tx)
	ue.Unlock()
	for _, plain := range plainNASToSend {
		if err := s.sendProtectedNAS(ue, plain, "Deactivate EPS Bearer Context Request"); err != nil {
			s.failDeleteBearerTransaction(ue, key, gtpv2.CauseRequestDenied)
			return
		}
	}
}

func (s *Server) handleDedicatedBearerNASResponse(ue *uecontext.Context, resp *esm.BearerProcedureResponse, log *zap.Logger) {
	ue.Lock()
	defer ue.Unlock()
	key, tx, ok := findPendingBearerTransactionForResponseLocked(ue, resp)
	if ok {
		proc := tx.Bearers[resp.EPSBearerID]
		switch resp.MessageType {
		case esm.MsgActivateDedicatedEPSBearerContextAccept:
			res, hasReservation := ue.EBIReservations[resp.EPSBearerID]
			if !hasReservation || res.TransactionID != tx.ID || proc.TransactionID != tx.ID {
				log.Warn("s1ap: stale Activate Dedicated EPS Bearer Context Accept ignored",
					zap.Uint8("assigned_ebi", resp.EPSBearerID),
					zap.String("transaction_id", tx.ID))
				return
			}
			stopDedicatedT3485Locked(ue, proc)
			proc.NASAccepted = true
			log.Debug("s1ap: Activate Dedicated EPS Bearer Context Accept received",
				zap.Uint8("assigned_ebi", resp.EPSBearerID),
				zap.Uint8("linked_ebi", proc.LinkedEBI),
				zap.Uint8("pti", resp.ProcedureTransactionID))
			s.maybeCompleteCreateBearerLocked(ue, key, tx)
		case esm.MsgActivateDedicatedEPSBearerContextReject:
			res, hasReservation := ue.EBIReservations[resp.EPSBearerID]
			if !hasReservation || res.TransactionID != tx.ID || proc.TransactionID != tx.ID {
				log.Warn("s1ap: stale Activate Dedicated EPS Bearer Context Reject ignored",
					zap.Uint8("assigned_ebi", resp.EPSBearerID),
					zap.String("transaction_id", tx.ID))
				return
			}
			stopDedicatedT3485Locked(ue, proc)
			proc.NASRejected = true
			proc.FailureCause = resp.Cause
			s.maybeCompleteCreateBearerLocked(ue, key, tx)
		case esm.MsgModifyEPSBearerContextAccept:
			if tx.Kind == bearerTxUpdate {
				proc.NASAccepted = true
				s.maybeCompleteUpdateBearerLocked(ue, key, tx)
			} else {
				ue.DedicatedBearers[resp.EPSBearerID] = proc
				delete(ue.PendingBearerTransactions, key)
				log.Debug("s1ap: Bearer Resource Modification accepted",
					zap.Uint8("assigned_ebi", resp.EPSBearerID),
					zap.Uint8("pti", resp.ProcedureTransactionID))
			}
		case esm.MsgModifyEPSBearerContextReject:
			if tx.Kind == bearerTxUpdate {
				final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseUERefuses, updateBearersFromTx(tx))
				stopNetworkBearerOverallTimerLocked(ue, key, tx)
				delete(ue.PendingERABProcedures, tx.ID)
				delete(ue.PendingBearerTransactions, key)
				go s.sendPublishedUpdateBearerResponse(final)
			} else {
				delete(ue.PendingBearerTransactions, key)
				log.Debug("s1ap: Bearer Resource Modification rejected",
					zap.Uint8("assigned_ebi", resp.EPSBearerID),
					zap.Uint8("pti", resp.ProcedureTransactionID),
					zap.Uint8("esm_cause", resp.Cause))
			}
		case esm.MsgDeactivateEPSBearerContextAccept:
			proc.NASAccepted = true
			if !allDeleteBearerNASAccepted(tx) {
				return
			}
			if shouldReleaseDedicatedBearersOverS1Locked(ue, tx) {
				items := make([]ERABReleaseItem, 0, len(tx.Bearers))
				for _, ebi := range sortedTxBearerEBIs(tx) {
					items = append(items, ERABReleaseItem{
						EBI:        ebi,
						CauseGroup: ies.CauseGroupNAS,
						Cause:      ies.CauseNASNormalRelease,
					})
				}
				tx.State = "waiting_erab_release"
				go s.dispatchDedicatedBearerERABReleaseOwned(ue, tx, items, "dedicated_delete_bearer")
				return
			}
			for ebi := range tx.Bearers {
				delete(ue.DedicatedBearers, ebi)
			}
			final := s.publishFinalDeleteBearerResponse(tx, gtpv2.CauseRequestAccepted, deleteEBIsFromTx(tx, 0))
			stopNetworkBearerOverallTimerLocked(ue, key, tx)
			delete(ue.PendingBearerTransactions, key)
			go s.sendPublishedDeleteBearerResponse(final)
		}
		return
	}
	if resp.MessageType == esm.MsgModifyEPSBearerContextAccept || resp.MessageType == esm.MsgModifyEPSBearerContextReject {
		if bearer := ue.DedicatedBearers[resp.EPSBearerID]; bearer != nil {
			log.Debug("s1ap: stale dedicated bearer NAS modify response ignored",
				zap.Uint8("assigned_ebi", resp.EPSBearerID),
				zap.Uint8("message_type", resp.MessageType),
				zap.String("bearer_state", bearer.State),
				zap.String("last_transaction_id", bearer.TransactionID))
			return
		}
	}
	log.Warn("s1ap: bearer NAS response for unknown EBI",
		zap.Uint8("assigned_ebi", resp.EPSBearerID),
		zap.Uint8("message_type", resp.MessageType),
		zap.Strings("pending_bearer_transactions", pendingBearerTransactionSummariesLocked(ue)))
}

func (s *Server) completeDedicatedERABSetupForBearer(ue *uecontext.Context, result ERABSetupResult, log *zap.Logger) bool {
	ue.Lock()
	defer ue.Unlock()
	for key, tx := range ue.PendingBearerTransactions {
		if tx.Kind != bearerTxCreate {
			continue
		}
		proc := tx.Bearers[result.EBI]
		if proc == nil {
			continue
		}
		res, ok := ue.EBIReservations[result.EBI]
		if !ok || res.TransactionID != tx.ID {
			log.Warn("s1ap: stale dedicated E-RAB Setup Response ignored",
				zap.Uint8("assigned_ebi", result.EBI),
				zap.String("transaction_id", tx.ID))
			return true
		}
		proc.ENBS1UTEID = result.ENBS1UTEID
		proc.ENBS1UIP = append(net.IP(nil), result.ENBS1UIPv4...)
		proc.ERABEstablished = result.Success
		proc.ERABFailed = !result.Success
		fields := []zap.Field{
			zap.Uint8("assigned_ebi", result.EBI),
			zap.Uint8("qci", proc.QCI),
			zap.Uint32("sgw_s1u_teid", proc.SGWS1UTEID),
			zap.Uint32("enb_s1u_teid", result.ENBS1UTEID),
			zap.Bool("success", result.Success),
			zap.Uint8("cause_group", result.CauseGroup),
			zap.String("cause_group_name", ies.CauseGroupName(ies.CauseGroup(result.CauseGroup))),
			zap.Uint32("cause", result.Cause),
			zap.String("cause_name", ies.CauseName(ies.CauseGroup(result.CauseGroup), uint8(result.Cause))),
		}
		if result.Success {
			log.Debug("s1ap: dedicated E-RAB Setup Response item", fields...)
		} else {
			log.Warn("s1ap: dedicated E-RAB Setup failed", fields...)
		}
		s.maybeCompleteCreateBearerLocked(ue, key, tx)
		return true
	}
	return false
}

func (s *Server) maybeCompleteCreateBearerLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) {
	if tx.Kind != bearerTxCreate {
		return
	}
	if tx.CreateState == uecontext.CreateBearerCleaningUpERAB {
		return
	}
	allDone := true
	for _, proc := range tx.Bearers {
		if proc.NASRejected || proc.ERABFailed {
			continue
		}
		if !(proc.NASAccepted && proc.ERABEstablished) {
			allDone = false
			break
		}
	}
	if !allDone {
		return
	}
	releaseItems := failedCreateBearerReleaseItems(tx)
	if len(releaseItems) > 0 && hasActiveS1BindingLocked(ue) {
		tx.CreateState = uecontext.CreateBearerCleaningUpERAB
		tx.State = string(tx.CreateState)
		go s.dispatchDedicatedBearerERABReleaseOwned(ue, tx, releaseItems, "dedicated_create_bearer_cleanup")
		return
	}
	s.finalizeCreateBearerTransactionLocked(ue, key, tx)
}

// dispatchDedicatedBearerERABReleaseOwned transfers an S1 cleanup which was
// staged while the UE mutex was held into an exact asynchronous Context
// operation.  The goroutine may not run until after Reset/removal/rebinding;
// pointer, transaction, and binding-generation ownership therefore all have
// to survive the hand-off before any E-RAB request is emitted.
func (s *Server) dispatchDedicatedBearerERABReleaseOwned(owner *uecontext.Context, tx *uecontext.DedicatedBearerTransaction, items []ERABReleaseItem, procedureKind string) {
	if owner == nil || tx == nil || len(items) == 0 {
		return
	}
	owner.Lock()
	mmeUEID := owner.MMEUES1APID
	owner.Unlock()
	ue, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, "dedicated-bearer-erab-release", func(candidate *uecontext.Context) bool {
		_, current := findPendingBearerTransactionByIDLocked(candidate, tx.ID)
		return candidate == owner && current == tx && tx.OwnerUE == owner &&
			tx.OwnerMMEUEID == candidate.MMEUES1APID && tx.OwnerS1BindingGeneration == candidate.S1BindingGeneration
	})
	if !ok {
		return
	}
	defer release()
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	_, current := findPendingBearerTransactionByIDLocked(ue, tx.ID)
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	valid := indexedOK && indexed == ue && ue == owner && current == tx && tx.OwnerUE == owner &&
		tx.OwnerMMEUEID == mmeUEID && tx.OwnerS1BindingGeneration == bindingGeneration &&
		ue.S1BindingGeneration == bindingGeneration &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		return
	}
	if err := s.SendERABReleaseRequestTracked(mmeUEID, items, procedureKind, tx.ID); err != nil {
		s.log.Warn("s1ap: dedicated-bearer E-RAB Release Request failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("transaction_id", tx.ID),
			zap.String("procedure_kind", procedureKind), zap.Error(err))
		if procedureKind == "dedicated_delete_bearer" {
			s.failDeleteBearerAfterERABReleaseError(mmeUEID, tx.ID)
		} else {
			s.failCreateBearerCleanupAfterERABReleaseError(mmeUEID, tx.ID)
		}
	}
}

func (s *Server) failCreateBearerTransaction(ue *uecontext.Context, key string, cause uint8) {
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	var responseOwner *pendingCreateBearerFinalResponse
	if tx != nil {
		responseOwner = s.publishCreateBearerFinalResponseLocked(ue, tx)
		delete(ue.PendingERABProcedures, tx.ID)
		ue.StopTimer(uecontext.TimerCreateBearerPrefix + key)
		delete(ue.PendingBearerTransactions, key)
		releaseCreateBearerReservationsLocked(ue, tx)
		tx.CreateState = uecontext.CreateBearerFailed
		tx.State = string(tx.CreateState)
	}
	ue.Unlock()
	if tx != nil {
		s.sendOwnedFinalCreateBearerResponse(responseOwner, cause, createBearersFromTx(tx), time.Since(tx.CreatedAt), 0, len(tx.Bearers))
	}
}

func (s *Server) failUpdateBearerTransaction(ue *uecontext.Context, key string, cause uint8) {
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	var final *cachedUpdateBearerResponse
	if tx != nil {
		final = s.publishFinalUpdateBearerResponse(tx, cause, updateBearersFromTx(tx))
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	ue.Unlock()
	s.sendPublishedUpdateBearerResponse(final)
}

func (s *Server) failUpdateBearerTransactionByID(ue *uecontext.Context, txID string, cause uint8) {
	ue.Lock()
	key, tx := findPendingBearerTransactionByIDLocked(ue, txID)
	var final *cachedUpdateBearerResponse
	if tx != nil {
		final = s.publishFinalUpdateBearerResponse(tx, cause, updateBearersFromTx(tx))
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	ue.Unlock()
	s.sendPublishedUpdateBearerResponse(final)
}

func (s *Server) failDeleteBearerTransaction(ue *uecontext.Context, key string, cause uint8) {
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	var final *cachedDeleteBearerResponse
	if tx != nil {
		final = s.publishFinalDeleteBearerResponse(tx, cause, deleteEBIsFromTx(tx, 0))
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	ue.Unlock()
	s.sendPublishedDeleteBearerResponse(final)
}

func (s *Server) maybeCompleteUpdateBearerLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) {
	if tx == nil || tx.Kind != bearerTxUpdate {
		return
	}
	waitingForERAB := ue.PendingERABProcedures[tx.ID] != nil
	for _, proc := range tx.Bearers {
		if proc == nil {
			continue
		}
		if proc.ERABFailed {
			final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestRejected, updateBearersFromTx(tx))
			stopNetworkBearerOverallTimerLocked(ue, key, tx)
			delete(ue.PendingERABProcedures, tx.ID)
			delete(ue.PendingBearerTransactions, key)
			go s.sendPublishedUpdateBearerResponse(final)
			return
		}
		if !proc.NASAccepted {
			return
		}
		if waitingForERAB && !proc.ERABEstablished {
			return
		}
	}
	for ebi, proc := range tx.Bearers {
		ue.DedicatedBearers[ebi] = proc
	}
	final := s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestAccepted, updateBearersFromTx(tx))
	stopNetworkBearerOverallTimerLocked(ue, key, tx)
	delete(ue.PendingERABProcedures, tx.ID)
	delete(ue.PendingBearerTransactions, key)
	go s.sendPublishedUpdateBearerResponse(final)
}

func (s *Server) onUpdateBearerTimeout(ue *uecontext.Context, key string) {
	s.onNetworkBearerOverallTimeout(ue, key)
}

func (s *Server) onUpdateBearerTimeoutOwned(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction, generation uint64) {
	s.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
}

func (s *Server) finalizeCreateBearerTransactionLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) {
	cause, successful, failed := evaluateCreateBearerOutcome(tx)
	if tx.ResponseCause != 0 {
		cause = tx.ResponseCause
	}
	bearers := createBearersFromTx(tx)
	for _, proc := range tx.Bearers {
		if proc.NASAccepted && proc.ERABEstablished {
			proc.State = "active"
			// The optional Transaction identifier belongs to the completed
			// activation procedure. Do not reserve it for the bearer lifetime.
			proc.LegacyTransactionIdentifier = 0
			ue.DedicatedBearers[proc.AssignedEBI] = proc
		}
		delete(ue.EBIReservations, proc.AssignedEBI)
	}
	delete(ue.PendingERABProcedures, tx.ID)
	ue.StopTimer(uecontext.TimerCreateBearerPrefix + key)
	responseOwner := s.publishCreateBearerFinalResponseLocked(ue, tx)
	delete(ue.PendingBearerTransactions, key)
	if tx.ResponseCause != 0 {
		tx.CreateState = uecontext.CreateBearerTimedOut
	} else if successful > 0 {
		tx.CreateState = uecontext.CreateBearerCompleted
	} else {
		tx.CreateState = uecontext.CreateBearerFailed
	}
	tx.State = string(tx.CreateState)
	duration := time.Since(tx.CreatedAt)
	go s.sendOwnedFinalCreateBearerResponse(responseOwner, cause, bearers, duration, successful, failed)
}

func evaluateCreateBearerOutcome(tx *uecontext.DedicatedBearerTransaction) (uint8, int, int) {
	successful := 0
	failed := 0
	anyNASReject := false
	anyNASTimeout := false
	anyFailure := false
	for _, proc := range tx.Bearers {
		if proc.NASAccepted && proc.ERABEstablished {
			successful++
			continue
		}
		failed++
		if proc.NASRejected {
			anyNASReject = true
		}
		if proc.ActivationTimedOut {
			anyNASTimeout = true
		}
		if proc.NASRejected || proc.ERABFailed {
			anyFailure = true
		}
	}
	switch {
	case successful == len(tx.Bearers):
		return gtpv2.CauseRequestAccepted, successful, failed
	case successful > 0:
		return gtpv2.CauseRequestAcceptedPartially, successful, failed
	case anyNASTimeout:
		return gtpv2.CauseUEIsNotResponding, successful, failed
	case anyNASReject:
		return gtpv2.CauseUERefuses, successful, failed
	case anyFailure:
		return gtpv2.CauseRequestRejected, successful, failed
	default:
		return gtpv2.CauseRequestDenied, successful, failed
	}
}

func (s *Server) sendFinalCreateBearerResponse(tx *uecontext.DedicatedBearerTransaction, cause uint8, bearers []gtpv2.CreateBearerBearer, duration time.Duration, successful int, failed int) {
	if tx == nil {
		return
	}
	owner := &pendingCreateBearerFinalResponse{
		UE: tx.OwnerUE, Transaction: tx, MMEUEID: tx.OwnerMMEUEID,
		S1BindingGeneration: tx.OwnerS1BindingGeneration,
		Peer:                tx.PeerAddress,
		ResponseTEID:        tx.OwnerSGWResponseTEID,
	}
	// Compatibility for direct legacy tests which construct no published CBR
	// final owner. Production always enters through publishCreateBearerFinalResponseLocked.
	if owner.ResponseTEID == 0 {
		owner.ResponseTEID = tx.LocalTEID
		if tx.LinkedEBI != 0 {
			if ue, pdn := s.findUEByLocalS11TEID(tx.LocalTEID, tx.LinkedEBI); ue != nil && pdn != nil {
				owner.ResponseTEID = pdn.SGWC_TEID
				owner.Meta = createBearerResponseMetaFromUE(ue, s.buildPLMN())
			}
		}
	}
	s.sendFinalCreateBearerResponseOwned(owner, cause, bearers, duration, successful, failed)
}

func (s *Server) sendFinalCreateBearerResponseOwned(owner *pendingCreateBearerFinalResponse, cause uint8, bearers []gtpv2.CreateBearerBearer, duration time.Duration, successful int, failed int) {
	if owner == nil || owner.Transaction == nil {
		return
	}
	tx := owner.Transaction
	if !tx.TryMarkResponseSent() {
		return
	}
	responseTEID := owner.ResponseTEID
	if responseTEID == 0 && tx.OwnerLifetimeEpoch == 0 {
		responseTEID = tx.LocalTEID
	}
	if responseTEID == 0 {
		// A triggered GTPv2-C response must address the peer's receiver
		// tunnel.  If an exact production owner was never published, sending
		// TEID zero (or echoing the MME receiver TEID) could misdeliver the
		// response to a reused session. Retire the local transaction and let
		// the SGW request transaction time out instead.
		s.log.Warn("s11: Create Bearer final response suppressed without exact SGW response TEID",
			zap.String("transaction_id", tx.ID),
			zap.String("peer", owner.Peer),
			zap.Uint32("sequence_number", tx.SequenceNum),
			zap.Uint8("response_cause", cause))
		return
	}
	peer := owner.Peer
	if peer == "" {
		peer = tx.PeerAddress
	}
	meta := owner.Meta
	s.completedCreateBearerResponses.Store(
		bearerTxKey(tx.PeerAddress, gtpv2.MsgCreateBearerRequest, tx.LocalTEID, tx.SequenceNum),
		&cachedCreateBearerResponse{
			Peer:    peer,
			TEID:    responseTEID,
			Seq:     tx.SequenceNum,
			Cause:   cause,
			Bearers: append([]gtpv2.CreateBearerBearer(nil), bearers...),
			Meta:    meta,
		},
	)
	if !s.sendCreateBearerResponseWithOptionalPiggyback(tx, cause, bearers) {
		s.sendCreateBearerResponseWithMeta(peer, responseTEID, tx.SequenceNum, cause, bearers, meta)
	}
	// Do not send the IMS MBR from this CBR handler. The SGW may still be
	// relaying/finalizing the Create Bearer transaction after the datagram is
	// written; schedule it after the handler has returned and the transaction
	// has drained.
	s.scheduleLinkedDefaultBearerAdvance(tx, cause)
	s.log.Debug("s11: Create Bearer transaction completed",
		zap.String("transaction_id", tx.ID),
		zap.Duration("duration", duration),
		zap.Int("bearer_count", len(bearers)),
		zap.Int("successful_bearers", successful),
		zap.Int("failed_bearers", failed),
		zap.Uint8("response_cause", cause),
		zap.Bool("response_sent", true))
}

func (s *Server) sendCreateBearerResponseWithOptionalPiggyback(tx *uecontext.DedicatedBearerTransaction, cause uint8, bearers []gtpv2.CreateBearerBearer) bool {
	responder, ok := s.s11.(S11BearerResponder)
	if !ok || tx == nil || tx.LinkedEBI == 0 {
		return false
	}
	if cause != gtpv2.CauseRequestAccepted && cause != gtpv2.CauseRequestAcceptedPartially {
		return false
	}
	ue, pdn := tx.OwnerUE, tx.OwnerPDN
	var lifetime *uecontext.LifetimeLease
	productionOwner := tx.OwnerSessionGeneration != 0
	if productionOwner {
		var lifetimeOK bool
		lifetime, lifetimeOK = s.ueManager.AcquireOperationLifetime(ue)
		if !lifetimeOK {
			return false
		}
		defer lifetime.Release()
		s.s1ReplacementMu.Lock()
		ue.Lock()
		valid := tx.OwnerS1BindingGeneration == ue.S1BindingGeneration &&
			s.createBearerS11OwnerCurrentLocked(ue, tx, lifetime)
		if !valid || !pdn.NASAccepted || !pdn.ERABEstablished || pdn.ModifyBearerSent || pdn.ModifyBearerAccepted || pdn.ModifyBearerFailed {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return false
		}
	} else {
		// Direct legacy tests have no canonical session generation. Preserve
		// their historical lookup without allowing that path to cross a rebind.
		ue, pdn = s.findUEByLocalS11TEID(tx.LocalTEID, tx.LinkedEBI)
		if ue == nil || pdn == nil {
			return false
		}
		ue.Lock()
		if tx.OwnerS1BindingGeneration != 0 && tx.OwnerS1BindingGeneration != ue.S1BindingGeneration ||
			!pdn.NASAccepted || !pdn.ERABEstablished || pdn.ModifyBearerSent || pdn.ModifyBearerAccepted || pdn.ModifyBearerFailed {
			ue.Unlock()
			return false
		}
	}
	imsi := ue.IMSI
	mmeUEID := ue.MMEUES1APID
	responseTEID := tx.OwnerSGWResponseTEID
	if responseTEID == 0 {
		responseTEID = pdn.SGWC_TEID
	}
	var meta *gtpv2.CreateBearerResponseMeta
	if ue.TAI != nil && ue.ECGIECI != 0 {
		meta = &gtpv2.CreateBearerResponseMeta{
			IncludeULI: true,
			ULIPLMN:    s.buildPLMN(),
			ULITAC:     ue.TAI.TAC,
			ULIECI:     ue.ECGIECI,
		}
	}
	apn := pdn.APN
	ue.Unlock()
	if productionOwner {
		s.s1ReplacementMu.Unlock()
	}

	if err := responder.SendCreateBearerResponse(tx.PeerAddress, responseTEID, tx.SequenceNum, cause, bearers, meta); err != nil {
		s.log.Warn("s1ap: Create Bearer Response send failed before IMS Modify Bearer Request",
			zap.String("transaction_id", tx.ID),
			zap.String("imsi", imsi),
			zap.String("apn", apn),
			zap.Uint8("linked_ebi", tx.LinkedEBI),
			zap.Error(err))
		return false
	}
	s.log.Debug("s1ap: Create Bearer Response sent; standalone IMS Modify Bearer remains deferred",
		zap.String("transaction_id", tx.ID),
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("apn", apn),
		zap.Uint8("linked_ebi", tx.LinkedEBI))
	return true
}

func (s *Server) scheduleLinkedDefaultBearerAdvance(tx *uecontext.DedicatedBearerTransaction, cause uint8) {
	if tx == nil || tx.LinkedEBI == 0 {
		return
	}
	s.publishLinkedDefaultBearerAdvance(tx, cause)
}

func (s *Server) startCreateBearerTimeout(ue *uecontext.Context, key string) {
	if ue == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil || tx.Kind != bearerTxCreate {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerS1BindingGeneration != ue.S1BindingGeneration {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	expired, mmeID, bindingGeneration, generation := s.armCreateBearerTimeoutLocked(ue, key, tx)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if expired {
		s.onCreateBearerTimeoutOwned(ue, key, tx, mmeID, bindingGeneration, generation)
	}
}

// armCreateBearerTimeoutLocked invalidates any old binding-specific callback
// and arms the replacement only for the unspent part of the original
// receipt-relative 30-second budget. The caller owns s1ReplacementMu ->
// ue.Lock. It returns expired=true instead of letting an already-expired
// parent continue to access dispatch.
func (s *Server) armCreateBearerTimeoutLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) (expired bool, mmeID uint32, bindingGeneration, generation uint64) {
	timerName := uecontext.TimerCreateBearerPrefix + key
	ue.StopTimer(timerName)
	tx.TimeoutGeneration++
	if tx.TimeoutGeneration == 0 {
		tx.TimeoutGeneration++
	}
	generation = tx.TimeoutGeneration
	mmeID = tx.OwnerMMEUEID
	bindingGeneration = tx.OwnerS1BindingGeneration
	remaining := time.Until(tx.Deadline)
	if tx.Deadline.IsZero() || remaining <= 0 {
		return true, mmeID, bindingGeneration, generation
	}
	ue.StartTimer(timerName, remaining, func() {
		s.onCreateBearerTimeoutOwned(ue, key, tx, mmeID, bindingGeneration, generation)
	})
	return false, mmeID, bindingGeneration, generation
}

func (s *Server) onCreateBearerTimeout(ue *uecontext.Context, key string) {
	if ue == nil {
		return
	}
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		return
	}
	if tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerS1BindingGeneration != ue.S1BindingGeneration {
		ue.Unlock()
		return
	}
	if tx.TimeoutGeneration == 0 {
		tx.TimeoutGeneration = 1
	}
	mmeID := tx.OwnerMMEUEID
	bindingGeneration := tx.OwnerS1BindingGeneration
	generation := tx.TimeoutGeneration
	ue.Unlock()
	s.onCreateBearerTimeoutOwned(ue, key, tx, mmeID, bindingGeneration, generation)
}

func (s *Server) onCreateBearerTimeoutOwned(ue *uecontext.Context, key string, expected *uecontext.DedicatedBearerTransaction, mmeID uint32, bindingGeneration, timeoutGeneration uint64) {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	primary, primaryOK := s.ueManager.GetByMMEID(mmeID)
	if tx == nil || tx != expected || tx.OwnerUE != ue || tx.OwnerMMEUEID != mmeID ||
		tx.OwnerS1BindingGeneration != bindingGeneration || tx.TimeoutGeneration != timeoutGeneration ||
		!primaryOK || primary != ue || ue.MMEUES1APID != mmeID || ue.S1BindingGeneration != bindingGeneration ||
		tx.Kind != bearerTxCreate || isCreateBearerTerminal(tx.CreateState) || tx.CreateState == uecontext.CreateBearerCleaningUpERAB {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	ue.StopTimer(uecontext.TimerCreateBearerPrefix + key)
	delete(ue.PendingERABProcedures, tx.ID)
	releaseItems := failedCreateBearerReleaseItems(tx)
	if len(releaseItems) > 0 && hasActiveS1BindingLocked(ue) {
		for _, proc := range tx.Bearers {
			if proc == nil {
				continue
			}
			stopDedicatedT3485Locked(ue, proc)
			if !proc.NASAccepted && !proc.NASRejected {
				proc.ActivationTimedOut = true
				proc.NASRejected = true
				proc.FailureCause = gtpv2.CauseUEIsNotResponding
			}
		}
		tx.ResponseCause = gtpv2.CauseRequestDenied
		tx.CreateState = uecontext.CreateBearerCleaningUpERAB
		tx.State = string(tx.CreateState)
		duration := time.Since(tx.CreatedAt)
		pagingAttempts := tx.PagingAttempts
		transactionID := tx.ID
		ue.Unlock()
		s.s1ReplacementMu.Unlock()

		s.log.Warn("s11: pending Create Bearer timed out; E-RAB cleanup pending",
			zap.String("transaction_id", transactionID),
			zap.String("state", string(uecontext.CreateBearerCleaningUpERAB)),
			zap.Duration("duration", duration),
			zap.Uint8("paging_attempts", pagingAttempts),
			zap.Int("cleanup_erab_count", len(releaseItems)),
			zap.Bool("rollback_complete", false))
		if err := s.SendERABReleaseRequestTracked(mmeID, releaseItems, "dedicated_create_bearer_cleanup", transactionID); err != nil {
			// Keep the transaction and its EBI reservation fail-closed. The
			// eNB may still have the E-RAB even though this local send failed;
			// freeing the EBI here would permit an unsafe reuse on the same S1
			// binding. A later S1-context teardown can clear the held state.
			s.log.Error("s1ap: timed-out Create Bearer cleanup held after E-RAB Release Request send failure",
				zap.Uint32("mme_ue_id", mmeID),
				zap.String("transaction_id", transactionID),
				zap.Bool("reservation_retained", true),
				zap.Bool("rollback_complete", false),
				zap.Error(err))
		}
		return
	}
	responseOwner := s.publishCreateBearerFinalResponseLocked(ue, tx)
	delete(ue.PendingBearerTransactions, key)
	releaseCreateBearerReservationsLocked(ue, tx)
	tx.CreateState = uecontext.CreateBearerTimedOut
	tx.State = string(tx.CreateState)
	duration := time.Since(tx.CreatedAt)
	pagingAttempts := tx.PagingAttempts
	bearers := createBearersFromTx(tx)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.log.Warn("s11: pending Create Bearer timed out",
		zap.String("transaction_id", tx.ID),
		zap.String("state", string(tx.CreateState)),
		zap.Duration("duration", duration),
		zap.Uint8("paging_attempts", pagingAttempts),
		zap.Bool("rollback_complete", true))
	s.sendOwnedFinalCreateBearerResponse(responseOwner, gtpv2.CauseRequestDenied, bearers, duration, 0, len(bearers))
}

func (s *Server) findUEByLocalS11TEID(teid uint32, linkedEBI uint8) (*uecontext.Context, *uecontext.PDNContext) {
	var foundUE *uecontext.Context
	var foundPDN *uecontext.PDNContext
	s.ueManager.Range(func(ue *uecontext.Context) bool {
		ue.Lock()
		defer ue.Unlock()
		if pdn := ue.PendingPDN; pdn != nil {
			if pdn.LocalS11TEID == teid && (linkedEBI == 0 || pdn.DefaultEBI == linkedEBI) {
				foundUE = ue
				foundPDN = pdn
				return false
			}
		}
		for _, pdn := range ue.PDNs {
			if pdn == nil || pdn.LocalS11TEID != teid {
				continue
			}
			bearerOwned := linkedEBI == 0 || pdn.DefaultEBI == linkedEBI
			if !bearerOwned {
				bearer := ue.DedicatedBearers[linkedEBI]
				bearerOwned = bearer != nil && bearer.LinkedEBI == pdn.DefaultEBI
			}
			if bearerOwned {
				foundUE = ue
				foundPDN = pdn
				return false
			}
		}
		if ue.LocalS11TEID == teid && (linkedEBI == 0 || ue.DefaultEBI == linkedEBI) {
			foundUE = ue
			foundPDN = &uecontext.PDNContext{
				APN: ue.APN, DefaultEBI: ue.DefaultEBI, LocalS11TEID: ue.LocalS11TEID,
				SGWAddress: ue.SGWAddress, SGWC_TEID: ue.SGWC_TEID, SGWC_IP: append(net.IP(nil), ue.SGWC_IP...),
				SGWU_TEID: ue.SGWU_TEID, SGWU_IP: append(net.IP(nil), ue.SGWU_IP...),
				ENBU_TEID: ue.ENBU_TEID, ENBU_IP: append(net.IP(nil), ue.ENBU_IP...),
				State: "active", ERABEstablished: ue.ENBU_TEID != 0 && len(ue.ENBU_IP) != 0,
				ModifyBearerSent: ue.ENBU_TEID != 0, ModifyBearerAccepted: ue.ENBU_TEID != 0,
			}
			return false
		}
		return true
	})
	return foundUE, foundPDN
}

func assignDedicatedEBIsLocked(ue *uecontext.Context, bearers []gtpv2.CreateBearerBearer) error {
	used := map[uint8]bool{}
	if ue.DefaultEBI != 0 {
		used[ue.DefaultEBI] = true
	}
	for _, pdn := range ue.PDNs {
		if pdn.DefaultEBI != 0 {
			used[pdn.DefaultEBI] = true
		}
	}
	if ue.PendingPDN != nil && ue.PendingPDN.DefaultEBI != 0 {
		used[ue.PendingPDN.DefaultEBI] = true
	}
	for ebi := range ue.DedicatedBearers {
		used[ebi] = true
	}
	for ebi := range ue.EBIReservations {
		used[ebi] = true
	}
	for _, tx := range ue.PendingBearerTransactions {
		for ebi := range tx.Bearers {
			used[ebi] = true
		}
	}
	return gtpv2.AssignRequestedBearerIDs(bearers, used)
}

// allocateDedicatedLegacyTransactionIdentifierLocked reserves one of the
// network-initiated PDP transaction identifiers. Value 1 is used by the IMS
// default bearer profile, so dedicated IMS procedures start at 2. The value
// is held only by pending activation procedures and is released on every
// terminal outcome.
func allocateDedicatedLegacyTransactionIdentifierLocked(ue *uecontext.Context, pending *uecontext.DedicatedBearerTransaction) uint8 {
	used := map[uint8]bool{1: true}
	for _, tx := range ue.PendingBearerTransactions {
		for _, proc := range tx.Bearers {
			if proc != nil && proc.LegacyTransactionIdentifier != 0 {
				used[proc.LegacyTransactionIdentifier] = true
			}
		}
	}
	if pending != nil {
		for _, proc := range pending.Bearers {
			if proc != nil && proc.LegacyTransactionIdentifier != 0 {
				used[proc.LegacyTransactionIdentifier] = true
			}
		}
	}
	for candidate := uint8(2); candidate <= 7; candidate++ {
		if !used[candidate] {
			return candidate
		}
	}
	return 0
}

func hasActiveS1BindingLocked(ue *uecontext.Context) bool {
	// eNB-UE-S1AP-ID is INTEGER (0..2^24-1), so zero is a valid identifier.
	// S1BindingState and ENBGlobalID distinguish an active binding from the
	// released/cleared representation; do not use ENBS1APID as a sentinel.
	return ue.ECMState == emm.ECMConnected &&
		ue.S1BindingState == uecontext.S1BindingActive &&
		ue.ENBGlobalID != ""
}

func shouldReleaseDedicatedBearersOverS1Locked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction) bool {
	if !hasActiveS1BindingLocked(ue) {
		return false
	}
	for _, proc := range tx.Bearers {
		if proc == nil {
			continue
		}
		if proc.ERABEstablished || proc.ENBS1UTEID != 0 || len(proc.ENBS1UIP) != 0 {
			return true
		}
	}
	return false
}

func allDeleteBearerNASAccepted(tx *uecontext.DedicatedBearerTransaction) bool {
	if tx == nil {
		return false
	}
	for _, proc := range tx.Bearers {
		if proc == nil || !proc.NASAccepted {
			return false
		}
	}
	return true
}

func sortedTxBearerEBIs(tx *uecontext.DedicatedBearerTransaction) []uint8 {
	out := make([]uint8, 0, len(tx.Bearers))
	for ebi := range tx.Bearers {
		out = append(out, ebi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func findPendingBearerTransactionByIDLocked(ue *uecontext.Context, txID string) (string, *uecontext.DedicatedBearerTransaction) {
	for key, tx := range ue.PendingBearerTransactions {
		if tx != nil && tx.ID == txID {
			return key, tx
		}
	}
	return "", nil
}

func (s *Server) failDeleteBearerAfterERABReleaseError(mmeUEID uint32, txID string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	key, tx := findPendingBearerTransactionByIDLocked(ue, txID)
	if tx == nil {
		ue.Unlock()
		return
	}
	final := s.publishFinalDeleteBearerResponse(tx, gtpv2.CauseRequestDenied, deleteEBIsFromTx(tx, 0))
	stopNetworkBearerOverallTimerLocked(ue, key, tx)
	delete(ue.PendingERABProcedures, txID)
	delete(ue.PendingBearerTransactions, key)
	ue.Unlock()
	s.sendPublishedDeleteBearerResponse(final)
}

func linkedBearerActiveLocked(ue *uecontext.Context, linkedEBI uint8) bool {
	if linkedEBI == 0 {
		return true
	}
	if ue.DefaultEBI == linkedEBI {
		return true
	}
	for _, pdn := range ue.PDNs {
		if pdn.DefaultEBI == linkedEBI && !pdnDisconnectInProgress(pdn) {
			return true
		}
	}
	return false
}

func linkedBearerReadyLocked(ue *uecontext.Context, linkedEBI uint8) bool {
	if linkedEBI == 0 {
		return true
	}
	for _, pdn := range ue.PDNs {
		if pdn.DefaultEBI != linkedEBI {
			continue
		}
		if pdnDisconnectInProgress(pdn) {
			return false
		}
		return pdn.NASAccepted && pdn.ERABEstablished && !pdn.ModifyBearerFailed
	}
	if ue.DefaultEBI == linkedEBI {
		return true
	}
	return false
}

func (s *Server) resumePendingCreateBearersForLinkedEBI(ue *uecontext.Context, linkedEBI uint8, trigger string) {
	ue.Lock()
	var keys []string
	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	for key, tx := range ue.PendingBearerTransactions {
		if tx.Kind != bearerTxCreate || tx.LinkedEBI != linkedEBI || tx.CreateState != uecontext.CreateBearerWaitingForLink {
			continue
		}
		keys = append(keys, key)
	}
	ue.Unlock()
	for _, key := range keys {
		s.log.Info("s1ap: resuming pending Create Bearer after linked bearer became ready",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", txIDForLog(ue, key)),
			zap.Uint8("linked_ebi", linkedEBI),
			zap.String("trigger", trigger))
		s.resumeCreateBearerTransaction(ue, key)
	}
}

func (s *Server) failPendingCreateBearersForLinkedEBI(ue *uecontext.Context, linkedEBI uint8, cause uint8, pendingAction string) {
	ue.Lock()
	var keys []string
	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	for key, tx := range ue.PendingBearerTransactions {
		if tx.Kind != bearerTxCreate || tx.LinkedEBI != linkedEBI || isCreateBearerTerminal(tx.CreateState) {
			continue
		}
		keys = append(keys, key)
	}
	ue.Unlock()
	for _, key := range keys {
		s.log.Warn("s1ap: failing pending Create Bearer after linked bearer failure",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", txIDForLog(ue, key)),
			zap.Uint8("linked_ebi", linkedEBI),
			zap.Uint8("mbr_cause", cause),
			zap.String("pending_action", pendingAction))
		s.failCreateBearerTransaction(ue, key, cause)
	}
}

func (s *Server) failCreateBearersWaitingForLinkedBearer(ue *uecontext.Context, cause uint8, pendingAction string) {
	ue.Lock()
	var keys []string
	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	for key, tx := range ue.PendingBearerTransactions {
		if tx.Kind != bearerTxCreate || tx.CreateState != uecontext.CreateBearerWaitingForLink {
			continue
		}
		keys = append(keys, key)
	}
	ue.Unlock()
	for _, key := range keys {
		s.log.Warn("s1ap: failing pending Create Bearer after linked bearer lost UE access",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("transaction_id", txIDForLog(ue, key)),
			zap.Uint8("cause", cause),
			zap.String("pending_action", pendingAction))
		s.failCreateBearerTransaction(ue, key, cause)
	}
}

func releaseCreateBearerReservationsLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction) {
	if tx == nil {
		return
	}
	for ebi, res := range ue.EBIReservations {
		if res.TransactionID == tx.ID {
			delete(ue.EBIReservations, ebi)
		}
	}
	for _, proc := range tx.Bearers {
		stopDedicatedT3485Locked(ue, proc)
	}
}

func failedCreateBearerReleaseItems(tx *uecontext.DedicatedBearerTransaction) []ERABReleaseItem {
	items := make([]ERABReleaseItem, 0, len(tx.Bearers))
	for _, proc := range tx.Bearers {
		if proc == nil {
			continue
		}
		if proc.NASAccepted && proc.ERABEstablished {
			continue
		}
		if !proc.ERABEstablished && proc.ENBS1UTEID == 0 && len(proc.ENBS1UIP) == 0 {
			continue
		}
		items = append(items, ERABReleaseItem{
			EBI:        proc.AssignedEBI,
			CauseGroup: ies.CauseGroupNAS,
			Cause:      ies.CauseNASNormalRelease,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].EBI < items[j].EBI })
	return items
}

func (s *Server) failCreateBearerCleanupAfterERABReleaseError(mmeUEID uint32, txID string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	key, tx := findPendingBearerTransactionByIDLocked(ue, txID)
	if tx == nil {
		ue.Unlock()
		return
	}
	for _, proc := range tx.Bearers {
		if proc == nil {
			continue
		}
		proc.ERABEstablished = false
		proc.ENBS1UTEID = 0
		proc.ENBS1UIP = nil
	}
	s.finalizeCreateBearerTransactionLocked(ue, key, tx)
	ue.Unlock()
}

func isCreateBearerTerminal(state uecontext.CreateBearerState) bool {
	switch state {
	case uecontext.CreateBearerCompleted, uecontext.CreateBearerFailed, uecontext.CreateBearerTimedOut:
		return true
	default:
		return false
	}
}

func createBearerCanSupersedeTransport(state uecontext.CreateBearerState) bool {
	return !isCreateBearerTerminal(state)
}

func refreshEquivalentCreateBearerTransport(tx *uecontext.DedicatedBearerTransaction, peer string, req *gtpv2.CreateBearerRequest) {
	if tx == nil || req == nil {
		return
	}
	tx.PeerAddress = peer
	tx.LocalTEID = req.TEID
	tx.SequenceNum = req.SeqNum
	for i := range req.Bearers {
		if i >= len(tx.EBIs) {
			break
		}
		if proc := tx.Bearers[tx.EBIs[i]]; proc != nil {
			proc.SGWS1UTEID = req.Bearers[i].SGWS1UTEID
			proc.SGWS1UIP = append(net.IP(nil), req.Bearers[i].SGWS1UIP...)
		}
	}
}

func createBearerFingerprint(req *gtpv2.CreateBearerRequest) string {
	parts := make([]string, 0, len(req.Bearers))
	for _, b := range req.Bearers {
		h := sha256.Sum256(b.TFT)
		parts = append(parts, fmt.Sprintf("qci=%d|arp=%d|tft=%x", b.QCI, b.ARP, h[:]))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(fmt.Sprintf("linked=%d|count=%d|%s", req.LinkedEBI, len(req.Bearers), strings.Join(parts, ";"))))
	return hex.EncodeToString(sum[:])
}

func updateBearerFingerprint(req *gtpv2.UpdateBearerRequest) string {
	if req == nil {
		return ""
	}
	parts := make([]string, 0, len(req.Bearers))
	for _, bearer := range req.Bearers {
		parts = append(parts, fmt.Sprintf("ebi=%d|qci=%d|arp=%d|qos=%x|tft=%x|pco=%x|ambr=%x",
			bearer.EBI, bearer.QCI, bearer.ARP, bearer.BearerQoS, bearer.TFT, bearer.PCO, bearer.AMBR))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(fmt.Sprintf("pti_present=%t|pti=%d|ambr=%x|count=%d|%s",
		req.PTIPresent, req.PTI, req.AMBR, len(req.Bearers), strings.Join(parts, ";"))))
	return hex.EncodeToString(sum[:])
}

func deleteBearerFingerprint(req *gtpv2.DeleteBearerRequest) string {
	if req == nil {
		return ""
	}
	linked := append([]uint8(nil), req.LinkedEBIs...)
	dedicated := append([]uint8(nil), req.EBIs...)
	sort.Slice(linked, func(i, j int) bool { return linked[i] < linked[j] })
	sort.Slice(dedicated, func(i, j int) bool { return dedicated[i] < dedicated[j] })
	sum := sha256.Sum256([]byte(fmt.Sprintf("pti_present=%t|pti=%d|cause_present=%t|cause=%d|linked=%x|dedicated=%x",
		req.PTIPresent, req.PTI, req.CausePresent, req.Cause, linked, dedicated)))
	return hex.EncodeToString(sum[:])
}

func txIDForLog(ue *uecontext.Context, key string) string {
	ue.Lock()
	defer ue.Unlock()
	if tx := ue.PendingBearerTransactions[key]; tx != nil {
		return tx.ID
	}
	return ""
}

func createBearersFromTx(tx *uecontext.DedicatedBearerTransaction) []gtpv2.CreateBearerBearer {
	out := make([]gtpv2.CreateBearerBearer, 0, len(tx.Bearers))
	for _, proc := range tx.Bearers {
		bearerCause := gtpv2.CauseRequestRejected
		if proc.NASAccepted && proc.ERABEstablished {
			bearerCause = gtpv2.CauseRequestAccepted
		}
		out = append(out, gtpv2.CreateBearerBearer{
			RequestedEBI: proc.RequestedEBI,
			AssignedEBI:  proc.AssignedEBI,
			EBI:          proc.AssignedEBI,
			Cause:        bearerCause,
			QCI:          proc.QCI,
			ARP:          proc.ARP,
			BearerQoS:    append([]byte(nil), proc.BearerQoS...),
			TFT:          append([]byte(nil), proc.TFT...),
			SGWS1UTEID:   proc.SGWS1UTEID,
			SGWS1UIP:     append([]byte(nil), proc.SGWS1UIP...),
			ENBS1UTEID:   proc.ENBS1UTEID,
			ENBS1UIP:     append([]byte(nil), proc.ENBS1UIP...),
		})
	}
	return out
}

func updateBearersFromTx(tx *uecontext.DedicatedBearerTransaction) []gtpv2.UpdateBearerBearer {
	out := make([]gtpv2.UpdateBearerBearer, 0, len(tx.Bearers))
	for _, proc := range tx.Bearers {
		out = append(out, gtpv2.UpdateBearerBearer{
			EBI:       proc.AssignedEBI,
			QCI:       proc.QCI,
			ARP:       proc.ARP,
			BearerQoS: append([]byte(nil), proc.BearerQoS...),
			TFT:       append([]byte(nil), proc.TFT...),
			PCO:       append([]byte(nil), proc.PCO...),
		})
	}
	return out
}

func deleteEBIsFromTx(tx *uecontext.DedicatedBearerTransaction, fallback uint8) []uint8 {
	if len(tx.EBIs) > 0 {
		return append([]uint8(nil), tx.EBIs...)
	}
	out := make([]uint8, 0, len(tx.Bearers)+1)
	for ebi := range tx.Bearers {
		out = append(out, ebi)
	}
	if len(out) == 0 && fallback != 0 {
		out = append(out, fallback)
	}
	return out
}

func createBearerResponseMetaFromUE(ue *uecontext.Context, gtpPLMN [3]byte) *gtpv2.CreateBearerResponseMeta {
	if ue == nil {
		return nil
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.TAI == nil || ue.ECGIECI == 0 {
		return nil
	}
	if gtpPLMN == [3]byte{} {
		gtpPLMN = ue.ECGIPLMN
	}
	return &gtpv2.CreateBearerResponseMeta{
		IncludeULI: true,
		ULIPLMN:    gtpPLMN,
		ULITAC:     ue.TAI.TAC,
		ULIECI:     ue.ECGIECI,
	}
}

func updateBearerResponseMetaFromUE(ue *uecontext.Context, gtpPLMN [3]byte) *gtpv2.UpdateBearerResponseMeta {
	if ue == nil {
		return nil
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.TAI == nil || ue.ECGIECI == 0 {
		return nil
	}
	if gtpPLMN == [3]byte{} {
		gtpPLMN = ue.ECGIPLMN
	}
	return &gtpv2.UpdateBearerResponseMeta{
		IncludeULI: true,
		ULIPLMN:    gtpPLMN,
		ULITAC:     ue.TAI.TAC,
		ULIECI:     ue.ECGIECI,
	}
}

func deleteBearerResponseMetaFromUE(ue *uecontext.Context, gtpPLMN [3]byte) *gtpv2.DeleteBearerResponseMeta {
	if ue == nil {
		return nil
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.TAI == nil || ue.ECGIECI == 0 {
		return nil
	}
	if gtpPLMN == [3]byte{} {
		gtpPLMN = ue.ECGIPLMN
	}
	return &gtpv2.DeleteBearerResponseMeta{
		IncludeULI:          true,
		ULIPLMN:             gtpPLMN,
		ULITAC:              ue.TAI.TAC,
		ULIECI:              ue.ECGIECI,
		IncludeULITimestamp: true,
		ULITimestamp:        uint32(time.Now().UTC().Unix()) + 2208988800,
	}
}

func (s *Server) sendCreateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer) {
	s.sendCreateBearerResponseWithMeta(peer, teid, seq, cause, bearers, nil)
}

func (s *Server) sendCreateBearerResponseWithMeta(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta) {
	responder, ok := s.s11.(S11BearerResponder)
	if !ok {
		s.log.Warn("s1ap: S11 client cannot send Create Bearer Response")
		return
	}
	if err := responder.SendCreateBearerResponse(peer, teid, seq, cause, bearers, meta); err != nil {
		s.log.Warn("s1ap: Create Bearer Response send failed", zap.String("peer", peer), zap.Uint32("seq", seq), zap.Error(err))
		return
	}
	s.log.Debug("s1ap: Create Bearer Response sent",
		zap.String("peer", peer),
		zap.Uint32("response_teid", teid),
		zap.Uint32("sequence_number", seq),
		zap.Int("bearer_count", len(bearers)),
		zap.Uint8("response_cause", cause))
}

func (s *Server) sendUpdateBearerResponseWithMeta(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.UpdateBearerBearer, meta *gtpv2.UpdateBearerResponseMeta) {
	responder, ok := s.s11.(S11BearerResponder)
	if !ok {
		s.log.Warn("s1ap: S11 client cannot send Update Bearer Response")
		return
	}
	if err := responder.SendUpdateBearerResponse(peer, teid, seq, cause, bearers, meta); err != nil {
		s.log.Warn("s1ap: Update Bearer Response send failed", zap.String("peer", peer), zap.Uint32("seq", seq), zap.Error(err))
	}
}

func (s *Server) sendDeleteBearerResponseWithMeta(peer string, teid uint32, seq uint32, cause uint8, ebis []uint8, meta *gtpv2.DeleteBearerResponseMeta) {
	s.sendDeleteBearerResponseContentWithMeta(peer, teid, seq, cause, dedicatedDeleteBearerResponseContent(ebis, cause), meta)
}

func (s *Server) sendDeleteBearerResponseContentWithMeta(peer string, teid uint32, seq uint32, cause uint8, content gtpv2.DeleteBearerResponseContent, meta *gtpv2.DeleteBearerResponseMeta) {
	responder, ok := s.s11.(S11BearerResponder)
	if !ok {
		s.log.Warn("s1ap: S11 client cannot send Delete Bearer Response")
		return
	}
	if err := responder.SendDeleteBearerResponse(peer, teid, seq, cause, content, meta); err != nil {
		s.log.Warn("s1ap: Delete Bearer Response send failed", zap.String("peer", peer), zap.Uint32("seq", seq), zap.Error(err))
	}
}

func networkBearerUpdateMeta(tx *uecontext.DedicatedBearerTransaction) *gtpv2.UpdateBearerResponseMeta {
	if tx == nil || !tx.OwnerULIPresent {
		return nil
	}
	return &gtpv2.UpdateBearerResponseMeta{
		IncludeULI: true, ULIPLMN: tx.OwnerULIPLMN, ULITAC: tx.OwnerULITAC, ULIECI: tx.OwnerULIECI,
	}
}

func networkBearerUpdateIngressMeta(ingress networkBearerSessionIngress) *gtpv2.UpdateBearerResponseMeta {
	if !ingress.ULIPresent {
		return nil
	}
	return &gtpv2.UpdateBearerResponseMeta{
		IncludeULI: true, ULIPLMN: ingress.ULIPLMN, ULITAC: ingress.ULITAC, ULIECI: ingress.ULIECI,
	}
}

func networkBearerDeleteMeta(tx *uecontext.DedicatedBearerTransaction) *gtpv2.DeleteBearerResponseMeta {
	if tx == nil || !tx.OwnerULIPresent {
		return nil
	}
	return &gtpv2.DeleteBearerResponseMeta{
		IncludeULI: true, ULIPLMN: tx.OwnerULIPLMN, ULITAC: tx.OwnerULITAC, ULIECI: tx.OwnerULIECI,
		IncludeULITimestamp: true, ULITimestamp: uint32(time.Now().UTC().Unix()) + 2208988800,
	}
}

func networkBearerDeleteIngressMeta(ingress networkBearerSessionIngress) *gtpv2.DeleteBearerResponseMeta {
	if !ingress.ULIPresent {
		return nil
	}
	return &gtpv2.DeleteBearerResponseMeta{
		IncludeULI: true, ULIPLMN: ingress.ULIPLMN, ULITAC: ingress.ULITAC, ULIECI: ingress.ULIECI,
		IncludeULITimestamp: true, ULITimestamp: uint32(time.Now().UTC().Unix()) + 2208988800,
	}
}

func cloneUpdateBearerBearers(bearers []gtpv2.UpdateBearerBearer) []gtpv2.UpdateBearerBearer {
	clone := make([]gtpv2.UpdateBearerBearer, len(bearers))
	for i := range bearers {
		clone[i] = bearers[i]
		clone[i].BearerQoS = append([]byte(nil), bearers[i].BearerQoS...)
		clone[i].TFT = append([]byte(nil), bearers[i].TFT...)
		clone[i].PCO = append([]byte(nil), bearers[i].PCO...)
		clone[i].AMBR = append([]byte(nil), bearers[i].AMBR...)
	}
	return clone
}

// publishFinalUpdateBearerResponse is called before the transaction is made
// unreachable from the UE. Publishing the immutable replay owner first closes
// the delete-to-goroutine window in which a retransmission could otherwise
// start a second NAS procedure.
func (s *Server) publishFinalUpdateBearerResponse(tx *uecontext.DedicatedBearerTransaction, cause uint8, bearers []gtpv2.UpdateBearerBearer) *cachedUpdateBearerResponse {
	if tx == nil || !tx.TryMarkResponseSent() {
		return nil
	}
	responseTEID := tx.OwnerSGWResponseTEID
	if responseTEID == 0 && tx.OwnerSessionGeneration == 0 {
		responseTEID = tx.LocalTEID
	}
	if responseTEID == 0 {
		s.log.Warn("s11: Update Bearer final response suppressed without exact SGW response TEID",
			zap.String("transaction_id", tx.ID), zap.Uint32("sequence_number", tx.SequenceNum), zap.Uint8("response_cause", cause))
		return nil
	}
	meta := networkBearerUpdateMeta(tx)
	cached := &cachedUpdateBearerResponse{
		OwnerLifetimeEpoch: tx.OwnerLifetimeEpoch, OwnerSessionGeneration: tx.OwnerSessionGeneration,
		OwnerResponseTEID: responseTEID, RequestFingerprint: tx.Fingerprint, Peer: tx.PeerAddress, TEID: responseTEID,
		Seq: tx.SequenceNum, Cause: cause, Bearers: cloneUpdateBearerBearers(bearers), Meta: cloneUpdateBearerResponseMeta(meta),
	}
	if tx.OwnerSessionGeneration != 0 {
		key := bearerTxKey(tx.OwnerSourcePeer, gtpv2.MsgUpdateBearerRequest, tx.OwnerMMES11TEID, tx.SequenceNum)
		s.completedUpdateBearerResponses.Store(key, cached)
		time.AfterFunc(networkBearerResponseCacheTTL, func() {
			s.completedUpdateBearerResponses.CompareAndDelete(key, cached)
		})
	}
	return cached
}

func (s *Server) publishFinalDeleteBearerResponse(tx *uecontext.DedicatedBearerTransaction, cause uint8, ebis []uint8) *cachedDeleteBearerResponse {
	return s.publishFinalDeleteBearerResponseContent(tx, cause, dedicatedDeleteBearerResponseContent(ebis, cause))
}

func (s *Server) publishFinalDeleteBearerResponseContent(tx *uecontext.DedicatedBearerTransaction, cause uint8, content gtpv2.DeleteBearerResponseContent) *cachedDeleteBearerResponse {
	if tx == nil || !tx.TryMarkResponseSent() {
		return nil
	}
	responseTEID := tx.OwnerSGWResponseTEID
	if responseTEID == 0 && tx.OwnerSessionGeneration == 0 {
		responseTEID = tx.LocalTEID
	}
	if responseTEID == 0 {
		s.log.Warn("s11: Delete Bearer final response suppressed without exact SGW response TEID",
			zap.String("transaction_id", tx.ID), zap.Uint32("sequence_number", tx.SequenceNum), zap.Uint8("response_cause", cause))
		return nil
	}
	meta := networkBearerDeleteMeta(tx)
	cached := &cachedDeleteBearerResponse{
		OwnerLifetimeEpoch: tx.OwnerLifetimeEpoch, OwnerSessionGeneration: tx.OwnerSessionGeneration,
		OwnerResponseTEID: responseTEID, RequestFingerprint: tx.Fingerprint, Peer: tx.PeerAddress, TEID: responseTEID,
		Seq: tx.SequenceNum, Cause: cause, Content: cloneDeleteBearerResponseContent(content), Meta: cloneDeleteBearerResponseMeta(meta),
	}
	if tx.OwnerSessionGeneration != 0 {
		key := bearerTxKey(tx.OwnerSourcePeer, gtpv2.MsgDeleteBearerRequest, tx.OwnerMMES11TEID, tx.SequenceNum)
		s.completedDeleteBearerResponses.Store(key, cached)
		time.AfterFunc(networkBearerResponseCacheTTL, func() {
			s.completedDeleteBearerResponses.CompareAndDelete(key, cached)
		})
	}
	return cached
}

func (s *Server) sendPublishedUpdateBearerResponse(cached *cachedUpdateBearerResponse) {
	if cached == nil {
		return
	}
	s.sendUpdateBearerResponseWithMeta(cached.Peer, cached.TEID, cached.Seq, cached.Cause,
		cloneUpdateBearerBearers(cached.Bearers), cloneUpdateBearerResponseMeta(cached.Meta))
}

func (s *Server) sendPublishedDeleteBearerResponse(cached *cachedDeleteBearerResponse) {
	if cached == nil {
		return
	}
	s.sendDeleteBearerResponseContentWithMeta(cached.Peer, cached.TEID, cached.Seq, cached.Cause,
		cloneDeleteBearerResponseContent(cached.Content), cloneDeleteBearerResponseMeta(cached.Meta))

}

func (s *Server) sendFinalUpdateBearerResponse(tx *uecontext.DedicatedBearerTransaction, cause uint8, bearers []gtpv2.UpdateBearerBearer) {
	s.sendPublishedUpdateBearerResponse(s.publishFinalUpdateBearerResponse(tx, cause, bearers))
}

func (s *Server) sendFinalDeleteBearerResponse(tx *uecontext.DedicatedBearerTransaction, cause uint8, ebis []uint8) {
	s.sendPublishedDeleteBearerResponse(s.publishFinalDeleteBearerResponse(tx, cause, ebis))
}

func arpPriority(raw uint8) uint8 {
	pl := (raw & 0x3c) >> 2
	if pl == 0 {
		return 8
	}
	return pl
}

func applyUpdateBearerRequestToDedicatedBearer(next *uecontext.DedicatedBearerContext, req gtpv2.UpdateBearerBearer) {
	if next == nil {
		return
	}
	if len(req.BearerQoS) > 0 {
		next.BearerQoS = append([]byte(nil), req.BearerQoS...)
	}
	if req.QCI != 0 {
		next.QCI = req.QCI
	}
	if req.ARP != 0 {
		next.ARP = req.ARP
	}
	if len(req.TFT) > 0 {
		next.TFT = append([]byte(nil), req.TFT...)
	}
	if len(req.PCO) > 0 {
		next.PCO = append([]byte(nil), req.PCO...)
	}
}

// updateBearerChangesERABConfiguration reports whether this Update Bearer
// request changes a field carried in the S1AP E-RAB configuration. TFT, PCO,
// and APN-AMBR are carried to the UE in NAS and do not by themselves require
// an E-RAB Modify procedure.
func updateBearerChangesERABConfiguration(active, next *uecontext.DedicatedBearerContext, req gtpv2.UpdateBearerBearer) bool {
	if active == nil || next == nil {
		return false
	}
	if req.QCI != 0 && next.QCI != active.QCI {
		return true
	}
	if req.ARP != 0 && next.ARP != active.ARP {
		return true
	}
	return len(req.BearerQoS) > 0 && !bytes.Equal(next.BearerQoS, active.BearerQoS)
}

func updateBearerAPNAMBRBps(req *gtpv2.UpdateBearerRequest, bearer gtpv2.UpdateBearerBearer) (uplinkBps, downlinkBps uint32) {
	ambr := bearer.AMBR
	if len(ambr) == 0 && req != nil {
		ambr = req.AMBR
	}
	if len(ambr) != 8 {
		return 0, 0
	}
	ulKbps := uint64(ambr[0])<<24 | uint64(ambr[1])<<16 | uint64(ambr[2])<<8 | uint64(ambr[3])
	dlKbps := uint64(ambr[4])<<24 | uint64(ambr[5])<<16 | uint64(ambr[6])<<8 | uint64(ambr[7])
	const maxUint32 = uint64(^uint32(0))
	if ulKbps > maxUint32/1000 || dlKbps > maxUint32/1000 {
		return 0, 0
	}
	return uint32(ulKbps * 1000), uint32(dlKbps * 1000)
}

func findPendingBearerTransactionForResponseLocked(ue *uecontext.Context, resp *esm.BearerProcedureResponse) (string, *uecontext.DedicatedBearerTransaction, bool) {
	if ue == nil || resp == nil {
		return "", nil, false
	}
	var preferredKinds []string
	switch resp.MessageType {
	case esm.MsgActivateDedicatedEPSBearerContextAccept, esm.MsgActivateDedicatedEPSBearerContextReject:
		preferredKinds = []string{bearerTxCreate}
	case esm.MsgModifyEPSBearerContextAccept, esm.MsgModifyEPSBearerContextReject:
		preferredKinds = []string{bearerTxUpdate, bearerTxLocalUpdate}
	case esm.MsgDeactivateEPSBearerContextAccept:
		preferredKinds = []string{bearerTxDelete}
	default:
		return "", nil, false
	}
	for _, kind := range preferredKinds {
		for key, tx := range ue.PendingBearerTransactions {
			if tx == nil || tx.Kind != kind {
				continue
			}
			if tx.Bearers[resp.EPSBearerID] != nil {
				return key, tx, true
			}
		}
	}
	return "", nil, false
}

func pendingBearerTransactionSummariesLocked(ue *uecontext.Context) []string {
	if ue == nil {
		return nil
	}
	out := make([]string, 0, len(ue.PendingBearerTransactions))
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil {
			continue
		}
		ebis := sortedTxBearerEBIs(tx)
		out = append(out, fmt.Sprintf("%s:%s:%v", key, tx.Kind, ebis))
	}
	sort.Strings(out)
	return out
}

// findConflictingPendingNetworkBearerLocked rejects concurrent SGW-owned
// Update/Delete Bearer procedures for the same EBI. The UE's EPS bearer
// context response uses PTI zero, so admitting a second owner would make it
// ambiguous even when either network request carries a UE-originated PTI;
// a cross-kind overlap could additionally publish an update after the bearer
// was deleted. Exact same-key retransmissions are handled before this check.
// The caller owns ue.Lock.
func findConflictingPendingNetworkBearerLocked(ue *uecontext.Context, ebis []uint8) (*uecontext.DedicatedBearerTransaction, uint8, bool) {
	if ue == nil {
		return nil, 0, false
	}
	for _, ebi := range ebis {
		for _, tx := range ue.PendingBearerTransactions {
			if tx == nil {
				continue
			}
			if tx.Kind != bearerTxUpdate && tx.Kind != bearerTxDelete {
				continue
			}
			if tx.Bearers[ebi] != nil {
				return tx, ebi, true
			}
		}
	}
	return nil, 0, false
}

func preemptionCapability(raw uint8) bool {
	return raw&0x40 == 0
}

func preemptionVulnerability(raw uint8) bool {
	return raw&0x01 == 0
}

func protectNASLocked(ue *uecontext.Context, plain []byte) ([]byte, uint32, error) {
	dlCount := uint32(ue.DLNASCount)
	protected, err := nas.EncodeIntegrityAndCiphered(plain, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
	if err != nil {
		return nil, dlCount, fmt.Errorf("protect NAS: %w", err)
	}
	return protected, dlCount, nil
}
