// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// s11SessionKey is the exact receiving tunnel visible on an inbound S11 UDP
// datagram. A local TEID is not globally unique across peers, and an endpoint
// string must be canonical before it participates in ownership.
type s11SessionKey struct {
	Peer      string
	LocalTEID uint32
}

type s11SessionMember struct {
	PDN        *uecontext.PDNContext
	DefaultEBI uint8
	Retiring   bool
}

type s11SessionGroup struct {
	Key            s11SessionKey
	UE             *uecontext.Context
	LifetimeEpoch  uint64
	Generation     uint64
	SGWControlTEID uint32
	Members        map[*uecontext.PDNContext]*s11SessionMember
	ActiveClaims   uint32
}

type s11SessionClaim struct {
	group           *s11SessionGroup
	groupGeneration uint64
	pdn             *uecontext.PDNContext
	pdnGeneration   uint64
	released        bool
}

// s11TerminalReplayTombstone is the pointer-free receiver fence retained
// after terminal UE removal. It keeps an exact cached UBR/DBR final reachable
// without retaining the removed UE or any PDN. ActiveClaims prevents the
// receiver key from being reused while a replay admitted before expiry is
// being sent.
type s11TerminalReplayTombstone struct {
	LifetimeEpoch     uint64
	SessionGeneration uint64
	SGWControlTEID    uint32
	Version           uint64
	ExpiresAt         time.Time
	ActiveClaims      uint32
}

type s11TerminalReplayClaim struct {
	key       s11SessionKey
	tombstone *s11TerminalReplayTombstone
	version   uint64
	released  bool
}

type s11SessionIngress struct {
	UE           *uecontext.Context
	PDN          *uecontext.PDNContext
	Lifetime     *uecontext.LifetimeLease
	Claim        *s11SessionClaim
	ResponseTEID uint32
	Cause        uint8
	ResetWon     bool
	// Busy is set when the exact session exists and only an unrelated S1
	// operation on the UE refused admission. It is closed when that
	// operation leaves; the caller may then retry the ingress.
	Busy chan struct{}
}

// networkBearerSessionIngress owns the bounded admission of one inbound
// Create/Update/Delete Bearer decision. ResponseTEID is the SGW receiver TEID
// pinned from the exact S11 session; LocalTEID is only the MME receiver key.
type networkBearerSessionIngress struct {
	UE                  *uecontext.Context
	PDN                 *uecontext.PDNContext
	Lifetime            *uecontext.LifetimeLease
	Claim               *s11SessionClaim
	LifetimeEpoch       uint64
	SessionGeneration   uint64
	SourcePeer          string
	LocalTEID           uint32
	ResponseTEID        uint32
	DetachedReplayTEID  uint32
	TerminalReplayClaim *s11TerminalReplayClaim
	Cause               uint8
	ULIPresent          bool
	ULIPLMN             [3]byte
	ULITAC              uint16
	ULIECI              uint32
}

// S11SessionInvariantSnapshot is an identifiers-free view of the exact S11
// receiver-owner registry. Active sessions are durable runtime state rather
// than quiescence work; ActiveClaims and RetiringMembers expose the bounded
// operation/tombstone handoff which must converge before a release gate can
// declare the subsystem quiet.
type S11SessionInvariantSnapshot struct {
	Generation               uint64
	SessionGroups            int
	SessionMembers           int
	RetiringMembers          int
	ActiveClaims             int
	DDNWakeOwners            int
	TerminalReplayTombstones int
	TerminalReplayClaims     int
}

func (s *Server) S11SessionInvariantSnapshot() S11SessionInvariantSnapshot {
	if s == nil {
		return S11SessionInvariantSnapshot{}
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	if s.s11SessionInvariantGeneration.Load() == 0 {
		s.s11SessionInvariantGeneration.Store(1)
	}
	snapshot := S11SessionInvariantSnapshot{
		Generation:               s.s11SessionInvariantGeneration.Load(),
		DDNWakeOwners:            len(s.ddnWakeS11Owners),
		TerminalReplayTombstones: len(s.s11TerminalReplayTombstones),
	}
	for _, tombstone := range s.s11TerminalReplayTombstones {
		if tombstone != nil {
			snapshot.TerminalReplayClaims += int(tombstone.ActiveClaims)
		}
	}
	for _, group := range s.s11SessionGroups {
		if group == nil {
			continue
		}
		snapshot.SessionGroups++
		snapshot.ActiveClaims += int(group.ActiveClaims)
		for _, member := range group.Members {
			if member == nil {
				continue
			}
			snapshot.SessionMembers++
			if member.Retiring {
				snapshot.RetiringMembers++
			}
		}
	}
	return snapshot
}

func canonicalS11SessionPeer(peer string) (string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(peer))
	if err != nil {
		return "", fmt.Errorf("invalid S11 peer %q: %w", peer, err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "", fmt.Errorf("S11 peer %q is not an IP literal", peer)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid S11 peer port %q", portText)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func (s *Server) bumpS11SessionGenerationLocked() uint64 {
	s.nextS11SessionGeneration++
	if s.nextS11SessionGeneration == 0 {
		s.nextS11SessionGeneration++
	}
	s.s11SessionInvariantGeneration.Add(1)
	return s.nextS11SessionGeneration
}

func (s *Server) bumpS11TerminalReplayVersionLocked() uint64 {
	s.nextS11TerminalReplayVersion++
	if s.nextS11TerminalReplayVersion == 0 {
		s.nextS11TerminalReplayVersion++
	}
	return s.nextS11TerminalReplayVersion
}

// expireS11TerminalReplayTombstone deletes only the exact version whose
// deadline has elapsed. A stale timer can therefore neither erase an extended
// tombstone nor cross a later receiver-key incarnation.
func (s *Server) expireS11TerminalReplayTombstone(key s11SessionKey, version uint64, now time.Time) {
	if s == nil || version == 0 {
		return
	}
	s.s11SessionMu.Lock()
	tombstone := s.s11TerminalReplayTombstones[key]
	if tombstone != nil && tombstone.Version == version && tombstone.ActiveClaims == 0 &&
		!now.Before(tombstone.ExpiresAt) {
		delete(s.s11TerminalReplayTombstones, key)
		s.s11SessionInvariantGeneration.Add(1)
	}
	s.s11SessionMu.Unlock()
}

func (s *Server) releaseS11TerminalReplayClaim(claim *s11TerminalReplayClaim) {
	if s == nil || claim == nil {
		return
	}
	s.s11SessionMu.Lock()
	if !claim.released {
		claim.released = true
		tombstone := claim.tombstone
		if tombstone != nil && tombstone.Version == claim.version && tombstone.ActiveClaims != 0 {
			tombstone.ActiveClaims--
			if tombstone.ActiveClaims == 0 && !time.Now().Before(tombstone.ExpiresAt) {
				if current := s.s11TerminalReplayTombstones[claim.key]; current == tombstone &&
					current.Version == claim.version {
					delete(s.s11TerminalReplayTombstones, claim.key)
					s.s11SessionInvariantGeneration.Add(1)
				}
			}
			s.s11SessionInvariantGeneration.Add(1)
		}
	}
	s.s11SessionMu.Unlock()
}

func (s *Server) s11TerminalReplayClaimCurrent(claim *s11TerminalReplayClaim) bool {
	if s == nil || claim == nil || claim.released || claim.tombstone == nil {
		return false
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	current := s.s11TerminalReplayTombstones[claim.key]
	return current == claim.tombstone && current.Version == claim.version && current.ActiveClaims != 0
}

// retainS11TerminalReplayTombstoneLocked runs at the exact transition where a
// canonical receiver group loses its final live member. Its full-cache-TTL
// deadline starts after retirement, covering both freshly settled and
// previously completed response-cache entries. The caller owns s11SessionMu.
func (s *Server) retainS11TerminalReplayTombstoneLocked(key s11SessionKey, group *s11SessionGroup, now time.Time) (uint64, time.Time, bool) {
	if s == nil || group == nil || group.LifetimeEpoch == 0 || group.Generation == 0 || group.SGWControlTEID == 0 {
		return 0, time.Time{}, false
	}
	if s.s11TerminalReplayTombstones == nil {
		s.s11TerminalReplayTombstones = make(map[s11SessionKey]*s11TerminalReplayTombstone)
	}
	expiresAt := now.Add(networkBearerResponseCacheTTL + time.Second)
	if current := s.s11TerminalReplayTombstones[key]; current != nil {
		sameOwner := current.LifetimeEpoch == group.LifetimeEpoch &&
			current.SessionGeneration == group.Generation && current.SGWControlTEID == group.SGWControlTEID
		if !sameOwner && (now.Before(current.ExpiresAt) || current.ActiveClaims != 0) {
			return 0, time.Time{}, false
		}
		if sameOwner {
			if current.ExpiresAt.Before(expiresAt) {
				current.ExpiresAt = expiresAt
			}
			s.s11SessionInvariantGeneration.Add(1)
			return current.Version, current.ExpiresAt, true
		}
	}
	version := s.bumpS11TerminalReplayVersionLocked()
	s.s11TerminalReplayTombstones[key] = &s11TerminalReplayTombstone{
		LifetimeEpoch: group.LifetimeEpoch, SessionGeneration: group.Generation,
		SGWControlTEID: group.SGWControlTEID, Version: version, ExpiresAt: expiresAt,
	}
	s.s11SessionInvariantGeneration.Add(1)
	return version, expiresAt, true
}

func (s *Server) scheduleS11TerminalReplayExpiry(key s11SessionKey, version uint64, at time.Time) {
	if s == nil || version == 0 || at.IsZero() {
		return
	}
	time.AfterFunc(time.Until(at), func() {
		s.expireS11TerminalReplayTombstone(key, version, time.Now())
	})
}

// publishS11SessionLocked is called while ue.Lock is held and before the PDN
// becomes reachable from ue.PDNs. It is the only active-session publication
// gate. A second UE/lifetime or a different SGW receiver TEID cannot inherit an
// existing local TEID; true shared-tunnel PDNs join the one session group.
func (s *Server) publishS11SessionLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) error {
	if ue == nil || pdn == nil || pdn.LocalS11TEID == 0 || pdn.SGWC_TEID == 0 || pdn.DefaultEBI == 0 {
		return fmt.Errorf("incomplete S11 session publication")
	}
	peer, err := canonicalS11SessionPeer(pdn.SGWAddress)
	if err != nil {
		return err
	}
	epoch := ue.ManagerLifetimeEpoch()
	if epoch == 0 {
		return fmt.Errorf("S11 session publication has no Manager lifetime")
	}
	key := s11SessionKey{Peer: peer, LocalTEID: pdn.LocalS11TEID}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	if s.s11SessionGroups == nil {
		s.s11SessionGroups = make(map[s11SessionKey]*s11SessionGroup)
	}
	if tombstone := s.s11TerminalReplayTombstones[key]; tombstone != nil {
		if time.Now().Before(tombstone.ExpiresAt) || tombstone.ActiveClaims != 0 {
			return fmt.Errorf("S11 session key is retained for terminal response replay")
		}
		delete(s.s11TerminalReplayTombstones, key)
		s.s11SessionInvariantGeneration.Add(1)
	}
	if pdn.NetworkBearerSessionGeneration != 0 {
		oldKey := s11SessionKey{Peer: pdn.NetworkBearerSessionPeer, LocalTEID: pdn.NetworkBearerSessionLocalTEID}
		old := s.s11SessionGroups[oldKey]
		if old == nil || old.Members[pdn] == nil || old.Generation != pdn.NetworkBearerSessionGeneration || oldKey != key {
			return fmt.Errorf("PDN already carries a different S11 session owner")
		}
		return nil
	}
	group := s.s11SessionGroups[key]
	if group == nil {
		generation := s.bumpS11SessionGenerationLocked()
		group = &s11SessionGroup{
			Key: key, UE: ue, LifetimeEpoch: epoch, Generation: generation,
			SGWControlTEID: pdn.SGWC_TEID,
			Members:        make(map[*uecontext.PDNContext]*s11SessionMember),
		}
		s.s11SessionGroups[key] = group
	} else {
		if group.UE != ue || group.LifetimeEpoch != epoch || group.SGWControlTEID != pdn.SGWC_TEID {
			return fmt.Errorf("S11 session key already owned by another session")
		}
		// An active claim may retain a generation tombstone after its last live
		// member is retired. Do not let a same-UE/same-TEID session incarnation
		// join that old generation before the exact callback settles.
		liveMember := false
		for _, member := range group.Members {
			if member != nil && !member.Retiring {
				liveMember = true
				break
			}
		}
		if !liveMember || group.ActiveClaims != 0 {
			return fmt.Errorf("S11 session key is retained by an active or retiring owner")
		}
	}
	for current, member := range group.Members {
		if current != pdn && member != nil && !member.Retiring && member.DefaultEBI == pdn.DefaultEBI {
			return fmt.Errorf("S11 session default EBI %d is already owned", pdn.DefaultEBI)
		}
	}
	group.Members[pdn] = &s11SessionMember{PDN: pdn, DefaultEBI: pdn.DefaultEBI}
	pdn.NetworkBearerSessionGeneration = group.Generation
	pdn.NetworkBearerSessionPeer = peer
	pdn.NetworkBearerSessionLocalTEID = pdn.LocalS11TEID
	s.s11SessionInvariantGeneration.Add(1)
	return nil
}

// installS11PDNLocked atomically publishes a new PDN owner before replacing
// the APN map entry. Publishing first preserves the old session if the new key
// conflicts; retiring the old member second prevents an owner-free gap.
func (s *Server) installS11PDNLocked(ue *uecontext.Context, apn string, pdn *uecontext.PDNContext) error {
	if ue == nil || pdn == nil || strings.TrimSpace(apn) == "" {
		return fmt.Errorf("invalid PDN install")
	}
	if err := s.publishS11SessionLocked(ue, pdn); err != nil {
		return err
	}
	if ue.PDNs == nil {
		ue.PDNs = make(map[string]*uecontext.PDNContext)
	}
	old := ue.PDNs[apn]
	ue.PDNs[apn] = pdn
	if old != nil && old != pdn {
		s.retireS11SessionLocked(ue, old)
	}
	return nil
}

// retireS11SessionLocked removes one PDN from future claims. An already
// admitted operation keeps the group as a generation tombstone until its last
// claim releases, preventing same-key A->B adoption in the callback window.
func (s *Server) retireS11SessionLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) {
	if ue == nil || pdn == nil || pdn.NetworkBearerSessionGeneration == 0 {
		return
	}
	key := s11SessionKey{Peer: pdn.NetworkBearerSessionPeer, LocalTEID: pdn.NetworkBearerSessionLocalTEID}
	s.s11SessionMu.Lock()
	group := s.s11SessionGroups[key]
	member := (*s11SessionMember)(nil)
	if group != nil && group.UE == ue && group.LifetimeEpoch == ue.ManagerLifetimeEpoch() &&
		group.Generation == pdn.NetworkBearerSessionGeneration {
		member = group.Members[pdn]
	}
	if member != nil {
		member.Retiring = true
		if group.ActiveClaims == 0 {
			delete(group.Members, pdn)
		}
		compactS11SessionGroupLocked(s, key, group)
		s.s11SessionInvariantGeneration.Add(1)
	}
	pdn.NetworkBearerSessionGeneration = 0
	pdn.NetworkBearerSessionPeer = ""
	pdn.NetworkBearerSessionLocalTEID = 0
	s.s11SessionMu.Unlock()
}

func compactS11SessionGroupLocked(s *Server, key s11SessionKey, group *s11SessionGroup) {
	if s == nil || group == nil || group.ActiveClaims != 0 {
		return
	}
	for pdn, member := range group.Members {
		if member == nil || member.Retiring {
			delete(group.Members, pdn)
		}
	}
	if len(group.Members) == 0 && s.s11SessionGroups[key] == group {
		// This is the sole active-group deletion gate. Publish the pointer-free
		// response replay fence first so every retirement path, including DSR,
		// ambiguous RABR cleanup, and terminal detach, preserves recent exact
		// UBR/DBR finals and blocks receiver-key ABA during replay.
		version, at, _ := s.retainS11TerminalReplayTombstoneLocked(key, group, time.Now())
		delete(s.s11SessionGroups, key)
		if version != 0 {
			s.scheduleS11TerminalReplayExpiry(key, version, at)
		}
	}
}

func releaseS11SessionClaimLocked(s *Server, claim *s11SessionClaim) bool {
	if s == nil || claim == nil || claim.released {
		return false
	}
	claim.released = true
	if claim.group == nil || claim.group.Generation != claim.groupGeneration || claim.group.ActiveClaims == 0 {
		return false
	}
	claim.group.ActiveClaims--
	compactS11SessionGroupLocked(s, claim.group.Key, claim.group)
	s.s11SessionInvariantGeneration.Add(1)
	return true
}

// retainS11SessionForDDNWakeLocked publishes a persistent exact-session child
// before the handler's ingress claim is released. The caller holds
// replacementMu -> ue.Lock; this helper adds only s11SessionMu. The retained
// claim fences receiver-key reuse for the complete accepted paging lifetime.
func (s *Server) retainS11SessionForDDNWakeLocked(tx *uecontext.DDNPagingTransaction, ingress *s11SessionClaim) bool {
	if s == nil || tx == nil || ingress == nil || ingress.released || ingress.group == nil || ingress.pdn == nil {
		return false
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	group := ingress.group
	member := group.Members[ingress.pdn]
	if s.s11SessionGroups[group.Key] != group || group.Generation != ingress.groupGeneration ||
		group.ActiveClaims == 0 || !s11SessionMemberCurrentLocked(group.UE, group, member) ||
		ingress.pdn.NetworkBearerSessionGeneration != ingress.pdnGeneration ||
		group.ActiveClaims == ^uint32(0) {
		return false
	}
	if s.ddnWakeS11Owners == nil {
		s.ddnWakeS11Owners = make(map[*uecontext.DDNPagingTransaction]*s11SessionClaim)
	}
	if s.ddnWakeS11Owners[tx] != nil {
		return false
	}
	group.ActiveClaims++
	s.ddnWakeS11Owners[tx] = &s11SessionClaim{
		group: group, groupGeneration: group.Generation,
		pdn: ingress.pdn, pdnGeneration: ingress.pdnGeneration,
	}
	s.s11SessionInvariantGeneration.Add(1)
	return true
}

// ddnWakeS11OwnerMatchesLocked prevents a later DDN from joining a paging
// owner created by an older incarnation of the same peer/TEID tuple.
func (s *Server) ddnWakeS11OwnerMatchesLocked(tx *uecontext.DDNPagingTransaction, ingress *s11SessionClaim) bool {
	if s == nil || tx == nil || ingress == nil || ingress.released || ingress.group == nil {
		return false
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	owner := s.ddnWakeS11Owners[tx]
	return owner != nil && !owner.released && owner.group == ingress.group &&
		owner.groupGeneration == ingress.groupGeneration && owner.pdnGeneration != 0 &&
		s.s11SessionGroups[owner.group.Key] == owner.group
}

// takeDDNWakeS11OwnerLocked transfers the retained session claim to an FI
// dispatcher. The caller holds replacementMu -> ue.Lock. A nil result means
// the wake has no exact live/tombstoned session owner and must not emit FI.
func (s *Server) takeDDNWakeS11OwnerLocked(tx *uecontext.DDNPagingTransaction) *s11SessionClaim {
	if s == nil || tx == nil {
		return nil
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	owner := s.ddnWakeS11Owners[tx]
	if owner == nil || owner.released || owner.group == nil || owner.group.Generation != owner.groupGeneration ||
		s.s11SessionGroups[owner.group.Key] != owner.group || owner.group.ActiveClaims == 0 {
		return nil
	}
	delete(s.ddnWakeS11Owners, tx)
	s.s11SessionInvariantGeneration.Add(1)
	return owner
}

func (s *Server) releaseDDNWakeS11OwnerLocked(tx *uecontext.DDNPagingTransaction) {
	if s == nil || tx == nil {
		return
	}
	s.s11SessionMu.Lock()
	owner := s.ddnWakeS11Owners[tx]
	if owner != nil {
		delete(s.ddnWakeS11Owners, tx)
		s.s11SessionInvariantGeneration.Add(1)
		releaseS11SessionClaimLocked(s, owner)
	}
	s.s11SessionMu.Unlock()
}

func (s *Server) releaseTransferredS11SessionClaim(claim *s11SessionClaim) {
	if s == nil || claim == nil {
		return
	}
	s.s11SessionMu.Lock()
	releaseS11SessionClaimLocked(s, claim)
	s.s11SessionMu.Unlock()
}

func (s *Server) s11SessionClaimCurrentForDispatchLocked(ue *uecontext.Context, claim *s11SessionClaim) bool {
	if s == nil || ue == nil || claim == nil || claim.released || claim.group == nil || claim.pdn == nil {
		return false
	}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	group := claim.group
	member := group.Members[claim.pdn]
	return s.s11SessionGroups[group.Key] == group && group.UE == ue &&
		group.Generation == claim.groupGeneration && group.ActiveClaims != 0 &&
		claim.pdn.NetworkBearerSessionGeneration == claim.pdnGeneration &&
		s11SessionMemberCurrentLocked(ue, group, member)
}

func (s *Server) retireAllS11SessionsLocked(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	for _, pdn := range ue.PDNs {
		s.retireS11SessionLocked(ue, pdn)
	}
	// Defensive cleanup for a member published immediately before an APN map
	// replacement failed. Never leave a hidden owner discoverable by inbound S11.
	s.s11SessionMu.Lock()
	for key, group := range s.s11SessionGroups {
		if group == nil || group.UE != ue || group.LifetimeEpoch != ue.ManagerLifetimeEpoch() {
			continue
		}
		for pdn, member := range group.Members {
			if member != nil {
				member.Retiring = true
			}
			if group.ActiveClaims == 0 {
				delete(group.Members, pdn)
			}
		}
		compactS11SessionGroupLocked(s, key, group)
		s.s11SessionInvariantGeneration.Add(1)
	}
	s.s11SessionMu.Unlock()
}

func s11SessionMemberCurrentLocked(ue *uecontext.Context, group *s11SessionGroup, member *s11SessionMember) bool {
	if ue == nil || group == nil || member == nil || member.PDN == nil || member.Retiring ||
		member.PDN.NetworkBearerSessionGeneration != group.Generation ||
		member.PDN.NetworkBearerSessionPeer != group.Key.Peer ||
		member.PDN.NetworkBearerSessionLocalTEID != group.Key.LocalTEID ||
		member.PDN.LocalS11TEID != group.Key.LocalTEID || member.PDN.SGWC_TEID != group.SGWControlTEID {
		return false
	}
	for _, current := range ue.PDNs {
		if current == member.PDN {
			return true
		}
	}
	return false
}

func selectS11SessionPDNLocked(ue *uecontext.Context, group *s11SessionGroup, requestedEBIs []uint8) (*uecontext.PDNContext, bool) {
	if ue == nil || group == nil {
		return nil, false
	}
	live := make([]*s11SessionMember, 0, len(group.Members))
	for _, member := range group.Members {
		if s11SessionMemberCurrentLocked(ue, group, member) {
			live = append(live, member)
		}
	}
	if len(live) == 0 {
		return nil, false
	}
	sort.Slice(live, func(i, j int) bool { return live[i].DefaultEBI < live[j].DefaultEBI })
	if len(requestedEBIs) == 0 {
		return nil, false
	}
	var first *uecontext.PDNContext
	for _, ebi := range requestedEBIs {
		linkedEBI := ebi
		if bearer := ue.DedicatedBearers[ebi]; bearer != nil {
			linkedEBI = bearer.LinkedEBI
		}
		var selected *uecontext.PDNContext
		for _, member := range live {
			if member.DefaultEBI != linkedEBI {
				continue
			}
			if selected != nil && selected != member.PDN {
				return nil, false
			}
			selected = member.PDN
		}
		if selected == nil {
			return nil, false
		}
		if first == nil {
			first = selected
		}
	}
	return first, first != nil
}

func networkBearerEBIsOwnedLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, requestedEBIs []uint8) bool {
	if ue == nil || pdn == nil || len(requestedEBIs) == 0 {
		return false
	}
	for _, ebi := range requestedEBIs {
		if ebi == 0 {
			return false
		}
		if bearer := ue.DedicatedBearers[ebi]; bearer != nil {
			// A zero linked EBI exists only in old direct unit fixtures. The
			// canonical production registry path above resolves an exact member
			// and never relies on this generation-zero compatibility seam.
			if pdn.DefaultEBI != 0 && bearer.LinkedEBI != 0 && bearer.LinkedEBI != pdn.DefaultEBI {
				return false
			}
			continue
		}
		if ebi != pdn.DefaultEBI {
			return false
		}
	}
	return true
}

// beginNetworkBearerSessionIngress resolves the exact canonical S11 owner,
// then publishes one ordinary S1 association operation before returning the
// UE to the bearer handler. Reset/removal therefore cannot cross request
// validation and transaction publication. The registry claim is short-lived;
// the transaction keeps the immutable lifetime/session/TEID snapshot for its
// later response and retransmission cache.
func (s *Server) beginNetworkBearerSessionIngress(peer string, localTEID uint32, requestedEBIs []uint8) networkBearerSessionIngress {
	canonicalPeer, err := canonicalS11SessionPeer(peer)
	if err != nil || localTEID == 0 {
		return networkBearerSessionIngress{Cause: gtpv2.CauseContextNotFound}
	}
	key := s11SessionKey{Peer: canonicalPeer, LocalTEID: localTEID}
	s.s11SessionMu.Lock()
	group := s.s11SessionGroups[key]
	var candidate *uecontext.Context
	if group != nil {
		candidate = group.UE
	}
	if group == nil {
		tombstone := s.s11TerminalReplayTombstones[key]
		now := time.Now()
		if tombstone != nil && now.Before(tombstone.ExpiresAt) && tombstone.ActiveClaims != ^uint32(0) {
			tombstone.ActiveClaims++
			s.s11SessionInvariantGeneration.Add(1)
			ingress := networkBearerSessionIngress{
				SourcePeer: canonicalPeer, LocalTEID: localTEID, Cause: gtpv2.CauseContextNotFound,
				LifetimeEpoch: tombstone.LifetimeEpoch, SessionGeneration: tombstone.SessionGeneration,
				DetachedReplayTEID:  tombstone.SGWControlTEID,
				TerminalReplayClaim: &s11TerminalReplayClaim{key: key, tombstone: tombstone, version: tombstone.Version},
			}
			s.s11SessionMu.Unlock()
			return ingress
		}
		if tombstone != nil && tombstone.ActiveClaims == 0 && !now.Before(tombstone.ExpiresAt) {
			delete(s.s11TerminalReplayTombstones, key)
			s.s11SessionInvariantGeneration.Add(1)
		}
	}
	allowLegacy := group == nil && s.nextS11SessionGeneration == 0
	s.s11SessionMu.Unlock()

	// Generation-zero is an explicit compatibility seam for deterministic
	// fixtures predating the canonical receiver registry. Production-restored
	// sessions are always published with a non-zero generation.
	var legacyPDN *uecontext.PDNContext
	if candidate == nil && allowLegacy {
		candidate, legacyPDN = s.findUEByLocalS11TEID(localTEID, 0)
	}
	if candidate == nil {
		return networkBearerSessionIngress{SourcePeer: canonicalPeer, LocalTEID: localTEID, Cause: gtpv2.CauseContextNotFound}
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(candidate)
	if !ok {
		return networkBearerSessionIngress{SourcePeer: canonicalPeer, LocalTEID: localTEID, Cause: gtpv2.CauseContextNotFound}
	}

	ingress := networkBearerSessionIngress{SourcePeer: canonicalPeer, LocalTEID: localTEID, Cause: gtpv2.CauseContextNotFound}
	s.s1ReplacementMu.Lock()
	candidate.Lock()
	s.s11SessionMu.Lock()
	current := s.s11SessionGroups[key]
	owner, ownerOK := s.ueManager.GetByMMEID(candidate.MMEUES1APID)
	validManager := ownerOK && owner == candidate && lifetime.Valid() && lifetime.Epoch() != 0 &&
		lifetime.Epoch() == candidate.ManagerLifetimeEpoch()
	var pdn *uecontext.PDNContext
	var claim *s11SessionClaim
	admitted := false
	requestOwned := false
	_, _, accessBarrier := s.s1AccessBarrierBindingLocked(candidate)
	admissionBarrier := candidate.S1TerminalRemovalPending || candidate.S1ResetPending ||
		candidate.S1InitialUEOwnerPending || candidate.S1DisconnectPending || candidate.S1PathSwitchPending ||
		candidate.HOState != uecontext.HOStateNone || accessBarrier ||
		(candidate.ECMState == emm.ECMConnected &&
			s.associationUnavailable(candidate.ENBGlobalID, candidate.S1AssociationEpoch))
	if current != nil && current == group && current.UE == candidate && validManager &&
		current.LifetimeEpoch == lifetime.Epoch() && current.Generation != 0 && current.SGWControlTEID != 0 {
		pdn, ok = selectS11SessionPDNLocked(candidate, current, requestedEBIs)
		requestOwned = ok
		ingress.ResponseTEID = current.SGWControlTEID
		ingress.LifetimeEpoch = current.LifetimeEpoch
		ingress.SessionGeneration = current.Generation
		if ok && !admissionBarrier &&
			candidate.S1AssociationOperations != ^uint32(0) && current.ActiveClaims != ^uint32(0) {
			current.ActiveClaims++
			s.s11SessionInvariantGeneration.Add(1)
			candidate.S1AssociationOperations++
			claim = &s11SessionClaim{group: current, groupGeneration: current.Generation, pdn: pdn}
			if pdn != nil {
				claim.pdnGeneration = pdn.NetworkBearerSessionGeneration
			}
			admitted = true
		}
	} else if group == nil && legacyPDN != nil && validManager &&
		legacyPDN.LocalS11TEID == localTEID && networkBearerEBIsOwnedLocked(candidate, legacyPDN, requestedEBIs) &&
		!admissionBarrier && candidate.S1AssociationOperations != ^uint32(0) {
		configuredPeer := canonicalPeer
		if legacyPDN.SGWAddress != "" {
			configuredPeer, err = canonicalS11SessionPeer(legacyPDN.SGWAddress)
		}
		if err == nil && configuredPeer == canonicalPeer {
			pdn = legacyPDN
			ingress.LifetimeEpoch = lifetime.Epoch()
			ingress.ResponseTEID = legacyPDN.SGWC_TEID
			if ingress.ResponseTEID == 0 {
				// Explicit generation-zero fixture compatibility only. A
				// production session is published above with a non-zero SGW
				// receiver TEID and never echoes the MME receiver TEID.
				ingress.ResponseTEID = localTEID
			}
			candidate.S1AssociationOperations++
			admitted = true
		}
	}
	// ULI belongs to the exact UE/session, not to one requested EBI. Preserve
	// it for known-tunnel errors as well as admitted transaction finals.
	if ingress.ResponseTEID != 0 && validManager && candidate.TAI != nil && candidate.ECGIECI != 0 {
		ingress.ULIPresent = true
		ingress.ULIPLMN = candidate.ECGIPLMN
		if ingress.ULIPLMN == ([3]byte{}) {
			ingress.ULIPLMN = s.buildPLMN()
		}
		ingress.ULITAC = candidate.TAI.TAC
		ingress.ULIECI = candidate.ECGIECI
	}
	s.s11SessionMu.Unlock()
	candidate.Unlock()
	s.s1ReplacementMu.Unlock()
	if !admitted {
		lifetime.Release()
		if validManager && requestOwned && admissionBarrier && ingress.ResponseTEID != 0 {
			ingress.Cause = gtpv2.CauseSystemFailure
		}
		return ingress
	}
	ingress.UE, ingress.PDN, ingress.Lifetime, ingress.Claim = candidate, pdn, lifetime, claim
	ingress.Cause = gtpv2.CauseRequestAccepted
	return ingress
}

func (s *Server) finishNetworkBearerSessionIngress(ingress networkBearerSessionIngress) {
	if ingress.TerminalReplayClaim != nil {
		s.releaseS11TerminalReplayClaim(ingress.TerminalReplayClaim)
	}
	if ingress.UE == nil || ingress.Lifetime == nil {
		if ingress.Lifetime != nil {
			ingress.Lifetime.Release()
		}
		return
	}
	ue := ingress.UE
	s.s1ReplacementMu.Lock()
	ue.Lock()
	s.s11SessionMu.Lock()
	if ingress.Claim != nil {
		releaseS11SessionClaimLocked(s, ingress.Claim)
	}
	if ue.S1AssociationOperations > 0 {
		ue.S1AssociationOperations--
	}
	s.s11SessionMu.Unlock()
	signalTerminalQuiesceLocked(ue)
	remove, networkDetach, reset := s.claimPostS1OperationLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.completePostS1Operation(ue, ingress.Lifetime, remove, networkDetach, reset)
}

// beginS1DDNSessionIngress performs a read-only exact-key lookup, admits the
// Manager operation with no registry/S1/UE lock held, then revalidates and
// publishes both registry and S1 claims atomically under
// replacementMu -> UE -> s11SessionMu.
func (s *Server) beginS1DDNSessionIngress(peer string, localTEID uint32, requestedEBIs []uint8, requestCause uint8) s11SessionIngress {
	rejectCause := requestCause
	if rejectCause == gtpv2.CauseRequestAccepted {
		rejectCause = gtpv2.CauseContextNotFound
	}
	canonicalPeer, err := canonicalS11SessionPeer(peer)
	if err != nil || localTEID == 0 {
		return s11SessionIngress{Cause: rejectCause}
	}
	key := s11SessionKey{Peer: canonicalPeer, LocalTEID: localTEID}
	s.s11SessionMu.Lock()
	group := s.s11SessionGroups[key]
	var candidate *uecontext.Context
	if group != nil {
		candidate = group.UE
	}
	s.s11SessionMu.Unlock()
	if s.afterS11SessionCandidateLookup != nil {
		s.afterS11SessionCandidateLookup()
	}
	if candidate == nil {
		return s11SessionIngress{Cause: rejectCause}
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(candidate)
	if !ok {
		return s11SessionIngress{Cause: rejectCause}
	}
	s.s1ReplacementMu.Lock()
	candidate.Lock()
	s.s11SessionMu.Lock()
	current := s.s11SessionGroups[key]
	var pdn *uecontext.PDNContext
	groupExact := false
	if current != nil {
		for _, member := range current.Members {
			if s11SessionMemberCurrentLocked(candidate, current, member) {
				groupExact = true
				break
			}
		}
	}
	requestExact := requestCause == gtpv2.CauseRequestAccepted
	if requestExact {
		pdn, requestExact = selectS11SessionPDNLocked(candidate, current, requestedEBIs)
	}
	owner, ownerOK := s.ueManager.GetByMMEID(candidate.MMEUES1APID)
	resetWon := candidate.S1ResetPending
	terminalWon := candidate.S1TerminalRemovalPending
	_, _, accessBarrier := s.s1AccessBarrierBindingLocked(candidate)
	ddnCountsCoherent := candidate.S1AssociationOperations >= candidate.S1DDNDispatchOperations
	noUnrelatedOperation := ddnCountsCoherent &&
		(candidate.S1AssociationOperations == candidate.S1DDNDispatchOperations || accessBarrier)
	sessionExact := current != nil && current == group && current.UE == candidate && groupExact &&
		current.LifetimeEpoch == candidate.ManagerLifetimeEpoch() && lifetime.Epoch() == current.LifetimeEpoch &&
		ownerOK && owner == candidate && lifetime.Valid()
	valid := sessionExact && !resetWon && !terminalWon && !candidate.S1InitialUEOwnerPending &&
		!candidate.S1PathSwitchPending && candidate.HOState == uecontext.HOStateNone &&
		candidate.S1DDNDispatchOperations != ^uint32(0) && candidate.S1AssociationOperations != ^uint32(0) &&
		noUnrelatedOperation &&
		(accessBarrier || candidate.ECMState != emm.ECMConnected ||
			!s.associationUnavailable(candidate.ENBGlobalID, candidate.S1AssociationEpoch))
	// An exact, otherwise admissible DDN that is refused only because another
	// S1 operation on this UE is in flight is busy, not a lookup miss. Hand
	// the caller a signal closed when that operation leaves, so it can retry.
	busy := !valid && sessionExact && requestExact && !resetWon && !terminalWon &&
		!candidate.S1InitialUEOwnerPending && !candidate.S1PathSwitchPending &&
		candidate.HOState == uecontext.HOStateNone &&
		candidate.S1DDNDispatchOperations != ^uint32(0) && candidate.S1AssociationOperations != ^uint32(0) &&
		ddnCountsCoherent && !noUnrelatedOperation &&
		(candidate.ECMState != emm.ECMConnected ||
			!s.associationUnavailable(candidate.ENBGlobalID, candidate.S1AssociationEpoch))
	var drained chan struct{}
	if busy {
		if candidate.S1OperationsDrained == nil {
			candidate.S1OperationsDrained = make(chan struct{})
		}
		drained = candidate.S1OperationsDrained
	}
	var claim *s11SessionClaim
	responseTEID := uint32(0)
	if sessionExact {
		// Even when an exact known session cannot admit a DDN operation, its
		// triggered response is addressed to the SGW receiver TEID. Snapshot it
		// while the immutable group generation and Manager lifetime are proved.
		responseTEID = current.SGWControlTEID
	}
	if valid && current.ActiveClaims != ^uint32(0) {
		current.ActiveClaims++
		s.s11SessionInvariantGeneration.Add(1)
		candidate.S1DDNDispatchOperations++
		candidate.S1AssociationOperations++
		claim = &s11SessionClaim{group: current, groupGeneration: current.Generation, pdn: pdn}
		if pdn != nil {
			claim.pdnGeneration = pdn.NetworkBearerSessionGeneration
		}
	} else {
		valid = false
	}
	s.s11SessionMu.Unlock()
	candidate.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		lifetime.Release()
		if sessionExact && requestExact && terminalWon && !resetWon {
			// The exact EPS/S11 context exists, but terminal cleanup already owns
			// it and no paging/delivery promise can be created. This is an MME
			// abnormal condition, not a context lookup miss.
			rejectCause = gtpv2.CauseSystemFailure
		}
		if busy {
			// The same reasoning applies if the caller gives up waiting.
			rejectCause = gtpv2.CauseSystemFailure
		}
		return s11SessionIngress{ResponseTEID: responseTEID, Cause: rejectCause, ResetWon: resetWon, Busy: drained}
	}
	cause := requestCause
	if cause == gtpv2.CauseRequestAccepted && !requestExact {
		cause = gtpv2.CauseContextNotFound
	}
	return s11SessionIngress{
		UE: candidate, PDN: pdn, Lifetime: lifetime, Claim: claim,
		ResponseTEID: responseTEID, Cause: cause,
	}
}

func (s *Server) finishS1DDNSessionIngress(ue *uecontext.Context, lifetime *uecontext.LifetimeLease, claim *s11SessionClaim) {
	if ue == nil {
		if lifetime != nil {
			lifetime.Release()
		}
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	s.s11SessionMu.Lock()
	if claim == nil || claim.released {
		s.s11SessionMu.Unlock()
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return
	}
	releaseS11SessionClaimLocked(s, claim)
	if ue.S1DDNDispatchOperations > 0 {
		ue.S1DDNDispatchOperations--
	}
	if ue.S1AssociationOperations > 0 {
		ue.S1AssociationOperations--
	}
	s.s11SessionMu.Unlock()
	signalTerminalQuiesceLocked(ue)
	remove, networkDetach, reset := s.claimPostS1OperationLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.completePostS1Operation(ue, lifetime, remove, networkDetach, reset)
}
