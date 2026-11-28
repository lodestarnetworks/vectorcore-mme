// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

const createSessionCorrelationPrefix = "s1-create-session/"

func (s *Server) beginAttachAttempt(ue *uecontext.Context) uint64 {
	if ue == nil {
		return 0
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	blocked := false
	s.pendingCreateSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingCreateSession)
		if ok && owner != nil && !owner.CleanupOnly && owner.UE == ue && owner.Applying {
			blocked = true
			return false
		}
		return true
	})
	if blocked {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return 0
	}
	ue.AttachAttemptGeneration++
	if ue.AttachAttemptGeneration == 0 {
		ue.AttachAttemptGeneration++
	}
	generation := ue.AttachAttemptGeneration
	ue.StopTimer(uecontext.TimerT3489)
	ue.InitialESMInformation = nil
	// A response from a previous attempt is no longer entitled to mutate this
	// Context. Preserve its exact S11 correlation as a detached cleanup owner so
	// a delayed accepted response cannot orphan an SGW session.
	s.pendingCreateSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingCreateSession)
		if ok && owner != nil && !owner.CleanupOnly && owner.UE == ue && owner.AttachAttemptGeneration != generation {
			s.detachPendingCreateSessionOwnerLocked(ue, owner)
		}
		return true
	})
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return generation
}

type detachedCreateSessionCleanup struct {
	Owner   *pendingDeleteSession
	Request *gtpv2.DeleteSessionRequest
}

// prepareDetachedCreateSessionCleanup publishes the exact DSR correlation for
// an accepted Create Session whose UE/S1 ownership has already been detached.
// It deliberately stores no Context or PDN pointer. The caller may finish the
// CSR operation/Manager removal before dispatching this self-contained owner.
func (s *Server) prepareDetachedCreateSessionCleanup(owner *pendingCreateSession, resp *gtpv2.CreateSessionResponse) *detachedCreateSessionCleanup {
	if owner == nil || resp == nil || !gtpv2.IsAcceptedCause(resp.Cause) || resp.SGWC_TEID == 0 ||
		owner.SGWAddress == "" || owner.MMES11TEID == 0 || owner.DefaultEBI == 0 {
		return nil
	}
	req := &gtpv2.DeleteSessionRequest{
		SGWAddress: owner.SGWAddress, SGWC_TEID: resp.SGWC_TEID,
		EBI: owner.DefaultEBI, LocalS11TEID: owner.MMES11TEID,
		LocalS11IP: net.IP(s.s11LocalIP), IncludeIndicationOI: true,
	}
	if owner.ULIPresent {
		req.IncludeULI = true
		req.ULIPLMN = owner.ULIPLMN
		req.ULITAC = owner.ULITAC
		req.ULIECI = owner.ULIECI
		req.IncludeULITimestamp = true
		req.ULITimestamp = uint32(time.Now().UTC().Unix()) + 2208988800
	}
	s.s1ReplacementMu.Lock()
	s.nextDeleteSessionID++
	if s.nextDeleteSessionID == 0 {
		s.nextDeleteSessionID++
	}
	dsrOwner := &pendingDeleteSession{
		ID: s.nextDeleteSessionID, MMEUEID: owner.MMEUEID,
		SGWAddress: req.SGWAddress, SGWCTEID: req.SGWC_TEID,
		MMES11TEID: req.LocalS11TEID, LinkedEBI: req.EBI,
		TerminalCleanup: true, Detached: true, Dispatching: true,
	}
	dsrOwner.OperationGeneration = dsrOwner.ID
	dsrOwner.CorrelationID = fmt.Sprintf("%s%d/g%d", deleteSessionCorrelationPrefix, dsrOwner.ID, dsrOwner.OperationGeneration)
	req.CorrelationID = dsrOwner.CorrelationID
	s.pendingDeleteSessions.Store(dsrOwner.CorrelationID, dsrOwner)
	s.s1ReplacementMu.Unlock()
	return &detachedCreateSessionCleanup{Owner: dsrOwner, Request: req}
}

func (s *Server) dispatchDetachedCreateSessionCleanup(cleanup *detachedCreateSessionCleanup) {
	if cleanup == nil || cleanup.Owner == nil || cleanup.Request == nil {
		return
	}
	if err := s.sendOwnedDeleteSession(cleanup.Owner, cleanup.Request); err != nil {
		s.log.Error("s1ap: late accepted Create Session cleanup DSR failed",
			zap.Uint32("mme_ue_id", cleanup.Owner.MMEUEID),
			zap.String("correlation_id", cleanup.Owner.CorrelationID),
			zap.String("peer", cleanup.Owner.SGWAddress),
			zap.Uint32("sgwc_teid", cleanup.Owner.SGWCTEID), zap.Error(err))
	}
}

// pendingCreateSession is the immutable MME-side owner of one S11 Create
// Session transaction. MME UE S1AP ID alone is not ownership: a new attach
// attempt can reuse the same Context while a delayed response from an older
// attempt is still in flight.
type pendingCreateSession struct {
	CorrelationID           string
	UE                      *uecontext.Context
	MMEUEID                 uint32
	ManagerLifetimeEpoch    uint64
	AttachAttemptGeneration uint64
	BindingGeneration       uint64
	PendingPDN              *uecontext.PDNContext
	APN                     string
	PTI                     uint8
	DefaultEBI              uint8
	SGWAddress              string
	RequestedSGWCTEID       uint32
	MMES11TEID              uint32
	Sequence                uint32
	ULIPresent              bool
	ULIPLMN                 [3]byte
	ULITAC                  uint16
	ULIECI                  uint32
	// CleanupOnly is an S11-only tombstone. Reset, terminal Manager removal,
	// or a superseding attach detaches every UE/S1 pointer while retaining the
	// exact request envelope. A late accepted response may then create only an
	// exact Delete Session owner; it can never resume NAS or mutate a Context.
	CleanupOnly bool
	// Applying keeps the exact owner visible to BBM/terminal admission for the
	// whole callback side-effect window. Lifetime integration atomically turns
	// this claim into a non-cancellable UE operation before setting the flag.
	Applying       bool
	resultLifetime *uecontext.LifetimeLease
}

func (s *Server) hasPendingCreateSessionLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingCreateSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingCreateSession)
		if ok && owner != nil && !owner.CleanupOnly && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}

// publishCreateSessionLocked installs ownership before S11 allocates a wire
// sequence. Callers hold s1ReplacementMu -> UE and perform no network I/O.
func (s *Server) publishCreateSessionLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, req *gtpv2.CreateSessionRequest) (*pendingCreateSession, error) {
	if ue == nil || req == nil {
		return nil, fmt.Errorf("nil Create Session owner")
	}
	if s.s1Replacements[ue] != nil {
		return nil, fmt.Errorf("S1 replacement owns UE")
	}
	if s.hasPendingCreateSessionLocked(ue) {
		return nil, fmt.Errorf("UE already has an owned Create Session transaction")
	}
	peer := strings.TrimSpace(req.SGWAddress)
	if peer == "" || req.LocalS11TEID == 0 || req.DefaultEBI == 0 || strings.TrimSpace(req.APN) == "" {
		return nil, fmt.Errorf("Create Session requires exact peer, local TEID, APN and default EBI")
	}
	if ue.AttachAttemptGeneration == 0 {
		// Recovered/legacy test contexts may predate the generation field. Zero
		// is absence, never a valid owner generation.
		ue.AttachAttemptGeneration = 1
	}
	if pdn == nil {
		if ue.AttachStep != uecontext.AttachStepWaitingCSRsp || ue.PendingPDN != nil ||
			ue.LocalS11TEID != req.LocalS11TEID || ue.DefaultEBI != req.DefaultEBI ||
			!strings.EqualFold(ue.APN, req.APN) {
			return nil, fmt.Errorf("initial Create Session state changed before publication")
		}
	} else if ue.PendingPDN != pdn || pdn.State != "csr-sent" ||
		pdn.LocalS11TEID != req.LocalS11TEID || pdn.DefaultEBI != req.DefaultEBI ||
		!strings.EqualFold(pdn.APN, req.APN) || pdn.SGWAddress != peer {
		return nil, fmt.Errorf("secondary-PDN Create Session state changed before publication")
	}

	s.nextCreateSessionID++
	if s.nextCreateSessionID == 0 {
		s.nextCreateSessionID++
	}
	correlationID := fmt.Sprintf("%s%d/a%d/g%d", createSessionCorrelationPrefix,
		s.nextCreateSessionID, ue.AttachAttemptGeneration, ue.S1BindingGeneration)
	owner := &pendingCreateSession{
		CorrelationID:           correlationID,
		UE:                      ue,
		MMEUEID:                 ue.MMEUES1APID,
		ManagerLifetimeEpoch:    ue.ManagerLifetimeEpoch(),
		AttachAttemptGeneration: ue.AttachAttemptGeneration,
		BindingGeneration:       ue.S1BindingGeneration,
		PendingPDN:              pdn,
		APN:                     req.APN,
		PTI: func() uint8 {
			if pdn != nil {
				return pdn.ProcedureTransactionID
			}
			return ue.PDNRequestPTI
		}(),
		DefaultEBI:        req.DefaultEBI,
		SGWAddress:        peer,
		RequestedSGWCTEID: req.SGWC_TEID,
		MMES11TEID:        req.LocalS11TEID,
	}
	if ue.TAI != nil && ue.ECGIECI != 0 {
		owner.ULIPresent = true
		owner.ULIPLMN = ue.ECGIPLMN
		if owner.ULIPLMN == ([3]byte{}) {
			owner.ULIPLMN = s.buildPLMN()
		}
		owner.ULITAC = ue.TAI.TAC
		owner.ULIECI = ue.ECGIECI
	}
	req.SGWAddress = peer
	req.CorrelationID = correlationID
	s.pendingCreateSessions.Store(correlationID, owner)
	return owner, nil
}

func (s *Server) registerCreateSessionSequence(owner *pendingCreateSession, seq uint32) error {
	if owner == nil || seq == 0 {
		return fmt.Errorf("invalid Create Session sequence")
	}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	current, ok := s.pendingCreateSessions.Load(owner.CorrelationID)
	if !ok || current != owner {
		return fmt.Errorf("Create Session owner retired before S11 publication")
	}
	if owner.CleanupOnly || owner.UE == nil {
		return fmt.Errorf("Create Session owner detached before S11 publication")
	}
	owner.UE.Lock()
	defer owner.UE.Unlock()
	if owner.Sequence != 0 || owner.UE.MMEUES1APID != owner.MMEUEID ||
		owner.UE.AttachAttemptGeneration != owner.AttachAttemptGeneration ||
		owner.UE.S1BindingGeneration != owner.BindingGeneration || s.s1Replacements[owner.UE] != nil {
		return fmt.Errorf("Create Session owner changed before S11 publication")
	}
	if owner.PendingPDN == nil {
		if owner.UE.AttachStep != uecontext.AttachStepWaitingCSRsp || owner.UE.PendingPDN != nil {
			return fmt.Errorf("initial Create Session phase changed before S11 publication")
		}
	} else if owner.UE.PendingPDN != owner.PendingPDN || owner.PendingPDN.State != "csr-sent" {
		return fmt.Errorf("secondary-PDN Create Session phase changed before S11 publication")
	}
	owner.Sequence = seq
	return nil
}

func (s *Server) forgetCreateSessionOwner(owner *pendingCreateSession) {
	if owner == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	s.pendingCreateSessions.CompareAndDelete(owner.CorrelationID, owner)
	s.s1ReplacementMu.Unlock()
}

// dispatchOwnedCreateSession guarantees owner -> wire sequence -> pending S11
// publication ordering. Runtime must provide the owned API; a client without
// it is rejected rather than silently falling back to MME-ID-only matching.
func (s *Server) dispatchOwnedCreateSession(ue *uecontext.Context, pdn *uecontext.PDNContext, req *gtpv2.CreateSessionRequest) error {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, err := s.publishCreateSessionLocked(ue, pdn, req)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		return err
	}
	client, ok := s.s11.(S11OwnedCSRClient)
	if !ok {
		s.forgetCreateSessionOwner(owner)
		return fmt.Errorf("S11 client lacks owned Create Session support")
	}
	if err := client.SendOwnedCSR(owner.MMEUEID, req, func(seq uint32) error {
		return s.registerCreateSessionSequence(owner, seq)
	}); err != nil {
		s.forgetCreateSessionOwner(owner)
		return err
	}
	return nil
}

func createSessionEnvelopeExact(owner *pendingCreateSession, resp *gtpv2.CreateSessionResponse, callbackErr error) bool {
	if owner == nil || resp == nil || owner.Sequence == 0 ||
		resp.Peer != owner.SGWAddress || resp.SeqNum != owner.Sequence ||
		resp.RequestedSGWCTEID != owner.RequestedSGWCTEID ||
		resp.ExpectedMMES11TEID != owner.MMES11TEID {
		return false
	}
	// A local timeout has no response header. Decode errors and decoded
	// responses do, and therefore must carry the exact local S11 TEID.
	if resp.ResponseHeaderTEID != 0 && resp.ResponseHeaderTEID != owner.MMES11TEID {
		return false
	}
	if callbackErr == nil && resp.ResponseHeaderTEID != owner.MMES11TEID {
		return false
	}
	return true
}

// claimCreateSessionResult consumes only an exact transaction and returns its
// immutable UE/PDN owner. Envelope mismatch preserves the owner because the
// S11 transaction monitor may still produce the exact response or timeout.
func (s *Server) claimCreateSessionResult(mmeUEID uint32, correlationID string, resp *gtpv2.CreateSessionResponse, callbackErr error) (*pendingCreateSession, bool) {
	if !strings.HasPrefix(correlationID, createSessionCorrelationPrefix) {
		return nil, false
	}
	value, ok := s.pendingCreateSessions.Load(correlationID)
	if !ok {
		// A late/duplicate once-owned callback is consumed and can never be
		// reinterpreted as the current attach or PendingPDN.
		return nil, true
	}
	owner, ok := value.(*pendingCreateSession)
	if !ok || owner == nil {
		s.pendingCreateSessions.CompareAndDelete(correlationID, value)
		return nil, true
	}
	if owner.MMEUEID != mmeUEID || !createSessionEnvelopeExact(owner, resp, callbackErr) {
		s.log.Warn("s1ap: Create Session callback owner/envelope mismatch; owner preserved",
			zap.String("correlation_id", correlationID), zap.Uint32("expected_mme_ue_id", owner.MMEUEID),
			zap.Uint32("received_mme_ue_id", mmeUEID), zap.String("expected_peer", owner.SGWAddress),
			zap.Uint32("expected_sequence", owner.Sequence), zap.Uint32("expected_mme_s11_teid", owner.MMES11TEID))
		return nil, true
	}
	// A no-S1 tombstone is deliberately claimable without a Manager lifetime.
	// It owns only the exact S11 envelope and cannot reach any UE state.
	s.s1ReplacementMu.Lock()
	current, stillOwned := s.pendingCreateSessions.Load(correlationID)
	if stillOwned && current == owner && owner.CleanupOnly {
		if owner.Applying {
			s.s1ReplacementMu.Unlock()
			return nil, true
		}
		owner.Applying = true
		s.s1ReplacementMu.Unlock()
		return owner, true
	}
	s.s1ReplacementMu.Unlock()
	ownerUE := owner.UE
	if ownerUE == nil {
		return nil, true
	}
	lifetime, lifetimeOK := s.ueManager.AcquireOperationLifetime(ownerUE)
	if !lifetimeOK {
		// Terminal Manager removal won before callback admission. Convert the
		// exact request to a detached cleanup tombstone instead of discarding an
		// accepted SGW session which may now require a Delete Session Request.
		s.s1ReplacementMu.Lock()
		current, stillOwned = s.pendingCreateSessions.Load(correlationID)
		if stillOwned && current == owner && owner.UE == ownerUE && !owner.Applying {
			ownerUE.Lock()
			s.detachPendingCreateSessionOwnerLocked(ownerUE, owner)
			owner.Applying = true
			ownerUE.Unlock()
			s.s1ReplacementMu.Unlock()
			return owner, true
		}
		s.s1ReplacementMu.Unlock()
		return nil, true
	}

	s.s1ReplacementMu.Lock()
	current, stillOwned = s.pendingCreateSessions.Load(correlationID)
	if !stillOwned || current != owner {
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return nil, true
	}
	if owner.CleanupOnly {
		if owner.Applying {
			s.s1ReplacementMu.Unlock()
			lifetime.Release()
			return nil, true
		}
		owner.Applying = true
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return owner, true
	}
	if owner.UE != ownerUE {
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return nil, true
	}
	ownerUE.Lock()
	registryOwner, registryOK := s.ueManager.GetByMMEID(owner.MMEUEID)
	exact := registryOK && registryOwner == ownerUE && lifetime.Valid() &&
		owner.ManagerLifetimeEpoch != 0 && lifetime.Epoch() == owner.ManagerLifetimeEpoch &&
		ownerUE.ManagerLifetimeEpoch() == owner.ManagerLifetimeEpoch &&
		ownerUE.MMEUES1APID == owner.MMEUEID &&
		ownerUE.AttachAttemptGeneration == owner.AttachAttemptGeneration &&
		ownerUE.S1BindingGeneration == owner.BindingGeneration && s.s1Replacements[ownerUE] == nil &&
		!ownerUE.S1ResetPending && !ownerUE.S1TerminalRemovalPending && !ownerUE.S1DisconnectPending &&
		!ownerUE.S1PathSwitchPending && ownerUE.HOState == uecontext.HOStateNone
	if owner.PendingPDN == nil {
		exact = exact && ownerUE.AttachStep == uecontext.AttachStepWaitingCSRsp && ownerUE.PendingPDN == nil &&
			ownerUE.LocalS11TEID == owner.MMES11TEID && ownerUE.DefaultEBI == owner.DefaultEBI &&
			strings.EqualFold(ownerUE.APN, owner.APN)
	} else {
		exact = exact && ownerUE.PendingPDN == owner.PendingPDN && owner.PendingPDN.State == "csr-sent" &&
			owner.PendingPDN.LocalS11TEID == owner.MMES11TEID && owner.PendingPDN.DefaultEBI == owner.DefaultEBI &&
			owner.PendingPDN.ProcedureTransactionID == owner.PTI && strings.EqualFold(owner.PendingPDN.APN, owner.APN)
	}
	if exact && owner.Applying {
		ownerUE.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return nil, true
	}
	if exact {
		ownerUE.S1AssociationOperations++
		owner.resultLifetime = lifetime
		owner.Applying = true
	} else {
		s.pendingCreateSessions.CompareAndDelete(correlationID, owner)
	}
	ownerUE.Unlock()
	s.s1ReplacementMu.Unlock()
	if !exact {
		lifetime.Release()
		return nil, true
	}
	return owner, true
}

// finishCreateSessionResult releases the persistent owner only after all
// callback mutations and follow-on protocol work finish. This is deliberately
// independent of callback outcome; a stale duplicate remains consumed by its
// correlation after the exact owner is gone.
func (s *Server) finishCreateSessionResult(owner *pendingCreateSession) {
	if owner == nil {
		return
	}
	var lifetime *uecontext.LifetimeLease
	s.s1ReplacementMu.Lock()
	if owner.CleanupOnly || owner.UE == nil {
		if current, ok := s.pendingCreateSessions.Load(owner.CorrelationID); ok && current == owner {
			s.pendingCreateSessions.CompareAndDelete(owner.CorrelationID, owner)
		}
		owner.Applying = false
		owner.resultLifetime = nil
		s.s1ReplacementMu.Unlock()
		return
	}
	ownerUE := owner.UE
	ownerUE.Lock()
	if current, ok := s.pendingCreateSessions.Load(owner.CorrelationID); ok && current == owner {
		s.pendingCreateSessions.CompareAndDelete(owner.CorrelationID, owner)
	}
	if owner.Applying {
		owner.Applying = false
		lifetime = owner.resultLifetime
		owner.resultLifetime = nil
	}
	ownerUE.Unlock()
	s.s1ReplacementMu.Unlock()
	if lifetime != nil {
		s.finishUEAssociationOperationWithLifetime(ownerUE, lifetime)
	}
}

// detachPendingCreateSessionOwnerLocked converts one not-yet-applying CSR
// request into a pure S11 cleanup tombstone. The caller owns
// s1ReplacementMu -> ue.Lock. No Context or PDN pointer is retained.
func (s *Server) detachPendingCreateSessionOwnerLocked(ue *uecontext.Context, owner *pendingCreateSession) {
	if ue == nil || owner == nil || owner.CleanupOnly || owner.Applying || owner.UE != ue {
		return
	}
	if owner.PendingPDN != nil && ue.PendingPDN == owner.PendingPDN {
		releasePendingPDNReservationLocked(ue, owner.PendingPDN)
		ue.PendingPDN = nil
	}
	owner.CleanupOnly = true
	owner.UE = nil
	owner.PendingPDN = nil
	owner.resultLifetime = nil
}

// preparePendingCreateSessionsForResetLocked atomically hands every raw CSR
// for this UE to the detached cleanup-only owner. A callback which already
// owns an admitted S1 operation makes the all-or-nothing handoff fail; Reset
// then follows its existing operation-wait/retry path.
//
// The caller owns s1ReplacementMu -> ue.Lock.
func (s *Server) preparePendingCreateSessionsForResetLocked(ue *uecontext.Context) bool {
	if ue == nil {
		return true
	}
	owners := make([]*pendingCreateSession, 0, 1)
	s.pendingCreateSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingCreateSession)
		if ok && owner != nil && !owner.CleanupOnly && owner.UE == ue {
			owners = append(owners, owner)
		}
		return true
	})
	for _, owner := range owners {
		if owner.Applying {
			return false
		}
	}
	for _, owner := range owners {
		s.detachPendingCreateSessionOwnerLocked(ue, owner)
	}
	return true
}

func (s *Server) preparePendingCreateSessionsForTerminal(ue *uecontext.Context) bool {
	if ue == nil {
		return true
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ok := s.preparePendingCreateSessionsForResetLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return ok
}

// preparePendingCreateSessionsForReset is the lock-owning form used by Reset
// paths which do not already hold replacementMu -> UE. It completes only the
// local ownership handoff; it never waits for the S11 response/timeout.
func (s *Server) preparePendingCreateSessionsForReset(ue *uecontext.Context) bool {
	if ue == nil {
		return true
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	ok := s.preparePendingCreateSessionsForResetLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return ok
}
