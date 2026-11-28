// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// A replacement normally completes in one S1 round trip.  The timeout is a
// containment bound, never permission to reuse the old MME UE S1AP ID.
const (
	s1ReplacementOldTerminalTimeout = 8 * time.Second
	s1ReplacementSCTPWriteTimeout   = 2 * time.Second
)

// Unit-test clients which do not publish a runtime S11 envelope still get a
// bounded owner. Runtime uses the exact configured retry envelope plus grace.
const s1ReplacementFallbackS11OwnerTimeout = 15 * time.Second

const s1ReplacementCorrelationPrefix = "s1-replacement/"

func (s *Server) scheduleS1ReplacementTimeout(delay time.Duration, callback func()) *time.Timer {
	if s.s1ReplacementAfterFunc != nil {
		return s.s1ReplacementAfterFunc(delay, callback)
	}
	return time.AfterFunc(delay, callback)
}

// sendS1ReplacementDownlinkNAS sends only to the immutable incoming tuple.
// The temporary Context is removed when the authenticated replacement owner
// is published, so a numeric-ID lookup here would permit same-ID ABA.
func (s *Server) sendS1ReplacementDownlinkNAS(tuple s1AccessTuple, nasPDU []byte) error {
	if tuple.Remote == "" || !tuple.HasMMEID || !tuple.HasENBID {
		return errors.New("incomplete incoming S1 tuple")
	}
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(tuple.MMEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(tuple.ENBID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, ieList)
	return s.sendToAssociationConfirmed(tuple.Remote, tuple.AssociationEpoch, msg, s1ReplacementSCTPWriteTimeout)
}

// Every tx.Timer arm has a distinct immutable generation. time.Timer.Stop does
// not join a callback which is already runnable, so phase checks alone are not
// sufficient: the same replacement can legitimately revisit RABR and S1
// terminal phases during recovery. All callers hold s1ReplacementMu.
func (s *Server) invalidateS1ReplacementTimerLocked(tx *s1ReplacementTransaction) {
	if tx == nil {
		return
	}
	if tx.Timer != nil {
		tx.Timer.Stop()
		tx.Timer = nil
	}
	tx.TimerGeneration++
	if tx.TimerGeneration == 0 {
		tx.TimerGeneration++
	}
}

func (s *Server) armS1ReplacementTimerLocked(tx *s1ReplacementTransaction, delay time.Duration, callback func(uint64)) {
	if tx == nil {
		return
	}
	s.invalidateS1ReplacementTimerLocked(tx)
	generation := tx.TimerGeneration
	tx.Timer = s.scheduleS1ReplacementTimeout(delay, func() {
		callback(generation)
	})
}

func (s *Server) claimS1ReplacementTimerLocked(tx *s1ReplacementTransaction, generation uint64) bool {
	if tx == nil || generation == 0 || tx.TimerGeneration != generation {
		return false
	}
	s.invalidateS1ReplacementTimerLocked(tx)
	return true
}

func (s *Server) s1ReplacementS11OwnerTimeout() time.Duration {
	envelope := time.Duration(0)
	if provider, ok := s.s11.(S11TransactionEnvelopeProvider); ok {
		envelope = provider.TransactionEnvelope()
	}
	if envelope <= 0 {
		return s1ReplacementFallbackS11OwnerTimeout
	}
	grace := envelope / 4
	if grace < time.Second {
		grace = time.Second
	}
	const maxDuration = time.Duration(1<<63 - 1)
	if envelope > maxDuration-grace {
		return envelope
	}
	return envelope + grace
}

type s1ReplacementProcedure uint8

const (
	s1ReplacementServiceRequest s1ReplacementProcedure = iota + 1
	s1ReplacementTAU
)

func (p s1ReplacementProcedure) String() string {
	switch p {
	case s1ReplacementServiceRequest:
		return "service-request"
	case s1ReplacementTAU:
		return "tracking-area-update"
	default:
		return fmt.Sprintf("procedure-%d", p)
	}
}

type s1ReplacementPhase uint8

const (
	s1ReplacementWaitingRABR s1ReplacementPhase = iota + 1
	s1ReplacementWaitingOldTerminal
	s1ReplacementOldTerminalDeferred
	s1ReplacementAbandoningOldTerminal
	s1ReplacementCommitting
	s1ReplacementTerminalTeardown
)

const (
	s1ReplacementOldReleaseDispatchIdle uint32 = iota
	s1ReplacementOldReleaseDispatchClaimed
	s1ReplacementOldReleaseDispatchSending
	s1ReplacementOldReleaseDispatchDone
	s1ReplacementOldReleaseDispatchCancelled
)

type s1ReplacementS11Result uint8

const (
	s1ReplacementS11Pending s1ReplacementS11Result = iota
	s1ReplacementS11Accepted
	s1ReplacementS11Failed
	s1ReplacementS11TimedOut
)

func replacementRABRMetricStage(tx *s1ReplacementTransaction) string {
	return "rabr_initial"
}

type s1ReplacementRABRSession struct {
	Key                        string
	APN                        string
	DefaultEBI                 uint8
	APNs                       []string
	DefaultEBIs                []uint8
	MMES11TEID                 uint32
	SGWS11TEID                 uint32
	SGWS11Addr                 string
	SessionState               string
	LastSuccessfulS11Procedure string
	Sequence                   uint32
	Sent                       bool
	Result                     s1ReplacementS11Result
	Cause                      uint8
	Failure                    string
}

type s1AccessTuple struct {
	Remote           string
	AssociationEpoch uint64
	MMEID            uint32
	ENBID            uint32
	HasMMEID         bool
	HasENBID         bool
	Generation       uint64
}

func (a s1AccessTuple) exact(b s1AccessTuple) bool {
	return a.Remote == b.Remote &&
		a.AssociationEpoch == b.AssociationEpoch &&
		a.HasMMEID == b.HasMMEID && (!a.HasMMEID || a.MMEID == b.MMEID) &&
		a.HasENBID == b.HasENBID && (!a.HasENBID || a.ENBID == b.ENBID)
}

func s1AccessTupleKey(tuple s1AccessTuple) string {
	return fmt.Sprintf("%s|epoch:%d|mme:%t:%d|enb:%t:%d", tuple.Remote,
		tuple.AssociationEpoch, tuple.HasMMEID, tuple.MMEID, tuple.HasENBID, tuple.ENBID)
}

type s1ReplacementTransaction struct {
	ID        uint64
	Procedure s1ReplacementProcedure
	Phase     s1ReplacementPhase
	UE        *uecontext.Context
	Old       s1AccessTuple
	// InitialIncoming is the immutable temporary MME/eNB pair owned by the
	// authenticated InitialUE. Incoming records the retained MME ID and next
	// idle generation. A held inactive TAU reuses normal idle admission only
	// after old retirement; other procedures still require a fresh request.
	// Keeping the temporary pair separate prevents a pre-terminal release
	// from addressing the old live MME ID, including a valid zero eNB ID.
	InitialIncoming s1AccessTuple
	// Preserve authenticated inactive TAU while old access retires. No NAS
	// COUNT is consumed until the ordinary idle handler accepts this request.
	PendingInactiveTAU    *uecontext.Context
	PendingInactiveTAUNAS []byte
	Incoming              s1AccessTuple
	Fingerprint           [sha256.Size]byte
	StartedAt             time.Time
	Timer                 *time.Timer
	TimerGeneration       uint64
	// Lifetime pins the retained Manager owner from reservation until the BBM
	// transaction either converges idle or enters terminal teardown. Callback
	// ownership is promoted through the exact transaction before mutation.
	Lifetime *uecontext.LifetimeLease
	// Abandon records that the incoming logical connection was rejected,
	// reset, or timed out. OldTerminalObserved is kept separately so Reset
	// Acknowledge can retain precedence before local terminal cleanup.
	Abandon                  bool
	OldTerminalObserved      bool
	OldTerminalSource        string
	IncomingTerminalObserved bool
	IncomingTerminalSource   string
	OldReleaseRequested      bool
	OldReleaseCauseGroup     ies.CauseGroup
	OldReleaseCauseValue     uint8
	// OldReleaseDispatch is an atomic submission claim. A terminal event can
	// cancel state=claimed before network I/O. OldReleaseDispatchMu spans the
	// actual bounded submission: whichever side acquires it first establishes
	// wire-before-terminal or terminal-before-wire ordering without holding the
	// global replacement mutex across SCTP queue I/O.
	OldReleaseDispatchMu sync.Mutex
	OldReleaseDispatch   atomic.Uint32
	ResetAckPending      bool
	ResetAckFailed       bool
	// ResetPreAckReleased records that an exact partial-Reset reservation has
	// already retired the old S1 resources and identifiers. The replacement
	// owner and Manager lifetime deliberately remain published until the Reset
	// Acknowledge outcome selects retained-idle commit or terminal cleanup.
	ResetPreAckReleased bool
	// ResetFailClosed distinguishes an exact old-tuple Reset from an ambiguous
	// item/association failure. Both defer transaction settlement through the
	// Acknowledge barrier, but only the exact successful case may retain the EPS
	// context as pageable idle.
	ResetFailClosed bool

	// S11 access ownership spans the whole replacement. RABR must settle for
	// every retained S11 session before the old S1 pair is released. `.21`
	// deliberately has no collision-path MBR or access-setup transition.
	RABRTransactionID string
	RABRSessions      map[string]*s1ReplacementRABRSession
	RABRDispatching   bool
	RABRAnySent       bool

	// Procedure-owned state is immutable after reservation.  A Service
	// Request reserves its reconstructed UL COUNT and exact bearer selection;
	// active TAU reserves the verified COUNT and decoded request.
	HasULCount bool
	ULCount    uint32
	// VerifiedBaseULCount is the stored COUNT used to authenticate the
	// colliding InitialUE message. It is revalidated under replacementMu -> UE
	// when the BBM owner is published.
	VerifiedBaseULCount   uint32
	OldULCount            uint32
	OldEMM                emm.EMMState
	OldStep               uint8
	TAI                   *ies.TAI
	Bearers               []BearerInfo
	TAURequest            *emm.TAURequest
	TAURequestHash        [sha256.Size]byte
	HasTAURequestHash     bool
	TAURetransmitPending  bool
	TAUCompleteGeneration uint64
}

// resetRequiresTerminalTeardownLocked is a monotonic safety latch. Once a
// partial Reset Acknowledge has failed, or Reset processing has failed closed,
// no later Release Complete, association-disconnect notification, or RABR
// callback may convert the transaction back into a retained-idle success.
// Callers hold s1ReplacementMu.
func resetRequiresTerminalTeardownLocked(tx *s1ReplacementTransaction) bool {
	return tx != nil && (tx.ResetAckFailed || tx.ResetFailClosed)
}

type s1ReplacementReservation struct {
	Procedure           s1ReplacementProcedure
	UE                  *uecontext.Context
	TempUE              *uecontext.Context
	TAI                 *ies.TAI
	NASPDU              []byte
	HasULCount          bool
	ULCount             uint32
	VerifiedBaseULCount uint32
	Authentication      s1ReplacementAuthenticationSnapshot
	Bearers             []BearerInfo
	TAURequest          *emm.TAURequest
	TAURequestHash      [sha256.Size]byte
	HasTAURequestHash   bool
}

// s1ReplacementAuthenticationSnapshot binds the authenticated NAS message to
// the exact retained S1/security owner. A concurrently refreshed security
// context cannot be committed by an older collision.
type s1ReplacementAuthenticationSnapshot struct {
	Old     s1AccessTuple
	NASKSI  uint8
	IntAlg  uint8
	EncAlg  uint8
	KNASint []byte
	KNASenc []byte
}

func (a s1ReplacementAuthenticationSnapshot) matchesLocked(ue *uecontext.Context, old s1AccessTuple) bool {
	return a.Old.exact(old) && a.Old.Generation == old.Generation &&
		ue.NASKSI == a.NASKSI && ue.IntAlg == a.IntAlg && ue.EncAlg == a.EncAlg &&
		bytes.Equal(ue.KNASint, a.KNASint) && bytes.Equal(ue.KNASenc, a.KNASenc)
}

func (tx *s1ReplacementTransaction) precommitIncomingTuple() s1AccessTuple {
	if tx != nil && tx.InitialIncoming.HasMMEID && tx.InitialIncoming.HasENBID {
		return tx.InitialIncoming
	}
	if tx == nil {
		return s1AccessTuple{}
	}
	return tx.Incoming
}

func cloneS1TAI(in *ies.TAI) *ies.TAI {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func buildS1ReplacementRABRSessionsLocked(ue *uecontext.Context, reserved []BearerInfo) (map[string]*s1ReplacementRABRSession, error) {
	sessions := make(map[string]*s1ReplacementRABRSession, len(ue.PDNs)+1)
	pdnSessionByEBI := make(map[uint8]string, len(ue.PDNs)+1)
	for apn, pdn := range ue.PDNs {
		if pdn == nil {
			return sessions, fmt.Errorf("retained PDN inventory contains nil context for APN %q", apn)
		}
	}
	add := func(apn string, defaultEBI uint8, mmeTEID, sgwTEID uint32, peer, state, lastProcedure string) error {
		apn = strings.TrimSpace(apn)
		peer = strings.TrimSpace(peer)
		if defaultEBI == 0 || apn == "" || peer == "" || mmeTEID == 0 || sgwTEID == 0 {
			return fmt.Errorf("incomplete retained S11 session apn=%q ebi=%d mme_teid=%08x sgw_teid=%08x peer=%q", apn, defaultEBI, mmeTEID, sgwTEID, peer)
		}
		key := rabrSessionKey(peer, sgwTEID)
		if prior, exists := pdnSessionByEBI[defaultEBI]; exists {
			return fmt.Errorf("default EBI %d maps to multiple retained S11 sessions (%s, %s)", defaultEBI, prior, key)
		}
		if existing := sessions[key]; existing != nil {
			if existing.MMES11TEID != mmeTEID {
				return fmt.Errorf("conflicting retained S11 tunnel %s has MME TEIDs %08x and %08x", key, existing.MMES11TEID, mmeTEID)
			}
			existing.APNs = append(existing.APNs, apn)
			existing.DefaultEBIs = append(existing.DefaultEBIs, defaultEBI)
			pdnSessionByEBI[defaultEBI] = key
			return nil
		}
		sessions[key] = &s1ReplacementRABRSession{
			Key: key, APN: apn, DefaultEBI: defaultEBI,
			APNs: []string{apn}, DefaultEBIs: []uint8{defaultEBI},
			MMES11TEID: mmeTEID, SGWS11TEID: sgwTEID, SGWS11Addr: peer,
			SessionState: state, LastSuccessfulS11Procedure: lastProcedure,
			Result: s1ReplacementS11Pending,
		}
		pdnSessionByEBI[defaultEBI] = key
		return nil
	}
	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil {
			continue
		}
		mmeTEID := pdn.LocalS11TEID
		if mmeTEID == 0 {
			mmeTEID = ue.LocalS11TEID
		}
		if err := add(pdn.APN, pdn.DefaultEBI, mmeTEID, pdn.SGWC_TEID, pdn.SGWAddress, pdn.State, pdn.LastSuccessfulS11Procedure); err != nil {
			return sessions, err
		}
	}
	if ue.DefaultEBI != 0 {
		if _, represented := pdnSessionByEBI[ue.DefaultEBI]; !represented {
			if err := add(ue.APN, ue.DefaultEBI, ue.LocalS11TEID, ue.SGWC_TEID, ue.SGWAddress, "legacy", ""); err != nil {
				return sessions, err
			}
		}
	} else if len(sessions) == 0 && (strings.TrimSpace(ue.APN) != "" || strings.TrimSpace(ue.SGWAddress) != "" ||
		ue.LocalS11TEID != 0 || ue.SGWC_TEID != 0 || ue.SGWU_TEID != 0 || len(ue.SGWU_IP) != 0) {
		return sessions, fmt.Errorf("legacy S11 inventory has tunnel evidence without a default EBI")
	}
	for _, bearer := range reserved {
		if _, ok := pdnSessionByEBI[bearer.EBI]; ok {
			continue
		}
		dedicated := ue.DedicatedBearers[bearer.EBI]
		if dedicated == nil || dedicated.LinkedEBI == 0 {
			return sessions, fmt.Errorf("reserved EBI %d has no unique retained PDN session", bearer.EBI)
		}
		if _, ok := pdnSessionByEBI[dedicated.LinkedEBI]; !ok {
			return sessions, fmt.Errorf("reserved dedicated EBI %d linked EBI %d has no retained S11 session", bearer.EBI, dedicated.LinkedEBI)
		}
	}
	if len(reserved) != 0 && len(sessions) == 0 {
		return sessions, errors.New("reserved access bearers have no retained S11 sessions")
	}
	for _, session := range sessions {
		sort.Strings(session.APNs)
		sort.Slice(session.DefaultEBIs, func(i, j int) bool { return session.DefaultEBIs[i] < session.DefaultEBIs[j] })
	}
	return sessions, nil
}

// reserveS1Replacement leaves the retained binding and EPS bearer state
// untouched. It installs an immutable transaction and first drops every
// retained S11 access path. Only an all-accepted RABR set may release the old
// logical S1 connection.
func (s *Server) reserveS1Replacement(in s1ReplacementReservation, log *zap.Logger) (reserved bool, duplicate bool, err error) {
	if in.UE == nil || in.TempUE == nil {
		return false, false, errors.New("nil replacement UE")
	}
	in.TempUE.Lock()
	tempMMEID := in.TempUE.MMEUES1APID
	tempENBID := in.TempUE.ENBS1APID
	tempRemote := in.TempUE.ENBGlobalID
	tempEpoch := in.TempUE.S1AssociationEpoch
	in.TempUE.Unlock()
	fingerprint := sha256.Sum256(in.NASPDU)
	lifetime, lifetimeOK := s.ueManager.AcquireLifetime(in.UE)
	if !lifetimeOK {
		return false, false, errors.New("retained UE lifetime is ending")
	}
	// Serialize replacement publication with paging dispatch and Reset. The
	// retained lifetime remains cancellable until an exact callback claims it.
	in.UE.S1ProcedureDispatchMu.Lock()
	dispatchLocked := true
	defer func() {
		if dispatchLocked {
			in.UE.S1ProcedureDispatchMu.Unlock()
		}
	}()

	s.s1ReplacementMu.Lock()
	if s.s1Replacements == nil {
		s.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
	}
	if current := s.s1Replacements[in.UE]; current != nil {
		sameInitialUE := current.Procedure == in.Procedure &&
			current.InitialIncoming.Remote == tempRemote && current.InitialIncoming.AssociationEpoch == tempEpoch &&
			current.InitialIncoming.ENBID == tempENBID &&
			bytes.Equal(current.Fingerprint[:], fingerprint[:])
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		if sameInitialUE && current.PendingInactiveTAU != nil {
			// A duplicate allocation names the same live eNB tuple. Releasing
			// it would destroy the request already waiting on old retirement.
			if in.TempUE != current.PendingInactiveTAU {
				s.removeUEContext(in.TempUE)
			}
			return false, true, nil
		}
		if sameInitialUE {
			if releaseErr := s.releaseTemporaryS1Context(in.TempUE); releaseErr != nil {
				return false, false, fmt.Errorf("duplicate temporary S1 release: %w", releaseErr)
			}
			log.Info("s1ap: duplicate InitialUE contained by S1 replacement transaction",
				zap.Uint64("replacement_transaction_id", current.ID),
				zap.String("replacement_procedure", current.Procedure.String()),
				zap.Uint32("incoming_enb_ue_id", tempENBID))
			return false, true, nil
		}
		return false, false, fmt.Errorf("S1 replacement transaction %d already owns UE", current.ID)
	}

	in.UE.Lock()
	old := s1AccessTuple{
		Remote: in.UE.ENBGlobalID, MMEID: in.UE.MMEUES1APID,
		AssociationEpoch: in.UE.S1AssociationEpoch,
		ENBID:            in.UE.ENBS1APID, HasMMEID: true,
		HasENBID: in.UE.ENBGlobalID != "", Generation: in.UE.S1BindingGeneration,
	}
	oldULCount := uint32(in.UE.ULNASCount)
	oldEMM := in.UE.EMMState
	oldStep := in.UE.AttachStep
	retransmitPending := in.Procedure == s1ReplacementTAU && in.HasTAURequestHash &&
		in.UE.TAUCompletePending && in.UE.PendingTAURequestSet &&
		in.TAURequestHash == in.UE.PendingTAURequestHash &&
		oldEMM == emm.StateTrackingAreaUpdating && oldStep == uecontext.AttachStepWaitingTAUComplete
	stableProcedureState := oldEMM == emm.StateRegistered && oldStep == uecontext.AttachStepNone
	accessStable, accessBlocker := s.s1ReplacementAccessStableLocked(in.UE)
	valid := in.UE.ECMState == emm.ECMConnected && old.Remote != "" &&
		old.Remote == tempRemote && old.AssociationEpoch == tempEpoch &&
		in.Authentication.matchesLocked(in.UE, old) &&
		in.UE.S1BindingState == uecontext.S1BindingActive &&
		(stableProcedureState || retransmitPending) &&
		in.UE.HOState == uecontext.HOStateNone && !in.UE.S1PathSwitchPending &&
		!in.UE.S1ResetPending && !in.UE.S1TerminalRemovalPending &&
		in.UE.S1DDNDispatchOperations == 0 && in.UE.S1AssociationOperations == 0 &&
		len(in.UE.PendingBearerTransactions) == 0 && len(in.UE.PendingERABProcedures) == 0 &&
		accessStable && lifetime.Valid() && (!in.HasULCount || oldULCount == in.VerifiedBaseULCount)
	if !valid || old.Generation == ^uint64(0) {
		in.UE.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		if !accessStable {
			return false, false, fmt.Errorf("retained S1 access mutation pending: %s", accessBlocker)
		}
		return false, false, errors.New("retained S1 binding changed before replacement reservation")
	}

	rabrSessions, rabrErr := buildS1ReplacementRABRSessionsLocked(in.UE, in.Bearers)
	if rabrErr != nil {
		in.UE.Unlock()
		s.s1ReplacementMu.Unlock()
		lifetime.Release()
		return false, false, fmt.Errorf("replacement RABR ownership: %w", rabrErr)
	}
	if len(rabrSessions) != 0 {
		if _, ok := s.s11.(S11OwnedRABClient); !ok {
			in.UE.Unlock()
			s.s1ReplacementMu.Unlock()
			lifetime.Release()
			return false, false, errors.New("S11 client cannot own replacement Release Access Bearers")
		}
	}

	s.nextS1ReplacementID++
	tx := &s1ReplacementTransaction{
		ID: s.nextS1ReplacementID, Procedure: in.Procedure,
		Phase: s1ReplacementWaitingRABR, UE: in.UE, Old: old, Lifetime: lifetime,
		// The temporary allocation is only an InitialUE routing carrier and is
		// removed at reservation. The incoming logical S1 binding reuses the
		// authoritative retained MME UE ID, which is also the ID encoded in ICS.
		InitialIncoming: s1AccessTuple{Remote: tempRemote, AssociationEpoch: tempEpoch, MMEID: tempMMEID, ENBID: tempENBID, HasMMEID: true, HasENBID: true, Generation: old.Generation + 1},
		Incoming:        s1AccessTuple{Remote: tempRemote, AssociationEpoch: tempEpoch, MMEID: old.MMEID, ENBID: tempENBID, HasMMEID: true, HasENBID: true, Generation: old.Generation + 1},
		Fingerprint:     fingerprint, StartedAt: time.Now(), HasULCount: in.HasULCount,
		ULCount: in.ULCount, VerifiedBaseULCount: in.VerifiedBaseULCount,
		OldULCount: oldULCount, OldEMM: oldEMM, OldStep: oldStep,
		TAI:     cloneS1TAI(in.TAI),
		Bearers: append([]BearerInfo(nil), in.Bearers...), TAURequest: in.TAURequest,
		TAURequestHash: in.TAURequestHash, HasTAURequestHash: in.HasTAURequestHash,
		TAURetransmitPending: retransmitPending, TAUCompleteGeneration: in.UE.TAUCompleteGeneration,
		RABRSessions: rabrSessions, RABRDispatching: true, Abandon: true,
	}
	tx.RABRTransactionID = fmt.Sprintf("%srabr/%d/g%d", s1ReplacementCorrelationPrefix, tx.ID, tx.Old.Generation)
	if in.Procedure == s1ReplacementTAU && in.TAURequest != nil &&
		!in.TAURequest.ActiveFlag && in.HasULCount && !retransmitPending && tempENBID != old.ENBID {
		tx.PendingInactiveTAU = in.TempUE
		tx.PendingInactiveTAUNAS = append([]byte(nil), in.NASPDU...)
		tx.Abandon = false
	}
	s.s1Replacements[in.UE] = tx
	// A mobile-terminated transaction normally causes DDN/paging before the
	// colliding Service Request arrives. Adopt that already-live wake into the
	// replacement barrier: timer callbacks are serialized by
	// s1ReplacementMu, while Stop prevents callbacks which have not started.
	// The exact wake is restarted only after RABR plus old-S1 terminal prove a
	// truthful ECM-IDLE state.
	if wake := in.UE.DDNPaging; wake != nil && !ddnPagingTerminal(wake.Status) {
		wake.WakeDeferred = true
		wake.Status = uecontext.DDNPagingPending
		wake.BindingGeneration = tx.Incoming.Generation
		stopDDNPagingTimersLocked(in.UE, wake)
	}
	in.UE.S1ReleasePending = true
	in.UE.S1ReleaseENBID = old.ENBID
	in.UE.S1ReleaseENBAddr = old.Remote
	in.UE.S1ReleaseAssociationEpoch = old.AssociationEpoch
	in.UE.S1ReleaseGeneration = old.Generation
	in.UE.S1ReleaseCauseGroup = uint8(ies.CauseGroupNAS)
	in.UE.S1ReleaseCauseValue = ies.CauseNASNormalRelease
	in.UE.S1BindingState = uecontext.S1BindingReleasePending
	in.UE.Unlock()
	s.s1ReplacementMu.Unlock()
	go func() {
		<-lifetime.Done()
		s.abortS1ReplacementForLifetimeEnd(tx, "ue-manager-lifetime-ended")
	}()

	// The inactive TAU keeps its incoming carrier until exact old retirement.
	// Other procedures retain their existing release/retry policy.
	if tx.PendingInactiveTAU == nil {
		if releaseErr := s.releaseS1ReplacementIncoming(tx); releaseErr != nil {
			// The temporary context is still registered in the Manager. Never reopen
			// the old access path around an unconfirmed temporary release: atomically
			// terminalise the retained owner and tear down every exact S11 session.
			// Association-lifetime integration can later remove the inert temporary
			// owner only on exact SCTP terminal proof.
			s.s1ReplacementMu.Lock()
			phase, generation := tx.Phase, tx.TimerGeneration
			s.s1ReplacementMu.Unlock()
			s.beginS1ReplacementTerminalTeardownOwned(tx, phase, generation,
				"temporary-s1-release-enqueue-failed", true)
			log.Warn("s1ap: temporary collision release failed; retained owner forced to clean-attach teardown",
				zap.Error(releaseErr), zap.Uint64("replacement_transaction_id", tx.ID))
			return true, false, nil
		}
		// Remove the temporary allocation only after its exact lower-layer release
		// was accepted for transmission. On send failure it remains a tracked
		// Manager owner and the caller may retry containment without an unowned eNB
		// context.
		s.ueManager.Remove(in.TempUE)
	}
	// The published replacement now fences new operations. Callbacks may
	// synchronously settle old retirement and re-enter normal TAU dispatch.
	in.UE.S1ProcedureDispatchMu.Unlock()
	dispatchLocked = false
	s.startS1ReplacementRABR(tx)
	log.Info("s1ap: authenticated collision entered break-before-make S11 retirement",
		zap.Uint64("replacement_transaction_id", tx.ID),
		zap.String("replacement_procedure", tx.Procedure.String()),
		zap.String("request_fingerprint", hex.EncodeToString(tx.Fingerprint[:8])),
		zap.Uint32("old_mme_ue_id", old.MMEID), zap.Uint32("old_enb_ue_id", old.ENBID),
		zap.Uint32("new_enb_ue_id", tx.Incoming.ENBID), zap.String("remote", old.Remote),
		zap.Int("rabr_session_count", len(rabrSessions)),
		zap.Uint64("old_binding_generation", old.Generation),
		zap.Uint64("new_binding_generation", tx.Incoming.Generation))
	return true, false, nil
}

func sortedS1ReplacementRABRSessions(tx *s1ReplacementTransaction) []*s1ReplacementRABRSession {
	keys := make([]string, 0, len(tx.RABRSessions))
	for key := range tx.RABRSessions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]*s1ReplacementRABRSession, 0, len(keys))
	for _, key := range keys {
		out = append(out, tx.RABRSessions[key])
	}
	return out
}

func (s *Server) startS1ReplacementRABR(tx *s1ReplacementTransaction) {
	if tx == nil {
		return
	}
	rabr, _ := s.s11.(S11OwnedRABClient)
	for _, session := range sortedS1ReplacementRABRSessions(tx) {
		if session == nil {
			continue
		}
		req := &gtpv2.ReleaseAccessBearersRequest{
			SGWAddress: session.SGWS11Addr, SGWC_TEID: session.SGWS11TEID,
			OriginatingNode: gtpv2.NodeTypeMME, MMES11TEID: session.MMES11TEID,
			APN: session.APN, DefaultEBI: session.DefaultEBI,
			SessionState: session.SessionState, LastS11Procedure: session.LastSuccessfulS11Procedure,
			TransactionID: tx.RABRTransactionID,
		}
		err := rabr.SendOwnedRABR(tx.Old.MMEID, req, func(seq uint32) error {
			s.s1ReplacementMu.Lock()
			defer s.s1ReplacementMu.Unlock()
			if s.s1Replacements[tx.UE] != tx || tx.Phase != s1ReplacementWaitingRABR {
				return errors.New("replacement RABR owner changed before sequence registration")
			}
			tracked := tx.RABRSessions[session.Key]
			if tracked == nil || tracked.Result != s1ReplacementS11Pending || tracked.Sequence != 0 || tracked.Sent {
				return errors.New("replacement RABR session is not registrable")
			}
			if seq == 0 {
				return errors.New("replacement RABR sequence zero is invalid")
			}
			tracked.Sequence = seq
			// Published means the callback may now arrive. Send failure below
			// changes this back to false before resolution.
			tracked.Sent = true
			return nil
		})
		s.s1ReplacementMu.Lock()
		if s.s1Replacements[tx.UE] == tx && tx.Phase == s1ReplacementWaitingRABR {
			tracked := tx.RABRSessions[session.Key]
			if tracked != nil {
				if err != nil {
					tracked.Sent = false
					if tracked.Result == s1ReplacementS11Pending {
						tracked.Result = s1ReplacementS11Failed
						tracked.Failure = "local-send: " + err.Error()
						metrics.S1ReplacementOutcomesTotal.WithLabelValues(replacementRABRMetricStage(tx), "local_send_failed").Inc()
					}
				} else {
					tx.RABRAnySent = true
				}
			}
		}
		s.s1ReplacementMu.Unlock()
	}

	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] == tx && tx.Phase == s1ReplacementWaitingRABR {
		tx.RABRDispatching = false
		// Arm the aggregate owner only after every SendOwnedRABR call has
		// returned. This prevents an outer timeout from tearing down ownership
		// between sequence registration and pending publication/wire send.
		s.armS1ReplacementTimerLocked(tx, s.s1ReplacementS11OwnerTimeout(), func(generation uint64) {
			s.timeoutS1ReplacementRABR(tx, generation)
		})
	}
	s.s1ReplacementMu.Unlock()
	s.resolveS1ReplacementRABR(tx, "dispatch-complete")
}

// handleS1ReplacementRABRResult consumes only callbacks carrying the private
// replacement transaction namespace. The S11 client has already matched the
// wire sequence and source peer; this layer additionally matches transaction,
// retained S11 TEIDs, APN/default EBI and (once published) the sequence.
func (s *Server) handleS1ReplacementRABRResult(mmeUEID uint32, result *gtpv2.ReleaseAccessBearersResult, callbackErr error) bool {
	if result == nil || !strings.HasPrefix(result.TransactionID, s1ReplacementCorrelationPrefix) ||
		!strings.Contains(result.TransactionID, "rabr/") {
		return false
	}
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return true
	}

	s.s1ReplacementMu.Lock()
	tx := s.s1Replacements[ue]
	if tx == nil || tx.Phase != s1ReplacementWaitingRABR ||
		tx.RABRTransactionID != result.TransactionID {
		s.s1ReplacementMu.Unlock()
		return true
	}
	var session *s1ReplacementRABRSession
	for _, candidate := range tx.RABRSessions {
		if candidate != nil && candidate.SGWS11Addr == result.Peer &&
			candidate.SGWS11TEID == result.RequestedSGWCTEID &&
			candidate.MMES11TEID == result.RequestedMMES11TEID &&
			candidate.APN == result.APN && candidate.DefaultEBI == result.DefaultEBI {
			session = candidate
			break
		}
	}
	if session == nil || session.Result != s1ReplacementS11Pending || !session.Sent ||
		session.Sequence == 0 || session.Sequence != result.SeqNum {
		s.s1ReplacementMu.Unlock()
		return true
	}
	session.Cause = result.Cause
	accepted := callbackErr == nil && result.Cause == gtpv2.CauseRequestAccepted &&
		result.ResponseHeaderTEID == session.MMES11TEID
	if accepted {
		session.Result = s1ReplacementS11Accepted
		metrics.S1ReplacementOutcomesTotal.WithLabelValues(replacementRABRMetricStage(tx), "accepted").Inc()
	} else {
		session.Result = s1ReplacementS11Failed
		metrics.S1ReplacementOutcomesTotal.WithLabelValues(replacementRABRMetricStage(tx), "failed").Inc()
		if callbackErr != nil {
			session.Failure = callbackErr.Error()
		} else if result.ResponseHeaderTEID != session.MMES11TEID {
			session.Failure = fmt.Sprintf("response MME S11 TEID %08x, want %08x", result.ResponseHeaderTEID, session.MMES11TEID)
		} else {
			session.Failure = fmt.Sprintf("cause=%d", result.Cause)
		}
	}
	s.s1ReplacementMu.Unlock()
	s.resolveS1ReplacementRABR(tx, "s11-result")
	return true
}

func (s *Server) timeoutS1ReplacementRABR(tx *s1ReplacementTransaction, timerGeneration uint64) {
	if tx == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx || tx.Phase != s1ReplacementWaitingRABR ||
		!s.claimS1ReplacementTimerLocked(tx, timerGeneration) {
		s.s1ReplacementMu.Unlock()
		return
	}
	for _, session := range tx.RABRSessions {
		if session != nil && session.Result == s1ReplacementS11Pending {
			session.Result = s1ReplacementS11TimedOut
			session.Failure = "replacement RABR outer timeout"
			metrics.S1ReplacementOutcomesTotal.WithLabelValues(replacementRABRMetricStage(tx), "owner_timeout").Inc()
		}
	}
	tx.RABRDispatching = false
	s.s1ReplacementMu.Unlock()
	s.resolveS1ReplacementRABR(tx, "outer-timeout")
}

func (s *Server) resolveS1ReplacementRABR(tx *s1ReplacementTransaction, source string) {
	if tx == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx || tx.Phase != s1ReplacementWaitingRABR || tx.RABRDispatching {
		s.s1ReplacementMu.Unlock()
		return
	}
	allAccepted := true
	for _, session := range tx.RABRSessions {
		if session == nil {
			continue
		}
		if session.Result == s1ReplacementS11Pending {
			s.s1ReplacementMu.Unlock()
			return
		}
		if session.Result != s1ReplacementS11Accepted {
			allAccepted = false
		}
	}
	s.invalidateS1ReplacementTimerLocked(tx)
	teardownPhase := tx.Phase
	teardownGeneration := tx.TimerGeneration
	if tx.ResetAckPending {
		// Reset procedure precedence: even an already-settled RABR owner may not
		// advance or tear down until the matching Reset Ack submission succeeds
		// (or its failure path explicitly takes ownership).
		s.s1ReplacementMu.Unlock()
		return
	}
	if !allAccepted {
		s.s1ReplacementMu.Unlock()
		s.beginS1ReplacementTerminalTeardownOwned(tx, teardownPhase, teardownGeneration,
			"replacement-rabr-failed-or-indeterminate", true)
		return
	}
	if tx.OldTerminalObserved {
		if resetRequiresTerminalTeardownLocked(tx) {
			teardownPhase, teardownGeneration := tx.Phase, tx.TimerGeneration
			s.s1ReplacementMu.Unlock()
			s.beginS1ReplacementTerminalTeardownOwned(tx, teardownPhase, teardownGeneration,
				"old-terminal-reset-ack-failed", false)
			return
		}
		tx.Phase = s1ReplacementCommitting
		terminalSource := tx.OldTerminalSource
		s.s1ReplacementMu.Unlock()
		if terminalSource == "" {
			terminalSource = source + "-old-terminal"
		}
		s.completeS1ReplacementBreakBeforeMake(tx, terminalSource)
		return
	}
	tx.Phase = s1ReplacementWaitingOldTerminal
	s.armS1ReplacementTimerLocked(tx, s1ReplacementOldTerminalTimeout, func(generation uint64) {
		s.timeoutS1Replacement(tx, s1ReplacementWaitingOldTerminal, generation)
	})
	terminalGeneration := tx.TimerGeneration
	s.s1ReplacementMu.Unlock()
	sent, err := s.dispatchS1ReplacementOldReleaseCommand(tx)
	if err != nil {
		s.beginS1ReplacementTerminalTeardownOwned(tx, s1ReplacementWaitingOldTerminal, terminalGeneration,
			"old-release-enqueue-failed-after-rabr", true)
		return
	}
	if !sent {
		// Exact terminal/reset/association ownership advanced while the dispatch
		// was only claimed. It cancelled the stale command before S1 I/O.
		return
	}
	s.log.Info("s1ap: replacement RABR set accepted; waiting for exact old S1 terminal",
		zap.Uint64("replacement_transaction_id", tx.ID),
		zap.Int("rabr_session_count", len(tx.RABRSessions)),
		zap.Uint32("old_mme_ue_id", tx.Old.MMEID),
		zap.Uint32("old_enb_ue_id", tx.Old.ENBID))
}

func (s *Server) replacementForUE(ue *uecontext.Context) *s1ReplacementTransaction {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	return s.s1Replacements[ue]
}

func (s *Server) hasS1Replacement(ue *uecontext.Context) bool {
	return s.replacementForUE(ue) != nil
}

func (s *Server) findS1ReplacementOld(tuple s1AccessTuple) *s1ReplacementTransaction {
	for _, tx := range s.s1Replacements {
		if tx == nil {
			continue
		}
		if (tx.Phase == s1ReplacementWaitingRABR ||
			tx.Phase == s1ReplacementWaitingOldTerminal ||
			tx.Phase == s1ReplacementOldTerminalDeferred ||
			tx.Phase == s1ReplacementAbandoningOldTerminal ||
			tx.Phase == s1ReplacementCommitting) && tx.Old.exact(tuple) {
			return tx
		}
	}
	return nil
}

// joinS1ReplacementOldReleaseRequest records an eNB-initiated request without
// allowing it to overtake pre-release RABR. Once all old access paths are
// proven non-forwarding, the normal resolver sends the exact Release Command.
func (s *Server) joinS1ReplacementOldReleaseRequest(tuple s1AccessTuple, group ies.CauseGroup, cause uint8) bool {
	s.s1ReplacementMu.Lock()
	tx := s.findS1ReplacementOld(tuple)
	if tx == nil {
		s.s1ReplacementMu.Unlock()
		return false
	}
	tx.OldReleaseRequested = true
	tx.OldReleaseCauseGroup = group
	tx.OldReleaseCauseValue = cause
	barrierOpen := tx.Phase == s1ReplacementWaitingOldTerminal || tx.Phase == s1ReplacementAbandoningOldTerminal
	phase := tx.Phase
	generation := tx.TimerGeneration
	s.s1ReplacementMu.Unlock()
	if barrierOpen {
		// RABR already proved every old path non-forwarding, so answer the eNB's
		// exact request now. During WaitingRABR the resolver will do this later.
		if _, err := s.dispatchS1ReplacementOldReleaseCommand(tx); err != nil {
			s.beginS1ReplacementTerminalTeardownOwned(tx, phase, generation,
				"joined-old-release-enqueue-failed", true)
		}
	}
	return true
}

func cancelClaimedS1ReplacementOldRelease(tx *s1ReplacementTransaction) {
	if tx != nil {
		tx.OldReleaseDispatch.CompareAndSwap(s1ReplacementOldReleaseDispatchClaimed, s1ReplacementOldReleaseDispatchCancelled)
	}
}

// dispatchS1ReplacementOldReleaseCommand owns exactly one old Release Command
// submission. The atomic claimed->sending transition is its linearization
// point: an exact terminal which wins first changes claimed->cancelled and no
// S1 packet is emitted; a terminal which observes sending necessarily follows
// the submission owner and may safely converge the transaction.
func (s *Server) dispatchS1ReplacementOldReleaseCommand(tx *s1ReplacementTransaction) (bool, error) {
	if tx == nil {
		return false, errors.New("nil S1 replacement")
	}
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx ||
		(tx.Phase != s1ReplacementWaitingOldTerminal && tx.Phase != s1ReplacementAbandoningOldTerminal) ||
		tx.OldTerminalObserved || tx.ResetAckPending {
		s.s1ReplacementMu.Unlock()
		return false, nil
	}
	if !tx.OldReleaseDispatch.CompareAndSwap(s1ReplacementOldReleaseDispatchIdle, s1ReplacementOldReleaseDispatchClaimed) {
		s.s1ReplacementMu.Unlock()
		return false, nil
	}
	requested := tx.OldReleaseRequested
	group := tx.OldReleaseCauseGroup
	cause := tx.OldReleaseCauseValue
	tuple := tx.Old
	s.s1ReplacementMu.Unlock()
	if hook := s.s1ReplacementBeforeOldReleaseDispatch; hook != nil {
		hook(tx)
	}
	// Serialise the validation and actual queue submission with exact-terminal
	// handling. We deliberately acquire this per-transaction mutex without the
	// global replacement mutex held, then revalidate under the global mutex.
	tx.OldReleaseDispatchMu.Lock()
	defer tx.OldReleaseDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx ||
		(tx.Phase != s1ReplacementWaitingOldTerminal && tx.Phase != s1ReplacementAbandoningOldTerminal) ||
		tx.OldTerminalObserved || tx.ResetAckPending {
		tx.OldReleaseDispatch.CompareAndSwap(s1ReplacementOldReleaseDispatchClaimed, s1ReplacementOldReleaseDispatchCancelled)
		s.s1ReplacementMu.Unlock()
		return false, nil
	}
	if !tx.OldReleaseDispatch.CompareAndSwap(s1ReplacementOldReleaseDispatchClaimed, s1ReplacementOldReleaseDispatchSending) {
		s.s1ReplacementMu.Unlock()
		return false, nil
	}
	s.s1ReplacementMu.Unlock()
	if hook := s.s1ReplacementOldReleaseSending; hook != nil {
		hook(tx)
	}
	var err error
	if requested {
		err = s.sendUEContextReleaseCommandCauseOnAssociation(tuple.Remote, tuple.AssociationEpoch,
			tuple.MMEID, tuple.ENBID, group, cause)
	} else {
		err = s.sendUEContextReleaseCommandConfirmed(tuple.Remote, tuple.AssociationEpoch,
			tuple.MMEID, tuple.ENBID, s1ReplacementSCTPWriteTimeout)
	}
	tx.OldReleaseDispatch.CompareAndSwap(s1ReplacementOldReleaseDispatchSending, s1ReplacementOldReleaseDispatchDone)
	return true, err
}

func (s *Server) beginServiceRequestS1Replacement(ue, tempUE *uecontext.Context, tai *ies.TAI, nasPDU []byte, verifiedBaseCount, reconstructedCount uint32, authentication s1ReplacementAuthenticationSnapshot, log *zap.Logger) bool {
	ue.Lock()
	bearers, bearerErr := s.serviceRequestResumeBearersLocked(ue)
	ue.Unlock()
	if bearerErr != nil || len(bearers) == 0 {
		if releaseErr := s.releaseTemporaryS1Context(tempUE); releaseErr != nil {
			log.Warn("s1ap: colliding Service Request temporary release failed; context retained", zap.Error(releaseErr))
		}
		log.Warn("s1ap: colliding Service Request released before replacement reservation", zap.Error(bearerErr))
		return true
	}
	reserved, duplicate, err := s.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: tempUE,
		TAI: tai, NASPDU: nasPDU, HasULCount: true, ULCount: reconstructedCount,
		VerifiedBaseULCount: verifiedBaseCount, Authentication: authentication, Bearers: bearers,
	}, log)
	if reserved || duplicate {
		return true
	}
	if err != nil {
		if releaseErr := s.releaseTemporaryS1Context(tempUE); releaseErr != nil {
			log.Warn("s1ap: competing Service Request temporary release failed; context retained", zap.Error(releaseErr))
		}
		log.Warn("s1ap: competing Service Request released during S1 replacement", zap.Error(err))
		return true
	}
	return false
}

func (s *Server) beginTAUS1Replacement(ue, tempUE *uecontext.Context, tai *ies.TAI, nasPDU, tauRequestBody []byte, tauReq *emm.TAURequest, hasULCount bool, verifiedBaseCount, ulCount uint32, authentication s1ReplacementAuthenticationSnapshot, log *zap.Logger) bool {
	var bearers []BearerInfo
	var bearerErr error
	if tauReq != nil && tauReq.ActiveFlag {
		ue.Lock()
		bearers, bearerErr = tauResumeBearersLocked(ue, tauReq.EPSBearerStatus)
		ue.Unlock()
		if bearerErr != nil {
			if releaseErr := s.releaseTemporaryS1Context(tempUE); releaseErr != nil {
				log.Warn("s1ap: colliding active TAU temporary release failed; context retained", zap.Error(releaseErr))
			}
			log.Warn("s1ap: colliding active TAU released before replacement reservation", zap.Error(bearerErr))
			return true
		}
	}
	requestHash := sha256.Sum256(tauRequestBody)
	reserved, duplicate, err := s.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementTAU, UE: ue, TempUE: tempUE,
		TAI: tai, NASPDU: nasPDU, HasULCount: hasULCount, ULCount: ulCount,
		VerifiedBaseULCount: verifiedBaseCount, Authentication: authentication,
		TAURequest: tauReq, TAURequestHash: requestHash,
		HasTAURequestHash: len(tauRequestBody) != 0, Bearers: bearers,
	}, log)
	if reserved || duplicate {
		return true
	}
	if err != nil {
		if releaseErr := s.releaseTemporaryS1Context(tempUE); releaseErr != nil {
			log.Warn("s1ap: competing active TAU temporary release failed; context retained", zap.Error(releaseErr))
		}
		log.Warn("s1ap: competing active TAU released during S1 replacement", zap.Error(err))
		return true
	}
	return false
}

// noteS1ReplacementOldTerminal correlates an exact Release Complete, partial
// Reset item, or unknown-ID Error Indication.  A Reset caller may defer commit
// until after it has queued Reset Acknowledge, preserving procedure precedence.
func (s *Server) noteS1ReplacementOldTerminal(tuple s1AccessTuple, source string, deferCommit bool) bool {
	s.s1ReplacementMu.Lock()
	tx := s.findS1ReplacementOld(tuple)
	if tx == nil {
		s.s1ReplacementMu.Unlock()
		return false
	}
	s.s1ReplacementMu.Unlock()

	// Do not hold the global mutex while waiting for a bounded release-command
	// submission. Once this per-transaction fence is ours, revalidate the exact
	// owner under the global mutex before publishing the terminal transition.
	if hook := s.s1ReplacementBeforeOldTerminalFence; hook != nil {
		hook(tx)
	}
	tx.OldReleaseDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx || s.findS1ReplacementOld(tuple) != tx {
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		// This exact tuple was owned when observed; another terminal path won.
		// Consume the duplicate instead of falling into generic unknown-ID logic.
		return true
	}
	if tx.Phase == s1ReplacementWaitingRABR {
		cancelClaimedS1ReplacementOldRelease(tx)
		tx.OldTerminalObserved = true
		tx.OldTerminalSource = source
		if deferCommit {
			tx.ResetAckPending = true
		}
		// This timer owns the outstanding S11 callbacks, not the old S1 pair.
		// RABR completion will commit only after every session is accepted.
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return true
	}
	if tx.Phase != s1ReplacementWaitingOldTerminal && tx.Phase != s1ReplacementAbandoningOldTerminal {
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return true
	}
	tx.OldTerminalObserved = true
	tx.OldTerminalSource = source
	cancelClaimedS1ReplacementOldRelease(tx)
	s.invalidateS1ReplacementTimerLocked(tx)
	if deferCommit {
		tx.ResetAckPending = true
		tx.Phase = s1ReplacementOldTerminalDeferred
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return true
	}
	tx.Phase = s1ReplacementCommitting
	s.s1ReplacementMu.Unlock()
	tx.OldReleaseDispatchMu.Unlock()
	s.completeS1ReplacementBreakBeforeMake(tx, source)
	return true
}

// noteS1ReplacementOldResetTerminal applies the presence-aware partial Reset
// rule to one exact association epoch. Both IDs must match the immutable old
// tuple; eNB-ID-only is accepted only when it uniquely identifies one old
// owner. MME-ID-only cannot distinguish the retained and proposed owners.
func (s *Server) noteS1ReplacementOldResetTerminal(remote string, associationEpoch uint64, item resetConnectionItem) (matched, ambiguous bool) {
	if item.HasMMEUEID && item.HasENBUEID {
		return s.noteS1ReplacementOldTerminal(s1AccessTuple{
			Remote: remote, AssociationEpoch: associationEpoch,
			MMEID: item.MMEUEID, ENBID: item.ENBUEID,
			HasMMEID: true, HasENBID: true,
		}, "partial-reset", true), false
	}
	if !item.HasENBUEID || item.HasMMEUEID {
		return false, false
	}
	var match *s1ReplacementTransaction
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx == nil || tx.Old.Remote != remote || tx.Old.AssociationEpoch != associationEpoch ||
			!tx.Old.HasENBID || tx.Old.ENBID != item.ENBUEID {
			continue
		}
		eligible := tx.Phase == s1ReplacementWaitingRABR || tx.Phase == s1ReplacementWaitingOldTerminal ||
			tx.Phase == s1ReplacementOldTerminalDeferred || tx.Phase == s1ReplacementAbandoningOldTerminal ||
			tx.Phase == s1ReplacementCommitting
		if !eligible {
			continue
		}
		if match != nil {
			s.s1ReplacementMu.Unlock()
			return false, true
		}
		match = tx
	}
	var tuple s1AccessTuple
	if match != nil {
		tuple = match.Old
	}
	s.s1ReplacementMu.Unlock()
	if match == nil {
		return false, false
	}
	return s.noteS1ReplacementOldTerminal(tuple, "partial-reset", true), false
}

func s1ReplacementReleasedAccessOwnedLocked(ue *uecontext.Context, tx *s1ReplacementTransaction) bool {
	return ue != nil && tx != nil &&
		ue.MMEUES1APID == tx.Old.MMEID && ue.ENBS1APID == 0 && ue.ENBGlobalID == "" &&
		ue.S1AssociationEpoch == 0 && ue.S1BindingGeneration == tx.Incoming.Generation &&
		ue.S1BindingState == uecontext.S1BindingReleased && ue.ECMState == emm.ECMIdle &&
		!ue.S1ReleasePending && ue.S1ReleaseENBID == 0 && ue.S1ReleaseENBAddr == "" &&
		ue.S1ReleaseAssociationEpoch == 0 && ue.S1ReleaseGeneration == 0 &&
		ue.S1ReleaseCauseGroup == 0 && ue.S1ReleaseCauseValue == 0 &&
		ueAccessPathsClearedLocked(ue)
}

func (s *Server) publishS1ReplacementReleasedAccessLocked(ue *uecontext.Context, tx *s1ReplacementTransaction) {
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.AttachStep = uecontext.AttachStepNone
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.S1BindingGeneration = tx.Incoming.Generation
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.S1ReleasePending = false
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseAssociationEpoch = 0
	ue.S1ReleaseGeneration = 0
	ue.S1ReleaseCauseGroup = 0
	ue.S1ReleaseCauseValue = 0
	clearUEAccessPathsLocked(ue)
	s.invalidateASSecuritySnapshotLocked(ue)
}

// prepareS1ReplacementResetPreAckRelease is the reservation-authorised first
// stage of a partial Reset. It clears the exact old S1 resources before Reset
// Acknowledge while retaining the replacement transaction and Manager lifetime
// as the continuation owner. The reservation token is revalidated under the
// tuple lock, so neither a reused eNB ID nor a same-address newer association
// epoch can inherit this transition.
func (s *Server) prepareS1ReplacementResetPreAckRelease(reservation partialResetENBOnlyReservation, failClosed bool) bool {
	if reservation.token == 0 || reservation.owner == nil {
		return false
	}
	ue := reservation.owner
	s.s1ReplacementMu.Lock()
	tx := s.s1Replacements[ue]
	s.s1ReplacementMu.Unlock()
	if tx == nil {
		return false
	}

	s.s1TupleMutationMu.Lock()
	current := s.s1TupleResetReservations[reservation.key]
	if current == nil || current.token != reservation.token || !current.holdThroughAck ||
		current.owner != ue || current.mmeID != tx.Old.MMEID ||
		current.bindingGeneration != tx.Old.Generation ||
		reservation.key.Remote != tx.Old.Remote || reservation.key.Epoch != tx.Old.AssociationEpoch ||
		reservation.key.ENBID != tx.Old.ENBID {
		s.s1TupleMutationMu.Unlock()
		return false
	}

	tx.OldReleaseDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[ue] != tx {
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		s.s1TupleMutationMu.Unlock()
		return false
	}
	ue.Lock()
	oldOwned := ue.MMEUES1APID == tx.Old.MMEID && ue.ENBS1APID == tx.Old.ENBID &&
		ue.ENBGlobalID == tx.Old.Remote && ue.S1AssociationEpoch == tx.Old.AssociationEpoch &&
		ue.S1BindingGeneration == tx.Old.Generation
	alreadyReleased := tx.ResetPreAckReleased && s1ReplacementReleasedAccessOwnedLocked(ue, tx)
	if !oldOwned && !alreadyReleased {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		s.s1TupleMutationMu.Unlock()
		return false
	}
	switch tx.Phase {
	case s1ReplacementWaitingRABR:
		// The RABR timer/S11 callbacks remain owned; Reset only retires S1.
	case s1ReplacementWaitingOldTerminal, s1ReplacementAbandoningOldTerminal,
		s1ReplacementCommitting:
		s.invalidateS1ReplacementTimerLocked(tx)
		tx.Phase = s1ReplacementOldTerminalDeferred
	case s1ReplacementOldTerminalDeferred:
	default:
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		s.s1TupleMutationMu.Unlock()
		return false
	}
	cancelClaimedS1ReplacementOldRelease(tx)
	tx.OldTerminalObserved = true
	tx.OldTerminalSource = "partial-reset"
	tx.ResetAckPending = true
	tx.ResetFailClosed = tx.ResetFailClosed || failClosed
	if oldOwned {
		s.publishS1ReplacementReleasedAccessLocked(ue, tx)
		tx.ResetPreAckReleased = true
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	tx.OldReleaseDispatchMu.Unlock()
	s.s1TupleMutationMu.Unlock()
	return true
}

func (s *Server) ownsAmbiguousS1ReplacementMMEOnlyReset(remote string, associationEpoch uint64, item resetConnectionItem) bool {
	if !item.HasMMEUEID || item.HasENBUEID {
		return false
	}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	for _, tx := range s.s1Replacements {
		if tx != nil && tx.Old.Remote == remote && tx.Old.AssociationEpoch == associationEpoch &&
			tx.Old.HasMMEID && tx.Old.MMEID == item.MMEUEID {
			return true
		}
	}
	return false
}

func (s *Server) failClosedAmbiguousS1ReplacementReset(remote string, associationEpoch uint64, mmeID uint32) bool {
	found := false
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx != nil && tx.Old.Remote == remote && tx.Old.AssociationEpoch == associationEpoch &&
			tx.Old.HasMMEID && tx.Old.MMEID == mmeID {
			found = true
			break
		}
	}
	s.s1ReplacementMu.Unlock()
	if found {
		s.failClosedS1ReplacementsForAssociationEpoch(remote, associationEpoch, "ambiguous-mme-only-partial-reset")
	}
	return found
}

func (s *Server) deferFailClosedS1ReplacementsUntilResetAck(remote string, associationEpoch uint64, reason string) {
	// Preserve any replacement owner behind the Reset-Acknowledge barrier. The
	// association close is the S1 terminal, but transaction/lifetime settlement
	// must wait until exact Reset reservations have been released.
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx == nil || tx.Old.Remote != remote || tx.Old.AssociationEpoch != associationEpoch {
			continue
		}
		tx.OldTerminalObserved = true
		tx.OldTerminalSource = reason
		tx.ResetAckPending = true
		tx.ResetFailClosed = true
		if tx.Phase == s1ReplacementWaitingOldTerminal || tx.Phase == s1ReplacementAbandoningOldTerminal ||
			tx.Phase == s1ReplacementCommitting {
			s.invalidateS1ReplacementTimerLocked(tx)
			tx.Phase = s1ReplacementOldTerminalDeferred
		}
	}
	s.s1ReplacementMu.Unlock()
}

func (s *Server) failClosedS1ReplacementsForAssociationEpoch(remote string, associationEpoch uint64, reason string) {
	_ = s.closeS1Association(remote, associationEpoch)
	s.handleDisconnectedAssociationState(remote, associationEpoch)
	s.log.Warn("s1ap: association terminalised for ambiguous replacement Reset",
		zap.String("remote", remote), zap.Uint64("association_epoch", associationEpoch), zap.String("reason", reason))
}

func (s *Server) commitDeferredS1Replacements(remote string, associationEpoch uint64) {
	s.settleDeferredS1Replacements(remote, associationEpoch, true, "partial-reset")
}

func (s *Server) settleDeferredS1Replacements(remote string, associationEpoch uint64, ackSucceeded bool, reason string) {
	type doomedOwner struct {
		tx         *s1ReplacementTransaction
		phase      s1ReplacementPhase
		generation uint64
	}
	var ready []*s1ReplacementTransaction
	var doomed []doomedOwner
	var resolve []*s1ReplacementTransaction
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx == nil || !tx.ResetAckPending || tx.Old.Remote != remote || tx.Old.AssociationEpoch != associationEpoch {
			continue
		}
		tx.ResetAckPending = false
		tx.ResetAckFailed = tx.ResetAckFailed || !ackSucceeded || tx.ResetFailClosed
		if tx.Phase == s1ReplacementOldTerminalDeferred {
			if tx.ResetAckFailed {
				doomed = append(doomed, doomedOwner{tx: tx, phase: tx.Phase, generation: tx.TimerGeneration})
			} else {
				tx.Phase = s1ReplacementCommitting
				ready = append(ready, tx)
			}
		} else if tx.Phase == s1ReplacementWaitingRABR {
			resolve = append(resolve, tx)
		} else if tx.Phase == s1ReplacementCommitting {
			if tx.ResetAckFailed {
				doomed = append(doomed, doomedOwner{tx: tx, phase: tx.Phase, generation: tx.TimerGeneration})
			} else {
				ready = append(ready, tx)
			}
		}
	}
	s.s1ReplacementMu.Unlock()
	for _, tx := range ready {
		s.completeS1ReplacementBreakBeforeMake(tx, "partial-reset")
	}
	for _, tx := range resolve {
		s.resolveS1ReplacementRABR(tx, reason)
	}
	for _, owner := range doomed {
		s.beginS1ReplacementTerminalTeardownOwned(owner.tx, owner.phase, owner.generation, reason, false)
	}
}

// noteS1ReplacementIncomingReset marks an incoming logical connection as
// unusable. An eNB cannot include an MME ID before ICS assigns one, so an
// eNB-ID-only item is an exact match here; it is never treated as an old
// terminal. The old release barrier remains until its own exact terminal.
func (s *Server) noteS1ReplacementIncomingReset(remote string, associationEpoch uint64, items []resetConnectionItem) {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	for _, tx := range s.s1Replacements {
		if tx == nil || tx.InitialIncoming.Remote != remote || tx.InitialIncoming.AssociationEpoch != associationEpoch ||
			(tx.Phase != s1ReplacementWaitingRABR && tx.Phase != s1ReplacementWaitingOldTerminal &&
				tx.Phase != s1ReplacementAbandoningOldTerminal && tx.Phase != s1ReplacementOldTerminalDeferred &&
				tx.Phase != s1ReplacementCommitting) {
			continue
		}
		incoming := tx.InitialIncoming
		for _, item := range items {
			if item.HasENBUEID && item.ENBUEID == incoming.ENBID &&
				(!item.HasMMEUEID || item.MMEUEID == incoming.MMEID) {
				tx.Abandon = true
				tx.IncomingTerminalObserved = true
				tx.IncomingTerminalSource = "partial-reset"
				break
			}
		}
	}
}

func (s *Server) abortDeferredS1Replacements(remote string, associationEpoch uint64, reason string) {
	s.settleDeferredS1Replacements(remote, associationEpoch, false, reason)
}

// completeS1ReplacementBreakBeforeMake retires the exact old binding after
// every retained S11 group accepted RABR. It first publishes truthful idle;
// a held inactive TAU can then enter normal idle admission without UE retry.
func (s *Server) completeS1ReplacementBreakBeforeMake(tx *s1ReplacementTransaction, source string) {
	if tx == nil || tx.UE == nil {
		return
	}
	ue := tx.UE
	unlockTuple, tupleErr := s.lockS1TupleMutation(ue, "", 0, 0)
	if tupleErr != nil {
		return
	}
	defer func() {
		if unlockTuple != nil {
			unlockTuple()
		}
	}()
	tx.OldReleaseDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[ue] != tx || tx.Phase != s1ReplacementCommitting ||
		!tx.OldTerminalObserved || tx.ResetAckPending {
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return
	}
	if resetRequiresTerminalTeardownLocked(tx) {
		teardownPhase, teardownGeneration := tx.Phase, tx.TimerGeneration
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		unlockTuple()
		unlockTuple = nil
		s.beginS1ReplacementTerminalTeardownOwned(tx, teardownPhase, teardownGeneration,
			"reset-fail-closed-before-retained-idle", false)
		return
	}
	for _, session := range tx.RABRSessions {
		if session == nil || session.Result != s1ReplacementS11Accepted {
			s.s1ReplacementMu.Unlock()
			tx.OldReleaseDispatchMu.Unlock()
			return
		}
	}
	// A Release Complete/Reset may win after the command dispatcher claimed
	// ownership but before its unlocked S1 submission. Cancel that claim while
	// the transaction is still authoritative; the dispatcher will observe the
	// cancelled state and emit no stale command.
	cancelClaimedS1ReplacementOldRelease(tx)
	ue.Lock()
	oldOwned := ue.MMEUES1APID == tx.Old.MMEID &&
		ue.ENBGlobalID == tx.Old.Remote && ue.S1AssociationEpoch == tx.Old.AssociationEpoch &&
		ue.ENBS1APID == tx.Old.ENBID &&
		ue.S1BindingGeneration == tx.Old.Generation
	preReleasedOwned := tx.ResetPreAckReleased && s1ReplacementReleasedAccessOwnedLocked(ue, tx)
	if !oldOwned && !preReleasedOwned {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return
	}
	if oldOwned {
		s.publishS1ReplacementReleasedAccessLocked(ue, tx)
	}
	delete(s.s1Replacements, ue)
	s.invalidateS1ReplacementTimerLocked(tx)
	lifetime := tx.Lifetime
	tx.Lifetime = nil
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	tx.OldReleaseDispatchMu.Unlock()
	unlockTuple()
	unlockTuple = nil
	if lifetime != nil {
		lifetime.Release()
	}

	s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "S1_REPLACEMENT_BBM_IDLE")
	s.armReachabilityForIdle(ue, "s1-replacement-break-before-make")
	metrics.S1ReplacementOutcomesTotal.WithLabelValues("transaction", "break_before_make_idle").Inc()
	s.log.Info("s1ap: collision converged to retained pageable idle EPS context",
		zap.Uint64("replacement_transaction_id", tx.ID),
		zap.String("terminal_source", source),
		zap.Uint32("mme_ue_id", tx.Old.MMEID),
		zap.Uint32("old_enb_ue_id", tx.Old.ENBID),
		zap.Uint64("idle_binding_generation", tx.Incoming.Generation))
	// Do not let a deferred page overtake the held incoming request.
	s.finishS1ReplacementInactiveTAU(tx, !tx.Abandon && !tx.IncomingTerminalObserved)
	s.startDeferredDDNWakeAfterBBM(ue)
}

// finishS1ReplacementInactiveTAU runs after removal of the replacement owner.
// The normal handler rechecks security and validates the temporary manager
// owner under the exact tuple gate before publishing its retained binding.
func (s *Server) finishS1ReplacementInactiveTAU(tx *s1ReplacementTransaction, resume bool) {
	temp := tx.PendingInactiveTAU
	if temp == nil {
		return
	}
	owner, owned := s.ueManager.GetByMMEID(tx.InitialIncoming.MMEID)
	if !owned || owner != temp {
		return
	}
	temp.Lock()
	live := temp.MMEUES1APID == tx.InitialIncoming.MMEID &&
		temp.ENBS1APID == tx.InitialIncoming.ENBID &&
		temp.ENBGlobalID == tx.InitialIncoming.Remote &&
		temp.S1AssociationEpoch == tx.InitialIncoming.AssociationEpoch &&
		!temp.S1ResetPending && !temp.S1TerminalRemovalPending && !temp.S1DisconnectPending &&
		!temp.S1ReleasePending
	temp.Unlock()
	if resume && live && !s.associationUnavailable(tx.InitialIncoming.Remote, tx.InitialIncoming.AssociationEpoch) {
		s.log.Info("s1ap: continuing held inactive TAU after exact old S1 retirement",
			zap.Uint64("replacement_transaction_id", tx.ID),
			zap.Uint32("mme_ue_id", tx.Old.MMEID),
			zap.Uint32("enb_ue_id", tx.InitialIncoming.ENBID))
		s.handleIdleTAUMessageWithContinuation(temp, tx.TAI, tx.PendingInactiveTAUNAS, tx)
		return
	}
	// Remove only after positive terminal proof or confirmed release. A failed
	// lower-layer release leaves the carrier tracked for association cleanup.
	if tx.IncomingTerminalObserved || s.associationUnavailable(tx.InitialIncoming.Remote, tx.InitialIncoming.AssociationEpoch) {
		s.removeUEContext(temp)
		return
	}
	temp.Lock()
	alreadyReleasing := temp.S1ReleasePending || temp.S1TerminalRemovalPending
	temp.Unlock()
	if !alreadyReleasing {
		if err := s.releaseTemporaryS1Context(temp); err != nil {
			s.log.Warn("s1ap: held inactive TAU release failed; incoming owner retained",
				zap.Uint64("replacement_transaction_id", tx.ID), zap.Error(err))
		}
	}
}

// timeoutS1Replacement never treats elapsed time as an S1 terminal. It instead
// enters bounded terminal S11 teardown, which prevents an indefinite DDN
// cause-72 tombstone and permits a clean UE reattach after cleanup.
func (s *Server) timeoutS1Replacement(tx *s1ReplacementTransaction, expectedPhase s1ReplacementPhase, timerGeneration uint64) {
	if tx == nil || expectedPhase != s1ReplacementWaitingOldTerminal {
		return
	}
	rejectIncoming := expectedPhase == s1ReplacementWaitingOldTerminal
	s.beginS1ReplacementTerminalTeardownOwned(tx, expectedPhase, timerGeneration,
		"replacement-s1-terminal-timeout", rejectIncoming)
}

// beginS1ReplacementTerminalTeardownOwned is a phase-and-generation CAS. The
// caller captures both values before dropping replacementMu for protocol I/O;
// a successful terminal callback or newer recovery phase therefore wins over
// a delayed timer/send error and cannot be torn down afterward.
func (s *Server) beginS1ReplacementTerminalTeardownOwned(tx *s1ReplacementTransaction, expectedPhase s1ReplacementPhase, ownerGeneration uint64, reason string, rejectIncoming bool) {
	if tx == nil || tx.UE == nil {
		return
	}
	ue := tx.UE
	tx.OldReleaseDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[ue] != tx || tx.Phase != expectedPhase || tx.TimerGeneration != ownerGeneration {
		s.s1ReplacementMu.Unlock()
		tx.OldReleaseDispatchMu.Unlock()
		return
	}
	rejectIncoming = rejectIncoming && !tx.Abandon
	priorPhase := tx.Phase
	incomingTuple := tx.precommitIncomingTuple()
	cancelClaimedS1ReplacementOldRelease(tx)
	tx.Phase = s1ReplacementTerminalTeardown
	s.invalidateS1ReplacementTimerLocked(tx)
	// Publish the terminal/non-forwarding UE state while the replacement
	// barrier is still visible. DDN and competing InitialUE take this same
	// replacementMu -> UE order, so neither can observe a gap in which the old
	// access path appears usable after the barrier disappears.
	ue.Lock()
	oldOwned := ue.MMEUES1APID == tx.Old.MMEID && ue.S1BindingGeneration == tx.Old.Generation &&
		ue.ENBGlobalID == tx.Old.Remote && ue.S1AssociationEpoch == tx.Old.AssociationEpoch &&
		ue.ENBS1APID == tx.Old.ENBID
	incomingOwned := ue.MMEUES1APID == tx.Old.MMEID && ue.S1BindingGeneration == tx.Incoming.Generation &&
		ue.ENBGlobalID == tx.Incoming.Remote && ue.S1AssociationEpoch == tx.Incoming.AssociationEpoch &&
		ue.ENBS1APID == tx.Incoming.ENBID
	preReleasedOwned := tx.ResetPreAckReleased && s1ReplacementReleasedAccessOwnedLocked(ue, tx)
	if oldOwned || incomingOwned || preReleasedOwned {
		ue.StopAllTimers()
		ue.ImplicitDetachCleanupStarted = true
		ue.ImplicitDetachCleanupGeneration++
		cleanupGeneration := ue.ImplicitDetachCleanupGeneration
		cleanupSeconds := s.emmTimersCfg.ImplicitDetachCleanupTimeoutSeconds
		if cleanupSeconds <= 0 {
			cleanupSeconds = 30
		}
		cleanupDuration := time.Duration(cleanupSeconds) * time.Second
		ue.ImplicitDetachCleanupDeadline = time.Now().UTC().Add(cleanupDuration)
		ue.ImplicitDetachCleanupTimerActive = true
		ue.StartTimer(uecontext.TimerImplicitDetachCleanup, cleanupDuration, func() {
			s.onImplicitDetachCleanupTimeout(tx.Old.MMEID, ue, cleanupGeneration)
		})
		ue.ReachabilityState = "terminal-cleanup"
		ue.SetEMMState(emm.StateDeregisteredInitiated)
		ue.SetECMState(emm.ECMIdle)
		ue.AttachStep = uecontext.AttachStepNone
		ue.PagingAttempts = 0
		ue.ENBS1APID = 0
		ue.ENBGlobalID = ""
		ue.S1AssociationEpoch = 0
		ue.S1BindingGeneration = tx.Incoming.Generation
		ue.S1BindingState = uecontext.S1BindingReleased
		ue.S1ReleasePending = false
		ue.S1ReleaseENBID = 0
		ue.S1ReleaseENBAddr = ""
		ue.S1ReleaseAssociationEpoch = 0
		ue.S1ReleaseGeneration = 0
		ue.S1ReleaseCauseGroup = 0
		ue.S1ReleaseCauseValue = 0
		clearUEAccessPathsLocked(ue)
		s.invalidateASSecuritySnapshotLocked(ue)
	}
	delete(s.s1Replacements, ue)
	lifetime := tx.Lifetime
	tx.Lifetime = nil
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	tx.OldReleaseDispatchMu.Unlock()
	if lifetime != nil {
		lifetime.Release()
	}

	// All protocol I/O runs after both locks are released.
	if tx.PendingInactiveTAU != nil {
		s.finishS1ReplacementInactiveTAU(tx, false)
	} else if rejectIncoming {
		s.releaseS1ReplacementIncoming(tx)
	} else if !tx.IncomingTerminalObserved {
		if err := s.sendUEContextReleaseCommandConfirmed(incomingTuple.Remote, incomingTuple.AssociationEpoch,
			incomingTuple.MMEID, incomingTuple.ENBID, s1ReplacementSCTPWriteTimeout); err != nil {
			s.log.Warn("s1ap: replacement terminal teardown could not confirm incoming release",
				zap.Uint64("replacement_transaction_id", tx.ID), zap.Error(err))
			metrics.S1ReplacementOutcomesTotal.WithLabelValues("terminal_release", "incoming_failed").Inc()
		}
	}
	if !tx.OldTerminalObserved {
		if err := s.sendUEContextReleaseCommandConfirmed(tx.Old.Remote, tx.Old.AssociationEpoch,
			tx.Old.MMEID, tx.Old.ENBID, s1ReplacementSCTPWriteTimeout); err != nil {
			s.log.Warn("s1ap: replacement terminal teardown could not confirm old release",
				zap.Uint64("replacement_transaction_id", tx.ID), zap.Error(err))
			metrics.S1ReplacementOutcomesTotal.WithLabelValues("terminal_release", "old_failed").Inc()
		}
	}

	s.failDDNPagingIfPending(ue, reason)
	metrics.S1ReplacementOutcomesTotal.WithLabelValues("transaction", "terminal_teardown").Inc()
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "TERMINAL_CLEANUP")
	s.sendS1ReplacementDeleteSessions(tx, nil)
	if s.detachedUEDeleteSessionsComplete(ue) {
		s.cleanupDetachedUE(ue, "s1-replacement-terminal-teardown")
	}
	s.log.Warn("s1ap: replacement entered bounded terminal teardown",
		zap.Uint64("replacement_transaction_id", tx.ID),
		zap.Uint8("prior_phase", uint8(priorPhase)),
		zap.String("reason", reason))
}

// sendS1ReplacementDeleteSessions tears down every retained PDN connection.
// RABR is grouped by shared S11 tunnel, but a DSR's linked default EBI selects
// one PDN on that tunnel (TS 29.274 7.2.9.1). Each EBI needs its own exact owner.
func (s *Server) sendS1ReplacementDeleteSessions(tx *s1ReplacementTransaction, operation *ownedAssociationOperation) {
	if tx == nil || tx.UE == nil {
		return
	}
	type deleteCall struct {
		linkedEBI uint8
		req       *gtpv2.DeleteSessionRequest
		owner     *pendingDeleteSession
	}
	ue := tx.UE
	s.s1ReplacementMu.Lock()
	ue.Lock()
	var uliTAC uint16
	if ue.TAI != nil {
		uliTAC = ue.TAI.TAC
	}
	ecgiECI := ue.ECGIECI
	calls := make([]deleteCall, 0, len(tx.RABRSessions))
	for _, session := range sortedS1ReplacementRABRSessions(tx) {
		if session == nil || session.SGWS11TEID == 0 || session.SGWS11Addr == "" {
			continue
		}
		defaultEBIs := session.DefaultEBIs
		if len(defaultEBIs) == 0 {
			defaultEBIs = []uint8{session.DefaultEBI}
		}
		for _, defaultEBI := range defaultEBIs {
			ownedPDNs := make([]*uecontext.PDNContext, 0, 1)
			for _, pdn := range ue.PDNs {
				if pdn == nil || pdn.DefaultEBI != defaultEBI {
					continue
				}
				ownedPDNs = append(ownedPDNs, pdn)
				break
			}
			req := s.buildDeleteSessionRequest(session.SGWS11Addr, session.SGWS11TEID,
				defaultEBI, session.MMES11TEID, uliTAC, ecgiECI)
			owner, ownerErr := s.publishDeleteSessionLocked(ue, ownedPDNs, req, true, operation)
			if ownerErr != nil {
				s.log.Warn("s1ap: replacement terminal DSR owner rejected",
					zap.Uint64("replacement_transaction_id", tx.ID), zap.Uint8("linked_ebi", defaultEBI),
					zap.Error(ownerErr))
				continue
			}
			for _, pdn := range ownedPDNs {
				s.retireS11SessionLocked(ue, pdn)
				pdn.SGWC_TEID = 0
				pdn.State = "pdn-disconnect-delete-session-pending"
				if ue.DefaultEBI == pdn.DefaultEBI {
					ue.SGWC_TEID = 0
				}
			}
			calls = append(calls, deleteCall{linkedEBI: defaultEBI, req: req, owner: owner})
		}
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	for _, call := range calls {
		if err := s.sendOwnedDeleteSession(call.owner, call.req); err != nil {
			s.log.Warn("s1ap: replacement terminal DSR send failed",
				zap.Uint64("replacement_transaction_id", tx.ID),
				zap.Uint8("linked_ebi", call.linkedEBI),
				zap.Uint32("sgwc_teid", call.req.SGWC_TEID),
				zap.Error(err))
		}
	}
}

func (s *Server) releaseS1ReplacementIncoming(tx *s1ReplacementTransaction) error {
	if tx == nil {
		return errors.New("nil S1 replacement")
	}
	return s.releaseS1ReplacementTuple(tx.precommitIncomingTuple())
}

// releaseTemporaryS1Context removes the temporary Manager owner only after
// the exact lower-layer Release Command has been accepted for transmission.
// A send failure leaves the context tracked so later association cleanup (or
// an explicit retry) cannot confuse it with the retained UE.
func (s *Server) releaseTemporaryS1Context(tempUE *uecontext.Context) error {
	if tempUE == nil {
		return errors.New("nil temporary S1 context")
	}
	tempUE.Lock()
	tuple := s1AccessTuple{
		Remote: tempUE.ENBGlobalID, AssociationEpoch: tempUE.S1AssociationEpoch,
		MMEID: tempUE.MMEUES1APID, ENBID: tempUE.ENBS1APID,
		HasMMEID: true, HasENBID: true,
	}
	tempUE.Unlock()
	if err := s.releaseS1ReplacementTuple(tuple); err != nil {
		return err
	}
	s.ueManager.Remove(tempUE)
	return nil
}

// releaseS1ReplacementTuple aborts an authenticated colliding InitialUE at the
// S1 lower layer without sending SERVICE REJECT/TAU REJECT. TS 24.301 returns a
// Service Request to EMM-REGISTERED after lower-layer release, allowing an
// immediate retry; a NAS reject would start avoidable retry/backoff semantics
// and consume downlink NAS COUNT. The immutable temporary IDs are used exactly,
// including a present numeric eNB UE ID of zero.
func (s *Server) releaseS1ReplacementTuple(incoming s1AccessTuple) error {
	if incoming.Remote == "" || !incoming.HasMMEID || !incoming.HasENBID {
		return errors.New("incomplete temporary S1 tuple")
	}
	if err := s.sendUEContextReleaseCommandConfirmed(incoming.Remote, incoming.AssociationEpoch,
		incoming.MMEID, incoming.ENBID, s1ReplacementSCTPWriteTimeout); err != nil {
		return err
	}
	s.s1ReplacementMu.Lock()
	if s.s1ReleasedInitials == nil {
		s.s1ReleasedInitials = make(map[string]struct{})
	}
	s.s1ReleasedInitials[s1AccessTupleKey(incoming)] = struct{}{}
	s.s1ReplacementMu.Unlock()
	metrics.S1ReplacementOutcomesTotal.WithLabelValues("transaction", "temporary_s1_release").Inc()
	return nil
}

// noteS1ReplacementIncomingTerminal consumes the exact temporary tuple while
// its transaction is active and after it has converged. It never advances the
// old-terminal barrier: temporary release proves only that the rejected
// InitialUE carrier is gone.
func (s *Server) noteS1ReplacementIncomingTerminal(tuple s1AccessTuple, source string) bool {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	for _, tx := range s.s1Replacements {
		if tx == nil || !tx.InitialIncoming.exact(tuple) {
			continue
		}
		tx.IncomingTerminalObserved = true
		tx.IncomingTerminalSource = source
		return true
	}
	key := s1AccessTupleKey(tuple)
	if _, ok := s.s1ReleasedInitials[key]; ok {
		return true
	}
	return false
}

func (s *Server) abortS1Replacement(tx *s1ReplacementTransaction, reason string, rejectIncoming bool) {
	if tx == nil {
		return
	}
	if rejectIncoming {
		s.s1ReplacementMu.Lock()
		if s.s1Replacements[tx.UE] != tx {
			s.s1ReplacementMu.Unlock()
			return
		}
		phase, generation := tx.Phase, tx.TimerGeneration
		s.s1ReplacementMu.Unlock()
		s.beginS1ReplacementTerminalTeardownOwned(tx, phase, generation, reason, true)
		return
	}
	s.s1ReplacementMu.Lock()
	current := s.s1Replacements[tx.UE]
	if current != tx ||
		(tx.Phase != s1ReplacementWaitingOldTerminal && tx.Phase != s1ReplacementOldTerminalDeferred && tx.Phase != s1ReplacementAbandoningOldTerminal) {
		s.s1ReplacementMu.Unlock()
		return
	}
	delete(s.s1Replacements, tx.UE)
	s.invalidateS1ReplacementTimerLocked(tx)
	lifetime := tx.Lifetime
	tx.Lifetime = nil
	s.s1ReplacementMu.Unlock()
	if lifetime != nil {
		lifetime.Release()
	}
	s.finishS1ReplacementInactiveTAU(tx, false)
	s.log.Warn("s1ap: logical S1 replacement aborted without changing retained binding",
		zap.Uint64("replacement_transaction_id", tx.ID), zap.String("reason", reason),
		zap.String("replacement_procedure", tx.Procedure.String()))
}

// abortS1ReplacementForLifetimeEnd is the cancellable Manager lease's join
// point. The replacement stays published while both candidate S1 tuples are
// invalidated, then releases its lease so terminal Manager removal can finish.
func (s *Server) abortS1ReplacementForLifetimeEnd(tx *s1ReplacementTransaction, reason string) {
	if tx == nil || tx.UE == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	if s.s1Replacements[tx.UE] != tx {
		s.s1ReplacementMu.Unlock()
		return
	}
	phase, generation := tx.Phase, tx.TimerGeneration
	s.s1ReplacementMu.Unlock()
	s.beginS1ReplacementTerminalTeardownOwned(tx, phase, generation, reason, true)
}

// abortS1ReplacementForTerminalUE gives terminal HSS/NAS/S11 procedures an
// explicit join point before they retire bearer/session state.
func (s *Server) abortS1ReplacementForTerminalUE(ue *uecontext.Context, reason string) {
	if ue == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	tx := s.s1Replacements[ue]
	s.s1ReplacementMu.Unlock()
	if tx != nil {
		s.abortS1ReplacementForLifetimeEnd(tx, reason)
	}
}

func (s *Server) abortAllS1Replacements(reason string) {
	var transactions []*s1ReplacementTransaction
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx != nil {
			transactions = append(transactions, tx)
		}
	}
	s.s1ReplacementMu.Unlock()
	for _, tx := range transactions {
		s.abortS1ReplacementForLifetimeEnd(tx, reason)
	}
}

// abortS1ReplacementsForAssociation is retained for tests and shutdown paths
// which intentionally target the currently published epoch.
func (s *Server) abortS1ReplacementsForAssociation(remote, reason string) {
	s.abortS1ReplacementsForAssociationEpoch(remote, s.currentAssociationEpoch(remote), reason)
}

func (s *Server) abortS1ReplacementsForAssociationEpoch(remote string, associationEpoch uint64, reason string) {
	type terminalOwner struct {
		tx         *s1ReplacementTransaction
		phase      s1ReplacementPhase
		generation uint64
	}
	var complete []*s1ReplacementTransaction
	var terminal []terminalOwner
	s.s1ReplacementMu.Lock()
	for _, tx := range s.s1Replacements {
		if tx == nil ||
			!((tx.Old.Remote == remote && tx.Old.AssociationEpoch == associationEpoch) ||
				(tx.InitialIncoming.Remote == remote && tx.InitialIncoming.AssociationEpoch == associationEpoch)) {
			continue
		}
		oldGone := tx.Old.Remote == remote && tx.Old.AssociationEpoch == associationEpoch
		if tx.InitialIncoming.Remote == remote && tx.InitialIncoming.AssociationEpoch == associationEpoch {
			tx.IncomingTerminalObserved = true
			tx.IncomingTerminalSource = reason
		}
		if !oldGone {
			continue
		}
		tx.OldTerminalObserved = true
		tx.OldTerminalSource = reason
		if tx.ResetAckPending {
			// A partial Reset still owns the exact tuple reservation. Preserve its
			// continuation until the handler releases that reservation after the
			// confirmed Ack outcome; otherwise phase Committing can wedge forever
			// behind its own Reset gate.
			tx.ResetFailClosed = true
			if tx.Phase == s1ReplacementWaitingOldTerminal || tx.Phase == s1ReplacementAbandoningOldTerminal ||
				tx.Phase == s1ReplacementCommitting {
				s.invalidateS1ReplacementTimerLocked(tx)
				tx.Phase = s1ReplacementOldTerminalDeferred
			}
			continue
		}
		if resetRequiresTerminalTeardownLocked(tx) {
			// Waiting RABR retains its exact S11 callback/timer owner. Every later
			// phase transfers directly to generation-safe terminal teardown rather
			// than passing through a retained-idle completion attempt.
			switch tx.Phase {
			case s1ReplacementWaitingRABR:
			case s1ReplacementWaitingOldTerminal, s1ReplacementOldTerminalDeferred,
				s1ReplacementAbandoningOldTerminal, s1ReplacementCommitting:
				terminal = append(terminal, terminalOwner{
					tx: tx, phase: tx.Phase, generation: tx.TimerGeneration,
				})
			}
			continue
		}
		switch tx.Phase {
		case s1ReplacementWaitingRABR:
			// The exact owned S11 callback still decides whether this can converge
			// idle or must enter terminal S11 teardown.
		case s1ReplacementWaitingOldTerminal, s1ReplacementOldTerminalDeferred,
			s1ReplacementAbandoningOldTerminal, s1ReplacementCommitting:
			s.invalidateS1ReplacementTimerLocked(tx)
			tx.Phase = s1ReplacementCommitting
			complete = append(complete, tx)
		}
	}
	s.s1ReplacementMu.Unlock()
	for _, tx := range complete {
		s.completeS1ReplacementBreakBeforeMake(tx, reason)
	}
	for _, owner := range terminal {
		s.beginS1ReplacementTerminalTeardownOwned(owner.tx, owner.phase, owner.generation, reason, false)
	}
}
func (s *Server) ddnBlockedByS1Replacement(ue *uecontext.Context) bool {
	return s.hasS1Replacement(ue)
}

// blocksOldS1AssociatedProcedure enforces UE Context Release precedence. Once
// an authenticated replacement owns the UE, only the explicit terminal paths
// (Release Request/Complete, Reset and Error Indication) may act on the old
// tuple; generic NAS/E-RAB/capability callbacks are stale by construction.
func (s *Server) blocksOldS1AssociatedProcedure(ue *uecontext.Context, remote string, mmeID, enbID uint32) bool {
	if ue == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	tx := s.s1Replacements[ue]
	blocked := tx != nil && tx.Old.exact(s1AccessTuple{
		Remote: remote, MMEID: mmeID, ENBID: enbID, HasMMEID: true, HasENBID: true,
	})
	s.s1ReplacementMu.Unlock()
	return blocked
}

// classifyUnknownIDTerminal is intentionally narrow: only the three S1AP
// identity causes can prove that the exact old logical connection no longer
// exists at the peer.
func classifyUnknownIDTerminal(group ies.CauseGroup, cause uint8) bool {
	if group != ies.CauseGroupRadioNetwork {
		return false
	}
	return cause == ies.CauseRadioNetworkUnknownMMEUES1APID ||
		cause == ies.CauseRadioNetworkUnknownENBUES1APID ||
		cause == ies.CauseRadioNetworkUnknownPairUES1APID
}

// Ensure the imported cause remains tied to the GTPv2 value used by DDN.
var _ = gtpv2.CauseSystemFailure
