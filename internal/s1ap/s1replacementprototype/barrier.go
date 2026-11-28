// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package s1replacementprototype is an executable, local-only specification
// for replacing an already-connected logical S1 connection after an
// authenticated InitialUE Service Request or active-flag TAU arrives on a new
// eNB UE S1AP ID.
//
// Nothing in the production MME imports this package.  It exists so the
// required ordering and callback ownership can be reviewed and race-tested
// before the runtime is changed.
package s1replacementprototype

import (
	"errors"
	"fmt"
	"sort"
)

const GTPv2CauseSystemFailure uint8 = 72

var (
	ErrNotCollision       = errors.New("not an authenticated logical S1 replacement collision")
	ErrInvalidTuple       = errors.New("incomplete S1 access tuple")
	ErrNoTransactionID    = errors.New("empty replacement transaction ID")
	ErrGenerationOverflow = errors.New("S1 binding generation overflow")
)

// Procedure identifies the NAS procedure carried by InitialUE.  Both live
// failures share the same S1 ordering problem; only the ICS payload differs.
type Procedure string

const (
	ProcedureServiceRequest Procedure = "service-request"
	ProcedureActiveTAU      Procedure = "active-flag-tau"
)

// AccessTuple never overloads numeric zero as "absent".  Both S1AP IDs allow
// zero on the wire, so callback correlation requires explicit presence bits.
type AccessTuple struct {
	Remote   string
	HasMMEID bool
	MMEID    uint32
	HasENBID bool
	ENBID    uint32
}

func (a AccessTuple) Complete() bool {
	return a.Remote != "" && a.HasMMEID && a.HasENBID
}

func (a AccessTuple) Exact(b AccessTuple) bool {
	return a.Remote == b.Remote &&
		a.HasMMEID == b.HasMMEID && (!a.HasMMEID || a.MMEID == b.MMEID) &&
		a.HasENBID == b.HasENBID && (!a.HasENBID || a.ENBID == b.ENBID)
}

// SameInitialUE deliberately excludes the temporary MME ID.  A retransmitted
// InitialUE is allocated a fresh temporary context before the GUTI lookup.
func (a AccessTuple) SameInitialUE(b AccessTuple) bool {
	return a.Remote == b.Remote && a.HasENBID == b.HasENBID &&
		(!a.HasENBID || a.ENBID == b.ENBID)
}

// Token is carried by every asynchronous callback.  Transaction ID prevents
// a prior replacement from completing a later one; generation prevents an
// old callback from mutating a newer authoritative binding.
type Token struct {
	TransactionID     string
	BindingGeneration uint64
}

type Phase uint8

const (
	PhaseReleaseAccessBearers Phase = iota + 1
	PhaseWaitOldS1Terminal
	PhaseWaitReplacementICS
	PhaseModifyBearerForward
	PhaseComplete
	PhaseTerminalFault
)

func (p Phase) String() string {
	switch p {
	case PhaseReleaseAccessBearers:
		return "release-access-bearers"
	case PhaseWaitOldS1Terminal:
		return "wait-old-s1-terminal"
	case PhaseWaitReplacementICS:
		return "wait-replacement-ics"
	case PhaseModifyBearerForward:
		return "modify-bearer-forward"
	case PhaseComplete:
		return "complete"
	case PhaseTerminalFault:
		return "terminal-fault"
	default:
		return fmt.Sprintf("phase-%d", p)
	}
}

type ActionKind string

const (
	ActionRABRDrop             ActionKind = "rabr-drop"
	ActionReleaseOldS1         ActionKind = "release-old-s1"
	ActionBindReplacement      ActionKind = "bind-replacement"
	ActionSendResumeICS        ActionKind = "send-resume-ics"
	ActionMBRForward           ActionKind = "mbr-forward"
	ActionDiscardDuplicateTemp ActionKind = "discard-duplicate-temp"
	ActionRejectCompetingTemp  ActionKind = "reject-competing-temp"
	ActionReleaseCompetingTemp ActionKind = "release-competing-temp"
	ActionDDNSystemFailure     ActionKind = "ddn-system-failure"
	ActionRaiseTerminalFault   ActionKind = "raise-terminal-fault"
)

type Action struct {
	Kind       ActionKind
	Token      Token
	Tuple      AccessTuple
	Procedure  Procedure
	SessionKey string
	Cause      uint8
	Reason     string
}

type Input struct {
	TransactionID      string
	Procedure          Procedure
	Old                AccessTuple
	Temp               AccessTuple
	OldGeneration      uint64
	Authenticated      bool
	ECMConnected       bool
	RequestFingerprint string
	PDNSessions        []string
}

type callbackState uint8

const (
	callbackPending callbackState = iota
	callbackAccepted
	callbackFailed
)

// Barrier is a deterministic model.  A runtime adapter must serialize every
// method under the retained UE lock and must not mutate the real binding until
// ActionBindReplacement is emitted.
type Barrier struct {
	id                 string
	procedure          Procedure
	phase              Phase
	old                AccessTuple
	temp               AccessTuple
	replacement        AccessTuple
	oldGeneration      uint64
	newGeneration      uint64
	requestFingerprint string
	sessionOrder       []string
	rabr               map[string]callbackState
	mbr                map[string]callbackState
	oldTerminalSeen    bool
	ignoredCallbacks   uint64
	faultReason        string
	history            []Action
}

type Snapshot struct {
	ID               string
	Procedure        Procedure
	Phase            Phase
	Old              AccessTuple
	Temp             AccessTuple
	Replacement      AccessTuple
	OldGeneration    uint64
	NewGeneration    uint64
	OldTerminalSeen  bool
	IgnoredCallbacks uint64
	FaultReason      string
	Sessions         []string
	History          []Action
}

func New(in Input) (*Barrier, []Action, error) {
	if in.TransactionID == "" {
		return nil, nil, ErrNoTransactionID
	}
	if !in.Old.Complete() || !in.Temp.Complete() {
		return nil, nil, ErrInvalidTuple
	}
	if in.Procedure != ProcedureServiceRequest && in.Procedure != ProcedureActiveTAU {
		return nil, nil, ErrNotCollision
	}
	if !in.Authenticated || !in.ECMConnected || in.Old.Remote != in.Temp.Remote || in.Old.ENBID == in.Temp.ENBID {
		return nil, nil, ErrNotCollision
	}
	if in.OldGeneration == ^uint64(0) {
		return nil, nil, ErrGenerationOverflow
	}

	sessions := append([]string(nil), in.PDNSessions...)
	sort.Strings(sessions)
	unique := sessions[:0]
	for _, session := range sessions {
		if session == "" || len(unique) > 0 && unique[len(unique)-1] == session {
			continue
		}
		unique = append(unique, session)
	}
	sessions = unique

	b := &Barrier{
		id:        in.TransactionID,
		procedure: in.Procedure,
		phase:     PhaseReleaseAccessBearers,
		old:       in.Old,
		temp:      in.Temp,
		replacement: AccessTuple{
			Remote: in.Temp.Remote, HasMMEID: true, MMEID: in.Old.MMEID,
			HasENBID: true, ENBID: in.Temp.ENBID,
		},
		oldGeneration:      in.OldGeneration,
		newGeneration:      in.OldGeneration + 1,
		requestFingerprint: in.RequestFingerprint,
		sessionOrder:       sessions,
		rabr:               make(map[string]callbackState, len(sessions)),
		mbr:                make(map[string]callbackState, len(sessions)),
	}
	for _, session := range sessions {
		b.rabr[session] = callbackPending
		b.mbr[session] = callbackPending
	}
	if len(sessions) == 0 {
		b.phase = PhaseWaitOldS1Terminal
		return b, b.emit(Action{Kind: ActionReleaseOldS1, Token: b.oldToken(), Tuple: b.old}), nil
	}
	actions := make([]Action, 0, len(sessions))
	for _, session := range sessions {
		actions = append(actions, Action{Kind: ActionRABRDrop, Token: b.oldToken(), SessionKey: session})
	}
	return b, b.emit(actions...), nil
}

func (b *Barrier) oldToken() Token {
	return Token{TransactionID: b.id, BindingGeneration: b.oldGeneration}
}
func (b *Barrier) newToken() Token {
	return Token{TransactionID: b.id, BindingGeneration: b.newGeneration}
}

func (b *Barrier) owns(token Token, generation uint64) bool {
	if token.TransactionID != b.id || token.BindingGeneration != generation {
		b.ignoredCallbacks++
		return false
	}
	return true
}

func (b *Barrier) emit(actions ...Action) []Action {
	for i := range actions {
		actions[i].Procedure = b.procedure
	}
	b.history = append(b.history, actions...)
	return actions
}

func (b *Barrier) Snapshot() Snapshot {
	return Snapshot{
		ID: b.id, Procedure: b.procedure, Phase: b.phase, Old: b.old, Temp: b.temp,
		Replacement: b.replacement, OldGeneration: b.oldGeneration,
		NewGeneration: b.newGeneration, OldTerminalSeen: b.oldTerminalSeen,
		IgnoredCallbacks: b.ignoredCallbacks, FaultReason: b.faultReason,
		Sessions: append([]string(nil), b.sessionOrder...), History: append([]Action(nil), b.history...),
	}
}

func (b *Barrier) terminal() bool {
	return b.phase == PhaseComplete || b.phase == PhaseTerminalFault
}

// RABRResult requires the replacement transaction and retained generation.
// A production adapter must additionally correlate S11 sequence, peer, TEID,
// and the request's transaction ID before constructing this callback.
func (b *Barrier) RABRResult(token Token, session string, accepted bool) []Action {
	if b.phase != PhaseReleaseAccessBearers || !b.owns(token, b.oldGeneration) {
		return nil
	}
	state, ok := b.rabr[session]
	if !ok || state != callbackPending {
		b.ignoredCallbacks++
		return nil
	}
	if !accepted {
		b.rabr[session] = callbackFailed
		return b.fail("RABR DROP was not accepted for " + session)
	}
	b.rabr[session] = callbackAccepted
	for _, key := range b.sessionOrder {
		if b.rabr[key] != callbackAccepted {
			return nil
		}
	}
	if b.oldTerminalSeen {
		return b.bindAndSendICS()
	}
	b.phase = PhaseWaitOldS1Terminal
	return b.emit(Action{Kind: ActionReleaseOldS1, Token: b.oldToken(), Tuple: b.old})
}

type OldTerminalKind string

const (
	OldTerminalReleaseComplete OldTerminalKind = "release-complete"
	OldTerminalPartialReset    OldTerminalKind = "partial-reset"
	OldTerminalUnknownID       OldTerminalKind = "unknown-id"
)

// OldAccessTerminal is the only normal gate that permits MME-ID reuse on the
// replacement tuple.  It requires the original generation and exact old pair.
func (b *Barrier) OldAccessTerminal(token Token, tuple AccessTuple, kind OldTerminalKind) []Action {
	if b.terminal() || !b.owns(token, b.oldGeneration) || !b.old.Exact(tuple) {
		if !b.old.Exact(tuple) {
			b.ignoredCallbacks++
		}
		return nil
	}
	if kind != OldTerminalReleaseComplete && kind != OldTerminalPartialReset && kind != OldTerminalUnknownID {
		b.ignoredCallbacks++
		return nil
	}
	if b.phase != PhaseReleaseAccessBearers && b.phase != PhaseWaitOldS1Terminal {
		b.ignoredCallbacks++
		return nil
	}
	b.oldTerminalSeen = true
	if b.phase == PhaseReleaseAccessBearers {
		return nil
	}
	return b.bindAndSendICS()
}

func (b *Barrier) bindAndSendICS() []Action {
	b.phase = PhaseWaitReplacementICS
	return b.emit(
		Action{Kind: ActionBindReplacement, Token: b.newToken(), Tuple: b.replacement},
		Action{Kind: ActionSendResumeICS, Token: b.newToken(), Tuple: b.replacement},
	)
}

// OldReleaseTimeout is fail-closed.  RABR may already have removed SGW
// forwarding, so neither retaining the old path nor assuming it was released
// is safe without an explicit all-PDN teardown/recovery policy.
func (b *Barrier) OldReleaseTimeout(token Token) []Action {
	if b.phase != PhaseWaitOldS1Terminal || !b.owns(token, b.oldGeneration) {
		return nil
	}
	return b.fail("old S1 connection was not positively terminated")
}

func (b *Barrier) ICSResult(token Token, tuple AccessTuple, accepted bool) []Action {
	if b.phase != PhaseWaitReplacementICS || !b.owns(token, b.newGeneration) || !b.replacement.Exact(tuple) {
		if !b.replacement.Exact(tuple) {
			b.ignoredCallbacks++
		}
		return nil
	}
	if !accepted {
		return b.fail("replacement ICS failed")
	}
	if len(b.sessionOrder) == 0 {
		b.phase = PhaseComplete
		return nil
	}
	b.phase = PhaseModifyBearerForward
	actions := make([]Action, 0, len(b.sessionOrder))
	for _, session := range b.sessionOrder {
		actions = append(actions, Action{Kind: ActionMBRForward, Token: b.newToken(), Tuple: b.replacement, SessionKey: session})
	}
	return b.emit(actions...)
}

func (b *Barrier) MBRResult(token Token, session string, accepted bool) []Action {
	if b.phase != PhaseModifyBearerForward || !b.owns(token, b.newGeneration) {
		return nil
	}
	state, ok := b.mbr[session]
	if !ok || state != callbackPending {
		b.ignoredCallbacks++
		return nil
	}
	if !accepted {
		b.mbr[session] = callbackFailed
		return b.fail("MBR FORW was not accepted for " + session)
	}
	b.mbr[session] = callbackAccepted
	for _, key := range b.sessionOrder {
		if b.mbr[key] != callbackAccepted {
			return nil
		}
	}
	b.phase = PhaseComplete
	return nil
}

func (b *Barrier) DuplicateInitialUE(token Token, candidate AccessTuple, fingerprint string) []Action {
	if b.terminal() || !b.owns(token, b.oldGeneration) || !candidate.Complete() {
		return nil
	}
	if b.temp.SameInitialUE(candidate) && fingerprint == b.requestFingerprint {
		return b.emit(Action{Kind: ActionDiscardDuplicateTemp, Token: b.oldToken(), Tuple: candidate})
	}
	return b.emit(
		Action{Kind: ActionRejectCompetingTemp, Token: b.oldToken(), Tuple: candidate},
		Action{Kind: ActionReleaseCompetingTemp, Token: b.oldToken(), Tuple: candidate},
	)
}

func (b *Barrier) PartialReset(token Token, tuple AccessTuple) []Action {
	if b.terminal() {
		return nil
	}
	if token.BindingGeneration == b.oldGeneration && b.old.Exact(tuple) {
		return b.OldAccessTerminal(token, tuple, OldTerminalPartialReset)
	}
	if token.TransactionID == b.id &&
		((token.BindingGeneration == b.oldGeneration && b.temp.Exact(tuple)) ||
			(token.BindingGeneration == b.newGeneration && b.replacement.Exact(tuple))) {
		return b.fail("pending replacement access was reset")
	}
	b.ignoredCallbacks++
	return nil
}

func (b *Barrier) AssociationDisconnect(token Token, remote string) []Action {
	if b.terminal() || token.TransactionID != b.id ||
		(token.BindingGeneration != b.oldGeneration && token.BindingGeneration != b.newGeneration) ||
		remote != b.old.Remote {
		b.ignoredCallbacks++
		return nil
	}
	return b.fail("shared SCTP association disconnected")
}

func (b *Barrier) DDN(session string) []Action {
	if b.phase == PhaseComplete {
		return nil
	}
	return b.emit(Action{Kind: ActionDDNSystemFailure, Token: b.oldToken(), SessionKey: session, Cause: GTPv2CauseSystemFailure})
}

func (b *Barrier) fail(reason string) []Action {
	if b.phase == PhaseTerminalFault {
		return nil
	}
	b.phase = PhaseTerminalFault
	b.faultReason = reason
	return b.emit(Action{Kind: ActionRaiseTerminalFault, Reason: reason})
}
