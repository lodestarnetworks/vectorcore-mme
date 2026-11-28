// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package uecontext manages the per-UE EMM state machine and security context.
package uecontext

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/plmn"
)

// HandoverBearer records the target S1-U endpoint admitted by the target radio.
type UnsettledHandoverTarget struct {
	Epoch    uint64
	ENBID    uint32
	HasENBID bool
}

type HandoverSessionOwner struct {
	EBI                uint8
	SGWPeer            string
	SGWTEID, LocalTEID uint32
	SessionGeneration  uint64
}

type HandoverBearer struct {
	EBI  uint8
	TEID uint32
	IP   net.IP
}

type S1BindingState uint8

// SMSRegistrationState is per UE: enabling SGd at node level does not
// register every subscriber for SMS in MME.
type SMSRegistrationState string

// SGsUEState is the per-UE SGs association state (TS 29.118 §4.3.3). It is
// independent of EMMState/ECMState and of SMSRegistrationState: SGs covers
// CS Fallback and/or SMS over SGs, SMSRegistrationState covers SMS over
// SGd, and a UE can be registered on neither, either, or (when both
// interfaces are enabled) both at once - sms.preferred_transport picks
// between them for outbound MO SMS. A VLR-side rejection (or an SGs LU
// timing out) only ever moves this state back to SGsUENull; it must never
// fail or roll back the EPS attach/TAU that triggered it.
type SGsUEState string

const (
	SGsUENull              SGsUEState = "SGs-NULL"
	SGsUELAUpdateRequested SGsUEState = "LA-UPDATE-REQUESTED"
	SGsUEAssociated        SGsUEState = "SGs-ASSOCIATED"
)

// LogicalPGWInterface reserves the S5/S8 decision for the roaming integration
// phase. Phase 1 does not use it to select a gateway or create a session.
type LogicalPGWInterface string

const (
	LogicalPGWInterfaceS5 LogicalPGWInterface = "S5"
	LogicalPGWInterfaceS8 LogicalPGWInterface = "S8"
)

// RoamingState is a future integration boundary. Its fields are intentionally
// not populated by current attach, S6a, or S11 paths.
type RoamingState struct {
	HPLMN                 plmn.PLMN
	ServingPLMN           plmn.PLMN
	ServingTAI            *emm.TAI
	IsRoaming             bool
	RoamingAllowed        bool
	RoamingDecisionSource string
	SelectedHSSRealm      string
	SelectedHSSHost       string
	HSSRealmSource        string // "configured" or "generated"; home uses "local"
	LogicalPGWInterface   LogicalPGWInterface
}

const (
	SMSRegistrationNotRequested SMSRegistrationState = "not-requested"
	SMSRegistrationPending      SMSRegistrationState = "pending"
	SMSRegistrationRegistered   SMSRegistrationState = "registered"
	SMSRegistrationRejected     SMSRegistrationState = "rejected"
	SMSRegistrationRemoved      SMSRegistrationState = "removed"
)

const (
	S1BindingReleased S1BindingState = iota
	S1BindingActive
	S1BindingReleasePending
)

func (s S1BindingState) String() string {
	switch s {
	case S1BindingReleased:
		return "S1_RELEASED"
	case S1BindingActive:
		return "S1_ACTIVE"
	case S1BindingReleasePending:
		return "S1_RELEASE_PENDING"
	default:
		return "S1_UNKNOWN"
	}
}

type DDNPagingStatus string

const (
	DDNPagingPending          DDNPagingStatus = "pending"
	DDNPagingPagingSent       DDNPagingStatus = "paging-sent"
	DDNPagingServiceRequest   DDNPagingStatus = "service-request-received"
	DDNPagingResumeInProgress DDNPagingStatus = "resume-in-progress"
	DDNPagingCompleted        DDNPagingStatus = "completed"
	DDNPagingTimedOut         DDNPagingStatus = "timed-out"
	DDNPagingFailed           DDNPagingStatus = "failed"
)

// SGsPagingContext tracks one outstanding SGsAP-PAGING-REQUEST from the VLR
// until it is completed by an SGsAP-SERVICE-REQUEST (TS 29.118 §5.1.3).
type SGsPagingContext struct {
	VLRName          string
	ServiceIndicator uint8 // sgsap.ServiceIndicator value: 1=CS call, 2=SMS
	StartedAt        time.Time
}

// SGsPendingDetachAccept holds an already-encoded (integrity-protected and
// ciphered) Detach Accept, held back while the MME waits for an
// SGsAP-IMSI-DETACH-ACK before confirming an IMSI or combined EPS/IMSI
// detach to the UE (TS 29.118 §5.5.2.2).
type SGsPendingDetachAccept struct {
	MMEUEID           uint32
	ENBUEID           uint32
	ENBAddr           string
	AssociationEpoch  uint64
	BindingGeneration uint64
	Generation        uint64
	DLNASCount        uint32
	Payload           []byte
}

type DDNPagingTransaction struct {
	ID         string
	Generation uint64
	// SourcePeer is the transport source of the triggering DDN and remains the
	// destination of its triggered DDN Ack. FailureIndicationPeer is owned
	// separately because TS 29.274 permits Sender F-TEID to advertise a
	// different SGW control-plane address for a later Failure Indication.
	SourcePeer            string
	FailureIndicationPeer string
	MMEControlTEID        uint32
	// SGWControlTEID is the exact remote S11 control-plane receiver TEID used
	// for DDN acknowledgements and any later Failure Indication. It is never
	// inferred from the inbound header, whose TEID belongs to this MME.
	SGWControlTEID     uint32
	OriginalSequence   uint32
	InitialBearerEBI   uint8
	ARPRaw             uint8
	FirstDDNAt         time.Time
	LastDDNAt          time.Time
	PagingAttemptCount uint8
	LastPagingAt       time.Time
	Status             DDNPagingStatus
	BindingGeneration  uint64
	LastAckCause       uint8
	FailureCause       uint8
	FailureReason      string
	AckAccepted        bool
	// AckDispatchOperations counts exact Request-Accepted DDN Ack submissions
	// currently in flight for this wake. A failed submission may terminalise an
	// unaccepted deferred wake only after every concurrently admitted Ack has
	// completed; one successful submission wins monotonically.
	AckDispatchOperations uint32
	// ServiceRequestAccepted is monotonic for this paging generation. Access
	// retirement may move Status back to pending/deferred, but it must never
	// make a later failure look like paging no-response after the UE answered.
	ServiceRequestAccepted     bool
	FailureIndicationAttempted bool
	FailureIndicationSent      bool
	FailureIndicationCause     uint8
	FailureIndicationSequence  uint32
	JoinedBearers              map[uint8]struct{}
	DedupKeys                  map[string]time.Time
	// WakeDeferred is set when an exact DDN arrives behind the authenticated
	// S1 break-before-make or disconnect RABR barrier. The MME accepts and owns
	// this wake through proven idle convergence so delivery never depends on an
	// SGW retry while the old access path is being retired.
	WakeDeferred bool
	// Timer generations make stopped-but-runnable callbacks exact owners. A
	// callback from an older wake or arm can never stop/rearm/fail the current
	// transaction, even after the 24-bit S11 sequence wraps and the wire tuple
	// is reused.
	RetryTimerGeneration   uint64
	TimeoutTimerGeneration uint64
	RetryTimerActive       bool
	TimeoutTimerActive     bool
}

type RABRSessionResult string

const (
	RABRSessionPending               RABRSessionResult = "pending"
	RABRSessionAccepted              RABRSessionResult = "accepted"
	RABRSessionContextNotFound       RABRSessionResult = "context-not-found"
	RABRSessionTimedOut              RABRSessionResult = "timed-out"
	RABRSessionLocalValidationFailed RABRSessionResult = "local-validation-failed"
	RABRSessionPeerError             RABRSessionResult = "peer-error"
)

type S1ReleaseRABRSession struct {
	Key                        string
	APN                        string
	DefaultEBI                 uint8
	MMES11TEID                 uint32
	SGWS11TEID                 uint32
	SGWS11Addr                 string
	SessionState               string
	LastSuccessfulS11Procedure string
	Sequence                   uint32
	SentAt                     time.Time
	ResponseAt                 time.Time
	ResponseHeaderTEID         uint32
	Cause                      uint8
	Result                     RABRSessionResult
}

type S1ReleaseRABRTransaction struct {
	// The exact access owner and transaction ID survive until its matching
	// Release Complete; delayed results/timers cannot settle a later cycle.
	BindingGeneration uint64
	ENBAddr           string
	AssociationEpoch  uint64
	ENBUEID           uint32
	ID                string
	StartedAt         time.Time
	ReleaseCause      string
	CommandSent       bool
	PolicyApplied     string
	Sessions          map[string]*S1ReleaseRABRSession
}

// ObsoleteS1BindingRelease records a replaced logical S1 connection while a
// newer binding is authoritative. Several of these can be outstanding for the
// same UE at once — a UE that reconnects faster than the eNB acknowledges a
// prior release leaves each superseded binding pending its own Release
// Complete. None of them may ever drive ECM/RABR state for the replacement
// binding.
type ObsoleteS1BindingRelease struct {
	MMEUES1APID       uint32
	ENBS1APID         uint32
	ENBAddr           string
	AssociationEpoch  uint64
	BindingGeneration uint64
	CleanupGeneration uint64
	Deadline          time.Time
}

// AttachEMMInformationDeliveryState tracks the runtime-only, one-shot
// operator-name delivery associated with an Attach (or a context recovered
// after an MME restart). It is deliberately separate from the configured
// send-after-TAU behaviour, which may send EMM Information more than once.
type AttachEMMInformationDeliveryState uint8

const (
	AttachEMMInformationNone AttachEMMInformationDeliveryState = iota
	AttachEMMInformationPending
	AttachEMMInformationSending
	AttachEMMInformationSent
	AttachEMMInformationTerminal
)

// Context holds all runtime state for a single attached UE.
// It is protected by mu; all fields must be accessed under mu.
type Context struct {
	mu sync.Mutex
	// invariantGeneration is bound by Manager before this Context is published.
	// Every public Context unlock advances the shared generation while the
	// mutation lock is still held.  Counts-only runtime snapshots use the
	// private raw lock below, so ordinary state transitions are visible to a
	// bounded seqlock sample without making the snapshot itself look like a
	// mutation.
	invariantGeneration *atomic.Uint64
	// managerLifetimeEpoch is assigned exactly once by Manager.Allocate before
	// the Context is published.  It provides an immutable precedence token for
	// secondary IMSI/GUTI ownership: a delayed publisher or remover belonging
	// to an older Context must never overwrite a newer authenticated owner.
	managerLifetimeEpoch uint64
	// ulNASMu serialises security verification and UL NAS COUNT publication.
	// It is deliberately distinct from mu: callers release it before dispatching
	// decoded NAS into procedures which may take mu, perform network I/O, or
	// remove the context from Manager.
	ulNASMu sync.Mutex

	// S1AP identifiers
	// S1ProcedureDispatchMu is the final, per-UE ordering point for
	// connectionless paging/DDN transmission and Reset publication.  Callers
	// may take replacementMu -> Context.mu only after acquiring this mutex;
	// they must never wait for this mutex while either of those locks is held.
	// This lets a Reset which wins the mutex publish its gate and invalidate
	// paging generations before a previously admitted callback can transmit.
	S1ProcedureDispatchMu sync.Mutex
	MMEUES1APID           uint32
	ENBS1APID             uint32
	ENBGlobalID           string // serialised GlobalENBID
	S1AssociationEpoch    uint64
	S1BindingGeneration   uint64
	S1BindingState        S1BindingState
	ObsoleteS1Releases    []*ObsoleteS1BindingRelease
	// S1PathSwitchPending serialises an asynchronous X2 Path Switch MBR with
	// logical-S1 replacement. The associated generation is immutable until the
	// MBR callback either commits or fails.
	S1PathSwitchPending           bool
	S1PathSwitchFromS1Handover    bool
	S1PathSwitchGeneration        uint64
	S1PathSwitchBindingGeneration uint64
	S1PathSwitchRemote            string
	S1PathSwitchAssociationEpoch  uint64
	S1PathSwitchENBID             uint32
	// S1DDNDispatchOperations counts DDN decision/transmit callbacks admitted
	// for this exact lifetime. Replacement reservation requires it to be zero.
	// A count, rather than a boolean, is required because distinct fresh DDNs
	// can join the same paging transaction concurrently; the first completion
	// must not reopen the replacement gate while another callback still owns
	// its S11/Paging decision.
	S1DDNDispatchOperations uint32
	// S1AssociationOperations counts admitted callbacks for the exact current
	// tuple. Replacement reservation and callback admission both update it under
	// the server's replacementMu -> Context lock order, eliminating the
	// validate/unlock/mutate window without holding either lock over I/O.
	S1AssociationOperations uint32
	// S1InitialUEOwnerPending makes an authenticated InitialUE transfer
	// exclusive while it validates and publishes a new authoritative tuple.
	// Old-tuple callbacks cannot admit between security verification and commit.
	S1InitialUEOwnerPending bool
	// S1TerminalRemovalPending transfers a terminal Remove requested by an
	// admitted callback to its release function. This lets the callback hold a
	// non-cancellable Manager operation lease without self-deadlocking when a
	// verified Detach or terminal protocol branch removes its own context.
	S1TerminalRemovalPending bool
	// S1TerminalNetworkDetachPending requests S1/S11 terminal cleanup only
	// after every already-admitted S1 operation has left. It is consumed by the
	// operation release path immediately before Manager index removal.
	S1TerminalNetworkDetachPending bool
	// A UE-originated NAS Detach first closes admission, drains callbacks which
	// were already admitted, performs its bounded terminal signalling, and then
	// keeps the exact S1 tuple solely for UE Context Release Complete.  The
	// quiesce channel is runtime-only and closed once the detach operation is the
	// only remaining S1 owner.
	S1TerminalAwaitReleaseComplete bool
	S1TerminalS11CleanupCompleted  bool
	S1TerminalQuiesce              chan struct{}
	S1TerminalQuiesceSignalled     bool
	// An association disconnect closes epoch-wide admission before walking UEs,
	// then waits for operations already admitted on this Context to publish or
	// roll back their bounded result. These runtime-only fields let the last
	// operation wake that exact disconnect owner without polling.
	S1DisconnectPending          bool
	S1DisconnectRemote           string
	S1DisconnectAssociationEpoch uint64
	S1DisconnectQuiesce          chan struct{}
	S1DisconnectQuiesceSignalled bool
	// S1ResetPending publishes an exact Reset ahead of callbacks which have not
	// yet reached their final action, and orders cleanup behind callbacks that
	// already won admission. While set, no new UE-associated operation or
	// logical-S1 replacement may start. Reset Acknowledge is withheld until the
	// last admitted callback has left and the S1 resources/IDs are released.
	S1ResetPending           bool
	S1ResetRemote            string
	S1ResetAssociationEpoch  uint64
	S1ResetMMEID             uint32
	S1ResetENBID             uint32
	S1ResetENBIDUnknown      bool
	S1ResetOtherENBIDUnknown bool
	S1ResetReason            string
	// An X2 handover has two radio endpoints. Keep the other exact tuple until
	// Reset cleanup completes, including after RABR clears the serving tuple.
	S1ResetOtherRemote           string
	S1ResetOtherAssociationEpoch uint64
	S1ResetOtherENBID            uint32
	// S1ResetDone is closed after the ordered Reset has aborted older
	// procedures, released the exact S1 resources/IDs, and completed its
	// bounded local cleanup.  It allows the association handler to emit Reset
	// Acknowledge only after those protocol-mandated side effects.
	S1ResetDone          chan struct{}
	S1ResetDoneSignalled bool
	// AttachAttemptGeneration is incremented for every new Attach Request and
	// never reused within this Context. Async S6a/S11 results must own the exact
	// attempt rather than relying on MMEUES1APID alone.
	AttachAttemptGeneration uint64

	// S1 release in progress for the previous access context. Kept separate
	// from the current ENBS1APID so a fast Service Request can rebind the UE
	// before the old UE Context Release Complete arrives.
	S1ReleasePending          bool
	S1ReleaseENBID            uint32
	S1ReleaseENBAddr          string
	S1ReleaseAssociationEpoch uint64
	S1ReleaseGeneration       uint64
	S1ReleaseCauseGroup       uint8
	S1ReleaseCauseValue       uint8
	// IdleTAUReleaseAfterComplete defers release of an InitialUE-originated,
	// inactive TAU connection while a GUTI reallocation waits for TAU Complete.
	IdleTAUReleaseAfterComplete bool

	// Identity
	IMSI   string
	IMEI   string
	IMEISV string
	// PendingIdentityType records why an Identity Request was sent. It keeps
	// an equipment response from ever being mistaken for an IMSI.
	PendingIdentityType uint8

	// Roaming is reserved state for the later atomic identity/S6a integration.
	Roaming RoamingState

	// Runtime-only SMS state. Transactions and timers are never restored after
	// restart; normal S6a registration refresh establishes availability again.
	SMSRegistrationState SMSRegistrationState
	SMSRegistrationCause string
	SMSRegistrationAt    time.Time

	// Runtime-only SGs association state (TS 29.118 §4.3.3). Never restored
	// after restart: an SGs-ASSOCIATED UE re-establishes the association via
	// its next combined TAU, the same recovery model already used for
	// SMSRegistrationState. SGsVLRName/SGsLAI identify which configured VLR
	// and LAI the association belongs to; SGsRejectCause/SGsRejectAt record
	// the last VLR-side rejection for diagnostics without ever affecting the
	// EPS attach/TAU outcome.
	SGsState                    SGsUEState
	SGsVLRName                  string
	SGsLAI                      *emm.LAI
	SGsRejectCause              uint8
	SGsRejectAt                 time.Time
	SGsAssociatedAt             time.Time
	SGsLocationUpdateGeneration uint64
	// SGsVLRGeneration binds every UE-level SGs owner to one exact VLR
	// association/reset epoch.  A VLR loss or Reset advances the server-owned
	// epoch before invalidating UE state, so a callback from the prior
	// association cannot complete a later TMSI reallocation.
	SGsVLRGeneration            uint64
	SGsTMSICompletionGeneration uint64
	SGsTMSICompletionDispatch   bool

	// GUTI
	GUTI *emm.GUTI

	// TAU Accept completion state. TS 24.301 requires TAU Complete when the
	// Accept carries a new GUTI, a new TMSI, or both. The generic completion
	// owner retains plaintext NAS for fresh-COUNT T3450 retransmission; the
	// optional GUTI owner keeps both identities resolvable until completion.
	TAUCompletePending    bool
	TAUCompleteGeneration uint64
	// TAUCompleteTimerGeneration identifies one exact T3450 arm. Explicit
	// identical-request re-arm and every successful expiry retransmission
	// advance it, so a callback which already started before Stop cannot act on
	// the still-live TAU completion procedure.
	TAUCompleteTimerGeneration uint64
	TAUCompleteRetry           int
	TAUCompleteStartedAt       time.Time
	PendingTAURequestHash      [32]byte
	PendingTAURequestSet       bool
	PendingTAUAcceptNAS        []byte

	// Optional GUTI reallocation state owned by the TAU completion above.
	PendingOldGUTI        *emm.GUTI
	PendingGUTI           *emm.GUTI
	GUTIReallocPending    bool
	GUTIReallocGeneration uint64
	GUTIReallocRetry      int
	GUTIReallocStartedAt  time.Time

	// EMM state
	EMMState emm.EMMState
	ECMState emm.ECMState

	// Security context
	KASME   []byte
	KNASint []byte
	KNASenc []byte
	IntAlg  uint8 // selected EIA (0,1,2)
	EncAlg  uint8 // selected EEA (0,1,2)
	NASKSI  uint8 // 0..6 valid, 7 means "no key available"

	// NAS COUNTs
	ULNASCount security.NASCount
	DLNASCount security.NASCount

	// Access-stratum security context snapshot used for the next resume ICS.
	// KeNB must remain tied to the UL NAS COUNT that triggered the resume.
	KeNB                   []byte
	KeNBULCount            uint32
	KeNBSnapshotGeneration uint64

	// UE network capability (raw bytes from Attach Request)
	UENetworkCapability []byte
	MSNetworkCapability []byte
	AttachType          uint8
	// RequestedSMSOnly is transient: true when the UE's Attach Request
	// included Additional Update Type = "SMS only" (TS 24.301 §9.9.3.0B).
	// TAU carries this through the request directly instead of storing it
	// here, since (unlike Attach Accept) TAU Accept is built and sent
	// synchronously in the same call chain that decodes the TAU Request.
	RequestedSMSOnly bool

	// UE radio capability (raw S1AP UERadioCapability OCTET STRING).
	UERadioCapability []byte

	// Original unprotected Attach Request NAS PDU, as received in S1AP NAS-PDU.
	InitialAttachRequestNAS []byte
	// UntrustedProtectedAttach marks an integrity-only InitialUE Attach whose
	// visible plaintext was used only to start identity/full AKA. Its old MAC,
	// identity, security keys and COUNT were never trusted.
	UntrustedProtectedAttach bool

	// Last protected downlink NAS message name, for correlating EMM Status reports.
	LastDownlinkNASMessage string

	// Runtime-only one-shot delivery state for the configured EMM Information
	// sent after Attach. Recovered contexts are marked pending so the first safe
	// S1-connected NAS event can deliver the operator name without requiring a
	// fresh Attach. Terminal means the configured message deliberately had no
	// deliverable content (for example, the feature was disabled or invalid).
	AttachEMMInformationState   AttachEMMInformationDeliveryState
	AttachEMMInformationTrigger string

	// Temporary identity candidate from an unverified Attach Request GUTI.
	// This is diagnostic/collision state only; it is not confirmed identity.
	CandidateGUTI string
	CandidateIMSI string

	// Authentication challenge in flight
	RAND []byte
	XRES []byte
	AUTN []byte
	// At most one resynchronization per authentication procedure (TS 24.301
	// 5.4.2.7 e, note 3). This is volatile procedure state, not USIM SQN state.
	AuthResyncAttempts uint8
	// A temporary AKA procedure cannot publish recovery state by claimed IMSI.
	// Only a verified RES clears this gate; recovered registered contexts default false.
	AuthChallengeUnconfirmed bool

	// Last known TAI
	TAI *emm.TAI
	// IsNBIoT reports whether TAI is configured as NB-IoT-designated (TS
	// 23.401: a Tracking Area never mixes WB-E-UTRAN and NB-IoT cells). Set
	// alongside TAI in applyS1APLocationToUELocked; used to gate
	// Access-Restriction-Data bit 6 (NB-IoT Not Allowed) enforcement.
	IsNBIoT bool
	// LTEMIndicated reports whether the eNB has signalled the LTE-M
	// Indication IE (TS 36.413 §9.2.1.135) for this UE, i.e. it indicated
	// Category M1/M2. Unlike IsNBIoT, this is not known at Initial UE Message
	// time — it only arrives via a later UE Capability Info Indication
	// message, so callers must not assume it is populated at attach time.
	LTEMIndicated bool
	// UECapabilityReported reports whether a UE Capability Info Indication
	// message has been received at all for this UE. The LTE-M Indication IE
	// is presence-based with no corresponding "not LTE-M" signal (TS 36.413
	// §9.2.1.135), so LTEMIndicated==false is ambiguous between "confirmed
	// not LTE-M" and "not yet reported" on its own. Only once
	// UECapabilityReported is true does LTEMIndicated==false become positive
	// evidence — see WBEUTRANExceptLTEMNotAllowed enforcement.
	UECapabilityReported bool

	// ECGI from Initial UE Message (for ULI IE in GTPv2 CSR)
	ECGIPLMN [3]byte
	ECGIECI  uint32 // 28-bit E-UTRAN Cell Identifier

	// Subscription data (from HSS via S6a ULR/ULA, and kept current via IDR)
	MSISDN                        string
	APN                           string
	UEAMBRDown                    uint32
	UEAMBRUp                      uint32
	SubscriberAPNs                []string
	SubscriberAPNConfigs          map[string]SubscriberAPNConfig
	AccessRestrictionData         gateway.AccessRestrictionData
	NetworkAccessMode             gateway.NetworkAccessMode
	SubscribedPeriodicRAUTAUTimer uint32
	// EffectiveT3412Seconds is the decoded timer value most recently selected
	// for this UE's Attach/TAU Accept. Reachability must use this exact
	// quantized, subscriber/roaming-aware value rather than the local default.
	EffectiveT3412Seconds           uint32
	SubscriberStatus                gateway.SubscriberStatus
	OperatorDeterminedBarring       gateway.OperatorDeterminedBarring
	RATFrequencySelectionPriorityID uint32
	SubscriberAPNOIReplacement      string
	MPSPriority                     gateway.MPSPriority
	RegionalSubscriptionZoneCodes   [][]byte

	LastReleaseCause string

	// Attach flow sub-step (0=none; see AttachStep* constants)
	AttachStep            uint8
	S6aAIRGeneration      uint64 // exact asynchronous AIR/AIA request generation
	S6aULRGeneration      uint64 // exact asynchronous ULR/ULA request generation
	S13RequestGeneration  uint64 // exact asynchronous ECR/ECA request generation
	PDNRequestPTI         uint8  // PTI from ESM PDN Connectivity Request
	ESMContainer          []byte
	PDNRequest            []byte
	PCO                   []byte // UE-requested PCO from PDN Connectivity Request
	PGWPCO                []byte // P-GW returned PCO from Create Session Response
	InitialESMInformation *InitialAttachESMInformation

	// S11 GTPv2-C bearer state (populated after CSRsp)
	LocalS11TEID              uint32
	SGWAddress                string
	SGWC_TEID                 uint32
	SGWC_IP                   net.IP
	SGWU_TEID                 uint32
	SGWU_IP                   net.IP
	ENBU_TEID                 uint32 // from ICS Response
	ENBU_IP                   net.IP
	DefaultEBI                uint8
	UEIPv4                    net.IP
	UEIPv6                    net.IP
	IPv6PrefixLength          uint8
	NetworkPDNType            uint8
	PDNs                      map[string]*PDNContext
	PendingPDN                *PDNContext
	DedicatedBearers          map[uint8]*DedicatedBearerContext
	PendingBearerTransactions map[string]*DedicatedBearerTransaction
	PendingERABProcedures     map[string]*PendingERABProcedure
	EBIReservations           map[uint8]EBIReservation

	// Handover security state (TS 33.401 §7.2.8)
	NH  []byte // 32-byte Next Hop key; nil until first ICS sent
	NCC uint8  // Next hop Chaining Counter 0..7

	// Short debug watch after successful ICS to catch post-restore mutations.
	PostICSDebugUntil      time.Time
	PostICSDebugGeneration uint64

	// S1 handover state (transient, not persisted to DB)
	HOState                    HOState
	HOGeneration               uint64
	HOSrcENBAddr               string // source eNB remote addr (preserved during HO)
	HOSrcENBS1APID             uint32 // source eNB UE S1AP ID (preserved during HO)
	HOSrcAssociationEpoch      uint64
	HOSrcBindingGeneration     uint64
	HOTargetENBAddr            string
	HOTargetAssociationEpoch   uint64
	HOTargetENBUEID            uint32
	HOTargetENBU_TEID          uint32 // from E-RABAdmittedList
	HOTargetENBU_IP            net.IP
	HOTargetTAI                emm.TAI
	HOTargetGlobalID           string
	HORequestedEBIs            uint16
	HOAdmitted                 []HandoverBearer
	HOReleaseTargetReservation func()
	HORequestBearerList        []byte
	HORequestSessionOwners     []HandoverSessionOwner
	// A timed-out or cancelled preparation has no on-wire generation.
	// Retrying the same target on that association could accept its late reply.
	HOUnsettledTargets         map[string]UnsettledHandoverTarget
	HOReleasedTargets          map[string]UnsettledHandoverTarget
	HOReleaseCommandGeneration *uint64
	HOSrcToTgtContainer        []byte // forwarded opaquely to target eNB

	// S10 inter-MME TAU transient state (cleared after Context Acknowledge is sent)
	S10OldMMEAddr string // old MME UDP addr ("ip:port") for sending Context Acknowledge
	S10OldMMETEID uint32 // old MME's S10 local TEID (goes in CTX-Ack header)

	// Paging state
	PagingAttempts uint8 // 0 = not paging; >0 = paging cycle active
	PagingCNDomain uint8 // CN Domain sent in the S1AP Paging PDU: 0=ps, 1=cs
	// PagingGeneration makes every generic T3413 callback belong to one exact
	// page cycle. GenericPagingActive distinguishes that owner from the DDN
	// paging transaction which intentionally shares PagingAttempts.
	PagingGeneration        uint64
	GenericPagingActive     bool
	DDNPaging               *DDNPagingTransaction
	NextDDNPagingGeneration uint64
	DefaultPagingDRX        uint8
	S1ReleaseRABR           *S1ReleaseRABRTransaction

	// SGsPendingPaging records an outstanding SGsAP-PAGING-REQUEST from the
	// VLR (TS 29.118 §5.1) while the MME pages the UE or waits for an
	// already-connected UE's SGsAP-SERVICE-REQUEST. ServiceIndicator mirrors
	// sgsap.ServiceIndicator's numeric value; this package intentionally
	// does not import internal/sgsap.
	SGsPendingPaging *SGsPagingContext

	// SGsPendingDetachAccept holds a Detach Accept withheld pending
	// SGsAP-IMSI-DETACH-ACK; see the type's doc comment.
	SGsPendingDetachAccept      *SGsPendingDetachAccept
	SGsDeferredDetachGeneration uint64

	// SGsPendingNewTMSI holds a VLR-assigned TMSI (from SGsAP-LOCATION-
	// UPDATE-ACCEPT's optional Mobile identity IE) awaiting relay to the UE
	// via the next Attach/TAU Accept (TS 29.118 §5.2.2.3). Once included in
	// an outgoing Accept it moves to SGsSentNewTMSI, which
	// completeSGsTMSIReallocation clears once SGsAP-TMSI-REALLOCATION-
	// COMPLETE has been sent for it.
	SGsPendingNewTMSI *uint32
	SGsSentNewTMSI    *uint32

	// Active timers
	timers map[string]*time.Timer

	// MME-side reachability state. These fields are protected by mu; generations
	// make a queued time.AfterFunc harmless after refresh, removal, or ID reuse.
	ReachabilityState                string
	MobileReachableGeneration        uint64
	MobileReachableDeadline          time.Time
	MobileReachableTimerActive       bool
	ImplicitDetachGeneration         uint64
	ImplicitDetachDeadline           time.Time
	ImplicitDetachTimerActive        bool
	LastReachabilityRefresh          time.Time
	LastReachabilityReason           string
	ImplicitDetachCleanupStarted     bool
	ImplicitDetachCleanupGeneration  uint64
	ImplicitDetachCleanupDeadline    time.Time
	ImplicitDetachCleanupTimerActive bool
	// DeleteSessionGeneration is a monotonic owner generation for locally
	// originated S11 Delete Session transactions. It prevents a late callback
	// from cleaning a newer PDN which reuses the same linked EBI.
	DeleteSessionGeneration uint64

	// Created / last updated
	CreatedAt time.Time
	UpdatedAt time.Time

	// S1DDNDrained is runtime-only, like S1TerminalQuiesce. A UE Context
	// Release Complete that finds a DDN operation in flight creates it and
	// waits; the operation finish that leaves no DDN dispatch in flight
	// closes and clears it. Kept last so earlier field offsets are unchanged.
	S1DDNDrained chan struct{}
	// S1OperationsDrained is runtime-only. A DDN for an exact S11 session that
	// finds an unrelated S1 operation in flight creates it and waits; the
	// operation finish that leaves only DDN operations closes and clears it.
	S1OperationsDrained chan struct{}
}

// LockULNASReservation starts one atomic verify-and-publish section for an
// uplink NAS COUNT. It must never be held across EMM/ESM procedure dispatch.
func (c *Context) LockULNASReservation() { c.ulNASMu.Lock() }

// UnlockULNASReservation ends a verify-and-publish section.
func (c *Context) UnlockULNASReservation() { c.ulNASMu.Unlock() }

// InitialAttachESMInformation is separate from PendingPDN: its response must
// resume the initial CSR and embedded Attach Accept, never a standalone bearer.
type InitialAttachESMInformation struct {
	PTI               uint8
	RequestedAPN      string
	AttachGeneration  uint64
	BindingGeneration uint64
	AssociationEpoch  uint64
	TimerGeneration   uint64
	Attempts          uint8
}

type SubscriberAPNConfig struct {
	ContextIdentifier       uint32
	ServiceSelection        string
	MIPHomeAgentAddress     net.IP
	MIPHomeAgentHost        string
	APNOIReplacement        string
	PDNGWAllocationType     *int32
	VPLMNAddressAllowed     bool
	PDNType                 uint8
	PDNTypePolicy           uint8
	QCI                     uint8
	ARPPriority             uint8
	PreemptionCapability    bool
	PreemptionVulnerability bool
	APNAMBRDown             uint32
	APNAMBRUp               uint32
}

type PDNContext struct {
	// IMSIPv6Allowed records the policy decision at this secondary PDN request.
	// A live policy update cannot change an in-flight or established bearer.
	IMSIPv6Allowed          bool
	APN                     string
	ConnectivityRequestType uint8
	SelectedPGW             net.IP
	// ConfirmedPGWControl is the SGW-reported S5/S8 PGW control endpoint.
	// Selection hints can predate PGW reselection and are not proof of ownership.
	ConfirmedPGWControl     net.IP
	ConfirmedPGWTEID        uint32
	ConfirmedPGWUser        net.IP // Default bearer S5/S8 user-plane endpoint at the PGW.
	ConfirmedPGWUserTEID    uint32
	APNRestriction          *uint8
	SelectionMode           *uint8
	PGWSelectionSource      string
	LogicalPGWInterface     LogicalPGWInterface
	PGWHPLMN                plmn.PLMN
	APNOIReplacement        string
	ProcedureTransactionID  uint8
	DisconnectPTI           uint8
	PDNType                 uint8
	RequestedPDNType        uint8
	SubscribedPDNType       uint8
	SubscribedPDNTypePolicy uint8
	NetworkPDNType          uint8
	DefaultEBI              uint8
	QCI                     uint8
	ARPPriority             uint8
	PreemptionCapability    bool
	PreemptionVulnerability bool
	// APN AMBR is retained with the PDN so that every access-side encoding
	// uses the same subscribed policy as the S11 Create Session request.
	APNAMBRDown  uint32
	APNAMBRUp    uint32
	LocalS11TEID uint32
	SGWAddress   string
	SGWC_TEID    uint32
	// NetworkBearerSession* is the immutable MME-side S11 ownership token
	// published by the S1AP session registry when this PDN becomes active.
	// Every PDN which shares one S11 control tunnel carries the same monotonic
	// generation and canonical peer/local-TEID key. Zero means unpublished.
	NetworkBearerSessionGeneration uint64
	NetworkBearerSessionPeer       string
	NetworkBearerSessionLocalTEID  uint32
	SGWC_IP                        net.IP
	SGWU_TEID                      uint32
	SGWU_IP                        net.IP
	ENBU_TEID                      uint32
	ENBU_IP                        net.IP
	UEIPv4                         net.IP
	UEIPv6                         net.IP
	IPv6PrefixLength               uint8
	UEPCO                          []byte
	PGWPCO                         []byte
	// InitialERABAggregationPending holds the already protected IMS default
	// bearer activation briefly while a linked Create Bearer Request can join
	// the same initial E-RAB Setup procedure.
	InitialERABAggregationPending bool
	InitialERABActivationNAS      []byte
	// InitialERABAggregationGeneration invalidates a timer callback after the
	// staged activation has been aggregated, sent as fallback, or superseded.
	InitialERABAggregationGeneration uint64
	// ActivationNAS and the T3485 fields retain the exact network-initiated
	// activation PDU until the UE accepts, rejects, or the procedure aborts.
	ActivationNAS             []byte
	ActivationPlainNAS        []byte
	ActivationRetryCount      uint8
	ActivationTimerGeneration uint64
	ActivationTimerActive     bool
	ActivationTimedOut        bool
	NASAccepted               bool
	ERABEstablished           bool
	ModifyBearerSent          bool
	ModifyBearerAccepted      bool
	ModifyBearerFailed        bool
	ModifyBearerDeferred      bool
	ModifyBearerFallbackSent  bool
	ModifyBearerRetryAttempts uint8
	// ModifyBearerGeneration owns every settle, fallback, retry, and timeout
	// callback for this PDN.  Reset, removal, or a newer MBR cycle increments
	// it before stopping timers so an already-runnable callback cannot mutate
	// or emit S11 signalling for the superseded access path.
	ModifyBearerGeneration uint64
	// ModifyBearerCorrelationID and ModifyBearerBindingGeneration are the
	// immutable local owner of an access-path Modify Bearer transaction.  They
	// prevent reordered S11 responses from being applied to another PDN (or to
	// a newer S1 binding) and let S1 replacement prove that no earlier access
	// mutation can re-enable forwarding after Release Access Bearers.
	ModifyBearerCorrelationID     string
	ModifyBearerBindingGeneration uint64
	// DeleteSessionCorrelationID/DeleteSessionGeneration identify the one
	// immutable DSR owner allowed to remove this exact PDN object.
	DeleteSessionCorrelationID string
	DeleteSessionGeneration    uint64
	DisconnectRequested        bool
	DisconnectNASAccepted      bool
	State                      string
	SessionCreatedAt           time.Time
	LastSuccessfulS11Procedure string
}

type CreateBearerState string

const (
	CreateBearerReceived       CreateBearerState = "received"
	CreateBearerWaitingForUE   CreateBearerState = "waiting_for_ue"
	CreateBearerWaitingForLink CreateBearerState = "waiting_for_linked_bearer"
	CreateBearerPaging         CreateBearerState = "paging"
	CreateBearerActivatingNAS  CreateBearerState = "activating_nas"
	CreateBearerSettingUpERAB  CreateBearerState = "setting_up_erab"
	CreateBearerWaitingResults CreateBearerState = "waiting_results"
	CreateBearerCleaningUpERAB CreateBearerState = "cleaning_up_erab"
	CreateBearerCompleted      CreateBearerState = "completed"
	CreateBearerFailed         CreateBearerState = "failed"
	CreateBearerTimedOut       CreateBearerState = "timed_out"
)

type EBIReservation struct {
	EBI           uint8
	TransactionID string
	ReservedAt    time.Time
}

type DedicatedBearerContext struct {
	TransactionID string
	RequestedEBI  uint8
	AssignedEBI   uint8
	LinkedEBI     uint8
	PTI           uint8
	// LegacyTransactionIdentifier is retained for the optional TS 24.301
	// Transaction identifier IE while this network-initiated procedure lives.
	LegacyTransactionIdentifier uint8

	QCI       uint8
	ARP       uint8
	BearerQoS []byte
	TFT       []byte
	PCO       []byte

	SGWS1UTEID uint32
	SGWS1UIP   net.IP
	ENBS1UTEID uint32
	ENBS1UIP   net.IP

	NASAccepted     bool
	NASRejected     bool
	ERABEstablished bool
	ERABFailed      bool
	// ActivationNAS is the protected NAS PDU that was actually delivered in
	// the E-RAB Setup. ActivationPlainNAS retains the procedure payload so each
	// T3485 retransmission can be freshly protected with a new DL NAS COUNT.
	ActivationNAS             []byte
	ActivationPlainNAS        []byte
	ActivationRetryCount      uint8
	ActivationTimerGeneration uint64
	ActivationTimerActive     bool
	ActivationTimedOut        bool

	State        string
	FailureCause uint8
}

// NetworkBearerNASProcedure keeps the immutable UE-facing payload of one
// SGW-initiated bearer modification.  An ECM-IDLE request may have to survive
// paging and an S1 binding-generation change before this payload is admitted
// to the new association.  Timer state is deliberately kept out of this first
// owner type; T3486/T3495 add their bounded retransmission lifecycle around
// the same immutable plaintext owner.
type NetworkBearerNASProcedure struct {
	EBI          uint8
	PlainNAS     []byte
	ERABRequired bool
}

type DedicatedBearerTransaction struct {
	ID             string
	Kind           string
	PeerAddress    string
	LocalTEID      uint32
	SequenceNum    uint32
	LinkedEBI      uint8
	EBIs           []uint8
	Fingerprint    string
	Bearers        map[uint8]*DedicatedBearerContext
	NASProcedures  map[uint8]*NetworkBearerNASProcedure
	ResponseCause  uint8
	CreateState    CreateBearerState
	State          string
	CreatedAt      time.Time
	PagingAt       time.Time
	Deadline       time.Time
	PagingAttempts uint8
	// Immutable local procedure owner. Network-triggered bearer timers and
	// delayed follow-on work must never rediscover a UE solely by a reusable
	// S11 TEID/EBI tuple.
	OwnerUE                  *Context
	OwnerMMEUEID             uint32
	OwnerS1BindingGeneration uint64
	// The S11 parent survives an ECM-IDLE paging round trip while the access
	// binding generation changes.  Keep its non-access owner immutable so a
	// resumed Create Bearer can adopt the new S1 generation only for the same
	// Manager lifetime and the same published S11 session.
	OwnerLifetimeEpoch     uint64
	OwnerPDN               *PDNContext
	OwnerSessionGeneration uint64
	OwnerSourcePeer        string
	OwnerMMES11TEID        uint32
	OwnerSGWResponseTEID   uint32
	OwnerULIPresent        bool
	OwnerULIPLMN           [3]byte
	OwnerULITAC            uint16
	OwnerULIECI            uint32
	TimeoutGeneration      uint64
	responseSent           atomic.Bool
}

func (t *DedicatedBearerTransaction) TryMarkResponseSent() bool {
	if t == nil {
		return false
	}
	return t.responseSent.CompareAndSwap(false, true)
}

type PendingERABProcedure struct {
	TransactionID       string
	ProcedureKind       string
	ExpectedEBIs        map[uint8]struct{}
	S1BindingGeneration uint64
	CreatedAt           time.Time
	Deadline            time.Time
}

// NewContext creates a new UE context with an MME UE S1AP ID.
func NewContext(mmeID uint32) *Context {
	return &Context{
		MMEUES1APID:               mmeID,
		AttachAttemptGeneration:   1,
		SMSRegistrationState:      SMSRegistrationNotRequested,
		SGsState:                  SGsUENull,
		EMMState:                  emm.StateDeregistered,
		ECMState:                  emm.ECMIdle,
		PDNs:                      make(map[string]*PDNContext),
		DedicatedBearers:          make(map[uint8]*DedicatedBearerContext),
		PendingBearerTransactions: make(map[string]*DedicatedBearerTransaction),
		PendingERABProcedures:     make(map[string]*PendingERABProcedure),
		EBIReservations:           make(map[uint8]EBIReservation),
		timers:                    make(map[string]*time.Timer),
		CreatedAt:                 time.Now(),
		UpdatedAt:                 time.Now(),
		NASKSI:                    0x07,
		ReachabilityState:         "reachable",
	}
}

// Lock acquires the context mutex.
func (c *Context) Lock() { c.mu.Lock() }

// Unlock releases the context mutex.
func (c *Context) Unlock() {
	if c.invariantGeneration != nil {
		c.invariantGeneration.Add(1)
	}
	c.mu.Unlock()
}

// S1RuntimeInvariantSnapshot is the identifiers-free portion of the S1AP
// runtime snapshot owned by one UE Context.  It intentionally contains only
// counts and booleans; subscriber, tunnel, association and sequence
// identifiers never leave this package through the OAM adapter.
type S1RuntimeInvariantSnapshot struct {
	GenericPagingCycles               int
	DDNPagingCycles                   int
	DDNWakeIntents                    int
	DDNDispatches                     int
	UEAssociationOperations           int
	UEDDNDispatchOperations           int
	InitialUEOwnerPending             int
	TerminalRemovalPending            int
	TerminalNetworkDetachPending      int
	AssociationLossBarriers           int
	S1ReleaseOperations               int
	S1ReleaseRABROperations           int
	CreateBearerOwners                int
	ERABProcedureOwners               int
	ResetGates                        int
	ActiveOperationTimers             int
	PendingTAUCompletionOwners        int
	ActiveSGsTMSICompletionDispatches int
}

// S1RuntimeInvariantSnapshot takes one internally consistent, counts-only UE
// sample without advancing the Manager mutation generation.  Production
// state writers use Lock/Unlock, so a caller can bracket a collection of these
// samples with Manager.InvariantGeneration and reject any cross-UE movement.
func (c *Context) S1RuntimeInvariantSnapshot() S1RuntimeInvariantSnapshot {
	if c == nil {
		return S1RuntimeInvariantSnapshot{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	var snapshot S1RuntimeInvariantSnapshot
	if c.GenericPagingActive {
		snapshot.GenericPagingCycles = 1
		if _, armed := c.timers[TimerT3413]; armed {
			snapshot.ActiveOperationTimers++
		}
	}
	if tx := c.DDNPaging; tx != nil {
		switch tx.Status {
		case DDNPagingCompleted, DDNPagingTimedOut, DDNPagingFailed:
		default:
			snapshot.DDNWakeIntents = 1
			if !tx.WakeDeferred {
				snapshot.DDNPagingCycles = 1
			}
		}
		snapshot.DDNDispatches = int(tx.AckDispatchOperations)
		if tx.RetryTimerActive {
			snapshot.ActiveOperationTimers++
		}
		if tx.TimeoutTimerActive {
			snapshot.ActiveOperationTimers++
		}
	}
	snapshot.UEAssociationOperations = int(c.S1AssociationOperations)
	snapshot.UEDDNDispatchOperations = int(c.S1DDNDispatchOperations)
	if c.S1InitialUEOwnerPending {
		snapshot.InitialUEOwnerPending = 1
	}
	if c.S1TerminalRemovalPending {
		snapshot.TerminalRemovalPending = 1
	}
	if c.S1TerminalNetworkDetachPending {
		snapshot.TerminalNetworkDetachPending = 1
	}
	if c.S1DisconnectPending {
		snapshot.AssociationLossBarriers = 1
	}
	if c.S1ReleasePending {
		snapshot.S1ReleaseOperations = 1
	}
	if c.S1ReleaseRABR != nil {
		snapshot.S1ReleaseRABROperations = 1
		if _, armed := c.timers["S1ReleaseRABR"]; armed {
			snapshot.ActiveOperationTimers++
		}
	}
	snapshot.CreateBearerOwners = len(c.PendingBearerTransactions)
	snapshot.ERABProcedureOwners = len(c.PendingERABProcedures)
	if c.S1ResetPending {
		snapshot.ResetGates = 1
	}
	if c.TAUCompletePending {
		snapshot.PendingTAUCompletionOwners = 1
		if _, armed := c.timers[TimerT3450]; armed {
			snapshot.ActiveOperationTimers++
		}
	}
	if c.SGsTMSICompletionDispatch {
		snapshot.ActiveSGsTMSICompletionDispatches = 1
	}
	for _, pdn := range c.PDNs {
		if pdn != nil && pdn.ActivationTimerActive {
			snapshot.ActiveOperationTimers++
		}
	}
	for _, bearer := range c.DedicatedBearers {
		if bearer != nil && bearer.ActivationTimerActive {
			snapshot.ActiveOperationTimers++
		}
	}
	return snapshot
}

// AddObsoleteS1Release records a superseded S1 binding pending its own
// Release Complete from the eNB. Callers must hold the context lock.
func (c *Context) AddObsoleteS1Release(rel *ObsoleteS1BindingRelease) {
	c.ObsoleteS1Releases = append(c.ObsoleteS1Releases, rel)
}

// FindObsoleteS1Release returns the first obsolete binding satisfying match,
// without removing it. Callers must hold the context lock.
func (c *Context) FindObsoleteS1Release(match func(*ObsoleteS1BindingRelease) bool) *ObsoleteS1BindingRelease {
	for _, rel := range c.ObsoleteS1Releases {
		if match(rel) {
			return rel
		}
	}
	return nil
}

// TakeObsoleteS1Release removes and returns the first obsolete binding
// satisfying match, if any. Callers must hold the context lock.
func (c *Context) TakeObsoleteS1Release(match func(*ObsoleteS1BindingRelease) bool) *ObsoleteS1BindingRelease {
	for i, rel := range c.ObsoleteS1Releases {
		if match(rel) {
			c.ObsoleteS1Releases = append(c.ObsoleteS1Releases[:i], c.ObsoleteS1Releases[i+1:]...)
			return rel
		}
	}
	return nil
}

// SetEMMState transitions the EMM state.
func (c *Context) SetEMMState(s emm.EMMState) {
	c.EMMState = s
	c.UpdatedAt = time.Now()
}

// SetECMState transitions the ECM state.
func (c *Context) SetECMState(s emm.ECMState) {
	c.ECMState = s
	c.UpdatedAt = time.Now()
}

// LPPSupported reports whether the UE's most recently received UE Network
// Capability indicated support for LPP (TS 24.301 §9.9.3.34, octet 7 bit 4).
// It returns false if no UE network capability has been received yet or it
// fails to decode.
func (c *Context) LPPSupported() bool {
	cap, err := emm.DecodeUENetworkCapability(c.UENetworkCapability)
	if err != nil {
		return false
	}
	return cap.LPP
}

// LCSNotificationSupported reports whether the UE's most recently received
// UE Network Capability indicated support for the LCS notification mechanism
// (TS 24.301 §9.9.3.34, octet 7 bit 3). This capability is independent of
// LPP support: a UE may validly advertise one without the other.
func (c *Context) LCSNotificationSupported() bool {
	cap, err := emm.DecodeUENetworkCapability(c.UENetworkCapability)
	if err != nil {
		return false
	}
	return cap.LCSNotification
}

// DCNRSupported reports whether the UE declared support for dual
// connectivity with NR (EN-DC) in its UE Network Capability (TS 24.301
// §9.9.3.34, octet 9 bit 5). Returns false if no capability has been
// received yet or it fails to decode.
func (c *Context) DCNRSupported() bool {
	cap, err := emm.DecodeUENetworkCapability(c.UENetworkCapability)
	if err != nil {
		return false
	}
	return cap.DCNR
}

// LTEAccessRestricted reports whether the HSS has barred this subscriber from
// (wideband) E-UTRAN via Access-Restriction-Data bit 4 (TS 29.272 §7.3.31).
func (c *Context) LTEAccessRestricted() bool {
	return c.AccessRestrictionData.WBEUTRANNotAllowed()
}

// NBIoTAccessRestricted reports whether this UE is attaching via an
// NB-IoT-designated TAI (IsNBIoT, set from config per TS 23.401) while the
// HSS has barred NB-IoT via Access-Restriction-Data bit 6 (TS 29.272
// §7.3.31). IsNBIoT is always known by the time this is evaluated — TAI
// arrives in the Initial UE Message, before NAS attach processing.
func (c *Context) NBIoTAccessRestricted() bool {
	return c.IsNBIoT && c.AccessRestrictionData.NBIoTNotAllowed()
}

// LTEMAccessRestricted reports whether this UE has been confirmed as LTE-M
// (LTEMIndicated, from the eNB's TS 36.413 §9.2.1.135 LTE-M Indication IE)
// while the HSS has barred LTE-M via Access-Restriction-Data bit 11. Safe to
// call before LTEMIndicated is known: it defaults to false, so this simply
// reports no violation until positive evidence of LTE-M arrives.
func (c *Context) LTEMAccessRestricted() bool {
	return c.LTEMIndicated && c.AccessRestrictionData.LTEMNotAllowed()
}

// WBEUTRANExceptLTEMAccessRestricted reports whether this UE has been
// confirmed as NOT LTE-M while the HSS requires LTE-M-only WB-E-UTRAN access
// via Access-Restriction-Data bit 12. Unlike LTEMAccessRestricted, "not
// LTE-M" cannot be assumed from a zero value — the LTE-M Indication IE has no
// negative counterpart (see UECapabilityReported) — so this only reports a
// violation once a UE Capability Info Indication has actually been received
// without it.
func (c *Context) WBEUTRANExceptLTEMAccessRestricted() bool {
	return c.UECapabilityReported && !c.LTEMIndicated && c.AccessRestrictionData.WBEUTRANExceptLTEMNotAllowed()
}

// Barred reports whether the HSS has withdrawn service from this subscriber
// (TS 29.272 Subscriber-Status = OPERATOR_DETERMINED_BARRING).
func (c *Context) Barred() bool {
	return c.SubscriberStatus.Barred()
}

// PSOnlySubscription reports whether the HSS provisioned this subscriber
// with no CS subscription at all (TS 29.272 Network-Access-Mode =
// ONLY_PACKET). Per TS 23.272 Annex C.8.1 the MME shall not establish any
// SGs association for such a subscriber.
func (c *Context) PSOnlySubscription() bool {
	return c.NetworkAccessMode.PSOnly()
}

// StoreAuthChallenge stores the AKA vectors for the pending authentication.
func (c *Context) StoreAuthChallenge(rand, xres, autn, kasme []byte) {
	c.AuthChallengeUnconfirmed = true
	c.RAND = rand
	c.XRES = xres
	c.AUTN = autn
	c.KASME = kasme
	if c.NASKSI < 6 {
		c.NASKSI++
	} else {
		c.NASKSI = 0
	}
	c.UpdatedAt = time.Now()
}

// ActivateSecurityContext derives NAS keys from KASME and stores them.
func (c *Context) ActivateSecurityContext(intAlg, encAlg uint8) error {
	knasInt, knasEnc, err := security.DeriveNASKeys(c.KASME, intAlg, encAlg)
	if err != nil {
		return err
	}
	c.KNASint = knasInt
	c.KNASenc = knasEnc
	c.IntAlg = intAlg
	c.EncAlg = encAlg
	c.UpdatedAt = time.Now()
	return nil
}

// IncrementULCount increments the uplink NAS COUNT and returns the new value.
func (c *Context) IncrementULCount() uint32 {
	c.ULNASCount.Increment()
	return uint32(c.ULNASCount)
}

// IncrementDLCount increments the downlink NAS COUNT and returns the new value.
func (c *Context) IncrementDLCount() uint32 {
	c.DLNASCount.Increment()
	return uint32(c.DLNASCount)
}

// StartTimer starts a named NAS timer. If the timer already exists it is cancelled first.
func (c *Context) StartTimer(name string, d time.Duration, f func()) {
	if t, ok := c.timers[name]; ok {
		t.Stop()
	}
	c.timers[name] = time.AfterFunc(d, f)
}

// StopTimer cancels a named NAS timer.
func (c *Context) StopTimer(name string) {
	if t, ok := c.timers[name]; ok {
		t.Stop()
		delete(c.timers, name)
	}
}

// HasTimer reports whether a named timer is currently registered. Timer
// callbacks remove their exact generation before doing work, so this is also
// used by postflight/tests to prove terminal transactions leave no orphan.
func (c *Context) HasTimer(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.timers[name]
	return ok
}

// StopAllTimers cancels all active NAS timers.
func (c *Context) StopAllTimers() {
	c.InitialESMInformation = nil
	for name, t := range c.timers {
		t.Stop()
		delete(c.timers, name)
	}
}

// CancelActivationTimers invalidates every network-initiated ESM activation
// callback before terminal UE or PDN state is removed. The caller must hold
// c.Lock(); this complements StopAllTimers because an AfterFunc callback may
// already be queued when its timer is stopped.
func (c *Context) CancelActivationTimers() {
	c.InitialESMInformation = nil
	c.StopTimer(TimerT3489)
	for _, pdn := range c.PDNs {
		if pdn == nil {
			continue
		}
		pdn.ActivationTimerActive = false
		pdn.ActivationTimerGeneration++
		c.StopTimer(fmt.Sprintf("T3485:%d", pdn.DefaultEBI))
	}
	for _, proc := range c.DedicatedBearers {
		if proc == nil {
			continue
		}
		proc.ActivationTimerActive = false
		proc.ActivationTimerGeneration++
		c.StopTimer(fmt.Sprintf("T3485:%d", proc.AssignedEBI))
	}
	for key, tx := range c.PendingBearerTransactions {
		if tx == nil {
			continue
		}
		tx.TimeoutGeneration++
		c.StopTimer(TimerCreateBearerPrefix + key)
		c.StopTimer(TimerUpdateBearerPrefix + key)
		c.StopTimer(TimerDeleteBearerPrefix + key)
		c.StopTimer(fmt.Sprintf("LinkedDefaultBearer:%s:%p", tx.ID, c))
		for _, proc := range tx.Bearers {
			if proc == nil {
				continue
			}
			proc.ActivationTimerActive = false
			proc.ActivationTimerGeneration++
			c.StopTimer(fmt.Sprintf("T3485:%d", proc.AssignedEBI))
		}
	}
}

// HOState represents the S1 handover preparation/execution state.
type HOState uint8

const (
	HOStateNone      HOState = 0
	HOStatePreparing HOState = 1 // HO Required received, HO Request sent to target
	HOStateExecuting HOState = 2 // HO Command sent, awaiting HO Notify
)

// AttachStep sub-states within EMM-REGISTERED-INITIATED.
const (
	AttachStepNone                     uint8 = 0
	AttachStepWaitingAIA               uint8 = 1  // AIR sent, waiting Authentication-Information-Answer
	AttachStepWaitingAuthResp          uint8 = 2  // Auth Request sent, waiting Auth Response
	AttachStepWaitingSMCCplt           uint8 = 3  // Security Mode Command sent, waiting SMC Complete
	AttachStepWaitingULA               uint8 = 4  // ULR sent, waiting Update-Location-Answer
	AttachStepWaitingCSRsp             uint8 = 5  // CSR sent to S-GW, waiting Create Session Response
	AttachStepWaitingICSResp           uint8 = 6  // ICS Request sent, waiting ICS Response
	AttachStepWaitingAttachCplt        uint8 = 7  // Attach Accept delivered, waiting Attach Complete
	AttachStepWaitingTAUComplete       uint8 = 8  // TAU Accept sent, waiting TAU Complete
	AttachStepWaitingICSRespSR         uint8 = 9  // ICS Request sent for Service Request re-establishment
	AttachStepWaitingICSRespTAU        uint8 = 10 // ICS Request sent for active-flag idle TAU resume
	AttachStepWaitingULAInterMMETAU    uint8 = 11 // ULR sent after inter-MME context import, waiting ULA
	AttachStepWaitingS13ECA            uint8 = 12 // ECR sent, waiting ME-Identity-Check-Answer
	AttachStepWaitingEquipmentIdentity uint8 = 13 // protected Identity Request sent for IMEI/IMEISV
	// Processing states are atomically claimed by the asynchronous result
	// dispatcher before it releases replacementMu -> UE. They make duplicate
	// answers no-ops even when two delivery goroutines race on the same phase.
	AttachStepProcessingAIA                           uint8 = 14
	AttachStepProcessingULA                           uint8 = 15
	AttachStepProcessingULAInterMMETAU                uint8 = 16
	AttachStepProcessingS13ECA                        uint8 = 17
	AttachStepProcessingCSRsp                         uint8 = 18
	AttachStepProcessingAuthResponse                  uint8 = 19
	AttachStepWaitingInitialESMInformation            uint8 = 20
	AttachStepProcessingInitialESMInformation         uint8 = 21
	AttachStepProcessingInitialESMInformationResponse uint8 = 22
)

// NAS timer names (3GPP TS 24.301).
const (
	TimerT3410 = "T3410" // Attach timer (15s default)
	TimerT3412 = "T3412" // Periodic TAU timer (stored so StopAllTimers can clean it up)
	TimerT3413 = "T3413" // Paging timer (6s default)
	TimerT3450 = "T3450" // Attach Accept / GUTI reallocation timer (6s)
	TimerT3489 = "T3489" // Initial Attach ESM Information Request timer (4s normal WB-S1)
	TimerT3460 = "T3460" // Authentication Request timer (6s)
	TimerT3470 = "T3470" // Identity Request timer (6s)

	TimerCreateBearerPrefix    = "CreateBearer:"
	TimerUpdateBearerPrefix    = "UpdateBearer:"
	TimerDeleteBearerPrefix    = "DeleteBearer:"
	TimerMobileReachable       = "MME-MobileReachable"
	TimerImplicitDetach        = "MME-ImplicitDetach"
	TimerImplicitDetachCleanup = "MME-ImplicitDetachCleanup"
)
