// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/gtpv2/s10"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/peertracker"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/sgsap"
	smsservice "github.com/vectorcore/mme/internal/sms"
	"github.com/vectorcore/mme/internal/uecontext"
)

// NASTransport is the interface the S6a layer uses to send NAS messages back
// to a UE via an eNB. This breaks the circular dependency between s1ap and s6a.
type NASTransport interface {
	SendDownlinkNAS(mmeUEID uint32, nasPDU []byte) error
	SendInitialContextSetup(mmeUEID uint32, nasPDU []byte, bearer *BearerInfo) error
}

type LPPaSink interface {
	HandleUplinkLPPa(uint32, uint8, []byte) error
}
type LPPSink interface{ HandleUplinkLPP(uint32, []byte) error }

// S11Client is the interface the S1AP layer uses to drive GTPv2-C S11 sessions.
// Implemented by internal/gtpv2/s11.Client. NoopS11Client is retained for unit tests.
type S11Client interface {
	SendCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest) error
	SendMBR(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) error
	SendDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest) error
}

// S11OwnedCSRClient publishes the allocated sequence synchronously before the
// datagram can be sent, giving attach/secondary-PDN callbacks an exact owner.
type S11OwnedCSRClient interface {
	SendOwnedCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest, register func(uint32) error) error
}

// S11OwnedDSRClient publishes the allocated wire sequence before the pending
// transaction or datagram can exist, allowing PDN cleanup to own the exact
// response/timeout generation.
type S11OwnedDSRClient interface {
	SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error
}

type S11DDNResponder interface {
	SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error
}

// S11DDNFailureSender originates a DDN Failure Indication as a new S11
// transaction. The implementation owns fresh 24-bit sequence allocation; the
// inbound DDN sequence must never be reused for this Initial message.
type S11DDNFailureSender interface {
	SendDDNFailureIndication(peer string, teid uint32, inboundSeq uint32, cause uint8, imsi string) (uint32, error)
}

type S11RABClient interface {
	SendRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error)
}

// S11OwnedRABClient publishes the allocated wire sequence synchronously before
// the datagram can be sent. Replacement transactions use it to install exact
// callback ownership without a response-before-registration race.
type S11OwnedRABClient interface {
	SendOwnedRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest, register func(uint32) error) error
}

type S11TransactionEnvelopeProvider interface {
	TransactionEnvelope() time.Duration
}

type S11BearerResponder interface {
	SendCreateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta) error
	SendUpdateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.UpdateBearerBearer, meta *gtpv2.UpdateBearerResponseMeta) error
	SendDeleteBearerResponse(peer string, teid uint32, seq uint32, cause uint8, content gtpv2.DeleteBearerResponseContent, meta *gtpv2.DeleteBearerResponseMeta) error
}

type S11PiggybackResponder interface {
	SendCreateBearerResponseWithPiggybackMBR(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta, mmeUEID uint32, mbr *gtpv2.ModifyBearerRequest) (uint32, error)
}

// BearerInfo carries the default EPS bearer parameters needed for the ICS Request E-RAB list.
type BearerInfo struct {
	EBI                     uint8
	QCI                     uint8
	ARPPriority             uint8
	PreemptionCapability    bool
	PreemptionVulnerability bool
	BearerQoS               []byte
	SGWU_TEID               uint32
	SGWU_IP                 []byte // 4-byte IPv4
}

// NoopS6aClient is retained for unit tests. Runtime MME always starts S6a.
type NoopS6aClient struct{}

func (NoopS6aClient) SendAIR(_ string, _ [3]byte, _ uint32) error { return nil }
func (NoopS6aClient) SendULR(_ string, _ [3]byte, _ uint32) error { return nil }
func (NoopS6aClient) SendPUR(_ string) error                      { return nil }
func (NoopS6aClient) AbortSLgPositioning(_ uint32)                {}

// NoopS11Client is retained for unit tests. Runtime MME always starts S11.
type NoopS11Client struct{}

func (NoopS11Client) SendCSR(_ uint32, _ *gtpv2.CreateSessionRequest) error { return nil }
func (NoopS11Client) SendOwnedCSR(_ uint32, _ *gtpv2.CreateSessionRequest, register func(uint32) error) error {
	if register != nil {
		return register(1)
	}
	return nil
}
func (NoopS11Client) SendMBR(_ uint32, _ *gtpv2.ModifyBearerRequest) error  { return nil }
func (NoopS11Client) SendDSR(_ uint32, _ *gtpv2.DeleteSessionRequest) error { return nil }
func (NoopS11Client) SendOwnedDSR(_ uint32, _ *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if register != nil {
		return register(1)
	}
	return nil
}
func (NoopS11Client) SendDDNAck(_ string, _ uint32, _ uint32, _ uint8, _ *uint8) error {
	return nil
}
func (NoopS11Client) SendDDNFailureIndication(_ string, _ uint32, inboundSeq uint32, _ uint8, _ string) (uint32, error) {
	if inboundSeq == 1 {
		return 2, nil
	}
	return 1, nil
}
func (NoopS11Client) SendRABR(_ uint32, _ *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	return 0, nil
}
func (NoopS11Client) SendOwnedRABR(_ uint32, _ *gtpv2.ReleaseAccessBearersRequest, register func(uint32) error) error {
	if register != nil {
		return register(1)
	}
	return nil
}
func (NoopS11Client) TransactionEnvelope() time.Duration { return time.Second }
func (NoopS11Client) SendCreateBearerResponse(_ string, _ uint32, _ uint32, _ uint8, _ []gtpv2.CreateBearerBearer, _ *gtpv2.CreateBearerResponseMeta) error {
	return nil
}
func (NoopS11Client) SendUpdateBearerResponse(_ string, _ uint32, _ uint32, _ uint8, _ []gtpv2.UpdateBearerBearer, _ *gtpv2.UpdateBearerResponseMeta) error {
	return nil
}
func (NoopS11Client) SendDeleteBearerResponse(_ string, _ uint32, _ uint32, _ uint8, _ gtpv2.DeleteBearerResponseContent, _ *gtpv2.DeleteBearerResponseMeta) error {
	return nil
}
func (NoopS11Client) SendCreateBearerResponseWithPiggybackMBR(_ string, _ uint32, _ uint32, _ uint8, _ []gtpv2.CreateBearerBearer, _ *gtpv2.CreateBearerResponseMeta, _ uint32, _ *gtpv2.ModifyBearerRequest) (uint32, error) {
	return 0, nil
}

// S10Client is the interface the S1AP layer uses for S10 inter-MME context transfer.
// Implemented by s10.Server; NoopS10Client used when S10 is disabled.
type S10Client interface {
	// SendContextRequest sends a Context Request to peerAddr and returns a channel for the response.
	SendContextRequest(peerAddr string, req *s10.ContextRequest) (<-chan s10.ContextResult, error)
	// SendContextAcknowledge sends a Context Acknowledge to the old MME.
	SendContextAcknowledge(peerAddr string, peerTEID uint32, cause uint8) error
	// LocalAddr returns "ip:port" for constructing the Sender F-TEID IE.
	LocalAddr() string
}

// NoopS10Client is used when S10 is disabled.
type NoopS10Client struct{}

func (NoopS10Client) SendContextRequest(_ string, _ *s10.ContextRequest) (<-chan s10.ContextResult, error) {
	return nil, errors.New("s10: disabled")
}
func (NoopS10Client) SendContextAcknowledge(_ string, _ uint32, _ uint8) error { return nil }
func (NoopS10Client) LocalAddr() string                                        { return "" }

// VLRManager is the interface the S1AP layer uses to reach the SGs-AP VLR
// association layer. Implemented by vlr.Manager; NoopVLRManager is used
// when SGs is disabled. Breaks the circular dependency between s1ap and vlr
// (vlr.Handler is implemented on *Server), the same pattern as S6a/S10/S11.
type VLRManager interface {
	Available(vlrName string) bool
	LookupVLR(mcc, mnc string, tac uint16) (config.SGsTAILAIMapItem, bool)

	SendLocationUpdateRequest(vlrName string, r sgsap.LocationUpdateRequest) error
	SendUplinkUnitdata(vlrName string, u sgsap.UplinkUnitdata) error
	SendServiceRequest(vlrName string, r sgsap.ServiceRequest) error
	SendTMSIReallocationComplete(vlrName, imsi string) error
	SendEPSDetachIndication(vlrName string, d sgsap.EPSDetachIndication) error
	SendIMSIDetachIndication(vlrName string, d sgsap.IMSIDetachIndication) error
	SendPagingReject(vlrName, imsi string, cause sgsap.Cause) error
	SendAlertAck(vlrName, imsi string) error
	SendAlertReject(vlrName, imsi string, cause sgsap.Cause) error
	SendUEUnreachable(vlrName string, u sgsap.UEUnreachable) error
	SendUEActivityIndication(vlrName, imsi string) error
	SendMOCSFBIndication(vlrName string, ind sgsap.MOCSFBIndication) error
}

// NoopVLRManager is used when SGs is disabled.
type NoopVLRManager struct{}

func (NoopVLRManager) Available(string) bool { return false }
func (NoopVLRManager) LookupVLR(string, string, uint16) (config.SGsTAILAIMapItem, bool) {
	return config.SGsTAILAIMapItem{}, false
}
func (NoopVLRManager) SendLocationUpdateRequest(string, sgsap.LocationUpdateRequest) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendUplinkUnitdata(string, sgsap.UplinkUnitdata) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendServiceRequest(string, sgsap.ServiceRequest) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendTMSIReallocationComplete(string, string) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendEPSDetachIndication(string, sgsap.EPSDetachIndication) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendIMSIDetachIndication(string, sgsap.IMSIDetachIndication) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendPagingReject(string, string, sgsap.Cause) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendAlertAck(string, string) error { return errors.New("sgs: disabled") }
func (NoopVLRManager) SendAlertReject(string, string, sgsap.Cause) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendUEUnreachable(string, sgsap.UEUnreachable) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendUEActivityIndication(string, string) error {
	return errors.New("sgs: disabled")
}
func (NoopVLRManager) SendMOCSFBIndication(string, sgsap.MOCSFBIndication) error {
	return errors.New("sgs: disabled")
}

// Server is the S1AP layer: manages eNB connections and dispatches messages.
type Server struct {
	cfg                config.S1APConfig
	nfCfg              config.NFConfig
	secCfg             config.SecurityConfig
	s10Cfg             config.S10Config
	nasCfg             config.NASConfig
	emmTimersCfg       config.EMMTimersConfig
	pagingCfg          config.PagingConfig
	operCfg            config.OperatorConfig
	sgdCfg             config.SGdConfig
	sgsCfg             config.SGsConfig
	smsCfg             config.SMSConfig
	vlr                VLRManager
	roamingCfg         config.RoamingConfig
	roamingConfigured  bool
	store              repository.Repository
	ueManager          *uecontext.Manager
	enbTracker         *peertracker.Tracker
	gutiAlloc          *uecontext.GUTIAllocator
	s6a                S6aClient
	s10                S10Client
	s11                S11Client
	s11LocalIP         []byte // 4-byte IPv4 used as the MME S11 source IP in F-TEID IEs
	pgwIP              []byte // 4-byte IPv4 of the PGW/SMF-C S5/S8 GTP-C endpoint
	gatewaySel         *gateway.Selector
	restartEpoch       string
	recoveryPersistent bool
	log                *zap.Logger
	sms                *smsservice.Service
	smsTimeout         time.Duration
	pendingMTSMS       sync.Map // IMSI -> *pendingMTSMS
	pendingSGsMT       sync.Map // IMSI -> *pendingSGsMTSMS
	pendingMOSMS       sync.Map // imsi:cp-ti -> *pendingMOSMS
	smsMu              sync.Mutex
	nextMTSMSTI        map[string]uint8

	// s1Replacements serialises authenticated InitialUE procedures which
	// collide with an existing logical S1 connection.  It is deliberately a
	// server-owned registry (rather than part of the persistent EPS context):
	// replacement is a short-lived access transaction and must fail closed on
	// process restart.  See s1_replacement.go.
	s1ReplacementMu                            sync.Mutex
	s1Replacements                             map[*uecontext.Context]*s1ReplacementTransaction
	nextS1ReplacementID                        uint64
	s1ReplacementOldTerminalTimeoutOverride    time.Duration
	s1ReplacementOldReleaseRetryOverride       time.Duration
	s1ReplacementMaxOldReleaseAttemptsOverride int
	// pendingS6aRequests is guarded by s1ReplacementMu. Each owner carries a
	// cancellable Manager lifetime plus one S1AssociationOperations count from
	// Diameter request publication until an exact answer/timeout atomically
	// promotes it into a bounded callback operation.
	pendingS6aRequests map[pendingS6aRequestKey]*pendingS6aRequestOwner
	// sgsVLRLifecycles provides an exact, bounded association/reset epoch for
	// SGs callbacks which can outlive the NAS procedure that created them.  A
	// TMSI completion holds a read lease through its bounded VLR write and
	// state settlement; loss/Reset takes the write lease, advances generation,
	// then invalidates every UE owner from the old epoch.
	sgsVLRLifecycles sync.Map // string (VLR name) -> *sgsVLRLifecycle
	// afterDDNLifetimeAcquire is a deterministic test seam. Production leaves
	// it nil. The hook runs without Manager, replacement, or UE locks held.
	afterDDNLifetimeAcquire func(*uecontext.Context, *uecontext.LifetimeLease)
	// afterDDNRetryLifetimeAcquire models a stopped timer callback which has
	// already started. Production leaves it nil.
	afterDDNRetryLifetimeAcquire func(*uecontext.Context, *uecontext.LifetimeLease)
	// afterDDNDispatchAdmitted is a deterministic test seam after the exact
	// lifetime/PDN decision has incremented its DDN operation ownership and
	// released replacement/UE locks. Production leaves it nil.
	afterDDNDispatchAdmitted func(*uecontext.Context, *uecontext.LifetimeLease)
	beforeDDNPagingTransmit  func(*uecontext.Context, string)
	beforeDDNAcceptedAck     func(*uecontext.Context, string)
	beforeDDNTimerArm        func(*uecontext.Context, string)
	// Generic paging seams are nil in production. They expose the lookup,
	// exact-generation dispatch, and pre-arm boundaries to deterministic
	// lifetime/Reset race tests without scheduler sleeps.
	afterGenericPagingLifetimeAcquire  func(*uecontext.Context, *uecontext.LifetimeLease)
	afterGenericPagingDispatchAdmitted func(*uecontext.Context, uint64, uint8)
	beforeGenericPagingTimerArm        func(*uecontext.Context, uint64, uint8)
	// afterAsyncUEOperationAdmitted is a deterministic test seam for Diameter
	// and S11 answers which resume an attach transaction. Production leaves it
	// nil; it runs after the exact Manager lifetime and S1 operation have been
	// admitted and with no Manager/replacement/UE lock held.
	afterAsyncUEOperationAdmitted         func(string, *uecontext.Context, *uecontext.LifetimeLease)
	afterInitialESMInformationRequestSent func(*uecontext.Context)
	afterUEDetachTerminalPublished        func(*uecontext.Context)
	// afterInitialUEDetachAuthenticated is a deterministic test seam between
	// successful NAS authentication and atomic transfer of the temporary
	// InitialUE association tuple. Production leaves it nil.
	afterInitialUEDetachAuthenticated  func(*uecontext.Context, *uecontext.Context, *uecontext.LifetimeLease)
	afterSGsDeferredDetachAdmitted     func(*uecontext.Context, uint64, *uecontext.LifetimeLease)
	beforeSGsDeferredDetachNAS         func(*uecontext.Context, uint64)
	beforeSGsDeferredDetachRelease     func(*uecontext.Context, uint64)
	afterServiceRequestAuthenticated   func(*uecontext.Context, *uecontext.Context, *uecontext.LifetimeLease)
	afterIdleTAUAuthenticated          func(*uecontext.Context, *uecontext.Context, *uecontext.LifetimeLease)
	afterServiceRequestOwnerAdmitted   func(*uecontext.Context, *uecontext.Context, *uecontext.LifetimeLease)
	afterIdleTAUOwnerAdmitted          func(*uecontext.Context, *uecontext.Context, *uecontext.LifetimeLease)
	beforeSGsTMSICompletionSend        func(*uecontext.Context, uint64, uint64)
	afterSGsTMSICompletionSend         func(*uecontext.Context, uint64, uint64, error)
	afterImplicitDetachCleanupAdmitted func(*uecontext.Context, uint64, *uecontext.LifetimeLease)
	// s1ReleasedInitials quarantines exact temporary InitialUE tuples for this
	// process lifetime after BBM lower-layer release. MME UE S1AP IDs are never
	// reused, so an arbitrarily late terminal PDU is consumed rather than
	// falling through generic lookup and drawing an ErrorIndication.
	// Association-epoch scoping is added by the lifetime-fencing integration.
	s1ReleasedInitials map[string]struct{}
	// s1DisconnectRABRs owns the all-session Release Access Bearers procedure
	// after an SCTP association dies. Local S1 state becomes idle immediately,
	// but a new access setup remains fenced until every exact S11 owner settles.
	s1DisconnectRABRs      map[*uecontext.Context]*s1DisconnectRABRTransaction
	nextS1DisconnectRABRID uint64
	// Deterministic test seam for disconnect-origin aggregate owner timers.
	s1DisconnectRABRAfterFunc func(time.Duration, func()) *time.Timer
	// Deterministic seam after all terminal DSR owners have been published and
	// before the disconnect access barrier is atomically removed.
	s1DisconnectRABRAfterDSRPublication func(*s1DisconnectRABRTransaction)
	// s1ReplacementAfterFunc is a deterministic test seam for the production
	// timeout callbacks. Runtime leaves it nil and uses time.AfterFunc.
	s1ReplacementAfterFunc func(time.Duration, func()) *time.Timer
	// Deterministic test seam after an old-release dispatch is claimed and
	// before its per-transaction submission fence. Runtime leaves it nil.
	s1ReplacementBeforeOldReleaseDispatch func(*s1ReplacementTransaction)
	// Deterministic test seams immediately before an exact terminal waits for
	// the per-transaction fence and after a dispatch owns that fence but before
	// S1 I/O. Runtime leaves both nil.
	s1ReplacementBeforeOldTerminalFence func(*s1ReplacementTransaction)
	s1ReplacementOldReleaseSending      func(*s1ReplacementTransaction)
	// ddnBeforePagingDispatch is a deterministic test seam after dispatch
	// admission/lock release and before S1 paging I/O. Runtime leaves it nil.
	ddnBeforePagingDispatch func(*uecontext.Context, string)
	// ddnBeforePagingTimerArm is a deterministic seam after successful paging
	// I/O and before exact transaction timers commit. Runtime leaves it nil.
	ddnBeforePagingTimerArm func(*uecontext.Context, string)
	// ddnBeforeConnectedAckDispatch is a deterministic seam after an accepted
	// connected-path DDN has acquired its replacement-exclusion admission and
	// released locks, but before the acknowledgement is submitted to S11.
	ddnBeforeConnectedAckDispatch func(*uecontext.Context)
	// ddnBeforeFailureIndicationDispatch is a deterministic seam after an exact
	// paging failure has claimed once-only S11 ownership and before FI I/O.
	ddnBeforeFailureIndicationDispatch func(*uecontext.Context, string)

	enbs  sync.Map // string (remoteAddr) → *ENBContext
	sends sync.Map // test/legacy seam: string (remoteAddr) → chan<- []byte
	// sctpWriters is the production transport path. Writer.Write returns only
	// after SCTPWrite completes, so ordering-sensitive procedures do not treat
	// userspace queue insertion as delivery completion.
	associationMu    sync.Mutex
	sctpWriters      sync.Map // string (remoteAddr) → *s1AssociationTransport
	sctpAssociations sync.Map // s1AssociationKey → *s1AssociationTransport
	// terminalAssociations is a monotonic epoch-scoped admission fence. It is
	// published before disconnect cleanup walks any UE, so later UEs on the
	// same dead association cannot admit work through a per-UE cleanup window.
	// Association epochs are process-unique; a same-address reconnect owns a
	// different key and cannot inherit this terminal state.
	terminalAssociations sync.Map // s1AssociationKey → struct{}
	// associationOperationLocks is a bounded per-remote handoff lease. A
	// decoded callback holds the lease through dispatch, so a same-address
	// reconnect cannot publish a newer association while an already-admitted
	// callback from the old instance can still mutate state or send a reply.
	// Connect waits only for associationHandoffTimeout; on expiry the new
	// association is rejected and closed rather than creating an ABA window.
	associationOperationLocks         sync.Map // string (remoteAddr) → *sync.Mutex
	associationHandoffTimeoutOverride time.Duration
	t3450DurationOverride             time.Duration
	// obsoleteS1CleanupRetryOverride is a test-only duration override for
	// obsolete-binding cleanup owners. Production cleanup uses the immutable
	// deadline captured in ObsoleteS1BindingRelease.
	obsoleteS1CleanupRetryOverride time.Duration
	// enbRegistrationLocks serialises tracker/database publication per remote
	// address. It is deliberately independent of associationMu: repository I/O
	// must never hold the transport-owner lock.
	enbRegistrationLocks sync.Map // string (remoteAddr) → *sync.Mutex

	completedCreateBearerResponses sync.Map // string bearerTxKey -> *cachedCreateBearerResponse
	completedUpdateBearerResponses sync.Map // string bearerTxKey -> *cachedUpdateBearerResponse
	completedDeleteBearerResponses sync.Map // string bearerTxKey -> *cachedDeleteBearerResponse
	pendingERABModificationInds    sync.Map // string correlationID -> *pendingERABModificationIndication
	// pendingAccessMBRs owns initial/default-PDN Modify Bearer transactions by
	// immutable correlation ID.  Publication, callback application/removal and
	// S1 replacement admission are serialised by s1ReplacementMu.
	pendingAccessMBRs sync.Map // string correlationID -> *pendingAccessModifyBearer
	nextAccessMBRID   uint64
	// pendingProcedureMBRs owns access-mutating Modify Bearer transactions
	// initiated by Path Switch, Handover Notify, and inter-MME TAU. These
	// procedures must remain visible to BBM until the exact S11 response or
	// timeout callback consumes the final retransmission owner.
	pendingProcedureMBRs sync.Map // string correlationID -> *pendingProcedureModifyBearer
	nextProcedureMBRID   uint64
	// pendingDeleteSessions owns every locally originated S11 DSR through its
	// exact transport callback and PDN cleanup generation.
	pendingDeleteSessions sync.Map // string correlationID -> *pendingDeleteSession
	nextDeleteSessionID   uint64
	// s11SessionGroups is the sole active S11 receiver-owner index. The key is
	// canonical source peer plus local MME S11 TEID; its value is one exact UE
	// lifetime and a set of PDNs sharing that control tunnel. Steady-state
	// sessions are not quiescence work, while active claims are already counted
	// by their owning DDN/bearer operations.
	s11SessionMu                  sync.Mutex
	s11SessionGroups              map[s11SessionKey]*s11SessionGroup
	s11TerminalReplayTombstones   map[s11SessionKey]*s11TerminalReplayTombstone
	ddnWakeS11Owners              map[*uecontext.DDNPagingTransaction]*s11SessionClaim
	nextS11SessionGeneration      uint64
	nextS11TerminalReplayVersion  uint64
	s11SessionInvariantGeneration atomic.Uint64
	// pendingCreateSessions owns attach and secondary-PDN Create Session
	// transactions by immutable attach/binding generation plus exact S11 wire
	// envelope. Publication and callback consumption use s1ReplacementMu.
	pendingCreateSessions sync.Map // string correlationID -> *pendingCreateSession
	nextCreateSessionID   uint64
	// pendingLinkedDefaultAdvances owns the deliberate post-Create-Bearer
	// settle delay. Keeping it visible to BBM prevents the delayed callback
	// from originating an access MBR after RABR has cleared forwarding.
	pendingLinkedDefaultAdvances sync.Map // uint64 -> *pendingLinkedDefaultBearerAdvance
	nextLinkedDefaultAdvanceID   uint64
	// pendingCreateBearerFinalResponses bridges the exact interval after a
	// Create-Bearer transaction becomes locally terminal and before its final
	// S11 response (and any linked-default follow-on owner) has completed. A
	// BBM collision may not snapshot/RABR access state while this owner exists.
	pendingCreateBearerFinalResponses sync.Map // *DedicatedBearerTransaction -> *pendingCreateBearerFinalResponse
	// Deterministic test seam replacing the runtime 40 ms delay.
	linkedDefaultAdvanceAfterFunc func(time.Duration, func()) *time.Timer
	// Deterministic seam after the final-response owner is published and before
	// S11 response I/O. Runtime leaves it nil.
	createBearerBeforeFinalResponse func(*pendingCreateBearerFinalResponse)
	// Deterministic seam after the final-response owner is removed. Runtime
	// leaves it nil.
	createBearerFinalResponseFinished func(*pendingCreateBearerFinalResponse)
	// Deterministic test seam after an exact CSR callback claim while the
	// persistent owner still blocks BBM. Runtime leaves it nil.
	csrAfterResultClaim func(*pendingCreateSession)
	pwsTransactions     sync.Map // string -> *pwsTransaction
	pwsTransactionMu    sync.Mutex
	pwsTransactionBases map[string]struct{} // in-flight CBC/procedure/warning identities
	pwsIndication       func(peer string, payload []byte)
	pwsForward          func(procedure uint8, ies []pdu.ProtocolIE)
	lppaSink            LPPaSink
	lppSink             LPPSink
	lppPendingMu        sync.Mutex
	lppPending          map[uint32][]pendingGenericNAS
	// lppaPending mirrors lppPending's queue-and-page behavior for the
	// LPPa/S1AP delivery path (see SendDownlinkLPPa) — a separate map since
	// LPPa Initiation Requests are delivered over Downlink UE Associated
	// LPPa Transport, not Generic NAS Transport, once the S1 binding is
	// restored. Guarded by the same lppPendingMu: both queues key off the
	// identical ECM-IDLE/paging lifecycle, so one mutex is enough and avoids
	// a second lock-ordering concern.
	lppaPending      map[uint32][]pendingLPPa
	lcsNotifyMu      sync.Mutex
	lcsNotifyPending map[uint32]chan lcsNotifyResult

	transportMu sync.Mutex
	sctpSrv     *s1sctp.Server

	// Test seam for forcing a context mutation/removal after an integrity-only
	// InitialUE Extended Service Request has authenticated but before its final
	// security-context and registry ownership commit. Nil in production.
	postInitialESRVerification           func()
	afterInitialESRCountCommit           func(*uecontext.Context, *uecontext.LifetimeLease)
	beforeInitialESRResumeICS            func(*uecontext.Context)
	afterAssociationDisconnectUEAdmitted func(*uecontext.Context, *uecontext.LifetimeLease)
	beforeTerminalManagerRemove          func(*uecontext.Context)
	duringS1ResetCompletion              func(*uecontext.Context, bool)
	beforeS1ResetAcknowledge             func(string, uint64)
	afterAssociationResetAdmission       func(string, uint64)
	afterPartialResetTupleReserved       func(string, uint64, uint32)
	beforeS1TupleMutationLock            func(*uecontext.Context, string, uint64, uint32)
	afterS1TupleMutationLocked           func(*uecontext.Context, string, uint64, uint32)
	afterInitialContextSetupAdmitted     func(*uecontext.Context, uint64)
	beforeInitialContextSetupDDNWait     func(*uecontext.Context, uint64)
	afterReleaseCompleteAdmitted         func(*uecontext.Context, *uecontext.LifetimeLease)
	releaseCompleteDDNWait               time.Duration // zero selects defaultReleaseCompleteDDNWait
	ddnIngressBusyWait                   time.Duration // zero selects defaultDDNIngressBusyWait
	postAssociationMessageValidation     func(string, uint64)
	afterUEAssociatedOperationAdmitted   func(*uecontext.Context)
	afterPathSwitchReserved              func(*uecontext.Context, *uecontext.LifetimeLease)
	afterHandoverTimeoutLifetimeAcquire  func(*uecontext.Context, uint64)
	preS1SetupCommit                     func(string, uint64)
	postS1SetupENBStore                  func(string, uint64)
	afterS1ReplacementTerminalFallback   func(*s1ReplacementTransaction)
	beforeAssociationWriteAdmission      func(string, uint64)
	// afterObsoleteS1CleanupDispatched is a deterministic test seam. It runs
	// after the exact cleanup owner has atomically transferred timer -> active
	// dispatch and with no tuple, replacement, Manager, or UE lock held.
	afterObsoleteS1CleanupDispatched func(*uecontext.Context, uint64)
	// beforeObsoleteReleaseCompleteClassification blocks immediately before
	// the atomic tombstone-or-live-owner decision. Production leaves it nil.
	beforeObsoleteReleaseCompleteClassification func(string, uint64, uint32, uint32)
	// beforeTemporaryReleaseTombstoneCommit runs after the exact Release
	// Command write receipt but before its pending tuple reservation is
	// atomically converted to a tombstone under the lifecycle commit lease.
	beforeTemporaryReleaseTombstoneCommit func(string, uint64, uint32, uint32)
	// afterS11SessionCandidateLookup blocks after a read-only exact index lookup
	// and before Manager lifetime admission. It is nil outside deterministic
	// publication/removal race tests.
	afterS11SessionCandidateLookup func()
	// duplicatePartialResetOwners counts fail-closed eNB-ID-only Reset items
	// which matched more than one exact (remote, association epoch, eNB ID)
	// owner. It deliberately carries no subscriber identifier.
	duplicatePartialResetOwners atomic.Uint64
	// releasedTemporaryS1Tuples is a process-lifetime, association-epoch scoped
	// quarantine for InitialUE tuples for which an exact Release Command was
	// confirmed. MME UE S1AP IDs are also process-lifetime quarantined by the
	// Manager, so retaining these small records prevents a delayed eNB-ID-only
	// Reset from being misattributed after the eNB reuses its numeric ID.
	// s1TupleMutationMu is also the atomic lookup->Reset reservation barrier for
	// every authoritative S1 tuple publisher. See s1_tuple_registry.go.
	handoverTargets                sync.Map // releasedTemporaryS1Key -> handoverTargetReservation
	s1TupleMutationMu              sync.Mutex
	s1AssociationResetAdmissions   map[s1AssociationKey]*s1AssociationResetAdmission
	nextS1AssociationResetToken    uint64
	s1TupleResetReservations       map[releasedTemporaryS1Key]*s1TupleResetReservation
	nextS1TupleResetToken          uint64
	releasedTemporaryS1Tuples      map[releasedTemporaryS1Key]map[uint32]struct{}
	temporaryS1ReleaseReservations map[releasedTemporaryS1Key]map[uint32]*temporaryS1ReleaseOwner
	nextTemporaryS1ReleaseToken    uint64
	// obsoleteS1CleanupOwners is the exact, counts-visible owner registry for
	// every obsolete logical S1 binding. Each entry is in exactly one of two
	// states: a single armed timer or one active metadata-only dispatch. It is
	// keyed by the immutable Context pointer plus binding generation, so MME-ID
	// reuse cannot redirect a delayed callback to another subscriber.
	obsoleteS1CleanupOwners map[obsoleteS1CleanupKey]*obsoleteS1CleanupOwner
	// s1TupleInvariantGeneration starts at one and changes under
	// s1TupleMutationMu for every reservation, tombstone, or ambiguity-event
	// mutation exposed by S1TupleInvariantSnapshot.
	s1TupleInvariantGeneration atomic.Uint64
	// The runtime-invariant observer composes exact tuple/session registries
	// with per-UE owner state and the association FIFO. Transport generation is
	// advanced by the production OrderedWriter hook and association lifecycle
	// transitions; the observation mutex turns stable source samples into one
	// monotonic S1AP generation without exposing any identifier.
	s1TransportInvariantGeneration atomic.Uint64
	s1DDNFailureDispatches         atomic.Int64
	s1RuntimeObservationMu         sync.Mutex
	s1RuntimeObservationGeneration uint64
	s1RuntimeLastObservation       s1RuntimeObservation
	s1RuntimeLastObservationSet    bool
}

type s1AssociationTransport struct {
	Epoch  uint64
	SendCh chan<- []byte
	Writer s1sctp.Writer
	// lifecycleMu is a per-record receipt/commit lease. Concurrent readers may
	// admit ordinary and confirmed writes into the OrderedWriter's single FIFO;
	// disconnect/reconnect takes the writer side before cleanup/publication.
	// This preserves cross-UE FIFO admission without allowing cleanup to overtake
	// a confirmed write's no-I/O state commit.
	lifecycleMu sync.RWMutex
	// closing is the lock-free admission gate published by disconnect/close
	// before they wait for an already-admitted receipt+commit lease. The
	// terminal path still takes lifecycleMu exclusively before cleaning or replacing this exact
	// epoch, so an operation which won admission completes its bounded commit
	// before cleanup while every later operation is rejected.
	closing atomic.Bool
	closed  bool
}

type s1AssociationKey struct {
	Remote string
	Epoch  uint64
}

type releasedTemporaryS1Key struct {
	Remote string
	Epoch  uint64
	ENBID  uint32
}

// NewServer creates a new S1AP Server.
func NewServer(
	cfg config.S1APConfig,
	nfCfg config.NFConfig,
	secCfg config.SecurityConfig,
	s10Cfg config.S10Config,
	nasCfg config.NASConfig,
	emmTimersCfg config.EMMTimersConfig,
	pagingCfg config.PagingConfig,
	operCfg config.OperatorConfig,
	store repository.Repository,
	ueManager *uecontext.Manager,
	enbTracker *peertracker.Tracker,
	s6a S6aClient,
	s10 S10Client,
	s11 S11Client,
	s11LocalIP []byte,
	pgwIP []byte,
	log *zap.Logger,
) *Server {
	gutiAlloc, err := uecontext.NewGUTIAllocator(nfCfg.MCC, nfCfg.MNC, nfCfg.MMEGI, nfCfg.MMEC)
	if err != nil {
		log.Warn("s1ap: GUTI allocator init failed, GUTI will not be assigned", zap.Error(err))
	}
	server := &Server{
		cfg:                            cfg,
		nfCfg:                          nfCfg,
		secCfg:                         secCfg,
		s10Cfg:                         s10Cfg,
		nasCfg:                         nasCfg,
		emmTimersCfg:                   emmTimersCfg,
		pagingCfg:                      pagingCfg,
		operCfg:                        operCfg,
		lppPending:                     make(map[uint32][]pendingGenericNAS),
		lppaPending:                    make(map[uint32][]pendingLPPa),
		store:                          store,
		ueManager:                      ueManager,
		enbTracker:                     enbTracker,
		gutiAlloc:                      gutiAlloc,
		s6a:                            s6a,
		s10:                            s10,
		s11:                            s11,
		s11LocalIP:                     s11LocalIP,
		pgwIP:                          pgwIP,
		restartEpoch:                   fmt.Sprintf("%d", time.Now().UnixNano()),
		log:                            log,
		vlr:                            NoopVLRManager{},
		nextMTSMSTI:                    make(map[string]uint8),
		pwsTransactionBases:            make(map[string]struct{}),
		pendingS6aRequests:             make(map[pendingS6aRequestKey]*pendingS6aRequestOwner),
		obsoleteS1CleanupOwners:        make(map[obsoleteS1CleanupKey]*obsoleteS1CleanupOwner),
		s1AssociationResetAdmissions:   make(map[s1AssociationKey]*s1AssociationResetAdmission),
		temporaryS1ReleaseReservations: make(map[releasedTemporaryS1Key]map[uint32]*temporaryS1ReleaseOwner),
		s11SessionGroups:               make(map[s11SessionKey]*s11SessionGroup),
		s11TerminalReplayTombstones:    make(map[s11SessionKey]*s11TerminalReplayTombstone),
		ddnWakeS11Owners:               make(map[*uecontext.DDNPagingTransaction]*s11SessionClaim),
	}
	server.s1TupleInvariantGeneration.Store(1)
	server.s11SessionInvariantGeneration.Store(1)
	server.s1TransportInvariantGeneration.Store(1)
	server.s1RuntimeObservationGeneration = 1
	return server
}

func (s *Server) SetRecoveryEpoch(epoch string) {
	s.restartEpoch = epoch
}

// SetPersistentRecovery gates durable UE deadline snapshots. In-memory mode
// deliberately keeps the historical restart semantics: all UE state is lost.
func (s *Server) SetPersistentRecovery(enabled bool) { s.recoveryPersistent = enabled }

func (s *Server) SetGatewaySelector(selector *gateway.Selector) {
	s.gatewaySel = selector
}

func (s *Server) SetSMSService(service *smsservice.Service) { s.sms = service }
func (s *Server) SetSGdConfig(cfg config.SGdConfig)         { s.sgdCfg = cfg }
func (s *Server) SetSGsConfig(cfg config.SGsConfig)         { s.sgsCfg = cfg }
func (s *Server) SetSMSConfig(cfg config.SMSConfig)         { s.smsCfg = cfg }
func (s *Server) SetVLRManager(m VLRManager) {
	if m == nil {
		m = NoopVLRManager{}
	}
	s.vlr = m
}
func (s *Server) SetRoamingConfig(cfg config.RoamingConfig) {
	s.roamingCfg, s.roamingConfigured = cfg, true
}
func (s *Server) SetSMSTransactionTimeout(timeout time.Duration) {
	if timeout > 0 {
		s.smsTimeout = timeout
	}
}

// HandleNetworkDetach is called by the S6a layer (CLR/terminal IDR). It owns
// the complete terminal sequence: Manager removal is published first, every
// admitted operation is quiesced, network cleanup runs while the Context is
// still indexed but no new lease can enter, then all indexes are removed.
func (s *Server) HandleNetworkDetach(ue *uecontext.Context) bool {
	return s.ueManager.RemoveWithCleanup(ue, s.cleanupNetworkDetach)
}

// cleanupNetworkDetach runs only after Manager terminal ownership has drained
// all lifetime leases. It must not call Manager.Remove recursively.
func (s *Server) cleanupNetworkDetach(ue *uecontext.Context) {
	// Retire every exact obsolete-binding cleanup owner before broader terminal
	// cleanup. This stops armed timers, makes an already-fired dispatch lose its
	// immutable registry claim, and leaves epoch-scoped tombstones so delayed
	// Release Complete/partial Reset traffic is consumed without touching a
	// future Context or same-address association epoch.
	s.cancelObsoleteS1CleanupOwnersForUE(ue)
	// CLR/IDR terminal cleanup takes precedence over logical-S1 replacement.
	// Join and invalidate the replacement before any S11 Delete Session can
	// race its commit/ICS path.
	s.abortS1ReplacementForTerminalUE(ue, "hss-network-detach")
	// A raw Create Session may outlive the access/Manager owner by up to the
	// S11 transaction timeout. Hand it to a pointer-free cleanup tombstone now;
	// a late accepted response will issue only its exact Delete Session.
	if !s.preparePendingCreateSessionsForTerminal(ue) {
		ue.Lock()
		mmeUEID := ue.MMEUES1APID
		ue.Unlock()
		s.log.Error("s1ap: terminal cleanup found applying Create Session owner after lifetime quiescence",
			zap.Uint32("mme_ue_id", mmeUEID))
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	networkBearerFinals := s.settlePendingNetworkBearerTransactionsLocked(ue, gtpv2.CauseSystemFailure)
	s.retireAllS11SessionsLocked(ue)
	stopDDNPagingTimersLocked(ue, ue.DDNPaging)
	s.releaseDDNWakeS11OwnerLocked(ue.DDNPaging)
	imsi := ue.IMSI
	mmeUEID := ue.MMEUES1APID
	s11CleanupCompleted := ue.S1TerminalS11CleanupCompleted
	ue.S1TerminalS11CleanupCompleted = true
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	networkBearerFinals.send(s)
	if s.sms != nil {
		s.sms.RemovePendingMT(imsi)
		if value, ok := s.pendingMTSMS.LoadAndDelete(imsi); ok {
			pending := value.(*pendingMTSMS)
			select {
			case pending.result <- mtSMSResult{resultCode: diam.UnableToDeliver}:
			default:
			}
		}
		prefix := imsi + ":"
		s.pendingMOSMS.Range(func(key, entry any) bool {
			if mapKey, ok := key.(string); ok && len(mapKey) >= len(prefix) && mapKey[:len(prefix)] == prefix {
				if tx, ok := entry.(*pendingMOSMS); ok {
					ti := tx.ti
					s.finishMOSMS(imsi, ti, tx)
				}
			}
			return true
		})
	}
	s.ClearPendingLPP(mmeUEID)
	s.ClearPendingLPPa(mmeUEID)
	if !s11CleanupCompleted {
		s.sendDeleteSessionsForDetach(ue)
	}
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "TERMINAL_REMOVE")
}

// Start starts the SCTP listener. Blocking — returns only on fatal error.
func (s *Server) Start() error {
	srv := s1sctp.NewServer(
		s.cfg.BindAddress,
		s.cfg.BindPort,
		s.cfg.QoS.DSCP,
		s.log,
		func(remoteAddr string, epoch uint64, sendCh chan<- []byte, writer s1sctp.Writer) {
			s.installAssociationTransport(remoteAddr, epoch, sendCh, writer)
		},
		s.handleAssociationMessage,
		s.handleAssociationDisconnect,
	)
	s.transportMu.Lock()
	s.sctpSrv = srv
	s.transportMu.Unlock()
	return srv.Listen()
}

// handleMessage is called by the SCTP layer for each received PDU.
func (s *Server) handleMessage(remoteAddr string, data []byte) {
	s.handleMessageOnAssociation(remoteAddr, s.currentAssociationEpoch(remoteAddr), data)
}

// handleMessageOnAssociation preserves the immutable association identity
// captured by the SCTP read callback. Downstream code must use the epoch on
// the decoded PDU rather than re-reading the current remote-address mapping.
func (s *Server) handleMessageOnAssociation(remoteAddr string, associationEpoch uint64, data []byte) {
	p, err := pdu.Decode(data)
	if err != nil {
		s.log.Warn("s1ap: PDU decode error",
			zap.String("remote", remoteAddr),
			zap.Error(err))
		return
	}
	p.AssociationEpoch = associationEpoch

	if !s.allowInboundProcedure(remoteAddr, p) {
		return
	}

	s.logInboundPDU(remoteAddr, p)

	switch p.Type {
	case pdu.PDUTypeInitiatingMessage:
		s.dispatchInitiating(remoteAddr, p)
	case pdu.PDUTypeSuccessfulOutcome:
		s.dispatchSuccessful(remoteAddr, p, data)
	case pdu.PDUTypeUnsuccessfulOutcome:
		s.dispatchUnsuccessful(remoteAddr, p, data)
	default:
		s.log.Warn("s1ap: unknown PDU type", zap.Uint8("type", uint8(p.Type)))
	}
}

func (s *Server) logInboundPDU(remoteAddr string, p *pdu.PDU) {
	if p == nil {
		return
	}
	s.log.Debug("s1ap: inbound eNB PDU",
		zap.String("remote", remoteAddr),
		zap.String("pdu_type", p.Type.String()),
		zap.Uint8("procedure_code", p.ProcedureCode),
		zap.String("procedure_name", s1apProcedureName(p.ProcedureCode)),
		zap.String("criticality", p.Criticality.String()))
}

func s1apProcedureName(code uint8) string {
	switch code {
	case pdu.ProcHandoverPreparation:
		return "HandoverPreparation"
	case pdu.ProcHandoverResourceAllocation:
		return "HandoverResourceAllocation"
	case pdu.ProcPathSwitchRequest:
		return "PathSwitchRequest"
	case pdu.ProcERABSetup:
		return "ERABSetup"
	case pdu.ProcERABModify:
		return "ERABModify"
	case pdu.ProcERABRelease:
		return "ERABRelease"
	case pdu.ProcInitialContextSetup:
		return "InitialContextSetup"
	case pdu.ProcPaging:
		return "Paging"
	case pdu.ProcDownlinkNASTransport:
		return "DownlinkNASTransport"
	case pdu.ProcInitialUEMessage:
		return "InitialUEMessage"
	case pdu.ProcUplinkNASTransport:
		return "UplinkNASTransport"
	case pdu.ProcReset:
		return "Reset"
	case pdu.ProcErrorIndication:
		return "ErrorIndication"
	case pdu.ProcNASNonDeliveryIndication:
		return "NASNonDeliveryIndication"
	case pdu.ProcS1Setup:
		return "S1Setup"
	case pdu.ProcUEContextReleaseRequest:
		return "UEContextReleaseRequest"
	case pdu.ProcDownlinkS1CDMA:
		return "DownlinkS1CDMA"
	case pdu.ProcUplinkS1CDMA:
		return "UplinkS1CDMA"
	case pdu.ProcUEContextModification:
		return "UEContextModification"
	case pdu.ProcUECapabilityInfoIndication:
		return "UECapabilityInfoIndication"
	case pdu.ProcUEContextRelease:
		return "UEContextRelease"
	case pdu.ProcENBStatusTransfer:
		return "ENBStatusTransfer"
	case pdu.ProcMMEStatusTransfer:
		return "MMEStatusTransfer"
	case pdu.ProcDeactivateTrace:
		return "DeactivateTrace"
	case pdu.ProcTraceStart:
		return "TraceStart"
	case pdu.ProcTraceFailureIndication:
		return "TraceFailureIndication"
	case pdu.ProcENBConfigurationUpdate:
		return "ENBConfigurationUpdate"
	case pdu.ProcMMEConfigurationUpdate:
		return "MMEConfigurationUpdate"
	case pdu.ProcLocationReportingControl:
		return "LocationReportingControl"
	case pdu.ProcLocationReportFailure:
		return "LocationReportFailure"
	case pdu.ProcLocationReport:
		return "LocationReport"
	case pdu.ProcOverloadStart:
		return "OverloadStart"
	case pdu.ProcOverloadStop:
		return "OverloadStop"
	case pdu.ProcWriteReplaceWarning:
		return "WriteReplaceWarning"
	case pdu.ProcENBDirectInformationTransfer:
		return "ENBDirectInformationTransfer"
	case pdu.ProcMMEDirectInformationTransfer:
		return "MMEDirectInformationTransfer"
	case pdu.ProcPrivateMessage:
		return "PrivateMessage"
	case pdu.ProcENBConfigurationTransfer:
		return "ENBConfigurationTransfer"
	case pdu.ProcMMEConfigurationTransfer:
		return "MMEConfigurationTransfer"
	case pdu.ProcCellTrafficTrace:
		return "CellTrafficTrace"
	case pdu.ProcKill:
		return "Kill"
	case pdu.ProcPWSRestartIndication:
		return "PWSRestartIndication"
	case pdu.ProcERABModificationIndication:
		return "ERABModificationIndication"
	case pdu.ProcHandoverNotification:
		return "HandoverNotification"
	case pdu.ProcHandoverCancel:
		return "HandoverCancel"
	case pdu.ProcERABReleaseIndication:
		return "ERABReleaseIndication"
	case pdu.ProcSecondaryRATDataUsageReport:
		return "SecondaryRATDataUsageReport"
	default:
		return "unknown"
	}
}

func (s *Server) allowInboundProcedure(remoteAddr string, p *pdu.PDU) bool {
	if p == nil {
		return false
	}
	if p.Type == pdu.PDUTypeInitiatingMessage && p.ProcedureCode == pdu.ProcS1Setup {
		return true
	}
	v, ok := s.enbs.Load(remoteAddr)
	if !ok {
		s.log.Warn("s1ap: dropping procedure before S1Setup",
			zap.String("remote", remoteAddr),
			zap.Uint8("procedure_code", p.ProcedureCode),
			zap.String("pdu_type", p.Type.String()),
			zap.String("reason", "missing_enb_context"))
		return false
	}
	enb, ok := v.(*ENBContext)
	if !ok || enb == nil || !enb.SetupComplete ||
		(p.AssociationEpoch != 0 && enb.AssociationEpoch != p.AssociationEpoch) {
		s.log.Warn("s1ap: dropping procedure before S1Setup completion",
			zap.String("remote", remoteAddr),
			zap.Uint8("procedure_code", p.ProcedureCode),
			zap.String("pdu_type", p.Type.String()))
		return false
	}
	return true
}

func (s *Server) dispatchInitiating(remoteAddr string, p *pdu.PDU) {
	ies, err := decodeProcedureIEsCompat(p.Value)
	if err != nil {
		s.log.Warn("s1ap: IE decode error", zap.String("remote", remoteAddr), zap.Error(err))
		return
	}
	if !s.validateInboundProcedureIEs(remoteAddr, p, ies) {
		return
	}

	switch p.ProcedureCode {
	case pdu.ProcS1Setup:
		s.handleS1SetupRequest(remoteAddr, p, ies)
	case pdu.ProcPathSwitchRequest:
		s.handlePathSwitchRequest(remoteAddr, p, ies)
	case pdu.ProcInitialUEMessage:
		s.handleInitialUEMessage(remoteAddr, p, ies)
	case pdu.ProcUplinkNASTransport:
		s.handleUplinkNASTransport(remoteAddr, p, ies)
	case pdu.ProcUplinkUEAssociatedLPPaTransport:
		s.handleUplinkLPPa(remoteAddr, ies, p.AssociationEpoch)
	case pdu.ProcUEContextReleaseRequest:
		s.handleUEContextReleaseRequest(remoteAddr, p, ies)
	case pdu.ProcUECapabilityInfoIndication:
		s.handleUECapabilityInfoIndication(remoteAddr, p, ies)
	case pdu.ProcErrorIndication:
		s.handleErrorIndication(remoteAddr, p, ies)
	case pdu.ProcERABModificationIndication:
		s.handleERABModificationIndication(remoteAddr, p, ies)
	case pdu.ProcReset:
		s.handleReset(remoteAddr, p, ies)
	case pdu.ProcENBConfigurationUpdate:
		s.handleENBConfigurationUpdate(remoteAddr, p, ies)
	case pdu.ProcENBConfigurationTransfer:
		s.handleENBConfigurationTransfer(remoteAddr, p, ies)
	case pdu.ProcHandoverPreparation:
		s.handleHandoverRequired(remoteAddr, p, ies)
	case pdu.ProcHandoverNotification:
		s.handleHandoverNotify(remoteAddr, p, ies)
	case pdu.ProcHandoverCancel:
		s.handleHandoverCancel(remoteAddr, p, ies)
	case pdu.ProcENBStatusTransfer:
		s.handleENBStatusTransfer(remoteAddr, p, ies)
	case pdu.ProcPWSRestartIndication:
		s.handlePWSForward(p.ProcedureCode, ies)
	case pdu.ProcPWSFailureIndication:
		s.handlePWSForward(p.ProcedureCode, ies)
	case pdu.ProcSecondaryRATDataUsageReport:
		s.handleSecondaryRATDataUsageReport(remoteAddr, ies, p.AssociationEpoch)
	default:
		s.log.Warn("s1ap: unhandled initiating procedure",
			zap.Uint8("code", p.ProcedureCode),
			zap.String("remote", remoteAddr))
	}
}

func (s *Server) dispatchSuccessful(remoteAddr string, p *pdu.PDU, raw []byte) {
	ies, err := decodeProcedureIEsCompat(p.Value)
	if err != nil {
		s.log.Warn("s1ap: IE decode error (success)", zap.String("remote", remoteAddr), zap.Error(err))
		return
	}
	if !s.validateInboundProcedureIEs(remoteAddr, p, ies) {
		return
	}
	switch p.ProcedureCode {
	case pdu.ProcInitialContextSetup:
		s.handleInitialContextSetupResponse(remoteAddr, p, ies)
	case pdu.ProcERABSetup:
		s.handleERABSetupResponse(remoteAddr, p, raw, ies)
	case pdu.ProcERABModify:
		s.handleERABModifyResponse(remoteAddr, p, raw, ies)
	case pdu.ProcERABRelease:
		s.handleERABReleaseComplete(remoteAddr, p, raw, ies)
	case pdu.ProcUEContextRelease:
		s.handleUEContextReleaseComplete(remoteAddr, p, ies)
	case pdu.ProcUEContextModification:
		s.handleUEContextModificationResponse(remoteAddr, p, ies)
	case pdu.ProcHandoverResourceAllocation:
		s.handleHandoverRequestAck(remoteAddr, p, ies)
	case pdu.ProcWriteReplaceWarning, pdu.ProcKill:
		s.handlePWSResponseOnAssociation(remoteAddr, s.inboundAssociationEpoch(remoteAddr, p), p.ProcedureCode, ies)
	default:
		s.log.Debug("s1ap: unhandled successful outcome",
			zap.Uint8("code", p.ProcedureCode),
			zap.String("remote", remoteAddr))
	}
}

func (s *Server) dispatchUnsuccessful(remoteAddr string, p *pdu.PDU, raw []byte) {
	ies, err := decodeProcedureIEsCompat(p.Value)
	if err != nil {
		s.log.Warn("s1ap: IE decode error (unsuccessful)", zap.String("remote", remoteAddr), zap.Error(err))
		return
	}
	if !s.validateInboundProcedureIEs(remoteAddr, p, ies) {
		return
	}
	switch p.ProcedureCode {
	case pdu.ProcInitialContextSetup:
		s.handleInitialContextSetupFailure(remoteAddr, p, ies)
	case pdu.ProcERABSetup:
		s.log.Warn("s1ap: unsuccessful E-RAB Setup outcome received",
			zap.String("remote", remoteAddr),
			zap.Uint8("procedure_code", p.ProcedureCode),
			zap.String("pdu_choice", p.Type.String()),
			zap.String("criticality", p.Criticality.String()),
			zap.String("raw_s1ap_hex", hex.EncodeToString(raw)))
	case pdu.ProcERABModify:
		s.handleERABModifyFailure(remoteAddr, p, ies)
	case pdu.ProcHandoverResourceAllocation:
		s.handleHandoverRequestFailure(remoteAddr, p, ies)
	case pdu.ProcUEContextModification:
		s.handleUEContextModificationFailure(remoteAddr, p, ies)
	default:
		s.log.Debug("s1ap: unhandled unsuccessful outcome",
			zap.Uint8("code", p.ProcedureCode),
			zap.String("remote", remoteAddr))
	}
}

func decodeProcedureIEsCompat(data []byte) ([]pdu.ProtocolIE, error) {
	ies, err := pdu.DecodeProcedureIEContainer(data)
	if err == nil {
		return ies, nil
	}
	return pdu.DecodeIEContainer(data)
}

// handleDisconnect is called when an SCTP association is closed.
func (s *Server) handleDisconnect(remoteAddr string) {
	s.sends.Delete(remoteAddr)
	s.sctpWriters.Delete(remoteAddr)
	s.handleDisconnectedAssociationState(remoteAddr, 0)
}

func (s *Server) handleAssociationMessage(remoteAddr string, epoch uint64, data []byte) {
	operationLock := s.associationOperationLock(remoteAddr)
	operationLock.Lock()
	defer operationLock.Unlock()

	s.associationMu.Lock()
	value, ok := s.sctpWriters.Load(remoteAddr)
	if !ok || value.(*s1AssociationTransport).Epoch != epoch {
		s.associationMu.Unlock()
		s.log.Debug("s1ap: stale SCTP association message ignored",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", epoch))
		return
	}
	s.associationMu.Unlock()
	if s.postAssociationMessageValidation != nil {
		s.postAssociationMessageValidation(remoteAddr, epoch)
	}
	s.handleMessageOnAssociation(remoteAddr, epoch, data)
}

func (s *Server) handleAssociationDisconnect(remoteAddr string, epoch uint64, sendCh chan<- []byte, writer s1sctp.Writer) {
	var record *s1AssociationTransport
	s.associationMu.Lock()
	key := s1AssociationKey{Remote: remoteAddr, Epoch: epoch}
	if value, ok := s.sctpAssociations.Load(key); ok {
		record = value.(*s1AssociationTransport)
		record.closing.Store(true)
		s.s1TransportInvariantGeneration.Add(1)
	}
	s.associationMu.Unlock()
	// The physical association is already gone. closing is the global admission
	// gate while already-admitted receipt+commit readers drain. The terminal
	// marker is published only under the exclusive lifecycle lease below.
	// Join any already-admitted callback before terminalising this exact
	// association. This wait does not hold associationMu, a UE lock, or the
	// replacement lock; closing the SCTP writer has already unblocked any
	// callback waiting to transmit.
	operationLock := s.associationOperationLock(remoteAddr)
	operationLock.Lock()
	defer operationLock.Unlock()

	if record != nil {
		// A confirmed write is bounded and closes its writer on ambiguous
		// timeout, so joining it here cannot strand disconnect indefinitely.
		record.lifecycleMu.Lock()
		s.markAssociationTerminal(remoteAddr, epoch)
	} else {
		// No transport record means there can be no receipt/commit reader.
		s.markAssociationTerminal(remoteAddr, epoch)
	}
	s.associationMu.Lock()
	if record != nil {
		record.closed = true
		s.sctpAssociations.CompareAndDelete(key, record)
		s.s1TransportInvariantGeneration.Add(1)
	}
	if value, ok := s.sctpWriters.Load(remoteAddr); ok {
		current := value.(*s1AssociationTransport)
		if current.Epoch == epoch && current.Writer == writer && s.sctpWriters.CompareAndDelete(remoteAddr, current) {
			s.sends.CompareAndDelete(remoteAddr, sendCh)
		}
	}
	s.associationMu.Unlock()
	if record != nil {
		record.lifecycleMu.Unlock()
	}
	s.handleDisconnectedAssociationState(remoteAddr, epoch)
}

// installAssociationTransport publishes a single monotonic current owner for
// a remote address. Accept goroutines may reach this callback out of order;
// the larger accept epoch always wins, and the superseded exact association
// is closed outside the publication lock.
func (s *Server) installAssociationTransport(remoteAddr string, epoch uint64, sendCh chan<- []byte, writer s1sctp.Writer) bool {
	operationLock := s.associationOperationLock(remoteAddr)
	if !lockMutexBounded(operationLock, s.associationHandoffTimeout()) {
		if writer != nil {
			_ = writer.Close()
		}
		s.log.Warn("s1ap: rejecting same-remote SCTP reconnect while old callback is still active",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", epoch))
		return false
	}
	defer operationLock.Unlock()

	record := &s1AssociationTransport{Epoch: epoch, SendCh: sendCh, Writer: writer}
	if observed, ok := writer.(s1sctp.InvariantWriter); ok {
		observed.SetInvariantMutationHook(func() { s.s1TransportInvariantGeneration.Add(1) })
	}
	var superseded *s1AssociationTransport
	s.associationMu.Lock()
	if value, ok := s.sctpWriters.Load(remoteAddr); ok {
		current := value.(*s1AssociationTransport)
		if current.Epoch >= epoch {
			s.associationMu.Unlock()
			if writer != nil {
				_ = writer.Close()
			}
			return false
		}
		superseded = current
	}
	s.associationMu.Unlock()
	if superseded != nil {
		superseded.closing.Store(true)
		s.s1TransportInvariantGeneration.Add(1)
	}
	if superseded != nil && !lockRWMutexBounded(&superseded.lifecycleMu, s.associationHandoffTimeout()) {
		// The newer transport proves that this exact address has reconnected.
		// If an old receipt/commit reader misses the handoff bound, leave the old
		// epoch fail-closed and close its exact writer so every bounded receipt
		// converges. Do not publish terminal until a later close/disconnect (or a
		// retrying handoff) owns the exclusive lifecycle lease and joins readers.
		if superseded.Writer != nil {
			_ = superseded.Writer.Close()
		}
		if writer != nil {
			_ = writer.Close()
		}
		s.log.Warn("s1ap: rejecting same-remote SCTP reconnect while old writer is still active",
			zap.String("remote", remoteAddr), zap.Uint64("association_epoch", epoch),
			zap.Uint64("old_association_epoch", superseded.Epoch))
		return false
	}
	s.associationMu.Lock()
	// Revalidate after joining the old admission mutex. Another accept cannot
	// pass operationLock, but an explicit terminal path can mark the current
	// transport while the bounded join is in progress.
	if value, ok := s.sctpWriters.Load(remoteAddr); ok {
		current := value.(*s1AssociationTransport)
		if current != superseded || current.Epoch >= epoch {
			s.associationMu.Unlock()
			if superseded != nil {
				superseded.lifecycleMu.Unlock()
			}
			if writer != nil {
				_ = writer.Close()
			}
			return false
		}
	}
	if superseded != nil {
		// Close admission before inserting the FIFO drain barrier. Every send
		// which returned success before this point is ahead of that barrier;
		// every later sender observes the immutable terminal epoch and fails.
		superseded.closing.Store(true)
		superseded.closed = true
		s.s1TransportInvariantGeneration.Add(1)
		s.markAssociationTerminal(remoteAddr, superseded.Epoch)
	}
	s.associationMu.Unlock()

	if superseded != nil && superseded.Writer != nil {
		if ordered, ok := superseded.Writer.(s1sctp.OrderedWriter); ok {
			ctx, cancel := context.WithTimeout(context.Background(), s.associationHandoffTimeout())
			drainErr := ordered.DrainContext(ctx)
			cancel()
			if drainErr != nil {
				s.log.Warn("s1ap: superseded association FIFO did not drain cleanly",
					zap.String("remote", remoteAddr), zap.Uint64("association_epoch", superseded.Epoch), zap.Error(drainErr))
			}
		}
		_ = superseded.Writer.Close()
	}

	// The old FIFO has reached a terminal outcome (or its exact socket has
	// been closed on a bounded drain failure). Only now may the new same-address
	// association become visible.
	s.associationMu.Lock()
	if superseded != nil {
		value, ok := s.sctpWriters.Load(remoteAddr)
		if !ok || value.(*s1AssociationTransport) != superseded {
			s.associationMu.Unlock()
			superseded.lifecycleMu.Unlock()
			if writer != nil {
				_ = writer.Close()
			}
			return false
		}
	}
	s.sctpAssociations.Store(s1AssociationKey{Remote: remoteAddr, Epoch: epoch}, record)
	s.sctpWriters.Store(remoteAddr, record)
	s.sends.Store(remoteAddr, sendCh)
	s.s1TransportInvariantGeneration.Add(1)
	s.associationMu.Unlock()
	if superseded != nil {
		superseded.lifecycleMu.Unlock()
	}
	return true
}

const defaultAssociationHandoffTimeout = 2 * time.Second

func (s *Server) associationHandoffTimeout() time.Duration {
	if s.associationHandoffTimeoutOverride > 0 {
		return s.associationHandoffTimeoutOverride
	}
	return defaultAssociationHandoffTimeout
}

func (s *Server) associationOperationLock(remoteAddr string) *sync.Mutex {
	value, _ := s.associationOperationLocks.LoadOrStore(remoteAddr, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func lockMutexBounded(mu *sync.Mutex, timeout time.Duration) bool {
	if mu.TryLock() {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if mu.TryLock() {
				return true
			}
		case <-timer.C:
			return false
		}
	}
}

func lockRWMutexBounded(mu *sync.RWMutex, timeout time.Duration) bool {
	if mu.TryLock() {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if mu.TryLock() {
				return true
			}
		case <-timer.C:
			return false
		}
	}
}

// closeAssociationEpoch terminalises only the captured SCTP instance. The
// transport's disconnect callback performs epoch-scoped eNB/UE cleanup; an
// old failure can never close a newer association at the same remote address.
func (s *Server) closeAssociationEpoch(remoteAddr string, epoch uint64, reason string) {
	if epoch == 0 {
		return
	}
	s.associationMu.Lock()
	value, ok := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	s.associationMu.Unlock()
	if !ok {
		return
	}
	record := value.(*s1AssociationTransport)
	record.closing.Store(true)
	s.s1TransportInvariantGeneration.Add(1)
	record.lifecycleMu.Lock()
	s.markAssociationTerminal(remoteAddr, epoch)
	s.associationMu.Lock()
	record.closed = true
	s.associationMu.Unlock()
	if record.Writer != nil {
		_ = record.Writer.Close()
	}
	record.lifecycleMu.Unlock()
	s.log.Warn("s1ap: exact SCTP association terminalised",
		zap.String("remote", remoteAddr), zap.Uint64("association_epoch", epoch), zap.String("reason", reason))
}

func (s *Server) associationIsCurrent(remoteAddr string, epoch uint64) bool {
	if s.associationUnavailable(remoteAddr, epoch) {
		return false
	}
	value, ok := s.sctpWriters.Load(remoteAddr)
	if epoch == 0 {
		return !ok // legacy tests have no production association record
	}
	return ok && value.(*s1AssociationTransport).Epoch == epoch && !value.(*s1AssociationTransport).closing.Load()
}

func (s *Server) markAssociationTerminal(remoteAddr string, epoch uint64) {
	if remoteAddr == "" || epoch == 0 {
		return
	}
	s.terminalAssociations.Store(s1AssociationKey{Remote: remoteAddr, Epoch: epoch}, struct{}{})
}

func (s *Server) associationTerminal(remoteAddr string, epoch uint64) bool {
	if remoteAddr == "" || epoch == 0 {
		return false
	}
	_, terminal := s.terminalAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch})
	return terminal
}

// associationUnavailable is the admission predicate. closing becomes visible
// before the lifecycle writer waits for existing receipt+commit readers;
// terminal becomes visible only after those readers have drained.
func (s *Server) associationUnavailable(remoteAddr string, epoch uint64) bool {
	if s.associationTerminal(remoteAddr, epoch) {
		return true
	}
	if value, ok := s.sctpAssociations.Load(s1AssociationKey{Remote: remoteAddr, Epoch: epoch}); ok {
		return value.(*s1AssociationTransport).closing.Load()
	}
	return false
}

func (s *Server) storeENBIfAssociationCurrent(remoteAddr string, epoch uint64, enb *ENBContext) bool {
	s.associationMu.Lock()
	defer s.associationMu.Unlock()
	if !s.associationIsCurrent(remoteAddr, epoch) {
		return false
	}
	s.enbs.Store(remoteAddr, enb)
	return true
}

func (s *Server) handleDisconnectedAssociationState(remoteAddr string, epoch uint64) {
	// Direct/test callers and non-transport terminal paths share the same
	// monotonic association-wide admission fence.
	s.markAssociationTerminal(remoteAddr, epoch)
	s.abortS1ReplacementsForAssociationEpoch(remoteAddr, epoch, "sctp-association-disconnect")
	if value, ok := s.enbs.Load(remoteAddr); ok {
		enb := value.(*ENBContext)
		if enb.AssociationEpoch == epoch && s.enbs.CompareAndDelete(remoteAddr, enb) {
			s.enbTracker.Remove(remoteAddr)
			metrics.S1APConnectedENBs.Dec()
		}
	}

	evicted := 0
	preserved := 0
	for _, ue := range s.ueManager.List() {
		lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
		if !ok {
			continue
		}
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
		hoMatch := ue.HOState != uecontext.HOStateNone &&
			((ue.HOSrcENBAddr == remoteAddr && ue.HOSrcAssociationEpoch == epoch) ||
				(ue.HOTargetENBAddr == remoteAddr && ue.HOTargetAssociationEpoch == epoch))
		pathSwitchMatch := ue.S1PathSwitchPending && ue.S1PathSwitchRemote == remoteAddr && ue.S1PathSwitchAssociationEpoch == epoch
		bindingMatch := ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == epoch
		valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1DisconnectPending &&
			(hoMatch || pathSwitchMatch || bindingMatch)
		if !valid {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			lifetime.Release()
			continue
		}
		ue.S1AssociationOperations++
		ue.S1DisconnectPending = true
		ue.S1DisconnectRemote = remoteAddr
		ue.S1DisconnectAssociationEpoch = epoch
		ue.S1DisconnectQuiesce = make(chan struct{})
		ue.S1DisconnectQuiesceSignalled = false
		signalTerminalQuiesceLocked(ue)
		disconnectQuiesce := ue.S1DisconnectQuiesce
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if s.afterAssociationDisconnectUEAdmitted != nil {
			s.afterAssociationDisconnectUEAdmitted(ue, lifetime)
		}
		select {
		case <-disconnectQuiesce:
		case <-time.After(s.associationHandoffTimeout()):
			// A callback which fails to drain cannot be allowed to race a local
			// idle publication. Convert the exact UE to owned terminal cleanup;
			// the final outstanding lifetime release performs the removal once.
			s.s1ReplacementMu.Lock()
			ue.Lock()
			if disconnectOwnerMatchesLocked(ue, remoteAddr, epoch) {
				clearDisconnectOwnerLocked(ue)
				ue.S1TerminalRemovalPending = true
				ue.S1TerminalNetworkDetachPending = true
			}
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
			continue
		}

		// The admission counter prevents replacement reservation while the test
		// seam or scheduler runs, but other terminal work may still have changed
		// this UE. Revalidate lifetime and exact epoch ownership in the same
		// replacementMu -> UE critical section as the disconnect mutation.
		s.s1ReplacementMu.Lock()
		ue.Lock()
		owner, ownerOK = s.ueManager.GetByMMEID(ue.MMEUES1APID)
		hoMatch = ue.HOState != uecontext.HOStateNone &&
			((ue.HOSrcENBAddr == remoteAddr && ue.HOSrcAssociationEpoch == epoch) ||
				(ue.HOTargetENBAddr == remoteAddr && ue.HOTargetAssociationEpoch == epoch))
		pathSwitchMatch = ue.S1PathSwitchPending && ue.S1PathSwitchRemote == remoteAddr && ue.S1PathSwitchAssociationEpoch == epoch
		bindingMatch = ue.ENBGlobalID == remoteAddr && ue.S1AssociationEpoch == epoch
		valid = ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
			disconnectOwnerMatchesLocked(ue, remoteAddr, epoch) &&
			(hoMatch || pathSwitchMatch || bindingMatch)
		if !valid {
			if disconnectOwnerMatchesLocked(ue, remoteAddr, epoch) {
				clearDisconnectOwnerLocked(ue)
			}
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
			continue
		}
		if hoMatch {
			ue.StopTimer("T_HO_PREP")
			ue.StopTimer("T_HO_EXEC")
			clearHandoverStateLocked(ue)
		}
		if pathSwitchMatch {
			clearPathSwitchReservationLocked(ue)
		}
		if !bindingMatch {
			clearDisconnectOwnerLocked(ue)
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			s.finishUEAssociationOperationWithLifetime(ue, lifetime)
			continue
		}
		emmState := ue.EMMState
		preserveEPS := emmState == emm.StateRegistered ||
			emmState == emm.StateTrackingAreaUpdating ||
			emmState == emm.StateServiceRequestInitiated
		if preserveEPS {
			mmeID := ue.MMEUES1APID
			enbUEID := ue.ENBS1APID
			imsi := ue.IMSI
			apn := ue.APN
			var rollbackOldGUTI, rollbackPendingGUTI *emm.GUTI
			if ue.TAUCompletePending || ue.GUTIReallocPending {
				rollbackOldGUTI, rollbackPendingGUTI = abortPendingTAUCompleteLocked(ue)
			}
			if ue.AttachStep == uecontext.AttachStepWaitingTAUComplete {
				ue.AttachStep = uecontext.AttachStepNone
				ue.SetEMMState(emm.StateRegistered)
			}
			if isResumeICSAttachStep(ue.AttachStep) {
				ue.AttachStep = uecontext.AttachStepNone
				ue.SetEMMState(emm.StateRegistered)
			}
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			if rollbackPendingGUTI != nil {
				s.ueManager.RemoveGUTIAlias(ue, rollbackPendingGUTI)
			}
			if rollbackOldGUTI != nil {
				s.ueManager.AddGUTIAlias(ue, rollbackOldGUTI)
			}
			ownerID, started, noSessions, operationConsumed :=
				s.beginDisconnectedAssociationRABR(ue, remoteAddr, epoch, lifetime)
			// The old S1 binding is gone. A pending LPP NAS PDU (or LPPa
			// Initiation Request) must not be delivered through a later,
			// unrelated service resumption.
			s.ClearPendingLPP(mmeID)
			s.ClearPendingLPPa(mmeID)
			if !operationConsumed || (!started && !noSessions) {
				// The exact disconnect owner could not be published. Do not expose
				// the dead access binding as a pageable retained context. Publish
				// terminal cleanup while this operation is still admitted; its final
				// release owns RemoveWithCleanup and exact detached DSR publication.
				s.log.Warn("s1ap: disconnect RABR owner admission failed; evicting UE",
					zap.String("imsi", imsi), zap.Uint32("mme_ue_id", mmeID),
					zap.String("remote", remoteAddr))
				s.s1ReplacementMu.Lock()
				ue.Lock()
				if disconnectOwnerMatchesLocked(ue, remoteAddr, epoch) {
					clearDisconnectOwnerLocked(ue)
					ue.S1TerminalRemovalPending = true
					ue.S1TerminalNetworkDetachPending = true
				}
				ue.Unlock()
				s.s1ReplacementMu.Unlock()
				s.finishUEAssociationOperationWithLifetime(ue, lifetime)
				evicted++
				continue
			}
			s.log.Info("s1ap: preserving UE EPS context on eNB disconnect",
				zap.String("imsi", imsi),
				zap.Uint32("mme_ue_id", mmeID),
				zap.Uint32("old_enb_ue_id", enbUEID),
				zap.String("apn", apn),
				zap.String("remote", remoteAddr),
				zap.String("emm_state", emmState.String()),
				zap.String("ecm_state", emm.ECMIdle.String()),
				zap.String("delete_reason", "s1_only_disconnect"),
				zap.Bool("s11_delete_required", false),
				zap.String("disconnect_rabr_owner", ownerID),
				zap.Bool("disconnect_rabr_started", started),
				zap.Bool("disconnect_rabr_no_sessions", noSessions))
			if noSessions {
				s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, "ENB_DISCONNECT_NO_S11_SESSIONS")
				s.armReachabilityForIdle(ue, "enb-disconnect-no-s11-sessions")
			}
			preserved++
			continue
		}
		mmeID := ue.MMEUES1APID
		imsi := ue.IMSI
		apn := ue.APN
		// Publish terminal intent while this exact disconnect operation is
		// still counted. Other admitted operations drain first; the last
		// release owns idempotent S1/S11 cleanup and Manager removal.
		ue.S1TerminalRemovalPending = true
		ue.S1TerminalNetworkDetachPending = true
		clearDisconnectOwnerLocked(ue)
		ue.Unlock()
		s.s1ReplacementMu.Unlock()

		s.log.Info("s1ap: evicting UE on eNB disconnect",
			zap.String("imsi", imsi),
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("apn", apn),
			zap.String("remote", remoteAddr))

		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
		evicted++
	}

	s.log.Info("s1ap: eNB association disconnected",
		zap.String("remote", remoteAddr),
		zap.Uint64("association_epoch", epoch),
		zap.Int("preserved_ues", preserved),
		zap.Int("evicted_ues", evicted))
}

func disconnectOwnerMatchesLocked(ue *uecontext.Context, remote string, epoch uint64) bool {
	return ue != nil && ue.S1DisconnectPending && ue.S1DisconnectRemote == remote &&
		ue.S1DisconnectAssociationEpoch == epoch
}

func clearDisconnectOwnerLocked(ue *uecontext.Context) {
	if ue == nil {
		return
	}
	ue.S1DisconnectPending = false
	ue.S1DisconnectRemote = ""
	ue.S1DisconnectAssociationEpoch = 0
	ue.S1DisconnectQuiesce = nil
	ue.S1DisconnectQuiesceSignalled = false
}

// Shutdown drains active UE sessions by sending Delete Session Requests for all UEs
// that have an established S11 session, then removes them from the in-memory manager.
// Intended for graceful MME shutdown on SIGTERM. DSRs are fire-and-forget UDP so they
// are delivered even if we return before the DSRsp arrives. The ctx deadline is checked
// between UEs to bound how long shutdown can block.
func (s *Server) Shutdown(ctx context.Context) {
	// Stop admitting new SCTP callbacks before terminal ownership is claimed.
	// Already-admitted handlers retain Manager operation leases and are joined
	// by RemoveWithCleanup below.
	s.transportMu.Lock()
	sctpSrv := s.sctpSrv
	s.transportMu.Unlock()
	if sctpSrv != nil {
		if err := sctpSrv.Close(); err != nil {
			s.log.Warn("s1ap: SCTP transport close error", zap.Error(err))
		} else {
			s.log.Info("s1ap: SCTP transport closed")
		}
	}
	// Release every replacement lifetime lease before worker/transport
	// teardown so Manager.Remove cannot wait on an orphaned owner.
	s.abortAllS1Replacements("server-shutdown")
	ues := s.ueManager.List()
	s.log.Info("s1ap: graceful shutdown: draining sessions", zap.Int("ues", len(ues)))
	drained := 0
	deadlineReached := false
	for _, ue := range ues {
		select {
		case <-ctx.Done():
			s.log.Warn("s1ap: shutdown deadline reached, abandoning remaining sessions",
				zap.Int("remaining", len(ues)-drained))
			deadlineReached = true
		default:
		}
		if deadlineReached {
			break
		}
		ue.Lock()
		wasAttached := ue.EMMState == emm.StateRegistered ||
			(ue.EMMState == emm.StateTrackingAreaUpdating && ue.SGWC_TEID != 0)
		ue.Unlock()
		removed := s.ueManager.RemoveWithCleanup(ue, s.cleanupNetworkDetach)
		if removed && wasAttached {
			metrics.AttachedUEs.Dec()
		}
		if removed {
			drained++
		}
	}
	s.log.Info("s1ap: graceful shutdown complete", zap.Int("drained", drained))
}

// getENB returns the ENBContext for a remote address, or nil.
func (s *Server) getENB(remoteAddr string) *ENBContext {
	v, ok := s.enbs.Load(remoteAddr)
	if !ok {
		return nil
	}
	return v.(*ENBContext)
}

func (s *Server) currentAssociationEpoch(remoteAddr string) uint64 {
	s.associationMu.Lock()
	defer s.associationMu.Unlock()
	value, ok := s.sctpWriters.Load(remoteAddr)
	if !ok {
		return 0
	}
	return value.(*s1AssociationTransport).Epoch
}

// inboundAssociationEpoch returns immutable receive metadata when present.
// The fallback is retained only for direct legacy unit-test calls which build
// a PDU by hand; production-decoded PDUs always carry a non-zero SCTP epoch.
func (s *Server) inboundAssociationEpoch(remoteAddr string, p *pdu.PDU) uint64 {
	if p != nil && p.AssociationEpoch != 0 {
		return p.AssociationEpoch
	}
	return s.currentAssociationEpoch(remoteAddr)
}

// getUEAndENB looks up UE context by MME UE S1AP ID and its associated eNB.
func (s *Server) getUEAndENB(mmeUEID uint32) (*uecontext.Context, *ENBContext) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return nil, nil
	}
	ue.Lock()
	enbAddr := ue.ENBGlobalID // stored as remote addr in Phase 1 for simplicity
	ue.Unlock()

	enb := s.getENB(enbAddr)
	return ue, enb
}
