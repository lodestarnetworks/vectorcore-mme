// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package s6a implements the S6a Diameter interface (3GPP TS 29.272).
// The MME is the Diameter client; it connects outbound to the HSS.
package s6a

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/diameter/peer"
	"github.com/vectorcore/mme/internal/diameter/s13"
	"github.com/vectorcore/mme/internal/diameter/sgd"
	"github.com/vectorcore/mme/internal/diameter/slg"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/lcsnotify"
	"github.com/vectorcore/mme/internal/sls"
	smsservice "github.com/vectorcore/mme/internal/sms"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	vendor3GPP    = 10415
	appIDS6a      = diam.TGPP_S6A_APP_ID
	ratTypeEUTRAN = 1004
)

// ResultHandler is the callback interface that s1ap.Server implements.
// S6a calls these methods asynchronously when Diameter answers arrive.
type ResultHandler interface {
	HandleAIAResultGeneration(mmeUEID uint32, requestGeneration uint64, rand, xres, autn, kasme []byte, err error)
	HandleULAResultWithSubscriberProfileGenerationAndSMS(mmeUEID uint32, requestGeneration uint64, msisdn string, profile *gateway.SubscriberProfile, smsRegistered *bool, err error)
}

// Handlers is the S6a Diameter client.
// It implements the s1ap.S6aClient interface (SendAIR, SendULR, SendPUR).
type Handlers struct {
	cfg         config.S6aConfig
	diameterCfg config.DiameterConfig
	nfCfg       config.NFConfig
	ueManager   *uecontext.Manager
	nas         ResultHandler
	detachFn    func(ue *uecontext.Context) bool // optional; owns quiesce, cleanup, and removal
	log         *zap.Logger

	settings *sm.Settings

	peers *peer.Manager

	pendingAIR  sync.Map // sessionID string → pendingS6aRequest
	pendingULR  sync.Map // sessionID string → pendingS6aRequest
	pendingS13  sync.Map // sessionID string → pendingS13
	pendingOFR  sync.Map // sessionID string → chan sgd.MOAnswer
	pendingALR  sync.Map // sessionID string → chan uint32
	mtResults   sync.Map // exact inbound TFR identity -> cachedMTResult
	s13Cfg      config.S13Config
	sgdCfg      config.SGdConfig
	slgCfg      config.SLgConfig
	slgTx       *slgTransactions
	pendingLRA  sync.Map // Session-Id -> chan error
	slsProvider interface {
		RequestPosition(context.Context, string, uint32, []byte, uint32, bool) (sls.PositionResult, error)
		AbortPosition(uint32)
	}
	// lcsNotifier sends the TS 23.271 §9.1.15 step 4 LCS location-notification
	// over NAS (s1ap.Server implements this). Nil-safe: handlePLR treats a
	// missing notifier as "cannot notify", failing closed for
	// RESTRICTED_IF_NO_RESPONSE and open for ALLOWED_IF_NO_RESPONSE, matching
	// each value's no-response rule.
	lcsNotifier interface {
		SendLocationNotification(mme uint32, notificationType lcsnotify.NotificationType, wait bool, timeout time.Duration) (bool, error)
	}

	sessionSeq atomic.Uint64
	// asyncRequestTimeoutOverride is a deterministic test seam. AIR/ULR have
	// no stateful Diameter session and therefore require an explicit local
	// response bound so pending ownership cannot leak indefinitely.
	asyncRequestTimeoutOverride time.Duration
	// asyncRequestWriteTimeoutOverride bounds the admitted request-wire phase
	// in deterministic tests. Production closes a stuck peer at the fixed
	// default so the exact UE lifetime can always converge.
	asyncRequestWriteTimeoutOverride time.Duration
	asyncInvariantMu                 sync.Mutex
	asyncInvariantGeneration         uint64
	asyncInvariantOwners             map[asyncS6aOwnerKey]*asyncS6aOwnerState
	// selectPeerOverride is a deterministic wire-lifecycle test seam. Nil in
	// production; normal routing always uses the shared peer manager.
	selectPeerOverride func(uint32, string) (*peer.Peer, error)
}

const mtResultCacheTTL = 2 * time.Minute
const defaultAsyncS6aRequestTimeout = 10 * time.Second

type cachedMTResult struct {
	result    uint32
	rpui      []byte
	expiresAt time.Time
}

type pendingS13 struct {
	mmeUEID           uint32
	requestGeneration uint64
	timer             *time.Timer
	imei              string
	imeisv            string
	wire              *asyncS6aWireState
}

type pendingS6aRequest struct {
	mmeUEID           uint32
	requestGeneration uint64
	procedure         string
	timer             *time.Timer
	wire              *asyncS6aWireState
}

// asyncS6aWireState joins a response or zero-duration timeout which arrives
// while the request write is still completing. State written before done is
// closed is immutable and visible to every waiter.
type asyncS6aWireState struct {
	done      chan struct{}
	succeeded bool
	once      sync.Once
}

type asyncS6aOwnerKey struct {
	mmeUEID    uint32
	procedure  string
	generation uint64
}

type asyncS6aOwnerState struct {
	pending         bool
	timer           bool
	published       bool
	answerCallback  bool
	timeoutCallback bool
	wireSend        bool
}

// S6AInvariantSnapshot is an identifiers-free, internally consistent view of
// every AIR/ULR/ECR request owner from reservation through answer/timeout.
type S6AInvariantSnapshot struct {
	Generation             uint64
	PendingAIR             int
	PendingULR             int
	PendingECR             int
	ActiveRequestTimers    int
	ActiveAnswerCallbacks  int
	ActiveTimeoutCallbacks int
	ActiveOwnerLeases      int
	ActiveRequestWireSends int
}

func decodePendingS6aRequest(value any) (pendingS6aRequest, bool) {
	switch pending := value.(type) {
	case *pendingS6aRequest:
		if pending == nil {
			return pendingS6aRequest{}, false
		}
		return *pending, true
	case pendingS6aRequest:
		return pending, true
	case uint32:
		// Legacy unit fixtures may inject only an MME ID. Generation zero is
		// accepted only by the direct test-compatible S1AP callback path; every
		// production request reserves and carries a non-zero generation.
		return pendingS6aRequest{mmeUEID: pending}, true
	default:
		return pendingS6aRequest{}, false
	}
}

func (h *Handlers) reserveAsyncRequestGeneration(mmeUEID uint32, procedure string) (uint64, error) {
	if owner, ok := h.nas.(interface {
		BeginS6aRequestOwner(uint32, string) (uint64, error)
	}); ok {
		generation, err := owner.BeginS6aRequestOwner(mmeUEID, procedure)
		if err == nil {
			h.registerAsyncInvariantOwner(mmeUEID, procedure, generation)
		}
		return generation, err
	}
	if h.ueManager == nil {
		return 0, fmt.Errorf("%s: UE manager unavailable", procedure)
	}
	ue, ok := h.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return 0, fmt.Errorf("%s: UE %d not found", procedure, mmeUEID)
	}
	lease, ok := h.ueManager.AcquireCommitLifetime(ue)
	if !ok {
		return 0, fmt.Errorf("%s: UE %d is terminal", procedure, mmeUEID)
	}
	defer lease.Release()
	ue.Lock()
	defer ue.Unlock()
	if !lease.Valid() {
		return 0, fmt.Errorf("%s: UE %d lifetime changed", procedure, mmeUEID)
	}
	var generation *uint64
	switch procedure {
	case "AIR":
		generation = &ue.S6aAIRGeneration
	case "ULR":
		generation = &ue.S6aULRGeneration
	case "ECR":
		generation = &ue.S13RequestGeneration
	default:
		return 0, fmt.Errorf("unsupported asynchronous procedure %q", procedure)
	}
	if *generation == ^uint64(0) {
		return 0, fmt.Errorf("%s: UE %d request generation exhausted", procedure, mmeUEID)
	}
	*generation++
	h.registerAsyncInvariantOwner(mmeUEID, procedure, *generation)
	return *generation, nil
}

func (h *Handlers) cancelAsyncRequestOwner(mmeUEID uint32, procedure string, generation uint64) {
	if owner, ok := h.nas.(interface {
		CancelS6aRequestOwner(uint32, string, uint64)
	}); ok {
		owner.CancelS6aRequestOwner(mmeUEID, procedure, generation)
	}
	h.cancelAsyncInvariantOwner(mmeUEID, procedure, generation)
}

func (h *Handlers) asyncRequestOwnerValid(mmeUEID uint32, procedure string, generation uint64) bool {
	if owner, ok := h.nas.(interface {
		S6aRequestOwnerValid(uint32, string, uint64) bool
	}); ok {
		return owner.S6aRequestOwnerValid(mmeUEID, procedure, generation)
	}
	return true
}

func (h *Handlers) asyncRequestTimeout() time.Duration {
	if h.asyncRequestTimeoutOverride > 0 {
		return h.asyncRequestTimeoutOverride
	}
	return defaultAsyncS6aRequestTimeout
}

func (h *Handlers) asyncRequestWriteTimeout() time.Duration {
	if h.asyncRequestWriteTimeoutOverride > 0 {
		return h.asyncRequestWriteTimeoutOverride
	}
	return 2 * time.Second
}

func newAsyncS6aWireState() *asyncS6aWireState {
	return &asyncS6aWireState{done: make(chan struct{})}
}

func (w *asyncS6aWireState) complete(succeeded bool) {
	if w == nil {
		return
	}
	w.once.Do(func() {
		w.succeeded = succeeded
		close(w.done)
	})
}

func (w *asyncS6aWireState) wait() bool {
	if w == nil {
		return true
	}
	<-w.done
	return w.succeeded
}

// writeAsyncRequestBounded keeps the exact request owner live until the
// Diameter write has either returned or a timeout has closed and joined the
// peer connection. SCTP does not implement SetWriteDeadline in the deployed
// library, so closing the exact connection is the only portable way to abort
// a blocked kernel write. Close is required to unblock Conn.Write; joining the
// goroutine prevents a stale request from escaping after ownership drains.
func (h *Handlers) writeAsyncRequestBounded(message *diam.Message, connection diam.Conn) error {
	if message == nil || connection == nil {
		return fmt.Errorf("diameter: missing request message or connection")
	}
	timeout := h.asyncRequestWriteTimeout()
	result := make(chan error, 1)
	go func() {
		_, err := message.WriteTo(connection)
		result <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-timer.C:
		connection.Close()
		writeErr := <-result
		if writeErr != nil {
			return fmt.Errorf("diameter request write timed out after %s: %w", timeout, writeErr)
		}
		return fmt.Errorf("diameter request write timed out after %s", timeout)
	}
}

func (h *Handlers) armS6aRequestTimeout(pendingMap *sync.Map, sessionID string, pending *pendingS6aRequest, onTimeout func()) {
	pending.timer = time.AfterFunc(h.asyncRequestTimeout(), func() {
		if !pending.wire.wait() {
			return
		}
		if pendingMap.CompareAndDelete(sessionID, pending) {
			finish, ok := h.beginAsyncInvariantCallback(pending.mmeUEID, pending.procedure, pending.requestGeneration, true)
			if !ok {
				return
			}
			defer finish()
			onTimeout()
		}
	})
}

// CancelAsyncRequestOwner removes the Diameter half of an exact request when
// Manager removal/Reset has cancelled its S1AP lifetime owner. It is safe to
// call after an answer already claimed the entry.
func (h *Handlers) CancelAsyncRequestOwner(mmeUEID uint32, procedure string, generation uint64) {
	var pendingMap *sync.Map
	switch procedure {
	case "AIR":
		pendingMap = &h.pendingAIR
	case "ULR":
		pendingMap = &h.pendingULR
	case "ECR":
		h.pendingS13.Range(func(key, value any) bool {
			pending, ok := value.(*pendingS13)
			if ok && pending.mmeUEID == mmeUEID && pending.requestGeneration == generation &&
				h.pendingS13.CompareAndDelete(key, pending) {
				if pending.timer != nil {
					pending.timer.Stop()
				}
				pending.wire.complete(false)
			}
			return true
		})
		h.cancelAsyncInvariantOwner(mmeUEID, procedure, generation)
		return
	default:
		return
	}
	pendingMap.Range(func(key, value any) bool {
		pending, ok := decodePendingS6aRequest(value)
		if ok && pending.mmeUEID == mmeUEID && pending.requestGeneration == generation &&
			pendingMap.CompareAndDelete(key, value) {
			if pending.timer != nil {
				pending.timer.Stop()
			}
			pending.wire.complete(false)
		}
		return true
	})
	h.cancelAsyncInvariantOwner(mmeUEID, procedure, generation)
}

func (h *Handlers) registerAsyncInvariantOwner(mmeUEID uint32, procedure string, generation uint64) {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	if h.asyncInvariantGeneration == 0 {
		h.asyncInvariantGeneration = 1
	}
	if h.asyncInvariantOwners == nil {
		h.asyncInvariantOwners = make(map[asyncS6aOwnerKey]*asyncS6aOwnerState)
	}
	if h.asyncInvariantOwners[key] == nil {
		// Reservation is the lifecycle linearization point. Count the logical
		// request and its bounded timeout from here, including the short gap
		// before the Diameter Session-Id map and concrete timer are published.
		// This keeps every coherent snapshot conservative and prevents a
		// request owner from being mistaken for quiescence.
		h.asyncInvariantOwners[key] = &asyncS6aOwnerState{pending: true, timer: true}
		h.asyncInvariantGeneration++
	}
	h.asyncInvariantMu.Unlock()
}

func (h *Handlers) publishAsyncInvariantPending(mmeUEID uint32, procedure string, generation uint64) bool {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	defer h.asyncInvariantMu.Unlock()
	owner := h.asyncInvariantOwners[key]
	if owner == nil || !owner.pending || !owner.timer || owner.published || owner.answerCallback || owner.timeoutCallback {
		return false
	}
	owner.published = true
	h.asyncInvariantGeneration++
	return true
}

func (h *Handlers) beginAsyncInvariantWire(mmeUEID uint32, procedure string, generation uint64) bool {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	defer h.asyncInvariantMu.Unlock()
	owner := h.asyncInvariantOwners[key]
	if owner == nil || !owner.pending || !owner.timer || !owner.published || owner.wireSend ||
		owner.answerCallback || owner.timeoutCallback {
		return false
	}
	owner.wireSend = true
	h.asyncInvariantGeneration++
	return true
}

func (h *Handlers) finishAsyncInvariantWire(mmeUEID uint32, procedure string, generation uint64) {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	if owner := h.asyncInvariantOwners[key]; owner != nil && owner.wireSend {
		owner.wireSend = false
		h.asyncInvariantGeneration++
	}
	h.asyncInvariantMu.Unlock()
}

// beginAsyncRequestWire transfers the S1 owner into a bounded request write
// before any Diameter bytes are emitted. The finish result says whether the
// exact request may remain pending for an answer after the write.
func (h *Handlers) beginAsyncRequestWire(mmeUEID uint32, procedure string, generation uint64) (func(bool) bool, bool) {
	var finishOwner func(bool) bool
	if owner, ok := h.nas.(interface {
		BeginS6aRequestWire(uint32, string, uint64) (func(bool) bool, bool)
	}); ok {
		var admitted bool
		finishOwner, admitted = owner.BeginS6aRequestWire(mmeUEID, procedure, generation)
		if !admitted {
			return nil, false
		}
	} else {
		finishOwner = func(written bool) bool { return written }
	}
	if !h.beginAsyncInvariantWire(mmeUEID, procedure, generation) {
		finishOwner(false)
		return nil, false
	}
	var once sync.Once
	keep := false
	return func(written bool) bool {
		once.Do(func() {
			keep = finishOwner(written)
			h.finishAsyncInvariantWire(mmeUEID, procedure, generation)
		})
		return keep
	}, true
}

func (h *Handlers) claimAsyncInvariantCallback(mmeUEID uint32, procedure string, generation uint64, timeout bool) bool {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	defer h.asyncInvariantMu.Unlock()
	owner := h.asyncInvariantOwners[key]
	if owner == nil || !owner.pending || !owner.timer || owner.wireSend {
		return false
	}
	owner.pending = false
	owner.timer = false
	owner.timeoutCallback = timeout
	owner.answerCallback = !timeout
	h.asyncInvariantGeneration++
	return true
}

func (h *Handlers) finishAsyncInvariantCallback(mmeUEID uint32, procedure string, generation uint64) {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	if owner := h.asyncInvariantOwners[key]; owner != nil && (owner.answerCallback || owner.timeoutCallback) {
		delete(h.asyncInvariantOwners, key)
		h.asyncInvariantGeneration++
	}
	h.asyncInvariantMu.Unlock()
}

// beginAsyncInvariantCallback atomically transfers the counts-only request
// owner into an answer or timeout callback owner. Generation zero is retained
// solely for old direct decoder fixtures; no production reservation emits it.
func (h *Handlers) beginAsyncInvariantCallback(mmeUEID uint32, procedure string, generation uint64, timeout bool) (func(), bool) {
	if generation == 0 {
		return func() {}, true
	}
	if !h.claimAsyncInvariantCallback(mmeUEID, procedure, generation, timeout) {
		// The Manager/Reset cancellation may have won after the Diameter map
		// entry was claimed. Settle the S1 half as well; never resurrect it.
		h.cancelAsyncRequestOwner(mmeUEID, procedure, generation)
		return nil, false
	}
	return func() { h.finishAsyncInvariantCallback(mmeUEID, procedure, generation) }, true
}

func (h *Handlers) cancelAsyncInvariantOwner(mmeUEID uint32, procedure string, generation uint64) {
	key := asyncS6aOwnerKey{mmeUEID: mmeUEID, procedure: procedure, generation: generation}
	h.asyncInvariantMu.Lock()
	if h.asyncInvariantOwners[key] != nil {
		delete(h.asyncInvariantOwners, key)
		h.asyncInvariantGeneration++
	}
	h.asyncInvariantMu.Unlock()
}

// InvariantSnapshot returns one coherent counts-only snapshot. The generation
// advances on every owner publication, pending/timer transition, callback
// claim, cancellation, and completion, so two equal samples exclude same-count
// ABA activity.
func (h *Handlers) InvariantSnapshot() S6AInvariantSnapshot {
	h.asyncInvariantMu.Lock()
	defer h.asyncInvariantMu.Unlock()
	if h.asyncInvariantGeneration == 0 {
		h.asyncInvariantGeneration = 1
	}
	snapshot := S6AInvariantSnapshot{Generation: h.asyncInvariantGeneration}
	for key, owner := range h.asyncInvariantOwners {
		snapshot.ActiveOwnerLeases++
		if owner.pending {
			switch key.procedure {
			case "AIR":
				snapshot.PendingAIR++
			case "ULR":
				snapshot.PendingULR++
			case "ECR":
				snapshot.PendingECR++
			}
		}
		if owner.timer {
			snapshot.ActiveRequestTimers++
		}
		if owner.answerCallback {
			snapshot.ActiveAnswerCallbacks++
		}
		if owner.timeoutCallback {
			snapshot.ActiveTimeoutCallbacks++
		}
		if owner.wireSend {
			snapshot.ActiveRequestWireSends++
		}
	}
	return snapshot
}

// NewHandlers creates a new S6a handler set.
func NewHandlers(
	cfg config.S6aConfig,
	diameterCfg config.DiameterConfig,
	nfCfg config.NFConfig,
	ueManager *uecontext.Manager,
	nas ResultHandler,
	log *zap.Logger,
) *Handlers {
	settings := &sm.Settings{
		OriginHost:       datatype.DiameterIdentity(diameterCfg.OriginHost),
		OriginRealm:      datatype.DiameterIdentity(diameterCfg.OriginRealm),
		VendorID:         vendor3GPP,
		ProductName:      "VectorCore MME",
		FirmwareRevision: 1,
	}
	h := &Handlers{
		cfg:                      cfg,
		diameterCfg:              diameterCfg,
		nfCfg:                    nfCfg,
		ueManager:                ueManager,
		nas:                      nas,
		log:                      log,
		settings:                 settings,
		slgTx:                    newSLgTransactions(1024),
		asyncInvariantGeneration: 1,
		asyncInvariantOwners:     make(map[asyncS6aOwnerKey]*asyncS6aOwnerState),
	}
	h.peers = peer.New(diameterCfg, log, h.buildMux)
	return h
}

// SetResultHandler wires the NAS result callback after construction.
// Call this before Start().
func (h *Handlers) SetResultHandler(nas ResultHandler) {
	h.nas = nas
}

// SetDetachFn wires the network-triggered detach callback (called on CLR and
// terminal IDR). The function owns the full quiesce, network cleanup, and
// Manager-removal sequence and reports whether it claimed terminal ownership.
func (h *Handlers) SetDetachFn(fn func(ue *uecontext.Context) bool) {
	h.detachFn = fn
}

// SetS13Enabled controls S13 capability advertisement on the shared Diameter
// connections. It must be called before Start.
func (h *Handlers) SetS13Enabled(enabled bool) { h.peers.SetS13Enabled(enabled) }

// SetSGdEnabled controls SGd capability advertisement on the shared Diameter
// connections. Request handlers are installed by the SMS service when enabled.
func (h *Handlers) SetSGdEnabled(enabled bool) { h.peers.SetSGdEnabled(enabled) }

// SetSLgEnabled controls SLg capability advertisement and request handling.
func (h *Handlers) SetSLgEnabled(enabled bool) { h.peers.SetSLgEnabled(enabled) }

// DiameterPeers reports the current status of every configured Diameter
// peer (shared by S6a, S13, SGd, and SLg), for OAM reporting.
func (h *Handlers) DiameterPeers() []peer.PeerStatus { return h.peers.Snapshot() }

// SetS13Config installs the top-level S13 policy before Start.
func (h *Handlers) SetS13Config(cfg config.S13Config) { h.s13Cfg = cfg }

// SetSGdConfig installs SMS-in-MME settings before Start.
func (h *Handlers) SetSGdConfig(cfg config.SGdConfig) { h.sgdCfg = cfg }

// SetSLgConfig installs bounded SLg procedure policy before Start.
func (h *Handlers) SetSLgConfig(cfg config.SLgConfig) {
	h.slgCfg = cfg
	h.slgTx = newSLgTransactions(cfg.TransactionCapacity)
}

// SetSLsProvider installs the optional E-SMLC transaction boundary before
// Diameter starts. Nil restores explicit positioning-unavailable behaviour.
func (h *Handlers) SetSLsProvider(provider interface {
	RequestPosition(context.Context, string, uint32, []byte, uint32, bool) (sls.PositionResult, error)
	AbortPosition(uint32)
}) {
	h.slsProvider = provider
}

// SetLCSNotifier installs the NAS transport used to send TS 23.271 §9.1.15
// step 4 LCS location-notifications (s1ap.Server). Nil restores the
// "notification unavailable" fallback behaviour in handlePLR.
func (h *Handlers) SetLCSNotifier(notifier interface {
	SendLocationNotification(mme uint32, notificationType lcsnotify.NotificationType, wait bool, timeout time.Duration) (bool, error)
}) {
	h.lcsNotifier = notifier
}

// ShutdownSLg deterministically cancels outstanding no-state transactions.
func (h *Handlers) ShutdownSLg() { h.slgTx.Close() }

// Close stops the Diameter peer manager: it closes the inbound listener (if
// any), every established peer connection, and signals connect loops to stop
// retrying.
func (h *Handlers) Close() error { return h.peers.Close() }

// S13Enabled reports whether the equipment-check client is enabled for attach.
func (h *Handlers) S13Enabled() bool { return h.s13Cfg.Enabled && h.s13Cfg.CheckOnAttach }

func (h *Handlers) S13FailurePolicy() string { return h.s13Cfg.FailurePolicy }

// Start runs the shared Diameter peer manager. It maintains every configured
// outbound peer and any configured TCP/SCTP listeners concurrently.
func (h *Handlers) Start() error {
	return h.peers.Start()
}

func (h *Handlers) addDestinationRouting(m *diam.Message, host, realm string) {
	if host != "" {
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(host))
	}
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm))
}

func boolToUint32(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

// buildMux constructs the sm.StateMachine and registers all S6a message handlers.
func (h *Handlers) buildMux(onCER diam.HandlerFunc) *sm.StateMachine {
	settings := *h.settings
	settings.OnCER = onCER
	mux := sm.New(&settings)
	mux.HandleIdx(
		diam.CommandIndex{AppID: appIDS6a, Code: diam.AuthenticationInformation, Request: false},
		diam.HandlerFunc(h.handleAIA))
	mux.HandleIdx(
		diam.CommandIndex{AppID: appIDS6a, Code: diam.UpdateLocation, Request: false},
		diam.HandlerFunc(h.handleULA))
	mux.HandleIdx(
		diam.CommandIndex{AppID: appIDS6a, Code: diam.CancelLocation, Request: true},
		diam.HandlerFunc(h.handleCLR))
	mux.HandleIdx(
		diam.CommandIndex{AppID: appIDS6a, Code: diam.InsertSubscriberData, Request: true},
		diam.HandlerFunc(h.handleIDR))
	mux.HandleIdx(
		diam.CommandIndex{AppID: appIDS6a, Code: diam.PurgeUE, Request: false},
		diam.HandlerFunc(h.handlePUA))
	if h.sgdCfg.Enabled {
		mux.HandleIdx(diam.CommandIndex{AppID: sgd.ApplicationID, Code: sgd.CommandMOForwardShortMessage, Request: false}, diam.HandlerFunc(h.handleOFA))
		mux.HandleIdx(diam.CommandIndex{AppID: sgd.ApplicationID, Code: sgd.CommandMTForwardShortMessage, Request: true}, diam.HandlerFunc(h.handleTFR))
		mux.HandleIdx(diam.CommandIndex{AppID: sgd.ApplicationID, Code: sgd.CommandAlertServiceCentre, Request: true}, diam.HandlerFunc(h.handleALR))
		mux.HandleIdx(diam.CommandIndex{AppID: sgd.ApplicationID, Code: sgd.CommandAlertServiceCentre, Request: false}, diam.HandlerFunc(h.handleALA))
	}
	if h.s13Cfg.Enabled {
		mux.HandleIdx(diam.CommandIndex{AppID: s13.ApplicationID, Code: s13.CommandCode, Request: false}, diam.HandlerFunc(h.handleECA))
	}
	if h.slgCfg.Enabled {
		mux.HandleIdx(diam.CommandIndex{AppID: slg.ApplicationID, Code: slg.CommandProvideLocation, Request: true}, diam.HandlerFunc(h.handlePLR))
		mux.HandleIdx(diam.CommandIndex{AppID: slg.ApplicationID, Code: slg.CommandLocationReport, Request: false}, diam.HandlerFunc(h.handleLRA))
	}
	mux.HandleFunc("DPR", diam.HandlerFunc(h.handleDPR))
	mux.HandleFunc("ALL", diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		h.log.Debug("s6a: unhandled message",
			zap.String("cmd", fmt.Sprintf("%d", m.Header.CommandCode)))
	}))
	go func() {
		for er := range mux.ErrorReports() {
			h.log.Warn("s6a: mux error", zap.Error(er.Error))
		}
	}()
	return mux
}

// handleALR acknowledges an unsolicited deployed-peer ALR defensively. Normal
// MME Alert Service Centre processing originates ALR through
// SendAlertServiceCentre and waits for ALA; this handler prevents an
// unexpected peer request from disrupting the shared Diameter connection.
func (h *Handlers) handleALR(c diam.Conn, m *diam.Message) {
	ans := m.Answer(diam.Success)
	ans.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	if _, err := ans.WriteTo(c); err != nil {
		h.log.Warn("sgd: ALA write", zap.Error(err))
	}
}

func (h *Handlers) handleALA(_ diam.Conn, m *diam.Message) {
	sid := findSessionID(m)
	if sid == "" {
		h.log.Warn("sgd: ALA missing Session-Id")
		return
	}
	code, err := sgd.DecodeALA(m)
	if err != nil {
		h.log.Warn("sgd: invalid ALA", zap.Error(err))
		return
	}
	v, ok := h.pendingALR.Load(sid)
	if !ok {
		h.log.Warn("sgd: late or duplicate ALA", zap.String("session_id", sid))
		return
	}
	select {
	case v.(chan uint32) <- code:
	default:
	}
}

func (h *Handlers) handleTFR(c diam.Conn, m *diam.Message) {
	req, err := sgd.DecodeTFR(m)
	if err != nil {
		h.log.Warn("sgd: invalid TFR", zap.Error(err))
		return
	}
	h.log.Info("sgd: MT-FSM request received", zap.String("imsi", req.IMSI), zap.String("session_id", req.SessionID), zap.Uint32("hop_by_hop", m.Header.HopByHopID), zap.Uint32("end_to_end", m.Header.EndToEndID))
	cacheKey := mtTFRCacheKey(m, req)
	result, rpui, duplicate := h.lookupMTResult(cacheKey)
	if duplicate {
		h.log.Info("sgd: duplicate MT-FSM request detected",
			zap.String("imsi", req.IMSI), zap.String("session_id", req.SessionID),
			zap.Uint32("hop_by_hop", m.Header.HopByHopID), zap.Uint32("end_to_end", m.Header.EndToEndID))
	} else {
		result = uint32(diam.UnableToComply)
		if receiver, ok := h.nas.(interface {
			HandleSGdMT(*sgd.MTRequest) (uint32, []byte)
		}); ok {
			result, rpui = receiver.HandleSGdMT(req)
		}
	}
	ans, err := sgd.BuildTFA(m, h.diameterCfg.OriginHost, h.diameterCfg.OriginRealm, result, rpui)
	if err != nil {
		h.log.Warn("sgd: build TFA", zap.Error(err))
		return
	}
	h.log.Debug("sgd: MT-FSM answer encoded", zap.String("imsi", req.IMSI), zap.String("session_id", req.SessionID), zap.Uint32("hop_by_hop", m.Header.HopByHopID), zap.Uint32("end_to_end", m.Header.EndToEndID), zap.Uint32("result_code", result))
	if _, err := ans.WriteTo(c); err != nil {
		h.log.Warn("sgd: TFA write failed", zap.String("imsi", req.IMSI), zap.String("session_id", req.SessionID), zap.Uint32("hop_by_hop", m.Header.HopByHopID), zap.Uint32("end_to_end", m.Header.EndToEndID), zap.Error(err))
		return
	}
	if !duplicate {
		h.storeMTResult(cacheKey, result, rpui)
	}
	h.log.Info("sgd: MT-FSM answer transmitted", zap.String("imsi", req.IMSI), zap.String("session_id", req.SessionID), zap.Uint32("hop_by_hop", m.Header.HopByHopID), zap.Uint32("end_to_end", m.Header.EndToEndID), zap.Uint32("result_code", result), zap.Bool("duplicate", duplicate))
}

// mtTFRCacheKey intentionally includes Diameter transaction identity. A new
// Session-Id is a new SMSC transaction even when its TPDU is byte-identical;
// only retransmission of the same TFR is suppressed here.
func mtTFRCacheKey(m *diam.Message, req *sgd.MTRequest) string {
	payload := sha256.Sum256(req.SMRPUI)
	return fmt.Sprintf("%s:%08x:%08x:%s:%x", req.SessionID, m.Header.HopByHopID, m.Header.EndToEndID, req.IMSI, payload[:])
}

func (h *Handlers) lookupMTResult(key string) (uint32, []byte, bool) {
	v, ok := h.mtResults.Load(key)
	if !ok {
		return 0, nil, false
	}
	cached := v.(cachedMTResult)
	if !cached.expiresAt.After(time.Now()) {
		h.mtResults.Delete(key)
		return 0, nil, false
	}
	return cached.result, append([]byte(nil), cached.rpui...), true
}

func (h *Handlers) storeMTResult(key string, result uint32, rpui []byte) {
	h.mtResults.Store(key, cachedMTResult{result: result, rpui: append([]byte(nil), rpui...), expiresAt: time.Now().Add(mtResultCacheTTL)})
}

// SendMobileOriginatedSMS implements the transport-neutral SMS service's SGd
// adapter using the existing direct-peer/DRA application selection.
func (h *Handlers) SendMobileOriginatedSMS(ctx context.Context, req *smsservice.MORequest) (*smsservice.MOResult, error) {
	if !h.sgdCfg.Enabled {
		return nil, fmt.Errorf("sgd: disabled")
	}
	if req == nil {
		return nil, fmt.Errorf("sgd: nil MO request")
	}
	selected, err := h.peers.SelectPeer(sgd.ApplicationID, h.diameterCfg.OriginRealm)
	if err != nil {
		return nil, err
	}
	h.log.Info("sgd: peer selected for MO SMS", zap.String("peer", selected.Name), zap.String("destination_host", selected.DestinationHost))
	sid := h.moSessionID(req)
	m, err := sgd.BuildOFR(sgd.MORequest{SessionID: sid, OriginHost: h.diameterCfg.OriginHost, OriginRealm: h.diameterCfg.OriginRealm, DestinationHost: selected.DestinationHost, DestinationRealm: h.diameterCfg.OriginRealm, IMSI: req.IMSI, MSISDN: req.MSISDN, SCAddress: h.sgdCfg.SMSCAddress, SCAddressEncoding: h.sgdCfg.SGdSCAddressEncoding, SMRPUI: req.SMRPUI})
	if err != nil {
		return nil, err
	}
	ch := make(chan sgd.MOAnswer, 1)
	h.pendingOFR.Store(sid, ch)
	defer h.pendingOFR.Delete(sid)
	if _, err = m.WriteTo(selected.Connection); err != nil {
		h.reportTransactionFailure(selected)
		return nil, fmt.Errorf("sgd: OFR write: %w", err)
	}
	h.log.Info("sgd: MO-Forward-Short-Message-Request sent", zap.String("session_id", sid), zap.String("peer", selected.Name))
	h.log.Info("sgd: waiting for MO-Forward-Short-Message-Answer", zap.String("session_id", sid), zap.String("peer", selected.Name))
	select {
	case answer := <-ch:
		h.log.Info("sgd: MO-Forward-Short-Message-Answer received", zap.String("session_id", sid), zap.Uint32("diameter_result_code", answer.ResultCode))
		if answer.ResultCode < 2000 || answer.ResultCode >= 3000 {
			return nil, fmt.Errorf("sgd: OFA result %d", answer.ResultCode)
		}
		return &smsservice.MOResult{SMRPUI: answer.SMRPUI}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendAlertServiceCentre implements the optional core-side alert transport.
// It reuses the same SGd-capable direct peer or DRA selection as OFR.
func (h *Handlers) SendAlertServiceCentre(ctx context.Context, req *smsservice.AlertRequest) error {
	if !h.sgdCfg.Enabled || req == nil || req.IMSI == "" {
		return fmt.Errorf("sgd: Alert Service Centre unavailable")
	}
	selected, err := h.peers.SelectPeer(sgd.ApplicationID, h.diameterCfg.OriginRealm)
	if err != nil {
		return fmt.Errorf("sgd: route ALR: %w", err)
	}
	sid := h.newSessionID(req.IMSI)
	m, err := sgd.BuildALR(sgd.AlertRequest{SessionID: sid, OriginHost: h.diameterCfg.OriginHost, OriginRealm: h.diameterCfg.OriginRealm, DestinationHost: selected.DestinationHost, DestinationRealm: h.diameterCfg.OriginRealm, IMSI: req.IMSI, MSISDN: req.MSISDN, SCAddress: h.sgdCfg.SMSCAddress, SCAddressEncoding: h.sgdCfg.SGdSCAddressEncoding})
	if err != nil {
		return err
	}
	ch := make(chan uint32, 1)
	h.pendingALR.Store(sid, ch)
	defer h.pendingALR.Delete(sid)
	if _, err = m.WriteTo(selected.Connection); err != nil {
		h.reportTransactionFailure(selected)
		return fmt.Errorf("sgd: ALR write: %w", err)
	}
	select {
	case code := <-ch:
		if code < 2000 || code >= 3000 {
			return fmt.Errorf("sgd: ALA result %d", code)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Handlers) handleOFA(_ diam.Conn, m *diam.Message) {
	sid := findSessionID(m)
	if sid == "" {
		h.log.Warn("sgd: OFA missing Session-Id")
		return
	}
	answer, err := sgd.DecodeOFA(m)
	if err != nil {
		h.log.Warn("sgd: invalid OFA", zap.Error(err))
		return
	}
	v, ok := h.pendingOFR.Load(sid)
	if !ok {
		h.log.Warn("sgd: late or duplicate OFA", zap.String("session_id", sid))
		return
	}
	select {
	case v.(chan sgd.MOAnswer) <- *answer:
		h.log.Debug("sgd: OFA correlated", zap.String("session_id", sid), zap.Uint32("result_code", answer.ResultCode), zap.Uint32("hop_by_hop_id", m.Header.HopByHopID), zap.Uint32("end_to_end_id", m.Header.EndToEndID))
	default:
	}
}

func findSessionID(m *diam.Message) string {
	if m == nil {
		return ""
	}
	for _, a := range m.AVP {
		if a.Code == avp.SessionID && a.VendorID == 0 {
			if v, ok := a.Data.(datatype.UTF8String); ok {
				return string(v)
			}
		}
	}
	return ""
}

// SendEquipmentCheck sends an asynchronous ECR through the same
// application-aware peer manager used by S6a. No request is sent without a
// validated equipment identity.
func (h *Handlers) SendEquipmentCheck(imsi, identity string, mmeUEID uint32) error {
	if !h.S13Enabled() {
		return fmt.Errorf("s13: disabled")
	}
	selected, err := h.selectApplicationPeer(s13.ApplicationID, h.diameterCfg.OriginRealm)
	if err != nil {
		return fmt.Errorf("s13: route ECR: %w", err)
	}
	sessionID := h.newSessionID(imsi)
	normalizedIMEI, _, err := s13.NormalizeIdentity(identity)
	if err != nil {
		return err
	}
	// Preserve common routing semantics: direct S13 peers get their learned
	// Origin-Host as Destination-Host; DRA/relay routes use realm-only routing.
	m, err := s13.BuildECR(sessionID, h.diameterCfg.OriginHost, h.diameterCfg.OriginRealm, selected.OriginRealm, selected.DestinationHost, imsi, identity)
	if err != nil {
		return err
	}
	requestGeneration, err := h.reserveAsyncRequestGeneration(mmeUEID, "ECR")
	if err != nil {
		return err
	}
	pending := &pendingS13{mmeUEID: mmeUEID, requestGeneration: requestGeneration, imei: normalizedIMEI, wire: newAsyncS6aWireState()}
	if len(identity) == 16 {
		pending.imeisv = identity
	}
	armTimeout := func() {
		pending.timer = time.AfterFunc(h.s13Cfg.Timeout, func() {
			if !pending.wire.wait() {
				return
			}
			if value, ok := h.pendingS13.LoadAndDelete(sessionID); ok {
				p := value.(*pendingS13)
				finish, claimed := h.beginAsyncInvariantCallback(p.mmeUEID, "ECR", p.requestGeneration, true)
				if !claimed {
					return
				}
				defer finish()
				result := s13.Result{Err: fmt.Errorf("s13: ECA timeout"), IMEI: p.imei, IMEISV: p.imeisv}
				result.Allowed = s13.Allow(h.s13Cfg, result)
				h.log.Warn("s13: transaction removed", zap.String("session_id", sessionID), zap.Uint32("mme_ue_id", p.mmeUEID), zap.String("reason", "timeout"))
				h.deliverS13Result(p.mmeUEID, p.requestGeneration, result)
			}
		})
	}
	h.pendingS13.Store(sessionID, pending)
	if !h.publishAsyncInvariantPending(mmeUEID, "ECR", requestGeneration) {
		h.pendingS13.CompareAndDelete(sessionID, pending)
		if pending.timer != nil {
			pending.timer.Stop()
		}
		// ECA can win LoadAndDelete while the sender is making its pre-wire
		// ownership decision. Always settle the immutable latch independently.
		pending.wire.complete(false)
		h.cancelAsyncRequestOwner(mmeUEID, "ECR", requestGeneration)
		return fmt.Errorf("s13: ECR owner cancelled before pending publication")
	}
	if !h.asyncRequestOwnerValid(mmeUEID, "ECR", requestGeneration) {
		h.pendingS13.CompareAndDelete(sessionID, pending)
		if pending.timer != nil {
			pending.timer.Stop()
		}
		pending.wire.complete(false)
		h.cancelAsyncRequestOwner(mmeUEID, "ECR", requestGeneration)
		return fmt.Errorf("s13: ECR owner cancelled before publication")
	}
	finishWire, admitted := h.beginAsyncRequestWire(mmeUEID, "ECR", requestGeneration)
	if !admitted {
		h.pendingS13.CompareAndDelete(sessionID, pending)
		if pending.timer != nil {
			pending.timer.Stop()
		}
		pending.wire.complete(false)
		h.cancelAsyncRequestOwner(mmeUEID, "ECR", requestGeneration)
		return fmt.Errorf("s13: ECR owner cancelled before wire admission")
	}
	if err = h.writeAsyncRequestBounded(m, selected.Connection); err != nil {
		finishWire(false)
		h.pendingS13.CompareAndDelete(sessionID, pending)
		pending.wire.complete(false)
		h.cancelAsyncRequestOwner(mmeUEID, "ECR", requestGeneration)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s13: ECR write: %w", err)
	}
	armTimeout()
	if !finishWire(true) {
		h.pendingS13.CompareAndDelete(sessionID, pending)
		pending.timer.Stop()
		h.cancelAsyncRequestOwner(mmeUEID, "ECR", requestGeneration)
		pending.wire.complete(false)
		return fmt.Errorf("s13: ECR owner cancelled during wire write")
	}
	pending.wire.complete(true)
	h.log.Info("s13: ECR sent", zap.String("session_id", sessionID), zap.Uint32("mme_ue_id", mmeUEID), zap.String("masked_imei", s13.MaskIMEI(normalizedIMEI)))
	h.log.Debug("s13: ECR identity", zap.String("session_id", sessionID), zap.Uint32("mme_ue_id", mmeUEID), zap.String("imei", normalizedIMEI), zap.String("imeisv", pending.imeisv))
	return nil
}

func (h *Handlers) handleECA(_ diam.Conn, m *diam.Message) {
	sessionAVP, err := m.FindAVP(avp.SessionID, 0)
	if err != nil {
		h.log.Warn("s13: ECA without Session-Id", zap.Error(err))
		return
	}
	sessionID, ok := sessionAVP.Data.(datatype.UTF8String)
	if !ok {
		h.log.Warn("s13: ECA invalid Session-Id")
		return
	}
	pending, ok := h.pendingS13.LoadAndDelete(string(sessionID))
	if !ok {
		h.log.Warn("s13: late or duplicate ECA", zap.String("session_id", string(sessionID)))
		return
	}
	p := pending.(*pendingS13)
	if p.wire != nil && !p.wire.wait() {
		if p.timer != nil {
			p.timer.Stop()
		}
		h.log.Warn("s13: ECA arrived for request whose wire owner was cancelled", zap.String("session_id", string(sessionID)))
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	finish, claimed := h.beginAsyncInvariantCallback(p.mmeUEID, "ECR", p.requestGeneration, false)
	if !claimed {
		h.log.Warn("s13: ECA owner cancelled before callback", zap.String("session_id", string(sessionID)))
		return
	}
	defer finish()
	result := s13.DecodeECA(m)
	result.IMEI, result.IMEISV = p.imei, p.imeisv
	result.Allowed = s13.Allow(h.s13Cfg, result)
	metrics.S13ECAsTotal.Inc()
	statusName := "unknown"
	if result.Verified {
		statusName = result.Status.String()
	}
	h.log.Info("s13: ECA received", zap.Uint32("mme_ue_id", p.mmeUEID), zap.String("session_id", string(sessionID)), zap.Uint32("result_code", result.DiameterResult), zap.Uint32("equipment_status", uint32(result.Status)), zap.String("equipment_status_name", statusName), zap.String("masked_imei", s13.MaskIMEI(p.imei)))
	h.log.Debug("s13: ECA identity correlation", zap.Uint32("mme_ue_id", p.mmeUEID), zap.String("session_id", string(sessionID)), zap.String("imei", p.imei), zap.String("imeisv", p.imeisv))
	if result.Verified {
		metrics.S13ChecksTotal.WithLabelValues(statusName).Inc()
	} else {
		metrics.S13ChecksTotal.WithLabelValues("diameter_error").Inc()
	}
	h.log.Debug("s13: transaction removed", zap.String("session_id", string(sessionID)), zap.Uint32("mme_ue_id", p.mmeUEID), zap.String("reason", statusName))
	h.deliverS13Result(p.mmeUEID, p.requestGeneration, result)
}

func (h *Handlers) deliverS13Result(mmeUEID uint32, requestGeneration uint64, result s13.Result) {
	if receiver, ok := h.nas.(interface {
		HandleS13ResultGeneration(uint32, uint64, s13.Result)
	}); ok {
		receiver.HandleS13ResultGeneration(mmeUEID, requestGeneration, result)
	}
}

func (h *Handlers) selectPeer(realm string) (*peer.Peer, error) {
	if h.selectPeerOverride != nil {
		return h.selectPeerOverride(appIDS6a, realm)
	}
	return h.peers.SelectPeer(appIDS6a, realm)
}

func (h *Handlers) selectApplicationPeer(applicationID uint32, realm string) (*peer.Peer, error) {
	if h.selectPeerOverride != nil {
		return h.selectPeerOverride(applicationID, realm)
	}
	return h.peers.SelectPeer(applicationID, realm)
}

func (h *Handlers) reportTransactionFailure(selected *peer.Peer) {
	h.peers.ReportTransactionFailure(selected.Name)
}

// Connected reports whether an S6a-capable or relay Diameter peer is ready.
// This is a health/readiness probe, not a route selection, so it must not
// go through selectPeer/SelectPeer: that path logs a "selected peer" line
// on every call, and Connected() is polled far more often (e.g. by the
// OAM health endpoint) than actual S6a requests are sent.
func (h *Handlers) Connected() bool {
	return h.peers.HasReadyPeer(appIDS6a)
}

// handleDPR handles Disconnect-Peer-Request from the remote end.
// We send a DPA and close the connection; per RFC 6733 §5.4 the connection
// must be torn down after the DPA is sent.
func (h *Handlers) handleDPR(c diam.Conn, m *diam.Message) {
	var req struct {
		OriginHost  datatype.DiameterIdentity `avp:"Origin-Host"`
		OriginRealm datatype.DiameterIdentity `avp:"Origin-Realm"`
	}
	_ = m.Unmarshal(&req)
	h.log.Info("s6a: peer disconnecting (DPR)",
		zap.String("origin_host", string(req.OriginHost)),
		zap.String("origin_realm", string(req.OriginRealm)),
		zap.String("remote_addr", c.RemoteAddr().String()))

	ans := m.Answer(diam.Success)
	ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.nfCfg.OriginHost))
	ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.nfCfg.OriginRealm))
	if _, err := ans.WriteTo(c); err != nil {
		h.log.Warn("s6a: DPA write failed", zap.Error(err))
	}
	c.Close()
}

// moSessionID preserves the bounded service replay identity across SGd errors.
func (h *Handlers) moSessionID(req *smsservice.MORequest) string {
	if req.TransactionID != "" {
		return h.diameterCfg.OriginHost + ";nas-mo;" + req.TransactionID
	}
	return h.newSessionID(req.IMSI)
}

// newSessionID generates a unique Session-ID for requests without replay state.
func (h *Handlers) newSessionID(imsi string) string {
	seq := h.sessionSeq.Add(1)
	return fmt.Sprintf("%s;%s;%d", h.nfCfg.OriginHost, imsi, seq)
}
