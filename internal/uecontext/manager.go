// Modified for the Lodestar Networks distribution of VectorCore MME.

package uecontext

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/vectorcore/mme/internal/nas/emm"
)

// Manager is a concurrent-safe registry of live UE contexts.
// Contexts are indexed by MME UE S1AP ID (primary), IMSI, and GUTI.
type Manager struct {
	byMMEID sync.Map // uint32 → *Context
	byIMSI  sync.Map // string → *Context
	byGUTI  sync.Map // string → *Context
	// secondaryMu and monotonically increasing publication versions prevent a
	// delayed operation on an older Context from overwriting a newer IMSI/GUTI
	// owner. Versions are reserved when an operation starts and retained as
	// tombstones after deletion so an older paused publisher cannot resurrect.
	secondaryMu       sync.Mutex
	secondaryVersion  uint64
	secondaryVersions map[string]secondaryPublicationVersion

	nextID  atomic.Uint32 // MME UE S1AP ID allocator
	usedIDs sync.Map      // uint32 → struct{}; process-lifetime ABA quarantine

	// lifetimeMu serialises terminal removal with operations which must retain
	// a context across more than one package lock. A lease does not make state
	// access safe (callers must still use Context.Lock); it only guarantees that
	// Remove cannot delete the registry owner until the lease observes
	// cancellation and releases. This is used by the S1 replacement owner so a
	// CLR/detach cannot validate the context and then delete it underneath an
	// Initial Context Setup send.
	lifetimeMu sync.Mutex
	lifetimes  map[*Context]*contextLifetime
	nextEpoch  uint64
	// invariantGeneration changes on every registry/lifetime mutation reported
	// by InvariantSnapshot. Mutations are made while holding lifetimeMu or
	// secondaryMu; the snapshot holds both before loading this atomic counter.
	invariantGeneration atomic.Uint64
	// lifetimeTransitionSeq is a writer-serialised seqlock for the one lifetime
	// mutation which deliberately cannot take lifetimeMu: promotion of an
	// already-admitted cancellable lease while the caller owns a UE lock. An
	// odd value means that transition is in progress. TryInvariantSnapshot
	// samples only an unchanged even interval.
	lifetimeTransitionSeq atomic.Uint64

	// allocateBeforePrimaryPublish is a deterministic test seam. It runs while
	// lifetimeMu is held, after the lifetime owner exists and immediately before
	// the primary index is published. Production managers leave it nil.
	allocateBeforePrimaryPublish func(*Context)
	// beforeSecondaryPublish is a deterministic test seam. It runs without
	// lifetimeMu or Context.mu while the operation's lifetime lease is held.
	beforeSecondaryPublish func(string, *Context)
	beforeSecondaryDelete  func(string, any, *Context)
	removeAfterCancel      func(*Context)
	// promoteAfterTransitionClaimed is a deterministic seqlock test seam.
	// Production managers leave it nil; it must never call Manager methods.
	promoteAfterTransitionClaimed func(*LifetimeLease)
}

type contextLifetime struct {
	epoch    uint64
	removing bool
	leases   map[*LifetimeLease]struct{}
	cond     *sync.Cond
}

// lifetimeLeaseState is the per-lease removal/promotion linearisation point.
// Promotion must not take lifetimeMu because final-response owners publish
// while holding their protocol and Context locks. Either terminal cancellation
// or promotion wins this one atomic state transition.
type lifetimeLeaseState uint32

const (
	lifetimeLeaseStateCancellable lifetimeLeaseState = iota + 1
	lifetimeLeaseStateOperation
	lifetimeLeaseStateCancelled
	lifetimeLeaseStateReleased
)

// secondaryPublicationVersion orders identity-index operations first by the
// immutable lifetime epoch of their Context and then by operation start order
// within that owner.  Context precedence is deliberately primary: cleanup for
// an older owner can begin after a newer owner's publication was admitted, but
// must not leave a tombstone which suppresses that newer publication.
type secondaryPublicationVersion struct {
	ownerEpoch uint64
	operation  uint64
}

func (v secondaryPublicationVersion) before(other secondaryPublicationVersion) bool {
	return v.ownerEpoch < other.ownerEpoch ||
		(v.ownerEpoch == other.ownerEpoch && v.operation < other.operation)
}

// LifetimeLease pins a Manager registry owner until Release. Done is closed
// when either terminal removal requests cancellation or the holder releases
// normally. A holder must re-check Valid while it owns its higher-level
// transaction lock before committing any externally visible action.
type LifetimeLease struct {
	manager *Manager
	context *Context
	epoch   uint64
	// state is changed only by atomic transitions. Cancellable owners race
	// terminal removal at this exact word: promotion wins by changing it to
	// operation, or removal wins by changing it to cancelled.
	state   atomic.Uint32
	done    chan struct{}
	valid   atomic.Bool
	cancel  sync.Once
	release sync.Once
}

// NewManager creates a new Manager.
func NewManager() *Manager {
	m := &Manager{
		lifetimes:         make(map[*Context]*contextLifetime),
		secondaryVersions: make(map[string]secondaryPublicationVersion),
	}
	m.nextID.Store(0) // Add(1) in Allocate returns the first ID as 1
	m.invariantGeneration.Store(1)
	return m
}

// Allocate creates a new UE context with a fresh MME UE S1AP ID and registers it.
func (m *Manager) Allocate() *Context {
	// Never reuse an MME UE S1AP ID during one process lifetime. A very late
	// S1AP callback carries no local generation, so reuse after uint32 wrap
	// would otherwise allow an ABA callback to target an unrelated UE.
	for attempts := uint64(0); attempts < uint64(^uint32(0)); attempts++ {
		id := m.nextID.Add(1)
		if id == 0 {
			continue
		}
		if _, loaded := m.usedIDs.LoadOrStore(id, struct{}{}); loaded {
			continue
		}
		ctx := NewContext(id)
		// AcquireLifetime and Remove take lifetimeMu before consulting the
		// primary index. Publish the lifetime and primary owner as one critical
		// section so neither can observe a primary owner without its lifetime.
		m.lifetimeMu.Lock()
		m.nextEpoch++
		ctx.managerLifetimeEpoch = m.nextEpoch
		ctx.invariantGeneration = &m.invariantGeneration
		life := &contextLifetime{epoch: m.nextEpoch, leases: make(map[*LifetimeLease]struct{})}
		life.cond = sync.NewCond(&m.lifetimeMu)
		m.lifetimes[ctx] = life
		m.invariantGeneration.Add(1)
		if m.allocateBeforePrimaryPublish != nil {
			m.allocateBeforePrimaryPublish(ctx)
		}
		m.byMMEID.Store(id, ctx)
		m.invariantGeneration.Add(1)
		m.lifetimeMu.Unlock()
		return ctx
	}
	panic("uecontext: MME UE S1AP ID space exhausted")
}

// InvariantGeneration returns the monotonic Manager/Context mutation
// generation used by the S1AP counts-only seqlock.  Context writes advance it
// before releasing their mutation lock; registry and lifetime changes already
// advance the same counter under Manager ownership.
func (m *Manager) InvariantGeneration() uint64 {
	if m == nil {
		return 0
	}
	return m.invariantGeneration.Load()
}

// AcquireLifetime obtains a cancellable registry-owner lease. It fails if
// terminal removal has started or ctx is no longer the primary owner.
func (m *Manager) AcquireLifetime(ctx *Context) (*LifetimeLease, bool) {
	return m.acquireLifetime(ctx, true)
}

// AcquireCommitLifetime obtains a short, non-cancellable lifetime lease for
// an already-verified state commit. The holder must not perform network I/O,
// wait on another subsystem, or call Remove while it owns this lease.
// Terminal removal linearizes after Release and cannot invalidate the commit
// between its final ownership check and mutation.
func (m *Manager) AcquireCommitLifetime(ctx *Context) (*LifetimeLease, bool) {
	return m.acquireLifetime(ctx, false)
}

// AcquireOperationLifetime pins one bounded, already-admitted callback ahead
// of terminal removal. Remove waits rather than cancelling the callback, so
// the caller must not invoke Manager.Remove directly while holding the lease;
// the S1AP layer transfers self-removal to the operation release path.
func (m *Manager) AcquireOperationLifetime(ctx *Context) (*LifetimeLease, bool) {
	return m.acquireLifetime(ctx, false)
}

// PromoteLifetimeToOperation atomically transfers a cancellable asynchronous
// request lease into a bounded, non-cancellable callback lease. It is
// lock-order neutral and may be called while the holder owns a protocol or
// Context lock. Cancellation and promotion contend on the lease state itself.
func (m *Manager) PromoteLifetimeToOperation(lease *LifetimeLease) bool {
	if lease == nil || lease.manager != m || lease.context == nil {
		return false
	}
	m.beginLifetimeTransition()
	defer m.endLifetimeTransition()
	if m.promoteAfterTransitionClaimed != nil {
		m.promoteAfterTransitionClaimed(lease)
	}
	for {
		if !lease.Valid() {
			return false
		}
		switch lifetimeLeaseState(lease.state.Load()) {
		case lifetimeLeaseStateOperation:
			return lease.Valid()
		case lifetimeLeaseStateCancellable:
			if lease.state.CompareAndSwap(uint32(lifetimeLeaseStateCancellable), uint32(lifetimeLeaseStateOperation)) {
				m.invariantGeneration.Add(1)
				return lease.Valid()
			}
		case lifetimeLeaseStateCancelled, lifetimeLeaseStateReleased:
			return false
		default:
			return false
		}
	}
}

func (m *Manager) beginLifetimeTransition() {
	for {
		sequence := m.lifetimeTransitionSeq.Load()
		if sequence&1 != 0 {
			runtime.Gosched()
			continue
		}
		if m.lifetimeTransitionSeq.CompareAndSwap(sequence, sequence+1) {
			return
		}
	}
}

func (m *Manager) endLifetimeTransition() {
	m.lifetimeTransitionSeq.Add(1)
}

func (m *Manager) acquireLifetime(ctx *Context, cancellable bool) (*LifetimeLease, bool) {
	if ctx == nil {
		return nil, false
	}
	m.lifetimeMu.Lock()
	defer m.lifetimeMu.Unlock()
	life := m.lifetimes[ctx]
	owner, ok := m.byMMEID.Load(ctx.MMEUES1APID)
	if life == nil || life.removing || !ok || owner != ctx {
		return nil, false
	}
	lease := &LifetimeLease{manager: m, context: ctx, epoch: life.epoch, done: make(chan struct{})}
	if cancellable {
		lease.state.Store(uint32(lifetimeLeaseStateCancellable))
	} else {
		lease.state.Store(uint32(lifetimeLeaseStateOperation))
	}
	lease.valid.Store(true)
	life.leases[lease] = struct{}{}
	m.invariantGeneration.Add(1)
	return lease, true
}

// Done closes when terminal removal cancels the lease or Release is called.
func (l *LifetimeLease) Done() <-chan struct{} {
	if l == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return l.done
}

// Valid reports whether this is still a live lease on the current primary
// owner. It is a snapshot; callers requiring atomicity must call it while
// holding their higher-level transaction lock.
func (l *LifetimeLease) Valid() bool {
	if l == nil || !l.valid.Load() {
		return false
	}
	switch lifetimeLeaseState(l.state.Load()) {
	case lifetimeLeaseStateCancellable, lifetimeLeaseStateOperation:
		return true
	default:
		return false
	}
}

// Epoch is the immutable Manager-owner generation pinned by this lease. It
// carries no subscriber identity and is safe to copy into exact async owners.
func (l *LifetimeLease) Epoch() uint64 {
	if l == nil {
		return 0
	}
	return l.epoch
}

// ManagerLifetimeEpoch is immutable from Allocate until final removal. It is
// used only to fence process-local owner registries against stale pointers.
func (c *Context) ManagerLifetimeEpoch() uint64 {
	if c == nil {
		return 0
	}
	return c.managerLifetimeEpoch
}

// Release drops the registry-owner lease. It is idempotent.
func (l *LifetimeLease) Release() {
	if l == nil {
		return
	}
	l.release.Do(func() {
		l.valid.Store(false)
		m := l.manager
		if m != nil {
			m.lifetimeMu.Lock()
			if life := m.lifetimes[l.context]; life != nil && life.epoch == l.epoch {
				if _, present := life.leases[l]; present {
					l.state.Store(uint32(lifetimeLeaseStateReleased))
					delete(life.leases, l)
					m.invariantGeneration.Add(1)
					life.cond.Broadcast()
				}
			}
			m.lifetimeMu.Unlock()
		}
		l.cancel.Do(func() { close(l.done) })
	})
}

// Register indexes an existing context by IMSI and GUTI (called after identity/GUTI assignment).
func (m *Manager) Register(ctx *Context) {
	lease, ok := m.AcquireLifetime(ctx)
	if !ok {
		return
	}
	defer lease.Release()
	ctx.mu.Lock()
	imsi := ctx.IMSI
	guti := ctx.GUTI
	ctx.mu.Unlock()
	version := m.nextSecondaryPublicationVersion(ctx)
	if m.beforeSecondaryPublish != nil {
		m.beforeSecondaryPublish("register", ctx)
	}
	m.secondaryMu.Lock()
	defer m.secondaryMu.Unlock()
	if !lease.Valid() {
		return
	}
	if imsi != "" {
		m.publishSecondaryLocked("imsi", imsi, ctx, version)
	}
	if guti != nil {
		m.publishSecondaryLocked("guti", SerialiseGUTI(guti), ctx, version)
	}
}

// GetByMMEID looks up a context by MME UE S1AP ID.
func (m *Manager) GetByMMEID(id uint32) (*Context, bool) {
	v, ok := m.byMMEID.Load(id)
	if !ok {
		return nil, false
	}
	return v.(*Context), true
}

// Range calls fn for each live UE context until fn returns false.
func (m *Manager) Range(fn func(*Context) bool) {
	m.byMMEID.Range(func(_, v any) bool {
		return fn(v.(*Context))
	})
}

// GetByIMSI looks up a context by IMSI.
func (m *Manager) GetByIMSI(imsi string) (*Context, bool) {
	v, ok := m.byIMSI.Load(imsi)
	if !ok {
		return nil, false
	}
	return v.(*Context), true
}

// GetByGUTI looks up a context by serialised GUTI string.
func (m *Manager) GetByGUTI(gutiStr string) (*Context, bool) {
	v, ok := m.byGUTI.Load(gutiStr)
	if !ok {
		return nil, false
	}
	return v.(*Context), true
}

// OwnsContextIdentifiers reports whether ctx is still the current primary,
// IMSI, and GUTI owner. Callers that also validate fields on ctx should hold
// ctx.mu and pass the values captured for the operation. Rechecking the primary
// index last catches a concurrent Remove that began between secondary-index
// reads and the ownership decision.
func (m *Manager) OwnsContextIdentifiers(ctx *Context, mmeID uint32, imsi, gutiStr string) bool {
	if ctx == nil || imsi == "" || gutiStr == "" {
		return false
	}
	primary, primaryOK := m.GetByMMEID(mmeID)
	imsiOwner, imsiOK := m.GetByIMSI(imsi)
	gutiOwner, gutiOK := m.GetByGUTI(gutiStr)
	primaryAgain, primaryAgainOK := m.GetByMMEID(mmeID)
	return primaryOK && primary == ctx && imsiOK && imsiOwner == ctx &&
		gutiOK && gutiOwner == ctx && primaryAgainOK && primaryAgain == ctx
}

// RemovalPending reports whether terminal removal has already linearized for
// ctx and is waiting for admitted non-cancellable operations to release. It is
// intentionally read-only: callers must not use it as ownership proof (take a
// LifetimeLease for that), but it provides a deterministic observability point
// for bounded procedure handoff and race tests.
func (m *Manager) RemovalPending(ctx *Context) bool {
	if ctx == nil {
		return false
	}
	m.lifetimeMu.Lock()
	defer m.lifetimeMu.Unlock()
	life := m.lifetimes[ctx]
	return life != nil && life.removing
}

// Remove atomically claims and deletes a context and all its index entries.
// It returns true only to the goroutine that owned the primary-index removal.
// This makes terminal cleanup idempotent when independent completion and
// timeout paths race for the same UE context.
func (m *Manager) Remove(ctx *Context) bool {
	return m.RemoveWithCleanup(ctx, nil)
}

// RemoveWithCleanup linearises terminal ownership before cleanup which must
// act on the still-indexed Context (for example S1/S11 network detach). It
// first publishes removing, cancels cancellable owners, and waits for every
// already-admitted lease. It then invokes cleanup without lifetimeMu held,
// while new leases remain impossible, and only afterwards removes all
// indexes. This prevents terminal bearer cleanup from racing a late admitted
// callback without forcing cleanup code to run under the Manager mutex.
func (m *Manager) RemoveWithCleanup(ctx *Context, cleanup func(*Context)) bool {
	if ctx == nil {
		return false
	}
	// Publish cancellation before deleting the primary index. Replacement
	// owners can then invalidate their S1 binding atomically and release their
	// lease; Remove waits without holding a Context lock.
	m.lifetimeMu.Lock()
	life := m.lifetimes[ctx]
	owner, owned := m.byMMEID.Load(ctx.MMEUES1APID)
	if life == nil || life.removing || !owned || owner != ctx {
		m.lifetimeMu.Unlock()
		return false
	}
	life.removing = true
	m.invariantGeneration.Add(1)
	for lease := range life.leases {
		if lease.state.CompareAndSwap(uint32(lifetimeLeaseStateCancellable), uint32(lifetimeLeaseStateCancelled)) {
			lease.valid.Store(false)
			lease.cancel.Do(func() { close(lease.done) })
		}
	}
	if m.removeAfterCancel != nil {
		m.removeAfterCancel(ctx)
	}
	for len(life.leases) != 0 {
		life.cond.Wait()
	}
	// Keep the lifetime published as removing and the primary owner indexed
	// while package-specific terminal cleanup runs. No lease can be acquired
	// in this interval, and a competing remover cannot claim the same Context.
	m.lifetimeMu.Unlock()
	if cleanup != nil {
		cleanup(ctx)
	}
	m.lifetimeMu.Lock()
	if current := m.lifetimes[ctx]; current != life || !life.removing {
		m.lifetimeMu.Unlock()
		return false
	}
	if !m.byMMEID.CompareAndDelete(ctx.MMEUES1APID, ctx) {
		delete(m.lifetimes, ctx)
		m.invariantGeneration.Add(1)
		m.lifetimeMu.Unlock()
		return false
	}
	m.invariantGeneration.Add(1)
	delete(m.lifetimes, ctx)
	m.invariantGeneration.Add(1)
	m.lifetimeMu.Unlock()
	ctx.mu.Lock()
	ctx.CancelActivationTimers()
	imsi := ctx.IMSI
	guti := ctx.GUTI
	pendingOldGUTI := ctx.PendingOldGUTI
	pendingGUTI := ctx.PendingGUTI
	ctx.StopAllTimers()
	if ctx.HOReleaseTargetReservation != nil {
		ctx.HOReleaseTargetReservation()
		ctx.HOReleaseTargetReservation = nil
	}
	ctx.mu.Unlock()
	if imsi != "" {
		m.deleteIMSIIfOwned(imsi, ctx)
	}
	if guti != nil {
		m.deleteGUTIIfOwned(SerialiseGUTI(guti), ctx)
	}
	if pendingOldGUTI != nil {
		m.deleteGUTIIfOwned(SerialiseGUTI(pendingOldGUTI), ctx)
	}
	if pendingGUTI != nil {
		m.deleteGUTIIfOwned(SerialiseGUTI(pendingGUTI), ctx)
	}
	// GUTI reallocation can temporarily install additional aliases that are
	// not all represented by the final Context fields. All publishers are
	// quiescent here because Remove waited for their lifetime leases. Sweep by
	// owner with CompareAndDelete so a newer context that claimed the same key
	// concurrently is never removed.
	m.secondaryMu.Lock()
	m.byIMSI.Range(func(key, owner any) bool {
		if owner == ctx {
			if m.byIMSI.CompareAndDelete(key, ctx) {
				m.invariantGeneration.Add(1)
			}
		}
		return true
	})
	m.byGUTI.Range(func(key, owner any) bool {
		if owner == ctx {
			if m.byGUTI.CompareAndDelete(key, ctx) {
				m.invariantGeneration.Add(1)
			}
		}
		return true
	})
	m.secondaryMu.Unlock()
	return true
}

// UpdateIMSI updates the IMSI index for a context.
// Callers MUST NOT hold ctx.mu when calling this method.
func (m *Manager) UpdateIMSI(ctx *Context, imsi string) {
	lease, ok := m.AcquireLifetime(ctx)
	if !ok {
		return
	}
	defer lease.Release()
	version := m.nextSecondaryPublicationVersion(ctx)
	ctx.mu.Lock()
	old := ctx.IMSI
	ctx.IMSI = imsi
	ctx.mu.Unlock()
	if m.beforeSecondaryPublish != nil {
		m.beforeSecondaryPublish("update-imsi", ctx)
	}
	m.secondaryMu.Lock()
	defer m.secondaryMu.Unlock()
	if !lease.Valid() {
		return
	}
	if old != "" {
		m.deleteSecondaryLocked("imsi", old, ctx, version)
	}
	if imsi != "" {
		m.publishSecondaryLocked("imsi", imsi, ctx, version)
	}
}

// UpdateGUTI updates the GUTI index for a context and sets ctx.GUTI.
// Callers MUST NOT hold ctx.mu when calling this method.
// guti may be nil to clear the GUTI index entry.
func (m *Manager) UpdateGUTI(ctx *Context, guti *emm.GUTI) {
	lease, ok := m.AcquireLifetime(ctx)
	if !ok {
		return
	}
	defer lease.Release()
	version := m.nextSecondaryPublicationVersion(ctx)
	ctx.mu.Lock()
	old := ctx.GUTI
	ctx.GUTI = guti
	ctx.mu.Unlock()
	if m.beforeSecondaryPublish != nil {
		m.beforeSecondaryPublish("update-guti", ctx)
	}
	m.secondaryMu.Lock()
	defer m.secondaryMu.Unlock()
	if !lease.Valid() {
		return
	}
	if old != nil {
		m.deleteSecondaryLocked("guti", SerialiseGUTI(old), ctx, version)
	}
	if guti != nil {
		m.publishSecondaryLocked("guti", SerialiseGUTI(guti), ctx, version)
	}
}

// AddGUTIAlias indexes an additional GUTI for a context without changing ctx.GUTI.
func (m *Manager) AddGUTIAlias(ctx *Context, guti *emm.GUTI) {
	if guti != nil {
		lease, ok := m.AcquireLifetime(ctx)
		if !ok {
			return
		}
		defer lease.Release()
		version := m.nextSecondaryPublicationVersion(ctx)
		if m.beforeSecondaryPublish != nil {
			m.beforeSecondaryPublish("add-guti-alias", ctx)
		}
		m.secondaryMu.Lock()
		defer m.secondaryMu.Unlock()
		if !lease.Valid() {
			return
		}
		m.publishSecondaryLocked("guti", SerialiseGUTI(guti), ctx, version)
	}
}

// RemoveGUTIAlias removes an additional GUTI index if it is still owned by ctx.
func (m *Manager) RemoveGUTIAlias(ctx *Context, guti *emm.GUTI) {
	if guti != nil {
		m.deleteGUTIIfOwned(SerialiseGUTI(guti), ctx)
	}
}

func (m *Manager) GUTIAliasPresent(ctx *Context, guti *emm.GUTI) bool {
	if guti == nil {
		return false
	}
	v, ok := m.byGUTI.Load(SerialiseGUTI(guti))
	return ok && v == ctx
}

func (m *Manager) deleteIMSIIfOwned(imsi string, ctx *Context) {
	if m.beforeSecondaryDelete != nil {
		m.beforeSecondaryDelete("imsi", imsi, ctx)
	}
	version := m.nextSecondaryPublicationVersion(ctx)
	m.secondaryMu.Lock()
	m.deleteSecondaryLocked("imsi", imsi, ctx, version)
	m.secondaryMu.Unlock()
}

func (m *Manager) deleteGUTIIfOwned(guti string, ctx *Context) {
	if m.beforeSecondaryDelete != nil {
		m.beforeSecondaryDelete("guti", guti, ctx)
	}
	version := m.nextSecondaryPublicationVersion(ctx)
	m.secondaryMu.Lock()
	m.deleteSecondaryLocked("guti", guti, ctx, version)
	m.secondaryMu.Unlock()
}

func (m *Manager) nextSecondaryPublicationVersion(ctx *Context) secondaryPublicationVersion {
	m.secondaryMu.Lock()
	m.secondaryVersion++
	version := secondaryPublicationVersion{
		ownerEpoch: ctx.managerLifetimeEpoch,
		operation:  m.secondaryVersion,
	}
	m.secondaryMu.Unlock()
	return version
}

func secondaryVersionKey(kind, key string) string { return kind + "\x00" + key }

// publishSecondaryLocked applies only publications which began no earlier
// than the currently committed owner operation. Caller holds secondaryMu.
func (m *Manager) publishSecondaryLocked(kind, key string, ctx *Context, version secondaryPublicationVersion) bool {
	versionKey := secondaryVersionKey(kind, key)
	if version.before(m.secondaryVersions[versionKey]) {
		return false
	}
	m.secondaryVersions[versionKey] = version
	if kind == "imsi" {
		m.byIMSI.Store(key, ctx)
	} else {
		m.byGUTI.Store(key, ctx)
	}
	m.invariantGeneration.Add(1)
	return true
}

// deleteSecondaryLocked leaves the version tombstone even when ctx is no
// longer the owner. This blocks an older paused publisher while preserving a
// newer Context installed for the same identity. Caller holds secondaryMu.
func (m *Manager) deleteSecondaryLocked(kind, key string, ctx *Context, version secondaryPublicationVersion) {
	versionKey := secondaryVersionKey(kind, key)
	if version.before(m.secondaryVersions[versionKey]) {
		return
	}
	m.secondaryVersions[versionKey] = version
	if kind == "imsi" {
		m.byIMSI.CompareAndDelete(key, ctx)
	} else {
		m.byGUTI.CompareAndDelete(key, ctx)
	}
	m.invariantGeneration.Add(1)
}

// Count returns the number of live UE contexts.
func (m *Manager) Count() int {
	n := 0
	m.byMMEID.Range(func(_, _ interface{}) bool { n++; return true })
	return n
}

// ManagerInvariantSnapshot is a low-cardinality, identifiers-free registry
// consistency sample for production postflight/soak checks. Every count is
// taken under one lifetimeMu -> secondaryMu read barrier, so it never combines
// unrelated moments from the primary, secondary, and lease registries.
type ManagerInvariantSnapshot struct {
	Generation              uint64
	PrimaryContexts         int
	IMSIEntries             int
	GUTIEntries             int
	PrimaryWithoutLifetime  int
	LifetimeWithoutPrimary  int
	IMSIOrphans             int
	IMSIWrongPrimaryOwner   int
	GUTIOrphans             int
	GUTIWrongPrimaryOwner   int
	RemovalPendingContexts  int
	ActiveLifetimeLeases    int
	ActiveCancellableLeases int
	ActiveOperationLeases   int
}

const managerInvariantSnapshotAttempts = 8

// TryInvariantSnapshot returns one internally consistent counts-only view. It
// deliberately does not lock or expose Context subscriber fields, avoiding a
// Manager -> UE lock inversion and any high-cardinality IMSI/GUTI output. The
// bool leaves the production adapter fail-closed if a future lock-free lease
// representation cannot provide a stable bounded sample.
func (m *Manager) TryInvariantSnapshot() (ManagerInvariantSnapshot, bool) {
	m.lifetimeMu.Lock()
	defer m.lifetimeMu.Unlock()
	m.secondaryMu.Lock()
	defer m.secondaryMu.Unlock()

	for range managerInvariantSnapshotAttempts {
		sequence := m.lifetimeTransitionSeq.Load()
		if sequence&1 != 0 {
			runtime.Gosched()
			continue
		}
		var snapshot ManagerInvariantSnapshot
		snapshot.Generation = m.invariantGeneration.Load()
		m.byMMEID.Range(func(_, value any) bool {
			snapshot.PrimaryContexts++
			ctx, ok := value.(*Context)
			if !ok || m.lifetimes[ctx] == nil {
				snapshot.PrimaryWithoutLifetime++
			}
			return true
		})
		for ctx, lifetime := range m.lifetimes {
			owner, ok := m.byMMEID.Load(ctx.MMEUES1APID)
			if !ok || owner != ctx {
				snapshot.LifetimeWithoutPrimary++
			}
			if lifetime.removing {
				snapshot.RemovalPendingContexts++
			}
			for lease := range lifetime.leases {
				snapshot.ActiveLifetimeLeases++
				switch lifetimeLeaseState(lease.state.Load()) {
				case lifetimeLeaseStateCancellable, lifetimeLeaseStateCancelled:
					snapshot.ActiveCancellableLeases++
				case lifetimeLeaseStateOperation:
					snapshot.ActiveOperationLeases++
				}
			}
		}
		countSecondary := func(index *sync.Map, entries, orphans, wrong *int) {
			index.Range(func(_, value any) bool {
				(*entries)++
				ctx, ok := value.(*Context)
				if !ok {
					(*orphans)++
					return true
				}
				owner, present := m.byMMEID.Load(ctx.MMEUES1APID)
				if !present {
					(*orphans)++
				} else if owner != ctx {
					(*wrong)++
				}
				return true
			})
		}
		countSecondary(&m.byIMSI, &snapshot.IMSIEntries, &snapshot.IMSIOrphans, &snapshot.IMSIWrongPrimaryOwner)
		countSecondary(&m.byGUTI, &snapshot.GUTIEntries, &snapshot.GUTIOrphans, &snapshot.GUTIWrongPrimaryOwner)
		if m.lifetimeTransitionSeq.Load() == sequence {
			return snapshot, true
		}
	}
	return ManagerInvariantSnapshot{}, false
}

// InvariantSnapshot is retained for existing diagnostics/tests. Production
// OAM wiring must use TryInvariantSnapshot so instability cannot be converted
// into a fabricated zero snapshot.
func (m *Manager) InvariantSnapshot() ManagerInvariantSnapshot {
	snapshot, _ := m.TryInvariantSnapshot()
	return snapshot
}

// List returns a snapshot of all live UE contexts.
func (m *Manager) List() []*Context {
	var out []*Context
	m.byMMEID.Range(func(_, v interface{}) bool {
		out = append(out, v.(*Context))
		return true
	})
	return out
}

// MustGetByMMEID returns a context or panics — for use in tests.
func (m *Manager) MustGetByMMEID(id uint32) *Context {
	ctx, ok := m.GetByMMEID(id)
	if !ok {
		panic(fmt.Sprintf("uecontext: no context for MME ID %d", id))
	}
	return ctx
}
