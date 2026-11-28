// Modified for the Lodestar Networks distribution of VectorCore MME.

package uecontext

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func TestManagerRemoveConcurrentSingleOwner(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	ctx.Lock()
	ctx.IMSI = "001010000000001"
	ctx.GUTI = &emm.GUTI{
		PLMN:  [3]byte{0x00, 0xF1, 0x10},
		MMEGI: 1,
		MMEC:  1,
		MTMSI: 1,
	}
	ctx.StartTimer("remove-race-regression", time.Hour, func() {
		t.Error("timer cancelled by Remove unexpectedly fired")
	})
	ctx.Unlock()
	manager.Register(ctx)

	const removers = 64
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(removers)
	var done sync.WaitGroup
	done.Add(removers)
	var winners atomic.Int32
	for range removers {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			if manager.Remove(ctx) {
				winners.Add(1)
			}
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()

	if got := winners.Load(); got != 1 {
		t.Fatalf("successful Remove calls got %d, want exactly 1", got)
	}
	if manager.Count() != 0 {
		t.Fatalf("manager count got %d, want 0", manager.Count())
	}
	if _, ok := manager.GetByIMSI(ctx.IMSI); ok {
		t.Fatal("removed context remains indexed by IMSI")
	}
	if _, ok := manager.GetByGUTI(SerialiseGUTI(ctx.GUTI)); ok {
		t.Fatal("removed context remains indexed by GUTI")
	}
	ctx.Lock()
	defer ctx.Unlock()
	if len(ctx.timers) != 0 {
		t.Fatalf("removed context retains %d timers", len(ctx.timers))
	}
}

func TestManagerRemoveDoesNotDeleteDifferentOwner(t *testing.T) {
	manager := NewManager()
	original := manager.Allocate()
	replacement := NewContext(original.MMEUES1APID)
	manager.byMMEID.Store(original.MMEUES1APID, replacement)

	if manager.Remove(original) {
		t.Fatal("Remove claimed an MME ID owned by a different context")
	}
	got, ok := manager.GetByMMEID(original.MMEUES1APID)
	if !ok || got != replacement {
		t.Fatal("Remove deleted the different context that owns the MME ID")
	}
}

func TestManagerAllocatePublishesLifetimeAndPrimaryAtomically(t *testing.T) {
	manager := NewManager()
	exposed := make(chan *Context, 1)
	releasePublish := make(chan struct{})
	manager.allocateBeforePrimaryPublish = func(ctx *Context) {
		exposed <- ctx
		<-releasePublish
	}

	allocated := make(chan *Context, 1)
	go func() { allocated <- manager.Allocate() }()
	ctx := <-exposed
	if _, ok := manager.GetByMMEID(ctx.MMEUES1APID); ok {
		t.Fatal("primary owner became visible before atomic lifetime publication completed")
	}

	type leaseResult struct {
		lease *LifetimeLease
		ok    bool
	}
	acquired := make(chan leaseResult, 1)
	acquireStarted := make(chan struct{})
	go func() {
		close(acquireStarted)
		lease, ok := manager.AcquireLifetime(ctx)
		acquired <- leaseResult{lease: lease, ok: ok}
	}()
	<-acquireStarted
	select {
	case <-acquired:
		t.Fatal("AcquireLifetime did not serialize with Allocate publication")
	default:
	}

	close(releasePublish)
	if got := <-allocated; got != ctx {
		t.Fatal("Allocate returned a different context than the published lifetime owner")
	}
	result := <-acquired
	if !result.ok || result.lease == nil || !result.lease.Valid() {
		t.Fatal("AcquireLifetime spuriously failed after atomic publication")
	}
	result.lease.Release()
}

func TestManagerRemoveCancelsAndWaitsForLifetimeLease(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	lease, ok := manager.AcquireLifetime(ctx)
	if !ok {
		t.Fatal("AcquireLifetime failed")
	}

	removed := make(chan bool, 1)
	removeCancelled := make(chan struct{})
	manager.removeAfterCancel = func(got *Context) {
		if got == ctx {
			close(removeCancelled)
		}
	}
	go func() { removed <- manager.Remove(ctx) }()
	select {
	case <-removeCancelled:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Remove did not cancel lifetime lease")
	}
	if lease.Valid() {
		t.Fatal("cancelled lifetime lease still reports valid")
	}
	select {
	case <-removed:
		t.Fatal("Remove completed before lease release")
	default:
	}

	lease.Release()
	select {
	case ok := <-removed:
		if !ok {
			t.Fatal("Remove lost ownership after lease release")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Remove deadlocked after lease release")
	}
	if _, ok := manager.GetByMMEID(ctx.MMEUES1APID); ok {
		t.Fatal("removed context remains in primary index")
	}
}

func TestManagerRemoveWaitsForShortCommitLifetimeWithoutInvalidatingIt(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	lease, ok := manager.AcquireCommitLifetime(ctx)
	if !ok {
		t.Fatal("AcquireCommitLifetime failed")
	}

	removeClaimed := make(chan struct{})
	manager.removeAfterCancel = func(got *Context) {
		if got == ctx {
			close(removeClaimed)
		}
	}
	removed := make(chan bool, 1)
	go func() { removed <- manager.Remove(ctx) }()
	select {
	case <-removeClaimed:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Remove did not claim terminal ownership")
	}
	if !lease.Valid() {
		t.Fatal("short commit lease was invalidated after it linearized before Remove")
	}
	select {
	case <-removed:
		t.Fatal("Remove completed while short commit lease was held")
	default:
	}

	lease.Release()
	select {
	case ok := <-removed:
		if !ok {
			t.Fatal("Remove lost ownership after commit lease release")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Remove did not finish after commit lease release")
	}
}

func TestManagerAllocateNeverReusesRetiredMMEIDAfterWrap(t *testing.T) {
	manager := NewManager()
	first := manager.Allocate()
	if !manager.Remove(first) {
		t.Fatal("failed to remove first context")
	}
	manager.nextID.Store(^uint32(0))
	next := manager.Allocate()
	if next.MMEUES1APID == first.MMEUES1APID {
		t.Fatalf("retired MME UE S1AP ID %d was reused after wrap", first.MMEUES1APID)
	}
	if next.MMEUES1APID != 2 {
		t.Fatalf("post-wrap ID got %d, want first never-used ID 2", next.MMEUES1APID)
	}
}

func TestManagerRemoveCannotRaceSecondaryIndexPublication(t *testing.T) {
	gutiA := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x101}
	gutiB := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x202}

	tests := []struct {
		name  string
		op    string
		prep  func(*Manager, *Context)
		run   func(*Manager, *Context)
		check func(*testing.T, *Manager)
	}{
		{
			name: "register", op: "register",
			prep: func(_ *Manager, ctx *Context) {
				ctx.Lock()
				ctx.IMSI, ctx.GUTI = "001010000000111", gutiA
				ctx.Unlock()
			},
			run: func(m *Manager, ctx *Context) { m.Register(ctx) },
			check: func(t *testing.T, m *Manager) {
				if _, ok := m.GetByIMSI("001010000000111"); ok {
					t.Fatal("Register reinserted IMSI after terminal removal")
				}
				if _, ok := m.GetByGUTI(SerialiseGUTI(gutiA)); ok {
					t.Fatal("Register reinserted GUTI after terminal removal")
				}
			},
		},
		{
			name: "update-imsi", op: "update-imsi",
			prep: func(m *Manager, ctx *Context) {
				m.UpdateIMSI(ctx, "001010000000211")
			},
			run: func(m *Manager, ctx *Context) { m.UpdateIMSI(ctx, "001010000000212") },
			check: func(t *testing.T, m *Manager) {
				for _, imsi := range []string{"001010000000211", "001010000000212"} {
					if _, ok := m.GetByIMSI(imsi); ok {
						t.Fatalf("UpdateIMSI left removed owner indexed as %s", imsi)
					}
				}
			},
		},
		{
			name: "update-guti", op: "update-guti",
			prep: func(m *Manager, ctx *Context) { m.UpdateGUTI(ctx, gutiA) },
			run:  func(m *Manager, ctx *Context) { m.UpdateGUTI(ctx, gutiB) },
			check: func(t *testing.T, m *Manager) {
				for _, guti := range []*emm.GUTI{gutiA, gutiB} {
					if _, ok := m.GetByGUTI(SerialiseGUTI(guti)); ok {
						t.Fatalf("UpdateGUTI left removed owner indexed as %s", SerialiseGUTI(guti))
					}
				}
			},
		},
		{
			name: "add-guti-alias", op: "add-guti-alias",
			prep: func(_ *Manager, _ *Context) {},
			run:  func(m *Manager, ctx *Context) { m.AddGUTIAlias(ctx, gutiB) },
			check: func(t *testing.T, m *Manager) {
				if _, ok := m.GetByGUTI(SerialiseGUTI(gutiB)); ok {
					t.Fatal("AddGUTIAlias reinserted alias after terminal removal")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewManager()
			ctx := manager.Allocate()
			tc.prep(manager, ctx)
			entered := make(chan struct{})
			release := make(chan struct{})
			manager.beforeSecondaryPublish = func(op string, got *Context) {
				if op == tc.op && got == ctx {
					close(entered)
					<-release
				}
			}
			opDone := make(chan struct{})
			go func() {
				tc.run(manager, ctx)
				close(opDone)
			}()
			select {
			case <-entered:
			case <-time.After(250 * time.Millisecond):
				t.Fatal("secondary-index operation did not reach publication seam")
			}
			removeStarted := make(chan struct{})
			removeCancelled := make(chan struct{})
			manager.removeAfterCancel = func(got *Context) {
				if got == ctx {
					close(removeCancelled)
				}
			}
			removed := make(chan bool, 1)
			go func() {
				close(removeStarted)
				removed <- manager.Remove(ctx)
			}()
			<-removeStarted
			select {
			case <-removeCancelled:
			case <-time.After(250 * time.Millisecond):
				t.Fatal("Remove did not reach lifetime cancellation barrier")
			}
			select {
			case <-removed:
				t.Fatal("Remove completed while secondary-index publisher held a lifetime lease")
			default:
			}
			close(release)
			select {
			case <-opDone:
			case <-time.After(250 * time.Millisecond):
				t.Fatal("secondary-index operation did not complete")
			}
			select {
			case ok := <-removed:
				if !ok {
					t.Fatal("Remove lost primary ownership")
				}
			case <-time.After(250 * time.Millisecond):
				t.Fatal("Remove deadlocked after index-operation lease release")
			}
			tc.check(t, manager)
		})
	}
}

func TestManagerUpdateIMSISecondaryPublicationSeamRunsOnce(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	var calls atomic.Int32
	manager.beforeSecondaryPublish = func(op string, got *Context) {
		if op == "update-imsi" && got == ctx {
			calls.Add(1)
		}
	}

	manager.UpdateIMSI(ctx, "001010000000299")
	if got := calls.Load(); got != 1 {
		t.Fatalf("UpdateIMSI publication seam ran %d times, want exactly once", got)
	}
}

func TestManagerOwnedDeleteCannotRemoveReplacementSecondaryOwner(t *testing.T) {
	manager := NewManager()
	oldCtx := manager.Allocate()
	newCtx := manager.Allocate()
	const imsi = "001010000009999"
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x999}
	gutiKey := SerialiseGUTI(guti)

	tests := []struct {
		name  string
		kind  string
		key   string
		store func(*Context)
		load  func() (*Context, bool)
		clean func()
	}{
		{
			name: "imsi", kind: "imsi", key: imsi,
			store: func(ctx *Context) { manager.byIMSI.Store(imsi, ctx) },
			load:  func() (*Context, bool) { return manager.GetByIMSI(imsi) },
			clean: func() { manager.deleteIMSIIfOwned(imsi, oldCtx) },
		},
		{
			name: "guti", kind: "guti", key: gutiKey,
			store: func(ctx *Context) { manager.byGUTI.Store(gutiKey, ctx) },
			load:  func() (*Context, bool) { return manager.GetByGUTI(gutiKey) },
			clean: func() { manager.deleteGUTIIfOwned(gutiKey, oldCtx) },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.store(oldCtx)
			entered := make(chan struct{})
			release := make(chan struct{})
			manager.beforeSecondaryDelete = func(kind string, key any, ctx *Context) {
				if kind == tc.kind && key == tc.key && ctx == oldCtx {
					close(entered)
					<-release
				}
			}
			done := make(chan struct{})
			go func() {
				tc.clean()
				close(done)
			}()
			<-entered
			tc.store(newCtx)
			close(release)
			<-done
			got, ok := tc.load()
			if !ok || got != newCtx {
				t.Fatal("stale owner cleanup deleted replacement secondary owner")
			}
			manager.beforeSecondaryDelete = nil
		})
	}
}

func TestDelayedOlderSecondaryPublicationCannotOverwriteNewerOwner(t *testing.T) {
	const imsi = "001010000008888"
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x888}
	for _, tc := range []struct {
		name    string
		op      string
		publish func(*Manager, *Context)
		owner   func(*Manager) (*Context, bool)
	}{
		{
			name: "imsi", op: "update-imsi",
			publish: func(m *Manager, ctx *Context) { m.UpdateIMSI(ctx, imsi) },
			owner:   func(m *Manager) (*Context, bool) { return m.GetByIMSI(imsi) },
		},
		{
			name: "guti", op: "update-guti",
			publish: func(m *Manager, ctx *Context) { m.UpdateGUTI(ctx, guti) },
			owner:   func(m *Manager) (*Context, bool) { return m.GetByGUTI(SerialiseGUTI(guti)) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewManager()
			oldCtx := manager.Allocate()
			newCtx := manager.Allocate()
			oldPaused := make(chan struct{})
			resumeOld := make(chan struct{})
			manager.beforeSecondaryPublish = func(op string, got *Context) {
				if op == tc.op && got == oldCtx {
					close(oldPaused)
					<-resumeOld
				}
			}
			oldDone := make(chan struct{})
			go func() {
				tc.publish(manager, oldCtx)
				close(oldDone)
			}()
			<-oldPaused

			// This publication began later and must remain authoritative even
			// after the paused old operation resumes and oldCtx is removed.
			tc.publish(manager, newCtx)
			if owner, ok := tc.owner(manager); !ok || owner != newCtx {
				t.Fatal("new Context did not become secondary-index owner")
			}
			removeClaimed := make(chan struct{})
			manager.removeAfterCancel = func(got *Context) {
				if got == oldCtx {
					close(removeClaimed)
				}
			}
			removed := make(chan bool, 1)
			go func() { removed <- manager.Remove(oldCtx) }()
			<-removeClaimed
			close(resumeOld)
			<-oldDone
			if !<-removed {
				t.Fatal("old Context removal lost ownership")
			}
			if owner, ok := tc.owner(manager); !ok || owner != newCtx {
				t.Fatal("delayed old publication/removal erased newer secondary owner")
			}
		})
	}
}

func TestNewerOwnerPublicationSurvivesLaterOldOwnerRemoval(t *testing.T) {
	const imsi = "001010000007777"
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x777}
	for _, tc := range []struct {
		name    string
		op      string
		publish func(*Manager, *Context)
		owner   func(*Manager) (*Context, bool)
	}{
		{
			name: "imsi", op: "update-imsi",
			publish: func(m *Manager, ctx *Context) { m.UpdateIMSI(ctx, imsi) },
			owner:   func(m *Manager) (*Context, bool) { return m.GetByIMSI(imsi) },
		},
		{
			name: "guti", op: "update-guti",
			publish: func(m *Manager, ctx *Context) { m.UpdateGUTI(ctx, guti) },
			owner:   func(m *Manager) (*Context, bool) { return m.GetByGUTI(SerialiseGUTI(guti)) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewManager()
			oldCtx := manager.Allocate()
			newCtx := manager.Allocate()
			tc.publish(manager, oldCtx)
			if owner, ok := tc.owner(manager); !ok || owner != oldCtx {
				t.Fatal("old Context did not become initial secondary-index owner")
			}

			newPaused := make(chan struct{})
			resumeNew := make(chan struct{})
			manager.beforeSecondaryPublish = func(op string, got *Context) {
				if op == tc.op && got == newCtx {
					close(newPaused)
					<-resumeNew
				}
			}
			newDone := make(chan struct{})
			go func() {
				tc.publish(manager, newCtx)
				close(newDone)
			}()
			<-newPaused

			// Removal begins after the newer Context's publication operation was
			// admitted, but completes first.  Its older lifetime epoch must not
			// leave a tombstone which suppresses the delayed newer owner.
			if !manager.Remove(oldCtx) {
				t.Fatal("old Context removal lost ownership")
			}
			if _, ok := tc.owner(manager); ok {
				t.Fatal("old secondary owner remained indexed after removal")
			}
			close(resumeNew)
			<-newDone
			if owner, ok := tc.owner(manager); !ok || owner != newCtx {
				t.Fatal("old-owner removal tombstone suppressed newer Context publication")
			}
		})
	}
}

func TestManagerInvariantSnapshotIsAtomicCountsOnlyAcrossRemoval(t *testing.T) {
	manager := NewManager()
	ctx1 := manager.Allocate()
	ctx2 := manager.Allocate()
	manager.UpdateIMSI(ctx1, "001010000001001")
	manager.UpdateIMSI(ctx2, "001010000001002")
	manager.UpdateGUTI(ctx1, &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 1001})

	cancellable, ok := manager.AcquireLifetime(ctx1)
	if !ok {
		t.Fatal("failed to acquire cancellable lifetime")
	}
	operation, ok := manager.AcquireOperationLifetime(ctx1)
	if !ok {
		t.Fatal("failed to acquire operation lifetime")
	}
	removed := make(chan bool, 1)
	go func() { removed <- manager.Remove(ctx1) }()
	select {
	case <-cancellable.Done():
	case <-time.After(time.Second):
		t.Fatal("Remove did not cancel cancellable lifetime")
	}

	snapshot := manager.InvariantSnapshot()
	if snapshot.Generation == 0 {
		t.Fatal("registry snapshot generation was not published")
	}
	if snapshot.PrimaryContexts != 2 || snapshot.IMSIEntries != 2 || snapshot.GUTIEntries != 1 {
		t.Fatalf("unexpected indexed counts while removal drains: %+v", snapshot)
	}
	if snapshot.RemovalPendingContexts != 1 || snapshot.ActiveLifetimeLeases != 2 ||
		snapshot.ActiveCancellableLeases != 1 || snapshot.ActiveOperationLeases != 1 {
		t.Fatalf("unexpected lifetime counts while removal drains: %+v", snapshot)
	}
	if snapshot.PrimaryWithoutLifetime != 0 || snapshot.LifetimeWithoutPrimary != 0 ||
		snapshot.IMSIOrphans != 0 || snapshot.IMSIWrongPrimaryOwner != 0 ||
		snapshot.GUTIOrphans != 0 || snapshot.GUTIWrongPrimaryOwner != 0 {
		t.Fatalf("healthy registry reported ownership defects: %+v", snapshot)
	}

	cancellable.Release()
	operation.Release()
	if !<-removed {
		t.Fatal("Remove lost primary ownership")
	}
	clean := manager.InvariantSnapshot()
	if clean.Generation <= snapshot.Generation {
		t.Fatalf("snapshot generation did not advance across lease release/removal: before=%d after=%d", snapshot.Generation, clean.Generation)
	}
	if clean.PrimaryContexts != 1 || clean.IMSIEntries != 1 || clean.GUTIEntries != 0 ||
		clean.RemovalPendingContexts != 0 || clean.ActiveLifetimeLeases != 0 {
		t.Fatalf("post-removal snapshot did not converge: %+v", clean)
	}
}

func TestManagerInvariantSnapshotGenerationTracksEveryRegistryClass(t *testing.T) {
	manager := NewManager()
	previous := manager.InvariantSnapshot().Generation
	if previous != 1 {
		t.Fatalf("fresh manager generation got %d, want 1", previous)
	}
	assertAdvanced := func(name string) {
		t.Helper()
		current := manager.InvariantSnapshot().Generation
		if current <= previous {
			t.Fatalf("%s did not advance invariant generation: before=%d after=%d", name, previous, current)
		}
		if repeated := manager.InvariantSnapshot().Generation; repeated != current {
			t.Fatalf("quiescent %s snapshot changed generation: first=%d second=%d", name, current, repeated)
		}
		previous = current
	}

	ctx := manager.Allocate()
	assertAdvanced("primary/lifetime publication")
	lease, ok := manager.AcquireOperationLifetime(ctx)
	if !ok {
		t.Fatal("operation lifetime acquisition failed")
	}
	assertAdvanced("lifetime lease acquisition")
	lease.Release()
	assertAdvanced("lifetime lease release")
	manager.UpdateIMSI(ctx, "001010000009001")
	assertAdvanced("secondary publication")
	if !manager.Remove(ctx) {
		t.Fatal("terminal removal failed")
	}
	assertAdvanced("removal and registry deletion")
}

func TestPromoteLifetimeToOperationIsLockNeutralAndRemovalWaits(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	lease, ok := manager.AcquireLifetime(ctx)
	if !ok {
		t.Fatal("cancellable lifetime acquisition failed")
	}

	manager.lifetimeMu.Lock()
	promoted := make(chan bool, 1)
	go func() { promoted <- manager.PromoteLifetimeToOperation(lease) }()
	select {
	case ok := <-promoted:
		if !ok {
			manager.lifetimeMu.Unlock()
			t.Fatal("live lifetime was not promoted")
		}
	case <-time.After(time.Second):
		manager.lifetimeMu.Unlock()
		t.Fatal("promotion tried to acquire lifetimeMu")
	}
	manager.lifetimeMu.Unlock()

	removed := make(chan bool, 1)
	go func() { removed <- manager.Remove(ctx) }()
	deadline := time.After(time.Second)
	for !manager.RemovalPending(ctx) {
		select {
		case <-deadline:
			t.Fatal("removal did not publish")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	select {
	case <-removed:
		t.Fatal("removal crossed the promoted operation")
	default:
	}
	lease.Release()
	select {
	case ok := <-removed:
		if !ok {
			t.Fatal("removal lost primary ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("removal did not finish after operation release")
	}
}

func TestPromoteLifetimeToOperationLosesExactCancellationRace(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	lease, ok := manager.AcquireLifetime(ctx)
	if !ok {
		t.Fatal("cancellable lifetime acquisition failed")
	}
	cancelled := make(chan struct{})
	resumeRemoval := make(chan struct{})
	manager.removeAfterCancel = func(got *Context) {
		if got == ctx {
			close(cancelled)
			<-resumeRemoval
		}
	}
	removed := make(chan bool, 1)
	go func() { removed <- manager.Remove(ctx) }()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("removal did not cancel the transaction lease")
	}
	if lease.Valid() {
		t.Fatal("cancelled state remained valid at the removal linearisation point")
	}

	promoted := make(chan bool, 1)
	go func() { promoted <- manager.PromoteLifetimeToOperation(lease) }()
	select {
	case ok := <-promoted:
		if ok {
			t.Fatal("cancelled lifetime was revived as an operation")
		}
	case <-time.After(time.Second):
		t.Fatal("losing promotion blocked on lifetimeMu")
	}
	close(resumeRemoval)
	lease.Release()
	select {
	case ok := <-removed:
		if !ok {
			t.Fatal("removal lost primary ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("removal did not settle after cancelled lease release")
	}
}

func TestManagerTryInvariantSnapshotFailsClosedDuringPromotion(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	lease, ok := manager.AcquireLifetime(ctx)
	if !ok {
		t.Fatal("cancellable lifetime acquisition failed")
	}
	before, ok := manager.TryInvariantSnapshot()
	if !ok || before.ActiveCancellableLeases != 1 || before.ActiveOperationLeases != 0 {
		t.Fatalf("unexpected initial invariant snapshot: ok=%v snapshot=%+v", ok, before)
	}

	transitionClaimed := make(chan struct{})
	resumePromotion := make(chan struct{})
	manager.promoteAfterTransitionClaimed = func(got *LifetimeLease) {
		if got == lease {
			close(transitionClaimed)
			<-resumePromotion
		}
	}
	promoted := make(chan bool, 1)
	go func() { promoted <- manager.PromoteLifetimeToOperation(lease) }()
	select {
	case <-transitionClaimed:
	case <-time.After(time.Second):
		t.Fatal("promotion did not claim the transition sequence")
	}

	type result struct {
		snapshot ManagerInvariantSnapshot
		ok       bool
	}
	sampled := make(chan result, 1)
	go func() {
		snapshot, coherent := manager.TryInvariantSnapshot()
		sampled <- result{snapshot: snapshot, ok: coherent}
	}()
	select {
	case got := <-sampled:
		if got.ok || got.snapshot != (ManagerInvariantSnapshot{}) {
			t.Fatalf("snapshot did not fail closed during transition: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("bounded invariant snapshot stalled on an active transition")
	}

	close(resumePromotion)
	if ok := <-promoted; !ok {
		t.Fatal("promotion failed after transition resumed")
	}
	after, ok := manager.TryInvariantSnapshot()
	if !ok || after.Generation <= before.Generation || after.ActiveCancellableLeases != 0 || after.ActiveOperationLeases != 1 {
		t.Fatalf("post-promotion invariant snapshot was not coherent: ok=%v before=%+v after=%+v", ok, before, after)
	}
	lease.Release()
}

func TestConcurrentLifetimePromotionsPublishCoherentCountsAndGeneration(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	const leaseCount = 32
	leases := make([]*LifetimeLease, 0, leaseCount)
	for range leaseCount {
		lease, ok := manager.AcquireLifetime(ctx)
		if !ok {
			t.Fatal("cancellable lifetime acquisition failed")
		}
		leases = append(leases, lease)
	}
	before, ok := manager.TryInvariantSnapshot()
	if !ok || before.ActiveCancellableLeases != leaseCount || before.ActiveOperationLeases != 0 {
		t.Fatalf("unexpected pre-promotion snapshot: ok=%v snapshot=%+v", ok, before)
	}

	start := make(chan struct{})
	results := make(chan bool, leaseCount)
	var wait sync.WaitGroup
	for _, lease := range leases {
		wait.Add(1)
		go func(lease *LifetimeLease) {
			defer wait.Done()
			<-start
			results <- manager.PromoteLifetimeToOperation(lease)
		}(lease)
	}
	close(start)
	wait.Wait()
	close(results)
	for promoted := range results {
		if !promoted {
			t.Fatal("live concurrent promotion failed")
		}
	}
	after, ok := manager.TryInvariantSnapshot()
	if !ok || after.ActiveLifetimeLeases != leaseCount || after.ActiveCancellableLeases != 0 ||
		after.ActiveOperationLeases != leaseCount || after.Generation != before.Generation+leaseCount {
		t.Fatalf("concurrent promotions produced an incoherent snapshot: before=%+v after=%+v ok=%v", before, after, ok)
	}
	for _, lease := range leases {
		lease.Release()
	}
}

func TestManagerInvariantSnapshotDetectsOrphanAndWrongSecondaryOwner(t *testing.T) {
	manager := NewManager()
	current := manager.Allocate()
	orphan := NewContext(999)
	wrong := NewContext(current.MMEUES1APID)
	manager.secondaryMu.Lock()
	manager.byIMSI.Store("orphan", orphan)
	manager.byGUTI.Store("wrong", wrong)
	manager.secondaryMu.Unlock()

	snapshot := manager.InvariantSnapshot()
	if snapshot.IMSIOrphans != 1 || snapshot.IMSIWrongPrimaryOwner != 0 ||
		snapshot.GUTIOrphans != 0 || snapshot.GUTIWrongPrimaryOwner != 1 {
		t.Fatalf("secondary ownership defects were not classified: %+v", snapshot)
	}
}

func TestManagerRemoveWithCleanupDeletesEveryOwnedIdentityAlias(t *testing.T) {
	manager := NewManager()
	ctx := manager.Allocate()
	current := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2001}
	old := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2002}
	pending := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2003}
	extra := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 2004}
	manager.UpdateIMSI(ctx, "001010000002001")
	manager.UpdateGUTI(ctx, current)
	manager.AddGUTIAlias(ctx, old)
	manager.AddGUTIAlias(ctx, pending)
	manager.AddGUTIAlias(ctx, extra)
	ctx.Lock()
	ctx.PendingOldGUTI = old
	ctx.PendingGUTI = pending
	ctx.Unlock()
	cleanupCalls := 0
	if !manager.RemoveWithCleanup(ctx, func(got *Context) {
		if got != ctx {
			t.Fatalf("cleanup received wrong Context")
		}
		cleanupCalls++
	}) {
		t.Fatal("RemoveWithCleanup did not claim Context")
	}
	if cleanupCalls != 1 {
		t.Fatalf("cleanup calls got %d, want 1", cleanupCalls)
	}
	if manager.Count() != 0 {
		t.Fatalf("primary count got %d, want 0", manager.Count())
	}
	if _, ok := manager.GetByIMSI("001010000002001"); ok {
		t.Fatal("IMSI alias survived terminal removal")
	}
	for name, guti := range map[string]*emm.GUTI{"current": current, "old": old, "pending": pending, "extra": extra} {
		if _, ok := manager.GetByGUTI(SerialiseGUTI(guti)); ok {
			t.Fatalf("%s GUTI alias survived terminal removal", name)
		}
	}
	snapshot := manager.InvariantSnapshot()
	if snapshot.PrimaryContexts != 0 || snapshot.IMSIEntries != 0 || snapshot.GUTIEntries != 0 ||
		snapshot.ActiveLifetimeLeases != 0 || snapshot.RemovalPendingContexts != 0 {
		t.Fatalf("registry did not converge after full alias removal: %+v", snapshot)
	}
}
