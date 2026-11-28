// Modified for the Lodestar Networks distribution of VectorCore MME.

package api_test

import (
	"sync/atomic"
	"testing"

	"github.com/vectorcore/mme/internal/api"
)

func TestRuntimeInvariantAggregatorStableDoubleSample(t *testing.T) {
	want := validRuntimeInvariantSnapshot()
	var active int32
	var calls int32
	guard := func() func() {
		if !atomic.CompareAndSwapInt32(&active, 0, 1) {
			t.Fatal("aggregator entered two subsystem sources concurrently")
		}
		atomic.AddInt32(&calls, 1)
		return func() { atomic.StoreInt32(&active, 0) }
	}
	aggregator := api.NewRuntimeInvariantAggregator(
		func() (api.ManagerInvariantSnapshot, bool) {
			done := guard()
			defer done()
			return want.Manager, true
		},
		func() (api.S1APInvariantSnapshot, bool) {
			done := guard()
			defer done()
			return want.S1AP, true
		},
		func() (api.S11InvariantSnapshot, bool) {
			done := guard()
			defer done()
			return want.S11, true
		},
		func() (api.S6AInvariantSnapshot, bool) {
			done := guard()
			defer done()
			return want.S6A, true
		},
	)
	got, ok := aggregator.RuntimeInvariantSnapshot()
	if !ok || got != want {
		t.Fatalf("snapshot = %+v, %v; want %+v, true", got, ok, want)
	}
	if gotCalls := atomic.LoadInt32(&calls); gotCalls != 8 {
		t.Fatalf("source calls = %d, want exactly two samples of four sources", gotCalls)
	}
}

func TestRuntimeInvariantAggregatorRejectsMovingGeneration(t *testing.T) {
	base := validRuntimeInvariantSnapshot()
	var generation uint64
	aggregator := api.NewRuntimeInvariantAggregator(
		func() (api.ManagerInvariantSnapshot, bool) {
			snapshot := base.Manager
			snapshot.Generation = atomic.AddUint64(&generation, 1)
			return snapshot, true
		},
		func() (api.S1APInvariantSnapshot, bool) { return base.S1AP, true },
		func() (api.S11InvariantSnapshot, bool) { return base.S11, true },
		func() (api.S6AInvariantSnapshot, bool) { return base.S6A, true },
	)
	if got, ok := aggregator.RuntimeInvariantSnapshot(); ok {
		t.Fatalf("moving generation accepted as coherent: %+v", got)
	}
	if got := atomic.LoadUint64(&generation); got != 16 {
		t.Fatalf("manager calls = %d, want bounded 8 double-sample attempts", got)
	}
}

func TestRuntimeInvariantAggregatorRejectsChangedCountsAtSameGeneration(t *testing.T) {
	base := validRuntimeInvariantSnapshot()
	var calls uint64
	aggregator := api.NewRuntimeInvariantAggregator(
		func() (api.ManagerInvariantSnapshot, bool) {
			snapshot := base.Manager
			snapshot.PrimaryContexts = int(atomic.AddUint64(&calls, 1) % 2)
			return snapshot, true
		},
		func() (api.S1APInvariantSnapshot, bool) { return base.S1AP, true },
		func() (api.S11InvariantSnapshot, bool) { return base.S11, true },
		func() (api.S6AInvariantSnapshot, bool) { return base.S6A, true },
	)
	if got, ok := aggregator.RuntimeInvariantSnapshot(); ok {
		t.Fatalf("count mutation without generation advance accepted: %+v", got)
	}
}

func TestRuntimeInvariantAggregatorRetriesUnstableSource(t *testing.T) {
	base := validRuntimeInvariantSnapshot()
	var calls uint64
	aggregator := api.NewRuntimeInvariantAggregator(
		func() (api.ManagerInvariantSnapshot, bool) {
			return base.Manager, atomic.AddUint64(&calls, 1) > 1
		},
		func() (api.S1APInvariantSnapshot, bool) { return base.S1AP, true },
		func() (api.S11InvariantSnapshot, bool) { return base.S11, true },
		func() (api.S6AInvariantSnapshot, bool) { return base.S6A, true },
	)
	got, ok := aggregator.RuntimeInvariantSnapshot()
	if !ok || got != base {
		t.Fatalf("stable retry = %+v, %v; want %+v, true", got, ok, base)
	}
}

func TestRuntimeInvariantAggregatorNilSourceFailsClosed(t *testing.T) {
	base := validRuntimeInvariantSnapshot()
	aggregator := api.NewRuntimeInvariantAggregator(
		nil,
		func() (api.S1APInvariantSnapshot, bool) { return base.S1AP, true },
		func() (api.S11InvariantSnapshot, bool) { return base.S11, true },
		nil,
	)
	if got, ok := aggregator.RuntimeInvariantSnapshot(); ok {
		t.Fatalf("nil source accepted: %+v", got)
	}
}
