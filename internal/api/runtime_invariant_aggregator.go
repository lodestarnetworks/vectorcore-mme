// Modified for the Lodestar Networks distribution of VectorCore MME.

package api

const runtimeInvariantSnapshotAttempts = 8

// ManagerInvariantSnapshotFunc obtains one internally coherent Manager
// snapshot. It must not retain subsystem locks after returning.
type ManagerInvariantSnapshotFunc func() (ManagerInvariantSnapshot, bool)

// S1APInvariantSnapshotFunc obtains one internally coherent S1AP snapshot. It
// must not retain subsystem or UE locks after returning.
type S1APInvariantSnapshotFunc func() (S1APInvariantSnapshot, bool)

// S11InvariantSnapshotFunc obtains one internally coherent S11 snapshot. It
// must not retain subsystem locks after returning.
type S11InvariantSnapshotFunc func() (S11InvariantSnapshot, bool)

// S6AInvariantSnapshotFunc obtains one internally coherent S6a/S13 snapshot.
// It must not retain subsystem or UE locks after returning.
type S6AInvariantSnapshotFunc func() (S6AInvariantSnapshot, bool)

// RuntimeInvariantAggregator creates a bounded, cross-subsystem stable sample
// without holding a lock while entering another subsystem.
type RuntimeInvariantAggregator struct {
	manager ManagerInvariantSnapshotFunc
	s1ap    S1APInvariantSnapshotFunc
	s11     S11InvariantSnapshotFunc
	s6a     S6AInvariantSnapshotFunc
}

// NewRuntimeInvariantAggregator builds the release-gate snapshot provider.
// Nil sources fail closed when sampled.
func NewRuntimeInvariantAggregator(
	manager ManagerInvariantSnapshotFunc,
	s1ap S1APInvariantSnapshotFunc,
	s11 S11InvariantSnapshotFunc,
	s6a S6AInvariantSnapshotFunc,
) *RuntimeInvariantAggregator {
	return &RuntimeInvariantAggregator{manager: manager, s1ap: s1ap, s11: s11, s6a: s6a}
}

// RuntimeInvariantSnapshot samples all four sources twice. Counts and
// generations must be identical across a pair; comparing the complete value
// also rejects a broken source that mutates counts without advancing its
// generation. Retry is bounded so OAM can never stall a protocol worker.
func (a *RuntimeInvariantAggregator) RuntimeInvariantSnapshot() (RuntimeInvariantSnapshot, bool) {
	if a == nil || a.manager == nil || a.s1ap == nil || a.s11 == nil || a.s6a == nil {
		return RuntimeInvariantSnapshot{}, false
	}
	for range runtimeInvariantSnapshotAttempts {
		first, ok := a.sample()
		if !ok {
			continue
		}
		second, ok := a.sample()
		if ok && first == second {
			return second, true
		}
	}
	return RuntimeInvariantSnapshot{}, false
}

func (a *RuntimeInvariantAggregator) sample() (RuntimeInvariantSnapshot, bool) {
	manager, managerOK := a.manager()
	s1ap, s1apOK := a.s1ap()
	s11, s11OK := a.s11()
	s6a, s6aOK := a.s6a()
	if !managerOK || !s1apOK || !s11OK || !s6aOK {
		return RuntimeInvariantSnapshot{}, false
	}
	return RuntimeInvariantSnapshot{Manager: manager, S1AP: s1ap, S11: s11, S6A: s6a}, true
}
