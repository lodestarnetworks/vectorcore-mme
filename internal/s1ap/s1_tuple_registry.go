// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"time"

	"github.com/vectorcore/mme/internal/uecontext"
)

// S1TupleInvariantSnapshot is the internally coherent, identifiers-free
// portion of the S1 runtime snapshot owned by the tuple/reset registry. The
// integration OAM provider folds these fields into its wider S1AP snapshot
// without taking any S11, Manager-lifetime, replacement, or UE lock.
type S1TupleInvariantSnapshot struct {
	Generation                       uint64
	AssociationResetAdmissions       int
	PartialResetReservations         int
	TemporaryReleaseReservations     int
	TemporaryReleaseTombstones       int
	ObsoleteReleaseOwners            int
	ActiveObsoleteReleaseTimers      int
	ActiveObsoleteReleaseDispatches  int
	DuplicatePartialResetOwnerEvents uint64
}

// S1TupleInvariantSnapshot returns a single-lock view of Reset reservations,
// released InitialUE tombstones, and ambiguity events. Generation advances on
// every reported mutation, including same-count handoffs.
func (s *Server) S1TupleInvariantSnapshot() S1TupleInvariantSnapshot {
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	if s.s1TupleInvariantGeneration.Load() == 0 {
		s.s1TupleInvariantGeneration.Store(1)
	}
	snapshot := S1TupleInvariantSnapshot{
		Generation:                       s.s1TupleInvariantGeneration.Load(),
		AssociationResetAdmissions:       len(s.s1AssociationResetAdmissions),
		PartialResetReservations:         len(s.s1TupleResetReservations),
		ObsoleteReleaseOwners:            len(s.obsoleteS1CleanupOwners),
		DuplicatePartialResetOwnerEvents: s.duplicatePartialResetOwners.Load(),
	}
	for _, owner := range s.obsoleteS1CleanupOwners {
		if owner == nil {
			continue
		}
		if owner.timer != nil {
			snapshot.ActiveObsoleteReleaseTimers++
		}
		if owner.dispatching {
			snapshot.ActiveObsoleteReleaseDispatches++
		}
	}
	for _, owners := range s.releasedTemporaryS1Tuples {
		snapshot.TemporaryReleaseTombstones += len(owners)
	}
	for _, owners := range s.temporaryS1ReleaseReservations {
		snapshot.TemporaryReleaseReservations += len(owners)
	}
	return snapshot
}

// obsoleteS1CleanupKey cannot suffer MME-ID ABA: a removed Context and a new
// Context allocated with the same numeric identifier are different keys.
type obsoleteS1CleanupKey struct {
	ue                *uecontext.Context
	bindingGeneration uint64
}

// obsoleteS1CleanupOwner is guarded exclusively by s1TupleMutationMu. Exactly
// one of timer or dispatching is live until the owner is settled/cancelled.
type obsoleteS1CleanupOwner struct {
	mmeUEID           uint32
	remote            string
	associationEpoch  uint64
	enbUEID           uint32
	bindingGeneration uint64
	cleanupGeneration uint64
	armGeneration     uint64
	timer             *time.Timer
	dispatching       bool
}

// temporaryS1ReleaseOwner bridges Reset ordering from pre-wire reservation
// through the bounded confirmed Release Command. Before admission, Reset may
// cancel it and own the tuple. After admission, Reset joins done and therefore
// cannot acknowledge before the release attempt and tombstone settlement.
type temporaryS1ReleaseOwner struct {
	// An obsolete handover source has its own Release Complete/Reset owner.
	// Its transient write reservation only fences reuse and orders the writer.
	obsoleteSource bool
	token          uint64
	mmeUEID        uint32
	admitted       bool
	cancelled      bool
	done           chan struct{}
}

// s1AssociationResetAdmission is the association-epoch-wide ordering barrier
// for a full Reset procedure. Partial Reset deliberately uses only exact tuple
// reservations so an unrelated same-eNB UE can keep progressing. The full
// barrier is published before its UE walk and remains live through the
// confirmed Reset Acknowledge.
type s1AssociationResetAdmission struct {
	token uint64
}

func (s *Server) bumpS1TupleInvariantGenerationLocked() {
	if s.s1TupleInvariantGeneration.Load() == 0 {
		s.s1TupleInvariantGeneration.Store(1)
	}
	s.s1TupleInvariantGeneration.Add(1)
}

func (s *Server) noteDuplicatePartialResetOwnerEvent() {
	s.s1TupleMutationMu.Lock()
	s.duplicatePartialResetOwners.Add(1)
	s.bumpS1TupleInvariantGenerationLocked()
	s.s1TupleMutationMu.Unlock()
}

// s1TupleResetReservation is the atomic bridge between an eNB-ID-only Reset
// lookup and publication of the per-UE S1ResetPending gate. Every production
// binding publisher takes s1TupleMutationMu and rejects a tuple mutation which
// crosses one of these reservations.
type s1TupleResetReservation struct {
	token             uint64
	owner             *uecontext.Context
	mmeID             uint32
	bindingGeneration uint64
	hasRequestedMMEID bool
	requestedMMEID    uint32
	holdThroughAck    bool
	ambiguous         bool
}

type s1TupleResetReservationHandle struct {
	key   releasedTemporaryS1Key
	token uint64
}

type partialResetENBOnlyReservation struct {
	key                       releasedTemporaryS1Key
	token                     uint64
	owner                     *uecontext.Context
	ownerCount                int
	released                  int
	duplicateLive             bool
	tombstoneCollision        bool
	ambiguous                 bool
	temporaryReleaseDone      <-chan struct{}
	temporaryReleaseCancelled bool
}

// lockS1TupleMutation serialises every authoritative tuple publication with
// eNB-ID-only Reset lookup/reservation. The returned unlock must surround the
// actual Context field mutation. A reservation conflicts both with mutation
// of its exact owner and publication of the same wire tuple by another UE.
func (s *Server) lockS1TupleMutation(ue *uecontext.Context, newRemote string, newEpoch uint64, newENBID uint32) (func(), error) {
	if s.beforeS1TupleMutationLock != nil {
		s.beforeS1TupleMutationLock(ue, newRemote, newEpoch, newENBID)
	}
	s.s1TupleMutationMu.Lock()
	newKey := releasedTemporaryS1Key{Remote: newRemote, Epoch: newEpoch, ENBID: newENBID}
	if newRemote != "" && s.s1AssociationResetAdmissions[s1AssociationKey{Remote: newRemote, Epoch: newEpoch}] != nil {
		s.s1TupleMutationMu.Unlock()
		return nil, fmt.Errorf("S1 tuple mutation conflicts with association Reset admission remote=%q epoch=%d", newRemote, newEpoch)
	}
	if newRemote != "" && len(s.temporaryS1ReleaseReservations[newKey]) != 0 {
		s.s1TupleMutationMu.Unlock()
		return nil, fmt.Errorf("S1 tuple mutation conflicts with temporary Release Command reservation remote=%q epoch=%d enb=%d", newKey.Remote, newKey.Epoch, newKey.ENBID)
	}
	for key, reservation := range s.s1TupleResetReservations {
		if reservation == nil {
			continue
		}
		if reservation.owner == ue || (newRemote != "" && key == newKey) {
			s.s1TupleMutationMu.Unlock()
			return nil, fmt.Errorf("S1 tuple mutation conflicts with Reset reservation remote=%q epoch=%d enb=%d", key.Remote, key.Epoch, key.ENBID)
		}
	}
	if newRemote != "" {
		if raw, found := s.handoverTargets.Load(newKey); found && (ue == nil || raw.(handoverTargetReservation).mmeID != ue.MMEUES1APID) {
			s.s1TupleMutationMu.Unlock()
			return nil, fmt.Errorf("target radio connection already reserved for mobility")
		}
	}
	if ue != nil && newRemote != "" && s.s1HandoverAllowed() {
		ue.Lock()
		old, pending := ue.HOUnsettledTargets[newRemote]
		ue.Unlock()
		if pending && old.Epoch == newEpoch && (!old.HasENBID || old.ENBID == newENBID) {
			s.s1TupleMutationMu.Unlock()
			return nil, fmt.Errorf("previous target radio connection is awaiting Release Complete")
		}
	}
	if s.afterS1TupleMutationLocked != nil {
		s.afterS1TupleMutationLocked(ue, newRemote, newEpoch, newENBID)
	}
	return s.s1TupleMutationMu.Unlock, nil
}

// reserveS1AssociationResetAdmission publishes the association-wide Reset
// admission fence and atomically classifies every temporary Release already
// reserved on that epoch. A release which has not reached FIFO admission is
// cancelled and joined; an admitted release is joined. Therefore no Reset Ack
// can overtake an older Release, and no newer Release can start until Ack has
// completed or the exact association is terminalised.
func (s *Server) reserveS1AssociationResetAdmission(remote string, epoch uint64) (uint64, []<-chan struct{}, error) {
	key := s1AssociationKey{Remote: remote, Epoch: epoch}
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	if current := s.s1AssociationResetAdmissions[key]; current != nil {
		return 0, nil, fmt.Errorf("association Reset admission already active remote=%q epoch=%d", remote, epoch)
	}
	s.nextS1AssociationResetToken++
	if s.nextS1AssociationResetToken == 0 {
		s.nextS1AssociationResetToken++
	}
	if s.s1AssociationResetAdmissions == nil {
		s.s1AssociationResetAdmissions = make(map[s1AssociationKey]*s1AssociationResetAdmission)
	}
	s.s1AssociationResetAdmissions[key] = &s1AssociationResetAdmission{token: s.nextS1AssociationResetToken}
	s.bumpS1TupleInvariantGenerationLocked()

	var completions []<-chan struct{}
	for tuple, owners := range s.temporaryS1ReleaseReservations {
		if tuple.Remote != remote || tuple.Epoch != epoch {
			continue
		}
		for _, owner := range owners {
			if owner == nil {
				continue
			}
			if !owner.admitted && !owner.cancelled {
				owner.cancelled = true
				s.bumpS1TupleInvariantGenerationLocked()
			}
			completions = append(completions, owner.done)
		}
	}
	return s.nextS1AssociationResetToken, completions, nil
}

// releaseS1AssociationResetAdmission settles the association barrier and all
// per-tuple lookup reservations retained for this Reset. The caller invokes it
// only after the confirmed Ack has completed or exact-association fail-close
// has made an Ack impossible.
func (s *Server) releaseS1AssociationResetAdmission(remote string, epoch, token uint64) {
	if token == 0 {
		return
	}
	key := s1AssociationKey{Remote: remote, Epoch: epoch}
	s.s1TupleMutationMu.Lock()
	current := s.s1AssociationResetAdmissions[key]
	if current == nil || current.token != token {
		s.s1TupleMutationMu.Unlock()
		return
	}
	delete(s.s1AssociationResetAdmissions, key)
	s.bumpS1TupleInvariantGenerationLocked()
	for tuple := range s.s1TupleResetReservations {
		if tuple.Remote == remote && tuple.Epoch == epoch {
			delete(s.s1TupleResetReservations, tuple)
			s.bumpS1TupleInvariantGenerationLocked()
		}
	}
	s.s1TupleMutationMu.Unlock()
}

// reservePartialResetENBOnly atomically observes current/obsolete owners and
// same-epoch released-temporary tombstones, then publishes a reservation for
// every unique or ambiguous live match before releasing the mutation lock.
// Production Reset holds even unknown and tombstone-only requested keys until
// its confirmed Acknowledge, preventing a new temporary owner from crossing
// the scan-to-Ack interval.
func (s *Server) reservePartialResetENBOnly(remote string, epoch uint64, enbID uint32) partialResetENBOnlyReservation {
	return s.reservePartialResetTuple(remote, epoch, resetConnectionItem{HasENBUEID: true, ENBUEID: enbID})
}

// reservePartialResetTuple is the atomic lookup-to-gate reservation for every
// partial Reset item carrying an eNB UE S1AP ID. For both-ID items the MME ID
// filters current, obsolete, temporary-release, and tombstone ownership while
// the tuple lock is still held, so a later asynchronous publisher cannot enter
// between exact lookup and queueCurrentS1Reset.
func (s *Server) reservePartialResetTuple(remote string, epoch uint64, item resetConnectionItem) partialResetENBOnlyReservation {
	return s.reservePartialResetTupleForAck(remote, epoch, item, false)
}

func (s *Server) reservePartialResetTupleForAck(remote string, epoch uint64, item resetConnectionItem, holdThroughAck bool) partialResetENBOnlyReservation {
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	return s.reservePartialResetTupleLocked(remote, epoch, item, holdThroughAck)
}

func (s *Server) reservePartialResetTupleLocked(remote string, epoch uint64, item resetConnectionItem, holdThroughAck bool) partialResetENBOnlyReservation {
	enbID := item.ENBUEID
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbID}
	result := partialResetENBOnlyReservation{key: key}

	type ownerMatch struct {
		ue                *uecontext.Context
		mmeID             uint32
		bindingGeneration uint64
	}
	matches := make([]ownerMatch, 0, 2)
	for _, ue := range s.ueManager.List() {
		ue.Lock()
		currentMatch := ue.ENBGlobalID == remote && ue.S1AssociationEpoch == epoch && ue.ENBS1APID == enbID
		targetRemote, targetEpoch, targetID, hasTargetID := handoverTargetEndpointLocked(ue)
		targetMatch := hasTargetID && remote == targetRemote && epoch == targetEpoch && enbID == targetID
		_, pendingResetMatch := pendingS1ResetEndpointLocked(ue, remote, epoch, item)
		if (currentMatch || targetMatch || pendingResetMatch) &&
			(!item.HasMMEUEID || ue.MMEUES1APID == item.MMEUEID) {
			matches = append(matches, ownerMatch{ue: ue, mmeID: ue.MMEUES1APID, bindingGeneration: ue.S1BindingGeneration})
		}
		for _, obsolete := range ue.ObsoleteS1Releases {
			if obsolete != nil && obsolete.ENBAddr == remote && obsolete.AssociationEpoch == epoch && obsolete.ENBS1APID == enbID &&
				(!item.HasMMEUEID || obsolete.MMEUES1APID == item.MMEUEID) {
				matches = append(matches, ownerMatch{ue: ue, mmeID: obsolete.MMEUES1APID, bindingGeneration: obsolete.BindingGeneration})
			}
		}
		ue.Unlock()
	}
	// A pending temporary Release for the sole matching live temporary owner is
	// already the exact tuple terminal operation. Treat it like a released
	// owner for Reset classification rather than manufacturing a live+tombstone
	// ambiguity while the confirmed write is in flight. Any different/multiple
	// owner remains ambiguous and fails closed.
	tombstoneCount := len(s.releasedTemporaryS1Tuples[key])
	if item.HasMMEUEID {
		tombstoneCount = 0
		if _, ok := s.releasedTemporaryS1Tuples[key][item.MMEUEID]; ok {
			tombstoneCount = 1
		}
	}
	pendingReleases := s.temporaryS1ReleaseReservations[key]
	var pendingRelease *temporaryS1ReleaseOwner
	if item.HasMMEUEID {
		pendingRelease = pendingReleases[item.MMEUEID]
	} else if len(pendingReleases) == 1 {
		for _, owner := range pendingReleases {
			pendingRelease = owner
		}
	}
	if pendingRelease != nil && !pendingRelease.admitted {
		// Reset won before FIFO admission. Keep the immutable owner until its
		// sender observes cancellation, retires the temporary Context, and
		// closes done; Reset Ack joins that settlement.
		if !pendingRelease.cancelled {
			pendingRelease.cancelled = true
			s.bumpS1TupleInvariantGenerationLocked()
		}
		result.temporaryReleaseCancelled = true
		result.temporaryReleaseDone = pendingRelease.done
	}
	if tombstoneCount == 0 && pendingRelease != nil && !pendingRelease.obsoleteSource && pendingRelease.admitted && len(matches) == 1 && pendingRelease.mmeUEID == matches[0].mmeID {
		matches = nil
		result.released = 1
		result.temporaryReleaseDone = pendingRelease.done
	} else {
		result.released = tombstoneCount
		if pendingRelease != nil && pendingRelease.admitted && !pendingRelease.obsoleteSource {
			result.released++
		}
		if pendingRelease != nil && pendingRelease.admitted {
			result.temporaryReleaseDone = pendingRelease.done
		}
	}
	result.ownerCount = len(matches)
	result.duplicateLive = len(matches) > 1
	result.tombstoneCollision = len(matches) != 0 && result.released != 0
	result.ambiguous = result.duplicateLive || result.tombstoneCollision
	if existing := s.s1TupleResetReservations[key]; existing != nil {
		if holdThroughAck && !existing.holdThroughAck {
			existing.holdThroughAck = true
			s.bumpS1TupleInvariantGenerationLocked()
		}
		result.token = existing.token
		compatible := existing.hasRequestedMMEID == item.HasMMEUEID &&
			(!item.HasMMEUEID || existing.requestedMMEID == item.MMEUEID)
		if !compatible {
			result.ambiguous = true
			existing.ambiguous = true
			s.bumpS1TupleInvariantGenerationLocked()
		} else if len(matches) == 1 && !result.ambiguous {
			result.owner = matches[0].ue
		}
		result.ambiguous = result.ambiguous || existing.ambiguous
		return result
	}
	s.nextS1TupleResetToken++
	if s.nextS1TupleResetToken == 0 {
		s.nextS1TupleResetToken++
	}
	reservation := &s1TupleResetReservation{
		token: s.nextS1TupleResetToken, ambiguous: result.ambiguous,
		hasRequestedMMEID: item.HasMMEUEID, requestedMMEID: item.MMEUEID,
		holdThroughAck: holdThroughAck,
	}
	if len(matches) == 1 && !result.ambiguous {
		reservation.owner = matches[0].ue
		reservation.mmeID = matches[0].mmeID
		reservation.bindingGeneration = matches[0].bindingGeneration
		result.owner = matches[0].ue
	}
	if s.s1TupleResetReservations == nil {
		s.s1TupleResetReservations = make(map[releasedTemporaryS1Key]*s1TupleResetReservation)
	}
	s.s1TupleResetReservations[key] = reservation
	s.bumpS1TupleInvariantGenerationLocked()
	result.token = reservation.token
	return result
}

// reservePartialResetMMEOnly atomically resolves an MME-ID-only item to its
// exact current association tuple, then publishes the same tuple reservation
// used by both-ID Reset. MME IDs are process-lifetime unique; if no current or
// pending temporary owner exists, a later Context cannot legitimately acquire
// the numeric ID and the item is safely unknown/tombstone-only.
func (s *Server) reservePartialResetMMEOnly(remote string, epoch uint64, mmeID uint32, holdThroughAck bool) partialResetENBOnlyReservation {
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	if ue, ok := s.ueManager.GetByMMEID(mmeID); ok && ue != nil {
		ue.Lock()
		if enbID, pending := pendingS1ResetEndpointLocked(ue, remote, epoch, resetConnectionItem{HasMMEUEID: true, MMEUEID: mmeID}); pending {
			if _, hasID := pendingS1ResetEndpointLocked(ue, remote, epoch, resetConnectionItem{HasENBUEID: true, ENBUEID: enbID}); !hasID {
				// Before allocation this MME-only Reset can join its exact UE
				// barrier, but must not reserve eNB UE ID zero.
				ue.Unlock()
				return partialResetENBOnlyReservation{owner: ue}
			}
			ue.Unlock()
			return s.reservePartialResetTupleLocked(remote, epoch, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID,
			}, holdThroughAck)
		}
		if ue.ENBGlobalID == remote && ue.S1AssociationEpoch == epoch {
			enbID := ue.ENBS1APID
			ue.Unlock()
			return s.reservePartialResetTupleLocked(remote, epoch, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID,
			}, holdThroughAck)
		}
		if target, generation, enbID, known := handoverTargetEndpointLocked(ue); known && target == remote && generation == epoch {
			ue.Unlock()
			return s.reservePartialResetTupleLocked(remote, epoch, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID,
			}, holdThroughAck)
		}
		ue.Unlock()
	}
	var found *releasedTemporaryS1Key
	for key, owners := range s.temporaryS1ReleaseReservations {
		if key.Remote != remote || key.Epoch != epoch || owners[mmeID] == nil {
			continue
		}
		copyKey := key
		if found != nil && *found != copyKey {
			return partialResetENBOnlyReservation{ownerCount: 2, duplicateLive: true, ambiguous: true}
		}
		found = &copyKey
	}
	if found != nil {
		return s.reservePartialResetTupleLocked(remote, epoch, resetConnectionItem{
			HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: found.ENBID,
		}, holdThroughAck)
	}
	for key, owners := range s.releasedTemporaryS1Tuples {
		if key.Remote == remote && key.Epoch == epoch {
			if _, ok := owners[mmeID]; ok {
				return partialResetENBOnlyReservation{key: key, released: 1}
			}
		}
	}
	return partialResetENBOnlyReservation{}
}

func (s *Server) releasePartialResetENBOnlyReservation(key releasedTemporaryS1Key, token uint64) {
	if token == 0 {
		return
	}
	s.s1TupleMutationMu.Lock()
	if current := s.s1TupleResetReservations[key]; current != nil && current.token == token && current.holdThroughAck {
		s.s1TupleMutationMu.Unlock()
		return
	}
	if s.s1AssociationResetAdmissions[s1AssociationKey{Remote: key.Remote, Epoch: key.Epoch}] != nil {
		s.s1TupleMutationMu.Unlock()
		return
	}
	if current := s.s1TupleResetReservations[key]; current != nil && current.token == token {
		delete(s.s1TupleResetReservations, key)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	s.s1TupleMutationMu.Unlock()
}

func (s *Server) releasePartialResetReservationForCompletion(completion *s1ResetCompletion) {
	if completion == nil {
		return
	}
	key := releasedTemporaryS1Key{Remote: completion.remote, Epoch: completion.epoch, ENBID: completion.enbID}
	s.s1TupleMutationMu.Lock()
	if current := s.s1TupleResetReservations[key]; current != nil && current.owner == completion.ue && current.holdThroughAck {
		s.s1TupleMutationMu.Unlock()
		return
	}
	if s.s1AssociationResetAdmissions[s1AssociationKey{Remote: key.Remote, Epoch: key.Epoch}] != nil {
		s.s1TupleMutationMu.Unlock()
		return
	}
	if current := s.s1TupleResetReservations[key]; current != nil && current.owner == completion.ue {
		delete(s.s1TupleResetReservations, key)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	s.s1TupleMutationMu.Unlock()
}

func (s *Server) releasePartialResetReservationsAfterAck(handles []s1TupleResetReservationHandle) {
	if len(handles) == 0 {
		return
	}
	s.s1TupleMutationMu.Lock()
	for _, handle := range handles {
		current := s.s1TupleResetReservations[handle.key]
		if current == nil || current.token != handle.token {
			continue
		}
		delete(s.s1TupleResetReservations, handle.key)
		s.bumpS1TupleInvariantGenerationLocked()
	}
	s.s1TupleMutationMu.Unlock()
}
