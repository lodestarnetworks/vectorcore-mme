// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

var errHandoverSourceSuperseded = errors.New("old handover source no longer exclusively owns its radio tuple")

// The target is already serving. Exactly one further attempt is permitted
// when the original command provably never entered the source writer FIFO.
func (s *Server) releaseHandoverSource(ue *uecontext.Context, old *uecontext.ObsoleteS1BindingRelease) {
	for attempt := 1; attempt <= 2; attempt++ {
		err := s.writeHandoverSourceRelease(ue, old)
		if err == nil {
			metrics.HandoverTotal.WithLabelValues("source_cleanup", "sent").Inc()
			return
		}
		admitted, classified := associationWriteOutcome(err)
		result := "unconfirmed"
		if errors.Is(err, errHandoverSourceSuperseded) {
			result = "superseded"
		} else if classified && !admitted {
			result = "pre_fifo_failure"
		}
		metrics.HandoverTotal.WithLabelValues("source_cleanup", result).Inc()
		s.log.Warn("s1ap: handover source release did not complete", zap.Uint32("mme_ue_id", old.MMEUES1APID),
			zap.Uint64("source_epoch", old.AssociationEpoch), zap.Uint64("binding_generation", old.BindingGeneration),
			zap.Int("attempt", attempt), zap.String("outcome", result), zap.Error(err))
		if attempt == 2 || result != "pre_fifo_failure" {
			return
		}
		key := releasedTemporaryS1Key{Remote: old.ENBAddr, Epoch: old.AssociationEpoch, ENBID: old.ENBS1APID}
		if !s.associationIsCurrent(old.ENBAddr, old.AssociationEpoch) || !s.ownsHandoverSourceRelease(ue, old, key) {
			metrics.HandoverTotal.WithLabelValues("source_cleanup", "superseded").Inc()
			return
		}
	}
}

func (s *Server) writeHandoverSourceRelease(ue *uecontext.Context, old *uecontext.ObsoleteS1BindingRelease) error {
	key, token, released, err := s.reserveS1ReleaseWrite(old.ENBAddr, old.AssociationEpoch, old.MMEUES1APID, old.ENBS1APID, true)
	if err != nil {
		return err
	}
	if released {
		return errHandoverSourceSuperseded
	}
	// The obsolete record owns Release Complete and expiry. This short-lived
	// reservation only orders the write with tuple reuse and Reset.
	defer s.settleTemporaryS1ReleaseTuple(key, old.MMEUES1APID, token, false)
	return s.sendUEContextReleaseCommandCauseWithSender(old.ENBAddr, old.MMEUES1APID, old.ENBS1APID,
		ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkSuccessfulHandover, func(remote string, msg []byte) error {
			return s.sendToAssociationConfirmedWithAdmissionAndCommit(remote, old.AssociationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
				if !s.ownsHandoverSourceRelease(ue, old, key) {
					return errHandoverSourceSuperseded
				}
				return s.admitTemporaryS1ReleaseTuple(key, old.MMEUES1APID, token)
			}, nil)
		})
}

func (s *Server) ownsHandoverSourceRelease(ue *uecontext.Context, old *uecontext.ObsoleteS1BindingRelease, key releasedTemporaryS1Key) bool {
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	current, ok := s.ueManager.GetByMMEID(old.MMEUES1APID)
	if !ok || current != ue || len(s.releasedTemporaryS1Tuples[key]) != 0 {
		return false
	}
	if _, reserved := s.handoverTargets.Load(key); reserved {
		return false
	}
	found := false
	for _, candidate := range s.ueManager.List() {
		candidate.Lock()
		target, epoch, id, known := handoverTargetEndpointLocked(candidate)
		conflict := candidate.ENBGlobalID == key.Remote && candidate.S1AssociationEpoch == key.Epoch && candidate.ENBS1APID == key.ENBID ||
			known && target == key.Remote && epoch == key.Epoch && id == key.ENBID
		for _, rel := range candidate.ObsoleteS1Releases {
			if rel == nil || rel.ENBAddr != key.Remote || rel.AssociationEpoch != key.Epoch || rel.ENBS1APID != key.ENBID {
				continue
			}
			if candidate == ue && rel == old && rel.CleanupGeneration == rel.BindingGeneration {
				found = true
			} else {
				conflict = true
			}
		}
		candidate.Unlock()
		if conflict {
			return false
		}
	}
	return found
}
