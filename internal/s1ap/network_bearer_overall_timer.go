// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

// T3486 and T3495 are eight seconds and terminate on the fifth expiry. Keep
// the independent transaction guard beyond that 40-second standards window,
// while still bounding any lost NAS/radio completion owner.
const networkBearerOverallTimeout = 45 * time.Second

type networkBearerTerminalFinals struct {
	updates []*cachedUpdateBearerResponse
	deletes []*cachedDeleteBearerResponse
}

func (f *networkBearerTerminalFinals) send(s *Server) {
	if f == nil || s == nil {
		return
	}
	for _, final := range f.updates {
		s.sendPublishedUpdateBearerResponse(final)
	}
	for _, final := range f.deletes {
		s.sendPublishedDeleteBearerResponse(final)
	}
}

func networkBearerOverallTimerName(tx *uecontext.DedicatedBearerTransaction, key string) string {
	if tx != nil && tx.Kind == bearerTxDelete {
		return uecontext.TimerDeleteBearerPrefix + key
	}
	return uecontext.TimerUpdateBearerPrefix + key
}

// networkBearerTransactionS11OwnerCurrentLocked validates that an asynchronous
// final response still belongs to the same Manager lifetime and canonical S11
// session generation. The caller owns s1ReplacementMu -> ue.Lock; this helper
// adds s11SessionMu last.
func (s *Server) networkBearerTransactionS11OwnerCurrentLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction) bool {
	if s == nil || ue == nil || tx == nil || tx.OwnerUE != ue || tx.OwnerMMEUEID != ue.MMEUES1APID ||
		tx.OwnerLifetimeEpoch == 0 || tx.OwnerLifetimeEpoch != ue.ManagerLifetimeEpoch() ||
		tx.OwnerPDN == nil || tx.OwnerSourcePeer == "" || tx.OwnerMMES11TEID == 0 || tx.OwnerSGWResponseTEID == 0 {
		return false
	}
	primary, ok := s.ueManager.GetByMMEID(tx.OwnerMMEUEID)
	if !ok || primary != ue {
		return false
	}
	if tx.OwnerSessionGeneration == 0 {
		// Generation zero is restricted to unchanged-binding legacy fixtures.
		// Their compatibility PDN can be a detached value snapshot synthesized
		// from the legacy UE fields, so pointer installation is deliberately not
		// required. Production sessions always take the canonical branch below.
		return tx.OwnerS1BindingGeneration == ue.S1BindingGeneration &&
			tx.OwnerPDN.NetworkBearerSessionGeneration == 0 &&
			tx.OwnerPDN.LocalS11TEID == tx.OwnerMMES11TEID
	}
	pdnInstalled := ue.PendingPDN == tx.OwnerPDN
	for _, pdn := range ue.PDNs {
		if pdn == tx.OwnerPDN {
			pdnInstalled = true
			break
		}
	}
	if !pdnInstalled || tx.OwnerPDN.LocalS11TEID != tx.OwnerMMES11TEID {
		return false
	}
	key := s11SessionKey{Peer: tx.OwnerSourcePeer, LocalTEID: tx.OwnerMMES11TEID}
	s.s11SessionMu.Lock()
	defer s.s11SessionMu.Unlock()
	group := s.s11SessionGroups[key]
	if group == nil {
		return false
	}
	member := group.Members[tx.OwnerPDN]
	return group.UE == ue && group.LifetimeEpoch == tx.OwnerLifetimeEpoch &&
		group.Generation == tx.OwnerSessionGeneration && group.SGWControlTEID == tx.OwnerSGWResponseTEID &&
		tx.OwnerPDN.NetworkBearerSessionGeneration == tx.OwnerSessionGeneration &&
		tx.OwnerPDN.NetworkBearerSessionPeer == tx.OwnerSourcePeer &&
		tx.OwnerPDN.NetworkBearerSessionLocalTEID == tx.OwnerMMES11TEID &&
		s11SessionMemberCurrentLocked(ue, group, member)
}

// startNetworkBearerOverallTimerLocked arms the last-resort owner guard. The
// caller owns ue.Lock and has already published tx in PendingBearerTransactions.
func (s *Server) startNetworkBearerOverallTimerLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) {
	if ue == nil || tx == nil || (tx.Kind != bearerTxUpdate && tx.Kind != bearerTxDelete) {
		return
	}
	tx.TimeoutGeneration++
	if tx.TimeoutGeneration == 0 {
		tx.TimeoutGeneration++
	}
	generation := tx.TimeoutGeneration
	remaining := time.Until(tx.Deadline)
	if remaining < 0 {
		remaining = 0
	}
	ue.StartTimer(networkBearerOverallTimerName(tx, key), remaining, func() {
		s.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
	})
}

func stopNetworkBearerOverallTimerLocked(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction) {
	if ue == nil || tx == nil {
		return
	}
	ue.StopTimer(networkBearerOverallTimerName(tx, key))
	tx.TimeoutGeneration++
}

// settlePendingNetworkBearerTransactionsLocked transfers every SGW-owned
// Update/Delete Bearer procedure to an immutable final response before Reset
// or terminal cleanup makes its access owner unreachable. The caller owns
// s1ReplacementMu -> ue.Lock. Wire I/O is deferred until after those locks are
// released. Generation-zero fixtures are cleaned locally but never treated as
// production response owners in this terminal path.
func (s *Server) settlePendingNetworkBearerTransactionsLocked(ue *uecontext.Context, cause uint8) networkBearerTerminalFinals {
	var finals networkBearerTerminalFinals
	if s == nil || ue == nil {
		return finals
	}
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || (tx.Kind != bearerTxUpdate && tx.Kind != bearerTxDelete) {
			continue
		}
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		exactOwner := tx.OwnerSessionGeneration != 0 && s.networkBearerTransactionS11OwnerCurrentLocked(ue, tx)
		if exactOwner {
			if tx.Kind == bearerTxUpdate {
				if final := s.publishFinalUpdateBearerResponse(tx, cause, updateBearersFromTx(tx)); final != nil {
					finals.updates = append(finals.updates, final)
				}
			} else if final := s.publishFinalDeleteBearerResponse(tx, cause, deleteEBIsFromTx(tx, 0)); final != nil {
				finals.deletes = append(finals.deletes, final)
			}
		} else {
			// Suppress any stale or unpinned response while still making an
			// already-runnable callback and retransmission owner inert.
			tx.TryMarkResponseSent()
		}
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	return finals
}

func (s *Server) onNetworkBearerOverallTimeout(ue *uecontext.Context, key string) {
	if ue == nil {
		return
	}
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	var generation uint64
	if tx != nil {
		generation = tx.TimeoutGeneration
	}
	ue.Unlock()
	if tx != nil {
		s.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
	}
}

func (s *Server) onNetworkBearerOverallTimeoutOwned(ue *uecontext.Context, key string, tx *uecontext.DedicatedBearerTransaction, generation uint64) {
	if ue == nil || tx == nil {
		return
	}
	mmeUEID := tx.OwnerMMEUEID
	operation := "update-bearer-timeout"
	if tx.Kind == bearerTxDelete {
		operation = "delete-bearer-timeout"
	}
	owner, bindingGeneration, release, ok := s.beginTimerUEOperation(mmeUEID, operation, func(candidate *uecontext.Context) bool {
		lifetimeCurrent := tx.OwnerLifetimeEpoch == candidate.ManagerLifetimeEpoch()
		if tx.OwnerLifetimeEpoch == 0 && tx.OwnerSessionGeneration == 0 {
			// Compatibility for pre-owner deterministic timeout fixtures. The
			// actual Manager lease acquired by beginTimerUEOperation still fences
			// removal; generation zero cannot survive an S1 rebind below.
			lifetimeCurrent = true
		}
		return candidate == ue && candidate.PendingBearerTransactions[key] == tx &&
			(tx.Kind == bearerTxUpdate || tx.Kind == bearerTxDelete) && tx.OwnerUE == candidate &&
			tx.OwnerMMEUEID == candidate.MMEUES1APID && lifetimeCurrent &&
			tx.TimeoutGeneration == generation
	})
	if !ok {
		return
	}
	defer release()

	s.s1ReplacementMu.Lock()
	owner.Lock()
	valid := owner.S1BindingGeneration == bindingGeneration && owner.PendingBearerTransactions[key] == tx &&
		(tx.Kind == bearerTxUpdate || tx.Kind == bearerTxDelete) && tx.OwnerUE == owner &&
		tx.OwnerMMEUEID == mmeUEID && tx.OwnerLifetimeEpoch == owner.ManagerLifetimeEpoch() &&
		tx.TimeoutGeneration == generation && !owner.S1ResetPending && !owner.S1TerminalRemovalPending
	if !valid {
		owner.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	stopNetworkBearerOverallTimerLocked(owner, key, tx)
	sessionCurrent := s.networkBearerTransactionS11OwnerCurrentLocked(owner, tx)
	var updateFinal *cachedUpdateBearerResponse
	var deleteFinal *cachedDeleteBearerResponse
	if sessionCurrent {
		if tx.Kind == bearerTxUpdate {
			updateFinal = s.publishFinalUpdateBearerResponse(tx, gtpv2.CauseRequestDenied, updateBearersFromTx(tx))
		} else {
			deleteFinal = s.publishFinalDeleteBearerResponse(tx, gtpv2.CauseRequestDenied, deleteEBIsFromTx(tx, 0))
		}
	} else {
		// The old request no longer owns the canonical receiver tunnel. Retire
		// local state but never put its response onto a reused SGW TEID.
		tx.TryMarkResponseSent()
	}
	delete(owner.PendingERABProcedures, tx.ID)
	delete(owner.PendingBearerTransactions, key)
	owner.Unlock()
	s.s1ReplacementMu.Unlock()

	s.log.Warn("s11: pending network bearer transaction exceeded overall deadline",
		zap.String("transaction_id", tx.ID), zap.String("transaction_kind", tx.Kind),
		zap.Duration("duration", time.Since(tx.CreatedAt)), zap.Bool("s11_owner_current", sessionCurrent))
	s.sendPublishedUpdateBearerResponse(updateFinal)
	s.sendPublishedDeleteBearerResponse(deleteFinal)
}
