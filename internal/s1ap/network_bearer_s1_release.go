// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// stopS1AccessTimersLocked cancels access-specific work without abandoning the
// absolute deadline of an SGW-owned transaction retained across S1 release.
// The caller owns ue.Lock. Rearming invalidates any already-runnable callback
// and preserves the original deadline rather than starting another 45 seconds.
func (s *Server) stopS1AccessTimersLocked(ue *uecontext.Context) {
	ue.StopAllTimers()
	for key, tx := range ue.PendingBearerTransactions {
		if tx != nil && !tx.Deadline.IsZero() && (tx.Kind == bearerTxUpdate || tx.Kind == bearerTxDelete) {
			s.startNetworkBearerOverallTimerLocked(ue, key, tx)
		}
	}
}

// settleIdleDeleteBearersAfterS1Release finishes dedicated-only deletion once
// the exact Release Complete has made radio signalling unnecessary (TS 23.401
// 5.4.4.1). The caller retains its Release Complete operation, preventing an
// InitialUE rebind from overtaking settlement. Take the normal lock order again
// so session retirement, Reset and terminal cleanup cannot replace the owner.
func (s *Server) settleIdleDeleteBearersAfterS1Release(ue *uecontext.Context, bindingGeneration uint64) {
	var finals []*cachedDeleteBearerResponse
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if ue.S1BindingGeneration != bindingGeneration || ue.EMMState != emm.StateRegistered ||
		ue.ECMState != emm.ECMIdle || hasActiveS1BindingLocked(ue) || !ueAccessPathsClearedLocked(ue) ||
		ue.S1ResetPending || ue.S1TerminalRemovalPending || s.s1Replacements[ue] != nil {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.Kind != bearerTxDelete || tx.OwnerSessionGeneration == 0 ||
			len(tx.EBIs) == 0 || len(tx.EBIs) != len(tx.Bearers) ||
			!s.networkBearerTransactionS11OwnerCurrentLocked(ue, tx) {
			continue
		}
		eligible := true
		for _, ebi := range tx.EBIs {
			active, pending := ue.DedicatedBearers[ebi], tx.Bearers[ebi]
			if ebi == ue.DefaultEBI || findPDNByLinkedEBILocked(ue, ebi) != nil ||
				active == nil || pending == nil || active.AssignedEBI != ebi ||
				active.LinkedEBI != tx.OwnerPDN.DefaultEBI || pending.LinkedEBI != active.LinkedEBI ||
				active.SGWS1UTEID != pending.SGWS1UTEID {
				eligible = false
				break
			}
		}
		if !eligible {
			continue
		}
		// Publish the immutable response before changing local bearer state.
		// A retransmission must see the same original peer, tunnel and sequence.
		final := s.publishFinalDeleteBearerResponse(tx, gtpv2.CauseRequestAccepted, tx.EBIs)
		if final == nil {
			continue
		}
		stopNetworkBearerOverallTimerLocked(ue, key, tx)
		for _, ebi := range tx.EBIs {
			delete(ue.DedicatedBearers, ebi)
		}
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
		s.log.Info("s1ap: pending dedicated Delete Bearer settled after S1 release",
			zap.Uint32("mme_ue_id", ue.MMEUES1APID), zap.String("transaction_id", tx.ID),
			zap.Uint8s("released_ebis", tx.EBIs))
		finals = append(finals, final)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	for _, final := range finals {
		s.sendPublishedDeleteBearerResponse(final)
	}
}
