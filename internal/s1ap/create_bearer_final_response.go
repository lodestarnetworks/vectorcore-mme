// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"sync/atomic"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

// pendingCreateBearerFinalResponse owns the final S11 Create-Bearer response
// dispatch after the transaction has left PendingBearerTransactions. Without
// this bridge, BBM can run RABR after the local transaction is deleted but
// before the response/follow-on MBR is originated, allowing a stale access
// mutation to cross the non-forwarding barrier.
//
// Publication happens while the transaction's UE lock is held, before the
// pending transaction is deleted. Removal is serialized by s1ReplacementMu
// and occurs only after sendFinalCreateBearerResponse has either published the
// linked-default owner or determined that no follow-on can run.
type pendingCreateBearerFinalResponse struct {
	UE                  *uecontext.Context
	Transaction         *uecontext.DedicatedBearerTransaction
	MMEUEID             uint32
	S1BindingGeneration uint64
	Peer                string
	ResponseTEID        uint32
	Meta                *gtpv2.CreateBearerResponseMeta
	dispatchClaimed     atomic.Bool
}

// publishCreateBearerFinalResponseLocked must be called with ue.Lock held and
// before removing tx from PendingBearerTransactions.
func (s *Server) publishCreateBearerFinalResponseLocked(ue *uecontext.Context, tx *uecontext.DedicatedBearerTransaction) *pendingCreateBearerFinalResponse {
	if ue == nil || tx == nil {
		return nil
	}
	if tx.OwnerUE == nil {
		tx.OwnerUE = ue
		tx.OwnerMMEUEID = ue.MMEUES1APID
		tx.OwnerS1BindingGeneration = ue.S1BindingGeneration
	}
	responseTEID := tx.OwnerSGWResponseTEID
	if responseTEID == 0 && tx.OwnerLifetimeEpoch == 0 {
		responseTEID = tx.LocalTEID
		if pdn := findPDNByLinkedEBILocked(ue, tx.LinkedEBI); pdn != nil && pdn == tx.OwnerPDN &&
			pdn.LocalS11TEID == tx.OwnerMMES11TEID && pdn.SGWC_TEID != 0 {
			responseTEID = pdn.SGWC_TEID
		}
	}
	var meta *gtpv2.CreateBearerResponseMeta
	if ue.TAI != nil && ue.ECGIECI != 0 {
		plmn := s.buildPLMN()
		if plmn == [3]byte{} {
			plmn = ue.ECGIPLMN
		}
		meta = &gtpv2.CreateBearerResponseMeta{
			IncludeULI: true, ULIPLMN: plmn, ULITAC: ue.TAI.TAC, ULIECI: ue.ECGIECI,
		}
	}
	owner := &pendingCreateBearerFinalResponse{
		UE:                  ue,
		Transaction:         tx,
		MMEUEID:             tx.OwnerMMEUEID,
		S1BindingGeneration: tx.OwnerS1BindingGeneration,
		Peer:                tx.PeerAddress,
		ResponseTEID:        responseTEID,
		Meta:                meta,
	}
	actual, loaded := s.pendingCreateBearerFinalResponses.LoadOrStore(tx, owner)
	if loaded {
		if existing, ok := actual.(*pendingCreateBearerFinalResponse); ok {
			return existing
		}
	}
	return owner
}

func (s *Server) sendOwnedFinalCreateBearerResponse(owner *pendingCreateBearerFinalResponse, cause uint8, bearers []gtpv2.CreateBearerBearer, duration time.Duration, successful int, failed int) {
	if owner == nil || owner.Transaction == nil {
		return
	}
	// LoadOrStore intentionally gives duplicate finalizers the same owner. Only
	// the winner may send and eventually remove it; a losing duplicate must not
	// clear BBM exclusion while the winner is blocked in S11 I/O.
	if !owner.dispatchClaimed.CompareAndSwap(false, true) {
		return
	}
	defer s.finishCreateBearerFinalResponse(owner)
	if hook := s.createBearerBeforeFinalResponse; hook != nil {
		hook(owner)
	}
	s.sendFinalCreateBearerResponseOwned(owner, cause, bearers, duration, successful, failed)
}

func (s *Server) finishCreateBearerFinalResponse(owner *pendingCreateBearerFinalResponse) {
	if owner == nil || owner.Transaction == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	s.pendingCreateBearerFinalResponses.CompareAndDelete(owner.Transaction, owner)
	s.s1ReplacementMu.Unlock()
	if hook := s.createBearerFinalResponseFinished; hook != nil {
		hook(owner)
	}
}

// hasPendingCreateBearerFinalResponseLocked is called with
// s1ReplacementMu -> ue.Lock held.
func (s *Server) hasPendingCreateBearerFinalResponseLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingCreateBearerFinalResponses.Range(func(_, value any) bool {
		owner, ok := value.(*pendingCreateBearerFinalResponse)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}
