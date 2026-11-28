// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/uecontext"
)

// pendingLinkedDefaultBearerAdvance owns the short SGW Create-Bearer settle
// interval before an IMS default-bearer MBR may be originated. The exact UE,
// PDN pointer, S11 tuple, and S1 binding generation are immutable; a reused
// TEID/EBI on another UE cannot inherit the callback.
type pendingLinkedDefaultBearerAdvance struct {
	ID                  uint64
	UE                  *uecontext.Context
	PDN                 *uecontext.PDNContext
	MMEUEID             uint32
	S1BindingGeneration uint64
	LocalS11TEID        uint32
	LinkedEBI           uint8
	TransactionID       string
	Cause               uint8
}

func (s *Server) publishLinkedDefaultBearerAdvance(tx *uecontext.DedicatedBearerTransaction, cause uint8) {
	if tx == nil || tx.LinkedEBI == 0 {
		return
	}
	ue := tx.OwnerUE
	if ue == nil {
		// Compatibility for legacy/unit-constructed transactions. Production
		// Create-Bearer owners capture the pointer at request admission.
		ue, _ = s.findUEByLocalS11TEID(tx.LocalTEID, tx.LinkedEBI)
	}
	if ue == nil {
		return
	}

	s.s1ReplacementMu.Lock()
	ue.Lock()
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	pdn := findPDNByLinkedEBILocked(ue, tx.LinkedEBI)
	valid := primaryOK && primary == ue && pdn != nil && pdn.LocalS11TEID == tx.LocalTEID &&
		(tx.OwnerUE == nil || tx.OwnerUE == ue) &&
		(tx.OwnerMMEUEID == 0 || tx.OwnerMMEUEID == ue.MMEUES1APID) &&
		(tx.OwnerS1BindingGeneration == 0 || tx.OwnerS1BindingGeneration == ue.S1BindingGeneration) &&
		s.s1Replacements[ue] == nil
	if !valid {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	s.nextLinkedDefaultAdvanceID++
	if s.nextLinkedDefaultAdvanceID == 0 {
		s.nextLinkedDefaultAdvanceID++
	}
	owner := &pendingLinkedDefaultBearerAdvance{
		ID: s.nextLinkedDefaultAdvanceID, UE: ue, PDN: pdn,
		MMEUEID: ue.MMEUES1APID, S1BindingGeneration: ue.S1BindingGeneration,
		LocalS11TEID: tx.LocalTEID, LinkedEBI: tx.LinkedEBI,
		TransactionID: tx.ID, Cause: cause,
	}
	s.pendingLinkedDefaultAdvances.Store(owner.ID, owner)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	callback := func() { s.runLinkedDefaultBearerAdvance(owner) }
	if s.linkedDefaultAdvanceAfterFunc != nil {
		s.linkedDefaultAdvanceAfterFunc(40*time.Millisecond, callback)
		return
	}
	time.AfterFunc(40*time.Millisecond, callback)
}

func (s *Server) runLinkedDefaultBearerAdvance(owner *pendingLinkedDefaultBearerAdvance) {
	if owner == nil || owner.UE == nil || owner.PDN == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	current, owned := s.pendingLinkedDefaultAdvances.Load(owner.ID)
	ue := owner.UE
	ue.Lock()
	primary, primaryOK := s.ueManager.GetByMMEID(owner.MMEUEID)
	pdn := findPDNByLinkedEBILocked(ue, owner.LinkedEBI)
	valid := owned && current == owner && primaryOK && primary == ue &&
		ue.MMEUES1APID == owner.MMEUEID && ue.S1BindingGeneration == owner.S1BindingGeneration &&
		pdn == owner.PDN && pdn.LocalS11TEID == owner.LocalS11TEID && s.s1Replacements[ue] == nil
	if !valid {
		s.pendingLinkedDefaultAdvances.CompareAndDelete(owner.ID, owner)
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	imsi := ue.IMSI
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	// Keep owner in pendingLinkedDefaultAdvances while maybeAdvance publishes
	// the exact access-MBR owner. BBM therefore cannot enter between the delayed
	// callback's validation and the MBR's own persistent ownership record.
	s.log.Debug("s1ap: evaluating linked default bearer after Create Bearer response",
		zap.String("transaction_id", owner.TransactionID),
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", owner.MMEUEID),
		zap.Uint8("linked_ebi", owner.LinkedEBI),
		zap.Uint8("create_bearer_cause", owner.Cause),
		zap.String("trigger", "create-bearer-response-sent"))
	s.maybeAdvanceDefaultBearer(ue, owner.LinkedEBI, "create-bearer-response-sent", s.log)

	s.s1ReplacementMu.Lock()
	s.pendingLinkedDefaultAdvances.CompareAndDelete(owner.ID, owner)
	s.s1ReplacementMu.Unlock()
}

func (s *Server) hasPendingLinkedDefaultAdvanceLocked(ue *uecontext.Context) bool {
	pending := false
	s.pendingLinkedDefaultAdvances.Range(func(_, value any) bool {
		owner, ok := value.(*pendingLinkedDefaultBearerAdvance)
		if ok && owner != nil && owner.UE == ue {
			pending = true
			return false
		}
		return true
	})
	return pending
}
