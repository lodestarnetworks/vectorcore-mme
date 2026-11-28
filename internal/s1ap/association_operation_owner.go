// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"sync"

	"github.com/vectorcore/mme/internal/uecontext"
)

// ownedAssociationOperation carries one already-admitted, non-cancellable
// Manager lifetime and its matching S1AssociationOperations count across a
// chain of exact asynchronous owners.  A child retains a reference before its
// parent disappears; only the last owner completes the operation and releases
// the Manager lifetime.  This closes ownerless RABR -> DSR handoff windows
// without acquiring another lifetime while replacement, UE, or S11 locks are
// held.
type ownedAssociationOperation struct {
	mu       sync.Mutex
	server   *Server
	ue       *uecontext.Context
	lifetime *uecontext.LifetimeLease
	refs     uint32
	finished bool
}

func newOwnedAssociationOperation(s *Server, ue *uecontext.Context, lifetime *uecontext.LifetimeLease) *ownedAssociationOperation {
	if s == nil || ue == nil || lifetime == nil || !lifetime.Valid() {
		return nil
	}
	return &ownedAssociationOperation{server: s, ue: ue, lifetime: lifetime, refs: 1}
}

func (o *ownedAssociationOperation) retain() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.finished || o.refs == 0 || o.refs == ^uint32(0) || o.lifetime == nil || !o.lifetime.Valid() {
		return false
	}
	o.refs++
	return true
}

func (o *ownedAssociationOperation) release() {
	if o == nil {
		return
	}
	o.mu.Lock()
	if o.finished || o.refs == 0 {
		o.mu.Unlock()
		return
	}
	o.refs--
	if o.refs != 0 {
		o.mu.Unlock()
		return
	}
	o.finished = true
	s, ue, lifetime := o.server, o.ue, o.lifetime
	o.server, o.ue, o.lifetime = nil, nil, nil
	o.mu.Unlock()
	if s != nil {
		s.finishUEAssociationOperationWithLifetime(ue, lifetime)
	} else if lifetime != nil {
		lifetime.Release()
	}
}

func (o *ownedAssociationOperation) snapshot() (refs uint32, finished bool) {
	if o == nil {
		return 0, true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.refs, o.finished
}
