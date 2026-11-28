// Modified for the Lodestar Networks distribution of VectorCore MME.

package s10

import (
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"
)

type exchangeKey struct {
	peer netip.AddrPort
	id   uint32
}

type exchange struct {
	seq, teid, mmeUEID uint32
	result             chan ContextResult
	requestDigest      [sha256.Size]byte
	response           []byte
	timer              *time.Timer
}

// Each direction has an independent bounded transaction table. An expired
// timeout cannot remove a later reuse of the same wire identifier.
type exchanges struct {
	mu      sync.Mutex
	entries map[exchangeKey]*exchange
}

const maxExchanges = 4096
const exchangeLifetime = 10 * time.Second

func (s *exchanges) add(key exchangeKey, e *exchange, lifetime time.Duration, onExpiry func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[exchangeKey]*exchange)
	}
	if s.entries[key] != nil || len(s.entries) >= maxExchanges {
		return false
	}
	s.entries[key] = e
	e.timer = time.AfterFunc(lifetime, func() {
		if s.remove(key, e) && onExpiry != nil {
			onExpiry()
		}
	})
	return true
}

func (s *exchanges) get(key exchangeKey) *exchange {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.entries[key]
}

func (s *exchanges) remove(key exchangeKey, e *exchange) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e == nil || s.entries[key] != e {
		return false
	}
	delete(s.entries, key)
	e.timer.Stop()
	return true
}
