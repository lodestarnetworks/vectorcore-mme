// Modified for the Lodestar Networks distribution of VectorCore MME.

package sms

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	nassms "github.com/vectorcore/mme/internal/nas/sms"
)

const (
	moReplayTTL      = 120 * time.Second
	moReplayCapacity = 4096
)

// Replay entries retain only a hash, opaque random identity and bounded SMS
// acknowledgement bytes. They own no UE context, original RPDU/TPDU or timer.
type moReplayEntry struct {
	transactionID string
	expiresAt     time.Time
	flight        *moReplayFlight
	result        *MOResult
}

type moReplayFlight struct {
	done   chan struct{}
	result *MOResult
	err    error
}

func cloneMOResult(result *MOResult) *MOResult {
	if result == nil {
		return nil
	}
	return &MOResult{SMRPUI: append([]byte(nil), result.SMRPUI...)}
}

func (s *Service) sendMOWithReplay(ctx context.Context, imsi string, rpdu []byte, request *MORequest) (*MOResult, error) {
	if imsi == "" {
		return nil, fmt.Errorf("sms: missing MO subscriber identity")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := sha256.New()
	var identityLength [8]byte
	binary.BigEndian.PutUint64(identityLength[:], uint64(len(imsi)))
	h.Write(identityLength[:])
	h.Write([]byte(imsi))
	h.Write(rpdu)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	now := time.Now()
	if s.moNow != nil {
		now = s.moNow()
	}
	s.moMu.Lock()
	if s.moReplay == nil {
		s.moReplay = make(map[[32]byte]*moReplayEntry)
	}
	// At most 4096 entries are inspected. Never evict an in-flight identity:
	// a slow transport must not admit a simultaneous second request with it.
	for candidate, entry := range s.moReplay {
		if entry.flight == nil && !entry.expiresAt.After(now) {
			delete(s.moReplay, candidate)
		}
	}
	entry := s.moReplay[key]
	if entry != nil && !entry.expiresAt.After(now) {
		s.moMu.Unlock()
		return nil, fmt.Errorf("sms: expired MO replay identity still in flight")
	}
	if entry == nil {
		if len(s.moReplay) >= moReplayCapacity {
			s.moMu.Unlock()
			return nil, fmt.Errorf("sms: MO replay capacity reached")
		}
		var identity [16]byte
		if _, err := rand.Read(identity[:]); err != nil {
			s.moMu.Unlock()
			return nil, fmt.Errorf("sms: MO replay identity unavailable: %w", err)
		}
		entry = &moReplayEntry{transactionID: hex.EncodeToString(identity[:]), expiresAt: now.Add(moReplayTTL)}
		s.moReplay[key] = entry
	}
	if entry.result != nil {
		result := cloneMOResult(entry.result)
		s.moMu.Unlock()
		return result, nil
	}
	if flight := entry.flight; flight != nil {
		s.moMu.Unlock()
		select {
		case <-flight.done:
			return cloneMOResult(flight.result), flight.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	flight := &moReplayFlight{done: make(chan struct{})}
	entry.flight = flight
	request.TransactionID = entry.transactionID
	s.moMu.Unlock()

	result, err := s.transport.SendMobileOriginatedSMS(ctx, request)
	if err != nil {
		result = nil
	} else if result == nil || len(result.SMRPUI) > nassms.MaxSMRPUI {
		result, err = nil, fmt.Errorf("sms: invalid MO acknowledgement")
	}
	s.moMu.Lock()
	if err == nil {
		entry.result = cloneMOResult(result)
	}
	flight.result, flight.err = cloneMOResult(result), err
	entry.flight = nil
	close(flight.done)
	s.moMu.Unlock()
	return cloneMOResult(flight.result), flight.err
}
