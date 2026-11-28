// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import "sync"

// TransactionSnapshot is a race-safe point-in-time view of every locally
// originated S11 request owner and its monitor/callback goroutine. It is
// intentionally aggregate-only: no subscriber, tunnel, peer, or correlation
// identifiers are exposed, so it is suitable for bounded postflight/OAM
// assertions without creating high-cardinality telemetry.
type TransactionSnapshot struct {
	// Generation starts at one for a constructed, zero-traffic client. Zero is
	// reserved for an uninitialised/unsupported snapshot source. Every counted
	// owner publication, transfer, or completion advances it under pendingSeqMu.
	Generation uint64

	PendingCSR   int
	PendingMBR   int
	PendingDSR   int
	PendingRABR  int
	PendingDDNFI int

	ActiveCSRMonitors  int
	ActiveMBRMonitors  int
	ActiveDSRMonitors  int
	ActiveRABRMonitors int

	ActiveCSRCallbacks  int
	ActiveMBRCallbacks  int
	ActiveDSRCallbacks  int
	ActiveRABRCallbacks int

	ActiveTriggeredResponseSends int
}

// PendingTotal returns the number of reserved 24-bit wire sequences. Sequence
// allocation is globally unique across all pending tables.
func (s TransactionSnapshot) PendingTotal() int {
	return s.PendingCSR + s.PendingMBR + s.PendingDSR + s.PendingRABR + s.PendingDDNFI
}

// ActiveMonitorTotal returns monitors which may still retransmit or invoke a
// result/timeout callback, including the short interval after exact map removal
// while a callback is completing.
func (s TransactionSnapshot) ActiveMonitorTotal() int {
	return s.ActiveCSRMonitors + s.ActiveMBRMonitors + s.ActiveDSRMonitors + s.ActiveRABRMonitors
}

// ActiveCallbackTotal returns exact response owners which have consumed their
// pending map entry but whose higher-level result callback has not returned.
func (s TransactionSnapshot) ActiveCallbackTotal() int {
	return s.ActiveCSRCallbacks + s.ActiveMBRCallbacks + s.ActiveDSRCallbacks + s.ActiveRABRCallbacks
}

// Quiescent is true only when no S11 request is reserved and no monitor or
// callback owner can still retransmit or mutate its consumer.
func (s TransactionSnapshot) Quiescent() bool {
	return s.PendingTotal() == 0 && s.ActiveMonitorTotal() == 0 && s.ActiveCallbackTotal() == 0 &&
		s.ActiveTriggeredResponseSends == 0
}

// TransactionSnapshot returns one exact lifecycle snapshot. Publishers,
// exact-pointer completers, monitor admission/completion, and this reader all
// use pendingSeqMu, so a zero snapshot cannot be a map-removal/callback gap.
func (c *Client) TransactionSnapshot() TransactionSnapshot {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	return TransactionSnapshot{
		Generation:   c.snapshotGeneration,
		PendingCSR:   countPendingTransactions(&c.pendingCSR),
		PendingMBR:   countPendingTransactions(&c.pendingMBR),
		PendingDSR:   countPendingTransactions(&c.pendingDSR),
		PendingRABR:  countPendingTransactions(&c.pendingRAB),
		PendingDDNFI: countPendingTransactions(&c.pendingDDNFI),

		ActiveCSRMonitors:  c.monitorCSR,
		ActiveMBRMonitors:  c.monitorMBR,
		ActiveDSRMonitors:  c.monitorDSR,
		ActiveRABRMonitors: c.monitorRAB,

		ActiveCSRCallbacks:  c.callbackCSR,
		ActiveMBRCallbacks:  c.callbackMBR,
		ActiveDSRCallbacks:  c.callbackDSR,
		ActiveRABRCallbacks: c.callbackRAB,

		ActiveTriggeredResponseSends: c.activeTriggeredResponseSends,
	}
}

func countPendingTransactions(table *sync.Map) int {
	count := 0
	table.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}
