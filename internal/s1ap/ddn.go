// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	ddnPagingRetryTimerName   = "DDNPagingRetry"
	ddnPagingTimeoutTimerName = "DDNPagingTimeout"
)

// beginS1DDNDispatch pins one exact DDN action ahead of Manager removal and
// publishes it in the shared S1 operation accounting before any accepted S11
// response can be emitted. Several DDNs may coexist, but no unrelated S1
// operation may be crossed unless an already-published access-retirement
// barrier explicitly owns the wake handoff.
func (s *Server) beginS1DDNDispatch(ue *uecontext.Context) (*uecontext.LifetimeLease, bool, bool) {
	return s.beginS1DDNDispatchWithExistingOwner(ue, false)
}

// beginS1DDNDispatchWithExistingOwner is used only to transfer an exact wake
// into dependent terminal work (notably Failure Indication) while its parent
// S1 operation is still published. The child is visible before the parent can
// release, so Reset/BBM/Remove never observe an owner-free gap.
func (s *Server) beginS1DDNDispatchWithExistingOwner(ue *uecontext.Context, allowExistingOwner bool) (*uecontext.LifetimeLease, bool, bool) {
	if ue == nil {
		return nil, false, false
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return nil, false, false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	resetWon := ue.S1ResetPending
	_, _, accessBarrier := s.s1AccessBarrierBindingLocked(ue)
	ddnCountsCoherent := ue.S1AssociationOperations >= ue.S1DDNDispatchOperations
	noUnrelatedOperation := ddnCountsCoherent &&
		(ue.S1AssociationOperations == ue.S1DDNDispatchOperations || accessBarrier || allowExistingOwner)
	valid := ownerOK && owner == ue && lifetime.Valid() && !resetWon &&
		!ue.S1TerminalRemovalPending && (!ue.S1InitialUEOwnerPending || allowExistingOwner) &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1DDNDispatchOperations != ^uint32(0) && ue.S1AssociationOperations != ^uint32(0) &&
		noUnrelatedOperation &&
		(accessBarrier || ue.ECMState != emm.ECMConnected ||
			!s.associationUnavailable(ue.ENBGlobalID, ue.S1AssociationEpoch))
	if valid {
		ue.S1DDNDispatchOperations++
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		lifetime.Release()
		return nil, false, resetWon
	}
	return lifetime, true, false
}

func ddnPDNPointerCurrentLocked(ue *uecontext.Context, pdn *uecontext.PDNContext) bool {
	if ue == nil || pdn == nil {
		return false
	}
	for _, current := range ue.PDNs {
		if current == pdn {
			return true
		}
	}
	return false
}

func uniqueDDNPDNForBearerLocked(ue *uecontext.Context, ebi uint8) (*uecontext.PDNContext, bool) {
	if ue == nil || ebi == 0 {
		return nil, false
	}
	linkedEBI := ebi
	if dedicated := ue.DedicatedBearers[ebi]; dedicated != nil {
		linkedEBI = dedicated.LinkedEBI
	}
	var found *uecontext.PDNContext
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI != linkedEBI {
			continue
		}
		if found != nil && found != pdn {
			return nil, false
		}
		found = pdn
	}
	return found, found != nil
}

// beginDDNTimerDispatch is retained as the exact pre-acquired-lease admission
// seam used by lifetime race tests. Production timer callbacks use
// beginS1DDNDispatch and additionally validate their immutable timer
// generation before acting.
func (s *Server) beginDDNTimerDispatch(ue *uecontext.Context, txID string, lifetime *uecontext.LifetimeLease) bool {
	if ue == nil || lifetime == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	tx := ue.DDNPaging
	valid := ownerOK && owner == ue && lifetime.Valid() &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.S1DDNDispatchOperations == 0 && ue.S1AssociationOperations == 0 &&
		tx != nil && tx.ID == txID && !ddnPagingTerminal(tx.Status)
	if valid {
		ue.S1DDNDispatchOperations++
		ue.S1AssociationOperations++
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return valid
}

func (s *Server) HandleDownlinkDataNotification(peer string, req *gtpv2.DownlinkDataNotification) {
	if req == nil {
		return
	}
	if req.DecodeFailureCause != 0 {
		// A malformed request has not established any exact remote tunnel owner.
		// The response therefore uses TEID zero, never the inbound local MME TEID.
		s.sendDDNAck(peer, 0, req.SeqNum, req.DecodeFailureCause, nil)
		return
	}

	requestedEBIs, requestedCause := requestedDDNEBIs(req)
	var ebi uint8
	if len(requestedEBIs) != 0 {
		ebi = requestedEBIs[0]
	}
	var arp uint8
	if req.ARP != nil {
		arp = *req.ARP
	}

	ingress := s.beginS1DDNSessionIngress(peer, req.TEID, requestedEBIs, requestedCause)
	if ingress.Lifetime == nil && ingress.Busy != nil {
		// Another S1 operation on this UE is in flight. These are short and
		// each S11 request runs on its own goroutine, so wait for it (bounded
		// below the SGW's T3-RESPONSE, TS 29.274 clause 7.6) and retry rather
		// than refuse a session that exists.
		deadline := time.Now().Add(s.ddnIngressBusyTimeout())
		for ingress.Lifetime == nil && ingress.Busy != nil {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			timer := time.NewTimer(remaining)
			select {
			case <-ingress.Busy:
			case <-timer.C:
			}
			timer.Stop()
			ingress = s.beginS1DDNSessionIngress(peer, req.TEID, requestedEBIs, requestedCause)
		}
	}
	if ingress.Lifetime == nil {
		if !ingress.ResetWon {
			message := "s11: Downlink Data Notification exact session lookup miss"
			if ingress.Busy != nil {
				message = "s11: Downlink Data Notification refused: UE still busy with another S1 operation"
			}
			s.log.Warn(message,
				zap.String("event", "ddn_received"),
				zap.String("peer", peer),
				zap.Uint32("header_teid", req.TEID),
				zap.Uint32("sequence", req.SeqNum),
				zap.Uint8("ebi", ebi),
				zap.Uint8("arp", arp))
			s.sendDDNAck(peer, ingress.ResponseTEID, req.SeqNum, ingress.Cause, nil)
		}
		return
	}
	ue, pdn, lifetime := ingress.UE, ingress.PDN, ingress.Lifetime
	defer s.finishS1DDNSessionIngress(ue, lifetime, ingress.Claim)
	if ingress.Cause != gtpv2.CauseRequestAccepted {
		s.sendDDNAck(peer, ingress.ResponseTEID, req.SeqNum, ingress.Cause, nil)
		return
	}
	if s.afterDDNLifetimeAcquire != nil {
		s.afterDDNLifetimeAcquire(ue, lifetime)
	}
	if s.afterDDNDispatchAdmitted != nil {
		s.afterDDNDispatchAdmitted(ue, lifetime)
	}
	requestKey := ddnDuplicateKey(peer, req.TEID, req.SeqNum, requestedEBIs)
	var (
		cause          uint8
		shouldPage     bool
		targets        []pagingTarget
		txID           string
		attempt        uint8
		mmeUEID        uint32
		imsi           string
		emmState       emm.EMMState
		ecmState       emm.ECMState
		wakeGeneration uint64
		duplicateType  string
		pagingStatus   uecontext.DDNPagingStatus
		joined         bool
		noENB          bool
		responseTEID   uint32
		failurePeer    string
		wakeRetained   bool
	)

	now := time.Now()
	// Serialize the DDN decision with replacement reservation. Both paths take
	// replacementMu before the UE lock, so a DDN is wholly before the barrier
	// or truthfully fails inside it; there is no check/use window that can ACK
	// an unproved access path.
	s.s1ReplacementMu.Lock()
	barrierGeneration, barrierType, barrier := s.s1AccessBarrierBindingLocked(ue)
	ue.Lock()
	if !barrier {
		// TS 23.401 clause 5.3.5: once RABR has released the S1-U bearers the
		// SGW treats the UE as idle, so a DDN is an ordinary network-triggered
		// service request (clause 5.3.4.3) even though this MME keeps the UE
		// ECM-CONNECTED until the eNB's UE Context Release Complete. Retain it
		// as a deferred wake instead of answering System failure;
		// handleUEContextReleaseComplete pages once the UE is idle.
		barrierGeneration, barrierType, barrier = ordinaryS1ReleaseDDNBarrierLocked(ue)
	}
	if barrier {
		// The old access path is deliberately being removed, so connected-path
		// E-RAB/MBR readiness is not a prerequisite for retaining a wake. Validate
		// only exact S11/PDN/bearer ownership here; delivery starts after BBM has
		// positively converged the context to idle.
		responseTEID, failurePeer, cause = validateDeferredDDNOwnershipLocked(ue, pdn, peer, req)
		if cause == gtpv2.CauseRequestAccepted {
			key := requestKey
			wake := ue.DDNPaging
			alreadyOwned := wake != nil && !ddnPagingTerminal(wake.Status) && wake.WakeDeferred &&
				sameDDNFailureOwner(wake, peer, failurePeer, responseTEID) &&
				s.ddnWakeS11OwnerMatchesLocked(wake, ingress.Claim)
			eligibleNewOwner := ue.EMMState == emm.StateRegistered && ue.ReachabilityState == "reachable"
			if !eligibleNewOwner && !alreadyOwned {
				// A barrier alone is not permission to promise delivery. A TAU/SR
				// state or cleared PPF without an already-accepted exact wake gets
				// a truthful negative response and no local owner.
				cause = gtpv2.CauseUnableToPageUE
			} else if wake != nil && !ddnPagingTerminal(wake.Status) &&
				(!sameDDNFailureOwner(wake, peer, failurePeer, responseTEID) ||
					!s.ddnWakeS11OwnerMatchesLocked(wake, ingress.Claim)) {
				// One accepted paging attempt has one exact Failure Indication
				// origin. Do not conflate a second S11 session/peer with it: this
				// implementation cannot truthfully accept that independent wake.
				cause = gtpv2.CauseUnableToPageUE
			} else if wake == nil || ddnPagingTerminal(wake.Status) {
				wake = s.newDDNPagingTransactionLocked(ue, peer, failurePeer, responseTEID, requestedEBIs, req, now, ingress.Claim)
				if wake == nil {
					cause = gtpv2.CauseContextNotFound
				} else {
					ue.DDNPaging = wake
				}
			} else {
				wake.LastDDNAt = now
				if wake.DedupKeys == nil {
					wake.DedupKeys = make(map[string]time.Time)
				}
				wake.DedupKeys[key] = now
				if wake.JoinedBearers == nil {
					wake.JoinedBearers = make(map[uint8]struct{})
				}
				for _, requestedEBI := range requestedEBIs {
					wake.JoinedBearers[requestedEBI] = struct{}{}
				}
				if arp != 0 {
					wake.ARPRaw = arp
				}
			}
			if cause == gtpv2.CauseRequestAccepted {
				wake.WakeDeferred = true
				wakeRetained = true
				wake.Status = uecontext.DDNPagingPending
				// This MME accepts the DDN and owns the exact wake through the
				// bounded access-retirement transaction. Cause 110 is restricted by
				// TS 29.274 clause 8.4 to mobility with MME/SGSN change and therefore
				// is not valid for same-MME BBM or dead-association retirement.
				wake.LastAckCause = gtpv2.CauseRequestAccepted
				wake.BindingGeneration = barrierGeneration
				txID = wake.ID
				wakeGeneration = wake.Generation
				wake.AckDispatchOperations++
			}
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		ackSubmitted := s.sendDDNAck(peer, responseTEID, req.SeqNum, cause, nil)
		if cause == gtpv2.CauseRequestAccepted {
			var startReady bool
			wakeRetained, startReady = s.finishOwnedDDNAckDispatch(ue, txID, wakeGeneration, ackSubmitted)
			if startReady {
				// The access barrier may have converged while the Ack was in
				// flight. Re-run the exact start admission now that at least one
				// accepted response is durably owned.
				origin := "s1-replacement-deferred-ddn"
				if barrierType == ordinaryS1ReleaseBarrierType {
					origin = "s1-release-deferred-ddn"
				}
				s.startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue, origin, lifetime)
			}
		}
		logDeferred := s.log.Warn
		if barrierType == ordinaryS1ReleaseBarrierType {
			// An ordinary release racing downlink data is routine, not a fault.
			logDeferred = s.log.Info
		}
		logDeferred("s11: DDN deferred behind S1 access retirement barrier",
			zap.String("peer", peer), zap.Uint32("header_teid", req.TEID),
			zap.Uint32("sequence", req.SeqNum), zap.Uint8("cause", cause),
			zap.String("barrier_type", barrierType),
			zap.Bool("wake_deferred", wakeRetained))
		return
	}
	mmeUEID = ue.MMEUES1APID
	imsi = ue.IMSI
	emmState = ue.EMMState
	ecmState = ue.ECMState
	if emmState == emm.StateTrackingAreaUpdating {
		// Cause 110 is only valid for mobility with MME/SGSN change. The .21
		// production binary fail-disables inter-MME/S10 TAU, but retain the
		// standards-defined response for its test-only legacy path. Ordinary
		// same-MME TAU has no bounded DDN delivery owner, so it truthfully
		// reports Unable to page UE and creates no wake/timer/FI obligation.
		responseTEID, failurePeer, cause = validateDeferredDDNOwnershipLocked(ue, pdn, peer, req)
		if cause == gtpv2.CauseRequestAccepted {
			if ue.S10OldMMEAddr != "" {
				cause = gtpv2.CauseTemporarilyRejectedHandoverTAU
			} else {
				cause = gtpv2.CauseUnableToPageUE
			}
		}
	} else {
		responseTEID, failurePeer, cause = s.validateDDNLocked(ue, pdn, peer, req)
	}
	if cause == gtpv2.CauseRequestAccepted && ue.ReachabilityState != "reachable" {
		// TS 23.401 §4.3.5: with PPF clear the MME shall not page an
		// unreachable UE and rejects the DDN. Preserve existing DDN handling
		// for reachable contexts rather than inventing a new cause.
		cause = gtpv2.CauseContextNotFound
	}
	if cause == gtpv2.CauseRequestAccepted && emmState != emm.StateRegistered {
		cause = gtpv2.CauseContextNotFound
	}
	if cause == gtpv2.CauseRequestAccepted && ecmState == emm.ECMConnected {
		// The handler-wide non-cancellable DDN operation keeps replacement and
		// terminal cleanup excluded through the accepted acknowledgement.
	}
	if cause == gtpv2.CauseRequestAccepted && ecmState == emm.ECMIdle && s.pagingCfg.DDNEnabled {
		tx := ue.DDNPaging
		key := requestKey
		if tx != nil && !ddnPagingTerminal(tx.Status) &&
			(!sameDDNFailureOwner(tx, peer, failurePeer, responseTEID) ||
				!s.ddnWakeS11OwnerMatchesLocked(tx, ingress.Claim)) {
			// One UE-wide paging attempt may join any number of DDNs from the
			// same exact S11 control session, but it must not silently replace or
			// conflate the later Failure Indication owner. Reject a concurrent
			// DDN from a conflicting tunnel; it has not been accepted and therefore
			// creates no FI obligation.
			cause = gtpv2.CauseUnableToPageUE
		} else if tx != nil && !ddnPagingTerminal(tx.Status) && tx.DedupKeys != nil {
			if _, ok := tx.DedupKeys[key]; ok {
				duplicateType = "exact"
				tx.LastDDNAt = now
				tx.LastAckCause = gtpv2.CauseRequestAccepted
				txID = tx.ID
				wakeGeneration = tx.Generation
				attempt = tx.PagingAttemptCount
				pagingStatus = tx.Status
				tx.AckDispatchOperations++
				ue.Unlock()
				s.s1ReplacementMu.Unlock()
				s.log.Info("s11: duplicate DDN suppressed",
					zap.String("event", "ddn_duplicate"),
					zap.String("peer", peer),
					zap.Uint32("header_teid", req.TEID),
					zap.Uint32("sequence", req.SeqNum),
					zap.Uint8("ebi", ebi),
					zap.String("duplicate_type", duplicateType),
					zap.String("existing_transaction_id", txID),
					zap.String("paging_status", string(pagingStatus)))
				submitted := s.sendDDNAck(peer, responseTEID, req.SeqNum, gtpv2.CauseRequestAccepted, nil)
				_, startReady := s.finishOwnedDDNAckDispatch(ue, txID, wakeGeneration, submitted)
				if startReady {
					s.startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue, "ddn-accepted-owner", lifetime)
				}
				return
			}
		}
		if cause == gtpv2.CauseRequestAccepted && tx != nil && !ddnPagingTerminal(tx.Status) {
			duplicateType = "joined"
			joined = true
			tx.AckDispatchOperations++
			tx.LastDDNAt = now
			tx.LastAckCause = gtpv2.CauseRequestAccepted
			if tx.DedupKeys == nil {
				tx.DedupKeys = make(map[string]time.Time)
			}
			tx.DedupKeys[key] = now
			if tx.JoinedBearers == nil {
				tx.JoinedBearers = make(map[uint8]struct{})
			}
			for _, requestedEBI := range requestedEBIs {
				tx.JoinedBearers[requestedEBI] = struct{}{}
			}
			if arp != 0 {
				tx.ARPRaw = arp
			}
			txID = tx.ID
			wakeGeneration = tx.Generation
			attempt = tx.PagingAttemptCount
		} else if cause == gtpv2.CauseRequestAccepted {
			targets = s.findStrictENBsForTAILocked(ue)
			if len(targets) == 0 {
				noENB = true
				cause = gtpv2.CauseUnableToPageUE
			} else {
				tx = s.newDDNPagingTransactionLocked(ue, peer, failurePeer, responseTEID, requestedEBIs, req, now, ingress.Claim)
				if tx == nil {
					cause = gtpv2.CauseContextNotFound
				} else {
					ue.DDNPaging = tx
					txID = tx.ID
					wakeGeneration = tx.Generation
					shouldPage = true
					tx.AckDispatchOperations++
				}
			}
		}
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	s.log.Info("s11: Downlink Data Notification received",
		zap.String("event", "ddn_received"),
		zap.String("peer", peer),
		zap.Uint32("header_teid", req.TEID),
		zap.Uint32("sequence", req.SeqNum),
		zap.Uint8("ebi", ebi),
		zap.Uint8("arp", arp),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.Stringer("emm_state", emmState),
		zap.Stringer("ecm_state", ecmState))

	if cause != gtpv2.CauseRequestAccepted {
		s.sendDDNAck(peer, responseTEID, req.SeqNum, cause, nil)
		s.log.Info("s11: Downlink Data Notification response sent",
			zap.String("event", "ddn_response_sent"),
			zap.String("response_type", "ack"),
			zap.Uint8("cause", cause),
			zap.String("cause_name", gtpv2.CauseName(cause)),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint32("header_teid", req.TEID))
		if noENB {
			s.failDDNPaging(ue, txID, cause, "no_matching_enb")
		}
		return
	}

	if ecmState == emm.ECMConnected {
		if s.ddnBeforeConnectedAckDispatch != nil {
			s.ddnBeforeConnectedAckDispatch(ue)
		}
		s.sendDDNAck(peer, responseTEID, req.SeqNum, cause, nil)
		s.log.Info("s11: DDN paging suppressed because UE is already connected",
			zap.String("event", "ddn_response_sent"),
			zap.String("response_type", "ack"),
			zap.Uint8("cause", cause),
			zap.String("cause_name", gtpv2.CauseName(cause)),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint32("header_teid", req.TEID))
		return
	}
	if joined {
		submitted := s.sendDDNAck(peer, responseTEID, req.SeqNum, cause, nil)
		_, startReady := s.finishOwnedDDNAckDispatch(ue, txID, wakeGeneration, submitted)
		if startReady {
			s.startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue, "ddn-accepted-owner", lifetime)
		}
		s.log.Info("s11: DDN joined existing paging transaction",
			zap.String("event", "ddn_duplicate"),
			zap.String("duplicate_type", duplicateType),
			zap.String("existing_transaction_id", txID),
			zap.Uint8("paging_attempt", attempt))
		return
	}
	if !shouldPage {
		// An idle DDN must only be accepted after it has joined or initiated a
		// local paging procedure.  This also prevents a disabled feature flag
		// from silently acknowledging traffic that cannot be delivered.
		s.sendDDNAck(peer, responseTEID, req.SeqNum, gtpv2.CauseSystemFailure, nil)
		return
	}

	// TS 23.401 §5.3.4.3 orders DDN Ack (step 2b) before Paging (step
	// 3a/3b). The exact wake is already published, but no S1 page is allowed
	// until this accepted response has successfully settled its owner.
	submitted := s.sendDDNAck(peer, responseTEID, req.SeqNum, gtpv2.CauseRequestAccepted, nil)
	_, startReady := s.finishOwnedDDNAckDispatch(ue, txID, wakeGeneration, submitted)
	if startReady {
		s.startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue, "ddn-accepted-owner", lifetime)
	}
}

// finishOwnedDDNAckDispatch atomically settles one accepted-Ack submission.
// Success is monotonic for the wake generation. Failure may terminalise the
// owner only after all concurrently admitted exact submissions have returned,
// preventing a failed first send from deleting an owner whose second Ack won.
func (s *Server) finishOwnedDDNAckDispatch(ue *uecontext.Context, txID string, wakeGeneration uint64, submitted bool) (retained, startReady bool) {
	if ue == nil || txID == "" || wakeGeneration == 0 {
		return false, false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || tx.ID != txID || tx.Generation != wakeGeneration || tx.AckDispatchOperations == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return false, false
	}
	tx.AckDispatchOperations--
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	barrierGeneration, _, barrier := s.s1AccessBarrierBindingLocked(ue)
	ownerCurrent := primaryOK && primary == ue &&
		((barrier && tx.BindingGeneration == barrierGeneration) ||
			(!barrier && tx.BindingGeneration == ue.S1BindingGeneration))
	if submitted && ownerCurrent && !ddnPagingTerminal(tx.Status) {
		tx.AckAccepted = true
		tx.LastAckCause = gtpv2.CauseRequestAccepted
	}
	if submitted && !ownerCurrent && tx.AckDispatchOperations == 0 && !tx.AckAccepted &&
		!ddnPagingTerminal(tx.Status) {
		// Defensive fail-closure: the operation lifetime normally prevents terminal
		// ownership loss while the Ack is blocked. Reset or an exact generation
		// invalidation may still make the wake stale, so it cannot page or arm timers.
		tx.Status = uecontext.DDNPagingFailed
		tx.WakeDeferred = false
		tx.FailureCause = gtpv2.CauseSystemFailure
		tx.FailureReason = "ddn-ack-owner-lost"
		stopDDNPagingTimersLocked(ue, tx)
		ue.PagingAttempts = 0
	}
	if !submitted && tx.AckDispatchOperations == 0 && !tx.AckAccepted && !ddnPagingTerminal(tx.Status) {
		// No accepted response reached S11, so this MME acquired no delivery
		// promise. A later retransmission may establish a fresh wake generation,
		// but this unaccepted intent can never page or originate an FI.
		tx.Status = uecontext.DDNPagingFailed
		tx.WakeDeferred = false
		tx.FailureCause = gtpv2.CauseSystemFailure
		tx.FailureReason = "ddn-ack-submit-failed"
		stopDDNPagingTimersLocked(ue, tx)
		ue.PagingAttempts = 0
	}
	if ddnPagingTerminal(tx.Status) {
		s.releaseDDNWakeS11OwnerLocked(tx)
	}
	retained = !ddnPagingTerminal(tx.Status)
	startReady = submitted && retained && tx.AckAccepted && tx.Status == uecontext.DDNPagingPending &&
		!s.hasS1AccessBarrierLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return retained, startReady
}

// startDeferredDDNWakeAfterBBM turns a locally retained DDN wake intent into a
// bounded Paging procedure only after RABR and the exact old S1 terminal have
// converged the UE to truthful ECM-IDLE. The accepted S11 DDN is owned by this
// bounded local transaction; this intentionally sends no second acknowledgement.
func (s *Server) startDeferredDDNWakeAfterBBM(ue *uecontext.Context) {
	s.startOwnedDDNWakeAfterAcceptedAck(ue, "s1-replacement-deferred-ddn")
}

// startOwnedDDNWakeAfterAcceptedAck is the single Pending->PagingSent claim for
// both ordinary and access-barrier DDNs. Multiple concurrent Ack completions may
// call it, but only one exact wake generation can claim and emit Paging.
func (s *Server) startOwnedDDNWakeAfterAcceptedAck(ue *uecontext.Context, pagingOrigin string) {
	if ue == nil {
		return
	}
	lifetime, admitted, _ := s.beginS1DDNDispatch(ue)
	if !admitted {
		return
	}
	defer s.finishS1DDNDispatchWithLifetime(ue, lifetime)
	s.startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue, pagingOrigin, lifetime)
}

// startOwnedDDNWakeAfterAcceptedAckWithinOperation completes Ack->Paging under
// the already-admitted exact ingress operation. In particular, a concurrent
// Manager.Remove which linearises after DDN admission must wait for this
// bounded operation; attempting to acquire a second lease after the Ack would
// create a removal-wins gap and strand an accepted wake without its Page.
func (s *Server) startOwnedDDNWakeAfterAcceptedAckWithinOperation(ue *uecontext.Context, pagingOrigin string, lifetime *uecontext.LifetimeLease) {
	if ue == nil || lifetime == nil || !lifetime.Valid() {
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if tx == nil || !tx.AckAccepted || tx.Status != uecontext.DDNPagingPending ||
		ddnPagingTerminal(tx.Status) ||
		!primaryOK || primary != ue || !lifetime.Valid() ||
		ue.S1DDNDispatchOperations == 0 || ue.S1AssociationOperations == 0 ||
		tx.BindingGeneration != ue.S1BindingGeneration ||
		ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle ||
		ue.ReachabilityState != "reachable" ||
		s.hasS1AccessBarrierLocked(ue) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	targets := s.findStrictENBsForTAILocked(ue)
	if len(targets) == 0 {
		txID := tx.ID
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "no_matching_enb")
		return
	}
	tx.WakeDeferred = false
	tx.Status = uecontext.DDNPagingPagingSent
	tx.BindingGeneration = ue.S1BindingGeneration
	tx.PagingAttemptCount = 1
	tx.LastPagingAt = time.Now()
	ue.PagingAttempts = 1
	txID := tx.ID
	wakeGeneration := tx.Generation
	identity := pagingIdentity{
		IMSI: ue.IMSI, MMEUEID: ue.MMEUES1APID, GUTI: *ue.GUTI, TAI: *ue.TAI,
		CNDomain: ue.PagingCNDomain,
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if s.ddnBeforePagingDispatch != nil {
		s.ddnBeforePagingDispatch(ue, txID)
	}

	sent := 0
	for _, target := range targets {
		if err := s.sendPaging(target, identity, s.log.With(
			zap.String("transaction_id", txID),
			zap.String("paging_origin", pagingOrigin),
			zap.Uint8("paging_attempt", 1),
		)); err == nil {
			sent++
		}
	}
	if sent == 0 {
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_transmit_failed")
		return
	}
	metrics.PagingTotal.WithLabelValues("sent").Inc()
	if s.ddnBeforePagingTimerArm != nil {
		s.ddnBeforePagingTimerArm(ue, txID)
	}
	s.startDDNPagingTimers(ue, txID, wakeGeneration)
}

func (s *Server) validateDDNLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, peer string, req *gtpv2.DownlinkDataNotification) (uint32, string, uint8) {
	responseTEID, failurePeer, cause := validateDeferredDDNOwnershipLocked(ue, pdn, peer, req)
	if cause != gtpv2.CauseRequestAccepted {
		return responseTEID, failurePeer, cause
	}
	requested, _ := requestedDDNEBIs(req)
	if len(requested) == 0 && pdn != nil && pdn.DefaultEBI != 0 {
		requested = []uint8{pdn.DefaultEBI}
	}
	for _, ebi := range requested {
		ownedPDN, dedicated := ddnPDNForBearerLocked(ue, pdn, ebi)
		if ownedPDN == nil {
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
		if dedicated != nil && ue.ECMState == emm.ECMConnected &&
			(!dedicated.ERABEstablished || dedicated.ENBS1UTEID == 0 || len(dedicated.ENBS1UIP) == 0) {
			return responseTEID, failurePeer, gtpv2.CauseSystemFailure
		}
		// An active-flag TAU can resume only the PDNs selected by UE bearer
		// status. Do not ACK any member of a multi-EBI DDN unless every exact
		// requested PDN is access-ready.
		if ue.ECMState == emm.ECMConnected &&
			(!ownedPDN.ERABEstablished || ownedPDN.ENBU_TEID == 0 || len(ownedPDN.ENBU_IP) == 0 || !ownedPDN.ModifyBearerAccepted) {
			return responseTEID, failurePeer, gtpv2.CauseSystemFailure
		}
	}
	return responseTEID, failurePeer, gtpv2.CauseRequestAccepted
}

// defaultDDNIngressBusyWait bounds how long a DDN for an exact session waits
// for an unrelated S1 operation on the same UE. It stays below the SGW's
// GTP-C T3-RESPONSE (1 s on the Lodestar SGW-C) so the answer normally
// precedes a retransmission.
const defaultDDNIngressBusyWait = 500 * time.Millisecond

func (s *Server) ddnIngressBusyTimeout() time.Duration {
	if s.ddnIngressBusyWait > 0 {
		return s.ddnIngressBusyWait
	}
	return defaultDDNIngressBusyWait
}

// ordinaryS1ReleaseBarrierType names the DDN deferral used while an ordinary
// UE Context Release waits for the eNB's Release Complete.
const ordinaryS1ReleaseBarrierType = "s1-release-pending"

// ordinaryS1ReleaseDDNBarrierLocked reports the access-retirement window of an
// ordinary UE Context Release (TS 23.401 clause 5.3.5): the release of the
// current S1 binding is pending, so the SGW has been asked to release its S1-U
// bearers, but the eNB has not confirmed UE Context Release Complete and the
// UE is still ECM-CONNECTED here. The returned generation is the binding being
// released, which handleUEContextReleaseComplete keeps when it moves the UE to
// ECM-IDLE and starts any deferred wake. Replacement and dead-association
// barriers take precedence and are checked by the caller first. The caller
// holds s1ReplacementMu and the UE lock.
func ordinaryS1ReleaseDDNBarrierLocked(ue *uecontext.Context) (uint64, string, bool) {
	if ue == nil || !ue.S1ReleasePending || ue.S1BindingState != uecontext.S1BindingReleasePending ||
		ue.ECMState != emm.ECMConnected || ue.S1ReleaseGeneration != ue.S1BindingGeneration {
		return 0, "", false
	}
	return ue.S1BindingGeneration, ordinaryS1ReleaseBarrierType, true
}

// validateDeferredDDNOwnershipLocked proves that a DDN belongs to an exact
// retained S11/PDN bearer. It intentionally does not inspect old S1-U endpoint
// readiness: a replacement barrier is clearing those endpoints and retains
// this DDN solely as a post-idle wake intent.
func validateDeferredDDNOwnershipLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, peer string, req *gtpv2.DownlinkDataNotification) (uint32, string, uint8) {
	failurePeer := peer
	if ue == nil || pdn == nil || !ddnPDNPointerCurrentLocked(ue, pdn) {
		return 0, failurePeer, gtpv2.CauseContextNotFound
	}
	requested, cause := requestedDDNEBIs(req)
	if cause != gtpv2.CauseRequestAccepted {
		return 0, failurePeer, cause
	}
	if len(requested) == 0 {
		if pdn.DefaultEBI == 0 {
			return 0, failurePeer, gtpv2.CauseContextNotFound
		}
		requested = []uint8{pdn.DefaultEBI}
	}
	// The first decoded bearer selected the raw candidate. Require that exact
	// bearer to remain owned by the exact PDN pointer; never silently migrate an
	// in-flight DDN to a replacement PDN with the same numeric TEID/EBI.
	firstPDN, unique := uniqueDDNPDNForBearerLocked(ue, requested[0])
	if !unique || firstPDN != pdn {
		return 0, failurePeer, gtpv2.CauseContextNotFound
	}
	var responseTEID uint32
	ownedPDNs := make([]*uecontext.PDNContext, 0, len(requested))
	for _, ebi := range requested {
		ownedPDN, unique := uniqueDDNPDNForBearerLocked(ue, ebi)
		if !unique {
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
		ownedPDNs = append(ownedPDNs, ownedPDN)
		localTEID := ownedPDN.LocalS11TEID
		if localTEID == 0 && ownedPDN.DefaultEBI == ue.DefaultEBI {
			localTEID = ue.LocalS11TEID
		}
		if localTEID == 0 || localTEID != req.TEID || !sameGTPCPeer(peer, ownedPDN.SGWAddress) || ownedPDN.SGWC_TEID == 0 {
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
		if strings.Contains(ownedPDN.State, "delete") || strings.Contains(ownedPDN.State, "disconnect") {
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
		if responseTEID == 0 {
			responseTEID = ownedPDN.SGWC_TEID
		} else if responseTEID != ownedPDN.SGWC_TEID {
			// One DDN header belongs to one S11 control session. Multiple EBI IEs
			// spanning distinct SGW receiver tunnels cannot be acknowledged as one.
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
	}
	if req.SenderFTEID != nil {
		sender := req.SenderFTEID
		if sender.InterfaceType != gtpv2.IFTypeS11S4SGW || sender.TEID == 0 || sender.IP.To4() == nil {
			return responseTEID, failurePeer, gtpv2.CauseMandatoryIEIncorrect
		}
		if sender.TEID != responseTEID {
			return responseTEID, failurePeer, gtpv2.CauseContextNotFound
		}
		if !sameGTPCPeerIP(peer, sender.IP) {
			// The DDN Ack is a triggered response and goes to the packet source.
			// A later Failure Indication is an Initial message and instead follows
			// the advertised Sender F-TEID control-plane IP. Accept that split only
			// when every requested bearer independently owns the advertised SGW-C
			// endpoint; partial or conflicting inventory fails closed.
			for _, ownedPDN := range ownedPDNs {
				if len(ownedPDN.SGWC_IP) == 0 || !ownedPDN.SGWC_IP.Equal(sender.IP) {
					return responseTEID, failurePeer, gtpv2.CauseContextNotFound
				}
			}
			var err error
			failurePeer, err = gtpcPeerWithIP(peer, sender.IP)
			if err != nil {
				return responseTEID, peer, gtpv2.CauseContextNotFound
			}
		}
	}
	return responseTEID, failurePeer, gtpv2.CauseRequestAccepted
}

func requestedDDNEBIs(req *gtpv2.DownlinkDataNotification) ([]uint8, uint8) {
	if req == nil {
		return nil, gtpv2.CauseInvalidMsgFormat
	}
	requested := append([]uint8(nil), req.EBIs...)
	if len(requested) == 0 && req.EBI != nil {
		requested = append(requested, *req.EBI)
	}
	if len(requested) == 0 {
		return nil, gtpv2.CauseMandatoryIEMissing
	}
	if len(requested) != 0 && req.EBI != nil && *req.EBI != requested[0] {
		return nil, gtpv2.CauseMandatoryIEIncorrect
	}
	seen := make(map[uint8]struct{}, len(requested))
	for _, ebi := range requested {
		if ebi == 0 {
			return nil, gtpv2.CauseMandatoryIEIncorrect
		}
		if _, duplicate := seen[ebi]; duplicate {
			return nil, gtpv2.CauseMandatoryIEIncorrect
		}
		seen[ebi] = struct{}{}
	}
	return requested, gtpv2.CauseRequestAccepted
}

func ddnPDNForBearerLocked(ue *uecontext.Context, hint *uecontext.PDNContext, ebi uint8) (*uecontext.PDNContext, *uecontext.DedicatedBearerContext) {
	if ue == nil {
		return nil, nil
	}
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI == ebi {
			return pdn, nil
		}
	}
	if dedicated := ue.DedicatedBearers[ebi]; dedicated != nil && dedicated.LinkedEBI != 0 {
		for _, pdn := range ue.PDNs {
			if pdn != nil && pdn.DefaultEBI == dedicated.LinkedEBI {
				return pdn, dedicated
			}
		}
	}
	if hint != nil && (ebi == 0 || hint.DefaultEBI == ebi) {
		return hint, nil
	}
	return nil, nil
}

func sameGTPCPeerIP(peer string, ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, err := net.ResolveUDPAddr("udp", peer)
	return err == nil && addr.IP.Equal(ip)
}

func gtpcPeerWithIP(sourcePeer string, destinationIP net.IP) (string, error) {
	addr, err := net.ResolveUDPAddr("udp", sourcePeer)
	if err != nil || addr.Port <= 0 || destinationIP.To4() == nil {
		return "", fmt.Errorf("invalid GTP-C peer %q or destination IP %v", sourcePeer, destinationIP)
	}
	return net.JoinHostPort(destinationIP.String(), fmt.Sprintf("%d", addr.Port)), nil
}

func sameDDNFailureOwner(tx *uecontext.DDNPagingTransaction, sourcePeer, failurePeer string, sgwTEID uint32) bool {
	return tx != nil && sameGTPCPeer(tx.SourcePeer, sourcePeer) &&
		sameGTPCPeer(tx.FailureIndicationPeer, failurePeer) && tx.SGWControlTEID == sgwTEID
}

func (s *Server) newDDNPagingTransactionLocked(ue *uecontext.Context, peer, failurePeer string, responseTEID uint32, requestedEBIs []uint8, req *gtpv2.DownlinkDataNotification, now time.Time, ingress *s11SessionClaim) *uecontext.DDNPagingTransaction {
	var ebi uint8
	if len(requestedEBIs) != 0 {
		ebi = requestedEBIs[0]
	}
	var arp uint8
	if req.ARP != nil {
		arp = *req.ARP
	}
	ue.NextDDNPagingGeneration++
	if ue.NextDDNPagingGeneration == 0 {
		ue.NextDDNPagingGeneration++
	}
	generation := ue.NextDDNPagingGeneration
	tx := &uecontext.DDNPagingTransaction{
		ID:                    fmt.Sprintf("ddn-%d-%08x-%06x-g%d", ue.MMEUES1APID, req.TEID, req.SeqNum, generation),
		Generation:            generation,
		SourcePeer:            peer,
		FailureIndicationPeer: failurePeer,
		MMEControlTEID:        req.TEID,
		SGWControlTEID:        responseTEID,
		OriginalSequence:      req.SeqNum,
		InitialBearerEBI:      ebi,
		ARPRaw:                arp,
		FirstDDNAt:            now,
		LastDDNAt:             now,
		Status:                uecontext.DDNPagingPending,
		BindingGeneration:     ue.S1BindingGeneration,
		LastAckCause:          gtpv2.CauseRequestAccepted,
		JoinedBearers:         make(map[uint8]struct{}),
		DedupKeys:             make(map[string]time.Time),
	}
	for _, requestedEBI := range requestedEBIs {
		tx.JoinedBearers[requestedEBI] = struct{}{}
	}
	key := ddnDuplicateKey(peer, req.TEID, req.SeqNum, requestedEBIs)
	tx.DedupKeys[key] = now
	if old := ue.DDNPaging; old != nil && ddnPagingTerminal(old.Status) {
		s.releaseDDNWakeS11OwnerLocked(old)
	}
	if !s.retainS11SessionForDDNWakeLocked(tx, ingress) {
		return nil
	}
	return tx
}

func nextDDNTimerGeneration(value *uint64) uint64 {
	*value++
	if *value == 0 {
		*value++
	}
	return *value
}

func stopDDNPagingTimersLocked(ue *uecontext.Context, tx *uecontext.DDNPagingTransaction) {
	if tx != nil {
		nextDDNTimerGeneration(&tx.RetryTimerGeneration)
		nextDDNTimerGeneration(&tx.TimeoutTimerGeneration)
		tx.RetryTimerActive = false
		tx.TimeoutTimerActive = false
	}
	ue.StopTimer(ddnPagingRetryTimerName)
	ue.StopTimer(ddnPagingTimeoutTimerName)
}

// startDDNPagingTimers is an exact post-I/O commit. A Service Request,
// replacement reservation, terminal cleanup, or newer same-wire DDN wake that
// wins after Paging was sent makes this a no-op, so no orphan timer can be
// installed after its owner has completed.
func (s *Server) startDDNPagingTimers(ue *uecontext.Context, txID string, wakeGeneration uint64) bool {
	if ue == nil || wakeGeneration == 0 {
		return false
	}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	tx := ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if tx == nil || tx.ID != txID || tx.Generation != wakeGeneration || tx.WakeDeferred ||
		!primaryOK || primary != ue || s.hasS1AccessBarrierLocked(ue) || ddnPagingTerminal(tx.Status) ||
		tx.Status == uecontext.DDNPagingServiceRequest || tx.Status == uecontext.DDNPagingResumeInProgress {
		return false
	}
	retryGeneration := nextDDNTimerGeneration(&tx.RetryTimerGeneration)
	timeoutGeneration := nextDDNTimerGeneration(&tx.TimeoutTimerGeneration)
	tx.RetryTimerActive = true
	tx.TimeoutTimerActive = true
	ue.StartTimer(ddnPagingRetryTimerName, s.pagingCfg.RetryInterval, func() {
		s.onDDNPagingRetry(ue, txID, wakeGeneration, retryGeneration)
	})
	ue.StartTimer(ddnPagingTimeoutTimerName, s.pagingCfg.TransactionTimeout, func() {
		s.onDDNPagingTimeout(ue, txID, wakeGeneration, timeoutGeneration)
	})
	return true
}

func (s *Server) armDDNPagingRetryTimer(ue *uecontext.Context, txID string, wakeGeneration uint64) bool {
	if ue == nil || wakeGeneration == 0 {
		return false
	}
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	ue.Lock()
	defer ue.Unlock()
	tx := ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if tx == nil || tx.ID != txID || tx.Generation != wakeGeneration || tx.WakeDeferred ||
		!primaryOK || primary != ue || s.hasS1AccessBarrierLocked(ue) || ddnPagingTerminal(tx.Status) ||
		tx.Status == uecontext.DDNPagingServiceRequest || tx.Status == uecontext.DDNPagingResumeInProgress {
		return false
	}
	retryGeneration := nextDDNTimerGeneration(&tx.RetryTimerGeneration)
	tx.RetryTimerActive = true
	ue.StartTimer(ddnPagingRetryTimerName, s.pagingCfg.RetryInterval, func() {
		s.onDDNPagingRetry(ue, txID, wakeGeneration, retryGeneration)
	})
	return true
}

func (s *Server) onDDNPagingRetry(ue *uecontext.Context, txID string, wakeGeneration, timerGeneration uint64) {
	// Pin the timer callback ahead of terminal removal before claiming its exact
	// generation. The operation remains live through every confirmed Page and
	// the retry-timer publication that follows.
	lifetime, admitted, _ := s.beginS1DDNDispatch(ue)
	if !admitted {
		return
	}
	defer s.finishS1DDNDispatchWithLifetime(ue, lifetime)
	if s.afterDDNRetryLifetimeAcquire != nil {
		s.afterDDNRetryLifetimeAcquire(ue, lifetime)
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if tx == nil || tx.ID != txID || tx.Generation != wakeGeneration ||
		!primaryOK || primary != ue || !tx.RetryTimerActive || tx.RetryTimerGeneration != timerGeneration {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	tx.RetryTimerActive = false
	nextDDNTimerGeneration(&tx.RetryTimerGeneration)
	ue.StopTimer(ddnPagingRetryTimerName)
	if tx.WakeDeferred || s.hasS1AccessBarrierLocked(ue) ||
		ddnPagingTerminal(tx.Status) || tx.Status == uecontext.DDNPagingServiceRequest || tx.Status == uecontext.DDNPagingResumeInProgress {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if tx.PagingAttemptCount >= s.pagingCfg.MaxAttempts {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	targets := s.findStrictENBsForTAILocked(ue)
	if len(targets) == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "no_matching_enb")
		return
	}
	tx.PagingAttemptCount++
	tx.LastPagingAt = time.Now()
	tx.Status = uecontext.DDNPagingPagingSent
	ue.PagingAttempts = tx.PagingAttemptCount
	attempt := tx.PagingAttemptCount
	imsi := ue.IMSI
	identity := pagingIdentity{
		IMSI: ue.IMSI, MMEUEID: ue.MMEUES1APID, GUTI: *ue.GUTI, TAI: *ue.TAI,
		CNDomain: ue.PagingCNDomain,
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if s.ddnBeforePagingDispatch != nil {
		s.ddnBeforePagingDispatch(ue, txID)
	}

	s.log.Info("s1ap: DDN paging retry",
		zap.String("event", "ddn_paging_started"),
		zap.String("transaction_id", txID),
		zap.String("imsi", imsi),
		zap.Uint8("attempt", attempt),
		zap.Int("target_enb_count", len(targets)))
	sent := 0
	for _, target := range targets {
		if err := s.sendPaging(target, identity, s.log.With(
			zap.String("transaction_id", txID),
			zap.Uint8("paging_attempt", attempt),
		)); err != nil {
			s.log.Warn("s1ap: DDN paging retry target failed",
				zap.String("transaction_id", txID), zap.String("target_enb", target.Remote),
				zap.Uint64("association_epoch", target.AssociationEpoch), zap.Error(err))
			continue
		}
		sent++
	}
	if sent == 0 {
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_transmit_failed")
		return
	}
	metrics.PagingTotal.WithLabelValues("retry").Inc()

	s.armDDNPagingRetryTimer(ue, txID, wakeGeneration)
}

func (s *Server) onDDNPagingTimeout(ue *uecontext.Context, txID string, wakeGeneration, timerGeneration uint64) {
	lifetime, admitted, _ := s.beginS1DDNDispatch(ue)
	if !admitted {
		return
	}
	defer s.finishS1DDNDispatchWithLifetime(ue, lifetime)
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	if tx == nil || tx.ID != txID || tx.Generation != wakeGeneration ||
		!primaryOK || primary != ue || !tx.TimeoutTimerActive || tx.TimeoutTimerGeneration != timerGeneration {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	tx.TimeoutTimerActive = false
	nextDDNTimerGeneration(&tx.TimeoutTimerGeneration)
	ue.StopTimer(ddnPagingTimeoutTimerName)
	deferred := tx != nil && tx.ID == txID && (tx.WakeDeferred || s.hasS1AccessBarrierLocked(ue))
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if deferred {
		return
	}
	s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_timeout")
}

// finishS1DDNDispatchWithLifetime releases the exact per-action DDN and S1
// association counts irrespective of which wake generation is current. A
// terminal or Reset waiter is claimed only after both counters reach zero.
func (s *Server) finishS1DDNDispatchWithLifetime(ue *uecontext.Context, lifetime *uecontext.LifetimeLease) {
	if ue == nil {
		if lifetime != nil {
			lifetime.Release()
		}
		return
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if ue.S1DDNDispatchOperations > 0 {
		ue.S1DDNDispatchOperations--
	}
	if ue.S1AssociationOperations > 0 {
		ue.S1AssociationOperations--
	}
	signalTerminalQuiesceLocked(ue)
	remove, networkDetach, reset := s.claimPostS1OperationLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	s.completePostS1Operation(ue, lifetime, remove, networkDetach, reset)
}

type ddnFailureIndicationDispatch struct {
	ue             *uecontext.Context
	lifetime       *uecontext.LifetimeLease
	txID           string
	wakeGeneration uint64
	peer           string
	sgwTEID        uint32
	inboundSeq     uint32
	cause          uint8
	sessionClaim   *s11SessionClaim
}

func ddnFailureIndicationCause(reason string) uint8 {
	switch reason {
	case "paging_timeout", "no_matching_enb", "paging_transmit_failed":
		return gtpv2.CauseUEIsNotResponding
	default:
		return gtpv2.CauseServiceDenied
	}
}

type ddnFailureIndicationPolicy uint8

const (
	// ddnFailureIndicationAutomatic permits an FI only while the UE has not
	// successfully answered paging with a Service Request. It is used for
	// paging exhaustion and other pre-Service-Request terminal outcomes.
	ddnFailureIndicationAutomatic ddnFailureIndicationPolicy = iota
	// ddnFailureIndicationExplicitServiceReject permits an FI after Service
	// Request receipt only after the matching NAS Service Reject has actually
	// been submitted to S1. TS 29.274 does not permit a later ICS/MBR failure to
	// be reported as a paging failure.
	ddnFailureIndicationExplicitServiceReject
	// ddnFailureIndicationSuppressed terminalises the local paging owner without
	// originating an FI. This is required when Service Reject submission fails:
	// the MME must not tell the SGW that it rejected a Service Request that was
	// never delivered to the UE.
	ddnFailureIndicationSuppressed
)

func (s *Server) failDDNPaging(ue *uecontext.Context, txID string, cause uint8, reason string) {
	s.failDDNPagingWithFIEligibility(ue, txID, cause, reason, ddnFailureIndicationAutomatic)
}

// failDDNPagingForServiceReject is used only when the MME actually sends a
// NAS Service Reject for the paging-correlated Service Request. TS 29.274
// permits a DDN Failure Indication for that explicit reject. Ordinary failures
// after a successfully received Service Request (ICS/MBR/Error Indication)
// must converge through their owned access/session cleanup and must not
// misreport the UE as having failed to answer paging.
func (s *Server) failDDNPagingForServiceReject(ue *uecontext.Context, reason string) {
	if ue == nil {
		return
	}
	s.failDDNPagingWithFIEligibility(ue, currentDDNTransactionID(ue), gtpv2.CauseSystemFailure, reason, ddnFailureIndicationExplicitServiceReject)
}

func (s *Server) failDDNPagingWithoutFailureIndication(ue *uecontext.Context, reason string) {
	if ue == nil {
		return
	}
	s.failDDNPagingWithFIEligibility(ue, currentDDNTransactionID(ue), gtpv2.CauseSystemFailure, reason, ddnFailureIndicationSuppressed)
}

func (s *Server) failDDNPagingWithFIEligibility(ue *uecontext.Context, txID string, cause uint8, reason string, policy ddnFailureIndicationPolicy) {
	if ue == nil {
		return
	}
	// Publish the failure/terminal action as a child operation before its caller
	// can release the paging, Service Request, or access-retirement owner. This
	// fresh non-cancellable lifetime also makes standalone Error-Indication and
	// timer paths safe against Manager removal.
	lifetime, admitted, _ := s.beginS1DDNDispatchWithExistingOwner(ue, true)
	if !admitted {
		return
	}
	transferred := false
	defer func() {
		if !transferred {
			s.finishS1DDNDispatchWithLifetime(ue, lifetime)
		}
	}()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || tx.ID != txID || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	priorStatus := tx.Status
	tx.Status = uecontext.DDNPagingFailed
	tx.WakeDeferred = false
	if reason == "paging_timeout" {
		tx.Status = uecontext.DDNPagingTimedOut
	}
	tx.FailureCause = cause
	tx.FailureReason = reason
	attempts := tx.PagingAttemptCount
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	stopDDNPagingTimersLocked(ue, tx)
	var fi *ddnFailureIndicationDispatch
	serviceRequestAccepted := tx.ServiceRequestAccepted || priorStatus == uecontext.DDNPagingServiceRequest ||
		priorStatus == uecontext.DDNPagingResumeInProgress || priorStatus == uecontext.DDNPagingCompleted
	fiEligible := policy != ddnFailureIndicationSuppressed &&
		(!serviceRequestAccepted || policy == ddnFailureIndicationExplicitServiceReject)
	if tx.AckAccepted && fiEligible &&
		!tx.FailureIndicationAttempted && tx.FailureIndicationPeer != "" && tx.SGWControlTEID != 0 {
		if sessionClaim := s.takeDDNWakeS11OwnerLocked(tx); sessionClaim != nil {
			tx.FailureIndicationAttempted = true
			tx.FailureIndicationCause = ddnFailureIndicationCause(reason)
			fi = &ddnFailureIndicationDispatch{
				ue: ue, lifetime: lifetime, txID: tx.ID, wakeGeneration: tx.Generation,
				peer: tx.FailureIndicationPeer, sgwTEID: tx.SGWControlTEID,
				inboundSeq: tx.OriginalSequence, cause: tx.FailureIndicationCause,
				sessionClaim: sessionClaim,
			}
		}
	}
	if fi == nil {
		s.releaseDDNWakeS11OwnerLocked(tx)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	s.log.Warn("s1ap: DDN paging failed",
		zap.String("event", "ddn_paging_failed"),
		zap.String("transaction_id", txID),
		zap.String("reason", reason),
		zap.Uint8("attempts", attempts),
		zap.Int64("elapsed_ms", elapsed.Milliseconds()))
	if fi != nil {
		transferred = true
		s.dispatchDDNFailureIndication(fi)
	}
}

func (s *Server) dispatchDDNFailureIndication(dispatch *ddnFailureIndicationDispatch) {
	if dispatch == nil || dispatch.ue == nil || dispatch.lifetime == nil || dispatch.sessionClaim == nil {
		return
	}
	s.s1DDNFailureDispatches.Add(1)
	s.s1TransportInvariantGeneration.Add(1)
	defer func() {
		s.s1DDNFailureDispatches.Add(-1)
		s.s1TransportInvariantGeneration.Add(1)
		s.releaseTransferredS11SessionClaim(dispatch.sessionClaim)
		s.finishS1DDNDispatchWithLifetime(dispatch.ue, dispatch.lifetime)
	}()
	if s.ddnBeforeFailureIndicationDispatch != nil {
		s.ddnBeforeFailureIndicationDispatch(dispatch.ue, dispatch.txID)
	}
	// Revalidate the exact primary/generation owner immediately before S11 I/O.
	// The non-cancellable lifetime and both S1 operation counters remain owned
	// throughout the send and the exact post-I/O result commit.
	s.s1ReplacementMu.Lock()
	dispatch.ue.Lock()
	tx := dispatch.ue.DDNPaging
	primary, primaryOK := s.ueManager.GetByMMEID(dispatch.ue.MMEUES1APID)
	valid := dispatch.lifetime.Valid() && primaryOK && primary == dispatch.ue &&
		dispatch.ue.S1DDNDispatchOperations > 0 && dispatch.ue.S1AssociationOperations > 0 &&
		tx != nil && tx.ID == dispatch.txID && tx.Generation == dispatch.wakeGeneration &&
		tx.FailureIndicationAttempted && !tx.FailureIndicationSent &&
		s.s11SessionClaimCurrentForDispatchLocked(dispatch.ue, dispatch.sessionClaim)
	dispatch.ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if !valid {
		metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "stale_suppressed").Inc()
		return
	}
	sender, ok := s.s11.(S11DDNFailureSender)
	if !ok {
		metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "unavailable").Inc()
		s.log.Warn("s11: DDN Failure Indication sender unavailable", zap.String("transaction_id", dispatch.txID))
		return
	}
	// IMSI and Originating Node are conditional for negotiated TS 23.007
	// network-triggered service restoration/ISR. This deployment supports
	// neither condition, so the ordinary paging-failure message carries Cause
	// only. The S11 client still exposes the optional codec parameter for a
	// future negotiated restoration procedure.
	seq, err := sender.SendDDNFailureIndication(dispatch.peer, dispatch.sgwTEID, dispatch.inboundSeq, dispatch.cause, "")
	s.s1ReplacementMu.Lock()
	dispatch.ue.Lock()
	tx = dispatch.ue.DDNPaging
	primary, primaryOK = s.ueManager.GetByMMEID(dispatch.ue.MMEUES1APID)
	if dispatch.lifetime.Valid() && primaryOK && primary == dispatch.ue &&
		dispatch.ue.S1DDNDispatchOperations > 0 && dispatch.ue.S1AssociationOperations > 0 &&
		tx != nil && tx.ID == dispatch.txID && tx.Generation == dispatch.wakeGeneration &&
		tx.FailureIndicationAttempted &&
		s.s11SessionClaimCurrentForDispatchLocked(dispatch.ue, dispatch.sessionClaim) {
		tx.FailureIndicationSequence = seq
		tx.FailureIndicationSent = err == nil
	}
	dispatch.ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "failed").Inc()
		s.log.Warn("s11: DDN Failure Indication send failed",
			zap.String("transaction_id", dispatch.txID), zap.String("peer", dispatch.peer),
			zap.Uint32("header_teid", dispatch.sgwTEID), zap.Uint8("cause", dispatch.cause), zap.Error(err))
		return
	}
	metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "sent_by_paging_owner").Inc()
	s.log.Info("s11: DDN Failure Indication sent",
		zap.String("transaction_id", dispatch.txID), zap.String("peer", dispatch.peer),
		zap.Uint32("header_teid", dispatch.sgwTEID), zap.Uint32("sequence", seq),
		zap.Uint8("cause", dispatch.cause), zap.String("cause_name", gtpv2.CauseName(dispatch.cause)))
}

func (s *Server) noteDDNServiceRequest(ue *uecontext.Context, enbUEID uint32, bindingGeneration uint64) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		return
	}
	// A validated Service Request stops paging timers. Keep an exact nonterminal
	// owner until ICS and every owned access MBR have succeeded, but do not emit
	// a Failure Indication for a later access-restoration failure: the UE did
	// answer paging. Only an actual NAS Service Reject uses the explicit FI path.
	tx.ServiceRequestAccepted = true
	tx.Status = uecontext.DDNPagingServiceRequest
	tx.BindingGeneration = bindingGeneration
	tx.LastDDNAt = time.Now()
	txID := tx.ID
	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	attempts := tx.PagingAttemptCount
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	stopDDNPagingTimersLocked(ue, tx)
	ue.Unlock()
	s.log.Info("s1ap: DDN paging correlated with Service Request",
		zap.String("event", "ddn_paging_service_request"),
		zap.String("transaction_id", txID),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("new_enb_ue_id", enbUEID),
		zap.Uint64("binding_generation", bindingGeneration))
	s.log.Info("s1ap: DDN paging Service Request awaits access restoration",
		zap.String("transaction_id", txID), zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi), zap.Uint8("attempts", attempts),
		zap.Int64("response_time_ms", elapsed.Milliseconds()))
}

func (s *Server) noteDDNResumeInProgress(ue *uecontext.Context) {
	ue.Lock()
	if ue.DDNPaging != nil && !ddnPagingTerminal(ue.DDNPaging.Status) {
		ue.DDNPaging.Status = uecontext.DDNPagingResumeInProgress
	}
	ue.Unlock()
}

func (s *Server) completeDDNPagingIfPending(ue *uecontext.Context, trigger string, resumeEBIs []uint8) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		return
	}
	tx.Status = uecontext.DDNPagingCompleted
	tx.LastDDNAt = time.Now()
	txID := tx.ID
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	stopDDNPagingTimersLocked(ue, tx)
	s.releaseDDNWakeS11OwnerLocked(tx)
	ue.Unlock()
	metrics.PagingTotal.WithLabelValues("success").Inc()

	s.log.Info("s1ap: DDN paging completed",
		zap.String("event", "ddn_paging_completed"),
		zap.String("transaction_id", txID),
		zap.Int64("elapsed_ms", elapsed.Milliseconds()),
		zap.Any("resume_ics_ebis", resumeEBIs),
		zap.String("trigger", trigger))
}

func (s *Server) failDDNPagingIfPending(ue *uecontext.Context, reason string) {
	if ue == nil {
		return
	}
	s.failDDNPaging(ue, currentDDNTransactionID(ue), gtpv2.CauseSystemFailure, reason)
}

func currentDDNTransactionID(ue *uecontext.Context) string {
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging == nil {
		return ""
	}
	return ue.DDNPaging.ID
}

func (s *Server) sendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) bool {
	resp, ok := s.s11.(S11DDNResponder)
	if !ok {
		s.log.Warn("s11: DDN responder unavailable",
			zap.String("peer", peer),
			zap.Uint32("header_teid", teid),
			zap.Uint32("sequence", seq),
			zap.Uint8("cause", cause))
		return false
	}
	if err := resp.SendDDNAck(peer, teid, seq, cause, delayValue); err != nil {
		s.log.Warn("s11: failed to send DDN Ack",
			zap.String("peer", peer),
			zap.Uint32("header_teid", teid),
			zap.Uint32("sequence", seq),
			zap.Uint8("cause", cause),
			zap.Error(err))
		return false
	}
	s.log.Info("s11: Downlink Data Notification response sent",
		zap.String("event", "ddn_response_sent"),
		zap.String("response_type", "ack"),
		zap.Uint8("cause", cause),
		zap.String("cause_name", gtpv2.CauseName(cause)),
		zap.Uint32("sequence", seq),
		zap.Uint32("header_teid", teid))
	return true
}

func (s *Server) markDDNAckAccepted(ue *uecontext.Context, txID string, wakeGeneration uint64) {
	if ue == nil || txID == "" || wakeGeneration == 0 {
		return
	}
	ue.Lock()
	tx := ue.DDNPaging
	if tx != nil && tx.ID == txID && tx.Generation == wakeGeneration && !ddnPagingTerminal(tx.Status) {
		tx.AckAccepted = true
		tx.LastAckCause = gtpv2.CauseRequestAccepted
	}
	ue.Unlock()
}

func sameGTPCPeer(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	aa, errA := net.ResolveUDPAddr("udp", a)
	bb, errB := net.ResolveUDPAddr("udp", b)
	if errA != nil || errB != nil {
		return false
	}
	return aa.IP.Equal(bb.IP) && aa.Port == bb.Port
}

func ddnDuplicateKey(peer string, teid uint32, seq uint32, ebis []uint8) string {
	owned := append([]uint8(nil), ebis...)
	sort.Slice(owned, func(i, j int) bool { return owned[i] < owned[j] })
	return fmt.Sprintf("%s|%08x|%06x|%v", peer, teid, seq, owned)
}

func ddnPagingTerminal(status uecontext.DDNPagingStatus) bool {
	switch status {
	case uecontext.DDNPagingCompleted, uecontext.DDNPagingTimedOut, uecontext.DDNPagingFailed:
		return true
	default:
		return false
	}
}

func (s *Server) findStrictENBsForTAILocked(ue *uecontext.Context) []pagingTarget {
	if ue == nil || ue.TAI == nil || ue.GUTI == nil {
		if ue != nil {
			reason := "missing_registered_tai"
			if ue.GUTI == nil {
				reason = "missing_paging_identity"
			}
			s.log.Warn("s1ap: paging initiation failed",
				zap.String("event", "paging_start_failed"),
				zap.String("reason", reason),
				zap.Uint32("mme_ue_id", ue.MMEUES1APID),
				zap.String("imsi", ue.IMSI))
		}
		return nil
	}
	ueMCC, ueMNC, ok := decodePagingPLMN(ue.TAI.PLMN)
	if !ok {
		s.log.Warn("s1ap: paging initiation failed",
			zap.String("event", "paging_start_failed"),
			zap.String("reason", "invalid_registered_tai_plmn"),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.String("imsi", ue.IMSI),
			zap.String("tai_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
			zap.Uint16("tac", ue.TAI.TAC))
		return nil
	}
	connected := 0
	var matched []pagingTarget
	s.enbs.Range(func(_, val any) bool {
		enb := val.(*ENBContext)
		enb.mu.Lock()
		defer enb.mu.Unlock()
		connected++
		for _, sta := range effectiveRoutingTAs(enb) {
			for _, bp := range sta.BroadcastPLMNs {
				tacMatch := sta.TAC == ue.TAI.TAC
				plmnMatch := bp.MCC == ueMCC && bp.MNC == ueMNC
				s.log.Info("s1ap: DDN paging eNB TAI comparison",
					zap.String("event", "paging_target_compare"),
					zap.Uint32("mme_ue_id", ue.MMEUES1APID),
					zap.String("ue_plmn", ueMCC+"-"+ueMNC),
					zap.String("ue_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
					zap.Uint16("ue_tac", ue.TAI.TAC),
					zap.String("enb_address", enb.RemoteAddr),
					zap.String("enb_plmn", bp.MCC+"-"+bp.MNC),
					zap.Uint16("enb_tac", sta.TAC),
					zap.Bool("plmn_match", plmnMatch),
					zap.Bool("tac_match", tacMatch),
					zap.Bool("match", plmnMatch && tacMatch))
				if tacMatch && plmnMatch {
					matched = append(matched, pagingTarget{
						Remote: enb.RemoteAddr, AssociationEpoch: enb.AssociationEpoch,
					})
					return true
				}
			}
		}
		return true
	})
	if len(matched) == 0 {
		s.log.Warn("s1ap: paging initiation failed",
			zap.String("event", "paging_start_failed"),
			zap.String("reason", "no_enb_serving_tai"),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.String("imsi", ue.IMSI),
			zap.String("tai_plmn", ueMCC+"-"+ueMNC),
			zap.String("tai_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
			zap.Uint16("tac", ue.TAI.TAC),
			zap.Int("connected_enb_count", connected))
	}
	return matched
}

// decodePagingPLMN decodes the UE's NAS/TAI PLMN in the TS 24.008 TBCD
// ordering.  S1 Setup supported-TA records are already persisted as MCC/MNC
// strings, so comparing canonical digits avoids re-encoding those strings with
// a different legacy S1AP representation.
func decodePagingPLMN(plmn [3]byte) (mcc, mnc string, ok bool) {
	d1, d2 := plmn[0]&0x0f, plmn[0]>>4
	d3, d4 := plmn[1]&0x0f, plmn[1]>>4
	d5, d6 := plmn[2]&0x0f, plmn[2]>>4
	valid := func(d byte) bool { return d <= 9 }
	if !valid(d1) || !valid(d2) || !valid(d3) || !valid(d5) || !valid(d6) {
		return "", "", false
	}
	mcc = fmt.Sprintf("%d%d%d", d1, d2, d3)
	if d4 == 0x0f {
		return mcc, fmt.Sprintf("%d%d", d5, d6), true
	}
	if !valid(d4) {
		return "", "", false
	}
	return mcc, fmt.Sprintf("%d%d%d", d5, d6, d4), true
}
