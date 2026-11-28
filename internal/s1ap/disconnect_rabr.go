// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

const s1DisconnectRABRCorrelationPrefix = "s1-disconnect/rabr/"

type s1DisconnectRABRPhase uint8

const (
	s1DisconnectRABRDispatching s1DisconnectRABRPhase = iota + 1
	s1DisconnectRABRWaiting
	s1DisconnectRABRPublishingTeardown
	s1DisconnectRABRTerminal
)

// s1DisconnectRABRTransaction is the asynchronous proof that every S11
// control session formerly attached to a dead S1 association is no longer
// forwarding toward that eNB. The local S1 binding is cleared atomically when
// this owner is published; no S1 Release Command is possible on a dead SCTP
// association.
//
// AssociationEpoch and LifetimeGeneration are integration fields. The
// lifetime-fencing branch fills them from its exact association and Manager
// lease; standalone tests use zero without weakening the S11 envelope checks.
type s1DisconnectRABRTransaction struct {
	ID                    uint64
	CorrelationID         string
	UE                    *uecontext.Context
	MMEUEID               uint32
	OldENBUEID            uint32
	OldHasENBUEID         bool
	OldRemote             string
	OldAssociationEpoch   uint64
	OldBindingGeneration  uint64
	IdleBindingGeneration uint64
	LifetimeGeneration    uint64
	StartedAt             time.Time
	Phase                 s1DisconnectRABRPhase
	Sessions              map[string]*s1ReplacementRABRSession
	Dispatching           bool
	AnySent               bool
	BuildFailure          string
	Timer                 *time.Timer
	TimerGeneration       uint64
	Operation             *ownedAssociationOperation
	operationFinish       sync.Once
}

func (s *Server) hasS1DisconnectRABRLocked(ue *uecontext.Context) bool {
	return ue != nil && s.s1DisconnectRABRs != nil && s.s1DisconnectRABRs[ue] != nil
}

func (s *Server) s1AccessBarrierBindingLocked(ue *uecontext.Context) (uint64, string, bool) {
	if replacement := s.s1Replacements[ue]; replacement != nil {
		return replacement.Incoming.Generation, "s1-replacement", true
	}
	if disconnect := s.s1DisconnectRABRs[ue]; disconnect != nil {
		return disconnect.IdleBindingGeneration, "s1-disconnect-rabr", true
	}
	return 0, "", false
}

func (s *Server) hasS1AccessBarrierLocked(ue *uecontext.Context) bool {
	_, _, exists := s.s1AccessBarrierBindingLocked(ue)
	return exists
}

func (s *Server) invalidateS1DisconnectRABRTimerLocked(tx *s1DisconnectRABRTransaction) {
	if tx == nil {
		return
	}
	if tx.Timer != nil {
		tx.Timer.Stop()
		tx.Timer = nil
	}
	tx.TimerGeneration++
	if tx.TimerGeneration == 0 {
		tx.TimerGeneration++
	}
}

func (s *Server) armS1DisconnectRABRTimerLocked(tx *s1DisconnectRABRTransaction) {
	if tx == nil {
		return
	}
	s.invalidateS1DisconnectRABRTimerLocked(tx)
	generation := tx.TimerGeneration
	callback := func() { s.timeoutS1DisconnectRABR(tx, generation) }
	if s.s1DisconnectRABRAfterFunc != nil {
		tx.Timer = s.s1DisconnectRABRAfterFunc(s.s1ReplacementS11OwnerTimeout(), callback)
		return
	}
	tx.Timer = time.AfterFunc(s.s1ReplacementS11OwnerTimeout(), callback)
}

func (s *Server) claimS1DisconnectRABRTimerLocked(tx *s1DisconnectRABRTransaction, generation uint64) bool {
	if tx == nil || generation == 0 || tx.TimerGeneration != generation {
		return false
	}
	s.invalidateS1DisconnectRABRTimerLocked(tx)
	return true
}

func sortedS1DisconnectRABRSessions(tx *s1DisconnectRABRTransaction) []*s1ReplacementRABRSession {
	if tx == nil {
		return nil
	}
	keys := make([]string, 0, len(tx.Sessions))
	for key := range tx.Sessions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]*s1ReplacementRABRSession, 0, len(keys))
	for _, key := range keys {
		out = append(out, tx.Sessions[key])
	}
	return out
}

func preserveEMMOnAssociationDisconnect(state emm.EMMState) bool {
	return state == emm.StateRegistered || state == emm.StateTrackingAreaUpdating || state == emm.StateServiceRequestInitiated
}

// retainedGBRDedicatedBearerEBIsLocked reports the dedicated bearers which
// require the TS 23.007 no-retention GBR cleanup procedure after an eNB
// association failure. VectorCore .21 deliberately does not introduce a new
// Delete Bearer Command state machine in the emergency paging repair. Instead,
// any retained QCI 1-4 bearer makes the otherwise-successful RABR outcome enter
// the already-owned all-session DSR/clean-attach path. This is less graceful
// than dedicated-bearer-only deactivation, but it cannot expose a pageable UE
// while a GBR bearer remains installed at the SGW.
//
// The caller holds ue.Lock. Return map keys rather than AssignedEBI so malformed
// retained entries remain visible and deterministic in observability.
func retainedGBRDedicatedBearerEBIsLocked(ue *uecontext.Context) []uint8 {
	if ue == nil {
		return nil
	}
	ebis := make([]uint8, 0)
	for ebi, bearer := range ue.DedicatedBearers {
		if bearer != nil && bearer.QCI >= 1 && bearer.QCI <= 4 {
			ebis = append(ebis, ebi)
		}
	}
	sort.Slice(ebis, func(i, j int) bool { return ebis[i] < ebis[j] })
	return ebis
}

// beginDisconnectedAssociationRABR publishes a nonblocking asynchronous owner.
// The lifetime integration calls this while its exact disconnect operation is
// admitted; this standalone implementation takes replacementMu -> UE itself.
// Return values deliberately match the integration contract: ownerID, started,
// noSessions. started includes a published owner which is immediately entering
// fail-closed teardown because its snapshot was incomplete.
func (s *Server) beginDisconnectedAssociationRABR(ue *uecontext.Context, remote string, associationEpoch uint64, lifetime *uecontext.LifetimeLease) (ownerID string, started bool, noSessions bool, operationConsumed bool) {
	if ue == nil || strings.TrimSpace(remote) == "" || lifetime == nil || !lifetime.Valid() {
		return "", false, false, false
	}

	s.s1ReplacementMu.Lock()
	if s.s1DisconnectRABRs == nil {
		s.s1DisconnectRABRs = make(map[*uecontext.Context]*s1DisconnectRABRTransaction)
	}
	if current := s.s1DisconnectRABRs[ue]; current != nil {
		ownerID = current.CorrelationID
		s.s1ReplacementMu.Unlock()
		return ownerID, true, false, false
	}
	ue.Lock()
	oldGeneration := ue.S1BindingGeneration
	valid := ue.ENBGlobalID == remote && ue.S1AssociationEpoch == associationEpoch &&
		ue.ECMState == emm.ECMConnected &&
		ue.S1BindingState == uecontext.S1BindingActive && preserveEMMOnAssociationDisconnect(ue.EMMState) &&
		s.s1Replacements[ue] == nil && disconnectOwnerMatchesLocked(ue, remote, associationEpoch) &&
		ue.S1AssociationOperations > 0 && lifetime.Epoch() == ue.ManagerLifetimeEpoch()
	if !valid || oldGeneration == ^uint64(0) {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return "", false, false, false
	}

	sessions, buildErr := buildS1ReplacementRABRSessionsLocked(ue, nil)
	if stable, blocker := s.s1ReplacementAccessStableLocked(ue); !stable {
		buildErr = fmt.Errorf("disconnect access mutation pending: %s", blocker)
	}
	if len(sessions) != 0 {
		if _, ok := s.s11.(S11OwnedRABClient); !ok {
			buildErr = errors.New("S11 client cannot own disconnect Release Access Bearers")
		}
	}

	s.nextS1DisconnectRABRID++
	if s.nextS1DisconnectRABRID == 0 {
		s.nextS1DisconnectRABRID++
	}
	idleGeneration := oldGeneration + 1
	tx := &s1DisconnectRABRTransaction{
		ID: s.nextS1DisconnectRABRID, UE: ue, MMEUEID: ue.MMEUES1APID,
		OldENBUEID: ue.ENBS1APID, OldHasENBUEID: true,
		OldRemote: remote, OldAssociationEpoch: associationEpoch,
		OldBindingGeneration: oldGeneration, IdleBindingGeneration: idleGeneration,
		StartedAt: time.Now(), Phase: s1DisconnectRABRDispatching,
		Sessions: sessions, Dispatching: true,
	}
	tx.CorrelationID = fmt.Sprintf("%s%d/g%d", s1DisconnectRABRCorrelationPrefix, tx.ID, oldGeneration)
	if buildErr != nil {
		tx.BuildFailure = buildErr.Error()
		// No wire dispatch will occur. Publish a resolvable terminal state now;
		// leaving Dispatching set would suppress both the resolver and owner timer
		// forever after an incomplete inventory snapshot.
		tx.Dispatching = false
		tx.Phase = s1DisconnectRABRWaiting
	}
	tx.LifetimeGeneration = lifetime.Epoch()
	tx.Operation = newOwnedAssociationOperation(s, ue, lifetime)
	if tx.Operation == nil {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return "", false, false, false
	}
	s.s1DisconnectRABRs[ue] = tx
	// The map owner and its retained operation now replace the association
	// walker's admission barrier without releasing either the lifetime or the
	// shared S1 operation count.
	clearDisconnectOwnerLocked(ue)

	// The association is dead. Publish an idle/non-forwarding local binding in
	// the same critical section as the S11 owner; nothing can observe a missing
	// barrier with stale eNB endpoints. This is local state only and is never
	// treated as proof that the SGW accepted RABR.
	if isResumeICSAttachStep(ue.AttachStep) {
		ue.AttachStep = uecontext.AttachStepNone
		ue.SetEMMState(emm.StateRegistered)
	}
	if wake := ue.DDNPaging; wake != nil && !ddnPagingTerminal(wake.Status) {
		wake.WakeDeferred = true
		wake.Status = uecontext.DDNPagingPending
		wake.BindingGeneration = idleGeneration
		stopDDNPagingTimersLocked(ue, wake)
	}
	ue.SetECMState(emm.ECMIdle)
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.S1BindingGeneration = idleGeneration
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.S1ReleasePending = false
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseGeneration = 0
	clearUEAccessPathsLocked(ue)
	s.invalidateASSecuritySnapshotLocked(ue)
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	if len(sessions) == 0 && buildErr == nil {
		s.s1ReplacementMu.Lock()
		if s.s1DisconnectRABRs[ue] == tx {
			delete(s.s1DisconnectRABRs, ue)
			tx.Phase = s1DisconnectRABRTerminal
		}
		s.s1ReplacementMu.Unlock()
		s.finishS1DisconnectRABROperation(tx)
		s.startDeferredDDNWakeAfterBBM(ue)
		return "", false, true, true
	}
	if buildErr != nil {
		go s.resolveS1DisconnectRABR(tx, "snapshot-failed")
		return tx.CorrelationID, true, false, true
	}
	go s.startS1DisconnectRABR(tx)
	return tx.CorrelationID, true, false, true
}

func (s *Server) finishS1DisconnectRABROperation(tx *s1DisconnectRABRTransaction) {
	if tx == nil {
		return
	}
	tx.operationFinish.Do(func() {
		operation := tx.Operation
		tx.Operation = nil
		operation.release()
	})
}

func (s *Server) startS1DisconnectRABR(tx *s1DisconnectRABRTransaction) {
	if tx == nil {
		return
	}
	client, _ := s.s11.(S11OwnedRABClient)
	for _, session := range sortedS1DisconnectRABRSessions(tx) {
		if session == nil {
			continue
		}
		req := &gtpv2.ReleaseAccessBearersRequest{
			SGWAddress: session.SGWS11Addr, SGWC_TEID: session.SGWS11TEID,
			OriginatingNode: gtpv2.NodeTypeMME, MMES11TEID: session.MMES11TEID,
			APN: session.APN, DefaultEBI: session.DefaultEBI,
			SessionState: session.SessionState, LastS11Procedure: session.LastSuccessfulS11Procedure,
			TransactionID: tx.CorrelationID,
		}
		err := client.SendOwnedRABR(tx.MMEUEID, req, func(seq uint32) error {
			s.s1ReplacementMu.Lock()
			defer s.s1ReplacementMu.Unlock()
			if s.s1DisconnectRABRs[tx.UE] != tx || tx.Phase != s1DisconnectRABRDispatching {
				return errors.New("disconnect RABR owner changed before sequence registration")
			}
			tracked := tx.Sessions[session.Key]
			if tracked == nil || tracked.Result != s1ReplacementS11Pending || tracked.Sent || tracked.Sequence != 0 || seq == 0 {
				return errors.New("disconnect RABR session is not registrable")
			}
			tracked.Sequence = seq
			tracked.Sent = true
			return nil
		})
		s.s1ReplacementMu.Lock()
		if s.s1DisconnectRABRs[tx.UE] == tx && tx.Phase == s1DisconnectRABRDispatching {
			tracked := tx.Sessions[session.Key]
			if tracked != nil {
				if err != nil {
					tracked.Sent = false
					if tracked.Result == s1ReplacementS11Pending {
						tracked.Result = s1ReplacementS11Failed
						tracked.Failure = "local-send: " + err.Error()
						metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "local_send_failed").Inc()
					}
				} else {
					tx.AnySent = true
				}
			}
		}
		s.s1ReplacementMu.Unlock()
	}

	s.s1ReplacementMu.Lock()
	if s.s1DisconnectRABRs[tx.UE] == tx && tx.Phase == s1DisconnectRABRDispatching {
		tx.Dispatching = false
		tx.Phase = s1DisconnectRABRWaiting
		s.armS1DisconnectRABRTimerLocked(tx)
	}
	s.s1ReplacementMu.Unlock()
	s.resolveS1DisconnectRABR(tx, "dispatch-complete")
}

func (s *Server) handleS1DisconnectRABRResult(mmeUEID uint32, result *gtpv2.ReleaseAccessBearersResult, callbackErr error) bool {
	if result == nil || !strings.HasPrefix(result.TransactionID, s1DisconnectRABRCorrelationPrefix) {
		return false
	}
	s.s1ReplacementMu.Lock()
	var tx *s1DisconnectRABRTransaction
	for _, candidate := range s.s1DisconnectRABRs {
		if candidate != nil && candidate.CorrelationID == result.TransactionID && candidate.MMEUEID == mmeUEID {
			tx = candidate
			break
		}
	}
	if tx == nil || (tx.Phase != s1DisconnectRABRDispatching && tx.Phase != s1DisconnectRABRWaiting) {
		s.s1ReplacementMu.Unlock()
		return true
	}
	var session *s1ReplacementRABRSession
	for _, candidate := range tx.Sessions {
		if candidate != nil && candidate.SGWS11Addr == result.Peer &&
			candidate.SGWS11TEID == result.RequestedSGWCTEID && candidate.MMES11TEID == result.RequestedMMES11TEID &&
			candidate.APN == result.APN && candidate.DefaultEBI == result.DefaultEBI {
			session = candidate
			break
		}
	}
	if session == nil || session.Result != s1ReplacementS11Pending || !session.Sent ||
		session.Sequence == 0 || session.Sequence != result.SeqNum {
		s.s1ReplacementMu.Unlock()
		return true
	}
	session.Cause = result.Cause
	accepted := callbackErr == nil && result.Cause == gtpv2.CauseRequestAccepted &&
		result.ResponseHeaderTEID == session.MMES11TEID
	if accepted {
		session.Result = s1ReplacementS11Accepted
		metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "accepted").Inc()
	} else {
		session.Result = s1ReplacementS11Failed
		metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "failed").Inc()
		switch {
		case callbackErr != nil:
			session.Failure = callbackErr.Error()
		case result.ResponseHeaderTEID != session.MMES11TEID:
			session.Failure = fmt.Sprintf("response MME S11 TEID %08x, want %08x", result.ResponseHeaderTEID, session.MMES11TEID)
		default:
			session.Failure = fmt.Sprintf("cause=%d", result.Cause)
		}
	}
	s.s1ReplacementMu.Unlock()
	s.resolveS1DisconnectRABR(tx, "s11-result")
	return true
}

func (s *Server) timeoutS1DisconnectRABR(tx *s1DisconnectRABRTransaction, timerGeneration uint64) {
	if tx == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	if s.s1DisconnectRABRs[tx.UE] != tx || tx.Phase != s1DisconnectRABRWaiting ||
		!s.claimS1DisconnectRABRTimerLocked(tx, timerGeneration) {
		s.s1ReplacementMu.Unlock()
		return
	}
	for _, session := range tx.Sessions {
		if session != nil && session.Result == s1ReplacementS11Pending {
			session.Result = s1ReplacementS11TimedOut
			session.Failure = "disconnect RABR owner timeout"
			metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "owner_timeout").Inc()
		}
	}
	s.s1ReplacementMu.Unlock()
	s.resolveS1DisconnectRABR(tx, "owner-timeout")
}

func (s *Server) resolveS1DisconnectRABR(tx *s1DisconnectRABRTransaction, source string) {
	if tx == nil || tx.UE == nil {
		return
	}
	s.s1ReplacementMu.Lock()
	if s.s1DisconnectRABRs[tx.UE] != tx || tx.Dispatching ||
		(tx.Phase != s1DisconnectRABRDispatching && tx.Phase != s1DisconnectRABRWaiting) {
		s.s1ReplacementMu.Unlock()
		return
	}
	allAccepted := tx.BuildFailure == ""
	for _, session := range tx.Sessions {
		if session == nil {
			continue
		}
		if session.Result == s1ReplacementS11Pending {
			s.s1ReplacementMu.Unlock()
			return
		}
		if session.Result != s1ReplacementS11Accepted {
			allAccepted = false
		}
	}
	s.invalidateS1DisconnectRABRTimerLocked(tx)
	var retainedGBREBIs []uint8
	if allAccepted {
		tx.UE.Lock()
		retainedGBREBIs = retainedGBRDedicatedBearerEBIsLocked(tx.UE)
		tx.UE.Unlock()
		if len(retainedGBREBIs) != 0 {
			// RABR proves that the old eNB user-plane endpoint is gone, but a
			// retained GBR bearer still requires network-side deactivation on a
			// no-retention disconnect. .21 fails closed through the exact-owned
			// all-session DSR path rather than exposing retained pageable idle.
			allAccepted = false
			metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "gbr_fail_closed_to_dsr").Inc()
		}
	}
	if allAccepted {
		delete(s.s1DisconnectRABRs, tx.UE)
		tx.Phase = s1DisconnectRABRTerminal
		s.s1ReplacementMu.Unlock()
		metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "all_accepted_idle").Inc()
		s.persistUERecoverySnapshot(tx.UE, models.RecoveryStateDisconnected, "ENB_DISCONNECT_RABR_ACCEPTED")
		s.armReachabilityForIdle(tx.UE, "enb-disconnect-rabr-accepted")
		s.finishS1DisconnectRABROperation(tx)
		s.startDeferredDDNWakeAfterBBM(tx.UE)
		s.log.Info("s1ap: disconnect Release Access Bearers completed",
			zap.String("owner_id", tx.CorrelationID), zap.Uint32("mme_ue_id", tx.MMEUEID),
			zap.Int("s11_session_count", len(tx.Sessions)), zap.String("outcome", "all-accepted-retained-idle"),
			zap.String("source", source))
		return
	}

	// A failed/partial/indeterminate S11 retirement is not a pageable retained
	// EPS context. Publish terminal cleanup before dropping the barrier, then
	// tear down every unique discoverable S11 control session outside locks.
	ue := tx.UE
	ue.Lock()
	if ue.MMEUES1APID == tx.MMEUEID && ue.S1BindingGeneration == tx.IdleBindingGeneration {
		ue.StopAllTimers()
		ue.ImplicitDetachCleanupStarted = true
		ue.ImplicitDetachCleanupGeneration++
		cleanupGeneration := ue.ImplicitDetachCleanupGeneration
		cleanupSeconds := s.emmTimersCfg.ImplicitDetachCleanupTimeoutSeconds
		if cleanupSeconds <= 0 {
			cleanupSeconds = 30
		}
		cleanupDuration := time.Duration(cleanupSeconds) * time.Second
		ue.ImplicitDetachCleanupDeadline = time.Now().UTC().Add(cleanupDuration)
		ue.ImplicitDetachCleanupTimerActive = true
		ue.StartTimer(uecontext.TimerImplicitDetachCleanup, cleanupDuration, func() {
			s.onImplicitDetachCleanupTimeout(tx.MMEUEID, ue, cleanupGeneration)
		})
		ue.ReachabilityState = "terminal-cleanup"
		ue.SetEMMState(emm.StateDeregisteredInitiated)
		ue.SetECMState(emm.ECMIdle)
		ue.AttachStep = uecontext.AttachStepNone
		ue.PagingAttempts = 0
		clearUEAccessPathsLocked(ue)
	}
	// Keep the access barrier published until every exact terminal DSR owner is
	// installed. Removing it here would allow a DDN/new InitialUE to observe
	// terminal local state before the owned SGW cleanup path exists.
	tx.Phase = s1DisconnectRABRPublishingTeardown
	ue.Unlock()
	s.s1ReplacementMu.Unlock()

	failureReason := "disconnect-rabr-failed"
	recoveryReason := "ENB_DISCONNECT_RABR_FAILED"
	if len(retainedGBREBIs) != 0 {
		failureReason = "disconnect-rabr-gbr-clean-attach"
		recoveryReason = "ENB_DISCONNECT_GBR_FAIL_CLOSED"
	}
	s.failDDNPagingIfPending(ue, failureReason)
	metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "terminal_teardown").Inc()
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDisconnected, recoveryReason)
	synthetic := &s1ReplacementTransaction{
		ID: tx.ID, UE: ue,
		Old:          s1AccessTuple{MMEID: tx.MMEUEID, HasMMEID: true, Remote: tx.OldRemote, Generation: tx.OldBindingGeneration},
		RABRSessions: tx.Sessions,
	}
	s.sendS1ReplacementDeleteSessions(synthetic, tx.Operation)
	if s.s1DisconnectRABRAfterDSRPublication != nil {
		s.s1DisconnectRABRAfterDSRPublication(tx)
	}
	// DDNs which arrived while teardown owners were being published are local
	// wake intents only. Atomically terminalise them before dropping the access
	// barrier; terminal cleanup may never expose a deferred/pageable wake.
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if s.s1DisconnectRABRs[ue] == tx && tx.Phase == s1DisconnectRABRPublishingTeardown {
		if wake := ue.DDNPaging; wake != nil && !ddnPagingTerminal(wake.Status) {
			wake.Status = uecontext.DDNPagingFailed
			wake.WakeDeferred = false
			wake.FailureCause = gtpv2.CauseSystemFailure
			wake.FailureReason = failureReason
			stopDDNPagingTimersLocked(ue, wake)
			s.releaseDDNWakeS11OwnerLocked(wake)
			ue.PagingAttempts = 0
		}
		delete(s.s1DisconnectRABRs, ue)
		tx.Phase = s1DisconnectRABRTerminal
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if len(tx.Sessions) == 0 {
		// There is S11 evidence but no protocol-valid session key from which a
		// DSR can be encoded (for example a missing linked EBI). Quarantine the
		// local tunnel inventory and force a fresh attach; never expose this
		// ambiguous context as retained/pageable idle. Runtime inventory/drain
		// observability records the orphan-risk outcome separately.
		ue.Lock()
		s.retireAllS11SessionsLocked(ue)
		ue.SGWC_TEID = 0
		ue.LocalS11TEID = 0
		for _, pdn := range ue.PDNs {
			if pdn != nil {
				pdn.SGWC_TEID = 0
				pdn.LocalS11TEID = 0
				pdn.State = "terminal-ambiguous-s11-inventory"
			}
		}
		ue.Unlock()
		metrics.S1ReplacementOutcomesTotal.WithLabelValues("disconnect_rabr", "ambiguous_inventory_quarantined").Inc()
	}
	if s.detachedUEDeleteSessionsComplete(ue) {
		s.cleanupDetachedUE(ue, "disconnect-rabr-terminal-teardown")
	}
	s.finishS1DisconnectRABROperation(tx)
	s.log.Warn("s1ap: disconnect RABR could not retain pageable EPS state; forcing clean attach",
		zap.String("owner_id", tx.CorrelationID), zap.Uint32("mme_ue_id", tx.MMEUEID),
		zap.String("build_failure", tx.BuildFailure), zap.Uint8s("retained_gbr_ebis", retainedGBREBIs),
		zap.String("source", source))
}

// containInitialUEBehindDisconnectRABR keeps a verified SR/TAU from installing
// a new access path while the SGW retirement proof is outstanding. Lower-layer
// release preserves UL NAS COUNT so the UE can retry the ordinary idle path.
func (s *Server) containInitialUEBehindDisconnectRABR(realUE, tempUE *uecontext.Context, log *zap.Logger) bool {
	if realUE == nil || tempUE == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	tx := s.s1DisconnectRABRs[realUE]
	s.s1ReplacementMu.Unlock()
	if tx == nil {
		return false
	}
	tempUE.Lock()
	remote := tempUE.ENBGlobalID
	associationEpoch := tempUE.S1AssociationEpoch
	mmeUEID := tempUE.MMEUES1APID
	enbUEID := tempUE.ENBS1APID
	tempUE.Unlock()
	if err := s.sendTemporaryInitialUEReleaseConfirmed(tempUE, remote, associationEpoch, mmeUEID, enbUEID); err != nil {
		log.Warn("s1ap: temporary InitialUE release failed behind disconnect RABR",
			zap.String("disconnect_rabr_owner", tx.CorrelationID),
			zap.String("remote", remote), zap.Uint64("association_epoch", associationEpoch),
			zap.Uint32("tmp_mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID), zap.Error(err))
	} else {
		// The exact reservation removes the allocation-only Context before wire
		// admission. This second removal is intentionally idempotent and also
		// covers an already-published exact release tombstone.
		s.removeUEContext(tempUE)
		log.Info("s1ap: authenticated InitialUE deferred behind disconnect RABR",
			zap.String("disconnect_rabr_owner", tx.CorrelationID),
			zap.String("remote", remote), zap.Uint64("association_epoch", associationEpoch))
	}
	return true
}

// S1DisconnectRABROwnerCount is a synchronized read-only invariant primitive
// for postflight/OAM quiescence checks.
func (s *Server) S1DisconnectRABROwnerCount() int {
	s.s1ReplacementMu.Lock()
	defer s.s1ReplacementMu.Unlock()
	return len(s.s1DisconnectRABRs)
}
