// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

// TS 24.301, 6.4.2 uses T3485 for network-initiated default and dedicated
// EPS bearer activation. The fifth expiry is terminal: the initial send is
// followed by four retransmissions.
const (
	t3485Duration       = 8 * time.Second
	t3485MaxRetransmits = 4
)

func t3485TimerName(ebi uint8) string { return fmt.Sprintf("T3485:%d", ebi) }

// startDedicatedT3485 records the payload which was actually sent in an E-RAB
// Setup and only then starts the NAS activation timer.
func (s *Server) startDedicatedT3485(ue *uecontext.Context, key string, ebi uint8, protected []byte) {
	if ue == nil || len(protected) == 0 {
		return
	}
	ue.Lock()
	started, mmeUEID, generation := s.startDedicatedT3485Locked(ue, key, ebi, protected)
	ue.Unlock()
	if started {
		s.log.Info("s1ap: T3485 started", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.String("transaction_key", key), zap.Uint64("timer_generation", generation), zap.Uint8("retry_count", 0))
	}
}

func (s *Server) startDedicatedT3485Locked(ue *uecontext.Context, key string, ebi uint8, protected []byte) (bool, uint32, uint64) {
	tx := ue.PendingBearerTransactions[key]
	if tx == nil || tx.Kind != bearerTxCreate {
		return false, 0, 0
	}
	proc := tx.Bearers[ebi]
	if proc == nil || proc.NASAccepted || proc.NASRejected || proc.ActivationTimerActive {
		return false, 0, 0
	}
	proc.ActivationNAS = append([]byte(nil), protected...)
	proc.ActivationRetryCount = 0
	proc.ActivationTimedOut = false
	proc.ActivationTimerGeneration++
	proc.ActivationTimerActive = true
	generation := proc.ActivationTimerGeneration
	mmeUEID := ue.MMEUES1APID
	ue.StartTimer(t3485TimerName(ebi), t3485Duration, func() {
		s.onDedicatedT3485Expiry(mmeUEID, ue, key, ebi, generation)
	})
	return true, mmeUEID, generation
}

func stopDedicatedT3485Locked(ue *uecontext.Context, proc *uecontext.DedicatedBearerContext) {
	if ue == nil || proc == nil {
		return
	}
	proc.ActivationTimerActive = false
	proc.ActivationTimerGeneration++
	ue.StopTimer(t3485TimerName(proc.AssignedEBI))
}

func (s *Server) onDedicatedT3485Expiry(mmeUEID uint32, owner *uecontext.Context, key string, ebi uint8, generation uint64) {
	ue, bindingGeneration, release, ok := s.beginTimerUEOperation(mmeUEID, "dedicated-t3485-expiry", func(candidate *uecontext.Context) bool {
		if candidate != owner {
			return false
		}
		tx := candidate.PendingBearerTransactions[key]
		if tx == nil || tx.Kind != bearerTxCreate {
			return false
		}
		proc := tx.Bearers[ebi]
		return proc != nil && proc.ActivationTimerActive && proc.ActivationTimerGeneration == generation &&
			!proc.NASAccepted && !proc.NASRejected
	})
	if !ok {
		return
	}
	defer release()
	var plain []byte
	var terminal bool
	var retries uint8
	var nextGeneration uint64
	s.s1ReplacementMu.Lock()
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	if !indexedOK || indexed != ue || ue.S1BindingGeneration != bindingGeneration || ue.S1ResetPending ||
		ue.S1TerminalRemovalPending || tx == nil || tx.Kind != bearerTxCreate {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	proc := tx.Bearers[ebi]
	if proc == nil || !proc.ActivationTimerActive || proc.ActivationTimerGeneration != generation || proc.NASAccepted || proc.NASRejected {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if proc.ActivationRetryCount >= t3485MaxRetransmits {
		proc.ActivationTimerActive = false
		proc.ActivationTimerGeneration++
		proc.ActivationTimedOut = true
		proc.NASRejected = true
		proc.FailureCause = gtpv2.CauseUEIsNotResponding
		ue.StopTimer(t3485TimerName(ebi))
		terminal = true
	} else if !hasActiveS1BindingLocked(ue) {
		// A timer expiry still advances the bounded procedure when access is
		// absent. Rearming below guarantees the fifth expiry is terminal rather
		// than leaving an active timer owner with no timer.
		proc.ActivationRetryCount++
		proc.ActivationTimerGeneration++
		nextGeneration = proc.ActivationTimerGeneration
		retries = proc.ActivationRetryCount
	} else {
		plain = append([]byte(nil), proc.ActivationPlainNAS...)
		proc.ActivationRetryCount++
		proc.ActivationTimerGeneration++
		nextGeneration = proc.ActivationTimerGeneration
		retries = proc.ActivationRetryCount
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if terminal {
		s.log.Warn("s1ap: T3485 terminal expiry", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.String("transaction_key", key), zap.Uint8("cause", gtpv2.CauseUEIsNotResponding))
		ue.Lock()
		tx = ue.PendingBearerTransactions[key]
		if tx != nil {
			s.maybeCompleteCreateBearerLocked(ue, key, tx)
		}
		ue.Unlock()
		return
	}
	if len(plain) != 0 {
		// A T3485 retransmission is a new protected NAS transmission. The shared
		// helper serialises DL COUNT reservation and exact SCTP confirmation; it
		// deliberately runs without this callback holding the dispatch mutex.
		if err := s.sendProtectedNAS(ue, plain, "Activate Dedicated EPS Bearer Context Request retransmission"); err != nil {
			s.log.Warn("s1ap: T3485 NAS retransmission failed", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Error(err))
		} else {
			s.log.Info("s1ap: T3485 retransmission sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Uint8("retry_count", retries), zap.Uint64("timer_generation", nextGeneration))
		}
	}
	if nextGeneration != 0 {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		tx = ue.PendingBearerTransactions[key]
		if indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID); indexedOK && indexed == ue &&
			ue.S1BindingGeneration == bindingGeneration && !ue.S1ResetPending && !ue.S1TerminalRemovalPending &&
			tx != nil && tx.Kind == bearerTxCreate {
			proc = tx.Bearers[ebi]
			if proc != nil && proc.ActivationTimerActive && proc.ActivationTimerGeneration == nextGeneration &&
				!proc.NASAccepted && !proc.NASRejected {
				ue.StartTimer(t3485TimerName(ebi), t3485Duration, func() {
					s.onDedicatedT3485Expiry(mmeUEID, owner, key, ebi, nextGeneration)
				})
			}
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
	}
}

func (s *Server) startDefaultT3485(ue *uecontext.Context, ebi uint8, protected []byte) {
	if ue == nil || len(protected) == 0 {
		return
	}
	ue.Lock()
	started, mmeUEID, generation := s.startDefaultT3485Locked(ue, ebi, protected)
	ue.Unlock()
	if started {
		s.log.Info("s1ap: T3485 started", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Uint64("timer_generation", generation), zap.Uint8("retry_count", 0))
	}
}

func (s *Server) startDefaultT3485Locked(ue *uecontext.Context, ebi uint8, protected []byte) (bool, uint32, uint64) {
	pdn := findPDNByLinkedEBILocked(ue, ebi)
	if pdn == nil || pdn.NASAccepted || pdn.ActivationTimerActive {
		return false, 0, 0
	}
	pdn.ActivationNAS = append([]byte(nil), protected...)
	pdn.ActivationRetryCount = 0
	pdn.ActivationTimedOut = false
	pdn.ActivationTimerGeneration++
	pdn.ActivationTimerActive = true
	generation := pdn.ActivationTimerGeneration
	mmeUEID := ue.MMEUES1APID
	ue.StartTimer(t3485TimerName(ebi), t3485Duration, func() { s.onDefaultT3485Expiry(mmeUEID, ue, ebi, generation) })
	return true, mmeUEID, generation
}

// commitInitialERABActivationTimersLocked atomically publishes the T3485
// owners after the E-RAB Setup PDU has a confirmed exact-association receipt.
// The caller owns ue.Lock(). A NAS response which raced ahead of this commit
// wins by setting NASAccepted/NASRejected, in which case no timer is armed.
func (s *Server) commitInitialERABActivationTimersLocked(ue *uecontext.Context, transactionID string, ebis []uint8, protected [][]byte) error {
	if len(ebis) != len(protected) {
		return fmt.Errorf("E-RAB activation receipt has %d EBIs and %d NAS PDUs", len(ebis), len(protected))
	}
	key, tx := findPendingBearerTransactionByIDLocked(ue, transactionID)
	for i, ebi := range ebis {
		if pdn := findPDNByLinkedEBILocked(ue, ebi); pdn != nil {
			pdn.ActivationNAS = append([]byte(nil), protected[i]...)
			if !pdn.NASAccepted {
				s.startDefaultT3485Locked(ue, ebi, protected[i])
			}
			continue
		}
		if tx == nil || tx.Kind != bearerTxCreate {
			return fmt.Errorf("E-RAB activation EBI %d has no exact Create Bearer owner", ebi)
		}
		bearer := tx.Bearers[ebi]
		if bearer == nil {
			return fmt.Errorf("E-RAB activation EBI %d absent from transaction %q", ebi, transactionID)
		}
		bearer.ActivationNAS = append([]byte(nil), protected[i]...)
		if !bearer.NASAccepted && !bearer.NASRejected {
			s.startDedicatedT3485Locked(ue, key, ebi, protected[i])
		}
		bearer.State = "nas-sent"
	}
	if tx != nil && tx.Kind == bearerTxCreate {
		tx.CreateState = uecontext.CreateBearerWaitingResults
		tx.State = string(tx.CreateState)
	}
	return nil
}

func stopDefaultT3485Locked(ue *uecontext.Context, pdn *uecontext.PDNContext) {
	if ue == nil || pdn == nil {
		return
	}
	pdn.ActivationTimerActive = false
	pdn.ActivationTimerGeneration++
	ue.StopTimer(t3485TimerName(pdn.DefaultEBI))
}

func (s *Server) onDefaultT3485Expiry(mmeUEID uint32, owner *uecontext.Context, ebi uint8, generation uint64) {
	ue, bindingGeneration, release, ok := s.beginTimerUEOperation(mmeUEID, "default-t3485-expiry", func(candidate *uecontext.Context) bool {
		if candidate != owner {
			return false
		}
		pdn := findPDNByLinkedEBILocked(candidate, ebi)
		return pdn != nil && pdn.ActivationTimerActive && pdn.ActivationTimerGeneration == generation && !pdn.NASAccepted
	})
	if !ok {
		return
	}
	defer release()
	var plain []byte
	var terminal bool
	var retries uint8
	var nextGeneration uint64
	s.s1ReplacementMu.Lock()
	ue.Lock()
	pdn := findPDNByLinkedEBILocked(ue, ebi)
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	if !indexedOK || indexed != ue || ue.S1BindingGeneration != bindingGeneration || ue.S1ResetPending ||
		ue.S1TerminalRemovalPending || pdn == nil || !pdn.ActivationTimerActive ||
		pdn.ActivationTimerGeneration != generation || pdn.NASAccepted {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return
	}
	if pdn.ActivationRetryCount >= t3485MaxRetransmits {
		stopDefaultT3485Locked(ue, pdn)
		pdn.ActivationTimedOut = true
		pdn.State = "activation-timeout"
		terminal = true
	} else if !hasActiveS1BindingLocked(ue) {
		// Keep the bounded procedure alive while access is absent. This expiry
		// counts as one retry opportunity and the fifth expiry remains terminal.
		pdn.ActivationRetryCount++
		retries = pdn.ActivationRetryCount
		pdn.ActivationTimerGeneration++
		nextGeneration = pdn.ActivationTimerGeneration
	} else {
		plain = append([]byte(nil), pdn.ActivationPlainNAS...)
		pdn.ActivationRetryCount++
		retries = pdn.ActivationRetryCount
		pdn.ActivationTimerGeneration++
		nextGeneration = pdn.ActivationTimerGeneration
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if terminal {
		s.log.Warn("s1ap: default bearer T3485 terminal expiry", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Uint8("cause", gtpv2.CauseUEIsNotResponding))
		s.failLinkedCreateBearerTransactions(ue, ebi, gtpv2.CauseUEIsNotResponding)
		s.sendDeleteSessionForPDN(ue, ebi, s.log)
		return
	}
	if len(plain) != 0 {
		// A retransmission is the same ESM procedure, but a new protected NAS
		// transmission with the current DL NAS COUNT.
		if err := s.sendProtectedNAS(ue, plain, "Activate Default EPS Bearer Context Request retransmission"); err != nil {
			s.log.Warn("s1ap: default T3485 NAS reprotection failed", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Error(err))
		} else {
			s.log.Info("s1ap: default T3485 retransmission sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint8("ebi", ebi), zap.Uint8("retry_count", retries), zap.Uint64("timer_generation", nextGeneration))
		}
	}
	if nextGeneration != 0 {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		pdn = findPDNByLinkedEBILocked(ue, ebi)
		indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
		if indexedOK && indexed == ue && ue.S1BindingGeneration == bindingGeneration &&
			!ue.S1ResetPending && !ue.S1TerminalRemovalPending && pdn != nil &&
			pdn.ActivationTimerActive && pdn.ActivationTimerGeneration == nextGeneration && !pdn.NASAccepted {
			ue.StartTimer(t3485TimerName(ebi), t3485Duration, func() {
				s.onDefaultT3485Expiry(mmeUEID, owner, ebi, nextGeneration)
			})
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
	}
}

func (s *Server) failLinkedCreateBearerTransactions(ue *uecontext.Context, linkedEBI uint8, cause uint8) {
	ue.Lock()
	keys := make([]string, 0)
	for key, tx := range ue.PendingBearerTransactions {
		if tx != nil && tx.Kind == bearerTxCreate && tx.LinkedEBI == linkedEBI {
			keys = append(keys, key)
		}
	}
	ue.Unlock()
	for _, key := range keys {
		s.failCreateBearerTransaction(ue, key, cause)
	}
}

func imsActivationCompleteLocked(pdn *uecontext.PDNContext) bool {
	return pdn.NASAccepted && !pdn.ActivationTimerActive &&
		pdn.SGWC_TEID != 0 && pdn.NetworkBearerSessionGeneration != 0 &&
		pdn.LastSuccessfulS11Procedure == "modify-bearer-response"
}

// terminateIncompleteIMSActivationForS1Release is used only when S1 access is
// being released while IMS default activation is incomplete. This MME does not
// page to continue T3485 delivery after release, so retaining an activation
// with stopped timers would strand both ESM and Create Bearer state.
func (s *Server) terminateIncompleteIMSActivationForS1Release(ue *uecontext.Context) bool {
	if ue == nil {
		return false
	}
	ue.Lock()
	var linkedEBI uint8
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.APN != "ims" {
			continue
		}
		// Release Access Bearers deliberately clears ERABEstablished and the
		// access-scoped ModifyBearerAccepted flag before Release Complete.  Do
		// not use either flag to decide whether the default-bearer activation
		// itself completed: doing so deletes every healthy IMS PDN when the UE
		// first becomes ECM-IDLE.  NAS acceptance plus a published S11 owner and
		// a successful MBR are durable completion evidence across access release.
		if !imsActivationCompleteLocked(pdn) {
			linkedEBI = pdn.DefaultEBI
			stopDefaultT3485Locked(ue, pdn)
			pdn.State = "activation-release-cleanup"
			break
		}
	}
	if linkedEBI == 0 {
		ue.Unlock()
		return false
	}
	keys := make([]string, 0)
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.Kind != bearerTxCreate || tx.LinkedEBI != linkedEBI {
			continue
		}
		for _, proc := range tx.Bearers {
			stopDedicatedT3485Locked(ue, proc)
		}
		keys = append(keys, key)
	}
	for id, procedure := range ue.PendingERABProcedures {
		if _, expected := procedure.ExpectedEBIs[linkedEBI]; expected {
			delete(ue.PendingERABProcedures, id)
		}
	}
	ue.Unlock()

	for _, key := range keys {
		s.failCreateBearerTransaction(ue, key, gtpv2.CauseUEIsNotResponding)
	}
	s.sendDeleteSessionForPDN(ue, linkedEBI, s.log)
	s.log.Warn("s1ap: incomplete IMS activation terminated on S1 release", zap.Uint8("linked_ebi", linkedEBI), zap.Int("failed_create_bearers", len(keys)), zap.Uint8("cause", gtpv2.CauseUEIsNotResponding))
	return true
}
