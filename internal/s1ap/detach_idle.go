// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"fmt"

	"go.uber.org/zap"

	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

func (s *Server) handleInitialUEDetach(
	tempUE *uecontext.Context,
	mmec uint8, mtmsi uint32, stmsiRaw []byte, stmsiPresent bool,
	tai *ies.TAI, nasPDU []byte,
) {
	tempUE.Lock()
	enbUEID := tempUE.ENBS1APID
	enbAddr := tempUE.ENBGlobalID
	associationEpoch := tempUE.S1AssociationEpoch
	tempMmeUEID := tempUE.MMEUES1APID
	tempUE.Unlock()

	log := s.log.With(
		zap.String("remote", enbAddr),
		zap.String("procedure", "Detach"),
		zap.Uint32("tmp_mme_ue_id", tempMmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)
	log.Info("s1ap: InitialUE Detach Request received",
		zap.String("nas_hex", hex.EncodeToString(nasPDU)),
		zap.String("stmsi_raw", hex.EncodeToString(stmsiRaw)),
		zap.Bool("stmsi_present", stmsiPresent),
		zap.Uint8("decoded_mmec", mmec),
		zap.Uint32("decoded_mtmsi", mtmsi),
		zap.String("decoded_mtmsi_hex", fmt.Sprintf("0x%08x", mtmsi)))

	fail := func(msg string, fields ...zap.Field) {
		log.Warn(msg, fields...)
		s.releaseTemporaryInitialUE(tempUE, enbAddr, associationEpoch, tempMmeUEID, enbUEID)
	}

	if !stmsiPresent {
		fail("s1ap: InitialUE Detach: no S-TMSI in Initial UE Message")
		return
	}

	realUE, gutiStr, ok := s.lookupUEBySTMSI(mmec, mtmsi)
	if !ok {
		fail("s1ap: InitialUE Detach: GUTI not found",
			zap.String("lookup_guti", gutiStr),
			zap.Uint8("mmec", mmec),
			zap.Uint32("mtmsi", mtmsi),
			zap.String("mtmsi_hex", fmt.Sprintf("0x%08x", mtmsi)))
		return
	}
	operationLifetime, ok := s.ueManager.AcquireOperationLifetime(realUE)
	if !ok {
		fail("s1ap: InitialUE Detach: authoritative context is being removed")
		return
	}
	lifetimeTransferred := false
	defer func() {
		if !lifetimeTransferred {
			operationLifetime.Release()
		}
	}()

	realUE.Lock()
	intAlg := realUE.IntAlg
	encAlg := realUE.EncAlg
	knasInt := append([]byte(nil), realUE.KNASint...)
	knasEnc := append([]byte(nil), realUE.KNASenc...)
	storedULCount := uint32(realUE.ULNASCount)
	emmState := realUE.EMMState
	realMmeUEID := realUE.MMEUES1APID
	imsi := realUE.IMSI
	expectedBindingGeneration := realUE.S1BindingGeneration
	realUE.Unlock()

	log = log.With(zap.Uint32("mme_ue_id", realMmeUEID), zap.String("imsi", imsi))
	log.Info("s1ap: InitialUE Detach lookup result",
		zap.String("lookup_result", "hit"),
		zap.String("lookup_guti", gutiStr),
		zap.Stringer("emm_state", emmState),
		zap.Uint32("stored_ul_nas_count", storedULCount))

	if emmState != emm.StateRegistered {
		fail("s1ap: InitialUE Detach: UE not in Registered state",
			zap.Stringer("state", emmState),
			zap.String("lookup_guti", gutiStr))
		return
	}

	reconstructedCount, seq, countErr := reconstructFullULNASCount(nasPDU, storedULCount)
	if countErr != nil {
		fail("s1ap: InitialUE Detach: cannot reconstruct NAS COUNT", zap.Error(countErr))
		return
	}

	result, err := nas.Decode(nasPDU, intAlg, encAlg, knasInt, knasEnc, reconstructedCount)
	if err != nil {
		fail("s1ap: InitialUE Detach: NAS security verification failed",
			zap.Uint32("stored_ul_nas_count", storedULCount),
			zap.Uint32("reconstructed_ul_nas_count", reconstructedCount),
			zap.Uint8("nas_sequence_number", seq),
			zap.Error(err))
		return
	}
	if result.SecHeaderType == emm.SecurityHeaderPlain {
		fail("s1ap: InitialUE Detach: refusing plain Detach Request for registered UE with known context",
			zap.Uint32("stored_ul_nas_count", storedULCount))
		return
	}
	if result.PD != emm.PDEPSMobilityMgmt || result.MsgType != emm.MsgDetachRequest {
		fail("s1ap: InitialUE Detach: decoded NAS is not Detach Request",
			zap.Uint8("pd", result.PD),
			zap.Uint8("msg_type", result.MsgType))
		return
	}
	if s.afterInitialUEDetachAuthenticated != nil {
		s.afterInitialUEDetachAuthenticated(realUE, tempUE, operationLifetime)
	}

	// The security check above owns no S1 state. Only now, after authentication,
	// atomically transfer the exact temporary association tuple to the retained
	// UE. A connected/releasing old tuple, Reset, replacement, handover, DDN or
	// another admitted callback is a break-before-make collision: release only
	// the temporary tuple and leave the retained UE byte-for-byte authoritative.
	unlockTuple, tupleErr := s.lockS1TupleMutation(realUE, enbAddr, associationEpoch, enbUEID)
	if tupleErr != nil {
		fail("s1ap: InitialUE Detach: tuple publication blocked by exact Reset reservation", zap.Error(tupleErr))
		return
	}
	// Total publication lock order is tuple mutation -> per-UE dispatch ->
	// replacement -> UE. Reset lookup holds only tuple mutation -> UE, while
	// PathSwitch/Handover/replacement commits use tuple mutation ->
	// replacement -> UE. Never acquire the tuple mutex beneath replacementMu.
	realUE.S1ProcedureDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	realUE.Lock()
	realOwner, realOwnerOK := s.ueManager.GetByMMEID(realMmeUEID)
	tempOwner, tempOwnerOK := s.ueManager.GetByMMEID(tempMmeUEID)
	admitted := realOwnerOK && realOwner == realUE && tempOwnerOK && tempOwner == tempUE &&
		operationLifetime.Valid() && realUE.S1BindingGeneration == expectedBindingGeneration &&
		realUE.EMMState == emm.StateRegistered && realUE.ECMState == emm.ECMIdle &&
		realUE.S1BindingState != uecontext.S1BindingActive && !realUE.S1ReleasePending &&
		len(realUE.ObsoleteS1Releases) == 0 && s.s1Replacements[realUE] == nil &&
		!realUE.S1ResetPending && !realUE.S1TerminalRemovalPending &&
		!realUE.S1InitialUEOwnerPending && realUE.S1AssociationOperations == 0 && realUE.S1DDNDispatchOperations == 0 &&
		realUE.HOState == uecontext.HOStateNone && !realUE.S1PathSwitchPending
	if !admitted {
		realUE.Unlock()
		s.s1ReplacementMu.Unlock()
		realUE.S1ProcedureDispatchMu.Unlock()
		unlockTuple()
		fail("s1ap: InitialUE Detach: retained S1 owner is not idle and stable",
			zap.Uint64("expected_binding_generation", expectedBindingGeneration))
		return
	}
	if realUE.GenericPagingActive {
		realUE.PagingGeneration++
		realUE.GenericPagingActive = false
		realUE.PagingAttempts = 0
		realUE.StopTimer(uecontext.TimerT3413)
	}
	realUE.ENBS1APID = enbUEID
	realUE.ENBGlobalID = enbAddr
	realUE.S1AssociationEpoch = associationEpoch
	realUE.S1BindingGeneration++
	realUE.S1BindingState = uecontext.S1BindingActive
	if tai != nil {
		realUE.TAI = emmTAIFromS1AP(tai)
	}
	realUE.ULNASCount = security.NASCount(reconstructedCount)
	realUE.SetECMState(emm.ECMConnected)
	realUE.S1AssociationOperations++
	realUE.S1InitialUEOwnerPending = true
	realUE.Unlock()
	s.s1ReplacementMu.Unlock()
	realUE.S1ProcedureDispatchMu.Unlock()
	unlockTuple()
	lifetimeTransferred = true
	defer s.finishInitialUEOwnerOperationWithLifetime(realUE, operationLifetime)

	s.removeUEContext(tempUE)
	if err := s.processDetach(realUE, result.Inner, log); err != nil {
		log.Error("s1ap: InitialUE Detach: processing failed", zap.Error(err))
	}
}

// releaseTemporaryInitialUEDetach contains every failed InitialUE Detach by
// releasing exactly the temporary MME/eNB tuple on the immutable association
// epoch. It never addresses, releases, or mutates the retained subscriber UE.
func (s *Server) releaseTemporaryInitialUE(tempUE *uecontext.Context, remote string, epoch uint64, mmeUEID, enbUEID uint32) {
	if remote != "" {
		if err := s.sendTemporaryInitialUEReleaseConfirmed(tempUE, remote, epoch, mmeUEID, enbUEID); err != nil {
			s.log.Warn("s1ap: InitialUE temporary release failed",
				zap.String("remote", remote), zap.Uint64("association_epoch", epoch),
				zap.Uint32("tmp_mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbUEID), zap.Error(err))
		}
	}
	s.removeUEContext(tempUE)
}

func (s *Server) sendTemporaryInitialUEReleaseConfirmed(tempUE *uecontext.Context, remote string, epoch uint64, mmeUEID, enbUEID uint32) error {
	key, token, alreadyReleased, err := s.reserveTemporaryS1ReleaseTuple(remote, epoch, mmeUEID, enbUEID)
	if err != nil || alreadyReleased {
		return err
	}
	// The reservation is visible before local deletion, so Reset either owns
	// the still-live tuple or cancels/joins this release. Once reserved, retire
	// the allocation-only Context before wire admission; an admitted release's
	// done channel can therefore never let Reset Ack overtake local ID cleanup.
	if tempUE != nil {
		s.removeUEContext(tempUE)
	}
	err = s.sendUEContextReleaseCommandCauseWithSender(remote, mmeUEID, enbUEID, ies.CauseGroupNAS, 0,
		func(target string, msg []byte) error {
			return s.sendToAssociationConfirmedWithAdmissionAndCommit(target, epoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
				return s.admitTemporaryS1ReleaseTuple(key, mmeUEID, token)
			}, func() error {
				if s.beforeTemporaryReleaseTombstoneCommit != nil {
					s.beforeTemporaryReleaseTombstoneCommit(remote, epoch, mmeUEID, enbUEID)
				}
				if !s.settleTemporaryS1ReleaseTuple(key, mmeUEID, token, true) {
					return fmt.Errorf("temporary S1 release owner lost before receipt commit")
				}
				return nil
			})
		})
	if err == nil {
		return nil
	}
	admitted, classified := associationWriteOutcome(err)
	// An admitted write or legacy unclassified synchronous failure may have
	// reached the peer; retain the exact tombstone. Only a typed pre-admission
	// rejection proves cancellation is safe.
	tombstone := !classified || admitted
	s.settleTemporaryS1ReleaseTuple(key, mmeUEID, token, tombstone)
	return err
}

func (s *Server) recordReleasedTemporaryS1Tuple(remote string, epoch uint64, mmeUEID, enbUEID uint32) {
	if remote == "" {
		return
	}
	s.s1TupleMutationMu.Lock()
	s.recordReleasedTemporaryS1TupleLocked(remote, epoch, mmeUEID, enbUEID)
	s.s1TupleMutationMu.Unlock()
}

// recordReleasedTemporaryS1TupleLocked publishes a low-cardinality exact
// association-epoch tombstone while the caller holds s1TupleMutationMu.
func (s *Server) recordReleasedTemporaryS1TupleLocked(remote string, epoch uint64, mmeUEID, enbUEID uint32) {
	if remote == "" {
		return
	}
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbUEID}
	if s.releasedTemporaryS1Tuples == nil {
		s.releasedTemporaryS1Tuples = make(map[releasedTemporaryS1Key]map[uint32]struct{})
	}
	owners := s.releasedTemporaryS1Tuples[key]
	if owners == nil {
		owners = make(map[uint32]struct{})
		s.releasedTemporaryS1Tuples[key] = owners
	}
	if _, exists := owners[mmeUEID]; !exists {
		owners[mmeUEID] = struct{}{}
		s.bumpS1TupleInvariantGenerationLocked()
	}
}

// reserveTemporaryS1ReleaseTuple fences reuse of the exact wire tuple before
// the Release Command enters the SCTP FIFO. A successful receipt converts the
// reservation to a tombstone in the association lifecycle commit; a proved
// pre-admission failure cancels it. An admitted/ambiguous failure also becomes
// a tombstone because the peer may already have acted on the command.
func (s *Server) reserveTemporaryS1ReleaseTuple(remote string, epoch uint64, mmeUEID, enbUEID uint32) (releasedTemporaryS1Key, uint64, bool, error) {
	return s.reserveS1ReleaseWrite(remote, epoch, mmeUEID, enbUEID, false)
}

func (s *Server) reserveS1ReleaseWrite(remote string, epoch uint64, mmeUEID, enbUEID uint32, obsoleteSource bool) (releasedTemporaryS1Key, uint64, bool, error) {
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbUEID}
	if remote == "" {
		return key, 0, false, fmt.Errorf("temporary S1 release requires a remote association")
	}
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	if _, released := s.releasedTemporaryS1Tuples[key][mmeUEID]; released {
		return key, 0, true, nil
	}
	if s.s1AssociationResetAdmissions[s1AssociationKey{Remote: remote, Epoch: epoch}] != nil {
		return key, 0, false, fmt.Errorf("temporary S1 release conflicts with association Reset admission remote=%q epoch=%d", remote, epoch)
	}
	if resetOwner := s.s1TupleResetReservations[key]; resetOwner != nil {
		return key, 0, false, fmt.Errorf("temporary S1 release conflicts with ordered Reset reservation remote=%q epoch=%d enb=%d", remote, epoch, enbUEID)
	}
	if owners := s.temporaryS1ReleaseReservations[key]; len(owners) != 0 {
		return key, 0, false, fmt.Errorf("temporary S1 release tuple already reserved remote=%q epoch=%d enb=%d", remote, epoch, enbUEID)
	}
	s.nextTemporaryS1ReleaseToken++
	if s.nextTemporaryS1ReleaseToken == 0 {
		s.nextTemporaryS1ReleaseToken++
	}
	if s.temporaryS1ReleaseReservations == nil {
		s.temporaryS1ReleaseReservations = make(map[releasedTemporaryS1Key]map[uint32]*temporaryS1ReleaseOwner)
	}
	s.temporaryS1ReleaseReservations[key] = map[uint32]*temporaryS1ReleaseOwner{mmeUEID: {
		token: s.nextTemporaryS1ReleaseToken, mmeUEID: mmeUEID, obsoleteSource: obsoleteSource, done: make(chan struct{}),
	}}
	s.bumpS1TupleInvariantGenerationLocked()
	return key, s.nextTemporaryS1ReleaseToken, false, nil
}

func (s *Server) admitTemporaryS1ReleaseTuple(key releasedTemporaryS1Key, mmeUEID uint32, token uint64) error {
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	owner := s.temporaryS1ReleaseReservations[key][mmeUEID]
	if owner == nil || owner.token != token {
		return fmt.Errorf("temporary S1 release reservation cancelled before wire admission")
	}
	if owner.cancelled {
		return fmt.Errorf("temporary S1 release cancelled by ordered Reset before wire admission")
	}
	if s.s1AssociationResetAdmissions[s1AssociationKey{Remote: key.Remote, Epoch: key.Epoch}] != nil {
		return fmt.Errorf("temporary S1 release lost ordering to association Reset before wire admission")
	}
	if s.s1TupleResetReservations[key] != nil {
		return fmt.Errorf("temporary S1 release lost ordering to Reset before wire admission")
	}
	owner.admitted = true
	s.bumpS1TupleInvariantGenerationLocked()
	return nil
}

func (s *Server) settleTemporaryS1ReleaseTuple(key releasedTemporaryS1Key, mmeUEID uint32, token uint64, tombstone bool) bool {
	if token == 0 {
		return false
	}
	s.s1TupleMutationMu.Lock()
	defer s.s1TupleMutationMu.Unlock()
	owners := s.temporaryS1ReleaseReservations[key]
	owner := owners[mmeUEID]
	if owners == nil || owner == nil || owner.token != token {
		return false
	}
	delete(owners, mmeUEID)
	if len(owners) == 0 {
		delete(s.temporaryS1ReleaseReservations, key)
	}
	s.bumpS1TupleInvariantGenerationLocked()
	if tombstone {
		s.recordReleasedTemporaryS1TupleLocked(key.Remote, key.Epoch, mmeUEID, key.ENBID)
	}
	close(owner.done)
	return true
}

func (s *Server) releasedTemporaryS1TupleCount(remote string, epoch uint64, enbUEID uint32) int {
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbUEID}
	s.s1TupleMutationMu.Lock()
	count := len(s.releasedTemporaryS1Tuples[key])
	s.s1TupleMutationMu.Unlock()
	return count
}

func (s *Server) isReleasedTemporaryS1Tuple(remote string, epoch uint64, mmeUEID, enbUEID uint32) bool {
	key := releasedTemporaryS1Key{Remote: remote, Epoch: epoch, ENBID: enbUEID}
	s.s1TupleMutationMu.Lock()
	ok := s.isReleasedTemporaryS1TupleLocked(key, mmeUEID)
	s.s1TupleMutationMu.Unlock()
	return ok
}

func (s *Server) isReleasedTemporaryS1TupleLocked(key releasedTemporaryS1Key, mmeUEID uint32) bool {
	if _, ok := s.releasedTemporaryS1Tuples[key][mmeUEID]; ok {
		return true
	}
	owner := s.temporaryS1ReleaseReservations[key][mmeUEID]
	return owner != nil && owner.admitted && !owner.obsoleteSource
}

func (s *Server) lookupUEBySTMSI(mmec uint8, mtmsi uint32) (*uecontext.Context, string, bool) {
	plmn, err := security.EncodePLMN(s.nfCfg.MCC, s.nfCfg.MNC)
	if err != nil {
		return nil, "", false
	}
	lookupGUTI := &emm.GUTI{
		MMEGI: s.nfCfg.MMEGI,
		MMEC:  mmec,
		MTMSI: mtmsi,
	}
	copy(lookupGUTI.PLMN[:], plmn)
	gutiStr := uecontext.SerialiseGUTI(lookupGUTI)
	ue, ok := s.ueManager.GetByGUTI(gutiStr)
	return ue, gutiStr, ok
}

func reconstructFullULNASCount(nasPDU []byte, stored uint32) (uint32, uint8, error) {
	secHdr, _, err := emm.DecodeSecurityHeader(nasPDU)
	if err != nil {
		return 0, 0, err
	}
	if secHdr == emm.SecurityHeaderPlain {
		return stored, 0, nil
	}
	if len(nasPDU) < 6 {
		return 0, 0, fmt.Errorf("security-protected NAS too short: %d", len(nasPDU))
	}
	seq := nasPDU[5]
	count := (stored & 0xffffff00) | uint32(seq)
	if count < stored {
		count += 0x100
	}
	return count, seq, nil
}
