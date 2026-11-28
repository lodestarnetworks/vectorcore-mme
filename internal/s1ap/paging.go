// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	maxPagingAttempts uint8         = 2
	t3413Duration     time.Duration = 6 * time.Second
)

type pagingTarget struct {
	Remote           string
	AssociationEpoch uint64
}

// pagingIdentity is copied while the exact page-cycle owner is published.
// Encoding and network I/O never dereference a mutable UE context.
type pagingIdentity struct {
	IMSI     string
	MMEUEID  uint32
	GUTI     emm.GUTI
	TAI      emm.TAI
	CNDomain uint8
}

// Sentinel errors returned by PageUE (also used as HTTP response bodies via Error()).
var (
	ErrUnknownIMSI      = errors.New("IMSI not found")
	ErrNotRegistered    = errors.New("UE not in EMM-REGISTERED state")
	ErrAlreadyConnected = errors.New("UE is already ECM-CONNECTED")
	ErrAlreadyPaging    = errors.New("paging already in progress")
	ErrNoPagingIdentity = errors.New("UE has no valid paging identity")
	ErrNoPagingTAI      = errors.New("UE has no valid paging TAI")
	ErrNoENB            = errors.New("no eNB available to page")
)

// PageUE implements api.Pager. It validates the UE state, selects target eNBs,
// sends S1AP Paging with CN Domain=PS, and starts T3413 with retry logic.
func (s *Server) PageUE(imsi string) error {
	return s.pageUEWithCNDomain(imsi, 0)
}

// PageUEForCSFB pages a UE for a VLR-originated CS Fallback (SGsAP-PAGING-
// REQUEST), sending CN Domain=CS so the UE responds with an Extended
// Service Request (mobile terminating CS fallback) rather than a plain
// Service Request. It shares PageUE's T3413 retry machinery; callers must
// set ue.SGsPendingPaging before calling so the pending paging survives
// retries.
func (s *Server) PageUEForCSFB(imsi string) error {
	return s.pageUEWithCNDomain(imsi, 1)
}

func (s *Server) pageUEWithCNDomain(imsi string, cnDomain uint8) error {
	ue, ok := s.ueManager.GetByIMSI(imsi)
	if !ok {
		metrics.PagingTotal.WithLabelValues("unknown_imsi").Inc()
		return ErrUnknownIMSI
	}
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		metrics.PagingTotal.WithLabelValues("unknown_imsi").Inc()
		return ErrUnknownIMSI
	}
	defer lifetime.Release()
	if s.afterGenericPagingLifetimeAcquire != nil {
		s.afterGenericPagingLifetimeAcquire(ue, lifetime)
	}

	// Publish one immutable page-cycle generation while serialised with Reset,
	// authenticated InitialUE ownership, and BBM reservation.  No network I/O
	// is performed under replacementMu or the Context lock.
	ue.S1ProcedureDispatchMu.Lock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	emmState := ue.EMMState
	ecmState := ue.ECMState
	var identity pagingIdentity
	if ue.TAI != nil {
		identity.TAI = *ue.TAI
	}
	if ue.GUTI != nil {
		identity.GUTI = *ue.GUTI
	}
	identity.IMSI = ue.IMSI
	identity.MMEUEID = ue.MMEUES1APID
	identity.CNDomain = cnDomain
	var reject error
	switch {
	case !ownerOK || owner != ue || !lifetime.Valid():
		reject = ErrUnknownIMSI
	case s.s1Replacements[ue] != nil || ue.S1ResetPending || ue.S1TerminalRemovalPending ||
		ue.S1InitialUEOwnerPending || ue.S1PathSwitchPending || ue.HOState != uecontext.HOStateNone:
		reject = ErrAlreadyConnected
	case emmState != emm.StateRegistered:
		reject = ErrNotRegistered
	case ecmState != emm.ECMIdle:
		reject = ErrAlreadyConnected
	case ue.GUTI == nil:
		reject = ErrNoPagingIdentity
	case ue.TAI == nil:
		reject = ErrNoPagingTAI
	case ue.PagingAttempts > 0:
		reject = ErrAlreadyPaging
	case ue.PagingGeneration == ^uint64(0):
		reject = ErrAlreadyPaging
	default:
		ue.PagingGeneration++
		ue.GenericPagingActive = true
		ue.PagingAttempts = 1
		ue.PagingCNDomain = cnDomain
	}
	generation := ue.PagingGeneration
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	ue.S1ProcedureDispatchMu.Unlock()
	if reject != nil {
		switch reject {
		case ErrNotRegistered:
			metrics.PagingTotal.WithLabelValues("not_registered").Inc()
		case ErrAlreadyConnected:
			metrics.PagingTotal.WithLabelValues("not_idle").Inc()
		case ErrNoPagingIdentity:
			metrics.PagingTotal.WithLabelValues("no_identity").Inc()
		case ErrNoPagingTAI:
			metrics.PagingTotal.WithLabelValues("no_tai").Inc()
		case ErrUnknownIMSI:
			metrics.PagingTotal.WithLabelValues("unknown_imsi").Inc()
		}
		return reject
	}
	if s.afterGenericPagingDispatchAdmitted != nil {
		s.afterGenericPagingDispatchAdmitted(ue, generation, 1)
	}

	targets := s.findENBsForTAI(&identity.TAI)

	log := s.log.With(
		zap.String("imsi", imsi),
		zap.String("procedure", "Paging"),
		zap.Uint8("cn_domain", cnDomain),
	)
	log = log.With(zap.Uint8("mmec", identity.GUTI.MMEC), zap.Uint32("mtmsi", identity.GUTI.MTMSI))
	log = log.With(zap.Uint16("tac", identity.TAI.TAC))

	// Revalidate after target selection at the final dispatch ordering point.
	// A Reset/SR/TAU/BBM winner in the preceding gap invalidates this exact
	// generation and therefore produces no stale Paging PDU.
	ue.S1ProcedureDispatchMu.Lock()
	if !s.genericPagingDispatchCurrent(ue, lifetime, generation, 1) {
		ue.S1ProcedureDispatchMu.Unlock()
		return nil
	}
	log.Info("s1ap: Paging UE", zap.Int("enb_count", len(targets)), zap.Uint8("attempt", 1), zap.Uint64("paging_generation", generation))
	sent := 0
	for _, target := range targets {
		if err := s.sendPaging(target, identity, log); err == nil {
			sent++
		}
	}
	ue.S1ProcedureDispatchMu.Unlock()
	if sent == 0 {
		s.clearGenericPagingCycle(ue, generation)
		metrics.PagingTotal.WithLabelValues("no_enb").Inc()
		return ErrNoENB
	}
	metrics.PagingTotal.WithLabelValues("sent").Inc()
	if s.beforeGenericPagingTimerArm != nil {
		s.beforeGenericPagingTimerArm(ue, generation, 1)
	}
	ue.S1ProcedureDispatchMu.Lock()
	if s.genericPagingDispatchCurrent(ue, lifetime, generation, 1) {
		s.startPagingTimer(ue, generation, 1, log)
	}
	ue.S1ProcedureDispatchMu.Unlock()
	return nil
}

// genericPagingDispatchCurrent is called with S1ProcedureDispatchMu held. It
// takes the published replacementMu -> Context lock order only for the final
// no-I/O ownership check.
func (s *Server) genericPagingDispatchCurrent(ue *uecontext.Context, lifetime *uecontext.LifetimeLease, generation uint64, attempt uint8) bool {
	if ue == nil || lifetime == nil {
		return false
	}
	s.s1ReplacementMu.Lock()
	ue.Lock()
	owner, ownerOK := s.ueManager.GetByMMEID(ue.MMEUES1APID)
	valid := ownerOK && owner == ue && lifetime.Valid() && s.s1Replacements[ue] == nil &&
		!ue.S1ResetPending && !ue.S1TerminalRemovalPending && !ue.S1InitialUEOwnerPending &&
		!ue.S1PathSwitchPending && ue.HOState == uecontext.HOStateNone &&
		ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle &&
		generation != 0 && ue.PagingGeneration == generation && ue.PagingAttempts == attempt &&
		ue.GenericPagingActive
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	return valid
}

func (s *Server) clearGenericPagingCycle(ue *uecontext.Context, generation uint64) {
	if ue == nil {
		return
	}
	ue.S1ProcedureDispatchMu.Lock()
	ue.Lock()
	if generation != 0 && ue.PagingGeneration == generation && ue.GenericPagingActive {
		ue.PagingAttempts = 0
		ue.GenericPagingActive = false
		ue.StopTimer(uecontext.TimerT3413)
	}
	ue.Unlock()
	ue.S1ProcedureDispatchMu.Unlock()
}

// findENBsForTAI returns immutable association-scoped targets whose
// SupportedTAs include the given TAI. Carrying the selected epoch through the
// write prevents a same-address reconnect from receiving an old page.
// Falls back to all connected eNBs if no match is found.
func (s *Server) findENBsForTAI(tai *emm.TAI) []pagingTarget {
	if tai == nil {
		return s.allENBTargets()
	}

	var matched []pagingTarget
	ueMCC, ueMNC, validPLMN := decodePagingPLMN(tai.PLMN)
	if !validPLMN {
		return nil
	}
	s.enbs.Range(func(key, val any) bool {
		enb := val.(*ENBContext)
		enb.mu.Lock()
		defer enb.mu.Unlock()
		for _, sta := range effectiveRoutingTAs(enb) {
			if sta.TAC != tai.TAC {
				continue
			}
			for _, bp := range sta.BroadcastPLMNs {
				if bp.MCC == ueMCC && bp.MNC == ueMNC {
					matched = append(matched, pagingTarget{Remote: enb.RemoteAddr, AssociationEpoch: enb.AssociationEpoch})
					return true // one match per eNB is enough
				}
			}
		}
		return true
	})

	if len(matched) == 0 {
		return s.allENBTargets()
	}
	return matched
}

func (s *Server) allENBTargets() []pagingTarget {
	var targets []pagingTarget
	s.enbs.Range(func(_, value any) bool {
		enb := value.(*ENBContext)
		enb.mu.Lock()
		targets = append(targets, pagingTarget{Remote: enb.RemoteAddr, AssociationEpoch: enb.AssociationEpoch})
		enb.mu.Unlock()
		return true
	})
	return targets
}

// allENBAddrs returns remote addresses of all connected eNBs.
func (s *Server) allENBAddrs() []string {
	var addrs []string
	s.enbs.Range(func(key, _ any) bool {
		addrs = append(addrs, key.(string))
		return true
	})
	return addrs
}

// sendPaging encodes and confirms one S1AP Paging PDU on the exact selected
// SCTP association. Success means SCTPWrite completed on that still-current
// epoch, not merely that a userspace queue accepted the message.
func (s *Server) sendPaging(target pagingTarget, identity pagingIdentity, log *zap.Logger) error {
	// UEIdentityIndexValue: IMSI modulo 1024. This is independent of the
	// S-TMSI used in UEPagingID and determines the UE's paging frame.
	idxValue := ies.EncodeUEIdentityIndexValueFromIMSI(identity.IMSI)

	// UE-PagingID: CHOICE s-TMSI (MMEC + M-TMSI from GUTI)
	pagingIDValue := ies.EncodeUEPagingIDSTMSI(identity.GUTI.MMEC, identity.GUTI.MTMSI)
	taiListValue := ies.EncodePagingTAIList([]emm.TAI{identity.TAI})
	if taiListValue == nil {
		log.Warn("s1ap: paging skipped because TAI list encoding failed", zap.String("enb", target.Remote))
		return ErrNoPagingTAI
	}

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEUEIdentityIndexValue, Criticality: aper.CriticalityIgnore, Value: idxValue},
		{ID: pdu.IEUEPagingID, Criticality: aper.CriticalityIgnore, Value: pagingIDValue},
		{ID: pdu.IECNDomain, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCNDomain(identity.CNDomain)},
		{ID: pdu.IEPagingTAIList, Criticality: aper.CriticalityIgnore, Value: taiListValue},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcPaging, aper.CriticalityIgnore, ieList)
	identityIndex := uint16(idxValue[0])<<2 | uint16(idxValue[1]>>6)
	log.Debug("s1ap: Paging PDU encoded",
		zap.Uint32("mme_ue_id", identity.MMEUEID),
		zap.Uint8("mmec", identity.GUTI.MMEC),
		zap.Uint32("mtmsi", identity.GUTI.MTMSI),
		zap.Uint16("ue_identity_index", identityIndex),
		zap.String("tai_plmn_hex", hex.EncodeToString(identity.TAI.PLMN[:])),
		zap.Uint16("tac", identity.TAI.TAC),
		zap.String("ue_identity_index_hex", hex.EncodeToString(idxValue)),
		zap.String("ue_paging_id_hex", hex.EncodeToString(pagingIDValue)),
		zap.String("cn_domain_hex", hex.EncodeToString(ieList[2].Value)),
		zap.String("tai_list_hex", hex.EncodeToString(taiListValue)),
		zap.String("paging_ie_container_hex", hex.EncodeToString(pdu.EncodeProcedureIEContainer(ieList))),
		zap.Int("encoded_length", len(msg)),
		zap.String("s1ap_hex", hex.EncodeToString(msg)))

	if err := s.sendToAssociationConfirmed(target.Remote, target.AssociationEpoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		log.Warn("s1ap: Paging transmit failed", zap.String("enb", target.Remote), zap.Uint64("association_epoch", target.AssociationEpoch), zap.Error(err))
		return err
	}
	log.Info("s1ap: Paging sent", zap.String("enb", target.Remote), zap.Uint64("association_epoch", target.AssociationEpoch), zap.Int("encoded_length", len(msg)))
	return nil
}

// startPagingTimer schedules T3413. On expiry it retries (if attempt < maxPagingAttempts)
// or records a timeout (UE stays EMM-REGISTERED/ECM-IDLE; no auto-detach).
func (s *Server) startPagingTimer(ue *uecontext.Context, generation uint64, attempt uint8, log *zap.Logger) {
	ue.Lock()
	ue.StartTimer(uecontext.TimerT3413, t3413Duration, func() {
		s.onPagingTimeoutGeneration(ue, generation, attempt, log)
	})
	ue.Unlock()
}

// onPagingTimeout is called when T3413 fires. Stale detection: if PagingAttempts != attempt
// the timer is from a superseded cycle (UE responded, or a new PageUE call was made), so no-op.
func (s *Server) onPagingTimeout(ue *uecontext.Context, attempt uint8, log *zap.Logger) {
	ue.Lock()
	generation := ue.PagingGeneration
	ue.Unlock()
	s.onPagingTimeoutGeneration(ue, generation, attempt, log)
}

func (s *Server) onPagingTimeoutGeneration(ue *uecontext.Context, generation uint64, attempt uint8, log *zap.Logger) {
	lifetime, ok := s.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		return
	}
	defer lifetime.Release()
	if s.afterGenericPagingLifetimeAcquire != nil {
		s.afterGenericPagingLifetimeAcquire(ue, lifetime)
	}

	ue.S1ProcedureDispatchMu.Lock()
	if !s.genericPagingDispatchCurrent(ue, lifetime, generation, attempt) {
		ue.S1ProcedureDispatchMu.Unlock()
		return
	}
	if attempt < maxPagingAttempts {
		nextAttempt := attempt + 1
		ue.Lock()
		var identity pagingIdentity
		if ue.TAI != nil {
			identity.TAI = *ue.TAI
		}
		if ue.GUTI != nil {
			identity.GUTI = *ue.GUTI
		}
		identity.IMSI = ue.IMSI
		identity.MMEUEID = ue.MMEUES1APID
		identity.CNDomain = ue.PagingCNDomain
		ue.PagingAttempts = nextAttempt
		ue.GenericPagingActive = true
		ue.Unlock()
		targets := s.findENBsForTAI(&identity.TAI)
		log.Info("s1ap: Paging retry", zap.Uint8("attempt", nextAttempt), zap.Int("enb_count", len(targets)), zap.Uint64("paging_generation", generation))
		sent := 0
		for _, target := range targets {
			if err := s.sendPaging(target, identity, log); err == nil {
				sent++
			}
		}
		ue.S1ProcedureDispatchMu.Unlock()
		if sent == 0 {
			s.clearGenericPagingCycle(ue, generation)
			metrics.PagingTotal.WithLabelValues("no_enb").Inc()
			log.Warn("s1ap: Paging retry has no usable eNB association")
			return
		}
		metrics.PagingTotal.WithLabelValues("retry").Inc()
		if s.beforeGenericPagingTimerArm != nil {
			s.beforeGenericPagingTimerArm(ue, generation, nextAttempt)
		}
		ue.S1ProcedureDispatchMu.Lock()
		if s.genericPagingDispatchCurrent(ue, lifetime, generation, nextAttempt) {
			s.startPagingTimer(ue, generation, nextAttempt, log)
		}
		ue.S1ProcedureDispatchMu.Unlock()
		return
	}

	// All attempts exhausted — clear the exact owner before reporting the
	// outcome. A newer page generation can never be consumed by this callback.
	ue.Lock()
	ue.PagingAttempts = 0
	ue.GenericPagingActive = false
	ue.StopTimer(uecontext.TimerT3413)
	sgsPaging := ue.SGsPendingPaging
	ue.SGsPendingPaging = nil
	imsi := ue.IMSI
	ue.Unlock()
	ue.S1ProcedureDispatchMu.Unlock()

	metrics.PagingTotal.WithLabelValues("timeout").Inc()
	log.Warn("s1ap: Paging timeout — UE did not respond", zap.Uint8("max_attempts", maxPagingAttempts))

	if sgsPaging != nil {
		s.reportSGsUEUnreachable(sgsPaging.VLRName, imsi)
	}
}
