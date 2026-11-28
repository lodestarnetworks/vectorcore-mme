// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type emmInformationSendResult uint8

const (
	emmInformationRetryable emmInformationSendResult = iota
	emmInformationSent
	emmInformationTerminal
)

const (
	attachEMMInformationRetryTimer = "AttachEMMInformationRetry"
	attachEMMInformationRetryDelay = 250 * time.Millisecond
)

// markAttachEMMInformationPending creates the runtime one-shot delivery marker
// for an Attach or recovered context. A duplicate Attach Complete must not
// re-arm a message that was already sent or deliberately disposed of.
func (s *Server) markAttachEMMInformationPending(ue *uecontext.Context, trigger string) bool {
	if ue == nil || !s.operCfg.EMMInformation.Enabled || !s.operCfg.EMMInformation.SendAfterAttach {
		return false
	}
	ue.Lock()
	if ue.AttachEMMInformationState == uecontext.AttachEMMInformationNone {
		ue.AttachEMMInformationState = uecontext.AttachEMMInformationPending
		ue.AttachEMMInformationTrigger = trigger
	}
	pending := ue.AttachEMMInformationState == uecontext.AttachEMMInformationPending ||
		ue.AttachEMMInformationState == uecontext.AttachEMMInformationSending
	ue.Unlock()
	return pending
}

// trySendPendingAttachEMMInformation owns and resolves a pending one-shot
// delivery. Retryable failures restore Pending; only a successful enqueue or a
// deliberate terminal disposition clears it. The return value reports whether
// a pending/in-flight one-shot owned this event, allowing TAU to suppress a
// duplicate generic send.
func (s *Server) trySendPendingAttachEMMInformation(ue *uecontext.Context, event string, log *zap.Logger) (bool, emmInformationSendResult) {
	if ue == nil {
		return false, emmInformationTerminal
	}
	ue.Lock()
	switch ue.AttachEMMInformationState {
	case uecontext.AttachEMMInformationSending:
		ue.Unlock()
		return true, emmInformationRetryable
	case uecontext.AttachEMMInformationPending:
	case uecontext.AttachEMMInformationNone, uecontext.AttachEMMInformationSent, uecontext.AttachEMMInformationTerminal:
		ue.Unlock()
		return false, emmInformationRetryable
	default:
		ue.Unlock()
		return false, emmInformationRetryable
	}
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	claimed := false
	owner, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, "attach-emm-information", func(candidate *uecontext.Context) bool {
		if candidate != ue || candidate.AttachEMMInformationState != uecontext.AttachEMMInformationPending {
			return false
		}
		candidate.AttachEMMInformationState = uecontext.AttachEMMInformationSending
		claimed = true
		return true
	})
	if !ok {
		current, exists := s.ueManager.GetByMMEID(mmeUEID)
		if !exists || current != ue {
			ue.Lock()
			if ue.AttachEMMInformationState == uecontext.AttachEMMInformationPending {
				ue.AttachEMMInformationState = uecontext.AttachEMMInformationTerminal
				ue.AttachEMMInformationTrigger = ""
			}
			ue.Unlock()
			return true, emmInformationTerminal
		}
		s.s1ReplacementMu.Lock()
		ue.Lock()
		if claimed && ue.AttachEMMInformationState == uecontext.AttachEMMInformationSending {
			// stateOK already claimed Pending -> Sending. A later admission
			// failure therefore proves Reset/replacement/terminal ownership won
			// the post-claim seam; never recreate a retry owner in the new
			// generation after that terminal event has completed.
			ue.StopTimer(attachEMMInformationRetryTimer)
			ue.AttachEMMInformationState = uecontext.AttachEMMInformationTerminal
			ue.AttachEMMInformationTrigger = ""
		}
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		if claimed {
			return true, emmInformationTerminal
		}
		// A concurrent duplicate may have observed Pending immediately before
		// the winning goroutine changed it to Sending. That duplicate did not
		// own the state transition and must not terminalise the winner.
		return true, emmInformationRetryable
	}
	defer release()
	owner.Lock()
	trigger := owner.AttachEMMInformationTrigger
	if trigger == "" {
		trigger = event
	}
	owner.Unlock()

	result := s.sendEMMInformationOwned(owner, bindingGeneration, trigger, log)

	s.s1ReplacementMu.Lock()
	owner.Lock()
	indexed, indexedOK := s.ueManager.GetByMMEID(mmeUEID)
	if indexedOK && indexed == owner && owner.S1BindingGeneration == bindingGeneration && owner.AttachEMMInformationState == uecontext.AttachEMMInformationSending {
		switch result {
		case emmInformationSent:
			owner.StopTimer(attachEMMInformationRetryTimer)
			owner.AttachEMMInformationState = uecontext.AttachEMMInformationSent
			owner.AttachEMMInformationTrigger = ""
		case emmInformationTerminal:
			owner.StopTimer(attachEMMInformationRetryTimer)
			owner.AttachEMMInformationState = uecontext.AttachEMMInformationTerminal
			owner.AttachEMMInformationTrigger = ""
		default:
			owner.AttachEMMInformationState = uecontext.AttachEMMInformationPending
			if !owner.S1ResetPending && !owner.S1TerminalRemovalPending && hasActiveS1BindingLocked(owner) && !owner.S1ReleasePending {
				owner.StartTimer(attachEMMInformationRetryTimer, attachEMMInformationRetryDelay, func() {
					s.trySendPendingAttachEMMInformation(owner, "retry", log)
				})
			}
		}
	}
	owner.Unlock()
	s.s1ReplacementMu.Unlock()
	return true, result
}

// sendPostTAUEMMInformation first consumes a recovered/Attach one-shot, if
// present. Otherwise it performs the independently configured send-after-TAU
// delivery. Callers invoke this synchronously before any S1 release command so
// the eNB's send queue has deterministic TAU Accept -> EMM Information ->
// Release ordering.
func (s *Server) sendPostTAUEMMInformation(ue *uecontext.Context, log *zap.Logger) {
	if handled, _ := s.trySendPendingAttachEMMInformation(ue, "tau", log); handled {
		return
	}
	if ue == nil || !s.operCfg.EMMInformation.Enabled || !s.operCfg.EMMInformation.SendAfterTAU {
		return
	}
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	s.sendEMMInformation(mmeUEID, "tau", log)
}

// sendEMMInformation sends an optional EMM Information message to the UE
// identified by mmeUEID. It returns a delivery disposition so callers can
// retain a one-shot pending marker across transient security, binding, encode,
// or eNB-queue failures.
func (s *Server) sendEMMInformation(mmeUEID uint32, trigger string, log *zap.Logger) emmInformationSendResult {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return emmInformationTerminal
	}
	owner, bindingGeneration, release, ok := s.beginAsyncUEOperation(mmeUEID, "emm-information", func(candidate *uecontext.Context) bool {
		return candidate == ue
	})
	if !ok {
		return emmInformationTerminal
	}
	defer release()
	return s.sendEMMInformationOwned(owner, bindingGeneration, trigger, log)
}

// sendEMMInformationOwned runs under a Manager operation lifetime and one
// counted S1 operation.  The final security/count snapshot and exact-epoch
// enqueue are serialised with Reset through S1ProcedureDispatchMu.
func (s *Server) sendEMMInformationOwned(ue *uecontext.Context, bindingGeneration uint64, trigger string, log *zap.Logger) emmInformationSendResult {
	if log == nil {
		log = s.log
	}
	mmeUEID := ue.MMEUES1APID

	cfg := s.operCfg
	if !cfg.EMMInformation.Enabled {
		log.Debug("nas: EMM Information disabled", zap.Uint32("mme_ue_id", mmeUEID), zap.String("trigger", trigger))
		return emmInformationTerminal
	}

	nowUTC := time.Now().UTC()
	tzOffsetMinutes := cfg.NITZ.TimezoneOffsetMinutes
	dst := cfg.NITZ.DaylightSaving
	timezoneSource := "configured-offset"
	var localTime time.Time
	if cfg.NITZ.Enabled && cfg.NITZ.Timezone != "" {
		loc, err := time.LoadLocation(cfg.NITZ.Timezone)
		if err != nil {
			metrics.EMMInformationTotal.WithLabelValues(trigger, "encode_error").Inc()
			log.Warn("nas: EMM Information timezone invalid",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("timezone", cfg.NITZ.Timezone),
				zap.Error(err))
			return emmInformationTerminal
		}
		localTime = nowUTC.In(loc)
		_, offsetSeconds := localTime.Zone()
		tzOffsetMinutes = offsetSeconds / 60
		dst = 0
		if localTime.IsDST() {
			dst = 1
		}
		timezoneSource = cfg.NITZ.Timezone
	} else {
		localTime = nowUTC.Add(time.Duration(tzOffsetMinutes) * time.Minute)
	}
	if cfg.NITZ.Enabled {
		if tzOffsetMinutes%15 != 0 || tzOffsetMinutes < -14*60 || tzOffsetMinutes > 14*60 {
			metrics.EMMInformationTotal.WithLabelValues(trigger, "encode_error").Inc()
			log.Warn("nas: EMM Information not sent, invalid NITZ timezone offset",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("timezone_source", timezoneSource),
				zap.Int("timezone_offset_minutes", tzOffsetMinutes))
			return emmInformationTerminal
		}
		if dst > 2 {
			metrics.EMMInformationTotal.WithLabelValues(trigger, "encode_error").Inc()
			log.Warn("nas: EMM Information not sent, invalid NITZ daylight saving value",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("timezone_source", timezoneSource),
				zap.Uint8("daylight_saving", dst))
			return emmInformationTerminal
		}
	}

	pdu := emm.EncodeEMMInformationWithOptions(emm.EMMInformationOptions{
		FullName:             cfg.Name.Full,
		ShowFullName:         cfg.Name.ShowFull,
		ShortName:            cfg.Name.Short,
		ShowShortName:        cfg.Name.ShowShort,
		NameEncoding:         cfg.Name.Encoding,
		AddCountryInitials:   cfg.Name.AddCountryInitials,
		IncludeLocalTimeZone: cfg.NITZ.Enabled && cfg.NITZ.IncludeLocalTimeZone,
		IncludeUniversalTime: cfg.NITZ.Enabled && cfg.NITZ.IncludeUniversalTimeAndLocalTimeZone,
		IncludeDST:           cfg.NITZ.Enabled && cfg.NITZ.IncludeDaylightSavingTime,
		UniversalTime:        nowUTC,
		TimezoneOffsetMin:    tzOffsetMinutes,
		DaylightSaving:       dst,
	})
	if pdu == nil {
		log.Debug("nas: EMM Information has no configured IEs",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("trigger", trigger),
			zap.Bool("full_network_name_configured", cfg.Name.ShowFull && cfg.Name.Full != ""),
			zap.Bool("short_network_name_configured", cfg.Name.ShowShort && cfg.Name.Short != ""),
			zap.Bool("nitz_enabled", cfg.NITZ.Enabled),
			zap.Bool("include_local_time_zone", cfg.NITZ.IncludeLocalTimeZone),
			zap.Bool("include_universal_time_and_local_time_zone", cfg.NITZ.IncludeUniversalTimeAndLocalTimeZone),
			zap.Bool("include_daylight_saving_time", cfg.NITZ.IncludeDaylightSavingTime))
		return emmInformationTerminal
	}

	// Serialize the authoritative security/count snapshot, exact SCTP write and
	// post-write COUNT commit without holding UE/replacement locks over I/O.
	ue.S1ProcedureDispatchMu.Lock()
	defer ue.S1ProcedureDispatchMu.Unlock()
	s.s1ReplacementMu.Lock()
	ue.Lock()
	current, stillRegistered := s.ueManager.GetByMMEID(mmeUEID)
	if !stillRegistered || current != ue || ue.S1BindingGeneration != bindingGeneration ||
		ue.S1ResetPending || ue.S1TerminalRemovalPending {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return emmInformationTerminal
	}
	imsi := ue.IMSI
	enbUEID := ue.ENBS1APID
	if len(ue.KNASint) == 0 {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		metrics.EMMInformationTotal.WithLabelValues(trigger, "no_security").Inc()
		log.Warn("nas: EMM Information not sent, NAS security unavailable",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("trigger", trigger))
		return emmInformationRetryable
	}
	if !hasActiveS1BindingLocked(ue) || ue.S1ReleasePending {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		metrics.EMMInformationTotal.WithLabelValues(trigger, "no_active_s1").Inc()
		log.Debug("nas: EMM Information deferred, no active S1 binding",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("trigger", trigger))
		return emmInformationRetryable
	}
	dlCount := uint32(ue.DLNASCount)
	wrapped, err := nas.EncodeIntegrityAndCiphered(pdu, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
	if err != nil {
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		metrics.EMMInformationTotal.WithLabelValues(trigger, "encode_error").Inc()
		log.Warn("nas: EMM Information encode failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi), zap.Error(err))
		return emmInformationRetryable
	}
	enbAddr, associationEpoch, msg, err := s.buildDownlinkNASForUELocked(ue, wrapped)
	if err == nil {
		// Retire the COUNT before exact SCTP submission. An admitted write
		// failure can be ambiguous and must never permit key-stream reuse.
		ue.DLNASCount.Increment()
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
	if err != nil {
		metrics.EMMInformationTotal.WithLabelValues(trigger, "send_error").Inc()
		log.Warn("nas: EMM Information build failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi), zap.Error(err))
		return emmInformationRetryable
	}
	if err := s.sendToAssociationConfirmedAndCommit(enbAddr, associationEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
		s.s1ReplacementMu.Lock()
		ue.Lock()
		current, stillRegistered = s.ueManager.GetByMMEID(mmeUEID)
		if !stillRegistered || current != ue || ue.S1BindingGeneration != bindingGeneration ||
			ue.ENBGlobalID != enbAddr || ue.S1AssociationEpoch != associationEpoch ||
			uint32(ue.DLNASCount) != dlCount+1 || ue.S1ResetPending || ue.S1TerminalRemovalPending {
			ue.Unlock()
			s.s1ReplacementMu.Unlock()
			return fmt.Errorf("nas: EMM Information owner changed after confirmed write")
		}
		ue.LastDownlinkNASMessage = "EMM Information"
		ue.Unlock()
		s.s1ReplacementMu.Unlock()
		return nil
	}); err != nil {
		metrics.EMMInformationTotal.WithLabelValues(trigger, "send_error").Inc()
		log.Warn("nas: EMM Information send failed",
			zap.Uint32("mme_ue_id", mmeUEID), zap.String("imsi", imsi), zap.Error(err))
		return emmInformationRetryable
	}

	metrics.EMMInformationTotal.WithLabelValues(trigger, "sent").Inc()
	log.Info("nas: EMM Information sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
		zap.String("imsi", imsi),
		zap.String("trigger", trigger),
		zap.Bool("full_network_name_configured", cfg.Name.ShowFull && cfg.Name.Full != ""),
		zap.Bool("short_network_name_configured", cfg.Name.ShowShort && cfg.Name.Short != ""),
		zap.String("encoding", cfg.Name.Encoding),
		zap.Bool("include_local_time_zone", cfg.NITZ.Enabled && cfg.NITZ.IncludeLocalTimeZone),
		zap.Bool("include_universal_time_and_local_time_zone", cfg.NITZ.Enabled && cfg.NITZ.IncludeUniversalTimeAndLocalTimeZone),
		zap.Bool("include_daylight_saving_time", cfg.NITZ.Enabled && cfg.NITZ.IncludeDaylightSavingTime),
		zap.String("timezone_source", timezoneSource),
		zap.String("source_utc_time", nowUTC.Format(time.RFC3339)),
		zap.String("source_local_time", localTime.Format(time.RFC3339)),
		zap.Int("timezone_offset_minutes", tzOffsetMinutes),
		zap.Uint8("daylight_saving", dst),
		zap.Uint8("inner_protocol_discriminator", pdu[0]&0x0f),
		zap.Uint8("inner_message_type", pdu[1]),
		zap.Uint8("protected_security_header_type", wrapped[0]>>4),
		zap.Uint32("nas_downlink_count", dlCount),
		zap.Uint8("sequence_number", uint8(dlCount&0xff)),
		zap.String("plain_nas_hex", hex.EncodeToString(pdu)))
	return emmInformationSent
}
