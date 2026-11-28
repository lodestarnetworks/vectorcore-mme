// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// processAuthFailure never authenticates a subscriber. A valid first AUTS is
// forwarded with the RAND of the outstanding challenge for HSS verification.
// The replacement AIR retains the ordinary routing, generation and timeout
// owners. No SQN, key, or vector is fabricated or accepted here.
func (s *Server) processAuthFailure(ue *uecontext.Context, body []byte, log *zap.Logger) error {
	failure, err := emm.DecodeAuthenticationFailure(body)
	if err != nil {
		return fmt.Errorf("processAuthFailure: decode: %w", err)
	}
	ue.Lock()
	id := ue.MMEUES1APID
	ue.Unlock()
	var resync []byte
	owner, _, release, admitted := s.beginAsyncUEOperation(id, "authentication-failure", func(candidate *uecontext.Context) bool {
		if candidate != ue || candidate.AttachStep != uecontext.AttachStepWaitingAuthResp {
			return false
		}
		candidate.StopTimer(uecontext.TimerT3460)
		if failure.Cause == emm.CauseSynchFailure && candidate.AuthResyncAttempts == 0 &&
			len(candidate.RAND) == 16 && len(candidate.XRES) >= 4 && len(candidate.XRES) <= 16 &&
			len(candidate.AUTN) == 16 && len(candidate.KASME) == 32 {
			resync = make([]byte, 0, 30)
			resync = append(resync, candidate.RAND...)
			resync = append(resync, failure.AUTS...)
			candidate.AuthResyncAttempts++
			candidate.AttachStep = uecontext.AttachStepWaitingAIA
		} else {
			candidate.AttachStep = uecontext.AttachStepNone
		}
		// Discard every unused vector before requesting a replacement. A late
		// Authentication Response cannot use the old XRES or enter SMC.
		candidate.RAND, candidate.XRES, candidate.AUTN, candidate.KASME = nil, nil, nil, nil
		return true
	})
	if !admitted || owner != ue {
		return fmt.Errorf("processAuthFailure: no current authentication challenge")
	}
	defer release()
	log.Warn("s1ap: Authentication Failure from UE", zap.Uint8("emm_cause", failure.Cause),
		zap.Bool("resynchronization_requested", len(resync) == 30))
	if len(resync) == 30 {
		if err := s.sendResynchronizationAIRForUE(ue, resync); err == nil {
			return nil
		} else {
			// Fixed text only: the lower layer may include subscriber identity.
			log.Warn("s1ap: resynchronization AIR failed")
		}
	}
	// TS 24.301 5.4.2.7: terminal MAC/non-EPS failure, unavailable challenge,
	// or two consecutive synchronization failures fail closed.
	s.sendAdmittedDownlinkNASOrLog(ue, emm.EncodeAuthenticationReject(), "Authentication Reject")
	s.removeUEContext(ue)
	return nil
}
