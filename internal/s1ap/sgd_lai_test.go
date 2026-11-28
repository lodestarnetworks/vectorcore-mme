// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func smsOnlySGdConfig() config.SGdConfig {
	return config.SGdConfig{
		Enabled:         true,
		NonBroadcastLAI: &config.SGdLAIConfig{MCC: "001", MNC: "03", LAC: 65533},
	}
}

func TestSGdNonBroadcastLAIAttachWireAndRegistrationGate(t *testing.T) {
	srv := newTAUTestServer()
	srv.sgdCfg = smsOnlySGdConfig()
	ue := uecontext.NewContext(1)
	wantLAI := emm.LAI{PLMN: [3]byte{0x00, 0xf1, 0x30}, LAC: 65533}
	result := srv.attachAcceptRegistration(ue, emm.AttachTypeCombinedEPSAndIMSI, uecontext.SMSRegistrationRegistered)
	if result.AttachResult != emm.AttachTypeCombinedEPSAndIMSI || result.LAI == nil || *result.LAI != wantLAI ||
		result.AdditionalResult == nil || *result.AdditionalResult != 2 || result.NewTMSI != nil || result.EMMCause != nil {
		t.Fatalf("incorrect SMS-only Attach result: %+v", result)
	}
	wire := emm.EncodeAttachAcceptWithParams(emm.AttachAcceptParams{
		AttachResult: result.AttachResult, AdditionalUpdateResult: result.AdditionalResult, LAI: result.LAI,
	})
	// Fixed TV LAI: IEI13 + PLMN001/03 + LACfffd, then SMS-only F2.
	wantSuffix := []byte{0x13, 0x00, 0xf1, 0x30, 0xff, 0xfd, 0xf2}
	if !bytes.HasSuffix(wire, wantSuffix) || bytes.Contains(wire, []byte{0x23}) {
		t.Fatalf("Attach wire missing exact LAI/F2 or contains MS identity: %x", wire)
	}
	for _, state := range []uecontext.SMSRegistrationState{uecontext.SMSRegistrationPending, uecontext.SMSRegistrationRejected, uecontext.SMSRegistrationNotRequested} {
		got := srv.attachAcceptRegistration(ue, emm.AttachTypeCombinedEPSAndIMSI, state)
		if got.AttachResult != emm.AttachTypeEPSOnly || got.LAI != nil || got.AdditionalResult != nil || got.NewTMSI != nil || got.EMMCause == nil {
			t.Fatalf("unregistered UE advertised SMS-only: state=%s result=%+v", state, got)
		}
	}
	got := srv.attachAcceptRegistration(ue, emm.AttachTypeEPSOnly, uecontext.SMSRegistrationRegistered)
	if got.AttachResult != emm.AttachTypeEPSOnly || got.LAI != nil || got.AdditionalResult != nil {
		t.Fatalf("EPS-only request changed by SMS-only option: %+v", got)
	}
	if ue.SGsState != uecontext.SGsUENull || ue.SGsLAI != nil || ue.SGsPendingNewTMSI != nil {
		t.Fatal("SMS-in-MME advertising created SGs association state")
	}
}

func TestSGdNonBroadcastLAITAUWireHasNoCompletionOwner(t *testing.T) {
	for _, updateType := range []uint8{emm.EPSUpdateTypeCombined, emm.EPSUpdateTypeCombinedIMSIAttach} {
		srv := newTAUTestServer()
		srv.sgdCfg = smsOnlySGdConfig()
		srv.nfCfg.MCC, srv.nfCfg.MNC = "001", "03"
		srv.nfCfg.TAIList = []config.TAIItem{{MCC: "001", MNC: "03", TAC: 1}}
		const remoteAddr = "192.0.2.47:36412"
		ch := setupSendCapture(srv, remoteAddr)
		ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
		markConnectedS1BindingForTest(ue)
		ue.Lock()
		ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
		ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x30}, TAC: 1}
		ue.Unlock()
		body := []byte{(0x07 << 4) | updateType, 0x00, 0x01, 0xe0}
		if err := srv.processTrackingAreaUpdate(ue, body, srv.log); err != nil {
			t.Fatal(err)
		}
		select {
		case raw := <-ch:
			nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
			if len(nasPDU) < 8 {
				t.Fatalf("expected protected TAU Accept: %x", nasPDU)
			}
			plain := nasPDU[6:]
			accept, err := emm.DecodeTAUAccept(plain)
			if err != nil {
				t.Fatal(err)
			}
			wantLAI := emm.LAI{PLMN: [3]byte{0x00, 0xf1, 0x30}, LAC: 65533}
			if accept.UpdateResult != emm.EPSUpdateResultCombinedTALAUpdated || accept.LAI == nil || *accept.LAI != wantLAI ||
				accept.AdditionalUpdateResult == nil || *accept.AdditionalUpdateResult != 2 || accept.NewTMSI != nil || accept.GUTI != nil || accept.EMMCause != nil {
				t.Fatalf("incorrect SMS-only TAU on wire: %+v (%x)", accept, plain)
			}
			if !bytes.Contains(plain, []byte{0x13, 0x00, 0xf1, 0x30, 0xff, 0xfd}) || !bytes.Contains(plain, []byte{0xf2}) {
				t.Fatalf("TAU missing fixed TV LAI/F2: %x", plain)
			}
		case <-time.After(time.Second):
			t.Fatal("no TAU Accept captured")
		}
		ue.Lock()
		pending := ue.TAUCompletePending || ue.PendingGUTI != nil || len(ue.PendingTAUAcceptNAS) != 0
		sgsChanged := ue.SGsState != uecontext.SGsUENull || ue.SGsLAI != nil || ue.SGsPendingNewTMSI != nil
		ue.Unlock()
		snapshot := ue.S1RuntimeInvariantSnapshot()
		if pending || ue.HasTimer(uecontext.TimerT3450) || snapshot.PendingTAUCompletionOwners != 0 || snapshot.ActiveSGsTMSICompletionDispatches != 0 || sgsChanged {
			t.Fatalf("LAI-only TAU acquired completion/SGs ownership: pending=%v snapshot=%+v", pending, snapshot)
		}
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	}
}
