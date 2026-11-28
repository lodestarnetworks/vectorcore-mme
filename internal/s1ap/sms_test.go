// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/diameter/sgd"
	"github.com/vectorcore/mme/internal/nas/emm"
	smsservice "github.com/vectorcore/mme/internal/sms"
	"github.com/vectorcore/mme/internal/uecontext"
)

type capturedMOTransport struct{ requests chan *smsservice.MORequest }

func (t *capturedMOTransport) SendMobileOriginatedSMS(_ context.Context, req *smsservice.MORequest) (*smsservice.MOResult, error) {
	t.requests <- req
	return &smsservice.MOResult{}, nil
}

func TestAllocateMTSMSTIWrapsPerUE(t *testing.T) {
	s := &Server{nextMTSMSTI: make(map[string]uint8)}
	for i := uint8(0); i < 8; i++ {
		if got := s.allocateMTSMSTI("00101"); got != i {
			t.Fatalf("TI %d = %d", i, got)
		}
	}
	if got := s.allocateMTSMSTI("00101"); got != 0 {
		t.Fatalf("wrapped TI = %d", got)
	}
	if got := s.allocateMTSMSTI("00102"); got != 0 {
		t.Fatalf("separate UE TI = %d", got)
	}
}

func TestResetAbortsAdmittedSMSCPDownlinkBeforeCountOrS1Send(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.186:36412"
	out := make(chan []byte, 2)
	srv.sends.Store(remote, (chan<- []byte)(out))
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 27
	beforeCount := uint32(ue.DLNASCount)
	ue.Unlock()
	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "sms-cp-downlink" && got == ue {
			close(admitted)
			<-resume
		}
	}
	done := make(chan error, 1)
	go func() { done <- srv.sendSMSCP(ue, []byte{0x09, 0x04}) }()
	<-admitted
	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
	}, "sms-cp-race")
	if !matched || !deferred || resetDone == nil {
		t.Fatalf("Reset did not defer behind SMS CP operation: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	close(resume)
	if err := <-done; err == nil {
		t.Fatal("SMS CP send succeeded after Reset publication")
	}
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete")
	}
	select {
	case p := <-out:
		t.Fatalf("SMS CP emitted S1AP after Reset: %x", p)
	default:
	}
	ue.Lock()
	afterCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if afterCount != beforeCount {
		t.Fatalf("SMS CP consumed DL NAS COUNT after Reset: before=%d after=%d", beforeCount, afterCount)
	}
}

func TestMTRPAckPreservesReferenceAndSendsFinalCPAck(t *testing.T) {
	manager := uecontext.NewManager()
	ue := manager.Allocate()
	ue.Lock()
	ue.IMSI = "001010123456789"
	ue.ENBGlobalID = "test-enb"
	ue.ENBS1APID = 1
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	manager.Register(ue)
	s := &Server{ueManager: manager, log: zap.NewNop()}
	downlink := make(chan []byte, 1)
	s.sends.Store("test-enb", (chan<- []byte)(downlink))
	pending := &pendingMTSMS{ti: 0, rpReference: 0xff, result: make(chan mtSMSResult, 1)}
	s.pendingMTSMS.Store("001010123456789", pending)
	defer s.pendingMTSMS.Delete("001010123456789")

	// Cisco's MT RP result: UE CP-DATA 89 01 02 02 ff. The MME must
	// preserve 0xff and return standalone CP-ACK 09 04.
	if err := s.processUplinkSMS(ue, []byte{5, 0x89, 0x01, 2, 0x02, 0xff}); err != nil {
		t.Fatalf("MT RP-ACK: %v", err)
	}
	select {
	case result := <-pending.result:
		if result.resultCode != 2001 {
			t.Fatalf("MT result code = %d", result.resultCode)
		}
	case <-time.After(time.Second):
		t.Fatal("MT RP-ACK did not complete pending delivery")
	}
	select {
	case <-downlink:
	case <-time.After(time.Second):
		t.Fatal("final CP-ACK was not sent")
	}
}

func TestPendingMTDeliversOnlyAfterServiceRequestResume(t *testing.T) {
	manager := uecontext.NewManager()
	ue := manager.Allocate()
	ue.Lock()
	ue.IMSI = "001010123456789"
	ue.ENBGlobalID = "test-enb"
	ue.ENBS1APID = 1
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SetECMState(emm.ECMConnected)
	ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	ue.Unlock()
	manager.Register(ue)
	s := &Server{ueManager: manager, sms: smsservice.New(nil), log: zap.NewNop()}
	downlink := make(chan []byte, 1)
	s.sends.Store("test-enb", (chan<- []byte)(downlink))
	pending := &pendingMTSMS{
		owner: ue, ti: 0, rpReference: 0xff, result: make(chan mtSMSResult, 1), state: "paging",
		request: &sgd.MTRequest{SessionID: "tfr-1", IMSI: "001010123456789", SCAddress: []byte("15550000000"), SMRPUI: []byte{4, 0xaa}},
	}
	s.pendingMTSMS.Store("001010123456789", pending)
	defer s.pendingMTSMS.Delete("001010123456789")

	s.deliverPendingMTSMS(ue)
	if pending.state != "waiting_for_rp_ack" {
		t.Fatalf("MT state = %q", pending.state)
	}
	select {
	case <-downlink:
	case <-time.After(time.Second):
		t.Fatal("pending MT was not delivered after Service Request resume")
	}
}
