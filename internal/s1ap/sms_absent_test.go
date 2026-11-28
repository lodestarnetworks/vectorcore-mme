// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/vectorcore/mme/internal/diameter/sgd"
	"github.com/vectorcore/mme/internal/nas/emm"
	smsservice "github.com/vectorcore/mme/internal/sms"
	"github.com/vectorcore/mme/internal/uecontext"
)

func mtAbsentFixture(t *testing.T) (*Server, *uecontext.Context, chan []byte, *sgd.MTRequest) {
	t.Helper()
	srv := newTAUTestServer()
	srv.sms, srv.nextMTSMSTI = smsservice.New(nil), make(map[string]uint8)
	const remote = "198.51.100.45:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, remote, 1)
	ue.Lock()
	ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	ue.Unlock()
	ch := registerENBWithTAC(srv, remote, 1)
	t.Cleanup(func() { ue.Lock(); ue.StopAllTimers(); ue.Unlock() })
	return srv, ue, ch, &sgd.MTRequest{SessionID: "smsc;fixture;1", IMSI: ue.IMSI, SCAddress: []byte{0x44, 0x57, 0x73, 0, 0, 0xf0}, SMRPUI: []byte{4, 0xaa}}
}

func TestMTAbsentTimeoutFencesLatePagingResume(t *testing.T) {
	srv, ue, ch, req := mtAbsentFixture(t)
	srv.smsTimeout = 10 * time.Millisecond
	done := make(chan uint32, 1)
	go func() { code, _ := srv.HandleSGdMT(req); done <- code }()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no paging")
	}
	select {
	case code := <-done:
		if code != sgd.ExperimentalAbsentUser {
			t.Fatalf("pre-send timeout=%d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("no timeout result")
	}
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	srv.deliverPendingMTSMS(ue)
	select {
	case raw := <-ch:
		t.Fatalf("late resume emitted CP after retryable failure: %x", raw)
	default:
	}
}

func TestMTIdlePagingResumeCompletesBeforeExpiry(t *testing.T) {
	srv, ue, ch, req := mtAbsentFixture(t)
	srv.smsTimeout = time.Second
	done := make(chan uint32, 1)
	go func() { code, _ := srv.HandleSGdMT(req); done <- code }()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no paging")
	}
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	srv.deliverPendingMTSMS(ue)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no resumed MT CP-DATA")
	}
	if err := srv.processUplinkSMS(ue, []byte{5, 0x89, 1, 2, 2, 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != diam.Success {
			t.Fatalf("MT result=%d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("MT did not complete")
	}
}

func TestMTAbsentFenceRacesWithCPAdmission(t *testing.T) {
	srv, ue, ch, req := mtAbsentFixture(t)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	for i := 0; i < 100; i++ {
		pending := &pendingMTSMS{owner: ue, request: req, state: "paging", result: make(chan mtSMSResult, 1)}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _ = srv.deliverMTPending(ue, pending) }()
		close(start)
		code := failMTPending(pending)
		wg.Wait()
		select {
		case <-ch:
			if code == sgd.ExperimentalAbsentUser {
				t.Fatal("CP sent after retryable absent-user fence")
			}
		default:
		}
		if code != sgd.ExperimentalAbsentUser && code != diam.UnableToDeliver {
			t.Fatalf("unexpected code%d", code)
		}
	}
}

func TestMTPostSendTimeoutRemainsAmbiguous(t *testing.T) {
	srv, ue, ch, req := mtAbsentFixture(t)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	srv.smsTimeout = 10 * time.Millisecond
	done := make(chan uint32, 1)
	go func() { code, _ := srv.HandleSGdMT(req); done <- code }()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no MT CP send")
	}
	select {
	case code := <-done:
		if code != diam.UnableToDeliver {
			t.Fatalf("post-send failure incorrectly retryable:%d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("no MT timeout")
	}
}
