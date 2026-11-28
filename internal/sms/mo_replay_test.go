// Modified for the Lodestar Networks distribution of VectorCore MME.

package sms

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nassms "github.com/vectorcore/mme/internal/nas/sms"
)

type moTransportFunc func(context.Context, *MORequest) (*MOResult, error)

func (f moTransportFunc) SendMobileOriginatedSMS(ctx context.Context, req *MORequest) (*MOResult, error) {
	return f(ctx, req)
}

func replayRPDU(ref, messageReference, content byte) []byte {
	return []byte{0, ref, 0, 2, 0x91, 0x21, 3, 1, messageReference, content}
}

func TestMOReplayLostAnswerKeepsIdentityAndSuccessResult(t *testing.T) {
	var calls, durableSubmissions int
	seen := map[string]bool{}
	var ids []string
	svc := New(moTransportFunc(func(_ context.Context, req *MORequest) (*MOResult, error) {
		calls++
		ids = append(ids, req.TransactionID)
		if !seen[req.TransactionID] {
			seen[req.TransactionID] = true
			durableSubmissions++
		}
		if calls == 1 {
			return nil, context.DeadlineExceeded // Durable accept followed by lost OFA.
		}
		return &MOResult{SMRPUI: []byte{0x42}}, nil
	}))
	rpdu := replayRPDU(7, 8, 9)
	if _, err := svc.HandleMO(context.Background(), "001030000954044", "", rpdu); err == nil {
		t.Fatal("lost answer unexpectedly succeeded")
	}
	result, err := svc.HandleMO(context.Background(), "001030000954044", "", rpdu)
	if err != nil || !bytes.Equal(result.SMRPUI, []byte{0x42}) || len(ids[0]) != 32 || ids[0] != ids[1] || durableSubmissions != 1 {
		t.Fatalf("retry identity/durability: calls=%d durable=%d ids=%v err=%v", calls, durableSubmissions, ids, err)
	}
	result.SMRPUI[0] = 0xff // A caller cannot corrupt the cached acknowledgement.
	result, err = svc.HandleMO(context.Background(), "001030000954044", "", rpdu)
	if err != nil || calls != 2 || !bytes.Equal(result.SMRPUI, []byte{0x42}) {
		t.Fatalf("completed result not copied/replayed: calls=%d result=%v err=%v", calls, result, err)
	}
}

func TestMOReplayIdentitySeparatesRPReferenceTPMRContentAndSubscriber(t *testing.T) {
	seen := map[string]bool{}
	svc := New(moTransportFunc(func(_ context.Context, req *MORequest) (*MOResult, error) {
		if seen[req.TransactionID] || req.TransactionID == "" {
			t.Fatal("different MO transaction reused an identity")
		}
		seen[req.TransactionID] = true
		return &MOResult{}, nil
	}))
	for _, tc := range []struct {
		imsi string
		rpdu []byte
	}{
		{"001030000954044", replayRPDU(7, 8, 9)},
		{"001030000954044", replayRPDU(8, 8, 9)},
		{"001030000954044", replayRPDU(7, 9, 9)},
		{"001030000954044", replayRPDU(7, 8, 10)},
		{"001030000954045", replayRPDU(7, 8, 9)},
	} {
		if _, err := svc.HandleMO(context.Background(), tc.imsi, "", tc.rpdu); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("unique identities=%d", len(seen))
	}
}

func TestMOReplayExpiresFromCreationWithoutRenewal(t *testing.T) {
	var ticks atomic.Int64
	start := time.Now()
	var ids []string
	svc := New(moTransportFunc(func(_ context.Context, req *MORequest) (*MOResult, error) {
		ids = append(ids, req.TransactionID)
		return nil, context.DeadlineExceeded
	}))
	svc.moNow = func() time.Time { return start.Add(time.Duration(ticks.Load())) }
	rpdu := replayRPDU(7, 8, 9)
	_, _ = svc.HandleMO(context.Background(), "001030000954044", "", rpdu)
	ticks.Store(int64(119 * time.Second))
	_, _ = svc.HandleMO(context.Background(), "001030000954044", "", rpdu)
	ticks.Store(int64(120 * time.Second))
	_, _ = svc.HandleMO(context.Background(), "001030000954044", "", rpdu)
	if len(ids) != 3 || ids[0] != ids[1] || ids[0] == ids[2] {
		t.Fatalf("identity expiration renewed or failed: %v", ids)
	}
}

func TestMOReplayCapacityFailsClosedAndCleansExpiredEntries(t *testing.T) {
	var ticks atomic.Int64
	start := time.Now()
	var calls int
	svc := New(moTransportFunc(func(_ context.Context, req *MORequest) (*MOResult, error) {
		calls++
		return &MOResult{}, nil
	}))
	svc.moNow = func() time.Time { return start.Add(time.Duration(ticks.Load())) }
	for i := 0; i < moReplayCapacity; i++ {
		if _, err := svc.HandleMO(context.Background(), fmt.Sprintf("00103%010d", i), "", replayRPDU(7, 8, 9)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.HandleMO(context.Background(), "different", "", replayRPDU(7, 8, 9)); err == nil || !strings.Contains(err.Error(), "capacity") || calls != moReplayCapacity {
		t.Fatalf("full cache submitted MO: calls=%d err=%v", calls, err)
	}
	ticks.Store(int64(moReplayTTL))
	if _, err := svc.HandleMO(context.Background(), "different", "", replayRPDU(7, 8, 9)); err != nil || len(svc.moReplay) != 1 {
		t.Fatalf("expired cache not reclaimed: size=%d err=%v", len(svc.moReplay), err)
	}
}

func TestMOReplaySingleFlightAndCancelledWaiter(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	svc := New(moTransportFunc(func(_ context.Context, req *MORequest) (*MOResult, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return &MOResult{SMRPUI: []byte{1}}, nil
	}))
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := svc.HandleMO(context.Background(), "001030000954044", "", replayRPDU(7, 8, 9))
			if err != nil || !bytes.Equal(result.SMRPUI, []byte{1}) {
				t.Errorf("concurrent replay result=%v err=%v", result, err)
			}
		}()
	}
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.HandleMO(ctx, "001030000954044", "", replayRPDU(7, 8, 9)); err != context.Canceled {
		t.Fatalf("cancelled caller=%v", err)
	}
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("simultaneous same-key submissions=%d", calls.Load())
	}
}

func TestMOReplayRejectsOversizedAcknowledgement(t *testing.T) {
	svc := New(moTransportFunc(func(context.Context, *MORequest) (*MOResult, error) {
		return &MOResult{SMRPUI: make([]byte, nassms.MaxSMRPUI+1)}, nil
	}))
	if result, err := svc.HandleMO(context.Background(), "001030000954044", "", replayRPDU(7, 8, 9)); err == nil || result != nil {
		t.Fatalf("oversized result accepted: result=%v err=%v", result, err)
	}
}
