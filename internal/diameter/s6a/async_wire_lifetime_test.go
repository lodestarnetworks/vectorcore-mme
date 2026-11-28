// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/diameter/peer"
	"github.com/vectorcore/mme/internal/diameter/s13"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

type blockingAsyncDiameterConn struct {
	started   chan struct{}
	release   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newBlockingAsyncDiameterConn() *blockingAsyncDiameterConn {
	return &blockingAsyncDiameterConn{started: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
}

func (c *blockingAsyncDiameterConn) Write(b []byte) (int, error) {
	c.startOnce.Do(func() { close(c.started) })
	select {
	case <-c.release:
		return len(b), nil
	case <-c.closed:
		return 0, errors.New("injected Diameter connection close")
	}
}
func (c *blockingAsyncDiameterConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *blockingAsyncDiameterConn) Close()                                    { c.closeOnce.Do(func() { close(c.closed) }) }
func (c *blockingAsyncDiameterConn) LocalAddr() net.Addr                       { return &net.TCPAddr{} }
func (c *blockingAsyncDiameterConn) RemoteAddr() net.Addr                      { return &net.TCPAddr{} }
func (c *blockingAsyncDiameterConn) TLS() *tls.ConnectionState                 { return nil }
func (c *blockingAsyncDiameterConn) Dictionary() *dict.Parser                  { return dict.Default }
func (c *blockingAsyncDiameterConn) Context() context.Context                  { return context.Background() }
func (c *blockingAsyncDiameterConn) SetContext(context.Context)                {}
func (c *blockingAsyncDiameterConn) Connection() net.Conn                      { return nil }

type asyncWireLifecycleFixture struct {
	nextGeneration atomic.Uint64
	callbacks      atomic.Int32
	cancellations  atomic.Int32
}

// blockedOwnerValidityFixture holds the sender after its immutable pending
// object is published but before any wire admission. This lets an answer win
// LoadAndDelete and a concurrent lifetime cancellation invalidate the owner
// while the answer is blocked on that object's wire latch.
type blockedOwnerValidityFixture struct {
	asyncWireLifecycleFixture
	validityEntered chan struct{}
	validityRelease chan struct{}
	validityOnce    sync.Once
	valid           atomic.Bool
}

// blockedWireAdmissionFixture lets owner validity succeed, then holds the
// sender at the exact lifetime-transfer gate. Reset/removal can cancel the
// owner after a rapid answer has claimed the pending map entry; rejecting the
// transfer must still release that answer's immutable wire latch.
type blockedWireAdmissionFixture struct {
	asyncWireLifecycleFixture
	wireEntered chan struct{}
	wireRelease chan struct{}
	wireOnce    sync.Once
}

func newBlockedOwnerValidityFixture() *blockedOwnerValidityFixture {
	f := &blockedOwnerValidityFixture{
		validityEntered: make(chan struct{}),
		validityRelease: make(chan struct{}),
	}
	f.valid.Store(true)
	return f
}

func (f *blockedOwnerValidityFixture) S6aRequestOwnerValid(_ uint32, _ string, _ uint64) bool {
	f.validityOnce.Do(func() { close(f.validityEntered) })
	<-f.validityRelease
	return f.valid.Load()
}

func newBlockedWireAdmissionFixture() *blockedWireAdmissionFixture {
	return &blockedWireAdmissionFixture{
		wireEntered: make(chan struct{}),
		wireRelease: make(chan struct{}),
	}
}

func (f *blockedWireAdmissionFixture) BeginS6aRequestWire(_ uint32, _ string, _ uint64) (func(bool) bool, bool) {
	f.wireOnce.Do(func() { close(f.wireEntered) })
	<-f.wireRelease
	return nil, false
}

func (f *asyncWireLifecycleFixture) BeginS6aRequestOwner(_ uint32, _ string) (uint64, error) {
	return f.nextGeneration.Add(1), nil
}
func (f *asyncWireLifecycleFixture) S6aRequestOwnerValid(_ uint32, _ string, _ uint64) bool {
	return true
}
func (f *asyncWireLifecycleFixture) CancelS6aRequestOwner(_ uint32, _ string, _ uint64) {
	f.cancellations.Add(1)
}
func (f *asyncWireLifecycleFixture) BeginS6aRequestWire(_ uint32, _ string, _ uint64) (func(bool) bool, bool) {
	return func(written bool) bool { return written }, true
}
func (f *asyncWireLifecycleFixture) HandleAIAResultGeneration(uint32, uint64, []byte, []byte, []byte, []byte, error) {
	f.callbacks.Add(1)
}
func (f *asyncWireLifecycleFixture) HandleULAResultWithSubscriberProfileGenerationAndSMS(uint32, uint64, string, *gateway.SubscriberProfile, *bool, error) {
	f.callbacks.Add(1)
}
func (f *asyncWireLifecycleFixture) HandleS13ResultGeneration(uint32, uint64, s13.Result) {
	f.callbacks.Add(1)
}

func TestAIRULRECRWireOwnerRemainsObservableAndTimeoutCannotPrecedeWriteSettlement(t *testing.T) {
	tests := []struct {
		name      string
		procedure string
		send      func(*Handlers) error
	}{
		{name: "AIR", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIR("001010123456789", [3]byte{0x00, 0xf1, 0x10}, 515)
		}},
		{name: "ULR", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULR("001010123456789", [3]byte{0x00, 0xf1, 0x10}, 515)
		}},
		{name: "ECR", procedure: "ECR", send: func(h *Handlers) error {
			return h.SendEquipmentCheck("001010123456789", "490154203237518", 515)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owner := &asyncWireLifecycleFixture{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.SetS13Config(config.S13Config{Enabled: true, CheckOnAttach: true, Timeout: time.Millisecond})
			h.asyncRequestTimeoutOverride = time.Millisecond
			h.asyncRequestWriteTimeoutOverride = 100 * time.Millisecond
			conn := newBlockingAsyncDiameterConn()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "wire-test", OriginRealm: "example.net", DestinationHost: "peer.example.net", Connection: conn}, nil
			}
			done := make(chan error, 1)
			go func() { done <- tc.send(h) }()
			select {
			case <-conn.started:
			case <-time.After(time.Second):
				t.Fatal("Diameter request did not enter wire write")
			}
			snapshot := h.InvariantSnapshot()
			pending := snapshot.PendingAIR + snapshot.PendingULR + snapshot.PendingECR
			if pending != 1 || snapshot.ActiveRequestTimers != 1 || snapshot.ActiveOwnerLeases != 1 ||
				snapshot.ActiveRequestWireSends != 1 {
				t.Fatalf("blocked %s wire snapshot = %+v", tc.procedure, snapshot)
			}
			// The response timer is deliberately not armed until the wire write
			// settles; a much shorter response timeout cannot fire here.
			time.Sleep(5 * time.Millisecond)
			if owner.callbacks.Load() != 0 {
				t.Fatal("response timeout callback ran before request wire settled")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("timed-out blocked Diameter write returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("bounded Diameter write did not close and join")
			}
			settled := h.InvariantSnapshot()
			if settled.PendingAIR+settled.PendingULR+settled.PendingECR != 0 ||
				settled.ActiveRequestTimers != 0 || settled.ActiveRequestWireSends != 0 || settled.ActiveOwnerLeases != 0 ||
				settled.ActiveAnswerCallbacks != 0 || settled.ActiveTimeoutCallbacks != 0 {
				t.Fatalf("failed %s wire did not drain: %+v", tc.procedure, settled)
			}
			if owner.callbacks.Load() != 0 {
				t.Fatal("failed request produced an answer/timeout callback")
			}
		})
	}
}

func onlyPendingSession(t *testing.T, pending *sync.Map) string {
	t.Helper()
	var session string
	count := 0
	pending.Range(func(key, _ any) bool {
		count++
		session, _ = key.(string)
		return true
	})
	if count != 1 || session == "" {
		t.Fatalf("pending sessions=%d session=%q, want one", count, session)
	}
	return session
}

func failedRapidAsyncAnswer(procedure, session string) *diam.Message {
	command := uint32(diam.AuthenticationInformation)
	if procedure == "ULR" {
		command = diam.UpdateLocation
	}
	message := diam.NewRequest(command, appIDS6a, dict.Default)
	message.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(session))
	message.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.UnableToComply))
	return message
}

func TestRapidAnswerBeforeWireFailureAlwaysWakesAndDrainsExactOwner(t *testing.T) {
	request := roaming.S6aRequest{
		SubscriberIMSI:   "001010123456789",
		VisitedPLMN:      config.PLMN{MCC: "001", MNC: "01"},
		DestinationRealm: "example.net",
		DestinationHost:  "peer.example.net",
	}
	tests := []struct {
		name      string
		procedure string
		send      func(*Handlers) error
		pending   func(*Handlers) *sync.Map
		answer    func(*Handlers, *diam.Message)
	}{
		{name: "AIR-home", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "AIR-routed", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "ULR-home", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ULR-routed", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ECR", procedure: "ECR", send: func(h *Handlers) error {
			return h.SendEquipmentCheck(request.SubscriberIMSI, "490154203237518", 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingS13 }, answer: func(h *Handlers, m *diam.Message) { h.handleECA(nil, m) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owner := &asyncWireLifecycleFixture{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.SetS13Config(config.S13Config{Enabled: true, CheckOnAttach: true, Timeout: time.Millisecond})
			h.asyncRequestTimeoutOverride = time.Millisecond
			h.asyncRequestWriteTimeoutOverride = time.Second
			conn := newBlockingAsyncDiameterConn()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "rapid-answer", OriginRealm: "example.net", DestinationHost: "peer.example.net", Connection: conn}, nil
			}

			sendDone := make(chan error, 1)
			go func() { sendDone <- tc.send(h) }()
			select {
			case <-conn.started:
			case <-time.After(time.Second):
				t.Fatal("request did not enter blocked Diameter write")
			}
			pendingMap := tc.pending(h)
			session := onlyPendingSession(t, pendingMap)
			answerDone := make(chan struct{})
			go func() {
				tc.answer(h, failedRapidAsyncAnswer(tc.procedure, session))
				close(answerDone)
			}()
			// Prove the answer owns the exact pending entry and is waiting for the
			// immutable wire decision before forcing the syscall failure.
			deadline := time.After(time.Second)
			for {
				_, pending := pendingMap.Load(session)
				if !pending {
					break
				}
				select {
				case <-deadline:
					t.Fatal("rapid answer did not claim pending request")
				default:
					runtime.Gosched()
				}
			}
			select {
			case <-answerDone:
				t.Fatal("answer escaped before request-wire outcome")
			default:
			}

			conn.Close()
			select {
			case err := <-sendDone:
				if err == nil {
					t.Fatal("closed request wire returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("request sender did not settle wire failure")
			}
			select {
			case <-answerDone:
			case <-time.After(time.Second):
				t.Fatal("rapid answer remained blocked after wire failure")
			}
			time.Sleep(3 * time.Millisecond)
			if owner.callbacks.Load() != 0 {
				t.Fatalf("cancelled rapid answer/timeout invoked NAS callback %d times", owner.callbacks.Load())
			}
			snapshot := h.InvariantSnapshot()
			if snapshot.PendingAIR+snapshot.PendingULR+snapshot.PendingECR != 0 ||
				snapshot.ActiveRequestTimers != 0 || snapshot.ActiveRequestWireSends != 0 ||
				snapshot.ActiveAnswerCallbacks != 0 || snapshot.ActiveTimeoutCallbacks != 0 ||
				snapshot.ActiveOwnerLeases != 0 {
				t.Fatalf("rapid %s failure leaked owner: %+v", tc.procedure, snapshot)
			}
		})
	}
}

func TestRapidAnswerBeforeWireAdmissionOwnerCancellationAlwaysWakesAndDrainsExactOwner(t *testing.T) {
	request := roaming.S6aRequest{
		SubscriberIMSI:   "001010123456789",
		VisitedPLMN:      config.PLMN{MCC: "001", MNC: "01"},
		DestinationRealm: "example.net",
		DestinationHost:  "peer.example.net",
	}
	tests := []struct {
		name      string
		procedure string
		send      func(*Handlers) error
		pending   func(*Handlers) *sync.Map
		answer    func(*Handlers, *diam.Message)
	}{
		{name: "AIR-home", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "AIR-routed", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "ULR-home", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ULR-routed", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ECR", procedure: "ECR", send: func(h *Handlers) error {
			return h.SendEquipmentCheck(request.SubscriberIMSI, "490154203237518", 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingS13 }, answer: func(h *Handlers, m *diam.Message) { h.handleECA(nil, m) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owner := newBlockedOwnerValidityFixture()
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.SetS13Config(config.S13Config{Enabled: true, CheckOnAttach: true, Timeout: time.Second})
			conn := newBlockingAsyncDiameterConn()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "pre-wire-answer", OriginRealm: "example.net", DestinationHost: "peer.example.net", Connection: conn}, nil
			}

			sendDone := make(chan error, 1)
			go func() { sendDone <- tc.send(h) }()
			select {
			case <-owner.validityEntered:
			case <-time.After(time.Second):
				t.Fatal("request did not reach blocked owner-validity check")
			}

			pendingMap := tc.pending(h)
			session := onlyPendingSession(t, pendingMap)
			answerDone := make(chan struct{})
			go func() {
				tc.answer(h, failedRapidAsyncAnswer(tc.procedure, session))
				close(answerDone)
			}()
			deadline := time.After(time.Second)
			for {
				_, pending := pendingMap.Load(session)
				if !pending {
					break
				}
				select {
				case <-deadline:
					t.Fatal("rapid answer did not claim pending request")
				default:
					runtime.Gosched()
				}
			}
			select {
			case <-answerDone:
				t.Fatal("answer escaped before pre-wire ownership decision")
			default:
			}

			// Model Reset/removal cancelling the Diameter half after the answer
			// has claimed the map entry. The sender still owns the immutable
			// pending pointer and must settle its latch even though delete loses.
			owner.valid.Store(false)
			h.CancelAsyncRequestOwner(515, tc.procedure, 1)
			close(owner.validityRelease)

			select {
			case err := <-sendDone:
				if err == nil {
					t.Fatal("cancelled pre-wire request returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("pre-wire request sender did not settle")
			}
			select {
			case <-answerDone:
			case <-time.After(time.Second):
				t.Fatal("answer remained blocked after pre-wire cancellation")
			}
			if owner.callbacks.Load() != 0 {
				t.Fatalf("cancelled answer invoked NAS callback %d times", owner.callbacks.Load())
			}
			if owner.cancellations.Load() != 1 {
				t.Fatalf("S1 owner cancellations=%d, want one", owner.cancellations.Load())
			}
			snapshot := h.InvariantSnapshot()
			if snapshot.PendingAIR+snapshot.PendingULR+snapshot.PendingECR != 0 ||
				snapshot.ActiveRequestTimers != 0 || snapshot.ActiveRequestWireSends != 0 ||
				snapshot.ActiveAnswerCallbacks != 0 || snapshot.ActiveTimeoutCallbacks != 0 ||
				snapshot.ActiveOwnerLeases != 0 {
				t.Fatalf("cancelled pre-wire %s leaked owner: %+v", tc.procedure, snapshot)
			}
		})
	}
}

func TestRapidAnswerBeforeRejectedWireTransferAlwaysWakesAndDrainsExactOwner(t *testing.T) {
	request := roaming.S6aRequest{
		SubscriberIMSI:   "001010123456789",
		VisitedPLMN:      config.PLMN{MCC: "001", MNC: "01"},
		DestinationRealm: "example.net",
		DestinationHost:  "peer.example.net",
	}
	tests := []struct {
		name      string
		procedure string
		send      func(*Handlers) error
		pending   func(*Handlers) *sync.Map
		answer    func(*Handlers, *diam.Message)
	}{
		{name: "AIR-home", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "AIR-routed", procedure: "AIR", send: func(h *Handlers) error {
			return h.SendAIRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingAIR }, answer: func(h *Handlers, m *diam.Message) { h.handleAIA(nil, m) }},
		{name: "ULR-home", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULR(request.SubscriberIMSI, [3]byte{0x00, 0xf1, 0x10}, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ULR-routed", procedure: "ULR", send: func(h *Handlers) error {
			return h.SendULRToHSS(request, 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingULR }, answer: func(h *Handlers, m *diam.Message) { h.handleULA(nil, m) }},
		{name: "ECR", procedure: "ECR", send: func(h *Handlers) error {
			return h.SendEquipmentCheck(request.SubscriberIMSI, "490154203237518", 515)
		}, pending: func(h *Handlers) *sync.Map { return &h.pendingS13 }, answer: func(h *Handlers, m *diam.Message) { h.handleECA(nil, m) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owner := newBlockedWireAdmissionFixture()
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.SetS13Config(config.S13Config{Enabled: true, CheckOnAttach: true, Timeout: time.Second})
			conn := newBlockingAsyncDiameterConn()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "rejected-wire-owner", OriginRealm: "example.net", DestinationHost: "peer.example.net", Connection: conn}, nil
			}

			sendDone := make(chan error, 1)
			go func() { sendDone <- tc.send(h) }()
			select {
			case <-owner.wireEntered:
			case <-time.After(time.Second):
				t.Fatal("request did not reach blocked wire-transfer gate")
			}

			pendingMap := tc.pending(h)
			session := onlyPendingSession(t, pendingMap)
			answerDone := make(chan struct{})
			go func() {
				tc.answer(h, failedRapidAsyncAnswer(tc.procedure, session))
				close(answerDone)
			}()
			deadline := time.After(time.Second)
			for {
				_, pending := pendingMap.Load(session)
				if !pending {
					break
				}
				select {
				case <-deadline:
					t.Fatal("rapid answer did not claim pending request")
				default:
					runtime.Gosched()
				}
			}
			select {
			case <-answerDone:
				t.Fatal("answer escaped before rejected wire-transfer decision")
			default:
			}

			// Cancel the exact request after validity passed but before the
			// association/lifetime owner can transfer into the wire operation.
			h.CancelAsyncRequestOwner(515, tc.procedure, 1)
			close(owner.wireRelease)

			select {
			case err := <-sendDone:
				if err == nil {
					t.Fatal("rejected wire transfer returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("wire-transfer sender did not settle")
			}
			select {
			case <-answerDone:
			case <-time.After(time.Second):
				t.Fatal("answer remained blocked after wire-transfer rejection")
			}
			select {
			case <-conn.started:
				t.Fatal("rejected request emitted Diameter bytes")
			default:
			}
			if owner.callbacks.Load() != 0 {
				t.Fatalf("cancelled answer invoked NAS callback %d times", owner.callbacks.Load())
			}
			if owner.cancellations.Load() != 1 {
				t.Fatalf("S1 owner cancellations=%d, want one", owner.cancellations.Load())
			}
			snapshot := h.InvariantSnapshot()
			if snapshot.PendingAIR+snapshot.PendingULR+snapshot.PendingECR != 0 ||
				snapshot.ActiveRequestTimers != 0 || snapshot.ActiveRequestWireSends != 0 ||
				snapshot.ActiveAnswerCallbacks != 0 || snapshot.ActiveTimeoutCallbacks != 0 ||
				snapshot.ActiveOwnerLeases != 0 {
				t.Fatalf("rejected pre-wire %s leaked owner: %+v", tc.procedure, snapshot)
			}
		})
	}
}

var _ ResultHandler = (*asyncWireLifecycleFixture)(nil)
var _ ResultHandler = (*blockedOwnerValidityFixture)(nil)
var _ ResultHandler = (*blockedWireAdmissionFixture)(nil)
var _ diam.Conn = (*blockingAsyncDiameterConn)(nil)
