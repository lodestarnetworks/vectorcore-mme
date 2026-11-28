// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/diameter/peer"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

// These are public deterministic RAND/AUTS bytes, never a subscriber vector.
func resyncPublicParameter() []byte {
	out := make([]byte, 30)
	for i := range out {
		out[i] = byte(0x40 + i)
	}
	return out
}

func resyncSendCases() []struct {
	name  string
	send  func(*Handlers, []byte) error
	host  string
	realm string
} {
	request := roaming.S6aRequest{
		SubscriberIMSI:   "001010123456789",
		VisitedPLMN:      config.PLMN{MCC: "001", MNC: "01"},
		DestinationRealm: "remote.example.net",
		DestinationHost:  "hss.remote.example.net",
	}
	relay := request
	relay.DestinationHost = ""
	return []struct {
		name  string
		send  func(*Handlers, []byte) error
		host  string
		realm string
	}{
		{"home", func(h *Handlers, b []byte) error {
			return h.SendResynchronizationAIR(request.SubscriberIMSI, [3]byte{0, 0xf1, 0x10}, 515, b)
		}, "selected.example.net", "example.net"},
		{"routed-host", func(h *Handlers, b []byte) error {
			return h.SendResynchronizationAIRToHSS(request, 515, b)
		}, request.DestinationHost, request.DestinationRealm},
		{"routed-relay", func(h *Handlers, b []byte) error {
			return h.SendResynchronizationAIRToHSS(relay, 515, b)
		}, "", relay.DestinationRealm},
	}
}

type recordingResyncConn struct {
	*blockingAsyncDiameterConn
	mu   sync.Mutex
	wire []byte
}

func (c *recordingResyncConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.wire = append([]byte(nil), b...)
	c.mu.Unlock()
	return c.blockingAsyncDiameterConn.Write(b)
}
func (c *recordingResyncConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }

func resyncAssertDrained(t *testing.T, h *Handlers) {
	t.Helper()
	s := h.InvariantSnapshot()
	if s.PendingAIR+s.PendingULR+s.PendingECR != 0 || s.ActiveRequestTimers != 0 ||
		s.ActiveRequestWireSends != 0 || s.ActiveAnswerCallbacks != 0 ||
		s.ActiveTimeoutCallbacks != 0 || s.ActiveOwnerLeases != 0 {
		t.Fatalf("resynchronization AIR owner not drained: %+v", s)
	}
}

func resyncWait(t *testing.T, ch <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatalf("%s deadline", name)
	}
}

func resyncRelease(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// resyncWireAVPs inspects the actual serialized bytes independently of the
// default go-diameter decoding dictionary. It is test-only and accepts no I/O.
type resyncWireAVP struct {
	code   uint32
	flags  byte
	vendor uint32
	body   []byte
}

func resyncWireAVPs(t *testing.T, raw []byte) []resyncWireAVP {
	t.Helper()
	var rows []resyncWireAVP
	for len(raw) != 0 {
		if len(raw) < 8 {
			t.Fatal("truncated public AVP header")
		}
		length := int(raw[5])<<16 | int(raw[6])<<8 | int(raw[7])
		header := 8
		if raw[4]&0x80 != 0 {
			header = 12
		}
		padded := (length + 3) &^ 3
		if length < header || padded > len(raw) {
			t.Fatal("invalid serialized AVP length")
		}
		vendor := uint32(0)
		if header == 12 {
			vendor = binary.BigEndian.Uint32(raw[8:12])
		}
		for _, b := range raw[length:padded] {
			if b != 0 {
				t.Fatal("nonzero serialized AVP padding")
			}
		}
		rows = append(rows, resyncWireAVP{binary.BigEndian.Uint32(raw[:4]), raw[4], vendor, append([]byte(nil), raw[header:length]...)})
		raw = raw[padded:]
	}
	return rows
}
func resyncWireFind(t *testing.T, rows []resyncWireAVP, code uint32) *resyncWireAVP {
	t.Helper()
	var found *resyncWireAVP
	for i := range rows {
		if rows[i].code == code {
			if found != nil {
				t.Fatal("duplicate serialized public AVP")
			}
			found = &rows[i]
		}
	}
	return found
}

func TestResynchronizationAIRSerialized1411AndRoutedWireLifecycle(t *testing.T) {
	for _, tc := range resyncSendCases() {
		t.Run(tc.name, func(t *testing.T) {
			owner := &asyncWireLifecycleFixture{}
			h := NewHandlers(config.S6aConfig{AIR: config.S6aAIRConfig{RequestedVectors: 1}},
				testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.asyncRequestTimeoutOverride = time.Second
			h.asyncRequestWriteTimeoutOverride = time.Second
			conn := &recordingResyncConn{blockingAsyncDiameterConn: newBlockingAsyncDiameterConn()}
			defer conn.Close()
			h.selectPeerOverride = func(_ uint32, realm string) (*peer.Peer, error) {
				if realm != tc.realm {
					t.Errorf("selected realm %q, want %q", realm, tc.realm)
				}
				return &peer.Peer{Name: "public-resync", DestinationHost: "selected.example.net", Connection: conn}, nil
			}
			payload := resyncPublicParameter()
			done := make(chan error, 1)
			go func() { done <- tc.send(h, payload) }()
			resyncWait(t, conn.started, "actual resync wire")
			conn.mu.Lock()
			wire := append([]byte(nil), conn.wire...)
			conn.mu.Unlock()
			if len(wire) < 20 || wire[0] != 1 || int(wire[1])<<16|int(wire[2])<<8|int(wire[3]) != len(wire) ||
				wire[4]&0x80 == 0 || int(wire[5])<<16|int(wire[6])<<8|int(wire[7]) != int(diam.AuthenticationInformation) ||
				binary.BigEndian.Uint32(wire[8:12]) != appIDS6a {
				t.Fatal("invalid serialized Diameter AIR header")
			}
			top := resyncWireAVPs(t, wire[20:])
			grouped := resyncWireFind(t, top, uint32(avp.RequestedEUTRANAuthenticationInfo))
			if grouped == nil || grouped.vendor != 10415 || grouped.flags&0xc0 != 0xc0 {
				t.Fatal("serialized Requested-EUTRAN-Authentication-Info absent or invalid")
			}
			nested := resyncWireAVPs(t, grouped.body)
			param := resyncWireFind(t, nested, 1411)
			if param == nil || param.vendor != 10415 || param.flags&0xc0 != 0xc0 || !bytes.Equal(param.body, payload) {
				t.Fatal("serialized AVP1411 must be vendor10415 V+M exact RAND16||AUTS14")
			}
			count := resyncWireFind(t, nested, uint32(avp.NumberOfRequestedVectors))
			if resyncWireFind(t, top, 1411) != nil || count == nil || len(count.body) != 4 || binary.BigEndian.Uint32(count.body) != 1 {
				t.Fatal("resync must occur once inside the unchanged requested-vector group")
			}
			host := resyncWireFind(t, top, uint32(avp.DestinationHost))
			if tc.host == "" {
				if host != nil {
					t.Fatal("relay AIR must omit Destination-Host")
				}
			} else if host == nil || string(host.body) != tc.host {
				t.Fatal("resync changed verified Destination-Host routing")
			}
			realm := resyncWireFind(t, top, uint32(avp.DestinationRealm))
			if realm == nil || string(realm.body) != tc.realm {
				t.Fatal("resync changed Destination-Realm")
			}
			// An ordinary AIR still has no resynchronization parameter.
			ordinary := h.buildAIR("ordinary-public", "001010123456789", [3]byte{0, 0xf1, 0x10}, "", "example.net")
			og := findAVP(ordinary, avp.RequestedEUTRANAuthenticationInfo).Data.(*diam.GroupedAVP)
			for _, a := range og.AVP {
				if uint32(a.Code) == 1411 {
					t.Fatal("ordinary AIR gained resync")
				}
			}
			resyncRelease(conn.release)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("resync send did not settle")
			}
			s := h.InvariantSnapshot()
			if s.PendingAIR != 1 || s.ActiveRequestTimers != 1 || s.ActiveOwnerLeases != 1 || s.ActiveRequestWireSends != 0 {
				t.Fatalf("successful resync pending ownership: %+v", s)
			}
			session := onlyPendingSession(t, &h.pendingAIR)
			h.handleAIA(nil, failedRapidAsyncAnswer("AIR", session))
			if owner.callbacks.Load() != 1 {
				t.Fatal("settled resync answer did not reach exactly one owned callback")
			}
			resyncAssertDrained(t, h)
		})
	}
}

func TestResynchronizationAIRInvalidLengthBeforeOwnerOrWire(t *testing.T) {
	for _, tc := range resyncSendCases() {
		for _, size := range []int{0, 14, 29, 31} {
			owner := &asyncWireLifecycleFixture{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			called := false
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) { called = true; return nil, nil }
			if tc.send(h, make([]byte, size)) == nil || called || owner.nextGeneration.Load() != 0 {
				t.Fatalf("%s length%d admitted routing/owner", tc.name, size)
			}
			resyncAssertDrained(t, h)
		}
	}
}

func TestResynchronizationAIRCancelledBeforeWirePreservesExactOwner(t *testing.T) {
	for _, tc := range resyncSendCases() {
		t.Run(tc.name, func(t *testing.T) {
			owner := newBlockedOwnerValidityFixture()
			defer resyncRelease(owner.validityRelease)
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			conn := newBlockingAsyncDiameterConn()
			defer conn.Close()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "public-resync-cancel", DestinationHost: "selected.example.net", Connection: conn}, nil
			}
			done := make(chan error, 1)
			go func() { done <- tc.send(h, resyncPublicParameter()) }()
			resyncWait(t, owner.validityEntered, "resync pending publication")
			session := onlyPendingSession(t, &h.pendingAIR)
			answer := make(chan struct{})
			go func() { h.handleAIA(nil, failedRapidAsyncAnswer("AIR", session)); close(answer) }()
			deadline := time.Now().Add(time.Second)
			for {
				if _, pending := h.pendingAIR.Load(session); !pending {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("rapid resync answer did not claim exact pending")
				}
				runtime.Gosched()
			}
			owner.valid.Store(false)
			h.CancelAsyncRequestOwner(515, "AIR", 1)
			resyncRelease(owner.validityRelease)
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("cancelled resync returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("cancelled resync sender remained blocked")
			}
			resyncWait(t, answer, "cancelled resync answer")
			select {
			case <-conn.started:
				t.Fatal("cancelled resync emitted Diameter bytes")
			default:
			}
			if owner.callbacks.Load() != 0 || owner.cancellations.Load() != 1 {
				t.Fatal("cancelled resync produced callback or lost cancellation ownership")
			}
			resyncAssertDrained(t, h)
		})
	}
}

func TestResynchronizationAIRRapidAnswerWriteFailureDrains(t *testing.T) {
	for _, tc := range resyncSendCases() {
		t.Run(tc.name, func(t *testing.T) {
			owner := &asyncWireLifecycleFixture{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{}, uecontext.NewManager(), owner, zap.NewNop())
			h.asyncRequestWriteTimeoutOverride = time.Second
			conn := newBlockingAsyncDiameterConn()
			defer conn.Close()
			h.selectPeerOverride = func(uint32, string) (*peer.Peer, error) {
				return &peer.Peer{Name: "public-resync-write-failure", DestinationHost: "selected.example.net", Connection: conn}, nil
			}
			done := make(chan error, 1)
			go func() { done <- tc.send(h, resyncPublicParameter()) }()
			resyncWait(t, conn.started, "resync write entry")
			session := onlyPendingSession(t, &h.pendingAIR)
			answer := make(chan struct{})
			go func() { h.handleAIA(nil, failedRapidAsyncAnswer("AIR", session)); close(answer) }()
			deadline := time.Now().Add(time.Second)
			for {
				if _, pending := h.pendingAIR.Load(session); !pending {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("rapid answer did not claim resync pending")
				}
				runtime.Gosched()
			}
			conn.Close()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("failed resync wire returned success")
				}
			case <-time.After(time.Second):
				t.Fatal("failed resync write did not settle")
			}
			resyncWait(t, answer, "failed resync answer latch")
			if owner.callbacks.Load() != 0 {
				t.Fatal("failed resync wire admitted NAS answer")
			}
			resyncAssertDrained(t, h)
		})
	}
}
