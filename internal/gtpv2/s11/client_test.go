// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
)

func TestBuildEchoResponseUsesConfiguredRecoveryRestartCounter(t *testing.T) {
	client, err := NewClient(config.S11Config{
		BindAddress:            "127.0.0.1",
		BindPort:               2123,
		RecoveryRestartCounter: 0x19,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	got := client.buildEchoResponse(0x241)
	want := []byte{
		0x40, 0x02, 0x00, 0x09,
		0x00, 0x02, 0x41, 0x00,
		0x03, 0x00, 0x01, 0x00, 0x19,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Echo Response\n got %x\nwant %x", got, want)
	}
}

func TestSendCSRIncludesRecoveryOnlyOnFirstContactWithPeer(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{RecoveryRestartCounter: 0x2a}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	request := &gtpv2.CreateSessionRequest{
		CorrelationID: "test/recovery-csr",
		SGWAddress:    peer.LocalAddr().String(), IMSI: "001010123456789", MSISDN: "447700900123",
		APN: "test-apn", RATType: gtpv2.RATTypeEUTRAN, LocalS11TEID: 1,
		LocalS11IP: net.ParseIP("127.0.0.1"), PGWIP: net.ParseIP("198.51.100.168"),
		PDNType: gtpv2.PDNTypeIPv4, DefaultEBI: 5, BearerQCI: 9,
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := client.SendCSR(uint32(attempt+1), request); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 65535)
		n, _, err := peer.ReadFromUDP(buffer)
		if err != nil {
			t.Fatal(err)
		}
		message, err := gtpv2.Decode(buffer[:n])
		if err != nil {
			t.Fatal(err)
		}
		recovery := gtpv2.FindIE(message.IEs, gtpv2.IETypeRecovery, 0)
		if attempt == 0 && (recovery == nil || len(recovery.Value) != 1 || recovery.Value[0] != 0x2a) {
			t.Fatalf("first-contact Recovery IE = %+v, want counter 42", recovery)
		}
		if attempt == 1 && recovery != nil {
			t.Fatalf("repeat Create Session unexpectedly included Recovery IE: %+v", recovery)
		}
		client.completePending(&client.pendingCSR, uint32(attempt+1))
	}
}

type transactionTestHandler struct {
	csr  chan csrOutcome
	mbr  chan mbrOutcome
	rabr chan rabrOutcome
	dsr  chan dsrOutcome
}

type csrOutcome struct {
	correlationID string
	resp          *gtpv2.CreateSessionResponse
	err           error
}

type mbrOutcome struct {
	correlationID string
	resp          *gtpv2.ModifyBearerResponse
	err           error
}

type rabrOutcome struct {
	result *gtpv2.ReleaseAccessBearersResult
	err    error
}

type dsrOutcome struct {
	correlationID string
	result        *gtpv2.DeleteSessionResult
	err           error
}

func (h *transactionTestHandler) HandleCSRResult(_ uint32, correlationID string, resp *gtpv2.CreateSessionResponse, err error) {
	h.csr <- csrOutcome{correlationID: correlationID, resp: resp, err: err}
}
func (h *transactionTestHandler) HandleMBRResult(_ uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error) {
	if h.mbr != nil {
		h.mbr <- mbrOutcome{correlationID: correlationID, resp: resp, err: err}
	}
}
func (h *transactionTestHandler) HandleDSRResult(_ uint32, correlationID string, result *gtpv2.DeleteSessionResult, err error) {
	if h.dsr != nil {
		h.dsr <- dsrOutcome{correlationID: correlationID, result: result, err: err}
	}
}
func (h *transactionTestHandler) HandleRABRResult(_ uint32, result *gtpv2.ReleaseAccessBearersResult, err error) {
	if h.rabr != nil {
		h.rabr <- rabrOutcome{result: result, err: err}
	}
}
func (*transactionTestHandler) HandleDownlinkDataNotification(string, *gtpv2.DownlinkDataNotification) {
}
func (*transactionTestHandler) HandleCreateBearerRequest(string, *gtpv2.CreateBearerRequest) {}
func (*transactionTestHandler) HandleUpdateBearerRequest(string, *gtpv2.UpdateBearerRequest) {}
func (*transactionTestHandler) HandleDeleteBearerRequest(string, *gtpv2.DeleteBearerRequest) {}

func TestCSRTransactionRetransmitsAndTimesOutExactlyOnce(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{
		RecoveryRestartCounter: 0x2a,
		TransactionTimeout:     15 * time.Millisecond,
		MaxRetries:             2,
	}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{csr: make(chan csrOutcome, 2)}
	client.SetHandler(handler)
	request := &gtpv2.CreateSessionRequest{
		CorrelationID: "test/timeout-csr",
		SGWAddress:    peer.LocalAddr().String(), IMSI: "001010123456789", MSISDN: "447700900123",
		APN: "test-apn", RATType: gtpv2.RATTypeEUTRAN, LocalS11TEID: 1,
		LocalS11IP: net.ParseIP("127.0.0.1"), PGWIP: net.ParseIP("198.51.100.168"),
		PDNType: gtpv2.PDNTypeIPv4, DefaultEBI: 5, BearerQCI: 9,
	}
	if err := client.SendCSR(77, request); err != nil {
		t.Fatal(err)
	}
	var first []byte
	for attempt := 0; attempt < 3; attempt++ {
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 65535)
		n, _, err := peer.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("read attempt %d: %v", attempt+1, err)
		}
		wire := append([]byte(nil), buffer[:n]...)
		if attempt == 0 {
			first = wire
		} else if !bytes.Equal(wire, first) {
			t.Fatalf("retransmission %d changed the encoded transaction", attempt)
		}
	}
	select {
	case outcome := <-handler.csr:
		if outcome.err == nil || !strings.Contains(outcome.err.Error(), "timed out after 3 attempts") {
			t.Fatalf("timeout callback error = %v", outcome.err)
		}
		if outcome.correlationID != request.CorrelationID || outcome.resp == nil || outcome.resp.SeqNum != 1 ||
			outcome.resp.Peer != request.SGWAddress || outcome.resp.ExpectedMMES11TEID != request.LocalS11TEID ||
			outcome.resp.ResponseHeaderTEID != 0 {
			t.Fatalf("timeout callback envelope = %+v correlation=%q", outcome.resp, outcome.correlationID)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for transaction failure callback")
	}
	select {
	case outcome := <-handler.csr:
		t.Fatalf("duplicate transaction callback: %+v", outcome)
	case <-time.After(30 * time.Millisecond):
	}
	if _, ok := client.pendingCSR.Load(uint32(1)); ok {
		t.Fatal("timed-out CSR remained pending")
	}
}

func TestNextSequenceWrapsWithinGTPv2WireWidth(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.seq.Store(1<<24 - 2)
	if got := client.nextSeq(); got != 1<<24-1 {
		t.Fatalf("last sequence = %d, want %d", got, 1<<24-1)
	}
	if got := client.nextSeq(); got != 1 {
		t.Fatalf("wrapped sequence = %d, want 1", got)
	}
}

func TestReservePendingSequenceSkipsOccupiedSlotAtWireWrap(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.seq.Store(maxGTPv2Sequence - 1)
	occupied := &pending{done: make(chan struct{})}
	// Occupancy in a different procedure map still reserves the shared wire
	// sequence globally.
	client.pendingCSR.Store(maxGTPv2Sequence, occupied)

	var registered uint32
	seq, reserved, err := client.reservePendingSequence(&client.pendingRAB, func(seq uint32) *pending {
		return &pending{done: make(chan struct{})}
	}, func(seq uint32) error {
		registered = seq
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seq != 1 || registered != 1 {
		t.Fatalf("reserved sequence=%d registered=%d, want wrapped free sequence 1", seq, registered)
	}
	if got, ok := client.pendingCSR.Load(maxGTPv2Sequence); !ok || got != occupied {
		t.Fatalf("occupied wrap slot was overwritten: got=%p ok=%v want=%p", got, ok, occupied)
	}
	if got, ok := client.pendingRAB.Load(seq); !ok || got != reserved {
		t.Fatalf("new wrapped reservation missing: got=%p ok=%v want=%p", got, ok, reserved)
	}
	client.completePendingExact(&client.pendingRAB, seq, reserved)
	client.completePendingExact(&client.pendingCSR, maxGTPv2Sequence, occupied)
}

func TestConcurrentOldResponseCannotDeleteReusedSequence(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	const seq = uint32(77)
	old := &pending{done: make(chan struct{}), remote: "127.0.0.1:2123"}
	newGeneration := &pending{done: make(chan struct{}), remote: "127.0.0.1:2123"}
	client.pendingMBR.Store(seq, old)
	loaded := make(chan struct{})
	resume := make(chan struct{})
	type completion struct {
		pending *pending
		ok      bool
	}
	completed := make(chan completion, 1)
	go func() {
		got, ok := client.completePendingFromPeerObserved(
			&client.pendingMBR, seq, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2123},
			func() {
				close(loaded)
				<-resume
			},
		)
		completed <- completion{pending: got, ok: ok}
	}()
	select {
	case <-loaded:
	case <-time.After(time.Second):
		t.Fatal("old response did not reach observed-pending barrier")
	}
	// The old response has validated peer and captured the old pointer. Model
	// wrap/reuse before it reaches CompareAndDelete.
	client.pendingMBR.Store(seq, newGeneration)
	close(resume)
	select {
	case result := <-completed:
		if result.ok || result.pending != nil {
			t.Fatal("stale response completed a reused sequence")
		}
	case <-time.After(time.Second):
		t.Fatal("old response completion remained blocked")
	}
	if got, exists := client.pendingMBR.Load(seq); !exists || got != newGeneration {
		t.Fatalf("new generation lost after stale completion: got=%p exists=%v", got, exists)
	}
	select {
	case <-newGeneration.done:
		t.Fatal("stale completion closed the new generation")
	default:
	}
	if got, completed := client.completePendingExact(&client.pendingMBR, seq, newGeneration); !completed || got != newGeneration {
		t.Fatal("exact new generation could not complete")
	}
}

func TestTransactionEnvelopeCoversConfiguredRetriesAndSaturates(t *testing.T) {
	client, err := NewClient(config.S11Config{TransactionTimeout: 4 * time.Second, MaxRetries: 10}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := client.TransactionEnvelope(), 44*time.Second; got != want {
		t.Fatalf("transaction envelope got %s, want %s", got, want)
	}
	client.cfg.TransactionTimeout = time.Duration(1<<63 - 1)
	if got := client.TransactionEnvelope(); got != time.Duration(1<<63-1) {
		t.Fatalf("overflowing transaction envelope got %s", got)
	}
}

func TestCorrelatedResponseRequiresExactPeer(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	p := &pending{remote: "127.0.0.1:2123", done: make(chan struct{})}
	client.pendingCSR.Store(uint32(7), p)
	if _, ok := client.completePendingFromPeer(
		&client.pendingCSR, 7, &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 2123},
	); ok {
		t.Fatal("response from the wrong IP completed the transaction")
	}
	if _, ok := client.pendingCSR.Load(uint32(7)); !ok {
		t.Fatal("wrong-peer response removed the pending transaction")
	}
	if _, ok := client.completePendingFromPeer(
		&client.pendingCSR, 7, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2124},
	); ok {
		t.Fatal("response from the wrong port completed the transaction")
	}
	if _, ok := client.completePendingFromPeer(
		&client.pendingCSR, 7, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2123},
	); !ok {
		t.Fatal("response from the expected peer did not complete the transaction")
	}
}

func TestRABRTimeoutPreservesTransactionIdentity(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: 10 * time.Millisecond}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{rabr: make(chan rabrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.ReleaseAccessBearersRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x10203040,
		MMES11TEID: 0x50607080, APN: "ims", DefaultEBI: 6,
		SessionState: "active", LastS11Procedure: "modify-bearer", TransactionID: "release-77",
	}
	if _, err := client.SendRABR(77, request); err != nil {
		t.Fatal(err)
	}
	select {
	case outcome := <-handler.rabr:
		if outcome.err == nil || outcome.result == nil {
			t.Fatalf("timeout outcome = %+v", outcome)
		}
		if outcome.result.Peer != request.SGWAddress || outcome.result.RequestedSGWCTEID != request.SGWC_TEID ||
			outcome.result.RequestedMMES11TEID != request.MMES11TEID || outcome.result.DefaultEBI != request.DefaultEBI ||
			outcome.result.TransactionID != request.TransactionID || outcome.result.SeqNum == 0 {
			t.Fatalf("timeout result lost transaction identity: %+v", outcome.result)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for RABR failure callback")
	}
}

func TestCorrelatedMBRTimeoutPreservesExactTransactionEnvelope(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: 10 * time.Millisecond}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{mbr: make(chan mbrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.ModifyBearerRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x10203040,
		ExpectedMMES11TEID: 0x50607080, CorrelationID: "s1-access-mbr/77/g9",
		EBI: 6, ENBU_TEID: 0x11223344, ENBU_IP: net.ParseIP("192.0.2.10").To4(),
	}
	if err := client.SendMBR(77, request); err != nil {
		t.Fatal(err)
	}
	select {
	case outcome := <-handler.mbr:
		if outcome.err == nil || outcome.resp == nil || outcome.correlationID != request.CorrelationID {
			t.Fatalf("timeout outcome = %+v", outcome)
		}
		if outcome.resp.Peer != request.SGWAddress || outcome.resp.SeqNum == 0 ||
			outcome.resp.RequestedSGWCTEID != request.SGWC_TEID ||
			outcome.resp.ExpectedMMES11TEID != request.ExpectedMMES11TEID ||
			outcome.resp.ResponseHeaderTEID != 0 {
			t.Fatalf("MBR timeout lost exact envelope: %+v", outcome.resp)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for MBR failure callback")
	}
}

func TestOwnedRABRRegistersExactSequenceBeforePendingAndWire(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	request := &gtpv2.ReleaseAccessBearersRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x10203040,
		MMES11TEID: 0x50607080, APN: "ims", DefaultEBI: 6, TransactionID: "s1-replacement/rabr/1/g2",
	}
	var registered uint32
	if err := client.SendOwnedRABR(77, request, func(seq uint32) error {
		registered = seq
		if seq == 0 {
			t.Fatal("owned RABR registered sequence zero")
		}
		if _, exists := client.pendingRAB.Load(seq); exists {
			t.Fatal("owned RABR entered pending map before owner registration")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, exists := client.pendingRAB.Load(registered); !exists {
		t.Fatal("owned RABR missing from pending map after send")
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := gtpv2.Decode(buf[:n])
	if err != nil || msg.SeqNum != registered {
		t.Fatalf("wire sequence got msg=%+v err=%v, want %d", msg, err, registered)
	}
	client.completePending(&client.pendingRAB, registered)
}

func TestOwnedRABRRegistrationRejectionHasNoPendingOrWireSideEffect(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	request := &gtpv2.ReleaseAccessBearersRequest{SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 1, MMES11TEID: 2}
	var rejectedSeq uint32
	if err := client.SendOwnedRABR(1, request, func(seq uint32) error {
		rejectedSeq = seq
		return errors.New("owner changed")
	}); err == nil {
		t.Fatal("owned RABR accepted rejected registration")
	}
	if _, exists := client.pendingRAB.Load(rejectedSeq); exists {
		t.Fatal("rejected owned RABR entered pending map")
	}
	if err := peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peer.ReadFromUDP(make([]byte, 256)); err == nil {
		t.Fatal("rejected owned RABR reached wire")
	}
}

func TestOwnedRABRTimeoutPreservesRegisteredSequence(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: 10 * time.Millisecond}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{rabr: make(chan rabrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.ReleaseAccessBearersRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x10203040,
		MMES11TEID: 0x50607080, APN: "ims", DefaultEBI: 6, TransactionID: "s1-replacement/rabr/77/g9",
	}
	var registered uint32
	if err := client.SendOwnedRABR(77, request, func(seq uint32) error { registered = seq; return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case outcome := <-handler.rabr:
		if outcome.err == nil || outcome.result == nil || outcome.result.SeqNum != registered || registered == 0 {
			t.Fatalf("owned RABR timeout lost exact sequence: registered=%d outcome=%+v", registered, outcome)
		}
		if outcome.result.Peer != request.SGWAddress || outcome.result.RequestedSGWCTEID != request.SGWC_TEID ||
			outcome.result.RequestedMMES11TEID != request.MMES11TEID || outcome.result.TransactionID != request.TransactionID {
			t.Fatalf("owned RABR timeout lost correlation: %+v", outcome.result)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for owned RABR timeout")
	}
}

func TestDSRResponseRequiresExactMMES11HeaderTEID(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{dsr: make(chan dsrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.DeleteSessionRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x11223344,
		LocalS11TEID: 0x55667788, LocalS11IP: net.ParseIP("127.0.0.1"), EBI: 5,
	}
	if err := client.SendDSR(88, request); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	response := func(teid uint32) []byte {
		return gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: teid, SeqNum: wire.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
	}
	remote := peer.LocalAddr().(*net.UDPAddr)
	client.dispatch(response(request.LocalS11TEID+1), remote)
	if _, pending := client.pendingDSR.Load(wire.SeqNum); !pending {
		t.Fatal("wrong-TEID DSRsp consumed the exact pending transaction")
	}
	select {
	case outcome := <-handler.dsr:
		t.Fatalf("wrong-TEID DSRsp triggered cleanup callback: %+v", outcome)
	default:
	}

	client.dispatch(response(request.LocalS11TEID), remote)
	select {
	case outcome := <-handler.dsr:
		if outcome.err != nil || outcome.result == nil || outcome.result.LinkedEBI != request.EBI ||
			outcome.result.SeqNum != wire.SeqNum || outcome.result.ResponseHeaderTEID != request.LocalS11TEID {
			t.Fatalf("exact DSRsp callback got %+v", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("exact DSRsp did not complete transaction")
	}
	if _, pending := client.pendingDSR.Load(wire.SeqNum); pending {
		t.Fatal("exact DSRsp remained pending")
	}
}

func TestOwnedDSRRegistersExactSequenceBeforeWireAndTimeoutPreservesEnvelope(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: 20 * time.Millisecond, MaxRetries: 0}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{dsr: make(chan dsrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.DeleteSessionRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x11112222,
		LocalS11TEID: 0x33334444, LocalS11IP: net.ParseIP("127.0.0.1"), EBI: 6,
		CorrelationID: "s1-dsr/owner/g7",
	}
	var registered uint32
	if err := client.SendOwnedDSR(99, request, func(seq uint32) error {
		if seq == 0 {
			t.Fatal("owned DSR allocated sentinel sequence zero")
		}
		if _, published := client.pendingDSR.Load(seq); published {
			t.Fatal("owned DSR pending transaction published before external owner registration")
		}
		registered = seq
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if wire.Type != gtpv2.MsgDeleteSessionRequest || wire.SeqNum != registered || wire.TEID != request.SGWC_TEID {
		t.Fatalf("wire DSR type=%d seq=%d teid=%#x, want type=%d seq=%d teid=%#x",
			wire.Type, wire.SeqNum, wire.TEID, gtpv2.MsgDeleteSessionRequest, registered, request.SGWC_TEID)
	}
	select {
	case outcome := <-handler.dsr:
		if outcome.err == nil || outcome.correlationID != request.CorrelationID || outcome.result == nil {
			t.Fatalf("owned DSR timeout outcome=%+v", outcome)
		}
		result := outcome.result
		if result.Peer != request.SGWAddress || result.SeqNum != registered ||
			result.RequestedSGWCTEID != request.SGWC_TEID || result.ExpectedMMES11TEID != request.LocalS11TEID ||
			result.ResponseHeaderTEID != 0 || result.LinkedEBI != request.EBI {
			t.Fatalf("owned DSR timeout lost exact envelope: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for exact owned DSR timeout")
	}
	if _, pending := client.pendingDSR.Load(registered); pending {
		t.Fatal("owned DSR remained pending after exact timeout callback")
	}
}

func TestCSRWrongHeaderTEIDDoesNotConsumePendingBeforeExactResponse(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{csr: make(chan csrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.CreateSessionRequest{
		CorrelationID: "test/wrong-teid-csr",
		SGWAddress:    peer.LocalAddr().String(), IMSI: "001010123456789", MSISDN: "447700900123",
		APN: "internet", RATType: gtpv2.RATTypeEUTRAN, LocalS11TEID: 0x55667788,
		LocalS11IP: net.ParseIP("127.0.0.1"), PGWIP: net.ParseIP("198.51.100.168"),
		PDNType: gtpv2.PDNTypeIPv4, DefaultEBI: 5, BearerQCI: 9,
	}
	if err := client.SendCSR(88, request); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	response := func(teid uint32) []byte {
		return gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgCreateSessionResponse, TEID: teid, SeqNum: wire.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestRejected)},
		})
	}
	remote := peer.LocalAddr().(*net.UDPAddr)
	client.dispatch(response(request.LocalS11TEID+1), remote)
	if _, pending := client.pendingCSR.Load(wire.SeqNum); !pending {
		t.Fatal("wrong-TEID CSRsp consumed the exact pending transaction")
	}
	select {
	case outcome := <-handler.csr:
		t.Fatalf("wrong-TEID CSRsp triggered owner callback: %+v", outcome)
	default:
	}

	client.dispatch(response(request.LocalS11TEID), remote)
	select {
	case outcome := <-handler.csr:
		if outcome.err != nil {
			t.Fatalf("exact rejected CSRsp callback error = %v", outcome.err)
		}
		if outcome.correlationID != request.CorrelationID || outcome.resp == nil ||
			outcome.resp.Peer != request.SGWAddress || outcome.resp.SeqNum != wire.SeqNum ||
			outcome.resp.ExpectedMMES11TEID != request.LocalS11TEID ||
			outcome.resp.ResponseHeaderTEID != request.LocalS11TEID {
			t.Fatalf("exact CSRsp callback envelope = %+v correlation=%q", outcome.resp, outcome.correlationID)
		}
	case <-time.After(time.Second):
		t.Fatal("exact CSRsp did not complete transaction")
	}
	if _, pending := client.pendingCSR.Load(wire.SeqNum); pending {
		t.Fatal("exact CSRsp remained pending")
	}
}

func TestMBRWrongHeaderTEIDDoesNotConsumePendingBeforeExactResponse(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{mbr: make(chan mbrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.ModifyBearerRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x11223344,
		ExpectedMMES11TEID: 0x55667788, CorrelationID: "s1-access-mbr/88/g3",
		EBI: 6, ENBU_TEID: 0x10203040, ENBU_IP: net.ParseIP("192.0.2.6").To4(),
	}
	if err := client.SendMBR(88, request); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	response := func(teid uint32) []byte {
		return gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgModifyBearerResponse, TEID: teid, SeqNum: wire.SeqNum,
			IEs: []gtpv2.IE{
				gtpv2.EncodeCause(gtpv2.CauseRequestAccepted),
				gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{
					gtpv2.EncodeEBI(request.EBI, 0),
					gtpv2.EncodeCause(gtpv2.CauseRequestAccepted),
				}),
			},
		})
	}
	remote := peer.LocalAddr().(*net.UDPAddr)
	client.dispatch(response(request.ExpectedMMES11TEID+1), remote)
	if _, pending := client.pendingMBR.Load(wire.SeqNum); !pending {
		t.Fatal("wrong-TEID MBRsp consumed the exact pending transaction")
	}
	select {
	case outcome := <-handler.mbr:
		t.Fatalf("wrong-TEID MBRsp triggered owner callback: %+v", outcome)
	default:
	}

	client.dispatch(response(request.ExpectedMMES11TEID), remote)
	select {
	case outcome := <-handler.mbr:
		if outcome.err != nil || outcome.correlationID != request.CorrelationID || outcome.resp == nil ||
			outcome.resp.ResponseHeaderTEID != request.ExpectedMMES11TEID {
			t.Fatalf("exact MBRsp callback got %+v", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("exact MBRsp did not complete transaction")
	}
	if _, pending := client.pendingMBR.Load(wire.SeqNum); pending {
		t.Fatal("exact MBRsp remained pending")
	}
}

func TestRABRWrongHeaderTEIDDoesNotConsumePendingBeforeExactResponse(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{rabr: make(chan rabrOutcome, 1)}
	client.SetHandler(handler)
	request := &gtpv2.ReleaseAccessBearersRequest{
		SGWAddress: peer.LocalAddr().String(), SGWC_TEID: 0x11223344,
		MMES11TEID: 0x55667788, APN: "ims", DefaultEBI: 6,
		TransactionID: "s1-replacement/rabr/88/g3",
	}
	if _, err := client.SendRABR(88, request); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	response := func(teid uint32) []byte {
		return gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgReleaseAccessBearersResponse, TEID: teid, SeqNum: wire.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
	}
	remote := peer.LocalAddr().(*net.UDPAddr)
	client.dispatch(response(request.MMES11TEID+1), remote)
	if _, pending := client.pendingRAB.Load(wire.SeqNum); !pending {
		t.Fatal("wrong-TEID RABRsp consumed the exact pending transaction")
	}
	select {
	case outcome := <-handler.rabr:
		t.Fatalf("wrong-TEID RABRsp triggered owner callback: %+v", outcome)
	default:
	}

	client.dispatch(response(request.MMES11TEID), remote)
	select {
	case outcome := <-handler.rabr:
		if outcome.err != nil || outcome.result == nil || outcome.result.TransactionID != request.TransactionID ||
			outcome.result.ResponseHeaderTEID != request.MMES11TEID {
			t.Fatalf("exact RABRsp callback got %+v", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("exact RABRsp did not complete transaction")
	}
	if _, pending := client.pendingRAB.Load(wire.SeqNum); pending {
		t.Fatal("exact RABRsp remained pending")
	}
}

func TestDDNFailureIndicationAllocatesFreshSequenceAndUsesSGWReceiverTEID(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Hour}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	const (
		inboundSequence = uint32(0x012345)
		sgwReceiverTEID = uint32(0x55667788)
	)
	// Force the first allocator candidate to equal the inbound DDN sequence.
	// A Failure Indication is a fresh Initial message and must skip it.
	client.seq.Store(inboundSequence - 1)
	seq, err := client.SendDDNFailureIndication(peer.LocalAddr().String(), sgwReceiverTEID, inboundSequence, gtpv2.CauseUEIsNotResponding, "")
	if err != nil {
		t.Fatalf("SendDDNFailureIndication: %v", err)
	}
	if seq == inboundSequence {
		t.Fatalf("fresh Failure Indication reused inbound sequence %#x", seq)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 2048)
	n, _, err := peer.ReadFromUDP(wire)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := gtpv2.Decode(wire[:n])
	if err != nil {
		t.Fatal(err)
	}
	if msg.Type != gtpv2.MsgDownlinkDataNotificationFail || msg.TEID != sgwReceiverTEID || msg.SeqNum != seq {
		t.Fatalf("Failure Indication header got type=%d teid=%#x seq=%#x", msg.Type, msg.TEID, msg.SeqNum)
	}
	fi, err := gtpv2.DecodeDownlinkDataNotificationFailureIndication(msg)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Cause != gtpv2.CauseUEIsNotResponding || fi.IMSI != "" {
		t.Fatalf("Failure Indication body got %+v", fi)
	}
	if imsiIE := gtpv2.FindIE(msg.IEs, gtpv2.IETypeIMSI, 0); imsiIE != nil {
		t.Fatalf("ordinary non-restoration Failure Indication unexpectedly included IMSI: %+v", imsiIE)
	}
	if node := gtpv2.FindIE(msg.IEs, gtpv2.IETypeNodeType, 0); node != nil {
		t.Fatalf("non-ISR Failure Indication unexpectedly included Originating Node: %+v", node)
	}
	if got := client.TransactionSnapshot(); !got.Quiescent() {
		t.Fatalf("Failure Indication send owner leaked: %+v", got)
	}
}

func TestIdleRelocationRejectsAmbiguousOwnershipBeforeSending(t *testing.T) {
	template := gtpv2.ModifyBearerRequest{
		IdleMMERelocation: true, CorrelationID: "idle-transfer", SGWAddress: "127.0.0.3:2123",
		SGWC_TEID: 101, MMEC_TEID: 202, ExpectedMMES11TEID: 202, MMEC_IP: net.ParseIP("127.0.0.2"),
	}
	for _, tc := range []struct {
		name   string
		change func(*gtpv2.ModifyBearerRequest)
	}{
		{"mismatched reply tunnel", func(r *gtpv2.ModifyBearerRequest) { r.ExpectedMMES11TEID++ }},
		{"missing gateway tunnel", func(r *gtpv2.ModifyBearerRequest) { r.SGWC_TEID = 0 }},
		{"unaddressable owner", func(r *gtpv2.ModifyBearerRequest) { r.MMEC_IP = net.IPv4zero }},
		{"IPv6 owner on IPv4 socket", func(r *gtpv2.ModifyBearerRequest) { r.MMEC_IP = net.ParseIP("2001:db8::1") }},
		{"missing correlation", func(r *gtpv2.ModifyBearerRequest) { r.CorrelationID = "" }},
		{"retained access tunnel", func(r *gtpv2.ModifyBearerRequest) { r.ENBU_TEID = 88 }},
		{"retained bearer", func(r *gtpv2.ModifyBearerRequest) { r.Bearers = []gtpv2.ModifyBearer{{EBI: 5}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := template
			tc.change(&r)
			c := new(Client)
			if err := c.SendMBR(1, &r); err == nil {
				t.Fatal("ambiguous idle relocation accepted")
			}
		})
	}
}
