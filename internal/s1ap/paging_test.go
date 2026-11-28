// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type releaseAccessMockS11 struct {
	mockS11
	rabrCalls []gtpv2.ReleaseAccessBearersRequest
	rabrErr   error
}

type ddnAckCall struct {
	peer       string
	teid       uint32
	seq        uint32
	cause      uint8
	delayValue *uint8
}

type ddnFailureCall struct {
	peer       string
	teid       uint32
	inboundSeq uint32
	seq        uint32
	cause      uint8
	imsi       string
}

type ddnMockS11 struct {
	NoopS11Client
	ackCalls []ddnAckCall
	fiCalls  []ddnFailureCall
	nextSeq  uint32
}

type blockingDDNAckS11 struct {
	NoopS11Client
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	ack     ddnAckCall
}

type failingDDNAckS11 struct {
	NoopS11Client
	mu    sync.Mutex
	calls []ddnAckCall
}

type controlledDDNAckOutcome struct {
	entered     chan struct{}
	release     chan struct{}
	err         error
	enteredOnce sync.Once
	releaseOnce sync.Once
}

func newControlledDDNAckOutcome(err error) *controlledDDNAckOutcome {
	return &controlledDDNAckOutcome{entered: make(chan struct{}), release: make(chan struct{}), err: err}
}

func (o *controlledDDNAckOutcome) unblock() {
	o.releaseOnce.Do(func() { close(o.release) })
}

type controlledDDNAckS11 struct {
	NoopS11Client
	mu       sync.Mutex
	outcomes map[uint32]*controlledDDNAckOutcome
	calls    []ddnAckCall
}

func (m *controlledDDNAckS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	call := ddnAckCall{peer: peer, teid: teid, seq: seq, cause: cause}
	if delayValue != nil {
		v := *delayValue
		call.delayValue = &v
	}
	m.mu.Lock()
	m.calls = append(m.calls, call)
	outcome := m.outcomes[seq]
	m.mu.Unlock()
	if outcome == nil {
		return fmt.Errorf("no controlled DDN Ack outcome for sequence %d", seq)
	}
	outcome.enteredOnce.Do(func() { close(outcome.entered) })
	<-outcome.release
	return outcome.err
}

func (m *failingDDNAckS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	call := ddnAckCall{peer: peer, teid: teid, seq: seq, cause: cause}
	if delayValue != nil {
		v := *delayValue
		call.delayValue = &v
	}
	m.mu.Lock()
	m.calls = append(m.calls, call)
	m.mu.Unlock()
	return errors.New("injected DDN Ack submission failure")
}

func (m *blockingDDNAckS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	m.once.Do(func() { close(m.entered) })
	<-m.release
	call := ddnAckCall{peer: peer, teid: teid, seq: seq, cause: cause}
	if delayValue != nil {
		v := *delayValue
		call.delayValue = &v
	}
	m.mu.Lock()
	m.ack = call
	m.mu.Unlock()
	return nil
}

func (m *ddnMockS11) SendDDNFailureIndication(peer string, teid uint32, inboundSeq uint32, cause uint8, imsi string) (uint32, error) {
	m.nextSeq++
	if m.nextSeq == inboundSeq {
		m.nextSeq++
	}
	m.fiCalls = append(m.fiCalls, ddnFailureCall{
		peer: peer, teid: teid, inboundSeq: inboundSeq, seq: m.nextSeq, cause: cause, imsi: imsi,
	})
	return m.nextSeq, nil
}

func (m *releaseAccessMockS11) SendRABR(_ uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	m.rabrCalls = append(m.rabrCalls, *req)
	return uint32(len(m.rabrCalls)), m.rabrErr
}

func (m *ddnMockS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	call := ddnAckCall{
		peer:  peer,
		teid:  teid,
		seq:   seq,
		cause: cause,
	}
	if delayValue != nil {
		v := *delayValue
		call.delayValue = &v
	}
	m.ackCalls = append(m.ackCalls, call)
	return nil
}

// makeIdleRegisteredUE creates an EMM-REGISTERED + ECM-IDLE UE with a TAI set to tac.
// It reuses makeRegisteredIdleUE from service_request_test.go, and additionally
// registers the IMSI in the manager so GetByIMSI works.
func makeIdleRegisteredUE(srv *Server, addr string, tac uint16) (*uecontext.Context, uint8, uint32) {
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)

	// Register IMSI in manager (makeRegisteredIdleUE sets it directly on the struct
	// but does not call UpdateIMSI, so GetByIMSI would fail without this).
	ue.Lock()
	imsi := ue.IMSI
	ue.Unlock()
	srv.ueManager.UpdateIMSI(ue, imsi)

	plmn, _ := ies.EncodePLMN("001", "01")
	tai := &emm.TAI{TAC: tac}
	copy(tai.PLMN[:], plmn)
	ue.Lock()
	ue.TAI = tai
	ue.Unlock()
	return ue, mmec, mtmsi
}

// registerENBWithTAC registers an eNB that broadcasts the given TAC for PLMN 001/01.
// Returns the outbound PDU capture channel.
func registerENBWithTAC(srv *Server, addr string, tac uint16) chan []byte {
	ch := setupSendCapture(srv, addr)
	val, _ := srv.enbs.Load(addr)
	enb := val.(*ENBContext)
	enb.SupportedTAs = []SupportedTA{
		{TAC: tac, BroadcastPLMNs: []BroadcastPLMN{{MCC: "001", MNC: "01"}}},
	}
	return ch
}

func attachDDNPDN(t *testing.T, srv *Server, ue *uecontext.Context, peer string, localTEID uint32, defaultEBI uint8) {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	pdn := &uecontext.PDNContext{
		APN:          "ims",
		DefaultEBI:   defaultEBI,
		LocalS11TEID: localTEID,
		SGWAddress:   peer,
		SGWC_TEID:    0x11112222,
		SGWU_TEID:    0x33334444,
		State:        "active",
	}
	if err := srv.installS11PDNLocked(ue, "ims", pdn); err != nil {
		t.Fatalf("publish test S11 session: %v", err)
	}
}

func runFullResetForPagingTest(srv *Server, remote string) {
	resetValue, err := encodeResetType(resetType{Kind: resetTypeS1Interface})
	if err != nil {
		panic(err)
	}
	srv.handleReset(remote, &pdu.PDU{
		ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage,
		Criticality: aper.CriticalityReject,
	}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: resetValue},
	})
}

// ── encoding unit tests ───────────────────────────────────────────────────────

func TestEncodeUEIdentityIndexValue(t *testing.T) {
	b := ies.EncodeUEIdentityIndexValue(0)
	if len(b) != 2 {
		t.Fatalf("length: got %d, want 2", len(b))
	}
	// value = 0: expect 0x00, 0x00
	if b[0] != 0x00 || b[1] != 0x00 {
		t.Errorf("bytes: got %02X %02X, want 00 00", b[0], b[1])
	}

	// 0xdead0001 modulo 1024 is 1.  This must be derived from M-TMSI,
	// rather than from the IMSI used to look up the UE context.
	b3 := ies.EncodeUEIdentityIndexValue(0xDEAD0001)
	// value = 1 → 1 << 6 in low byte: byte[0] = 1>>2 = 0, byte[1] = (1&3)<<6 = 0x40
	if b3[0] != 0x00 || b3[1] != 0x40 {
		t.Errorf("value=1 bytes: got %02X %02X, want 00 40", b3[0], b3[1])
	}
}

func TestEncodeUEIdentityIndexValueBoundaries(t *testing.T) {
	tests := []struct {
		mtmsi uint32
		want  []byte
	}{
		{0, []byte{0x00, 0x00}},
		{1, []byte{0x00, 0x40}},
		{1023, []byte{0xff, 0xc0}},
		{1024, []byte{0x00, 0x00}},
		{0xffffffff, []byte{0xff, 0xc0}},
		{0xb692cce2, []byte{0x38, 0x80}},
	}
	for _, tt := range tests {
		if got := ies.EncodeUEIdentityIndexValue(tt.mtmsi); !bytes.Equal(got, tt.want) {
			t.Errorf("M-TMSI %#08x index got % X, want % X", tt.mtmsi, got, tt.want)
		}
	}
}

func TestPagingIEConstantsRel16(t *testing.T) {
	if got, want := pdu.IEPagingDRX, uint16(44); got != want {
		t.Fatalf("IEPagingDRX: got %d, want %d", got, want)
	}
	if got, want := pdu.IECNDomain, uint16(109); got != want {
		t.Fatalf("IECNDomain: got %d, want %d", got, want)
	}
}

func TestEncodeUEPagingIDSTMSI(t *testing.T) {
	b := ies.EncodeUEPagingIDSTMSI(0x01, 0xDEAD0001)
	if len(b) != 6 {
		t.Fatalf("length: got %d, want 6", len(b))
	}
	// CHOICE/sequence headers occupy the high four bits of byte 0; the MMEC
	// bits continue across bytes 0 and 1, before M-TMSI starts at byte 2.
	if b[0] != 0x00 {
		t.Errorf("byte[0] (choice/sequence headers): got %02X, want 00", b[0])
	}
	if b[1] != 0x10 {
		t.Errorf("byte[1] (MMEC low nibble + APER padding): got %02X, want 10", b[1])
	}
	if !bytes.Equal(b[2:], []byte{0xDE, 0xAD, 0x00, 0x01}) {
		t.Errorf("M-TMSI bytes: got % X, want DE AD 00 01", b[2:])
	}
}

func TestEncodePagingTAIList_Single(t *testing.T) {
	plmn, _ := ies.EncodePLMN("001", "01")
	tai := emm.TAI{TAC: 0x0001}
	copy(tai.PLMN[:], plmn)

	b := ies.EncodePagingTAIList([]emm.TAI{tai})
	// TAIList contains a TAIItem ProtocolIE-SingleContainer: count(1),
	// id/criticality/open-type, then the six-byte TAIItem value.
	want := []byte{0x00, 0x00, 0x2f, 0x40, 0x06, 0x00, 0x00, 0xf1, 0x10, 0x00, 0x01}
	if !bytes.Equal(b, want) {
		t.Fatalf("TAIList got % X, want % X", b, want)
	}
}

// ── PageUE validation tests ───────────────────────────────────────────────────

func TestPageUE_UnknownIMSI(t *testing.T) {
	srv := newTAUTestServer()
	err := srv.PageUE("999999999999999")
	if err == nil {
		t.Fatal("expected error for unknown IMSI, got nil")
	}
	if err != ErrUnknownIMSI {
		t.Errorf("error: got %q, want ErrUnknownIMSI", err)
	}
}

func TestPageUE_AlreadyConnected(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.41:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.Unlock()

	err := srv.PageUE(ue.IMSI)
	if err != ErrAlreadyConnected {
		t.Errorf("error: got %v, want ErrAlreadyConnected", err)
	}
}

func TestPageUE_NotRegistered(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.43:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ue.Lock()
	ue.EMMState = emm.StateDeregistered
	ue.Unlock()

	err := srv.PageUE(ue.IMSI)
	if err != ErrNotRegistered {
		t.Errorf("error: got %v, want ErrNotRegistered", err)
	}
}

func TestPageUE_NoENB(t *testing.T) {
	srv := newTAUTestServer()
	// No eNBs registered
	ue, _, _ := makeIdleRegisteredUE(srv, "198.51.100.44:36412", 1)
	err := srv.PageUE(ue.IMSI)
	if err != ErrNoENB {
		t.Errorf("error: got %v, want ErrNoENB", err)
	}
}

func TestPageUE_NoPagingIdentity(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.46:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ue.Lock()
	ue.GUTI = nil
	ue.Unlock()

	registerENBWithTAC(srv, addr, 1)

	err := srv.PageUE(ue.IMSI)
	if err != ErrNoPagingIdentity {
		t.Errorf("error: got %v, want ErrNoPagingIdentity", err)
	}
}

func TestPageUE_ValidIdleUE(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.45:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: unexpected error: %v", err)
	}

	// Paging PDU must be sent
	select {
	case raw := <-ch:
		assertPagingMessageHasMandatoryIEs(t, raw)
	case <-time.After(200 * time.Millisecond):
		t.Error("no Paging PDU sent to eNB")
	}

	// PagingAttempts must be set to 1
	ue.Lock()
	attempts := ue.PagingAttempts
	ue.Unlock()
	if attempts != 1 {
		t.Errorf("PagingAttempts: got %d, want 1", attempts)
	}

	// T3413 must be running (stop it so we don't leave background goroutines)
	ue.Lock()
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
}

func TestHandleDownlinkDataNotification_IdleRegisteredUEStartsPaging(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled:         true,
		RetryInterval:      time.Hour,
		MaxAttempts:        3,
		TransactionTimeout: time.Hour,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.74:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020304
		seq  = 0x10203
		tac  = uint16(42)
	)
	ebi := uint8(6)
	arp := uint8(8)

	ue, mmec, mtmsi := makeIdleRegisteredUE(srv, addr, tac)
	ch := registerENBWithTAC(srv, addr, tac)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	req := &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: seq, EBI: &ebi, ARP: &arp}
	srv.HandleDownlinkDataNotification(peer, req)
	defer func() {
		ue.Lock()
		stopDDNPagingTimersLocked(ue, ue.DDNPaging)
		ue.Unlock()
	}()
	ue.Lock()
	if ue.DDNPaging == nil || ue.DDNPaging.Generation == 0 ||
		!ue.DDNPaging.RetryTimerActive || !ue.DDNPaging.TimeoutTimerActive ||
		ue.DDNPaging.RetryTimerGeneration == 0 || ue.DDNPaging.TimeoutTimerGeneration == 0 {
		got := ue.DDNPaging
		ue.Unlock()
		t.Fatalf("initial DDN did not arm exact retry/timeout owners: %+v", got)
	}
	ue.Unlock()

	if len(mock.ackCalls) != 1 {
		t.Fatalf("DDN Ack count got %d, want 1", len(mock.ackCalls))
	}
	if got := mock.ackCalls[0].cause; got != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN Ack cause got %d, want %d", got, gtpv2.CauseRequestAccepted)
	}

	select {
	case raw := <-ch:
		assertPagingMessageHasMandatoryIEs(t, raw)
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatalf("Decode paging PDU: %v", err)
		}
		ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
		if err != nil {
			t.Fatalf("Decode paging IEs: %v", err)
		}
		for _, ie := range ieList {
			switch ie.ID {
			case pdu.IEUEIdentityIndexValue:
				want := ies.EncodeUEIdentityIndexValueFromIMSI(ue.IMSI)
				if string(ie.Value) != string(want) {
					t.Fatalf("UEIdentityIndexValue got %x, want M-TMSI-derived %x", ie.Value, want)
				}
			case pdu.IEUEPagingID:
				want := ies.EncodeUEPagingIDSTMSI(mmec, mtmsi)
				if string(ie.Value) != string(want) {
					t.Fatalf("UEPagingID got %x, want S-TMSI %x", ie.Value, want)
				}
			}
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("no Paging PDU sent after DDN")
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.PagingAttempts != 1 {
		t.Fatalf("PagingAttempts got %d, want 1", ue.PagingAttempts)
	}
	if ue.DDNPaging == nil {
		t.Fatal("DDNPaging transaction not created")
	}
	if got := ue.DDNPaging.Status; got != uecontext.DDNPagingPagingSent {
		t.Fatalf("DDNPaging status got %q, want %q", got, uecontext.DDNPagingPagingSent)
	}
}

func TestDDNOrdinaryIdleOrdersAcceptedAckBeforePaging(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ackErr     error
		wantPaging bool
	}{
		{name: "Ack-success", wantPaging: true},
		{name: "Ack-failure", ackErr: errors.New("injected ordinary DDN Ack failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				addr      = "198.51.100.75:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020305
				seq       = 0x10204
			)
			ebi := uint8(6)
			outcome := newControlledDDNAckOutcome(tc.ackErr)
			defer outcome.unblock()
			mock := &controlledDDNAckS11{outcomes: map[uint32]*controlledDDNAckOutcome{seq: outcome}}
			srv := newTAUTestServer()
			srv.pagingCfg = config.PagingConfig{
				DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
			}
			srv.s11 = mock
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			pageCh := registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)

			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
					TEID: localTEID, SeqNum: seq, EBI: &ebi,
				})
			}()
			mustReceiveReplacementTest(t, outcome.entered, "ordinary blocked DDN Ack")
			select {
			case raw := <-pageCh:
				t.Fatalf("ordinary Paging overtook DDN Ack: %x", raw)
			default:
			}
			ue.Lock()
			wake := ue.DDNPaging
			if wake == nil || wake.Status != uecontext.DDNPagingPending || wake.AckAccepted ||
				wake.AckDispatchOperations != 1 || ue.PagingAttempts != 0 {
				ue.Unlock()
				t.Fatalf("ordinary blocked Ack owner mismatch: %+v", wake)
			}
			ue.Unlock()

			outcome.unblock()
			mustReceiveReplacementTest(t, done, "ordinary DDN Ack completion")
			if tc.wantPaging {
				mustReceiveReplacementTest(t, pageCh, "ordinary post-Ack Paging")
			} else {
				select {
				case raw := <-pageCh:
					t.Fatalf("failed ordinary Ack emitted Paging: %x", raw)
				default:
				}
			}
			ue.Lock()
			wake = ue.DDNPaging
			if wake == nil || wake.AckDispatchOperations != 0 || wake.AckAccepted != tc.wantPaging {
				ue.Unlock()
				t.Fatalf("ordinary Ack settlement mismatch: %+v", wake)
			}
			if tc.wantPaging {
				if wake.Status != uecontext.DDNPagingPagingSent || wake.PagingAttemptCount != 1 ||
					!wake.RetryTimerActive || !wake.TimeoutTimerActive {
					ue.Unlock()
					t.Fatalf("accepted ordinary Ack did not own one bounded page: %+v", wake)
				}
			} else if wake.Status != uecontext.DDNPagingFailed || wake.FailureReason != "ddn-ack-submit-failed" ||
				wake.RetryTimerActive || wake.TimeoutTimerActive || wake.FailureIndicationAttempted {
				ue.Unlock()
				t.Fatalf("failed ordinary Ack retained page/FI owner: %+v", wake)
			}
			stopDDNPagingTimersLocked(ue, wake)
			ue.Unlock()
		})
	}
}

func TestDDNOrdinaryBlockedAckOrdersResetOrManagerRemoval(t *testing.T) {
	for _, tc := range []struct {
		name           string
		managerRemoval bool
		terminal       func(*Server, *uecontext.Context, string)
	}{
		{
			name: "partial-reset",
			terminal: func(srv *Server, ue *uecontext.Context, addr string) {
				ue.Lock()
				mmeID, enbID := ue.MMEUES1APID, ue.ENBS1APID
				ue.Unlock()
				srv.handlePartialENBReset(addr, 0, []resetConnectionItem{
					{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID},
				})
			},
		},
		{
			name:           "manager-remove-operation-wins",
			managerRemoval: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				addr      = "198.51.100.76:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020306
				seq       = 0x10205
			)
			ebi := uint8(6)
			outcome := newControlledDDNAckOutcome(nil)
			defer outcome.unblock()
			mock := &controlledDDNAckS11{outcomes: map[uint32]*controlledDDNAckOutcome{seq: outcome}}
			srv := newTAUTestServer()
			srv.pagingCfg = config.PagingConfig{
				DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
			}
			srv.s11 = mock
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			pageCh := registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)

			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
					TEID: localTEID, SeqNum: seq, EBI: &ebi,
				})
			}()
			mustReceiveReplacementTest(t, outcome.entered, "ordinary Ack before terminal race")
			var removeDone chan bool
			if tc.managerRemoval {
				removeDone = make(chan bool, 1)
				go func() { removeDone <- srv.ueManager.Remove(ue) }()
				deadline := time.Now().Add(time.Second)
				for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
					runtime.Gosched()
				}
				if !srv.ueManager.RemovalPending(ue) {
					t.Fatal("Manager removal did not linearise behind admitted DDN")
				}
				select {
				case <-removeDone:
					t.Fatal("Manager removal overtook admitted DDN Ack/Page operation")
				default:
				}
			} else {
				tc.terminal(srv, ue, addr)
			}
			outcome.unblock()
			mustReceiveReplacementTest(t, done, "ordinary Ack after terminal race")
			if tc.managerRemoval {
				mustReceiveReplacementTest(t, pageCh, "operation-owned Paging before Manager removal")
				select {
				case removed := <-removeDone:
					if !removed {
						t.Fatal("Manager removal lost primary ownership after DDN completion")
					}
				case <-time.After(time.Second):
					t.Fatal("Manager removal did not complete after DDN operation released")
				}
				return
			}
			select {
			case raw := <-pageCh:
				t.Fatalf("Reset race emitted stale Paging: %x", raw)
			default:
			}
			ue.Lock()
			wake := ue.DDNPaging
			operations := ue.S1DDNDispatchOperations
			ue.Unlock()
			if wake == nil || wake.Status != uecontext.DDNPagingFailed ||
				wake.FailureReason != "s1_reset" || wake.AckDispatchOperations != 0 ||
				operations != 0 || wake.RetryTimerActive || wake.TimeoutTimerActive ||
				wake.FailureIndicationAttempted {
				t.Fatalf("terminal race left stale ordinary wake: wake=%+v operations=%d", wake, operations)
			}
		})
	}
}

func TestDDNExactDuplicateSnapshotsStatusBeforeUnlock(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.95:36412"
		peer      = "198.51.100.150:2123"
		localTEID = 0x01020338
		seq       = 0x103038
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	pageCh := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: seq, EBI: &ebi}

	srv.HandleDownlinkDataNotification(peer, req)
	mustReceiveReplacementTest(t, pageCh, "initial exact-owner Paging")
	ue.Lock()
	wake := ue.DDNPaging
	if wake == nil || wake.Status != uecontext.DDNPagingPagingSent {
		ue.Unlock()
		t.Fatalf("initial wake got %+v, want paging-sent", wake)
	}
	ue.Unlock()

	// Keep a standards-valid state writer active while the duplicate path logs.
	// The log hook fires only after zap fields have been evaluated, so the race
	// detector deterministically covers any field still read after UE unlock.
	logFieldsEvaluated := make(chan struct{})
	stopWriter := make(chan struct{})
	writerStarted := make(chan struct{})
	writerDone := make(chan struct{})
	var logOnce sync.Once
	core, _ := observer.New(zap.InfoLevel)
	srv.log = zap.New(zapcore.RegisterHooks(core, func(entry zapcore.Entry) error {
		if entry.Message == "s11: duplicate DDN suppressed" {
			logOnce.Do(func() { close(logFieldsEvaluated) })
			<-writerDone
		}
		return nil
	}))
	go func() {
		defer close(writerDone)
		first := true
		for {
			select {
			case <-stopWriter:
				ue.Lock()
				if ue.DDNPaging == wake {
					wake.Status = uecontext.DDNPagingPagingSent
				}
				ue.Unlock()
				return
			default:
				ue.Lock()
				if ue.DDNPaging == wake {
					if wake.Status == uecontext.DDNPagingPending {
						wake.Status = uecontext.DDNPagingPagingSent
					} else {
						wake.Status = uecontext.DDNPagingPending
					}
				}
				ue.Unlock()
				if first {
					first = false
					close(writerStarted)
				}
			}
		}
	}()
	mustReceiveReplacementTest(t, writerStarted, "duplicate status writer")
	duplicateDone := make(chan struct{})
	go func() {
		defer close(duplicateDone)
		srv.HandleDownlinkDataNotification(peer, req)
	}()
	mustReceiveReplacementTest(t, logFieldsEvaluated, "duplicate log field evaluation")
	close(stopWriter)
	mustReceiveReplacementTest(t, duplicateDone, "exact duplicate completion")

	if len(mock.ackCalls) != 2 || mock.ackCalls[1].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("exact duplicate Ack calls got %+v, want two accepted responses", mock.ackCalls)
	}
	select {
	case raw := <-pageCh:
		t.Fatalf("exact duplicate emitted a second Paging PDU: %x", raw)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging != wake || wake.Status != uecontext.DDNPagingPagingSent || wake.AckDispatchOperations != 0 ||
		ue.S1DDNDispatchOperations != 0 {
		t.Fatalf("exact duplicate disturbed paging owner: wake=%+v operations=%d", wake, ue.S1DDNDispatchOperations)
	}
}

func TestDDNExactRetransmitAfterAckFailureCreatesFreshOwnedGeneration(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
	}
	const (
		addr      = "198.51.100.96:36412"
		peer      = "198.51.100.151:2123"
		localTEID = 0x01020339
		seq       = 0x103039
	)
	ebi := uint8(6)
	failed := newControlledDDNAckOutcome(errors.New("injected first Ack failure"))
	mock := &controlledDDNAckS11{outcomes: map[uint32]*controlledDDNAckOutcome{seq: failed}}
	srv.s11 = mock
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	pageCh := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: seq, EBI: &ebi}

	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		srv.HandleDownlinkDataNotification(peer, req)
	}()
	mustReceiveReplacementTest(t, failed.entered, "first exact DDN Ack")
	failed.unblock()
	mustReceiveReplacementTest(t, firstDone, "failed first exact DDN")
	ue.Lock()
	failedWake := ue.DDNPaging
	if failedWake == nil || failedWake.Status != uecontext.DDNPagingFailed || failedWake.AckAccepted {
		ue.Unlock()
		t.Fatalf("failed first Ack retained deliverable owner: %+v", failedWake)
	}
	failedGeneration := failedWake.Generation
	ue.Unlock()

	succeeded := newControlledDDNAckOutcome(nil)
	mock.mu.Lock()
	mock.outcomes[seq] = succeeded
	mock.mu.Unlock()
	retryDone := make(chan struct{})
	go func() {
		defer close(retryDone)
		srv.HandleDownlinkDataNotification(peer, req)
	}()
	mustReceiveReplacementTest(t, succeeded.entered, "retransmitted exact DDN Ack")
	ue.Lock()
	retryWake := ue.DDNPaging
	if retryWake == nil || retryWake == failedWake || retryWake.Generation <= failedGeneration ||
		retryWake.Status != uecontext.DDNPagingPending || retryWake.AckDispatchOperations != 1 {
		ue.Unlock()
		t.Fatalf("retransmission did not publish a fresh exact owner: old=%+v new=%+v", failedWake, retryWake)
	}
	ue.Unlock()
	succeeded.unblock()
	mustReceiveReplacementTest(t, retryDone, "successful exact retransmission")
	mustReceiveReplacementTest(t, pageCh, "Paging after successful retransmit Ack")

	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging != retryWake || retryWake.Status != uecontext.DDNPagingPagingSent ||
		!retryWake.AckAccepted || retryWake.AckDispatchOperations != 0 ||
		!retryWake.RetryTimerActive || !retryWake.TimeoutTimerActive {
		t.Fatalf("fresh retransmission owner did not settle to bounded paging: %+v", retryWake)
	}
	select {
	case raw := <-pageCh:
		t.Fatalf("retransmission emitted duplicate Paging PDU: %x", raw)
	default:
	}
}

func TestHandleDownlinkDataNotification_NoUsableSCTPAssociationAcksBeforePagingThenFailsExactWake(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 2, TransactionTimeout: time.Second}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.78:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020309
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	// Keep the eNB registry entry but remove its send path.  This models a
	// stale association and verifies that DDN success is not emitted merely
	// because TAC selection found an eNB context.
	srv.sends.Delete(addr)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: 0x10209, EBI: &ebi})
	if len(mock.ackCalls) != 1 {
		t.Fatalf("DDN Ack count got %d, want 1", len(mock.ackCalls))
	}
	ack := mock.ackCalls[0]
	if ack.cause != gtpv2.CauseRequestAccepted || ack.peer != peer || ack.teid != 0x11112222 || ack.seq != 0x10209 {
		t.Fatalf("DDN Ack got %+v, want exact accepted SGW owner", ack)
	}
	if len(mock.fiCalls) != 1 {
		t.Fatalf("untransmittable accepted paging emitted %d Failure Indications, want 1", len(mock.fiCalls))
	}
	fi := mock.fiCalls[0]
	if fi.peer != peer || fi.teid != 0x11112222 || fi.inboundSeq != 0x10209 ||
		fi.cause != gtpv2.CauseUEIsNotResponding || fi.seq == fi.inboundSeq || fi.imsi != "" {
		t.Fatalf("DDN Failure Indication got %+v, want exact fresh-sequence cause-87 owner", fi)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging == nil || ue.DDNPaging.Status != uecontext.DDNPagingFailed ||
		!ue.DDNPaging.AckAccepted || ue.DDNPaging.FailureReason != "paging_transmit_failed" ||
		!ue.DDNPaging.FailureIndicationAttempted || !ue.DDNPaging.FailureIndicationSent ||
		ue.DDNPaging.FailureIndicationCause != gtpv2.CauseUEIsNotResponding ||
		ue.DDNPaging.RetryTimerActive || ue.DDNPaging.TimeoutTimerActive {
		t.Fatalf("DDN paging terminal owner got %+v, want accepted then exact failed/FI terminal", ue.DDNPaging)
	}
}

func TestHandleDownlinkDataNotification_NoMatchingENBReturnsUnableToPage(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.79:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020310
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 99) // connected, but serving another TA.
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: 0x10210, EBI: &ebi})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseUnableToPageUE {
		t.Fatalf("DDN Ack got %+v, want one UnableToPageUE", mock.ackCalls)
	}
	if len(mock.fiCalls) != 0 {
		t.Fatalf("no-target negative DDN Ack emitted Failure Indication: %+v", mock.fiCalls)
	}
	select {
	case raw := <-ch:
		t.Fatalf("unexpected Paging PDU for unrelated TAC: %x", raw)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestHandleDownlinkDataNotification_ConnectedUESuppressesPaging(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.75:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020305
		seq  = 0x10204
	)
	ebi := uint8(6)

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.Unlock()
	ch := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)
	ue.Lock()
	ue.PDNs["ims"].ERABEstablished = true
	ue.PDNs["ims"].ModifyBearerSent = true
	ue.PDNs["ims"].ModifyBearerAccepted = true
	ue.PDNs["ims"].ENBU_TEID = 0x55556666
	ue.PDNs["ims"].ENBU_IP = net.ParseIP("192.0.2.44").To4()
	ue.Unlock()

	req := &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: seq, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)

	if len(mock.ackCalls) != 1 {
		t.Fatalf("DDN Ack count got %d, want 1", len(mock.ackCalls))
	}
	if got := mock.ackCalls[0].cause; got != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN Ack cause got %d, want %d", got, gtpv2.CauseRequestAccepted)
	}
	select {
	case raw := <-ch:
		t.Fatalf("unexpected Paging PDU for connected UE: %x", raw)
	case <-time.After(60 * time.Millisecond):
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging != nil {
		t.Fatal("DDNPaging transaction should not exist for connected UE")
	}
}

func TestDDNOrdinarySameMMETAUUsesUnableToPageWithoutLocalOwner(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr      = "198.51.100.81:36412"
		peer      = "198.51.100.146:2123"
		localTEID = 0x01020321
		sgwTEID   = 0x11112222
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	ue.Lock()
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	ue.SetECMState(emm.ECMConnected)
	// Even a still-present user-plane endpoint does not make an unowned TAU
	// delivery promise safe. Cause 110 is not permitted for same-MME TAU.
	ue.PDNs["ims"].ERABEstablished = true
	ue.PDNs["ims"].ModifyBearerSent = true
	ue.PDNs["ims"].ModifyBearerAccepted = true
	ue.PDNs["ims"].ENBU_TEID = 0x21212121
	ue.PDNs["ims"].ENBU_IP = net.ParseIP("192.0.2.21").To4()
	ue.Unlock()

	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x210001, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)
	srv.HandleDownlinkDataNotification(peer, req)

	if len(mock.ackCalls) != 2 {
		t.Fatalf("same-MME TAU DDN Ack count got %d, want 2", len(mock.ackCalls))
	}
	for i, ack := range mock.ackCalls {
		if ack.peer != peer || ack.teid != sgwTEID || ack.seq != req.SeqNum ||
			ack.cause != gtpv2.CauseUnableToPageUE || ack.delayValue != nil {
			t.Fatalf("same-MME TAU DDN Ack[%d] got %+v", i, ack)
		}
	}
	if len(mock.fiCalls) != 0 {
		t.Fatalf("unaccepted same-MME TAU DDN emitted FI: %+v", mock.fiCalls)
	}
	ue.Lock()
	wake, attempts, operations := ue.DDNPaging, ue.PagingAttempts, ue.S1DDNDispatchOperations
	ue.Unlock()
	retryTimer := ue.HasTimer(ddnPagingRetryTimerName)
	timeoutTimer := ue.HasTimer(ddnPagingTimeoutTimerName)
	if wake != nil || attempts != 0 || operations != 0 || retryTimer || timeoutTimer {
		t.Fatalf("same-MME TAU DDN created local ownership: wake=%+v attempts=%d operations=%d retry=%v timeout=%v",
			wake, attempts, operations, retryTimer, timeoutTimer)
	}
	select {
	case raw := <-ch:
		t.Fatalf("same-MME TAU DDN paged without an owner: %x", raw)
	default:
	}
}

func TestDDNInterMMETAUUsesCause110OnlyForMMEChange(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.82:36412"
		peer      = "198.51.100.146:2123"
		localTEID = 0x01020322
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	ue.Lock()
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	ue.SetECMState(emm.ECMConnected)
	ue.S10OldMMEAddr = "198.51.100.9:2123"
	ue.Unlock()

	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x220001, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)
	srv.HandleDownlinkDataNotification(peer, req)
	if len(mock.ackCalls) != 2 {
		t.Fatalf("inter-MME TAU DDN Ack count got %d, want 2", len(mock.ackCalls))
	}
	for i, ack := range mock.ackCalls {
		if ack.cause != gtpv2.CauseTemporarilyRejectedHandoverTAU || ack.teid != 0x11112222 || ack.seq != req.SeqNum {
			t.Fatalf("inter-MME TAU DDN Ack[%d] got %+v", i, ack)
		}
	}
	ue.Lock()
	wake, operations := ue.DDNPaging, ue.S1DDNDispatchOperations
	ue.Unlock()
	if wake != nil || operations != 0 || len(mock.fiCalls) != 0 {
		t.Fatalf("inter-MME temporary rejection created local owner: wake=%+v operations=%d FI=%+v", wake, operations, mock.fiCalls)
	}
}

func TestDDNAccessBarrierNeverAcceptsWithoutExactWakeOwner(t *testing.T) {
	for _, tc := range []struct {
		name         string
		emmState     emm.EMMState
		reachability string
	}{
		{name: "tracking-area-updating", emmState: emm.StateTrackingAreaUpdating, reachability: "reachable"},
		{name: "service-request-initiated", emmState: emm.StateServiceRequestInitiated, reachability: "reachable"},
		{name: "registered-PPF-clear", emmState: emm.StateRegistered, reachability: "unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := &ddnMockS11{}
			srv.s11 = mock
			const (
				addr      = "198.51.100.85:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020325
			)
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			ue.Lock()
			ue.SetEMMState(tc.emmState)
			ue.ReachabilityState = tc.reachability
			ue.Unlock()
			srv.s1ReplacementMu.Lock()
			if srv.s1DisconnectRABRs == nil {
				srv.s1DisconnectRABRs = make(map[*uecontext.Context]*s1DisconnectRABRTransaction)
			}
			srv.s1DisconnectRABRs[ue] = &s1DisconnectRABRTransaction{
				UE: ue, IdleBindingGeneration: 71, Phase: s1DisconnectRABRWaiting,
			}
			srv.s1ReplacementMu.Unlock()
			t.Cleanup(func() {
				srv.s1ReplacementMu.Lock()
				delete(srv.s1DisconnectRABRs, ue)
				srv.s1ReplacementMu.Unlock()
			})

			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x250001, EBI: &ebi})
			if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseUnableToPageUE ||
				mock.ackCalls[0].teid != 0x11112222 {
				t.Fatalf("barrier without eligible wake got %+v", mock.ackCalls)
			}
			ue.Lock()
			wake, operations, attempts := ue.DDNPaging, ue.S1DDNDispatchOperations, ue.PagingAttempts
			ue.Unlock()
			if wake != nil || operations != 0 || attempts != 0 || len(mock.fiCalls) != 0 ||
				ue.HasTimer(ddnPagingRetryTimerName) || ue.HasTimer(ddnPagingTimeoutTimerName) {
				t.Fatalf("barrier without eligible wake created owner: wake=%+v operations=%d attempts=%d FI=%+v",
					wake, operations, attempts, mock.fiCalls)
			}
		})
	}
}

func TestDDNAccessBarrierPreservesPreviouslyAcceptedWakeAfterReachabilityChange(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.86:36412"
		peer      = "198.51.100.146:2123"
		localTEID = 0x01020326
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x260001, EBI: &ebi}
	wake := newOwnedTestDDNPagingTransaction(t, srv, ue, peer, peer, 0x11112222, []uint8{ebi}, req)
	ue.Lock()
	wake.WakeDeferred = true
	wake.Status = uecontext.DDNPagingPending
	wake.AckAccepted = true
	ue.DDNPaging = wake
	ue.ReachabilityState = "unreachable"
	ue.Unlock()
	srv.s1ReplacementMu.Lock()
	if srv.s1DisconnectRABRs == nil {
		srv.s1DisconnectRABRs = make(map[*uecontext.Context]*s1DisconnectRABRTransaction)
	}
	srv.s1DisconnectRABRs[ue] = &s1DisconnectRABRTransaction{UE: ue, IdleBindingGeneration: 72, Phase: s1DisconnectRABRWaiting}
	srv.s1ReplacementMu.Unlock()
	defer func() {
		srv.s1ReplacementMu.Lock()
		delete(srv.s1DisconnectRABRs, ue)
		srv.s1ReplacementMu.Unlock()
	}()

	srv.HandleDownlinkDataNotification(peer, req)
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("accepted exact wake was not preserved: %+v", mock.ackCalls)
	}
	ue.Lock()
	gotWake := ue.DDNPaging
	ue.Unlock()
	if gotWake != wake || !wake.WakeDeferred || !wake.AckAccepted || len(wake.DedupKeys) != 1 {
		t.Fatalf("accepted exact wake changed after PPF transition: %+v", gotWake)
	}
}

func TestDDNAccessBarrierRejectsConflictingS11FailureOwner(t *testing.T) {
	type session struct {
		peer, apn          string
		localTEID, sgwTEID uint32
		ebi                uint8
	}
	a := session{peer: "192.0.2.31:2123", apn: "internet", localTEID: 0x310001, sgwTEID: 0xa00031, ebi: 5}
	b := session{peer: "192.0.2.32:2123", apn: "ims", localTEID: 0x320001, sgwTEID: 0xa00032, ebi: 6}
	for _, order := range []struct {
		name          string
		first, second session
	}{{name: "internet-then-ims", first: a, second: b}, {name: "ims-then-internet", first: b, second: a}} {
		t.Run(order.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := &ddnMockS11{}
			srv.s11 = mock
			ue, _, _ := makeIdleRegisteredUE(srv, "198.51.100.87:36412", 42)
			ue.Lock()
			ue.SetECMState(emm.ECMConnected)
			ue.PDNs = map[string]*uecontext.PDNContext{}
			for _, sess := range []session{a, b} {
				ue.PDNs[sess.apn] = &uecontext.PDNContext{
					APN: sess.apn, DefaultEBI: sess.ebi, LocalS11TEID: sess.localTEID,
					SGWAddress: sess.peer, SGWC_TEID: sess.sgwTEID, State: "active",
				}
			}
			ue.Unlock()
			publishTestS11Sessions(t, srv, ue)
			srv.s1ReplacementMu.Lock()
			if srv.s1Replacements == nil {
				srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
			}
			srv.s1Replacements[ue] = &s1ReplacementTransaction{UE: ue, Incoming: s1AccessTuple{Generation: 73}}
			srv.s1ReplacementMu.Unlock()
			defer func() {
				srv.s1ReplacementMu.Lock()
				delete(srv.s1Replacements, ue)
				srv.s1ReplacementMu.Unlock()
			}()

			firstReq := &gtpv2.DownlinkDataNotification{TEID: order.first.localTEID, SeqNum: 0x270001, EBI: &order.first.ebi}
			secondReq := &gtpv2.DownlinkDataNotification{TEID: order.second.localTEID, SeqNum: 0x270002, EBI: &order.second.ebi}
			srv.HandleDownlinkDataNotification(order.first.peer, firstReq)
			srv.HandleDownlinkDataNotification(order.second.peer, secondReq)
			srv.HandleDownlinkDataNotification(order.first.peer, firstReq)
			if len(mock.ackCalls) != 3 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted ||
				mock.ackCalls[0].teid != order.first.sgwTEID ||
				mock.ackCalls[1].cause != gtpv2.CauseUnableToPageUE || mock.ackCalls[1].teid != order.second.sgwTEID ||
				mock.ackCalls[2].cause != gtpv2.CauseRequestAccepted || mock.ackCalls[2].teid != order.first.sgwTEID {
				t.Fatalf("conflicting barrier DDN Acks got %+v", mock.ackCalls)
			}
			ue.Lock()
			wake := ue.DDNPaging
			var hasFirst, hasSecond bool
			if wake != nil {
				_, hasFirst = wake.JoinedBearers[order.first.ebi]
				_, hasSecond = wake.JoinedBearers[order.second.ebi]
			}
			ue.Unlock()
			if wake == nil || wake.SourcePeer != order.first.peer || wake.SGWControlTEID != order.first.sgwTEID ||
				len(wake.DedupKeys) != 1 || !hasFirst || hasSecond || !wake.AckAccepted {
				t.Fatalf("conflicting barrier DDN changed exact wake owner: %+v", wake)
			}
			srv.failDDNPagingIfPending(ue, "paging_timeout")
			if len(mock.fiCalls) != 1 || mock.fiCalls[0].peer != order.first.peer ||
				mock.fiCalls[0].teid != order.first.sgwTEID || mock.fiCalls[0].inboundSeq != firstReq.SeqNum ||
				mock.fiCalls[0].cause != gtpv2.CauseUEIsNotResponding {
				t.Fatalf("barrier failure FI owner got %+v", mock.fiCalls)
			}
		})
	}
}

func TestDDNAccessBarrierAckSubmissionFailureCannotLaterPage(t *testing.T) {
	srv := newTAUTestServer()
	mock := &failingDDNAckS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.88:36412"
		peer      = "198.51.100.146:2123"
		localTEID = 0x01020328
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	pageCh := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.s1ReplacementMu.Lock()
	if srv.s1Replacements == nil {
		srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
	}
	srv.s1Replacements[ue] = &s1ReplacementTransaction{UE: ue, Incoming: s1AccessTuple{Generation: 74}}
	srv.s1ReplacementMu.Unlock()

	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x280001, EBI: &ebi})
	mock.mu.Lock()
	calls := append([]ddnAckCall(nil), mock.calls...)
	mock.mu.Unlock()
	if len(calls) != 1 || calls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attempted barrier Ack got %+v", calls)
	}
	ue.Lock()
	wake := ue.DDNPaging
	ue.Unlock()
	if wake == nil || wake.Status != uecontext.DDNPagingFailed || wake.WakeDeferred || wake.AckAccepted ||
		wake.FailureReason != "ddn-ack-submit-failed" {
		t.Fatalf("failed barrier Ack left deliverable wake: %+v", wake)
	}
	srv.s1ReplacementMu.Lock()
	delete(srv.s1Replacements, ue)
	srv.s1ReplacementMu.Unlock()
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.Unlock()
	srv.startDeferredDDNWakeAfterBBM(ue)
	select {
	case raw := <-pageCh:
		t.Fatalf("unaccepted barrier wake later paged: %x", raw)
	default:
	}
	ue.Lock()
	fiAttempted, fiSent := wake.FailureIndicationAttempted, wake.FailureIndicationSent
	ue.Unlock()
	if fiAttempted || fiSent {
		t.Fatalf("unaccepted barrier wake emitted Failure Indication: attempted=%v sent=%v", fiAttempted, fiSent)
	}
}

func TestDDNAccessBarrierConcurrentAckSuccessWinsExactWake(t *testing.T) {
	for _, completionOrder := range []string{"failure-first", "success-first"} {
		for iteration := 0; iteration < 20; iteration++ {
			t.Run(fmt.Sprintf("%s-%02d", completionOrder, iteration), func(t *testing.T) {
				const (
					addr       = "198.51.100.89:36412"
					peer       = "198.51.100.146:2123"
					localTEID  = 0x01020329
					failedSeq  = 0x290001
					successSeq = 0x290002
				)
				ebi := uint8(6)
				failed := newControlledDDNAckOutcome(errors.New("injected first DDN Ack failure"))
				succeeded := newControlledDDNAckOutcome(nil)
				defer failed.unblock()
				defer succeeded.unblock()
				mock := &controlledDDNAckS11{
					outcomes: map[uint32]*controlledDDNAckOutcome{failedSeq: failed, successSeq: succeeded},
				}
				srv := newTAUTestServer()
				srv.s11 = mock
				ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
				attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
				srv.s1ReplacementMu.Lock()
				if srv.s1Replacements == nil {
					srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
				}
				srv.s1Replacements[ue] = &s1ReplacementTransaction{
					UE: ue, Incoming: s1AccessTuple{Generation: 75},
				}
				srv.s1ReplacementMu.Unlock()

				failedDone := make(chan struct{})
				go func() {
					defer close(failedDone)
					srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
						TEID: localTEID, SeqNum: failedSeq, EBI: &ebi,
					})
				}()
				mustReceiveReplacementTest(t, failed.entered, "first blocked DDN Ack")

				successDone := make(chan struct{})
				go func() {
					defer close(successDone)
					srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
						TEID: localTEID, SeqNum: successSeq, EBI: &ebi,
					})
				}()
				mustReceiveReplacementTest(t, succeeded.entered, "second blocked DDN Ack")

				ue.Lock()
				wake := ue.DDNPaging
				if wake == nil || wake.AckDispatchOperations != 2 || wake.AckAccepted ||
					!wake.WakeDeferred || ddnPagingTerminal(wake.Status) {
					ue.Unlock()
					t.Fatalf("concurrent Ack admissions not owned: %+v", wake)
				}
				wakeGeneration := wake.Generation
				ue.Unlock()

				first, second := failed, succeeded
				firstDone, secondDone := failedDone, successDone
				if completionOrder == "success-first" {
					first, second = succeeded, failed
					firstDone, secondDone = successDone, failedDone
				}
				first.unblock()
				mustReceiveReplacementTest(t, firstDone, "first completed DDN Ack")

				ue.Lock()
				wake = ue.DDNPaging
				wantAccepted := completionOrder == "success-first"
				if wake == nil || wake.Generation != wakeGeneration || wake.AckDispatchOperations != 1 ||
					wake.AckAccepted != wantAccepted || !wake.WakeDeferred || ddnPagingTerminal(wake.Status) {
					ue.Unlock()
					t.Fatalf("first completion corrupted concurrent wake: accepted=%v wake=%+v", wantAccepted, wake)
				}
				ue.Unlock()

				second.unblock()
				mustReceiveReplacementTest(t, secondDone, "second completed DDN Ack")
				ue.Lock()
				wake = ue.DDNPaging
				if wake == nil || wake.Generation != wakeGeneration || wake.AckDispatchOperations != 0 ||
					!wake.AckAccepted || !wake.WakeDeferred || ddnPagingTerminal(wake.Status) ||
					len(wake.DedupKeys) != 2 {
					ue.Unlock()
					t.Fatalf("successful concurrent Ack did not retain exact wake: %+v", wake)
				}
				ue.Unlock()
				mock.mu.Lock()
				calls := append([]ddnAckCall(nil), mock.calls...)
				mock.mu.Unlock()
				if len(calls) != 2 {
					t.Fatalf("unexpected concurrent Ack calls: %+v", calls)
				}
			})
		}
	}
}

func TestDDNAccessBarrierConvergesWhileAckBlockedOrdersAckBeforePaging(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ackErr     error
		wantPaging bool
	}{
		{name: "accepted-ack-starts-one-page", wantPaging: true},
		{name: "failed-ack-starts-no-page", ackErr: errors.New("injected blocked Ack failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				addr      = "198.51.100.92:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020330
				seq       = 0x300001
			)
			ebi := uint8(6)
			outcome := newControlledDDNAckOutcome(tc.ackErr)
			defer outcome.unblock()
			mock := &controlledDDNAckS11{
				outcomes: map[uint32]*controlledDDNAckOutcome{seq: outcome},
			}
			srv := newTAUTestServer()
			srv.pagingCfg = config.PagingConfig{
				DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
			}
			srv.s11 = mock
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			pageCh := registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			srv.s1ReplacementMu.Lock()
			if srv.s1Replacements == nil {
				srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
			}
			srv.s1Replacements[ue] = &s1ReplacementTransaction{
				UE: ue, Incoming: s1AccessTuple{Generation: 76},
			}
			srv.s1ReplacementMu.Unlock()

			handlerDone := make(chan struct{})
			go func() {
				defer close(handlerDone)
				srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
					TEID: localTEID, SeqNum: seq, EBI: &ebi,
				})
			}()
			mustReceiveReplacementTest(t, outcome.entered, "blocked barrier DDN Ack")

			// Model the exact RABR/old-terminal winner while the S11 Ack is still
			// blocked. The terminal callback's eager starter must not page before
			// Request Accepted has actually been submitted.
			srv.s1ReplacementMu.Lock()
			ue.Lock()
			ue.S1BindingGeneration = 76
			ue.S1BindingState = uecontext.S1BindingReleased
			ue.SetECMState(emm.ECMIdle)
			ue.Unlock()
			delete(srv.s1Replacements, ue)
			srv.s1ReplacementMu.Unlock()
			srv.startDeferredDDNWakeAfterBBM(ue)
			select {
			case raw := <-pageCh:
				t.Fatalf("paging overtook blocked DDN Ack: %x", raw)
			default:
			}

			outcome.unblock()
			mustReceiveReplacementTest(t, handlerDone, "barrier DDN Ack completion")
			if tc.wantPaging {
				mustReceiveReplacementTest(t, pageCh, "post-Ack deferred page")
				srv.startDeferredDDNWakeAfterBBM(ue)
				select {
				case raw := <-pageCh:
					t.Fatalf("deferred wake paged twice after one Ack: %x", raw)
				default:
				}
			} else {
				select {
				case raw := <-pageCh:
					t.Fatalf("failed DDN Ack later paged: %x", raw)
				default:
				}
			}

			ue.Lock()
			wake := ue.DDNPaging
			if wake == nil || wake.AckDispatchOperations != 0 || wake.AckAccepted != tc.wantPaging {
				ue.Unlock()
				t.Fatalf("blocked Ack settlement mismatch: %+v", wake)
			}
			if tc.wantPaging {
				if wake.WakeDeferred || wake.Status != uecontext.DDNPagingPagingSent || wake.PagingAttemptCount != 1 {
					ue.Unlock()
					t.Fatalf("successful Ack did not start exactly one page: %+v", wake)
				}
			} else if wake.WakeDeferred || wake.Status != uecontext.DDNPagingFailed ||
				wake.FailureReason != "ddn-ack-submit-failed" {
				ue.Unlock()
				t.Fatalf("failed Ack retained deliverable wake: %+v", wake)
			}
			stopDDNPagingTimersLocked(ue, wake)
			ue.Unlock()
		})
	}
}

func TestDDNOrdinaryTAUTerminalsRestoreNormalClassification(t *testing.T) {
	for _, tc := range []struct {
		name      string
		terminal  func(*Server, *uecontext.Context)
		wantState emm.EMMState
	}{
		{
			name: "TAU-Complete",
			terminal: func(srv *Server, ue *uecontext.Context) {
				if err := srv.processTAUComplete(ue, srv.log); err != nil {
					t.Fatalf("processTAUComplete: %v", err)
				}
			},
			wantState: emm.StateRegistered,
		},
		{
			name: "T3450-retry-exhausted-after-30s-window",
			terminal: func(srv *Server, ue *uecontext.Context) {
				ue.Lock()
				ue.GUTIReallocPending = true
				ue.GUTIReallocRetry = 4
				ue.PendingTAUAcceptNAS = []byte{1, 2, 3}
				ue.Unlock()
				srv.retransmitPendingTAUAccept(ue, srv.log)
			},
			wantState: emm.StateRegistered,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := &ddnMockS11{}
			srv.s11 = mock
			const (
				addr      = "198.51.100.83:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020323
			)
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			ue.Lock()
			ue.SetEMMState(emm.StateTrackingAreaUpdating)
			ue.SetECMState(emm.ECMConnected)
			// A TAU Complete is meaningful only for the exact published
			// completion/T3450 owner. The .21 runtime disables creation of this
			// feature, but this unit test exercises its isolated terminal logic.
			ue.TAUCompletePending = true
			ue.TAUCompleteGeneration = 1
			ue.TAUCompleteTimerGeneration = 1
			ue.AttachStep = uecontext.AttachStepWaitingTAUComplete
			ue.PDNs["ims"].ERABEstablished = true
			ue.PDNs["ims"].ModifyBearerSent = true
			ue.PDNs["ims"].ModifyBearerAccepted = true
			ue.PDNs["ims"].ENBU_TEID = 0x23232323
			ue.PDNs["ims"].ENBU_IP = net.ParseIP("192.0.2.23").To4()
			ue.Unlock()

			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x230001, EBI: &ebi})
			if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseUnableToPageUE {
				t.Fatalf("pre-terminal TAU DDN got %+v", mock.ackCalls)
			}
			tc.terminal(srv, ue)
			ue.Lock()
			state := ue.EMMState
			ue.Unlock()
			if state != tc.wantState {
				t.Fatalf("terminal EMM state got %s, want %s", state, tc.wantState)
			}
			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x230002, EBI: &ebi})
			if len(mock.ackCalls) != 2 || mock.ackCalls[1].cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("post-terminal DDN did not resume normal connected handling: %+v", mock.ackCalls)
			}
			ue.Lock()
			wake := ue.DDNPaging
			ue.Unlock()
			if wake != nil || len(mock.fiCalls) != 0 {
				t.Fatalf("TAU terminal left paging/FI owner: wake=%+v FI=%+v", wake, mock.fiCalls)
			}
		})
	}
}

func TestDDNOrdinaryTAUNegativeAckRacesResetAndRemovalWithoutMutation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		managerRemoval bool
		terminal       func(*Server, *uecontext.Context, string)
	}{
		{
			name: "partial-reset",
			terminal: func(srv *Server, ue *uecontext.Context, addr string) {
				ue.Lock()
				mmeID, enbID := ue.MMEUES1APID, ue.ENBS1APID
				ue.Unlock()
				srv.handlePartialENBReset(addr, 0, []resetConnectionItem{{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: enbID}})
			},
		},
		{
			name:           "manager-remove-operation-wins",
			managerRemoval: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			mock := &blockingDDNAckS11{entered: make(chan struct{}), release: make(chan struct{})}
			srv.s11 = mock
			const (
				addr      = "198.51.100.84:36412"
				peer      = "198.51.100.146:2123"
				localTEID = 0x01020324
			)
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			ue.Lock()
			ue.SetEMMState(emm.StateTrackingAreaUpdating)
			ue.SetECMState(emm.ECMConnected)
			ue.ENBS1APID = 24
			ue.Unlock()
			done := make(chan struct{})
			go func() {
				srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x240001, EBI: &ebi})
				close(done)
			}()
			select {
			case <-mock.entered:
			case <-time.After(time.Second):
				t.Fatal("DDN Ack did not reach blocked submission")
			}
			var removeDone chan bool
			if tc.managerRemoval {
				removeDone = make(chan bool, 1)
				go func() { removeDone <- srv.ueManager.Remove(ue) }()
				deadline := time.Now().Add(time.Second)
				for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
					runtime.Gosched()
				}
				if !srv.ueManager.RemovalPending(ue) {
					t.Fatal("Manager removal did not linearise behind negative DDN Ack")
				}
			} else {
				tc.terminal(srv, ue, addr)
			}
			close(mock.release)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("DDN handler did not return")
			}
			if tc.managerRemoval {
				select {
				case removed := <-removeDone:
					if !removed {
						t.Fatal("Manager removal lost primary ownership after DDN completion")
					}
				case <-time.After(time.Second):
					t.Fatal("Manager removal did not complete after negative DDN Ack released")
				}
			}
			mock.mu.Lock()
			ack := mock.ack
			mock.mu.Unlock()
			if ack.cause != gtpv2.CauseUnableToPageUE || ack.teid != 0x11112222 || ack.seq != 0x240001 {
				t.Fatalf("racing TAU DDN Ack got %+v", ack)
			}
			ue.Lock()
			wake, attempts, operations := ue.DDNPaging, ue.PagingAttempts, ue.S1DDNDispatchOperations
			ue.Unlock()
			retryTimer := ue.HasTimer(ddnPagingRetryTimerName)
			timeoutTimer := ue.HasTimer(ddnPagingTimeoutTimerName)
			if wake != nil || attempts != 0 || operations != 0 || retryTimer || timeoutTimer {
				t.Fatalf("racing negative Ack mutated paging: wake=%+v attempts=%d operations=%d retry=%v timeout=%v",
					wake, attempts, operations, retryTimer, timeoutTimer)
			}
		})
	}
}

func TestHandleDownlinkDataNotification_UnknownTEIDAcksContextNotFound(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock

	ebi := uint8(6)
	req := &gtpv2.DownlinkDataNotification{TEID: 0xdeadbeef, SeqNum: 0x33, EBI: &ebi}
	srv.HandleDownlinkDataNotification("198.51.100.146:2123", req)

	if len(mock.ackCalls) != 1 {
		t.Fatalf("DDN Ack count got %d, want 1", len(mock.ackCalls))
	}
	if got := mock.ackCalls[0].cause; got != gtpv2.CauseContextNotFound {
		t.Fatalf("DDN Ack cause got %d, want %d", got, gtpv2.CauseContextNotFound)
	}
	if got := mock.ackCalls[0].teid; got != 0 {
		t.Fatalf("unknown-context DDN Ack header TEID got %#x, want zero", got)
	}
}

func TestHandleDownlinkDataNotificationUsesExactSGWReceiverTEIDAndOwnsMultiEBISet(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.97:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020340)
		sgwTEID   = uint32(0x55667788)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {APN: "internet", DefaultEBI: 5, LocalS11TEID: localTEID, SGWAddress: peer, SGWC_TEID: sgwTEID, State: "active"},
		"ims":      {APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID, SGWAddress: peer, SGWC_TEID: sgwTEID, State: "active"},
	}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	ebi5 := uint8(5)
	req := &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x23450, EBI: &ebi5, EBIs: []uint8{5, 6},
		SenderFTEID: &gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS11S4SGW, TEID: sgwTEID, IP: net.ParseIP("198.51.100.146").To4()},
	}
	srv.HandleDownlinkDataNotification(peer, req)
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted || mock.ackCalls[0].teid != sgwTEID {
		t.Fatalf("multi-EBI DDN Ack got %+v, want accepted on SGW TEID %#x", mock.ackCalls, sgwTEID)
	}
	select {
	case raw := <-ch:
		assertPagingMessageHasMandatoryIEs(t, raw)
	case <-time.After(time.Second):
		t.Fatal("multi-EBI DDN did not page")
	}
	ue.Lock()
	wake := ue.DDNPaging
	if wake == nil || wake.MMEControlTEID != localTEID || wake.SGWControlTEID != sgwTEID ||
		!wake.AckAccepted || len(wake.JoinedBearers) != 2 {
		ue.Unlock()
		t.Fatalf("multi-EBI immutable wake owner got %+v", wake)
	}
	if _, ok := wake.JoinedBearers[5]; !ok {
		ue.Unlock()
		t.Fatal("wake did not own EBI 5")
	}
	if _, ok := wake.JoinedBearers[6]; !ok {
		ue.Unlock()
		t.Fatal("wake did not own EBI 6")
	}
	stopDDNPagingTimersLocked(ue, wake)
	ue.Unlock()
}

func TestDDNFailureIndicationUsesOwnedSenderFTEIDDestinationAndAckUsesSource(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr        = "198.51.100.101:36412"
		sourcePeer  = "198.51.100.146:31337"
		failurePeer = "198.51.100.147:31337"
		localTEID   = uint32(0x01020343)
		sgwTEID     = uint32(0x778899aa)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID,
		SGWAddress: sourcePeer, SGWC_TEID: sgwTEID,
		SGWC_IP: net.ParseIP("198.51.100.147").To4(), State: "active",
	}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	ebi := uint8(6)
	srv.HandleDownlinkDataNotification(sourcePeer, &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x23453, EBI: &ebi,
		SenderFTEID: &gtpv2.FTEID{
			InterfaceType: gtpv2.IFTypeS11S4SGW,
			TEID:          sgwTEID,
			IP:            net.ParseIP("198.51.100.147").To4(),
		},
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].peer != sourcePeer ||
		mock.ackCalls[0].teid != sgwTEID || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("triggered DDN Ack got %+v, want source %s and SGW TEID %#x", mock.ackCalls, sourcePeer, sgwTEID)
	}
	ue.Lock()
	wake := ue.DDNPaging
	if wake == nil || wake.SourcePeer != sourcePeer || wake.FailureIndicationPeer != failurePeer {
		ue.Unlock()
		t.Fatalf("DDN destination ownership got %+v, want ack=%s FI=%s", wake, sourcePeer, failurePeer)
	}
	ue.Unlock()
	srv.failDDNPagingIfPending(ue, "initial_context_setup_failure")
	if len(mock.fiCalls) != 1 || mock.fiCalls[0].peer != failurePeer || mock.fiCalls[0].teid != sgwTEID {
		t.Fatalf("DDN Failure Indication got %+v, want advertised destination %s TEID %#x", mock.fiCalls, failurePeer, sgwTEID)
	}
}

func TestDistinctDDNsOnSameOwnedTunnelJoinOnePagingAttemptAndOneFailureIndication(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.103:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020345)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	ebi := uint8(6)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x23455, EBI: &ebi})
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x23456, EBI: &ebi})
	if len(mock.ackCalls) != 2 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted ||
		mock.ackCalls[1].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("joined same-tunnel DDN Acks got %+v", mock.ackCalls)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("first same-tunnel DDN did not page")
	}
	select {
	case raw := <-ch:
		t.Fatalf("joined same-tunnel DDN re-paged: %x", raw)
	default:
	}
	srv.failDDNPagingIfPending(ue, "initial_context_setup_failure")
	if len(mock.fiCalls) != 1 || mock.fiCalls[0].peer != peer || mock.fiCalls[0].teid != 0x11112222 {
		t.Fatalf("same-tunnel joined paging emitted FI %+v, want exactly one owned tunnel FI", mock.fiCalls)
	}
}

func TestConcurrentDDNFromConflictingTunnelIsRejectedWithoutReplacingFailureOwner(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr       = "198.51.100.104:36412"
		imsPeer    = "198.51.100.146:2123"
		dataPeer   = "198.51.100.148:2123"
		imsLocal   = uint32(0x01020346)
		dataLocal  = uint32(0x01020347)
		imsSGWTEID = uint32(0x11112222)
		dataSGW    = uint32(0x33334444)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN: "ims", DefaultEBI: 6, LocalS11TEID: imsLocal,
			SGWAddress: imsPeer, SGWC_TEID: imsSGWTEID, State: "active",
		},
		"internet": {
			APN: "internet", DefaultEBI: 5, LocalS11TEID: dataLocal,
			SGWAddress: dataPeer, SGWC_TEID: dataSGW, State: "active",
		},
	}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	imsEBI, dataEBI := uint8(6), uint8(5)
	srv.HandleDownlinkDataNotification(imsPeer, &gtpv2.DownlinkDataNotification{TEID: imsLocal, SeqNum: 0x23457, EBI: &imsEBI})
	srv.HandleDownlinkDataNotification(dataPeer, &gtpv2.DownlinkDataNotification{TEID: dataLocal, SeqNum: 0x23458, EBI: &dataEBI})
	if len(mock.ackCalls) != 2 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted ||
		mock.ackCalls[1].cause != gtpv2.CauseUnableToPageUE || mock.ackCalls[1].teid != dataSGW {
		t.Fatalf("conflicting-tunnel DDN Acks got %+v", mock.ackCalls)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("first conflicting-tunnel test DDN did not page")
	}
	select {
	case raw := <-ch:
		t.Fatalf("conflicting tunnel triggered a second page: %x", raw)
	default:
	}
	ue.Lock()
	wake := ue.DDNPaging
	if wake == nil || wake.SourcePeer != imsPeer || wake.SGWControlTEID != imsSGWTEID {
		ue.Unlock()
		t.Fatalf("conflicting DDN replaced original failure owner: %+v", wake)
	}
	if _, joined := wake.JoinedBearers[dataEBI]; joined {
		ue.Unlock()
		t.Fatalf("conflicting DDN bearer %d joined original paging owner", dataEBI)
	}
	ue.Unlock()
	srv.failDDNPagingIfPending(ue, "initial_context_setup_failure")
	if len(mock.fiCalls) != 1 || mock.fiCalls[0].peer != imsPeer || mock.fiCalls[0].teid != imsSGWTEID {
		t.Fatalf("conflicting-tunnel paging emitted FI %+v, want original tunnel only", mock.fiCalls)
	}
}

func TestDownlinkDataNotificationRejectsUnownedSenderFTEIDDestination(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.102:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020344)
		sgwTEID   = uint32(0x8899aabb)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID,
		SGWAddress: peer, SGWC_TEID: sgwTEID,
		SGWC_IP: net.ParseIP("198.51.100.147").To4(), State: "active",
	}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	ebi := uint8(6)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x23454, EBI: &ebi,
		SenderFTEID: &gtpv2.FTEID{
			InterfaceType: gtpv2.IFTypeS11S4SGW,
			TEID:          sgwTEID,
			IP:            net.ParseIP("198.51.100.148").To4(),
		},
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].peer != peer ||
		mock.ackCalls[0].teid != sgwTEID || mock.ackCalls[0].cause != gtpv2.CauseContextNotFound {
		t.Fatalf("unowned Sender F-TEID DDN Ack got %+v", mock.ackCalls)
	}
	select {
	case raw := <-ch:
		t.Fatalf("unowned Sender F-TEID triggered paging: %x", raw)
	default:
	}
	ue.Lock()
	wake := ue.DDNPaging
	ue.Unlock()
	if wake != nil {
		t.Fatalf("unowned Sender F-TEID created wake: %+v", wake)
	}
}

func TestHandleDownlinkDataNotificationRejectsUnownedAdditionalEBIAtomically(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.100:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020341)
		sgwTEID   = uint32(0x66778899)
	)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID, SGWAddress: peer, SGWC_TEID: sgwTEID, State: "active"}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	ebi6 := uint8(6)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x23451, EBI: &ebi6, EBIs: []uint8{6, 9},
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseContextNotFound || mock.ackCalls[0].teid != sgwTEID {
		t.Fatalf("unowned additional EBI Ack got %+v", mock.ackCalls)
	}
	select {
	case raw := <-ch:
		t.Fatalf("unowned additional EBI triggered paging: %x", raw)
	default:
	}
	ue.Lock()
	wake := ue.DDNPaging
	ue.Unlock()
	if wake != nil {
		t.Fatalf("unowned additional EBI created paging state: %+v", wake)
	}
}

func TestHandleMalformedDownlinkDataNotificationUsesZeroResponseTEID(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	srv.HandleDownlinkDataNotification("198.51.100.146:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x01020342, SeqNum: 0x23452, DecodeFailureCause: gtpv2.CauseMandatoryIEIncorrect,
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].teid != 0 || mock.ackCalls[0].cause != gtpv2.CauseMandatoryIEIncorrect {
		t.Fatalf("malformed DDN Ack got %+v", mock.ackCalls)
	}
}

func TestHandleDownlinkDataNotification_DuplicateDoesNotRepaging(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled:         true,
		RetryInterval:      250 * time.Millisecond,
		MaxAttempts:        3,
		TransactionTimeout: time.Second,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.76:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020306
		seq  = 0x10205
	)
	ebi := uint8(6)

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	req := &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: seq, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)
	srv.HandleDownlinkDataNotification(peer, req)
	defer func() {
		ue.Lock()
		ue.StopTimer(ddnPagingRetryTimerName)
		ue.StopTimer(ddnPagingTimeoutTimerName)
		ue.Unlock()
	}()

	if len(mock.ackCalls) != 2 {
		t.Fatalf("DDN Ack count got %d, want 2", len(mock.ackCalls))
	}
	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected first Paging PDU")
	}
	select {
	case raw := <-ch:
		t.Fatalf("unexpected duplicate Paging PDU: %x", raw)
	case <-time.After(80 * time.Millisecond):
	}
}

func TestHandleDownlinkDataNotification_RetryAndCompletion(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled:         true,
		RetryInterval:      20 * time.Millisecond,
		MaxAttempts:        3,
		TransactionTimeout: 200 * time.Millisecond,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.77:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020307
		seq  = 0x10206
	)
	ebi := uint8(6)

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	ch := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	req := &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: seq, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected first Paging PDU")
	}
	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected retry Paging PDU")
	}

	ue.Lock()
	if ue.DDNPaging == nil {
		ue.Unlock()
		t.Fatal("DDNPaging transaction not created")
	}
	txID := ue.DDNPaging.ID
	attempts := ue.DDNPaging.PagingAttemptCount
	ue.Unlock()
	if attempts < 2 {
		t.Fatalf("paging attempts got %d, want at least 2", attempts)
	}

	srv.noteDDNServiceRequest(ue, 0xabc, 7)
	srv.noteDDNResumeInProgress(ue)
	srv.completeDDNPagingIfPending(ue, "modify_bearer_accepted", []uint8{ebi})

	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging == nil || ue.DDNPaging.ID != txID {
		t.Fatal("DDNPaging transaction unexpectedly replaced")
	}
	if got := ue.DDNPaging.Status; got != uecontext.DDNPagingCompleted {
		t.Fatalf("DDNPaging status got %q, want %q", got, uecontext.DDNPagingCompleted)
	}
	if ue.PagingAttempts != 0 {
		t.Fatalf("PagingAttempts got %d, want 0 after completion", ue.PagingAttempts)
	}
}

func TestDDNPagingServiceRequestCancelsTimeout(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const addr = "198.51.100.80:36412"
	const peer = "198.51.100.146:2123"
	const teid = 0x01020311
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: 0x10211, EBI: &ebi})
	ue.Lock()
	txID := ue.DDNPaging.ID
	wakeGeneration := ue.DDNPaging.Generation
	timeoutGeneration := ue.DDNPaging.TimeoutTimerGeneration
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, 0x1234, 9)
	// A callback that races or fires after correlation must be harmless.
	srv.onDDNPagingTimeout(ue, txID, wakeGeneration, timeoutGeneration)

	ue.Lock()
	status := ue.DDNPaging.Status
	ue.Unlock()
	if status != uecontext.DDNPagingServiceRequest {
		t.Fatalf("paging status after Service Request/timeout callback got %q, want service-request-received", status)
	}
	if len(mock.fiCalls) != 0 {
		t.Fatalf("successful Service Request emitted DDN Failure Indication: %+v", mock.fiCalls)
	}
	srv.completeDDNPagingIfPending(ue, "modify_bearer_accepted", []uint8{ebi})
	ue.Lock()
	status = ue.DDNPaging.Status
	ue.Unlock()
	if status != uecontext.DDNPagingCompleted || len(mock.fiCalls) != 0 {
		t.Fatalf("completed Service Request got status=%q FI=%+v", status, mock.fiCalls)
	}
}

func TestDDNPagingTimeoutSendsExactlyOneFreshFailureIndication(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.105:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020350)
		inbound   = uint32(1)
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: inbound, EBI: &ebi})
	ue.Lock()
	wake := ue.DDNPaging
	if wake == nil || !wake.AckAccepted {
		ue.Unlock()
		t.Fatalf("accepted DDN did not establish failure-indication owner: %+v", wake)
	}
	txID, generation, timerGeneration := wake.ID, wake.Generation, wake.TimeoutTimerGeneration
	sgwTEID := wake.SGWControlTEID
	ue.Unlock()
	srv.onDDNPagingTimeout(ue, txID, generation, timerGeneration)
	// A stopped/already-runnable duplicate callback must not send a second FI.
	srv.onDDNPagingTimeout(ue, txID, generation, timerGeneration)
	if len(mock.fiCalls) != 1 {
		t.Fatalf("DDN Failure Indication count got %d, want 1: %+v", len(mock.fiCalls), mock.fiCalls)
	}
	got := mock.fiCalls[0]
	if got.peer != peer || got.teid != sgwTEID || got.inboundSeq != inbound || got.seq == inbound ||
		got.cause != gtpv2.CauseUEIsNotResponding || got.imsi != "" {
		t.Fatalf("timeout DDN Failure Indication got %+v", got)
	}
	ue.Lock()
	wake = ue.DDNPaging
	if wake.Status != uecontext.DDNPagingTimedOut || !wake.FailureIndicationAttempted || !wake.FailureIndicationSent ||
		wake.FailureIndicationCause != gtpv2.CauseUEIsNotResponding || wake.FailureIndicationSequence != got.seq {
		ue.Unlock()
		t.Fatalf("timeout wake terminal owner got %+v", wake)
	}
	ue.Unlock()
}

func TestRejectedServiceRequestSendsServiceDeniedDDNFailureIndication(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.106:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020351)
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x34511, EBI: &ebi})
	srv.noteDDNServiceRequest(ue, 0x515, 19)
	srv.failDDNPagingForServiceReject(ue, "service_request_explicitly_rejected")
	srv.failDDNPagingIfPending(ue, "duplicate_failure_callback")
	if len(mock.fiCalls) != 1 || mock.fiCalls[0].cause != gtpv2.CauseServiceDenied ||
		mock.fiCalls[0].teid != 0x11112222 || mock.fiCalls[0].imsi != "" {
		t.Fatalf("rejected Service Request DDN Failure Indication got %+v", mock.fiCalls)
	}
}

func TestDDNFailureIndicationNotSentAfterSuccessfulServiceRequestAccessFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		resume bool
		reason string
	}{
		{name: "ics-failure", reason: "initial_context_setup_failure"},
		{name: "resume-error-indication", reason: "resume_error_indication"},
		{name: "mbr-ownership-failure", resume: true, reason: "service_request_mbr_ownership_failed"},
		{name: "mbr-rejection", resume: true, reason: "modify_bearer_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
			mock := &ddnMockS11{}
			srv.s11 = mock
			const (
				addr      = "198.51.100.108:36412"
				peer      = "198.51.100.146:2123"
				localTEID = uint32(0x01020353)
			)
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x34513, EBI: &ebi})
			srv.noteDDNServiceRequest(ue, 0x516, 20)
			if tc.resume {
				srv.noteDDNResumeInProgress(ue)
			}
			srv.failDDNPagingIfPending(ue, tc.reason)
			if len(mock.fiCalls) != 0 {
				t.Fatalf("post-Service-Request failure emitted DDN FI: %+v", mock.fiCalls)
			}
			ue.Lock()
			wake := ue.DDNPaging
			ue.Unlock()
			if wake == nil || wake.FailureIndicationAttempted || wake.FailureIndicationSent {
				t.Fatalf("post-Service-Request failure marked FI owner: %+v", wake)
			}
		})
	}
}

func TestInitialContextSetupFailureAfterServiceRequestSendsNoDDNFailureIndication(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.109:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020354)
		enbUEID   = uint32(0)
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	pageCh := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x34514, EBI: &ebi})
	select {
	case <-pageCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial DDN paging PDU")
	}

	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.ENBGlobalID = addr
	ue.ENBS1APID = enbUEID
	ue.S1BindingGeneration = 54
	ue.S1BindingState = uecontext.S1BindingActive
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	ue.SetEMMState(emm.StateServiceRequestInitiated)
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, enbUEID, 54)

	srv.handleInitialContextSetupFailure(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
	})
	if len(mock.fiCalls) != 0 {
		t.Fatalf("post-Service-Request ICS failure emitted DDN FI: %+v", mock.fiCalls)
	}
	ue.Lock()
	wake := ue.DDNPaging
	ecmState := ue.ECMState
	attachStep := ue.AttachStep
	ue.Unlock()
	if wake == nil || wake.Status != uecontext.DDNPagingFailed || wake.FailureIndicationAttempted || wake.FailureIndicationSent {
		t.Fatalf("ICS failure did not terminalise wake without FI: %+v", wake)
	}
	if ecmState != emm.ECMIdle || attachStep != uecontext.AttachStepNone {
		t.Fatalf("ICS failure retained access state ECM=%s step=%d", ecmState, attachStep)
	}
}

func TestServiceRejectDDNFailureIndicationRequiresSuccessfulS1Submission(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sendFails   bool
		wantFICount int
	}{
		{name: "submitted-reject-originates-one-service-denied-fi", wantFICount: 1},
		{name: "failed-reject-submission-originates-no-fi", sendFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			observedLogger, observed := newObservedLogger()
			srv.log = observedLogger
			srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
			mock := &ddnMockS11{}
			srv.s11 = mock
			const (
				addr      = "198.51.100.110:36412"
				peer      = "198.51.100.146:2123"
				localTEID = uint32(0x01020355)
				enbUEID   = uint32(0)
			)
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			outbound := registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x34515, EBI: &ebi})
			select {
			case <-outbound:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for initial DDN paging PDU")
			}
			ue.Lock()
			mmeUEID := ue.MMEUES1APID
			ue.S1BindingGeneration = 55
			ue.Unlock()
			srv.noteDDNServiceRequest(ue, enbUEID, 55)
			if tc.sendFails {
				srv.sends.Delete(addr)
			}

			err := srv.sendServiceRejectAndResolveDDN(ue, mmeUEID, enbUEID, addr, 0, emm.CauseNetworkFailure, "service_request_explicitly_rejected")
			if tc.sendFails && err == nil {
				t.Fatal("failed Service Reject submission returned nil")
			}
			if !tc.sendFails && err != nil {
				t.Fatalf("Service Reject submission failed: %v", err)
			}
			if len(mock.fiCalls) != tc.wantFICount {
				t.Fatalf("DDN FI count got %d, want %d: %+v", len(mock.fiCalls), tc.wantFICount, mock.fiCalls)
			}
			if tc.wantFICount == 1 && (mock.fiCalls[0].cause != gtpv2.CauseServiceDenied || mock.fiCalls[0].imsi != "") {
				t.Fatalf("successful Service Reject FI got %+v", mock.fiCalls[0])
			}
			if !tc.sendFails {
				select {
				case raw := <-outbound:
					msg, decodeErr := pdu.Decode(raw)
					if decodeErr != nil || msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
						t.Fatalf("Service Reject S1 PDU got proc=%d err=%v", msg.ProcedureCode, decodeErr)
					}
				case <-time.After(time.Second):
					t.Fatal("timed out waiting for Service Reject S1 PDU")
				}
			}
			ue.Lock()
			wake := ue.DDNPaging
			ue.Unlock()
			if wake == nil || wake.Status != uecontext.DDNPagingFailed {
				t.Fatalf("Service Reject outcome did not terminalise wake: %+v", wake)
			}
			if tc.sendFails && (wake.FailureIndicationAttempted || wake.FailureIndicationSent) {
				t.Fatalf("failed Service Reject submission marked FI: %+v", wake)
			}

			sentLogs, failedLogs := 0, 0
			for _, entry := range observed.All() {
				switch entry.Message {
				case "s1ap: Service Reject sent":
					sentLogs++
				case "s1ap: Service Reject exact write failed":
					failedLogs++
				}
			}
			if tc.sendFails && (sentLogs != 0 || failedLogs != 1) {
				t.Fatalf("failed submission log counts sent=%d failed=%d", sentLogs, failedLogs)
			}
			if !tc.sendFails && (sentLogs != 1 || failedLogs != 0) {
				t.Fatalf("successful submission log counts sent=%d failed=%d", sentLogs, failedLogs)
			}
		})
	}
}

func TestDDNFailureIndicationOperationCompletesBeforeManagerRemoval(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const (
		addr      = "198.51.100.107:36412"
		peer      = "198.51.100.146:2123"
		localTEID = uint32(0x01020352)
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, localTEID, ebi)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x34512, EBI: &ebi})
	entered := make(chan struct{})
	release := make(chan struct{})
	srv.ddnBeforeFailureIndicationDispatch = func(*uecontext.Context, string) {
		close(entered)
		<-release
	}
	done := make(chan struct{})
	go func() {
		srv.failDDNPagingIfPending(ue, "initial_context_setup_failure")
		close(done)
	}()
	mustReceiveReplacementTest(t, entered, "failure indication dispatch seam")
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("Manager removal did not linearise behind admitted Failure Indication")
	}
	select {
	case <-removeDone:
		t.Fatal("Manager removal overtook admitted Failure Indication")
	default:
	}
	close(release)
	mustReceiveReplacementTest(t, done, "owned failure indication completion")
	select {
	case removed := <-removeDone:
		if !removed {
			t.Fatal("Manager removal lost exact owner after Failure Indication completion")
		}
	case <-time.After(time.Second):
		t.Fatal("Manager removal did not complete after Failure Indication released")
	}
	if len(mock.fiCalls) != 1 {
		t.Fatalf("admitted Failure Indication did not complete before removal: %+v", mock.fiCalls)
	}
	ue.Lock()
	operations := ue.S1DDNDispatchOperations
	ue.Unlock()
	if operations != 0 {
		t.Fatalf("removed paging owner leaked dispatch operations: %d", operations)
	}
}

func TestDDNPagingPostSendTimerArmRequiresExactLiveOwner(t *testing.T) {
	for _, tc := range []struct {
		name           string
		networkRemoval bool
		terminal       func(*Server, *uecontext.Context)
	}{
		{
			name: "service-request-completed",
			terminal: func(srv *Server, ue *uecontext.Context) {
				srv.noteDDNServiceRequest(ue, 0, 9)
			},
		},
		{
			name:           "network-removal-waits-for-operation",
			networkRemoval: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
			mock := &ddnMockS11{}
			srv.s11 = mock
			const addr = "198.51.100.93:36412"
			const peer = "198.51.100.146:2123"
			const teid = 0x01020331
			ebi := uint8(6)
			ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
			registerENBWithTAC(srv, addr, 42)
			attachDDNPDN(t, srv, ue, peer, teid, ebi)
			atArm := make(chan struct{})
			resume := make(chan struct{})
			srv.ddnBeforePagingTimerArm = func(*uecontext.Context, string) {
				close(atArm)
				<-resume
			}
			done := make(chan struct{})
			go func() {
				srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: 0x20331, EBI: &ebi})
				close(done)
			}()
			mustReceiveReplacementTest(t, atArm, "post-page pre-timer-arm gate")
			ue.Lock()
			wake := ue.DDNPaging
			if wake == nil || wake.Generation == 0 || wake.RetryTimerActive || wake.TimeoutTimerActive {
				ue.Unlock()
				t.Fatalf("unexpected pre-arm wake: %+v", wake)
			}
			ue.Unlock()
			var removeDone chan bool
			if tc.networkRemoval {
				removeDone = make(chan bool, 1)
				go func() { removeDone <- srv.HandleNetworkDetach(ue) }()
				deadline := time.Now().Add(time.Second)
				for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
					runtime.Gosched()
				}
				if !srv.ueManager.RemovalPending(ue) {
					t.Fatal("network removal did not linearise behind post-Page operation")
				}
			} else {
				tc.terminal(srv, ue)
			}
			close(resume)
			mustReceiveReplacementTest(t, done, "post-terminal timer commit")
			if tc.networkRemoval {
				select {
				case removed := <-removeDone:
					if !removed {
						t.Fatal("network removal lost exact owner after Page/timer operation")
					}
				case <-time.After(time.Second):
					t.Fatal("network removal did not finish after Page/timer operation")
				}
			}
			ue.Lock()
			wake = ue.DDNPaging
			retryActive, timeoutActive := wake != nil && wake.RetryTimerActive, wake != nil && wake.TimeoutTimerActive
			ue.Unlock()
			if retryActive || timeoutActive || ue.HasTimer(ddnPagingRetryTimerName) || ue.HasTimer(ddnPagingTimeoutTimerName) {
				t.Fatalf("post-terminal owner installed orphan timers: wake=%+v retry-map=%v timeout-map=%v",
					wake, ue.HasTimer(ddnPagingRetryTimerName), ue.HasTimer(ddnPagingTimeoutTimerName))
			}
		})
	}
}

func TestDDNPagingStoppedTimerCannotActOnSameWireTupleNewGeneration(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 3, TransactionTimeout: time.Hour}
	mock := &ddnMockS11{}
	srv.s11 = mock
	const addr = "198.51.100.94:36412"
	const peer = "198.51.100.146:2123"
	const teid = 0x01020332
	const seq = 0x20332
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)
	req := &gtpv2.DownlinkDataNotification{TEID: teid, SeqNum: seq, EBI: &ebi}
	srv.HandleDownlinkDataNotification(peer, req)
	ue.Lock()
	wakeA := ue.DDNPaging
	aID, aGeneration := wakeA.ID, wakeA.Generation
	aRetryGeneration, aTimeoutGeneration := wakeA.RetryTimerGeneration, wakeA.TimeoutTimerGeneration
	wakeA.Status = uecontext.DDNPagingCompleted
	stopDDNPagingTimersLocked(ue, wakeA)
	srv.releaseDDNWakeS11OwnerLocked(wakeA)
	ue.Unlock()
	// Reuse the exact S11 peer/TEID/sequence tuple. Its wire-derived prefix is
	// the same, but the monotonic wake generation and pointer owner are new.
	wakeB := newOwnedTestDDNPagingTransaction(t, srv, ue, peer, peer, 0x11112222, []uint8{ebi}, req)
	ue.Lock()
	wakeB.Status = uecontext.DDNPagingPagingSent
	wakeB.PagingAttemptCount = 1
	ue.DDNPaging = wakeB
	bID, bGeneration := wakeB.ID, wakeB.Generation
	ue.Unlock()
	if aID == bID || aGeneration == 0 || bGeneration <= aGeneration {
		t.Fatalf("same-wire wake did not get a new immutable owner: A=%q/g%d B=%q/g%d", aID, aGeneration, bID, bGeneration)
	}
	if !srv.startDDNPagingTimers(ue, bID, bGeneration) {
		t.Fatal("new same-wire wake did not arm")
	}
	// Model stopped callbacks which were already runnable when A completed.
	srv.onDDNPagingRetry(ue, aID, aGeneration, aRetryGeneration)
	srv.onDDNPagingTimeout(ue, aID, aGeneration, aTimeoutGeneration)
	ue.Lock()
	status, attempts := wakeB.Status, wakeB.PagingAttemptCount
	retryActive, timeoutActive := wakeB.RetryTimerActive, wakeB.TimeoutTimerActive
	stopDDNPagingTimersLocked(ue, wakeB)
	ue.Unlock()
	if status != uecontext.DDNPagingPagingSent || attempts != 1 || !retryActive || !timeoutActive {
		t.Fatalf("stale wake A timer mutated B: status=%s attempts=%d retry=%v timeout=%v", status, attempts, retryActive, timeoutActive)
	}
}

func TestPageUE_TAIMatchesCorrectENB(t *testing.T) {
	srv := newTAUTestServer()
	const addr1 = "198.51.100.47:36412"
	const addr2 = "198.51.100.48:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr1, 42)
	ch1 := registerENBWithTAC(srv, addr1, 42) // correct TAC
	ch2 := registerENBWithTAC(srv, addr2, 99) // different TAC

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: %v", err)
	}

	// Only addr1 (TAC=42) should receive the Paging PDU
	select {
	case <-ch1:
	case <-time.After(200 * time.Millisecond):
		t.Error("no Paging PDU sent to correct eNB (TAC=42)")
	}

	// addr2 must not receive anything
	select {
	case <-ch2:
		t.Error("Paging PDU was incorrectly sent to wrong eNB (TAC=99)")
	default:
	}

	ue.Lock()
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
}

func TestPageUE_FallbackAllENBs(t *testing.T) {
	srv := newTAUTestServer()
	const addr1 = "198.51.100.49:36412"
	const addr2 = "198.51.100.50:36412"

	// UE TAI has TAC=50, but neither eNB serves TAC=50 → fallback to all
	ue, _, _ := makeIdleRegisteredUE(srv, addr1, 50)
	ch1 := registerENBWithTAC(srv, addr1, 10)
	ch2 := registerENBWithTAC(srv, addr2, 20)

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: %v", err)
	}

	// Both eNBs should receive the Paging PDU (fallback)
	got1, got2 := false, false
	deadline := time.After(300 * time.Millisecond)
	for !got1 || !got2 {
		select {
		case <-ch1:
			got1 = true
		case <-ch2:
			got2 = true
		case <-deadline:
			t.Errorf("timeout: got1=%v got2=%v", got1, got2)
			goto done
		}
	}
done:
	ue.Lock()
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
}

// ── Timer / timeout tests ─────────────────────────────────────────────────────

func TestPageUE_Timeout(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.51:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	registerENBWithTAC(srv, addr, 1)

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: %v", err)
	}

	// Set PagingAttempts to maxPagingAttempts so the next timeout fires "timeout".
	ue.Lock()
	ue.PagingAttempts = maxPagingAttempts
	ue.Unlock()

	log, _ := zap.NewDevelopment()

	// Drain send channel
	val, _ := srv.sends.Load(addr)
	ch := val.(chan<- []byte)
	_ = ch

	srv.onPagingTimeout(ue, maxPagingAttempts, log)

	// PagingAttempts must be cleared
	ue.Lock()
	attempts := ue.PagingAttempts
	ue.Unlock()
	if attempts != 0 {
		t.Errorf("PagingAttempts after timeout: got %d, want 0", attempts)
	}

	// UE still in manager (no auto-detach)
	if _, ok := srv.ueManager.GetByIMSI(ue.IMSI); !ok {
		t.Error("UE was removed from manager after paging timeout (should stay)")
	}
}

func TestPageUE_RetryThenTimeout(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.52:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: %v", err)
	}
	// Drain first paging PDU
	<-ch

	log, _ := zap.NewDevelopment()

	// First timeout fires at attempt=1 < maxPagingAttempts=2 → retry
	srv.onPagingTimeout(ue, 1, log)

	// Retry PDU must be sent
	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Error("no retry Paging PDU sent after first timeout")
	}

	ue.Lock()
	attempts := ue.PagingAttempts
	ue.Unlock()
	if attempts != 2 {
		t.Errorf("PagingAttempts after retry: got %d, want 2", attempts)
	}

	// Second timeout fires at attempt=2 == maxPagingAttempts → final timeout
	srv.onPagingTimeout(ue, 2, log)

	ue.Lock()
	attempts = ue.PagingAttempts
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
	if attempts != 0 {
		t.Errorf("PagingAttempts after final timeout: got %d, want 0", attempts)
	}
}

func TestPageUE_StaleTimerIgnored(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.53:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	registerENBWithTAC(srv, addr, 1)

	// Simulate: UE responded via Service Request, clearing PagingAttempts to 0
	ue.Lock()
	ue.PagingAttempts = 0
	ue.Unlock()

	log, _ := zap.NewDevelopment()

	// Old timer fires with attempt=1, but PagingAttempts=0 → should no-op
	srv.onPagingTimeout(ue, 1, log)

	// UE remains idle, no retry sent
	if _, ok := srv.ueManager.GetByIMSI(ue.IMSI); !ok {
		t.Error("UE removed from manager unexpectedly")
	}
}

func TestGenericPagingOperationWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.54:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)
	admitted := make(chan struct{})
	release := make(chan struct{})
	srv.afterGenericPagingLifetimeAcquire = func(got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if got == ue {
			close(admitted)
			<-release
		}
	}
	pageDone := make(chan error, 1)
	go func() { pageDone <- srv.PageUE(ue.IMSI) }()
	<-admitted
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	for !srv.ueManager.RemovalPending(ue) {
		runtime.Gosched()
	}
	select {
	case <-removeDone:
		t.Fatal("Manager.Remove overtook an admitted generic paging lifetime")
	default:
	}
	close(release)
	if err := <-pageDone; err != nil {
		t.Fatalf("admitted PageUE lost to later removal: %v", err)
	}
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("admitted paging emitted procedure %d", got.ProcedureCode)
	}
	if removed := <-removeDone; !removed {
		t.Fatal("Manager.Remove lost primary ownership after paging lease release")
	}
}

func TestGenericPagingResetWinsBeforeFirstTransmit(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.55:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)
	admitted := make(chan struct{})
	release := make(chan struct{})
	srv.afterGenericPagingDispatchAdmitted = func(got *uecontext.Context, _ uint64, _ uint8) {
		if got == ue {
			close(admitted)
			<-release
		}
	}
	pageDone := make(chan error, 1)
	go func() { pageDone <- srv.PageUE(ue.IMSI) }()
	<-admitted
	resetDone := make(chan struct{})
	go func() {
		runFullResetForPagingTest(srv, addr)
		close(resetDone)
	}()
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcReset {
		t.Fatalf("first post-gate PDU procedure=%d, want Reset Acknowledge", got.ProcedureCode)
	}
	<-resetDone
	close(release)
	if err := <-pageDone; err != nil {
		t.Fatalf("invalidated PageUE returned unexpected error: %v", err)
	}
	select {
	case raw := <-ch:
		t.Fatalf("generic Paging transmitted after Reset gate: %x", raw)
	default:
	}
	ue.Lock()
	active, attempts := ue.GenericPagingActive, ue.PagingAttempts
	ue.Unlock()
	if active || attempts != 0 {
		t.Fatalf("Reset left generic paging owner active=%v attempts=%d", active, attempts)
	}
}

func TestGenericPagingResetWinsPostTransmitBeforeTimerArm(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.56:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)
	preArm := make(chan struct{})
	release := make(chan struct{})
	srv.beforeGenericPagingTimerArm = func(got *uecontext.Context, _ uint64, _ uint8) {
		if got == ue {
			close(preArm)
			<-release
		}
	}
	pageDone := make(chan error, 1)
	go func() { pageDone <- srv.PageUE(ue.IMSI) }()
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("first PDU procedure=%d, want Paging", got.ProcedureCode)
	}
	<-preArm
	resetDone := make(chan struct{})
	go func() {
		runFullResetForPagingTest(srv, addr)
		close(resetDone)
	}()
	if got := readCapturedPDU(t, ch); got.ProcedureCode != pdu.ProcReset {
		t.Fatalf("second PDU procedure=%d, want Reset Acknowledge", got.ProcedureCode)
	}
	<-resetDone
	close(release)
	if err := <-pageDone; err != nil {
		t.Fatalf("PageUE post-send completion: %v", err)
	}
	ue.Lock()
	generation, attempts, active := ue.PagingGeneration, ue.PagingAttempts, ue.GenericPagingActive
	ue.Unlock()
	// A queued/stopped callback from the pre-Reset generation must not re-arm
	// T3413 or emit a retry after Reset released the binding.
	srv.onPagingTimeoutGeneration(ue, generation-1, 1, zap.NewNop())
	select {
	case raw := <-ch:
		t.Fatalf("stale paging callback emitted after Reset: %x", raw)
	default:
	}
	if active || attempts != 0 {
		t.Fatalf("Reset left pre-arm paging owner active=%v attempts=%d", active, attempts)
	}
}

func TestGenericPagingExactEpochCannotLeakAcrossSameRemoteReconnect(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "198.51.100.57:36412"
	const oldEpoch = uint64(701)
	const newEpoch = uint64(702)
	ue, _, _ := makeIdleRegisteredUE(srv, remote, 1)
	registerENBWithTAC(srv, remote, 1)
	value, _ := srv.enbs.Load(remote)
	enb := value.(*ENBContext)
	enb.mu.Lock()
	enb.AssociationEpoch = oldEpoch
	enb.mu.Unlock()

	oldWriter := &epochTestWriter{}
	newWriter := &epochTestWriter{}
	var timerArm atomic.Bool
	srv.beforeGenericPagingTimerArm = func(*uecontext.Context, uint64, uint8) { timerArm.Store(true) }
	if !srv.installAssociationTransport(remote, oldEpoch, make(chan []byte, 1), oldWriter) {
		t.Fatal("failed to install old paging association")
	}
	admission := make(chan struct{})
	resume := make(chan struct{})
	srv.beforeAssociationWriteAdmission = func(gotRemote string, gotEpoch uint64) {
		if gotRemote == remote && gotEpoch == oldEpoch {
			close(admission)
			<-resume
		}
	}
	pageDone := make(chan error, 1)
	go func() { pageDone <- srv.PageUE(ue.IMSI) }()
	<-admission
	if !srv.installAssociationTransport(remote, newEpoch, make(chan []byte, 1), newWriter) {
		t.Fatal("failed to install same-address replacement association")
	}
	close(resume)
	if err := <-pageDone; err != ErrNoENB {
		t.Fatalf("PageUE after association replacement got %v, want %v", err, ErrNoENB)
	}
	if got := oldWriter.writes.Load(); got != 0 {
		t.Fatalf("stale association received %d paging writes", got)
	}
	if got := newWriter.writes.Load(); got != 0 {
		t.Fatalf("stale paging leaked onto replacement association: writes=%d", got)
	}
	ue.Lock()
	active, attempts := ue.GenericPagingActive, ue.PagingAttempts
	ue.Unlock()
	if active || attempts != 0 || timerArm.Load() {
		t.Fatalf("failed exact-epoch paging left owner active=%v attempts=%d timer_arm=%v", active, attempts, timerArm.Load())
	}
}

// ── UE Context Release tests ──────────────────────────────────────────────────

func TestUEContextRelease_GoesIdle(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.58:36412"

	// Registered UE with an established S-GW session
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "001010099900099"
	ue.SGWC_TEID = 0xABCD0001
	ue.SGWU_TEID = 0xABCD0002
	ue.SGWU_IP = net.ParseIP("198.51.100.18").To4()
	ue.ENBS1APID = 42
	ue.ENBU_TEID = 0xBEEF0001
	ue.ENBU_IP = net.ParseIP("198.51.100.19").To4()
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(42)},
	}
	srv.handleUEContextReleaseComplete(addr, nil, ieList)

	// UE must still be in the manager (ECM-IDLE, not removed)
	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE was removed from manager; expected ECM-IDLE retention")
	}

	found.Lock()
	ecmState := found.ECMState
	sgwcTEID := found.SGWC_TEID
	enbUEID := found.ENBS1APID
	enbuTEID := found.ENBU_TEID
	found.Unlock()

	if ecmState != emm.ECMIdle {
		t.Errorf("ECMState: got %v, want ECMIdle", ecmState)
	}
	if sgwcTEID != 0xABCD0001 {
		t.Errorf("SGWC_TEID should be preserved: got %#x", sgwcTEID)
	}
	if enbUEID != 0 {
		t.Errorf("ENBS1APID should be cleared: got %d", enbUEID)
	}
	if enbuTEID != 0 {
		t.Errorf("ENBU_TEID should be cleared: got %#x", enbuTEID)
	}
	if len(mock.dsrCalls) != 0 {
		t.Errorf("sendDeleteSession must NOT be called on ECM-IDLE: got %d DSR calls", len(mock.dsrCalls))
	}
}

func TestUEContextReleaseRequest_MarksReleasePendingBeforeComplete(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.60:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "311435000954038"
	ue.SGWC_TEID = 0xABCD0001
	ue.SGWU_TEID = 0xABCD0002
	ue.SGWU_IP = net.ParseIP("198.51.100.146").To4()
	ue.ENBS1APID = 1
	ue.ENBU_TEID = 0x00000001
	ue.ENBU_IP = net.ParseIP("198.51.100.191").To4()
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(1)},
	}
	srv.handleUEContextReleaseRequest(addr, nil, ieList)

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("no UE Context Release Command sent")
	}

	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE was removed from manager; expected ECM-IDLE retention")
	}
	found.Lock()
	emmState := found.EMMState
	ecmState := found.ECMState
	sgwcTEID := found.SGWC_TEID
	enbUEID := found.ENBS1APID
	enbGlobalID := found.ENBGlobalID
	enbuTEID := found.ENBU_TEID
	releasePending := found.S1ReleasePending
	releaseENBID := found.S1ReleaseENBID
	bindingState := found.S1BindingState
	found.Unlock()

	if emmState != emm.StateRegistered {
		t.Errorf("EMMState: got %v, want StateRegistered", emmState)
	}
	if ecmState != emm.ECMConnected {
		t.Errorf("ECMState: got %v, want ECMConnected while release is pending", ecmState)
	}
	if sgwcTEID != 0xABCD0001 {
		t.Errorf("SGWC_TEID should be preserved: got %#x", sgwcTEID)
	}
	if enbUEID != 1 {
		t.Errorf("ENBS1APID should be preserved while release is pending: got %d", enbUEID)
	}
	if enbGlobalID != addr {
		t.Errorf("ENBGlobalID should be preserved while release is pending: got %q", enbGlobalID)
	}
	if enbuTEID != 0x00000001 {
		t.Errorf("ENBU_TEID should be preserved while release is pending: got %#x", enbuTEID)
	}
	if !releasePending {
		t.Error("S1ReleasePending should be true until UE Context Release Complete")
	}
	if bindingState != uecontext.S1BindingReleasePending {
		t.Errorf("S1BindingState: got %s, want %s", bindingState, uecontext.S1BindingReleasePending)
	}
	if releaseENBID != 1 {
		t.Errorf("S1ReleaseENBID: got %d, want 1", releaseENBID)
	}
	if len(mock.dsrCalls) != 0 {
		t.Errorf("sendDeleteSession must NOT be called on release request: got %d DSR calls", len(mock.dsrCalls))
	}
}

func TestUEContextReleaseRequest_DefersReleaseCommandUntilRABRsp(t *testing.T) {
	mock := &releaseAccessMockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.63:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "311435000954039"
	ue.SGWAddress = "198.51.100.146:2123"
	ue.SGWC_TEID = 0xABCD1001
	ue.SGWU_TEID = 0xABCD1002
	ue.SGWU_IP = net.ParseIP("198.51.100.146").To4()
	ue.ENBS1APID = 2
	ue.ENBU_TEID = 0x00000002
	ue.ENBU_IP = net.ParseIP("198.51.100.192").To4()
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(2)},
	}
	srv.handleUEContextReleaseRequest(addr, nil, ieList)

	if len(mock.rabrCalls) != 1 {
		t.Fatalf("expected 1 RABR call, got %d", len(mock.rabrCalls))
	}
	select {
	case msg := <-ch:
		t.Fatalf("unexpected UE Context Release Command before RABRsp: %x", msg)
	case <-time.After(50 * time.Millisecond):
	}

	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer:              "198.51.100.146:2123",
		RequestedSGWCTEID: 0xABCD1001,
		TransactionID:     mock.rabrCalls[0].TransactionID,
		Cause:             gtpv2.CauseRequestAccepted,
	}, nil)

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("no UE Context Release Command sent after RABRsp")
	}

	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE was removed from manager; expected ECM-IDLE retention")
	}
	found.Lock()
	enbuTEID := found.ENBU_TEID
	enbuIP := found.ENBU_IP
	releasePending := found.S1ReleasePending
	found.Unlock()
	if enbuTEID != 0 {
		t.Errorf("ENBU_TEID should be cleared after RABRsp, got %#x", enbuTEID)
	}
	if enbuIP != nil {
		t.Errorf("ENBU_IP should be cleared after RABRsp, got %v", enbuIP)
	}
	if !releasePending {
		t.Error("S1ReleasePending should remain true until UE Context Release Complete")
	}
}

func TestUEContextReleaseRequest_SendsRABRPerUniquePDNSession(t *testing.T) {
	mock := &releaseAccessMockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.64:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "311435000954040"
	ue.ENBS1APID = 3
	ue.TAI = &emm.TAI{TAC: 1}
	ue.SGWAddress = "198.51.100.149:2123"
	ue.SGWC_TEID = 0x800a6003
	ue.DefaultEBI = 5
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:        "internet",
			DefaultEBI: 5,
			SGWAddress: "198.51.100.149:2123",
			SGWC_TEID:  0x800a6003,
			State:      "active",
		},
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			SGWAddress:           "198.51.100.149:2123",
			SGWC_TEID:            0x800a8003,
			NASAccepted:          true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
		"mms": {
			APN:        "mms",
			DefaultEBI: 7,
			SGWAddress: "198.51.100.149:2123",
			SGWC_TEID:  0x800aa003,
			State:      "active",
		},
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(3)},
	}
	srv.handleUEContextReleaseRequest(addr, nil, ieList)

	if len(mock.rabrCalls) != 3 {
		t.Fatalf("expected 3 RABR calls, got %d", len(mock.rabrCalls))
	}
	gotTEIDs := map[uint32]struct{}{}
	for _, call := range mock.rabrCalls {
		gotTEIDs[call.SGWC_TEID] = struct{}{}
	}
	for _, wantTEID := range []uint32{0x800a6003, 0x800a8003, 0x800aa003} {
		if _, ok := gotTEIDs[wantTEID]; !ok {
			t.Fatalf("missing RABR for SGW-C TEID %#x", wantTEID)
		}
	}

	select {
	case msg := <-ch:
		t.Fatalf("unexpected UE Context Release Command before all RABRs complete: %x", msg)
	case <-time.After(50 * time.Millisecond):
	}

	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer:              "198.51.100.149:2123",
		RequestedSGWCTEID: 0x800a6003,
		TransactionID:     mock.rabrCalls[0].TransactionID,
		Cause:             gtpv2.CauseRequestAccepted,
	}, nil)
	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer:              "198.51.100.149:2123",
		RequestedSGWCTEID: 0x800a8003,
		TransactionID:     mock.rabrCalls[0].TransactionID,
		Cause:             gtpv2.CauseRequestAccepted,
	}, nil)

	select {
	case msg := <-ch:
		t.Fatalf("unexpected UE Context Release Command before final RABR result: %x", msg)
	case <-time.After(50 * time.Millisecond):
	}

	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer:              "198.51.100.149:2123",
		RequestedSGWCTEID: 0x800aa003,
		TransactionID:     mock.rabrCalls[0].TransactionID,
		Cause:             gtpv2.CauseRequestAccepted,
	}, nil)

	select {
	case <-ch:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("no UE Context Release Command sent after final RABR result")
	}
}

func TestUEContextReleaseRequest_DeduplicatesPDNsSharingSameSession(t *testing.T) {
	mock := &releaseAccessMockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.65:36412"
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "311435000954041"
	ue.ENBS1APID = 4
	ue.SGWAddress = "198.51.100.149:2123"
	ue.SGWC_TEID = 0x800a6003
	ue.DefaultEBI = 5
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:        "internet",
			DefaultEBI: 5,
			SGWAddress: "198.51.100.149:2123",
			SGWC_TEID:  0x800a6003,
			State:      "active",
		},
		"legacy-copy": {
			APN:        "legacy-copy",
			DefaultEBI: 9,
			SGWAddress: "198.51.100.149:2123",
			SGWC_TEID:  0x800a6003,
			State:      "active",
		},
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(4)},
	}
	srv.handleUEContextReleaseRequest(addr, nil, ieList)

	if len(mock.rabrCalls) != 1 {
		t.Fatalf("expected 1 deduplicated RABR call, got %d", len(mock.rabrCalls))
	}
}

func TestUEContextReleaseRequest_BadENBUEIDSendErrorIndication(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.61:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.ENBS1APID = 1
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: []byte{0xff}},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUserInactivity)},
	}
	srv.handleUEContextReleaseRequest(addr, &pdu.PDU{
		Type:          pdu.PDUTypeInitiatingMessage,
		ProcedureCode: pdu.ProcUEContextReleaseRequest,
		Criticality:   aper.CriticalityIgnore,
	}, ieList)

	msg := readCapturedPDU(t, ch)
	if msg.ProcedureCode != pdu.ProcErrorIndication {
		t.Fatalf("procedureCode: got %d, want ErrorIndication", msg.ProcedureCode)
	}
	assertErrorIndicationCause(t, msg, ies.CauseGroupProtocol, ies.CauseProtocolFalselyConstructedMessage)
}

func TestUEContextReleaseComplete_DoesNotClearReboundServiceRequestAccess(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.60:36412"
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMIdle
	ue.IMSI = "311435000954038"
	ue.S1ReleasePending = true
	ue.S1ReleaseENBID = 1
	ue.S1ReleaseENBAddr = addr
	ue.ENBS1APID = 2
	ue.ENBGlobalID = addr
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(1)},
	}
	srv.handleUEContextReleaseComplete(addr, nil, ieList)

	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE was removed from manager")
	}
	found.Lock()
	enbUEID := found.ENBS1APID
	enbGlobalID := found.ENBGlobalID
	releasePending := found.S1ReleasePending
	found.Unlock()

	if enbUEID != 2 {
		t.Errorf("new Service Request ENBS1APID was cleared: got %d, want 2", enbUEID)
	}
	if enbGlobalID != addr {
		t.Errorf("new Service Request ENBGlobalID was cleared: got %q, want %q", enbGlobalID, addr)
	}
	if releasePending {
		t.Error("old S1 release should be acknowledged and cleared")
	}
}

func TestUEContextReleaseComplete_WrongPairSendsErrorIndication(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.62:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.ENBS1APID = 1
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(2)},
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{
		Type:          pdu.PDUTypeSuccessfulOutcome,
		ProcedureCode: pdu.ProcUEContextRelease,
		Criticality:   aper.CriticalityReject,
	}, ieList)

	msg := readCapturedPDU(t, ch)
	if msg.ProcedureCode != pdu.ProcErrorIndication {
		t.Fatalf("procedureCode: got %d, want ErrorIndication", msg.ProcedureCode)
	}
	assertErrorIndicationCause(t, msg, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
}

func TestUEContextRelease_DeregisteredIsRemoved(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.59:36412"

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateDeregisteredInitiated
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "001010099900100"
	ue.SGWC_TEID = 0xDDEE0001
	ue.SGWAddress = "192.0.2.1:2123"
	ue.LocalS11TEID = 0xDDEE1001
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
	}
	srv.handleUEContextReleaseComplete(addr, nil, ieList)

	// UE must be removed
	if _, ok := srv.ueManager.GetByMMEID(mmeID); ok {
		t.Error("UE should have been removed after deregistered release")
	}

	// DSR must have been sent
	if len(mock.dsrCalls) != 1 {
		t.Errorf("expected 1 DSR call, got %d", len(mock.dsrCalls))
	}
}

// ── C-1 regression: eNB disconnect must not evict ECM-IDLE UEs ───────────────

func TestHandleDisconnect_PreservesIdleUE(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.66:36412"

	// Register an eNB.
	registerTestENB(srv, addr)

	// UE was registered, S1 released (goes ECM-IDLE via handleUEContextReleaseComplete).
	// Simulate the post-release state: EMM-REGISTERED, ECM-IDLE, ENBGlobalID cleared.
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMIdle
	ue.ENBGlobalID = "" // cleared when going idle — key invariant
	ue.SGWC_TEID = 0xCAFE0001
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.handleDisconnect(addr)

	// UE must still be in the manager (ECM-IDLE survives eNB disconnect)
	if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
		t.Fatal("ECM-IDLE UE was evicted on eNB disconnect — C-1 regression")
	}
	// S-GW bearer must be preserved
	if len(mock.dsrCalls) != 0 {
		t.Errorf("sendDeleteSession called for ECM-IDLE UE: %d DSR(s)", len(mock.dsrCalls))
	}
}

func TestUEContextRelease_ClearsENBGlobalID(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.67:36412"

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "001010099900201"
	ue.SGWC_TEID = 0xBEEF0001
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
	}
	srv.handleUEContextReleaseComplete(addr, nil, ieList)

	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE removed from manager; expected ECM-IDLE retention")
	}
	found.Lock()
	enbGlobalID := found.ENBGlobalID
	found.Unlock()

	if enbGlobalID != "" {
		t.Errorf("ENBGlobalID not cleared on ECM-IDLE transition: got %q", enbGlobalID)
	}
}

// ── C-2 regression: nil TAI must not produce a malformed Paging PDU ──────────

func TestPageUE_NilTAIRejectsPaging(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.68:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	// Override: no known TAI
	ue.Lock()
	ue.TAI = nil
	ue.Unlock()

	ch := registerENBWithTAC(srv, addr, 1)

	if err := srv.PageUE(ue.IMSI); err != ErrNoPagingTAI {
		t.Fatalf("PageUE error: got %v, want %v", err, ErrNoPagingTAI)
	}

	select {
	case raw := <-ch:
		t.Fatalf("unexpected Paging PDU sent despite nil TAI: %x", raw)
	case <-time.After(200 * time.Millisecond):
	}

	ue.Lock()
	attempts := ue.PagingAttempts
	ue.Unlock()
	if attempts != 0 {
		t.Fatalf("PagingAttempts changed on rejected paging: got %d, want 0", attempts)
	}
}

// ── S-2 regression: stale timer with non-zero attempt mismatch ───────────────

func TestPageUE_StaleTimerNonZeroMismatch(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "198.51.100.69:36412"

	ue, _, _ := makeIdleRegisteredUE(srv, addr, 1)
	ch := registerENBWithTAC(srv, addr, 1)

	if err := srv.PageUE(ue.IMSI); err != nil {
		t.Fatalf("PageUE: %v", err)
	}
	<-ch // drain first PDU

	log, _ := zap.NewDevelopment()

	// Simulate a new paging cycle starting: PagingAttempts advances to 2.
	ue.Lock()
	ue.PagingAttempts = 2
	ue.Unlock()

	// Old timer from attempt=1 fires — should be a no-op because current(2) != attempt(1).
	srv.onPagingTimeout(ue, 1, log)

	// No retry PDU should have been sent.
	select {
	case <-ch:
		t.Error("stale timer (attempt=1, current=2) incorrectly sent a retry PDU")
	default:
	}

	// PagingAttempts must be unchanged.
	ue.Lock()
	attempts := ue.PagingAttempts
	ue.StopTimer(uecontext.TimerT3413)
	ue.Unlock()
	if attempts != 2 {
		t.Errorf("PagingAttempts changed by stale timer: got %d, want 2", attempts)
	}
}

// ── S-1 regression: paging-success metric fires correctly ────────────────────

func TestHandleServiceRequestReestablished_PagingSuccessMetric(t *testing.T) {
	// Simulate a UE that was being paged (PagingAttempts=1) and then sent a Service Request.
	// handleServiceRequestReestablished must increment paging_total{result="success"}.
	// We can't directly test the Prometheus counter value here (no test registry), but we
	// can verify that PagingAttempts is cleared to 0 after the call, confirming the code path ran.
	srv := newTAUTestServer()
	const addr = "198.51.100.70:36412"

	ue, _, _ := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	ue.PagingAttempts = 1 // UE was paged once
	ue.Unlock()

	log, _ := zap.NewDevelopment()
	srv.handleServiceRequestReestablished(ue, log)

	ue.Lock()
	attempts := ue.PagingAttempts
	ue.Unlock()
	if attempts != 0 {
		t.Errorf("PagingAttempts not cleared after SR re-establishment: got %d, want 0", attempts)
	}
}

// ── Additional encoding completeness check ───────────────────────────────────

func TestEncodeUEPagingIDSTMSI_LastMTMSIByte(t *testing.T) {
	b := ies.EncodeUEPagingIDSTMSI(0x01, 0xDEAD0001)
	if len(b) != 6 {
		t.Fatalf("length: got %d, want 6", len(b))
	}
	// M-TMSI = 0xDEAD0001: bytes[2..5] = {0xDE, 0xAD, 0x00, 0x01}
	if b[5] != 0x01 {
		t.Errorf("M-TMSI last byte: got %02X, want 01", b[5])
	}
}

// ── Metrics smoke test ────────────────────────────────────────────────────────

func TestPagingMetrics_SentAndTimeout(t *testing.T) {
	// Just verifies the metrics counters don't panic.
	// Real label validation would require a prometheus registry.
	metrics.PagingTotal.WithLabelValues("sent").Inc()
	metrics.PagingTotal.WithLabelValues("timeout").Inc()
	metrics.PagingTotal.WithLabelValues("success").Inc()
	metrics.PagingTotal.WithLabelValues("no_tai").Inc()
}

func assertPagingMessageHasMandatoryIEs(t *testing.T, raw []byte) {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("Decode paging PDU: %v", err)
	}
	if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("paging header got type=%s proc=%d, want initiating Paging", msg.Type, msg.ProcedureCode)
	}
	ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("DecodeProcedureIEContainer: %v", err)
	}

	want := map[uint16]bool{
		pdu.IEUEIdentityIndexValue: false,
		pdu.IEUEPagingID:           false,
		pdu.IECNDomain:             false,
		pdu.IEPagingTAIList:        false,
	}
	for _, ie := range ieList {
		if _, ok := want[ie.ID]; ok {
			want[ie.ID] = true
		}
	}
	for ieID, seen := range want {
		if !seen {
			t.Fatalf("Paging missing mandatory IE %d", ieID)
		}
	}
}

func TestHandleDownlinkDataNotification_AdmittedDecisionFinishesBeforeManagerRemove(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled:         true,
		RetryInterval:      time.Hour,
		MaxAttempts:        2,
		TransactionTimeout: time.Hour,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.111:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020365
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	paging := registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	reached := make(chan *uecontext.LifetimeLease, 1)
	resume := make(chan struct{})
	srv.afterDDNDispatchAdmitted = func(_ *uecontext.Context, lease *uecontext.LifetimeLease) {
		reached <- lease
		<-resume
	}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
			TEID: teid, SeqNum: 0x10265, EBI: &ebi,
		})
	}()

	lease := <-reached
	if !lease.Valid() {
		t.Fatal("admitted DDN operation lease is invalid")
	}
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("Manager.Remove did not reach admitted DDN operation lease")
	}
	if !lease.Valid() {
		t.Fatal("Manager.Remove cancelled non-cancellable DDN operation winner")
	}
	select {
	case removed := <-removeDone:
		t.Fatalf("Manager.Remove completed before the DDN lease released: %v", removed)
	default:
	}
	close(resume)
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("DDN handler did not finish its bounded decision")
	}
	select {
	case removed := <-removeDone:
		if !removed {
			t.Fatal("Manager.Remove did not remove the completed DDN owner")
		}
	case <-time.After(time.Second):
		t.Fatal("Manager.Remove remained blocked after DDN handler returned")
	}

	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN Ack got %+v, want one accepted operation-winner Ack", mock.ackCalls)
	}
	select {
	case <-paging:
	default:
		t.Fatal("admitted DDN did not emit Paging before Manager.Remove completed")
	}
}

func TestConcurrentDDNIngressesKeepReplacementGateClosedUntilLastCompletion(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	const (
		addr = "198.51.100.113:36412"
		peer = "198.51.100.146:2123"
		teid = 0x01020366
	)
	ebi := uint8(6)
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	registerENBWithTAC(srv, addr, 42)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)
	ue.Lock()
	ue.ENBS1APID = 31
	ue.S1BindingGeneration = 7
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()

	var admitted atomic.Uint32
	reached := make(chan uint32, 2)
	releaseFirst := make(chan struct{})
	releaseSecond := make(chan struct{})
	srv.afterDDNDispatchAdmitted = func(_ *uecontext.Context, _ *uecontext.LifetimeLease) {
		ordinal := admitted.Add(1)
		reached <- ordinal
		if ordinal == 1 {
			<-releaseFirst
			return
		}
		<-releaseSecond
	}

	done := make(chan struct{}, 2)
	for _, seq := range []uint32{0x10266, 0x10267} {
		seq := seq
		go func() {
			srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
				TEID: teid, SeqNum: seq, EBI: &ebi,
			})
			done <- struct{}{}
		}()
	}
	for range 2 {
		select {
		case <-reached:
		case <-time.After(time.Second):
			t.Fatal("two fresh DDN handlers were not admitted concurrently")
		}
	}

	ue.Lock()
	operations := ue.S1DDNDispatchOperations
	ue.Unlock()
	if operations != 2 {
		t.Fatalf("DDN ingress gate operations=%d, want 2", operations)
	}
	// A colliding authenticated InitialUE can only reserve against a retained
	// connected binding. Model that transition after both DDN decisions are
	// already in flight; the DDN operation count must still own the gate.
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBGlobalID = addr
	temp.ENBS1APID = 32
	temp.Unlock()
	assertReplacementRejected := func(stage string) {
		reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
			Procedure:      s1ReplacementServiceRequest,
			UE:             ue,
			TempUE:         temp,
			NASPDU:         []byte(stage),
			Authentication: replacementAuthenticationSnapshotForTest(ue),
		}, srv.log)
		if err == nil || reserved || duplicate {
			t.Fatalf("%s: replacement crossed active DDN dispatches: reserved=%v duplicate=%v err=%v", stage, reserved, duplicate, err)
		}
	}
	assertReplacementRejected("two-active")

	close(releaseFirst)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("first DDN dispatch did not finish")
	}
	ue.Lock()
	operations = ue.S1DDNDispatchOperations
	ue.Unlock()
	if operations != 1 {
		t.Fatalf("first completion reopened/miscounted DDN gate: operations=%d, want 1", operations)
	}
	assertReplacementRejected("one-active")

	close(releaseSecond)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("second DDN dispatch did not finish")
	}
	ue.Lock()
	operations = ue.S1DDNDispatchOperations
	ue.Unlock()
	if operations != 0 {
		t.Fatalf("last completion left DDN gate owned: operations=%d", operations)
	}
	if len(mock.ackCalls) != 2 {
		t.Fatalf("DDN Ack count got %d, want 2", len(mock.ackCalls))
	}
	srv.ueManager.Remove(temp)
}

func TestDDNPagingRetryAdmittedBeforeManagerRemoveCompletesFirst(t *testing.T) {
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour,
	}
	const addr = "198.51.100.112:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, addr, 42)
	paging := registerENBWithTAC(srv, addr, 42)
	ue.Lock()
	ue.DDNPaging = &uecontext.DDNPagingTransaction{
		ID: "ddn-running-before-remove", Generation: 1, Status: uecontext.DDNPagingPagingSent,
		PagingAttemptCount: 1, FirstDDNAt: time.Now(), LastDDNAt: time.Now(),
		RetryTimerActive: true, RetryTimerGeneration: 1,
	}
	ue.PagingAttempts = 1
	ue.Unlock()

	reached := make(chan *uecontext.LifetimeLease, 1)
	resume := make(chan struct{})
	srv.afterDDNRetryLifetimeAcquire = func(_ *uecontext.Context, lease *uecontext.LifetimeLease) {
		reached <- lease
		<-resume
	}
	retryDone := make(chan struct{})
	go func() {
		srv.onDDNPagingRetry(ue, "ddn-running-before-remove", 1, 1)
		close(retryDone)
	}()
	lease := <-reached
	removeDone := make(chan bool, 1)
	go func() { removeDone <- srv.ueManager.Remove(ue) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("Manager.Remove did not reach already-admitted DDN retry lease")
	}
	if !lease.Valid() {
		t.Fatal("Manager.Remove cancelled DDN retry operation winner")
	}
	close(resume)
	select {
	case <-retryDone:
	case <-time.After(time.Second):
		t.Fatal("already-running DDN retry did not finish before removal")
	}
	select {
	case removed := <-removeDone:
		if !removed {
			t.Fatal("Manager.Remove lost terminal ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("Manager.Remove remained blocked after DDN retry returned")
	}
	select {
	case <-paging:
	default:
		t.Fatal("admitted DDN retry did not emit Paging before removal")
	}
}
