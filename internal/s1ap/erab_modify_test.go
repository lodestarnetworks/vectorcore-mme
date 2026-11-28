// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/uecontext"
)

type failSecondUpdateBearerWriter struct {
	submits atomic.Int32
}

func (w *failSecondUpdateBearerWriter) Enqueue([]byte, uint16) error { return nil }
func (w *failSecondUpdateBearerWriter) SubmitContext(context.Context, []byte, uint16) (<-chan error, error) {
	if w.submits.Add(1) == 2 {
		return nil, errors.New("injected second FIFO rejection")
	}
	receipt := make(chan error, 1)
	receipt <- nil
	close(receipt)
	return receipt, nil
}
func (w *failSecondUpdateBearerWriter) WriteContextOnStream(context.Context, []byte, uint16) error {
	return errors.New("unexpected direct write")
}
func (w *failSecondUpdateBearerWriter) WriteContext(context.Context, []byte) error {
	return errors.New("unexpected direct write")
}
func (w *failSecondUpdateBearerWriter) DrainContext(context.Context) error { return nil }
func (w *failSecondUpdateBearerWriter) OutboundStreams() uint16            { return 2 }
func (w *failSecondUpdateBearerWriter) Close() error                       { return nil }

var _ s1sctp.OrderedWriter = (*failSecondUpdateBearerWriter)(nil)

func TestHandleUpdateBearerRequestConnectedSendsERABModify(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.60:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954023"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 55
	ue.LocalS11TEID = 0x0f
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             1,
		ARP:             14,
		BearerQoS:       []byte{0x3c, 0x01, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111111,
		SGWS1UIP:        net.ParseIP("198.51.100.20").To4(),
		ENBS1UTEID:      0x22222222,
		ENBS1UIP:        net.ParseIP("192.0.2.20").To4(),
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x23d,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       2,
			ARP:       14,
			BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0},
			TFT:       []byte{0x05, 0xa4, 0x20, 0x21},
		}},
	})

	first := readCapturedPDU(t, ch)
	if first.ProcedureCode != pdu.ProcERABModify {
		t.Fatalf("procedure got %d, want E-RABModify", first.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)
	ieList, err := decodeProcedureIEsCompat(first.Value)
	if err != nil {
		t.Fatalf("decode E-RAB Modify IE list: %v", err)
	}
	var sawModifyList bool
	for _, ie := range ieList {
		if ie.ID == pdu.IEERABToBeModifiedListBearerModReq {
			sawModifyList = true
		}
	}
	if !sawModifyList {
		t.Fatal("E-RAB Modify Request missing E-RABToBeModifiedListBearerModReq")
	}
	ue.Lock()
	if got := uint32(ue.DLNASCount); got != 1 {
		ue.Unlock()
		t.Fatalf("downlink NAS count got %d, want one embedded NAS delivery", got)
	}
	ue.Unlock()
	if got := len(mock.updateResponses); got != 0 {
		t.Fatalf("Update Bearer Response sent before completion: %d", got)
	}
}

func TestUpdateBearerWaitsForNASAndERABModifyResponse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.64:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954024"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 56
	ue.LocalS11TEID = 0x0f
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             1,
		ARP:             14,
		BearerQoS:       []byte{0x3c, 0x01, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111111,
		SGWS1UIP:        net.ParseIP("198.51.100.21").To4(),
		ENBS1UTEID:      0x22222223,
		ENBS1UIP:        net.ParseIP("192.0.2.21").To4(),
		ERABEstablished: true,
		State:           "active",
	}
	mmeID := ue.MMEUES1APID
	enbID := ue.ENBS1APID
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x23e,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       2,
			ARP:       14,
			BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0},
			TFT:       []byte{0x05, 0xa4, 0x20, 0x21, 0x12, 0x13},
		}},
	})
	modify := readCapturedPDU(t, ch)
	if modify.ProcedureCode != pdu.ProcERABModify {
		t.Fatalf("procedure got %d, want E-RABModify", modify.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)

	select {
	case <-time.After(50 * time.Millisecond):
	case <-func() <-chan struct{} {
		done := make(chan struct{})
		go func() {
			waitForUpdateResponseCount(t, mock, 1)
			close(done)
		}()
		return done
	}():
		t.Fatal("Update Bearer Response sent before E-RAB Modify Response")
	}

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABModify, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbID)},
		{ID: pdu.IEERABModifyListBearerModRes, Criticality: aper.CriticalityIgnore, Value: encodeERABModifyResponseListForTest([]uint8{9})},
	})
	srv.handleMessage(addr, raw)

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("update response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAccepted)
	}
	ue.Lock()
	defer ue.Unlock()
	if got := ue.DedicatedBearers[9].QCI; got != 2 {
		t.Fatalf("updated bearer QCI got %d, want 2", got)
	}
}

func TestTFTOnlyUpdateBearerUsesNASAndWaitsForAccept(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.68:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954026"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 58
	ue.LocalS11TEID = 0x0f
	ue.DedicatedBearers[10] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     10,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       []byte{0x44, 0x05, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111112,
		SGWS1UIP:        net.ParseIP("198.51.100.26").To4(),
		ENBS1UTEID:      0x22222226,
		ENBS1UIP:        net.ParseIP("192.0.2.26").To4(),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x240,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       10,
			QCI:       5,
			ARP:       1,
			BearerQoS: []byte{},
			TFT:       []byte{0x05, 0xa4, 0x20, 0x99},
		}},
	})
	first := readCapturedPDU(t, ch)
	if first.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("procedure got %d, want DownlinkNASTransport", first.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)

	select {
	case <-time.After(50 * time.Millisecond):
	case <-func() <-chan struct{} {
		done := make(chan struct{})
		go func() {
			waitForUpdateResponseCount(t, mock, 1)
			close(done)
		}()
		return done
	}():
		t.Fatal("Update Bearer Response sent before NAS accept")
	}

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 10,
	}, srv.log)

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("update response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAccepted)
	}
	ue.Lock()
	defer ue.Unlock()
	if got := ue.DedicatedBearers[10].TFT; len(got) != 4 || got[3] != 0x99 {
		t.Fatalf("updated bearer TFT got %x, want suffix 99", got)
	}
	if got := ue.DedicatedBearers[10].QCI; got != 5 {
		t.Fatalf("updated bearer QCI got %d, want 5", got)
	}
	if got := ue.DedicatedBearers[10].ARP; got != 1 {
		t.Fatalf("updated bearer ARP got %d, want 1", got)
	}
	if got := ue.DedicatedBearers[10].TransactionID; got == "" {
		t.Fatal("updated bearer transaction id not set")
	}
	if got := len(ue.PendingBearerTransactions); got != 0 {
		t.Fatalf("pending transactions after update got %d, want 0", got)
	}
	if got := len(ue.PendingERABProcedures); got != 0 {
		t.Fatalf("pending E-RAB procedures after update got %d, want 0", got)
	}
}

func TestAPNAMBROnlyUpdateBearerUsesNASWithoutERABModify(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "10.0.0.26b:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954031"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 63
	ue.LocalS11TEID = 0x14
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       []byte{0x44, 0x05},
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	req := &gtpv2.UpdateBearerRequest{
		TEID:   0x14,
		SeqNum: 0x247,
		AMBR:   []byte{0, 0, 0x0f, 0x0a, 0, 0, 0x05, 0xfa},
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI: 9,
		}},
	}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	first := readCapturedPDU(t, ch)
	if first.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("procedure got %d, want DownlinkNASTransport", first.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	if got := mock.updateResponseAt(0).Cause; got != gtpv2.CauseRequestAccepted {
		t.Fatalf("Update Bearer Response cause got %d, want %d", got, gtpv2.CauseRequestAccepted)
	}

	// Combining the same APN-AMBR update with a TFT-only change remains NAS-only.
	req.SeqNum = 0x248
	req.Bearers[0].TFT = []byte{0x05, 0xa4, 0x04, 0x05, 0x06, 0x07}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	first = readCapturedPDU(t, ch)
	if first.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("combined update procedure got %d, want DownlinkNASTransport", first.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 2)
}

func TestHandleUpdateBearerRequestPreservesExistingQoSWhenRequestIsUnderspecified(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.69:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954027"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 59
	ue.LocalS11TEID = 0x10
	originalQoS := []byte{0x44, 0x05, 0, 0, 0, 0, 0}
	ue.DedicatedBearers[10] = &uecontext.DedicatedBearerContext{
		TransactionID:   "cbr-old",
		AssignedEBI:     10,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       append([]byte(nil), originalQoS...),
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111113,
		SGWS1UIP:        net.ParseIP("198.51.100.27").To4(),
		ENBS1UTEID:      0x22222227,
		ENBS1UIP:        net.ParseIP("192.0.2.27").To4(),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x10,
		SeqNum: 0x241,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       10,
			QCI:       0,
			ARP:       0,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0xaa},
		}},
	})
	_ = readCapturedPDU(t, ch)

	ue.Lock()
	var tx *uecontext.DedicatedBearerTransaction
	for _, pending := range ue.PendingBearerTransactions {
		if pending.Kind == bearerTxUpdate {
			tx = pending
			break
		}
	}
	if tx == nil {
		ue.Unlock()
		t.Fatal("missing pending update bearer transaction")
	}
	proc := tx.Bearers[10]
	if proc == nil {
		ue.Unlock()
		t.Fatal("missing pending update bearer 10")
	}
	if got := proc.TransactionID; got != tx.ID {
		ue.Unlock()
		t.Fatalf("pending bearer transaction id got %q, want %q", got, tx.ID)
	}
	if got := proc.QCI; got != 5 {
		ue.Unlock()
		t.Fatalf("pending bearer QCI got %d, want 5", got)
	}
	if got := proc.ARP; got != 1 {
		ue.Unlock()
		t.Fatalf("pending bearer ARP got %d, want 1", got)
	}
	if got := proc.BearerQoS; len(got) != len(originalQoS) || got[1] != originalQoS[1] {
		ue.Unlock()
		t.Fatalf("pending bearer QoS got %x, want %x", got, originalQoS)
	}
	ue.Unlock()

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 10,
	}, srv.log)

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("update response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAccepted)
	}

	ue.Lock()
	defer ue.Unlock()
	if got := ue.DedicatedBearers[10].QCI; got != 5 {
		t.Fatalf("active bearer QCI got %d, want 5", got)
	}
	if got := ue.DedicatedBearers[10].ARP; got != 1 {
		t.Fatalf("active bearer ARP got %d, want 1", got)
	}
	if got := ue.DedicatedBearers[10].BearerQoS; len(got) != len(originalQoS) || got[1] != originalQoS[1] {
		t.Fatalf("active bearer QoS got %x, want %x", got, originalQoS)
	}
	if got := ue.DedicatedBearers[10].TFT; len(got) != 4 || got[3] != 0xaa {
		t.Fatalf("active bearer TFT got %x, want suffix aa", got)
	}
}

func TestHandleUpdateBearerRequestRejectsOverlappingUpdateForSameEBI(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.72:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954028"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 60
	ue.LocalS11TEID = 0x11
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       []byte{0x44, 0x05, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111114,
		SGWS1UIP:        net.ParseIP("198.51.100.28").To4(),
		ENBS1UTEID:      0x22222228,
		ENBS1UIP:        net.ParseIP("192.0.2.28").To4(),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x11,
		SeqNum: 0x242,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       5,
			ARP:       1,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0x31},
		}},
	})
	_ = readCapturedPDU(t, ch)

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x11,
		SeqNum: 0x243,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       0,
			ARP:       0,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0x32},
		}},
	})

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Seq != 0x243 {
		t.Fatalf("overlap response seq got %d, want %d", resp.Seq, 0x243)
	}
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("overlap response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestDenied)
	}

	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 1 {
		t.Fatalf("pending transactions after overlap got %d, want 1", got)
	}
	var tx *uecontext.DedicatedBearerTransaction
	for _, pending := range ue.PendingBearerTransactions {
		tx = pending
	}
	if tx == nil {
		t.Fatal("missing pending update transaction after overlap")
	}
	if tx.SequenceNum != 0x242 {
		t.Fatalf("surviving update sequence got %d, want %d", tx.SequenceNum, 0x242)
	}
	if got := tx.Bearers[9].TFT; len(got) != 4 || got[3] != 0x31 {
		t.Fatalf("surviving update TFT got %x, want suffix 31", got)
	}
}

func TestHandleUpdateBearerRequestRejectsOverlapAfterERABModifyBeforeNASAccept(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "10.0.0.28b:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954029"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 61
	ue.LocalS11TEID = 0x12
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       []byte{0x44, 0x05, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111115,
		SGWS1UIP:        net.ParseIP("198.51.100.29").To4(),
		ENBS1UTEID:      0x22222229,
		ENBS1UIP:        net.ParseIP("192.0.2.29").To4(),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x12,
		SeqNum: 0x244,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       5,
			ARP:       1,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0x41},
		}},
	})
	_ = readCapturedPDU(t, ch)

	ue.Lock()
	if got := len(ue.PendingBearerTransactions); got != 1 {
		ue.Unlock()
		t.Fatalf("pending transactions after E-RAB Modify got %d, want 1", got)
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x12,
		SeqNum: 0x245,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       0,
			ARP:       0,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0x42},
		}},
	})

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Seq != 0x245 {
		t.Fatalf("overlap response seq got %d, want %d", resp.Seq, 0x245)
	}
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("overlap response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestDenied)
	}

	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 1 {
		t.Fatalf("pending transactions after post-ERAB overlap got %d, want 1", got)
	}
	var tx *uecontext.DedicatedBearerTransaction
	for _, pending := range ue.PendingBearerTransactions {
		tx = pending
	}
	if tx == nil {
		t.Fatal("missing surviving update transaction after post-ERAB overlap")
	}
	if tx.SequenceNum != 0x244 {
		t.Fatalf("surviving update sequence got %d, want %d", tx.SequenceNum, 0x244)
	}
}

func TestERABModifyResponseWrongPairSendsErrorIndication(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.65:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 1
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.handleERABModifyResponse(addr, &pdu.PDU{
		Type:          pdu.PDUTypeSuccessfulOutcome,
		ProcedureCode: pdu.ProcERABModify,
		Criticality:   aper.CriticalityIgnore,
	}, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(2)},
		{ID: pdu.IEERABModifyListBearerModRes, Criticality: aper.CriticalityIgnore, Value: encodeERABModifyResponseListForTest([]uint8{9})},
	})

	msg := readCapturedPDU(t, ch)
	if msg.ProcedureCode != pdu.ProcErrorIndication {
		t.Fatalf("procedureCode: got %d, want ErrorIndication", msg.ProcedureCode)
	}
	assertErrorIndicationCause(t, msg, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)
}

func TestUpdateBearerTimeoutClearsPendingStateAndIgnoresLateModifyResponse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.66:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954025"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 57
	ue.LocalS11TEID = 0x0f
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             1,
		ARP:             14,
		BearerQoS:       []byte{0x3c, 0x01, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111111,
		SGWS1UIP:        net.ParseIP("198.51.100.22").To4(),
		ENBS1UTEID:      0x22222224,
		ENBS1UIP:        net.ParseIP("192.0.2.22").To4(),
		ERABEstablished: true,
		State:           "active",
	}
	mmeID := ue.MMEUES1APID
	enbID := ue.ENBS1APID
	ue.Unlock()

	req := &gtpv2.UpdateBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x23f,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       2,
			ARP:       14,
			BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0},
			TFT:       []byte{0x05, 0xa4, 0x20, 0x31},
		}},
	}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	modify := readCapturedPDU(t, ch)
	if modify.ProcedureCode != pdu.ProcERABModify {
		t.Fatalf("procedure got %d, want E-RABModify", modify.ProcedureCode)
	}
	assertNoCapturedPDU(t, ch)

	key := bearerTxKey("198.51.100.146:2123", gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum)
	srv.onUpdateBearerTimeout(ue, key)

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("timeout update response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestDenied)
	}

	ue.Lock()
	if got := len(ue.PendingBearerTransactions); got != 0 {
		ue.Unlock()
		t.Fatalf("pending transactions after timeout got %d, want 0", got)
	}
	if got := len(ue.PendingERABProcedures); got != 0 {
		ue.Unlock()
		t.Fatalf("pending E-RAB procedures after timeout got %d, want 0", got)
	}
	if got := ue.DedicatedBearers[9].QCI; got != 1 {
		ue.Unlock()
		t.Fatalf("active bearer QCI changed on timeout: got %d, want 1", got)
	}
	ue.Unlock()

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABModify, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbID)},
		{ID: pdu.IEERABModifyListBearerModRes, Criticality: aper.CriticalityIgnore, Value: encodeERABModifyResponseListForTest([]uint8{9})},
	})
	srv.handleMessage(addr, raw)

	time.Sleep(25 * time.Millisecond)
	if got := mock.createResponseCount(); got != 0 {
		t.Fatalf("unexpected create bearer responses after late modify response: %d", got)
	}
	if got := len(mock.updateResponses); got != 1 {
		t.Fatalf("late modify response changed update response count: got %d, want 1", got)
	}
}

func TestLateDuplicateModifyBearerAcceptIsIgnoredAfterUpdateCompletion(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "10.0.0.24b:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954030"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 62
	ue.LocalS11TEID = 0x13
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		LinkedEBI:       6,
		QCI:             5,
		ARP:             1,
		BearerQoS:       []byte{0x44, 0x05, 0, 0, 0, 0, 0},
		TFT:             []byte{0x01, 0x80},
		SGWS1UTEID:      0x11111116,
		SGWS1UIP:        net.ParseIP("198.51.100.30").To4(),
		ENBS1UTEID:      0x22222230,
		ENBS1UIP:        net.ParseIP("192.0.2.30").To4(),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.Unlock()

	srv.HandleUpdateBearerRequest("198.51.100.146:2123", &gtpv2.UpdateBearerRequest{
		TEID:   0x13,
		SeqNum: 0x246,
		Bearers: []gtpv2.UpdateBearerBearer{{
			EBI:       9,
			QCI:       5,
			ARP:       1,
			BearerQoS: nil,
			TFT:       []byte{0x05, 0xa4, 0x20, 0x51},
		}},
	})
	_ = readCapturedPDU(t, ch)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)

	waitForUpdateResponseCount(t, mock, 1)

	ue.Lock()
	if got := len(ue.PendingBearerTransactions); got != 0 {
		ue.Unlock()
		t.Fatalf("pending transactions after update completion got %d, want 0", got)
	}
	finalTxID := ue.DedicatedBearers[9].TransactionID
	finalTFT := append([]byte(nil), ue.DedicatedBearers[9].TFT...)
	ue.Unlock()

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)

	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 0 {
		t.Fatalf("pending transactions after stale duplicate got %d, want 0", got)
	}
	if got := ue.DedicatedBearers[9].TransactionID; got != finalTxID {
		t.Fatalf("transaction id changed after stale duplicate: got %q want %q", got, finalTxID)
	}
	if got := ue.DedicatedBearers[9].TFT; len(got) != len(finalTFT) || got[3] != finalTFT[3] {
		t.Fatalf("bearer TFT changed after stale duplicate: got %x want %x", got, finalTFT)
	}
}

type decodedERABModifyRequestItem struct {
	EBI    uint8
	NASPDU []byte
}

func decodeERABModifyRequestItemsForTest(t *testing.T, msg *pdu.PDU) []decodedERABModifyRequestItem {
	t.Helper()
	if msg == nil || msg.ProcedureCode != pdu.ProcERABModify {
		t.Fatalf("PDU got %+v, want E-RAB Modify Request", msg)
	}
	ieList, err := decodeProcedureIEsCompat(msg.Value)
	if err != nil {
		t.Fatalf("decode E-RAB Modify IE list: %v", err)
	}
	var data []byte
	for _, ie := range ieList {
		if ie.ID == pdu.IEERABToBeModifiedListBearerModReq {
			data = ie.Value
			break
		}
	}
	if len(data) == 0 {
		t.Fatal("E-RAB Modify Request missing modified-bearer list")
	}
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil {
		t.Fatalf("decode E-RAB Modify item count: %v", err)
	}
	r.AlignToByte()
	items := make([]decodedERABModifyRequestItem, 0, count)
	for i := 0; i < int(count); i++ {
		ieID, err := aper.DecodeConstrainedWholeNumber(r, 0, 65535)
		if err != nil {
			t.Fatalf("decode E-RAB Modify item %d IE ID: %v", i, err)
		}
		if uint16(ieID) != pdu.IEERABToBeModifiedItemBearerModReq {
			t.Fatalf("E-RAB Modify item %d IE ID got %d", i, ieID)
		}
		if _, err := aper.DecodeCriticality(r); err != nil {
			t.Fatalf("decode E-RAB Modify item %d criticality: %v", i, err)
		}
		body, err := aper.ReadOpenType(r)
		if err != nil {
			t.Fatalf("decode E-RAB Modify item %d body: %v", i, err)
		}
		items = append(items, decodeERABModifyRequestItemForTest(t, body))
	}
	return items
}

func decodeERABModifyRequestItemForTest(t *testing.T, data []byte) decodedERABModifyRequestItem {
	t.Helper()
	r := aper.NewBitReader(data)
	for i := 0; i < 3; i++ {
		bit, err := r.ReadBit()
		if err != nil || bit != 0 {
			t.Fatalf("decode E-RAB Modify item prefix bit %d got %d err=%v", i, bit, err)
		}
	}
	ebi, err := aper.DecodeConstrainedWholeNumber(r, 0, 15)
	if err != nil {
		t.Fatalf("decode E-RAB Modify EBI: %v", err)
	}
	if bit, err := r.ReadBit(); err != nil || bit != 0 {
		t.Fatalf("decode E-RAB Modify QoS extension got %d err=%v", bit, err)
	}
	gbrPresent, err := r.ReadBit()
	if err != nil {
		t.Fatalf("decode E-RAB Modify GBR presence: %v", err)
	}
	if bit, err := r.ReadBit(); err != nil || bit != 0 {
		t.Fatalf("decode E-RAB Modify QoS IE extension got %d err=%v", bit, err)
	}
	if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 255); err != nil {
		t.Fatalf("decode E-RAB Modify QCI: %v", err)
	}
	for i := 0; i < 2; i++ {
		if bit, err := r.ReadBit(); err != nil || bit != 0 {
			t.Fatalf("decode E-RAB Modify ARP prefix bit %d got %d err=%v", i, bit, err)
		}
	}
	if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 15); err != nil {
		t.Fatalf("decode E-RAB Modify ARP: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 1); err != nil {
			t.Fatalf("decode E-RAB Modify preemption flag %d: %v", i, err)
		}
	}
	if gbrPresent == 1 {
		for i := 0; i < 2; i++ {
			if bit, err := r.ReadBit(); err != nil || bit != 0 {
				t.Fatalf("decode E-RAB Modify GBR prefix bit %d got %d err=%v", i, bit, err)
			}
		}
		for i := 0; i < 4; i++ {
			if _, err := aper.DecodeConstrainedWholeNumber(r, 0, 10000000000); err != nil {
				t.Fatalf("decode E-RAB Modify GBR bitrate %d: %v", i, err)
			}
		}
	}
	r.AlignToByte()
	nasLen, err := aper.DecodeUnconstrainedLength(r)
	if err != nil {
		t.Fatalf("decode E-RAB Modify NAS length: %v", err)
	}
	nasPDU, err := r.ReadOctets(nasLen)
	if err != nil {
		t.Fatalf("decode E-RAB Modify NAS: %v", err)
	}
	if r.Remaining() != 0 {
		t.Fatalf("E-RAB Modify item has %d trailing bits", r.Remaining())
	}
	return decodedERABModifyRequestItem{EBI: uint8(ebi), NASPDU: nasPDU}
}

func installUpdateBearerTestContext(srv *Server, addr string, enbID, localTEID uint32, ebis ...uint8) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954035"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = addr
	ue.ENBS1APID = enbID
	ue.LocalS11TEID = localTEID
	for _, ebi := range ebis {
		ue.DedicatedBearers[ebi] = &uecontext.DedicatedBearerContext{
			AssignedEBI: ebi, LinkedEBI: 6, QCI: 5, ARP: 1,
			BearerQoS: []byte{0x44, 0x05, 0, 0, 0, 0, 0}, TFT: []byte{0x01, 0x80},
			SGWS1UTEID: 0x11111100 + uint32(ebi), SGWS1UIP: net.ParseIP("198.51.100.99").To4(),
			ENBS1UTEID: 0x22222200 + uint32(ebi), ENBS1UIP: net.ParseIP("192.0.2.99").To4(),
			NASAccepted: true, ERABEstablished: true, State: "active",
		}
	}
	ue.Unlock()
	return ue
}

func TestUpdateBearerTwoRadioChangesUseOneBatchAndConsecutiveCounts(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.73:36412"
	ch := setupSendCapture(srv, addr)
	ue := installUpdateBearerTestContext(srv, addr, 64, 0x15, 9, 10)
	ue.Lock()
	ue.DLNASCount = 7
	ue.Unlock()

	req := &gtpv2.UpdateBearerRequest{TEID: 0x15, SeqNum: 0x249, Bearers: []gtpv2.UpdateBearerBearer{
		{EBI: 9, QCI: 2, ARP: 14, BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0}},
		{EBI: 10, QCI: 2, ARP: 14, BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0}},
	}}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	items := decodeERABModifyRequestItemsForTest(t, readCapturedPDU(t, ch))
	assertNoCapturedPDU(t, ch)
	if len(items) != 2 || items[0].EBI != 9 || items[1].EBI != 10 {
		t.Fatalf("E-RAB Modify items got %+v, want EBIs 9/10", items)
	}
	if len(items[0].NASPDU) < 6 || len(items[1].NASPDU) < 6 || items[0].NASPDU[5] != 7 || items[1].NASPDU[5] != 8 {
		t.Fatalf("embedded NAS sequence numbers got %x/%x, want 7/8", items[0].NASPDU, items[1].NASPDU)
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if count != 9 {
		t.Fatalf("DL NAS count got %d, want 9", count)
	}
	srv.onUpdateBearerTimeout(ue, bearerTxKey("198.51.100.146:2123", gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum))
	waitForUpdateResponseCount(t, mock, 1)
}

func TestUpdateBearerMixedPathsDeliverEachNASOnceAndWaitForAllOutcomes(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.75:36412"
	ch := setupSendCapture(srv, addr)
	ue := installUpdateBearerTestContext(srv, addr, 65, 0x16, 9, 10)
	ue.Lock()
	ue.DLNASCount = 11
	mmeID, enbID := ue.MMEUES1APID, ue.ENBS1APID
	ue.Unlock()

	req := &gtpv2.UpdateBearerRequest{TEID: 0x16, SeqNum: 0x24a, Bearers: []gtpv2.UpdateBearerBearer{
		{EBI: 9, QCI: 2, ARP: 14, BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0}},
		{EBI: 10, QCI: 5, ARP: 1, TFT: []byte{0x05, 0xa4, 0x20, 0x61}},
	}}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	standalone := readCapturedPDU(t, ch)
	if standalone.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("first procedure got %d, want standalone NAS", standalone.ProcedureCode)
	}
	standaloneNAS := decodeNASPDUFromPDU(t, standalone)
	items := decodeERABModifyRequestItemsForTest(t, readCapturedPDU(t, ch))
	assertNoCapturedPDU(t, ch)
	if len(standaloneNAS) < 6 || standaloneNAS[5] != 11 || len(items) != 1 || items[0].EBI != 9 || len(items[0].NASPDU) < 6 || items[0].NASPDU[5] != 12 {
		t.Fatalf("mixed delivery got standalone=%x items=%+v, want unique consecutive COUNT 11/12", standaloneNAS, items)
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if count != 13 {
		t.Fatalf("mixed delivery DL NAS count got %d, want 13", count)
	}

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 10}, srv.log)
	if got := len(mock.updateResponses); got != 0 {
		t.Fatalf("UBRsp sent after NAS-only bearer only: %d", got)
	}
	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABModify, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbID)},
		{ID: pdu.IEERABModifyListBearerModRes, Criticality: aper.CriticalityIgnore, Value: encodeERABModifyResponseListForTest([]uint8{9})},
	})
	srv.handleMessage(addr, raw)
	if got := len(mock.updateResponses); got != 0 {
		t.Fatalf("UBRsp sent before embedded NAS accept: %d", got)
	}
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	if got := mock.updateResponseAt(0).Cause; got != gtpv2.CauseRequestAccepted {
		t.Fatalf("mixed UBRsp cause got %d, want accepted", got)
	}
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9}, srv.log)
	srv.onUpdateBearerTimeout(ue, bearerTxKey("198.51.100.146:2123", gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum))
	if got := len(mock.updateResponses); got != 1 {
		t.Fatalf("duplicate completion changed UBRsp count to %d", got)
	}
}

func TestUpdateBearerMixedSecondEgressFailureIsBounded(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const addr = "192.0.2.76:36412"
	const epoch = uint64(31)
	writer := &failSecondUpdateBearerWriter{}
	if !srv.installAssociationTransport(addr, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}
	ue := installUpdateBearerTestContext(srv, addr, 66, 0x17, 9, 10)
	ue.Lock()
	ue.S1AssociationEpoch = epoch
	ue.S1BindingGeneration = 3
	ue.Unlock()
	req := &gtpv2.UpdateBearerRequest{TEID: 0x17, SeqNum: 0x24b, Bearers: []gtpv2.UpdateBearerBearer{
		{EBI: 9, QCI: 2, ARP: 14, BearerQoS: []byte{0x38, 0x02, 0, 0, 0, 0, 0}},
		{EBI: 10, QCI: 5, ARP: 1, TFT: []byte{0x05, 0xa4, 0x20, 0x71}},
	}}
	srv.HandleUpdateBearerRequest("198.51.100.146:2123", req)
	waitForUpdateResponseCount(t, mock, 1)
	if writer.submits.Load() != 2 || mock.updateResponseAt(0).Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("partial egress submits=%d response=%+v", writer.submits.Load(), mock.updateResponseAt(0))
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	pendingTx, pendingERAB := len(ue.PendingBearerTransactions), len(ue.PendingERABProcedures)
	activeQCI := ue.DedicatedBearers[9].QCI
	ue.Unlock()
	if count != 1 || pendingTx != 0 || pendingERAB != 0 || activeQCI != 5 {
		t.Fatalf("partial egress state count=%d tx=%d erab=%d activeQCI=%d", count, pendingTx, pendingERAB, activeQCI)
	}
	srv.onUpdateBearerTimeout(ue, bearerTxKey("198.51.100.146:2123", gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum))
	if got := len(mock.updateResponses); got != 1 {
		t.Fatalf("late timeout changed UBRsp count to %d", got)
	}
}

func encodeERABModifyResponseListForTest(ebis []uint8) []byte {
	w := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(w, int64(len(ebis)), 1, 256)
	w.AlignToByte()
	for _, ebi := range ebis {
		body := encodeERABModifyResponseItemForTest(ebi)
		w.WriteOctets(encodeSingleContainerIEForTest(pdu.IEERABModifyItemBearerModRes, aper.CriticalityIgnore, body))
	}
	return w.Bytes()
}

func encodeERABModifyResponseItemForTest(ebi uint8) []byte {
	w := aper.NewBitWriter()
	w.WriteBit(0)
	w.WriteBit(0)
	w.WriteBit(0)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(ebi), 0, 15)
	return w.Bytes()
}

func assertNoCapturedPDU(t *testing.T, ch <-chan []byte) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal("unexpected additional S1AP PDU")
	case <-time.After(50 * time.Millisecond):
	}
}
