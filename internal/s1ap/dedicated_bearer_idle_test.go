// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type bearerResponderMock struct {
	mockS11
	mu              sync.Mutex
	createResponses []createBearerResponseCall
	updateResponses []updateBearerResponseCall
	deleteResponses []deleteBearerResponseCall
}

type createBearerResponseCall struct {
	Peer    string
	TEID    uint32
	Seq     uint32
	Cause   uint8
	Bearers []gtpv2.CreateBearerBearer
	Meta    *gtpv2.CreateBearerResponseMeta
}

type updateBearerResponseCall struct {
	Peer    string
	TEID    uint32
	Seq     uint32
	Cause   uint8
	Bearers []gtpv2.UpdateBearerBearer
	Meta    *gtpv2.UpdateBearerResponseMeta
}

type deleteBearerResponseCall struct {
	Peer    string
	TEID    uint32
	Seq     uint32
	Cause   uint8
	EBIs    []uint8
	Content gtpv2.DeleteBearerResponseContent
	Meta    *gtpv2.DeleteBearerResponseMeta
}

func (m *bearerResponderMock) SendCreateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createResponses = append(m.createResponses, createBearerResponseCall{
		Peer: peer, TEID: teid, Seq: seq, Cause: cause, Bearers: append([]gtpv2.CreateBearerBearer(nil), bearers...), Meta: meta,
	})
	return nil
}

func (m *bearerResponderMock) createResponseCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.createResponses)
}

func (m *bearerResponderMock) createResponseAt(i int) createBearerResponseCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createResponses[i]
}

func (m *bearerResponderMock) createResponsesSnapshot() []createBearerResponseCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]createBearerResponseCall(nil), m.createResponses...)
}

func (m *bearerResponderMock) SendUpdateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.UpdateBearerBearer, meta *gtpv2.UpdateBearerResponseMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateResponses = append(m.updateResponses, updateBearerResponseCall{
		Peer: peer, TEID: teid, Seq: seq, Cause: cause, Bearers: append([]gtpv2.UpdateBearerBearer(nil), bearers...), Meta: meta,
	})
	return nil
}

func (m *bearerResponderMock) SendDeleteBearerResponse(peer string, teid uint32, seq uint32, cause uint8, content gtpv2.DeleteBearerResponseContent, meta *gtpv2.DeleteBearerResponseMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ebis := make([]uint8, 0, len(content.LinkedEBIs)+len(content.Bearers))
	ebis = append(ebis, content.LinkedEBIs...)
	for _, bearer := range content.Bearers {
		ebis = append(ebis, bearer.EBI)
	}
	m.deleteResponses = append(m.deleteResponses, deleteBearerResponseCall{
		Peer: peer, TEID: teid, Seq: seq, Cause: cause, EBIs: ebis, Content: cloneDeleteBearerResponseContent(content), Meta: meta,
	})
	return nil
}

func waitForCreateResponseCount(t *testing.T, mock *bearerResponderMock, want int) {
	t.Helper()
	deadline := time.After(250 * time.Millisecond)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if got := mock.createResponseCount(); got == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("Create Bearer responses got %d, want %d", mock.createResponseCount(), want)
		case <-ticker.C:
		}
	}
}

func waitForUpdateResponseCount(t *testing.T, mock *bearerResponderMock, want int) {
	t.Helper()
	deadline := time.After(250 * time.Millisecond)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		mock.mu.Lock()
		got := len(mock.updateResponses)
		mock.mu.Unlock()
		if got == want {
			return
		}
		select {
		case <-deadline:
			mock.mu.Lock()
			got = len(mock.updateResponses)
			mock.mu.Unlock()
			t.Fatalf("Update Bearer responses got %d, want %d", got, want)
		case <-ticker.C:
		}
	}
}

func (m *bearerResponderMock) updateResponseAt(i int) updateBearerResponseCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.updateResponses[i]
}

func waitForDeleteResponseCount(t *testing.T, mock *bearerResponderMock, want int) {
	t.Helper()
	deadline := time.After(250 * time.Millisecond)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		mock.mu.Lock()
		got := len(mock.deleteResponses)
		mock.mu.Unlock()
		if got == want {
			return
		}
		select {
		case <-deadline:
			mock.mu.Lock()
			got = len(mock.deleteResponses)
			mock.mu.Unlock()
			t.Fatalf("Delete Bearer responses got %d, want %d", got, want)
		case <-ticker.C:
		}
	}
}

func (m *bearerResponderMock) deleteResponseCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.deleteResponses)
}

func (m *bearerResponderMock) deleteResponseAt(i int) deleteBearerResponseCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteResponses[i]
}

func waitForPDU(t *testing.T, ch <-chan []byte, name string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(250 * time.Millisecond):
		t.Fatalf("expected %s", name)
	}
}

func singlePendingCreateKey(t *testing.T, ue *uecontext.Context) string {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	if len(ue.PendingBearerTransactions) != 1 {
		t.Fatalf("pending transactions got %d, want 1", len(ue.PendingBearerTransactions))
	}
	for key := range ue.PendingBearerTransactions {
		return key
	}
	t.Fatal("pending transaction missing")
	return ""
}

func makeIdleDedicatedBearerUE(t *testing.T, srv *Server, enbAddr string) (*uecontext.Context, chan []byte) {
	t.Helper()
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954020"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMIdle
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.APN = "internet"
	ue.DefaultEBI = 5
	ue.LocalS11TEID = 0x0f
	ue.UEAMBRDown = 100000000
	ue.UEAMBRUp = 100000000
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 gtpv2.PDNTypeIPv4,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: true,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
		"ims": {
			ServiceSelection:        "ims",
			PDNType:                 gtpv2.PDNTypeIPv4,
			QCI:                     5,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: true,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg = 0
	ue.EncAlg = 0
	ue.KASME = make([]byte, 32)
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN:                  "ims",
		DefaultEBI:           6,
		LocalS11TEID:         0x0f,
		NASAccepted:          true,
		ERABEstablished:      true,
		ModifyBearerAccepted: true,
		State:                "active",
	}
	ue.Unlock()
	srv.ueManager.Register(ue)
	srv.ueManager.UpdateGUTI(ue, &emm.GUTI{
		PLMN:  [3]byte{0x00, 0xF1, 0x10},
		MMEGI: 1,
		MMEC:  1,
		MTMSI: 0xAABBCCDD,
	})
	ue.Lock()
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, TAC: 1}
	ue.Unlock()
	ch := registerTestENBWithChan(srv, enbAddr)
	return ue, ch
}

func publishExactIdleCreateBearerSession(t *testing.T, srv *Server, ue *uecontext.Context) *uecontext.PDNContext {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	pdn := ue.PDNs["ims"]
	if pdn == nil {
		t.Fatal("IMS PDN missing")
	}
	pdn.SGWAddress = "198.51.100.146:2123"
	pdn.SGWC_TEID = 0x6f718d5
	if err := srv.publishS11SessionLocked(ue, pdn); err != nil {
		t.Fatalf("publish exact CBR S11 session: %v", err)
	}
	if pdn.NetworkBearerSessionGeneration == 0 {
		t.Fatal("published CBR session has zero generation")
	}
	return pdn
}

func TestHandleCreateBearerRequestMatchesPendingLinkedBearer(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954021"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = "198.51.100.196:36422"
	ue.ENBS1APID = 262258
	ue.MMEUES1APID = 1
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg = 0
	ue.EncAlg = 0
	ue.KASME = make([]byte, 32)
	ue.PendingPDN = &uecontext.PDNContext{
		APN:          "ims",
		DefaultEBI:   6,
		LocalS11TEID: 2,
		SGWU_TEID:    0x11111111,
		SGWU_IP:      net.IPv4(198, 51, 100, 146),
		State:        "csr-sent",
	}
	ue.Unlock()

	req := &gtpv2.CreateBearerRequest{
		TEID:      2,
		SeqNum:    371,
		LinkedEBI: 6,
		Bearers: []gtpv2.CreateBearerBearer{
			{
				QCI:        1,
				SGWS1UTEID: 0x22222222,
				SGWS1UIP:   net.IPv4(198, 51, 100, 146),
				BearerQoS: []byte{
					0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x80,
					0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
					0x80, 0x00, 0x00, 0x00, 0x00, 0x80,
				},
				TFT: []byte{0x21, 0x30, 0x30, 0x0b, 0x10, 0x0a, 0x96, 0x03, 0xf1, 0xff, 0xff, 0xff, 0x30, 0x11},
			},
		},
	}

	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)

	ue.Lock()
	defer ue.Unlock()
	if len(ue.PendingBearerTransactions) != 1 {
		t.Fatalf("pending transactions got %d, want 1", len(ue.PendingBearerTransactions))
	}
	if mock.createResponseCount() != 0 {
		t.Fatalf("create bearer responses got %d, want 0", mock.createResponseCount())
	}
}

func TestCreateBearerUnknownContextUsesZeroResponseTEID(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	req := sonimStormCreateBearer(2752, 0x11111111, 0x22222222)
	req.TEID = 0xdeadbeef
	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	waitForCreateResponseCount(t, mock, 1)
	if resp := mock.createResponseAt(0); resp.TEID != 0 || resp.Cause != gtpv2.CauseContextNotFound {
		t.Fatalf("unknown-context CBRsp got TEID=%#x cause=%d, want 0/%d", resp.TEID, resp.Cause, gtpv2.CauseContextNotFound)
	}
}

func TestCreateBearerWrongPeerCannotEchoMMEReceiverTEID(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.84:36412")
	_ = publishExactIdleCreateBearerSession(t, srv, ue)
	srv.HandleCreateBearerRequest("198.51.100.147:2123", sonimStormCreateBearer(2752, 0x11111111, 0x22222222))
	waitForCreateResponseCount(t, mock, 1)
	if resp := mock.createResponseAt(0); resp.TEID != 0 || resp.Cause != gtpv2.CauseContextNotFound {
		t.Fatalf("wrong-peer CBRsp got TEID=%#x cause=%d, want 0/%d", resp.TEID, resp.Cause, gtpv2.CauseContextNotFound)
	}
}

func sonimStormCreateBearer(seq uint32, teid1 uint32, teid2 uint32) *gtpv2.CreateBearerRequest {
	return &gtpv2.CreateBearerRequest{
		TEID:      0x0f,
		SeqNum:    seq,
		LinkedEBI: 6,
		Bearers: []gtpv2.CreateBearerBearer{
			{
				RequestedEBI:       0,
				NeedsEBIAllocation: true,
				QCI:                2,
				ARP:                0x10,
				TFT:                []byte{0x21, 0x30, 0x30, 0x0b, 0x10, 0x0a, 0x96, 0x03, 0x8a, 0xff, 0xff, 0xff, 0xff, 0x30, 0x11},
				SGWS1UTEID:         teid1,
				SGWS1UIP:           net.ParseIP("198.51.100.146").To4(),
			},
			{
				RequestedEBI:       0,
				NeedsEBIAllocation: true,
				QCI:                1,
				ARP:                0x08,
				TFT:                []byte{0x21, 0x30, 0x35, 0x0b, 0x10, 0x0a, 0x96, 0x03, 0x8a, 0xff, 0xff, 0xff, 0xff, 0x30, 0x11},
				SGWS1UTEID:         teid2,
				SGWS1UIP:           net.ParseIP("198.51.100.146").To4(),
			},
		},
	}
}

func TestCreateBearerForECMIdleUETriggersPaging(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.8:36412")

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))

	ue.Lock()
	attempts := ue.PagingAttempts
	pending := len(ue.PendingBearerTransactions)
	reservations := len(ue.EBIReservations)
	ue.Unlock()
	if attempts != 1 {
		t.Fatalf("PagingAttempts got %d, want 1", attempts)
	}
	if pending != 1 {
		t.Fatalf("pending transactions got %d, want 1", pending)
	}
	if reservations != 2 {
		t.Fatalf("EBI reservations got %d, want 2", reservations)
	}
	if mock.createResponseCount() != 0 {
		t.Fatalf("Create Bearer response sent immediately: %+v", mock.createResponsesSnapshot())
	}
}

func TestCreateBearerUsesZeroPTIForDedicatedBearers(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.46:36412")

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))

	ue.Lock()
	defer ue.Unlock()
	if len(ue.PendingBearerTransactions) != 1 {
		t.Fatalf("pending transactions got %d, want 1", len(ue.PendingBearerTransactions))
	}
	for _, tx := range ue.PendingBearerTransactions {
		for _, proc := range tx.Bearers {
			if proc == nil {
				continue
			}
			if proc.PTI != 0 {
				t.Fatalf("dedicated bearer PTI got %d, want 0", proc.PTI)
			}
		}
	}
}

func TestEquivalentCreateBearerWhilePagingDoesNotAllocateMoreEBIs(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.24:36412")

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x33333333, 0x44444444))

	ue.Lock()
	pending := len(ue.PendingBearerTransactions)
	reservations := len(ue.EBIReservations)
	attempts := ue.PagingAttempts
	var seq uint32
	var ebis []uint8
	for _, tx := range ue.PendingBearerTransactions {
		seq = tx.SequenceNum
		ebis = append(ebis, tx.EBIs...)
	}
	ue.Unlock()
	if pending != 1 {
		t.Fatalf("pending transactions got %d, want 1", pending)
	}
	if reservations != 2 {
		t.Fatalf("EBI reservations got %d, want 2", reservations)
	}
	if attempts != 1 {
		t.Fatalf("PagingAttempts got %d, want 1", attempts)
	}
	if seq != 2753 {
		t.Fatalf("original transaction seq got %d, want 2753", seq)
	}
	if len(ebis) != 2 || ebis[0] != 7 || ebis[1] != 8 {
		t.Fatalf("reserved EBIs got %v, want [7 8]", ebis)
	}
}

func TestPendingCreateBearerResumesAfterS1BindingRestored(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.25:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 77
	ue.Unlock()

	srv.ResumePendingNetworkBearerProcedures(ue)

	select {
	case <-ch: // paging PDU
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected paging PDU")
	}
	select {
	case <-ch: // E-RAB Setup Request
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected E-RAB Setup PDU after resume")
	}
	if mock.createResponseCount() != 0 {
		t.Fatalf("Create Bearer response sent before NAS/E-RAB completion: %+v", mock.createResponsesSnapshot())
	}
	ue.Lock()
	defer ue.Unlock()
	for _, tx := range ue.PendingBearerTransactions {
		if tx.CreateState != uecontext.CreateBearerWaitingResults {
			t.Fatalf("transaction state got %s, want waiting_results", tx.CreateState)
		}
		return
	}
	t.Fatal("pending transaction missing after resume")
}

func TestPendingCreateBearerCompletesAfterNASAndERAB(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.33:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 77
	ue.Unlock()
	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "paging PDU")
	waitForPDU(t, ch, "E-RAB Setup Request")

	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        7,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770001,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 7,
		MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 8,
		MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
	}, srv.log)
	if mock.createResponseCount() != 0 {
		t.Fatalf("response sent before all E-RAB results: %+v", mock.createResponsesSnapshot())
	}
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        8,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770002,
	}, srv.log)

	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Seq != 2753 || resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("response got seq=%d cause=%d, want seq=2753 cause=16", resp.Seq, resp.Cause)
	}
	if len(resp.Bearers) != 2 {
		t.Fatalf("response bearer count got %d, want 2", len(resp.Bearers))
	}
	// Duplicate late callbacks must be ignored by the response guard.
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{EBI: 8, Success: true}, srv.log)
	if mock.createResponseCount() != 1 {
		t.Fatalf("duplicate callback sent another response: %d", mock.createResponseCount())
	}
}

func TestPendingCreateBearerRealServiceRequestGenerationCompletesOnExactS11Owner(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.85:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	pdn := publishExactIdleCreateBearerSession(t, srv, ue)
	ue.Lock()
	ue.ECGIECI = 0x12345
	initialBinding := ue.S1BindingGeneration
	ue.Unlock()

	finalBinding := make(chan uint64, 1)
	srv.createBearerBeforeFinalResponse = func(owner *pendingCreateBearerFinalResponse) {
		finalBinding <- owner.S1BindingGeneration
	}
	srv.HandleCreateBearerRequest(pdn.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	waitForPDU(t, ch, "paging PDU")
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	originalDeadline := tx.Deadline
	originalTimeoutGeneration := tx.TimeoutGeneration
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 77
	// This is the same generation transition made by Service Request tuple
	// publication; unlike the historical test, it is not an in-place toggle.
	ue.S1BindingGeneration++
	resumedBinding := ue.S1BindingGeneration
	ue.Unlock()
	if resumedBinding == initialBinding {
		t.Fatal("test did not publish a new Service Request binding generation")
	}

	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "E-RAB Setup Request")
	ue.Lock()
	if tx.OwnerS1BindingGeneration != resumedBinding {
		t.Fatalf("CBR access owner generation got %d, want %d", tx.OwnerS1BindingGeneration, resumedBinding)
	}
	if !tx.Deadline.Equal(originalDeadline) {
		t.Fatalf("CBR deadline extended during rebind: got %v want %v", tx.Deadline, originalDeadline)
	}
	if tx.TimeoutGeneration <= originalTimeoutGeneration {
		t.Fatalf("timeout generation got %d, want > %d", tx.TimeoutGeneration, originalTimeoutGeneration)
	}
	if tx.OwnerPDN != pdn || tx.OwnerSessionGeneration != pdn.NetworkBearerSessionGeneration ||
		tx.OwnerLifetimeEpoch != ue.ManagerLifetimeEpoch() {
		t.Fatal("immutable Manager/S11 owner changed during access rebind")
	}
	ue.Unlock()

	for _, ebi := range []uint8{7, 8} {
		srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
			EBI: ebi, Success: true, ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(), ENBS1UTEID: 0x77770000 + uint32(ebi),
		}, srv.log)
		srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
			EPSBearerID: ebi, MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
		}, srv.log)
	}
	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.TEID != pdn.SGWC_TEID || resp.Cause != gtpv2.CauseRequestAccepted || resp.Meta == nil || !resp.Meta.IncludeULI {
		t.Fatalf("final CBR lost exact TEID/ULI: %+v", resp)
	}
	select {
	case got := <-finalBinding:
		if got != resumedBinding {
			t.Fatalf("final response owner generation got %d, want %d", got, resumedBinding)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("final response owner hook did not run")
	}
}

func TestPendingCreateBearerRebindUsesRemainingDeadlineAndExpiresCleanly(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.86:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	pdn := publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest(pdn.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	waitForPDU(t, ch, "paging PDU")
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	deadline := time.Now().Add(60 * time.Millisecond)
	tx.Deadline = deadline
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 78
	ue.S1BindingGeneration++
	ue.Unlock()

	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "E-RAB Setup Request")
	ue.Lock()
	if !tx.Deadline.Equal(deadline) {
		t.Fatalf("rebind extended deadline: got %v want %v", tx.Deadline, deadline)
	}
	ue.Unlock()
	waitForCreateResponseCount(t, mock, 1)
	if resp := mock.createResponseAt(0); resp.Cause != gtpv2.CauseRequestDenied || resp.TEID != pdn.SGWC_TEID {
		t.Fatalf("expiry response got %+v", resp)
	}
	ue.Lock()
	pendingTransactions := len(ue.PendingBearerTransactions)
	pendingERABs := len(ue.PendingERABProcedures)
	reservations := len(ue.EBIReservations)
	ue.Unlock()
	if pendingTransactions != 0 || pendingERABs != 0 || reservations != 0 {
		t.Fatalf("expiry leaked state: tx=%d erab=%d reservations=%d", pendingTransactions, pendingERABs, reservations)
	}
	if ue.HasTimer(uecontext.TimerCreateBearerPrefix+key) || ue.HasTimer(t3485TimerName(7)) || ue.HasTimer(t3485TimerName(8)) {
		t.Fatal("expiry leaked CBR/T3485 timer")
	}
	if snapshot := srv.ueManager.InvariantSnapshot(); snapshot.ActiveLifetimeLeases != 0 {
		t.Fatalf("expiry leaked Manager leases: %+v", snapshot)
	}
}

func TestPendingCreateBearerRebindInactiveLinkedBearerUsesPinnedSGWTEID(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.96:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	pdn := publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest(pdn.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	waitForPDU(t, ch, "paging PDU")
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	pdn.State = "pdn-disconnect-delete-session-pending"
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 81
	ue.S1BindingGeneration++
	ue.Unlock()

	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Cause != gtpv2.CauseContextNotFound || resp.TEID != pdn.SGWC_TEID {
		t.Fatalf("inactive linked-bearer response lost pinned SGW owner: %+v", resp)
	}
	ue.Lock()
	pending := len(ue.PendingBearerTransactions)
	reservations := len(ue.EBIReservations)
	ue.Unlock()
	if pending != 0 || reservations != 0 || ue.HasTimer(uecontext.TimerCreateBearerPrefix+key) {
		t.Fatalf("inactive linked bearer leaked state: tx=%d reservations=%d timer=%t",
			pending, reservations, ue.HasTimer(uecontext.TimerCreateBearerPrefix+key))
	}
}

func TestPendingCreateBearerCannotAdoptDifferentPDNAtFirstSessionPublication(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const enbAddr = "192.0.2.97:36412"
	ch := registerTestENBWithChan(srv, enbAddr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954022"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 82
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	oldPDN := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: 0x0f,
		SGWAddress: "198.51.100.146:2123", State: "csr-sent",
	}
	ue.PendingPDN = oldPDN
	ue.Unlock()

	srv.HandleCreateBearerRequest(oldPDN.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx.OwnerPDN != oldPDN || tx.OwnerSessionGeneration != 0 {
		ue.Unlock()
		t.Fatalf("pending CBR owner got pdn=%p generation=%d, want old=%p generation=0",
			tx.OwnerPDN, tx.OwnerSessionGeneration, oldPDN)
	}
	replacement := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: oldPDN.LocalS11TEID,
		SGWAddress: oldPDN.SGWAddress, SGWC_TEID: 0x6f718d5,
		NASAccepted: true, ERABEstablished: true, ModifyBearerAccepted: true, State: "active",
	}
	ue.PendingPDN = nil
	if err := srv.installS11PDNLocked(ue, replacement.APN, replacement); err != nil {
		ue.Unlock()
		t.Fatalf("publish replacement PDN: %v", err)
	}
	ue.Unlock()

	srv.ResumePendingNetworkBearerProcedures(ue)
	if got := mock.createResponseCount(); got != 0 {
		t.Fatalf("replacement PDN received stale CBR response: %+v", mock.createResponsesSnapshot())
	}
	if _, cached := srv.completedCreateBearerResponses.Load(key); cached {
		t.Fatal("ownerless CBR response was cached for replay")
	}
	if _, pendingFinal := srv.pendingCreateBearerFinalResponses.Load(tx); pendingFinal {
		t.Fatal("ownerless CBR final-response bridge did not settle")
	}
	select {
	case raw := <-ch:
		t.Fatalf("stale CBR emitted S1AP against replacement PDN: %x", raw)
	default:
	}
	ue.Lock()
	pending := len(ue.PendingBearerTransactions)
	reservations := len(ue.EBIReservations)
	current := ue.PDNs["ims"]
	ue.Unlock()
	if pending != 0 || reservations != 0 || current != replacement ||
		ue.HasTimer(uecontext.TimerCreateBearerPrefix+key) {
		t.Fatalf("replacement rejection leaked/mutated state: tx=%d reservations=%d current=%p timer=%t",
			pending, reservations, current, ue.HasTimer(uecontext.TimerCreateBearerPrefix+key))
	}
}

func TestPendingCreateBearerRebindRejectsResetAndS11SessionReuseExactlyOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *Server, *uecontext.Context, *uecontext.PDNContext)
	}{
		{name: "reset", mutate: func(_ *testing.T, _ *Server, ue *uecontext.Context, _ *uecontext.PDNContext) {
			ue.S1ResetPending = true
		}},
		{name: "session-reuse", mutate: func(t *testing.T, srv *Server, ue *uecontext.Context, old *uecontext.PDNContext) {
			replacement := *old
			srv.retireS11SessionLocked(ue, old)
			expireS11TerminalReplayFenceForTest(t, srv, old.SGWAddress, old.LocalS11TEID)
			replacement.NetworkBearerSessionGeneration = 0
			replacement.NetworkBearerSessionPeer = ""
			replacement.NetworkBearerSessionLocalTEID = 0
			if err := srv.installS11PDNLocked(ue, "ims", &replacement); err != nil {
				t.Fatalf("reuse exact S11 key: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &bearerResponderMock{}
			srv := newTestServer(mock)
			enbAddr := "192.0.2.87:36412"
			ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
			pdn := publishExactIdleCreateBearerSession(t, srv, ue)
			srv.HandleCreateBearerRequest(pdn.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
			waitForPDU(t, ch, "paging PDU")
			ue.Lock()
			tc.mutate(t, srv, ue, pdn)
			ue.ECMState = emm.ECMConnected
			ue.S1BindingState = uecontext.S1BindingActive
			ue.ENBGlobalID = enbAddr
			ue.ENBS1APID = 79
			ue.S1BindingGeneration++
			ue.Unlock()

			srv.ResumePendingNetworkBearerProcedures(ue)
			waitForCreateResponseCount(t, mock, 1)
			resp := mock.createResponseAt(0)
			if resp.Cause != gtpv2.CauseRequestDenied || resp.TEID != 0x6f718d5 {
				t.Fatalf("negative CBR got %+v", resp)
			}
			select {
			case <-ch:
				t.Fatal("rejected rebind emitted an E-RAB Setup Request")
			case <-time.After(25 * time.Millisecond):
			}
			ue.Lock()
			pending := len(ue.PendingBearerTransactions)
			reservations := len(ue.EBIReservations)
			ue.Unlock()
			if pending != 0 || reservations != 0 || mock.createResponseCount() != 1 {
				t.Fatalf("negative rebind state tx=%d reservations=%d responses=%d", pending, reservations, mock.createResponseCount())
			}
			if snapshot := srv.ueManager.InvariantSnapshot(); snapshot.ActiveLifetimeLeases != 0 {
				t.Fatalf("negative rebind leaked Manager lease: %+v", snapshot)
			}
		})
	}
}

func TestPendingCreateBearerRebindPinsManagerLifetimeThroughDispatch(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.89:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	pdn := publishExactIdleCreateBearerSession(t, srv, ue)
	srv.HandleCreateBearerRequest(pdn.SGWAddress, sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	waitForPDU(t, ch, "paging PDU")
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 80
	ue.S1BindingGeneration++
	ue.Unlock()

	ue.S1ProcedureDispatchMu.Lock()
	resumeDone := make(chan struct{})
	go func() {
		srv.ResumePendingNetworkBearerProcedures(ue)
		close(resumeDone)
	}()
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		snapshot := srv.ueManager.InvariantSnapshot()
		if snapshot.ActiveOperationLeases >= 2 {
			break
		}
		if time.Now().After(deadline) {
			ue.S1ProcedureDispatchMu.Unlock()
			t.Fatalf("tracked dispatch did not publish both lifetime owners: %+v", snapshot)
		}
		time.Sleep(time.Millisecond)
	}
	removed := make(chan bool, 1)
	go func() { removed <- srv.HandleNetworkDetach(ue) }()
	select {
	case got := <-removed:
		ue.S1ProcedureDispatchMu.Unlock()
		t.Fatalf("Manager removal crossed admitted CBR dispatch, removed=%t", got)
	case <-time.After(20 * time.Millisecond):
	}
	ue.S1ProcedureDispatchMu.Unlock()
	select {
	case <-resumeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("CBR resume did not leave blocked dispatch")
	}
	select {
	case got := <-removed:
		if !got {
			t.Fatal("terminal Manager removal lost ownership")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Manager removal did not converge after CBR dispatch")
	}
	if snapshot := srv.ueManager.InvariantSnapshot(); snapshot.ActiveLifetimeLeases != 0 || snapshot.PrimaryContexts != 0 {
		t.Fatalf("removal left Manager owner/lease: %+v", snapshot)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.SessionGroups != 0 || snapshot.ActiveClaims != 0 {
		t.Fatalf("removal left S11 owner/claim: %+v", snapshot)
	}
}

func TestPendingCreateBearerRejectReleasesEstablishedERABs(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.89:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 77
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "paging PDU")
	waitForPDU(t, ch, "E-RAB Setup Request")

	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        7,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770001,
	}, srv.log)
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        8,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770002,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 7,
		MessageType: esm.MsgActivateDedicatedEPSBearerContextReject,
		Cause:       esm.ESMCauseServiceOptionNotSupported,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 8,
		MessageType: esm.MsgActivateDedicatedEPSBearerContextReject,
		Cause:       esm.ESMCauseServiceOptionNotSupported,
	}, srv.log)

	waitForPDU(t, ch, "E-RAB Release Request")
	if got := mock.createResponseCount(); got != 0 {
		t.Fatalf("response sent before E-RAB cleanup: %+v", mock.createResponsesSnapshot())
	}

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(77)},
		{ID: pdu.IEERABReleaseListERABRelComp, Criticality: aper.CriticalityIgnore, Value: encodeERABReleaseResponseListForTest([]uint8{7, 8})},
	})
	srv.handleMessage(enbAddr, raw)

	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Cause != gtpv2.CauseUERefuses {
		t.Fatalf("response cause got %d, want UE refuses (%d)", resp.Cause, gtpv2.CauseUERefuses)
	}
	for _, b := range resp.Bearers {
		if b.Cause != gtpv2.CauseRequestRejected {
			t.Fatalf("bearer cause got %d, want request rejected", b.Cause)
		}
	}
}

func TestCreateBearerTimeoutReleasesEBIs(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.34:36412")
	publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	key := singlePendingCreateKey(t, ue)

	srv.onCreateBearerTimeout(ue, key)

	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("timeout response cause got %d, want request denied", resp.Cause)
	}
	ue.Lock()
	pending := len(ue.PendingBearerTransactions)
	reservations := len(ue.EBIReservations)
	ue.Unlock()
	if pending != 0 {
		t.Fatalf("pending transactions after timeout got %d, want 0", pending)
	}
	if reservations != 0 {
		t.Fatalf("EBI reservations after timeout got %d, want 0", reservations)
	}

	srv.onCreateBearerTimeout(ue, key)
	if mock.createResponseCount() != 1 {
		t.Fatalf("second timeout sent duplicate response: %d", mock.createResponseCount())
	}
}

func TestCreateBearerTimeoutCleansEstablishedERABBeforeFinalResponse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.95:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)
	req := sonimStormCreateBearer(2754, 0x11111111, 0)
	req.Bearers = req.Bearers[:1]

	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 78
	mmeUEID := ue.MMEUES1APID
	tx := ue.PendingBearerTransactions[key]
	ue.Unlock()
	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "paging PDU")
	waitForPDU(t, ch, "E-RAB Setup Request")

	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        7,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770001,
	}, srv.log)

	// Timer expiry can race with a manually-triggered lifecycle check or a
	// duplicate callback. Exactly one caller must transition the transaction
	// into cleanup and emit one E-RAB Release Request.
	const timeoutCallers = 8
	var wg sync.WaitGroup
	wg.Add(timeoutCallers)
	for i := 0; i < timeoutCallers; i++ {
		go func() {
			defer wg.Done()
			srv.onCreateBearerTimeout(ue, key)
		}()
	}
	wg.Wait()

	var releaseReq []byte
	select {
	case releaseReq = <-ch:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("expected E-RAB Release Request after Create Bearer timeout")
	}
	select {
	case <-ch:
		t.Fatal("duplicate timeout emitted another S1AP request")
	case <-time.After(25 * time.Millisecond):
	}
	if got := mock.createResponseCount(); got != 0 {
		t.Fatalf("Create Bearer response sent before E-RAB cleanup: %d", got)
	}

	msg, err := pdu.Decode(releaseReq)
	if err != nil {
		t.Fatalf("decode E-RAB Release Request: %v", err)
	}
	if msg.ProcedureCode != pdu.ProcERABRelease {
		t.Fatalf("procedure code got %d, want E-RAB Release (%d)", msg.ProcedureCode, pdu.ProcERABRelease)
	}
	ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode E-RAB Release Request IEs: %v", err)
	}
	var releaseEBIs []uint8
	for _, ie := range ieList {
		if ie.ID != pdu.IEERABToBeReleasedList {
			continue
		}
		releaseEBIs, err = decodeReleaseRequestEBIsForTest(ie.Value)
		if err != nil {
			t.Fatalf("decode E-RAB Release Request list: %v", err)
		}
	}
	if len(releaseEBIs) != 1 || releaseEBIs[0] != 7 {
		t.Fatalf("release request EBI list got %v, want [7]", releaseEBIs)
	}

	ue.Lock()
	pending := ue.PendingBearerTransactions[key]
	reservation, reserved := ue.EBIReservations[7]
	pendingERAB := ue.PendingERABProcedures[tx.ID]
	bearer := tx.Bearers[7]
	if pending != tx || tx.CreateState != uecontext.CreateBearerCleaningUpERAB {
		t.Fatalf("timeout transaction got pending=%p state=%s, want retained cleanup transaction %p", pending, tx.CreateState, tx)
	}
	if !reserved || reservation.TransactionID != tx.ID {
		t.Fatalf("EBI 7 reservation got present=%v transaction=%q, want retained for %q", reserved, reservation.TransactionID, tx.ID)
	}
	if pendingERAB == nil || pendingERAB.ProcedureKind != "dedicated_create_bearer_cleanup" {
		t.Fatalf("pending E-RAB procedure got %+v, want dedicated Create Bearer cleanup", pendingERAB)
	}
	if bearer == nil || !bearer.ActivationTimedOut || !bearer.NASRejected || bearer.ActivationTimerActive {
		t.Fatalf("timed-out bearer state got %+v", bearer)
	}
	ue.Unlock()

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(78)},
		{ID: pdu.IEERABReleaseListERABRelComp, Criticality: aper.CriticalityIgnore, Value: encodeERABReleaseResponseListForTest([]uint8{7})},
	})
	srv.handleMessage(enbAddr, raw)

	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("timeout response cause got %d, want request denied (%d)", resp.Cause, gtpv2.CauseRequestDenied)
	}
	if len(resp.Bearers) != 1 || resp.Bearers[0].Cause != gtpv2.CauseRequestRejected {
		t.Fatalf("timeout bearer response got %+v, want one rejected bearer", resp.Bearers)
	}
	ue.Lock()
	pendingCount := len(ue.PendingBearerTransactions)
	reservationCount := len(ue.EBIReservations)
	finalState := tx.CreateState
	ue.Unlock()
	if pendingCount != 0 || reservationCount != 0 {
		t.Fatalf("cleanup retained pending=%d reservations=%d, want both 0", pendingCount, reservationCount)
	}
	if finalState != uecontext.CreateBearerTimedOut {
		t.Fatalf("final transaction state got %s, want %s", finalState, uecontext.CreateBearerTimedOut)
	}

	srv.onCreateBearerTimeout(ue, key)
	if mock.createResponseCount() != 1 {
		t.Fatalf("post-cleanup timeout sent duplicate response: %d", mock.createResponseCount())
	}
}

func TestResetAbortsAdmittedDedicatedBearerTimeoutBeforeS1OrS11Send(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		kind      string
		invoke    func(*Server, *uecontext.Context, string)
	}{
		{name: "create", operation: "erab-release-egress", kind: bearerTxCreate, invoke: func(s *Server, ue *uecontext.Context, key string) {
			s.onCreateBearerTimeout(ue, key)
		}},
		{name: "update", operation: "update-bearer-timeout", kind: bearerTxUpdate, invoke: func(s *Server, ue *uecontext.Context, key string) {
			s.onUpdateBearerTimeout(ue, key)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &bearerResponderMock{}
			srv := newTestServer(mock)
			const remote = "192.0.2.182:36412"
			out := make(chan []byte, 2)
			srv.sends.Store(remote, (chan<- []byte)(out))
			ue := allocateTestUE(srv, remote, 0, true)
			ue.Lock()
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMConnected)
			ue.S1BindingState = uecontext.S1BindingActive
			ue.S1BindingGeneration = 19
			const key = "lifetime-timeout"
			tx := &uecontext.DedicatedBearerTransaction{
				OwnerUE: ue, OwnerMMEUEID: ue.MMEUES1APID, OwnerS1BindingGeneration: 19, TimeoutGeneration: 7,
				ID: "lifetime-timeout", Kind: tc.kind, PeerAddress: "198.51.100.146:2123",
				LocalTEID: 0x101, SequenceNum: 0x202, CreateState: uecontext.CreateBearerReceived,
				CreatedAt: time.Now(), Bearers: map[uint8]*uecontext.DedicatedBearerContext{
					7: {AssignedEBI: 7, ERABEstablished: true, ENBS1UTEID: 0x303, ENBS1UIP: net.ParseIP("192.0.2.7").To4()},
				},
			}
			ue.PendingBearerTransactions[key] = tx
			ue.EBIReservations[7] = uecontext.EBIReservation{EBI: 7, TransactionID: tx.ID}
			ue.Unlock()

			admitted := make(chan struct{})
			resume := make(chan struct{})
			srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
				if name == tc.operation && got == ue {
					close(admitted)
					<-resume
				}
			}
			done := make(chan struct{})
			go func() {
				tc.invoke(srv, ue, key)
				close(done)
			}()
			select {
			case <-admitted:
			case <-time.After(time.Second):
				t.Fatalf("%s timeout did not reach its pre-wire admission seam", tc.kind)
			}
			matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
			}, "dedicated-bearer-timeout-race")
			if !matched || !deferred || resetDone == nil {
				t.Fatalf("Reset did not defer behind %s timeout: matched=%v deferred=%v done=%v", tc.kind, matched, deferred, resetDone != nil)
			}
			close(resume)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatalf("%s timeout callback did not finish after Reset publication", tc.kind)
			}
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset did not complete after timeout callback aborted")
			}
			select {
			case p := <-out:
				t.Fatalf("timeout emitted S1AP after Reset publication: %x", p)
			default:
			}
			mock.mu.Lock()
			createResponses, updateResponses := len(mock.createResponses), len(mock.updateResponses)
			mock.mu.Unlock()
			if createResponses != 0 || updateResponses != 0 {
				t.Fatalf("timeout emitted S11 response after Reset: create=%d update=%d", createResponses, updateResponses)
			}
			ue.Lock()
			generation := tx.TimeoutGeneration
			ue.Unlock()
			if generation == 7 {
				t.Fatal("Reset did not invalidate dedicated-bearer timeout generation")
			}
		})
	}
}

func TestCreateBearerTimeoutCleanupSendFailureRetainsERABReservation(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	logger, logs := newObservedLogger()
	srv.log = logger
	enbAddr := "192.0.2.96:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	req := sonimStormCreateBearer(2755, 0x11111111, 0)
	req.Bearers = req.Bearers[:1]

	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	waitForPDU(t, ch, "paging PDU")
	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 79
	tx := ue.PendingBearerTransactions[key]
	bearer := tx.Bearers[7]
	bearer.ERABEstablished = true
	bearer.ENBS1UTEID = 0x77770002
	bearer.ENBS1UIP = net.ParseIP("198.51.100.196").To4()
	ue.Unlock()

	// Keep the old S1 binding active in the UE context but remove its send
	// channel, reproducing a local dispatch failure where the eNB may still
	// retain the E-RAB.
	srv.sends.Delete(enbAddr)
	srv.onCreateBearerTimeout(ue, key)
	deadline := time.Now().Add(250 * time.Millisecond)
	for logs.FilterMessage("s1ap: timed-out Create Bearer cleanup held after E-RAB Release Request send failure").Len() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("expected cleanup send-failure log")
		}
		time.Sleep(5 * time.Millisecond)
	}

	ue.Lock()
	pending := ue.PendingBearerTransactions[key]
	reservation, reserved := ue.EBIReservations[7]
	pendingERAB := ue.PendingERABProcedures[tx.ID]
	state := tx.CreateState
	erabEstablished := bearer.ERABEstablished
	enbTEID := bearer.ENBS1UTEID
	ue.Unlock()
	if pending != tx || state != uecontext.CreateBearerCleaningUpERAB {
		t.Fatalf("send failure got pending=%p state=%s, want held cleanup transaction %p", pending, state, tx)
	}
	if !reserved || reservation.TransactionID != tx.ID {
		t.Fatalf("send failure EBI reservation got present=%v transaction=%q, want retained for %q", reserved, reservation.TransactionID, tx.ID)
	}
	if pendingERAB != nil {
		t.Fatalf("failed send retained a tracked E-RAB procedure: %+v", pendingERAB)
	}
	if !erabEstablished || enbTEID != 0x77770002 {
		t.Fatalf("failed send cleared radio state established=%v enb_teid=%08x", erabEstablished, enbTEID)
	}
	if got := mock.createResponseCount(); got != 0 {
		t.Fatalf("failed cleanup send finalized Create Bearer response: %d", got)
	}

	srv.onCreateBearerTimeout(ue, key)
	time.Sleep(25 * time.Millisecond)
	if got := logs.FilterMessage("s1ap: timed-out Create Bearer cleanup held after E-RAB Release Request send failure").Len(); got != 1 {
		t.Fatalf("duplicate timeout retried cleanup send %d times, want 1", got)
	}
}

func TestModifyBearerRejectMapsToUERefuses(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.36:36412")

	ue.Lock()
	ue.PendingBearerTransactions["update-test"] = &uecontext.DedicatedBearerTransaction{
		ID:          "tx-update-1",
		Kind:        bearerTxUpdate,
		PeerAddress: "198.51.100.146:2123",
		LocalTEID:   0x0f,
		SequenceNum: 0x23d,
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			9: {AssignedEBI: 9, QCI: 5, ARP: 1},
		},
	}
	ue.Unlock()

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextReject,
		EPSBearerID: 9,
	}, srv.log)

	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.Cause != gtpv2.CauseUERefuses {
		t.Fatalf("update reject response cause got %d, want UE refuses (%d)", resp.Cause, gtpv2.CauseUERefuses)
	}
	if resp.Seq != 0x23d {
		t.Fatalf("update reject response seq got %d, want %d", resp.Seq, 0x23d)
	}
	if len(resp.Bearers) != 1 || resp.Bearers[0].EBI != 9 {
		t.Fatalf("update reject response bearers got %+v, want EBI 9", resp.Bearers)
	}
}

func TestCompletedCreateBearerRetransmissionUsesCachedResponse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.35:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	req := sonimStormCreateBearer(2753, 0x11111111, 0x22222222)
	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 77
	ue.Unlock()
	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, ch, "paging PDU")
	waitForPDU(t, ch, "E-RAB Setup Request")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 7, MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 8, MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
	}, srv.log)
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        7,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770001,
	}, srv.log)
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI:        8,
		Success:    true,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
		ENBS1UTEID: 0x77770002,
	}, srv.log)
	waitForCreateResponseCount(t, mock, 1)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	waitForCreateResponseCount(t, mock, 2)
	first := mock.createResponseAt(0)
	second := mock.createResponseAt(1)
	if second.Seq != first.Seq || second.Cause != first.Cause || len(second.Bearers) != len(first.Bearers) {
		t.Fatalf("cached retransmission response got %+v, want %+v", second, first)
	}
	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 0 {
		t.Fatalf("pending transactions after cached retransmission got %d, want 0", got)
	}
	if got := len(ue.EBIReservations); got != 0 {
		t.Fatalf("EBI reservations after cached retransmission got %d, want 0", got)
	}
}

func TestNewEquivalentRequestAllowedAfterOldTransactionTimeout(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	ue, _ := makeIdleDedicatedBearerUE(t, srv, "192.0.2.36:36412")
	publishExactIdleCreateBearerSession(t, srv, ue)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	key := singlePendingCreateKey(t, ue)
	srv.onCreateBearerTimeout(ue, key)
	waitForCreateResponseCount(t, mock, 1)

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x33333333, 0x44444444))

	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 1 {
		t.Fatalf("pending transactions got %d, want 1", got)
	}
	if got := len(ue.EBIReservations); got != 2 {
		t.Fatalf("EBI reservations got %d, want 2", got)
	}
	for _, tx := range ue.PendingBearerTransactions {
		if tx.SequenceNum != 2754 {
			t.Fatalf("new pending sequence got %d, want 2754", tx.SequenceNum)
		}
	}
}

func TestDedicatedBearerWaitsForLinkedBearerReadiness(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.37:36412"
	ue, _ := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 91
	ue.PDNs["ims"].ERABEstablished = false
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))

	ue.Lock()
	defer ue.Unlock()
	for _, tx := range ue.PendingBearerTransactions {
		if tx.CreateState != uecontext.CreateBearerWaitingForLink {
			t.Fatalf("transaction state got %s, want %s", tx.CreateState, uecontext.CreateBearerWaitingForLink)
		}
	}
	if mock.createResponseCount() != 0 {
		t.Fatalf("Create Bearer response sent immediately: %+v", mock.createResponsesSnapshot())
	}
}

func TestEquivalentCreateBearerWhileWaitingForLinkUsesLatestSequenceOnTimeout(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.37:36412"
	ue, _ := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 91
	ue.PDNs["ims"].ERABEstablished = false
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	key := singlePendingCreateKey(t, ue)
	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x33333333, 0x44444444))

	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("pending transaction missing")
	}
	if tx.SequenceNum != 2753 {
		ue.Unlock()
		t.Fatalf("original transaction seq got %d, want 2753", tx.SequenceNum)
	}
	ue.Unlock()

	srv.onCreateBearerTimeout(ue, key)
	waitForCreateResponseCount(t, mock, 2)
	resp := mock.createResponseAt(1)
	if resp.Seq != 2753 {
		t.Fatalf("Create Bearer response seq got %d, want 2753", resp.Seq)
	}
}

func TestPendingCreateBearerProceedsOnceLinkedAccessPathReady(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.38:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 88
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))

	waitForPDU(t, ch, "E-RAB Setup Request")
}

func TestEquivalentCreateBearerWhileWaitingResultsUsesLatestSequenceOnTimeout(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.38:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	ue.Lock()
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 88
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2753, 0x11111111, 0x22222222))
	waitForPDU(t, ch, "E-RAB Setup Request")
	key := singlePendingCreateKey(t, ue)

	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("pending transaction missing")
	}
	if tx.CreateState != uecontext.CreateBearerWaitingResults {
		ue.Unlock()
		t.Fatalf("transaction state got %s, want %s", tx.CreateState, uecontext.CreateBearerWaitingResults)
	}
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x33333333, 0x44444444))

	ue.Lock()
	tx = ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("pending transaction missing after collapse")
	}
	if tx.SequenceNum != 2753 {
		ue.Unlock()
		t.Fatalf("original transaction seq got %d, want 2753", tx.SequenceNum)
	}
	ue.Unlock()

	srv.onCreateBearerTimeout(ue, key)
	waitForCreateResponseCount(t, mock, 2)
	resp := mock.createResponseAt(1)
	if resp.Seq != 2753 {
		t.Fatalf("Create Bearer response seq got %d, want 2753", resp.Seq)
	}
}

func TestMaybeAdvanceDefaultBearerSerializesEarlyCreateBearerBeforeMBR(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.39:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.PDNs["ims"].ERABEstablished = false
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.PDNs["ims"].ModifyBearerSent = false
	ue.PDNs["ims"].State = "activating"
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 92
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x11111111, 0x22222222))

	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx.CreateState != uecontext.CreateBearerWaitingForLink {
		ue.Unlock()
		t.Fatalf("transaction state got %s, want %s", tx.CreateState, uecontext.CreateBearerWaitingForLink)
	}
	ue.PDNs["ims"].ERABEstablished = true
	ue.Unlock()

	srv.maybeAdvanceDefaultBearer(ue, 6, "test", srv.log)
	waitForPDU(t, ch, "E-RAB Setup Request")

	ue.Lock()
	defer ue.Unlock()
	tx = ue.PendingBearerTransactions[key]
	if tx == nil {
		t.Fatalf("pending transaction missing after resume")
	}
	if tx.CreateState == uecontext.CreateBearerWaitingForLink {
		t.Fatalf("transaction state got %s, want dedicated procedure resumed before Modify Bearer", tx.CreateState)
	}
}

func TestUEContextReleaseCompleteFailsWaitingLinkedCreateBearer(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.39:36412"
	ue, _ := makeIdleDedicatedBearerUE(t, srv, enbAddr)
	publishExactIdleCreateBearerSession(t, srv, ue)

	ue.Lock()
	ue.PDNs["ims"].ERABEstablished = false
	ue.PDNs["ims"].ModifyBearerAccepted = false
	ue.PDNs["ims"].ModifyBearerSent = false
	ue.PDNs["ims"].State = "activating"
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 92
	mmeUEID := ue.MMEUES1APID
	enbUEID := ue.ENBS1APID
	ue.Unlock()

	srv.HandleCreateBearerRequest("198.51.100.146:2123", sonimStormCreateBearer(2754, 0x11111111, 0x22222222))

	key := singlePendingCreateKey(t, ue)
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("pending transaction missing")
	}
	if tx.CreateState != uecontext.CreateBearerWaitingForLink {
		ue.Unlock()
		t.Fatalf("transaction state got %s, want %s", tx.CreateState, uecontext.CreateBearerWaitingForLink)
	}
	ue.Unlock()

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcUEContextRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
	})
	srv.handleMessage(enbAddr, raw)

	waitForCreateResponseCount(t, mock, 1)
	resp := mock.createResponseAt(0)
	if resp.Seq != 2754 {
		t.Fatalf("Create Bearer response seq got %d, want 2754", resp.Seq)
	}
	if resp.Cause != gtpv2.CauseUEIsNotResponding {
		t.Fatalf("Create Bearer response cause got %d, want %d", resp.Cause, gtpv2.CauseUEIsNotResponding)
	}

	ue.Lock()
	defer ue.Unlock()
	if got := len(ue.PendingBearerTransactions); got != 0 {
		t.Fatalf("pending transactions got %d, want 0", got)
	}
	if got := len(ue.EBIReservations); got != 0 {
		t.Fatalf("EBI reservations got %d, want 0", got)
	}
	if ue.ECMState != emm.ECMIdle {
		t.Fatalf("ECM state got %s, want %s", ue.ECMState, emm.ECMIdle)
	}
}

func TestDeleteBearerWaitsForERABReleaseWhenS1Active(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.46:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 93
	ue.S1BindingGeneration = 4
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     9,
		PTI:             1,
		ERABEstablished: true,
		ENBS1UTEID:      0x99990001,
		ENBS1UIP:        net.ParseIP("192.0.2.9").To4(),
		SGWS1UTEID:      0x11110001,
		SGWS1UIP:        net.ParseIP("198.51.100.10").To4(),
		State:           "active",
		TransactionID:   "existing",
	}
	mmeUEID := ue.MMEUES1APID
	enbUEID := ue.ENBS1APID
	ue.Unlock()

	srv.HandleDeleteBearerRequest("198.51.100.146:2123", &gtpv2.DeleteBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x2a,
		EBIs:   []uint8{9},
	})
	waitForPDU(t, ch, "Deactivate EPS Bearer Context Request")

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)

	var releaseReq []byte
	select {
	case releaseReq = <-ch:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("expected E-RAB Release Request")
	}
	if got := mock.deleteResponseCount(); got != 0 {
		t.Fatalf("Delete Bearer response sent before E-RAB release completion: %d", got)
	}
	p, err := pdu.Decode(releaseReq)
	if err != nil {
		t.Fatalf("decode release request: %v", err)
	}
	if p.ProcedureCode != pdu.ProcERABRelease {
		t.Fatalf("procedure code got %d, want %d", p.ProcedureCode, pdu.ProcERABRelease)
	}
	ieList, err := pdu.DecodeProcedureIEContainer(p.Value)
	if err != nil {
		t.Fatalf("decode release request IEs: %v", err)
	}
	var releaseList []uint8
	for _, ie := range ieList {
		if ie.ID == pdu.IEERABToBeReleasedList {
			releaseList, err = decodeERABReleaseListBearerRelComp(ie.Value)
			if err == nil {
				t.Fatalf("request list unexpectedly decoded as response list")
			}
			releaseList, err = decodeReleaseRequestEBIsForTest(ie.Value)
			if err != nil {
				t.Fatalf("decode release request list: %v", err)
			}
		}
	}
	if len(releaseList) != 1 || releaseList[0] != 9 {
		t.Fatalf("release request EBI list got %v, want [9]", releaseList)
	}

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEERABReleaseListERABRelComp, Criticality: aper.CriticalityIgnore, Value: encodeERABReleaseResponseListForTest([]uint8{9})},
	})
	srv.handleMessage(enbAddr, raw)

	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Delete Bearer response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAccepted)
	}
	if len(resp.EBIs) != 1 || resp.EBIs[0] != 9 {
		t.Fatalf("Delete Bearer response EBIs got %v, want [9]", resp.EBIs)
	}
	ue.Lock()
	defer ue.Unlock()
	if _, ok := ue.DedicatedBearers[9]; ok {
		t.Fatal("dedicated bearer still present after E-RAB release completion")
	}
}

func TestDeleteBearerERABReleasePartialMapsToAcceptedPartially(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.48:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 95
	ue.S1BindingGeneration = 5
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{AssignedEBI: 9, PTI: 1, ERABEstablished: true, ENBS1UTEID: 0x9001, State: "active"}
	ue.DedicatedBearers[10] = &uecontext.DedicatedBearerContext{AssignedEBI: 10, PTI: 1, ERABEstablished: true, ENBS1UTEID: 0x9002, State: "active"}
	mmeUEID := ue.MMEUES1APID
	enbUEID := ue.ENBS1APID
	ue.Unlock()

	srv.HandleDeleteBearerRequest("198.51.100.146:2123", &gtpv2.DeleteBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x2c,
		EBIs:   []uint8{9, 10},
	})
	waitForPDU(t, ch, "Deactivate EPS Bearer Context Request 1")
	waitForPDU(t, ch, "Deactivate EPS Bearer Context Request 2")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 10}, srv.log)
	waitForPDU(t, ch, "E-RAB Release Request")

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEERABReleaseListERABRelComp, Criticality: aper.CriticalityIgnore, Value: encodeERABReleaseResponseListForTest([]uint8{9})},
		{ID: pdu.IEERABFailedToReleaseList, Criticality: aper.CriticalityIgnore, Value: encodeERABFailedToReleaseListForTest([]uint8{10})},
	})
	srv.handleMessage(enbAddr, raw)

	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAcceptedPartially {
		t.Fatalf("Delete Bearer response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAcceptedPartially)
	}
	ue.Lock()
	defer ue.Unlock()
	if _, ok := ue.DedicatedBearers[9]; ok {
		t.Fatal("released bearer 9 still present")
	}
	if proc := ue.DedicatedBearers[10]; proc == nil || proc.State != "release-failed" {
		t.Fatalf("failed bearer 10 state got %+v, want release-failed", proc)
	}
}

func TestDeleteBearerERABReleaseMissingResultsMapsToRejectedAndRetainsBearer(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.49:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 96
	ue.S1BindingGeneration = 6
	ue.DedicatedBearers[11] = &uecontext.DedicatedBearerContext{AssignedEBI: 11, PTI: 1, ERABEstablished: true, ENBS1UTEID: 0x9003, State: "active"}
	mmeUEID := ue.MMEUES1APID
	enbUEID := ue.ENBS1APID
	ue.Unlock()

	srv.HandleDeleteBearerRequest("198.51.100.146:2123", &gtpv2.DeleteBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x2d,
		EBIs:   []uint8{11},
	})
	waitForPDU(t, ch, "Deactivate EPS Bearer Context Request")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 11}, srv.log)
	waitForPDU(t, ch, "E-RAB Release Request")

	raw := pdu.BuildSuccessfulOutcome(pdu.ProcERABRelease, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
	})
	srv.handleMessage(enbAddr, raw)

	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("Delete Bearer response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestDenied)
	}
	ue.Lock()
	defer ue.Unlock()
	if proc := ue.DedicatedBearers[11]; proc == nil || proc.State != "release-missing" {
		t.Fatalf("missing-result bearer 11 state got %+v, want release-missing", proc)
	}
}

func TestDeleteBearerCompletesImmediatelyWithoutERABBinding(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enbAddr := "192.0.2.47:36412"
	ue, ch := makeIdleDedicatedBearerUE(t, srv, enbAddr)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = 94
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 9,
		PTI:         1,
		State:       "active",
	}
	ue.Unlock()

	srv.HandleDeleteBearerRequest("198.51.100.146:2123", &gtpv2.DeleteBearerRequest{
		TEID:   0x0f,
		SeqNum: 0x2b,
		EBIs:   []uint8{9},
	})
	waitForPDU(t, ch, "Deactivate EPS Bearer Context Request")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept,
		EPSBearerID: 9,
	}, srv.log)

	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Delete Bearer response cause got %d, want %d", resp.Cause, gtpv2.CauseRequestAccepted)
	}
}

func encodeERABReleaseResponseListForTest(ebis []uint8) []byte {
	w := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(w, int64(len(ebis)), 1, 256)
	w.AlignToByte()
	for _, ebi := range ebis {
		body := encodeERABReleaseResponseItemForTest(ebi)
		inner := pdu.EncodeIEContainer([]pdu.ProtocolIE{{
			ID:          pdu.IEERABReleaseItemBearerRelComp,
			Criticality: aper.CriticalityIgnore,
			Value:       body,
		}})
		if len(inner) >= 2 {
			inner = inner[2:]
		}
		w.WriteOctets(inner)
	}
	return w.Bytes()
}

func encodeERABFailedToReleaseListForTest(ebis []uint8) []byte {
	w := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(w, int64(len(ebis)), 1, 256)
	w.AlignToByte()
	for _, ebi := range ebis {
		body := encodeERABFailedToReleaseItemForTest(ebi)
		inner := pdu.EncodeIEContainer([]pdu.ProtocolIE{{
			ID:          pdu.IEERABItem,
			Criticality: aper.CriticalityIgnore,
			Value:       body,
		}})
		if len(inner) >= 2 {
			inner = inner[2:]
		}
		w.WriteOctets(inner)
	}
	return w.Bytes()
}

func encodeERABFailedToReleaseItemForTest(ebi uint8) []byte {
	w := aper.NewBitWriter()
	w.WriteBit(0)
	w.WriteBit(0)
	w.WriteBit(0)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(ebi), 0, 15)
	w.WriteOctets(ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
	return w.Bytes()
}

func encodeERABReleaseResponseItemForTest(ebi uint8) []byte {
	w := aper.NewBitWriter()
	w.WriteBit(0)
	w.WriteBit(0)
	w.WriteBit(0)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(ebi), 0, 15)
	return w.Bytes()
}

func decodeReleaseRequestEBIsForTest(data []byte) ([]uint8, error) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil {
		return nil, err
	}
	r.AlignToByte()
	out := make([]uint8, 0, int(count))
	for i := 0; i < int(count); i++ {
		ieID, err := aper.DecodeConstrainedWholeNumber(r, 0, 65535)
		if err != nil {
			return nil, err
		}
		if uint16(ieID) != pdu.IEERABItem {
			return nil, fmt.Errorf("unexpected E-RAB item IE ID %d", ieID)
		}
		if _, err := aper.DecodeCriticality(r); err != nil {
			return nil, err
		}
		itemBytes, err := aper.ReadOpenType(r)
		if err != nil {
			return nil, err
		}
		ebi, err := decodeERABReleaseItemBearerRelComp(itemBytes)
		if err != nil {
			return nil, err
		}
		out = append(out, ebi)
	}
	return out, nil
}
