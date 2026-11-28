// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type capturingMBRS11 struct {
	mu    sync.Mutex
	calls []gtpv2.ModifyBearerRequest
}

func publishAccessMBROwnerForTest(t *testing.T, srv *Server, ue *uecontext.Context, ebi uint8) string {
	t.Helper()
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	pdn := findPDNByLinkedEBILocked(ue, ebi)
	if pdn == nil {
		ue.Unlock()
		srv.s1ReplacementMu.Unlock()
		t.Fatalf("PDN EBI %d missing", ebi)
	}
	if pdn.SGWAddress == "" {
		pdn.SGWAddress = "198.51.100.146:2123"
	}
	if pdn.SGWC_TEID == 0 {
		pdn.SGWC_TEID = 0x06f718d5
	}
	if pdn.LocalS11TEID == 0 {
		pdn.LocalS11TEID = 0x00000002
	}
	if pdn.ENBU_TEID == 0 {
		pdn.ENBU_TEID = 0x312e2aef
	}
	if len(pdn.ENBU_IP) == 0 {
		pdn.ENBU_IP = net.ParseIP("198.51.100.196").To4()
	}
	req := &gtpv2.ModifyBearerRequest{
		SGWAddress: pdn.SGWAddress, SGWC_TEID: pdn.SGWC_TEID,
		EBI: pdn.DefaultEBI, ENBU_TEID: pdn.ENBU_TEID, ENBU_IP: append(net.IP(nil), pdn.ENBU_IP...),
	}
	owner, err := srv.publishAccessModifyBearerLocked(ue, pdn, req)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if err != nil {
		t.Fatalf("publish access MBR owner: %v", err)
	}
	return owner.CorrelationID
}

func accessMBRResponseForTest(t *testing.T, srv *Server, correlationID string, cause uint8) *gtpv2.ModifyBearerResponse {
	t.Helper()
	value, ok := srv.pendingAccessMBRs.Load(correlationID)
	if !ok {
		t.Fatalf("access MBR owner %q missing", correlationID)
	}
	owner := value.(*pendingAccessModifyBearer)
	modified := make([]gtpv2.ModifyBearerBearerResult, 0, len(owner.Bearers))
	if gtpv2.IsAcceptedCause(cause) {
		for _, bearer := range owner.Bearers {
			modified = append(modified, gtpv2.ModifyBearerBearerResult{
				EBI: bearer.EBI, Cause: gtpv2.CauseRequestAccepted,
			})
		}
	}
	return &gtpv2.ModifyBearerResponse{
		Cause: cause, ModifiedBearers: modified, Peer: owner.SGWAddress, SeqNum: 1,
		RequestedSGWCTEID: owner.SGWCTEID, ExpectedMMES11TEID: owner.MMES11TEID,
		ResponseHeaderTEID: owner.MMES11TEID,
	}
}

func (m *capturingMBRS11) SendCSR(_ uint32, _ *gtpv2.CreateSessionRequest) error { return nil }
func (m *capturingMBRS11) SendDSR(_ uint32, _ *gtpv2.DeleteSessionRequest) error { return nil }
func (m *capturingMBRS11) SendMBR(_ uint32, req *gtpv2.ModifyBearerRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, *req)
	return nil
}

func (m *capturingMBRS11) mbrCallsSnapshot() []gtpv2.ModifyBearerRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]gtpv2.ModifyBearerRequest(nil), m.calls...)
}

type capturingBearerAndMBRS11 struct {
	capturingMBRS11
	bearerResponderMock
	piggybackCalls []struct {
		Peer    string
		TEID    uint32
		Seq     uint32
		Cause   uint8
		Meta    *gtpv2.CreateBearerResponseMeta
		MMEUEID uint32
		MBRSeq  uint32
		MBR     gtpv2.ModifyBearerRequest
		Bearers []gtpv2.CreateBearerBearer
	}
}

func (m *capturingBearerAndMBRS11) SendCreateBearerResponseWithPiggybackMBR(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta, mmeUEID uint32, mbr *gtpv2.ModifyBearerRequest) (uint32, error) {
	call := struct {
		Peer    string
		TEID    uint32
		Seq     uint32
		Cause   uint8
		Meta    *gtpv2.CreateBearerResponseMeta
		MMEUEID uint32
		MBRSeq  uint32
		MBR     gtpv2.ModifyBearerRequest
		Bearers []gtpv2.CreateBearerBearer
	}{
		Peer:    peer,
		TEID:    teid,
		Seq:     seq,
		Cause:   cause,
		Meta:    meta,
		MMEUEID: mmeUEID,
		MBRSeq:  0x222,
		MBR:     *mbr,
		Bearers: append([]gtpv2.CreateBearerBearer(nil), bearers...),
	}
	m.piggybackCalls = append(m.piggybackCalls, call)
	return call.MBRSeq, nil
}

func TestIMSModifyBearerWaitsForDefaultBearerNASAccept(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:          "ims",
			DefaultEBI:   6,
			SGWAddress:   "198.51.100.146:2123",
			SGWC_TEID:    0x06f718d5,
			LocalS11TEID: 0x00000002,
		},
	}
	ue.Unlock()

	srv.completeIMSDefaultERABSetupForBearer(ue, ERABSetupResult{
		EBI:        6,
		Success:    true,
		ENBS1UTEID: 0x312e2aef,
		ENBS1UIPv4: net.ParseIP("198.51.100.196").To4(),
	}, srv.log)
	if calls := mock.mbrCallsSnapshot(); len(calls) != 0 {
		t.Fatalf("MBR calls after E-RAB setup got %d, want 0", len(calls))
	}

	if err := srv.handleStandaloneBearerAccept(ue, &esm.ActivateDefaultEPSBearerContextAccept{EPSBearerID: 6}, srv.log); err != nil {
		t.Fatalf("handleStandaloneBearerAccept: %v", err)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || !pdn.ModifyBearerSent {
		t.Fatalf("PDN after NAS accept got %+v, want Modify Bearer sent", pdn)
	}
	calls := mock.mbrCallsSnapshot()
	if len(calls) != 1 {
		t.Fatalf("MBR calls got %d, want 1", len(calls))
	}
	got := calls[0]
	if got.SGWC_TEID != 0x06f718d5 || got.EBI != 6 || got.ENBU_TEID != 0x312e2aef {
		t.Fatalf("MBR got %+v", got)
	}
	if got.ENBU_IP.String() != "198.51.100.196" {
		t.Fatalf("MBR ENBU_IP got %s, want 198.51.100.196", got.ENBU_IP.String())
	}
}

func TestIMSModifyBearerDoesNotOverlapWhenRepeatedAcceptsArrive(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:             "ims",
			DefaultEBI:      6,
			SGWAddress:      "198.51.100.146:2123",
			SGWC_TEID:       0x06f718d5,
			LocalS11TEID:    0x00000002,
			ERABEstablished: true,
			ENBU_TEID:       0x312e2aef,
			ENBU_IP:         net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.Unlock()

	accept := &esm.ActivateDefaultEPSBearerContextAccept{EPSBearerID: 6}
	if err := srv.handleStandaloneBearerAccept(ue, accept, srv.log); err != nil {
		t.Fatalf("first handleStandaloneBearerAccept: %v", err)
	}
	if err := srv.handleStandaloneBearerAccept(ue, accept, srv.log); err != nil {
		t.Fatalf("second handleStandaloneBearerAccept: %v", err)
	}
	if calls := mock.mbrCallsSnapshot(); len(calls) != 1 {
		t.Fatalf("MBR calls got %d, want 1", len(calls))
	}
}

func TestResetAbortsAdmittedIMSModifyBearerCallbacksBeforeS11Send(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		prepare   func(*uecontext.PDNContext)
		invoke    func(*Server, *uecontext.Context, uint64)
	}{
		{
			name: "settle", operation: "ims-modify-bearer-settle",
			prepare: func(pdn *uecontext.PDNContext) { pdn.ModifyBearerDeferred = true },
			invoke: func(s *Server, ue *uecontext.Context, _ uint64) {
				s.onIMSModifyBearerSettleTimeoutOwned(ue.MMEUES1APID, ue, 6, 10)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingMBRS11{}
			srv := newTestServer(mock)
			const remote = "192.0.2.183:36412"
			ue := allocateTestUE(srv, remote, 0, true)
			ue.Lock()
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMConnected)
			ue.S1BindingState = uecontext.S1BindingActive
			ue.S1BindingGeneration = 23
			pdn := &uecontext.PDNContext{
				APN: "ims", DefaultEBI: 6, LocalS11TEID: 0x10203040,
				SGWAddress: "198.51.100.146:2123", SGWC_TEID: 0x1111,
				ENBU_TEID: 0x2222, ENBU_IP: net.ParseIP("192.0.2.6").To4(),
				NASAccepted: true, ERABEstablished: true, ModifyBearerGeneration: 10,
			}
			tc.prepare(pdn)
			ue.PDNs["ims"] = pdn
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
				tc.invoke(srv, ue, 23)
				close(done)
			}()
			<-admitted
			matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
			}, "ims-modify-bearer-race")
			if !matched || !deferred || resetDone == nil {
				t.Fatalf("Reset did not defer behind %s: matched=%v deferred=%v done=%v", tc.operation, matched, deferred, resetDone != nil)
			}
			close(resume)
			<-done
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset did not complete")
			}
			if len(mock.calls) != 0 {
				t.Fatalf("%s emitted stale MBR after Reset: %+v", tc.operation, mock.calls)
			}
			ue.Lock()
			gotGeneration := pdn.ModifyBearerGeneration
			ue.Unlock()
			if gotGeneration == 10 {
				t.Fatal("Reset did not invalidate IMS Modify Bearer generation")
			}
		})
	}
}

func TestResetAbortsAdmittedInitialIMSERABAggregationBeforeS1Send(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.185:36412"
	out := make(chan []byte, 2)
	srv.sends.Store(remote, (chan<- []byte)(out))
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 25
	pdn := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, InitialERABAggregationPending: true,
		InitialERABAggregationGeneration: 31, InitialERABActivationNAS: []byte{0x01, 0x02},
		SGWU_IP: net.ParseIP("192.0.2.1").To4(), SGWU_TEID: 0x1234,
	}
	ue.PDNs["ims"] = pdn
	ue.Unlock()
	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "ims-initial-erab-aggregation" && got == ue {
			close(admitted)
			<-resume
		}
	}
	done := make(chan struct{})
	go func() {
		srv.flushInitialIMSDefaultERABActivationOwned(ue.MMEUES1APID, ue, 6, 31)
		close(done)
	}()
	<-admitted
	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
	}, "ims-aggregation-race")
	if !matched || !deferred || resetDone == nil {
		t.Fatalf("Reset did not defer behind aggregation: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	close(resume)
	<-done
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete")
	}
	select {
	case p := <-out:
		t.Fatalf("aggregation emitted stale E-RAB Setup after Reset: %x", p)
	default:
	}
	ue.Lock()
	pending, generation := pdn.InitialERABAggregationPending, pdn.InitialERABAggregationGeneration
	ue.Unlock()
	if pending || generation == 31 {
		t.Fatalf("Reset left aggregation owner live: pending=%v generation=%d", pending, generation)
	}
}

func TestInitialIMSERABAggregationTimerDoesNotSelfDeadlockDispatch(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.186:36412"
	out := registerTestENBWithChan(srv, remote)
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.ENBS1APID = 185
	ue.S1BindingGeneration = 26
	ue.UEAMBRDown = 100_000_000
	ue.UEAMBRUp = 100_000_000
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	pdn := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, QCI: 5, ARPPriority: 1,
		InitialERABAggregationPending: true, InitialERABAggregationGeneration: 32,
		ActivationPlainNAS: []byte{0x02, 0x01},
		SGWU_IP:            net.ParseIP("192.0.2.6").To4(), SGWU_TEID: 0x12345678,
		APNAMBRDown: 1_530_000, APNAMBRUp: 3_850_000,
	}
	ue.PDNs["ims"] = pdn
	ue.Unlock()

	done := make(chan struct{})
	go func() {
		srv.flushInitialIMSDefaultERABActivationOwned(ue.MMEUES1APID, ue, 6, 32)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("aggregation timer self-deadlocked before tracked E-RAB dispatch completed")
	}
	select {
	case raw := <-out:
		req := decodeERABSetupRequest(t, raw)
		if len(req.Items) != 1 || req.Items[0].EBI != 6 || !req.Items[0].NASPDUPresent {
			t.Fatalf("E-RAB Setup items got %+v, want one NAS-bearing EBI 6", req.Items)
		}
	case <-time.After(time.Second):
		t.Fatal("aggregation timer completed without sending E-RAB Setup")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.S1AssociationOperations != 0 {
		t.Fatalf("S1 operation leak got %d, want 0", ue.S1AssociationOperations)
	}
	if pdn.InitialERABAggregationPending || pdn.InitialERABAggregationGeneration == 32 {
		t.Fatalf("aggregation owner not retired: pending=%v generation=%d", pdn.InitialERABAggregationPending, pdn.InitialERABAggregationGeneration)
	}
	if got := ue.DLNASCount; got != 1 {
		t.Fatalf("DL NAS COUNT got %d, want 1", got)
	}
}

func TestIMSDefaultBearerNotReadyBeforeModifyBearerAccepted(t *testing.T) {
	mock := &capturingBearerAndMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:              "ims",
			DefaultEBI:       6,
			SGWAddress:       "198.51.100.146:2123",
			SGWC_TEID:        0x06f718d5,
			LocalS11TEID:     0x00000002,
			NASAccepted:      true,
			ERABEstablished:  true,
			ModifyBearerSent: true,
			State:            "modify-bearer-pending",
			ENBU_TEID:        0x312e2aef,
			ENBU_IP:          net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{
		"peer|95|00000002|0001df": {
			ID:          "cbr-1-00000002-0001df",
			Kind:        bearerTxCreate,
			PeerAddress: "198.51.100.146:2123",
			LocalTEID:   0x00000002,
			SequenceNum: 0x0001df,
			LinkedEBI:   6,
			CreateState: uecontext.CreateBearerWaitingResults,
			State:       string(uecontext.CreateBearerWaitingResults),
			CreatedAt:   time.Now(),
		},
	}
	ue.Unlock()

	srv.maybeAdvanceDefaultBearer(ue, 6, "test", srv.log)
	if calls := mock.mbrCallsSnapshot(); len(calls) != 0 {
		t.Fatalf("MBR calls while waiting for MBR acceptance got %d, want 0", len(calls))
	}
	ue.Lock()
	tx := ue.PendingBearerTransactions["peer|95|00000002|0001df"]
	ue.Unlock()
	if tx == nil || tx.CreateState != uecontext.CreateBearerWaitingResults {
		t.Fatalf("pending tx state got %+v, want waiting_results", tx)
	}
}

func TestIMSDefaultBearerPreservesModifyBearerPendingStateWhileWaiting(t *testing.T) {
	mock := &capturingBearerAndMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: false,
			ModifyBearerFailed:   false,
			State:                "modify-bearer-pending",
		},
	}
	ue.Unlock()

	srv.maybeAdvanceDefaultBearer(ue, 6, "test", srv.log)

	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil {
		t.Fatal("ims PDN missing")
	}
	if pdn.State != "modify-bearer-pending" {
		t.Fatalf("PDN state got %q, want modify-bearer-pending", pdn.State)
	}
}

func TestIMSDefaultBearerReadyAfterNASERABAndMBR(t *testing.T) {
	mock := &capturingBearerAndMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:              "ims",
			DefaultEBI:       6,
			SGWAddress:       "198.51.100.146:2123",
			SGWC_TEID:        0x06f718d5,
			LocalS11TEID:     0x00000002,
			NASAccepted:      true,
			ERABEstablished:  true,
			ModifyBearerSent: true,
			State:            "modify-bearer-pending",
			ENBU_TEID:        0x312e2aef,
			ENBU_IP:          net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{
		"peer|95|00000002|0001df": {
			ID:          "cbr-1-00000002-0001df",
			Kind:        bearerTxCreate,
			PeerAddress: "198.51.100.146:2123",
			LocalTEID:   0x00000002,
			SequenceNum: 0x0001df,
			LinkedEBI:   6,
			Bearers: map[uint8]*uecontext.DedicatedBearerContext{
				7: {AssignedEBI: 7},
			},
			CreateState: uecontext.CreateBearerWaitingForLink,
			State:       string(uecontext.CreateBearerWaitingForLink),
			CreatedAt:   time.Now(),
		},
	}
	ue.Unlock()

	correlationID := publishAccessMBROwnerForTest(t, srv, ue, 6)
	srv.HandleMBRResult(ue.MMEUES1APID, correlationID, accessMBRResponseForTest(t, srv, correlationID, gtpv2.CauseRequestAccepted), nil)

	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || !pdn.ModifyBearerAccepted {
		t.Fatalf("PDN modify bearer accepted got %+v", pdn)
	}
}

func TestIMSModifyBearerOuterTimeoutCannotRetireExactS11Owner(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:              "ims",
			DefaultEBI:       6,
			SGWAddress:       "198.51.100.146:2123",
			SGWC_TEID:        0x06f718d5,
			NASAccepted:      true,
			ERABEstablished:  true,
			ModifyBearerSent: true,
			State:            "modify-bearer-pending",
			ENBU_TEID:        0x312e2aef,
			ENBU_IP:          net.ParseIP("198.51.100.196").To4(),
		},
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	correlationID := publishAccessMBROwnerForTest(t, srv, ue, 6)
	srv.onIMSModifyBearerTimeout(mmeID, 6, correlationID)
	if _, ok := srv.pendingAccessMBRs.Load(correlationID); !ok {
		t.Fatal("independent outer timer retired live S11 access owner")
	}
	ue.Lock()
	beforeExactTimeout := ue.PDNs["ims"]
	ue.Unlock()
	if beforeExactTimeout == nil || beforeExactTimeout.ModifyBearerFailed {
		t.Fatalf("outer timer mutated PDN before S11 monitor terminal callback: %+v", beforeExactTimeout)
	}

	// Only the exact S11 transaction monitor is allowed to settle the owner.
	srv.HandleMBRResult(mmeID, correlationID, nil, errors.New("s11: exact MBR timeout"))

	if calls := mock.mbrCallsSnapshot(); len(calls) != 0 {
		t.Fatalf("overlapping fallback MBR calls got %d, want 0", len(calls))
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || pdn.ModifyBearerFallbackSent || !pdn.ModifyBearerFailed {
		t.Fatalf("PDN after owned timeout got %+v", pdn)
	}
}

func TestIMSModifyBearerExactS11TimeoutFailsLinkedBearerTransaction(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:                      "ims",
			DefaultEBI:               6,
			SGWAddress:               "198.51.100.146:2123",
			SGWC_TEID:                0x06f718d5,
			NASAccepted:              true,
			ERABEstablished:          true,
			ModifyBearerSent:         true,
			ModifyBearerFallbackSent: false,
			State:                    "modify-bearer-pending",
			ENBU_TEID:                0x312e2aef,
			ENBU_IP:                  net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{
		"peer|95|00000002|0001df": {
			ID:          "cbr-1-00000002-0001df",
			Kind:        bearerTxCreate,
			PeerAddress: "198.51.100.146:2123",
			LocalTEID:   0x00000002,
			SequenceNum: 0x0001df,
			LinkedEBI:   6,
			CreateState: uecontext.CreateBearerWaitingResults,
			State:       string(uecontext.CreateBearerWaitingResults),
			CreatedAt:   time.Now(),
		},
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	correlationID := publishAccessMBROwnerForTest(t, srv, ue, 6)
	srv.onIMSModifyBearerTimeout(mmeID, 6, correlationID)
	if _, ok := srv.pendingAccessMBRs.Load(correlationID); !ok {
		t.Fatal("independent outer timer retired live S11 access owner")
	}
	srv.HandleMBRResult(mmeID, correlationID, nil, errors.New("s11: exact MBR timeout"))

	ue.Lock()
	pdn := ue.PDNs["ims"]
	tx, ok := ue.PendingBearerTransactions["peer|95|00000002|0001df"]
	ue.Unlock()
	if pdn == nil || !pdn.ModifyBearerFailed || pdn.State != "modify-bearer-failed" {
		t.Fatalf("PDN after fallback timeout got %+v", pdn)
	}
	if ok && tx != nil {
		t.Fatalf("pending Create Bearer transaction still present after fallback timeout: %+v", tx)
	}
}

func TestCreateBearerResponseSendsStandaloneIMSModifyBearerWhenDeferred(t *testing.T) {
	mock := &capturingBearerAndMBRS11{}
	srv := newTestServer(mock)
	srv.nfCfg = config.NFConfig{MCC: "311", MNC: "435"}
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x41, 0x53}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:             "ims",
			DefaultEBI:      6,
			SGWAddress:      "198.51.100.146:2123",
			SGWC_TEID:       0x06f718d5,
			LocalS11TEID:    0x00000002,
			NASAccepted:     true,
			ERABEstablished: true,
			ENBU_TEID:       0x312e2aef,
			ENBU_IP:         net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.Unlock()

	tx := &uecontext.DedicatedBearerTransaction{
		ID:          "cbr-1-00000002-0001df",
		Kind:        bearerTxCreate,
		PeerAddress: "198.51.100.146:2123",
		LocalTEID:   0x00000002,
		SequenceNum: 0x0001df,
		LinkedEBI:   6,
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			7: {AssignedEBI: 7},
		},
		CreateState: uecontext.CreateBearerCompleted,
		State:       string(uecontext.CreateBearerCompleted),
		CreatedAt:   time.Now(),
	}

	srv.sendFinalCreateBearerResponse(tx, gtpv2.CauseRequestAccepted, []gtpv2.CreateBearerBearer{{AssignedEBI: 7}}, 0, 1, 0)
	time.Sleep(60 * time.Millisecond)

	if got := mock.createResponseCount(); got != 1 {
		t.Fatalf("plain create bearer responses got %d, want 1", got)
	}
	resp := mock.createResponseAt(0)
	if resp.TEID != 0x06f718d5 {
		t.Fatalf("Create Bearer Response TEID got 0x%x, want 0x06f718d5", resp.TEID)
	}
	if resp.Meta == nil || !resp.Meta.IncludeULI {
		t.Fatalf("response meta got %+v, want ULI included", resp.Meta)
	}
	if resp.Meta.ULIPLMN != ([3]byte{0x13, 0x51, 0x34}) {
		t.Fatalf("response ULI PLMN got %x, want 135134", resp.Meta.ULIPLMN)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || !pdn.ModifyBearerSent {
		t.Fatalf("PDN after Create Bearer Response got %+v, want MBR sent", pdn)
	}
	calls := mock.mbrCallsSnapshot()
	if len(calls) != 1 {
		t.Fatalf("standalone MBR calls got %d, want 1", len(calls))
	}
	call := calls[0]
	if call.EBI != 6 || call.SGWC_TEID != 0x06f718d5 || call.ENBU_TEID != 0x312e2aef {
		t.Fatalf("standalone MBR got %+v", call)
	}
	if !call.IncludeIndicationCRSI || !call.OmitRATType {
		t.Fatalf("standalone MBR flags got %+v, want indication=true omit_rattype=true", call)
	}
}

func TestCompletedFailedCreateBearerResponseSendsStandaloneIMSModifyBearerAfterResponse(t *testing.T) {
	mock := &capturingBearerAndMBRS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954019"
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
	ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
	ue.ECGIECI = 0x05300c81
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:             "ims",
			DefaultEBI:      6,
			SGWAddress:      "198.51.100.146:2123",
			SGWC_TEID:       0x06f718d5,
			LocalS11TEID:    0x00000002,
			NASAccepted:     true,
			ERABEstablished: true,
			ENBU_TEID:       0x312e2aef,
			ENBU_IP:         net.ParseIP("198.51.100.196").To4(),
		},
	}
	ue.Unlock()

	tx := &uecontext.DedicatedBearerTransaction{
		ID:          "cbr-1-00000002-0001df",
		Kind:        bearerTxCreate,
		PeerAddress: "198.51.100.146:2123",
		LocalTEID:   0x00000002,
		SequenceNum: 0x0001df,
		LinkedEBI:   6,
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			7: {AssignedEBI: 7},
		},
		CreateState: uecontext.CreateBearerCompleted,
		State:       string(uecontext.CreateBearerCompleted),
		CreatedAt:   time.Now(),
	}

	srv.sendFinalCreateBearerResponse(tx, gtpv2.CauseRequestAccepted, []gtpv2.CreateBearerBearer{{AssignedEBI: 7}}, 0, 0, 1)
	time.Sleep(60 * time.Millisecond)

	if got := mock.createResponseCount(); got != 1 {
		t.Fatalf("plain create bearer responses got %d, want 1", got)
	}
	resp := mock.createResponseAt(0)
	if resp.TEID != 0x06f718d5 {
		t.Fatalf("Create Bearer Response TEID got 0x%x, want 0x06f718d5", resp.TEID)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || !pdn.ModifyBearerSent {
		t.Fatalf("PDN after Create Bearer Response got %+v, want MBR sent", pdn)
	}
	calls := mock.mbrCallsSnapshot()
	if len(calls) != 1 {
		t.Fatalf("standalone MBR calls got %d, want 1", len(calls))
	}
	call := calls[0]
	if call.EBI != 6 || call.SGWC_TEID != 0x06f718d5 || call.ENBU_TEID != 0x312e2aef {
		t.Fatalf("standalone MBR got %+v", call)
	}
}
