// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type accessMBRWithDDNFIMock struct {
	ddnMockS11
	mbrCalls chan *gtpv2.ModifyBearerRequest
}

func (m *accessMBRWithDDNFIMock) SendMBR(_ uint32, req *gtpv2.ModifyBearerRequest) error {
	copyReq := *req
	copyReq.Bearers = append([]gtpv2.ModifyBearer(nil), req.Bearers...)
	m.mbrCalls <- &copyReq
	return nil
}

func readAccessMBRRequest(t *testing.T, ch <-chan *gtpv2.ModifyBearerRequest) *gtpv2.ModifyBearerRequest {
	t.Helper()
	select {
	case req := <-ch:
		if req == nil {
			t.Fatal("nil access MBR request")
		}
		return req
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for access MBR request")
		return nil
	}
}

func exactAccessMBRResponse(req *gtpv2.ModifyBearerRequest, seq uint32, results ...gtpv2.ModifyBearerBearerResult) *gtpv2.ModifyBearerResponse {
	return &gtpv2.ModifyBearerResponse{
		Cause: gtpv2.CauseRequestAccepted, ModifiedBearers: results,
		Peer: req.SGWAddress, SeqNum: seq, RequestedSGWCTEID: req.SGWC_TEID,
		ExpectedMMES11TEID: req.ExpectedMMES11TEID, ResponseHeaderTEID: req.ExpectedMMES11TEID,
	}
}

func setResumeAccessPDNs(t *testing.T, ue *uecontext.Context, shared bool) {
	t.Helper()
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 40
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	ue.SGWAddress = "192.0.2.10:2123"
	ue.SGWC_TEID = 0x10101010
	ue.LocalS11TEID = 0x00000003
	ue.DefaultEBI = 5
	ue.ENBU_TEID = 0x50000005
	ue.ENBU_IP = net.ParseIP("198.51.100.5").To4()
	imsSGWCTEID := uint32(0x20202020)
	imsLocalTEID := uint32(0x00000004)
	if shared {
		imsSGWCTEID = ue.SGWC_TEID
		imsLocalTEID = ue.LocalS11TEID
	}
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN: "internet", DefaultEBI: 5, SGWAddress: ue.SGWAddress,
			SGWC_TEID: ue.SGWC_TEID, LocalS11TEID: ue.LocalS11TEID,
			SGWU_TEID: 0x70000005, SGWU_IP: net.ParseIP("203.0.113.5").To4(),
			ENBU_TEID: 0x50000005, ENBU_IP: net.ParseIP("198.51.100.5").To4(),
			NASAccepted: true, ERABEstablished: true, ModifyBearerSent: true,
			ModifyBearerAccepted: true, State: "active",
		},
		"ims": {
			APN: "ims", DefaultEBI: 6, SGWAddress: ue.SGWAddress,
			SGWC_TEID: imsSGWCTEID, LocalS11TEID: imsLocalTEID,
			SGWU_TEID: 0x70000006, SGWU_IP: net.ParseIP("203.0.113.6").To4(),
			ENBU_TEID: 0x60000006, ENBU_IP: net.ParseIP("198.51.100.6").To4(),
			NASAccepted: true, ERABEstablished: true, ModifyBearerSent: true,
			ModifyBearerAccepted: true, State: "active",
		},
	}
	ue.Unlock()
}

func assertReplacementAccessBlocked(t *testing.T, srv *Server, ue *uecontext.Context, remote string) {
	t.Helper()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBGlobalID = remote
	temp.ENBS1APID = 99
	temp.Unlock()
	reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
		NASPDU: []byte{0xc7, 1}, HasULCount: true, ULCount: 1,
		Bearers: []BearerInfo{{EBI: 5}},
	}, srv.log)
	if reserved || err == nil || !strings.Contains(err.Error(), "access mutation pending") {
		t.Fatalf("replacement admission got reserved=%v err=%v, want access-mutation rejection", reserved, err)
	}
	srv.ueManager.Remove(temp)
}

func TestResumeAccessMBRSharedSessionSettlesEveryPDNFromReversedResults(t *testing.T) {
	capture := &capturingServiceRequestMBRS11{ch: make(chan *gtpv2.ModifyBearerRequest, 2)}
	srv := newTestServer(capture)
	const remote = "192.0.2.243:36412"
	ue, _, _ := makeRegisteredIdleUE(srv, remote)
	setResumeAccessPDNs(t, ue, true)

	srv.handleServiceRequestReestablished(ue, srv.log)
	req := readAccessMBRRequest(t, capture.ch)
	if req.CorrelationID == "" || req.ExpectedMMES11TEID != 3 || len(req.Bearers) != 2 {
		t.Fatalf("shared-session owner/request got correlation=%q mme_teid=%d bearers=%+v", req.CorrelationID, req.ExpectedMMES11TEID, req.Bearers)
	}
	select {
	case extra := <-capture.ch:
		t.Fatalf("shared S11 session emitted second MBR: %+v", extra)
	default:
	}
	assertReplacementAccessBlocked(t, srv, ue, remote)

	wrong := exactAccessMBRResponse(req, 16,
		gtpv2.ModifyBearerBearerResult{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
		gtpv2.ModifyBearerBearerResult{EBI: 6, Cause: gtpv2.CauseRequestAccepted})
	wrong.ResponseHeaderTEID++
	srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, wrong, nil)
	if _, stillOwned := srv.pendingAccessMBRs.Load(req.CorrelationID); !stillOwned {
		t.Fatal("wrong response-header TEID consumed exact access owner")
	}
	ue.Lock()
	if ue.PDNs["internet"].ModifyBearerAccepted || ue.PDNs["ims"].ModifyBearerAccepted {
		ue.Unlock()
		t.Fatal("wrong response-header TEID settled a PDN")
	}
	ue.Unlock()

	srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, exactAccessMBRResponse(req, 17,
		gtpv2.ModifyBearerBearerResult{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
		gtpv2.ModifyBearerBearerResult{EBI: 5, Cause: gtpv2.CauseRequestAccepted}), nil)
	ue.Lock()
	defer ue.Unlock()
	for apn, pdn := range ue.PDNs {
		if !pdn.ModifyBearerAccepted || pdn.ModifyBearerCorrelationID != "" || pdn.State != "active" {
			t.Fatalf("PDN %s not settled by shared owner: %+v", apn, pdn)
		}
	}
}

func TestResumeAccessMBRSharedSessionRecordsExactPartialAndAmbiguousResults(t *testing.T) {
	tests := []struct {
		name         string
		modified     []gtpv2.ModifyBearerBearerResult
		removed      []gtpv2.ModifyBearerBearerResult
		wantInternet bool
		wantIMS      bool
	}{
		{
			name: "partial-missing-ims",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
			},
			wantInternet: true,
		},
		{
			name: "partial-explicit-ims-failure",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 6, Cause: gtpv2.CauseRequestRejected},
			},
			wantInternet: true,
		},
		{
			name: "expected-ims-marked-for-removal",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
			},
			removed: []gtpv2.ModifyBearerBearerResult{
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
			},
			wantInternet: true,
		},
		{
			name: "duplicate-result-is-ambiguous",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
			},
		},
		{
			name: "same-ebi-modified-and-removed-is-ambiguous",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
			},
			removed: []gtpv2.ModifyBearerBearerResult{
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
			},
		},
		{
			name: "unrequested-result-is-ambiguous",
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 7, Cause: gtpv2.CauseRequestAccepted},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capture := &capturingServiceRequestMBRS11{ch: make(chan *gtpv2.ModifyBearerRequest, 1)}
			srv := newTestServer(capture)
			ue, _, _ := makeRegisteredIdleUE(srv, "192.0.2.246:36412")
			setResumeAccessPDNs(t, ue, true)

			srv.handleServiceRequestReestablished(ue, srv.log)
			req := readAccessMBRRequest(t, capture.ch)
			resp := exactAccessMBRResponse(req, 31, tc.modified...)
			resp.Cause = gtpv2.CauseRequestAcceptedPartially
			resp.RemovedBearers = append([]gtpv2.ModifyBearerBearerResult(nil), tc.removed...)
			srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, resp, nil)

			ue.Lock()
			internetAccepted := ue.PDNs["internet"].ModifyBearerAccepted
			imsAccepted := ue.PDNs["ims"].ModifyBearerAccepted
			internetOwner := ue.PDNs["internet"].ModifyBearerCorrelationID
			imsOwner := ue.PDNs["ims"].ModifyBearerCorrelationID
			ue.Unlock()
			if internetAccepted != tc.wantInternet || imsAccepted != tc.wantIMS {
				t.Fatalf("partial outcomes internet=%v ims=%v, want %v/%v", internetAccepted, imsAccepted, tc.wantInternet, tc.wantIMS)
			}
			if internetOwner != "" || imsOwner != "" {
				t.Fatalf("settled group retained owner internet=%q ims=%q", internetOwner, imsOwner)
			}
			if _, exists := srv.pendingAccessMBRs.Load(req.CorrelationID); exists {
				t.Fatal("settled partial/ambiguous response retained server owner")
			}
		})
	}
}

func TestResumeAccessMBRResolvesDDNOnceFromExactRequestedPDNSet(t *testing.T) {
	tests := []struct {
		name      string
		initial   uint8
		joined    []uint8
		modified  []gtpv2.ModifyBearerBearerResult
		wantState uecontext.DDNPagingStatus
	}{
		{
			name:    "internet-wake-fails-when-internet-fails-and-ims-succeeds-reversed",
			initial: 5,
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 5, Cause: gtpv2.CauseRequestRejected},
			},
			wantState: uecontext.DDNPagingFailed,
		},
		{
			name:    "ims-wake-fails-when-ims-fails-and-internet-succeeds",
			initial: 6,
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 6, Cause: gtpv2.CauseRequestRejected},
			},
			wantState: uecontext.DDNPagingFailed,
		},
		{
			name:    "joined-internet-and-ims-wake-fails-on-any-partial-member",
			initial: 5,
			joined:  []uint8{5, 6},
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 6, Cause: gtpv2.CauseRequestRejected},
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
			},
			wantState: uecontext.DDNPagingFailed,
		},
		{
			name:    "joined-wake-completes-only-after-all-members-accepted",
			initial: 5,
			joined:  []uint8{5, 6},
			modified: []gtpv2.ModifyBearerBearerResult{
				{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
				{EBI: 5, Cause: gtpv2.CauseRequestAccepted},
			},
			wantState: uecontext.DDNPagingCompleted,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capture := &capturingServiceRequestMBRS11{ch: make(chan *gtpv2.ModifyBearerRequest, 1)}
			srv := newTestServer(capture)
			ue, _, _ := makeRegisteredIdleUE(srv, "192.0.2.247:36412")
			setResumeAccessPDNs(t, ue, true)

			srv.handleServiceRequestReestablished(ue, srv.log)
			req := readAccessMBRRequest(t, capture.ch)
			joined := make(map[uint8]struct{}, len(tc.joined))
			for _, ebi := range tc.joined {
				joined[ebi] = struct{}{}
			}
			ue.Lock()
			ue.DDNPaging = &uecontext.DDNPagingTransaction{
				ID: "wake-group", Generation: 91, InitialBearerEBI: tc.initial,
				FirstDDNAt: time.Now(), Status: uecontext.DDNPagingResumeInProgress,
				JoinedBearers: joined,
			}
			ue.Unlock()

			resp := exactAccessMBRResponse(req, 37, tc.modified...)
			resp.Cause = gtpv2.CauseRequestAcceptedPartially
			srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, resp, nil)

			ue.Lock()
			gotState := ue.DDNPaging.Status
			failureReason := ue.DDNPaging.FailureReason
			ue.Unlock()
			if gotState != tc.wantState {
				t.Fatalf("DDN terminal state got %q, want %q", gotState, tc.wantState)
			}
			if tc.wantState == uecontext.DDNPagingFailed && failureReason != "modify_bearer_failed" {
				t.Fatalf("DDN failure reason got %q", failureReason)
			}
		})
	}
}

func TestResumeAccessMBRPartialFailureAfterServiceRequestSendsNoDDNFailureIndication(t *testing.T) {
	capture := &accessMBRWithDDNFIMock{mbrCalls: make(chan *gtpv2.ModifyBearerRequest, 1)}
	srv := newTAUTestServer()
	srv.s11 = capture
	srv.pagingCfg.DDNEnabled = true
	srv.pagingCfg.RetryInterval = time.Hour
	srv.pagingCfg.TransactionTimeout = time.Hour
	const (
		remote = "192.0.2.248:36412"
		peer   = "192.0.2.10:2123"
	)
	ue, _, _ := makeIdleRegisteredUE(srv, remote, 42)
	pageCh := registerENBWithTAC(srv, remote, 42)
	setResumeAccessPDNs(t, ue, true)
	publishTestS11Sessions(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.AttachStep = uecontext.AttachStepNone
	ue.Unlock()
	ebi := uint8(5)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: 3, SeqNum: 0x407501, EBI: &ebi})
	select {
	case <-pageCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for DDN paging PDU")
	}

	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	bindingGeneration := ue.S1BindingGeneration
	enbUEID := ue.ENBS1APID
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, enbUEID, bindingGeneration)
	srv.handleServiceRequestReestablished(ue, srv.log)
	req := readAccessMBRRequest(t, capture.mbrCalls)
	resp := exactAccessMBRResponse(req, 0x407502,
		gtpv2.ModifyBearerBearerResult{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
		gtpv2.ModifyBearerBearerResult{EBI: 5, Cause: gtpv2.CauseRequestRejected})
	resp.Cause = gtpv2.CauseRequestAcceptedPartially
	srv.HandleMBRResult(ue.MMEUES1APID, req.CorrelationID, resp, nil)

	if len(capture.fiCalls) != 0 {
		t.Fatalf("post-Service-Request partial MBR emitted DDN FI: %+v", capture.fiCalls)
	}
	ue.Lock()
	wake := ue.DDNPaging
	ue.Unlock()
	if wake == nil || wake.Status != uecontext.DDNPagingFailed || wake.FailureIndicationAttempted || wake.FailureIndicationSent {
		t.Fatalf("partial MBR did not terminalise requested wake without FI: %+v", wake)
	}
}

func TestResumeAccessMBRDistinctSessionsReverseCallbacksKeepCollisionBlockedUntilFinalOwner(t *testing.T) {
	capture := &capturingServiceRequestMBRS11{ch: make(chan *gtpv2.ModifyBearerRequest, 3)}
	srv := newTestServer(capture)
	const remote = "192.0.2.244:36412"
	ue, _, _ := makeRegisteredIdleUE(srv, remote)
	setResumeAccessPDNs(t, ue, false)

	srv.handleActiveTAUReestablished(ue, srv.log)
	first := readAccessMBRRequest(t, capture.ch)
	second := readAccessMBRRequest(t, capture.ch)
	byTEID := map[uint32]*gtpv2.ModifyBearerRequest{first.SGWC_TEID: first, second.SGWC_TEID: second}
	imsReq, internetReq := byTEID[0x20202020], byTEID[0x10101010]
	if imsReq == nil || internetReq == nil || imsReq.CorrelationID == internetReq.CorrelationID {
		t.Fatalf("distinct session owners not unique: first=%+v second=%+v", first, second)
	}

	// Complete IMS first even though request iteration order is unrelated.
	srv.HandleMBRResult(ue.MMEUES1APID, imsReq.CorrelationID, exactAccessMBRResponse(imsReq, 23,
		gtpv2.ModifyBearerBearerResult{EBI: 6, Cause: gtpv2.CauseRequestAccepted}), nil)
	ue.Lock()
	if !ue.PDNs["ims"].ModifyBearerAccepted || ue.PDNs["internet"].ModifyBearerAccepted ||
		ue.PDNs["internet"].ModifyBearerCorrelationID != internetReq.CorrelationID {
		ue.Unlock()
		t.Fatalf("reversed first callback crossed PDNs: internet=%+v ims=%+v", ue.PDNs["internet"], ue.PDNs["ims"])
	}
	ue.Unlock()
	assertReplacementAccessBlocked(t, srv, ue, remote)

	srv.HandleMBRResult(ue.MMEUES1APID, internetReq.CorrelationID, exactAccessMBRResponse(internetReq, 29,
		gtpv2.ModifyBearerBearerResult{EBI: 5, Cause: gtpv2.CauseRequestAccepted}), nil)
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if !stable {
		t.Fatalf("access did not become stable after final exact callback: %s", blocker)
	}
}

func TestBBMReservationInventoryRejectsEveryPersistentAccessMutationClass(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*uecontext.Context)
		want   string
	}{
		{"pending-pdn", func(ue *uecontext.Context) { ue.PendingPDN = &uecontext.PDNContext{} }, "pending-pdn"},
		{"pending-bearer", func(ue *uecontext.Context) {
			ue.PendingBearerTransactions["pending"] = &uecontext.DedicatedBearerTransaction{}
		}, "pending-bearer-transaction"},
		{"pending-erab", func(ue *uecontext.Context) {
			ue.PendingERABProcedures["pending"] = &uecontext.PendingERABProcedure{}
		}, "pending-erab-procedure"},
		{"handover", func(ue *uecontext.Context) { ue.HOState = uecontext.HOStateExecuting }, "handover"},
		{"modify-bearer", func(ue *uecontext.Context) {
			ue.PDNs["internet"].ModifyBearerSent = true
			ue.PDNs["internet"].ModifyBearerAccepted = false
			ue.PDNs["internet"].State = "modify-bearer-pending"
		}, "modify-bearer"},
		{"disconnect", func(ue *uecontext.Context) {
			ue.PDNs["internet"].State = "pdn-disconnect-deactivate-sent"
		}, "disconnect"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(NoopS11Client{})
			ue, _, _ := makeRegisteredIdleUE(srv, "192.0.2.245:36412")
			ue.Lock()
			ue.PDNs["internet"] = &uecontext.PDNContext{
				APN: "internet", DefaultEBI: 5, State: "active",
				NASAccepted: true, ERABEstablished: true, ModifyBearerSent: true, ModifyBearerAccepted: true,
			}
			tc.mutate(ue)
			ue.Unlock()

			srv.s1ReplacementMu.Lock()
			ue.Lock()
			stable, blocker := srv.s1ReplacementAccessStableLocked(ue)
			ue.Unlock()
			srv.s1ReplacementMu.Unlock()
			if stable || !strings.Contains(blocker, tc.want) {
				t.Fatalf("inventory got stable=%v blocker=%q, want %q", stable, blocker, tc.want)
			}
		})
	}
}
