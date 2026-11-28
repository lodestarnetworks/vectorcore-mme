// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func initialInformationHarness(t *testing.T, flag bool, configure ...func(*Server, *uecontext.Context)) *ipv6IntegrationHarness {
	t.Helper()
	srv := newTAUTestServer()
	srv.log = zap.NewNop()
	capture := &ipv6IntegrationS11{}
	srv.s11 = capture
	srv.s11LocalIP = net.ParseIP("192.0.2.3").To4()
	srv.pgwIP = net.ParseIP("192.0.2.4").To4()
	const remote = "192.0.2.80:36412"
	out := setupSendCapture(srv, remote)
	ue := allocateTestUE(srv, remote, 0, false)
	ue.IMSI = "001010000000001"
	markConnectedS1BindingForTest(ue)
	ue.ENBS1APID = 80
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.AttachType = emm.AttachTypeEPSOnly
	ue.PDNRequestPTI = 7
	ue.PDNRequest = []byte{0x02, 7, esm.MsgPDNConnectivityRequest, 0x11}
	if flag {
		ue.PDNRequest = append(ue.PDNRequest, 0xd1)
	}
	ue.PCO = []byte{0x80, 0x00, 0x0d, 0x00}
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 1}
	ue.KASME, ue.KNASint, ue.KNASenc = make([]byte, 32), make([]byte, 16), make([]byte, 16)
	ue.IntAlg, ue.EncAlg = security.AlgIDEIA2, security.AlgIDEEA0
	t.Cleanup(func() { ue.Lock(); ue.StopAllTimers(); ue.Unlock() })
	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1, UEAMBRDown: 100000000, UEAMBRUp: 100000000,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4, PDNTypePolicy: 0, QCI: 9, ARPPriority: 8, APNAMBRDown: 50000000, APNAMBRUp: 50000000},
			"ims":      {ContextIdentifier: 2, ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, PDNTypePolicy: 0, QCI: 5, ARPPriority: 8, APNAMBRDown: 50000000, APNAMBRUp: 50000000},
		},
	}
	for _, setup := range configure {
		setup(srv, ue)
	}
	srv.HandleULAResultWithSubscriberProfile(ue.MMEUES1APID, "15555550101", profile, nil)
	return &ipv6IntegrationHarness{srv: srv, ue: ue, s11: capture, out: out}
}

func consumeInitialInformationRequest(t *testing.T, h *ipv6IntegrationHarness) {
	t.Helper()
	var raw []byte
	select {
	case raw = <-h.out:
	case <-time.After(time.Second):
		t.Fatal("no initial ESM Information Request")
	}
	protected := decodeDownlinkNASFromRawPDU(t, raw)
	if len(protected) < 9 || protected[0]>>4 != emm.SecurityHeaderIntegrityAndCipher {
		t.Fatalf("missing protected ESM request: %x", protected)
	}
	count := uint32(h.ue.DLNASCount) - 1
	if err := security.VerifyNASMAC(h.ue.IntAlg, h.ue.KNASint, count, 0, 1, protected[5:], protected[1:5]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(protected[6:], []byte{0x02, 7, esm.MsgESMInformationRequest}) {
		t.Fatalf("request EBI/PTI/message = %x", protected[6:])
	}
}

func initialInformationResponse(pti uint8, pco []byte, apn string) []byte {
	plain := []byte{0x02, pti, esm.MsgESMInformationResponse}
	if apn != "" {
		plain = append(plain, 0x28, byte(len(apn)+1), byte(len(apn)))
		plain = append(plain, []byte(apn)...)
	}
	if pco != nil {
		plain = append(plain, 0x27, byte(len(pco)))
		plain = append(plain, pco...)
	}
	return plain
}

func sendInitialInformationResponse(t *testing.T, h *ipv6IntegrationHarness, count uint32, plain []byte) error {
	t.Helper()
	return h.srv.processNAS(h.ue, minimalIntegrityOnlyPDU(h.ue.KNASint, h.ue.IntAlg, count, plain))
}

func TestInitialESMInformationFlagDefersCSRAndEmbedsPGWPCO(t *testing.T) {
	h := initialInformationHarness(t, true)
	if len(h.s11.csrCalls) != 0 {
		t.Fatal("initial CSR sent before ESM Information Response")
	}
	if h.ue.PendingPDN != nil {
		t.Fatal("initial Attach reused standalone PendingPDN")
	}
	consumeInitialInformationRequest(t, h)
	replacement := []byte{0x80, 0x00, 0x0d, 0x00, 0x00, 0x10, 0x00}
	if err := sendInitialInformationResponse(t, h, 1, initialInformationResponse(7, replacement, "internet")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 1 || !bytes.Equal(h.s11.csrCalls[0].PCO, replacement) {
		t.Fatalf("CSR did not preserve replacement PCO: %+v", h.s11.csrCalls)
	}
	if h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) || h.ue.PendingPDN != nil {
		t.Fatal("initial ESM exchange left pending state")
	}
	h.respond(t, 0, gtpv2.PDNTypeIPv4, gtpv2.CauseRequestAccepted)
	activated, err := esm.DecodeActivateDefaultEPSBearerContextRequest(h.initialNAS(t))
	if err != nil {
		t.Fatal(err)
	}
	if activated.APN != "internet" || !bytes.Equal(activated.PCO, []byte{0x80, 0x00, 0x0d, 0x04, 192, 0, 2, 53}) {
		t.Fatalf("embedded Attach PCO/APN wrong: %+v", activated)
	}
	if err := sendInitialInformationResponse(t, h, 2, initialInformationResponse(7, replacement, "internet")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 1 {
		t.Fatal("duplicate response created another CSR")
	}
}

func TestInitialESMInformationNoFlagKeepsImmediateCSR(t *testing.T) {
	h := initialInformationHarness(t, false)
	if len(h.s11.csrCalls) != 1 || h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("normal initial Attach changed")
	}
	if !bytes.Equal(h.s11.csrCalls[0].PCO, h.ue.PCO) {
		t.Fatal("normal initial PCO changed")
	}
}

func TestInitialESMInformationRejectsPlainWrongPTIAndWrongEBI(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	plain := initialInformationResponse(7, []byte{0x80, 0, 0x0d, 0}, "")
	if err := h.srv.processNAS(h.ue, plain); err == nil {
		t.Fatal("plain information response accepted")
	}
	if err := sendInitialInformationResponse(t, h, 1, initialInformationResponse(8, nil, "")); err != nil {
		t.Fatal(err)
	}
	wrongEBI := initialInformationResponse(7, nil, "")
	wrongEBI[0] = 0x52
	if err := sendInitialInformationResponse(t, h, 2, wrongEBI); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 0 || h.ue.InitialESMInformation == nil || !h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("invalid response advanced initial Attach")
	}
	// Absence of optional PCO/APN retains the original request and HSS default.
	if err := sendInitialInformationResponse(t, h, 3, initialInformationResponse(7, nil, "")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 1 || !bytes.Equal(h.s11.csrCalls[0].PCO, []byte{0x80, 0, 0x0d, 0}) {
		t.Fatal("absent response PCO lost original request")
	}
}

func TestInitialESMInformationUnauthorizedAPNAborts(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	if err := sendInitialInformationResponse(t, h, 1, initialInformationResponse(7, nil, "forbidden")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 0 || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("unauthorized APN created CSR or orphan timer")
	}
	if _, ok := h.srv.ueManager.GetByMMEID(h.ue.MMEUES1APID); ok {
		t.Fatal("failed Attach still indexed")
	}
}

func TestInitialESMInformationTimerRetriesThenTerminates(t *testing.T) {
	if initialESMInformationDuration != 4*time.Second || initialESMInformationMaxAttempts != 3 {
		t.Fatal("T3489 normal-WB-S1 policy differs from TS24.301")
	}
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	info := h.ue.InitialESMInformation
	for i := uint8(1); i < initialESMInformationMaxAttempts; i++ {
		generation := info.TimerGeneration
		h.srv.onInitialAttachESMInformationTimeout(h.ue, info, generation, zap.NewNop())
		consumeInitialInformationRequest(t, h)
		if info.Attempts != i+1 {
			t.Fatalf("attempt %d", info.Attempts)
		}
		// The old runnable callback cannot retry again after rearming.
		h.srv.onInitialAttachESMInformationTimeout(h.ue, info, generation, zap.NewNop())
		if info.Attempts != i+1 {
			t.Fatal("stale timer retried exchange")
		}
	}
	h.srv.onInitialAttachESMInformationTimeout(h.ue, info, info.TimerGeneration, zap.NewNop())
	if info.Attempts != 3 {
		t.Fatalf("ESM request count %d, want 3", info.Attempts)
	}
	var raw []byte
	select {
	case raw = <-h.out:
	case <-time.After(time.Second):
		t.Fatal("no timeout Attach Reject")
	}
	protected := decodeDownlinkNASFromRawPDU(t, raw)
	expected := []byte{emm.PDEPSMobilityMgmt, emm.MsgAttachReject, emm.CauseESMFailure, 0x78, 0x00, 0x04, 0x02, 7, esm.MsgPDNConnectivityReject, 53}
	if len(protected) < 6 || !bytes.Equal(protected[6:], expected) {
		t.Fatal("T3489 expiry did not send ESM cause53 in embedded PDN Connectivity Reject")
	}
	if len(h.s11.csrCalls) != 0 || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("timeout created CSR or left timer")
	}
	if _, ok := h.srv.ueManager.GetByMMEID(h.ue.MMEUES1APID); ok {
		t.Fatal("timed-out Attach still indexed")
	}
}

func TestInitialESMInformationStaleAttachAndReleaseInvalidate(t *testing.T) {
	for _, release := range []bool{false, true} {
		t.Run(map[bool]string{false: "new-attach", true: "S1-release"}[release], func(t *testing.T) {
			h := initialInformationHarness(t, true)
			consumeInitialInformationRequest(t, h)
			info := h.ue.InitialESMInformation
			generation := info.TimerGeneration
			if release {
				h.ue.Lock()
				h.srv.stopS1AccessTimersLocked(h.ue)
				h.ue.Unlock()
			} else {
				h.srv.beginAttachAttempt(h.ue)
			}
			h.srv.onInitialAttachESMInformationTimeout(h.ue, info, generation, zap.NewNop())
			if len(h.s11.csrCalls) != 0 || h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) {
				t.Fatal("stale exchange survived invalidation")
			}
		})
	}
}

func TestInitialESMInformationResponseTimerRaceHasOneCSR(t *testing.T) {
	for i := 0; i < 20; i++ {
		h := initialInformationHarness(t, true)
		consumeInitialInformationRequest(t, h)
		info := h.ue.InitialESMInformation
		generation := info.TimerGeneration
		done := make(chan struct{}, 2)
		go func() {
			h.srv.onInitialAttachESMInformationTimeout(h.ue, info, generation, zap.NewNop())
			done <- struct{}{}
		}()
		go func() {
			_ = h.srv.processNAS(h.ue, minimalIntegrityOnlyPDU(h.ue.KNASint, h.ue.IntAlg, 1, initialInformationResponse(7, nil, "")))
			done <- struct{}{}
		}()
		<-done
		<-done
		if len(h.s11.csrCalls) != 1 {
			t.Fatalf("race produced %d CSRs", len(h.s11.csrCalls))
		}
		h.srv.onInitialAttachESMInformationTimeout(h.ue, info, generation, zap.NewNop())
		if len(h.s11.csrCalls) != 1 || h.ue.HasTimer(uecontext.TimerT3489) {
			t.Fatal("runnable stale timer survived response")
		}
	}
}

func TestInitialESMInformationFIFOFailureDoesNotConsumeNASCount(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	info := h.ue.InitialESMInformation
	before := uint32(h.ue.DLNASCount)
	writer := &rejectingBatchOrderedWriter{}
	if !h.srv.installAssociationTransport(h.ue.ENBGlobalID, h.ue.S1AssociationEpoch, make(chan []byte, 4), writer) {
		t.Fatal("install rejecting FIFO")
	}
	h.srv.onInitialAttachESMInformationTimeout(h.ue, info, info.TimerGeneration, zap.NewNop())
	if uint32(h.ue.DLNASCount) != before || len(h.s11.csrCalls) != 0 || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("rejected egress advanced NAS/CSR or left timer")
	}
	if _, ok := h.srv.ueManager.GetByMMEID(h.ue.MMEUES1APID); ok {
		t.Fatal("failed egress left Attach owner")
	}
}

func TestInitialESMInformationIncompleteSelectedAPNAborts(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	h.ue.Lock()
	cfg := h.ue.SubscriberAPNConfigs["ims"]
	cfg.QCI = 0
	h.ue.SubscriberAPNConfigs["ims"] = cfg
	h.ue.Unlock()
	if err := sendInitialInformationResponse(t, h, 1, initialInformationResponse(7, nil, "ims")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 0 || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("incomplete selected APN created CSR or timer")
	}
	if _, ok := h.srv.ueManager.GetByMMEID(h.ue.MMEUES1APID); ok {
		t.Fatal("incomplete selected APN left Attach indexed")
	}
}

func TestInitialESMInformationMalformedResponseDoesNotDumpPCO(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	core, logs := observer.New(zap.InfoLevel)
	h.srv.log = zap.New(core)
	if err := sendInitialInformationResponse(t, h, 1, []byte{0x02, 7, esm.MsgESMInformationResponse, 0x27, 0x03, 0x80}); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 0 || h.ue.InitialESMInformation == nil || !h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("malformed response changed initial Attach")
	}
	if logs.Len() != 1 || logs.All()[0].Message != "s1ap: malformed initial Attach ESM Information Response" {
		t.Fatalf("unexpected log events: %d", logs.Len())
	}
	for _, entry := range logs.All() {
		for key := range entry.ContextMap() {
			if key == "plain_nas_hex" || key == "pco_hex" || key == "nas_hex" {
				t.Fatal("malformed initial response leaked raw protocol data")
			}
		}
	}
}

func TestInitialESMInformationFirstResponseWinsAfterEgressBeforeArm(t *testing.T) {
	accepted := false
	h := initialInformationHarness(t, true, func(srv *Server, ue *uecontext.Context) {
		srv.afterInitialESMInformationRequestSent = func(owner *uecontext.Context) {
			if err := srv.processNAS(owner, minimalIntegrityOnlyPDU(owner.KNASint, owner.IntAlg, 1, initialInformationResponse(7, nil, ""))); err != nil {
				t.Fatal(err)
			}
			accepted = true
		}
	})
	if !accepted || len(h.s11.csrCalls) != 1 || h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("first response lost in confirmed-egress/pre-arm interval")
	}
	consumeInitialInformationRequest(t, h)
}

func TestInitialESMInformationFirstResponseWinsBeforeRequestEgress(t *testing.T) {
	accepted := false
	h := initialInformationHarness(t, true, func(srv *Server, ue *uecontext.Context) {
		srv.afterAsyncUEOperationAdmitted = func(name string, owner *uecontext.Context, _ *uecontext.LifetimeLease) {
			if name != "protected-nas-egress" || accepted {
				return
			}
			accepted = true
			if err := srv.processNAS(owner, minimalIntegrityOnlyPDU(owner.KNASint, owner.IntAlg, 1, initialInformationResponse(7, nil, ""))); err != nil {
				t.Fatal(err)
			}
		}
	})
	if !accepted || len(h.s11.csrCalls) != 1 || h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("guarded request aborted an already claimed response")
	}
	if uint32(h.ue.DLNASCount) != 0 {
		t.Fatal("superseded request consumed downlink NAS count")
	}
	select {
	case <-h.out:
		t.Fatal("superseded request entered egress")
	default:
	}
}

func TestInitialESMInformationFirstResponseWinsDuringRetryEgress(t *testing.T) {
	h := initialInformationHarness(t, true)
	consumeInitialInformationRequest(t, h)
	info := h.ue.InitialESMInformation
	h.srv.afterInitialESMInformationRequestSent = func(owner *uecontext.Context) {
		if err := h.srv.processNAS(owner, minimalIntegrityOnlyPDU(owner.KNASint, owner.IntAlg, 1, initialInformationResponse(7, nil, ""))); err != nil {
			t.Fatal(err)
		}
	}
	h.srv.onInitialAttachESMInformationTimeout(h.ue, info, info.TimerGeneration, zap.NewNop())
	if len(h.s11.csrCalls) != 1 || h.ue.InitialESMInformation != nil || h.ue.HasTimer(uecontext.TimerT3489) {
		t.Fatal("first response lost during retry egress")
	}
	consumeInitialInformationRequest(t, h)
}

func TestInitialESMInformationObservedSamsungD1OnlyRequest(t *testing.T) {
	h := initialInformationHarness(t, true, func(_ *Server, ue *uecontext.Context) {
		// Metadata-only observed request: 02 01 d0 11 d1, no APN or PCO.
		ue.PDNRequest = []byte{0x02, 0x01, esm.MsgPDNConnectivityRequest, 0x11, 0xd1}
		ue.PDNRequestPTI = 1
		ue.PCO = nil
	})
	if len(h.s11.csrCalls) != 0 {
		t.Fatal("D1-only initial request sent empty CSR")
	}
	var raw []byte
	select {
	case raw = <-h.out:
	case <-time.After(time.Second):
		t.Fatal("missing protected Information Request")
	}
	protected := decodeDownlinkNASFromRawPDU(t, raw)
	if len(protected) < 6 || !bytes.Equal(protected[6:], []byte{0x02, 0x01, esm.MsgESMInformationRequest}) {
		t.Fatal("D1-only request did not preserve no-EBI/PTI1")
	}
	requestedDNS := []byte{0x80, 0x00, 0x0d, 0x00}
	if err := sendInitialInformationResponse(t, h, 1, initialInformationResponse(1, requestedDNS, "internet")); err != nil {
		t.Fatal(err)
	}
	if len(h.s11.csrCalls) != 1 || !bytes.Equal(h.s11.csrCalls[0].PCO, requestedDNS) {
		t.Fatal("secured response DNS request was not passed to initial CSR")
	}
}
