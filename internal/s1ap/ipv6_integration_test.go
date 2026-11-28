// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// Exercise the real ULA/CSR/NAS integration, using synthetic subscriber and
// documentation transport addresses. Both subscriptions deliberately allow
// dual stack: IMS must remain IPv4 by service policy, independently of HSS.
type ipv6IntegrationS11 struct {
	capturingCSRS11
	dsrs []gtpv2.DeleteSessionRequest
}

func (c *ipv6IntegrationS11) SendDSR(_ uint32, req *gtpv2.DeleteSessionRequest) error {
	c.dsrs = append(c.dsrs, *req)
	return nil
}

func (c *ipv6IntegrationS11) SendOwnedDSR(id uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if register != nil {
		if err := register(uint32(len(c.dsrs) + 1)); err != nil {
			return err
		}
	}
	return c.SendDSR(id, req)
}

type ipv6IntegrationHarness struct {
	srv *Server
	ue  *uecontext.Context
	s11 *ipv6IntegrationS11
	out chan []byte
}

func newIPv6IntegrationAttach(t *testing.T, defaultAPN, imsAPN string, requested uint8) *ipv6IntegrationHarness {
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
	ue.Lock()
	ue.ENBS1APID = 80
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.AttachType = emm.AttachTypeEPSOnly
	ue.PDNRequestPTI = 1
	ue.PDNRequest = []byte{0x02, 0x01, esm.MsgPDNConnectivityRequest, requested<<4 | esm.RequestTypeInitial}
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 1}
	ue.KASME = make([]byte, 32)
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg, ue.EncAlg = 0, 0
	ue.Unlock()
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1, UEAMBRDown: 100_000_000, UEAMBRUp: 100_000_000,
		APNs: map[string]gateway.APNConfiguration{},
	}
	for _, service := range []struct {
		apn string
		qci uint8
	}{{"internet", 9}, {imsAPN, 5}} {
		id := uint32(2)
		if service.apn == defaultAPN {
			id = 1
		}
		profile.APNs[service.apn] = gateway.APNConfiguration{
			ContextIdentifier: id, ServiceSelection: service.apn,
			PDNTypePolicy: 2, PDNType: gtpv2.PDNTypeIPv4v6,
			QCI: service.qci, ARPPriority: 8,
			APNAMBRDown: 50_000_000, APNAMBRUp: 50_000_000,
		}
	}
	srv.HandleULAResultWithSubscriberProfile(ue.MMEUES1APID, "15555550101", profile, nil)
	return &ipv6IntegrationHarness{srv: srv, ue: ue, s11: capture, out: out}
}

func (h *ipv6IntegrationHarness) respond(t *testing.T, index int, family, cause uint8) {
	t.Helper()
	if len(h.s11.csrCalls) <= index {
		t.Fatalf("CSR count = %d, need index %d", len(h.s11.csrCalls), index)
	}
	req := &h.s11.csrCalls[index]
	resp := &gtpv2.CreateSessionResponse{
		Cause: cause, PDNType: family, EBI: req.DefaultEBI,
		SGWC_TEID: 0x1001, SGWC_IP: net.ParseIP("192.0.2.1").To4(),
		SGWU_TEID: 0x2000 + uint32(req.DefaultEBI), SGWU_IP: net.ParseIP("192.0.2.2").To4(),
		PCO: []byte{0x80, 0x00, 0x0d, 0x04, 192, 0, 2, 53},
	}
	if family == gtpv2.PDNTypeIPv4 || family == gtpv2.PDNTypeIPv4v6 {
		resp.UEIPv4 = net.ParseIP("198.51.100.138").To4()
	}
	if family == gtpv2.PDNTypeIPv6 || family == gtpv2.PDNTypeIPv4v6 {
		resp.UEIPv6 = net.ParseIP("2001:db8:cafe:1001:11:2233:4455:6677").To16()
		resp.IPv6PrefixLength = 64
	}
	h.srv.HandleCSRResult(h.ue.MMEUES1APID, req.CorrelationID,
		decorateCreateSessionResponseForTest(req, uint32(index+1), resp), nil)
}

func (h *ipv6IntegrationHarness) initialNAS(t *testing.T) []byte {
	t.Helper()
	msg := readCapturedPDU(t, h.out)
	protected := decodeNASPDUFromInitialContextSetup(t, msg)
	if len(protected) < 8 {
		t.Fatalf("short protected Attach Accept: %x", protected)
	}
	return decodeAttachAcceptESMContainer(t, protected[6:])
}

func (h *ipv6IntegrationHarness) secondaryNAS(t *testing.T) []byte {
	t.Helper()
	select {
	case raw := <-h.out:
		setup := decodeERABSetupRequest(t, raw)
		if len(setup.Items) != 1 || len(setup.Items[0].NASPDU) < 7 {
			t.Fatalf("unexpected secondary bearer setup: %+v", setup)
		}
		return setup.Items[0].NASPDU[6:]
	case <-time.After(200 * time.Millisecond):
		t.Fatal("no secondary E-RAB/NAS activation")
	}
	return nil
}

func (h *ipv6IntegrationHarness) registered(t *testing.T) {
	t.Helper()
	h.ue.Lock()
	defer h.ue.Unlock()
	h.ue.StopAllTimers()
	h.ue.SetEMMState(emm.StateRegistered)
	h.ue.SetECMState(emm.ECMConnected)
	h.ue.AttachStep = uecontext.AttachStepNone
	primary := h.ue.PDNs[h.ue.APN]
	if primary == nil {
		t.Fatal("initial session not published")
	}
	primary.State = "active"
	primary.NASAccepted, primary.ERABEstablished, primary.ModifyBearerAccepted = true, true, true
}

func assertIPv6IntegrationNAS(t *testing.T, plain []byte, family, cause, qci uint8) {
	t.Helper()
	decoded, err := esm.DecodeActivateDefaultEPSBearerContextRequest(plain)
	if err != nil {
		t.Fatalf("decode activation: %v (NAS %x)", err, plain)
	}
	if decoded.PDNType != family || decoded.ESMCause != cause || decoded.QCI != qci {
		t.Fatalf("NAS type/cause/QCI = %d/%d/%d, want %d/%d/%d", decoded.PDNType, decoded.ESMCause, decoded.QCI, family, cause, qci)
	}
	// Independent TS 24.301 vectors ensure the IPv6 prefix or prefix-length
	// octet cannot accidentally leak into NAS: only the final eight IID bytes.
	var want []byte
	switch family {
	case esm.PDNTypeIPv4:
		want = []byte{0x05, 0x01, 0xc6, 0x33, 0x64, 0x8a}
	case esm.PDNTypeIPv6:
		want = []byte{0x09, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	case esm.PDNTypeIPv4v6:
		want = []byte{0x0d, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0xc6, 0x33, 0x64, 0x8a}
	}
	offset := 4 + int(plain[3]) // EPS QoS LV, after the three-byte ESM header.
	if offset >= len(plain) {
		t.Fatalf("missing APN: %x", plain)
	}
	offset += 1 + int(plain[offset])
	if offset >= len(plain) || offset+1+int(plain[offset]) > len(plain) {
		t.Fatalf("missing/truncated PDN Address LV: %x", plain)
	}
	got := plain[offset : offset+1+int(plain[offset])]
	if !bytes.Equal(got, want) {
		t.Fatalf("PDN Address LV = %x, want %x", got, want)
	}
	if !bytes.Equal(decoded.PCO, []byte{0x80, 0x00, 0x0d, 0x04, 192, 0, 2, 53}) {
		t.Fatalf("PGW PCO changed: %x", decoded.PCO)
	}
}

func TestIPv6InitialAttachNegotiatesUEFamilies(t *testing.T) {
	for _, family := range []uint8{esm.PDNTypeIPv4, esm.PDNTypeIPv6, esm.PDNTypeIPv4v6} {
		t.Run(fmt.Sprintf("family-%d", family), func(t *testing.T) {
			h := newIPv6IntegrationAttach(t, "internet", "ims", family)
			if len(h.s11.csrCalls) != 1 || h.s11.csrCalls[0].PDNType != family {
				t.Fatalf("dual subscription changed requested CSR family: %+v", h.s11.csrCalls)
			}
			h.respond(t, 0, family, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.initialNAS(t), family, 0, 9)
			h.ue.Lock()
			defer h.ue.Unlock()
			pdn := h.ue.PDNs["internet"]
			if pdn == nil || pdn.NetworkPDNType != family || h.ue.NetworkPDNType != family {
				t.Fatalf("network-selected family missing from UE/default PDN: %+v", pdn)
			}
			if family != esm.PDNTypeIPv4 && (!pdn.UEIPv6.Equal(net.ParseIP("2001:db8:cafe:1001:11:2233:4455:6677")) || pdn.IPv6PrefixLength != 64 || !h.ue.UEIPv6.Equal(pdn.UEIPv6)) {
				t.Fatalf("assigned IPv6 prefix lost: %+v", pdn)
			}
		})
	}
}

func TestIPv6SecondaryInternetNegotiatesUEFamilies(t *testing.T) {
	for _, family := range []uint8{esm.PDNTypeIPv4, esm.PDNTypeIPv6, esm.PDNTypeIPv4v6} {
		t.Run(fmt.Sprintf("family-%d", family), func(t *testing.T) {
			h := newIPv6IntegrationAttach(t, "ims", "ims", esm.PDNTypeIPv4v6)
			if len(h.s11.csrCalls) != 1 || h.s11.csrCalls[0].PDNType != esm.PDNTypeIPv4 {
				t.Fatalf("initial IMS CSR not IPv4: %+v", h.s11.csrCalls)
			}
			h.respond(t, 0, esm.PDNTypeIPv4, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.initialNAS(t), esm.PDNTypeIPv4, esm.ESMCausePDNTypeIPv4OnlyAllowed, 5)
			h.registered(t)
			if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 2, PDNType: family, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if len(h.s11.csrCalls) != 2 || h.s11.csrCalls[1].PDNType != family {
				t.Fatalf("secondary CSR changed requested family: %+v", h.s11.csrCalls)
			}
			h.respond(t, 1, family, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.secondaryNAS(t), family, 0, 9)
			h.ue.Lock()
			defer h.ue.Unlock()
			internet, ims := h.ue.PDNs["internet"], h.ue.PDNs["ims"]
			if internet == nil || internet.NetworkPDNType != family || ims.NetworkPDNType != esm.PDNTypeIPv4 || ims.UEIPv6 != nil || h.ue.UEIPv6 != nil {
				t.Fatalf("secondary family corrupted IPv4 IMS primary: internet=%+v ims=%+v", internet, ims)
			}
		})
	}
}

func TestIPv6InternetAndIPv4IMSRemainIndependent(t *testing.T) {
	for _, imsAPN := range []string{"ims", "IMS.mnc001.mcc001.gprs"} {
		t.Run(imsAPN, func(t *testing.T) {
			h := newIPv6IntegrationAttach(t, "internet", imsAPN, esm.PDNTypeIPv4v6)
			h.respond(t, 0, esm.PDNTypeIPv4v6, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.initialNAS(t), esm.PDNTypeIPv4v6, 0, 9)
			h.registered(t)
			if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{APN: imsAPN, ProcedureTransactionID: 2, PDNType: esm.PDNTypeIPv4v6, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if len(h.s11.csrCalls) != 2 || h.s11.csrCalls[1].PDNType != esm.PDNTypeIPv4 || h.s11.csrCalls[1].BearerQCI != 5 {
				t.Fatalf("dual HSS subscription escaped IPv4 IMS guard: %+v", h.s11.csrCalls)
			}
			h.respond(t, 1, esm.PDNTypeIPv4, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.secondaryNAS(t), esm.PDNTypeIPv4, esm.ESMCausePDNTypeIPv4OnlyAllowed, 5)
			h.ue.Lock()
			defer h.ue.Unlock()
			internet, ims := h.ue.PDNs["internet"], h.ue.PDNs[imsAPN]
			if internet == nil || ims == nil || internet.NetworkPDNType != esm.PDNTypeIPv4v6 || internet.UEIPv6 == nil || h.ue.NetworkPDNType != esm.PDNTypeIPv4v6 || !h.ue.UEIPv6.Equal(internet.UEIPv6) || ims.NetworkPDNType != esm.PDNTypeIPv4 || ims.UEIPv6 != nil || ims.SubscribedPDNTypePolicy != 0 {
				t.Fatalf("mixed sessions not independent: internet=%+v ims=%+v", internet, ims)
			}
		})
	}
}

func TestIPv6NetworkFallbackCauseReachesNAS(t *testing.T) {
	for _, secondary := range []bool{false, true} {
		for _, tc := range []struct {
			family, gtpCause, esmCause uint8
		}{
			{esm.PDNTypeIPv4, gtpv2.CauseNewPDNTypeDueToNetworkPref, esm.ESMCausePDNTypeIPv4OnlyAllowed},
			{esm.PDNTypeIPv6, gtpv2.CauseNewPDNTypeDueToNetworkPref, esm.ESMCausePDNTypeIPv6OnlyAllowed},
			{esm.PDNTypeIPv4, gtpv2.CauseNewPDNTypeDueToSingleAddr, esm.ESMCauseSingleAddressBearerOnly},
			{esm.PDNTypeIPv6, gtpv2.CauseNewPDNTypeDueToSingleAddr, esm.ESMCauseSingleAddressBearerOnly},
		} {
			t.Run(fmt.Sprintf("secondary-%t/family-%d/gtp-%d", secondary, tc.family, tc.gtpCause), func(t *testing.T) {
				primary := "internet"
				if secondary {
					primary = "ims"
				}
				h := newIPv6IntegrationAttach(t, primary, "ims", esm.PDNTypeIPv4v6)
				index := 0
				if secondary {
					h.respond(t, 0, esm.PDNTypeIPv4, gtpv2.CauseRequestAccepted)
					_ = h.initialNAS(t)
					h.registered(t)
					if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{APN: "internet", ProcedureTransactionID: 2, PDNType: esm.PDNTypeIPv4v6, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
						t.Fatal(err)
					}
					index = 1
				}
				h.respond(t, index, tc.family, tc.gtpCause)
				var plain []byte
				if secondary {
					plain = h.secondaryNAS(t)
				} else {
					plain = h.initialNAS(t)
				}
				assertIPv6IntegrationNAS(t, plain, tc.family, tc.esmCause, 9)
			})
		}
	}
}

func TestIPv6DeferredESMInformationPreservesRequestedFamily(t *testing.T) {
	for _, tc := range []struct {
		apn                string
		requested, granted uint8
		cause, qci         uint8
	}{
		{"internet", esm.PDNTypeIPv6, esm.PDNTypeIPv6, 0, 9},
		{"ims", esm.PDNTypeIPv4v6, esm.PDNTypeIPv4, esm.ESMCausePDNTypeIPv4OnlyAllowed, 5},
	} {
		t.Run(tc.apn, func(t *testing.T) {
			primary, primaryFamily := "ims", uint8(esm.PDNTypeIPv4)
			if tc.apn == "ims" {
				primary, primaryFamily = "internet", esm.PDNTypeIPv4v6
			}
			h := newIPv6IntegrationAttach(t, primary, "ims", esm.PDNTypeIPv4v6)
			h.respond(t, 0, primaryFamily, gtpv2.CauseRequestAccepted)
			_ = h.initialNAS(t)
			h.registered(t)
			if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{
				ProcedureTransactionID: 2, PDNType: tc.requested,
				RequestType: esm.RequestTypeInitial, ESMInformationRequired: true,
			}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if len(h.s11.csrCalls) != 1 {
				t.Fatal("CSR sent before ESM Information Response")
			}
			select {
			case raw := <-h.out:
				protected := decodeDownlinkNASFromRawPDU(t, raw)
				if len(protected) < 9 || protected[8] != esm.MsgESMInformationRequest {
					t.Fatalf("expected ESM Information Request: %x", protected)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("no ESM Information Request")
			}
			if err := h.srv.handleESMInformationResponse(h.ue, &esm.ESMInformationResponse{ProcedureTransactionID: 2, APN: tc.apn}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if len(h.s11.csrCalls) != 2 || h.s11.csrCalls[1].PDNType != tc.granted {
				t.Fatalf("deferred request lost its PDN family: %+v", h.s11.csrCalls)
			}
			h.respond(t, 1, tc.granted, gtpv2.CauseRequestAccepted)
			assertIPv6IntegrationNAS(t, h.secondaryNAS(t), tc.granted, tc.cause, tc.qci)
		})
	}
}

func TestIPv6IMSSingleFamilyRequestRejectedBeforeCSR(t *testing.T) {
	t.Run("initial", func(t *testing.T) {
		h := newIPv6IntegrationAttach(t, "ims", "ims", esm.PDNTypeIPv6)
		if len(h.s11.csrCalls) != 0 {
			t.Fatalf("IPv6-only IMS request reached SGW: %+v", h.s11.csrCalls)
		}
		select {
		case raw := <-h.out:
			plain := decodeDownlinkNASFromRawPDU(t, raw)
			if len(plain) < 3 || plain[1] != emm.MsgAttachReject || !bytes.Contains(plain, []byte{0x02, 0x01, esm.MsgPDNConnectivityReject, esm.ESMCausePDNTypeIPv4OnlyAllowed}) {
				t.Fatalf("wrong initial IMS family rejection: %x", plain)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("no IMS Attach Reject")
		}
	})
	t.Run("secondary", func(t *testing.T) {
		h := newIPv6IntegrationAttach(t, "internet", "ims", esm.PDNTypeIPv4v6)
		h.respond(t, 0, esm.PDNTypeIPv4v6, gtpv2.CauseRequestAccepted)
		_ = h.initialNAS(t)
		h.registered(t)
		if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{APN: "ims", ProcedureTransactionID: 2, PDNType: esm.PDNTypeIPv6, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		if len(h.s11.csrCalls) != 1 {
			t.Fatalf("IPv6-only secondary IMS request reached SGW: %+v", h.s11.csrCalls)
		}
		select {
		case raw := <-h.out:
			protected := decodeDownlinkNASFromRawPDU(t, raw)
			if len(protected) < 10 || !bytes.Equal(protected[6:], []byte{0x02, 0x02, esm.MsgPDNConnectivityReject, esm.ESMCausePDNTypeIPv4OnlyAllowed}) {
				t.Fatalf("wrong secondary IMS family rejection: %x", protected)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("no IMS PDN Reject")
		}
		h.ue.Lock()
		defer h.ue.Unlock()
		if h.ue.PendingPDN != nil || len(h.ue.EBIReservations) != 0 {
			t.Fatalf("rejected IMS request retained reservations: pending=%+v reservations=%+v", h.ue.PendingPDN, h.ue.EBIReservations)
		}
	})
}

func TestIPv6UnexpectedIMSPAARejectedAndCleaned(t *testing.T) {
	for _, family := range []uint8{esm.PDNTypeIPv6, esm.PDNTypeIPv4v6} {
		t.Run(fmt.Sprintf("family-%d", family), func(t *testing.T) {
			h := newIPv6IntegrationAttach(t, "internet", "ims", esm.PDNTypeIPv4v6)
			h.respond(t, 0, esm.PDNTypeIPv4v6, gtpv2.CauseRequestAccepted)
			_ = h.initialNAS(t)
			h.registered(t)
			if err := h.srv.handlePDNConnectivityRequest(h.ue, &esm.PDNConnectivityRequest{APN: "ims", ProcedureTransactionID: 2, PDNType: esm.PDNTypeIPv4v6, RequestType: esm.RequestTypeInitial}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			h.respond(t, 1, family, gtpv2.CauseRequestAccepted)
			select {
			case raw := <-h.out:
				protected := decodeDownlinkNASFromRawPDU(t, raw)
				if len(protected) < 10 || protected[8] != esm.MsgPDNConnectivityReject {
					t.Fatalf("IPv6 IMS allocation was not rejected: %x", protected)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("no invalid IMS PAA rejection")
			}
			if len(h.s11.dsrs) != 1 || h.s11.dsrs[0].EBI != h.s11.csrCalls[1].DefaultEBI || h.s11.dsrs[0].SGWC_TEID != 0x1001 {
				t.Fatalf("invalid accepted IMS allocation not cleaned: %+v", h.s11.dsrs)
			}
			h.ue.Lock()
			defer h.ue.Unlock()
			ims := h.ue.PDNs["ims"]
			if ims != nil && (ims.NASAccepted || ims.UEIPv6 != nil || ims.State == "active") {
				t.Fatalf("invalid IMS IPv6 address published: %+v", ims)
			}
			if h.ue.PDNs["internet"].NetworkPDNType != esm.PDNTypeIPv4v6 {
				t.Fatal("invalid IMS allocation changed Internet session")
			}
		})
	}
}

func TestIPv6UnexpectedInitialIMSPAARejectedAndCleaned(t *testing.T) {
	for _, family := range []uint8{esm.PDNTypeIPv6, esm.PDNTypeIPv4v6} {
		t.Run(fmt.Sprintf("family-%d", family), func(t *testing.T) {
			h := newIPv6IntegrationAttach(t, "ims", "ims", esm.PDNTypeIPv4v6)
			if len(h.s11.csrCalls) != 1 || h.s11.csrCalls[0].PDNType != esm.PDNTypeIPv4 {
				t.Fatalf("initial IMS request escaped IPv4 policy: %+v", h.s11.csrCalls)
			}
			h.respond(t, 0, family, gtpv2.CauseRequestAccepted)
			select {
			case raw := <-h.out:
				plain := decodeDownlinkNASFromRawPDU(t, raw)
				if len(plain) < 3 || plain[1] != emm.MsgAttachReject {
					t.Fatalf("unexpected initial IMS PAA was activated: %x", plain)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("no invalid initial IMS PAA rejection")
			}
			if len(h.s11.dsrs) != 1 || h.s11.dsrs[0].EBI != 5 || h.s11.dsrs[0].SGWC_TEID != 0x1001 {
				t.Fatalf("invalid initial IMS allocation not cleaned: %+v", h.s11.dsrs)
			}
			if _, exists := h.srv.ueManager.GetByMMEID(h.ue.MMEUES1APID); exists {
				t.Fatal("invalid initial IMS allocation left attached UE context")
			}
		})
	}
}
