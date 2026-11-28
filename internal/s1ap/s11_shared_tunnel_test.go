// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

type sharedTunnelS11Capture struct {
	csrs chan gtpv2.CreateSessionRequest
	mbrs chan gtpv2.ModifyBearerRequest
	dsrs chan gtpv2.DeleteSessionRequest
}

func newSharedTunnelS11Capture() *sharedTunnelS11Capture {
	return &sharedTunnelS11Capture{
		csrs: make(chan gtpv2.CreateSessionRequest, 4),
		mbrs: make(chan gtpv2.ModifyBearerRequest, 4),
		dsrs: make(chan gtpv2.DeleteSessionRequest, 4),
	}
}

func (c *sharedTunnelS11Capture) SendCSR(_ uint32, req *gtpv2.CreateSessionRequest) error {
	copyReq := *req
	copyReq.LocalS11IP = append(net.IP(nil), req.LocalS11IP...)
	copyReq.PGWIP = append(net.IP(nil), req.PGWIP...)
	copyReq.PCO = append([]byte(nil), req.PCO...)
	c.csrs <- copyReq
	return nil
}
func (c *sharedTunnelS11Capture) SendOwnedCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest, register func(uint32) error) error {
	seq := uint32(len(c.csrs) + 1)
	if register != nil {
		if err := register(seq); err != nil {
			return err
		}
	}
	return c.SendCSR(mmeUEID, req)
}

func (c *sharedTunnelS11Capture) SendMBR(_ uint32, req *gtpv2.ModifyBearerRequest) error {
	copyReq := *req
	copyReq.Bearers = append([]gtpv2.ModifyBearer(nil), req.Bearers...)
	c.mbrs <- copyReq
	return nil
}

func (c *sharedTunnelS11Capture) SendDSR(_ uint32, req *gtpv2.DeleteSessionRequest) error {
	c.dsrs <- *req
	return nil
}
func (c *sharedTunnelS11Capture) SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if err := register(uint32(len(c.dsrs) + 1)); err != nil {
		return err
	}
	return c.SendDSR(mmeUEID, req)
}

func requireSharedTunnelCSR(t *testing.T, ch <-chan gtpv2.CreateSessionRequest) gtpv2.CreateSessionRequest {
	t.Helper()
	select {
	case req := <-ch:
		return req
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for Create Session Request")
		return gtpv2.CreateSessionRequest{}
	}
}

func TestAttachAdditionalPDNAndResumeShareOneS11Tunnel(t *testing.T) {
	capture := newSharedTunnelS11Capture()
	srv := newTestServer(capture)
	srv.nfCfg = config.NFConfig{
		MCC: "001", MNC: "03", MMEGI: 1, MMEC: 1,
		TAIList: []config.TAIItem{{MCC: "001", MNC: "03", TAC: 1}},
	}
	srv.s11LocalIP = net.ParseIP("198.51.100.153").To4()
	srv.pgwIP = net.ParseIP("198.51.100.152").To4()
	srv.gutiAlloc, _ = uecontext.NewGUTIAllocator("001", "03", 1, 1)

	const remoteAddr = "192.0.2.10:36412"
	enbMessages := registerTestENBWithChan(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	plmn, err := ies.EncodePLMN("001", "03")
	if err != nil {
		t.Fatalf("encode TAI PLMN: %v", err)
	}
	var taiPLMN [3]byte
	copy(taiPLMN[:], plmn)
	ue.Lock()
	ue.ENBS1APID = 77
	ue.SGWAddress = "198.51.100.146:2123"
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.AttachType = emm.AttachTypeEPSOnly
	ue.PDNRequestPTI = 1
	ue.TAI = &emm.TAI{PLMN: taiPLMN, TAC: 1}
	ue.ECGIECI = 0x05ee0000
	ue.KASME = make([]byte, 32)
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	mmeUEID := ue.MMEUES1APID

	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {
				ContextIdentifier: 1, ServiceSelection: "internet",
				PDNType: gtpv2.PDNTypeIPv4, QCI: 9, ARPPriority: 8,
				APNAMBRUp: 50_000, APNAMBRDown: 50_000,
			},
			"ims": {
				ContextIdentifier: 2, ServiceSelection: "ims",
				PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1,
				APNAMBRUp: 3_850_000, APNAMBRDown: 1_530_000,
			},
		},
		UEAMBRUp:   10_000_000,
		UEAMBRDown: 10_000_000,
	}

	srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)
	initialCSR := requireSharedTunnelCSR(t, capture.csrs)
	if initialCSR.LocalS11TEID == 0 {
		t.Fatal("initial CSR allocated zero MME S11 TEID")
	}
	if got := initialCSR.SGWC_TEID; got != 0 {
		t.Fatalf("initial CSR SGW-C header TEID got %#x, want zero", got)
	}
	initialWire, err := gtpv2.Decode(initialCSR.Encode(1))
	if err != nil {
		t.Fatalf("decode initial CSR: %v", err)
	}
	if initialWire.TEID != 0 {
		t.Fatalf("initial CSR wire header TEID got %#x, want zero", initialWire.TEID)
	}

	const sharedSGWCTEID = uint32(0x698c2b89)
	const sgwAddress = "198.51.100.146:2123"
	ue.Lock()
	ue.SGWAddress = sgwAddress
	ue.Unlock()
	srv.HandleCSRResult(mmeUEID, initialCSR.CorrelationID, decorateCreateSessionResponseForTest(&initialCSR, 1, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: 5,
		SGWC_TEID: sharedSGWCTEID, SGWC_IP: net.ParseIP("198.51.100.146").To4(),
		SGWU_TEID: 0x50000005, SGWU_IP: net.ParseIP("198.51.100.146").To4(),
		UEIPv4: net.ParseIP("198.51.100.140").To4(), PDNType: gtpv2.PDNTypeIPv4,
	}), nil)
	select {
	case <-enbMessages: // Initial Context Setup carrying Attach Accept.
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for attach Initial Context Setup")
	}

	ue.Lock()
	internet := ue.PDNs["internet"]
	if internet == nil {
		ue.Unlock()
		t.Fatal("default internet PDN missing after attach CSR response")
	}
	if internet.LocalS11TEID != initialCSR.LocalS11TEID {
		ue.Unlock()
		t.Fatalf("default PDN local S11 TEID got %#x, want %#x", internet.LocalS11TEID, initialCSR.LocalS11TEID)
	}
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.AttachStep = uecontext.AttachStepNone
	ue.ENBU_TEID = 0x70000005
	ue.ENBU_IP = net.ParseIP("192.0.2.20").To4()
	internet.ENBU_TEID = ue.ENBU_TEID
	internet.ENBU_IP = append(net.IP(nil), ue.ENBU_IP...)
	internet.NASAccepted = true
	internet.ERABEstablished = true
	internet.ModifyBearerAccepted = true
	internet.State = "active"
	ue.Unlock()

	if err := srv.handlePDNConnectivityRequest(ue, &esm.PDNConnectivityRequest{
		ProcedureTransactionID: 2,
		PDNType:                esm.PDNTypeIPv4v6,
		RequestType:            1,
		APN:                    "ims",
	}, srv.log); err != nil {
		t.Fatalf("handle IMS PDN Connectivity Request: %v", err)
	}
	imsCSR := requireSharedTunnelCSR(t, capture.csrs)
	if got, want := imsCSR.LocalS11TEID, initialCSR.LocalS11TEID; got != want {
		t.Fatalf("IMS CSR allocated a second MME S11 TEID: got %#x, want shared %#x", got, want)
	}
	if got, want := imsCSR.SGWC_TEID, sharedSGWCTEID; got != want {
		t.Fatalf("IMS CSR SGW-C header TEID got %#x, want existing %#x", got, want)
	}
	if got, want := imsCSR.SGWAddress, sgwAddress; got != want {
		t.Fatalf("IMS CSR SGW peer got %q, want established peer %q", got, want)
	}
	imsWire, err := gtpv2.Decode(imsCSR.Encode(2))
	if err != nil {
		t.Fatalf("decode IMS CSR: %v", err)
	}
	if got, want := imsWire.TEID, sharedSGWCTEID; got != want {
		t.Fatalf("IMS CSR wire header TEID got %#x, want %#x", got, want)
	}
	sender, err := gtpv2.DecodeFTEID(gtpv2.FindIE(imsWire.IEs, gtpv2.IETypeFTEID, gtpv2.FTEIDInstanceSender))
	if err != nil {
		t.Fatalf("decode IMS CSR Sender F-TEID: %v", err)
	}
	if got, want := sender.TEID, initialCSR.LocalS11TEID; got != want {
		t.Fatalf("IMS CSR Sender F-TEID got %#x, want shared %#x", got, want)
	}

	ue.Lock()
	ims := ue.PendingPDN
	if ims == nil {
		ue.Unlock()
		t.Fatal("IMS pending PDN missing")
	}
	if ims.LocalS11TEID != initialCSR.LocalS11TEID {
		ue.Unlock()
		t.Fatalf("pending IMS PDN local S11 TEID got %#x, want %#x", ims.LocalS11TEID, initialCSR.LocalS11TEID)
	}
	ims.SGWC_TEID = sharedSGWCTEID
	ims.SGWC_IP = net.ParseIP("198.51.100.146").To4()
	ims.SGWU_TEID = 0x50000006
	ims.SGWU_IP = net.ParseIP("198.51.100.146").To4()
	ims.ENBU_TEID = 0x70000006
	ims.ENBU_IP = net.ParseIP("192.0.2.20").To4()
	ims.UEIPv4 = net.ParseIP("198.51.100.141").To4()
	ims.NASAccepted = true
	ims.ERABEstablished = true
	ims.ModifyBearerAccepted = true
	ims.State = "active"
	ue.PDNs[ims.APN] = ims
	ue.PendingPDN = nil
	releasePendingPDNReservationLocked(ue, ims)
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	ue.Unlock()

	_, persisted := srv.buildRecoveryRecordsLocked(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	if persisted == nil || persisted.MMES11TEID != initialCSR.LocalS11TEID || persisted.SGWS11TEID != sharedSGWCTEID {
		t.Fatalf("persisted S11 tunnel got %+v, want MME=%#x SGW=%#x", persisted, initialCSR.LocalS11TEID, sharedSGWCTEID)
	}

	srv.handleServiceRequestReestablished(ue, srv.log)
	var mbr gtpv2.ModifyBearerRequest
	select {
	case mbr = <-capture.mbrs:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for resume Modify Bearer Request")
	}
	if got, want := mbr.SGWC_TEID, sharedSGWCTEID; got != want {
		t.Fatalf("resume MBR SGW-C TEID got %#x, want %#x", got, want)
	}
	gotEBIs := make([]uint8, 0, len(mbr.Bearers))
	for _, bearer := range mbr.Bearers {
		gotEBIs = append(gotEBIs, bearer.EBI)
	}
	if want := []uint8{5, 6}; !reflect.DeepEqual(gotEBIs, want) {
		t.Fatalf("resume MBR bearer EBIs got %v, want %v", gotEBIs, want)
	}
	select {
	case extra := <-capture.mbrs:
		t.Fatalf("unexpected second resume MBR on shared S11 tunnel: %+v", extra)
	default:
	}
}

func TestDeleteSecondaryPDNPreservesSharedDefaultS11Tunnel(t *testing.T) {
	capture := newSharedTunnelS11Capture()
	srv := newTestServer(capture)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435000954020"
	ue.APN = "internet"
	ue.DefaultEBI = 5
	ue.LocalS11TEID = 0x803de008
	ue.SGWAddress = "198.51.100.146:2123"
	ue.SGWC_TEID = 0x698c2b89
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN: "internet", DefaultEBI: 5, LocalS11TEID: 0x803de008,
			SGWAddress: "198.51.100.146:2123", SGWC_TEID: 0x698c2b89, State: "active",
		},
		"ims": {
			APN: "ims", DefaultEBI: 6, LocalS11TEID: 0x803de008,
			SGWAddress: "198.51.100.146:2123", SGWC_TEID: 0x698c2b89, State: "active",
		},
	}
	ue.Unlock()

	srv.sendDeleteSessionForPDN(ue, 6, srv.log)
	select {
	case req := <-capture.dsrs:
		if req.EBI != 6 || req.LocalS11TEID != 0x803de008 || req.SGWC_TEID != 0x698c2b89 {
			t.Fatalf("secondary DSR got %+v", req)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for secondary PDN DSR")
	}

	ue.Lock()
	defer ue.Unlock()
	if got, want := ue.SGWC_TEID, uint32(0x698c2b89); got != want {
		t.Fatalf("secondary delete cleared UE/default SGW-C TEID: got %#x, want %#x", got, want)
	}
	if got, want := ue.PDNs["internet"].SGWC_TEID, uint32(0x698c2b89); got != want {
		t.Fatalf("secondary delete changed internet SGW-C TEID: got %#x, want %#x", got, want)
	}
	if got := ue.PDNs["ims"].SGWC_TEID; got != 0 {
		t.Fatalf("secondary IMS SGW-C TEID got %#x, want cleared", got)
	}
}

func TestAdditionalPDNReusesRecoveredUES11Tunnel(t *testing.T) {
	ue := uecontext.NewContext(1)
	ue.Lock()
	ue.LocalS11TEID = 0x1000
	ue.SGWC_TEID = 0x2000
	ue.SGWAddress = "192.0.2.40:2123"
	localTEID, sgwcTEID, sgwAddr := ensureSharedS11TunnelLocked(ue)
	ue.Unlock()

	if got, want := localTEID, uint32(0x1000); got != want {
		t.Fatalf("recovered MME S11 TEID got %#x, want %#x", got, want)
	}
	if got, want := sgwcTEID, uint32(0x2000); got != want {
		t.Fatalf("recovered SGW-C TEID got %#x, want %#x", got, want)
	}
	if got, want := sgwAddr, "192.0.2.40:2123"; got != want {
		t.Fatalf("recovered SGW peer got %q, want %q", got, want)
	}
}
