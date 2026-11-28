// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/peertracker"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

const syntheticIMSOne = "001010000000214"
const syntheticIMSTwo = "001010000123214"

func replaceIMSGate(t *testing.T, path, material string) {
	t.Helper()
	temporary := path + ".next"
	if err := os.WriteFile(temporary, []byte(material), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporary, path); err != nil {
		t.Fatal(err)
	}
}

func writeIMSGate(t *testing.T, material string) string {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("root-owned policy fixture requires Linux root")
	}
	path := filepath.Join(t.TempDir(), "ims-policy.json")
	replaceIMSGate(t, path, material)
	file, ok := openIMSPolicy(path)
	if !ok {
		t.Skip("test TMPDIR ancestry is not root-owned and non-writable")
	}
	file.Close()
	return path
}

func TestIMSIPv6PolicyParsingAndPCO(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"version":1,"mode":"disabled"}`, false},
		{`{"version":1,"mode":"cohort","imsis":["001010000000214","001010000123214"]}`, true},
		{`{"version":1,"mode":"cohort","imsis":["001010000123214"]}`, false},
		{`{"version":1,"mode":"cohort","imsis":["001010000000214","214"]}`, false},
		{`{"version":1,"mode":"cohort","imsis":["001010000000214","001010000000214"]}`, false},
		{`{"version":1,"mode":"hss"}`, true},
		{`{"version":1,"mode":"hss","imsis":["001010000000214"]}`, false},
		{`{"version":1,"mode":"disabled","mode":"hss"}`, false},
		{`{"version":2,"mode":"hss"}`, false},
		{`{"version":1,"mode":"hss","unexpected":true}`, false},
		{`null`, false},
		{`{"version":1,"mode":"hss"} {}`, false},
	} {
		if got := parseIMSPolicy([]byte(tc.raw), syntheticIMSOne); got != tc.want {
			t.Fatalf("policy %s: got %v want %v", tc.raw, got, tc.want)
		}
	}
	for _, tc := range []struct {
		pco  []byte
		want bool
	}{
		{[]byte{0x80, 0, 12, 0, 0, 1, 0}, true},
		{[]byte{0x80, 0, 12, 0}, false},
		{[]byte{0x80, 0, 1, 1, 0}, false},
		{[]byte{0x80, 0, 1, 0, 0, 1, 0}, false},
		{[]byte{0x80, 0, 1, 0, 0, 2}, false},
	} {
		if got := requestsIPv6PCSCF(tc.pco); got != tc.want {
			t.Fatalf("PCO %x: got %v want %v", tc.pco, got, tc.want)
		}
	}
}

func TestIMSIPv6RuntimeGateAndIPv4Fallback(t *testing.T) {
	path := writeIMSGate(t, `{"version":1,"mode":"cohort","imsis":["001010000000214"]}`)
	srv := &Server{nasCfg: config.NASConfig{IMSIPv6PolicyFile: path}}
	ueV6 := []byte{0x80, 0, 12, 0, 0, 1, 0}
	for _, tc := range []struct {
		label, imsi, apn                   string
		roaming                            bool
		qci, policy, configured, req, want uint8
		pco                                []byte
	}{
		{"eligible", syntheticIMSOne, "ims", false, 5, 2, 3, 3, 3, ueV6},
		{"same IMSI suffix", syntheticIMSTwo, "ims", false, 5, 2, 3, 3, 1, ueV6},
		{"HSS says IPv4", syntheticIMSOne, "ims", false, 5, 0, 1, 3, 1, ueV6},
		{"unavailable capability", syntheticIMSOne, "ims", false, 5, 2, 3, 3, 1, nil},
		{"IPv4 preferred", syntheticIMSOne, "ims", false, 5, 2, 3, 1, 1, ueV6},
		{"IPv6 only", syntheticIMSOne, "ims", false, 5, 2, 3, 2, 0, ueV6},
		{"roaming", syntheticIMSOne, "ims", true, 5, 2, 3, 3, 1, ueV6},
		{"alternate QCI", syntheticIMSOne, "ims", false, 2, 2, 3, 3, 1, ueV6},
		{"alternate APN", syntheticIMSOne, "ims.host", false, 5, 2, 3, 3, 1, ueV6},
		{"Internet independent", syntheticIMSOne, "internet", false, 9, 2, 3, 3, 3, ueV6},
	} {
		family, _, _ := srv.selectServicePDNTypeForSubscriber(tc.imsi, tc.apn, tc.roaming, tc.qci, tc.policy, tc.configured, tc.req, tc.pco)
		if family != tc.want {
			t.Fatalf("%s: got PDN type %d want %d", tc.label, family, tc.want)
		}
	}
	replaceIMSGate(t, path, `{"version":1,"mode":"hss"}`)
	family, _, _ := srv.selectServicePDNTypeForSubscriber(syntheticIMSTwo, "ims", false, 5, 2, 3, 3, ueV6)
	if family != 3 {
		t.Fatal("trusted newly provisioned HSS IMS grant blocked")
	}
	replaceIMSGate(t, path, `{"version":1,"mode":"disabled"}`)
	family, _, _ = srv.selectServicePDNTypeForSubscriber(syntheticIMSOne, "ims", false, 5, 2, 3, 3, ueV6)
	if family != 1 {
		t.Fatal("runtime off switch did not restore IPv4 for a new PDN")
	}

	pdn := &uecontext.PDNContext{APN: "ims", QCI: 5, PDNType: 3, IMSIPv6Allowed: true}
	dual := &gtpv2.CreateSessionResponse{PDNType: 3, UEIPv4: net.ParseIP("192.0.2.44"), UEIPv6: net.ParseIP("2001:db8:100::103"), IPv6PrefixLength: 64}
	downgrade := &gtpv2.CreateSessionResponse{PDNType: 1, UEIPv4: dual.UEIPv4}
	if got, err := assignedPendingPDNAddress(pdn, dual); err != nil || got.PDNType != 3 {
		t.Fatalf("in-flight admitted IPv6 rejected after runtime disable: %v", err)
	}
	if got, err := assignedPendingPDNAddress(pdn, downgrade); err != nil || got.PDNType != 1 {
		t.Fatalf("SGW IPv4 fallback rejected: %v", err)
	}
	pdn.NetworkPDNType, pdn.UEIPv4, pdn.UEIPv6 = 3, dual.UEIPv4, dual.UEIPv6
	if voiceBearerRequiresIPv4ForPDN(pdn, 1) || !voiceBearerRequiresIPv4ForPDN(pdn, 2) {
		t.Fatal("runtime update changed admitted audio or protected video policy")
	}
	pdn.IMSIPv6Allowed = false
	if _, err := assignedPendingPDNAddress(pdn, dual); err == nil || !voiceBearerRequiresIPv4ForPDN(pdn, 1) {
		t.Fatal("unadmitted dual PAA or QCI1 accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Fatal(err)
	}
	if imsIPv6PolicyAllows(path, syntheticIMSOne) {
		t.Fatal("symlink changed trusted IMS policy")
	}
	replaceIMSGate(t, path, `{"version":1,"mode":"hss"}`)
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if imsIPv6PolicyAllows(path, syntheticIMSOne) {
		t.Fatal("writable policy unexpectedly authorized IMS")
	}
}

func TestIMSIPv6ProductionConnectivityRequestUsesSharedDualProfile(t *testing.T) {
	const selected = "001010000000214"
	for _, tc := range []struct {
		imsi string
		want uint8
	}{{selected, 3}, {"001010000123214", 1}} {
		mock := &capturingCSRS11{}
		srv := newTestServer(mock)
		srv.nasCfg.IMSIPv6PolicyFile = writeIMSGate(t, `{"version":1,"mode":"cohort","imsis":["001010000000214"]}`)
		ue := srv.ueManager.Allocate()
		ue.Lock()
		ue.IMSI = tc.imsi
		ue.APN = "internet"
		ue.SGWAddress = "192.0.2.20:2123"
		ue.SubscriberAPNs = []string{"ims"}
		ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{"ims": {
			ServiceSelection: "ims", PDNType: 3, PDNTypePolicy: 2, QCI: 5, ARPPriority: 1,
			APNAMBRUp: 3_850_000, APNAMBRDown: 1_530_000,
		}}
		ue.Unlock()
		pco, _ := hex.DecodeString("80000c00000100")
		payload := []byte{
			0x02, 0x02, esm.MsgPDNConnectivityRequest, 0x31, 0x28, 0x04, 0x03, 'i', 'm', 's',
			0x27, byte(len(pco)),
		}
		if err := srv.processESM(ue, &nas.DecodeResult{Plain: append(payload, pco...)}, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		if len(mock.csrCalls) != 1 {
			t.Fatalf("expected exactly one Create Session, got %d", len(mock.csrCalls))
		}
		csr := mock.csrCalls[0]
		if csr.PDNType != tc.want || csr.BearerQCI != 5 || !bytes.Equal(csr.PCO, pco) {
			t.Fatalf("expected exact PCO and family %d with QCI5, got %d and %d", tc.want, csr.PDNType, csr.BearerQCI)
		}
	}
}

func TestIMSIPv6ProductionS1APDefaultBearerCarriesBothPCSCFOptions(t *testing.T) {
	const imsi = "001010000000214"
	srv := newTestServer(&mockS11{})
	srv.nfCfg.MCC, srv.nfCfg.MNC = "001", "01"
	srv.enbTracker = peertracker.New()
	const enb = "192.0.2.22:36412"
	wire := registerTestENBWithChan(srv, enb)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = imsi
	ue.ENBGlobalID = enb
	ue.ENBS1APID = 225
	ue.ECMState = emm.ECMConnected
	ue.UEAMBRDown = 100_000_000
	ue.UEAMBRUp = 100_000_000
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.PendingPDN = &uecontext.PDNContext{
		APN: "ims", ProcedureTransactionID: 2, RequestedPDNType: 3, IMSIPv6Allowed: true,
		SubscribedPDNType: 3, SubscribedPDNTypePolicy: 2, PDNType: 3,
		DefaultEBI: 6, QCI: 5, ARPPriority: 1, APNAMBRUp: 3_850_000, APNAMBRDown: 1_530_000,
		State: "csr-sent", SGWAddress: "192.0.2.20:2123", LocalS11TEID: 0x70000006,
	}
	ue.Unlock()
	markConnectedS1BindingForTest(ue)
	pco, _ := hex.DecodeString("80000c040a00a60300011020010db8010000000000000000000104")
	v6 := net.ParseIP("2001:db8:100::103")
	v4 := net.ParseIP("198.51.100.143")
	srv.handlePendingPDNCSRResult(ue, &gtpv2.CreateSessionResponse{
		Cause: gtpv2.CauseRequestAccepted, EBI: 6, SGWC_TEID: 0x698c2b89, SGWC_IP: net.ParseIP("192.0.2.20"),
		SGWU_TEID: 0x9942c914, SGWU_IP: net.ParseIP("192.0.2.20"),
		UEIPv4: v4, UEIPv6: v6, IPv6PrefixLength: 64, PDNType: 3, PCO: pco,
	}, nil, zap.NewNop())
	select {
	case raw := <-wire:
		req := decodeERABSetupRequest(t, raw)
		if len(req.Items) != 1 || req.Items[0].QCI != 5 {
			t.Fatal("expected one QCI5 item")
		}
		result, err := esm.DecodeActivateDefaultEPSBearerContextRequest(req.Items[0].NASPDU[6:])
		if err != nil {
			t.Fatal(err)
		}
		if result.PDNType != 3 || !result.IPv4.Equal(v4) || !bytes.Equal(result.IPv6InterfaceIdentifier, v6.To16()[8:]) ||
			!bytes.Equal(result.PCO, pco) || result.ESMCause != 0 {
			t.Fatalf("family/PCO/IPv6 IID changed on S1AP: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("IMS bearer E-RAB Setup did not reach eNB")
	}
}

func TestIMSIPv6ProductionVoiceUpdateCompletesNAS(t *testing.T) {
	srv, mock, ue, wire := ipv6PolicyDedicatedBearerFixture(t, false)
	ue.Lock()
	ue.PDNs["ims"].IMSIPv6Allowed = true
	ue.PDNs["ims"].NetworkPDNType = 3
	ue.PDNs["ims"].QCI = 5
	ue.PDNs["ims"].UEIPv6 = net.ParseIP("2001:db8:100::103")
	ue.PDNs["ims"].IPv6PrefixLength = 64
	ue.Unlock()
	srv.HandleUpdateBearerRequest("192.0.2.80:2123", &gtpv2.UpdateBearerRequest{
		TEID: 0x11112222, SeqNum: 0x12345, Bearers: []gtpv2.UpdateBearerBearer{
			{EBI: 9, QCI: 1, BearerQoS: []byte{0x44, 1}, TFT: []byte{0x05, 0xa4, 0x20, 0x80}},
		},
	})
	waitForPDU(t, wire, "dual IMS QCI1 Update Bearer NAS")
	if len(mock.updateResponses) != 0 {
		t.Fatal("voice bearer has already responded before NAS acceptance")
	}
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	if mock.updateResponseAt(0).Cause != gtpv2.CauseRequestAccepted {
		t.Fatal("dual-stack IMS voice Update Bearer did not accept NAS response")
	}
}

func TestIMSIPv6ProductionIncomingQCI1BearerPagesAndCompletes(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	enb := "192.0.2.33:36412"
	ue, wire := makeIdleDedicatedBearerUE(t, srv, enb)
	ue.Lock()
	pdn := ue.PDNs["ims"]
	pdn.QCI = 5
	pdn.IMSIPv6Allowed = true
	pdn.NetworkPDNType = 3
	pdn.UEIPv4 = net.ParseIP("198.51.100.143")
	pdn.UEIPv6 = net.ParseIP("2001:db8:100::103")
	pdn.IPv6PrefixLength = 64
	ue.Unlock()
	publishExactIdleCreateBearerSession(t, srv, ue)
	req := sonimStormCreateBearer(2753, 0x11111111, 0x22222222)
	req.Bearers = req.Bearers[1:]
	ipv6 := net.ParseIP("2001:db8:100::104").To16()
	filter := append([]byte{0x21, 0x30, 0x35, 20, 0x21}, ipv6...)
	req.Bearers[0].TFT = append(filter, 128, 0x30, 0x11)
	srv.HandleCreateBearerRequest("198.51.100.146:2123", req)
	ue.Lock()
	if ue.PagingAttempts != 1 || len(ue.PendingBearerTransactions) != 1 {
		t.Fatal("pilot incoming bearer did not start paging with one owned transaction")
	}
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enb
	ue.ENBS1APID = 77
	ue.Unlock()
	srv.ResumePendingNetworkBearerProcedures(ue)
	waitForPDU(t, wire, "pilot QCI1 paging")
	select {
	case raw := <-wire:
		decoded := decodeERABSetupRequest(t, raw)
		if len(decoded.Items) != 1 || decoded.Items[0].QCI != 1 ||
			!bytes.Contains(decoded.Items[0].NASPDU, req.Bearers[0].TFT) {
			t.Fatal("QCI1 IPv6 TFT did not pass unchanged in S1AP NAS")
		}
	case <-time.After(time.Second):
		t.Fatal("pilot QCI1 E-RAB setup missing")
	}
	srv.completeDedicatedERABSetupForBearer(ue, ERABSetupResult{
		EBI: 7, Success: true, ENBS1UIPv4: net.ParseIP("192.0.2.20").To4(), ENBS1UTEID: 0x77770001,
	}, srv.log)
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		EPSBearerID: 7, MessageType: esm.MsgActivateDedicatedEPSBearerContextAccept,
	}, srv.log)
	waitForCreateResponseCount(t, mock, 1)
	response := mock.createResponseAt(0)
	if response.Seq != 2753 || response.Cause != gtpv2.CauseRequestAccepted {
		t.Fatal("pilot QCI1 bearer did not complete across NAS and E-RAB")
	}
}
