// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// ── Mock S11 with configurable MBR result ────────────────────────────────────

type mbrMockS11 struct {
	mu          sync.Mutex
	mbrErr      error    // error returned from SendMBR (nil = success)
	mbrCalls    []uint32 // mmeUEIDs passed to SendMBR
	reqs        []*gtpv2.ModifyBearerRequest
	entered     chan struct{}
	release     chan struct{}
	autoRespond bool
	handler     func(uint32, string, *gtpv2.ModifyBearerResponse, error)
}

func (m *mbrMockS11) SendCSR(_ uint32, _ *gtpv2.CreateSessionRequest) error { return nil }
func (m *mbrMockS11) SendDSR(_ uint32, _ *gtpv2.DeleteSessionRequest) error { return nil }
func (m *mbrMockS11) SendMBR(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) error {
	m.mu.Lock()
	m.mbrCalls = append(m.mbrCalls, mmeUEID)
	m.reqs = append(m.reqs, req)
	err := m.mbrErr
	autoRespond := m.autoRespond
	handler := m.handler
	m.mu.Unlock()
	if m.entered != nil {
		close(m.entered)
	}
	if m.release != nil {
		<-m.release
	}
	if err == nil && autoRespond && handler != nil {
		results := make([]gtpv2.ModifyBearerBearerResult, 0, len(req.Bearers))
		for _, bearer := range req.Bearers {
			results = append(results, gtpv2.ModifyBearerBearerResult{EBI: bearer.EBI, Cause: gtpv2.CauseRequestAccepted})
		}
		if len(results) == 0 {
			results = append(results, gtpv2.ModifyBearerBearerResult{EBI: req.EBI, Cause: gtpv2.CauseRequestAccepted})
		}
		handler(mmeUEID, req.CorrelationID, &gtpv2.ModifyBearerResponse{
			Cause:              gtpv2.CauseRequestAccepted,
			ModifiedBearers:    results,
			Peer:               req.SGWAddress,
			SeqNum:             1,
			RequestedSGWCTEID:  req.SGWC_TEID,
			ExpectedMMES11TEID: req.ExpectedMMES11TEID,
			ResponseHeaderTEID: req.ExpectedMMES11TEID,
		}, nil)
	}
	return err
}

func newMBRMock(mbrErr error) *mbrMockS11 {
	return &mbrMockS11{mbrErr: mbrErr, autoRespond: true}
}

// ── Test helpers ─────────────────────────────────────────────────────────────

// makeConnectedUEWithBearer creates an EMM-REGISTERED + ECM-CONNECTED UE with a full S11 session.
func makeConnectedUEWithBearer(srv *Server, addr string) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.ENBS1APID = 100
	ue.IMSI = "001010099900042"
	ue.DefaultEBI = 5
	ue.SGWC_TEID = 0xAABB1122
	ue.SGWC_IP = net.ParseIP("198.51.100.159").To4()
	ue.SGWAddress = "198.51.100.159:2123"
	ue.LocalS11TEID = 0x10203040
	ue.SGWU_TEID = 0xCCDD3344
	ue.SGWU_IP = net.ParseIP("198.51.100.160").To4()
	ue.ENBU_TEID = 0xDEAD0001
	ue.ENBU_IP = net.ParseIP("192.0.2.8").To4()
	ue.UEIPv4 = net.ParseIP("198.51.100.18").To4()
	ue.KASME = make([]byte, 32)
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	// Pre-computed NH/NCC (would normally be set by SendInitialContextSetup)
	ue.NH = bytes.Repeat([]byte{0xAB}, 32)
	ue.NCC = 1
	ue.Unlock()
	return ue
}

func buildPathSwitchUplinkListBytes(bearers ...pathSwitchBearer) []byte {
	ow := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(ow, int64(len(bearers)), 1, 256)
	ow.AlignToByte()
	for _, bearer := range bearers {
		iw := aper.NewBitWriter()
		iw.WriteBit(0)
		iw.WriteBit(0)
		iw.WriteBit(0) // extensible E-RAB-ID root
		_ = aper.EncodeConstrainedWholeNumber(iw, int64(bearer.EBI), 0, 15)
		iw.WriteBit(0)
		_ = aper.EncodeConstrainedWholeNumber(iw, 32, 1, 160)
		iw.AlignToByte()
		ipv4 := bearer.IP.To4()
		if ipv4 == nil {
			ipv4 = []byte{0, 0, 0, 0}
		}
		iw.WriteOctets(ipv4)
		iw.AlignToByte()
		iw.WriteOctet(byte(bearer.TEID >> 24))
		iw.WriteOctet(byte(bearer.TEID >> 16))
		iw.WriteOctet(byte(bearer.TEID >> 8))
		iw.WriteOctet(byte(bearer.TEID))
		itemBody := iw.Bytes()

		innerIE := pdu.EncodeIEContainer([]pdu.ProtocolIE{
			{ID: 23, Criticality: aper.CriticalityReject, Value: itemBody},
		})
		if len(innerIE) >= 2 {
			innerIE = innerIE[2:]
		}
		ow.WriteOctets(innerIE)
	}
	return ow.Bytes()
}

// buildPathSwitchIEList constructs the top-level IE list for a Path Switch Request PDU.
func buildPathSwitchIEList(mmeUEID, enbUEID uint32, ebi uint8, teid uint32, ip net.IP) []pdu.ProtocolIE {
	uplinkList := buildPathSwitchUplinkListBytes(pathSwitchBearer{EBI: ebi, TEID: teid, IP: ip})
	return []pdu.ProtocolIE{
		{ID: pdu.IESourceMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEERABToBeSwitchedInUplinkList, Criticality: aper.CriticalityReject, Value: uplinkList},
	}
}

func buildPathSwitchIEListMulti(mmeUEID, enbUEID uint32, bearers ...pathSwitchBearer) []pdu.ProtocolIE {
	uplinkList := buildPathSwitchUplinkListBytes(bearers...)
	return []pdu.ProtocolIE{
		{ID: pdu.IESourceMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEERABToBeSwitchedInUplinkList, Criticality: aper.CriticalityReject, Value: uplinkList},
	}
}

// drain reads all available items from ch with a short timeout.
func drainPS(ch chan []byte) [][]byte {
	var out [][]byte
	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case b := <-ch:
			out = append(out, b)
		case <-deadline:
			return out
		}
	}
}

// newPathSwitchTestServer creates a server with a configurable S11 mock.
func newPathSwitchTestServer(s11 S11Client) *Server {
	srv := newTestServer(s11)
	if mock, ok := s11.(*mbrMockS11); ok {
		mock.handler = srv.HandleMBRResult
	}
	return srv
}

// ── Tests ─────────────────────────────────────────────────────────────────────

func TestPathSwitch_UENotFound(t *testing.T) {
	mock := newMBRMock(nil)
	srv := newPathSwitchTestServer(mock)
	const addr = "198.51.100.114:36412"
	ch := setupSendCapture(srv, addr)

	ieList := buildPathSwitchIEList(0xDEAD, 200, 5, 0x11223344, net.ParseIP("192.0.2.218"))
	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest}, ieList)

	// Should receive a Failure PDU
	select {
	case raw := <-ch:
		if len(raw) < 4 {
			t.Fatal("Failure PDU too short")
		}
		// PDU type byte: UnsuccessfulOutcome = 0x40
		if raw[0] != 0x40 {
			t.Errorf("expected UnsuccessfulOutcome PDU (0x40), got 0x%02X", raw[0])
		}
	case <-time.After(200 * time.Millisecond):
		t.Error("no Failure PDU received for unknown UE")
	}

	if len(mock.mbrCalls) != 0 {
		t.Errorf("MBR should not be called for unknown UE; got %d calls", len(mock.mbrCalls))
	}
}

func TestPathSwitch_NoBearer(t *testing.T) {
	mock := newMBRMock(nil)
	srv := newPathSwitchTestServer(mock)
	const addr = "198.51.100.115:36412"
	ch := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.SGWC_TEID = 0 // no bearer
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := buildPathSwitchIEList(mmeID, 201, 5, 0x11223344, net.ParseIP("192.0.2.218"))
	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest}, ieList)

	select {
	case raw := <-ch:
		if len(raw) < 4 || raw[0] != 0x40 {
			t.Errorf("expected UnsuccessfulOutcome PDU, got %02X...", raw[0])
		}
	case <-time.After(200 * time.Millisecond):
		t.Error("no Failure PDU received for UE without bearer")
	}
}

func finishX2ForTest(t *testing.T, f *x2TransactionFixture, enbID uint32) []pdu.ProtocolIE {
	t.Helper()
	for _, req := range f.begin(t, f.target, 12, enbID, 8128) {
		f.complete(req, x2MBRResponse(req), nil)
	}
	ack := requireX2Outcome(t, f.targetWriter, pdu.PDUTypeSuccessfulOutcome)
	waitX2Operations(t, f, 0)
	fields, err := pdu.DecodeProcedureIEContainer(ack.Value)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestPathSwitch_S11Success(t *testing.T) {
	f := newX2TransactionFixture(t)
	ack := finishX2ForTest(t, f, 300)
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ENBGlobalID != f.target || f.ue.S1AssociationEpoch != 12 || f.ue.ENBS1APID != 300 ||
		f.ue.ENBU_TEID != 0x11223305 || !f.ue.ENBU_IP.Equal(net.ParseIP("198.51.100.163")) {
		t.Fatal("confirmed Path Switch did not publish the target radio and default tunnel")
	}
	for _, field := range ack {
		if field.ID == pdu.IESecurityContext {
			if !bytes.Equal(field.Value, encodeSecurityContextIE(f.ue.NH, f.ue.NCC)) {
				t.Fatal("acknowledged security context differs from committed UE state")
			}
			return
		}
	}
	t.Fatal("Path Switch Acknowledge omitted SecurityContext")
}

func TestPathSwitch_IncludesHandoverRestrictionListWhenNRRestricted(t *testing.T) {
	f := newX2TransactionFixture(t)
	f.ue.Lock()
	f.ue.AccessRestrictionData = gateway.AccessRestrictNRAsSecondaryRATInEUTRAN
	f.ue.Unlock()
	for _, field := range finishX2ForTest(t, f, 300) {
		if field.ID == pdu.IEHandoverRestrictionList {
			got, restricted, err := ies.DecodeHandoverRestrictionList(field.Value)
			plmn, _ := ies.EncodePLMN("001", "01")
			if err != nil || !bytes.Equal(got[:], plmn) || !restricted {
				t.Fatalf("wrong serving PLMN or NR restriction in Path Switch Acknowledge: %x %t %v", got, restricted, err)
			}
			return
		}
	}
	t.Fatal("Path Switch Acknowledge omitted the subscribed NR restriction")
}

func TestPathSwitch_OmitsHandoverRestrictionListWhenNotRestricted(t *testing.T) {
	f := newX2TransactionFixture(t)
	for _, field := range finishX2ForTest(t, f, 300) {
		if field.ID == pdu.IEHandoverRestrictionList {
			t.Fatal("unrestricted subscriber received a handover restriction")
		}
	}
}

func TestPathSwitch_S11Failure(t *testing.T) {
	mock := newMBRMock(errors.New("s11: S-GW unreachable"))
	srv := newPathSwitchTestServer(mock)
	const addr = "198.51.100.117:36412"
	ch := setupSendCapture(srv, addr)

	ue := makeConnectedUEWithBearer(srv, addr)
	mmeID := ue.MMEUES1APID
	oldTEID := uint32(0xDEAD0001)
	oldIP := net.ParseIP("192.0.2.8").To4()

	ieList := buildPathSwitchIEList(mmeID, 400, 5, 0x55443322, net.ParseIP("198.51.100.25"))
	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest}, ieList)

	// Expect Failure PDU
	select {
	case raw := <-ch:
		if len(raw) < 4 || raw[0] != 0x40 {
			t.Errorf("expected UnsuccessfulOutcome (0x40), got 0x%02X", raw[0])
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("no Failure PDU received after S11 error")
	}

	// UE context must be unchanged.
	ue.Lock()
	teid := ue.ENBU_TEID
	ip := ue.ENBU_IP
	ue.Unlock()
	if teid != oldTEID {
		t.Errorf("ENBU_TEID changed on MBR failure: got %#x, want %#x", teid, oldTEID)
	}
	if !ip.Equal(oldIP) {
		t.Errorf("ENBU_IP changed on MBR failure: got %v, want %v", ip, oldIP)
	}
}

func TestPathSwitchInFlightFencesReplacementAndManagerRemoval(t *testing.T) {
	f := newX2TransactionFixture(t)
	reqs := f.begin(t, f.target, 12, 444, 8128)
	temp := f.srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBGlobalID, temp.S1AssociationEpoch, temp.ENBS1APID = f.source, 11, 445
	temp.Unlock()
	defer f.srv.ueManager.Remove(temp)
	reserved, duplicate, err := f.srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: f.ue, TempUE: temp, NASPDU: []byte{1},
		Authentication: replacementAuthenticationSnapshotForTest(f.ue),
	}, f.srv.log)
	if err == nil || reserved || duplicate {
		t.Fatalf("replacement crossed X2: %v %v %v", reserved, duplicate, err)
	}

	// A cancellable observer tells us exactly when removal starts. Admitted
	// SGW operations keep their lifetime until both responses arrive.
	observer, ok := f.srv.ueManager.AcquireLifetime(f.ue)
	if !ok {
		t.Fatal("could not observe UE lifetime")
	}
	removed := make(chan bool, 1)
	go func() { removed <- f.srv.ueManager.Remove(f.ue) }()
	mustReceiveReplacementTest(t, observer.Done(), "manager removal admission")
	observer.Release()
	f.complete(reqs[0], x2MBRResponse(reqs[0]), nil)
	select {
	case <-removed:
		t.Fatal("removal overtook an admitted SGW transaction")
	default:
	}
	if len(f.targetWriter.writes) != 0 {
		t.Fatal("acknowledged before both sessions completed")
	}
	f.complete(reqs[1], x2MBRResponse(reqs[1]), nil)
	requireX2Outcome(t, f.targetWriter, pdu.PDUTypeSuccessfulOutcome)
	if !mustReceiveReplacementTest(t, removed, "manager removal") {
		t.Fatal("manager did not retire the UE")
	}
	for _, req := range reqs {
		f.complete(req, x2MBRResponse(req), nil)
	}
	if _, ok := f.srv.ueManager.GetByMMEID(f.ue.MMEUES1APID); ok || len(f.targetWriter.writes) != 0 || pendingProcedureOwnerCount(f.srv) != 0 {
		t.Fatal("retired UE was republished, a duplicate outcome was sent, or session owners leaked")
	}
}

func TestPathSwitch_MultiBearerSuccess(t *testing.T) {
	f := newX2TransactionFixture(t)
	finishX2ForTest(t, f, 600)
	f.ue.Lock()
	defer f.ue.Unlock()
	for apn, want := range map[string]uint32{"internet": 0x11223305, "ims": 0x11223306} {
		pdn := f.ue.PDNs[apn]
		if pdn == nil || pdn.ENBU_TEID != want || !pdn.ENBU_IP.Equal(net.ParseIP("198.51.100.163")) || !pdn.ERABEstablished {
			t.Fatalf("wrong committed default bearer for %s: %+v", apn, pdn)
		}
	}
	dedicated := f.ue.DedicatedBearers[7]
	if dedicated == nil || dedicated.LinkedEBI != 6 || dedicated.ENBS1UTEID != 0x11223307 || !dedicated.ENBS1UIP.Equal(net.ParseIP("198.51.100.163")) || !dedicated.ERABEstablished {
		t.Fatalf("wrong committed dedicated bearer: %+v", dedicated)
	}
}

func TestPathSwitch_NH_Advanced(t *testing.T) {
	f := newX2TransactionFixture(t)
	f.ue.Lock()
	f.ue.NCC = 7
	expected, err := security.DeriveNH(f.ue.KASME, f.ue.NH)
	f.ue.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	finishX2ForTest(t, f, 500)
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.NCC != 0 || !bytes.Equal(f.ue.NH, expected) {
		t.Fatal("confirmed Path Switch did not advance NH and wrap NCC")
	}
}

// ── Unit tests for encode/decode helpers ─────────────────────────────────────

func TestDecodePathSwitchERABs_IPv4(t *testing.T) {
	wantEBI := uint8(5)
	wantTEID := uint32(0xCAFEBEEF)
	wantIP := net.ParseIP("198.51.100.186").To4()

	data := buildPathSwitchUplinkListBytes(pathSwitchBearer{EBI: wantEBI, TEID: wantTEID, IP: wantIP})
	ebi, teid, ip, err := decodePathSwitchERABs(data)
	if err != nil {
		t.Fatalf("decodePathSwitchERABs error: %v", err)
	}
	if ebi != wantEBI {
		t.Errorf("ebi: got %d, want %d", ebi, wantEBI)
	}
	if teid != wantTEID {
		t.Errorf("teid: got %#x, want %#x", teid, wantTEID)
	}
	if !ip.Equal(wantIP) {
		t.Errorf("ip: got %v, want %v", ip, wantIP)
	}
}

func TestDecodePathSwitchERABs_Empty(t *testing.T) {
	_, _, _, err := decodePathSwitchERABs(nil)
	if err == nil {
		t.Error("expected error for nil data, got nil")
	}
	_, _, _, err = decodePathSwitchERABs([]byte{})
	if err == nil {
		t.Error("expected error for empty data, got nil")
	}
}

func TestEncodeSecurityContextIE(t *testing.T) {
	nh := bytes.Repeat([]byte{0xAA}, 32)
	ncc := uint8(3)
	b := encodeSecurityContextIE(nh, ncc)

	// APER aligns the fixed 256-bit BIT STRING after the three-bit NCC.
	if len(b) != 33 || b[0] != 0x18 || !bytes.Equal(b[1:], nh) {
		t.Fatalf("SecurityContext got %x", b)
	}
}

func TestEncodeSecurityContextIE_NCC0(t *testing.T) {
	nh := make([]byte, 32) // all zeros
	b := encodeSecurityContextIE(nh, 0)
	if len(b) != 33 {
		t.Fatalf("length: got %d, want 33", len(b))
	}
	// ncc=0: byte[0] = 0b00000000 = 0x00
	if b[0] != 0x00 {
		t.Errorf("byte[0] for NCC=0: got 0x%02X, want 0x00", b[0])
	}
}

func TestEncodeSecurityContextIE_NCC7(t *testing.T) {
	nh := make([]byte, 32)
	b := encodeSecurityContextIE(nh, 7)
	if len(b) != 33 {
		t.Fatalf("length: got %d, want 33", len(b))
	}
	// ncc=7=0b111: byte[0] = [0][0][1][1][1][0][0][0] = 0x38
	if b[0] != 0x38 {
		t.Errorf("byte[0] for NCC=7: got 0x%02X, want 0x38", b[0])
	}
}

func TestDeriveNH_ChainedDerivation(t *testing.T) {
	kasme := make([]byte, 32)
	for i := range kasme {
		kasme[i] = byte(i)
	}
	// First NH from KeNB (KeNB = all zeros for simplicity)
	keNB := make([]byte, 32)
	nh1, err := security.DeriveNH(kasme, keNB)
	if err != nil {
		t.Fatalf("DeriveNH(kasme, keNB): %v", err)
	}
	if len(nh1) != 32 {
		t.Fatalf("DeriveNH output length: got %d, want 32", len(nh1))
	}

	// Second NH from NH1
	nh2, err := security.DeriveNH(kasme, nh1)
	if err != nil {
		t.Fatalf("DeriveNH(kasme, nh1): %v", err)
	}
	if bytes.Equal(nh1, nh2) {
		t.Error("consecutive NH values must differ")
	}
}

func TestDeriveNH_InvalidLength(t *testing.T) {
	_, err := security.DeriveNH(make([]byte, 16), make([]byte, 32))
	if err == nil {
		t.Error("expected error for short KASME")
	}
	_, err = security.DeriveNH(make([]byte, 32), make([]byte, 16))
	if err == nil {
		t.Error("expected error for short syncInput")
	}
}

func TestPathSwitch_MetricsDoNotPanic(t *testing.T) {
	// Verifies metric label calls don't panic.
	srv := newPathSwitchTestServer(newMBRMock(nil))
	const addr = "198.51.100.121:36412"
	setupSendCapture(srv, addr)

	// Unknown UE — triggers ue_not_found label.
	srv.handlePathSwitchRequest(addr, &pdu.PDU{}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(0)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
	})
	// No panic = pass.
}

func TestPathSwitch_DecodeRoundtrip(t *testing.T) {
	// Build bytes for several EBIs and confirm round-trip decode.
	cases := []struct {
		ebi  uint8
		teid uint32
		ip   net.IP
	}{
		{5, 0x00000001, net.ParseIP("192.0.2.8").To4()},
		{0, 0xFFFFFFFF, net.ParseIP("198.51.100.197").To4()},
		{15, 0xABCD1234, net.ParseIP("198.51.100.174").To4()},
	}
	for _, tc := range cases {
		data := buildPathSwitchUplinkListBytes(pathSwitchBearer{EBI: tc.ebi, TEID: tc.teid, IP: tc.ip})
		gotEBI, gotTEID, gotIP, err := decodePathSwitchERABs(data)
		if err != nil {
			t.Errorf("ebi=%d: decode error: %v", tc.ebi, err)
			continue
		}
		if gotEBI != tc.ebi {
			t.Errorf("ebi=%d: got %d", tc.ebi, gotEBI)
		}
		if gotTEID != tc.teid {
			t.Errorf("ebi=%d: teid got %#x, want %#x", tc.ebi, gotTEID, tc.teid)
		}
		if !gotIP.Equal(tc.ip) {
			t.Errorf("ebi=%d: ip got %v, want %v", tc.ebi, gotIP, tc.ip)
		}
	}
}

func TestDecodePathSwitchERABList_MultiItem(t *testing.T) {
	want := []pathSwitchBearer{
		{EBI: 5, TEID: 0x11111111, IP: net.ParseIP("192.0.2.8").To4()},
		{EBI: 6, TEID: 0x22222222, IP: net.ParseIP("192.0.2.24").To4()},
	}
	got, err := decodePathSwitchERABList(buildPathSwitchUplinkListBytes(want...))
	if err != nil {
		t.Fatalf("decodePathSwitchERABList error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d bearers, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].EBI != want[i].EBI || got[i].TEID != want[i].TEID || !got[i].IP.Equal(want[i].IP) {
			t.Fatalf("bearer[%d]: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestHandleDisconnect_DoesNotEvictHandoverUE(t *testing.T) {
	// After a path switch, the UE is on a new eNB (addr2). Disconnect of addr1
	// (old eNB) must not evict the UE.
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr1 = "198.51.100.122:36412"
	const addr2 = "198.51.100.123:36412"
	registerTestENB(srv, addr1)
	registerTestENB(srv, addr2)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr2 // UE is now on addr2 after handover
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.SGWC_TEID = 0xBEEF0001
	ue.DefaultEBI = 5
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.handleDisconnect(addr1) // disconnect the OLD eNB

	// UE must still be in the manager (it belongs to addr2)
	if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
		t.Fatal("UE evicted when old eNB (addr1) disconnected; UE was already on addr2")
	}
	if len(mock.dsrCalls) != 0 {
		t.Errorf("DSR called when unrelated eNB disconnected: %d calls", len(mock.dsrCalls))
	}
}

// TestSendInitialContextSetup_DeriveNH checks that SendInitialContextSetup stores NH+NCC.
// Uses a UE with a pre-populated KASME and verifies the side-effect on ue.NH / ue.NCC.
func TestSendInitialContextSetup_DeriveNH(t *testing.T) {
	mock := newMBRMock(nil)
	srv := newPathSwitchTestServer(mock)
	const addr = "198.51.100.124:36412"
	capture := setupSendCapture(srv, addr)

	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 99
	ue.EMMState = emm.StateRegistered
	ue.KASME = make([]byte, 32) // all zeros — deterministic DeriveKeNB and DeriveNH
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.UENetworkCapability = make([]byte, 2)
	ue.UEAMBRDown = 100000000
	ue.UEAMBRUp = 100000000
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	// SendInitialContextSetup should derive NH and set NCC=1 as a side-effect.
	if err := srv.SendInitialContextSetup(mmeID, nil, &BearerInfo{EBI: 5, SGWU_TEID: 1, SGWU_IP: []byte{192, 0, 2, 8}}); err != nil {
		t.Fatalf("SendInitialContextSetup: %v", err)
	}

	ue.Lock()
	nh := ue.NH
	ncc := ue.NCC
	ue.Unlock()

	// Independent Python/OpenSSL vectors for public synthetic all-zero KASME
	// and uplink NAS COUNT zero: TS 33.401 A.3 KeNB, then A.4 initial NH.
	wantKeNB := pathSwitchProtocolHex(t, "6444f8ced617f9bc4ae964abf4d558f657c813f089f2e590e7708e007ca4f6b3")
	wantNH := pathSwitchProtocolHex(t, "2e3cdbf258c9dade1175356f41ca557cec0ed54d7779bb6dd54bedf5f69c5972")
	if !bytes.Equal(nh, wantNH) {
		t.Errorf("initial NH differs from independent Annex A.4 vector: got %x, want %x", nh, wantNH)
	}
	if ncc != 1 {
		t.Errorf("NCC after ICS: got %d, want 1", ncc)
	}
	msg, err := pdu.Decode(<-capture)
	if err != nil {
		t.Fatal(err)
	}
	iesList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatal(err)
	}
	for _, ie := range iesList {
		if ie.ID == pdu.IESecurityKey {
			if !bytes.Equal(ie.Value, wantKeNB) {
				t.Errorf("ICS KeNB differs from independent Annex A.3 vector: got %x, want %x", ie.Value, wantKeNB)
			}
			return
		}
	}
	t.Fatal("ICS omitted the SecurityKey")
}

// TestUEContextRelease_PreservesNH verifies that handleUEContextReleaseComplete
// (going ECM-IDLE) keeps NH/NCC intact for future re-connection.
func TestUEContextRelease_PreservesNH(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)

	const addr = "198.51.100.125:36412"
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.IMSI = "001010099900099"
	ue.SGWC_TEID = 0xBEEF1234
	ue.DefaultEBI = 5
	ue.NH = bytes.Repeat([]byte{0xCC}, 32)
	ue.NCC = 3
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
	}
	srv.handleUEContextReleaseComplete(addr, nil, ieList)

	found, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok {
		t.Fatal("UE removed from manager (expected ECM-IDLE retention)")
	}
	found.Lock()
	nh := found.NH
	ncc := found.NCC
	found.Unlock()
	if len(nh) != 32 || nh[0] != 0xCC {
		t.Errorf("NH not preserved on ECM-IDLE: %v", nh)
	}
	if ncc != 3 {
		t.Errorf("NCC not preserved on ECM-IDLE: got %d, want 3", ncc)
	}
}

// Ensure uecontext.Context has NH/NCC fields (compile check).
var _ = func() {
	ue := &uecontext.Context{}
	_ = ue.NH
	_ = ue.NCC
}
