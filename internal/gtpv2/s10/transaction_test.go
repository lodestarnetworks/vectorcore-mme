// Modified for the Lodestar Networks distribution of VectorCore MME.

package s10

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
)

type testTransferHandler struct {
	requests, acks int
	accept         bool
}

func (h *testTransferHandler) HandleContextRequest(_ string, _ *ContextRequest) (*ContextResponse, uint32, bool) {
	h.requests++
	if !h.accept {
		return &ContextResponse{Cause: gtpv2.CauseContextNotFound}, 0, false
	}
	return &ContextResponse{Cause: gtpv2.CauseRequestAccepted, IMSI: "001010000000123",
		MMContext:     gtpv2.MMContextParams{KSI: 1, IntAlg: 2, KASME: bytes.Repeat([]byte{1}, 32), UENetworkCapability: []byte{0xe0, 0xe0}},
		PDNConnection: transferTestPDN()}, 17, true
}
func (h *testTransferHandler) HandleContextAcknowledge(id uint32, cause uint8) {
	if id == 17 && cause == gtpv2.CauseRequestAccepted {
		h.acks++
	}
}

func transferTestPDN() gtpv2.PDNParams {
	return gtpv2.PDNParams{APN: "internet", EBI: 5, UEIPv4: net.IPv4(192, 0, 2, 4), PDNType: gtpv2.PDNTypeIPv4,
		SGWC_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS11S4SGW, TEID: 1, IP: net.IPv4(192, 0, 2, 1)},
		SGWU_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS1USGW, TEID: 2, IP: net.IPv4(192, 0, 2, 2)},
		PGWC_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS5S8PGWC, TEID: 3, IP: net.IPv4(192, 0, 2, 3)},
		PGWU_FTEID: gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS5S8PGWU, TEID: 4, IP: net.IPv4(192, 0, 2, 5)},
		APNAMBRUp:  1000, APNAMBRDown: 2000, BearerQoS: gtpv2.EncodeBearerQoS(9, 10, false, true).Value}
}

func testUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readPacket(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 65535)
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestPeerBoundContextExchange(t *testing.T) {
	a, b := testUDP(t), testUDP(t)
	peerA, peerB := a.LocalAddr().(*net.UDPAddr).AddrPort(), b.LocalAddr().(*net.UDPAddr).AddrPort()
	makeServer := func(conn *net.UDPConn, peer netip.AddrPort) *Server {
		s, err := NewServer(config.S10Config{Peers: []config.PeerMMEConfig{{Address: peer.String()}}}, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		s.conn.Store(conn)
		return s
	}
	newMME, oldMME := makeServer(a, peerB), makeServer(b, peerA)
	h := &testTransferHandler{accept: true}
	oldMME.SetHandler(h)
	req := &ContextRequest{OldGUTI: emm.GUTI{PLMN: [3]byte{0, 0xf1, 0x10}, MMEGI: 23, MMEC: 9, MTMSI: 10}, RawTAURequest: []byte{0x17, 0, 0, 0, 0, 1, 0x07, 0x48}}
	result, err := newMME.SendContextRequest(peerB.String(), req)
	if err != nil {
		t.Fatal(err)
	}
	wire := readPacket(t, b)
	foreign := netip.MustParseAddrPort("192.0.2.6:2124")
	oldMME.dispatch(wire, foreign)
	if h.requests != 0 {
		t.Fatal("unexpected request dispatch")
	}
	oldMME.dispatch(wire, peerA)
	response := readPacket(t, a)
	oldMME.dispatch(wire, peerA)
	if dup := readPacket(t, a); !bytes.Equal(dup, response) || h.requests != 1 {
		t.Fatal("retransmission must reuse the original response")
	}
	m, err := gtpv2.Decode(response)
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != gtpv2.MsgContextResponse || len(m.IEs) < 2 {
		t.Fatal("expected accepted response")
	}
	for _, extra := range []gtpv2.IE{*gtpv2.FindIE(m.IEs, gtpv2.IETypePDNConnection, 0), {Type: gtpv2.IETypePDNConnection, Instance: 1}, {Type: 255, Value: []byte{1}}} {
		partial := *m
		partial.IEs = append(append([]gtpv2.IE(nil), m.IEs...), extra)
		if _, err := DecodeContextResponse(&partial); err == nil {
			t.Fatal("accepted partial or ambiguous subscriber context")
		}
	}
	wrong := *m
	wrong.TEID++
	newMME.dispatch(gtpv2.Encode(&wrong), peerB)
	newMME.dispatch(response, foreign)
	select {
	case <-result:
		t.Fatal("response consumed a different transaction")
	default:
	}
	newMME.dispatch(response, peerB)
	r := <-result
	if r.Err != nil || r.Resp.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("transfer response: %v", r.Err)
	}
	if err := newMME.SendContextAcknowledge(peerB.String(), r.Resp.SenderFTEID.TEID, gtpv2.CauseRequestAccepted); err != nil {
		t.Fatal(err)
	}
	ackWire := readPacket(t, b)
	ack, err := gtpv2.Decode(ackWire)
	if err != nil {
		t.Fatal(err)
	}
	if ack.SeqNum != m.SeqNum {
		t.Fatal("acknowledgement lost original sequence")
	}
	mismatch := *ack
	mismatch.TEID++
	oldMME.dispatch(gtpv2.Encode(&mismatch), peerA)
	mismatch = *ack
	mismatch.SeqNum++
	oldMME.dispatch(gtpv2.Encode(&mismatch), peerA)
	oldMME.dispatch(ackWire, foreign)
	if h.acks != 0 {
		t.Fatal("unexpected acknowledgement dispatch")
	}
	oldMME.dispatch(ackWire, peerA)
	oldMME.dispatch(ackWire, peerA)
	if h.acks != 1 {
		t.Fatal("expected one acknowledgement")
	}

	h.accept = false
	result, err = newMME.SendContextRequest(peerB.String(), req)
	if err != nil {
		t.Fatal(err)
	}
	oldMME.dispatch(readPacket(t, b), peerA)
	rejected := readPacket(t, a)
	msg, err := gtpv2.Decode(rejected)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.IEs) != 1 || msg.IEs[0].Type != gtpv2.IETypeCause {
		t.Fatal("failed context response included subscriber state")
	}
	newMME.dispatch(rejected, peerB)
	if r := <-result; r.Err != nil || r.Resp.Cause != gtpv2.CauseContextNotFound {
		t.Fatal("rejection did not complete request")
	}
	if oldMME.incomingAcks.get(exchangeKey{peerA, msg.SeqNum}) != nil {
		t.Fatal("rejection created acknowledgement state")
	}
}

func TestContextExchangeExpires(t *testing.T) {
	var table exchanges
	key := exchangeKey{netip.MustParseAddrPort("192.0.2.5:2124"), 1}
	done := make(chan struct{})
	if !table.add(key, &exchange{}, time.Millisecond, func() { close(done) }) {
		t.Fatal("could not reserve exchange")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("exchange did not expire")
	}
	if table.get(key) != nil {
		t.Fatal("expired exchange retained")
	}
}

func TestNativeGUTIAndCompleteTAURequestIEs(t *testing.T) {
	guti := emm.GUTI{PLMN: [3]byte{0, 0xf1, 0x10}, MMEGI: 0x1234, MMEC: 5, MTMSI: 0x11223344}
	req := &ContextRequest{OldGUTI: guti, SenderFTEID: gtpv2.FTEID{TEID: 1, IP: net.IPv4(192, 0, 2, 3)}, RawTAURequest: []byte{0x17, 1, 2}}
	wire := EncodeContextRequest(req, 17, 0)
	m, err := gtpv2.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	identity := gtpv2.FindIE(m.IEs, 117, 0)
	complete := gtpv2.FindIE(m.IEs, 116, 0)
	if identity == nil || !bytes.Equal(identity.Value, []byte{0, 0xf1, 0x10, 0x12, 0x34, 5, 0x11, 0x22, 0x33, 0x44}) || complete == nil || !bytes.Equal(complete.Value, []byte{1, 0x17, 1, 2}) {
		t.Fatal("invalid native GUTI or Complete TAU Request Message encoding")
	}
	decoded, err := DecodeContextRequest(m)
	if err != nil || decoded.OldGUTI != guti {
		t.Fatal("GUTI round trip failed")
	}
	complete.Value[0] = 0
	if _, err := DecodeContextRequest(m); err == nil {
		t.Fatal("accepted Attach discriminator for TAU")
	}
}
