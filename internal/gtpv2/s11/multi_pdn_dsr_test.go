// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"net"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
)

// The commercial SGW shares one S11 tunnel for internet and IMS, but each
// linked EBI owns a separate downstream PGW/PFCP session. Exercise real UDP
// encoding and the production client's sequence registry, not only S1 mocks.
func TestOwnedDSRsSharedTunnelKeepIndependentWireTransactions(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{TransactionTimeout: 5 * time.Second}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local
	handler := &transactionTestHandler{dsr: make(chan dsrOutcome, 4)}
	client.SetHandler(handler)
	const sgwTEID, mmeTEID = uint32(0x11223344), uint32(0x55667788)
	const mmeID = uint32(99)
	sequences := make(map[uint8]uint32)
	correlations := map[uint8]string{5: "internet-owner", 6: "ims-owner"}
	for _, ebi := range []uint8{5, 6} {
		req := &gtpv2.DeleteSessionRequest{
			SGWAddress: peer.LocalAddr().String(), SGWC_TEID: sgwTEID,
			LocalS11TEID: mmeTEID, LocalS11IP: net.ParseIP("127.0.0.1"),
			EBI: ebi, CorrelationID: correlations[ebi], IncludeIndicationOI: true,
		}
		if err := client.SendOwnedDSR(mmeID, req, func(seq uint32) error {
			sequences[ebi] = seq
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if sequences[5] == 0 || sequences[6] == 0 || sequences[5] == sequences[6] {
		t.Fatal("shared MME/tunnel did not retain distinct nonzero sequences")
	}
	if got := countPendingTransactions(&client.pendingDSR); got != 2 {
		t.Fatalf("pending DSRs=%d, want two independent transactions", got)
	}
	type downstreamPDN struct {
		pgwSession, pfcpSession int
		pgwLive, pfcpLive       bool
	}
	connections := map[uint8]*downstreamPDN{
		5: {pgwSession: 105, pfcpSession: 205, pgwLive: true, pfcpLive: true},
		6: {pgwSession: 106, pfcpSession: 206, pgwLive: true, pfcpLive: true},
	}
	for range 2 {
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := gtpv2.Decode(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		ebi, err := gtpv2.DecodeEBI(gtpv2.FindIE(wire.IEs, gtpv2.IETypeEBI, 0))
		if err != nil || connections[ebi] == nil || wire.Type != gtpv2.MsgDeleteSessionRequest ||
			wire.TEID != sgwTEID || wire.SeqNum != sequences[ebi] {
			t.Fatalf("DSR wire did not identify its exact PDN: ebi=%d err=%v message=%+v", ebi, err, wire)
		}
		pdn := connections[ebi]
		if !pdn.pgwLive || !pdn.pfcpLive {
			t.Fatal("duplicate LBI left the other downstream PDN orphaned")
		}
		pdn.pgwLive, pdn.pfcpLive = false, false
	}
	for ebi, pdn := range connections {
		if pdn.pgwLive || pdn.pfcpLive {
			t.Fatalf("EBI %d retained independent PGW/PFCP session %d/%d", ebi, pdn.pgwSession, pdn.pfcpSession)
		}
	}
	response := func(ebi uint8, teid uint32) []byte {
		return gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: teid, SeqNum: sequences[ebi],
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
	}
	remote := peer.LocalAddr().(*net.UDPAddr)
	client.dispatch(response(6, mmeTEID+1), remote)
	if got := countPendingTransactions(&client.pendingDSR); got != 2 {
		t.Fatal("wrong response header consumed a shared-tunnel transaction")
	}
	// Reordered exact responses must preserve the per-PDN callback envelope.
	for _, ebi := range []uint8{6, 5} {
		client.dispatch(response(ebi, mmeTEID), remote)
		select {
		case outcome := <-handler.dsr:
			if outcome.err != nil || outcome.correlationID != correlations[ebi] || outcome.result == nil ||
				outcome.result.LinkedEBI != ebi || outcome.result.SeqNum != sequences[ebi] ||
				outcome.result.ExpectedMMES11TEID != mmeTEID || outcome.result.RequestedSGWCTEID != sgwTEID {
				t.Fatalf("shared-tunnel response lost exact per-PDN ownership: %+v", outcome)
			}
		case <-time.After(time.Second):
			t.Fatal("exact shared-tunnel response did not complete its transaction")
		}
		client.dispatch(response(ebi, mmeTEID), remote)
		select {
		case duplicate := <-handler.dsr:
			t.Fatalf("duplicate response produced another callback: %+v", duplicate)
		default:
		}
		if ebi == 6 {
			if _, remains := client.pendingDSR.Load(sequences[5]); !remains {
				t.Fatal("IMS response consumed the pending internet transaction")
			}
		}
	}
	if got := countPendingTransactions(&client.pendingDSR); got != 0 {
		t.Fatalf("completed per-PDN transactions remain pending: %d", got)
	}
}
