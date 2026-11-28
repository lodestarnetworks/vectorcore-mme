// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"go.uber.org/zap"
)

func TestMalformedAcceptedPAAKeepsExactCleanupMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		paa  *gtpv2.IE
	}{
		{"missing", nil},
		{"truncated-ipv6", &gtpv2.IE{Type: gtpv2.IETypePAA, Value: []byte{2, 64, 0x20, 0x01}}},
		{"truncated-dual-stack", &gtpv2.IE{Type: gtpv2.IETypePAA, Value: []byte{3, 64, 0x20, 0x01}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(config.S11Config{}, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			handler := &transactionTestHandler{csr: make(chan csrOutcome, 2)}
			client.SetHandler(handler)
			remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 2123}
			p := &pending{mmeUEID: 7, correlationID: "test/malformed-paa", remote: remote.String(), requestTEID: 0x123, mmeS11TEID: 0x456, done: make(chan struct{})}
			client.pendingCSR.Store(uint32(9), p)
			msg := &gtpv2.Message{Type: gtpv2.MsgCreateSessionResponse, TEID: p.mmeS11TEID, SeqNum: 9, IEs: []gtpv2.IE{
				gtpv2.EncodeCause(gtpv2.CauseRequestAccepted),
				gtpv2.EncodeFTEID(gtpv2.IFTypeS11S4SGW, 0xabcdef, remote.IP, 0),
			}}
			if tc.paa != nil {
				msg.IEs = append(msg.IEs, *tc.paa)
			}
			wire := gtpv2.Encode(msg)
			client.dispatch(wire, remote)
			select {
			case outcome := <-handler.csr:
				if outcome.err == nil || outcome.resp == nil {
					t.Fatalf("malformed PAA outcome %+v", outcome)
				}
				resp := outcome.resp
				if outcome.correlationID != p.correlationID || resp.Cause != gtpv2.CauseRequestAccepted || resp.SGWC_TEID != 0xabcdef || !resp.SGWC_IP.Equal(remote.IP) || resp.Peer != p.remote || resp.SeqNum != 9 || resp.RequestedSGWCTEID != p.requestTEID || resp.ExpectedMMES11TEID != p.mmeS11TEID || resp.ResponseHeaderTEID != p.mmeS11TEID {
					t.Fatalf("lost exact cleanup envelope: %+v correlation=%q", resp, outcome.correlationID)
				}
			default:
				t.Fatal("no decode-error callback")
			}
			if _, ok := client.pendingCSR.Load(uint32(9)); ok {
				t.Fatal("malformed response left transaction pending")
			}
			// A retransmitted malformed response must not schedule duplicate cleanup.
			client.dispatch(wire, remote)
			select {
			case outcome := <-handler.csr:
				t.Fatalf("duplicate callback %+v", outcome)
			default:
			}
		})
	}
}
