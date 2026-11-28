// Modified for the Lodestar Networks distribution of VectorCore MME.

package s10

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/transportqos"
)

type ContextRequestHandler interface {
	HandleContextRequest(srcAddr string, req *ContextRequest) (*ContextResponse, uint32, bool)
	HandleContextAcknowledge(mmeUEID uint32, cause uint8)
}

type ContextResult struct {
	Resp *ContextResponse
	Err  error
}

type Server struct {
	cfg     config.S10Config
	log     *zap.Logger
	conn    atomic.Pointer[net.UDPConn]
	handler atomic.Pointer[ContextRequestHandler]
	seq     atomic.Uint32
	peers   map[netip.AddrPort]struct{}
	// Request/response and response/acknowledgement share the original
	// 24-bit transaction sequence. Peers must also echo our receiving TEID.
	requests, incomingAcks, outgoingAcks exchanges
}

func NewServer(cfg config.S10Config, log *zap.Logger) (*Server, error) {
	s := &Server{cfg: cfg, log: log, peers: make(map[netip.AddrPort]struct{})}
	for _, p := range cfg.Peers {
		a, err := netip.ParseAddrPort(p.Address)
		if err != nil || !a.Addr().Is4() || a.Addr().IsUnspecified() || a.Port() == 0 {
			return nil, fmt.Errorf("s10: peer %q requires an explicit IPv4 endpoint", p.Name)
		}
		s.peers[a] = struct{}{}
	}
	return s, nil
}

func (s *Server) SetHandler(h ContextRequestHandler) { s.handler.Store(&h) }

func (s *Server) Start() error {
	address := net.JoinHostPort(s.cfg.BindAddress, strconv.Itoa(s.cfg.BindPort))
	lc := net.ListenConfig{Control: transportqos.Control(s.cfg.QoS.DSCP)}
	pc, err := lc.ListenPacket(context.Background(), "udp4", address)
	if err != nil {
		return fmt.Errorf("s10: bind UDP %s: %w", address, err)
	}
	conn := pc.(*net.UDPConn)
	if !s.conn.CompareAndSwap(nil, conn) {
		conn.Close()
		return errors.New("s10: already started")
	}
	defer s.conn.CompareAndSwap(conn, nil)
	defer conn.Close()
	s.log.Info("s10: listening", zap.String("addr", conn.LocalAddr().String()))
	if tos, configured, _ := transportqos.TOS(s.cfg.QoS.DSCP); configured {
		s.log.Info("s10: outbound QoS configured", zap.Int("dscp", *s.cfg.QoS.DSCP), zap.String("tos", fmt.Sprintf("0x%02x", tos)))
	}
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, allowed := s.peers[peer]; !allowed {
			continue
		}
		s.dispatch(buf[:n], peer)
	}
}

func (s *Server) Close() error {
	if conn := s.conn.Load(); conn != nil {
		return conn.Close()
	}
	return nil
}
func (s *Server) LocalAddr() string {
	if conn := s.conn.Load(); conn != nil {
		return conn.LocalAddr().String()
	}
	return net.JoinHostPort(s.cfg.BindAddress, strconv.Itoa(s.cfg.BindPort))
}

func (s *Server) SendContextRequest(peerAddr string, req *ContextRequest) (<-chan ContextResult, error) {
	peer, err := netip.ParseAddrPort(peerAddr)
	if _, ok := s.peers[peer]; err != nil || !ok {
		return nil, errors.New("s10: unconfigured peer")
	}
	conn := s.conn.Load()
	if conn == nil || req == nil || len(req.RawTAURequest) == 0 {
		return nil, errors.New("s10: missing local endpoint or TAU request")
	}
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	if !local.Is4() || local.IsUnspecified() {
		return nil, errors.New("s10: outbound transfer requires an explicit IPv4 bind address")
	}
	request := *req
	request.SenderFTEID = gtpv2.FTEID{TEID: AllocateTEID(), InterfaceType: gtpv2.IFTypeS10MME, IP: net.IP(local.AsSlice())}
	seq := s.seq.Add(1) & 0x7fffff // most significant sequence bit is reserved for command-triggered transactions
	key := exchangeKey{peer, seq}
	result := make(chan ContextResult, 1)
	e := &exchange{seq: seq, teid: request.SenderFTEID.TEID, result: result}
	if !s.requests.add(key, e, exchangeLifetime, func() { result <- ContextResult{Err: errors.New("s10: request timed out")} }) {
		return nil, errors.New("s10: request capacity or sequence conflict")
	}
	if _, err := conn.WriteToUDPAddrPort(EncodeContextRequest(&request, seq, 0), peer); err != nil {
		s.requests.remove(key, e)
		metrics.S10MessagesTotal.WithLabelValues("ctx_request", "send_error").Inc()
		return nil, err
	}
	metrics.S10MessagesTotal.WithLabelValues("ctx_request", "sent").Inc()
	return result, nil
}

func (s *Server) SendContextAcknowledge(peerAddr string, peerTEID uint32, cause uint8) error {
	peer, err := netip.ParseAddrPort(peerAddr)
	if err != nil {
		return err
	}
	key := exchangeKey{peer, peerTEID}
	e := s.outgoingAcks.get(key)
	conn := s.conn.Load()
	if e == nil || conn == nil {
		return errors.New("s10: no accepted response for acknowledgement")
	}
	if _, err = conn.WriteToUDPAddrPort(EncodeContextAcknowledge(cause, e.seq, peerTEID), peer); err != nil {
		metrics.S10MessagesTotal.WithLabelValues("ctx_acknowledge", "send_error").Inc()
		return err
	}
	s.outgoingAcks.remove(key, e)
	metrics.S10MessagesTotal.WithLabelValues("ctx_acknowledge", "sent").Inc()
	return nil
}

func peerFTEIDMatches(f gtpv2.FTEID, peer netip.AddrPort) bool {
	return f.TEID != 0 && f.InterfaceType == gtpv2.IFTypeS10MME && f.IP.Equal(net.IP(peer.Addr().AsSlice()))
}

func (s *Server) dispatch(wire []byte, peer netip.AddrPort) {
	if _, ok := s.peers[peer]; !ok {
		return
	}
	msg, err := gtpv2.Decode(wire)
	if err != nil {
		return
	}
	key := exchangeKey{peer, msg.SeqNum}
	switch msg.Type {
	case gtpv2.MsgContextRequest:
		s.handleRequest(msg, key, wire)
	case gtpv2.MsgContextResponse:
		e := s.requests.get(key)
		if e == nil || e.teid != msg.TEID {
			return
		}
		resp, err := DecodeContextResponse(msg)
		if err != nil || (resp.Cause == gtpv2.CauseRequestAccepted && !peerFTEIDMatches(resp.SenderFTEID, peer)) {
			return
		}
		if !s.requests.remove(key, e) {
			return
		}
		if resp.Cause == gtpv2.CauseRequestAccepted && !s.outgoingAcks.add(exchangeKey{peer, resp.SenderFTEID.TEID}, &exchange{seq: msg.SeqNum}, exchangeLifetime, nil) {
			e.result <- ContextResult{Err: errors.New("s10: ambiguous acknowledgement route")}
			return
		}
		metrics.S10MessagesTotal.WithLabelValues("ctx_response", "received").Inc()
		e.result <- ContextResult{Resp: resp}
	case gtpv2.MsgContextAcknowledge:
		e := s.incomingAcks.get(key)
		if e == nil || e.teid != msg.TEID {
			return
		}
		ack, err := DecodeContextAcknowledge(msg)
		if err != nil || ack.Cause == 0 || !s.incomingAcks.remove(key, e) {
			return
		}
		metrics.S10MessagesTotal.WithLabelValues("ctx_acknowledge", "received").Inc()
		if h := s.handler.Load(); h != nil && *h != nil {
			(*h).HandleContextAcknowledge(e.mmeUEID, ack.Cause)
		}
	}
}

func (s *Server) handleRequest(msg *gtpv2.Message, key exchangeKey, wire []byte) {
	conn := s.conn.Load()
	h := s.handler.Load()
	if conn == nil || h == nil || *h == nil || msg.TEID != 0 {
		return
	}
	digest := sha256.Sum256(wire)
	if e := s.incomingAcks.get(key); e != nil {
		if e.requestDigest == digest {
			_, _ = conn.WriteToUDPAddrPort(e.response, key.peer)
		}
		return
	}
	req, err := DecodeContextRequest(msg)
	if err != nil || !peerFTEIDMatches(req.SenderFTEID, key.peer) {
		return
	}
	metrics.S10MessagesTotal.WithLabelValues("ctx_request", "received").Inc()
	resp, id, found := (*h).HandleContextRequest(key.peer.String(), req)
	if resp == nil {
		return
	}
	localTEID := AllocateTEID()
	resp.SenderFTEID = gtpv2.FTEID{TEID: localTEID, InterfaceType: gtpv2.IFTypeS10MME, IP: conn.LocalAddr().(*net.UDPAddr).IP.To4()}
	reply, err := EncodeContextResponse(resp, msg.SeqNum, req.SenderFTEID.TEID)
	e := &exchange{seq: msg.SeqNum, teid: localTEID, mmeUEID: id, requestDigest: digest, response: reply}
	if resp.Cause == gtpv2.CauseRequestAccepted && (err != nil || !found || id == 0 || resp.SenderFTEID.IP.IsUnspecified() || !s.incomingAcks.add(key, e, exchangeLifetime, nil)) {
		reply, err = EncodeContextResponse(&ContextResponse{Cause: gtpv2.CauseRequestDenied}, msg.SeqNum, req.SenderFTEID.TEID)
	}
	if err != nil {
		return
	}
	if _, err = conn.WriteToUDPAddrPort(reply, key.peer); err != nil {
		s.incomingAcks.remove(key, e)
		metrics.S10MessagesTotal.WithLabelValues("ctx_response", "send_error").Inc()
		return
	}
	metrics.S10MessagesTotal.WithLabelValues("ctx_response", "sent").Inc()
}
