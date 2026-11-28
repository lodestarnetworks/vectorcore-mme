// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package s11 implements the GTPv2-C S11 interface (MME ↔ S-GW).
// The MME is the originator: it sends CSR/MBR/DSR and receives the responses.
package s11

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/transportqos"
)

// ResultHandler receives decoded GTPv2-C responses asynchronously.
// Implementations must be safe to call from any goroutine.
type ResultHandler interface {
	HandleCSRResult(mmeUEID uint32, correlationID string, resp *gtpv2.CreateSessionResponse, err error)
	HandleMBRResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error)
	HandleDSRResult(mmeUEID uint32, correlationID string, result *gtpv2.DeleteSessionResult, err error)
	HandleRABRResult(mmeUEID uint32, result *gtpv2.ReleaseAccessBearersResult, err error)
	HandleDownlinkDataNotification(peer string, req *gtpv2.DownlinkDataNotification)
	HandleCreateBearerRequest(peer string, req *gtpv2.CreateBearerRequest)
	HandleUpdateBearerRequest(peer string, req *gtpv2.UpdateBearerRequest)
	HandleDeleteBearerRequest(peer string, req *gtpv2.DeleteBearerRequest)
}

// pending is stored in the correlation maps.
type pending struct {
	mmeUEID       uint32
	linkedEBI     uint8
	correlationID string
	peer          string
	requestTEID   uint32
	mmeS11TEID    uint32
	apn           string
	defaultEBI    uint8
	sessionState  string
	lastS11Proc   string
	transactionID string
	sentAt        time.Time
	wire          []byte
	remote        string
	done          chan struct{}
}

// Client is the S11 GTPv2-C UDP client. One per MME process.
type Client struct {
	cfg     config.S11Config
	log     *zap.Logger
	conn    *net.UDPConn
	handler ResultHandler

	seq atomic.Uint32
	// pendingSeqMu makes sequence selection plus pending publication atomic.
	// The wire sequence is only 24 bits, so wrap must skip an occupied slot
	// rather than overwriting a live transaction.
	pendingSeqMu sync.Mutex
	pendingCSR   sync.Map // seqNum uint32 → pending
	pendingMBR   sync.Map // seqNum uint32 → pending
	pendingDSR   sync.Map // seqNum uint32 → pending
	pendingRAB   sync.Map // seqNum uint32 → pending
	// pendingDDNFI covers the bounded wire-send lifetime of a fire-and-forget
	// DDN Failure Indication. It has no response monitor, but its fresh Initial
	// message sequence must not collide with any outstanding S11 transaction.
	pendingDDNFI sync.Map // seqNum uint32 → pending
	// Active monitor/callback owners are protected by pendingSeqMu with the
	// pending maps. This makes a read-only quiescence snapshot exact: map
	// removal cannot transiently report zero while its timeout/result callback
	// goroutine is still applying the completed transaction.
	monitorCSR  int
	monitorMBR  int
	monitorDSR  int
	monitorRAB  int
	callbackCSR int
	callbackMBR int
	callbackDSR int
	callbackRAB int
	// activeTriggeredResponseSends owns the complete resolve/write lifetime of
	// S11 triggered responses (DDN Ack, CBR/UBR/DBR responses, including a
	// piggybacked MBR). This closes the final OAM gap when a higher-level owner
	// has handed the encoded response to this client but UDP I/O is still live.
	activeTriggeredResponseSends int
	// snapshotGeneration changes on every pending/monitor/callback/transient
	// owner lifecycle mutation under pendingSeqMu. OAM can double-sample the
	// aggregate to detect same-count ABA while asserting quiescence.
	snapshotGeneration uint64

	// Deterministic seam after DDN-FI sequence publication and before UDP I/O.
	beforeDDNFailureSend func()
	// Deterministic seam after a triggered-response send owner is published and
	// before address resolution/UDP I/O.
	beforeTriggeredResponseSend func()

	recoveryMu    sync.Mutex
	recoveryPeers map[string]struct{}
}

const maxGTPv2Sequence = uint32(1<<24 - 1)

// reservePendingSequence selects an unoccupied per-procedure wire sequence,
// optionally publishes it to an external owner, then installs exactly one
// pending pointer. All internal publishers use this helper, so the register ->
// pending -> wire ordering is serialized even across 24-bit wrap.
func (c *Client) reservePendingSequence(table *sync.Map, build func(uint32) *pending, register func(uint32) error) (uint32, *pending, error) {
	return c.reservePendingSequenceExcluding(table, nil, build, register)
}

func (c *Client) reservePendingSequenceExcluding(table *sync.Map, excluded *uint32, build func(uint32) *pending, register func(uint32) error) (uint32, *pending, error) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	for scanned := uint32(0); scanned < maxGTPv2Sequence; scanned++ {
		seq := c.nextSeq()
		if excluded != nil && seq == (*excluded&maxGTPv2Sequence) {
			continue
		}
		// The generator is shared by every locally originated S11 procedure.
		// Keep the wire sequence globally unique across all pending response
		// types so peer/message-type quirks cannot create ambiguous reuse.
		if c.pendingSequenceOccupied(seq) {
			continue
		}
		if register != nil {
			if err := register(seq); err != nil {
				return 0, nil, fmt.Errorf("sequence %d rejected: %w", seq, err)
			}
		}
		p := build(seq)
		if _, occupied := table.LoadOrStore(seq, p); occupied {
			// This cannot occur between internal publishers because pendingSeqMu
			// is held. Returning an error is safer than registering a second
			// sequence with the external owner after a hostile map mutation.
			return 0, nil, fmt.Errorf("s11: sequence %d became occupied during reservation", seq)
		}
		c.advanceSnapshotGenerationLocked()
		return seq, p, nil
	}
	return 0, nil, errors.New("s11: no free 24-bit transaction sequence")
}

func (c *Client) advanceSnapshotGenerationLocked() {
	c.snapshotGeneration++
	if c.snapshotGeneration == 0 {
		c.snapshotGeneration++
	}
}

func (c *Client) pendingSequenceOccupied(seq uint32) bool {
	for _, table := range []*sync.Map{&c.pendingCSR, &c.pendingMBR, &c.pendingDSR, &c.pendingRAB, &c.pendingDDNFI} {
		if _, occupied := table.Load(seq); occupied {
			return true
		}
	}
	return false
}

// NewClient creates a Client. Call SetHandler before Start to wire up the result callbacks.
func NewClient(cfg config.S11Config, log *zap.Logger) (*Client, error) {
	if cfg.TransactionTimeout <= 0 {
		cfg.TransactionTimeout = 3 * time.Second
	}
	return &Client{
		cfg: cfg,
		log: log,
		// Generation zero is reserved for an uninitialised/unsupported OAM
		// source.  A newly constructed, traffic-free client is therefore a
		// stable generation-one quiescent snapshot; every later ownership
		// mutation advances it under pendingSeqMu.
		snapshotGeneration: 1,
		recoveryPeers:      make(map[string]struct{}),
	}, nil
}

// SetHandler wires the result callback. Must be called before Start.
func (c *Client) SetHandler(h ResultHandler) { c.handler = h }

// TransactionEnvelope is the maximum time from the initial send through the
// final local timeout callback, excluding only scheduler latency.
func (c *Client) TransactionEnvelope() time.Duration {
	attempts := time.Duration(int(c.cfg.MaxRetries) + 1)
	const maxDuration = time.Duration(1<<63 - 1)
	if attempts > 0 && c.cfg.TransactionTimeout > maxDuration/attempts {
		return maxDuration
	}
	return c.cfg.TransactionTimeout * attempts
}

// Start binds the UDP socket and starts the receive loop. Blocks until the
// socket is closed; call in a goroutine.
func (c *Client) Start() error {
	address := net.JoinHostPort(c.cfg.BindAddress, strconv.Itoa(c.cfg.BindPort))
	lc := net.ListenConfig{Control: transportqos.Control(c.cfg.QoS.DSCP)}
	packetConn, err := lc.ListenPacket(context.Background(), "udp", address)
	if err != nil {
		return fmt.Errorf("s11: bind UDP %s: %w", address, err)
	}
	conn, ok := packetConn.(*net.UDPConn)
	if !ok {
		_ = packetConn.Close()
		return fmt.Errorf("s11: bind UDP %s: unexpected socket type %T", address, packetConn)
	}
	c.conn = conn
	c.log.Info("s11: listening", zap.String("addr", conn.LocalAddr().String()))
	if tos, configured, _ := transportqos.TOS(c.cfg.QoS.DSCP); configured {
		c.log.Info("s11: outbound QoS configured", zap.Int("dscp", *c.cfg.QoS.DSCP), zap.String("tos", fmt.Sprintf("0x%02x", tos)))
	}
	c.recvLoop()
	return nil
}

// LocalIP returns the locally bound IP (for use as the MME S11 source IP in F-TEID IEs).
// Valid after Start has been called and the socket is bound.
func (c *Client) LocalIP() net.IP {
	if c.conn == nil {
		return net.ParseIP(c.cfg.BindAddress)
	}
	return c.conn.LocalAddr().(*net.UDPAddr).IP
}

// Close shuts down the S11 UDP socket. The receive loop exits when the socket closes.
// Call after Shutdown has sent all outstanding DSRs.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// SendCSR sends a Create Session Request and records the pending correlation.
func (c *Client) SendCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest) error {
	return c.SendOwnedCSR(mmeUEID, req, nil)
}

// SendOwnedCSR reserves a globally unused 24-bit sequence and invokes
// register while the sequence allocator is still held, before publishing the
// local pending transaction or sending any datagram. This closes the
// response-before-owner-registration race for attach and secondary-PDN CSRs.
func (c *Client) SendOwnedCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest, register func(uint32) error) error {
	if req == nil || req.LocalS11TEID == 0 {
		return errors.New("s11: CSR requires a nonzero expected MME S11 TEID")
	}
	if strings.TrimSpace(req.SGWAddress) == "" {
		return errors.New("s11: CSR requires an exact SGW peer")
	}
	if strings.TrimSpace(req.CorrelationID) == "" {
		return errors.New("s11: CSR requires an immutable correlation ID")
	}
	request := *req
	peer := strings.TrimSpace(req.SGWAddress)
	c.recoveryMu.Lock()
	_, recoveryAlreadySent := c.recoveryPeers[peer]
	if !recoveryAlreadySent {
		counter := c.cfg.RecoveryRestartCounter
		request.RecoveryRestartCounter = &counter
	}
	seq, p, reserveErr := c.reservePendingSequence(&c.pendingCSR, func(seq uint32) *pending {
		return &pending{
			mmeUEID: mmeUEID, correlationID: req.CorrelationID,
			peer: peer, requestTEID: req.SGWC_TEID, mmeS11TEID: req.LocalS11TEID,
			wire: request.Encode(seq), remote: req.SGWAddress, done: make(chan struct{}),
		}
	}, register)
	if reserveErr != nil {
		c.recoveryMu.Unlock()
		return reserveErr
	}
	c.registerTransactionMonitor("csr")
	buf := p.wire
	if msg, err := gtpv2.Decode(buf); err == nil {
		c.log.Debug("s11: CSR encoded",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("seq", seq),
			zap.Int("csr_len", len(buf)),
			zap.Strings("csr_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("csr_ie_details", gtpv2.DetailedIESummary(msg.IEs)))
	}
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.recoveryMu.Unlock()
		c.completePendingExact(&c.pendingCSR, seq, p)
		c.finishTransactionMonitor("csr")
		metrics.S11MessagesTotal.WithLabelValues("csr", "send_error").Inc()
		return err
	}
	if !recoveryAlreadySent {
		c.recoveryPeers[peer] = struct{}{}
	}
	c.recoveryMu.Unlock()
	c.startTransactionMonitor(&c.pendingCSR, seq, "csr", p)
	c.log.Debug("s11: CSR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("csr", "sent").Inc()
	return nil
}

// SendMBR sends a Modify Bearer Request.
func (c *Client) SendMBR(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) error {
	if req == nil {
		return errors.New("s11: nil MBR")
	}
	if req.IdleMMERelocation {
		ip := req.MMEC_IP.To4()
		if req.SGWC_TEID == 0 || req.CorrelationID == "" || req.MMEC_TEID == 0 || req.ExpectedMMES11TEID != req.MMEC_TEID ||
			ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
			return errors.New("s11: idle MME relocation requires a correlated transaction and valid S11 endpoints")
		}
		if req.EBI != 0 || req.ENBU_TEID != 0 || len(req.ENBU_IP) != 0 || len(req.Bearers) != 0 {
			return errors.New("s11: idle MME relocation cannot set a radio bearer")
		}
	}
	if req.CorrelationID != "" && req.ExpectedMMES11TEID == 0 {
		return errors.New("s11: correlated MBR requires expected MME S11 TEID")
	}
	seq, p, reserveErr := c.reservePendingSequence(&c.pendingMBR, func(seq uint32) *pending {
		return &pending{
			mmeUEID: mmeUEID, correlationID: req.CorrelationID,
			peer: req.SGWAddress, requestTEID: req.SGWC_TEID, mmeS11TEID: req.ExpectedMMES11TEID,
			wire: req.Encode(seq), remote: req.SGWAddress, done: make(chan struct{}),
		}
	}, nil)
	if reserveErr != nil {
		return reserveErr
	}
	c.registerTransactionMonitor("mbr")
	buf := p.wire
	if msg, err := gtpv2.Decode(buf); err == nil {
		c.log.Debug("s11: MBR encoded",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("seq", seq),
			zap.Uint32("sgwc_teid", req.SGWC_TEID),
			zap.Uint8("ebi", req.EBI),
			zap.Uint32("enb_s1u_teid", req.ENBU_TEID),
			zap.String("enb_s1u_ipv4", req.ENBU_IP.String()),
			zap.Int("mbr_len", len(buf)),
			zap.Strings("mbr_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("mbr_ie_details", gtpv2.DetailedIESummary(msg.IEs)))
	}
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.completePendingExact(&c.pendingMBR, seq, p)
		c.finishTransactionMonitor("mbr")
		metrics.S11MessagesTotal.WithLabelValues("mbr", "send_error").Inc()
		return err
	}
	c.startTransactionMonitor(&c.pendingMBR, seq, "mbr", p)
	c.log.Debug("s11: MBR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("mbr", "sent").Inc()
	return nil
}

// SendDSR sends a Delete Session Request.
func (c *Client) SendDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest) error {
	return c.sendDSR(mmeUEID, req, nil)
}

// SendOwnedDSR registers the exact allocated sequence with the S1 procedure
// owner before the pending transaction is published or any datagram is sent.
func (c *Client) SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if register == nil {
		return errors.New("s11: owned DSR requires sequence registration")
	}
	return c.sendDSR(mmeUEID, req, register)
}

func (c *Client) sendDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if req == nil || req.LocalS11TEID == 0 {
		return errors.New("s11: DSR requires a nonzero expected MME S11 TEID")
	}
	seq, p, reserveErr := c.reservePendingSequence(&c.pendingDSR, func(seq uint32) *pending {
		return &pending{
			mmeUEID: mmeUEID, linkedEBI: req.EBI, correlationID: req.CorrelationID,
			peer: req.SGWAddress, requestTEID: req.SGWC_TEID, mmeS11TEID: req.LocalS11TEID,
			wire: req.Encode(seq), remote: req.SGWAddress, done: make(chan struct{}),
		}
	}, register)
	if reserveErr != nil {
		return reserveErr
	}
	c.registerTransactionMonitor("dsr")
	buf := p.wire
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.completePendingExact(&c.pendingDSR, seq, p)
		c.finishTransactionMonitor("dsr")
		metrics.S11MessagesTotal.WithLabelValues("dsr", "send_error").Inc()
		return err
	}
	c.startTransactionMonitor(&c.pendingDSR, seq, "dsr", p)
	c.log.Info("s11: DSR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("dsr", "sent").Inc()
	return nil
}

// SendRABR sends a Release Access Bearers Request.
func (c *Client) SendRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	seq, err := c.sendRABR(mmeUEID, req, nil)
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// SendOwnedRABR publishes the allocated sequence to the procedure owner before
// the request is stored or sent. If ownership registration fails, no wire or
// pending-map side effect occurs.
func (c *Client) SendOwnedRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest, register func(uint32) error) error {
	if register == nil {
		return fmt.Errorf("s11: owned RABR requires sequence registration")
	}
	_, err := c.sendRABR(mmeUEID, req, register)
	if err != nil {
		return fmt.Errorf("s11: owned RABR reservation: %w", err)
	}
	return nil
}

func (c *Client) sendRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest, register func(uint32) error) (uint32, error) {
	seq, p, reserveErr := c.reservePendingSequence(&c.pendingRAB, func(seq uint32) *pending {
		return &pending{
			mmeUEID:       mmeUEID,
			peer:          req.SGWAddress,
			requestTEID:   req.SGWC_TEID,
			mmeS11TEID:    req.MMES11TEID,
			apn:           req.APN,
			defaultEBI:    req.DefaultEBI,
			sessionState:  req.SessionState,
			lastS11Proc:   req.LastS11Procedure,
			transactionID: req.TransactionID,
			sentAt:        time.Now(),
			wire:          req.Encode(seq),
			remote:        req.SGWAddress,
			done:          make(chan struct{}),
		}
	}, register)
	if reserveErr != nil {
		return 0, reserveErr
	}
	c.registerTransactionMonitor("rabr")
	buf := p.wire
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.completePendingExact(&c.pendingRAB, seq, p)
		c.finishTransactionMonitor("rabr")
		metrics.S11MessagesTotal.WithLabelValues("rabr", "send_error").Inc()
		return 0, err
	}
	c.startTransactionMonitor(&c.pendingRAB, seq, "rabr", p)
	c.log.Info("s11: RABR sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("event", "rabr_sent"),
		zap.String("peer", req.SGWAddress),
		zap.String("apn", req.APN),
		zap.Uint8("default_ebi", req.DefaultEBI),
		zap.Uint32("mme_s11_teid", req.MMES11TEID),
		zap.Uint32("sgw_s11_teid", req.SGWC_TEID),
		zap.Uint32("sequence", seq),
		zap.Uint8("originating_node", req.OriginatingNode),
		zap.String("session_state", req.SessionState),
		zap.String("last_s11_procedure", req.LastS11Procedure),
		zap.String("transaction_id", req.TransactionID))
	metrics.S11MessagesTotal.WithLabelValues("rabr", "sent").Inc()
	return seq, nil
}

func (c *Client) SendCreateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta) error {
	buf := gtpv2.EncodeCreateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	buf := gtpv2.EncodeDownlinkDataNotificationAck(teid, seq, cause, delayValue)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendDDNFailureIndication(peer string, teid uint32, inboundSeq uint32, cause uint8, imsi string) (uint32, error) {
	if strings.TrimSpace(peer) == "" {
		return 0, errors.New("s11: DDN Failure Indication requires an exact SGW peer")
	}
	if teid == 0 {
		return 0, errors.New("s11: DDN Failure Indication requires an exact SGW receiver TEID")
	}
	excluded := inboundSeq & maxGTPv2Sequence
	seq, owner, reserveErr := c.reservePendingSequenceExcluding(&c.pendingDDNFI, &excluded, func(seq uint32) *pending {
		return &pending{
			peer: peer, requestTEID: teid,
			wire:   gtpv2.EncodeDownlinkDataNotificationFailureIndication(teid, seq, cause, imsi),
			remote: peer, done: make(chan struct{}),
		}
	}, nil)
	if reserveErr != nil {
		metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "reserve_error").Inc()
		return 0, reserveErr
	}
	if c.beforeDDNFailureSend != nil {
		c.beforeDDNFailureSend()
	}
	err := c.send(owner.wire, peer)
	_, _ = c.completePendingExact(&c.pendingDDNFI, seq, owner)
	if err != nil {
		metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "send_error").Inc()
		return seq, err
	}
	metrics.S11MessagesTotal.WithLabelValues("ddn_failure_indication", "sent").Inc()
	return seq, nil
}

func (c *Client) SendCreateBearerResponseWithPiggybackMBR(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta, mmeUEID uint32, mbr *gtpv2.ModifyBearerRequest) (uint32, error) {
	if mbr == nil || mbr.IdleMMERelocation {
		return 0, errors.New("s11: piggybacking requires an access bearer update")
	}
	cbResp := gtpv2.EncodeCreateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	var mbrRaw []byte
	var encodeErr error
	mbrSeq, p, reserveErr := c.reservePendingSequence(&c.pendingMBR, func(candidate uint32) *pending {
		mbrRaw = mbr.Encode(candidate)
		var piggy []byte
		piggy, encodeErr = gtpv2.EncodePiggybacked(cbResp, mbrRaw)
		return &pending{
			mmeUEID: mmeUEID, correlationID: mbr.CorrelationID,
			peer: peer, requestTEID: mbr.SGWC_TEID, mmeS11TEID: mbr.ExpectedMMES11TEID,
			wire: piggy, remote: peer, done: make(chan struct{}),
		}
	}, nil)
	if reserveErr != nil {
		return 0, reserveErr
	}
	if encodeErr != nil {
		c.completePendingExact(&c.pendingMBR, mbrSeq, p)
		return 0, encodeErr
	}
	c.registerTransactionMonitor("mbr")
	if err := c.sendResponse(p.wire, peer); err != nil {
		c.completePendingExact(&c.pendingMBR, mbrSeq, p)
		c.finishTransactionMonitor("mbr")
		metrics.S11MessagesTotal.WithLabelValues("mbr", "send_error").Inc()
		return 0, err
	}
	c.startTransactionMonitor(&c.pendingMBR, mbrSeq, "mbr", p)
	c.log.Info("s11: Create Bearer Response with piggybacked MBR sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("create_bearer_seq", seq),
		zap.Uint32("mbr_seq", mbrSeq),
		zap.Int("mbr_len", len(mbrRaw)))
	metrics.S11MessagesTotal.WithLabelValues("mbr", "sent").Inc()
	return mbrSeq, nil
}

func (c *Client) SendUpdateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.UpdateBearerBearer, meta *gtpv2.UpdateBearerResponseMeta) error {
	buf := gtpv2.EncodeUpdateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendDeleteBearerResponse(peer string, teid uint32, seq uint32, cause uint8, content gtpv2.DeleteBearerResponseContent, meta *gtpv2.DeleteBearerResponseMeta) error {
	buf := gtpv2.EncodeDeleteBearerResponseContentWithMeta(teid, seq, cause, content, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) send(buf []byte, remote string) error {
	if remote == "" {
		return fmt.Errorf("s11: missing selected SGW address")
	}
	sgwAddr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		return fmt.Errorf("s11: resolve selected SGW address %q: %w", remote, err)
	}
	_, err = c.conn.WriteToUDP(buf, sgwAddr)
	return err
}

func (c *Client) sendResponse(buf []byte, remote string) error {
	return c.trackTriggeredResponseSend(func() error {
		sgwAddr, err := net.ResolveUDPAddr("udp", remote)
		if err != nil {
			return fmt.Errorf("s11: resolve response peer %q: %w", remote, err)
		}
		_, err = c.conn.WriteToUDP(buf, sgwAddr)
		return err
	})
}

// sendResponseToUDP preserves the exact transport address admitted by the
// receive loop. Re-resolving remote.String() could reinterpret an IPv6 zone or
// hostname and would weaken triggered-response correlation.
func (c *Client) sendResponseToUDP(buf []byte, remote *net.UDPAddr) error {
	return c.trackTriggeredResponseSend(func() error {
		if remote == nil {
			return errors.New("s11: missing triggered-response peer")
		}
		_, err := c.conn.WriteToUDP(buf, remote)
		return err
	})
}

func (c *Client) trackTriggeredResponseSend(send func() error) error {
	c.pendingSeqMu.Lock()
	c.activeTriggeredResponseSends++
	c.advanceSnapshotGenerationLocked()
	c.pendingSeqMu.Unlock()
	defer func() {
		c.pendingSeqMu.Lock()
		c.activeTriggeredResponseSends--
		c.advanceSnapshotGenerationLocked()
		c.pendingSeqMu.Unlock()
	}()
	if c.beforeTriggeredResponseSend != nil {
		c.beforeTriggeredResponseSend()
	}
	return send()
}

// completePendingExact atomically gives a response, timeout, or local send
// failure ownership of the exact pending generation it observed. The pointer
// comparison prevents an old callback/monitor from deleting a newer request
// that reused the same 24-bit sequence after wrap.
func (c *Client) completePendingExact(table *sync.Map, seq uint32, expected *pending) (*pending, bool) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	return c.completePendingExactLocked(table, seq, expected)
}

func (c *Client) completePendingExactLocked(table *sync.Map, seq uint32, expected *pending) (*pending, bool) {
	if expected == nil || !table.CompareAndDelete(seq, expected) {
		return nil, false
	}
	close(expected.done)
	c.advanceSnapshotGenerationLocked()
	return expected, true
}

// claimPendingResultCallback atomically transfers an exact pending-map owner
// into a response-callback owner. A quiescence observer can therefore never
// see the request disappear between wire correlation and Handle*Result.
func (c *Client) claimPendingResultCallback(table *sync.Map, seq uint32, expected *pending, procedure string) (*pending, bool) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	if expected == nil || !table.CompareAndDelete(seq, expected) {
		return nil, false
	}
	close(expected.done)
	switch procedure {
	case "csr":
		c.callbackCSR++
	case "mbr":
		c.callbackMBR++
	case "dsr":
		c.callbackDSR++
	case "rabr":
		c.callbackRAB++
	default:
		panic("s11: unsupported result callback procedure " + procedure)
	}
	c.advanceSnapshotGenerationLocked()
	return expected, true
}

func (c *Client) finishResultCallback(procedure string) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	switch procedure {
	case "csr":
		c.callbackCSR--
	case "mbr":
		c.callbackMBR--
	case "dsr":
		c.callbackDSR--
	case "rabr":
		c.callbackRAB--
	}
	c.advanceSnapshotGenerationLocked()
}

func (c *Client) registerTransactionMonitor(procedure string) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	switch procedure {
	case "csr":
		c.monitorCSR++
	case "mbr":
		c.monitorMBR++
	case "dsr":
		c.monitorDSR++
	case "rabr":
		c.monitorRAB++
	default:
		panic("s11: unsupported transaction monitor procedure " + procedure)
	}
	c.advanceSnapshotGenerationLocked()
}

func (c *Client) startTransactionMonitor(table *sync.Map, seq uint32, procedure string, p *pending) {
	go func() {
		defer c.finishTransactionMonitor(procedure)
		c.monitorTransaction(table, seq, procedure, p)
	}()
}

func (c *Client) finishTransactionMonitor(procedure string) {
	c.pendingSeqMu.Lock()
	defer c.pendingSeqMu.Unlock()
	switch procedure {
	case "csr":
		c.monitorCSR--
	case "mbr":
		c.monitorMBR--
	case "dsr":
		c.monitorDSR--
	case "rabr":
		c.monitorRAB--
	}
	c.advanceSnapshotGenerationLocked()
}

func (c *Client) completePending(table *sync.Map, seq uint32) (*pending, bool) {
	value, ok := table.Load(seq)
	if !ok {
		return nil, false
	}
	return c.completePendingExact(table, seq, value.(*pending))
}

func (c *Client) completePendingFromPeer(table *sync.Map, seq uint32, remote *net.UDPAddr) (*pending, bool) {
	return c.completePendingFromPeerObserved(table, seq, remote, nil)
}

// completePendingFromPeerObserved exposes the Load -> exact-delete boundary
// only to deterministic package tests. Production always passes nil.
func (c *Client) completePendingFromPeerObserved(table *sync.Map, seq uint32, remote *net.UDPAddr, afterLoad func()) (*pending, bool) {
	p, ok := c.pendingFromPeer(table, seq, remote)
	if !ok {
		return nil, false
	}
	if afterLoad != nil {
		afterLoad()
	}
	return c.completePendingExact(table, seq, p)
}

func (c *Client) pendingFromPeer(table *sync.Map, seq uint32, remote *net.UDPAddr) (*pending, bool) {
	value, ok := table.Load(seq)
	if !ok {
		return nil, false
	}
	p := value.(*pending)
	expected, err := net.ResolveUDPAddr("udp", p.remote)
	if err != nil || expected.Port != remote.Port || !expected.IP.Equal(remote.IP) {
		metrics.S11MessagesTotal.WithLabelValues("response", "unexpected_peer").Inc()
		c.log.Warn("s11: correlated response from unexpected peer dropped",
			zap.Uint32("seq", seq),
			zap.String("remote", remote.String()))
		return nil, false
	}
	return p, true
}

func (c *Client) monitorTransaction(table *sync.Map, seq uint32, procedure string, p *pending) {
	timer := time.NewTimer(c.cfg.TransactionTimeout)
	defer timer.Stop()
	for retry := uint8(0); ; retry++ {
		select {
		case <-p.done:
			return
		case <-timer.C:
		}

		if retry >= c.cfg.MaxRetries {
			current, ok := c.completePendingExact(table, seq, p)
			if !ok {
				return
			}
			metrics.S11MessagesTotal.WithLabelValues(procedure, "timeout").Inc()
			err := fmt.Errorf("s11: %s transaction %d timed out after %d attempts", procedure, seq, int(c.cfg.MaxRetries)+1)
			c.log.Warn("s11: transaction timed out",
				zap.String("procedure", procedure),
				zap.Uint32("seq", seq),
				zap.Uint8("retries", c.cfg.MaxRetries))
			c.notifyTransactionFailure(procedure, seq, current, err)
			return
		}

		// A response can win between the timer firing and this check. At worst a
		// duplicate UDP request is emitted, which the peer's transaction cache
		// must handle; no second local completion callback can occur.
		select {
		case <-p.done:
			return
		default:
		}
		if err := c.send(p.wire, p.remote); err != nil {
			metrics.S11MessagesTotal.WithLabelValues(procedure, "retransmit_error").Inc()
			c.log.Warn("s11: transaction retransmit failed",
				zap.String("procedure", procedure),
				zap.Uint32("seq", seq),
				zap.Uint8("retry", retry+1),
				zap.Error(err))
		} else {
			metrics.S11MessagesTotal.WithLabelValues(procedure, "retransmitted").Inc()
		}
		timer.Reset(c.cfg.TransactionTimeout)
	}
}

func (c *Client) notifyTransactionFailure(procedure string, seq uint32, p *pending, err error) {
	if c.handler == nil {
		return
	}
	switch procedure {
	case "csr":
		c.handler.HandleCSRResult(p.mmeUEID, p.correlationID, pendingCSRResult(p, seq), err)
	case "mbr":
		c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, pendingMBRResult(p, seq), err)
	case "dsr":
		c.handler.HandleDSRResult(p.mmeUEID, p.correlationID, pendingDSRResult(p, seq), err)
	case "rabr":
		c.handler.HandleRABRResult(p.mmeUEID, pendingRABResult(p, seq), err)
	}
}

func pendingCSRResult(p *pending, seq uint32) *gtpv2.CreateSessionResponse {
	return &gtpv2.CreateSessionResponse{
		Peer: p.remote, SeqNum: seq, RequestedSGWCTEID: p.requestTEID,
		ExpectedMMES11TEID: p.mmeS11TEID,
	}
}

func pendingMBRResult(p *pending, seq uint32) *gtpv2.ModifyBearerResponse {
	return &gtpv2.ModifyBearerResponse{
		Peer: p.remote, SeqNum: seq, RequestedSGWCTEID: p.requestTEID,
		ExpectedMMES11TEID: p.mmeS11TEID,
	}
}

func pendingDSRResult(p *pending, seq uint32) *gtpv2.DeleteSessionResult {
	return &gtpv2.DeleteSessionResult{
		Peer: p.remote, SeqNum: seq, RequestedSGWCTEID: p.requestTEID,
		ExpectedMMES11TEID: p.mmeS11TEID, LinkedEBI: p.linkedEBI,
	}
}

func pendingRABResult(p *pending, seq uint32) *gtpv2.ReleaseAccessBearersResult {
	return &gtpv2.ReleaseAccessBearersResult{
		Peer:                       p.remote,
		SeqNum:                     seq,
		RequestedSGWCTEID:          p.requestTEID,
		RequestedMMES11TEID:        p.mmeS11TEID,
		APN:                        p.apn,
		DefaultEBI:                 p.defaultEBI,
		SessionState:               p.sessionState,
		LastSuccessfulS11Procedure: p.lastS11Proc,
		TransactionID:              p.transactionID,
		SentAt:                     p.sentAt,
		Elapsed:                    time.Since(p.sentAt),
	}
}

func (c *Client) nextSeq() uint32 {
	for {
		current := c.seq.Load()
		next := current + 1
		if next > maxGTPv2Sequence {
			next = 1
		}
		if c.seq.CompareAndSwap(current, next) {
			return next
		}
	}
}

func (c *Client) buildEchoResponse(seq uint32) []byte {
	return gtpv2.EncodeNoTEID(&gtpv2.Message{
		Type:   gtpv2.MsgEchoResponse,
		SeqNum: seq,
		IEs:    []gtpv2.IE{gtpv2.EncodeRecovery(c.cfg.RecoveryRestartCounter)},
	})
}

func (c *Client) recvLoop() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			c.log.Warn("s11: recv error", zap.Error(err))
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go c.dispatch(pkt, remote)
	}
}

func (c *Client) dispatch(pkt []byte, remote *net.UDPAddr) {
	msgs, err := gtpv2.DecodeAll(pkt)
	if err != nil {
		c.log.Warn("s11: decode error", zap.String("raw_hex", hex.EncodeToString(pkt)), zap.Error(err))
		return
	}
	for _, msg := range msgs {
		c.dispatchMessage(msg, pkt, remote)
	}
}

func (c *Client) dispatchMessage(msg *gtpv2.Message, pkt []byte, remote *net.UDPAddr) {
	switch msg.Type {
	case gtpv2.MsgEchoRequest:
		resp := c.buildEchoResponse(msg.SeqNum)
		if err := c.sendResponseToUDP(resp, remote); err != nil {
			c.log.Warn("s11: Echo Response send error", zap.String("remote", remote.String()), zap.Error(err))
			return
		}
		c.log.Debug("s11: Echo Request handled", zap.String("remote", remote.String()), zap.Uint32("seq", msg.SeqNum))

	case gtpv2.MsgCreateSessionResponse:
		p, ok := c.pendingFromPeer(&c.pendingCSR, msg.SeqNum, remote)
		if !ok {
			c.log.Warn("s11: CSRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		if msg.TEID != p.mmeS11TEID {
			metrics.S11MessagesTotal.WithLabelValues("csr", "unexpected_response_teid").Inc()
			c.log.Warn("s11: CSRsp with mismatched MME S11 TEID dropped",
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("response_header_teid", msg.TEID),
				zap.Uint32("expected_mme_s11_teid", p.mmeS11TEID))
			return
		}
		if _, completed := c.claimPendingResultCallback(&c.pendingCSR, msg.SeqNum, p, "csr"); !completed {
			c.log.Warn("s11: CSRsp lost exact pending ownership", zap.Uint32("seq", msg.SeqNum))
			return
		}
		defer c.finishResultCallback("csr")
		resp, decErr := gtpv2.DecodeCreateSessionResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("csr", "decode_error").Inc()
			// Retain the accepted cause and decoded SGW control-plane TEID
			// on malformed PAA/bearer errors. The exact owner may only use
			// these fields for Delete Session cleanup, never activation.
			envelope := resp
			if envelope == nil {
				envelope = pendingCSRResult(p, msg.SeqNum)
			}
			envelope.Peer = p.remote
			envelope.SeqNum = msg.SeqNum
			envelope.RequestedSGWCTEID = p.requestTEID
			envelope.ExpectedMMES11TEID = p.mmeS11TEID
			envelope.ResponseHeaderTEID = msg.TEID
			c.handler.HandleCSRResult(p.mmeUEID, p.correlationID, envelope, decErr)
			return
		}
		resp.Peer = p.remote
		resp.SeqNum = msg.SeqNum
		resp.RequestedSGWCTEID = p.requestTEID
		resp.ExpectedMMES11TEID = p.mmeS11TEID
		resp.ResponseHeaderTEID = msg.TEID
		causeDetails, _ := gtpv2.DecodeCauseDetails(gtpv2.FindIE(msg.IEs, gtpv2.IETypeCause, 0))
		if causeDetails == nil {
			causeDetails = &gtpv2.CauseDetails{}
		}
		c.log.Debug("s11: CSRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int("raw_csrsp_len", len(pkt)),
			zap.Strings("csrsp_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("csrsp_ie_details", gtpv2.DetailedIESummary(msg.IEs)),
			zap.Uint8("cause_flags", causeDetails.Flags),
			zap.Uint8("offending_ie_type", causeDetails.OffendingIEType),
			zap.Uint8("offending_ie_instance", causeDetails.OffendingIEInstance))
		if resp.Cause == gtpv2.CauseRequestAccepted {
			metrics.S11MessagesTotal.WithLabelValues("csr", "accepted").Inc()
		} else {
			metrics.S11MessagesTotal.WithLabelValues("csr", "rejected").Inc()
		}
		c.handler.HandleCSRResult(p.mmeUEID, p.correlationID, resp, nil)

	case gtpv2.MsgModifyBearerResponse:
		p, ok := c.pendingFromPeer(&c.pendingMBR, msg.SeqNum, remote)
		if !ok {
			c.log.Warn("s11: MBRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		// A correlated access MBR has an immutable expected local S11 TEID.
		// Validate it before closing the monitor/deleting the pending owner: a
		// forged or delayed wrong-TEID response must not wedge the higher-level
		// owner by consuming its only eventual exact-response/timeout callback.
		if p.mmeS11TEID != 0 && msg.TEID != p.mmeS11TEID {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "unexpected_response_teid").Inc()
			c.log.Warn("s11: MBRsp with mismatched MME S11 TEID dropped",
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("response_header_teid", msg.TEID),
				zap.Uint32("expected_mme_s11_teid", p.mmeS11TEID))
			return
		}
		if _, completed := c.claimPendingResultCallback(&c.pendingMBR, msg.SeqNum, p, "mbr"); !completed {
			c.log.Warn("s11: MBRsp lost exact pending ownership", zap.Uint32("seq", msg.SeqNum))
			return
		}
		defer c.finishResultCallback("mbr")
		resp, decErr := gtpv2.DecodeModifyBearerResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "decode_error").Inc()
			failed := pendingMBRResult(p, msg.SeqNum)
			failed.ResponseHeaderTEID = msg.TEID
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, failed, decErr)
			return
		}
		resp.Peer = p.remote
		resp.SeqNum = msg.SeqNum
		resp.RequestedSGWCTEID = p.requestTEID
		resp.ExpectedMMES11TEID = p.mmeS11TEID
		resp.ResponseHeaderTEID = msg.TEID
		c.log.Debug("s11: MBRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int("modified_bearers", len(resp.ModifiedBearers)),
			zap.Int("removed_bearers", len(resp.RemovedBearers)))
		if resp.Cause == gtpv2.CauseRequestAccepted || resp.Cause == gtpv2.CauseRequestAcceptedPartially {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "accepted").Inc()
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, resp, nil)
		} else {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "rejected").Inc()
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, resp,
				fmt.Errorf("s11: MBRsp cause %d", resp.Cause))
		}

	case gtpv2.MsgCreateBearerRequest:
		req, decErr := gtpv2.DecodeCreateBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Create Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			cause := gtpv2.DecodeErrorCause(decErr)
			resp := gtpv2.EncodeCreateBearerResponse(msg.TEID, msg.SeqNum, cause, nil)
			_ = c.sendResponseToUDP(resp, remote)
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.Int("bearer_count", len(req.Bearers)),
		}
		for i, b := range req.Bearers {
			fields = append(fields,
				zap.Uint8(fmt.Sprintf("bearer_%d_ebi", i), b.EBI),
				zap.Uint8(fmt.Sprintf("bearer_%d_qci", i), b.QCI),
				zap.Uint32(fmt.Sprintf("bearer_%d_sgw_s1u_teid", i), b.SGWS1UTEID),
				zap.String(fmt.Sprintf("bearer_%d_tft_hex", i), hex.EncodeToString(b.TFT)))
		}
		c.log.Debug("s11: Create Bearer Request received", fields...)
		if c.handler == nil {
			resp := gtpv2.EncodeCreateBearerResponse(req.TEID, req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers)
			_ = c.sendResponseToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("create_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleCreateBearerRequest(remote.String(), req)

	case gtpv2.MsgDownlinkDataNotification:
		req, decErr := gtpv2.DecodeDownlinkDataNotification(msg)
		if decErr != nil {
			c.log.Warn("s11: Downlink Data Notification decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			if c.handler != nil {
				c.handler.HandleDownlinkDataNotification(remote.String(), &gtpv2.DownlinkDataNotification{
					TEID:               msg.TEID,
					SeqNum:             msg.SeqNum,
					DecodeFailureCause: gtpv2.DecodeErrorCause(decErr),
				})
			}
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
		}
		if req.EBI != nil {
			fields = append(fields, zap.Uint8("ebi", *req.EBI))
		}
		if req.ARP != nil {
			fields = append(fields, zap.Uint8("arp", *req.ARP))
		}
		if req.IMSI != "" {
			fields = append(fields, zap.String("imsi", req.IMSI))
		}
		if req.SenderFTEID != nil {
			fields = append(fields,
				zap.Uint32("sender_fteid_teid", req.SenderFTEID.TEID),
				zap.String("sender_fteid_ip", req.SenderFTEID.IP.String()))
		}
		if req.DelayValue != nil {
			fields = append(fields, zap.Uint8("delay_value", *req.DelayValue))
		}
		fields = append(fields,
			zap.Bool("paging_service_info_present", len(req.PagingServiceInfo) > 0),
			zap.Int("unknown_ie_count", len(req.LowPriorityRawIEs)+len(req.AdditionalEBIRawIE)))
		c.log.Info("s11: Downlink Data Notification received", fields...)
		metrics.S11MessagesTotal.WithLabelValues("ddn", "received").Inc()
		if c.handler != nil {
			c.handler.HandleDownlinkDataNotification(remote.String(), req)
		}

	case gtpv2.MsgUpdateBearerRequest:
		req, decErr := gtpv2.DecodeUpdateBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Update Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			// A malformed request has no validated canonical S11 owner from
			// which to derive the SGW receiver TEID.
			resp := gtpv2.EncodeUpdateBearerResponse(0, msg.SeqNum, gtpv2.DecodeErrorCause(decErr), nil)
			_ = c.sendResponseToUDP(resp, remote)
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Int("bearer_count", len(req.Bearers)),
			zap.Uint8("pti", req.PTI),
			zap.Bool("pti_present", req.PTIPresent),
		}
		for i, b := range req.Bearers {
			fields = append(fields,
				zap.Uint8(fmt.Sprintf("bearer_%d_ebi", i), b.EBI),
				zap.Uint8(fmt.Sprintf("bearer_%d_qci", i), b.QCI),
				zap.String(fmt.Sprintf("bearer_%d_tft_hex", i), hex.EncodeToString(b.TFT)))
		}
		c.log.Debug("s11: Update Bearer Request received", fields...)
		if c.handler == nil {
			// No handler means there is no canonical S11 owner registry from
			// which to derive the peer's receiver TEID.
			resp := gtpv2.EncodeUpdateBearerResponse(0, req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers)
			_ = c.sendResponseToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("update_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleUpdateBearerRequest(remote.String(), req)

	case gtpv2.MsgDeleteBearerRequest:
		req, decErr := gtpv2.DecodeDeleteBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Delete Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			// A malformed request has no validated local session owner from
			// which to derive the SGW receiver TEID. Unknown/unresolved context
			// responses therefore carry TEID zero, never the inbound MME TEID.
			resp := gtpv2.EncodeDeleteBearerResponse(0, msg.SeqNum, gtpv2.DecodeErrorCause(decErr), nil)
			_ = c.sendResponseToUDP(resp, remote)
			return
		}
		c.log.Debug("s11: Delete Bearer Request received",
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Uint8("pti", req.PTI),
			zap.Bool("pti_present", req.PTIPresent),
			zap.Uint8("request_cause", req.Cause),
			zap.Bool("request_cause_present", req.CausePresent),
			zap.Uint8s("linked_ebis", req.LinkedEBIs),
			zap.Uint8s("ebis", req.EBIs))
		if c.handler == nil {
			// Without the S1/S11 owner registry the client cannot derive the
			// SGW receiver TEID required for a triggered response. Use TEID zero
			// rather than echoing the inbound MME receiver TEID.
			resp := gtpv2.EncodeDeleteBearerResponseContent(0, req.SeqNum, gtpv2.CauseServiceNotSupported,
				req.ResponseContent(gtpv2.CauseServiceNotSupported))
			_ = c.sendResponseToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("delete_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleDeleteBearerRequest(remote.String(), req)

	case gtpv2.MsgDeleteSessionResponse:
		p, ok := c.pendingFromPeer(&c.pendingDSR, msg.SeqNum, remote)
		if !ok {
			c.log.Warn("s11: DSRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		if msg.TEID != p.mmeS11TEID {
			metrics.S11MessagesTotal.WithLabelValues("dsr", "unexpected_response_teid").Inc()
			c.log.Warn("s11: DSRsp with mismatched MME S11 TEID dropped",
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("response_header_teid", msg.TEID),
				zap.Uint32("expected_mme_s11_teid", p.mmeS11TEID))
			return
		}
		if _, completed := c.claimPendingResultCallback(&c.pendingDSR, msg.SeqNum, p, "dsr"); !completed {
			c.log.Warn("s11: DSRsp lost exact pending ownership", zap.Uint32("seq", msg.SeqNum))
			return
		}
		defer c.finishResultCallback("dsr")
		cause, decErr := gtpv2.DecodeDeleteSessionResponse(msg)
		result := pendingDSRResult(p, msg.SeqNum)
		result.ResponseHeaderTEID = msg.TEID
		result.Cause = cause
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("dsr", "decode_error").Inc()
			c.handler.HandleDSRResult(p.mmeUEID, p.correlationID, result, decErr)
			return
		}
		c.log.Debug("s11: DSRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("linked_ebi", p.linkedEBI),
			zap.Uint8("cause", cause), zap.String("cause_name", gtpv2.CauseName(cause)))
		metrics.S11MessagesTotal.WithLabelValues("dsr", "received").Inc()
		if cause != gtpv2.CauseRequestAccepted {
			c.handler.HandleDSRResult(p.mmeUEID, p.correlationID, result, fmt.Errorf("s11: DSRsp cause %d", cause))
			return
		}
		c.handler.HandleDSRResult(p.mmeUEID, p.correlationID, result, nil)

	case gtpv2.MsgReleaseAccessBearersResponse:
		p, ok := c.pendingFromPeer(&c.pendingRAB, msg.SeqNum, remote)
		if !ok {
			c.log.Warn("s11: RABRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		if p.mmeS11TEID != 0 && msg.TEID != p.mmeS11TEID {
			metrics.S11MessagesTotal.WithLabelValues("rabr", "unexpected_response_teid").Inc()
			c.log.Warn("s11: RABRsp with mismatched MME S11 TEID dropped",
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("response_header_teid", msg.TEID),
				zap.Uint32("expected_mme_s11_teid", p.mmeS11TEID))
			return
		}
		if _, completed := c.claimPendingResultCallback(&c.pendingRAB, msg.SeqNum, p, "rabr"); !completed {
			c.log.Warn("s11: RABRsp lost exact pending ownership", zap.Uint32("seq", msg.SeqNum))
			return
		}
		defer c.finishResultCallback("rabr")
		resp, decErr := gtpv2.DecodeReleaseAccessBearersResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("rabr", "decode_error").Inc()
			c.handler.HandleRABRResult(p.mmeUEID, pendingRABResult(p, msg.SeqNum), decErr)
			return
		}
		result := pendingRABResult(p, msg.SeqNum)
		result.Peer = remote.String()
		result.ResponseHeaderTEID = msg.TEID
		result.Cause = resp.Cause
		c.log.Info("s11: RABRsp received",
			zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.String("event", "rabr_response"),
			zap.String("peer", remote.String()),
			zap.String("apn", p.apn),
			zap.Uint8("default_ebi", p.defaultEBI),
			zap.Uint32("sequence", msg.SeqNum),
			zap.Uint32("requested_sgw_s11_teid", p.requestTEID),
			zap.Uint32("response_header_teid", msg.TEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int64("elapsed_ms", result.Elapsed.Milliseconds()))
		if resp.Cause == gtpv2.CauseRequestAccepted {
			metrics.S11MessagesTotal.WithLabelValues("rabr", "accepted").Inc()
			c.handler.HandleRABRResult(p.mmeUEID, result, nil)
			return
		}
		metrics.S11MessagesTotal.WithLabelValues("rabr", "rejected").Inc()
		c.handler.HandleRABRResult(p.mmeUEID, result, fmt.Errorf("s11: RABRsp cause %d", resp.Cause))

	default:
		c.log.Debug("s11: unexpected message type", zap.Uint8("type", msg.Type))
	}
}

func ieListSummary(ies []gtpv2.IE) []string {
	out := make([]string, 0, len(ies))
	for _, ie := range ies {
		out = append(out, fmt.Sprintf("type=%d instance=%d len=%d", ie.Type, ie.Instance, len(ie.Value)))
	}
	return out
}
