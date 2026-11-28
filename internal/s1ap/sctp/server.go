// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package sctp provides the SCTP transport layer for S1AP.
// Each SCTP association corresponds to one eNodeB connection.
package sctp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ishidawataru/sctp"
	"github.com/vectorcore/mme/internal/transportqos"
	"go.uber.org/zap"
)

const (
	s1apPPID                    uint32 = 18
	defaultAsyncWriteTimeout           = time.Second
	writeTerminationJoinTimeout        = time.Second
)

// MessageHandler is called for each received SCTP message (one complete S1AP PDU).
// remoteAddr identifies the sending eNB. sendCh is the channel for sending replies to this eNB.
type MessageHandler func(remoteAddr string, associationEpoch uint64, data []byte)

// Writer completes only after SCTPWrite has returned for the PDU. Success
// therefore means the kernel accepted the write on the still-live
// association, rather than merely that a local userspace queue had room.
type Writer interface {
	WriteContext(ctx context.Context, data []byte) error
	// Close terminalises this exact association instance and unblocks any
	// in-flight write. It is idempotent.
	Close() error
}

// OrderedWriter exposes the production association's single FIFO write lane.
// Enqueue and WriteContextOnStream share that lane, so an earlier ordinary PDU
// can never be overtaken by a later confirmed PDU. Tests and legacy channel
// fixtures may implement only Writer; live SCTP associations always implement
// OrderedWriter.
type OrderedWriter interface {
	Writer
	Enqueue(data []byte, stream uint16) error
	// SubmitContext atomically admits one receipt-bearing write to the same
	// FIFO used by Enqueue.  The caller may release its transport-publication
	// lock after submission and then wait on the receipt without allowing a
	// reconnect to overtake the admitted PDU.
	SubmitContext(ctx context.Context, data []byte, stream uint16) (<-chan error, error)
	WriteContextOnStream(ctx context.Context, data []byte, stream uint16) error
	// DrainContext is a no-wire FIFO barrier. Success proves that every write
	// admitted before the barrier reached a terminal syscall outcome.
	DrainContext(ctx context.Context) error
	OutboundStreams() uint16
}

// WriterInvariantSnapshot is a counts-only, internally consistent view of one
// association FIFO.  It deliberately exposes no remote address, payload,
// stream or epoch identifier.
type WriterInvariantSnapshot struct {
	Generation             uint64
	PendingConfirmedWrites int
	QueuedWrites           int
	ActiveKernelWrites     int
}

// InvariantWriter is implemented by the production association writer.  It is
// optional so deterministic/legacy Writer fixtures do not need to fabricate
// production queue state.
type InvariantWriter interface {
	InvariantSnapshot() WriterInvariantSnapshot
	SetInvariantMutationHook(func())
}

// ConnectHandler is called when a new SCTP association is established.
type ConnectHandler func(remoteAddr string, associationEpoch uint64, sendCh chan<- []byte, writer Writer)

type writeRequest struct {
	ctx     context.Context
	data    []byte
	stream  uint16
	result  chan error
	barrier bool
}

type sctpWriteConn interface {
	SCTPWrite([]byte, *sctp.SndRcvInfo) (int, error)
	SetWriteDeadline(time.Time) error
	Close() error
}

type associationWriter struct {
	conn            sctpWriteConn
	send            chan writeRequest
	done            chan struct{}
	stopped         chan struct{}
	once            sync.Once
	closed          atomic.Bool
	outboundStreams uint16

	invariantMu             sync.Mutex
	invariantGeneration     uint64
	pendingConfirmedWrites  int
	queuedWrites            int
	activeKernelWrites      int
	invariantMutationHookMu sync.RWMutex
	invariantMutationHook   func()
}

func (w *associationWriter) SetInvariantMutationHook(hook func()) {
	if w == nil {
		return
	}
	w.invariantMutationHookMu.Lock()
	w.invariantMutationHook = hook
	w.invariantMutationHookMu.Unlock()
}

func (w *associationWriter) notifyInvariantMutation() {
	w.invariantMutationHookMu.RLock()
	hook := w.invariantMutationHook
	w.invariantMutationHookMu.RUnlock()
	if hook != nil {
		hook()
	}
}

func (w *associationWriter) mutateInvariant(deltaConfirmed, deltaQueued, deltaKernel int) {
	w.invariantMu.Lock()
	if w.invariantGeneration == 0 {
		w.invariantGeneration = 1
	}
	w.pendingConfirmedWrites += deltaConfirmed
	w.queuedWrites += deltaQueued
	w.activeKernelWrites += deltaKernel
	w.invariantGeneration++
	w.invariantMu.Unlock()
	w.notifyInvariantMutation()
}

func (w *associationWriter) InvariantSnapshot() WriterInvariantSnapshot {
	if w == nil {
		return WriterInvariantSnapshot{}
	}
	w.invariantMu.Lock()
	defer w.invariantMu.Unlock()
	if w.invariantGeneration == 0 {
		w.invariantGeneration = 1
	}
	return WriterInvariantSnapshot{
		Generation:             w.invariantGeneration,
		PendingConfirmedWrites: w.pendingConfirmedWrites,
		QueuedWrites:           w.queuedWrites,
		ActiveKernelWrites:     w.activeKernelWrites,
	}
}

func (w *associationWriter) WriteContext(ctx context.Context, data []byte) error {
	return w.WriteContextOnStream(ctx, data, 0)
}

func (w *associationWriter) WriteContextOnStream(ctx context.Context, data []byte, stream uint16) error {
	receipt, err := w.SubmitContext(ctx, data, stream)
	if err != nil {
		return err
	}
	return w.waitReceipt(ctx, receipt)
}

func (w *associationWriter) SubmitContext(ctx context.Context, data []byte, stream uint16) (<-chan error, error) {
	if w == nil {
		return nil, fmt.Errorf("sctp: nil association writer")
	}
	if ctx == nil {
		return nil, fmt.Errorf("sctp: nil write context")
	}
	if w.outboundStreams == 0 || stream >= w.outboundStreams {
		return nil, fmt.Errorf("sctp: outbound stream %d unavailable (negotiated streams=%d)", stream, w.outboundStreams)
	}
	req := writeRequest{ctx: ctx, data: append([]byte(nil), data...), stream: stream, result: make(chan error, 1)}
	w.mutateInvariant(1, 1, 0)
	select {
	case w.send <- req:
		return req.result, nil
	case <-w.done:
		w.mutateInvariant(-1, -1, 0)
		return nil, fmt.Errorf("sctp: association closed before write")
	case <-ctx.Done():
		w.mutateInvariant(-1, -1, 0)
		return nil, fmt.Errorf("sctp: write submission: %w", ctx.Err())
	}
}

func (w *associationWriter) waitReceipt(ctx context.Context, receipt <-chan error) error {
	select {
	case err := <-receipt:
		return err
	case <-w.done:
		return w.joinReceipt(receipt, fmt.Errorf("sctp: association closed during write"))
	case <-ctx.Done():
		// A timeout cannot be reported while the syscall remains able to
		// complete later. Terminalise the exact association, then join the
		// writer outcome (within a second independent bound).
		_ = w.Close()
		return w.joinReceipt(receipt, fmt.Errorf("sctp: write completion: %w", ctx.Err()))
	}
}

func (w *associationWriter) DrainContext(ctx context.Context) error {
	if w == nil {
		return fmt.Errorf("sctp: nil association writer")
	}
	if ctx == nil {
		return fmt.Errorf("sctp: nil drain context")
	}
	req := writeRequest{ctx: ctx, result: make(chan error, 1), barrier: true}
	w.mutateInvariant(1, 1, 0)
	select {
	case w.send <- req:
	case <-w.done:
		w.mutateInvariant(-1, -1, 0)
		return fmt.Errorf("sctp: association closed before drain")
	case <-ctx.Done():
		w.mutateInvariant(-1, -1, 0)
		return fmt.Errorf("sctp: drain submission: %w", ctx.Err())
	}
	return w.waitReceipt(ctx, req.result)
}

func (w *associationWriter) Enqueue(data []byte, stream uint16) error {
	if w == nil {
		return fmt.Errorf("sctp: nil association writer")
	}
	if w.outboundStreams == 0 || stream >= w.outboundStreams {
		return fmt.Errorf("sctp: outbound stream %d unavailable (negotiated streams=%d)", stream, w.outboundStreams)
	}
	if w.closed.Load() {
		return fmt.Errorf("sctp: association closed before enqueue")
	}
	req := writeRequest{ctx: context.Background(), data: append([]byte(nil), data...), stream: stream}
	w.mutateInvariant(0, 1, 0)
	select {
	case w.send <- req:
		return nil
	case <-w.done:
		w.mutateInvariant(0, -1, 0)
		return fmt.Errorf("sctp: association closed before enqueue")
	default:
		w.mutateInvariant(0, -1, 0)
		return fmt.Errorf("sctp: association write queue full")
	}
}

func (w *associationWriter) OutboundStreams() uint16 {
	if w == nil {
		return 0
	}
	return w.outboundStreams
}

func (w *associationWriter) joinReceipt(receipt <-chan error, fallback error) error {
	timer := time.NewTimer(writeTerminationJoinTimeout)
	defer timer.Stop()
	select {
	case err := <-receipt:
		return err
	case <-w.stopped:
		select {
		case err := <-receipt:
			return err
		default:
			return fallback
		}
	case <-timer.C:
		return fmt.Errorf("%w; association closed but SCTP writer did not join", fallback)
	}
}

func (w *associationWriter) Close() error {
	if w == nil {
		return nil
	}
	var closeErr error
	w.once.Do(func() {
		w.closed.Store(true)
		close(w.done)
		closeErr = w.conn.Close()
	})
	return closeErr
}

func (w *associationWriter) run() {
	defer func() {
		w.failPending(fmt.Errorf("sctp: association writer stopped"))
		close(w.stopped)
	}()
	for {
		select {
		case req := <-w.send:
			w.mutateInvariant(0, -1, 0)
			select {
			case <-w.done:
				if req.result != nil {
					w.mutateInvariant(-1, 0, 0)
					req.result <- fmt.Errorf("sctp: association closed before syscall")
				}
				continue
			case <-req.ctx.Done():
				if req.result != nil {
					w.mutateInvariant(-1, 0, 0)
					req.result <- fmt.Errorf("sctp: write cancelled before syscall: %w", req.ctx.Err())
				}
				continue
			default:
			}
			if req.barrier {
				w.mutateInvariant(-1, 0, 0)
				req.result <- nil
				continue
			}
			deadline := time.Now().Add(defaultAsyncWriteTimeout)
			if ctxDeadline, ok := req.ctx.Deadline(); ok {
				deadline = ctxDeadline
			}
			w.mutateInvariant(0, 0, 1)
			err := w.write(req.data, req.stream, deadline)
			w.mutateInvariant(0, 0, -1)
			if req.result != nil {
				w.mutateInvariant(-1, 0, 0)
				req.result <- err
			}
			if err != nil {
				_ = w.Close()
				return
			}
		case <-w.done:
			return
		}
	}
}

func (w *associationWriter) write(data []byte, stream uint16, deadline time.Time) error {
	deadlineInstalled := true
	var fallbackTimer *time.Timer
	var fallbackExpired chan struct{}
	if err := w.conn.SetWriteDeadline(deadline); err != nil {
		// github.com/ishidawataru/sctp currently implements net.Conn's
		// deadline methods as EOPNOTSUPP on Linux.  That is a transport
		// capability result, not an SCTP association failure. Preserve the
		// bounded-write contract with an explicit timer which terminalises the
		// exact association if SCTPWrite does not return by the deadline.
		if !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOTSUP) {
			return fmt.Errorf("sctp: set write deadline: %w", err)
		}
		deadlineInstalled = false
		if !time.Now().Before(deadline) {
			_ = w.Close()
			return fmt.Errorf("sctp: write deadline expired before syscall: %w", context.DeadlineExceeded)
		}
		fallbackExpired = make(chan struct{})
		fallbackTimer = time.AfterFunc(time.Until(deadline), func() {
			_ = w.Close()
			close(fallbackExpired)
		})
	}
	n, err := w.conn.SCTPWrite(data, &sctp.SndRcvInfo{Stream: stream, PPID: s1apPPID})
	if fallbackTimer != nil {
		if !fallbackTimer.Stop() {
			<-fallbackExpired
			return fmt.Errorf("sctp: write deadline expired: %w", context.DeadlineExceeded)
		}
		// A successful Stop can still race slightly past the absolute
		// deadline before the timer callback starts. Treat that boundary as a
		// timeout as well; a late write has an ambiguous peer outcome.
		if !time.Now().Before(deadline) {
			_ = w.Close()
			return fmt.Errorf("sctp: write deadline expired: %w", context.DeadlineExceeded)
		}
	}
	if deadlineInstalled {
		if resetErr := w.conn.SetWriteDeadline(time.Time{}); err == nil && resetErr != nil {
			err = fmt.Errorf("sctp: clear write deadline: %w", resetErr)
		}
	}
	if err == nil && n != len(data) {
		err = fmt.Errorf("sctp: short write: wrote %d of %d bytes", n, len(data))
	}
	return err
}

func (w *associationWriter) failPending(err error) {
	for {
		select {
		case req := <-w.send:
			w.mutateInvariant(0, -1, 0)
			if req.result != nil {
				w.mutateInvariant(-1, 0, 0)
				req.result <- err
			}
		default:
			return
		}
	}
}

// DisconnectHandler is called when an SCTP association is closed.
type DisconnectHandler func(remoteAddr string, associationEpoch uint64, sendCh chan<- []byte, writer Writer)

// Server listens on an SCTP address for incoming S1AP connections.
type Server struct {
	bindAddr     string
	port         int
	dscp         *int
	log          *zap.Logger
	onMessage    MessageHandler
	onConnect    ConnectHandler
	onDisconnect DisconnectHandler

	mu        sync.Mutex
	listener  net.Listener
	conns     map[*sctp.SCTPConn]struct{}
	closed    bool
	nextEpoch atomic.Uint64
}

// NewServer creates an SCTP server that will call onMessage for each S1AP PDU received.
func NewServer(bindAddr string, port int, dscp *int, log *zap.Logger,
	onConnect ConnectHandler, onMessage MessageHandler, onDisconnect DisconnectHandler) *Server {
	return &Server{
		bindAddr:     bindAddr,
		port:         port,
		dscp:         dscp,
		log:          log,
		onMessage:    onMessage,
		onConnect:    onConnect,
		onDisconnect: onDisconnect,
		conns:        make(map[*sctp.SCTPConn]struct{}),
	}
}

// Listen starts the SCTP listener (blocking). Returns on fatal error.
func (s *Server) Listen() error {
	addr := &sctp.SCTPAddr{
		IPAddrs: []net.IPAddr{{IP: net.ParseIP(s.bindAddr)}},
		Port:    s.port,
	}
	socketCfg := &sctp.SocketConfig{Control: func(network, address string, raw syscall.RawConn) error {
		return transportqos.Control(s.dscp)(network, address, raw)
	}}
	ln, err := socketCfg.Listen("sctp", addr)
	if err != nil {
		return fmt.Errorf("sctp: listen %s:%d: %w", s.bindAddr, s.port, err)
	}
	defer ln.Close()
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	s.log.Info("s1ap: SCTP listening", zap.String("addr", fmt.Sprintf("%s:%d", s.bindAddr, s.port)))
	if tos, configured, _ := transportqos.TOS(s.dscp); configured {
		s.log.Info("s1ap: outbound QoS configured", zap.Int("dscp", *s.dscp), zap.String("tos", fmt.Sprintf("0x%02x", tos)))
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return fmt.Errorf("sctp: accept: %w", err)
		}
		sctpConn := conn.(*sctp.SCTPConn)
		if err := transportqos.Apply(s.dscp, sctpConn); err != nil {
			_ = sctpConn.Close()
			s.log.Warn("s1ap: SCTP accepted association QoS failed", zap.Error(err))
			continue
		}
		go s.handleConn(sctpConn)
	}
}

// Close stops the listener and closes every active eNB SCTP association,
// unblocking Listen's Accept loop and each handleConn's Read loop so the
// server shuts down without leaking sockets or goroutines.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	conns := make([]*sctp.SCTPConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *Server) handleConn(conn *sctp.SCTPConn) {
	remote := conn.RemoteAddr().String()
	epoch := s.nextEpoch.Add(1)
	s.log.Info("s1ap: new SCTP connection", zap.String("remote", remote))
	status, err := conn.GetStatus()
	if err != nil {
		s.log.Error("s1ap: cannot read negotiated SCTP stream count", zap.String("remote", remote), zap.Error(err))
		_ = conn.Close()
		return
	}
	// TS 36.412 reserves stream 0 for non-UE-associated signalling and
	// requires at least one different stream for UE-associated signalling.
	// Fail the association closed rather than silently transmitting UE traffic
	// on the reserved stream when the peer negotiated fewer than two streams.
	if status.Ostreams < 2 {
		s.log.Error("s1ap: rejecting SCTP association without a UE-associated stream",
			zap.String("remote", remote), zap.Uint16("outbound_streams", status.Ostreams))
		_ = conn.Close()
		return
	}

	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.mu.Unlock()

	async := make(chan []byte, 64)
	writer := &associationWriter{conn: conn, send: make(chan writeRequest, 72), done: make(chan struct{}), stopped: make(chan struct{}), outboundStreams: status.Ostreams, invariantGeneration: 1}
	go writer.run()
	if s.onConnect != nil {
		s.onConnect(remote, epoch, async, writer)
	}

	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = writer.Close()
		s.log.Info("s1ap: SCTP connection closed", zap.String("remote", remote))
		if s.onDisconnect != nil {
			s.onDisconnect(remote, epoch, async, writer)
		}
	}()

	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.log.Debug("s1ap: SCTP read error", zap.String("remote", remote), zap.Error(err))
			return
		}
		if n == 0 {
			continue
		}
		// Copy into a new slice so the goroutine holds a safe reference
		msg := make([]byte, n)
		copy(msg, buf[:n])
		s.onMessage(remote, epoch, msg)
	}
}
