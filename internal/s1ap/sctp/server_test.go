// Modified for the Lodestar Networks distribution of VectorCore MME.

package sctp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	extsctp "github.com/ishidawataru/sctp"
)

type fakeWriteConn struct {
	mu          sync.Mutex
	n           int
	writeErr    error
	deadlineErr error
	block       bool
	started     chan struct{}
	startedOnce sync.Once
	release     chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
	closeCalls  atomic.Int32
	writes      atomic.Int32
	writtenData [][]byte
	streams     []uint16
}

func newFakeWriteConn() *fakeWriteConn {
	return &fakeWriteConn{
		started: make(chan struct{}),
		release: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (f *fakeWriteConn) SCTPWrite(data []byte, info *extsctp.SndRcvInfo) (int, error) {
	f.writes.Add(1)
	f.startedOnce.Do(func() { close(f.started) })
	if f.block {
		select {
		case <-f.release:
		case <-f.closed:
			return 0, errors.New("fake association closed")
		}
	}
	f.mu.Lock()
	f.writtenData = append(f.writtenData, append([]byte(nil), data...))
	f.streams = append(f.streams, info.Stream)
	n, err := f.n, f.writeErr
	f.mu.Unlock()
	if n < 0 {
		n = len(data)
	}
	return n, err
}

func (f *fakeWriteConn) SetWriteDeadline(time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deadlineErr
}

func (f *fakeWriteConn) Close() error {
	f.closeCalls.Add(1)
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func startTestAssociationWriter(t *testing.T, conn *fakeWriteConn) *associationWriter {
	t.Helper()
	w := &associationWriter{
		conn:            conn,
		send:            make(chan writeRequest, 6),
		done:            make(chan struct{}),
		stopped:         make(chan struct{}),
		outboundStreams: 2,
	}
	go w.run()
	t.Cleanup(func() {
		_ = w.Close()
		select {
		case <-w.stopped:
		case <-time.After(250 * time.Millisecond):
			t.Error("association writer did not stop")
		}
	})
	return w
}

func TestAssociationWriterConfirmedSuccess(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	w := startTestAssociationWriter(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := w.WriteContext(ctx, []byte{1, 2, 3}); err != nil {
		t.Fatalf("WriteContext: %v", err)
	}
	if got := conn.writes.Load(); got != 1 {
		t.Fatalf("SCTPWrite calls got %d, want 1", got)
	}
}

func TestAssociationWriterSingleFIFOOrdersEnqueueBeforeConfirmed(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	w := startTestAssociationWriter(t, conn)
	if err := w.Enqueue([]byte{0xa1}, 0); err != nil {
		t.Fatalf("Enqueue predecessor: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := w.WriteContextOnStream(ctx, []byte{0xb2}, 1); err != nil {
		t.Fatalf("confirmed successor: %v", err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writtenData) != 2 || len(conn.streams) != 2 {
		t.Fatalf("wire writes=%d streams=%d, want 2", len(conn.writtenData), len(conn.streams))
	}
	if len(conn.writtenData[0]) != 1 || conn.writtenData[0][0] != 0xa1 || conn.streams[0] != 0 {
		t.Fatalf("first wire item data=%x stream=%d, want a1/0", conn.writtenData[0], conn.streams[0])
	}
	if len(conn.writtenData[1]) != 1 || conn.writtenData[1][0] != 0xb2 || conn.streams[1] != 1 {
		t.Fatalf("second wire item data=%x stream=%d, want b2/1", conn.writtenData[1], conn.streams[1])
	}
}

func TestAssociationWriterBlockedConfirmedDoesNotDropConcurrentOrdinaryWrites(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.block = true
	w := startTestAssociationWriter(t, conn)

	confirmedDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		confirmedDone <- w.WriteContextOnStream(ctx, []byte{0xa1}, 1)
	}()
	select {
	case <-conn.started:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("confirmed predecessor did not enter SCTPWrite")
	}

	// Both a second UE-associated PDU and a connectionless stream-0 PDU must
	// enter the one FIFO while the predecessor is in the kernel. They must not
	// be dropped merely because another confirmed sender is waiting.
	if err := w.Enqueue([]byte{0xb2}, 1); err != nil {
		t.Fatalf("concurrent UE-associated enqueue: %v", err)
	}
	if err := w.Enqueue([]byte{0xc3}, 0); err != nil {
		t.Fatalf("concurrent non-UE enqueue: %v", err)
	}
	close(conn.release)
	if err := <-confirmedDone; err != nil {
		t.Fatalf("confirmed predecessor: %v", err)
	}

	deadline := time.Now().Add(250 * time.Millisecond)
	for conn.writes.Load() != 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writtenData) != 3 || len(conn.streams) != 3 {
		t.Fatalf("wire writes=%d streams=%d, want 3", len(conn.writtenData), len(conn.streams))
	}
	wantData := []byte{0xa1, 0xb2, 0xc3}
	wantStreams := []uint16{1, 1, 0}
	for i := range wantData {
		if len(conn.writtenData[i]) != 1 || conn.writtenData[i][0] != wantData[i] || conn.streams[i] != wantStreams[i] {
			t.Fatalf("wire[%d]=%x/stream%d, want %02x/stream%d", i, conn.writtenData[i], conn.streams[i], wantData[i], wantStreams[i])
		}
	}
}

func TestAssociationWriterInvariantSnapshotTracksFIFOAndKernelLifecycle(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.block = true
	w := startTestAssociationWriter(t, conn)

	initial := w.InvariantSnapshot()
	if initial.Generation == 0 {
		t.Fatal("initial invariant generation is zero")
	}
	if initial.PendingConfirmedWrites != 0 || initial.QueuedWrites != 0 || initial.ActiveKernelWrites != 0 {
		t.Fatalf("initial invariant snapshot = %+v, want all counts zero", initial)
	}

	var mutations atomic.Uint64
	w.SetInvariantMutationHook(func() { mutations.Add(1) })
	confirmedDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		confirmedDone <- w.WriteContextOnStream(ctx, []byte{0xa1}, 1)
	}()
	select {
	case <-conn.started:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("confirmed write did not enter SCTPWrite")
	}

	blocked := w.InvariantSnapshot()
	if blocked.PendingConfirmedWrites != 1 || blocked.QueuedWrites != 0 || blocked.ActiveKernelWrites != 1 {
		t.Fatalf("blocked invariant snapshot = %+v, want confirmed=1 queued=0 kernel=1", blocked)
	}
	if blocked.Generation <= initial.Generation {
		t.Fatalf("blocked generation=%d, want greater than initial=%d", blocked.Generation, initial.Generation)
	}

	if err := w.Enqueue([]byte{0xb2}, 0); err != nil {
		t.Fatalf("queue ordinary write: %v", err)
	}
	queued := w.InvariantSnapshot()
	if queued.PendingConfirmedWrites != 1 || queued.QueuedWrites != 1 || queued.ActiveKernelWrites != 1 {
		t.Fatalf("queued invariant snapshot = %+v, want confirmed=1 queued=1 kernel=1", queued)
	}

	close(conn.release)
	select {
	case err := <-confirmedDone:
		if err != nil {
			t.Fatalf("confirmed write: %v", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("confirmed write did not complete")
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		settled := w.InvariantSnapshot()
		if settled.PendingConfirmedWrites == 0 && settled.QueuedWrites == 0 && settled.ActiveKernelWrites == 0 {
			if settled.Generation <= queued.Generation {
				t.Fatalf("settled generation=%d, want greater than queued=%d", settled.Generation, queued.Generation)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("writer invariant state did not settle: %+v", settled)
		}
		time.Sleep(time.Millisecond)
	}
	if mutations.Load() == 0 {
		t.Fatal("invariant mutation hook was never called")
	}
}

func TestAssociationWriterDrainJoinsEveryEarlierFIFOAdmission(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.block = true
	w := startTestAssociationWriter(t, conn)
	if err := w.Enqueue([]byte{0xd1}, 1); err != nil {
		t.Fatalf("enqueue first: %v", err)
	}
	select {
	case <-conn.started:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("first FIFO write did not start")
	}
	if err := w.Enqueue([]byte{0xd2}, 0); err != nil {
		t.Fatalf("enqueue second: %v", err)
	}

	drainDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		drainDone <- w.DrainContext(ctx)
	}()
	select {
	case err := <-drainDone:
		t.Fatalf("drain completed before blocked predecessor: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(conn.release)
	if err := <-drainDone; err != nil {
		t.Fatalf("drain: %v", err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writtenData) != 2 || conn.writtenData[0][0] != 0xd1 || conn.writtenData[1][0] != 0xd2 {
		t.Fatalf("wire order after drain=%x, want d1,d2", conn.writtenData)
	}
}

func TestAssociationWriterRejectsUnavailableUEStream(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	w := startTestAssociationWriter(t, conn)
	w.outboundStreams = 1
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := w.WriteContextOnStream(ctx, []byte{1}, 1); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("unavailable UE stream error got %v", err)
	}
	if got := conn.writes.Load(); got != 0 {
		t.Fatalf("unavailable stream reached SCTPWrite %d times", got)
	}
}

func TestAssociationWriterShortWriteTerminalizesAssociation(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = 2
	w := startTestAssociationWriter(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err := w.WriteContext(ctx, []byte{1, 2, 3})
	if err == nil || !strings.Contains(err.Error(), "short write") {
		t.Fatalf("WriteContext error got %v, want short write", err)
	}
	select {
	case <-conn.closed:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("short write did not terminalize association")
	}
}

func TestAssociationWriterDeadlineInstallErrorPreventsWrite(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.deadlineErr = errors.New("deadline unsupported")
	w := startTestAssociationWriter(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err := w.WriteContext(ctx, []byte{1})
	if err == nil || !strings.Contains(err.Error(), "set write deadline") {
		t.Fatalf("WriteContext error got %v, want deadline error", err)
	}
	if got := conn.writes.Load(); got != 0 {
		t.Fatalf("SCTPWrite called %d times after deadline install failed", got)
	}
	select {
	case <-conn.closed:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("deadline error did not terminalize association")
	}
}

func TestAssociationWriterUnsupportedDeadlineStillWritesAsync(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.deadlineErr = syscall.EOPNOTSUPP
	w := startTestAssociationWriter(t, conn)
	if err := w.Enqueue([]byte{1, 2, 3}, 0); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for conn.writes.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := conn.writes.Load(); got != 1 {
		t.Fatalf("SCTPWrite calls got %d, want 1", got)
	}
	select {
	case <-conn.closed:
		t.Fatal("unsupported net.Conn deadline terminalized a usable SCTP association")
	default:
	}
}

func TestAssociationWriterUnsupportedDeadlineBoundsBlockedAsyncWrite(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.deadlineErr = syscall.EOPNOTSUPP
	conn.block = true
	w := startTestAssociationWriter(t, conn)
	start := time.Now()
	if err := w.Enqueue([]byte{1, 2, 3}, 0); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	select {
	case <-conn.started:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("async SCTPWrite did not start")
	}
	select {
	case <-conn.closed:
	case <-time.After(defaultAsyncWriteTimeout + 250*time.Millisecond):
		t.Fatal("unsupported-deadline async write exceeded its bound")
	}
	if elapsed := time.Since(start); elapsed < defaultAsyncWriteTimeout-100*time.Millisecond {
		t.Fatalf("async fallback closed prematurely after %s", elapsed)
	}
	select {
	case <-w.stopped:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("async writer did not join after fallback timeout")
	}
}

func TestAssociationWriterUnsupportedDeadlineTimeoutClosesAndJoinsWrite(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.deadlineErr = syscall.EOPNOTSUPP
	conn.block = true
	w := startTestAssociationWriter(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := w.WriteContext(ctx, []byte{1, 2, 3})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteContext error got %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("unsupported-deadline fallback did not converge promptly: %s", elapsed)
	}
	select {
	case <-conn.closed:
	default:
		t.Fatal("unsupported-deadline fallback did not close exact association")
	}
}

func TestAssociationWriterTimeoutClosesAndJoinsBlockedWrite(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.block = true // deliberately ignores its installed deadline
	w := startTestAssociationWriter(t, conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := w.WriteContext(ctx, []byte{1, 2, 3})
	if err == nil {
		t.Fatal("blocked write unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
		t.Fatalf("timed-out write did not converge promptly: %s", elapsed)
	}
	select {
	case <-conn.closed:
	default:
		t.Fatal("write timeout did not close exact association")
	}
	if got := conn.closeCalls.Load(); got == 0 {
		t.Fatal("write timeout did not call Close")
	}
}

func TestAssociationWriterBlockedAsyncCannotStrandConfirmedWrite(t *testing.T) {
	conn := newFakeWriteConn()
	conn.n = -1
	conn.block = true
	w := startTestAssociationWriter(t, conn)
	if err := w.Enqueue([]byte{9}, 1); err != nil {
		t.Fatalf("Enqueue async predecessor: %v", err)
	}
	select {
	case <-conn.started:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("async SCTPWrite did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := w.WriteContext(ctx, []byte{1})
	if err == nil {
		t.Fatal("confirmed write behind blocked async write unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
		t.Fatalf("confirmed write remained stranded behind async write: %s", elapsed)
	}
	select {
	case <-conn.closed:
	default:
		t.Fatal("stranded critical write did not terminalize association")
	}
}

func TestAssociationWriterQueueFullAndClosedAreDistinct(t *testing.T) {
	conn := newFakeWriteConn()
	w := &associationWriter{
		conn:            conn,
		send:            make(chan writeRequest, 1),
		done:            make(chan struct{}),
		stopped:         make(chan struct{}),
		outboundStreams: 2,
	}
	w.send <- writeRequest{ctx: context.Background(), data: []byte{0}, result: make(chan error, 1)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err := w.WriteContext(ctx, []byte{1})
	cancel()
	if err == nil || !strings.Contains(err.Error(), "write submission") {
		t.Fatalf("full queue error got %v, want bounded submission timeout", err)
	}
	if conn.closeCalls.Load() != 0 {
		t.Fatal("queue-full submission incorrectly closed association")
	}
	_ = w.Close()
	err = w.WriteContext(context.Background(), []byte{2})
	if err == nil || !strings.Contains(err.Error(), "closed before write") {
		t.Fatalf("closed association error got %v", err)
	}
}
