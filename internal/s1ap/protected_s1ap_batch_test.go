// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/uecontext"
)

type rejectingBatchOrderedWriter struct {
	submits atomic.Int32
	closed  atomic.Int32
}

func (w *rejectingBatchOrderedWriter) Enqueue([]byte, uint16) error { return nil }
func (w *rejectingBatchOrderedWriter) SubmitContext(context.Context, []byte, uint16) (<-chan error, error) {
	w.submits.Add(1)
	return nil, errors.New("injected FIFO rejection")
}
func (w *rejectingBatchOrderedWriter) WriteContextOnStream(context.Context, []byte, uint16) error {
	return errors.New("unexpected direct write")
}
func (w *rejectingBatchOrderedWriter) WriteContext(context.Context, []byte) error {
	return errors.New("unexpected direct write")
}
func (w *rejectingBatchOrderedWriter) DrainContext(context.Context) error { return nil }
func (w *rejectingBatchOrderedWriter) OutboundStreams() uint16            { return 2 }
func (w *rejectingBatchOrderedWriter) Close() error {
	w.closed.Add(1)
	return nil
}

var _ s1sctp.OrderedWriter = (*rejectingBatchOrderedWriter)(nil)

func testProtectedBatchBuilder(captured *[][]byte) protectedS1APBatchBuilder {
	return func(owner *uecontext.Context, protected [][]byte) (string, uint64, []byte, error) {
		*captured = make([][]byte, len(protected))
		for i := range protected {
			(*captured)[i] = append([]byte(nil), protected[i]...)
		}
		return owner.ENBGlobalID, owner.S1AssociationEpoch, []byte{0xaa, 0x01}, nil
	}
}

func TestProtectedS1APBatchConsumesConsecutiveCountsAfterLegacyAdmission(t *testing.T) {
	writer := &protectedNASEgressWriter{}
	srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
	var captured [][]byte
	committed := false
	err := srv.sendProtectedS1APBatch(ue.MMEUES1APID, ue, "test-batch",
		[][]byte{{0x02, 0x01}, {0x02, 0x02}}, testProtectedBatchBuilder(&captured), nil,
		func(*uecontext.Context, [][]byte) error { committed = true; return nil })
	if err != nil {
		t.Fatalf("sendProtectedS1APBatch: %v", err)
	}
	if !committed || len(captured) != 2 {
		t.Fatalf("receipt commit=%t protected=%d, want true/2", committed, len(captured))
	}
	if len(captured[0]) < 6 || len(captured[1]) < 6 || captured[0][5] != 0 || captured[1][5] != 1 {
		t.Fatalf("protected sequence numbers got %x / %x, want 0 / 1", captured[0], captured[1])
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if count != 2 {
		t.Fatalf("DL NAS COUNT got %d, want 2", count)
	}
}

func TestProtectedS1APBatchFIFORejectionDoesNotConsumeCountsOrPublishOwner(t *testing.T) {
	writer := &rejectingBatchOrderedWriter{}
	srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
	var captured [][]byte
	ownerReserved, committed := false, false
	err := srv.sendProtectedS1APBatch(ue.MMEUES1APID, ue, "test-batch-reject",
		[][]byte{{0x02, 0x01}, {0x02, 0x02}}, testProtectedBatchBuilder(&captured),
		func(*uecontext.Context, [][]byte) error { ownerReserved = true; return nil },
		func(*uecontext.Context, [][]byte) error { committed = true; return nil })
	if err == nil {
		t.Fatal("FIFO rejection reported success")
	}
	if !ownerReserved || committed {
		t.Fatalf("pre-FIFO owner reservation=%t receipt commit=%t, want true/false", ownerReserved, committed)
	}
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	if count != 0 {
		t.Fatalf("pre-FIFO failure consumed DL NAS COUNT: got %d want 0", count)
	}
	if got, classified := associationWriteOutcome(err); !classified || got {
		t.Fatalf("outcome admitted=%t classified=%t, want false/true", got, classified)
	}
	if writer.submits.Load() != 1 || writer.closed.Load() != 0 {
		t.Fatalf("writer submits=%d closes=%d, want 1/0", writer.submits.Load(), writer.closed.Load())
	}
}
