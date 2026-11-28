// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	s1sctp "github.com/vectorcore/mme/internal/s1ap/sctp"
	"github.com/vectorcore/mme/internal/uecontext"
)

type protectedNASEgressWriter struct {
	err    error
	writes atomic.Int32
	closed atomic.Int32
}

func (w *protectedNASEgressWriter) WriteContext(context.Context, []byte) error {
	w.writes.Add(1)
	return w.err
}

func (w *protectedNASEgressWriter) Close() error {
	w.closed.Add(1)
	return nil
}

func installProtectedNASEgressFixture(t *testing.T, writer s1sctp.Writer) (*Server, *uecontext.Context, string, uint64) {
	t.Helper()
	srv := newTAUTestServer()
	const remote = "192.0.2.208:36412"
	const epoch = uint64(81)
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association")
	}
	ue := allocateTestUE(srv, remote, 0, true)
	ue.Lock()
	ue.ENBS1APID = 0 // present zero is a valid eNB UE S1AP ID
	ue.S1AssociationEpoch = epoch
	ue.S1BindingGeneration = 9
	ue.S1BindingState = uecontext.S1BindingActive
	// Models the authenticated inbound/InitialUE operation which owns every
	// production protected Service Reject call.
	ue.S1AssociationOperations = 1
	ue.ECMState = emm.ECMConnected
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg = 0
	ue.EncAlg = 0
	ue.Unlock()
	return srv, ue, remote, epoch
}

func TestProtectedNASPostReceiptCommitFailureConsumesCountAndTerminalisesOnlyE1(t *testing.T) {
	writer := newControlledAssociationWriter()
	srv, ue, remote, epoch := installProtectedNASEgressFixture(t, writer)

	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.sendProtectedNAS(
			ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "must not commit")
	}()
	var writeID byte
	select {
	case writeID = <-writer.submittedCh:
	case <-time.After(time.Second):
		t.Fatal("protected NAS was not submitted")
	}

	// Force the generation-checked, no-I/O publication to reject after the
	// exact FIFO receipt. The security COUNT was already consumed before FIFO
	// admission and must never be reused even though metadata cannot commit.
	ue.Lock()
	ue.S1BindingGeneration++
	ue.Unlock()
	writer.settle(t, writeID, nil)
	if err := <-sendDone; err == nil {
		t.Fatal("protected NAS reported success after forced post-receipt invalidation")
	}
	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 1 || last != "" {
		t.Fatalf("post-receipt failure state count=%d last=%q, want consumed COUNT and no metadata", count, last)
	}
	if !srv.associationTerminal(remote, epoch) || writer.closed.Load() == 0 {
		t.Fatalf("post-receipt failure did not terminalise E1: terminal=%t closes=%d",
			srv.associationTerminal(remote, epoch), writer.closed.Load())
	}

	newWriter := newControlledAssociationWriter()
	const epoch2 = uint64(82)
	if !srv.installAssociationTransport(remote, epoch2, make(chan []byte, 4), newWriter) {
		t.Fatal("install same-address E2")
	}
	if srv.associationTerminal(remote, epoch2) {
		t.Fatal("E1 protected-NAS commit failure poisoned E2")
	}
	if err := srv.sendToAssociation(remote, epoch2, []byte{0xfe}); err != nil {
		t.Fatalf("E2 send: %v", err)
	}
}

func TestProtectedNASConfirmedSuccessConsumesCountAndCommitsMetadata(t *testing.T) {
	writer := &protectedNASEgressWriter{}
	srv, ue, _, _ := installProtectedNASEgressFixture(t, writer)
	if err := srv.sendProtectedNAS(ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "test protected NAS"); err != nil {
		t.Fatalf("sendProtectedNAS: %v", err)
	}
	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 1 || last != "test protected NAS" {
		t.Fatalf("post-success state count=%d last=%q, want 1 and committed message", count, last)
	}
	if writer.writes.Load() != 1 || writer.closed.Load() != 0 {
		t.Fatalf("writer outcomes writes=%d closed=%d, want 1/0", writer.writes.Load(), writer.closed.Load())
	}
}

func TestProtectedNASAdmittedWriteErrorConsumesCountAndTerminalisesExactAssociation(t *testing.T) {
	writer := &protectedNASEgressWriter{err: errors.New("injected admitted SCTP error")}
	srv, ue, remote, epoch := installProtectedNASEgressFixture(t, writer)
	if err := srv.sendProtectedNAS(ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "must not commit"); err == nil {
		t.Fatal("sendProtectedNAS succeeded on injected write error")
	}
	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 1 {
		t.Fatalf("ambiguous admitted failure reused COUNT: got %d want 1", count)
	}
	if last != "" {
		t.Fatalf("failed egress committed procedure metadata %q", last)
	}
	if !srv.associationTerminal(remote, epoch) || writer.closed.Load() == 0 {
		t.Fatalf("failed exact association not terminal: terminal=%t closes=%d", srv.associationTerminal(remote, epoch), writer.closed.Load())
	}
	if err := srv.sendProtectedNAS(ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "retry"); err == nil {
		t.Fatal("terminal association admitted a retry")
	}
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.DLNASCount); got != 1 {
		t.Fatalf("terminal-association retry changed COUNT: got %d want 1", got)
	}
}

func TestProtectedNASFIFORejectionDoesNotConsumeCount(t *testing.T) {
	writer := &rejectingBatchOrderedWriter{}
	srv, ue, remote, epoch := installProtectedNASEgressFixture(t, writer)
	if err := srv.sendProtectedNAS(ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "must not admit"); err == nil {
		t.Fatal("sendProtectedNAS succeeded after FIFO rejection")
	}
	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 0 || last != "" {
		t.Fatalf("FIFO rejection state count=%d last=%q, want 0/empty", count, last)
	}
	if srv.associationTerminal(remote, epoch) || writer.closed.Load() != 0 {
		t.Fatalf("pre-FIFO rejection terminalised association: terminal=%t closes=%d",
			srv.associationTerminal(remote, epoch), writer.closed.Load())
	}
}

func TestProtectedServiceRejectRequiresConfirmedExactEpochBeforeSuccess(t *testing.T) {
	writer := &protectedNASEgressWriter{err: errors.New("injected Service Reject write error")}
	srv, ue, remote, epoch := installProtectedNASEgressFixture(t, writer)
	err := srv.sendProtectedServiceRejectForUE(
		ue, 644, 0, remote, epoch, emm.CauseNetworkFailure, "exact Service Reject")
	if err == nil {
		t.Fatal("protected Service Reject reported success before confirmed write")
	}
	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 1 || last != "" {
		t.Fatalf("failed Service Reject state count=%d last=%q, want consumed COUNT and no success metadata", count, last)
	}
	if !srv.associationTerminal(remote, epoch) {
		t.Fatal("Service Reject write failure did not terminalise exact association")
	}
}
