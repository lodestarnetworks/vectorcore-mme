// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"errors"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type sourceReleaseTestWriter struct {
	failFirstTAUOrderedWriter
	receipt func() error
}

func (w *sourceReleaseTestWriter) SubmitContext(ctx context.Context, data []byte, stream uint16) (<-chan error, error) {
	rc, err := w.failFirstTAUOrderedWriter.SubmitContext(ctx, data, stream)
	if err != nil || w.receipt == nil {
		return rc, err
	}
	result := make(chan error, 1)
	result <- w.receipt()
	return result, nil
}

func TestS1HandoverSourceReleaseWriteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		failures, attempts, admitted int
		metric                       string
		events                       float64
	}{
		{"pre_fifo_then_sent", 1, 2, 1, "pre_fifo_failure", 1}, {"bounded_rejection", 3, 2, 0, "pre_fifo_failure", 2},
		{"ambiguous_receipt", 0, 1, 1, "unconfirmed", 1}, {"immediate_release_complete", 0, 1, 1, "sent", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := beginMultipleSessionHandover(t)
			acknowledgeMultipleSessionHandover(f, 5, 6, 7)
			mustReceiveReplacementTest(t, f.sourceWriter.writes, "source handover command")
			notify := buildHONotifyIEs(f.ue.MMEUES1APID, 200)
			targetFields := x2CompleteRequest(t, f.ue.MMEUES1APID, 200, 8128)
			for i := range notify {
				for _, field := range targetFields {
					if (field.ID == pdu.IETAI || field.ID == pdu.IECGI) && field.ID == notify[i].ID {
						notify[i].Value = field.Value
					}
				}
			}
			f.srv.handleHandoverNotify(f.target, &pdu.PDU{AssociationEpoch: 12}, notify)
			first := mustReceiveReplacementTest(t, f.s11.mbrCalls, "Internet or IMS gateway update")
			second := mustReceiveReplacementTest(t, f.s11.mbrCalls, "remaining gateway update")
			w := &sourceReleaseTestWriter{failFirstTAUOrderedWriter: failFirstTAUOrderedWriter{failures: tc.failures}}
			switch tc.name {
			case "ambiguous_receipt":
				w.receipt = func() error { return errors.New("source SCTP receipt failed") }
			case "immediate_release_complete":
				w.receipt = func() error {
					f.srv.handleUEContextReleaseComplete(f.source, &pdu.PDU{AssociationEpoch: 11}, []pdu.ProtocolIE{
						{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.ue.MMEUES1APID)},
						{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(100)},
					})
					return nil
				}
			}
			record, _ := f.srv.sctpAssociations.Load(s1AssociationKey{Remote: f.source, Epoch: 11})
			record.(*s1AssociationTransport).Writer = w
			beforeCleanup := counterVecValue(metrics.HandoverTotal, "source_cleanup", tc.metric)
			beforeExecution := counterVecValue(metrics.HandoverTotal, "execution", "success")
			for _, req := range []*gtpv2.ModifyBearerRequest{first, second} {
				f.complete(req, x2MBRResponse(req), nil)
			}
			if counterVecValue(metrics.HandoverTotal, "source_cleanup", tc.metric)-beforeCleanup != tc.events ||
				counterVecValue(metrics.HandoverTotal, "execution", "success")-beforeExecution != 1 {
				t.Fatal("cleanup outcome was not recorded separately from successful mobility")
			}
			attempts, sent := w.snapshot()
			if attempts != tc.attempts || len(sent) != tc.admitted {
				t.Fatalf("source attempts/admissions = %d/%d, want %d/%d", attempts, len(sent), tc.attempts, tc.admitted)
			}
			for _, b := range sent {
				msg, err := pdu.Decode(b)
				if err != nil {
					t.Fatal(err)
				}
				mme, enb := decodeUES1APIDsFromReleaseCommand(t, msg)
				if msg.ProcedureCode != pdu.ProcUEContextRelease || mme != f.ue.MMEUES1APID || enb != 100 {
					t.Fatal("wrong source Release Command")
				}
			}
			f.ue.Lock()
			defer f.ue.Unlock()
			if f.ue.ENBGlobalID != f.target || f.ue.S1AssociationEpoch != 12 || f.ue.ENBS1APID != 200 || f.ue.S1AssociationOperations != 0 || f.ue.S1PathSwitchPending {
				t.Fatal("source cleanup affected the committed target")
			}
			if tc.name == "immediate_release_complete" && len(f.ue.ObsoleteS1Releases) != 0 {
				t.Fatal("early Release Complete did not settle its obsolete owner")
			}
		})
	}
}

func TestS1HandoverSourceReleaseRejectsReassignedTuple(t *testing.T) {
	f := newX2TransactionFixture(t)
	old := &uecontext.ObsoleteS1BindingRelease{MMEUES1APID: f.ue.MMEUES1APID, ENBAddr: f.source, AssociationEpoch: 11, ENBS1APID: 100, BindingGeneration: 1, CleanupGeneration: 1}
	f.srv.s1TupleMutationMu.Lock()
	f.ue.Lock()
	f.ue.ENBGlobalID, f.ue.S1AssociationEpoch, f.ue.ENBS1APID, f.ue.S1BindingGeneration = f.target, 12, 200, 2
	f.srv.addObsoleteS1ReleaseLocked(f.ue, old)
	f.ue.Unlock()
	f.srv.s1TupleMutationMu.Unlock()
	w := &failFirstTAUOrderedWriter{failures: 1}
	rec, _ := f.srv.sctpAssociations.Load(s1AssociationKey{Remote: f.source, Epoch: 11})
	rec.(*s1AssociationTransport).Writer = w
	err := f.srv.writeHandoverSourceRelease(f.ue, old)
	if admitted, known := associationWriteOutcome(err); err == nil || !known || admitted {
		t.Fatalf("expected a pre-FIFO rejection, got %v", err)
	}
	// An eNB can reassign the radio ID between writes. Claim it through the
	// same tuple barrier as a new serving context.
	replacement := f.srv.ueManager.Allocate()
	unlock, err := f.srv.lockS1TupleMutation(replacement, f.source, 11, 100)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Lock()
	replacement.ENBGlobalID, replacement.S1AssociationEpoch, replacement.ENBS1APID = f.source, 11, 100
	replacement.Unlock()
	unlock()
	f.srv.releaseHandoverSource(f.ue, old)
	if attempts, wire := w.snapshot(); attempts != 1 || len(wire) != 0 {
		t.Fatal("retried the old Release Command on a reassigned radio ID")
	}
}
