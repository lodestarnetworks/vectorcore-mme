// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestAttachAcceptICSFIFORejectionDoesNotConsumeNASCount(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.210:36412"
	const epoch = uint64(91)
	writer := &rejectingBatchOrderedWriter{}
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 4), writer) {
		t.Fatal("install association transport")
	}
	ue := allocateTestUE(srv, remote, 0, false)
	plmn, err := ies.EncodePLMN("001", "01")
	if err != nil {
		t.Fatal(err)
	}
	tai := &emm.TAI{TAC: 1}
	copy(tai.PLMN[:], plmn)
	ue.Lock()
	ue.TAI = tai
	ue.ENBS1APID = 1
	ue.S1AssociationEpoch = epoch
	ue.S1BindingGeneration = 3
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ECMState = emm.ECMConnected
	ue.KASME = make([]byte, 32)
	ue.KNASint = fakeKeys()
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg = security.AlgIDEIA2
	ue.EncAlg = security.AlgIDEEA0
	ue.DLNASCount = 7
	ue.PDNRequestPTI = 1
	ue.APN = "internet"
	ue.UEAMBRDown = 100_000_000
	ue.UEAMBRUp = 100_000_000
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	ue.Unlock()

	deliverOwnedInitialCSRForTest(t, srv, ue, &gtpv2.CreateSessionResponse{
		Cause:     gtpv2.CauseRequestAccepted,
		SGWC_TEID: 0x100,
		SGWC_IP:   net.ParseIP("192.0.2.24"),
		SGWU_TEID: 0x200,
		SGWU_IP:   net.ParseIP("192.0.2.25"),
		UEIPv4:    net.ParseIP("198.51.100.142"),
		EBI:       5,
	}, nil)

	ue.Lock()
	count, last := uint32(ue.DLNASCount), ue.LastDownlinkNASMessage
	ue.Unlock()
	if count != 7 || last != "" {
		t.Fatalf("rejected ICS state count=%d last=%q, want 7/empty", count, last)
	}
	if writer.submits.Load() != 1 || writer.closed.Load() != 0 {
		t.Fatalf("writer submits=%d closes=%d, want 1/0", writer.submits.Load(), writer.closed.Load())
	}
	if srv.associationTerminal(remote, epoch) {
		t.Fatal("pre-FIFO ICS rejection terminalised the exact association")
	}
}
