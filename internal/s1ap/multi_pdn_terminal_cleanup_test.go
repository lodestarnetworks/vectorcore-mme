// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func pendingDeleteSessionsByEBIForTest(t *testing.T, srv *Server) map[uint8]*pendingDeleteSession {
	t.Helper()
	owners := make(map[uint8]*pendingDeleteSession)
	srv.pendingDeleteSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingDeleteSession)
		if !ok || owner == nil || owners[owner.LinkedEBI] != nil {
			t.Fatalf("missing or duplicate per-EBI DSR owner: %T", value)
		}
		owners[owner.LinkedEBI] = owner
		return true
	})
	return owners
}

type selectiveFailureOwnedDSR struct {
	mockS11
	failedEBI uint8
}

func (m *selectiveFailureOwnedDSR) SendOwnedDSR(_ uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if err := register(uint32(len(m.dsrCalls) + 1)); err != nil {
		return err
	}
	m.dsrCalls = append(m.dsrCalls, *req)
	if req.EBI == m.failedEBI {
		return errors.New("injected pre-wire failure for one PDN")
	}
	return nil
}

func TestSharedTunnelTerminalDSRLocalFailureDoesNotConsumeOtherPDNOwner(t *testing.T) {
	for _, failedEBI := range []uint8{5, 6} {
		t.Run(map[uint8]string{5: "internet-fails", 6: "ims-fails"}[failedEBI], func(t *testing.T) {
			mock := &selectiveFailureOwnedDSR{failedEBI: failedEBI}
			srv := newTestServer(mock)
			srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
			ue := srv.ueManager.Allocate()
			const sgwTEID, mmeTEID = uint32(0x12340001), uint32(0x43210001)
			peer := "192.0.2.20:2123"
			ue.Lock()
			ue.EMMState = emm.StateDeregisteredInitiated
			ue.DefaultEBI, ue.SGWC_TEID, ue.LocalS11TEID, ue.SGWAddress = 5, sgwTEID, mmeTEID, peer
			ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: sgwTEID, LocalS11TEID: mmeTEID, SGWAddress: peer, State: "active"}
			ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, SGWC_TEID: sgwTEID, LocalS11TEID: mmeTEID, SGWAddress: peer, State: "active"}
			ue.Unlock()
			srv.sendDeleteSessionsForDetach(ue)
			if len(mock.dsrCalls) != 2 {
				t.Fatalf("attempted %d DSRs, want both PDNs despite one local failure", len(mock.dsrCalls))
			}
			successEBI := uint8(11) - failedEBI
			owners := pendingDeleteSessionsByEBIForTest(t, srv)
			if len(owners) != 1 || owners[successEBI] == nil {
				t.Fatal("one pre-wire failure consumed or omitted the other PDN owner")
			}
			if _, exists := srv.ueManager.GetByMMEID(ue.MMEUES1APID); !exists {
				t.Fatal("pre-wire failure removed UE while another DSR remains pending")
			}
			srv.sendDeleteSessionsForDetach(ue)
			if len(mock.dsrCalls) != 2 {
				t.Fatal("repeated terminal cleanup duplicated an already owned DSR")
			}
			owner := owners[successEBI]
			srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, acceptedDeleteSessionResult(owner), nil)
			if len(pendingDeleteSessionsByEBIForTest(t, srv)) != 0 {
				t.Fatal("completed cleanup retained pending DSR owner")
			}
			if _, exists := srv.ueManager.GetByMMEID(ue.MMEUES1APID); exists {
				t.Fatal("bounded terminal completion left detached UE")
			}
		})
	}
}
