// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	busyDDNSGWPeer   = "192.0.2.212:2123"
	busyDDNENBAddr   = "198.51.100.212:36412"
	busyDDNLocalTEID = 0x21300001
	busyDDNSGWTEID   = 0x21300002
)

// newBusyDDNFixture returns an ECM-CONNECTED UE with established Internet and
// IMS bearers on one S11 session, and a real UE-associated S1 operation (as an
// uplink NAS or E-RAB response handler holds) in flight on it.
func newBusyDDNFixture(t *testing.T) (*Server, *releasePendingDDNS11, *uecontext.Context, func()) {
	t.Helper()
	mock := &releasePendingDDNS11{}
	srv := newTestServer(mock)
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}
	ue, _ := newExactNetworkBearerUE(t, srv, busyDDNSGWPeer, busyDDNENBAddr, busyDDNLocalTEID, busyDDNSGWTEID, 212)
	addS11SessionRegistryPDN(t, srv, ue, "internet", busyDDNSGWPeer, busyDDNLocalTEID, busyDDNSGWTEID, 5)
	ue.Lock()
	delete(ue.DedicatedBearers, 9)
	for _, pdn := range ue.PDNs {
		pdn.NASAccepted = true
		pdn.ModifyBearerAccepted = true
		pdn.ERABEstablished = true
		pdn.ENBU_TEID = 0x21400000 + uint32(pdn.DefaultEBI)
		pdn.ENBU_IP = []byte{198, 51, 100, 212}
	}
	mmeID, enbID, epoch := ue.MMEUES1APID, ue.ENBS1APID, ue.S1AssociationEpoch
	ue.Unlock()
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	_, release, ok := srv.beginUEAssociatedOperation(busyDDNENBAddr, &pdu.PDU{AssociationEpoch: epoch}, mmeID, enbID)
	if !ok {
		t.Fatal("could not admit the unrelated UE-associated S1 operation")
	}
	return srv, mock, ue, release
}

func busyDDN(srv *Server, seq uint32) {
	ebi := uint8(5)
	srv.HandleDownlinkDataNotification(busyDDNSGWPeer, &gtpv2.DownlinkDataNotification{TEID: busyDDNLocalTEID, SeqNum: seq, EBI: &ebi})
}

// A DDN for an exact S11 session that arrives while another S1 operation for
// the same UE is in flight used to be refused at once with cause 64 Context
// not found, logged as an exact-session lookup miss. The context exists and
// such operations are short, so the DDN now waits for it and is then handled
// normally; here the UE is connected, so the DDN is accepted without paging.
func TestDDNWaitsForUnrelatedS1Operation(t *testing.T) {
	srv, mock, ue, release := newBusyDDNFixture(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		busyDDN(srv, 0x212001)
	}()
	select {
	case <-done:
		acks, _ := mock.snapshot()
		t.Fatalf("DDN answered %+v while an unrelated S1 operation was in flight", acks)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	mustReceiveReplacementTest(t, done, "DDN after the unrelated S1 operation finished")
	acks, _ := mock.snapshot()
	if len(acks) != 1 || acks[0].cause != gtpv2.CauseRequestAccepted || acks[0].teid != busyDDNSGWTEID {
		t.Fatalf("DDN acks %+v, want one Request accepted to the SGW TEID", acks)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.S1AssociationOperations != 0 || ue.S1DDNDispatchOperations != 0 || ue.S1OperationsDrained != nil {
		t.Fatalf("waiting DDN leaked state: ops=%d/%d drained=%v", ue.S1AssociationOperations, ue.S1DDNDispatchOperations, ue.S1OperationsDrained)
	}
}

// The wait is bounded below the SGW's GTP-C retransmission timer. When the
// other operation outlasts it, the known session is answered with cause 72
// System failure, not cause 64 Context not found.
func TestDDNUnrelatedS1OperationWaitIsBounded(t *testing.T) {
	srv, mock, _, release := newBusyDDNFixture(t)
	defer release()
	srv.ddnIngressBusyWait = 50 * time.Millisecond
	started := time.Now()
	busyDDN(srv, 0x212002)
	if elapsed := time.Since(started); elapsed < 40*time.Millisecond {
		t.Fatalf("DDN gave up after %v, before its bound", elapsed)
	}
	acks, _ := mock.snapshot()
	if len(acks) != 1 || acks[0].cause != gtpv2.CauseSystemFailure || acks[0].teid != busyDDNSGWTEID {
		t.Fatalf("bounded DDN wait answered %+v, want one System failure to the SGW TEID", acks)
	}
}
