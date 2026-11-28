// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// releasePendingDDNS11 records DDN acknowledgements on top of the
// normal-release RABR fake. When ackEntered/ackRelease are set, each Ack send
// announces itself and then blocks, holding its DDN operation in flight.
type releasePendingDDNS11 struct {
	normalReleaseBearerS11
	ackMu      sync.Mutex
	acks       []ddnAckCall
	fis        []ddnFailureCall
	ackEntered chan struct{}
	ackRelease chan struct{}
}

func (m *releasePendingDDNS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	if m.ackEntered != nil {
		m.ackEntered <- struct{}{}
	}
	if m.ackRelease != nil {
		<-m.ackRelease
	}
	m.ackMu.Lock()
	defer m.ackMu.Unlock()
	m.acks = append(m.acks, ddnAckCall{peer: peer, teid: teid, seq: seq, cause: cause, delayValue: delayValue})
	return nil
}

func (m *releasePendingDDNS11) SendDDNFailureIndication(peer string, teid uint32, inboundSeq uint32, cause uint8, imsi string) (uint32, error) {
	m.ackMu.Lock()
	defer m.ackMu.Unlock()
	m.fis = append(m.fis, ddnFailureCall{peer: peer, teid: teid, cause: cause})
	return 1, nil
}

func (m *releasePendingDDNS11) snapshot() ([]ddnAckCall, []ddnFailureCall) {
	m.ackMu.Lock()
	defer m.ackMu.Unlock()
	return append([]ddnAckCall(nil), m.acks...), append([]ddnFailureCall(nil), m.fis...)
}

const (
	releasePendingSGWPeer   = "192.0.2.211:2123"
	releasePendingENBAddr   = "192.0.2.197:36412"
	releasePendingLocalTEID = 0x21100001
	releasePendingSGWTEID   = 0x21100002
)

// releasePendingFixture is a registered, ECM-CONNECTED UE with Internet and
// IMS PDNs on one S11 session whose eNB-initiated release has had its RABR
// accepted and its UE Context Release Command sent: the window in which the
// SGW already buffers downlink data but the eNB has not confirmed the release.
type releasePendingFixture struct {
	srv   *Server
	mock  *releasePendingDDNS11
	ue    *uecontext.Context
	wire  chan []byte
	ids   []pdu.ProtocolIE
	epoch uint64
}

func newReleasePendingFixture(t *testing.T, mock *releasePendingDDNS11) *releasePendingFixture {
	t.Helper()
	srv := newTestServer(mock)
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}
	ue, wire := newExactNetworkBearerUE(t, srv, releasePendingSGWPeer, releasePendingENBAddr, releasePendingLocalTEID, releasePendingSGWTEID, 211)
	addS11SessionRegistryPDN(t, srv, ue, "internet", releasePendingSGWPeer, releasePendingLocalTEID, releasePendingSGWTEID, 5)
	val, ok := srv.enbs.Load(releasePendingENBAddr)
	if !ok {
		t.Fatal("test eNB was not registered")
	}
	val.(*ENBContext).SupportedTAs = []SupportedTA{{TAC: 0x1234, BroadcastPLMNs: []BroadcastPLMN{{MCC: "001", MNC: "01"}}}}
	ue.Lock()
	delete(ue.DedicatedBearers, 9)
	ue.GUTI = &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 211}
	for _, pdn := range ue.PDNs {
		pdn.NASAccepted = true
		pdn.ModifyBearerAccepted = true
		pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
		pdn.ERABEstablished = true
		pdn.ENBU_TEID = 0x21200000 + uint32(pdn.DefaultEBI)
		pdn.ENBU_IP = []byte{198, 51, 100, 211}
	}
	mmeID, enbID, epoch := ue.MMEUES1APID, ue.ENBS1APID, ue.S1AssociationEpoch
	ue.Unlock()
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	f := &releasePendingFixture{srv: srv, mock: mock, ue: ue, wire: wire, epoch: epoch, ids: []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbID)},
	}}

	// eNB-initiated release with an accepted RABR, as in the 27 Nov trace.
	srv.handleUEContextReleaseRequest(releasePendingENBAddr, &pdu.PDU{AssociationEpoch: epoch}, f.ids)
	if len(mock.rabrCalls) != 1 {
		t.Fatalf("release sent %d RABRs, want one for the shared S11 session", len(mock.rabrCalls))
	}
	call := mock.rabrCalls[0]
	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer: call.SGWAddress, SeqNum: 1, RequestedSGWCTEID: call.SGWC_TEID,
		RequestedMMES11TEID: call.MMES11TEID, ResponseHeaderTEID: call.MMES11TEID,
		APN: call.APN, DefaultEBI: call.DefaultEBI, TransactionID: call.TransactionID,
		Cause: gtpv2.CauseRequestAccepted,
	}, nil)
	if msg, err := pdu.Decode(mustReceiveReplacementTest(t, wire, "post-RABR UE Context Release Command")); err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("release output PDU=%+v err=%v, want UE Context Release Command", msg, err)
	}
	ue.Lock()
	ecm, binding := ue.ECMState, ue.S1BindingState
	ue.Unlock()
	if ecm != emm.ECMConnected || binding != uecontext.S1BindingReleasePending {
		t.Fatalf("precondition: ECM=%v binding=%v, want ECM-CONNECTED and release pending", ecm, binding)
	}
	return f
}

// ddn delivers downlink data for the Internet default bearer.
func (f *releasePendingFixture) ddn(seq uint32) {
	ebi := uint8(5)
	f.srv.HandleDownlinkDataNotification(releasePendingSGWPeer, &gtpv2.DownlinkDataNotification{TEID: releasePendingLocalTEID, SeqNum: seq, EBI: &ebi})
}

func (f *releasePendingFixture) releaseComplete() {
	f.srv.handleUEContextReleaseComplete(releasePendingENBAddr, &pdu.PDU{AssociationEpoch: f.epoch}, f.ids)
}

// A DDN that arrives after Release Access Bearers has released the S1-U
// bearers, but before the eNB confirms UE Context Release Complete, is an
// ordinary network-triggered service request (TS 23.401 clauses 5.3.5 and
// 5.3.4.3): the SGW already treats the UE as idle. The MME must accept it and
// page once the release completes, not answer System failure (cause 72) because
// it still holds the UE ECM-CONNECTED. Seen live on 26 and 27 Nov 2026.
func TestDDNDuringOrdinaryS1ReleaseIsDeferredAndPagedAfterReleaseComplete(t *testing.T) {
	mock := &releasePendingDDNS11{}
	f := newReleasePendingFixture(t, mock)

	// Downlink data reaches the SGW before the eNB's Release Complete.
	f.ddn(0x211001)
	acks, fis := mock.snapshot()
	if len(acks) != 1 || acks[0].cause != gtpv2.CauseRequestAccepted || acks[0].teid != releasePendingSGWTEID || acks[0].seq != 0x211001 {
		t.Fatalf("DDN during S1 release pending got acks %+v, want one Request accepted to the SGW TEID", acks)
	}
	f.ue.Lock()
	wake := f.ue.DDNPaging
	if wake == nil || !wake.AckAccepted || !wake.WakeDeferred || wake.Status != uecontext.DDNPagingPending {
		f.ue.Unlock()
		t.Fatalf("accepted DDN was not retained as a deferred wake: %+v", wake)
	}
	wakeID := wake.ID
	f.ue.Unlock()
	select {
	case raw := <-f.wire:
		t.Fatalf("paged a UE that is still ECM-CONNECTED: %x", raw)
	default:
	}

	f.releaseComplete()
	page, err := pdu.Decode(mustReceiveReplacementTest(t, f.wire, "deferred DDN page after Release Complete"))
	if err != nil || page.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("post-release PDU=%+v err=%v, want Paging", page, err)
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ECMState != emm.ECMIdle || f.ue.DDNPaging == nil || f.ue.DDNPaging.ID != wakeID ||
		f.ue.DDNPaging.WakeDeferred || f.ue.DDNPaging.Status != uecontext.DDNPagingPagingSent || f.ue.DDNPaging.PagingAttemptCount != 1 {
		t.Fatalf("after Release Complete: ECM=%v wake=%+v, want ECM-IDLE with the same wake paging", f.ue.ECMState, f.ue.DDNPaging)
	}
	if acks, fis = mock.snapshot(); len(acks) != 1 || len(fis) != 0 {
		t.Fatalf("release completion changed S11 signalling: acks=%+v failure indications=%+v", acks, fis)
	}
}
