// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type x2TransactionFixture struct {
	srv                        *Server
	ue                         *uecontext.Context
	s11                        *replacementOwnedMBRCaptureS11
	source, target             string
	sourceWriter, targetWriter *replacementCaptureWriter
}

func newX2TransactionFixture(t *testing.T) *x2TransactionFixture {
	t.Helper()
	srv := newPathSwitchTestServer(NoopS11Client{})
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	mock := &replacementOwnedMBRCaptureS11{replacementOwnedS11: owned, mbrCalls: make(chan *gtpv2.ModifyBearerRequest, 12)}
	srv.s11 = mock
	f := &x2TransactionFixture{srv: srv, s11: mock, source: "198.51.100.129:36412", target: "198.51.100.130:36412"}
	install := func(remote string, epoch uint64, cell uint32) *replacementCaptureWriter {
		w := &replacementCaptureWriter{writes: make(chan []byte, 16)}
		if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 16), w) {
			t.Fatal("association install")
		}
		srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, AssociationEpoch: epoch, SetupComplete: true,
			GlobalENBID: ies.GlobalENBID{MCC: "001", MNC: "01", ENB: ies.ENBID{Type: ies.ENBIDTypeHome, Value: cell}},
			AcceptedTAs: []SupportedTA{{TAC: 423, BroadcastPLMNs: []BroadcastPLMN{{MCC: "001", MNC: "01"}}}}})
		return w
	}
	f.sourceWriter = install(f.source, 11, 7777)
	f.targetWriter = install(f.target, 12, 8128)
	ue := makeConnectedUEWithBearer(srv, f.source)
	f.ue = ue
	ue.Lock()
	ue.S1AssociationEpoch = 11
	ue.S1BindingGeneration = 1
	ue.S1BindingState = uecontext.S1BindingActive
	ue.UENetworkCapability = []byte{0x60, 0x60}
	ue.TAI = emmTAIFromS1AP(&ies.TAI{MCC: "001", MNC: "01", TAC: 423})
	ue.APN = "internet"
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWAddress: ue.SGWAddress, SGWC_TEID: ue.SGWC_TEID, LocalS11TEID: ue.LocalS11TEID,
		SGWU_TEID: ue.SGWU_TEID, SGWU_IP: ue.SGWU_IP, ENBU_TEID: ue.ENBU_TEID, ENBU_IP: ue.ENBU_IP, ERABEstablished: true, NASAccepted: true, ModifyBearerAccepted: true, State: "active"}
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, QCI: 5, SGWAddress: ue.SGWAddress, SGWC_TEID: 0x2222, LocalS11TEID: 0x3333,
		SGWU_TEID: 0x4444, SGWU_IP: net.ParseIP("198.51.100.160").To4(), ENBU_TEID: 0x5555, ENBU_IP: net.ParseIP("192.0.2.8").To4(), ERABEstablished: true, NASAccepted: true, ModifyBearerAccepted: true, State: "active"}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{AssignedEBI: 7, LinkedEBI: 6, QCI: 1, ERABEstablished: true,
		SGWS1UTEID: 0x6666, SGWS1UIP: net.ParseIP("198.51.100.160").To4(), ENBS1UTEID: 0x7777, ENBS1UIP: net.ParseIP("192.0.2.8").To4()}
	ue.Unlock()
	publishTestS11Sessions(t, srv, ue)
	return f
}

func x2CompleteRequest(t *testing.T, mmeID, enbID, eci uint32) []pdu.ProtocolIE {
	t.Helper()
	list := buildPathSwitchIEListMulti(mmeID, enbID,
		pathSwitchBearer{EBI: 5, TEID: 0x11223305, IP: net.ParseIP("198.51.100.163").To4()},
		pathSwitchBearer{EBI: 6, TEID: 0x11223306, IP: net.ParseIP("198.51.100.163").To4()},
		pathSwitchBearer{EBI: 7, TEID: 0x11223307, IP: net.ParseIP("198.51.100.163").To4()})
	tai, _ := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 423})
	ecgi, _ := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: eci})
	return append(list, pdu.ProtocolIE{ID: pdu.IETAI, Criticality: aper.CriticalityIgnore, Value: append([]byte{0}, tai...)},
		pdu.ProtocolIE{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: append([]byte{0}, ecgi...)},
		pdu.ProtocolIE{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityIgnore, Value: ies.EncodeUESecurityCapabilities(0x60, 0x60)})
}

func (f *x2TransactionFixture) begin(t *testing.T, remote string, epoch uint64, enbID, eci uint32) []*gtpv2.ModifyBearerRequest {
	t.Helper()
	wire := pdu.BuildInitiatingMessage(pdu.ProcPathSwitchRequest, aper.CriticalityReject, x2CompleteRequest(t, f.ue.MMEUES1APID, enbID, eci))
	f.srv.handleMessageOnAssociation(remote, epoch, wire)
	return []*gtpv2.ModifyBearerRequest{
		mustReceiveReplacementTest(t, f.s11.mbrCalls, "first X2 MBR"), mustReceiveReplacementTest(t, f.s11.mbrCalls, "second X2 MBR")}
}

func x2MBRResponse(req *gtpv2.ModifyBearerRequest) *gtpv2.ModifyBearerResponse {
	resp := &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted, Peer: req.SGWAddress, SeqNum: 1, RequestedSGWCTEID: req.SGWC_TEID,
		ExpectedMMES11TEID: req.ExpectedMMES11TEID, ResponseHeaderTEID: req.ExpectedMMES11TEID}
	for _, b := range req.Bearers {
		resp.ModifiedBearers = append(resp.ModifiedBearers, gtpv2.ModifyBearerBearerResult{EBI: b.EBI, Cause: gtpv2.CauseRequestAccepted})
	}
	return resp
}
func (f *x2TransactionFixture) complete(req *gtpv2.ModifyBearerRequest, resp *gtpv2.ModifyBearerResponse, err error) {
	f.srv.HandleMBRResult(f.ue.MMEUES1APID, req.CorrelationID, resp, err)
}
func waitX2Operations(t *testing.T, f *x2TransactionFixture, want uint32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		f.ue.Lock()
		got := f.ue.S1AssociationOperations
		f.ue.Unlock()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("X2 operation did not drain")
}
func requireX2Outcome(t *testing.T, w *replacementCaptureWriter, want pdu.PDUType) *pdu.PDU {
	t.Helper()
	raw := mustReceiveReplacementTest(t, w.writes, "Path Switch outcome")
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if msg.ProcedureCode != pdu.ProcPathSwitchRequest || msg.Type != want {
		t.Fatalf("outcome %+v", msg)
	}
	return msg
}

func TestX2PathSwitchAllSessionsAndRepeatedHandover(t *testing.T) {
	f := newX2TransactionFixture(t)
	if f.srv.s1AccessMobilityAllowed() {
		t.Fatal("legacy S1/inter-MME mobility must stay disabled")
	}
	reqs := f.begin(t, f.target, 12, 700, 8128)
	for _, req := range reqs {
		if req.SGWC_TEID == 0x2222 {
			if req.ExpectedMMES11TEID != 0x3333 || len(req.Bearers) != 2 || req.Bearers[0].EBI != 6 || req.Bearers[1].EBI != 7 {
				t.Fatalf("IMS/QCI1 owner %+v", req)
			}
		} else if len(req.Bearers) != 1 || req.Bearers[0].EBI != 5 {
			t.Fatalf("internet owner %+v", req)
		}
	}
	f.complete(reqs[0], x2MBRResponse(reqs[0]), nil)
	if len(f.targetWriter.writes) != 0 {
		t.Fatal("ACK before all sessions accepted")
	}
	if pendingProcedureOwnerCount(f.srv) != 1 {
		t.Fatal("remaining session owner missing")
	}
	f.complete(reqs[1], x2MBRResponse(reqs[1]), nil)
	ack := requireX2Outcome(t, f.targetWriter, pdu.PDUTypeSuccessfulOutcome)
	list, _ := pdu.DecodeProcedureIEContainer(ack.Value)
	haveSecurity := false
	for _, ie := range list {
		if ie.ID == 40 {
			haveSecurity = true
			if len(ie.Value) != 33 || ie.Value[0] != 0x10 || bytes.Equal(ie.Value[1:], bytes.Repeat([]byte{0xab}, 32)) {
				t.Fatalf("fresh key: %x", ie.Value)
			}
		}
	}
	if !haveSecurity {
		t.Fatal("missing standard SecurityContext40")
	}
	waitX2Operations(t, f, 0)
	f.ue.Lock()
	if f.ue.ENBGlobalID != f.target || f.ue.S1AssociationEpoch != 12 || f.ue.S1PathSwitchPending || f.ue.DedicatedBearers[7].ENBS1UTEID != 0x11223307 || f.ue.PDNs["ims"].ENBU_TEID != 0x11223306 {
		t.Fatal("not all target state committed")
	}
	f.ue.Unlock()
	if len(f.sourceWriter.writes) != 0 {
		t.Fatal("successful X2 must let target release source over X2")
	}
	back := f.begin(t, f.source, 11, 701, 7777)
	for _, req := range back {
		f.complete(req, x2MBRResponse(req), nil)
	}
	requireX2Outcome(t, f.sourceWriter, pdu.PDUTypeSuccessfulOutcome)
	waitX2Operations(t, f, 0)
	// Old callbacks cannot move the UE back or advance the NH chain again.
	for _, req := range reqs {
		f.complete(req, x2MBRResponse(req), nil)
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ENBGlobalID != f.source || f.ue.NCC != 3 || f.ue.S1BindingGeneration != 3 || f.ue.S1PathSwitchPending {
		t.Fatalf("repeated X2 failed: binding %s NCC%d", f.ue.ENBGlobalID, f.ue.NCC)
	}
}

func TestX2PathSwitchFailureDrainsAllSessionsBeforeRABR(t *testing.T) {
	for _, failure := range []string{"partial", "timeout", "wrong-envelope", "nonGBR"} {
		t.Run(failure, func(t *testing.T) {
			f := newX2TransactionFixture(t)
			if failure == "nonGBR" {
				f.ue.Lock()
				f.ue.DedicatedBearers[7].QCI = 9
				f.ue.Unlock()
			}
			reqs := f.begin(t, f.target, 12, 700, 8128)
			resp := x2MBRResponse(reqs[0])
			var err error
			switch failure {
			case "partial", "nonGBR":
				resp.ModifiedBearers[0].Cause = gtpv2.CauseRequestRejected
			case "timeout":
				resp.ResponseHeaderTEID = 0
				err = errors.New("S11 transaction timeout")
			case "wrong-envelope":
				wrong := x2MBRResponse(reqs[0])
				wrong.ExpectedMMES11TEID++
				f.complete(reqs[0], wrong, nil)
				if pendingProcedureOwnerCount(f.srv) != 2 {
					t.Fatal("wrong-session callback consumed owner")
				}
				resp.Cause = gtpv2.CauseRequestRejected
			}
			f.complete(reqs[0], resp, err)
			if len(f.targetWriter.writes) != 0 || len(f.s11.rabrCalls) != 0 {
				t.Fatal("failure started recovery while another MBR can retransmit")
			}
			f.complete(reqs[1], x2MBRResponse(reqs[1]), nil)
			requireX2Outcome(t, f.targetWriter, pdu.PDUTypeUnsuccessfulOutcome)
			for i := 0; i < 2; i++ {
				call := mustReceiveReplacementTest(t, f.s11.rabrCalls, "all-session RABR")
				f.s11.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
			}
			waitForDisconnectRABROwnerCount(t, f.srv, 0)
			if failure != "nonGBR" {
				completeX2TerminalDSRs(t, f)
				waitForMMEUEOwnerRemoval(t, f.srv, f.ue.MMEUES1APID)
				waitX2Operations(t, f, 0)
				if pendingProcedureOwnerCount(f.srv) != 0 {
					t.Fatal("leaked X2 owner")
				}
				return
			}
			waitX2Operations(t, f, 0)
			f.ue.Lock()
			if f.ue.ECMState != emm.ECMIdle || f.ue.EMMState != emm.StateRegistered || f.ue.S1PathSwitchPending || f.ue.S1DisconnectPending || f.ue.NCC != 1 {
				t.Fatal("failed path switch did not recover to reusable EPS idle")
			}
			f.ue.Unlock()
			if pendingProcedureOwnerCount(f.srv) != 0 {
				t.Fatal("leaked S11 owners")
			}
		})
	}
}

func TestX2PathSwitchRejectsIncompleteBearerSetBeforeS11(t *testing.T) {
	f := newX2TransactionFixture(t)
	list := x2CompleteRequest(t, f.ue.MMEUES1APID, 700, 8128)
	for i := range list {
		if list[i].ID == 22 {
			list[i].Value = buildPathSwitchUplinkListBytes(pathSwitchBearer{EBI: 5, TEID: 1, IP: net.ParseIP("198.51.100.17")})
		}
	}
	f.srv.handlePathSwitchRequest(f.target, &pdu.PDU{AssociationEpoch: 12}, list)
	requireX2Outcome(t, f.targetWriter, pdu.PDUTypeUnsuccessfulOutcome)
	if len(f.s11.mbrCalls) != 0 || pendingProcedureOwnerCount(f.srv) != 0 {
		t.Fatal("incomplete voice bearer set changed S11")
	}
	waitX2Operations(t, f, 0)
}

type x2FailedWriter struct{}

func (*x2FailedWriter) WriteContext(context.Context, []byte) error {
	return errors.New("SCTP write failed")
}
func (*x2FailedWriter) Close() error { return nil }

func TestX2PathSwitchTargetEpochAndACKFailure(t *testing.T) {
	for _, failure := range []string{"stale-target", "ack-write", "target-reset"} {
		t.Run(failure, func(t *testing.T) {
			f := newX2TransactionFixture(t)
			reqs := f.begin(t, f.target, 12, 700, 8128)
			switch failure {
			case "stale-target":
				f.srv.markAssociationTerminal(f.target, 12)
			case "ack-write":
				record, _ := f.srv.sctpAssociations.Load(s1AssociationKey{Remote: f.target, Epoch: 12})
				record.(*s1AssociationTransport).Writer = &x2FailedWriter{}
			case "target-reset":
				token, _, err := f.srv.reserveS1AssociationResetAdmission(f.target, 12)
				if err != nil {
					t.Fatal(err)
				}
				defer f.srv.releaseS1AssociationResetAdmission(f.target, 12, token)
			}
			for _, req := range reqs {
				f.complete(req, x2MBRResponse(req), nil)
			}
			for i := 0; i < 2; i++ {
				call := mustReceiveReplacementTest(t, f.s11.rabrCalls, "failed target RABR")
				f.s11.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
			}
			waitForDisconnectRABROwnerCount(t, f.srv, 0)
			completeX2TerminalDSRs(t, f)
			waitForMMEUEOwnerRemoval(t, f.srv, f.ue.MMEUES1APID)
			waitX2Operations(t, f, 0)
			for len(f.targetWriter.writes) > 0 {
				raw := <-f.targetWriter.writes
				msg, _ := pdu.Decode(raw)
				if msg.Type == pdu.PDUTypeSuccessfulOutcome {
					t.Fatal("ACK to stale/reset/failed target")
				}
			}
			f.ue.Lock()
			if f.ue.ENBGlobalID == f.target || f.ue.NCC != 1 || f.ue.S1PathSwitchPending {
				t.Fatal("failed target committed")
			}
			f.ue.Unlock()
		})
	}
}

func completeX2TerminalDSRs(t *testing.T, f *x2TransactionFixture) {
	t.Helper()
	for i := 0; i < 2; i++ {
		req := mustReceiveReplacementTest(t, f.s11.dsrCalls, "failed X2 session DSR")
		value, ok := f.srv.pendingDeleteSessions.Load(req.CorrelationID)
		if !ok {
			t.Fatal("missing exact terminal DSR owner")
		}
		owner := value.(*pendingDeleteSession)
		f.srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, acceptedDeleteSessionResult(owner), nil)
	}
}

func TestX2PathSwitchActualDisconnectWaitsForMBRsAndRetiresAllPaths(t *testing.T) {
	for _, side := range []string{"target", "source"} {
		for _, rejected := range []bool{false, true} {
			name := side + "-accepted"
			if rejected {
				name = side + "-rejected"
			}
			t.Run(name, func(t *testing.T) {
				f := newX2TransactionFixture(t)
				f.ue.Lock()
				f.ue.DedicatedBearers[7].QCI = 9
				f.ue.Unlock()
				reqs := f.begin(t, f.target, 12, 700, 8128)
				remote, epoch := f.target, uint64(12)
				if side == "source" {
					remote, epoch = f.source, 11
				}
				admitted := make(chan struct{}, 1)
				f.srv.afterAssociationDisconnectUEAdmitted = func(*uecontext.Context, *uecontext.LifetimeLease) { admitted <- struct{}{} }
				done := make(chan struct{})
				go func() { f.srv.handleDisconnectedAssociationState(remote, epoch); close(done) }()
				mustReceiveReplacementTest(t, admitted, "disconnect admission")
				first := x2MBRResponse(reqs[0])
				if rejected {
					first.Cause = gtpv2.CauseRequestRejected
				}
				f.complete(reqs[0], first, nil)
				if len(f.s11.rabrCalls) != 0 {
					t.Fatal("RABR raced remaining MBR")
				}
				f.complete(reqs[1], x2MBRResponse(reqs[1]), nil)
				for i := 0; i < 2; i++ {
					call := mustReceiveReplacementTest(t, f.s11.rabrCalls, "disconnect session retirement")
					f.s11.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
				}
				mustReceiveReplacementTest(t, done, "disconnect walker completion")
				waitForDisconnectRABROwnerCount(t, f.srv, 0)
				waitX2Operations(t, f, 0)
				f.ue.Lock()
				defer f.ue.Unlock()
				if f.ue.ECMState != emm.ECMIdle || f.ue.ENBGlobalID != "" || f.ue.ENBU_TEID != 0 || f.ue.S1DisconnectPending || f.ue.S1PathSwitchPending {
					t.Fatal("disconnect left a live/stuck access path")
				}
			})
		}
	}
}
