// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestHandoverResourceAllocationIndependentBearerVector(t *testing.T) {
	// Independent TS 36.413 ASN.1 aligned PER (pycrate 0.7.11). No GBR.
	want, _ := hex.DecodeString("00001b000d0a1fc000020111223344000920")
	b := BearerInfo{EBI: 5, SGWU_TEID: 0x11223344, SGWU_IP: net.IPv4(192, 0, 2, 1), QCI: 9, ARPPriority: 8}
	got, err := encodeHandoverBearers([]BearerInfo{b})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("handover request bearer = %x; want %x (%v)", got, want, err)
	}
	admitted, _ := hex.DecodeString("000014400b00a1f0c000020111223344")
	bearers, mask, err := parseHandoverAdmittedBearers(admitted)
	if err != nil || mask != 1<<5 || len(bearers) != 1 || !bearers[0].IP.Equal(b.SGWU_IP) || bearers[0].TEID != b.SGWU_TEID {
		t.Fatalf("admission %+v %x %v", bearers, mask, err)
	}
}

func beginMultipleSessionHandover(t *testing.T) *x2TransactionFixture {
	t.Helper()
	f := newX2TransactionFixture(t)
	f.srv.cfg.S1Handover = true
	u := f.ue
	u.Lock()
	u.UEAMBRDown, u.UEAMBRUp = 1000000, 500000
	u.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{}
	for apn, qci := range map[string]uint8{"internet": 9, "ims": 5} {
		u.SubscriberAPNConfigs[apn] = uecontext.SubscriberAPNConfig{ServiceSelection: apn, PDNType: gtpv2.PDNTypeIPv4, QCI: qci, ARPPriority: 8, APNAMBRDown: 500000, APNAMBRUp: 250000}
	}
	u.PDNs["ims"].LastSuccessfulS11Procedure = "modify-bearer-response"
	voice := u.DedicatedBearers[7]
	voice.ARP = 0x20
	voice.BearerQoS = encodeBearerQoSForTest(1, 0x20, 64000, 64000, 32000, 32000)
	u.Unlock()
	target, _ := ies.EncodeGlobalENBID(f.srv.getENB(f.target).GlobalENBID)
	ta, _ := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 423})
	fields := buildHORequiredIEs(u.MMEUES1APID, u.ENBS1APID, append(target, ta...))
	f.srv.handleMessageOnAssociation(f.source, 11, pdu.BuildInitiatingMessage(pdu.ProcHandoverPreparation, aper.CriticalityReject, fields))
	msg := mustReceiveReplacementTest(t, f.targetWriter.writes, "target resource allocation")
	wire, err := pdu.Decode(msg)
	if err != nil || wire.ProcedureCode != pdu.ProcHandoverResourceAllocation {
		t.Fatal("missing request", err)
	}
	fields, _ = pdu.DecodeProcedureIEContainer(wire.Value)
	var count int64
	for _, field := range fields {
		if field.ID == pdu.IEERABToBeSetupListHOReq {
			count, err = aper.DecodeConstrainedWholeNumber(aper.NewBitReader(field.Value), 1, 256)
		}
	}
	if count != 3 || err != nil {
		t.Fatalf("request E-RAB count %d %v", count, err)
	}
	return f
}

func acknowledgeMultipleSessionHandover(f *x2TransactionFixture, ebis ...uint8) {
	list := []byte{byte(len(ebis) - 1)}
	for _, ebi := range ebis {
		item := buildERABAdmittedListBytes(ebi, 0x11223300+uint32(ebi), net.ParseIP("192.0.2.1"))
		list = append(list, item[1:]...)
	}
	fields := buildHORequestAckIEs(f.ue.MMEUES1APID, 200, 5, 1, net.ParseIP("192.0.2.1"))
	for i := range fields {
		if fields[i].ID == pdu.IEERABAdmittedList {
			fields[i].Value = list
		}
	}
	f.srv.handleHandoverRequestAck(f.target, &pdu.PDU{AssociationEpoch: 12}, fields)
}

func TestS1HandoverChecksEveryGatewayBeforeReleasingSource(t *testing.T) {
	f := beginMultipleSessionHandover(t)
	acknowledgeMultipleSessionHandover(f, 5, 6, 7)
	mustReceiveReplacementTest(t, f.sourceWriter.writes, "handover command")
	fields := buildHONotifyIEs(f.ue.MMEUES1APID, 200)
	ta, _ := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 423})
	cell, _ := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: 8128})
	for i := range fields {
		switch fields[i].ID {
		case pdu.IETAI:
			fields[i].Value = append([]byte{0}, ta...)
		case pdu.IECGI:
			fields[i].Value = append([]byte{0}, cell...)
		}
	}
	f.srv.handleHandoverNotify(f.target, &pdu.PDU{AssociationEpoch: 99}, fields)
	if pendingProcedureOwnerCount(f.srv) != 0 {
		t.Fatal("stale target epoch originated gateway work")
	}
	notify := pdu.PDU{AssociationEpoch: 12}
	f.srv.handleHandoverNotify(f.target, &notify, fields)
	req1 := mustReceiveReplacementTest(t, f.s11.mbrCalls, "first S11 session")
	req2 := mustReceiveReplacementTest(t, f.s11.mbrCalls, "second S11 session")
	if req1.SGWC_TEID == req2.SGWC_TEID || req1.CorrelationID == req2.CorrelationID {
		t.Fatal("lost distinct gateway owners")
	}
	for _, req := range []*gtpv2.ModifyBearerRequest{req1, req2} {
		if req.SGWC_TEID == 0x2222 {
			if len(req.Bearers) != 2 {
				t.Fatalf("voice session received %d bearers", len(req.Bearers))
			}
		} else if len(req.Bearers) != 1 || req.Bearers[0].EBI != 5 {
			t.Fatalf("internet gateway received %+v", req.Bearers)
		}
	}
	wrongPeer := x2MBRResponse(req1)
	wrongPeer.Peer = "192.0.2.244:2123"
	f.srv.HandleMBRResult(f.ue.MMEUES1APID, req1.CorrelationID, wrongPeer, nil)
	if pendingProcedureOwnerCount(f.srv) != 2 {
		t.Fatal("wrong peer claimed transaction")
	}
	f.srv.HandleMBRResult(f.ue.MMEUES1APID, req2.CorrelationID, x2MBRResponse(req2), nil)
	if len(f.sourceWriter.writes) != 0 {
		t.Fatal("source released following partial success")
	}
	f.srv.handleHandoverNotify(f.target, &notify, fields)
	if len(f.s11.mbrCalls) != 0 {
		t.Fatal("duplicate notification issued a second update")
	}
	f.srv.HandleMBRResult(f.ue.MMEUES1APID, req1.CorrelationID, x2MBRResponse(req1), nil)
	mustReceiveReplacementTest(t, f.sourceWriter.writes, "source context release")
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.S1AssociationEpoch != 12 || f.ue.ENBGlobalID != f.target || f.ue.ENBS1APID != 200 || f.ue.S1AssociationOperations != 0 || f.ue.S1PathSwitchPending ||
		f.ue.PDNs["ims"].ENBU_TEID != 0x11223306 || f.ue.DedicatedBearers[7].ENBS1UTEID != 0x11223307 {
		t.Fatal("target access and bearer ownership not committed")
	}
}

func TestS1HandoverDeclinesPartialRadioAdmission(t *testing.T) {
	f := beginMultipleSessionHandover(t)
	acknowledgeMultipleSessionHandover(f, 5, 6)
	msg := mustReceiveReplacementTest(t, f.sourceWriter.writes, "preparation failure")
	if decodePDUType(msg) != pdu.PDUTypeUnsuccessfulOutcome || len(f.s11.mbrCalls) != 0 || pendingProcedureOwnerCount(f.srv) != 0 {
		t.Fatal("accepted handover missing voice bearer")
	}
}

func TestS1HandoverCancelFencesLateAck(t *testing.T) {
	srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
	srv.cfg.S1Handover = true
	u := makeHOUE(srv)
	fields := buildHORequiredIEs(u.MMEUES1APID, srcENBID, buildTargetIDBytes(tgtGlobalID))
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, fields)
	readCapturedPDU(t, tgt)
	srv.handleHandoverCancel(srcAddr, &pdu.PDU{}, buildHOCancelIEs(u.MMEUES1APID, srcENBID))
	readCapturedPDU(t, src)
	readCapturedPDU(t, tgt)
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, fields)
	if got := readCapturedPDU(t, src); got.Type != pdu.PDUTypeUnsuccessfulOutcome {
		t.Fatal("same target retry must not adopt late allocation")
	}
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(u.MMEUES1APID, 200, 5, 1, net.ParseIP("192.0.2.1")))
	if len(src) != 0 || len(tgt) != 0 {
		t.Fatal("late acknowledgment produced a second command")
	}
}

func TestS1HandoverTargetResetAbortsRadioAllocation(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		withAck, full, enbOnly bool
	}{
		{"preparation-mme-only", false, false, false},
		{"preparation-full", false, true, false},
		{"execution-zero-enb-only", true, false, true},
		{"execution-mme-only", true, false, false},
		{"execution-full", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
			srv.cfg.S1Handover = true
			u := makeHOUE(srv)
			mmeID := u.MMEUES1APID
			srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(mmeID, srcENBID, buildTargetIDBytes(tgtGlobalID)))
			readCapturedPDU(t, tgt)
			if tc.withAck {
				srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(mmeID, 0, 5, 1, net.ParseIP("192.0.2.1")))
				readCapturedPDU(t, src)
			} else {
				// Zero is not yet allocated. Reset by eNB ID zero alone cannot claim this UE.
				srv.handlePartialENBReset(tgtAddr, 0, []resetConnectionItem{{HasENBUEID: true, ENBUEID: 0}})
				u.Lock()
				state := u.HOState
				u.Unlock()
				if state != uecontext.HOStatePreparing {
					t.Fatal("unallocated ID zero was treated as an owner")
				}
			}
			if tc.full {
				srv.handleENBResetOnAssociation(tgtAddr, 0)
			} else {
				item := resetConnectionItem{HasMMEUEID: !tc.enbOnly, MMEUEID: mmeID, HasENBUEID: tc.enbOnly, ENBUEID: 0}
				work := srv.handlePartialENBResetForAck(tgtAddr, 0, []resetConnectionItem{item})
				for _, done := range work.completions {
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Fatal("target Reset did not settle")
					}
				}
				srv.releasePartialResetReservationsAfterAck(work.reservations)
			}
			srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(mmeID, 0))
			u.Lock()
			defer u.Unlock()
			if u.HOState != uecontext.HOStateNone || u.S1PathSwitchPending || u.S1AssociationOperations != 0 || u.ENBGlobalID != srcAddr || u.ENBU_TEID != 0xDEAD0001 {
				t.Fatalf("target Reset published an access path or failed to retire the handover, state %v", u.HOState)
			}
			if owners := pendingProcedureOwnerCount(srv); owners != 0 {
				t.Fatalf("late Notify originated %d operations", owners)
			}
		})
	}
}

func TestS1HandoverTargetTupleCollision(t *testing.T) {
	srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
	srv.cfg.S1Handover = true
	u := makeHOUE(srv)
	other := srv.ueManager.Allocate()
	other.Lock()
	other.ENBGlobalID, other.ENBS1APID = tgtAddr, 0
	other.Unlock()
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(u.MMEUES1APID, srcENBID, buildTargetIDBytes(tgtGlobalID)))
	readCapturedPDU(t, tgt)
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(u.MMEUES1APID, 0, 5, 1, net.ParseIP("192.0.2.1")))
	if got := readCapturedPDU(t, src); got.Type != pdu.PDUTypeUnsuccessfulOutcome {
		t.Fatal("handover took another user's eNB identifier zero")
	}
}

func TestS1HandoverNotifyJoinsRadioCallback(t *testing.T) {
	srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
	srv.cfg.S1Handover = true
	u := makeHOUE(srv)
	mmeID := u.MMEUES1APID
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(mmeID, srcENBID, buildTargetIDBytes(tgtGlobalID)))
	readCapturedPDU(t, tgt)
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(mmeID, 0, 5, 1, net.ParseIP("192.0.2.1")))
	readCapturedPDU(t, src)
	_, _, _, leave, ok := srv.beginHandoverCallback(srcAddr, &pdu.PDU{}, mmeID, handoverSourceAssociation, uecontext.HOStateExecuting)
	if !ok {
		t.Fatal("could not hold source callback")
	}
	done := make(chan struct{})
	go func() { defer close(done); srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(mmeID, 0)) }()
	deadline := time.Now().Add(time.Second)
	for {
		u.Lock()
		waiting := u.S1OperationsDrained != nil
		u.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			leave()
			t.Fatal("Notify did not join in-flight callback")
		}
		time.Sleep(time.Millisecond)
	}
	leave()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Notify failed to resume")
	}
	readCapturedPDU(t, src)
	u.Lock()
	defer u.Unlock()
	if u.ENBGlobalID != tgtAddr || u.ENBS1APID != 0 {
		t.Fatal("resumed Notify did not commit its own target")
	}
}

func TestS1HandoverRequiresAdmittedTrackingAreaAndTwoDigitPLMN(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*Server, *[]byte)
	}{
		{"unserved-target-tac", func(s *Server, _ *[]byte) { s.getENB(tgtAddr).AcceptedTAs[0].TAC = 93 }},
		{"three-digit-source", func(s *Server, _ *[]byte) { s.getENB(srcAddr).GlobalENBID.MNC = "010" }},
		{"three-digit-target", func(s *Server, target *[]byte) {
			s.getENB(tgtAddr).GlobalENBID.MNC = "031"
			(*target)[1], (*target)[2], (*target)[3] = 0x00, 0x11, 0x30
		}},
		{"three-digit-selected-tai", func(s *Server, target *[]byte) {
			n := len(*target)
			(*target)[n-5], (*target)[n-4], (*target)[n-3] = 0x00, 0x11, 0x30
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
			srv.cfg.S1Handover = true
			ue := makeHOUE(srv)
			before := snapshotAccessMobilityUE(ue)
			target := buildTargetIDBytes(tgtGlobalID)
			test.change(srv, &target)
			srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(ue.MMEUES1APID, srcENBID, target))
			if got := readCapturedPDU(t, src); got.Type != pdu.PDUTypeUnsuccessfulOutcome || len(tgt) != 0 {
				t.Fatal("unsupported location reached target")
			}
			if after := snapshotAccessMobilityUE(ue); before != after {
				t.Fatal("source state changed on denied target")
			}
		})
	}
}

func TestS1HandoverTargetIdentifierCanBeReusedAfterCleanup(t *testing.T) {
	for _, ending := range []string{"complete", "reset", "remove"} {
		t.Run(ending, func(t *testing.T) {
			srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
			srv.cfg.S1Handover = true
			u := makeHOUE(srv)
			next := makeHOUE(srv)
			next.Lock()
			next.ENBS1APID = srcENBID + 1
			next.Unlock()
			begin := func(u *uecontext.Context) {
				srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(u.MMEUES1APID, u.ENBS1APID, buildTargetIDBytes(tgtGlobalID)))
				readCapturedPDU(t, tgt)
				srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(u.MMEUES1APID, 0, 5, 1, net.ParseIP("192.0.2.1")))
				if reply := readCapturedPDU(t, src); reply.Type != pdu.PDUTypeSuccessfulOutcome {
					t.Fatal("allocation denied")
				}
			}
			begin(u)
			if unlock, err := srv.lockS1TupleMutation(next, tgtAddr, 0, 0); err == nil {
				unlock()
				t.Fatal("target ID was published over a reserved allocation")
			}
			switch ending {
			case "complete":
				srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(u.MMEUES1APID, 0))
				readCapturedPDU(t, src)
				srv.handleUEContextReleaseComplete(srcAddr, &pdu.PDU{}, []pdu.ProtocolIE{
					{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(u.MMEUES1APID)},
					{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(srcENBID)},
				})
				u.Lock()
				owner := u.ENBGlobalID
				u.Unlock()
				if owner != tgtAddr {
					t.Fatal("old source release cleared the new serving binding")
				}
				srv.ueManager.Remove(u)
			case "reset":
				srv.handlePartialENBReset(tgtAddr, 0, []resetConnectionItem{{HasENBUEID: true, ENBUEID: 0}})
			case "remove":
				srv.ueManager.Remove(u)
			}
			// The new UE can allocate the same target radio ID and its release
			// cannot be claimed by any earlier handover generation.
			begin(next)
			srv.ueManager.Remove(next)
		})
	}
}

func TestS1HandoverSameUERetryAfterExactTargetRelease(t *testing.T) {
	srv, src, tgt := setupTwoENBServer(newMBRMock(nil))
	srv.cfg.S1Handover = true
	u := makeHOUE(srv)
	required := buildHORequiredIEs(u.MMEUES1APID, srcENBID, buildTargetIDBytes(tgtGlobalID))
	u.Lock()
	// All 32 old associations have retired.
	u.HOUnsettledTargets = make(map[string]uecontext.UnsettledHandoverTarget)
	for n := range 32 {
		u.HOUnsettledTargets[fmt.Sprintf("retired-%d", n)] = uecontext.UnsettledHandoverTarget{Epoch: 1}
	}
	u.Unlock()
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, required)
	first := readCapturedPDU(t, tgt)
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(u.MMEUES1APID, 0, 5, 1, net.ParseIP("192.0.2.1")))
	readCapturedPDU(t, src)
	srv.handleHandoverCancel(srcAddr, &pdu.PDU{}, buildHOCancelIEs(u.MMEUES1APID, srcENBID))
	readCapturedPDU(t, src)
	readCapturedPDU(t, tgt)
	release := func(id uint32) {
		srv.handleUEContextReleaseComplete(tgtAddr, &pdu.PDU{}, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(u.MMEUES1APID)}, {ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(id)},
		})
	}
	release(1)
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, required)
	if p := readCapturedPDU(t, src); p.Type != pdu.PDUTypeUnsuccessfulOutcome {
		t.Fatal("unrelated target release enabled retry")
	}
	// A wrong-pair Release Complete can produce an Error Indication.
	for len(tgt) > 0 {
		readCapturedPDU(t, tgt)
	}
	release(0)
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, required)
	second := readCapturedPDU(t, tgt)
	firstIEs, _ := pdu.DecodeProcedureIEContainer(first.Value)
	secondIEs, _ := pdu.DecodeProcedureIEContainer(second.Value)
	var a, b []byte
	for _, ie := range firstIEs {
		if ie.ID == pdu.IESecurityContext {
			a = ie.Value
		}
	}
	for _, ie := range secondIEs {
		if ie.ID == pdu.IESecurityContext {
			b = ie.Value
		}
	}
	if len(a) != 33 || len(b) != 33 || bytes.Equal(a[1:], b[1:]) || (a[0]+8)&0x38 != b[0]&0x38 {
		t.Fatal("retry reused NH or did not advance NCC")
	}
	// Reuse exactly the same wire identifiers. A duplicate target release
	// cannot clear the active binding or acknowledge a new gateway release
	// before its own Release Command is sent.
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(u.MMEUES1APID, 0, 5, 1, net.ParseIP("192.0.2.1")))
	readCapturedPDU(t, src)
	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(u.MMEUES1APID, 0))
	readCapturedPDU(t, src)
	release(0)
	u.Lock()
	if u.ENBGlobalID != tgtAddr || u.ENBS1APID != 0 {
		u.Unlock()
		t.Fatal("old duplicate retired the rebound current tuple")
	}
	u.S1ReleasePending = true
	u.S1ReleaseENBID, u.S1ReleaseENBAddr, u.S1ReleaseAssociationEpoch, u.S1ReleaseGeneration = 0, tgtAddr, 0, u.S1BindingGeneration
	u.S1BindingState = uecontext.S1BindingReleasePending
	u.Unlock()
	release(0)
	u.Lock()
	stillPending := u.S1ReleasePending && u.ENBGlobalID == tgtAddr
	u.Unlock()
	if !stillPending {
		t.Fatal("duplicate completed the new release before its command")
	}
	if err := srv.sendUEContextReleaseCommandCauseOnAssociation(tgtAddr, 0, u.MMEUES1APID, 0, ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified); err != nil {
		t.Fatal(err)
	}
	readCapturedPDU(t, tgt)
	release(0)
	u.Lock()
	cleared := !u.S1ReleasePending && u.ENBGlobalID == ""
	u.Unlock()
	if !cleared {
		t.Fatal("current Release Complete did not finish its own release")
	}
	srv.ueManager.Remove(u)
}

func TestS1HandoverDeclinesChangedIMSActivationBeforeCommand(t *testing.T) {
	f := beginMultipleSessionHandover(t)
	f.ue.Lock()
	f.ue.PDNs["ims"].LastSuccessfulS11Procedure = "create-session-response"
	f.ue.Unlock()
	acknowledgeMultipleSessionHandover(f, 5, 6, 7)
	if raw := mustReceiveReplacementTest(t, f.sourceWriter.writes, "preparation failure"); decodePDUType(raw) != pdu.PDUTypeUnsuccessfulOutcome || len(f.s11.mbrCalls) != 0 {
		t.Fatal("handed over an incomplete IMS activation")
	}
}
