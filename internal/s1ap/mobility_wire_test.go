// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"testing"

	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// Generated from the HandoverRequired, HandoverRequestAcknowledge, ENBStatusTransfer and HandoverNotify
// ASN.1 types using pycrate 0.7.11. Synthetic source/target eNBs 0x100 and 0x200
// use PLMN 001/01 and TAC 1. The admitted E-RAB is 5, at 192.0.2.1, TEID 0x11223344.
func TestS1HandoverIndependentWireExchange(t *testing.T) {
	srv, source, target := setupTwoENBServer(newMBRMock(nil))
	srv.cfg.S1Handover = true
	ue := makeHOUE(srv)
	t.Cleanup(func() {
		ue.Lock()
		defer ue.Unlock()
		ue.StopAllTimers()
	})

	for _, step := range []struct {
		name      string
		from      string
		wire      string
		reply     <-chan []byte
		kind      pdu.PDUType
		procedure uint8
		goldenIEs map[uint16]string
	}{
		{"required", srcAddr, "0000004600000600000002000100080002006400010001000002400202200004000d0000f1100000200000f110000100680017160001010000f110002000100000f11000100010800001", target, pdu.PDUTypeInitiatingMessage, pdu.ProcHandoverResourceAllocation, map[uint16]string{53: "00001b000d0a1fc63364a0ccdd0001000921", 104: "160001010000f110002000100000f11000100010800001"}},
		{"acknowledge", tgtAddr, "2001002b0000040000400200010008400200c800124010000014400b00a1f0c000020111223344007b000403000102", source, pdu.PDUTypeSuccessfulOutcome, pdu.ProcHandoverPreparation, map[uint16]string{123: "03000102"}},
		{"status transfer", srcAddr, "00184024000003000000020001000800020064005a001100000059400b0500001f00200000160021", target, pdu.PDUTypeInitiatingMessage, pdu.ProcMMEStatusTransfer, nil},
		{"notify", tgtAddr, "000240250000040000000200010008000200c8006440080000f11000200010004340060000f1100001", source, pdu.PDUTypeInitiatingMessage, pdu.ProcUEContextRelease, nil},
	} {
		wire, err := hex.DecodeString(step.wire)
		if err != nil {
			t.Fatal(err)
		}
		srv.handleMessage(step.from, wire)
		frame := mustReceiveReplacementTest(t, step.reply, step.name+" response")
		if step.procedure == pdu.ProcMMEStatusTransfer && hex.EncodeToString(frame) != "001940240000030000000200010008000200c8005a001100000059400b0500001f00200000160021" {
			t.Fatalf("MME Status Transfer differs from the reference encoding: %x", frame)
		}
		reply, err := pdu.Decode(frame)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Type != step.kind || reply.ProcedureCode != step.procedure {
			t.Fatalf("%s returned %s procedure %d", step.name, reply.Type, reply.ProcedureCode)
		}
		fields, err := pdu.DecodeProcedureIEContainer(reply.Value)
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range step.goldenIEs {
			got := ""
			for _, field := range fields {
				if field.ID == id {
					got = hex.EncodeToString(field.Value)
				}
			}
			if got != want {
				t.Fatalf("%s IE %d = %s, want %s", step.name, id, got, want)
			}
		}
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.HOState != uecontext.HOStateNone || ue.ENBGlobalID != tgtAddr || ue.ENBS1APID != tgtENBID || ue.ENBU_TEID != 0x11223344 {
		t.Fatalf("target did not acquire the admitted E-RAB: eNB=%s eNB UE ID=%d TEID=%x", ue.ENBGlobalID, ue.ENBS1APID, ue.ENBU_TEID)
	}
}
