// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type accessMobilityUESnapshot struct {
	Remote, ENBUIP, NH                      string
	MMEID, ENBID, SGWCTEID, MMES11TEID      uint32
	ENBUTeid                                uint32
	BindingGeneration                       uint64
	EMMState                                emm.EMMState
	ECMState                                emm.ECMState
	BindingState                            uecontext.S1BindingState
	DefaultEBI, NCC                         uint8
	HOState                                 uecontext.HOState
	HOSrcRemote, HOTargetRemote             string
	HOSrcENBID, HOTargetENBID, HOTargetTEID uint32
	PDNs, Dedicated, BearerTransactions     int
	ULCount, DLCount                        uint32
	HOPrepTimer, HOExecTimer                bool
}

func snapshotAccessMobilityUE(ue *uecontext.Context) accessMobilityUESnapshot {
	ue.Lock()
	snapshot := accessMobilityUESnapshot{
		Remote: ue.ENBGlobalID, ENBUIP: net.IP(ue.ENBU_IP).String(), NH: string(ue.NH),
		MMEID: ue.MMEUES1APID, ENBID: ue.ENBS1APID, BindingGeneration: ue.S1BindingGeneration,
		SGWCTEID: ue.SGWC_TEID, MMES11TEID: ue.LocalS11TEID, ENBUTeid: ue.ENBU_TEID,
		EMMState: ue.EMMState, ECMState: ue.ECMState, BindingState: ue.S1BindingState,
		DefaultEBI: ue.DefaultEBI, NCC: ue.NCC, HOState: ue.HOState,
		HOSrcRemote: ue.HOSrcENBAddr, HOTargetRemote: ue.HOTargetENBAddr,
		HOSrcENBID: ue.HOSrcENBS1APID, HOTargetENBID: ue.HOTargetENBUEID,
		HOTargetTEID: ue.HOTargetENBU_TEID, PDNs: len(ue.PDNs),
		Dedicated: len(ue.DedicatedBearers), BearerTransactions: len(ue.PendingBearerTransactions),
		ULCount: uint32(ue.ULNASCount), DLCount: uint32(ue.DLNASCount),
	}
	ue.Unlock()
	snapshot.HOPrepTimer = ue.HasTimer("T_HO_PREP")
	snapshot.HOExecTimer = ue.HasTimer("T_HO_EXEC")
	return snapshot
}

func decodeDirectS1IDsAndCause(t *testing.T, msg *pdu.PDU) (uint32, uint32, ies.CauseGroup, uint8) {
	t.Helper()
	container, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("DecodeProcedureIEContainer: %v", err)
	}
	var mmeID, enbID uint32
	var group ies.CauseGroup
	var cause uint8
	var haveMME, haveENB, haveCause bool
	for _, ie := range container {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeID, err = ies.DecodeMMEUEApID(ie.Value)
			haveMME = err == nil
		case pdu.IEENBS1APID:
			enbID, err = ies.DecodeENBUEApID(ie.Value)
			haveENB = err == nil
		case pdu.IECause:
			group, cause, err = ies.DecodeCause(ie.Value)
			haveCause = err == nil
		}
		if err != nil {
			t.Fatalf("decode failure PDU IE %d: %v", ie.ID, err)
		}
	}
	if !haveMME || !haveENB || !haveCause {
		t.Fatalf("failure PDU missing required fields: mme=%v enb=%v cause=%v", haveMME, haveENB, haveCause)
	}
	return mmeID, enbID, group, cause
}

// assertFreshInitialAttachStarts proves that the fail-closed mobility response
// leaves the ordinary fresh-InitialUE attach admission path usable.
func assertFreshInitialAttachStarts(t *testing.T, srv *Server, remote string, enbID uint32) {
	t.Helper()
	before := srv.ueManager.Count()
	ch := setupSendCapture(srv, remote)
	srv.handleMessage(remote, minimalInitialUEMessage(t, enbID, buildAttachRequestWithGUTIForS1APTest(), nil))
	msg := readCapturedPDU(t, ch)
	if msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("fresh InitialUE response procedure=%d, want DownlinkNASTransport", msg.ProcedureCode)
	}
	if got := decodeNASPDUFromPDU(t, msg); !bytes.Equal(got, emm.EncodeIdentityRequest(emm.IdentityTypeIMSI)) {
		t.Fatalf("fresh InitialUE NAS=%x, want IMSI Identity Request", got)
	}
	if got := srv.ueManager.Count(); got != before+1 {
		t.Fatalf("fresh InitialUE contexts=%d, want %d", got, before+1)
	}
}

func pendingProcedureOwnerCount(srv *Server) int {
	count := 0
	srv.pendingProcedureMBRs.Range(func(_, _ any) bool { count++; return true })
	return count
}

func requireS1AccessMobilityEnabled(t *testing.T, srv *Server) {
	t.Helper()
	if !srv.s1AccessMobilityAllowed() {
		t.Skip("legacy S1 access-mobility positive path is structurally disabled in .21")
	}
}

func TestX2PathSwitchIncompleteRequestFailsBeforeMutationIncludingENBIDZero(t *testing.T) {
	mock := newMBRMock(nil)
	srv := newTestServer(mock) // mandatory TAI, ECGI and capabilities are intentionally absent
	const remote = "198.51.100.126:36412"
	ch := setupSendCapture(srv, remote)
	ue := makeConnectedUEWithBearer(srv, remote)
	before := snapshotAccessMobilityUE(ue)

	srv.handlePathSwitchRequest(remote, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEList(ue.MMEUES1APID, 0, 5, 0x99887766, net.ParseIP("198.51.100.128")))

	msg := readCapturedPDU(t, ch)
	if msg.Type != pdu.PDUTypeUnsuccessfulOutcome || msg.ProcedureCode != pdu.ProcPathSwitchRequest {
		t.Fatalf("response type=%s procedure=%d, want PathSwitchRequest unsuccessful", msg.Type, msg.ProcedureCode)
	}
	mmeID, enbID, group, cause := decodeDirectS1IDsAndCause(t, msg)
	if mmeID != before.MMEID || enbID != 0 || group != ies.CauseGroupRadioNetwork || cause != ies.CauseRadioNetworkUnspecified {
		t.Fatalf("failure fields=(%d,%d,%d,%d), want (%d,0,radioNetwork,unspecified)", mmeID, enbID, group, cause, before.MMEID)
	}
	if after := snapshotAccessMobilityUE(ue); after != before {
		t.Fatalf("Path Switch fail-close mutated UE\nbefore=%+v\nafter=%+v", before, after)
	}
	if len(mock.mbrCalls) != 0 || pendingProcedureOwnerCount(srv) != 0 {
		t.Fatalf("Path Switch fail-close created S11 work: MBR=%d owners=%d", len(mock.mbrCalls), pendingProcedureOwnerCount(srv))
	}
	assertFreshInitialAttachStarts(t, srv, "198.51.100.127:36412", 501)
}

func TestAccessMobilityPolicyHandoverRequiredFailsBeforeMutation(t *testing.T) {
	mock := newMBRMock(nil)
	srv, srcCh, tgtCh := setupTwoENBServer(mock)
	ue := makeHOUE(srv)
	before := snapshotAccessMobilityUE(ue)

	srv.handleHandoverRequired(srcAddr, &pdu.PDU{ProcedureCode: pdu.ProcHandoverPreparation},
		buildHORequiredIEs(before.MMEID, srcENBID, buildTargetIDBytes(tgtGlobalID)))

	msg := readCapturedPDU(t, srcCh)
	if msg.Type != pdu.PDUTypeUnsuccessfulOutcome || msg.ProcedureCode != pdu.ProcHandoverPreparation {
		t.Fatalf("response type=%s procedure=%d, want HandoverPreparation unsuccessful", msg.Type, msg.ProcedureCode)
	}
	mmeID, enbID, group, cause := decodeDirectS1IDsAndCause(t, msg)
	if mmeID != before.MMEID || enbID != srcENBID || group != ies.CauseGroupRadioNetwork || cause != ies.CauseRadioNetworkUnspecified {
		t.Fatalf("failure fields=(%d,%d,%d,%d), want (%d,%d,radioNetwork,unspecified)", mmeID, enbID, group, cause, before.MMEID, srcENBID)
	}
	if after := snapshotAccessMobilityUE(ue); after != before {
		t.Fatalf("Handover Required fail-close mutated UE\nbefore=%+v\nafter=%+v", before, after)
	}
	if len(tgtCh) != 0 || len(mock.mbrCalls) != 0 || pendingProcedureOwnerCount(srv) != 0 {
		t.Fatalf("Handover fail-close emitted target/S11 work: target=%d MBR=%d owners=%d", len(tgtCh), len(mock.mbrCalls), pendingProcedureOwnerCount(srv))
	}
	assertFreshInitialAttachStarts(t, srv, "198.51.100.51:36412", 502)
}

func TestAccessMobilityPolicyOrphanHandoverNotifyIsConsumedWithoutWireOrMutation(t *testing.T) {
	mock := newMBRMock(nil)
	srv, srcCh, tgtCh := setupTwoENBServer(mock)
	ue := makeHOUE(srv)
	before := snapshotAccessMobilityUE(ue)

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{ProcedureCode: pdu.ProcHandoverNotification},
		buildHONotifyIEs(before.MMEID, 0))

	if len(srcCh) != 0 || len(tgtCh) != 0 {
		t.Fatalf("orphan Handover Notify emitted wire traffic: source=%d target=%d", len(srcCh), len(tgtCh))
	}
	if after := snapshotAccessMobilityUE(ue); after != before {
		t.Fatalf("orphan Handover Notify mutated retained UE\nbefore=%+v\nafter=%+v", before, after)
	}
	if len(mock.mbrCalls) != 0 || pendingProcedureOwnerCount(srv) != 0 {
		t.Fatalf("orphan Handover Notify created S11 work: MBR=%d owners=%d", len(mock.mbrCalls), pendingProcedureOwnerCount(srv))
	}
}

func TestAccessMobilityPolicyInterMMETAUUsesCause10AndExactTemporaryZeroID(t *testing.T) {
	ms10 := newMockS10()
	ms11 := newCapturingS11()
	s6a := &capturingS6a{ulrCalls: make(chan struct {
		imsi    string
		mmeUEID uint32
	}, 1), abortCalls: make(chan uint32, 1)}
	srv := newS10TAUServer(ms10, s6a, ms11)

	retained := srv.ueManager.Allocate()
	retainedGUTI := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x77778888}
	retained.Lock()
	retained.IMSI = "001010099900777"
	retained.GUTI = retainedGUTI
	retained.EMMState = emm.StateRegistered
	retained.ULNASCount = 9
	retained.DLNASCount = 4
	retained.Unlock()
	srv.ueManager.Register(retained)
	retainedBefore := snapshotAccessMobilityUE(retained)

	const remote = "192.0.2.77:36412"
	ch := setupSendCapture(srv, remote)
	temp := srv.ueManager.Allocate()
	unlockTuple, err := srv.lockS1TupleMutation(temp, remote, 0, 0)
	if err != nil {
		t.Fatalf("publish temporary S1 tuple: %v", err)
	}
	temp.Lock()
	tempMMEID := temp.MMEUES1APID
	temp.ENBGlobalID = remote
	temp.ENBS1APID = 0
	temp.S1AssociationEpoch = 0
	temp.S1BindingGeneration++
	temp.S1BindingState = uecontext.S1BindingActive
	temp.SetECMState(emm.ECMConnected)
	temp.Unlock()
	unlockTuple()

	oldGUTI := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 2, MTMSI: 0x12345678}
	srv.handleInterMMETAU(temp, oldGUTI, "192.0.2.24:2124", &ies.TAI{MCC: "001", MNC: "01", TAC: 1}, []byte{0x07, 0x48})

	reject := readCapturedPDU(t, ch)
	if reject.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("first response procedure=%d, want DownlinkNASTransport", reject.ProcedureCode)
	}
	if got := decodeNASPDUFromPDU(t, reject); !bytes.Equal(got, emm.EncodeTAUReject(emm.CauseImplicitlyDetached)) {
		t.Fatalf("TAU reject NAS=%x, want cause-10 %x", got, emm.EncodeTAUReject(emm.CauseImplicitlyDetached))
	}
	release := readCapturedPDU(t, ch)
	if release.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("second response procedure=%d, want UEContextRelease", release.ProcedureCode)
	}
	gotMME, gotENB := decodeUES1APIDsFromReleaseCommand(t, release)
	if gotMME != tempMMEID || gotENB != 0 {
		t.Fatalf("temporary release IDs=(%d,%d), want (%d,0)", gotMME, gotENB, tempMMEID)
	}
	if _, ok := srv.ueManager.GetByMMEID(tempMMEID); ok {
		t.Fatal("temporary inter-MME TAU context survived exact release")
	}
	if after := snapshotAccessMobilityUE(retained); after != retainedBefore {
		t.Fatalf("inter-MME fail-close mutated retained UE\nbefore=%+v\nafter=%+v", retainedBefore, after)
	}
	if owner, ok := srv.ueManager.GetByIMSI(retained.IMSI); !ok || owner != retained {
		t.Fatal("inter-MME fail-close disturbed retained IMSI index")
	}
	if owner, ok := srv.ueManager.GetByGUTI(uecontext.SerialiseGUTI(retainedGUTI)); !ok || owner != retained {
		t.Fatal("inter-MME fail-close disturbed retained GUTI index")
	}
	if len(ms10.reqCh) != 0 || len(ms10.ackCh) != 0 || len(ms11.mbrCalls) != 0 || len(s6a.ulrCalls) != 0 || len(s6a.abortCalls) != 0 {
		t.Fatalf("inter-MME fail-close performed external work: S10req=%d S10ack=%d MBR=%d ULR=%d abort=%d",
			len(ms10.reqCh), len(ms10.ackCh), len(ms11.mbrCalls), len(s6a.ulrCalls), len(s6a.abortCalls))
	}
	assertFreshInitialAttachStarts(t, srv, "192.0.2.78:36412", 503)
}

// Compile-time guard: the policy tests deliberately inspect no MBR payloads,
// but retain the transport type import as a signal that all access-mutating
// GTP work is expected to remain absent on these paths.
var _ = gtpv2.ModifyBearerRequest{}
