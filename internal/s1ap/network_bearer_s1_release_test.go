// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type normalReleaseBearerS11 struct {
	bearerResponderMock
	rabrCalls []gtpv2.ReleaseAccessBearersRequest
}

func (m *normalReleaseBearerS11) SendRABR(_ uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	m.rabrCalls = append(m.rabrCalls, *req)
	return uint32(len(m.rabrCalls)), nil
}

// Use a canonical S11 session, rather than a generation-zero compatibility
// fixture: the SGW transaction must survive loss of its original S1 binding.
func newNormalReleaseNetworkBearerUE(t *testing.T) (*Server, *normalReleaseBearerS11, *uecontext.Context, chan []byte) {
	t.Helper()
	mock := &normalReleaseBearerS11{}
	srv := newTestServer(mock)
	ue, wire := newExactNetworkBearerUE(t, srv, "192.0.2.201:2123", "192.0.2.190:36412", 0x20100001, 0x20100002, 201)
	addS11SessionRegistryPDN(t, srv, ue, "internet", "192.0.2.201:2123", 0x20100001, 0x20100002, 5)
	ue.Lock()
	voice := ue.DedicatedBearers[9]
	delete(ue.DedicatedBearers, 9)
	voice.AssignedEBI, voice.QCI, voice.LinkedEBI = 8, 1, 6
	voice.TransactionID = "previous-call-voice-8"
	voice.ERABEstablished = true
	voice.ENBS1UTEID = 0x20100008
	voice.ENBS1UIP = net.IPv4(198, 51, 100, 201).To4()
	ue.DedicatedBearers[8] = voice
	for _, pdn := range ue.PDNs {
		pdn.NASAccepted = true
		pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
		pdn.SGWU_TEID = 0x20200000 + uint32(pdn.DefaultEBI)
		pdn.SGWU_IP = net.IPv4(198, 51, 100, 202).To4()
		pdn.ERABEstablished = true
		pdn.ENBU_TEID = 0x20100000 + uint32(pdn.DefaultEBI)
		pdn.ENBU_IP = net.IPv4(198, 51, 100, 201).To4()
	}
	ue.Unlock()
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	return srv, mock, ue, wire
}

// Exercise both actual normal-release handlers and the accepted S11 RABR
// result, retaining the request's original eNB tuple until Release Complete.
func releaseNormalNetworkBearerUE(t *testing.T, srv *Server, mock *normalReleaseBearerS11, ue *uecontext.Context, wire chan []byte, afterRequest func()) {
	t.Helper()
	ue.Lock()
	mmeID, enbID, addr, epoch := ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID, ue.S1AssociationEpoch
	ue.Unlock()
	ids := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbID)},
	}
	srv.handleUEContextReleaseRequest(addr, &pdu.PDU{AssociationEpoch: epoch}, ids)
	if afterRequest != nil {
		afterRequest()
	}
	if len(mock.rabrCalls) != 1 {
		t.Fatalf("normal release sent %d RABRs, want one shared IMS/internet S11 session", len(mock.rabrCalls))
	}
	call := mock.rabrCalls[0]
	srv.HandleRABRResult(mmeID, &gtpv2.ReleaseAccessBearersResult{
		Peer: call.SGWAddress, SeqNum: 1, RequestedSGWCTEID: call.SGWC_TEID,
		RequestedMMES11TEID: call.MMES11TEID, ResponseHeaderTEID: call.MMES11TEID,
		APN: call.APN, DefaultEBI: call.DefaultEBI, TransactionID: call.TransactionID,
		Cause: gtpv2.CauseRequestAccepted,
	}, nil)
	raw := mustReceiveReplacementTest(t, wire, "post-RABR normal Release Command")
	msg, err := pdu.Decode(raw)
	if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("normal-release output got PDU=%+v err=%v", msg, err)
	}
	if got := mock.deleteResponseCount(); got != 0 {
		t.Fatalf("Delete Bearer was finalized before exact Release Complete: %d responses", got)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{AssociationEpoch: epoch}, ids)
}

func TestNormalS1ReleaseSettlesPendingDedicatedDeleteBeforeNextCall(t *testing.T) {
	for _, nasAccepted := range []bool{false, true} {
		name := "awaiting_nas_accept"
		if nasAccepted {
			name = "awaiting_erab_release"
		}
		t.Run(name, func(t *testing.T) {
			srv, mock, ue, wire := newNormalReleaseNetworkBearerUE(t)
			ue.Lock()
			ims, internet := ue.PDNs["ims"], ue.PDNs["internet"]
			ue.Unlock()
			req := &gtpv2.DeleteBearerRequest{TEID: 0x20100001, SeqNum: 0x20101, EBIs: []uint8{8}}
			const peer = "192.0.2.201:2123"
			key := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, req.TEID, req.SeqNum)
			srv.HandleDeleteBearerRequest(peer, req)
			waitForPDU(t, wire, "voice Deactivate EPS Bearer Context Request")
			ue.Lock()
			tx := ue.PendingBearerTransactions[key]
			if tx == nil || tx.OwnerSessionGeneration == 0 {
				ue.Unlock()
				t.Fatal("Delete Bearer missing canonical transaction owner")
			}
			generation := tx.TimeoutGeneration
			ue.Unlock()
			if nasAccepted {
				srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
					MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 8,
				}, srv.log)
				waitForPDU(t, wire, "dedicated E-RAB Release Command")
				ue.Lock()
				waiting := tx.State == "waiting_erab_release" && len(ue.PendingERABProcedures) != 0
				ue.Unlock()
				if !waiting {
					t.Fatal("fixture did not enter pending E-RAB Release")
				}
			}
			releaseNormalNetworkBearerUE(t, srv, mock, ue, wire, func() {
				if !ue.HasTimer(uecontext.TimerDeleteBearerPrefix + key) {
					t.Error("normal Release Request discarded Delete Bearer's overall guard")
				}
			})
			waitForDeleteResponseCount(t, &mock.bearerResponderMock, 1)
			final := mock.deleteResponseAt(0)
			if final.Peer != peer || final.TEID != 0x20100002 || final.Seq != req.SeqNum || final.Cause != gtpv2.CauseRequestAccepted || !reflect.DeepEqual(final.EBIs, []uint8{8}) {
				t.Fatalf("normal-release DBRsp lost immutable owner or accepted EBI: %+v", final)
			}
			ue.Lock()
			_, voicePresent := ue.DedicatedBearers[8]
			pending, erabs := len(ue.PendingBearerTransactions), len(ue.PendingERABProcedures)
			idle := ue.EMMState == emm.StateRegistered && ue.ECMState == emm.ECMIdle && ue.ENBGlobalID == "" && ue.ENBS1APID == 0
			defaultsPreserved := ue.PDNs["ims"] == ims && ue.PDNs["internet"] == internet && ims.DefaultEBI == 6 && internet.DefaultEBI == 5
			nasCount := uint32(ue.DLNASCount)
			ue.Unlock()
			if voicePresent || pending != 0 || erabs != 0 || !idle || !defaultsPreserved || ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key) {
				t.Fatalf("normal-release settlement active_voice=%v pending=%d erabs=%d idle=%v defaults=%v timer=%v", voicePresent, pending, erabs, idle, defaultsPreserved, ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key))
			}
			srv.s1ReplacementMu.Lock()
			ue.Lock()
			stable, reason := srv.s1ReplacementAccessStableLocked(ue)
			ue.Unlock()
			srv.s1ReplacementMu.Unlock()
			if !stable {
				t.Fatalf("old call still bars mobility/service replacement: %s", reason)
			}
			if _, ok := srv.completedDeleteBearerResponses.Load(key); !ok {
				t.Fatal("accepted final was not retained for exact S11 replay")
			}

			// Already-runnable expiry and a late old NAS accept must not create a
			// second final or delete a voice bearer allocated to the next call.
			newVoice := &uecontext.DedicatedBearerContext{AssignedEBI: 8, LinkedEBI: 6, QCI: 1, State: "active", TransactionID: "next-call-voice-8"}
			ue.Lock()
			ue.DedicatedBearers[8] = newVoice
			ue.Unlock()
			srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
			srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 8}, srv.log)
			if got := mock.deleteResponseCount(); got != 1 {
				t.Fatalf("stale callback/NAS emitted extra final: %d", got)
			}
			srv.HandleDeleteBearerRequest(peer, req)
			waitForDeleteResponseCount(t, &mock.bearerResponderMock, 2)
			replay := mock.deleteResponseAt(1)
			if replay.Peer != final.Peer || replay.TEID != final.TEID || replay.Seq != final.Seq || replay.Cause != final.Cause || !reflect.DeepEqual(replay.Content, final.Content) {
				t.Fatalf("exact retransmission changed immutable final: original=%+v replay=%+v", final, replay)
			}
			assertNoCapturedPDU(t, wire)
			ue.Lock()
			defer ue.Unlock()
			if ue.DedicatedBearers[8] != newVoice || newVoice.State != "active" || len(ue.PendingBearerTransactions) != 0 || uint32(ue.DLNASCount) != nasCount {
				t.Fatalf("late old-call work affected next call: bearer=%p want=%p state=%s pending=%d NAS_COUNT=%d want=%d", ue.DedicatedBearers[8], newVoice, newVoice.State, len(ue.PendingBearerTransactions), uint32(ue.DLNASCount), nasCount)
			}
		})
	}
}

func TestNormalS1ReleasePreservesUpdateBearerAbsoluteGuardWithoutAcceptingUpdate(t *testing.T) {
	srv, mock, ue, wire := newNormalReleaseNetworkBearerUE(t)
	const peer = "192.0.2.201:2123"
	req := &gtpv2.UpdateBearerRequest{TEID: 0x20100001, SeqNum: 0x20102,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 8, TFT: []byte{0x05, 0xa4, 0x20, 0x31}}}}
	key := bearerTxKey(peer, gtpv2.MsgUpdateBearerRequest, req.TEID, req.SeqNum)
	srv.HandleUpdateBearerRequest(peer, req)
	waitForPDU(t, wire, "voice Modify EPS Bearer Context Request")
	ue.Lock()
	tx := ue.PendingBearerTransactions[key]
	if tx == nil {
		ue.Unlock()
		t.Fatal("Update Bearer transaction not published")
	}
	deadline := tx.Deadline
	ue.Unlock()
	releaseNormalNetworkBearerUE(t, srv, mock, ue, wire, func() {
		if !ue.HasTimer(uecontext.TimerUpdateBearerPrefix + key) {
			t.Error("normal Release Request discarded Update Bearer's overall guard")
		}
	})
	ue.Lock()
	current, generation := ue.PendingBearerTransactions[key], tx.TimeoutGeneration
	unchangedDeadline := tx.Deadline.Equal(deadline)
	ue.Unlock()
	if current != tx || !unchangedDeadline || !ue.HasTimer(uecontext.TimerUpdateBearerPrefix+key) {
		t.Fatalf("release lost bounded Update owner: current=%p want=%p deadline_unchanged=%v timer=%v", current, tx, unchangedDeadline, ue.HasTimer(uecontext.TimerUpdateBearerPrefix+key))
	}
	mock.mu.Lock()
	responses := len(mock.updateResponses)
	mock.mu.Unlock()
	if responses != 0 {
		t.Fatalf("radio release prematurely finalized %d Update Bearer responses", responses)
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > networkBearerOverallTimeout {
		t.Fatalf("Update guard no longer uses original absolute deadline: %s", remaining)
	}
	srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
	waitForUpdateResponseCount(t, &mock.bearerResponderMock, 1)
	final := mock.updateResponseAt(0)
	if final.Peer != peer || final.TEID != 0x20100002 || final.Seq != req.SeqNum || final.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("idle Update guard final lost owner or accepted uncompleted update: %+v", final)
	}
}

func TestNormalS1ReleaseOldTupleCannotSettleCurrentDedicatedDelete(t *testing.T) {
	srv, mock, ue, wire := newNormalReleaseNetworkBearerUE(t)
	const peer = "192.0.2.201:2123"
	req := &gtpv2.DeleteBearerRequest{TEID: 0x20100001, SeqNum: 0x20103, EBIs: []uint8{8}}
	key := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, req.TEID, req.SeqNum)
	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, wire, "current voice Deactivate EPS Bearer Context Request")
	ue.Lock()
	tx, voice := ue.PendingBearerTransactions[key], ue.DedicatedBearers[8]
	mmeID, currentENBID, addr := ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID
	ue.Unlock()
	if tx == nil {
		t.Fatal("current Delete Bearer owner missing")
	}
	// A delayed terminal from an older logical S1 connection has the same
	// MME UE ID and transport address but a different eNB UE ID.
	srv.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(currentENBID - 1)},
	})
	ue.Lock()
	untouched := ue.PendingBearerTransactions[key] == tx && ue.DedicatedBearers[8] == voice &&
		ue.ECMState == emm.ECMConnected && ue.ENBGlobalID == addr && ue.ENBS1APID == currentENBID
	ue.Unlock()
	if !untouched || mock.deleteResponseCount() != 0 || !ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key) {
		t.Fatalf("old tuple changed current delete: untouched=%v responses=%d timer=%v", untouched, mock.deleteResponseCount(), ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key))
	}
	assertNoCapturedPDU(t, wire)
	// Rejecting the old terminal must not poison the genuine current release.
	releaseNormalNetworkBearerUE(t, srv, mock, ue, wire, nil)
	waitForDeleteResponseCount(t, &mock.bearerResponderMock, 1)
	if got := mock.deleteResponseAt(0); got.Cause != gtpv2.CauseRequestAccepted || got.Seq != req.SeqNum {
		t.Fatalf("exact current release did not settle original request: %+v", got)
	}
}

func TestNormalS1ReleaseIdleSettlementRejectsChangedBearerOrS11Owner(t *testing.T) {
	for _, ownershipChange := range []string{"reused_s11_session", "foreign_pdn", "default_ebi"} {
		t.Run(ownershipChange, func(t *testing.T) {
			srv, mock, ue, wire := newNormalReleaseNetworkBearerUE(t)
			const peer = "192.0.2.201:2123"
			req := &gtpv2.DeleteBearerRequest{TEID: 0x20100001, SeqNum: 0x20104, EBIs: []uint8{8}}
			key := bearerTxKey(peer, gtpv2.MsgDeleteBearerRequest, req.TEID, req.SeqNum)
			srv.HandleDeleteBearerRequest(peer, req)
			waitForPDU(t, wire, "old voice Deactivate EPS Bearer Context Request")
			ue.Lock()
			tx := ue.PendingBearerTransactions[key]
			if tx == nil {
				ue.Unlock()
				t.Fatal("old Delete Bearer transaction missing")
			}
			generation, bindingGeneration := tx.TimeoutGeneration, ue.S1BindingGeneration
			newVoice := *ue.DedicatedBearers[8]
			newVoice.TransactionID = "replacement-voice-owner"
			ue.Unlock()

			if ownershipChange == "reused_s11_session" {
				// Retire every member so the same receiver tunnel can be reused
				// by a new canonical session generation and response SGW TEID.
				ue.Lock()
				for apn, pdn := range ue.PDNs {
					srv.retireS11SessionLocked(ue, pdn)
					delete(ue.PDNs, apn)
				}
				ue.Unlock()
				expireS11TerminalReplayFenceForTest(t, srv, peer, req.TEID)
				addS11SessionRegistryPDN(t, srv, ue, "ims", peer, req.TEID, 0x20100003, 6)
				addS11SessionRegistryPDN(t, srv, ue, "internet", peer, req.TEID, 0x20100003, 5)
				newVoice.SGWS1UTEID = 0x20100088
			} else if ownershipChange == "foreign_pdn" {
				newVoice.LinkedEBI = 5
			} else {
				// Even an inconsistent inventory containing both a dedicated
				// entry and a default EBI must fail closed rather than delete it.
				addS11SessionRegistryPDN(t, srv, ue, "replacement-default", peer, req.TEID, 0x20100002, 8)
			}
			ue.Lock()
			ue.DedicatedBearers[8] = &newVoice
			ue.SetECMState(emm.ECMIdle)
			ue.ENBGlobalID, ue.ENBS1APID, ue.S1AssociationEpoch = "", 0, 0
			ue.S1BindingState = uecontext.S1BindingReleased
			clearUEAccessPathsLocked(ue)
			ims, internet, replacementDefault := ue.PDNs["ims"], ue.PDNs["internet"], ue.PDNs["replacement-default"]
			nasCount := uint32(ue.DLNASCount)
			ue.Unlock()

			srv.settleIdleDeleteBearersAfterS1Release(ue, bindingGeneration)
			if got := mock.deleteResponseCount(); got != 0 {
				t.Fatalf("changed ownership was accepted by idle settlement: %+v", mock.deleteResponseAt(0))
			}
			ue.Lock()
			preserved := ue.PendingBearerTransactions[key] == tx && ue.DedicatedBearers[8] == &newVoice &&
				ue.PDNs["ims"] == ims && ue.PDNs["internet"] == internet && ue.PDNs["replacement-default"] == replacementDefault
			ue.Unlock()
			if !preserved || !ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key) {
				t.Fatalf("ineligible idle settlement changed ownership or lost guard: preserved=%v timer=%v", preserved, ue.HasTimer(uecontext.TimerDeleteBearerPrefix+key))
			}
			// The surviving guard retires only the old transaction. It may deny
			// its unchanged S11 owner; a reused session permits no old response.
			srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
			wantResponses := 1
			if ownershipChange == "reused_s11_session" {
				wantResponses = 0
			} else {
				waitForDeleteResponseCount(t, &mock.bearerResponderMock, 1)
				if got := mock.deleteResponseAt(0); got.Cause != gtpv2.CauseRequestDenied || got.TEID != 0x20100002 || got.Seq != req.SeqNum {
					t.Fatalf("ineligible delete guard returned wrong owner/result: %+v", got)
				}
			}
			srv.onNetworkBearerOverallTimeoutOwned(ue, key, tx, generation)
			srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 8}, srv.log)
			srv.settleIdleDeleteBearersAfterS1Release(ue, bindingGeneration)
			assertNoCapturedPDU(t, wire)
			timerPresent := ue.HasTimer(uecontext.TimerDeleteBearerPrefix + key)
			responses := mock.deleteResponseCount()
			ue.Lock()
			defer ue.Unlock()
			if ue.DedicatedBearers[8] != &newVoice || ue.PDNs["ims"] != ims || ue.PDNs["internet"] != internet || ue.PDNs["replacement-default"] != replacementDefault ||
				len(ue.PendingBearerTransactions) != 0 || timerPresent || uint32(ue.DLNASCount) != nasCount || responses != wantResponses {
				t.Fatalf("old callbacks changed replacement: voice=%p want=%p pending=%d timer=%v NAS_COUNT=%d want=%d responses=%d want=%d", ue.DedicatedBearers[8], &newVoice, len(ue.PendingBearerTransactions), timerPresent, uint32(ue.DLNASCount), nasCount, responses, wantResponses)
			}
		})
	}
}
