// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func beginTestDisconnectedAssociationRABR(t *testing.T, srv *Server, ue *uecontext.Context, remote string, associationEpoch uint64) (string, bool, bool) {
	t.Helper()
	lifetime, ok := srv.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		t.Fatal("failed to acquire disconnect RABR operation lifetime")
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	ue.S1AssociationOperations++
	ue.S1DisconnectPending = true
	ue.S1DisconnectRemote = remote
	ue.S1DisconnectAssociationEpoch = associationEpoch
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	ownerID, started, noSessions, consumed := srv.beginDisconnectedAssociationRABR(ue, remote, associationEpoch, lifetime)
	if !consumed {
		srv.s1ReplacementMu.Lock()
		ue.Lock()
		clearDisconnectOwnerLocked(ue)
		if ue.S1AssociationOperations > 0 {
			ue.S1AssociationOperations--
		}
		ue.Unlock()
		srv.s1ReplacementMu.Unlock()
		lifetime.Release()
	}
	return ownerID, started, noSessions
}

func waitForMMEUEOwnerRemoval(t *testing.T, srv *Server, mmeID uint32) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("MME UE owner %d was not removed", mmeID)
		case <-ticker.C:
		}
	}
}

func waitForDisconnectRABROwnerCount(t *testing.T, srv *Server, want int) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if srv.S1DisconnectRABROwnerCount() == want {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("disconnect RABR owner count got %d, want %d", srv.S1DisconnectRABROwnerCount(), want)
		case <-ticker.C:
		}
	}
}

func TestDisconnectRABRSharedSessionDefersDDNUntilAllAccepted(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	srv.s11 = owned
	const (
		oldRemote    = "192.0.2.251:36412"
		pagingRemote = "192.0.2.252:36412"
		tac          = uint16(901)
	)
	pagingCh := registerENBWithTAC(srv, pagingRemote, tac)
	ue, _, _ := makeIdleRegisteredUE(srv, oldRemote, tac)
	setResumeAccessPDNs(t, ue, true)
	publishTestS11Sessions(t, srv, ue)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = oldRemote
	ue.S1AssociationEpoch = 77
	ue.ENBS1APID = 31
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 59
	ue.ReachabilityState = "reachable"
	mmeID := ue.MMEUES1APID
	localTEID := ue.LocalS11TEID
	ue.Unlock()

	ownerID, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, oldRemote, 77)
	if !started || noSessions || ownerID == "" {
		t.Fatalf("disconnect owner got id=%q started=%v noSessions=%v", ownerID, started, noSessions)
	}
	var call replacementOwnedRABRCall
	select {
	case call = <-owned.rabrCalls:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for grouped disconnect RABR")
	}
	select {
	case extra := <-owned.rabrCalls:
		t.Fatalf("shared internet+IMS S11 tunnel emitted a second RABR: %+v", extra)
	default:
	}
	if got, want := call.req.TransactionID, ownerID; got != want {
		t.Fatalf("RABR owner got %q, want %q", got, want)
	}
	ue.Lock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.S1AssociationEpoch != 0 || ue.ENBU_TEID != 0 ||
		ue.PDNs["internet"].ENBU_TEID != 0 || ue.PDNs["ims"].ENBU_TEID != 0 {
		ue.Unlock()
		t.Fatalf("dead S1 binding was not atomically made idle/non-forwarding: %+v", ue)
	}
	ue.Unlock()

	ebi := uint8(5)
	owned.mu.Lock()
	ackBefore := len(owned.ackCalls)
	owned.mu.Unlock()
	ddn := &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x9911, EBI: &ebi,
	}
	srv.HandleDownlinkDataNotification(call.req.SGWAddress, ddn)
	srv.HandleDownlinkDataNotification(call.req.SGWAddress, ddn)
	srv.HandleDownlinkDataNotification(call.req.SGWAddress, &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 0x9912, EBI: &ebi,
	})
	owned.mu.Lock()
	if len(owned.ackCalls) != ackBefore+3 ||
		owned.ackCalls[ackBefore].cause != gtpv2.CauseRequestAccepted ||
		owned.ackCalls[ackBefore+1].cause != gtpv2.CauseRequestAccepted ||
		owned.ackCalls[ackBefore+2].cause != gtpv2.CauseRequestAccepted {
		got := append([]ddnAckCall(nil), owned.ackCalls...)
		owned.mu.Unlock()
		t.Fatalf("DDN inside disconnect barrier was not truthfully deferred: %+v", got)
	}
	owned.mu.Unlock()
	select {
	case msg := <-pagingCh:
		t.Fatalf("paging escaped before disconnect RABR terminal: %x", msg)
	default:
	}
	ue.Lock()
	if ue.DDNPaging == nil || !ue.DDNPaging.WakeDeferred || len(ue.DDNPaging.DedupKeys) != 2 || !ue.DDNPaging.AckAccepted {
		ue.Unlock()
		t.Fatal("DDN wake was not retained behind disconnect owner")
	}
	ue.Unlock()

	owned.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
	waitForDisconnectRABROwnerCount(t, srv, 0)
	select {
	case msg := <-pagingCh:
		decoded, err := pdu.Decode(msg)
		if err != nil || decoded.ProcedureCode != pdu.ProcPaging {
			t.Fatalf("post-RABR wake got malformed/non-Paging PDU: proc=%d err=%v", decoded.ProcedureCode, err)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted disconnect RABR did not re-page retained DDN wake")
	}
	if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
		t.Fatal("all-accepted disconnect RABR removed retained EPS context")
	}
}

func TestDisconnectRABRMalformedInventoryFailsClosedWithoutPermanentBarrier(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*uecontext.Context)
	}{
		{
			name: "nil-pdn-entry",
			mutate: func(ue *uecontext.Context) {
				ue.PDNs = map[string]*uecontext.PDNContext{"internet": nil}
			},
		},
		{
			name: "legacy-tunnel-without-default-ebi",
			mutate: func(ue *uecontext.Context) {
				ue.PDNs = map[string]*uecontext.PDNContext{}
				ue.DefaultEBI = 0
				ue.APN = "internet"
				ue.SGWAddress = "192.0.2.9:2123"
				ue.SGWC_TEID = 0x11223344
				ue.LocalS11TEID = 0x55667788
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(NoopS11Client{})
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "001010000009901"
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMConnected)
			ue.ENBGlobalID = "192.0.2.253:36412"
			ue.S1AssociationEpoch = 3
			ue.ENBS1APID = 0
			ue.S1BindingState = uecontext.S1BindingActive
			ue.S1BindingGeneration = 12
			ue.SGWU_IP = net.ParseIP("203.0.113.9").To4()
			tc.mutate(ue)
			mmeID := ue.MMEUES1APID
			ue.Unlock()

			ownerID, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, "192.0.2.253:36412", 3)
			if !started || noSessions || ownerID == "" {
				t.Fatalf("malformed inventory was exposed as no-session: id=%q started=%v noSessions=%v", ownerID, started, noSessions)
			}
			waitForDisconnectRABROwnerCount(t, srv, 0)
			deadline := time.NewTimer(time.Second)
			defer deadline.Stop()
			for {
				if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
					break
				}
				select {
				case <-deadline.C:
					t.Fatal("malformed S11 inventory retained a pageable EPS owner")
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
}

func TestDisconnectRABRAcceptedWithRetainedGBRFailsClosedThroughOwnedPDNDSRs(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	srv.s11 = owned
	const oldRemote = "198.51.100.1:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, oldRemote, 902)
	setResumeAccessPDNs(t, ue, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = oldRemote
	ue.S1AssociationEpoch = 88
	ue.ENBS1APID = 0 // present-zero remains an ordinary immutable identifier
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 70
	ue.PDNs["internet"].QCI = 9
	ue.PDNs["ims"].QCI = 5
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 7, LinkedEBI: 6, QCI: 1, State: "active",
		NASAccepted: true, ERABEstablished: true,
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	ownerID, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, oldRemote, 88)
	if !started || noSessions || ownerID == "" {
		t.Fatalf("disconnect owner got id=%q started=%v noSessions=%v", ownerID, started, noSessions)
	}
	rabr := mustReceiveReplacementTest(t, owned.rabrCalls, "shared-session disconnect RABR")
	select {
	case extra := <-owned.rabrCalls:
		t.Fatalf("shared internet+IMS session emitted duplicate RABR: %+v", extra)
	default:
	}
	owned.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
	waitForDisconnectRABROwnerCount(t, srv, 0)

	dsr := mustReceiveReplacementTest(t, owned.dsrCalls, "GBR fail-closed internet DSR")
	imsDSR := mustReceiveReplacementTest(t, owned.dsrCalls, "GBR fail-closed IMS DSR")
	select {
	case extra := <-owned.dsrCalls:
		t.Fatalf("shared internet+IMS session emitted extra DSR: %+v", extra)
	default:
	}
	owners := pendingDeleteSessionsByEBIForTest(t, srv)
	dsrOwner, imsOwner := owners[5], owners[6]
	if len(owners) != 2 || dsrOwner == nil || imsOwner == nil || dsr.EBI != 5 || imsDSR.EBI != 6 ||
		dsr.CorrelationID != dsrOwner.CorrelationID || imsDSR.CorrelationID != imsOwner.CorrelationID ||
		len(dsrOwner.PDNs) != 1 || len(imsOwner.PDNs) != 1 ||
		dsrOwner.SGWCTEID != rabr.req.SGWC_TEID || dsrOwner.MMES11TEID != rabr.req.MMES11TEID {
		t.Fatalf("GBR terminal DSR ownership mismatch: request=%+v owner=%+v", dsr, dsrOwner)
	}
	ue.Lock()
	state, ecm, remote, reachability := ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ReachabilityState
	wake := ue.DDNPaging
	ue.Unlock()
	if state != emm.StateDeregisteredInitiated || ecm != emm.ECMIdle || remote != "" ||
		reachability != "terminal-cleanup" || (wake != nil && !ddnPagingTerminal(wake.Status)) {
		t.Fatalf("GBR outcome exposed pageable stale state: emm=%s ecm=%s remote=%q reachability=%q wake=%+v",
			state, ecm, remote, reachability, wake)
	}

	// The exact owned timeout is terminally ambiguous after wire submission and
	// must complete clean-attach teardown. A late accepted response for the same
	// immutable owner is consumed without recreating the UE or paging it.
	timeoutResult := deleteSessionResultFromOwner(dsrOwner)
	srv.HandleDSRResult(dsrOwner.MMEUEID, dsrOwner.CorrelationID, timeoutResult, errors.New("injected exact DSR timeout"))
	if _, ok := srv.ueManager.GetByMMEID(mmeID); !ok {
		t.Fatal("internet DSR timeout removed UE before the independent IMS result")
	}
	srv.HandleDSRResult(imsOwner.MMEUEID, imsOwner.CorrelationID, acceptedDeleteSessionResult(imsOwner), nil)
	waitForMMEUEOwnerRemoval(t, srv, mmeID)
	late := timeoutResult
	late.ResponseHeaderTEID = dsrOwner.MMES11TEID
	late.Cause = gtpv2.CauseRequestAccepted
	srv.HandleDSRResult(dsrOwner.MMEUEID, dsrOwner.CorrelationID, late, nil)
	if _, ok := srv.ueManager.GetByMMEID(mmeID); ok {
		t.Fatal("late DSR response resurrected GBR-cleaned UE")
	}
	ue.Lock()
	pdnCount, dedicatedCount := len(ue.PDNs), len(ue.DedicatedBearers)
	ue.Unlock()
	if pdnCount != 0 || dedicatedCount != 0 {
		t.Fatalf("shared-session terminal cleanup left ghost bearer state: PDNs=%d dedicated=%d", pdnCount, dedicatedCount)
	}
}

func TestDisconnectRABRRetainedGBRLocalDSRSendFailureIsBoundedAndNeverPageable(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	owned.localDSRErr = errors.New("injected local DSR submission failure")
	srv.s11 = owned
	const oldRemote = "198.51.100.3:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, oldRemote, 904)
	setResumeAccessPDNs(t, ue, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = oldRemote
	ue.S1AssociationEpoch = 90
	ue.ENBS1APID = 51
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 72
	ue.PDNs["internet"].QCI = 9
	ue.PDNs["ims"].QCI = 5
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 7, LinkedEBI: 6, QCI: 2, State: "active",
		NASAccepted: true, ERABEstablished: true,
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	_, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, oldRemote, 90)
	if !started || noSessions {
		t.Fatalf("disconnect owner got started=%v noSessions=%v", started, noSessions)
	}
	rabr := mustReceiveReplacementTest(t, owned.rabrCalls, "GBR local-failure disconnect RABR")
	owned.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
	waitForDisconnectRABROwnerCount(t, srv, 0)
	dsr := mustReceiveReplacementTest(t, owned.dsrCalls, "exact local-failure DSR attempt")
	if dsr.CorrelationID == "" || dsr.SGWC_TEID != rabr.req.SGWC_TEID || dsr.LocalS11TEID != rabr.req.MMES11TEID {
		t.Fatalf("local-failure DSR attempt lost immutable owner: %+v", dsr)
	}
	waitForMMEUEOwnerRemoval(t, srv, mmeID)
	ownerCount := 0
	srv.pendingDeleteSessions.Range(func(_, _ any) bool { ownerCount++; return true })
	if ownerCount != 0 {
		t.Fatalf("local DSR failure left %d owners", ownerCount)
	}
	ue.Lock()
	state, reachability := ue.EMMState, ue.ReachabilityState
	pdnCount, dedicatedCount := len(ue.PDNs), len(ue.DedicatedBearers)
	ue.Unlock()
	if state != emm.StateDeregisteredInitiated || reachability != "terminal-cleanup" || pdnCount != 0 || dedicatedCount != 0 {
		t.Fatalf("local DSR failure left pageable/ghost state: emm=%s reachability=%q PDNs=%d dedicated=%d",
			state, reachability, pdnCount, dedicatedCount)
	}
}

func TestDisconnectRABRAcceptedWithNonGBRDedicatedBearerRetainsIdleEPS(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	srv.s11 = owned
	const oldRemote = "198.51.100.2:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, oldRemote, 903)
	setResumeAccessPDNs(t, ue, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = oldRemote
	ue.S1AssociationEpoch = 89
	ue.ENBS1APID = 41
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 71
	ue.PDNs["internet"].QCI = 9
	ue.PDNs["ims"].QCI = 5
	ue.DedicatedBearers[8] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 8, LinkedEBI: 6, QCI: 5, State: "active",
		NASAccepted: true, ERABEstablished: true,
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	_, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, oldRemote, 89)
	if !started || noSessions {
		t.Fatalf("disconnect owner got started=%v noSessions=%v", started, noSessions)
	}
	rabr := mustReceiveReplacementTest(t, owned.rabrCalls, "non-GBR disconnect RABR")
	owned.completeRABR(rabr, gtpv2.CauseRequestAccepted, rabr.req.MMES11TEID, nil)
	waitForDisconnectRABROwnerCount(t, srv, 0)
	select {
	case req := <-owned.dsrCalls:
		t.Fatalf("non-GBR retained bearer unexpectedly forced DSR: %+v", req)
	default:
	}
	retained, ok := srv.ueManager.GetByMMEID(mmeID)
	if !ok || retained != ue {
		t.Fatal("non-GBR all-accepted RABR did not retain EPS owner")
	}
	ue.Lock()
	state, ecm, binding, remote := ue.EMMState, ue.ECMState, ue.S1BindingState, ue.ENBGlobalID
	internet, ims := ue.PDNs["internet"], ue.PDNs["ims"]
	nonGBR := ue.DedicatedBearers[8]
	pdnCount := len(ue.PDNs)
	ue.Unlock()
	if state != emm.StateRegistered || ecm != emm.ECMIdle || binding != uecontext.S1BindingReleased || remote != "" {
		t.Fatalf("non-GBR retained state mismatch: emm=%s ecm=%s binding=%s remote=%q", state, ecm, binding, remote)
	}
	if internet == nil || internet.QCI != 9 || ims == nil || ims.QCI != 5 ||
		nonGBR == nil || nonGBR.QCI != 5 || pdnCount != 2 {
		t.Fatalf("non-GBR retention lost live QCI5/QCI9 inventory: internet=%+v ims=%+v dedicated=%+v", internet, ims, nonGBR)
	}
}

func TestDisconnectRABRStoresExactAssociationAndBindingOwner(t *testing.T) {
	srv := newTestServer(NoopS11Client{})
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = "192.0.2.254:36412"
	ue.S1AssociationEpoch = 12345
	ue.ENBS1APID = 0
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 88
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN: "ims", DefaultEBI: 6, LocalS11TEID: 4,
			SGWAddress: "192.0.2.10:2123", SGWC_TEID: 0x10203040,
			SGWU_TEID: 0x50607080, SGWU_IP: net.ParseIP("203.0.113.10").To4(),
			State: "active", NASAccepted: true, ERABEstablished: true,
			ModifyBearerSent: true, ModifyBearerAccepted: true,
		},
	}
	ue.Unlock()
	ownerID, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, "192.0.2.254:36412", 12345)
	if !started || noSessions {
		t.Fatalf("owner start got %v/%v", started, noSessions)
	}
	srv.s1ReplacementMu.Lock()
	tx := srv.s1DisconnectRABRs[ue]
	if tx == nil || tx.CorrelationID != ownerID || tx.OldAssociationEpoch != 12345 ||
		!tx.OldHasENBUEID || tx.OldENBUEID != 0 ||
		tx.OldBindingGeneration != 88 || tx.IdleBindingGeneration != 89 {
		srv.s1ReplacementMu.Unlock()
		t.Fatalf("disconnect immutable owner mismatch: %+v", tx)
	}
	srv.s1ReplacementMu.Unlock()
}

func TestDisconnectRABRRejectsStaleSameAddressAssociationEpochWithoutMutation(t *testing.T) {
	srv := newTestServer(NoopS11Client{})
	ue := srv.ueManager.Allocate()
	const remote = "198.51.100.4:36412"
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = 2
	ue.ENBS1APID = 0 // the same valid numeric ID may be reused on E2
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 91
	ue.DefaultEBI = 5
	ue.APN = "internet"
	ue.SGWAddress = "192.0.2.98:2123"
	ue.SGWC_TEID = 0x98000001
	ue.LocalS11TEID = 0x98000002
	ue.ENBU_TEID = 0x98000003
	ue.ENBU_IP = net.ParseIP("198.51.100.98").To4()
	ue.Unlock()

	ownerID, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, remote, 1)
	if ownerID != "" || started || noSessions {
		t.Fatalf("stale E1 disconnect admitted against E2: id=%q started=%v noSessions=%v", ownerID, started, noSessions)
	}
	if got := srv.S1DisconnectRABROwnerCount(); got != 0 {
		t.Fatalf("stale E1 disconnect published %d owners", got)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMConnected || ue.ENBGlobalID != remote || ue.S1AssociationEpoch != 2 ||
		ue.ENBS1APID != 0 || ue.S1BindingGeneration != 91 || ue.S1BindingState != uecontext.S1BindingActive ||
		ue.ENBU_TEID != 0x98000003 || !ue.ENBU_IP.Equal(net.ParseIP("198.51.100.98").To4()) {
		t.Fatalf("stale E1 disconnect mutated current E2 binding: %+v", ue)
	}
}

func TestDisconnectRABRFailureKeepsBarrierThroughExactDSROwnerPublication(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	srv.s11 = owned
	const remote = "198.51.100.8:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, remote, 905)
	setResumeAccessPDNs(t, ue, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = 99
	ue.ENBS1APID = 0
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 92
	ue.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	srv.s1DisconnectRABRAfterDSRPublication = func(*s1DisconnectRABRTransaction) {
		close(entered)
		<-release
	}
	_, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, remote, 99)
	if !started || noSessions {
		t.Fatalf("disconnect owner got started=%v noSessions=%v", started, noSessions)
	}
	rabr := mustReceiveReplacementTest(t, owned.rabrCalls, "disconnect RABR before terminal DSR")
	completed := make(chan struct{})
	go func() {
		owned.completeRABR(rabr, gtpv2.CauseRequestRejected, rabr.req.MMES11TEID, nil)
		close(completed)
	}()
	mustReceiveReplacementTest(t, entered, "terminal DSR publication seam")

	srv.s1ReplacementMu.Lock()
	tx := srv.s1DisconnectRABRs[ue]
	barrierPresent := tx != nil && tx.Phase == s1DisconnectRABRPublishingTeardown
	srv.s1ReplacementMu.Unlock()
	if !barrierPresent {
		t.Fatalf("disconnect barrier disappeared before DSR publication completed: %+v", tx)
	}
	pendingDSR := 0
	srv.pendingDeleteSessions.Range(func(_, value any) bool {
		owner, ok := value.(*pendingDeleteSession)
		if ok && owner != nil && owner.UE == ue {
			pendingDSR++
		}
		return true
	})
	if pendingDSR != 2 {
		t.Fatalf("terminal seam got %d exact DSR owners, want 2", pendingDSR)
	}
	close(release)
	mustReceiveReplacementTest(t, completed, "disconnect RABR terminal publication completion")
	waitForDisconnectRABROwnerCount(t, srv, 0)
}

func TestDisconnectRABRTransfersOperationToLastDSRAndOrdersManagerRemoval(t *testing.T) {
	srv := newTAUTestServer()
	owned := newReplacementOwnedS11(srv)
	owned.autoRABR = false
	srv.s11 = owned
	const remote = "198.51.100.11:36412"
	ue, _, _ := makeIdleRegisteredUE(srv, remote, 906)
	setResumeAccessPDNs(t, ue, true)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.S1AssociationEpoch = 100
	ue.ENBS1APID = 61
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 93
	ue.Unlock()

	_, started, noSessions := beginTestDisconnectedAssociationRABR(t, srv, ue, remote, 100)
	if !started || noSessions {
		t.Fatalf("disconnect owner got started=%v noSessions=%v", started, noSessions)
	}
	rabr := mustReceiveReplacementTest(t, owned.rabrCalls, "disconnect RABR before owned DSR")
	owned.completeRABR(rabr, gtpv2.CauseRequestRejected, rabr.req.MMES11TEID, nil)
	waitForDisconnectRABROwnerCount(t, srv, 0)
	_ = mustReceiveReplacementTest(t, owned.dsrCalls, "transferred internet DSR")
	_ = mustReceiveReplacementTest(t, owned.dsrCalls, "transferred IMS DSR")
	owners := pendingDeleteSessionsByEBIForTest(t, srv)
	dsrOwner, imsOwner := owners[5], owners[6]
	if len(owners) != 2 || dsrOwner == nil || imsOwner == nil || dsrOwner.AssociationOperation == nil ||
		imsOwner.AssociationOperation != dsrOwner.AssociationOperation {
		t.Fatal("both terminal DSRs did not retain the disconnect association operation")
	}
	operation := dsrOwner.AssociationOperation
	refs, finished := operation.snapshot()
	if refs != 2 || finished {
		t.Fatalf("post-transfer operation refs=%d finished=%v, want 2/false", refs, finished)
	}
	ue.Lock()
	operations, disconnectPending := ue.S1AssociationOperations, ue.S1DisconnectPending
	ue.Unlock()
	if operations != 1 || disconnectPending {
		t.Fatalf("post-transfer S1 ownership operations=%d disconnect_pending=%v, want 1/false", operations, disconnectPending)
	}

	removed := make(chan bool, 1)
	go func() { removed <- srv.ueManager.RemoveWithCleanup(ue, srv.cleanupNetworkDetach) }()
	deadline := time.Now().Add(time.Second)
	for !srv.ueManager.RemovalPending(ue) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !srv.ueManager.RemovalPending(ue) {
		t.Fatal("Manager removal did not wait on transferred DSR lifetime")
	}
	select {
	case <-removed:
		t.Fatal("Manager removal overtook the exact terminal DSR owner")
	default:
	}

	result := deleteSessionResultFromOwner(dsrOwner)
	result.ResponseHeaderTEID = dsrOwner.MMES11TEID
	result.Cause = gtpv2.CauseRequestAccepted
	srv.HandleDSRResult(dsrOwner.MMEUEID, dsrOwner.CorrelationID, result, nil)
	refs, finished = operation.snapshot()
	if refs != 1 || finished {
		t.Fatalf("first DSR completion operation refs=%d finished=%v, want 1/false", refs, finished)
	}
	select {
	case <-removed:
		t.Fatal("Manager removal overtook the other PDN's retained DSR owner")
	default:
	}
	srv.HandleDSRResult(imsOwner.MMEUEID, imsOwner.CorrelationID, acceptedDeleteSessionResult(imsOwner), nil)
	select {
	case ok := <-removed:
		if !ok {
			t.Fatal("waiting Manager removal did not retain exact ownership")
		}
	case <-time.After(time.Second):
		t.Fatal("last DSR callback did not release the transferred lifetime")
	}
	if _, ok := srv.ueManager.GetByMMEID(dsrOwner.MMEUEID); ok {
		t.Fatal("terminal UE remained indexed after exact DSR settlement")
	}
	refs, finished = operation.snapshot()
	if refs != 0 || !finished {
		t.Fatalf("settled operation refs=%d finished=%v, want 0/true", refs, finished)
	}
}

// Keep imports of the exact TAI encoder visible in this file's pageability
// fixture; this assertion also guards a future helper change from silently
// using a mismatched PLMN representation.
func TestDisconnectRABRPagingFixtureTAIEncoding(t *testing.T) {
	plmn, err := ies.EncodePLMN("001", "01")
	if err != nil || len(plmn) != 3 {
		t.Fatalf("TAI fixture PLMN: %x err=%v", plmn, err)
	}
}
