// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func newExactNetworkBearerUE(t *testing.T, srv *Server, peer, enbAddr string, localTEID, sgwTEID uint32, mmeID uint32) (*uecontext.Context, chan []byte) {
	t.Helper()
	ue := newS11SessionRegistryUE(t, srv)
	ch := setupSendCapture(srv, enbAddr)
	ue.Lock()
	ue.IMSI = "311435000954036"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBGlobalID = enbAddr
	ue.ENBS1APID = mmeID + 100
	ue.S1BindingGeneration = 7
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.IntAlg = 0
	ue.EncAlg = 0
	ue.KASME = make([]byte, 32)
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 0x1234}
	ue.ECGIECI = 0x01020304
	ue.Unlock()
	addS11SessionRegistryPDN(t, srv, ue, "ims", peer, localTEID, sgwTEID, 6)
	ue.Lock()
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 9, LinkedEBI: 6, QCI: 5, ARP: 1,
		BearerQoS: []byte{0x44, 0x05}, TFT: []byte{0x01, 0x80},
		SGWS1UTEID: 0x11111111, SGWS1UIP: net.IPv4(198, 51, 100, 9).To4(),
		State: "active",
	}
	ue.Unlock()
	return ue, ch
}

func retireExactNetworkBearerUE(t *testing.T, srv *Server, ue *uecontext.Context) {
	t.Helper()
	ue.Lock()
	pdn := ue.PDNs["ims"]
	if pdn == nil {
		ue.Unlock()
		t.Fatal("IMS PDN missing before retirement")
	}
	srv.retireS11SessionLocked(ue, pdn)
	delete(ue.PDNs, "ims")
	ue.Unlock()
}

func TestUpdateBearerFinalResponseUsesExactSGWOwnerAndReplayRejectsSessionReuse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer       = "192.0.2.80:2123"
		localTEID  = 0x11112222
		oldSGWTEID = 0x33334444
		newSGWTEID = 0x55556666
	)
	oldUE, oldWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.112:36412", localTEID, oldSGWTEID, 80)
	oldUE.Lock()
	oldUE.ECGIPLMN = [3]byte{0x99, 0xf7, 0x40}
	oldUE.Unlock()
	req := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x10203,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x80}}},
	}

	srv.HandleUpdateBearerRequest(peer, req)
	waitForPDU(t, oldWire, "exact-owner Update Bearer NAS")
	oldUE.Lock()
	countAfterFirst := uint32(oldUE.DLNASCount)
	oldUE.Unlock()
	srv.handleDedicatedBearerNASResponse(oldUE, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	first := mock.updateResponseAt(0)
	if first.TEID != oldSGWTEID || first.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("first UBRsp got TEID=%#x cause=%d, want TEID=%#x accepted", first.TEID, first.Cause, oldSGWTEID)
	}
	if first.Meta == nil || !first.Meta.IncludeULI || first.Meta.ULIPLMN != ([3]byte{0x99, 0xf7, 0x40}) || first.Meta.ULITAC != 0x1234 || first.Meta.ULIECI != 0x01020304 {
		t.Fatalf("first UBRsp lost pinned ULI: %+v", first.Meta)
	}

	// A true retransmission gets the cached final wire answer and must not
	// consume another NAS COUNT or emit another S1 PDU.
	srv.HandleUpdateBearerRequest(peer, req)
	waitForUpdateResponseCount(t, mock, 2)
	assertNoCapturedPDU(t, oldWire)
	oldUE.Lock()
	if got := uint32(oldUE.DLNASCount); got != countAfterFirst {
		oldUE.Unlock()
		t.Fatalf("cached UBR replay consumed NAS COUNT: got %d want %d", got, countAfterFirst)
	}
	oldUE.Unlock()
	if replay := mock.updateResponseAt(1); replay.TEID != oldSGWTEID || replay.Cause != first.Cause {
		t.Fatalf("cached UBRsp got TEID=%#x cause=%d, want %#x/%d", replay.TEID, replay.Cause, oldSGWTEID, first.Cause)
	}

	// Reuse of the same peer/local receiver tuple has a fresh canonical
	// generation. It must evict, not replay, the old session's cached response.
	retireExactNetworkBearerUE(t, srv, oldUE)
	expireS11TerminalReplayFenceForTest(t, srv, peer, localTEID)
	newUE, newWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.113:36412", localTEID, newSGWTEID, 81)
	srv.HandleUpdateBearerRequest(peer, req)
	waitForPDU(t, newWire, "new-session Update Bearer NAS")
	if got := len(mock.updateResponses); got != 2 {
		t.Fatalf("stale UBR cache replied before new-session NAS completion: %d", got)
	}
	srv.handleDedicatedBearerNASResponse(newUE, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 3)
	if got := mock.updateResponseAt(2).TEID; got != newSGWTEID {
		t.Fatalf("new-session UBRsp TEID got %#x, want %#x", got, newSGWTEID)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("UBR response ownership leaked registry claims: %+v", snapshot)
	}
}

func TestDeleteBearerResponseOwnerKnownUnknownReplayAndSessionReuse(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer       = "192.0.2.90:2123"
		localTEID  = 0x12123434
		oldSGWTEID = 0x56567878
		newSGWTEID = 0x9090aaaa
	)
	oldUE, oldWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.116:36412", localTEID, oldSGWTEID, 90)
	oldUE.Lock()
	oldUE.ECGIPLMN = [3]byte{0x99, 0xf7, 0x40}
	oldUE.Unlock()
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x20304, EBIs: []uint8{9}}

	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, oldWire, "exact-owner Delete Bearer NAS")
	srv.handleDedicatedBearerNASResponse(oldUE, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)
	if first.TEID != oldSGWTEID || first.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("first DBRsp got TEID=%#x cause=%d, want TEID=%#x accepted", first.TEID, first.Cause, oldSGWTEID)
	}
	if first.Meta == nil || !first.Meta.IncludeULI || !first.Meta.IncludeULITimestamp || first.Meta.ULIPLMN != ([3]byte{0x99, 0xf7, 0x40}) || first.Meta.ULITAC != 0x1234 {
		t.Fatalf("first DBRsp lost pinned ULI metadata: %+v", first.Meta)
	}

	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 2)
	assertNoCapturedPDU(t, oldWire)
	if replay := mock.deleteResponseAt(1); replay.TEID != oldSGWTEID || replay.Meta == nil || replay.Meta.ULITimestamp != first.Meta.ULITimestamp {
		t.Fatalf("cached DBRsp changed owner/metadata: %+v", replay)
	}

	// A known tunnel with an unknown EBI keeps the SGW receiver TEID; an
	// unknown peer/local tuple uses TEID zero.
	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x20305, EBIs: []uint8{10}})
	waitForDeleteResponseCount(t, mock, 3)
	knownBad := mock.deleteResponseAt(2)
	if knownBad.TEID != oldSGWTEID || knownBad.Cause != gtpv2.CauseContextNotFound || knownBad.Meta == nil || !knownBad.Meta.IncludeULI {
		t.Fatalf("known-tunnel invalid-EBI DBRsp got %+v", knownBad)
	}
	srv.HandleDeleteBearerRequest("192.0.2.91:2123", &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x20306, EBIs: []uint8{9}})
	waitForDeleteResponseCount(t, mock, 4)
	unknown := mock.deleteResponseAt(3)
	if unknown.TEID != 0 || unknown.Cause != gtpv2.CauseContextNotFound || unknown.Meta != nil {
		t.Fatalf("unknown-tunnel DBRsp got %+v", unknown)
	}

	retireExactNetworkBearerUE(t, srv, oldUE)
	expireS11TerminalReplayFenceForTest(t, srv, peer, localTEID)
	newUE, newWire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.118:36412", localTEID, newSGWTEID, 92)
	srv.HandleDeleteBearerRequest(peer, req)
	waitForPDU(t, newWire, "new-session Delete Bearer NAS")
	if got := mock.deleteResponseCount(); got != 4 {
		t.Fatalf("stale DBR cache replied before new-session NAS completion: %d", got)
	}
	srv.handleDedicatedBearerNASResponse(newUE, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForDeleteResponseCount(t, mock, 5)
	if got := mock.deleteResponseAt(4).TEID; got != newSGWTEID {
		t.Fatalf("new-session DBRsp TEID got %#x, want %#x", got, newSGWTEID)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("DBR response ownership leaked registry claims: %+v", snapshot)
	}
}

func TestLinkedDeleteBearerFailsClosedWithExactWireShapeAndReplayOwner(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.93:2123"
		localTEID = 0x93930001
		sgwTEID   = 0x93930002
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.119:36412", localTEID, sgwTEID, 93)
	req := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: 0x29301, LinkedEBIs: []uint8{6}}

	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)
	if first.TEID != sgwTEID || first.Cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("linked DBRsp got TEID=%#x cause=%d, want %#x/service-not-supported", first.TEID, first.Cause, sgwTEID)
	}
	if len(first.Content.LinkedEBIs) != 1 || first.Content.LinkedEBIs[0] != 6 || len(first.Content.Bearers) != 0 {
		t.Fatalf("linked DBRsp content got %+v, want top-level linked EBI 6 only", first.Content)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	if len(ue.PendingBearerTransactions) != 0 || ue.PDNs["ims"] == nil || ue.DedicatedBearers[9] == nil {
		ue.Unlock()
		t.Fatal("unsupported linked DBR mutated local PDN/bearer transaction state")
	}
	count := uint32(ue.DLNASCount)
	ue.Unlock()

	// A retransmission is answered by the exact immutable owner. It cannot
	// become a dedicated DBR or consume NAS COUNT after the first reply.
	srv.HandleDeleteBearerRequest(peer, req)
	waitForDeleteResponseCount(t, mock, 2)
	replay := mock.deleteResponseAt(1)
	if replay.TEID != first.TEID || replay.Cause != first.Cause ||
		len(replay.Content.LinkedEBIs) != 1 || replay.Content.LinkedEBIs[0] != 6 || len(replay.Content.Bearers) != 0 {
		t.Fatalf("linked DBRsp replay changed owner/content: first=%+v replay=%+v", first, replay)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.DLNASCount); got != count {
		t.Fatalf("linked DBRsp replay consumed NAS COUNT: got %d want %d", got, count)
	}
	if len(ue.PendingBearerTransactions) != 0 || ue.PDNs["ims"] == nil || ue.DedicatedBearers[9] == nil {
		t.Fatal("linked DBRsp replay mutated local PDN/bearer state")
	}
}

func TestLinkedDeleteBearerSameKeyCollisionKeepsLinkedWireShapeBeforeAndAfterOwnerFinal(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.94:2123"
		localTEID = 0x94940001
		sgwTEID   = 0x94940002
		seq       = 0x29401
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.121:36412", localTEID, sgwTEID, 94)
	dedicated := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, EBIs: []uint8{9}}
	linked := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, LinkedEBIs: []uint8{6}}

	srv.HandleDeleteBearerRequest(peer, dedicated)
	waitForPDU(t, wire, "dedicated DBR owner NAS")
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()
	srv.HandleDeleteBearerRequest(peer, linked)
	waitForDeleteResponseCount(t, mock, 1)
	collision := mock.deleteResponseAt(0)
	if collision.TEID != sgwTEID || collision.Cause != gtpv2.CauseRequestDenied ||
		len(collision.Content.LinkedEBIs) != 1 || collision.Content.LinkedEBIs[0] != 6 || len(collision.Content.Bearers) != 0 {
		t.Fatalf("pending same-key linked collision lost wire shape: %+v", collision)
	}
	assertNoCapturedPDU(t, wire)

	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForDeleteResponseCount(t, mock, 2)
	if final := mock.deleteResponseAt(1); final.Cause != gtpv2.CauseRequestAccepted ||
		len(final.Content.LinkedEBIs) != 0 || len(final.Content.Bearers) != 1 || final.Content.Bearers[0].EBI != 9 {
		t.Fatalf("dedicated owner final got %+v", final)
	}

	// Once the original owner publishes its exact cache, the colliding form
	// is still denied from that cache and must retain its mandatory LBI IE.
	srv.HandleDeleteBearerRequest(peer, linked)
	waitForDeleteResponseCount(t, mock, 3)
	replay := mock.deleteResponseAt(2)
	if replay.TEID != sgwTEID || replay.Cause != gtpv2.CauseRequestDenied ||
		len(replay.Content.LinkedEBIs) != 1 || replay.Content.LinkedEBIs[0] != 6 || len(replay.Content.Bearers) != 0 {
		t.Fatalf("post-final linked collision lost wire shape: %+v", replay)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.DLNASCount); got != count {
		t.Fatalf("same-key linked collision consumed NAS COUNT: got %d want %d", got, count)
	}
	if len(ue.PendingBearerTransactions) != 0 {
		t.Fatalf("same-key collision retained %d pending owners", len(ue.PendingBearerTransactions))
	}
}

func TestUpdateBearerKnownUnknownAndTimeoutResponseOwners(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.100:2123"
		localTEID = 0xa1a2a3a4
		sgwTEID   = 0xb1b2b3b4
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.124:36412", localTEID, sgwTEID, 100)

	srv.HandleUpdateBearerRequest(peer, &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x30101, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 10, TFT: []byte{1}}},
	})
	waitForUpdateResponseCount(t, mock, 1)
	knownBad := mock.updateResponseAt(0)
	if knownBad.TEID != sgwTEID || knownBad.Cause != gtpv2.CauseContextNotFound || knownBad.Meta == nil || !knownBad.Meta.IncludeULI {
		t.Fatalf("known-tunnel invalid-EBI UBRsp got %+v", knownBad)
	}

	srv.HandleUpdateBearerRequest("192.0.2.101:2123", &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x30102, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{2}}},
	})
	waitForUpdateResponseCount(t, mock, 2)
	unknown := mock.updateResponseAt(1)
	if unknown.TEID != 0 || unknown.Cause != gtpv2.CauseContextNotFound || unknown.Meta != nil {
		t.Fatalf("unknown-tunnel UBRsp got %+v", unknown)
	}

	req := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x30103, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x99}}},
	}
	srv.HandleUpdateBearerRequest(peer, req)
	waitForPDU(t, wire, "timeout-owned Update Bearer NAS")
	key := bearerTxKey(peer, gtpv2.MsgUpdateBearerRequest, localTEID, req.SeqNum)
	srv.onUpdateBearerTimeout(ue, key)
	waitForUpdateResponseCount(t, mock, 3)
	timedOut := mock.updateResponseAt(2)
	if timedOut.TEID != sgwTEID || timedOut.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("timed-out UBRsp got TEID=%#x cause=%d, want %#x/%d", timedOut.TEID, timedOut.Cause, sgwTEID, gtpv2.CauseRequestDenied)
	}
	ue.Lock()
	pending, operations := len(ue.PendingBearerTransactions), ue.S1AssociationOperations
	ue.Unlock()
	if pending != 0 || operations != 0 {
		t.Fatalf("timed-out UBR leaked state pending=%d operations=%d", pending, operations)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("timed-out UBR leaked registry claims: %+v", snapshot)
	}
}

func TestNetworkBearerCachedSequenceCollisionIsDeniedWithoutNewNAS(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.110:2123"
		localTEID = 0xc1c2c3c4
		sgwTEID   = 0xd1d2d3d4
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.125:36412", localTEID, sgwTEID, 110)
	req := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x40101, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 1}}},
	}
	srv.HandleUpdateBearerRequest(peer, req)
	waitForPDU(t, wire, "initial cached-collision Update Bearer NAS")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	ue.Lock()
	count := uint32(ue.DLNASCount)
	ue.Unlock()

	collision := &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: req.SeqNum, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 2}}},
	}
	srv.HandleUpdateBearerRequest(peer, collision)
	waitForUpdateResponseCount(t, mock, 2)
	resp := mock.updateResponseAt(1)
	if resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("sequence collision got TEID=%#x cause=%d, want %#x/%d", resp.TEID, resp.Cause, sgwTEID, gtpv2.CauseRequestDenied)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	if got := uint32(ue.DLNASCount); got != count {
		ue.Unlock()
		t.Fatalf("sequence collision consumed NAS COUNT: got %d want %d", got, count)
	}
	ue.Unlock()
}

func TestNetworkBearerTerminalOwnerReturnsSystemFailureWithoutClaims(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.120:2123"
		localTEID = 0xe1e2e3e4
		sgwTEID   = 0xf1f2f3f4
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.129:36412", localTEID, sgwTEID, 120)
	ue.Lock()
	ue.S1TerminalRemovalPending = true
	ue.Unlock()

	srv.HandleUpdateBearerRequest(peer, &gtpv2.UpdateBearerRequest{
		TEID: localTEID, SeqNum: 0x50101, Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{1}}},
	})
	waitForUpdateResponseCount(t, mock, 1)
	resp := mock.updateResponseAt(0)
	if resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseSystemFailure || resp.Meta == nil || !resp.Meta.IncludeULI {
		t.Fatalf("terminal-owned UBRsp got %+v, want exact SGW TEID/SystemFailure/ULI", resp)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	pending, operations := len(ue.PendingBearerTransactions), ue.S1AssociationOperations
	ue.Unlock()
	if pending != 0 || operations != 0 {
		t.Fatalf("terminal UBR leaked state pending=%d operations=%d", pending, operations)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("terminal UBR leaked registry claims: %+v", snapshot)
	}
}

func TestNetworkBearerIngressAdvancesInvariantGenerationOnClaimAndRelease(t *testing.T) {
	srv := newTestServer(&bearerResponderMock{})
	const (
		peer      = "192.0.2.130:2123"
		localTEID = 0x10293847
		sgwTEID   = 0x56473829
	)
	newExactNetworkBearerUE(t, srv, peer, "192.0.2.133:36412", localTEID, sgwTEID, 130)
	before := srv.S11SessionInvariantSnapshot()
	ingress := srv.beginNetworkBearerSessionIngress(peer, localTEID, []uint8{9})
	if ingress.Lifetime == nil || ingress.Claim == nil || ingress.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("network bearer ingress was not admitted: %+v", ingress)
	}
	admitted := srv.S11SessionInvariantSnapshot()
	if admitted.ActiveClaims != before.ActiveClaims+1 || admitted.Generation <= before.Generation {
		t.Fatalf("claim did not advance invariant snapshot: before=%+v admitted=%+v", before, admitted)
	}
	srv.finishNetworkBearerSessionIngress(ingress)
	released := srv.S11SessionInvariantSnapshot()
	if released.ActiveClaims != before.ActiveClaims || released.Generation <= admitted.Generation {
		t.Fatalf("release did not advance invariant snapshot: admitted=%+v released=%+v", admitted, released)
	}
}

func TestNetworkBearerBBMBarrierRejectsBeforeTransactionOrNAS(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.140:2123"
		localTEID = 0x11119999
		sgwTEID   = 0x22228888
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.134:36412", localTEID, sgwTEID, 140)
	srv.s1ReplacementMu.Lock()
	if srv.s1Replacements == nil {
		srv.s1Replacements = make(map[*uecontext.Context]*s1ReplacementTransaction)
	}
	srv.s1Replacements[ue] = &s1ReplacementTransaction{}
	srv.s1ReplacementMu.Unlock()

	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: 0x60101, EBIs: []uint8{9},
	})
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseSystemFailure || resp.Meta == nil || !resp.Meta.IncludeULI {
		t.Fatalf("BBM-barred DBRsp got %+v, want exact SGW TEID/SystemFailure/ULI", resp)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	pending, operations := len(ue.PendingBearerTransactions), ue.S1AssociationOperations
	ue.Unlock()
	if pending != 0 || operations != 0 {
		t.Fatalf("BBM-barred DBR leaked state pending=%d operations=%d", pending, operations)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("BBM-barred DBR leaked registry claim: %+v", snapshot)
	}
}

func TestNetworkBearerDisconnectRABRBarrierRejectsBeforeTransactionOrNAS(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.141:2123"
		localTEID = 0x11119998
		sgwTEID   = 0x22228887
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.135:36412", localTEID, sgwTEID, 141)
	srv.s1ReplacementMu.Lock()
	if srv.s1DisconnectRABRs == nil {
		srv.s1DisconnectRABRs = make(map[*uecontext.Context]*s1DisconnectRABRTransaction)
	}
	srv.s1DisconnectRABRs[ue] = &s1DisconnectRABRTransaction{
		UE: ue, IdleBindingGeneration: 8, Phase: s1DisconnectRABRWaiting,
	}
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.ENBS1APID = 0
	ue.ENBGlobalID = ""
	ue.S1AssociationEpoch = 0
	ue.S1BindingGeneration = 8
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()

	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: 0x60102, EBIs: []uint8{9},
	})
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseSystemFailure || resp.Meta == nil || !resp.Meta.IncludeULI {
		t.Fatalf("disconnect-RABR-barred DBRsp got %+v, want exact SGW TEID/SystemFailure/ULI", resp)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	pending, operations := len(ue.PendingBearerTransactions), ue.S1AssociationOperations
	ue.Unlock()
	if pending != 0 || operations != 0 {
		t.Fatalf("disconnect-RABR-barred DBR leaked state pending=%d operations=%d", pending, operations)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("disconnect-RABR-barred DBR leaked registry claim: %+v", snapshot)
	}
}

func TestDeleteBearerFailedFIFOAdmissionDoesNotConsumeNASCount(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.142:2123"
		enbAddr   = "192.0.2.136:36412"
		localTEID = 0x11119997
		sgwTEID   = 0x22228886
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, enbAddr, localTEID, sgwTEID, 142)
	const associationEpoch = uint64(82)
	if !srv.installAssociationTransport(enbAddr, associationEpoch, (chan<- []byte)(wire), &rejectingBatchOrderedWriter{}) {
		t.Fatal("install rejecting exact association")
	}
	ue.Lock()
	ue.S1AssociationEpoch = associationEpoch
	before := uint32(ue.DLNASCount)
	ue.Unlock()
	// The ordered writer rejects the PDU before FIFO admission, where NAS COUNT
	// must remain available for retry.

	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: 0x60103, EBIs: []uint8{9},
	})
	waitForDeleteResponseCount(t, mock, 1)
	resp := mock.deleteResponseAt(0)
	if resp.TEID != sgwTEID || resp.Cause != gtpv2.CauseRequestDenied {
		t.Fatalf("pre-FIFO-failed DBRsp got %+v, want exact SGW TEID/RequestDenied", resp)
	}
	assertNoCapturedPDU(t, wire)
	ue.Lock()
	after, pending := uint32(ue.DLNASCount), len(ue.PendingBearerTransactions)
	ue.Unlock()
	if after != before || pending != 0 {
		t.Fatalf("pre-FIFO-failed DBR committed state: count %d->%d pending=%d", before, after, pending)
	}
}
