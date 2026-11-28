// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// publishTestS11Sessions makes legacy test fixtures cross the same explicit
// ownership gate as production session publication. It intentionally has no
// production fallback: a test must opt in after it has finished constructing
// the exact UE/PDN session tuple.
func publishTestS11Sessions(t *testing.T, srv *Server, ue *uecontext.Context) {
	t.Helper()
	if srv == nil || ue == nil {
		t.Fatal("publish test S11 sessions: nil server or UE")
	}
	ue.Lock()
	defer ue.Unlock()
	for apn, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.SGWAddress == "" {
			pdn.SGWAddress = ue.SGWAddress
		}
		if pdn.LocalS11TEID == 0 {
			pdn.LocalS11TEID = ue.LocalS11TEID
		}
		if pdn.SGWC_TEID == 0 {
			pdn.SGWC_TEID = ue.SGWC_TEID
		}
		if err := srv.publishS11SessionLocked(ue, pdn); err != nil {
			t.Fatalf("publish test S11 session for APN %q: %v", apn, err)
		}
	}
}

func newS11SessionRegistryUE(t *testing.T, srv *Server) *uecontext.Context {
	t.Helper()
	if srv == nil || srv.ueManager == nil {
		t.Fatal("new S11 registry UE: nil server or Manager")
	}
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	ue.ReachabilityState = "reachable"
	ue.Unlock()
	return ue
}

func addS11SessionRegistryPDN(t *testing.T, srv *Server, ue *uecontext.Context, apn, peer string, localTEID, sgwTEID uint32, ebi uint8) *uecontext.PDNContext {
	t.Helper()
	pdn := &uecontext.PDNContext{
		APN: apn, DefaultEBI: ebi, LocalS11TEID: localTEID,
		SGWAddress: peer, SGWC_TEID: sgwTEID, State: "active",
	}
	ue.Lock()
	if ue.LocalS11TEID == 0 {
		ue.LocalS11TEID = localTEID
		ue.SGWAddress = peer
		ue.SGWC_TEID = sgwTEID
		ue.DefaultEBI = ebi
		ue.APN = apn
	}
	if err := srv.installS11PDNLocked(ue, apn, pdn); err != nil {
		ue.Unlock()
		t.Fatalf("install S11 registry PDN %q: %v", apn, err)
	}
	ue.Unlock()
	return pdn
}

func requireS11SessionIngress(t *testing.T, got s11SessionIngress, wantUE *uecontext.Context, wantPDN *uecontext.PDNContext, wantTEID uint32, wantCause uint8) {
	t.Helper()
	if got.UE != wantUE || got.PDN != wantPDN || got.Lifetime == nil || got.Claim == nil ||
		got.ResponseTEID != wantTEID || got.Cause != wantCause {
		t.Fatalf("S11 ingress got UE=%p PDN=%p lease=%v claim=%v teid=%#x cause=%d, want UE=%p PDN=%p teid=%#x cause=%d",
			got.UE, got.PDN, got.Lifetime != nil, got.Claim != nil, got.ResponseTEID, got.Cause,
			wantUE, wantPDN, wantTEID, wantCause)
	}
}

func newOwnedTestDDNPagingTransaction(t *testing.T, srv *Server, ue *uecontext.Context, peer, failurePeer string, responseTEID uint32, requestedEBIs []uint8, req *gtpv2.DownlinkDataNotification) *uecontext.DDNPagingTransaction {
	t.Helper()
	ingress := srv.beginS1DDNSessionIngress(peer, req.TEID, requestedEBIs, gtpv2.CauseRequestAccepted)
	if ingress.UE != ue || ingress.Lifetime == nil || ingress.Claim == nil || ingress.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("test wake ingress failed: %+v", ingress)
	}
	ue.Lock()
	tx := srv.newDDNPagingTransactionLocked(ue, peer, failurePeer, responseTEID, requestedEBIs, req, time.Now(), ingress.Claim)
	ue.Unlock()
	srv.finishS1DDNSessionIngress(ue, ingress.Lifetime, ingress.Claim)
	if tx == nil {
		t.Fatal("test wake owner publication failed")
	}
	return tx
}

func TestS11SessionRegistrySharedTunnelExactPeerAndCollision(t *testing.T) {
	srv := newTAUTestServer()
	const localTEID = 0x11001100
	const sgwTEID = 0x22002200
	ueA := newS11SessionRegistryUE(t, srv)
	internet := addS11SessionRegistryPDN(t, srv, ueA, "internet", "192.0.2.10:2123", localTEID, sgwTEID, 5)
	ims := addS11SessionRegistryPDN(t, srv, ueA, "ims", "192.0.2.10:2123", localTEID, sgwTEID, 6)

	snapshot := srv.S11SessionInvariantSnapshot()
	if snapshot.Generation == 0 || snapshot.SessionGroups != 1 || snapshot.SessionMembers != 2 ||
		snapshot.ActiveClaims != 0 || snapshot.RetiringMembers != 0 {
		t.Fatalf("shared-tunnel snapshot got %+v", snapshot)
	}
	ingress := srv.beginS1DDNSessionIngress("192.0.2.10:2123", localTEID, []uint8{5, 6}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, ingress, ueA, internet, sgwTEID, gtpv2.CauseRequestAccepted)
	srv.finishS1DDNSessionIngress(ueA, ingress.Lifetime, ingress.Claim)

	// The same numeric receiver TEID at another exact source endpoint is a
	// distinct tunnel and must not make either lookup ambiguous.
	ueB := newS11SessionRegistryUE(t, srv)
	peerB := addS11SessionRegistryPDN(t, srv, ueB, "internet", "192.0.2.11:2123", localTEID, 0x33003300, 7)
	ingress = srv.beginS1DDNSessionIngress("192.0.2.11:2123", localTEID, []uint8{7}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, ingress, ueB, peerB, 0x33003300, gtpv2.CauseRequestAccepted)
	srv.finishS1DDNSessionIngress(ueB, ingress.Lifetime, ingress.Claim)

	// A second lifetime on the same exact peer+TEID is rejected at publication;
	// there is never a first-match winner.
	ueCollision := newS11SessionRegistryUE(t, srv)
	collision := &uecontext.PDNContext{
		APN: "internet", DefaultEBI: 5, LocalS11TEID: localTEID,
		SGWAddress: "192.0.2.10:2123", SGWC_TEID: 0x44004400,
	}
	ueCollision.Lock()
	err := srv.installS11PDNLocked(ueCollision, collision.APN, collision)
	ueCollision.Unlock()
	if err == nil {
		t.Fatal("same exact S11 key was published for two UE lifetimes")
	}
	if collision.NetworkBearerSessionGeneration != 0 {
		t.Fatalf("rejected collision acquired generation %d", collision.NetworkBearerSessionGeneration)
	}
	if ims.NetworkBearerSessionGeneration != internet.NetworkBearerSessionGeneration {
		t.Fatal("true shared-tunnel PDNs did not retain one session generation")
	}
}

func TestS11SessionRegistryKnownTunnelBearerErrorsRetainResponseTEID(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const peer = "192.0.2.20:2123"
	const localTEID = 0x11112222
	const sgwTEID = 0x33334444
	ue := newS11SessionRegistryUE(t, srv)
	addS11SessionRegistryPDN(t, srv, ue, "internet", peer, localTEID, sgwTEID, 5)

	// A syntactically valid request on a known tunnel with an unknown bearer is
	// rejected using the SGW's receiver TEID, never the inbound MME TEID or zero.
	badEBI := uint8(9)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 1, EBI: &badEBI,
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseContextNotFound || mock.ackCalls[0].teid != sgwTEID {
		t.Fatalf("known-tunnel bad-EBI Ack got %+v", mock.ackCalls)
	}

	// Ordinary S11 DDN requires an EBI. The registry still owns the response
	// envelope, so Mandatory IE Missing also carries the exact SGW TEID.
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 2})
	if len(mock.ackCalls) != 2 || mock.ackCalls[1].cause != gtpv2.CauseMandatoryIEMissing || mock.ackCalls[1].teid != sgwTEID {
		t.Fatalf("known-tunnel missing-EBI Ack got %+v", mock.ackCalls)
	}

	unknownEBI := uint8(5)
	srv.HandleDownlinkDataNotification("192.0.2.21:2123", &gtpv2.DownlinkDataNotification{
		TEID: localTEID, SeqNum: 3, EBI: &unknownEBI,
	})
	if len(mock.ackCalls) != 3 || mock.ackCalls[2].cause != gtpv2.CauseContextNotFound || mock.ackCalls[2].teid != 0 {
		t.Fatalf("unknown-tunnel Ack got %+v", mock.ackCalls)
	}

	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("bearer-error responses leaked claims: %+v", snapshot)
	}
}

func TestS11SessionRegistryMultiEBIAdmissionIsAllOrNothing(t *testing.T) {
	srv := newTAUTestServer()
	const peer = "192.0.2.30:2123"
	ue := newS11SessionRegistryUE(t, srv)
	internet := addS11SessionRegistryPDN(t, srv, ue, "internet", peer, 0x1010, 0x2020, 5)
	addS11SessionRegistryPDN(t, srv, ue, "ims", peer, 0x1010, 0x2020, 6)

	accepted := srv.beginS1DDNSessionIngress(peer, 0x1010, []uint8{5, 6}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, accepted, ue, internet, 0x2020, gtpv2.CauseRequestAccepted)
	srv.finishS1DDNSessionIngress(ue, accepted.Lifetime, accepted.Claim)

	rejected := srv.beginS1DDNSessionIngress(peer, 0x1010, []uint8{5, 9}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, rejected, ue, nil, 0x2020, gtpv2.CauseContextNotFound)
	srv.finishS1DDNSessionIngress(ue, rejected.Lifetime, rejected.Claim)
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("partial multi-EBI admission leaked claim: %+v", snapshot)
	}
}

func TestS11SessionRegistryCandidateABAAndRetiringClaimFence(t *testing.T) {
	srv := newTAUTestServer()
	const peer = "192.0.2.40:2123"
	const localTEID = 0x01020304
	const sgwTEID = 0x05060708
	ueA := newS11SessionRegistryUE(t, srv)
	pdnA := addS11SessionRegistryPDN(t, srv, ueA, "internet", peer, localTEID, sgwTEID, 5)
	oldGeneration := pdnA.NetworkBearerSessionGeneration

	var ueB *uecontext.Context
	var pdnB *uecontext.PDNContext
	srv.afterS11SessionCandidateLookup = func() {
		srv.afterS11SessionCandidateLookup = nil
		ueA.Lock()
		srv.retireS11SessionLocked(ueA, pdnA)
		delete(ueA.PDNs, "internet")
		ueA.Unlock()
		expireS11TerminalReplayFenceForTest(t, srv, peer, localTEID)
		ueB = newS11SessionRegistryUE(t, srv)
		pdnB = addS11SessionRegistryPDN(t, srv, ueB, "internet", peer, localTEID, sgwTEID, 5)
	}
	stale := srv.beginS1DDNSessionIngress(peer, localTEID, []uint8{5}, gtpv2.CauseRequestAccepted)
	if stale.Lifetime != nil || stale.Claim != nil || stale.UE != nil {
		t.Fatalf("lookup A crossed key reuse into B: %+v", stale)
	}
	if ueB == nil || pdnB == nil || pdnB.NetworkBearerSessionGeneration == oldGeneration {
		t.Fatalf("replacement session did not acquire a fresh generation old=%d new=%d", oldGeneration, pdnB.NetworkBearerSessionGeneration)
	}

	owned := srv.beginS1DDNSessionIngress(peer, localTEID, []uint8{5}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, owned, ueB, pdnB, sgwTEID, gtpv2.CauseRequestAccepted)
	ueB.Lock()
	srv.retireS11SessionLocked(ueB, pdnB)
	delete(ueB.PDNs, "internet")
	ueB.Unlock()
	snapshot := srv.S11SessionInvariantSnapshot()
	if snapshot.SessionGroups != 1 || snapshot.SessionMembers != 1 || snapshot.RetiringMembers != 1 || snapshot.ActiveClaims != 1 {
		t.Fatalf("active claim did not retain exact tombstone: %+v", snapshot)
	}
	pdnC := &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, LocalS11TEID: localTEID, SGWAddress: peer, SGWC_TEID: sgwTEID}
	ueB.Lock()
	err := srv.installS11PDNLocked(ueB, "internet", pdnC)
	ueB.Unlock()
	if err == nil {
		t.Fatal("same key reused before active claim settled")
	}
	srv.finishS1DDNSessionIngress(ueB, owned.Lifetime, owned.Claim)
	if snapshot = srv.S11SessionInvariantSnapshot(); snapshot.SessionGroups != 0 || snapshot.SessionMembers != 0 || snapshot.ActiveClaims != 0 {
		t.Fatalf("settled tombstone did not compact: %+v", snapshot)
	}
	// Receiver reuse is permitted only after the bounded response-replay fence,
	// even though the older live registry claim has already settled.
	expireS11TerminalReplayFenceForTest(t, srv, peer, localTEID)
	ueB.Lock()
	err = srv.installS11PDNLocked(ueB, "internet", pdnC)
	ueB.Unlock()
	if err != nil || pdnC.NetworkBearerSessionGeneration == 0 || pdnC.NetworkBearerSessionGeneration == pdnB.NetworkBearerSessionGeneration {
		t.Fatalf("post-settlement key reuse failed err=%v old=%d new=%d", err, pdnB.NetworkBearerSessionGeneration, pdnC.NetworkBearerSessionGeneration)
	}
}

func TestS11SessionRegistryManagerRemovalWinsCandidateAdmission(t *testing.T) {
	srv := newTAUTestServer()
	const peer = "192.0.2.50:2123"
	ue := newS11SessionRegistryUE(t, srv)
	addS11SessionRegistryPDN(t, srv, ue, "internet", peer, 0x1234, 0x5678, 5)
	srv.afterS11SessionCandidateLookup = func() {
		srv.afterS11SessionCandidateLookup = nil
		if !srv.ueManager.RemoveWithCleanup(ue, func(owner *uecontext.Context) {
			owner.Lock()
			srv.retireAllS11SessionsLocked(owner)
			owner.Unlock()
		}) {
			t.Error("Manager removal did not claim candidate")
		}
	}
	ingress := srv.beginS1DDNSessionIngress(peer, 0x1234, []uint8{5}, gtpv2.CauseRequestAccepted)
	if ingress.Lifetime != nil || ingress.Claim != nil || ingress.UE != nil {
		t.Fatalf("removed candidate admitted: %+v", ingress)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.SessionGroups != 0 || snapshot.ActiveClaims != 0 {
		t.Fatalf("Manager removal left S11 registry owner: %+v", snapshot)
	}
}

func TestS11SessionRegistryCanonicalPeerAndGenerationAccounting(t *testing.T) {
	srv := newTAUTestServer()
	ue := newS11SessionRegistryUE(t, srv)
	pdn := addS11SessionRegistryPDN(t, srv, ue, "internet", "[2001:0db8:0:0::10]:2123", 0x7777, 0x8888, 5)
	afterPublish := srv.S11SessionInvariantSnapshot()
	if afterPublish.Generation <= 1 || afterPublish.SessionGroups != 1 || afterPublish.SessionMembers != 1 {
		t.Fatalf("publish invariant got %+v", afterPublish)
	}
	ingress := srv.beginS1DDNSessionIngress("[2001:db8::10]:2123", 0x7777, []uint8{5}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, ingress, ue, pdn, 0x8888, gtpv2.CauseRequestAccepted)
	duringClaim := srv.S11SessionInvariantSnapshot()
	if duringClaim.Generation <= afterPublish.Generation || duringClaim.ActiveClaims != 1 {
		t.Fatalf("claim invariant got before=%+v during=%+v", afterPublish, duringClaim)
	}
	srv.finishS1DDNSessionIngress(ue, ingress.Lifetime, ingress.Claim)
	afterClaim := srv.S11SessionInvariantSnapshot()
	if afterClaim.Generation <= duringClaim.Generation || afterClaim.ActiveClaims != 0 {
		t.Fatalf("settlement invariant got during=%+v after=%+v", duringClaim, afterClaim)
	}
	if canonical, err := canonicalS11SessionPeer(" [2001:0db8::10]:2123 "); err != nil || canonical != net.JoinHostPort("2001:db8::10", "2123") {
		t.Fatalf("IPv6 canonical endpoint got %q err=%v", canonical, err)
	}
	for _, invalid := range []string{"sgw.example:2123", "192.0.2.1", "192.0.2.1:0"} {
		if _, err := canonicalS11SessionPeer(invalid); err == nil {
			t.Fatalf("invalid endpoint %q was accepted", invalid)
		}
	}
}

func TestS11SessionRegistryClaimSettlementIsExactAndIdempotent(t *testing.T) {
	srv := newTAUTestServer()
	const peer = "192.0.2.61:2123"
	ue := newS11SessionRegistryUE(t, srv)
	pdn := addS11SessionRegistryPDN(t, srv, ue, "internet", peer, 0x6101, 0x6102, 5)

	first := srv.beginS1DDNSessionIngress(peer, 0x6101, []uint8{5}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, first, ue, pdn, 0x6102, gtpv2.CauseRequestAccepted)
	second := srv.beginS1DDNSessionIngress(peer, 0x6101, []uint8{5}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, second, ue, pdn, 0x6102, gtpv2.CauseRequestAccepted)
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 2 {
		t.Fatalf("two admitted claims got %+v", snapshot)
	}

	srv.finishS1DDNSessionIngress(ue, first.Lifetime, first.Claim)
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 1 {
		t.Fatalf("first exact settlement affected peer claim: %+v", snapshot)
	}
	ue.Lock()
	if ue.S1DDNDispatchOperations != 1 || ue.S1AssociationOperations != 1 {
		ue.Unlock()
		t.Fatalf("first settlement counters got DDN=%d association=%d, want 1/1",
			ue.S1DDNDispatchOperations, ue.S1AssociationOperations)
	}
	ue.Unlock()

	// A late duplicate completion for the first exact pointer must be a no-op;
	// it cannot decrement either the registry owner or S1 counters of the second.
	srv.finishS1DDNSessionIngress(ue, first.Lifetime, first.Claim)
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 1 {
		t.Fatalf("duplicate settlement affected peer claim: %+v", snapshot)
	}
	ue.Lock()
	if ue.S1DDNDispatchOperations != 1 || ue.S1AssociationOperations != 1 {
		ue.Unlock()
		t.Fatalf("duplicate settlement counters got DDN=%d association=%d, want 1/1",
			ue.S1DDNDispatchOperations, ue.S1AssociationOperations)
	}
	ue.Unlock()

	srv.finishS1DDNSessionIngress(ue, second.Lifetime, second.Claim)
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 {
		t.Fatalf("final exact settlement leaked claims: %+v", snapshot)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.S1DDNDispatchOperations != 0 || ue.S1AssociationOperations != 0 {
		t.Fatalf("final settlement counters got DDN=%d association=%d, want 0/0",
			ue.S1DDNDispatchOperations, ue.S1AssociationOperations)
	}
}

func TestDDNFailureIndicationTransfersAndSettlesExactS11SessionClaim(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const peer = "192.0.2.62:2123"
	const localTEID = uint32(0x6201)
	const sgwTEID = uint32(0x6202)
	ue := newS11SessionRegistryUE(t, srv)
	pdn := addS11SessionRegistryPDN(t, srv, ue, "internet", peer, localTEID, sgwTEID, 5)
	ebi := uint8(5)
	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x6203, EBI: &ebi}
	wake := newOwnedTestDDNPagingTransaction(t, srv, ue, peer, peer, sgwTEID, []uint8{ebi}, req)
	ue.Lock()
	wake.AckAccepted = true
	wake.Status = uecontext.DDNPagingPagingSent
	ue.DDNPaging = wake
	ue.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	srv.ddnBeforeFailureIndicationDispatch = func(*uecontext.Context, string) {
		close(entered)
		<-release
	}
	done := make(chan struct{})
	go func() {
		srv.failDDNPaging(ue, wake.ID, gtpv2.CauseUnableToPageUE, "paging_timeout")
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Failure Indication did not reach the owned dispatch seam")
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.DDNWakeOwners != 0 || snapshot.ActiveClaims != 1 {
		t.Fatalf("wake claim did not transfer child-before-parent: %+v", snapshot)
	}

	// Retiring the exact PDN after transfer invalidates the dispatcher without
	// allowing a replacement session or stale FI to inherit its wire envelope.
	ue.Lock()
	srv.retireS11SessionLocked(ue, pdn)
	delete(ue.PDNs, "internet")
	ue.Unlock()
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stale Failure Indication dispatch did not settle")
	}
	if len(mock.fiCalls) != 0 {
		t.Fatalf("retired exact session emitted stale FI: %+v", mock.fiCalls)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.SessionGroups != 0 || snapshot.ActiveClaims != 0 || snapshot.DDNWakeOwners != 0 {
		t.Fatalf("stale FI did not settle exact session owner: %+v", snapshot)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.S1DDNDispatchOperations != 0 || ue.S1AssociationOperations != 0 {
		t.Fatalf("stale FI leaked S1 operations DDN=%d association=%d",
			ue.S1DDNDispatchOperations, ue.S1AssociationOperations)
	}
}

func TestDDNFailureIndicationExactS11SessionSuccessConverges(t *testing.T) {
	srv := newTAUTestServer()
	mock := &ddnMockS11{}
	srv.s11 = mock
	const peer = "192.0.2.63:2123"
	const localTEID = uint32(0x6301)
	const sgwTEID = uint32(0x6302)
	ue := newS11SessionRegistryUE(t, srv)
	addS11SessionRegistryPDN(t, srv, ue, "internet", peer, localTEID, sgwTEID, 5)
	ebi := uint8(5)
	req := &gtpv2.DownlinkDataNotification{TEID: localTEID, SeqNum: 0x6303, EBI: &ebi}
	wake := newOwnedTestDDNPagingTransaction(t, srv, ue, peer, peer, sgwTEID, []uint8{ebi}, req)
	ue.Lock()
	wake.AckAccepted = true
	wake.Status = uecontext.DDNPagingPagingSent
	ue.DDNPaging = wake
	ue.Unlock()

	srv.failDDNPaging(ue, wake.ID, gtpv2.CauseUnableToPageUE, "paging_timeout")
	if len(mock.fiCalls) != 1 || mock.fiCalls[0].peer != peer || mock.fiCalls[0].teid != sgwTEID {
		t.Fatalf("exact-session FI got %+v", mock.fiCalls)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.ActiveClaims != 0 || snapshot.DDNWakeOwners != 0 {
		t.Fatalf("successful FI leaked session owner: %+v", snapshot)
	}
	ue.Lock()
	defer ue.Unlock()
	if !wake.FailureIndicationSent || ue.S1DDNDispatchOperations != 0 || ue.S1AssociationOperations != 0 {
		t.Fatalf("successful FI did not converge wake=%+v DDN=%d association=%d",
			wake, ue.S1DDNDispatchOperations, ue.S1AssociationOperations)
	}
}
