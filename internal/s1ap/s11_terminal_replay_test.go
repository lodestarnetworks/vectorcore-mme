// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func expireS11TerminalReplayFenceForTest(t *testing.T, srv *Server, peer string, localTEID uint32) {
	t.Helper()
	canonicalPeer, err := canonicalS11SessionPeer(peer)
	if err != nil {
		t.Fatalf("canonicalise test S11 peer: %v", err)
	}
	key := s11SessionKey{Peer: canonicalPeer, LocalTEID: localTEID}
	srv.s11SessionMu.Lock()
	tombstone := srv.s11TerminalReplayTombstones[key]
	if tombstone == nil {
		srv.s11SessionMu.Unlock()
		t.Fatal("test receiver retirement did not publish a terminal replay fence")
	}
	version := tombstone.Version
	tombstone.ExpiresAt = time.Now().Add(-time.Second)
	srv.s11SessionMu.Unlock()
	srv.expireS11TerminalReplayTombstone(key, version, time.Now())
}

func TestTerminalReplayUpdateIsExactAndAlteredFingerprintStaysUnknown(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.176:2123"
		localTEID = 0x17600001
		sgwTEID   = 0x17600002
		seq       = 0x90601
	)
	ue, wire := newExactNetworkBearerUE(t, srv, peer, "192.0.2.179:36412", localTEID, sgwTEID, 176)
	exact := &gtpv2.UpdateBearerRequest{TEID: localTEID, SeqNum: seq,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x76}}}}
	srv.HandleUpdateBearerRequest(peer, exact)
	waitForPDU(t, wire, "Update Bearer NAS before terminal replay")
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgModifyEPSBearerContextAccept, EPSBearerID: 9,
	}, srv.log)
	waitForUpdateResponseCount(t, mock, 1)
	first := mock.updateResponseAt(0)
	if first.TEID != sgwTEID || first.Cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("pre-terminal UBRsp got %+v", first)
	}
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal removal did not claim exact UE")
	}

	srv.HandleUpdateBearerRequest(peer, exact)
	waitForUpdateResponseCount(t, mock, 2)
	if replay := mock.updateResponseAt(1); replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
		t.Fatalf("terminal UBR replay changed exact final: first=%+v replay=%+v", first, replay)
	}

	altered := &gtpv2.UpdateBearerRequest{TEID: localTEID, SeqNum: seq,
		Bearers: []gtpv2.UpdateBearerBearer{{EBI: 9, TFT: []byte{0x05, 0xa4, 0x20, 0x77}}}}
	srv.HandleUpdateBearerRequest(peer, altered)
	waitForUpdateResponseCount(t, mock, 3)
	negative := mock.updateResponseAt(2)
	if negative.TEID != 0 || negative.Cause != gtpv2.CauseContextNotFound || negative.Meta != nil {
		t.Fatalf("altered detached UBR got %+v", negative)
	}

	srv.HandleUpdateBearerRequest(peer, exact)
	waitForUpdateResponseCount(t, mock, 4)
	if replay := mock.updateResponseAt(3); replay.TEID != first.TEID || replay.Cause != first.Cause {
		t.Fatalf("altered detached UBR poisoned exact cache: first=%+v replay=%+v", first, replay)
	}
}

func TestTerminalReplayRejectsAlteredOrUnrelatedDeleteWithoutPoisoningExactFinal(t *testing.T) {
	mock := &bearerResponderMock{}
	srv := newTestServer(mock)
	const (
		peer      = "192.0.2.174:2123"
		localTEID = 0x17400001
		sgwTEID   = 0x17400002
		seq       = 0x90501
	)
	ue, _ := newExactNetworkBearerUE(t, srv, peer, "192.0.2.168:36412", localTEID, sgwTEID, 174)
	exact := &gtpv2.DeleteBearerRequest{TEID: localTEID, SeqNum: seq, LinkedEBIs: []uint8{6}}
	srv.HandleDeleteBearerRequest(peer, exact)
	waitForDeleteResponseCount(t, mock, 1)
	first := mock.deleteResponseAt(0)
	if !srv.HandleNetworkDetach(ue) {
		t.Fatal("terminal removal did not claim exact UE")
	}

	// Same transaction key with different payload is not a retransmission.
	// The detached fence must not reveal the retired SGW TEID or evict the
	// immutable exact response.
	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: seq, LinkedEBIs: []uint8{7},
	})
	waitForDeleteResponseCount(t, mock, 2)
	altered := mock.deleteResponseAt(1)
	if altered.TEID != 0 || altered.Cause != gtpv2.CauseContextNotFound || altered.Meta != nil {
		t.Fatalf("altered detached DBR got %+v", altered)
	}

	// A different sequence is ordinary unknown-context traffic too.
	srv.HandleDeleteBearerRequest(peer, &gtpv2.DeleteBearerRequest{
		TEID: localTEID, SeqNum: seq + 1, LinkedEBIs: []uint8{6},
	})
	waitForDeleteResponseCount(t, mock, 3)
	unrelated := mock.deleteResponseAt(2)
	if unrelated.TEID != 0 || unrelated.Cause != gtpv2.CauseContextNotFound || unrelated.Meta != nil {
		t.Fatalf("unrelated detached DBR got %+v", unrelated)
	}

	// Both negative lookups leave the exact cached final intact.
	srv.HandleDeleteBearerRequest(peer, exact)
	waitForDeleteResponseCount(t, mock, 4)
	replay := mock.deleteResponseAt(3)
	if replay.TEID != first.TEID || replay.Seq != first.Seq || replay.Cause != first.Cause {
		t.Fatalf("negative detached lookups poisoned exact final: first=%+v replay=%+v", first, replay)
	}
	if snapshot := srv.S11SessionInvariantSnapshot(); snapshot.TerminalReplayClaims != 0 {
		t.Fatalf("detached fallbacks leaked replay claims: %+v", snapshot)
	}
}

func TestTerminalReplayClaimFencesReceiverReuseThroughExpiry(t *testing.T) {
	srv := newTestServer(&bearerResponderMock{})
	const (
		peer      = "192.0.2.175:2123"
		localTEID = 0x17500001
		oldSGW    = 0x17500002
		newSGW    = 0x17500003
	)
	oldUE, _ := newExactNetworkBearerUE(t, srv, peer, "192.0.2.169:36412", localTEID, oldSGW, 175)
	if !srv.HandleNetworkDetach(oldUE) {
		t.Fatal("terminal removal did not claim old UE")
	}
	ingress := srv.beginNetworkBearerSessionIngress(peer, localTEID, []uint8{9})
	if ingress.TerminalReplayClaim == nil || ingress.DetachedReplayTEID != oldSGW || ingress.ResponseTEID != 0 {
		t.Fatalf("detached replay ingress got %+v", ingress)
	}

	key := s11SessionKey{Peer: peer, LocalTEID: localTEID}
	srv.s11SessionMu.Lock()
	tombstone := srv.s11TerminalReplayTombstones[key]
	if tombstone == nil {
		srv.s11SessionMu.Unlock()
		t.Fatal("terminal replay tombstone missing")
	}
	version := tombstone.Version
	tombstone.ExpiresAt = time.Now().Add(-time.Second)
	srv.s11SessionMu.Unlock()
	srv.expireS11TerminalReplayTombstone(key, version, time.Now())

	newUE := newS11SessionRegistryUE(t, srv)
	newPDN := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID,
		SGWAddress: peer, SGWC_TEID: newSGW, State: "active",
	}
	newUE.Lock()
	err := srv.installS11PDNLocked(newUE, "ims", newPDN)
	newUE.Unlock()
	if err == nil {
		t.Fatal("receiver key was reused while an admitted detached replay was in flight")
	}

	// Releasing the last claim after expiry removes only the old tombstone and
	// lets a new canonical generation publish. A stale expiry callback cannot
	// erase that new active group.
	srv.finishNetworkBearerSessionIngress(ingress)
	newUE.Lock()
	err = srv.installS11PDNLocked(newUE, "ims", newPDN)
	newUE.Unlock()
	if err != nil {
		t.Fatalf("receiver key stayed fenced after expired replay completed: %v", err)
	}
	srv.expireS11TerminalReplayTombstone(key, version, time.Now().Add(time.Hour))
	srv.s11SessionMu.Lock()
	group := srv.s11SessionGroups[key]
	srv.s11SessionMu.Unlock()
	if group == nil || group.UE != newUE || group.SGWControlTEID != newSGW {
		t.Fatal("stale terminal expiry crossed into replacement S11 session")
	}
}

func TestTerminalReplayExtensionSurvivesEarlierExpiryCallback(t *testing.T) {
	srv := newTestServer(&bearerResponderMock{})
	const (
		peer      = "192.0.2.177:2123"
		localTEID = 0x17700001
		sgwTEID   = 0x17700002
	)
	ue, _ := newExactNetworkBearerUE(t, srv, peer, "192.0.2.180:36412", localTEID, sgwTEID, 177)
	key := s11SessionKey{Peer: peer, LocalTEID: localTEID}
	srv.s11SessionMu.Lock()
	group := srv.s11SessionGroups[key]
	version, firstExpiry, ok := srv.retainS11TerminalReplayTombstoneLocked(key, group, time.Now())
	srv.s11SessionMu.Unlock()
	if !ok || version == 0 {
		t.Fatal("first terminal replay tombstone publication failed")
	}
	time.Sleep(time.Millisecond)
	srv.s11SessionMu.Lock()
	secondVersion, secondExpiry, ok := srv.retainS11TerminalReplayTombstoneLocked(key, group, time.Now())
	srv.s11SessionMu.Unlock()
	if !ok || secondVersion != version || !secondExpiry.After(firstExpiry) {
		t.Fatalf("same-owner extension got version=%d expiry=%v, want version=%d after %v",
			secondVersion, secondExpiry, version, firstExpiry)
	}

	// Simulate the callback scheduled by the first publication. It observes the
	// extended deadline on the same version and cannot remove the fence.
	srv.expireS11TerminalReplayTombstone(key, version, firstExpiry)
	srv.s11SessionMu.Lock()
	current := srv.s11TerminalReplayTombstones[key]
	srv.s11SessionMu.Unlock()
	if current == nil || current.Version != version || !current.ExpiresAt.Equal(secondExpiry) {
		t.Fatal("earlier expiry callback removed or changed an extended tombstone")
	}

	// Keep the fixture owned until the assertions finish; it also proves the
	// tombstone itself contains no dependency on terminal Manager removal.
	ue.Lock()
	if ue.PDNs["ims"] == nil {
		ue.Unlock()
		t.Fatal("extension test unexpectedly retired the active PDN")
	}
	ue.Unlock()
}

func TestTerminalReplayFenceAppearsOnlyWhenSharedTunnelLosesLastMember(t *testing.T) {
	srv := newTestServer(&bearerResponderMock{})
	const (
		peer      = "192.0.2.178:2123"
		localTEID = 0x17800001
		sgwTEID   = 0x17800002
	)
	ue := newS11SessionRegistryUE(t, srv)
	internet := addS11SessionRegistryPDN(t, srv, ue, "internet", peer, localTEID, sgwTEID, 5)
	ims := addS11SessionRegistryPDN(t, srv, ue, "ims", peer, localTEID, sgwTEID, 6)
	sessionGeneration := ims.NetworkBearerSessionGeneration
	key := s11SessionKey{Peer: peer, LocalTEID: localTEID}

	ue.Lock()
	srv.retireS11SessionLocked(ue, internet)
	delete(ue.PDNs, "internet")
	ue.Unlock()
	srv.s11SessionMu.Lock()
	groupAfterFirst := srv.s11SessionGroups[key]
	tombstoneAfterFirst := srv.s11TerminalReplayTombstones[key]
	srv.s11SessionMu.Unlock()
	if groupAfterFirst == nil || tombstoneAfterFirst != nil {
		t.Fatalf("first shared member retirement group=%v tombstone=%v", groupAfterFirst != nil, tombstoneAfterFirst != nil)
	}

	ue.Lock()
	srv.retireS11SessionLocked(ue, ims)
	delete(ue.PDNs, "ims")
	ue.Unlock()
	srv.s11SessionMu.Lock()
	groupAfterLast := srv.s11SessionGroups[key]
	tombstoneAfterLast := srv.s11TerminalReplayTombstones[key]
	srv.s11SessionMu.Unlock()
	if groupAfterLast != nil || tombstoneAfterLast == nil || tombstoneAfterLast.SessionGeneration != sessionGeneration {
		t.Fatalf("last shared member retirement group=%v tombstone=%+v", groupAfterLast != nil, tombstoneAfterLast)
	}
}
