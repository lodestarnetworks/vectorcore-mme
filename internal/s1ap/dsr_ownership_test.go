// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"errors"
	"net"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type localFailOwnedDSR struct {
	mockS11
	err error
}

func (m *localFailOwnedDSR) SendOwnedDSR(_ uint32, _ *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if err := register(0x123); err != nil {
		return err
	}
	return m.err
}

type inlineResultOwnedDSR struct {
	mockS11
	srv *Server
}

func (m *inlineResultOwnedDSR) SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	const seq = uint32(0x456)
	if err := register(seq); err != nil {
		return err
	}
	m.srv.HandleDSRResult(mmeUEID, req.CorrelationID, &gtpv2.DeleteSessionResult{
		Peer: req.SGWAddress, SeqNum: seq, RequestedSGWCTEID: req.SGWC_TEID,
		ExpectedMMES11TEID: req.LocalS11TEID, ResponseHeaderTEID: req.LocalS11TEID,
		LinkedEBI: req.EBI, Cause: gtpv2.CauseRequestAccepted,
	}, nil)
	return nil
}

// completeOwnedDSRForTest drives the production exact callback when a request
// was sent. A handful of legacy cleanup unit tests predate S11 transaction
// ownership and construct only the terminal local state; their fallback below
// deliberately exercises the old local cleanup helper, not production callback
// admission. Exact ownership/ABA tests live in this file.
func completeOwnedDSRForTest(t *testing.T, srv *Server, mmeUEID uint32, linkedEBI uint8, callbackErr error) {
	t.Helper()
	var owner *pendingDeleteSession
	srv.pendingDeleteSessions.Range(func(_, value any) bool {
		candidate, ok := value.(*pendingDeleteSession)
		if ok && candidate != nil && candidate.MMEUEID == mmeUEID && candidate.LinkedEBI == linkedEBI {
			owner = candidate
			return false
		}
		return true
	})
	if owner == nil {
		if callbackErr == nil && srv.cleanupDisconnectedPDN(mmeUEID, linkedEBI, "legacy-test") {
			ue, _ := srv.ueManager.GetByMMEID(mmeUEID)
			if srv.detachedUEDeleteSessionsComplete(ue) {
				srv.cleanupDetachedUE(ue, "legacy-test")
			}
			return
		}
		if callbackErr == nil {
			ue, _ := srv.ueManager.GetByMMEID(mmeUEID)
			srv.cleanupDetachedUE(ue, "legacy-test")
		}
		return
	}
	result := deleteSessionResultFromOwner(owner)
	if result == nil {
		t.Fatalf("DSR owner %q has no registered sequence", owner.CorrelationID)
	}
	if callbackErr == nil {
		result.ResponseHeaderTEID = owner.MMES11TEID
		result.Cause = gtpv2.CauseRequestAccepted
	}
	srv.HandleDSRResult(mmeUEID, owner.CorrelationID, result, callbackErr)
}

func configureOwnedDSRPDN(t *testing.T, srv *Server, apn string, ebi uint8, sgwcTEID, mmeTEID uint32) (*uecontext.Context, *uecontext.PDNContext) {
	t.Helper()
	ue := srv.ueManager.Allocate()
	pdn := &uecontext.PDNContext{
		APN: apn, DefaultEBI: ebi, State: "pdn-disconnect-deactivate-accepted",
		SGWAddress: "192.0.2.10:2123", SGWC_TEID: sgwcTEID, LocalS11TEID: mmeTEID,
	}
	ue.Lock()
	ue.IMSI = "001010099900888"
	ue.EMMState = emm.StateRegistered
	ue.ECMState = emm.ECMConnected
	ue.APN = apn
	ue.DefaultEBI = ebi
	ue.SGWAddress = pdn.SGWAddress
	ue.SGWC_TEID = sgwcTEID
	ue.LocalS11TEID = mmeTEID
	ue.PDNs[apn] = pdn
	ue.Unlock()
	return ue, pdn
}

func solePendingDeleteSession(t *testing.T, srv *Server) *pendingDeleteSession {
	t.Helper()
	var owner *pendingDeleteSession
	count := 0
	srv.pendingDeleteSessions.Range(func(_, value any) bool {
		candidate, ok := value.(*pendingDeleteSession)
		if !ok || candidate == nil {
			t.Fatalf("invalid pending Delete Session owner: %T", value)
		}
		owner = candidate
		count++
		return true
	})
	if count != 1 || owner == nil {
		t.Fatalf("pending Delete Session owners=%d, want exactly one", count)
	}
	return owner
}

func acceptedDeleteSessionResult(owner *pendingDeleteSession) *gtpv2.DeleteSessionResult {
	result := deleteSessionResultFromOwner(owner)
	result.ResponseHeaderTEID = owner.MMES11TEID
	result.Cause = gtpv2.CauseRequestAccepted
	return result
}

func TestOwnedDeleteSessionWrongEnvelopePreservesOwnerThenExactResponseRemovesOnlyPDN(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue, pdn := configureOwnedDSRPDN(t, srv, "ims", 6, 0x11223344, 0x55667788)

	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	if len(mock.dsrCalls) != 1 {
		t.Fatalf("Delete Session calls=%d, want 1", len(mock.dsrCalls))
	}
	owner := solePendingDeleteSession(t, srv)
	wrong := acceptedDeleteSessionResult(owner)
	wrong.ResponseHeaderTEID++
	srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, wrong, nil)
	if current, ok := srv.pendingDeleteSessions.Load(owner.CorrelationID); !ok || current != owner {
		t.Fatal("wrong response envelope consumed exact Delete Session owner")
	}
	ue.Lock()
	if ue.PDNs["ims"] != pdn || pdn.DeleteSessionCorrelationID != owner.CorrelationID {
		ue.Unlock()
		t.Fatal("wrong response envelope mutated PDN owner")
	}
	ue.Unlock()

	srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, acceptedDeleteSessionResult(owner), nil)
	if _, ok := srv.pendingDeleteSessions.Load(owner.CorrelationID); ok {
		t.Fatal("exact Delete Session owner remained after accepted response")
	}
	ue.Lock()
	_, remains := ue.PDNs["ims"]
	ue.Unlock()
	if remains {
		t.Fatal("accepted exact Delete Session response did not remove owned PDN")
	}
}

func TestOwnedDeleteSessionLateOldResponseCannotRemoveReusedEBIPDN(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue, oldPDN := configureOwnedDSRPDN(t, srv, "ims", 6, 0x10203040, 0x50607080)
	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	owner := solePendingDeleteSession(t, srv)

	newPDN := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, State: "active",
		SGWAddress: "192.0.2.20:2123", SGWC_TEID: 0xaabbccdd, LocalS11TEID: 0x8899aabb,
	}
	ue.Lock()
	ue.PDNs["ims"] = newPDN
	ue.DeleteSessionGeneration++
	ue.Unlock()

	srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, acceptedDeleteSessionResult(owner), nil)
	if _, ok := srv.pendingDeleteSessions.Load(owner.CorrelationID); ok {
		t.Fatal("late exact old callback did not consume its old owner")
	}
	ue.Lock()
	got := ue.PDNs["ims"]
	newCorrelation := newPDN.DeleteSessionCorrelationID
	ue.Unlock()
	if got != newPDN || newCorrelation != "" {
		t.Fatalf("late old DSR mutated replacement PDN: got=%p new=%p correlation=%q", got, newPDN, newCorrelation)
	}
	// The detached object may have its private owner marker cleared, but the
	// replacement map entry and its state must remain byte-for-byte untouched.
	_ = oldPDN
}

func TestOwnedDeleteSessionBlocksBBMUntilExactTerminalCallback(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue, _ := configureOwnedDSRPDN(t, srv, "ims", 6, 0x11112222, 0x33334444)
	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	owner := solePendingDeleteSession(t, srv)

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, reason := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || reason != "owned-delete-session" {
		t.Fatalf("BBM access gate stable=%v reason=%q, want owned-delete-session", stable, reason)
	}

	timeoutResult := deleteSessionResultFromOwner(owner)
	srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, timeoutResult, errors.New("test exact S11 timeout"))
	if _, ok := srv.pendingDeleteSessions.Load(owner.CorrelationID); ok {
		t.Fatal("exact timeout did not settle Delete Session owner")
	}
}

func TestOwnedDeleteSessionSharedTunnelDetachUsesIndependentPDNOwners(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue := srv.ueManager.Allocate()
	const sgwcTEID = uint32(0xabcdef01)
	const mmeTEID = uint32(0x10293847)
	internet := &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, State: "active", SGWAddress: "192.0.2.30:2123", SGWC_TEID: sgwcTEID, LocalS11TEID: mmeTEID}
	ims := &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, State: "active", SGWAddress: internet.SGWAddress, SGWC_TEID: sgwcTEID, LocalS11TEID: mmeTEID}
	ue.Lock()
	ue.IMSI = "001010099900889"
	ue.EMMState = emm.StateDeregisteredInitiated
	ue.DefaultEBI = 5
	ue.SGWAddress = internet.SGWAddress
	ue.SGWC_TEID = sgwcTEID
	ue.LocalS11TEID = mmeTEID
	ue.PDNs["internet"] = internet
	ue.PDNs["ims"] = ims
	ue.Unlock()

	srv.sendDeleteSessionsForDetach(ue)
	if len(mock.dsrCalls) != 2 {
		t.Fatalf("shared S11 tunnel emitted %d Delete Session requests, want one per PDN", len(mock.dsrCalls))
	}
	owners := pendingDeleteSessionsByEBIForTest(t, srv)
	for ebi, pdn := range map[uint8]*uecontext.PDNContext{5: internet, 6: ims} {
		owner := owners[ebi]
		if owner == nil || len(owner.PDNs) != 1 || owner.PDNs[0] != pdn {
			t.Fatalf("EBI %d does not own only its exact PDN", ebi)
		}
	}
	if owners[5].CorrelationID == owners[6].CorrelationID || owners[5].SequenceNum == owners[6].SequenceNum {
		t.Fatal("shared tunnel overwrote independent DSR sequence/correlation ownership")
	}
	// A response with the other PDN's EBI cannot complete either owner.
	wrong := acceptedDeleteSessionResult(owners[5])
	wrong.LinkedEBI = 6
	srv.HandleDSRResult(ue.MMEUES1APID, owners[5].CorrelationID, wrong, nil)
	if len(pendingDeleteSessionsByEBIForTest(t, srv)) != 2 {
		t.Fatal("crossed EBI callback consumed an independent DSR owner")
	}
	// Complete the secondary PDN first; the default PDN and UE remain owned.
	srv.HandleDSRResult(ue.MMEUES1APID, owners[6].CorrelationID, acceptedDeleteSessionResult(owners[6]), nil)
	ue.Lock()
	if ue.PDNs["internet"] != internet || ue.PDNs["ims"] != nil {
		ue.Unlock()
		t.Fatal("IMS DSR response removed another PDN or retained its own")
	}
	ue.Unlock()
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); !ok {
		t.Fatal("first PDN response removed UE before the other DSR completed")
	}
	// A duplicate late response cannot consume the still-pending default PDN.
	srv.HandleDSRResult(ue.MMEUES1APID, owners[6].CorrelationID, acceptedDeleteSessionResult(owners[6]), nil)
	if remaining := pendingDeleteSessionsByEBIForTest(t, srv); len(remaining) != 1 || remaining[5] != owners[5] {
		t.Fatal("duplicate IMS response consumed the independent internet owner")
	}
	srv.HandleDSRResult(ue.MMEUES1APID, owners[5].CorrelationID, acceptedDeleteSessionResult(owners[5]), nil)
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("completed per-PDN DSRs left detached UE context")
	}
}

func TestOwnedDeleteSessionLocalPreWireFailureRestoresNonterminalPDNForExactRetry(t *testing.T) {
	failing := &localFailOwnedDSR{err: errors.New("injected local UDP send failure")}
	srv := newTestServer(failing)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue, pdn := configureOwnedDSRPDN(t, srv, "ims", 6, 0x10203041, 0x50607081)
	originalState := pdn.State

	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	if _, ok := srv.pendingDeleteSessions.Load(deleteSessionCorrelationPrefix + "1/g1"); ok {
		t.Fatal("local pre-wire failure left exact Delete Session owner pending")
	}
	ue.Lock()
	gotPDN := ue.PDNs["ims"]
	gotLegacyTEID := ue.SGWC_TEID
	if gotPDN != pdn || pdn.SGWC_TEID != 0x10203041 || pdn.State != originalState ||
		pdn.DeleteSessionCorrelationID != "" || pdn.DeleteSessionGeneration != 0 || gotLegacyTEID != 0x10203041 {
		ue.Unlock()
		t.Fatalf("local failure did not restore exact nonterminal PDN: pdn=%+v legacyTEID=%#x", gotPDN, gotLegacyTEID)
	}
	ue.Unlock()

	// The restored owner is retryable. A later exact accepted transaction may
	// remove it, proving the first local failure did not wedge or lose the S11
	// tunnel identity.
	working := &mockS11{}
	srv.s11 = working
	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	if len(working.dsrCalls) != 1 {
		t.Fatalf("restored PDN retry emitted %d DSRs, want 1", len(working.dsrCalls))
	}
	owner := solePendingDeleteSession(t, srv)
	srv.HandleDSRResult(owner.MMEUEID, owner.CorrelationID, acceptedDeleteSessionResult(owner), nil)
	ue.Lock()
	_, remains := ue.PDNs["ims"]
	ue.Unlock()
	if remains {
		t.Fatal("exact retry response did not remove restored PDN")
	}
}

func TestOwnedDeleteSessionInlineResponseWaitsForWireSubmissionClassification(t *testing.T) {
	mock := &inlineResultOwnedDSR{}
	srv := newTestServer(mock)
	mock.srv = srv
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue, _ := configureOwnedDSRPDN(t, srv, "ims", 6, 0x10203042, 0x50607082)
	srv.sendDeleteSessionForPDN(ue, 6, zap.NewNop())
	count := 0
	srv.pendingDeleteSessions.Range(func(_, _ any) bool { count++; return true })
	if count != 0 {
		t.Fatalf("inline exact DSR response left %d owners", count)
	}
	ue.Lock()
	_, remains := ue.PDNs["ims"]
	ue.Unlock()
	if remains {
		t.Fatal("inline exact accepted response was misclassified as local failure")
	}
}

func TestOwnedDeleteSessionSharedTunnelTerminalPreWireFailureIsBoundedAndObservable(t *testing.T) {
	failing := &localFailOwnedDSR{err: errors.New("injected terminal local UDP send failure")}
	srv := newTestServer(failing)
	srv.s11LocalIP = net.ParseIP("127.0.0.1").To4()
	ue := srv.ueManager.Allocate()
	const (
		sgwcTEID = uint32(0x10203043)
		mmeTEID  = uint32(0x50607083)
	)
	peer := "192.0.2.31:2123"
	internet := &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, State: "active", SGWAddress: peer, SGWC_TEID: sgwcTEID, LocalS11TEID: mmeTEID}
	ims := &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, State: "active", SGWAddress: peer, SGWC_TEID: sgwcTEID, LocalS11TEID: mmeTEID}
	ue.Lock()
	ue.IMSI = "001010099900890"
	ue.EMMState = emm.StateDeregisteredInitiated
	ue.DefaultEBI = 5
	ue.SGWAddress = peer
	ue.SGWC_TEID = sgwcTEID
	ue.LocalS11TEID = mmeTEID
	ue.PDNs["internet"] = internet
	ue.PDNs["ims"] = ims
	ue.Unlock()
	mmeID := ue.MMEUES1APID
	srv.sendDeleteSessionsForDetach(ue)
	count := 0
	srv.pendingDeleteSessions.Range(func(_, _ any) bool { count++; return true })
	if count != 0 {
		t.Fatalf("terminal local failure left %d DSR owners", count)
	}
	if _, remains := srv.ueManager.GetByMMEID(mmeID); remains {
		t.Fatal("bounded terminal local failure left detached UE owner")
	}
}
