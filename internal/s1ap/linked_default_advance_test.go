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

func configureLinkedAdvanceTestUE(srv *Server, localTEID uint32) (*uecontext.Context, *uecontext.PDNContext) {
	ue := srv.ueManager.Allocate()
	pdn := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: localTEID,
		SGWAddress: "192.0.2.90:2123", SGWC_TEID: 0x90000006,
		SGWU_TEID: 0x91000006, SGWU_IP: net.ParseIP("192.0.2.90").To4(),
		ENBU_TEID: 0x92000006, ENBU_IP: net.ParseIP("198.51.100.90").To4(),
		NASAccepted: true, ERABEstablished: true, State: "active",
	}
	ue.Lock()
	ue.IMSI = "001010000000090"
	ue.EMMState = emm.StateRegistered
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = "192.0.2.250:36412"
	ue.ENBS1APID = 0
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 90
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": pdn}
	ue.Unlock()
	return ue, pdn
}

func TestLinkedDefaultAdvanceOwnerBlocksBBMUntilAccessMBROwnerPublished(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	ue, pdn := configureLinkedAdvanceTestUE(srv, 0x90000001)
	tx := &uecontext.DedicatedBearerTransaction{
		ID: "cbr-linked-owner", Kind: bearerTxCreate, LocalTEID: pdn.LocalS11TEID, LinkedEBI: pdn.DefaultEBI,
		OwnerUE: ue, OwnerMMEUEID: ue.MMEUES1APID, OwnerS1BindingGeneration: 90,
	}
	var callback func()
	srv.linkedDefaultAdvanceAfterFunc = func(_ time.Duration, fn func()) *time.Timer {
		callback = fn
		return nil
	}
	srv.scheduleLinkedDefaultBearerAdvance(tx, 16)
	if callback == nil {
		t.Fatal("linked default advance was not scheduled")
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-linked-default-advance" {
		t.Fatalf("scheduled advance did not block BBM: stable=%v blocker=%q", stable, blocker)
	}

	callback()
	calls := mock.mbrCallsSnapshot()
	if len(calls) != 1 || calls[0].CorrelationID == "" || calls[0].ExpectedMMES11TEID != pdn.LocalS11TEID {
		t.Fatalf("linked advance did not transfer to exact access MBR owner: %+v", calls)
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker = srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-access-modify-bearer" {
		t.Fatalf("post-advance BBM gate got stable=%v blocker=%q", stable, blocker)
	}
}

func TestCreateBearerFinalResponseOwnerClosesTransactionToLinkedAdvanceGap(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	srv.s11 = mock
	const addr = "192.0.2.251:36412"
	ue, _, _ := configureBBMConnectedOwner(t, srv, addr, 0, 91)
	ue.Lock()
	pdn := ue.PDNs["internet"]
	pdn.ModifyBearerSent = false
	pdn.ModifyBearerAccepted = false
	pdn.ModifyBearerFailed = false
	pdn.ENBU_TEID = 0x92000005
	pdn.ENBU_IP = net.ParseIP("198.51.100.91").To4()
	key := "peer|95|91000006|000091"
	tx := &uecontext.DedicatedBearerTransaction{
		ID: "cbr-final-response-owner", Kind: bearerTxCreate,
		PeerAddress: pdn.SGWAddress, LocalTEID: pdn.LocalS11TEID,
		SequenceNum: 0x91, LinkedEBI: pdn.DefaultEBI,
		OwnerUE: ue, OwnerMMEUEID: ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		CreateState:              uecontext.CreateBearerWaitingResults,
		CreatedAt:                time.Now(),
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			7: {
				AssignedEBI: 7, LinkedEBI: pdn.DefaultEBI,
				NASAccepted: true, ERABEstablished: true,
			},
		},
	}
	ue.PendingBearerTransactions[key] = tx
	ue.Unlock()

	responseReached := make(chan struct{})
	responseResume := make(chan struct{})
	responseFinished := make(chan struct{})
	advancePublished := make(chan func(), 1)
	srv.createBearerBeforeFinalResponse = func(*pendingCreateBearerFinalResponse) {
		close(responseReached)
		<-responseResume
	}
	srv.createBearerFinalResponseFinished = func(*pendingCreateBearerFinalResponse) {
		close(responseFinished)
	}
	srv.linkedDefaultAdvanceAfterFunc = func(_ time.Duration, fn func()) *time.Timer {
		advancePublished <- fn
		return nil
	}

	ue.Lock()
	srv.finalizeCreateBearerTransactionLocked(ue, key, tx)
	ue.Unlock()
	mustReceiveReplacementTest(t, responseReached, "owned final Create-Bearer response dispatch")
	ue.Lock()
	if len(ue.PendingBearerTransactions) != 0 {
		ue.Unlock()
		t.Fatalf("terminal Create-Bearer transaction still pending: %d", len(ue.PendingBearerTransactions))
	}
	ue.Unlock()

	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-create-bearer-final-response" {
		t.Fatalf("final response gap did not block BBM: stable=%v blocker=%q", stable, blocker)
	}

	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 17, addr
	temp.Unlock()
	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest,
		UE:        ue, TempUE: temp, NASPDU: []byte{1, 2, 3},
		Bearers: []BearerInfo{{EBI: pdn.DefaultEBI}},
	}, srv.log)
	if err == nil || reserved || duplicate {
		t.Fatalf("BBM crossed final CBR response dispatch: reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	select {
	case call := <-mock.rabrCalls:
		t.Fatalf("final CBR response gap allowed RABR: %+v", call)
	default:
	}

	close(responseResume)
	advance := mustReceiveReplacementTest(t, advancePublished, "linked-default owner publication")
	mustReceiveReplacementTest(t, responseFinished, "final Create-Bearer response owner completion")
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker = srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-linked-default-advance" {
		t.Fatalf("final response did not atomically transfer BBM exclusion: stable=%v blocker=%q", stable, blocker)
	}

	advance()
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker = srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-access-modify-bearer" {
		t.Fatalf("linked-default owner did not transfer to exact MBR: stable=%v blocker=%q", stable, blocker)
	}
}

func TestCreateBearerFinalResponseDuplicateFinalizerCannotClearSharedOwner(t *testing.T) {
	responder := &bearerResponderMock{}
	srv := newTestServer(responder)
	ue, _ := configureLinkedAdvanceTestUE(srv, 0x90000011)
	tx := &uecontext.DedicatedBearerTransaction{
		ID: "cbr-duplicate-finalizer", Kind: bearerTxCreate,
		PeerAddress: "192.0.2.90:2123", LocalTEID: 0x90000011,
		SequenceNum: 0x111, OwnerUE: ue, OwnerMMEUEID: ue.MMEUES1APID,
		OwnerS1BindingGeneration: ue.S1BindingGeneration,
		CreatedAt:                time.Now(),
	}
	ue.Lock()
	owner := srv.publishCreateBearerFinalResponseLocked(ue, tx)
	duplicateOwner := srv.publishCreateBearerFinalResponseLocked(ue, tx)
	ue.Unlock()
	if owner == nil || duplicateOwner != owner {
		t.Fatalf("duplicate finalizer did not share exact owner: first=%p duplicate=%p", owner, duplicateOwner)
	}

	entered := make(chan struct{})
	resume := make(chan struct{})
	finished := make(chan struct{})
	srv.createBearerBeforeFinalResponse = func(got *pendingCreateBearerFinalResponse) {
		if got != owner {
			t.Errorf("final response hook owner=%p, want %p", got, owner)
		}
		close(entered)
		<-resume
	}
	srv.createBearerFinalResponseFinished = func(got *pendingCreateBearerFinalResponse) {
		if got != owner {
			t.Errorf("finished hook owner=%p, want %p", got, owner)
		}
		close(finished)
	}

	go srv.sendOwnedFinalCreateBearerResponse(owner, gtpv2.CauseRequestDenied, nil, 0, 0, 1)
	mustReceiveReplacementTest(t, entered, "winning finalizer dispatch")
	loserDone := make(chan struct{})
	go func() {
		srv.sendOwnedFinalCreateBearerResponse(duplicateOwner, gtpv2.CauseRequestDenied, nil, 0, 0, 1)
		close(loserDone)
	}()
	mustReceiveReplacementTest(t, loserDone, "duplicate finalizer return")
	if got := responder.createResponseCount(); got != 0 {
		t.Fatalf("duplicate finalizer sent response while winner blocked: %d", got)
	}
	if current, ok := srv.pendingCreateBearerFinalResponses.Load(tx); !ok || current != owner {
		t.Fatal("losing duplicate prematurely removed the shared final-response owner")
	}
	srv.s1ReplacementMu.Lock()
	ue.Lock()
	stable, blocker := srv.s1ReplacementAccessStableLocked(ue)
	ue.Unlock()
	srv.s1ReplacementMu.Unlock()
	if stable || blocker != "owned-create-bearer-final-response" {
		t.Fatalf("duplicate finalizer reopened BBM: stable=%v blocker=%q", stable, blocker)
	}

	close(resume)
	mustReceiveReplacementTest(t, finished, "winning finalizer completion")
	if got := responder.createResponseCount(); got != 1 {
		t.Fatalf("final response count=%d, want exactly one", got)
	}
	if _, ok := srv.pendingCreateBearerFinalResponses.Load(tx); ok {
		t.Fatal("winning finalizer left shared owner pending")
	}
}

func TestLinkedDefaultAdvanceCannotMutateReusedS11TupleOnNewContext(t *testing.T) {
	mock := &capturingMBRS11{}
	srv := newTestServer(mock)
	oldUE, oldPDN := configureLinkedAdvanceTestUE(srv, 0x90000002)
	tx := &uecontext.DedicatedBearerTransaction{
		ID: "cbr-stale-linked-owner", Kind: bearerTxCreate, LocalTEID: oldPDN.LocalS11TEID, LinkedEBI: oldPDN.DefaultEBI,
		OwnerUE: oldUE, OwnerMMEUEID: oldUE.MMEUES1APID, OwnerS1BindingGeneration: 90,
	}
	var callback func()
	srv.linkedDefaultAdvanceAfterFunc = func(_ time.Duration, fn func()) *time.Timer {
		callback = fn
		return nil
	}
	srv.scheduleLinkedDefaultBearerAdvance(tx, 16)
	if callback == nil {
		t.Fatal("linked default advance was not scheduled")
	}
	if !srv.ueManager.Remove(oldUE) {
		t.Fatal("old owner removal failed")
	}
	newUE, newPDN := configureLinkedAdvanceTestUE(srv, oldPDN.LocalS11TEID)
	newPDN.DefaultEBI = oldPDN.DefaultEBI
	callback()
	if calls := mock.mbrCallsSnapshot(); len(calls) != 0 {
		t.Fatalf("stale linked advance originated MBR on reused tuple: %+v", calls)
	}
	newUE.Lock()
	defer newUE.Unlock()
	if newPDN.ModifyBearerSent || newPDN.ModifyBearerAccepted || newPDN.ModifyBearerCorrelationID != "" {
		t.Fatalf("stale linked advance mutated new context PDN: %+v", newPDN)
	}
}

func newOwnedCreateBearerTimeoutForTest(ue *uecontext.Context, key string, generation uint64) *uecontext.DedicatedBearerTransaction {
	tx := &uecontext.DedicatedBearerTransaction{
		ID: "cbr-timeout-owner", Kind: bearerTxCreate, LocalTEID: 0x90000003, LinkedEBI: 6,
		OwnerUE: ue, OwnerMMEUEID: ue.MMEUES1APID, OwnerS1BindingGeneration: ue.S1BindingGeneration,
		TimeoutGeneration: generation, CreateState: uecontext.CreateBearerWaitingResults,
		State: string(uecontext.CreateBearerWaitingResults), CreatedAt: time.Now(),
		Bearers: map[uint8]*uecontext.DedicatedBearerContext{
			7: {AssignedEBI: 7, LinkedEBI: 6},
		},
	}
	ue.PendingBearerTransactions[key] = tx
	return tx
}

func TestCreateBearerTimeoutOwnerRejectsReusedTransactionAndContext(t *testing.T) {
	srv := newTestServer(&capturingMBRS11{})
	oldUE, _ := configureLinkedAdvanceTestUE(srv, 0x90000003)
	const key = "peer|95|90000003|000003"
	oldUE.Lock()
	old := newOwnedCreateBearerTimeoutForTest(oldUE, key, 7)
	oldMME := old.OwnerMMEUEID
	oldBinding := old.OwnerS1BindingGeneration
	// Reuse the exact key inside the same Context first. Pointer ownership must
	// protect the new procedure even when every scalar tuple matches.
	newTx := newOwnedCreateBearerTimeoutForTest(oldUE, key, 8)
	oldUE.Unlock()
	srv.onCreateBearerTimeoutOwned(oldUE, key, old, oldMME, oldBinding, 7)
	oldUE.Lock()
	if got := oldUE.PendingBearerTransactions[key]; got != newTx || got.CreateState != uecontext.CreateBearerWaitingResults {
		oldUE.Unlock()
		t.Fatalf("stale timeout mutated reused transaction: %+v", got)
	}
	oldUE.Unlock()

	if !srv.ueManager.Remove(oldUE) {
		t.Fatal("remove old timeout owner")
	}
	newUE, _ := configureLinkedAdvanceTestUE(srv, 0x90000003)
	newUE.Lock()
	newContextTx := newOwnedCreateBearerTimeoutForTest(newUE, key, 7)
	newUE.Unlock()
	srv.onCreateBearerTimeoutOwned(oldUE, key, old, oldMME, oldBinding, 7)
	newUE.Lock()
	defer newUE.Unlock()
	if got := newUE.PendingBearerTransactions[key]; got != newContextTx || got.CreateState != uecontext.CreateBearerWaitingResults {
		t.Fatalf("stale timeout crossed into reused S11 tuple/context: %+v", got)
	}
}

func TestCreateBearerTimeoutOwnerRejectsPostResetBindingGeneration(t *testing.T) {
	srv := newTestServer(&capturingMBRS11{})
	ue, _ := configureLinkedAdvanceTestUE(srv, 0x90000004)
	const key = "peer|95|90000004|000004"
	ue.Lock()
	tx := newOwnedCreateBearerTimeoutForTest(ue, key, 11)
	mmeID := tx.OwnerMMEUEID
	oldBinding := tx.OwnerS1BindingGeneration
	ue.S1BindingGeneration++ // Reset/terminal transition owns a newer binding.
	ue.Unlock()
	srv.onCreateBearerTimeoutOwned(ue, key, tx, mmeID, oldBinding, 11)
	ue.Lock()
	defer ue.Unlock()
	if got := ue.PendingBearerTransactions[key]; got != tx || got.CreateState != uecontext.CreateBearerWaitingResults {
		t.Fatalf("pre-Reset timeout mutated post-Reset binding owner: %+v", got)
	}
}
