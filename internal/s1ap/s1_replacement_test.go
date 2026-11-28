// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type replacementCaptureWriter struct {
	writes chan []byte
	closed atomic.Bool
}

func mustReceiveReplacementTest[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func decodeAssociatedS1APIDsForReplacementTest(t *testing.T, raw []byte) (uint32, uint32, *pdu.PDU) {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("decode S1AP PDU: %v", err)
	}
	container, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode S1AP IE container: %v", err)
	}
	var mmeID, enbID uint32
	var hasMME, hasENB bool
	for _, ie := range container {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeID, err = ies.DecodeMMEUEApID(ie.Value)
			hasMME = err == nil
		case pdu.IEENBS1APID:
			enbID, err = ies.DecodeENBUEApID(ie.Value)
			hasENB = err == nil
		}
		if err != nil {
			t.Fatalf("decode S1AP UE ID: %v", err)
		}
	}
	if !hasMME || !hasENB {
		t.Fatalf("PDU procedure %d missing direct UE IDs (mme=%v enb=%v)", msg.ProcedureCode, hasMME, hasENB)
	}
	return mmeID, enbID, msg
}

type replacementOwnedRABRCall struct {
	mmeUEID uint32
	seq     uint32
	req     gtpv2.ReleaseAccessBearersRequest
}

// replacementOwnedS11 is a deterministic, callback-capable S11 client used
// by replacement tests. It models the required two-phase sequence ownership:
// register first, then permit an exact result callback.
type replacementOwnedS11 struct {
	NoopS11Client
	server            *Server
	mu                sync.Mutex
	seq               uint32
	autoRABR          bool
	rabrCalls         chan replacementOwnedRABRCall
	dsrCalls          chan gtpv2.DeleteSessionRequest
	ackCalls          []ddnAckCall
	localRABRErr      error
	localDSRErr       error
	afterRABRRegister func()
}

type replacementOwnedMBRCaptureS11 struct {
	*replacementOwnedS11
	mbrCalls chan *gtpv2.ModifyBearerRequest
}

func (m *replacementOwnedMBRCaptureS11) SendMBR(_ uint32, req *gtpv2.ModifyBearerRequest) error {
	copyReq := *req
	copyReq.Bearers = append([]gtpv2.ModifyBearer(nil), req.Bearers...)
	m.mbrCalls <- &copyReq
	return nil
}

func newReplacementOwnedS11(server *Server) *replacementOwnedS11 {
	return &replacementOwnedS11{
		server: server, seq: 100, autoRABR: true,
		rabrCalls: make(chan replacementOwnedRABRCall, 32),
		dsrCalls:  make(chan gtpv2.DeleteSessionRequest, 32),
	}
}

func (m *replacementOwnedS11) nextSequence() uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	if m.seq == 0 || m.seq > 0x00ffffff {
		m.seq = 1
	}
	return m.seq
}

func (m *replacementOwnedS11) SendOwnedRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest, register func(uint32) error) error {
	seq := m.nextSequence()
	if err := register(seq); err != nil {
		return err
	}
	if m.afterRABRRegister != nil {
		m.afterRABRRegister()
	}
	if m.localRABRErr != nil {
		return m.localRABRErr
	}
	copyReq := *req
	call := replacementOwnedRABRCall{mmeUEID: mmeUEID, seq: seq, req: copyReq}
	m.rabrCalls <- call
	if m.autoRABR {
		m.completeRABR(call, gtpv2.CauseRequestAccepted, copyReq.MMES11TEID, nil)
	}
	return nil
}

func (m *replacementOwnedS11) completeRABR(call replacementOwnedRABRCall, cause uint8, responseTEID uint32, err error) {
	m.server.HandleRABRResult(call.mmeUEID, &gtpv2.ReleaseAccessBearersResult{
		Peer: call.req.SGWAddress, SeqNum: call.seq,
		RequestedSGWCTEID: call.req.SGWC_TEID, RequestedMMES11TEID: call.req.MMES11TEID,
		ResponseHeaderTEID: responseTEID, APN: call.req.APN, DefaultEBI: call.req.DefaultEBI,
		SessionState: call.req.SessionState, LastSuccessfulS11Procedure: call.req.LastS11Procedure,
		TransactionID: call.req.TransactionID, Cause: cause,
	}, err)
}

func (m *replacementOwnedS11) SendDSR(_ uint32, req *gtpv2.DeleteSessionRequest) error {
	m.dsrCalls <- *req
	return nil
}

func (m *replacementOwnedS11) SendOwnedDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest, register func(uint32) error) error {
	if err := register(m.nextSequence()); err != nil {
		return err
	}
	if m.localDSRErr != nil {
		// Capture the exact attempted owner even though no wire submission was
		// accepted. This lets terminal-path tests distinguish one bounded owned
		// attempt from an omitted or duplicated DSR.
		m.dsrCalls <- *req
		return m.localDSRErr
	}
	return m.SendDSR(mmeUEID, req)
}

func (m *replacementOwnedS11) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delay *uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	call := ddnAckCall{peer: peer, teid: teid, seq: seq, cause: cause}
	if delay != nil {
		copyDelay := *delay
		call.delayValue = &copyDelay
	}
	m.ackCalls = append(m.ackCalls, call)
	return nil
}

func configureReplacementPDN(t *testing.T, srv *Server, ue *uecontext.Context) {
	configureReplacementPDNWithLocalTEID(t, srv, ue, 0x11112222)
}

func configureReplacementPDNWithLocalTEID(t *testing.T, srv *Server, ue *uecontext.Context, localTEID uint32) {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	ue.LocalS11TEID = localTEID
	ue.SGWAddress = "192.0.2.9:2123"
	pdn := &uecontext.PDNContext{
		APN: "internet", DefaultEBI: ue.DefaultEBI, LocalS11TEID: ue.LocalS11TEID,
		SGWAddress: ue.SGWAddress, SGWC_TEID: ue.SGWC_TEID,
		SGWU_TEID: ue.SGWU_TEID, SGWU_IP: append(net.IP(nil), ue.SGWU_IP...),
		NASAccepted: true, ERABEstablished: true, ModifyBearerSent: true,
		ModifyBearerAccepted: true, State: "active", LastSuccessfulS11Procedure: "modify-bearer-response",
	}
	if err := srv.installS11PDNLocked(ue, pdn.APN, pdn); err != nil {
		t.Fatalf("publish replacement-test S11 session: %v", err)
	}
}

func startObservedServiceRequestReplacement(t *testing.T, afterFunc ...func(time.Duration, func()) *time.Timer) (*Server, *uecontext.Context, chan []byte, uint32, uint8, uint32) {
	t.Helper()
	srv := newTAUTestServer()
	srv.nasCfg.Timers.T3412 = 2
	if len(afterFunc) != 0 {
		srv.s1ReplacementAfterFunc = afterFunc[0]
	}
	srv.s11 = newReplacementOwnedS11(srv)
	const addr = "192.0.2.226:51388"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 28
	temp.ENBGlobalID = addr
	temp.Unlock()
	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	t.Cleanup(func() {
		srv.abortS1ReplacementsForAssociation(addr, "test-cleanup")
	})
	// `.21` break-before-make releases the authenticated temporary tuple at S1
	// without a NAS reject, then (after accepted RABR) releases the exact old
	// tuple. This preserves NAS COUNT and permits an immediate ordinary retry.
	tempRelease := mustReceiveReplacementTest(t, ch, "temporary-tuple release")
	tempReleasePDU, err := pdu.Decode(tempRelease)
	if err != nil {
		t.Fatal(err)
	}
	tempReleaseMME, tempReleaseENB := decodeUES1APIDsFromReleaseCommand(t, tempReleasePDU)
	if tempReleasePDU.ProcedureCode != pdu.ProcUEContextRelease || tempReleaseMME != 2 || tempReleaseENB != 28 {
		t.Fatalf("temporary release got proc=%d IDs=(%d,%d), want Release (2,28)", tempReleasePDU.ProcedureCode, tempReleaseMME, tempReleaseENB)
	}
	oldRelease := mustReceiveReplacementTest(t, ch, "post-RABR old-tuple release")
	oldReleasePDU, err := pdu.Decode(oldRelease)
	if err != nil {
		t.Fatal(err)
	}
	oldMME, oldENB := decodeUES1APIDsFromReleaseCommand(t, oldReleasePDU)
	if oldReleasePDU.ProcedureCode != pdu.ProcUEContextRelease || oldMME != mmeID || oldENB != 26 {
		t.Fatalf("old release got proc=%d IDs=(%d,%d), want Release (%d,26)", oldReleasePDU.ProcedureCode, oldMME, oldENB, mmeID)
	}
	return srv, ue, ch, mmeID, mmec, mtmsi
}

func TestS1ReplacementLostOldTerminalStartsBoundedTeardown(t *testing.T) {
	var scheduled []func()
	srv, ue, ch, _, _, _ := startObservedServiceRequestReplacement(t, func(_ time.Duration, callback func()) *time.Timer {
		scheduled = append(scheduled, callback)
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	})
	tx := srv.replacementForUE(ue)
	if tx == nil {
		t.Fatal("replacement transaction absent")
	}
	if len(scheduled) < 2 {
		t.Fatalf("production path scheduled %d callbacks, want RABR and old-terminal owners", len(scheduled))
	}
	// Invoke the production old-terminal timer closure rather than calling its
	// transition function directly.
	scheduled[len(scheduled)-1]()

	// Timeout is not accepted as terminal proof. The incoming tuple was already
	// released at reservation; timeout retries its release and the exact old
	// release, drops owned S11 sessions, and removes the
	// replacement lease instead of leaving DDN blocked indefinitely.
	for i := 0; i < 2; i++ {
		select {
		case <-ch:
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("timeout teardown emitted only %d of 2 release PDUs", i)
		}
	}
	if got := srv.replacementForUE(ue); got != nil {
		t.Fatalf("timeout left replacement lease registered: %+v", got)
	}
	ue.Lock()
	if ue.ECMState != emm.ECMIdle || ue.ENBS1APID != 0 || ue.ENBGlobalID != "" || ue.S1BindingGeneration != 60 || uint32(ue.ULNASCount) != 0 {
		t.Fatalf("timeout did not reach terminal idle state: ecm=%s enb=%d remote=%q generation=%d ul=%d",
			ue.ECMState, ue.ENBS1APID, ue.ENBGlobalID, ue.S1BindingGeneration, ue.ULNASCount)
	}
	if ue.S1BindingState != uecontext.S1BindingReleased || !ue.ImplicitDetachCleanupStarted {
		t.Fatalf("timeout did not enter bounded terminal cleanup: binding=%s cleanup=%v", ue.S1BindingState, ue.ImplicitDetachCleanupStarted)
	}
	ue.Unlock()
	select {
	case <-srv.s11.(*replacementOwnedS11).dsrCalls:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("terminal timeout did not initiate owned S11 session teardown")
	}
}

// This is the ID shape captured on the live incident: retained 531/31 and a
// newly authenticated InitialUE whose temporary MME ID is 644 and whose
// present, valid eNB UE ID is numeric zero.  Containment must address the
// temporary tuple as 644/0; 531/0 would splice two different logical S1
// connections and was the production failure.
func TestS1ReplacementLivePresentZeroNeverSplicesAuthoritativeMMEID(t *testing.T) {
	srv := newTAUTestServer()
	const (
		remote = "192.0.2.228:36412"
		epoch  = uint64(21)
	)
	writes := make(chan []byte, 8)
	writer := &replacementCaptureWriter{writes: writes}
	if !srv.installAssociationTransport(remote, epoch, make(chan []byte, 8), writer) {
		t.Fatal("failed to install exact test association")
	}
	for i := uint32(1); i < 531; i++ {
		if got := srv.ueManager.Allocate().MMEUES1APID; got != i {
			t.Fatalf("allocator ID got %d, want %d", got, i)
		}
	}
	retained := srv.ueManager.Allocate()
	if retained.MMEUES1APID != 531 {
		t.Fatalf("retained MME ID got %d, want 531", retained.MMEUES1APID)
	}
	retained.Lock()
	retained.ENBGlobalID = remote
	retained.S1AssociationEpoch = epoch
	retained.ENBS1APID = 31
	retained.S1BindingGeneration = 65
	retained.S1BindingState = uecontext.S1BindingActive
	retained.SetEMMState(emm.StateRegistered)
	retained.SetECMState(emm.ECMConnected)
	retained.Unlock()
	for i := uint32(532); i < 644; i++ {
		if got := srv.ueManager.Allocate().MMEUES1APID; got != i {
			t.Fatalf("allocator ID got %d, want %d", got, i)
		}
	}
	temporary := srv.ueManager.Allocate()
	if temporary.MMEUES1APID != 644 {
		t.Fatalf("temporary MME ID got %d, want 644", temporary.MMEUES1APID)
	}
	temporary.Lock()
	temporary.ENBGlobalID = remote
	temporary.S1AssociationEpoch = epoch
	temporary.ENBS1APID = 0 // present numeric zero, not an absent ID
	temporary.Unlock()
	srv.s1ReplacementOldTerminalTimeoutOverride = time.Hour
	srv.s1ReplacementOldReleaseRetryOverride = time.Hour
	srv.s1ReplacementMaxOldReleaseAttemptsOverride = 2
	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             retained,
		TempUE:         temporary,
		NASPDU:         []byte{0xde, 0xad, 0xbe, 0xef},
		Authentication: replacementAuthenticationSnapshotForTest(retained),
	}, srv.log)
	if err != nil || !reserved || duplicate {
		t.Fatalf("reserve result reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	tx := srv.replacementForUE(retained)
	if tx == nil {
		t.Fatal("replacement transaction missing")
	}
	t.Cleanup(func() { srv.abortS1Replacement(tx, "test-cleanup", false) })

	initialWant := []struct {
		mme uint32
		enb uint32
	}{{644, 0}, {531, 31}}
	for i, expected := range initialWant {
		initial := mustReceiveReplacementTest(t, writes, "initial break-before-make release")
		mme, hasMME, enb, hasENB, proc := replacementTestUEIDs(t, initial)
		if proc != pdu.ProcUEContextRelease || !hasMME || !hasENB || mme != expected.mme || enb != expected.enb {
			t.Fatalf("initial release[%d] got proc=%d tuple={%d,%v,%d,%v}, want release {%d,true,%d,true}",
				i, proc, mme, hasMME, enb, hasENB, expected.mme, expected.enb)
		}
		if mme == 531 && enb == 0 {
			t.Fatalf("initial release[%d] emitted forbidden authoritative/new splice 531/0", i)
		}
	}

	srv.s1ReplacementMu.Lock()
	phase, timerGeneration := tx.Phase, tx.TimerGeneration
	srv.s1ReplacementMu.Unlock()
	srv.timeoutS1Replacement(tx, phase, timerGeneration)
	want := []struct {
		procedure uint8
		mme       uint32
		enb       uint32
	}{
		{pdu.ProcUEContextRelease, 644, 0},
		{pdu.ProcUEContextRelease, 531, 31},
	}
	for i, expected := range want {
		select {
		case raw := <-writes:
			gotMME, gotHasMME, gotENB, gotHasENB, gotProcedure := replacementTestUEIDs(t, raw)
			if !gotHasMME || !gotHasENB || gotProcedure != expected.procedure || gotMME != expected.mme || gotENB != expected.enb {
				t.Fatalf("containment PDU[%d] got proc=%d tuple={%d,%v,%d,%v}, want proc=%d tuple={%d,true,%d,true}",
					i, gotProcedure, gotMME, gotHasMME, gotENB, gotHasENB,
					expected.procedure, expected.mme, expected.enb)
			}
			if gotMME == 531 && gotENB == 0 {
				t.Fatalf("containment PDU[%d] emitted forbidden authoritative/new splice 531/0", i)
			}
		case <-time.After(time.Second):
			t.Fatalf("containment PDU[%d] missing", i)
		}
	}
}

func TestS1ReplacementScheduledTimeoutTearsDownExactUEWithoutClosingAssociation(t *testing.T) {
	srv := newTAUTestServer()
	var scheduled []func()
	srv.s1ReplacementAfterFunc = func(_ time.Duration, callback func()) *time.Timer {
		scheduled = append(scheduled, callback)
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	}
	srv.s11 = newReplacementOwnedS11(srv)
	const (
		addr  = "192.0.2.232:51388"
		epoch = uint64(21)
	)
	writer := &replacementCaptureWriter{writes: make(chan []byte, 16)}
	if !srv.installAssociationTransport(addr, epoch, nil, writer) {
		t.Fatal("failed to install exact test association")
	}
	srv.enbs.Store(addr, &ENBContext{RemoteAddr: addr, AssociationEpoch: epoch, SetupComplete: true})
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1AssociationEpoch = epoch
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 28
	temp.ENBGlobalID = addr
	temp.S1AssociationEpoch = epoch
	tempID := temp.MMEUES1APID
	temp.Unlock()

	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	tempRelease := mustReceiveReplacementTest(t, writer.writes, "temporary-tuple release")
	tempPDU, err := pdu.Decode(tempRelease)
	if err != nil {
		t.Fatal(err)
	}
	tempMME, tempENB := decodeUES1APIDsFromReleaseCommand(t, tempPDU)
	if tempPDU.ProcedureCode != pdu.ProcUEContextRelease || tempMME != tempID || tempENB != 28 {
		t.Fatalf("temporary release got proc=%d IDs=(%d,%d), want Release (%d,28)",
			tempPDU.ProcedureCode, tempMME, tempENB, tempID)
	}
	oldRelease := mustReceiveReplacementTest(t, writer.writes, "post-RABR old-tuple release")
	oldPDU, err := pdu.Decode(oldRelease)
	if err != nil {
		t.Fatal(err)
	}
	oldMME, oldENB := decodeUES1APIDsFromReleaseCommand(t, oldPDU)
	if oldPDU.ProcedureCode != pdu.ProcUEContextRelease || oldMME != ue.MMEUES1APID || oldENB != 26 {
		t.Fatalf("old release got proc=%d IDs=(%d,%d), want Release (%d,26)",
			oldPDU.ProcedureCode, oldMME, oldENB, ue.MMEUES1APID)
	}
	if len(scheduled) < 2 {
		t.Fatalf("replacement scheduled %d callbacks, want RABR and old-terminal owners", len(scheduled))
	}
	// Run the real generation-bound old-terminal callback deterministically.
	scheduled[len(scheduled)-1]()

	timeoutWant := []struct {
		mme uint32
		enb uint32
	}{{tempID, 28}, {ue.MMEUES1APID, 26}}
	for i, want := range timeoutWant {
		raw := mustReceiveReplacementTest(t, writer.writes, "terminal-teardown release")
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		mmeID, enbID := decodeUES1APIDsFromReleaseCommand(t, msg)
		if msg.ProcedureCode != pdu.ProcUEContextRelease || mmeID != want.mme || enbID != want.enb {
			t.Fatalf("terminal release[%d] got proc=%d IDs=(%d,%d), want Release (%d,%d)",
				i, msg.ProcedureCode, mmeID, enbID, want.mme, want.enb)
		}
	}
	if writer.closed.Load() {
		t.Fatal("single-UE terminal teardown closed the shared exact association")
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("terminal teardown left replacement transaction: %+v", tx)
	}
	ue.Lock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.S1AssociationEpoch != 0 ||
		ue.S1BindingGeneration != 60 || ue.S1BindingState != uecontext.S1BindingReleased {
		t.Fatalf("terminal teardown state ecm=%s remote=%q epoch=%d generation=%d binding=%s",
			ue.ECMState, ue.ENBGlobalID, ue.S1AssociationEpoch, ue.S1BindingGeneration, ue.S1BindingState)
	}
	ue.Unlock()
	lease, ok := srv.ueManager.AcquireLifetime(ue)
	if !ok {
		t.Fatal("replacement terminal teardown removed retained Manager owner")
	}
	lease.Release()
	select {
	case <-srv.s11.(*replacementOwnedS11).dsrCalls:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("terminal teardown did not initiate owned S11 session cleanup")
	}
}

func TestS1ReplacementDuplicateAndCompetingInitialUEAreContained(t *testing.T) {
	srv, ue, ch, _, mmec, mtmsi := startObservedServiceRequestReplacement(t)
	const addr = "192.0.2.226:51388"

	duplicate := srv.ueManager.Allocate()
	duplicate.Lock()
	duplicate.ENBS1APID = 28
	duplicate.ENBGlobalID = addr
	duplicate.Unlock()
	srv.handleServiceRequest(duplicate, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	// A duplicate authenticated InitialUE gets an idempotent lower-layer release on
	// its own newly allocated temporary tuple; it cannot reuse the first temp ID.
	for i := 0; i < 1; i++ {
		raw := mustReceiveReplacementTest(t, ch, "duplicate temporary release")
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		var mmeID, enbID uint32
		if msg.ProcedureCode == pdu.ProcUEContextRelease {
			mmeID, enbID = decodeUES1APIDsFromReleaseCommand(t, msg)
		} else {
			mmeID, enbID, _ = decodeAssociatedS1APIDsForReplacementTest(t, raw)
		}
		if mmeID != duplicate.MMEUES1APID || enbID != 28 {
			t.Fatalf("duplicate containment used IDs=(%d,%d), want temp=(%d,28)", mmeID, enbID, duplicate.MMEUES1APID)
		}
	}

	original := srv.replacementForUE(ue)
	if original == nil || original.Incoming.ENBID != 28 {
		t.Fatalf("duplicate displaced original transaction: %+v", original)
	}
	competing := srv.ueManager.Allocate()
	competing.Lock()
	competing.ENBS1APID = 29
	competing.ENBGlobalID = addr
	competing.Unlock()
	srv.handleServiceRequest(competing, mmec, mtmsi, nil, true, nil, buildSRPDU(2))
	for i := 0; i < 1; i++ { // temporary-context lower-layer Release only
		select {
		case <-ch:
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("competing InitialUE containment emitted only %d of 1 PDU", i)
		}
	}
	if srv.replacementForUE(ue) != original {
		t.Fatal("competing InitialUE displaced the winning transaction")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ENBS1APID != 26 || ue.S1BindingGeneration != 59 || uint32(ue.ULNASCount) != 0 {
		t.Fatalf("duplicate/competitor mutated retained context: enb=%d generation=%d ul=%d", ue.ENBS1APID, ue.S1BindingGeneration, ue.ULNASCount)
	}
}

func TestS1ReplacementPartialResetConvergesIdleOnlyAfterResetAcknowledge(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleReset("192.0.2.226:51388", &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	first := mustReceiveReplacementTest(t, ch, "Reset Acknowledge")
	firstPDU, firstErr := pdu.Decode(first)
	if firstErr != nil || firstPDU.ProcedureCode != pdu.ProcReset || firstPDU.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("post-reset PDU got msg=%+v err=%v, want Reset Acknowledge", firstPDU, firstErr)
	}
	select {
	case raw := <-ch:
		t.Fatalf("BBM collision emitted post-Reset signalling (must not send ICS/MBR): %x", raw)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.EMMState != emm.StateRegistered || ue.ENBGlobalID != "" ||
		ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("partial reset did not converge retained context idle: emm=%s ecm=%s remote=%q enb=%d generation=%d",
			ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementENBOnlyOldResetIsUniqueAndMMEOnlyIsFenced(t *testing.T) {
	const addr = "192.0.2.226:51388"
	t.Run("enb-only-old-terminal", func(t *testing.T) {
		srv, ue, ch, _, _, _ := startObservedServiceRequestReplacement(t)
		resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
			HasENBUEID: true, ENBUEID: 26,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		srv.handleReset(addr, &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
			{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
			{ID: pdu.IEResetType, Value: resetValue},
		})
		ack, err := pdu.Decode(mustReceiveReplacementTest(t, ch, "eNB-only Reset Acknowledge"))
		if err != nil || ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
			t.Fatalf("first eNB-only Reset PDU got %+v err=%v", ack, err)
		}
		select {
		case raw := <-ch:
			t.Fatalf("BBM collision emitted post-eNB-only Reset signalling: %x", raw)
		default:
		}
		ue.Lock()
		defer ue.Unlock()
		if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" ||
			ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
			t.Fatalf("eNB-only old Reset did not converge retained idle: emm=%s ecm=%s remote=%q enb=%d generation=%d",
				ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
		}
	})

	t.Run("mme-only-ambiguous", func(t *testing.T) {
		srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
		resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
			HasMMEUEID: true, MMEUEID: mmeID,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		srv.handleReset(addr, &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
			{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
			{ID: pdu.IEResetType, Value: resetValue},
		})
		ack, err := pdu.Decode(mustReceiveReplacementTest(t, ch, "MME-only Reset Acknowledge"))
		if err != nil || ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
			t.Fatalf("MME-only Reset PDU got %+v err=%v", ack, err)
		}
		select {
		case raw := <-ch:
			t.Fatalf("ambiguous MME-only Reset emitted post-ACK PDU: %x", raw)
		default:
		}
		if tx := srv.replacementForUE(ue); tx != nil {
			t.Fatalf("ambiguous MME-only Reset left replacement owner after Ack: %+v", tx)
		}
		ue.Lock()
		defer ue.Unlock()
		if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.S1AssociationEpoch != 0 ||
			ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 || ue.S1BindingState != uecontext.S1BindingReleased {
			t.Fatalf("ambiguous MME-only Reset did not terminally retire old binding: ecm=%s remote=%q epoch=%d enb=%d generation=%d state=%s",
				ue.ECMState, ue.ENBGlobalID, ue.S1AssociationEpoch, ue.ENBS1APID, ue.S1BindingGeneration, ue.S1BindingState)
		}
	})
}

func TestS1ReplacementIncomingENBOnlyPartialResetCannotBeCommitted(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasENBUEID: true, ENBUEID: 28,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleReset("192.0.2.226:51388", &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	select {
	case raw := <-ch:
		msg, decodeErr := pdu.Decode(raw)
		if decodeErr != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
			t.Fatalf("incoming-only reset got msg=%+v err=%v, want Reset Acknowledge", msg, decodeErr)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("incoming-only partial reset produced no Reset Acknowledge")
	}

	// The incoming logical connection is now terminal, but that is not proof
	// that the retained old connection is terminal. Only the exact old pair may
	// open the barrier, and because the incoming side was reset it must fail
	// closed rather than emit ICS to eNB-ID 28.
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("replacement emitted PDU after incoming-only reset: %x", raw)
	default:
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("incoming-only reset left replacement transaction after exact old terminal")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("incoming-only reset did not fail closed: ecm=%s remote=%q enb=%d generation=%d",
			ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementDDNQueuesWakeAndPagesOnlyAfterProvenIdle(t *testing.T) {
	srv, ue, _, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	mock := srv.s11.(*replacementOwnedS11)
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Hour, MaxAttempts: 2, TransactionTimeout: time.Hour}
	ue.Lock()
	ue.LocalS11TEID = 0x11112222
	ue.SGWAddress = "192.0.2.9:2123"
	plmn, _ := ies.EncodePLMN("001", "01")
	ue.TAI = &emm.TAI{TAC: 77}
	copy(ue.TAI.PLMN[:], plmn)
	ue.ReachabilityState = "reachable"
	ue.Unlock()
	pagingCh := registerENBWithTAC(srv, "192.0.2.249:36412", 77)
	ebi := uint8(5)
	srv.HandleDownlinkDataNotification("192.0.2.9:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x11112222, SeqNum: 7, EBI: &ebi,
	})
	ue.Lock()
	wake := ue.DDNPaging
	firstWakeGeneration := uint64(0)
	if wake != nil {
		firstWakeGeneration = wake.Generation
	}
	ue.Unlock()
	// Model both an exact GTP retransmission and a later SGW request with a fresh
	// sequence. The MME accepts every request because the bounded BBM owner keeps
	// one immutable local wake through safe idle convergence.
	srv.HandleDownlinkDataNotification("192.0.2.9:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x11112222, SeqNum: 7, EBI: &ebi,
	})
	srv.HandleDownlinkDataNotification("192.0.2.9:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x11112222, SeqNum: 8, EBI: &ebi,
	})
	mock.mu.Lock()
	acks := append([]ddnAckCall(nil), mock.ackCalls...)
	mock.mu.Unlock()
	if len(acks) != 3 || acks[0].cause != gtpv2.CauseRequestAccepted ||
		acks[1].cause != gtpv2.CauseRequestAccepted ||
		acks[2].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDNs during replacement got %+v, want three accepted acknowledgements", acks)
	}
	ue.Lock()
	wake = ue.DDNPaging
	if wake == nil || wake.Generation != firstWakeGeneration || !wake.WakeDeferred ||
		wake.Status != uecontext.DDNPagingPending || len(wake.DedupKeys) != 2 || !wake.AckAccepted ||
		wake.LastAckCause != gtpv2.CauseRequestAccepted {
		ue.Unlock()
		t.Fatalf("replacement did not join deferred wake: %+v", wake)
	}
	ue.Unlock()
	select {
	case raw := <-pagingCh:
		t.Fatalf("DDN paged before old terminal proof: %x", raw)
	default:
	}

	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	pagingRaw := mustReceiveReplacementTest(t, pagingCh, "deferred post-idle page")
	paging, err := pdu.Decode(pagingRaw)
	if err != nil || paging.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("deferred wake got msg=%+v err=%v, want Paging", paging, err)
	}
	ue.Lock()
	if ue.DDNPaging != wake || wake.WakeDeferred || wake.Status != uecontext.DDNPagingPagingSent || wake.PagingAttemptCount != 1 {
		ue.Unlock()
		t.Fatalf("post-idle wake state got %+v", wake)
	}
	bindingGeneration := ue.S1BindingGeneration
	ue.Unlock()
	// Both an exact retransmission and a fresh request join the one already-
	// running local wake after the barrier clears; neither may repage.
	srv.HandleDownlinkDataNotification("192.0.2.9:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x11112222, SeqNum: 7, EBI: &ebi,
	})
	srv.HandleDownlinkDataNotification("192.0.2.9:2123", &gtpv2.DownlinkDataNotification{
		TEID: 0x11112222, SeqNum: 9, EBI: &ebi,
	})
	mock.mu.Lock()
	acks = append([]ddnAckCall(nil), mock.ackCalls...)
	mock.mu.Unlock()
	if len(acks) != 5 || acks[3].cause != gtpv2.CauseRequestAccepted ||
		acks[4].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("post-barrier exact/fresh SGW retries got %+v", acks)
	}
	select {
	case raw := <-pagingCh:
		t.Fatalf("joined SGW retry started duplicate paging: %x", raw)
	default:
	}
	ue.Lock()
	if ue.DDNPaging != wake || wake.Generation != firstWakeGeneration || !wake.AckAccepted || len(wake.DedupKeys) != 3 {
		ue.Unlock()
		t.Fatalf("post-barrier SGW retry did not preserve exact wake: %+v", wake)
	}
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, 99, bindingGeneration)
	srv.completeDDNPagingIfPending(ue, "post-bbm-service-request", []uint8{ebi})
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging != wake || wake.Status != uecontext.DDNPagingCompleted ||
		wake.FailureIndicationAttempted || wake.FailureIndicationSent {
		t.Fatalf("accepted BBM wake did not terminate exactly once without FI: %+v", wake)
	}
}

func TestS1ReplacementDDNAdoptsAcceptedWakeWithoutSecondOwner(t *testing.T) {
	srv, ue, _, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	mock := srv.s11.(*replacementOwnedS11)
	peer := "192.0.2.9:2123"
	ebi := uint8(5)
	original := &gtpv2.DownlinkDataNotification{TEID: 0x11112222, SeqNum: 0x2201, EBI: &ebi}

	wake := newOwnedTestDDNPagingTransaction(t, srv, ue, peer, peer, ue.SGWC_TEID, []uint8{ebi}, original)
	ue.Lock()
	wake.WakeDeferred = true
	wake.Status = uecontext.DDNPagingPending
	wake.AckAccepted = true
	ue.DDNPaging = wake
	wakeGeneration := wake.Generation
	ue.Unlock()

	// The exact transaction was accepted before BBM adopted its wake. Both its
	// retransmission and a fresh request remain accepted by the same bounded
	// delivery owner.
	srv.HandleDownlinkDataNotification(peer, original)
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: original.TEID, SeqNum: original.SeqNum + 1, EBI: &ebi,
	})
	mock.mu.Lock()
	acks := append([]ddnAckCall(nil), mock.ackCalls...)
	mock.mu.Unlock()
	if len(acks) != 2 || acks[0].cause != gtpv2.CauseRequestAccepted ||
		acks[1].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("pre-barrier exact/fresh DDN responses got %+v", acks)
	}
	ue.Lock()
	if ue.DDNPaging != wake || wake.Generation != wakeGeneration || !wake.WakeDeferred ||
		len(wake.DedupKeys) != 2 || !wake.AckAccepted {
		ue.Unlock()
		t.Fatalf("adopted accepted DDN owner changed: %+v", wake)
	}
	ue.Unlock()

	// Close the exact old tuple so test cleanup cannot leave a replacement or
	// timer owner behind. With no paging target this retained wake fails locally
	// and creates no FI beyond its already accepted pre-barrier obligation.
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
}

func TestS1ReplacementULCountDriftFailsClosedWithoutRewind(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	ue.Lock()
	ue.ULNASCount = security.NASCount(7)
	ue.Unlock()
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("UL COUNT drift emitted replacement ICS: %x", raw)
	default:
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("UL COUNT drift left transaction registered")
	}
	ue.Lock()
	defer ue.Unlock()
	if got := uint32(ue.ULNASCount); got != 7 {
		t.Fatalf("UL COUNT was rewound: got %d want 7", got)
	}
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.S1BindingGeneration != 60 {
		t.Fatalf("UL COUNT drift did not fail closed: ecm=%s remote=%q generation=%d", ue.ECMState, ue.ENBGlobalID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementExactOldTerminalConvergesIdleWithoutICSOrMBR(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("BBM terminal emitted replacement signalling: %x", raw)
	default:
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("exact old terminal left transaction registered")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" ||
		ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("exact old terminal did not converge retained idle: emm=%s ecm=%s remote=%q enb=%d generation=%d",
			ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementStoppedOldTerminalTimerCannotTeardownConvergedIdle(t *testing.T) {
	var scheduled []func()
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t, func(_ time.Duration, callback func()) *time.Timer {
		scheduled = append(scheduled, callback)
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	})
	if len(scheduled) < 2 {
		t.Fatalf("scheduled %d owners, want RABR then old-terminal", len(scheduled))
	}
	staleOldTerminalTimer := scheduled[len(scheduled)-1]
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	// A Timer.Stop does not join an already-runnable callback. Exercise the exact
	// stale production closure after terminal convergence; the immutable timer
	// generation must make it a no-op.
	staleOldTerminalTimer()
	if srv.replacementForUE(ue) != nil {
		t.Fatal("stale old-terminal timer resurrected transaction")
	}
	select {
	case raw := <-ch:
		t.Fatalf("stale old-terminal timer emitted S1 signalling: %x", raw)
	default:
	}
	select {
	case req := <-srv.s11.(*replacementOwnedS11).dsrCalls:
		t.Fatalf("stale old-terminal timer tore down retained S11: %+v", req)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 {
		t.Fatalf("stale timer corrupted converged idle: emm=%s ecm=%s remote=%q enb=%d",
			ue.EMMState, ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID)
	}
}

func TestBuildS1ReplacementRABRSessionsOwnsEveryPDNAndDedicatedMapping(t *testing.T) {
	ue := uecontext.NewContext(1)
	ue.LocalS11TEID = 0x11110000
	ue.PDNs["internet"] = &uecontext.PDNContext{
		APN: "internet", DefaultEBI: 5, LocalS11TEID: 0x11110000,
		SGWAddress: "192.0.2.5:2123", SGWC_TEID: 0x5005,
	}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: 0x11110000,
		SGWAddress: "192.0.2.6:2123", SGWC_TEID: 0x6006,
	}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{AssignedEBI: 7, LinkedEBI: 6}
	reserved := []BearerInfo{{EBI: 5}, {EBI: 6}, {EBI: 7}}

	sessions, err := buildS1ReplacementRABRSessionsLocked(ue, reserved)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("RABR session count got %d, want exactly two PDN owners", len(sessions))
	}
	if sessions[rabrSessionKey("192.0.2.5:2123", 0x5005)] == nil ||
		sessions[rabrSessionKey("192.0.2.6:2123", 0x6006)] == nil {
		t.Fatalf("RABR sessions missing exact PDN tunnels: %+v", sessions)
	}

	tests := []struct {
		name   string
		mutate func()
	}{
		{"missing-sgw-peer", func() { ue.PDNs["ims"].SGWAddress = "" }},
		{"shared-tunnel-conflicting-mme-teid", func() {
			ue.PDNs["ims"].SGWAddress = ue.PDNs["internet"].SGWAddress
			ue.PDNs["ims"].SGWC_TEID = ue.PDNs["internet"].SGWC_TEID
			ue.PDNs["ims"].LocalS11TEID++
		}},
		{"missing-dedicated-link", func() { ue.DedicatedBearers[7].LinkedEBI = 9 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			copyUE := uecontext.NewContext(1)
			copyUE.LocalS11TEID = 0x11110000
			for key, pdn := range ue.PDNs {
				clone := *pdn
				copyUE.PDNs[key] = &clone
			}
			cloneDedicated := *ue.DedicatedBearers[7]
			copyUE.DedicatedBearers[7] = &cloneDedicated
			original := ue
			ue = copyUE
			test.mutate()
			_, gotErr := buildS1ReplacementRABRSessionsLocked(ue, reserved)
			ue = original
			if gotErr == nil {
				t.Fatal("invalid RABR ownership metadata was accepted")
			}
		})
	}
}

func TestBuildS1ReplacementRABRSessionsGroupsLiveSharedTunnelAndSelectedIMS(t *testing.T) {
	ue := uecontext.NewContext(515)
	ue.LocalS11TEID = 3
	const peer = "127.0.0.3:2123"
	const sgwCTEID = 0x8b653b9f
	ue.DefaultEBI = 5
	ue.PDNs["internet"] = &uecontext.PDNContext{
		APN: "internet", DefaultEBI: 5, LocalS11TEID: 3,
		SGWAddress: peer, SGWC_TEID: sgwCTEID,
		SGWU_TEID: 0x5005, SGWU_IP: net.ParseIP("192.0.2.34").To4(), State: "active",
	}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: 3,
		SGWAddress: peer, SGWC_TEID: sgwCTEID,
		SGWU_TEID: 0x6006, SGWU_IP: net.ParseIP("192.0.2.35").To4(), State: "active",
	}
	rabr, err := buildS1ReplacementRABRSessionsLocked(ue, []BearerInfo{{EBI: 6}})
	if err != nil {
		t.Fatalf("live-shaped shared S11 tunnel rejected: %v", err)
	}
	if len(rabr) != 1 {
		t.Fatalf("shared S11 tunnel produced %d RABRs, want one", len(rabr))
	}
	session := rabr[rabrSessionKey(peer, sgwCTEID)]
	if session == nil || session.MMES11TEID != 3 || !bytes.Equal(session.DefaultEBIs, []uint8{5, 6}) {
		t.Fatalf("shared RABR membership got %+v, want MME TEID 3 and EBIs [5 6]", session)
	}

}

func TestS1ReplacementTerminalTeardownSendsOneDSRPerPDNOnSharedS11Session(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	srv.s11 = mock
	ue := srv.ueManager.Allocate()
	const peer = "127.0.0.3:2123"
	const sgwCTEID = 0x8b653b9f
	ue.Lock()
	ue.SetEMMState(emm.StateDeregisteredInitiated)
	ue.LocalS11TEID = 3
	ue.SGWAddress = peer
	ue.SGWC_TEID = sgwCTEID
	ue.DefaultEBI = 5
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, LocalS11TEID: 3, SGWAddress: peer, SGWC_TEID: sgwCTEID}
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, LocalS11TEID: 3, SGWAddress: peer, SGWC_TEID: sgwCTEID}
	rabr, err := buildS1ReplacementRABRSessionsLocked(ue, nil)
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	tx := &s1ReplacementTransaction{ID: 21, UE: ue, Old: s1AccessTuple{MMEID: mmeID}, RABRSessions: rabr}
	srv.sendS1ReplacementDeleteSessions(tx, nil)
	first := mustReceiveReplacementTest(t, mock.dsrCalls, "internet PDN DSR")
	second := mustReceiveReplacementTest(t, mock.dsrCalls, "IMS PDN DSR")
	if first.SGWC_TEID != sgwCTEID || first.LocalS11TEID != 3 || first.EBI != 5 ||
		second.SGWC_TEID != sgwCTEID || second.LocalS11TEID != 3 || second.EBI != 6 {
		t.Fatalf("per-PDN shared-session DSRs got %+v and %+v", first, second)
	}
	owners := pendingDeleteSessionsByEBIForTest(t, srv)
	if len(owners) != 2 || owners[5] == nil || owners[6] == nil || len(owners[5].PDNs) != 1 || len(owners[6].PDNs) != 1 {
		t.Fatal("replacement did not retain independent exact PDN owners")
	}
	select {
	case duplicate := <-mock.dsrCalls:
		t.Fatalf("shared S11 session emitted duplicate DSR: %+v", duplicate)
	default:
	}
	ue.Lock()
	for apn, pdn := range ue.PDNs {
		if pdn.SGWC_TEID != 0 {
			ue.Unlock()
			t.Fatalf("PDN %s retained SGW-C TEID after per-PDN teardown", apn)
		}
	}
	ue.Unlock()
	completeOwnedDSRForTest(t, srv, mmeID, first.EBI, nil)
	if _, exists := srv.ueManager.GetByMMEID(mmeID); !exists {
		t.Fatal("first PDN response removed UE before the IMS DSR completed")
	}
	ue.Lock()
	if ue.PDNs["internet"] != nil || ue.PDNs["ims"] == nil {
		ue.Unlock()
		t.Fatal("internet DSR response removed another PDN or retained its own")
	}
	ue.Unlock()
	completeOwnedDSRForTest(t, srv, mmeID, second.EBI, nil)
	if _, exists := srv.ueManager.GetByMMEID(mmeID); exists {
		t.Fatal("both accepted per-PDN DSRs did not terminalise detached UE")
	}
}

func TestS1ReplacementRABRDefersCause21PresentZeroReleaseUntilEveryExactResponse(t *testing.T) {
	srv := newTAUTestServer()
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.226:51388"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 0 // valid present zero from the captured active-TAU failure
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SubscriberAPNConfigs["ims"] = uecontext.SubscriberAPNConfig{ServiceSelection: "ims", PDNType: 1, QCI: 5, ARPPriority: 1, APNAMBRDown: 1, APNAMBRUp: 1}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: ue.LocalS11TEID,
		SGWAddress: "192.0.2.10:2123", SGWC_TEID: 0x6006,
		SGWU_TEID: 0x7006, SGWU_IP: net.ParseIP("198.51.100.6").To4(),
		NASAccepted: true, ERABEstablished: true, ModifyBearerAccepted: true, State: "active",
	}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 7, LinkedEBI: 6, QCI: 1, SGWS1UTEID: 0x7007,
		SGWS1UIP: net.ParseIP("198.51.100.7").To4(), NASAccepted: true, ERABEstablished: true, State: "active",
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 28, addr
	temp.Unlock()
	reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
		NASPDU: []byte{1, 2, 3}, Bearers: []BearerInfo{{EBI: 5}, {EBI: 6}, {EBI: 7}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved {
		t.Fatalf("reserve replacement: reserved=%v err=%v", reserved, err)
	}
	// Reservation containment is independent of the retained RABR barrier.
	// Consume and verify the lower-layer temporary release before asserting no
	// *old* Release Command can overtake the all-session RABR owner.
	tempMME := temp.MMEUES1APID
	tempRelease, err := pdu.Decode(mustReceiveReplacementTest(t, ch, "present-zero test temporary release"))
	if err != nil {
		t.Fatal(err)
	}
	gotTempMME, gotTempENB := decodeUES1APIDsFromReleaseCommand(t, tempRelease)
	if gotTempMME != tempMME || gotTempENB != 28 {
		t.Fatalf("temporary release IDs=(%d,%d), want (%d,28)", gotTempMME, gotTempENB, tempMME)
	}
	t.Cleanup(func() {
		srv.s1ReplacementMu.Lock()
		if tx := srv.s1Replacements[ue]; tx != nil {
			if tx.Timer != nil {
				tx.Timer.Stop()
			}
			delete(srv.s1Replacements, ue)
		}
		srv.s1ReplacementMu.Unlock()
	})
	first := mustReceiveReplacementTest(t, mock.rabrCalls, "first owned RABR")
	second := mustReceiveReplacementTest(t, mock.rabrCalls, "second owned RABR")
	if first.req.SGWC_TEID == second.req.SGWC_TEID {
		t.Fatal("multi-PDN RABRs did not retain unique tunnel ownership")
	}

	// Captured production ordering: old cause-21 request arrives while one PDN
	// RABR is still outstanding. It must be joined, not answered yet.
	srv.handleUEContextReleaseRequest(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 21)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("Release Command overtook RABR barrier: %x", raw)
	default:
	}
	if srv.noteS1ReplacementOldTerminal(s1AccessTuple{Remote: addr, MMEID: mmeID, HasMMEID: true}, "missing-enb-id", false) {
		t.Fatal("missing eNB ID matched present-zero old tuple")
	}
	if srv.noteS1ReplacementOldTerminal(s1AccessTuple{Remote: addr, MMEID: mmeID, HasMMEID: true, ENBID: 1, HasENBID: true}, "wrong-enb-id", false) {
		t.Fatal("wrong eNB ID matched present-zero old tuple")
	}
	mock.completeRABR(first, gtpv2.CauseRequestAccepted, first.req.MMES11TEID, nil)
	select {
	case raw := <-ch:
		t.Fatalf("partial RABR set opened release barrier: %x", raw)
	default:
	}

	wrong := second
	wrong.seq++
	mock.completeRABR(wrong, gtpv2.CauseRequestAccepted, wrong.req.MMES11TEID, nil)
	select {
	case raw := <-ch:
		t.Fatalf("wrong-sequence RABR opened release barrier: %x", raw)
	default:
	}
	mock.completeRABR(second, gtpv2.CauseRequestAccepted, second.req.MMES11TEID, nil)
	select {
	case raw := <-ch:
		msg, decodeErr := pdu.Decode(raw)
		if decodeErr != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("post-RABR PDU got %+v err=%v", msg, decodeErr)
		}
		gotMME, gotENB := decodeUES1APIDsFromReleaseCommand(t, msg)
		if gotMME != mmeID || gotENB != 0 {
			t.Fatalf("Release Command IDs=(%d,%d), want present-zero (%d,0)", gotMME, gotENB, mmeID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("all exact RABRs did not release old connection")
	}
}

func TestS1ReplacementOwnerTimersArmOnlyAfterOwnedS11DispatchReturns(t *testing.T) {
	newTimerHook := func(scheduled chan<- struct{}) func(time.Duration, func()) *time.Timer {
		return func(_ time.Duration, _ func()) *time.Timer {
			scheduled <- struct{}{}
			timer := time.NewTimer(time.Hour)
			timer.Stop()
			return timer
		}
	}
	const addr = "192.0.2.226:51388"

	t.Run("rabr", func(t *testing.T) {
		srv := newTAUTestServer()
		_ = setupSendCapture(srv, addr)
		scheduled := make(chan struct{}, 4)
		srv.s1ReplacementAfterFunc = newTimerHook(scheduled)
		mock := newReplacementOwnedS11(srv)
		mock.autoRABR = false
		registered := make(chan struct{})
		resume := make(chan struct{})
		mock.afterRABRRegister = func() { close(registered); <-resume }
		srv.s11 = mock
		ue, _, _ := makeRegisteredIdleUE(srv, addr)
		configureReplacementPDN(t, srv, ue)
		ue.Lock()
		ue.SetECMState(emm.ECMConnected)
		ue.ENBS1APID = 26
		ue.S1BindingGeneration = 59
		ue.S1BindingState = uecontext.S1BindingActive
		ue.Unlock()
		temp := srv.ueManager.Allocate()
		temp.Lock()
		temp.ENBS1APID, temp.ENBGlobalID = 28, addr
		temp.Unlock()
		done := make(chan error, 1)
		go func() {
			_, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
				Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
				NASPDU: []byte{1}, Bearers: []BearerInfo{{EBI: 5}},
				Authentication: replacementAuthenticationSnapshotForTest(ue),
			}, srv.log)
			done <- err
		}()
		mustReceiveReplacementTest(t, registered, "RABR sequence registration")
		select {
		case <-scheduled:
			t.Fatal("RABR owner timer armed between sequence registration and send return")
		default:
		}
		close(resume)
		_ = mustReceiveReplacementTest(t, mock.rabrCalls, "owned RABR dispatch")
		if err := mustReceiveReplacementTest(t, done, "RABR reservation completion"); err != nil {
			t.Fatal(err)
		}
		mustReceiveReplacementTest(t, scheduled, "post-dispatch RABR owner timer")
		srv.abortS1ReplacementsForAssociation(addr, "test-cleanup")
	})

}

func TestS1ReplacementStoppedTimerAndLateS11CallbacksCannotMutateReusedOwner(t *testing.T) {
	srv := newTAUTestServer()
	var scheduled []func()
	srv.s1ReplacementAfterFunc = func(_ time.Duration, callback func()) *time.Timer {
		scheduled = append(scheduled, callback)
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	}
	mock := newReplacementOwnedS11(srv)
	mock.autoRABR = false
	srv.s11 = mock
	const addr = "192.0.2.226:51388"
	_ = setupSendCapture(srv, addr)
	ue, _, _ := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 28, addr
	temp.Unlock()
	reserved, _, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure: s1ReplacementServiceRequest, UE: ue, TempUE: temp,
		NASPDU: []byte{1}, Bearers: []BearerInfo{{EBI: 5}},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err != nil || !reserved {
		t.Fatalf("first reservation: reserved=%v err=%v", reserved, err)
	}
	oldCall := mustReceiveReplacementTest(t, mock.rabrCalls, "first-generation RABR")
	tx1 := srv.replacementForUE(ue)
	if tx1 == nil || len(scheduled) == 0 {
		t.Fatalf("first owner missing tx=%+v scheduled=%d", tx1, len(scheduled))
	}
	stoppedCallback := scheduled[len(scheduled)-1]
	key := rabrSessionKey(oldCall.req.SGWAddress, oldCall.req.SGWC_TEID)
	tx2Session := &s1ReplacementRABRSession{
		Key: key, APN: oldCall.req.APN, DefaultEBI: oldCall.req.DefaultEBI,
		MMES11TEID: oldCall.req.MMES11TEID, SGWS11TEID: oldCall.req.SGWC_TEID,
		SGWS11Addr: oldCall.req.SGWAddress, Sequence: oldCall.seq + 100,
		Sent: true, Result: s1ReplacementS11Pending,
	}
	tx2 := &s1ReplacementTransaction{
		ID: tx1.ID + 1, Phase: s1ReplacementWaitingRABR, UE: ue,
		Old: tx1.Old, Incoming: tx1.Incoming,
		RABRTransactionID: fmt.Sprintf("%srabr/%d/g%d", s1ReplacementCorrelationPrefix, tx1.ID+1, tx1.Old.Generation),
		RABRSessions:      map[string]*s1ReplacementRABRSession{key: tx2Session},
	}
	srv.s1ReplacementMu.Lock()
	if tx1.Timer != nil {
		tx1.Timer.Stop() // Stop does not join an already-runnable callback.
	}
	srv.s1Replacements[ue] = tx2
	srv.s1ReplacementMu.Unlock()

	stoppedCallback()
	mock.completeRABR(oldCall, gtpv2.CauseRequestAccepted, oldCall.req.MMES11TEID, nil)
	if got := srv.replacementForUE(ue); got != tx2 || tx2Session.Result != s1ReplacementS11Pending {
		t.Fatalf("stopped timer/late RABR mutated reused owner: got=%+v session=%+v", got, tx2Session)
	}

	srv.s1ReplacementMu.Lock()
	delete(srv.s1Replacements, ue)
	srv.s1ReplacementMu.Unlock()
}

func TestS1ReplacementPresentZeroENBIDKeepsPrecommitAndPostcommitMMEIDsSeparate(t *testing.T) {
	const addr = "192.0.2.226:51388"
	setup := func(t *testing.T, localRABRErr error) (*Server, *uecontext.Context, chan []byte, uint32, uint32, uint8, uint32) {
		t.Helper()
		srv := newTAUTestServer()
		mock := newReplacementOwnedS11(srv)
		mock.localRABRErr = localRABRErr
		srv.s11 = mock
		ch := setupSendCapture(srv, addr)
		for nextID := uint32(1); nextID < 531; nextID++ {
			srv.ueManager.Allocate()
		}
		ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
		configureReplacementPDN(t, srv, ue)
		ue.Lock()
		ue.SetECMState(emm.ECMConnected)
		ue.ENBS1APID = 31
		ue.S1BindingGeneration = 60
		ue.S1BindingState = uecontext.S1BindingActive
		oldMME := ue.MMEUES1APID
		ue.Unlock()
		if oldMME != 531 {
			t.Fatalf("live-shaped old MME ID got %d, want 531", oldMME)
		}
		for nextID := oldMME + 1; nextID < 644; nextID++ {
			srv.ueManager.Allocate()
		}
		temp := srv.ueManager.Allocate()
		temp.Lock()
		tempMME := temp.MMEUES1APID
		temp.ENBS1APID = 0 // present zero is a valid wire ID, not absence
		temp.ENBGlobalID = addr
		temp.Unlock()
		if tempMME != 644 {
			t.Fatalf("live-shaped temporary MME ID got %d, want 644", tempMME)
		}
		srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
		t.Cleanup(func() { srv.abortS1ReplacementsForAssociation(addr, "test-cleanup") })
		return srv, ue, ch, oldMME, tempMME, mmec, mtmsi
	}

	t.Run("pre-release-failure-never-mixes-old-mme-with-new-zero-enb", func(t *testing.T) {
		srv, ue, ch, oldMME, tempMME, _, _ := setup(t, errors.New("injected pre-wire RABR failure"))
		for index := 0; index < 3; index++ {
			raw := mustReceiveReplacementTest(t, ch, "failure containment/teardown PDU")
			msg, err := pdu.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			var mmeID, enbID uint32
			if msg.ProcedureCode == pdu.ProcUEContextRelease {
				mmeID, enbID = decodeUES1APIDsFromReleaseCommand(t, msg)
			} else {
				mmeID, enbID, _ = decodeAssociatedS1APIDsForReplacementTest(t, raw)
			}
			if mmeID == oldMME && enbID == 0 {
				t.Fatalf("PDU %d emitted forbidden authoritative-old/new tuple (%d,0)", index, oldMME)
			}
			if !((mmeID == tempMME && enbID == 0) || (mmeID == oldMME && enbID == 31)) {
				t.Fatalf("PDU %d used unowned tuple (%d,%d)", index, mmeID, enbID)
			}
		}
		if srv.replacementForUE(ue) != nil {
			t.Fatal("pre-wire RABR failure left replacement barrier")
		}
		ue.Lock()
		if ue.MMEUES1APID != oldMME || ue.ENBS1APID != 0 || ue.ENBGlobalID != "" ||
			ue.EMMState != emm.StateDeregisteredInitiated || ue.S1BindingState != uecontext.S1BindingReleased {
			ue.Unlock()
			t.Fatalf("RABR failure did not force clean-attach teardown: mme=%d enb=%d remote=%q emm=%s state=%s",
				ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID, ue.EMMState, ue.S1BindingState)
		}
		ue.Unlock()
		_ = mustReceiveReplacementTest(t, srv.s11.(*replacementOwnedS11).dsrCalls, "RABR failure owned DSR")
	})

	t.Run("successful-terminal-idles-retained-context-without-mixed-pair", func(t *testing.T) {
		srv, ue, ch, oldMME, tempMME, _, _ := setup(t, nil)
		for index := 0; index < 1; index++ {
			raw := mustReceiveReplacementTest(t, ch, "present-zero temporary containment")
			msg, err := pdu.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			var mmeID, enbID uint32
			if msg.ProcedureCode == pdu.ProcUEContextRelease {
				mmeID, enbID = decodeUES1APIDsFromReleaseCommand(t, msg)
			} else {
				mmeID, enbID, _ = decodeAssociatedS1APIDsForReplacementTest(t, raw)
			}
			if mmeID != tempMME || enbID != 0 {
				t.Fatalf("temporary containment %d used IDs=(%d,%d), want (%d,0)", index, mmeID, enbID, tempMME)
			}
		}
		releaseRaw := mustReceiveReplacementTest(t, ch, "old exact Release Command")
		release, err := pdu.Decode(releaseRaw)
		if err != nil {
			t.Fatal(err)
		}
		releaseMME, releaseENB := decodeUES1APIDsFromReleaseCommand(t, release)
		if releaseMME != oldMME || releaseENB != 31 {
			t.Fatalf("old release IDs=(%d,%d), want (%d,31)", releaseMME, releaseENB, oldMME)
		}
		srv.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(oldMME)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(31)},
		})
		select {
		case raw := <-ch:
			t.Fatalf("BBM terminal emitted post-terminal S1 packet (would risk mixed tuple): %x", raw)
		default:
		}
		ue.Lock()
		defer ue.Unlock()
		if ue.MMEUES1APID != oldMME || ue.ENBS1APID != 0 || ue.ENBGlobalID != "" ||
			ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.S1BindingGeneration != 61 {
			t.Fatalf("successful BBM state got mme=%d enb=%d remote=%q emm=%s ecm=%s generation=%d; temp MME=%d",
				ue.MMEUES1APID, ue.ENBS1APID, ue.ENBGlobalID, ue.EMMState, ue.ECMState, ue.S1BindingGeneration, tempMME)
		}
	})
}

func TestLateOldReleaseRequestCannotRewriteWireENBIDToUnboundZero(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "192.0.2.226:51388"
	ch := setupSendCapture(srv, addr)
	ue, _, _ := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID = ""
	ue.ENBS1APID = 0
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.Unlock()

	srv.handleUEContextReleaseRequest(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(11)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 21)},
	})
	msg, err := pdu.Decode(mustReceiveReplacementTest(t, ch, "late-release Error Indication"))
	if err != nil || msg.ProcedureCode != pdu.ProcErrorIndication {
		t.Fatalf("late old Release Request got %+v err=%v, want Error Indication", msg, err)
	}
	select {
	case raw := <-ch:
		post, _ := pdu.Decode(raw)
		t.Fatalf("late old Release Request emitted extra procedure %+v", post)
	default:
	}
}

func TestS1ReplacementBBMIdlePagesAndAcceptsImmediateOrdinaryRetry(t *testing.T) {
	srv, ue, ch, mmeID, mmec, mtmsi := startObservedServiceRequestReplacement(t)
	mock := srv.s11.(*replacementOwnedS11)
	_ = mustReceiveReplacementTest(t, mock.rabrCalls, "initial pre-release RABR")
	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	if srv.replacementForUE(ue) != nil {
		t.Fatal("exact old terminal left BBM owner")
	}
	select {
	case raw := <-ch:
		t.Fatalf("BBM terminal emitted collision ICS: %x", raw)
	default:
	}

	ue.Lock()
	plmn, _ := ies.EncodePLMN("001", "01")
	ue.TAI = &emm.TAI{TAC: 42}
	copy(ue.TAI.PLMN[:], plmn)
	ue.ReachabilityState = "reachable"
	pdn := ue.PDNs["internet"]
	if uint32(ue.ULNASCount) != 0 {
		ue.Unlock()
		t.Fatalf("lower-layer collision release consumed UL NAS COUNT: %d", ue.ULNASCount)
	}
	ue.Unlock()
	srv.pagingCfg = config.PagingConfig{DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: 32 * time.Second}
	pagingCh := registerENBWithTAC(srv, "192.0.2.227:36412", 42)
	ebi := pdn.DefaultEBI
	srv.HandleDownlinkDataNotification(pdn.SGWAddress, &gtpv2.DownlinkDataNotification{
		TEID: pdn.LocalS11TEID, SeqNum: 91, EBI: &ebi,
	})
	paging := mustReceiveReplacementTest(t, pagingCh, "post-BBM DDN paging")
	msg, err := pdu.Decode(paging)
	if err != nil || msg.ProcedureCode != pdu.ProcPaging {
		t.Fatalf("post-BBM DDN PDU got %+v err=%v, want Paging", msg, err)
	}
	mock.mu.Lock()
	if len(mock.ackCalls) == 0 || mock.ackCalls[len(mock.ackCalls)-1].cause != gtpv2.CauseRequestAccepted {
		got := append([]ddnAckCall(nil), mock.ackCalls...)
		mock.mu.Unlock()
		t.Fatalf("post-BBM DDN Ack got %+v", got)
	}
	mock.mu.Unlock()

	// Because the collision was released below NAS (no SERVICE REJECT), the same
	// authenticated COUNT can immediately retry through the ordinary idle path.
	retry := srv.ueManager.Allocate()
	retry.Lock()
	retry.ENBS1APID = 30
	retry.ENBGlobalID = "192.0.2.226:51388"
	retry.Unlock()
	srv.handleServiceRequest(retry, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	icsRaw := mustReceiveReplacementTest(t, ch, "ordinary retry ICS")
	icsMME, icsENB, ics := decodeAssociatedS1APIDsForReplacementTest(t, icsRaw)
	if ics.ProcedureCode != pdu.ProcInitialContextSetup || icsMME != mmeID || icsENB != 30 {
		t.Fatalf("ordinary retry got proc=%d IDs=(%d,%d), want ICS=(%d,30)", ics.ProcedureCode, icsMME, icsENB, mmeID)
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("ordinary retry re-entered collision owner")
	}
	ue.Lock()
	defer ue.Unlock()
	if uint32(ue.ULNASCount) != 1 || ue.ENBS1APID != 30 || ue.AttachStep != uecontext.AttachStepWaitingICSRespSR {
		t.Fatalf("ordinary retry state ul=%d enb=%d step=%d, want ul=1 enb=30 waiting-SR-ICS",
			ue.ULNASCount, ue.ENBS1APID, ue.AttachStep)
	}
}

func replacementAuthenticationSnapshotForTest(ue *uecontext.Context) s1ReplacementAuthenticationSnapshot {
	ue.Lock()
	defer ue.Unlock()
	return s1ReplacementAuthenticationSnapshot{
		Old: s1AccessTuple{
			Remote: ue.ENBGlobalID, AssociationEpoch: ue.S1AssociationEpoch,
			MMEID: ue.MMEUES1APID, ENBID: ue.ENBS1APID,
			HasMMEID: true, HasENBID: ue.ENBGlobalID != "", Generation: ue.S1BindingGeneration,
		},
		NASKSI: ue.NASKSI, IntAlg: ue.IntAlg, EncAlg: ue.EncAlg,
		KNASint: append([]byte(nil), ue.KNASint...), KNASenc: append([]byte(nil), ue.KNASenc...),
	}
}

func replacementTestUEIDs(t *testing.T, raw []byte) (mme uint32, hasMME bool, enb uint32, hasENB bool, procedure uint8) {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("decode replacement PDU: %v", err)
	}
	decodedIEs, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode replacement PDU IEs: %v", err)
	}
	for _, ie := range decodedIEs {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mme, err = ies.DecodeMMEUEApID(ie.Value)
			if err != nil {
				t.Fatalf("decode MME UE ID: %v", err)
			}
			hasMME = true
		case pdu.IEENBS1APID:
			enb, err = ies.DecodeENBUEApID(ie.Value)
			if err != nil {
				t.Fatalf("decode eNB UE ID: %v", err)
			}
			hasENB = true
		case pdu.IEUES1APIDs:
			mme, enb, err = ies.DecodeUES1APIDPair(ie.Value)
			if err != nil {
				t.Fatalf("decode UE S1AP ID pair: %v", err)
			}
			hasMME, hasENB = true, true
		}
	}
	return mme, hasMME, enb, hasENB, msg.ProcedureCode
}

func (w *replacementCaptureWriter) WriteContext(ctx context.Context, data []byte) error {
	if w.closed.Load() {
		return errors.New("association closed")
	}
	copyData := append([]byte(nil), data...)
	select {
	case w.writes <- copyData:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *replacementCaptureWriter) Close() error {
	w.closed.Store(true)
	return nil
}

func TestUEAssociatedMutationLeaseClosesReservationTOCTOU(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.233:36412"
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = remote
	ue.ENBS1APID = 31
	ue.S1BindingGeneration = 7
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterUEAssociatedOperationAdmitted = func(got *uecontext.Context) {
		if got != ue {
			return
		}
		close(admitted)
		<-resume
	}
	capability := []byte{0xaa, 0xbb, 0xcc}
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(31)},
		{ID: pdu.IEUERadioCapability, Criticality: aper.CriticalityIgnore, Value: ies.EncodeUERadioCapability(capability)},
	}
	done := make(chan struct{})
	go func() {
		srv.handleUECapabilityInfoIndication(remote, &pdu.PDU{}, ieList)
		close(done)
	}()
	<-admitted

	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBGlobalID = remote
	temp.ENBS1APID = 32
	temp.Unlock()
	reserved, duplicate, err := srv.reserveS1Replacement(s1ReplacementReservation{
		Procedure:      s1ReplacementServiceRequest,
		UE:             ue,
		TempUE:         temp,
		NASPDU:         []byte{1},
		Authentication: replacementAuthenticationSnapshotForTest(ue),
	}, srv.log)
	if err == nil || reserved || duplicate {
		t.Fatalf("reservation crossed admitted callback: reserved=%v duplicate=%v err=%v", reserved, duplicate, err)
	}
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("failed reservation published transaction: %+v", tx)
	}
	ue.Lock()
	if len(ue.UERadioCapability) != 0 || ue.S1AssociationOperations != 1 {
		ue.Unlock()
		t.Fatalf("callback barrier state capability=%x operations=%d", ue.UERadioCapability, ue.S1AssociationOperations)
	}
	ue.Unlock()

	close(resume)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("admitted callback did not finish")
	}
	ue.Lock()
	defer ue.Unlock()
	if !bytes.Equal(ue.UERadioCapability, capability) || ue.S1AssociationOperations != 0 {
		t.Fatalf("callback completion capability=%x operations=%d", ue.UERadioCapability, ue.S1AssociationOperations)
	}
	srv.ueManager.Remove(temp)
}

func TestAdmittedUEOperationDefersSelfRemovalUntilLifetimeRelease(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.229:36412"
	setupSendCapture(srv, remote)
	mock := &ddnMockS11{}
	srv.s11 = mock
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID = remote
	ue.ENBS1APID = 77
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	const (
		peer = "198.51.100.146:2123"
		teid = uint32(0x0a0b0c0d)
	)
	ebi := uint8(5)
	attachDDNPDN(t, srv, ue, peer, teid, ebi)

	admitted, release, ok := srv.beginUEAssociatedOperation(remote, nil, mmeID, 77)
	if !ok || admitted != ue {
		t.Fatal("exact UE-associated operation was not admitted")
	}
	if !srv.removeUEContext(ue) {
		t.Fatal("self-removal was not accepted")
	}
	if owner, present := srv.ueManager.GetByMMEID(mmeID); !present || owner != ue {
		t.Fatal("self-removal deleted Manager owner before operation lease release")
	}
	ue.Lock()
	pending, operations := ue.S1TerminalRemovalPending, ue.S1AssociationOperations
	ue.Unlock()
	if !pending || operations != 1 {
		t.Fatalf("deferred removal state pending=%v operations=%d, want true/1", pending, operations)
	}

	removeSeam := make(chan struct{})
	resumeRemove := make(chan struct{})
	srv.beforeTerminalManagerRemove = func(got *uecontext.Context) {
		if got != ue {
			return
		}
		close(removeSeam)
		<-resumeRemove
	}
	releaseDone := make(chan struct{})
	go func() {
		release()
		close(releaseDone)
	}()
	select {
	case <-removeSeam:
	case <-time.After(time.Second):
		t.Fatal("terminal operation did not reach lifetime-release/Manager.Remove seam")
	}
	if owner, present := srv.ueManager.GetByMMEID(mmeID); !present || owner != ue {
		t.Fatal("terminal owner was not indexed at pre-Remove seam")
	}
	if _, secondRelease, admitted := srv.beginUEAssociatedOperation(remote, nil, mmeID, 77); admitted {
		secondRelease()
		t.Fatal("second UE-associated operation crossed terminal-pending gate")
	}
	initialLifetime, ok := srv.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		t.Fatal("terminal-pending seam should precede Manager removal publication")
	}
	if srv.beginInitialUEOwnerOperation(ue, initialLifetime) {
		srv.finishInitialUEOwnerOperationWithLifetime(ue, initialLifetime)
		t.Fatal("InitialUE owner operation crossed terminal-pending gate")
	}
	initialLifetime.Release()
	resumeLifetime, ok := srv.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		t.Fatal("could not acquire resume lifetime at terminal seam")
	}
	if srv.beginResumeICSOperation(ue, ue.S1BindingGeneration, resumeLifetime) {
		srv.finishUEAssociationOperationWithLifetime(ue, resumeLifetime)
		t.Fatal("resume ICS crossed terminal-pending gate")
	}
	resumeLifetime.Release()
	srv.HandleDownlinkDataNotification(peer, &gtpv2.DownlinkDataNotification{
		TEID: teid, SeqNum: 0x12345, EBI: &ebi,
	})
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseSystemFailure ||
		mock.ackCalls[0].teid != 0x11112222 || mock.ackCalls[0].peer != peer || mock.ackCalls[0].seq != 0x12345 {
		t.Fatalf("terminal-pending DDN Ack got %+v, want one exact-TEID SystemFailure", mock.ackCalls)
	}
	ue.Lock()
	if ue.S1AssociationOperations != 0 || ue.S1DDNDispatchOperations != 0 || !ue.S1TerminalRemovalPending {
		state := fmt.Sprintf("assoc=%d ddn=%d terminal=%v", ue.S1AssociationOperations, ue.S1DDNDispatchOperations, ue.S1TerminalRemovalPending)
		ue.Unlock()
		t.Fatalf("terminal admission attempts changed gate state: %s", state)
	}
	ue.Unlock()
	close(resumeRemove)
	select {
	case <-releaseDone:
	case <-time.After(time.Second):
		t.Fatal("terminal Manager.Remove did not complete after seam release")
	}
	if _, present := srv.ueManager.GetByMMEID(mmeID); present {
		t.Fatal("deferred self-removal did not run after operation lease release")
	}
	ue.Lock()
	pending, operations = ue.S1TerminalRemovalPending, ue.S1AssociationOperations
	ue.Unlock()
	if !pending || operations != 0 {
		t.Fatalf("operation cleanup terminal_gate=%v operations=%d, want true/0 on retired context", pending, operations)
	}
}

func TestS1ReplacementPartialResetFailsClosedBeforeResetAcknowledge(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 26,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleReset("192.0.2.226:51388", &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	first := <-ch
	firstPDU, firstErr := pdu.Decode(first)
	if firstErr != nil || firstPDU.ProcedureCode != pdu.ProcReset || firstPDU.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("post-reset PDU got msg=%+v err=%v, want Reset Acknowledge", firstPDU, firstErr)
	}
	select {
	case raw := <-ch:
		t.Fatalf("break-before-make Reset emitted stale replacement PDU: %x", raw)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("partial Reset did not fail closed: ecm=%s remote=%q enb=%d generation=%d", ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementENBOnlyOldPartialResetFailsClosedBeforeAcknowledge(t *testing.T) {
	srv, ue, ch, _, _, _ := startObservedServiceRequestReplacement(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasENBUEID: true, ENBUEID: 26,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleReset("192.0.2.226:51388", &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	first := <-ch
	firstPDU, firstErr := pdu.Decode(first)
	if firstErr != nil || firstPDU.ProcedureCode != pdu.ProcReset || firstPDU.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("post-reset PDU got msg=%+v err=%v, want Reset Acknowledge", firstPDU, firstErr)
	}
	select {
	case raw := <-ch:
		t.Fatalf("break-before-make eNB-only Reset emitted stale replacement PDU: %x", raw)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("eNB-only old Reset did not fail closed: ecm=%s remote=%q enb=%d generation=%d", ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementMMEOnlyPartialResetFailsClosedAfterAcknowledge(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasMMEUEID: true, MMEUEID: mmeID,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleReset("192.0.2.226:51388", &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	select {
	case raw := <-ch:
		msg, decodeErr := pdu.Decode(raw)
		if decodeErr != nil || msg.ProcedureCode != pdu.ProcReset || msg.Type != pdu.PDUTypeSuccessfulOutcome {
			t.Fatalf("MME-only reset got msg=%+v err=%v, want Reset Acknowledge", msg, decodeErr)
		}
	case <-time.After(time.Second):
		t.Fatal("MME-only Reset produced no Reset Acknowledge")
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("ambiguous MME-only Reset left replacement transaction alive")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.S1BindingGeneration != 60 {
		t.Fatalf("ambiguous MME-only Reset did not fail closed: ecm=%s remote=%q generation=%d",
			ue.ECMState, ue.ENBGlobalID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementCommitCannotResurrectAfterAssociationAbort(t *testing.T) {
	srv, ue, ch, _, _, _ := startObservedServiceRequestReplacement(t)
	tx := srv.replacementForUE(ue)
	if tx == nil {
		t.Fatal("replacement transaction absent")
	}
	// Deterministic version of: old terminal claims commit, association abort
	// wins before commit acquires ownership, delayed commit resumes afterward.
	srv.s1ReplacementMu.Lock()
	if tx.Timer != nil {
		tx.Timer.Stop()
	}
	tx.Phase = s1ReplacementCommitting
	srv.s1ReplacementMu.Unlock()
	srv.abortS1ReplacementsForAssociation("192.0.2.226:51388", "deterministic-association-abort")
	srv.completeS1ReplacementBreakBeforeMake(tx, "delayed-release-complete")

	select {
	case raw := <-ch:
		t.Fatalf("delayed commit emitted PDU after association abort: %x", raw)
	default:
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("association abort left replacement transaction")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("association abort race resurrected binding: ecm=%s remote=%q enb=%d generation=%d",
			ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}

func TestS1ReplacementPartialICSDoesNotReuseOldBearerEndpoints(t *testing.T) {
	srv := newTAUTestServer()
	trackingS11 := &replacementOwnedMBRCaptureS11{
		replacementOwnedS11: newReplacementOwnedS11(srv),
		mbrCalls:            make(chan *gtpv2.ModifyBearerRequest, 4),
	}
	srv.s11 = trackingS11
	const addr = "192.0.2.226:51388"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	configureReplacementPDN(t, srv, ue)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 26
	ue.S1BindingGeneration = 59
	ue.S1BindingState = uecontext.S1BindingActive
	ue.ENBU_TEID = 0x26000005
	ue.ENBU_IP = net.ParseIP("192.0.2.26").To4()
	ue.PDNs["internet"].ENBU_TEID = ue.ENBU_TEID
	ue.PDNs["internet"].ENBU_IP = append(net.IP(nil), ue.ENBU_IP...)
	imsPDN := &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, SGWAddress: "192.0.2.9:2123", SGWC_TEID: 0x1006,
		LocalS11TEID: 0x11112223,
		SGWU_TEID:    0x2006, SGWU_IP: net.ParseIP("198.51.100.6").To4(),
		ENBU_TEID: 0x26000006, ENBU_IP: net.ParseIP("192.0.2.26").To4(),
		NASAccepted: true, ERABEstablished: true, ModifyBearerAccepted: true, State: "active",
		LastSuccessfulS11Procedure: "modify-bearer-response",
	}
	installErr := srv.installS11PDNLocked(ue, imsPDN.APN, imsPDN)
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI: 7, LinkedEBI: 6, QCI: 1, SGWS1UTEID: 0x2007,
		SGWS1UIP: net.ParseIP("198.51.100.7").To4(), ENBS1UTEID: 0x26000007,
		ENBS1UIP: net.ParseIP("192.0.2.26").To4(), NASAccepted: true, ERABEstablished: true, State: "active",
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	if installErr != nil {
		t.Fatalf("publish IMS replacement-test S11 session: %v", installErr)
	}

	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID, temp.ENBGlobalID = 28, addr
	tempID := temp.MMEUES1APID
	temp.Unlock()
	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	tempRelease := mustReceiveReplacementTest(t, ch, "temporary-tuple release")
	tempReleasePDU, err := pdu.Decode(tempRelease)
	if err != nil {
		t.Fatal(err)
	}
	tempReleaseMME, tempReleaseENB := decodeUES1APIDsFromReleaseCommand(t, tempReleasePDU)
	if tempReleasePDU.ProcedureCode != pdu.ProcUEContextRelease || tempReleaseMME != tempID || tempReleaseENB != 28 {
		t.Fatalf("temporary release got proc=%d IDs=(%d,%d), want Release (%d,28)",
			tempReleasePDU.ProcedureCode, tempReleaseMME, tempReleaseENB, tempID)
	}
	oldRelease := mustReceiveReplacementTest(t, ch, "post-RABR old-tuple release")
	oldReleasePDU, err := pdu.Decode(oldRelease)
	if err != nil {
		t.Fatal(err)
	}
	oldReleaseMME, oldReleaseENB := decodeUES1APIDsFromReleaseCommand(t, oldReleasePDU)
	if oldReleasePDU.ProcedureCode != pdu.ProcUEContextRelease || oldReleaseMME != mmeID || oldReleaseENB != 26 {
		t.Fatalf("old release got proc=%d IDs=(%d,%d), want Release (%d,26)",
			oldReleasePDU.ProcedureCode, oldReleaseMME, oldReleaseENB, mmeID)
	}
	srv.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	if tx := srv.replacementForUE(ue); tx != nil {
		t.Fatalf("exact old terminal left BBM transaction: %+v", tx)
	}

	// BBM deliberately leaves the retained UE idle; the released InitialUE may
	// immediately retry the same authenticated NAS COUNT through the ordinary
	// idle Service Request path, which is the owner of the new ICS response.
	retry := srv.ueManager.Allocate()
	retry.Lock()
	retry.ENBS1APID, retry.ENBGlobalID = 28, addr
	retry.Unlock()
	srv.handleServiceRequest(retry, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	icsRaw := mustReceiveReplacementTest(t, ch, "ordinary retry ICS")
	icsMME, icsENB, icsPDU := decodeAssociatedS1APIDsForReplacementTest(t, icsRaw)
	if icsPDU.ProcedureCode != pdu.ProcInitialContextSetup || icsMME != mmeID || icsENB != 28 {
		t.Fatalf("ordinary retry got proc=%d IDs=(%d,%d), want ICS=(%d,28)",
			icsPDU.ProcedureCode, icsMME, icsENB, mmeID)
	}

	setupList := encodeICSResponseSetupListForTest([]ERABSetupSuccess{{
		EBI: 5, ENBS1UAddr: net.ParseIP("192.0.2.28").To4(), ENBS1UTEID: 0x28000005,
	}})
	srv.handleInitialContextSetupResponse(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(28)},
		{ID: pdu.IEERABSetupListCtxtSURes, Value: setupList},
	})
	select {
	case req := <-trackingS11.mbrCalls:
		if len(req.Bearers) != 1 || req.Bearers[0].EBI != 5 || req.Bearers[0].ENBU_TEID != 0x28000005 {
			t.Fatalf("partial ICS MBR contained stale bearer endpoint: %+v", req.Bearers)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("freshly confirmed default bearer did not produce MBR")
	}
	select {
	case req := <-trackingS11.mbrCalls:
		t.Fatalf("partial ICS emitted extra stale MBR: %+v", req)
	default:
	}
	ue.Lock()
	defer ue.Unlock()
	if pdn := ue.PDNs["ims"]; pdn.ENBU_TEID != 0 || len(pdn.ENBU_IP) != 0 || pdn.ERABEstablished {
		t.Fatalf("old IMS access endpoint survived replacement: %+v", pdn)
	}
	if bearer := ue.DedicatedBearers[7]; bearer.ENBS1UTEID != 0 || len(bearer.ENBS1UIP) != 0 || bearer.ERABEstablished {
		t.Fatalf("old dedicated access endpoint survived replacement: %+v", bearer)
	}
}

func TestS1ReplacementIncomingICSErrorFailsClosed(t *testing.T) {
	srv, ue, ch, mmeID, _, _ := startObservedServiceRequestReplacement(t)
	tx := srv.replacementForUE(ue)
	if tx == nil {
		t.Fatal("replacement transaction absent")
	}
	incoming := tx.InitialIncoming
	srv.handleErrorIndication("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(incoming.MMEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(incoming.ENBID)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownMMEUES1APID)},
	})
	srv.s1ReplacementMu.Lock()
	incomingTerminal := tx.IncomingTerminalObserved
	srv.s1ReplacementMu.Unlock()
	if !incomingTerminal {
		t.Fatal("incoming unknown-ID Error Indication was not correlated to the immutable temporary tuple")
	}

	srv.handleUEContextReleaseComplete("192.0.2.226:51388", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(26)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("break-before-make terminal emitted stale replacement PDU: %x", raw)
	default:
	}
	if srv.replacementForUE(ue) != nil {
		t.Fatal("incoming ICS Error Indication left transaction registered")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ECMState != emm.ECMIdle || ue.ENBGlobalID != "" || ue.ENBS1APID != 0 || ue.S1BindingGeneration != 60 {
		t.Fatalf("incoming ICS Error did not fail closed: ecm=%s remote=%q enb=%d generation=%d",
			ue.ECMState, ue.ENBGlobalID, ue.ENBS1APID, ue.S1BindingGeneration)
	}
}
