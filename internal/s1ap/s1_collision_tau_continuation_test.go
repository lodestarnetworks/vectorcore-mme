// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// This reproduces the S25's inactive InitialUE TAU arriving before the old
// connected S1 association has retired. Internet and IMS share one S11 session.
type inactiveTAUCollisionFixture struct {
	srv      *Server
	ue       *uecontext.Context
	temp     *uecontext.Context
	s11      *replacementOwnedS11
	writes   chan []byte
	remote   string
	epoch    uint64
	oldMMEID uint32
	tempID   uint32
	key      []byte
	request  []byte
	rabr     replacementOwnedRABRCall
}

func beginInactiveTAUCollisionForTest(t *testing.T, associationEpoch ...uint64) *inactiveTAUCollisionFixture {
	t.Helper()
	f := &inactiveTAUCollisionFixture{srv: newTAUTestServer(), remote: "192.0.2.226:51388", key: bytes.Repeat([]byte{0x6d}, 16)}
	f.s11 = newReplacementOwnedS11(f.srv)
	f.s11.autoRABR = false
	f.srv.s11 = f.s11
	f.writes = setupSendCapture(f.srv, f.remote)
	if len(associationEpoch) != 0 {
		f.epoch = associationEpoch[0]
		writer := &replacementCaptureWriter{writes: make(chan []byte, 16)}
		if !f.srv.installAssociationTransport(f.remote, f.epoch, nil, writer) {
			t.Fatal("failed to install exact collision test association")
		}
		f.srv.enbs.Store(f.remote, &ENBContext{RemoteAddr: f.remote, AssociationEpoch: f.epoch, SetupComplete: true})
		f.writes = writer.writes
	}
	f.srv.s1ReplacementAfterFunc = func(_ time.Duration, _ func()) *time.Timer {
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	}
	f.ue, _, _ = makeRegisteredIdleUE(f.srv, f.remote)
	configureReplacementPDN(t, f.srv, f.ue)
	f.ue.Lock()
	f.ue.SetECMState(emm.ECMConnected)
	f.ue.ENBS1APID = 0 // present zero must not match an absent identifier
	f.ue.S1AssociationEpoch = f.epoch
	f.ue.S1BindingGeneration = 59
	f.ue.S1BindingState = uecontext.S1BindingActive
	f.ue.IntAlg, f.ue.EncAlg, f.ue.NASKSI = security.AlgIDEIA2, security.AlgIDEEA0, 3
	f.ue.KNASint = append([]byte(nil), f.key...)
	f.ue.ULNASCount, f.ue.DLNASCount = 10, 20
	f.ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, LocalS11TEID: f.ue.LocalS11TEID,
		SGWAddress: f.ue.SGWAddress, SGWC_TEID: f.ue.SGWC_TEID,
		SGWU_TEID: 0x6006, SGWU_IP: net.ParseIP("198.51.100.158").To4(),
		NASAccepted: true, ERABEstablished: true, ModifyBearerAccepted: true,
		State: "active", LastSuccessfulS11Procedure: "modify-bearer-response",
	}
	f.oldMMEID = f.ue.MMEUES1APID
	guti := *f.ue.GUTI
	f.ue.Unlock()
	f.temp = f.srv.ueManager.Allocate()
	f.temp.Lock()
	f.temp.ENBS1APID, f.temp.ENBGlobalID = 28, f.remote
	f.temp.S1AssociationEpoch = f.epoch
	f.tempID = f.temp.MMEUES1APID
	f.temp.Unlock()
	t.Cleanup(func() { f.srv.abortS1ReplacementsForAssociation(f.remote, "test-cleanup") })

	plain := buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypePeriodic, false, &guti)
	plain[2] = (3 << 4) | (plain[2] & 0x0f)
	// The production encoder is downlink-oriented. This helper computes a real
	// EIA2 uplink MAC, so the test exercises authentication rather than EIA0.
	f.request = minimalIntegrityOnlyPDU(f.key, security.AlgIDEIA2, 11, plain)
	f.srv.handleIdleTAUMessage(f.temp, nil, f.request)
	f.rabr = mustReceiveReplacementTest(t, f.s11.rabrCalls, "inactive TAU collision RABR")
	return f
}

func (f *inactiveTAUCollisionFixture) assertWaiting(t *testing.T, stage string) {
	t.Helper()
	select {
	case raw := <-f.writes:
		msg, err := pdu.Decode(raw)
		t.Fatalf("%s: incoming TAU must survive without release/Accept before the exact old terminal; got PDU=%+v err=%v", stage, msg, err)
	default:
	}
	if got, ok := f.srv.ueManager.GetByMMEID(f.tempID); !ok || got != f.temp {
		t.Fatalf("%s: incoming context retired before TAU continuation", stage)
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.MMEUES1APID != f.oldMMEID || f.ue.ENBS1APID != 0 || f.ue.S1BindingGeneration != 59 || f.ue.ULNASCount != 10 {
		t.Fatalf("%s: retained binding/count reused before old terminal: mme=%d enb=%d generation=%d ul=%d", stage,
			f.ue.MMEUES1APID, f.ue.ENBS1APID, f.ue.S1BindingGeneration, f.ue.ULNASCount)
	}
}

func (f *inactiveTAUCollisionFixture) acceptRABR(t *testing.T) {
	t.Helper()
	f.s11.completeRABR(f.rabr, gtpv2.CauseRequestAccepted, f.rabr.req.MMES11TEID, nil)
	raw := mustReceiveReplacementTest(t, f.writes, "old tuple release after accepted RABR")
	msg, err := pdu.Decode(raw)
	if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("post-RABR PDU=%+v err=%v, want old Release Command", msg, err)
	}
	mmeID, enbID := decodeUES1APIDsFromReleaseCommand(t, msg)
	if mmeID != f.oldMMEID || enbID != 0 {
		t.Fatalf("released tuple=(%d,%d), want old (%d,0); incoming must stay live", mmeID, enbID, f.oldMMEID)
	}
}

func (f *inactiveTAUCollisionFixture) completeOld() {
	f.srv.handleUEContextReleaseComplete(f.remote, &pdu.PDU{AssociationEpoch: f.epoch}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.oldMMEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(0)},
	})
}

func TestInactiveTAUCollisionContinuesOriginalRequestAfterExactOldTerminal(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t)
	f.assertWaiting(t, "RABR outstanding")
	select {
	case extra := <-f.s11.rabrCalls:
		t.Fatalf("shared Internet/IMS session emitted duplicate RABR: %+v", extra)
	default:
	}
	wrong := f.rabr
	wrong.seq++
	f.s11.completeRABR(wrong, gtpv2.CauseRequestAccepted, wrong.req.MMES11TEID, nil)
	f.assertWaiting(t, "wrong RABR sequence")
	f.acceptRABR(t)
	f.assertWaiting(t, "RABR accepted, old terminal missing")

	for _, wrongTerminal := range []s1AccessTuple{
		{Remote: f.remote, MMEID: f.oldMMEID, HasMMEID: true},
		{Remote: f.remote, MMEID: f.oldMMEID, HasMMEID: true, ENBID: 1, HasENBID: true},
	} {
		if f.srv.noteS1ReplacementOldTerminal(wrongTerminal, "test-wrong-terminal", false) {
			t.Fatalf("inexact old terminal matched: %+v", wrongTerminal)
		}
		f.assertWaiting(t, "inexact old terminal")
	}

	// No second call to handleIdleTAUMessage: the first authenticated request
	// must receive its answer as soon as the old radio context has retired.
	f.completeOld()
	raw := mustReceiveReplacementTest(t, f.writes, "TAU Accept for original request")
	mmeID, enbID, msg := decodeAssociatedS1APIDsForReplacementTest(t, raw)
	if msg.ProcedureCode != pdu.ProcDownlinkNASTransport || mmeID != f.oldMMEID || enbID != 28 {
		t.Fatalf("continued TAU tuple/procedure=(%d,%d,%d), want (%d,28,DownlinkNAS)", mmeID, enbID, msg.ProcedureCode, f.oldMMEID)
	}
	nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
	if len(nasPDU) < 8 || nasPDU[0]>>4 == emm.SecurityHeaderPlain || nasPDU[5] != 20 || nasPDU[7] != emm.MsgTrackingAreaUpdateAccept {
		t.Fatalf("expected protected TAU Accept at original downlink COUNT20, got %x", nasPDU)
	}
	if err := security.VerifyNASMAC(security.AlgIDEIA2, f.key, 20, 0, 1, nasPDU[5:], nasPDU[1:5]); err != nil {
		t.Fatalf("continued TAU Accept MAC: %v", err)
	}
	f.ue.Lock()
	if f.ue.ULNASCount != 11 || f.ue.DLNASCount != 21 || f.ue.EMMState != emm.StateRegistered {
		t.Errorf("TAU continuation counts/state ul=%d dl=%d emm=%s, want11/21/REGISTERED", f.ue.ULNASCount, f.ue.DLNASCount, f.ue.EMMState)
	}
	for apn, ebi := range map[string]uint8{"internet": 5, "ims": 6} {
		if pdn := f.ue.PDNs[apn]; pdn == nil || pdn.DefaultEBI != ebi || !pdn.NASAccepted || pdn.SGWC_TEID == 0 {
			t.Errorf("TAU continuation lost retained %s default bearer %d: %+v", apn, ebi, pdn)
		}
	}
	f.ue.Unlock()
	select {
	case dsr := <-f.s11.dsrCalls:
		t.Fatalf("successful TAU continuation deleted retained PDN: %+v", dsr)
	default:
	}
}

func TestInactiveTAUCollisionIncomingResetCancelsContinuation(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t)
	f.assertWaiting(t, "before incoming Reset")
	f.acceptRABR(t)
	resetValue, err := encodeResetType(resetType{Kind: resetTypePartOfS1Interface, Items: []resetConnectionItem{{
		HasMMEUEID: true, MMEUEID: f.tempID, HasENBUEID: true, ENBUEID: 28,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.handleReset(f.remote, &pdu.PDU{ProcedureCode: pdu.ProcReset, Type: pdu.PDUTypeInitiatingMessage, Criticality: aper.CriticalityReject}, []pdu.ProtocolIE{
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
		{ID: pdu.IEResetType, Value: resetValue},
	})
	ack, err := pdu.Decode(mustReceiveReplacementTest(t, f.writes, "incoming Reset Acknowledge"))
	if err != nil || ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
		t.Fatalf("incoming Reset reply=%+v err=%v", ack, err)
	}
	f.completeOld()
	select {
	case raw := <-f.writes:
		t.Fatalf("incoming Reset allowed stale TAU continuation: %x", raw)
	default:
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ULNASCount != 10 || f.ue.DLNASCount != 20 {
		t.Fatalf("cancelled TAU consumed NAS COUNT: ul=%d dl=%d", f.ue.ULNASCount, f.ue.DLNASCount)
	}
}

func TestInactiveTAUCollisionAssociationAbortCancelsLateContinuation(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t)
	f.assertWaiting(t, "before association abort")
	f.srv.abortS1ReplacementsForAssociation(f.remote, "test-disconnect")
	f.s11.completeRABR(f.rabr, gtpv2.CauseRequestAccepted, f.rabr.req.MMES11TEID, nil)
	f.completeOld()
	select {
	case raw := <-f.writes:
		// This fixture leaves its transport available so a synthetic late
		// terminal may receive Unknown-Pair. It must never resume NAS or S1.
		msg, err := pdu.Decode(raw)
		if err != nil || msg.ProcedureCode != pdu.ProcErrorIndication {
			t.Fatalf("late callback resumed TAU after association abort: %x", raw)
		}
	default:
	}
	if tx := f.srv.replacementForUE(f.ue); tx != nil {
		t.Fatalf("association abort retained continuation owner: %+v", tx)
	}
}

func TestInactiveTAUCollisionDuplicateInitialUEPreservesOriginalCarrier(t *testing.T) {
	f := beginInactiveTAUCollisionForTest(t, 71)
	f.assertWaiting(t, "before duplicate InitialUE")
	original := f.srv.replacementForUE(f.ue)
	// Exercise both redispatch of the same temporary object and the additional
	// allocation created when the same InitialUE arrives again from the eNB.
	f.srv.handleIdleTAUMessage(f.temp, nil, append([]byte(nil), f.request...))
	duplicate := f.srv.ueManager.Allocate()
	duplicate.Lock()
	duplicate.ENBS1APID, duplicate.ENBGlobalID, duplicate.S1AssociationEpoch = 28, f.remote, f.epoch
	duplicateID := duplicate.MMEUES1APID
	duplicate.Unlock()
	f.srv.handleIdleTAUMessage(duplicate, nil, append([]byte(nil), f.request...))
	f.assertWaiting(t, "after duplicate InitialUE")
	if _, ok := f.srv.ueManager.GetByMMEID(duplicateID); ok {
		t.Fatal("duplicate InitialUE allocation was not retired")
	}
	if got := f.srv.replacementForUE(f.ue); got != original {
		t.Fatal("duplicate InitialUE replaced the original retirement owner")
	}
	select {
	case extra := <-f.s11.rabrCalls:
		t.Fatalf("duplicate InitialUE repeated RABR: %+v", extra)
	default:
	}
	f.acceptRABR(t)
	f.completeOld()
	raw := mustReceiveReplacementTest(t, f.writes, "original TAU Accept after duplicate InitialUE")
	mmeID, enbID, msg := decodeAssociatedS1APIDsForReplacementTest(t, raw)
	if msg.ProcedureCode != pdu.ProcDownlinkNASTransport || mmeID != f.oldMMEID || enbID != 28 {
		t.Fatalf("duplicate InitialUE disrupted original continuation: proc=%d tuple=(%d,%d)", msg.ProcedureCode, mmeID, enbID)
	}
	f.ue.Lock()
	defer f.ue.Unlock()
	if f.ue.ULNASCount != 11 || f.ue.DLNASCount != 21 || f.ue.S1AssociationEpoch != f.epoch {
		t.Fatalf("duplicate InitialUE committed more than once or lost epoch: ul=%d dl=%d epoch=%d", f.ue.ULNASCount, f.ue.DLNASCount, f.ue.S1AssociationEpoch)
	}
}

func TestInactiveTAUCollisionIncomingReleaseCompleteCancelsExactAssociationEpoch(t *testing.T) {
	for _, tc := range []struct {
		name          string
		incomingEpoch uint64
		wantResume    bool
	}{
		{name: "current-epoch-cancels", incomingEpoch: 71},
		{name: "stale-epoch-cannot-cancel", incomingEpoch: 70, wantResume: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := beginInactiveTAUCollisionForTest(t, 71)
			f.assertWaiting(t, "before incoming Release Complete")
			f.acceptRABR(t)
			f.srv.handleUEContextReleaseComplete(f.remote, &pdu.PDU{AssociationEpoch: tc.incomingEpoch}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(f.tempID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(28)},
			})
			f.completeOld()
			if tc.wantResume {
				raw := mustReceiveReplacementTest(t, f.writes, "TAU Accept after stale-epoch terminal")
				_, _, msg := decodeAssociatedS1APIDsForReplacementTest(t, raw)
				if msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
					t.Fatalf("stale epoch blocked TAU continuation: proc=%d", msg.ProcedureCode)
				}
				return
			}
			select {
			case raw := <-f.writes:
				t.Fatalf("exact incoming Release Complete allowed stale continuation: %x", raw)
			default:
			}
			if _, ok := f.srv.ueManager.GetByMMEID(f.tempID); ok {
				t.Fatal("cancelled incoming carrier remains in manager")
			}
			f.ue.Lock()
			defer f.ue.Unlock()
			if f.ue.ULNASCount != 10 || f.ue.DLNASCount != 20 || f.ue.EMMState != emm.StateRegistered {
				t.Fatalf("cancelled TAU mutated retained registration/counts: ul=%d dl=%d emm=%s", f.ue.ULNASCount, f.ue.DLNASCount, f.ue.EMMState)
			}
		})
	}
}

func TestInactiveTAUCollisionContinuationRevalidatesOwnersAfterAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mutate      func(*inactiveTAUCollisionFixture)
		wantULCount uint32
		removedTemp bool
	}{
		{
			name: "retained-uplink-count-advanced",
			mutate: func(f *inactiveTAUCollisionFixture) {
				f.ue.Lock()
				f.ue.ULNASCount = 12
				f.ue.Unlock()
			},
			wantULCount: 12,
		},
		{
			name: "retained-integrity-key-changed",
			mutate: func(f *inactiveTAUCollisionFixture) {
				f.ue.Lock()
				f.ue.KNASint = bytes.Repeat([]byte{0x5e}, 16)
				f.ue.Unlock()
			},
			wantULCount: 10,
		},
		{
			name: "incoming-manager-owner-removed",
			mutate: func(f *inactiveTAUCollisionFixture) {
				f.srv.removeUEContext(f.temp)
			},
			wantULCount: 10,
			removedTemp: true,
		},
		{
			name: "incoming-release-started",
			mutate: func(f *inactiveTAUCollisionFixture) {
				f.temp.Lock()
				f.temp.S1ReleasePending = true
				f.temp.S1BindingState = uecontext.S1BindingReleasePending
				f.temp.Unlock()
			},
			wantULCount: 10,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := beginInactiveTAUCollisionForTest(t, 71)
			f.assertWaiting(t, "before continuation authentication race")
			f.acceptRABR(t)
			called := false
			// Installing the seam after initial reservation targets only the
			// second authentication, performed while continuing the saved PDU.
			f.srv.afterIdleTAUAuthenticated = func(ue, temp *uecontext.Context, lease *uecontext.LifetimeLease) {
				called = true
				if ue != f.ue || temp != f.temp || !lease.Valid() {
					t.Error("continuation authenticated an unexpected or invalid owner")
				}
				tc.mutate(f)
			}
			completed := make(chan struct{})
			go func() {
				defer close(completed)
				f.completeOld()
			}()
			mustReceiveReplacementTest(t, completed, "owner-cancelled continuation without deadlock")
			if !called {
				t.Fatal("saved EIA2 TAU did not reach continuation authentication")
			}
			for len(f.writes) > 0 {
				raw := <-f.writes
				msg, err := pdu.Decode(raw)
				if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
					t.Fatalf("changed owner allowed stale TAU Accept/access setup: PDU=%+v err=%v", msg, err)
				}
				mmeID, enbID := decodeUES1APIDsFromReleaseCommand(t, msg)
				if mmeID != f.tempID || enbID != 28 {
					t.Fatalf("changed owner released retained/newer tuple=(%d,%d)", mmeID, enbID)
				}
			}
			if tc.removedTemp {
				if _, exists := f.srv.ueManager.GetByMMEID(f.tempID); exists {
					t.Fatal("removed incoming manager owner was resurrected")
				}
			}
			f.ue.Lock()
			defer f.ue.Unlock()
			if uint32(f.ue.ULNASCount) != tc.wantULCount || f.ue.DLNASCount != 20 ||
				f.ue.EMMState != emm.StateRegistered || f.ue.ECMState != emm.ECMIdle ||
				f.ue.ENBGlobalID != "" || f.ue.ENBS1APID != 0 || f.ue.S1BindingGeneration != 60 {
				t.Fatalf("changed owner mutated/resurrected retained access: ul=%d dl=%d emm=%s ecm=%s remote=%q enb=%d generation=%d",
					f.ue.ULNASCount, f.ue.DLNASCount, f.ue.EMMState, f.ue.ECMState, f.ue.ENBGlobalID, f.ue.ENBS1APID, f.ue.S1BindingGeneration)
			}
			if tc.name == "retained-integrity-key-changed" && !bytes.Equal(f.ue.KNASint, bytes.Repeat([]byte{0x5e}, 16)) {
				t.Fatal("stale continuation overwrote the newer integrity key")
			}
		})
	}
}
