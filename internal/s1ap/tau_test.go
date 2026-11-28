// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/peertracker"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// failFirstTAUOrderedWriter models a provable pre-FIFO rejection followed by
// successful exact writes. It records only admitted PDUs, allowing the tests
// below to distinguish the failed Accept/ICS from the owned Release Command.
type failFirstTAUOrderedWriter struct {
	mu       sync.Mutex
	failures int
	attempts int
	closed   bool
	admitted [][]byte
	streams  []uint16
}

func (w *failFirstTAUOrderedWriter) submit(data []byte, stream uint16) (<-chan error, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.attempts++
	if w.closed {
		return nil, fmt.Errorf("injected writer closed")
	}
	if w.failures > 0 {
		w.failures--
		return nil, fmt.Errorf("injected pre-FIFO rejection")
	}
	w.admitted = append(w.admitted, append([]byte(nil), data...))
	w.streams = append(w.streams, stream)
	receipt := make(chan error, 1)
	receipt <- nil
	return receipt, nil
}

func (w *failFirstTAUOrderedWriter) Enqueue(data []byte, stream uint16) error {
	_, err := w.submit(data, stream)
	return err
}

func (w *failFirstTAUOrderedWriter) SubmitContext(_ context.Context, data []byte, stream uint16) (<-chan error, error) {
	return w.submit(data, stream)
}

func (w *failFirstTAUOrderedWriter) WriteContextOnStream(ctx context.Context, data []byte, stream uint16) error {
	receipt, err := w.SubmitContext(ctx, data, stream)
	if err != nil {
		return err
	}
	select {
	case err := <-receipt:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *failFirstTAUOrderedWriter) WriteContext(ctx context.Context, data []byte) error {
	return w.WriteContextOnStream(ctx, data, 0)
}

func (w *failFirstTAUOrderedWriter) DrainContext(context.Context) error { return nil }
func (w *failFirstTAUOrderedWriter) OutboundStreams() uint16            { return 2 }
func (w *failFirstTAUOrderedWriter) Close() error {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	return nil
}

func (w *failFirstTAUOrderedWriter) snapshot() (attempts int, admitted [][]byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	admitted = make([][]byte, len(w.admitted))
	for i := range w.admitted {
		admitted[i] = append([]byte(nil), w.admitted[i]...)
	}
	return w.attempts, admitted
}

// newTAUTestServer creates a Server with a GUTI allocator and a configured TAI list.
func newTAUTestServer() *Server {
	log, _ := zap.NewDevelopment()
	gutiAlloc, _ := uecontext.NewGUTIAllocator("001", "01", 1, 1)
	return &Server{
		s11:         NoopS11Client{},
		ueManager:   uecontext.NewManager(),
		enbTracker:  peertracker.New(),
		store:       noopStore{},
		log:         log,
		gutiAlloc:   gutiAlloc,
		lppPending:  make(map[uint32][]pendingGenericNAS),
		lppaPending: make(map[uint32][]pendingLPPa),
		nfCfg: config.NFConfig{
			MCC:   "001",
			MNC:   "01",
			MMEGI: 1,
			MMEC:  1,
			TAIList: []config.TAIItem{
				{MCC: "001", MNC: "01", TAC: 1},
			},
		},
	}
}

func newObservedLogger() (*zap.Logger, *observer.ObservedLogs) {
	core, logs := observer.New(zap.DebugLevel)
	return zap.New(core), logs
}

func findObservedEvent(t *testing.T, logs *observer.ObservedLogs, event string) map[string]interface{} {
	t.Helper()
	for _, entry := range logs.All() {
		ctx := entry.ContextMap()
		if ctx["event"] == event {
			return ctx
		}
	}
	t.Fatalf("event %q not found in logs", event)
	return nil
}

func findObservedEventWhere(t *testing.T, logs *observer.ObservedLogs, event string, pred func(map[string]interface{}) bool) map[string]interface{} {
	t.Helper()
	for _, entry := range logs.All() {
		ctx := entry.ContextMap()
		if ctx["event"] == event && pred(ctx) {
			return ctx
		}
	}
	t.Fatalf("event %q with predicate not found in logs", event)
	return nil
}

func decodeICSSecurityKeyBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("decode ICS PDU: %v", err)
	}
	ieList, err := pdu.DecodeIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode ICS IE list: %v", err)
	}
	for _, ie := range ieList {
		if ie.ID != pdu.IESecurityKey {
			continue
		}
		bs, err := aper.DecodeBitString(aper.NewBitReader(ie.Value), 256, 256)
		if err != nil {
			t.Fatalf("decode SecurityKey BIT STRING: %v", err)
		}
		return append([]byte(nil), bs.Bytes...)
	}
	t.Fatal("ICS missing SecurityKey IE")
	return nil
}

// setupSendCapture registers an eNB and returns a bidirectional channel for reading PDUs.
func setupSendCapture(srv *Server, remoteAddr string) chan []byte {
	ch := make(chan []byte, 16)
	enb := &ENBContext{RemoteAddr: remoteAddr, SetupComplete: true}
	srv.enbs.Store(remoteAddr, enb)
	// Store as send-only so type assertion in sendToAddr succeeds
	srv.sends.Store(remoteAddr, (chan<- []byte)(ch))
	return ch
}

// makeRegisteredUEWithNullKeys creates a registered UE with EIA0/EEA0 null security keys.
func makeRegisteredUEWithNullKeys(srv *Server, remoteAddr string) (*uecontext.Context, *emm.GUTI) {
	ue := allocateTestUE(srv, remoteAddr, 0, true)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0xAABBCCDD}
	ue.Lock()
	ue.KNASint = make([]byte, 16) // EIA0 null key (all zeros)
	ue.KNASenc = make([]byte, 16) // EEA0 null key (all zeros)
	ue.IntAlg = 0
	ue.EncAlg = 0
	ue.KASME = make([]byte, 32) // required for DeriveKeNB when TAU active flag resumes user plane
	ue.UEAMBRDown = 100000000
	ue.UEAMBRUp = 100000000
	ue.Unlock()
	srv.ueManager.UpdateGUTI(ue, guti)
	return ue, guti
}

// setTAUTestUEIdle makes the retained context match the entry condition of an
// InitialUE TAU.  allocateTestUE deliberately defaults registered contexts to
// ECM-CONNECTED for the broader S1AP suite; a plain TAU is only authoritative
// for the retained context when that context is idle.  A plain or bad-MAC TAU
// must never be allowed to rebind an already-connected owner.
func setTAUTestUEIdle(ue *uecontext.Context) {
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID = ""
	ue.ENBS1APID = 0
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.Unlock()
}

// buildPlainTAUNASPDU returns a plain (unprotected) NAS PDU containing a TAU Request.
func buildPlainTAUNASPDUWithActiveFlag(updateType uint8, active bool, guti *emm.GUTI) []byte {
	// NAS header: [PD=0x07 (EMM, plain), msgType=0x48 (TAU Request)]
	// Body: byte0=(eKSI<<4)|updateType, LV=mobile identity (GUTI), LV=UE net cap
	firstOctet := (0x07 << 4) | (updateType & 0x07)
	if active {
		firstOctet |= 0x08
	}
	body := []byte{firstOctet}
	// LV: GUTI mobile identity
	gutiLV := guti.Encode() // [len=0x0B, 0xF6, PLMN(3), MMEGI(2), MMEC(1), MTMSI(4)]
	body = append(body, gutiLV...)
	// LV: UE network capability (length=2, EEA=0xE0, EIA=0xE0)
	body = append(body, 0x02, 0xE0, 0xE0)
	// Full NAS PDU: [PD|SHT, msgType, body...]
	return append([]byte{emm.PDEPSMobilityMgmt, emm.MsgTrackingAreaUpdateRequest}, body...)
}

func buildPlainTAUNASPDU(updateType uint8, guti *emm.GUTI) []byte {
	return buildPlainTAUNASPDUWithActiveFlag(updateType, false, guti)
}

func buildProtectedNullTAUNASPDU(t *testing.T, ue *uecontext.Context, updateType uint8, active bool, guti *emm.GUTI, count uint32) []byte {
	t.Helper()
	plain := buildPlainTAUNASPDUWithActiveFlag(updateType, active, guti)
	return protectNullTAUNASPDU(t, ue, plain, count)
}

func protectNullTAUNASPDU(t *testing.T, ue *uecontext.Context, plain []byte, count uint32) []byte {
	t.Helper()
	ue.Lock()
	intAlg, encAlg := ue.IntAlg, ue.EncAlg
	knasInt := append([]byte(nil), ue.KNASint...)
	knasEnc := append([]byte(nil), ue.KNASenc...)
	ue.Unlock()
	out, err := nas.EncodeIntegrityAndCiphered(append([]byte(nil), plain...), intAlg, encAlg, knasInt, knasEnc, count)
	if err != nil {
		t.Fatalf("protect TAU Request: %v", err)
	}
	return out
}

// ── validateTAI tests ─────────────────────────────────────────────────────────

func TestIdleTAUSecurityContextChangeAfterAuthenticationCannotCommit(t *testing.T) {
	for _, connected := range []bool{false, true} {
		name := "idle-owner"
		if connected {
			name = "connected-bbm-owner"
		}
		t.Run(name, func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.186:36412"
			ch := setupSendCapture(srv, remote)
			realUE, guti := makeRegisteredUEWithNullKeys(srv, remote)
			realUE.Lock()
			if connected {
				realUE.ENBS1APID = 31
				realUE.S1BindingGeneration = 14
				realUE.S1BindingState = uecontext.S1BindingActive
				realUE.SetECMState(emm.ECMConnected)
			} else {
				realUE.SetECMState(emm.ECMIdle)
				realUE.S1BindingState = uecontext.S1BindingReleased
			}
			oldENBID := realUE.ENBS1APID
			oldRemote := realUE.ENBGlobalID
			oldEpoch := realUE.S1AssociationEpoch
			oldGeneration := realUE.S1BindingGeneration
			oldCount := uint32(realUE.ULNASCount)
			realUE.Unlock()
			tempUE := srv.ueManager.Allocate()
			tempUE.Lock()
			tempMMEID := tempUE.MMEUES1APID
			tempUE.ENBS1APID = 0
			tempUE.ENBGlobalID = remote
			tempUE.Unlock()
			nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
			srv.afterIdleTAUAuthenticated = func(got, _ *uecontext.Context, lease *uecontext.LifetimeLease) {
				if got != realUE {
					return
				}
				if !lease.Valid() {
					t.Fatal("authenticated TAU lost its operation lifetime")
				}
				got.Lock()
				got.KNASenc = append([]byte(nil), got.KNASenc...)
				got.KNASenc[0] ^= 0xa5
				got.Unlock()
			}

			srv.handleIdleTAUMessage(tempUE, nil, nasPDU)
			select {
			case raw := <-ch:
				mmeID, hasMME, enbID, hasENB, procedure := replacementTestUEIDs(t, raw)
				if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || mmeID != tempMMEID || enbID != 0 {
					t.Fatalf("security-change TAU containment got proc=%d tuple={%d,%v,%d,%v}, want temp {%d,true,0,true}", procedure, mmeID, hasMME, enbID, hasENB, tempMMEID)
				}
			case <-time.After(time.Second):
				t.Fatal("security-change TAU did not release exact temporary tuple")
			}
			select {
			case raw := <-ch:
				t.Fatalf("security-change TAU emitted stale Accept/ICS/second PDU: %x", raw)
			default:
			}
			if tx := srv.replacementForUE(realUE); tx != nil {
				t.Fatalf("security-change TAU installed replacement transaction: %+v", tx)
			}
			realUE.Lock()
			defer realUE.Unlock()
			if realUE.ENBS1APID != oldENBID || realUE.ENBGlobalID != oldRemote || realUE.S1AssociationEpoch != oldEpoch ||
				realUE.S1BindingGeneration != oldGeneration || uint32(realUE.ULNASCount) != oldCount {
				t.Fatalf("security-change TAU mutated retained owner: tuple={%q,%d,%d} generation=%d count=%d", realUE.ENBGlobalID, realUE.S1AssociationEpoch, realUE.ENBS1APID, realUE.S1BindingGeneration, realUE.ULNASCount)
			}
		})
	}
}

func TestIdleTAUResetAfterInitialUEAdmissionAbortsBeforeAccept(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.187:36412"
	ch := setupSendCapture(srv, remote)
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remote)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.S1BindingState = uecontext.S1BindingReleased
	realMMEID := realUE.MMEUES1APID
	oldCount := uint32(realUE.ULNASCount)
	realUE.Unlock()
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempMMEID := tempUE.MMEUES1APID
	tempUE.ENBS1APID = 0
	tempUE.ENBGlobalID = remote
	tempUE.Unlock()
	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.afterIdleTAUOwnerAdmitted = func(got, _ *uecontext.Context, lease *uecontext.LifetimeLease) {
		if got != realUE {
			return
		}
		if !lease.Valid() {
			t.Fatal("TAU InitialUE owner lifetime invalid at Reset seam")
		}
		matched, deferred, _ := srv.queueCurrentS1Reset(realUE, remote, 0, resetConnectionItem{
			HasMMEUEID: true, MMEUEID: realMMEID, HasENBUEID: true, ENBUEID: 0,
		}, "tau-admission-test")
		if !matched || !deferred {
			t.Fatalf("Reset admission result matched=%v deferred=%v, want true/true", matched, deferred)
		}
	}

	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)
	select {
	case raw := <-ch:
		mmeID, hasMME, enbID, hasENB, procedure := replacementTestUEIDs(t, raw)
		if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || mmeID != tempMMEID || enbID != 0 {
			t.Fatalf("Reset-racing TAU got proc=%d tuple={%d,%v,%d,%v}, want temp {%d,true,0,true}", procedure, mmeID, hasMME, enbID, hasENB, tempMMEID)
		}
	case <-time.After(time.Second):
		t.Fatal("Reset-racing TAU did not release exact temporary tuple")
	}
	select {
	case raw := <-ch:
		t.Fatalf("Reset-racing TAU emitted stale Accept/ICS/second PDU: %x", raw)
	default:
	}
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ECMState != emm.ECMIdle || realUE.ENBGlobalID != "" || realUE.S1BindingState != uecontext.S1BindingReleased ||
		uint32(realUE.ULNASCount) != oldCount || realUE.S1ResetPending || realUE.S1AssociationOperations != 0 || realUE.S1InitialUEOwnerPending {
		t.Fatalf("ordered TAU Reset left stale owner state: ecm=%s remote=%q binding=%s count=%d reset=%v ops=%d initial=%v", realUE.ECMState, realUE.ENBGlobalID, realUE.S1BindingState, realUE.ULNASCount, realUE.S1ResetPending, realUE.S1AssociationOperations, realUE.S1InitialUEOwnerPending)
	}
}

func TestIdleTAUPresentZeroCleanIdleTransferPreservesPresence(t *testing.T) {
	srv := newTAUTestServer()
	const remote = "192.0.2.188:36412"
	ch := setupSendCapture(srv, remote)
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remote)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.S1BindingState = uecontext.S1BindingReleased
	realMMEID := realUE.MMEUES1APID
	realUE.Unlock()
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 0
	tempUE.ENBGlobalID = remote
	tempUE.Unlock()

	srv.handleIdleTAUMessage(tempUE, nil, buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1))
	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil || msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
			t.Fatalf("first clean zero-ID TAU PDU got msg=%+v err=%v, want Downlink NAS TAU Accept", msg, err)
		}
	case <-time.After(time.Second):
		t.Fatal("clean zero-ID TAU emitted no Accept")
	}
	select {
	case raw := <-ch:
		mmeID, hasMME, enbID, hasENB, procedure := replacementTestUEIDs(t, raw)
		if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || mmeID != realMMEID || enbID != 0 {
			t.Fatalf("clean zero-ID TAU release got proc=%d tuple={%d,%v,%d,%v}, want {%d,true,0,true}", procedure, mmeID, hasMME, enbID, hasENB, realMMEID)
		}
	case <-time.After(time.Second):
		t.Fatal("clean zero-ID TAU emitted no exact Release Command")
	}
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 0 || realUE.ENBGlobalID != remote || realUE.S1BindingGeneration != 1 ||
		uint32(realUE.ULNASCount) != 1 || !realUE.S1ReleasePending {
		t.Fatalf("clean zero-ID TAU state tuple={%q,%d} generation=%d count=%d release=%v", realUE.ENBGlobalID, realUE.ENBS1APID, realUE.S1BindingGeneration, realUE.ULNASCount, realUE.S1ReleasePending)
	}
}

func TestIdleTAUEqualNumericENBIDStillEntersCollisionBarrier(t *testing.T) {
	for _, enbID := range []uint32{0, 77} {
		t.Run(fmt.Sprintf("enb-%d", enbID), func(t *testing.T) {
			srv := newTAUTestServer()
			owned := newReplacementOwnedS11(srv)
			owned.autoRABR = false
			srv.s11 = owned
			const remote = "192.0.2.189:36412"
			ch := setupSendCapture(srv, remote)
			realUE, guti := makeRegisteredUEWithNullKeys(srv, remote)
			realUE.Lock()
			realUE.SGWC_TEID = 0x15150000 + enbID
			realUE.ENBS1APID = enbID
			realUE.S1BindingGeneration = 15
			realUE.S1BindingState = uecontext.S1BindingActive
			realUE.SetECMState(emm.ECMConnected)
			realUE.Unlock()
			configureReplacementPDN(t, srv, realUE)
			tempUE := srv.ueManager.Allocate()
			tempUE.Lock()
			tempMMEID := tempUE.MMEUES1APID
			tempUE.ENBS1APID = enbID
			tempUE.ENBGlobalID = remote
			tempUE.Unlock()
			srv.s1ReplacementOldTerminalTimeoutOverride = time.Hour
			srv.s1ReplacementOldReleaseRetryOverride = time.Hour

			srv.handleIdleTAUMessage(tempUE, nil, buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1))
			tx := srv.replacementForUE(realUE)
			if tx == nil {
				t.Fatal("equal numeric eNB ID bypassed TAU collision barrier")
			}
			t.Cleanup(func() { srv.abortS1Replacement(tx, "test-cleanup", false) })
			select {
			case raw := <-ch:
				mmeID, hasMME, gotENBID, hasENB, procedure := replacementTestUEIDs(t, raw)
				if procedure != pdu.ProcUEContextRelease || !hasMME || !hasENB || mmeID != tempMMEID || gotENBID != enbID {
					t.Fatalf("TAU collision containment got proc=%d tuple={%d,%v,%d,%v}, want temporary {%d,true,%d,true}", procedure, mmeID, hasMME, gotENBID, hasENB, tempMMEID, enbID)
				}
			case <-time.After(time.Second):
				t.Fatal("equal-ID TAU collision emitted no exact temporary release")
			}
			realUE.Lock()
			defer realUE.Unlock()
			if realUE.ENBS1APID != enbID || realUE.S1BindingGeneration != 15 || uint32(realUE.ULNASCount) != 0 {
				t.Fatalf("equal-ID TAU collision mutated retained owner: enb=%d generation=%d count=%d", realUE.ENBS1APID, realUE.S1BindingGeneration, realUE.ULNASCount)
			}
		})
	}
}

func TestValidateTAI_Matching(t *testing.T) {
	srv := newTAUTestServer()
	tai := &emm.TAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, TAC: 1}
	// Must find TAC=1 in the configured TAI list
	if !srv.validateTAI(tai) {
		t.Error("validateTAI: expected true for matching TAI, got false")
	}
}

func TestValidateTAI_NotMatching(t *testing.T) {
	srv := newTAUTestServer()
	tai := &emm.TAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, TAC: 99}
	if srv.validateTAI(tai) {
		t.Error("validateTAI: expected false for non-matching TAI, got true")
	}
}

func TestAttachAcceptRegistrationUsesPerUECompletedSGdOutcome(t *testing.T) {
	srv := newTAUTestServer()
	for _, tc := range []struct {
		name       string
		attachType uint8
		sgdEnabled bool
		smsState   uecontext.SMSRegistrationState
		result     uint8
		f0         bool
		cause18    bool
	}{
		{"combined_registered", emm.AttachTypeCombinedEPSAndIMSI, true, uecontext.SMSRegistrationRegistered, emm.AttachTypeCombinedEPSAndIMSI, true, false},
		{"combined_sgd_disabled", emm.AttachTypeCombinedEPSAndIMSI, false, uecontext.SMSRegistrationRegistered, emm.AttachTypeEPSOnly, false, true},
		{"combined_pending", emm.AttachTypeCombinedEPSAndIMSI, true, uecontext.SMSRegistrationPending, emm.AttachTypeEPSOnly, false, true},
		{"combined_rejected", emm.AttachTypeCombinedEPSAndIMSI, true, uecontext.SMSRegistrationRejected, emm.AttachTypeEPSOnly, false, true},
		{"combined_not_requested", emm.AttachTypeCombinedEPSAndIMSI, true, uecontext.SMSRegistrationNotRequested, emm.AttachTypeEPSOnly, false, true},
		{"eps_only_registered", emm.AttachTypeEPSOnly, true, uecontext.SMSRegistrationRegistered, emm.AttachTypeEPSOnly, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.sgdCfg = config.SGdConfig{Enabled: tc.sgdEnabled}
			ue := uecontext.NewContext(1)
			got := srv.attachAcceptRegistration(ue, tc.attachType, tc.smsState)
			if got.AttachResult != tc.result {
				t.Fatalf("result got %#x, want %#x", got.AttachResult, tc.result)
			}
			if (got.AdditionalResult != nil) != tc.f0 || got.AdditionalResult != nil && *got.AdditionalResult != 0 {
				t.Fatalf("additional update result got %v, want F0 present=%t", got.AdditionalResult, tc.f0)
			}
			if (got.EMMCause != nil) != tc.cause18 || got.EMMCause != nil && *got.EMMCause != emm.CauseCSDomainNotAvailable {
				t.Fatalf("EMM cause got %v, want CS-domain-unavailable present=%t", got.EMMCause, tc.cause18)
			}
			if got.LAI != nil {
				t.Fatalf("expected no LAI without a genuine SGs association, got %+v", got.LAI)
			}
		})
	}
}

func TestAttachAcceptRegistrationPrefersGenuineSGsAssociation(t *testing.T) {
	srv := newTAUTestServer()
	srv.sgdCfg = config.SGdConfig{Enabled: true}
	srv.sgsCfg = config.SGsConfig{Enabled: true}
	ue := uecontext.NewContext(1)
	lai := emm.LAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, LAC: 1}
	ue.SGsState = uecontext.SGsUEAssociated
	ue.SGsLAI = &lai
	ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	pendingTMSI := uint32(0xAABBCCDD)
	ue.SGsPendingNewTMSI = &pendingTMSI

	got := srv.attachAcceptRegistration(ue, emm.AttachTypeCombinedEPSAndIMSI, ue.SMSRegistrationState)
	if got.AttachResult != emm.AttachTypeCombinedEPSAndIMSI {
		t.Fatalf("result got %#x, want combined", got.AttachResult)
	}
	if got.AdditionalResult != nil {
		t.Fatalf("a genuine SGs association must not synthesize an Additional Update Result, got %v", got.AdditionalResult)
	}
	if got.EMMCause != nil {
		t.Fatalf("a genuine SGs association must not include an EPS-only EMM cause, got %v", got.EMMCause)
	}
	if got.LAI == nil || *got.LAI != lai {
		t.Fatalf("expected the real SGs LAI, got %+v", got.LAI)
	}
	if got.NewTMSI == nil || *got.NewTMSI != pendingTMSI {
		t.Fatalf("expected the pending SGs TMSI, got %v", got.NewTMSI)
	}
}

// ── processTrackingAreaUpdate tests ──────────────────────────────────────────

func TestProcessTrackingAreaUpdate_Accept(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.8:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	dlBefore := uint32(ue.DLNASCount)
	ue.Unlock()

	// Build a minimal TAU Request body (no security header — already decoded inner)
	innerBody := []byte{(0x07 << 4) | emm.EPSUpdateTypePeriodic}
	innerBody = append(innerBody, 0x00)       // mobile identity length = 0 (no GUTI — OK for connected TAU)
	innerBody = append(innerBody, 0x01, 0xE0) // UE net cap LV

	log := srv.log.With(zap.String("test", "tau"))
	if err := srv.processTrackingAreaUpdate(ue, innerBody, log); err != nil {
		t.Fatalf("processTrackingAreaUpdate error: %v", err)
	}

	// Something should have been sent on the channel
	var sent []byte
	select {
	case sent = <-ch:
		// OK — TAU Accept (S1AP DL NAS Transport) was sent
	case <-time.After(100 * time.Millisecond):
		t.Error("no PDU sent after TAU Accept")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, sent)
	if len(gotNAS) < 6 {
		t.Fatalf("TAU Accept protected NAS too short: %x", gotNAS)
	}
	if gotNAS[5] != byte(dlBefore&0xff) {
		t.Fatalf("TAU Accept NAS sequence got %d, want %d", gotNAS[5], dlBefore&0xff)
	}

	ue.Lock()
	defer ue.Unlock()
	if got, want := uint32(ue.DLNASCount), dlBefore+1; got != want {
		t.Fatalf("DL NAS count after TAU Accept got %d, want %d", got, want)
	}
	if ue.AttachStep != uecontext.AttachStepNone {
		t.Fatalf("AttachStep got %d, want none when TAU Accept has no GUTI", ue.AttachStep)
	}
	if ue.GUTIReallocPending || ue.PendingGUTI != nil {
		t.Fatalf("same-MME TAU unexpectedly started GUTI reallocation: pending=%v pending_guti=%v", ue.GUTIReallocPending, ue.PendingGUTI)
	}
	if ue.EMMState != emm.StateRegistered {
		t.Fatalf("EMM state got %s, want registered after no-GUTI TAU Accept", ue.EMMState)
	}
}

func TestProcessTrackingAreaUpdate_CombinedRequestWithoutSGsUsesEPSResultAndCause(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.46:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	innerBody := []byte{(0x07 << 4) | emm.EPSUpdateTypeCombinedIMSIAttach}
	innerBody = append(innerBody, 0x00)
	innerBody = append(innerBody, 0x01, 0xE0)

	if err := srv.processTrackingAreaUpdate(ue, innerBody, srv.log.With(zap.String("test", "tau-combined"))); err != nil {
		t.Fatalf("processTrackingAreaUpdate error: %v", err)
	}

	var sent []byte
	select {
	case sent = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDU sent after TAU Accept")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, sent)
	if len(gotNAS) < 9 {
		t.Fatalf("TAU Accept protected NAS too short: %x", gotNAS)
	}
	plain := gotNAS[6:]
	if plain[0] != emm.PDEPSMobilityMgmt || plain[1] != emm.MsgTrackingAreaUpdateAccept {
		t.Fatalf("plain NAS is not TAU Accept: %x", plain)
	}
	accept, err := emm.DecodeTAUAccept(plain)
	if err != nil {
		t.Fatalf("decode TAU Accept: %v", err)
	}
	if got, want := accept.UpdateResult, emm.EPSUpdateResultTAUpdated; got != want {
		t.Fatalf("TAU update result got %#x, want TA updated %#x", got, want)
	}
	if accept.EMMCause == nil || *accept.EMMCause != emm.CauseCSDomainNotAvailable {
		t.Fatalf("TAU Accept EMM cause got %v, want CS domain not available (%#x)", accept.EMMCause, emm.CauseCSDomainNotAvailable)
	}
	if accept.GUTI != nil {
		t.Fatalf("EPS-only combined TAU unexpectedly fabricated GUTI/TMSI: %+v", accept.GUTI)
	}
}

func TestProcessTrackingAreaUpdate_CombinedRequestWithOperationalSMSInMMEUsesSMSOnlyResult(t *testing.T) {
	srv := newTAUTestServer()
	srv.sgdCfg = config.SGdConfig{Enabled: true}
	const remoteAddr = "192.0.2.47:36412"
	ch := setupSendCapture(srv, remoteAddr)
	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, TAC: 1}
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: 0x1005, SGWU_TEID: 0x2005, State: "active", NASAccepted: true, ERABEstablished: true}
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, SGWC_TEID: 0x1006, SGWU_TEID: 0x2006, State: "active", NASAccepted: true, ERABEstablished: true}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{AssignedEBI: 7, LinkedEBI: 6, State: "active", NASAccepted: true, ERABEstablished: true}
	ue.DedicatedBearers[8] = &uecontext.DedicatedBearerContext{AssignedEBI: 8, LinkedEBI: 6, State: "active", NASAccepted: true, ERABEstablished: true}
	ue.DedicatedBearers[9] = &uecontext.DedicatedBearerContext{AssignedEBI: 9, LinkedEBI: 6, State: "active", NASAccepted: true, ERABEstablished: true}
	ue.Unlock()

	innerBody := []byte{(0x07 << 4) | emm.EPSUpdateTypeCombined, 0x00, 0x01, 0xe0}
	if err := srv.processTrackingAreaUpdate(ue, innerBody, srv.log.With(zap.String("test", "tau-sms-only"))); err != nil {
		t.Fatalf("processTrackingAreaUpdate error: %v", err)
	}
	select {
	case sent := <-ch:
		plain := decodeDownlinkNASFromRawPDU(t, sent)[6:]
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil {
			t.Fatalf("DecodeTAUAccept: %v", err)
		}
		if got, want := accept.UpdateResult, emm.EPSUpdateResultCombinedTALAUpdated; got != want {
			t.Fatalf("update result got %#x, want combined TA/LA updated %#x", got, want)
		}
		if accept.EMMCause != nil {
			t.Fatalf("SMS-in-MME TAU unexpectedly included EMM cause %#x", *accept.EMMCause)
		}
		if accept.AdditionalUpdateResult != nil {
			t.Fatalf("combined SGd TAU unexpectedly included Additional Update Result %#x", *accept.AdditionalUpdateResult)
		}
		if accept.LAI != nil {
			t.Fatalf("combined SGd TAU unexpectedly included LAI %+v", accept.LAI)
		}
		for _, ebi := range []uint8{5, 6, 7, 8, 9} {
			if accept.EPSBearerStatus == nil || !accept.EPSBearerStatus.HasEBI(ebi) {
				t.Fatalf("TAU Accept missing retained EBI %d: %+v", ebi, accept.EPSBearerStatus)
			}
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PDNs["ims"] == nil || ue.DedicatedBearers[7] == nil || ue.DedicatedBearers[8] == nil || ue.DedicatedBearers[9] == nil {
		t.Fatal("ordinary SMS-only TAU mutated IMS PDN or its linked dedicated bearers")
	}
}

func TestProcessTrackingAreaUpdate_InvalidTAI(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.8:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	// Override UE's TAI with one not in the config
	ue.Lock()
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x01, 0x01, 0x01}, TAC: 999}
	ue.Unlock()

	innerBody := []byte{(0x07 << 4) | emm.EPSUpdateTypePeriodic, 0x00, 0x01, 0xE0}
	log := srv.log.With(zap.String("test", "tau"))
	if err := srv.processTrackingAreaUpdate(ue, innerBody, log); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// TAU Reject should be sent
	select {
	case <-ch:
		// OK — TAU Reject was sent
	case <-time.After(100 * time.Millisecond):
		t.Error("no PDU sent after TAU Reject")
	}
}

// ── processTAUComplete tests ──────────────────────────────────────────────────

func TestProcessTAUComplete_UpdatesState(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.8:36412"
	_ = setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)

	// Simulate post-TAU-Accept state
	ue.Lock()
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	ue.AttachStep = uecontext.AttachStepWaitingTAUComplete
	ue.TAUCompletePending = true
	ue.TAUCompleteGeneration = 1
	ue.PendingTAUAcceptNAS = []byte{0x07, emm.MsgTrackingAreaUpdateAccept}
	ue.Unlock()

	log := srv.log.With(zap.String("test", "tau"))
	if err := srv.processTAUComplete(ue, log); err != nil {
		t.Fatalf("processTAUComplete error: %v", err)
	}

	ue.Lock()
	state := ue.EMMState
	step := ue.AttachStep
	ue.Unlock()

	if state != emm.StateRegistered {
		t.Errorf("EMMState: got %v, want StateRegistered", state)
	}
	if step != uecontext.AttachStepNone {
		t.Errorf("AttachStep: got %d, want None(%d)", step, uecontext.AttachStepNone)
	}
}

func prepareSGsTMSIOnlyTAU(t *testing.T, srv *Server, ue *uecontext.Context, guti *emm.GUTI, tmsi uint32) []byte {
	t.Helper()
	body := buildPlainTAUNASPDU(emm.EPSUpdateTypeCombined, guti)[2:]
	vlrLifecycle := srv.sgsVLRLifecycle("vlr-1")
	vlrLifecycle.mu.RLock()
	vlrGeneration := vlrLifecycle.generation
	vlrLifecycle.mu.RUnlock()
	ue.Lock()
	ue.SGsState = uecontext.SGsUEAssociated
	ue.SGsVLRName = "vlr-1"
	ue.SGsVLRGeneration = vlrGeneration
	ue.SGsLAI = &emm.LAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, LAC: 7}
	ue.SGsPendingNewTMSI = &tmsi
	ue.SetEMMState(emm.StateTrackingAreaUpdating)
	ue.Unlock()
	opts := tauAcceptOptions{
		UpdateResult: emm.EPSUpdateResultCombinedTALAUpdated,
		LAI:          &emm.LAI{PLMN: [3]byte{0x00, 0xf1, 0x10}, LAC: 7},
		NewTMSI:      &tmsi,
	}
	setTAURequestOwner(&opts, body)
	if err := srv.sendTAUAcceptWithOptions(ue, srv.log, opts); err != nil {
		t.Fatalf("send TMSI-only TAU Accept: %v", err)
	}
	return body
}

func TestTMSIOnlyTAUAcceptWaitsForTAUCompleteAndCompletesVLRExactlyOnce(t *testing.T) {
	srv, vlr := sgsTestServer()
	const remote = "192.0.2.197:36412"
	ch := setupSendCapture(srv, remote)
	ue, guti := makeRegisteredUEWithNullKeys(srv, remote)
	markConnectedS1BindingForTest(ue)
	prepareSGsTMSIOnlyTAU(t, srv, ue, guti, 0xaabbccdd)
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TMSI-only TAU Accept")
	}

	ue.Lock()
	pending, gutiPending, step := ue.TAUCompletePending, ue.GUTIReallocPending, ue.AttachStep
	pendingTMSI, sentTMSI := ue.SGsPendingNewTMSI, ue.SGsSentNewTMSI
	ue.Unlock()
	vlr.mu.Lock()
	completeCount := vlr.tmsiReallocCompleteCount
	vlr.mu.Unlock()
	if !pending || gutiPending || step != uecontext.AttachStepWaitingTAUComplete {
		t.Fatalf("TMSI-only completion state pending=%v guti=%v step=%d", pending, gutiPending, step)
	}
	if pendingTMSI != nil || sentTMSI == nil || *sentTMSI != 0xaabbccdd {
		t.Fatalf("TMSI delivery state pending=%v sent=%v", pendingTMSI, sentTMSI)
	}
	if completeCount != 0 {
		t.Fatalf("VLR completion sent before TAU Complete: %d", completeCount)
	}

	if err := srv.processTAUComplete(ue, srv.log); err != nil {
		t.Fatalf("process TAU Complete: %v", err)
	}
	// A duplicate authenticated Complete is contained and cannot repeat the
	// SGsAP completion or any TAU completion follow-on.
	if err := srv.processTAUComplete(ue, srv.log); err != nil {
		t.Fatalf("process duplicate TAU Complete: %v", err)
	}
	ue.Lock()
	pending, step, sentTMSI = ue.TAUCompletePending, ue.AttachStep, ue.SGsSentNewTMSI
	ue.Unlock()
	vlr.mu.Lock()
	completeCount = vlr.tmsiReallocCompleteCount
	vlr.mu.Unlock()
	if pending || step != uecontext.AttachStepNone || sentTMSI != nil || completeCount != 1 {
		t.Fatalf("completed TMSI-only state pending=%v step=%d sent=%v VLR=%d", pending, step, sentTMSI, completeCount)
	}
}

func TestTMSIOnlyT3450UsesFourFreshCountsThenAbortsWithoutVLRCompletion(t *testing.T) {
	srv, vlr := sgsTestServer()
	const remote = "192.0.2.198:36412"
	ch := setupSendCapture(srv, remote)
	ue, guti := makeRegisteredUEWithNullKeys(srv, remote)
	markConnectedS1BindingForTest(ue)
	prepareSGsTMSIOnlyTAU(t, srv, ue, guti, 0x10203040)
	first := <-ch
	seen := map[byte]bool{}
	firstNAS := decodeDownlinkNASFromRawPDU(t, first)
	seen[firstNAS[5]] = true
	for retry := 1; retry <= 4; retry++ {
		ue.Lock()
		ue.StopTimer(uecontext.TimerT3450)
		ue.Unlock()
		srv.retransmitPendingTAUAccept(ue, srv.log)
		var raw []byte
		select {
		case raw = <-ch:
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("no T3450 retransmission %d", retry)
		}
		nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
		if seen[nasPDU[5]] {
			t.Fatalf("T3450 retransmission %d reused NAS sequence %d", retry, nasPDU[5])
		}
		seen[nasPDU[5]] = true
		if !bytes.Equal(firstNAS[6:], nasPDU[6:]) {
			t.Fatalf("T3450 retransmission %d changed plaintext", retry)
		}
		ue.Lock()
		gotRetry := ue.TAUCompleteRetry
		ue.Unlock()
		if gotRetry != retry {
			t.Fatalf("retry counter=%d, want %d", gotRetry, retry)
		}
	}
	ue.Lock()
	ue.StopTimer(uecontext.TimerT3450)
	countBeforeAbort := uint32(ue.DLNASCount)
	ue.Unlock()
	srv.retransmitPendingTAUAccept(ue, srv.log)
	select {
	case raw := <-ch:
		t.Fatalf("fifth T3450 expiry emitted a sixth Accept: %x", raw)
	case <-time.After(20 * time.Millisecond):
	}
	ue.Lock()
	pending, sent, redeliver, countAfterAbort := ue.TAUCompletePending, ue.SGsSentNewTMSI, ue.SGsPendingNewTMSI, uint32(ue.DLNASCount)
	ue.Unlock()
	vlr.mu.Lock()
	completeCount := vlr.tmsiReallocCompleteCount
	vlr.mu.Unlock()
	if pending || sent != nil || redeliver == nil || *redeliver != 0x10203040 {
		t.Fatalf("fifth-expiry rollback pending=%v sent=%v redeliver=%v", pending, sent, redeliver)
	}
	if countAfterAbort != countBeforeAbort || completeCount != 0 {
		t.Fatalf("fifth-expiry side effects count=%d/%d VLR=%d", countBeforeAbort, countAfterAbort, completeCount)
	}
}

func TestPendingTAURequestIdenticalRetransmitsWithoutRetryAndDifferentRequestAbortsOld(t *testing.T) {
	srv, vlr := sgsTestServer()
	const remote = "192.0.2.199:36412"
	ch := setupSendCapture(srv, remote)
	ue, guti := makeRegisteredUEWithNullKeys(srv, remote)
	markConnectedS1BindingForTest(ue)
	body := prepareSGsTMSIOnlyTAU(t, srv, ue, guti, 0x55667788)
	first := <-ch
	firstNAS := decodeDownlinkNASFromRawPDU(t, first)
	ue.Lock()
	ue.StopTimer(uecontext.TimerT3450)
	countBeforeIdentical := uint32(ue.DLNASCount)
	ue.Unlock()
	if err := srv.processTrackingAreaUpdate(ue, append([]byte(nil), body...), srv.log); err != nil {
		t.Fatalf("identical pending TAU: %v", err)
	}
	identical := <-ch
	identicalNAS := decodeDownlinkNASFromRawPDU(t, identical)
	if !bytes.Equal(firstNAS[6:], identicalNAS[6:]) || firstNAS[5] == identicalNAS[5] {
		t.Fatalf("identical request did not retransmit same plaintext with fresh COUNT: first=%x retry=%x", firstNAS, identicalNAS)
	}
	ue.Lock()
	if ue.TAUCompleteRetry != 0 || uint32(ue.DLNASCount) != countBeforeIdentical+1 || !ue.TAUCompletePending {
		t.Fatalf("identical request changed owner retry=%d count=%d pending=%v", ue.TAUCompleteRetry, ue.DLNASCount, ue.TAUCompletePending)
	}
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()

	different := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti)[2:]
	if sha256.Sum256(different) == sha256.Sum256(body) {
		t.Fatal("different-request fixture hashes identically")
	}
	if err := srv.processTrackingAreaUpdate(ue, different, srv.log); err != nil {
		t.Fatalf("different pending TAU: %v", err)
	}
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("different request did not progress to a new TAU Accept")
	}
	ue.Lock()
	pending, step := ue.TAUCompletePending, ue.AttachStep
	redeliver, sent := ue.SGsPendingNewTMSI, ue.SGsSentNewTMSI
	ue.Unlock()
	vlr.mu.Lock()
	completeCount := vlr.tmsiReallocCompleteCount
	vlr.mu.Unlock()
	if pending || step != uecontext.AttachStepNone || redeliver == nil || sent != nil || completeCount != 0 {
		t.Fatalf("different request did not abort old owner: pending=%v step=%d redeliver=%v sent=%v VLR=%d", pending, step, redeliver, sent, completeCount)
	}
}

// ── handleIdleTAUMessage tests ────────────────────────────────────────────────

func TestHandleIdleTAUMessage_UnknownGUTI(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.24:36412"
	ch := setupSendCapture(srv, remoteAddr)

	// Temp UE (as allocated by handleInitialUEMessage)
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 1001
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	// GUTI that is NOT registered in the manager
	unknownGUTI := &emm.GUTI{PLMN: [3]byte{0xFF, 0xFF, 0xFF}, MMEGI: 9999, MMEC: 9, MTMSI: 0xDEAD1234}
	nasPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, unknownGUTI)

	initialCount := srv.ueManager.Count()
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	// TAU Reject should be sent
	select {
	case <-ch:
		// OK
	case <-time.After(100 * time.Millisecond):
		t.Error("no PDU sent for TAU Reject")
	}

	// Temp UE removed from manager
	if srv.ueManager.Count() != initialCount-1 {
		t.Errorf("manager count: got %d, want %d (tempUE removed)", srv.ueManager.Count(), initialCount-1)
	}
}

func TestBuildTAUAcceptNAS_UsesCurrentTAIWithLargeAdmissionList(t *testing.T) {
	srv := newTAUTestServer()
	emergencyList, err := emm.EncodeEmergencyNumberList([]emm.EmergencyNumber{
		{Digits: "999", Category: 0},
		{Digits: "112", Category: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.nasCfg.EncodedEmergencyNumberList = emergencyList
	srv.nfCfg.MCC = "311"
	srv.nfCfg.MNC = "435"
	for tac := uint16(1); tac <= 20; tac++ {
		srv.nfCfg.TAIList = append(srv.nfCfg.TAIList, config.TAIItem{MCC: "311", MNC: "435", TAC: tac})
	}
	wantPLMN, err := security.EncodePLMN("311", "435")
	if err != nil {
		t.Fatal(err)
	}
	var currentPLMN [3]byte
	copy(currentPLMN[:], wantPLMN)

	ue, _ := makeRegisteredUEWithNullKeys(srv, "192.0.2.75:36412")
	ue.Lock()
	ue.TAI = &emm.TAI{PLMN: currentPLMN, TAC: 18}
	ue.Unlock()

	pdu, _, _, err := srv.buildTAUAcceptNAS(ue, zap.NewNop(), tauAcceptOptions{
		UpdateResult:    emm.EPSUpdateResultCombinedTALAUpdated,
		EPSBearerStatus: &emm.EPSBearerContextStatus{Bitmap: 1 << 5},
	})
	if err != nil {
		t.Fatalf("buildTAUAcceptNAS: %v", err)
	}
	plain := pdu
	if pdu[0]>>4 == emm.SecurityHeaderIntegrityProtected || pdu[0]>>4 == emm.SecurityHeaderIntegrityAndCipher {
		plain = pdu[6:]
	}
	accept, err := emm.DecodeTAUAccept(plain)
	if err != nil {
		t.Fatalf("DecodeTAUAccept: %v", err)
	}
	if len(accept.TAIList) != 1 {
		t.Fatalf("TAU Accept TAI list count got %d, want 1", len(accept.TAIList))
	}
	if got := accept.TAIList[0].PLMN[:]; !bytes.Equal(got, wantPLMN) {
		t.Fatalf("TAU Accept TAI PLMN got %x, want %x", got, wantPLMN)
	}
	if got := accept.TAIList[0].TAC; got != 18 {
		t.Fatalf("TAU Accept TAC got %d, want current TAC 18", got)
	}
	if len(accept.EmergencyNumberList) != 2 || accept.EmergencyNumberList[0].Digits != "999" || accept.EmergencyNumberList[1].Digits != "112" {
		t.Fatalf("TAU Accept emergency list got %+v", accept.EmergencyNumberList)
	}
}

func TestRegisteredTAIList_FallsBackToFirstValidConfiguredTAI(t *testing.T) {
	srv := newTAUTestServer()
	srv.nfCfg.TAIList = []config.TAIItem{
		{MCC: "99", MNC: "74", TAC: 6},
		{MCC: "001", MNC: "03", TAC: 7},
		{MCC: "001", MNC: "03", TAC: 8},
	}

	got := srv.registeredTAIList(nil)
	if len(got) != 1 || got[0].TAC != 7 {
		t.Fatalf("fallback TAI list got %+v, want only TAC 7", got)
	}
	wantPLMN, err := security.EncodePLMN("001", "03")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[0].PLMN[:], wantPLMN) {
		t.Fatalf("fallback TAI PLMN got %x, want %x", got[0].PLMN, wantPLMN)
	}
}

func TestHandleIdleTAUMessage_UnprotectedKnownGUTICannotOwnRetainedContext(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.25:36412"
	ch := setupSendCapture(srv, remoteAddr)

	// Real UE already in the manager with a known GUTI
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	realUE.Lock()
	realUE.IMSI = "001010000000001"
	realUE.Unlock()

	// Temp UE (from handleInitialUEMessage)
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempMMEID := tempUE.MMEUES1APID
	tempUE.ENBS1APID = 2002
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()
	realUE.Lock()
	oldENBID, oldRemote, oldEpoch := realUE.ENBS1APID, realUE.ENBGlobalID, realUE.S1AssociationEpoch
	oldBindingGeneration, oldULCount := realUE.S1BindingGeneration, uint32(realUE.ULNASCount)
	oldEMM, oldECM := realUE.EMMState, realUE.ECMState
	realUE.Unlock()

	countBefore := srv.ueManager.Count() // realUE + tempUE
	nasPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	// A routing-only, unprotected TAU may release only its temporary tuple.
	select {
	case raw := <-ch:
		mme, hasMME, enb, hasENB, proc := replacementTestUEIDs(t, raw)
		if proc != pdu.ProcUEContextRelease || !hasMME || !hasENB || mme != tempMMEID || enb != 2002 {
			t.Fatalf("temporary containment got proc=%d tuple={%d,%v,%d,%v}, want release {%d,true,2002,true}",
				proc, mme, hasMME, enb, hasENB, tempMMEID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no temporary UE Context Release sent")
	}

	// tempUE removed; realUE remains
	if srv.ueManager.Count() != countBefore-1 {
		t.Errorf("manager count: got %d, want %d", srv.ueManager.Count(), countBefore-1)
	}

	// The retained authenticated owner and NAS security count are untouched.
	realUE.Lock()
	state, ecm := realUE.EMMState, realUE.ECMState
	enbUEID, remote, epoch := realUE.ENBS1APID, realUE.ENBGlobalID, realUE.S1AssociationEpoch
	generation, ulCount := realUE.S1BindingGeneration, uint32(realUE.ULNASCount)
	realUE.Unlock()
	if state != oldEMM || ecm != oldECM || enbUEID != oldENBID || remote != oldRemote || epoch != oldEpoch ||
		generation != oldBindingGeneration || ulCount != oldULCount {
		t.Fatalf("unprotected TAU mutated retained owner: emm=%s/%s ecm=%s/%s tuple={%q,%d,%d}/{%q,%d,%d} generation=%d/%d ul=%d/%d",
			state, oldEMM, ecm, oldECM, remote, epoch, enbUEID, oldRemote, oldEpoch, oldENBID,
			generation, oldBindingGeneration, ulCount, oldULCount)
	}
}

// TestHandleIdleTAUMessage_RejectsWhenNBIoTRestricted covers the same-MME TAU
// enforcement gap: a subscriber barred from NB-IoT (Access-Restriction-Data
// bit 6) must not be able to keep — or move onto — an NB-IoT-designated TAC
// via TAU, per TS 23.401 §4.3.5.7 (Attach and TAU are named side by side as
// Access Restriction enforcement points).
func TestHandleIdleTAUMessage_RejectsWhenNBIoTRestricted(t *testing.T) {
	srv := newTAUTestServer()
	srv.nfCfg.TAIList = []config.TAIItem{
		{MCC: "001", MNC: "01", TAC: 1, RAT: config.TAIRatNBIoT},
	}
	const remoteAddr = "192.0.2.25:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	realUE.Lock()
	realUE.IMSI = "001010000000002"
	realUE.AccessRestrictionData = gateway.AccessRestrictNBIoT
	realUE.SetECMState(emm.ECMIdle)
	realUE.Unlock()

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 2003
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	tai := &ies.TAI{MCC: "001", MNC: "01", TAC: 1}
	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.handleIdleTAUMessage(tempUE, tai, nasPDU)

	var raw []byte
	select {
	case raw = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Reject sent")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, raw)
	if got, want := gotNAS[1], uint8(emm.MsgTrackingAreaUpdateReject); got != want {
		t.Fatalf("NAS msg type got %#x, want %#x", got, want)
	}
	if got, want := gotNAS[2], uint8(emm.CauseEPSServicesNotAllowed); got != want {
		t.Fatalf("EMM cause got %#x, want %#x", got, want)
	}
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); ok {
		t.Fatal("UE still present after NB-IoT-restricted TAU reject")
	}
}

// TestHandleIdleTAUMessage_AllowsNBIoTRestrictedOffNBIoTTAC confirms the same
// subscriber is not rejected when the TAU's TAI is an ordinary WB-E-UTRAN TAC
// — bit 6 only blocks NB-IoT access, not this subscriber's TAU in general.
func TestHandleIdleTAUMessage_AllowsNBIoTRestrictedOffNBIoTTAC(t *testing.T) {
	srv := newTAUTestServer()
	// No RAT set: TAC 1 is ordinary WB-E-UTRAN.
	srv.nfCfg.TAIList = []config.TAIItem{
		{MCC: "001", MNC: "01", TAC: 1},
	}
	const remoteAddr = "192.0.2.25:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	realUE.Lock()
	realUE.IMSI = "001010000000003"
	realUE.AccessRestrictionData = gateway.AccessRestrictNBIoT
	realUE.SetECMState(emm.ECMIdle)
	realUE.Unlock()

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 2004
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	tai := &ies.TAI{MCC: "001", MNC: "01", TAC: 1}
	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.handleIdleTAUMessage(tempUE, tai, nasPDU)

	select {
	case <-ch:
		// TAU Accept (or other DL NAS) sent — TAU proceeded normally.
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDU sent — TAU should have proceeded off an NB-IoT TAC")
	}
	if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); !ok {
		t.Fatal("UE removed despite not being on an NB-IoT TAC")
	}
}

func TestHandleIdleTAUMessage_InactiveInitialUEReleasesS1AfterTAUAccept(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.75:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 2030
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDU sent after TAU Accept")
	}

	var release []byte
	select {
	case release = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no UE Context Release Command after inactive InitialUE TAU")
	}
	msg, err := pdu.Decode(release)
	if err != nil {
		t.Fatalf("decode release command: %v", err)
	}
	if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcUEContextRelease {
		t.Fatalf("PDU got type=%s proc=%d, want UE Context Release Command", msg.Type, msg.ProcedureCode)
	}

	realUE.Lock()
	defer realUE.Unlock()
	if !realUE.S1ReleasePending {
		t.Fatal("inactive InitialUE TAU did not start preserved S1 release")
	}
	if realUE.S1BindingState != uecontext.S1BindingReleasePending {
		t.Fatalf("S1BindingState got %s, want %s", realUE.S1BindingState, uecontext.S1BindingReleasePending)
	}
}

func TestHandleIdleTAUMessage_GUTIReallocationDefersReleaseUntilTAUComplete(t *testing.T) {
	srv := newTAUTestServer()
	srv.operCfg.TAU.ReallocateGUTI = true
	const remoteAddr = "192.0.2.76:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	realUE.Lock()
	realUE.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, State: "active"}
	realUE.SetECMState(emm.ECMIdle)
	realUE.Unlock()
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 2031
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	srv.handleIdleTAUMessage(tempUE, nil, buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1))
	select {
	case <-ch: // TAU Accept, carrying the new GUTI
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent")
	}
	select {
	case unexpected := <-ch:
		t.Fatalf("release sent before required TAU Complete: %x", unexpected)
	case <-time.After(25 * time.Millisecond):
	}
	realUE.Lock()
	deferred := realUE.IdleTAUReleaseAfterComplete
	mmeID := realUE.MMEUES1APID
	realUE.Unlock()
	if !deferred {
		t.Fatal("InitialUE inactive TAU release was not deferred for TAU Complete")
	}
	if err := srv.processTAUComplete(realUE, srv.log); err != nil {
		t.Fatalf("process TAU Complete: %v", err)
	}
	select {
	case release := <-ch:
		msg, err := pdu.Decode(release)
		if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("post-complete PDU is not UE Context Release Command: err=%v pdu=%x", err, release)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no release sent after TAU Complete")
	}
	srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(2031)},
	})
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ECMState != emm.ECMIdle {
		t.Fatalf("ECM state got %s, want ECM-IDLE after Release Complete", realUE.ECMState)
	}
	if realUE.PDNs["internet"] == nil {
		t.Fatal("S1 release removed retained PDN")
	}
}

func TestHandleIdleTAUMessage_RepeatedSameAssociationIdleTAUsRetireEachBinding(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.79:36412"
	ch := setupSendCapture(srv, remoteAddr)
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	realUE.Lock()
	realUE.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, State: "active"}
	realUE.SetECMState(emm.ECMIdle)
	realUE.Unlock()

	for i := uint32(0); i < 5; i++ {
		enbID := uint32(2040) + i
		tempUE := srv.ueManager.Allocate()
		tempUE.Lock()
		tempUE.ENBS1APID = enbID
		tempUE.ENBGlobalID = remoteAddr
		tempUE.Unlock()
		srv.handleIdleTAUMessage(tempUE, nil,
			buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, i+1))
		select {
		case raw := <-ch: // TAU Accept
			msg, err := pdu.Decode(raw)
			if err != nil || msg.ProcedureCode == pdu.ProcUEContextRelease {
				t.Fatalf("iteration %d: first PDU was not TAU Accept: err=%v pdu=%x", i, err, raw)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no TAU Accept", i)
		}
		var releaseMsg *pdu.PDU
		select {
		case release := <-ch:
			msg, err := pdu.Decode(release)
			if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
				t.Fatalf("iteration %d: expected UE Context Release Command, err=%v pdu=%x", i, err, release)
			}
			releaseMsg = msg
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no S1 release", i)
		}
		mmeID, gotENBID := decodeUES1APIDsFromReleaseCommand(t, releaseMsg)
		if gotENBID != enbID {
			t.Fatalf("iteration %d: release eNB ID got %d, want %d", i, gotENBID, enbID)
		}
		srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(gotENBID)},
		})
		if got, want := srv.ueManager.Count(), 1; got != want {
			t.Fatalf("iteration %d: temporary UE contexts got %d, want %d", i, got, want)
		}
		select {
		case unexpected := <-ch:
			t.Fatalf("iteration %d: unexpected third PDU (possible superseded-binding release): %x", i, unexpected)
		case <-time.After(10 * time.Millisecond):
		}
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 0 || realUE.ENBGlobalID != "" || realUE.S1BindingGeneration != 5 || realUE.ECMState != emm.ECMIdle {
		t.Fatalf("final binding got enb_ue_id=%d remote=%q generation=%d ecm=%s, want idle generation 5", realUE.ENBS1APID, realUE.ENBGlobalID, realUE.S1BindingGeneration, realUE.ECMState)
	}
	if len(realUE.ObsoleteS1Releases) != 0 {
		t.Fatalf("same-association replacements accumulated obsolete releases: %+v", realUE.ObsoleteS1Releases)
	}
	if realUE.PDNs["internet"] == nil {
		t.Fatal("repeated same-association TAUs removed retained PDN")
	}
}

// A plain InitialUE TAU is authoritative only from ECM-IDLE. Exercise three
// successive idle resumptions on different associations and positively retire
// each before the next; unacknowledged connected collisions are covered by the
// authentication-containment tests below and must not use the legacy rebind.
func TestHandleIdleTAUMessage_SequentialCrossAssociationIdleBindingsRetireExactly(t *testing.T) {
	srv := newTAUTestServer()
	remoteAddrs := []string{
		"192.0.2.81:36412",
		"192.0.2.82:36412",
		"192.0.2.83:36412",
	}
	chs := make([]chan []byte, len(remoteAddrs))
	for i, remoteAddr := range remoteAddrs {
		chs[i] = setupSendCapture(srv, remoteAddr)
	}
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddrs[0])
	setTAUTestUEIdle(realUE)

	enbIDs := []uint32{5000, 5001, 5002}
	for i, enbID := range enbIDs {
		tempUE := srv.ueManager.Allocate()
		tempUE.Lock()
		tempUE.ENBS1APID = enbID
		tempUE.ENBGlobalID = remoteAddrs[i]
		tempUE.Unlock()
		srv.handleIdleTAUMessage(tempUE, nil,
			buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, uint32(i+1)))
		select {
		case <-chs[i]: // TAU Accept
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no TAU Accept", i)
		}
		var releaseMsg *pdu.PDU
		select {
		case raw := <-chs[i]:
			msg, err := pdu.Decode(raw)
			if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
				t.Fatalf("iteration %d: inactive binding release got msg=%+v err=%v", i, msg, err)
			}
			releaseMsg = msg
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no S1 release", i)
		}
		mmeID, gotENBID := decodeUES1APIDsFromReleaseCommand(t, releaseMsg)
		if gotENBID != enbID {
			t.Fatalf("iteration %d: release eNB ID got %d, want %d", i, gotENBID, enbID)
		}
		srv.handleUEContextReleaseComplete(remoteAddrs[i], nil, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(gotENBID)},
		})
	}

	realUE.Lock()
	defer realUE.Unlock()
	if len(realUE.ObsoleteS1Releases) != 0 {
		t.Fatalf("obsolete bindings got %+v, want none left", realUE.ObsoleteS1Releases)
	}
	if realUE.ENBS1APID != 0 || realUE.ENBGlobalID != "" || realUE.ECMState != emm.ECMIdle {
		t.Fatalf("final binding got eNB=%d remote=%q ecm=%s, want idle", realUE.ENBS1APID, realUE.ENBGlobalID, realUE.ECMState)
	}
}

// ── handleIdleTAUMessage: ECMState fix (review fix 1) ────────────────────────

func TestHandleIdleTAUMessage_SetsECMConnected(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.34:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 3003
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDU sent — TAU Accept expected")
	}

	realUE.Lock()
	ecm := realUE.ECMState
	realUE.Unlock()

	if ecm != emm.ECMConnected {
		t.Errorf("ECMState after idle TAU: got %v, want ECMConnected", ecm)
	}
}

func TestHandleIdleTAUMessage_ActiveFlagTriggersInitialContextSetup(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.59:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = bytes.Repeat([]byte{10}, 4)
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5005
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, true, guti, 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case first := <-ch:
		msg, err := pdu.Decode(first)
		if err != nil {
			t.Fatalf("decode ICS PDU: %v", err)
		}
		if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcInitialContextSetup {
			t.Fatalf("PDU got type=%s proc=%d, want InitialContextSetup", msg.Type, msg.ProcedureCode)
		}
		gotNAS := decodeNASPDUFromInitialContextSetup(t, msg)
		if len(gotNAS) == 0 {
			t.Fatal("InitialContextSetup missing embedded TAU Accept NAS")
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no Initial Context Setup sent for active-flag idle TAU")
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.AttachStep != uecontext.AttachStepWaitingICSRespTAU {
		t.Fatalf("AttachStep got %d, want WaitingICSRespTAU", realUE.AttachStep)
	}
}

func TestHandleIdleTAUMessage_ActiveTAUSameAssociationWaitsForExactOldTerminal(t *testing.T) {
	srv := newTAUTestServer()
	srv.s11 = newReplacementOwnedS11(srv)
	const remoteAddr = "192.0.2.60:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMConnected)
	realUE.ENBS1APID = 5005
	realUE.S1BindingGeneration = 9
	realUE.S1BindingState = uecontext.S1BindingActive
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = bytes.Repeat([]byte{10}, 4)
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection: "internet", PDNType: 1, QCI: 9, ARPPriority: 8,
			APNAMBRDown: 100000, APNAMBRUp: 100000,
		},
	}
	mmeID := realUE.MMEUES1APID
	realUE.Unlock()
	configureReplacementPDN(t, srv, realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempMMEID := tempUE.MMEUES1APID
	tempUE.ENBS1APID = 5006
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, true, guti, 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	for index, want := range []struct{ mme, enb uint32 }{{tempMMEID, 5006}, {mmeID, 5005}} {
		raw := mustReceiveReplacementTest(t, ch, "active TAU BBM release")
		msg, err := pdu.Decode(raw)
		if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("release %d got msg=%+v err=%v", index, msg, err)
		}
		gotMME, gotENB := decodeUES1APIDsFromReleaseCommand(t, msg)
		if gotMME != want.mme || gotENB != want.enb {
			t.Fatalf("release %d IDs=(%d,%d), want (%d,%d)", index, gotMME, gotENB, want.mme, want.enb)
		}
	}

	realUE.Lock()
	if realUE.ENBS1APID != 5005 || realUE.ENBGlobalID != remoteAddr ||
		realUE.S1BindingGeneration != 9 || uint32(realUE.ULNASCount) != 0 {
		t.Fatalf("retained binding/count changed before terminal: enb=%d remote=%q generation=%d ul=%d",
			realUE.ENBS1APID, realUE.ENBGlobalID, realUE.S1BindingGeneration, realUE.ULNASCount)
	}
	realUE.Unlock()

	// A late eNB Release Request joins the already-open exact old barrier. The
	// one owned Release Command was already submitted, so the join must not
	// create a duplicate sender or rewrite its tuple.
	srv.handleUEContextReleaseRequest(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(5005)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 21)},
	})
	select {
	case late := <-ch:
		t.Fatalf("late joined request emitted duplicate Release Command: %x", late)
	default:
	}

	srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(5005)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("BBM TAU terminal emitted collision ICS/Accept: %x", raw)
	default:
	}
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.EMMState != emm.StateRegistered || realUE.ECMState != emm.ECMIdle ||
		realUE.ENBS1APID != 0 || realUE.ENBGlobalID != "" || realUE.S1BindingGeneration != 10 ||
		uint32(realUE.ULNASCount) != 0 {
		t.Fatalf("BBM TAU did not preserve count/converge idle: emm=%s ecm=%s enb=%d remote=%q generation=%d ul=%d",
			realUE.EMMState, realUE.ECMState, realUE.ENBS1APID, realUE.ENBGlobalID,
			realUE.S1BindingGeneration, realUE.ULNASCount)
	}
}

func TestHandleIdleTAUMessage_UnprotectedCompetingActiveFlagTAUOnlyReleasesTemporaryTuple(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.66:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = []byte{198, 51, 100, 154}
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
		"ims": {
			ServiceSelection:        "ims",
			PDNType:                 1,
			QCI:                     5,
			ARPPriority:             1,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                     "internet",
			DefaultEBI:              5,
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			SGWC_TEID:               0x1001,
			SGWU_TEID:               0x2002,
			SGWU_IP:                 []byte{198, 51, 100, 154},
			NASAccepted:             true,
			ERABEstablished:         true,
			ModifyBearerSent:        true,
			ModifyBearerAccepted:    true,
		},
		"ims": {
			APN:                     "ims",
			DefaultEBI:              6,
			PDNType:                 1,
			QCI:                     5,
			ARPPriority:             1,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			SGWC_TEID:               0x3003,
			SGWU_TEID:               0x4004,
			SGWU_IP:                 []byte{198, 51, 100, 155},
			NASAccepted:             true,
			ERABEstablished:         true,
			ModifyBearerSent:        true,
			ModifyBearerAccepted:    true,
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE1 := srv.ueManager.Allocate()
	tempUE1.Lock()
	tempUE1.ENBS1APID = 5101
	tempUE1.ENBGlobalID = remoteAddr
	tempUE1.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, true, guti, 1)
	srv.handleIdleTAUMessage(tempUE1, nil, nasPDU)

	select {
	case first := <-ch:
		msg, err := pdu.Decode(first)
		if err != nil {
			t.Fatalf("decode first ICS PDU: %v", err)
		}
		if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcInitialContextSetup {
			t.Fatalf("first PDU got type=%s proc=%d, want InitialContextSetup", msg.Type, msg.ProcedureCode)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no first Initial Context Setup sent for active-flag idle TAU")
	}

	tempUE2 := srv.ueManager.Allocate()
	tempUE2.Lock()
	tempUE2.ENBS1APID = 5102
	tempUE2.ENBGlobalID = remoteAddr
	tempUE2.Unlock()

	srv.handleIdleTAUMessage(tempUE2, nil, nasPDU)

	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil || msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("temporary containment got msg=%+v err=%v, want UE Context Release only", msg, err)
		}
		gotMMEID, gotENBID := decodeUES1APIDsFromReleaseCommand(t, msg)
		if gotMMEID != tempUE2.MMEUES1APID || gotENBID != 5102 {
			t.Fatalf("temporary Release IDs=(%d,%d), want (%d,5102)", gotMMEID, gotENBID, tempUE2.MMEUES1APID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no lower-layer release for unprotected competing active TAU")
	}
	select {
	case unexpected := <-ch:
		t.Fatalf("unprotected competing TAU emitted NAS/extra S1 PDU: %x", unexpected)
	case <-time.After(20 * time.Millisecond):
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 5101 {
		t.Fatalf("winning ENBS1APID got %d, want 5101", realUE.ENBS1APID)
	}
	if realUE.AttachStep != uecontext.AttachStepWaitingICSRespTAU {
		t.Fatalf("AttachStep got %d, want WaitingICSRespTAU", realUE.AttachStep)
	}
	if realUE.ECMState != emm.ECMConnected {
		t.Fatalf("ECMState got %v, want ECMConnected", realUE.ECMState)
	}
}

func TestHandleIdleTAUMessage_ActiveFlagResumesRetainedActiveBearers(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.65:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = []byte{198, 51, 100, 154}
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
		"ims": {
			ServiceSelection:        "ims",
			PDNType:                 1,
			QCI:                     5,
			ARPPriority:             1,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
		"mms": {
			ServiceSelection:        "mms",
			PDNType:                 1,
			QCI:                     8,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                  "internet",
			DefaultEBI:           5,
			SGWC_TEID:            0x1001,
			SGWU_TEID:            0x2002,
			SGWU_IP:              []byte{198, 51, 100, 154},
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			SGWC_TEID:            0x3003,
			SGWU_TEID:            0x4004,
			SGWU_IP:              []byte{198, 51, 100, 155},
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
		"mms": {
			APN:                  "mms",
			DefaultEBI:           9,
			SGWC_TEID:            0x5005,
			SGWU_TEID:            0x6006,
			SGWU_IP:              []byte{198, 51, 100, 156},
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
	}
	realUE.DedicatedBearers = map[uint8]*uecontext.DedicatedBearerContext{
		7: {
			AssignedEBI:     7,
			LinkedEBI:       6,
			QCI:             2,
			ARP:             0x10,
			SGWS1UTEID:      0x11111111,
			SGWS1UIP:        []byte{198, 51, 100, 157},
			NASAccepted:     true,
			ERABEstablished: true,
			State:           "active",
		},
		8: {
			AssignedEBI:     8,
			LinkedEBI:       6,
			QCI:             1,
			ARP:             0x08,
			SGWS1UTEID:      0x22222222,
			SGWS1UIP:        []byte{10, 99, 0, 5},
			NASAccepted:     true,
			ERABEstablished: true,
			State:           "active",
		},
	}
	clearUEAccessPathsLocked(realUE)
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5008
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := protectNullTAUNASPDU(t, realUE, append(
		buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypeCombinedIMSIAttach, true, guti),
		0x57, 0x02, 0x20, 0x00, // UE reports only EBI 5 active
	), 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case second := <-ch:
		msg, err := pdu.Decode(second)
		if err != nil {
			t.Fatalf("decode ICS PDU: %v", err)
		}
		if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcInitialContextSetup {
			t.Fatalf("PDU got type=%s proc=%d, want InitialContextSetup", msg.Type, msg.ProcedureCode)
		}
		gotNAS := decodeNASPDUFromInitialContextSetup(t, msg)
		if len(gotNAS) == 0 {
			t.Fatal("resume ICS missing embedded TAU Accept NAS")
		}
		plain := gotNAS
		if gotNAS[0]>>4 != 0 {
			plain = gotNAS[6:]
		}
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil {
			t.Fatalf("DecodeTAUAccept from resume ICS: %v plain=%x", err, plain)
		}
		if accept.EPSBearerStatus == nil {
			t.Fatal("resume ICS TAU Accept missing EPS bearer context status")
		}
		if got, want := accept.EPSBearerStatus.Bitmap, uint16(1<<5); got != want {
			t.Fatalf("resume ICS TAU Accept EPS bearer status got %#x, want %#x", got, want)
		}

		ieList, err := pdu.DecodeIEContainer(msg.Value)
		if err != nil {
			t.Fatalf("decode ICS IE list: %v", err)
		}
		var erabList []byte
		for _, ie := range ieList {
			if ie.ID == pdu.IEERABToBeSetupListCtxtSUReq {
				erabList = ie.Value
				break
			}
		}
		if len(erabList) == 0 {
			t.Fatal("resume ICS missing E-RABToBeSetupListCtxtSUReq")
		}
		items := decodeResumeICSErabList(t, erabList)
		if got, want := len(items), 1; got != want {
			t.Fatalf("resume ICS item count got %d, want %d", got, want)
		}
		gotEBIs := []uint8{items[0].EBI}
		if got, want := gotEBIs, []uint8{5}; !reflect.DeepEqual(got, want) {
			t.Fatalf("resume ICS EBIs got %v, want %v", got, want)
		}
		if !items[0].NASPDUPresent {
			t.Fatal("resume ICS first item missing embedded TAU Accept NAS")
		}
		if items[0].EBI != 5 {
			t.Fatalf("resume ICS first EBI got %d, want 5", items[0].EBI)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no Initial Context Setup sent for active-flag idle TAU")
	}
}

func TestHandleIdleTAUMessage_BearerStatusMismatchIncludesTAUAcceptStatus(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.60:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.DefaultEBI = 5
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                  "internet",
			DefaultEBI:           5,
			SGWC_TEID:            0x1001,
			SGWU_TEID:            0x2002,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			SGWC_TEID:            0x3003,
			SGWU_TEID:            0x4004,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5006
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := protectNullTAUNASPDU(t, realUE, append(
		buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti),
		0x57, 0x02, 0x20, 0x00, // UE reports only EBI 5 active; MME also has stale extra bearers
	), 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case first := <-ch:
		gotNAS := decodeDownlinkNASFromRawPDU(t, first)
		if len(gotNAS) < 7 {
			t.Fatalf("TAU Accept NAS too short: %x", gotNAS)
		}
		plain := gotNAS
		if gotNAS[0]>>4 != 0 {
			plain = gotNAS[6:]
		}
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil {
			t.Fatalf("DecodeTAUAccept: %v plain=%x", err, plain)
		}
		if accept.EPSBearerStatus == nil {
			t.Fatal("TAU Accept missing EPS bearer context status on mismatch")
		}
		if got, want := accept.EPSBearerStatus.Bitmap, uint16(1<<5); got != want {
			t.Fatalf("TAU Accept EPS bearer status got %#x, want %#x", got, want)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent")
	}

	realUE.Lock()
	defer realUE.Unlock()
	if got := realUE.PDNs["internet"].State; got != "active" {
		t.Fatalf("internet PDN state got %q, want active", got)
	}
	if got := realUE.PDNs["ims"].State; got != "tau-suspended" {
		t.Fatalf("ims PDN state got %q, want tau-suspended", got)
	}
	if realUE.PDNs["ims"].NASAccepted || realUE.PDNs["ims"].ERABEstablished || realUE.PDNs["ims"].ModifyBearerAccepted {
		t.Fatal("ims PDN should be suspended in MME state after TAU mismatch")
	}
}

func TestHandleIdleTAUMessage_CombinedTAUMismatchPreservesRetainedBearers(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.66:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.DefaultEBI = 5
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                  "internet",
			DefaultEBI:           5,
			SGWC_TEID:            0x1001,
			SGWU_TEID:            0x2002,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "idle",
		},
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			SGWC_TEID:            0x3003,
			SGWU_TEID:            0x4004,
			NASAccepted:          true,
			ERABEstablished:      false,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "idle",
		},
		"mms": {
			APN:                  "mms",
			DefaultEBI:           9,
			SGWC_TEID:            0x5005,
			SGWU_TEID:            0x6006,
			NASAccepted:          true,
			ERABEstablished:      false,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "idle",
		},
	}
	realUE.DedicatedBearers = map[uint8]*uecontext.DedicatedBearerContext{
		7: {
			AssignedEBI:     7,
			LinkedEBI:       6,
			QCI:             2,
			ARP:             0x10,
			SGWS1UTEID:      0x11111111,
			NASAccepted:     true,
			ERABEstablished: false,
			State:           "idle",
		},
		8: {
			AssignedEBI:     8,
			LinkedEBI:       6,
			QCI:             1,
			ARP:             0x08,
			SGWS1UTEID:      0x22222222,
			NASAccepted:     true,
			ERABEstablished: false,
			State:           "idle",
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5009
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := protectNullTAUNASPDU(t, realUE, append(
		buildPlainTAUNASPDU(emm.EPSUpdateTypeCombined, guti),
		0x57, 0x02, 0x20, 0x00,
	), 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case first := <-ch:
		gotNAS := decodeDownlinkNASFromRawPDU(t, first)
		if len(gotNAS) < 7 {
			t.Fatalf("TAU Accept NAS too short: %x", gotNAS)
		}
		plain := gotNAS
		if gotNAS[0]>>4 != 0 {
			plain = gotNAS[6:]
		}
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil {
			t.Fatalf("DecodeTAUAccept: %v plain=%x", err, plain)
		}
		if accept.EPSBearerStatus == nil {
			t.Fatal("TAU Accept missing EPS bearer context status on mismatch")
		}
		if got, want := accept.EPSBearerStatus.Bitmap, uint16((1<<5)|(1<<6)|(1<<7)|(1<<8)|(1<<9)); got != want {
			t.Fatalf("TAU Accept EPS bearer status got %#x, want %#x", got, want)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent")
	}

	realUE.Lock()
	defer realUE.Unlock()
	if got := realUE.PDNs["ims"].State; got != "idle" {
		t.Fatalf("ims PDN state got %q, want idle", got)
	}
	if got := realUE.PDNs["mms"].State; got != "idle" {
		t.Fatalf("mms PDN state got %q, want idle", got)
	}
	if got := realUE.DedicatedBearers[7].State; got != "idle" {
		t.Fatalf("dedicated bearer 7 state got %q, want idle", got)
	}
	if got := realUE.DedicatedBearers[8].State; got != "idle" {
		t.Fatalf("dedicated bearer 8 state got %q, want idle", got)
	}
}

func TestHandleIdleTAUMessage_IncludesMMEBearerStatusByDefault(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.64:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.DefaultEBI = 5
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                  "internet",
			DefaultEBI:           5,
			SGWC_TEID:            0x1001,
			SGWU_TEID:            0x2002,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
		"ims": {
			APN:                  "ims",
			DefaultEBI:           6,
			SGWC_TEID:            0x3003,
			SGWU_TEID:            0x4004,
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5007
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	srv.handleIdleTAUMessage(tempUE, nil, buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1))

	select {
	case first := <-ch:
		gotNAS := decodeDownlinkNASFromRawPDU(t, first)
		if len(gotNAS) < 7 {
			t.Fatalf("TAU Accept NAS too short: %x", gotNAS)
		}
		plain := gotNAS
		if gotNAS[0]>>4 != 0 {
			plain = gotNAS[6:]
		}
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil {
			t.Fatalf("DecodeTAUAccept: %v plain=%x", err, plain)
		}
		if accept.EPSBearerStatus == nil {
			t.Fatal("TAU Accept missing EPS bearer context status")
		}
		if got, want := accept.EPSBearerStatus.Bitmap, uint16((1<<5)|(1<<6)); got != want {
			t.Fatalf("TAU Accept EPS bearer status got %#x, want %#x", got, want)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent")
	}
}

// TestHandleIdleTAU_DisconnectPreservesEPSContext verifies that an eNB
// disconnect during TAU is S1-only cleanup. The registered UE and S11 session
// must survive so a retransmitted TAU/Service Request can rebind to it.
func TestHandleIdleTAU_DisconnectPreservesEPSContext(t *testing.T) {
	srv := newTAUTestServer()
	srv.operCfg.TAU.ReallocateGUTI = true
	const remoteAddr = "192.0.2.35:36412"
	_ = setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SGWC_TEID = 0xBEEF // simulate active S11 session
	realUE.Unlock()
	configureReplacementPDN(t, srv, realUE)
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 4004
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	// After idle TAU the realUE is ECMConnected. Simulate eNB disconnect.
	srv.handleDisconnect(remoteAddr)

	found, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID)
	if !ok {
		t.Fatal("UE removed after eNB disconnect during TAU")
	}
	found.Lock()
	ecmState := found.ECMState
	sgwcTEID := found.SGWC_TEID
	enbID := found.ENBGlobalID
	pending := found.GUTIReallocPending
	tauCompletePending := found.TAUCompletePending
	found.Unlock()
	if ecmState != emm.ECMIdle {
		t.Fatalf("ECM state got %s, want ECM-IDLE", ecmState)
	}
	if sgwcTEID != 0xBEEF {
		t.Fatalf("SGWC TEID got %#x, want %#x", sgwcTEID, uint32(0xBEEF))
	}
	if enbID != "" {
		t.Fatalf("ENBGlobalID got %q, want empty", enbID)
	}
	if pending || tauCompletePending {
		t.Fatalf("association loss did not abort TAU completion: guti=%v tau_complete=%v", pending, tauCompletePending)
	}
	if owner, ok := srv.ueManager.GetByGUTI(uecontext.SerialiseGUTI(guti)); !ok || owner != realUE {
		t.Fatal("association-loss rollback did not preserve the old GUTI owner")
	}
}

// ── sendTAUAccept / GUTI update test ──────────────────────────────────────────

func TestSendTAUAccept_GUTIReallocationPendingAliases(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.33:36412"
	_ = setupSendCapture(srv, remoteAddr)

	ue, oldGUTI := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	oldGUTIStr := uecontext.SerialiseGUTI(oldGUTI)

	log := srv.log.With(zap.String("test", "tau"))
	if err := srv.sendTAUAcceptWithGUTIReallocation(ue, log, "test"); err != nil {
		t.Fatalf("sendTAUAccept error: %v", err)
	}

	found, ok := srv.ueManager.GetByGUTI(oldGUTIStr)
	if !ok || found != ue {
		t.Fatal("old GUTI no longer resolves during pending GUTI reallocation")
	}

	ue.Lock()
	primaryGUTI := ue.GUTI
	pendingGUTI := ue.PendingGUTI
	pending := ue.GUTIReallocPending
	ue.Unlock()

	if !pending || pendingGUTI == nil {
		t.Fatalf("pending GUTI state not set: pending=%v pending_guti=%v", pending, pendingGUTI)
	}
	if primaryGUTI == nil || uecontext.SerialiseGUTI(primaryGUTI) != oldGUTIStr {
		t.Fatalf("primary GUTI changed before TAU Complete: got %v want %s", primaryGUTI, oldGUTIStr)
	}
	newGUTIStr := uecontext.SerialiseGUTI(pendingGUTI)
	if newGUTIStr == oldGUTIStr {
		t.Error("GUTI was not reallocated")
	}
	found, ok = srv.ueManager.GetByGUTI(newGUTIStr)
	if !ok || found != ue {
		t.Fatal("pending new GUTI does not resolve during pending GUTI reallocation")
	}

	if err := srv.processTAUComplete(ue, log); err != nil {
		t.Fatalf("processTAUComplete error: %v", err)
	}
	if _, ok := srv.ueManager.GetByGUTI(oldGUTIStr); ok {
		t.Fatal("old GUTI still resolves after TAU Complete commit")
	}
	found, ok = srv.ueManager.GetByGUTI(newGUTIStr)
	if !ok || found != ue {
		t.Fatal("new GUTI does not resolve after TAU Complete commit")
	}
	ue.Lock()
	primaryGUTI = ue.GUTI
	pendingGUTI = ue.PendingGUTI
	pending = ue.GUTIReallocPending
	ue.Unlock()
	if primaryGUTI == nil || uecontext.SerialiseGUTI(primaryGUTI) != newGUTIStr {
		t.Fatalf("primary GUTI not committed to new GUTI")
	}
	if pending || pendingGUTI != nil {
		t.Fatalf("pending GUTI state not cleared after commit: pending=%v pending_guti=%v", pending, pendingGUTI)
	}
}

func TestT3450RetransmitsStoredTAUAccept(t *testing.T) {
	srv := newTAUTestServer()
	emergencyList, err := emm.EncodeEmergencyNumberList([]emm.EmergencyNumber{
		{Digits: "999", Category: 0},
		{Digits: "112", Category: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.nasCfg.EncodedEmergencyNumberList = emergencyList
	const remoteAddr = "192.0.2.37:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	markConnectedS1BindingForTest(ue)
	log := srv.log.With(zap.String("test", "tau-t3450"))
	if err := srv.sendTAUAcceptWithGUTIReallocation(ue, log, "test"); err != nil {
		t.Fatalf("sendTAUAccept error: %v", err)
	}

	var first []byte
	select {
	case first = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no initial TAU Accept sent")
	}

	ue.Lock()
	stored := append([]byte(nil), ue.PendingTAUAcceptNAS...)
	retryBefore := ue.GUTIReallocRetry
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()
	if !bytes.Contains(first, stored) {
		t.Fatalf("sent S1AP PDU does not contain stored TAU Accept NAS: sent=%x stored=%x", first, stored)
	}
	if !bytes.Contains(stored, emergencyList) {
		t.Fatalf("stored TAU Accept missing Emergency number list IE: %x", stored)
	}

	srv.retransmitPendingTAUAccept(ue, log)

	var retry []byte
	select {
	case retry = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no retransmitted TAU Accept sent")
	}
	firstNAS := decodeDownlinkNASFromRawPDU(t, first)
	retryNAS := decodeDownlinkNASFromRawPDU(t, retry)
	if len(firstNAS) < 7 || len(retryNAS) < 7 {
		t.Fatalf("protected TAU Accept too short: first=%x retry=%x", firstNAS, retryNAS)
	}
	if bytes.Equal(retryNAS, firstNAS) {
		t.Fatalf("T3450 retransmission reused protected NAS bytes/count: %x", retryNAS)
	}
	if firstNAS[5] == retryNAS[5] {
		t.Fatalf("T3450 retransmission reused NAS sequence number %d", retryNAS[5])
	}
	if !bytes.Equal(firstNAS[6:], retryNAS[6:]) {
		t.Fatalf("T3450 retransmission changed TAU Accept plaintext: first=%x retry=%x", firstNAS[6:], retryNAS[6:])
	}
	ue.Lock()
	retryAfter := ue.GUTIReallocRetry
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()
	if retryAfter != retryBefore+1 {
		t.Fatalf("retry count got %d, want %d", retryAfter, retryBefore+1)
	}
}

func TestHandleIdleTAUMessage_UnprotectedOldGUTIRetryCannotRebindConnectedPendingReallocation(t *testing.T) {
	srv := newTAUTestServer()
	srv.operCfg.TAU.ReallocateGUTI = true
	const remoteAddr = "192.0.2.36:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, oldGUTI := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	setTAUTestUEIdle(realUE)
	oldGUTIStr := uecontext.SerialiseGUTI(oldGUTI)

	tempUE1 := srv.ueManager.Allocate()
	tempUE1.Lock()
	tempUE1.ENBS1APID = 5001
	tempUE1.ENBGlobalID = remoteAddr
	tempUE1.Unlock()

	srv.handleIdleTAUMessage(tempUE1, nil,
		buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, oldGUTI, 1))
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no first TAU Accept sent")
	}

	realUE.Lock()
	firstPending := realUE.PendingGUTI
	pending := realUE.GUTIReallocPending
	realUE.Unlock()
	if !pending || firstPending == nil {
		t.Fatalf("first TAU did not create pending GUTI reallocation")
	}
	if found, ok := srv.ueManager.GetByGUTI(oldGUTIStr); !ok || found != realUE {
		t.Fatalf("old GUTI no longer resolves after first TAU Accept")
	}

	tempUE2 := srv.ueManager.Allocate()
	tempUE2.Lock()
	tempUE2.ENBS1APID = 5002
	tempUE2.ENBGlobalID = remoteAddr
	tempUE2.Unlock()

	srv.handleIdleTAUMessage(tempUE2, nil,
		buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, oldGUTI, 2))
	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("unprotected retry got msg=%+v err=%v, want temporary S1 release", msg, err)
		}
		gotMMEID, gotENBID := decodeUES1APIDsFromReleaseCommand(t, msg)
		if gotMMEID != tempUE2.MMEUES1APID || gotENBID != 5002 {
			t.Fatalf("temporary release IDs=(%d,%d), want (%d,5002)", gotMMEID, gotENBID, tempUE2.MMEUES1APID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no temporary release for unprotected old-GUTI retry")
	}

	if found, ok := srv.ueManager.GetByGUTI(oldGUTIStr); !ok || found != realUE {
		t.Fatalf("old GUTI no longer resolves after retransmitted TAU")
	}
	realUE.Lock()
	secondPending := realUE.PendingGUTI
	retry := realUE.GUTIReallocRetry
	enbUEID := realUE.ENBS1APID
	realUE.Unlock()
	if secondPending == nil || uecontext.SerialiseGUTI(secondPending) != uecontext.SerialiseGUTI(firstPending) {
		t.Fatalf("retransmitted TAU changed pending GUTI: first=%v second=%v", firstPending, secondPending)
	}
	if retry != 0 {
		t.Fatalf("unprotected retry changed GUTI reallocation retry count to %d", retry)
	}
	if enbUEID != 5001 {
		t.Fatalf("unprotected retry disturbed retained binding: enb_ue_id=%d, want 5001", enbUEID)
	}
	if _, ok := srv.ueManager.GetByMMEID(tempUE1.MMEUES1APID); ok {
		t.Fatalf("first temp UE context still present")
	}
	if _, ok := srv.ueManager.GetByMMEID(tempUE2.MMEUES1APID); ok {
		t.Fatalf("second temp UE context still present")
	}
}

func TestConnectedTAUDuringReleasePendingPreservesBindingAndSendsAccept(t *testing.T) {
	srv := newTAUTestServer()
	srv.operCfg.EMMInformation.Enabled = true
	srv.operCfg.EMMInformation.SendAfterTAU = true
	srv.operCfg.Name.Full = "Test Net"
	srv.operCfg.Name.ShowFull = true
	srv.operCfg.Name.Encoding = "gsm7"
	const remoteAddr = "192.0.2.38:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, oldGUTI := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.ENBS1APID = 77
	ue.S1BindingGeneration = 1
	ue.S1BindingState = uecontext.S1BindingActive
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	srv.handleUEContextReleaseRequest(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(77)},
	})
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no UE Context Release Command sent")
	}

	ue.Lock()
	if !ue.S1ReleasePending {
		ue.Unlock()
		t.Fatal("release was not marked pending")
	}
	releaseGeneration := ue.S1ReleaseGeneration
	ue.Unlock()

	tauBody := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, oldGUTI)[2:]
	if err := srv.processTrackingAreaUpdate(ue, tauBody, srv.log.With(zap.String("test", "tau-release-race"))); err != nil {
		t.Fatalf("processTrackingAreaUpdate: %v", err)
	}
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no TAU Accept sent while release was pending")
	}

	ue.Lock()
	if ue.S1ReleasePending {
		t.Error("release pending was not cancelled by connected TAU")
	}
	if ue.ENBGlobalID != remoteAddr {
		t.Errorf("remote binding got %q, want %q", ue.ENBGlobalID, remoteAddr)
	}
	if ue.S1BindingGeneration <= releaseGeneration {
		t.Errorf("binding generation did not advance: release=%d current=%d", releaseGeneration, ue.S1BindingGeneration)
	}
	if ue.AttachStep != uecontext.AttachStepNone {
		t.Errorf("AttachStep got %d, want none for default no-GUTI TAU", ue.AttachStep)
	}
	if ue.GUTIReallocPending {
		t.Error("default connected TAU unexpectedly started GUTI reallocation")
	}
	ue.Unlock()

	srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(77)},
	})
	ue.Lock()
	enbAddr := ue.ENBGlobalID
	enbUEID := ue.ENBS1APID
	bindingState := ue.S1BindingState
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()
	if enbAddr != remoteAddr || enbUEID != 77 {
		t.Fatalf("stale Release Complete cleared active binding: remote=%q enb_ue_id=%d", enbAddr, enbUEID)
	}
	if bindingState != uecontext.S1BindingActive {
		t.Fatalf("binding state got %s, want active", bindingState)
	}
	select {
	case extra := <-ch:
		t.Fatalf("unexpected extra downlink after release-pending TAU, likely EMM Information: %x", extra)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestConnectedTAUSendFailureDoesNotAdvanceTAUState(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.39:36412"

	ue, oldGUTI := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.ENBS1APID = 88
	ue.S1BindingGeneration = 1
	ue.S1BindingState = uecontext.S1BindingActive
	dlBefore := ue.DLNASCount
	ue.Unlock()

	tauBody := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, oldGUTI)[2:]
	if err := srv.processTrackingAreaUpdate(ue, tauBody, srv.log.With(zap.String("test", "tau-send-fail"))); err == nil {
		t.Fatal("processTrackingAreaUpdate succeeded without a send channel")
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.GUTIReallocPending {
		t.Fatal("GUTI reallocation pending after failed TAU Accept send")
	}
	if ue.PendingGUTI != nil || len(ue.PendingTAUAcceptNAS) != 0 {
		t.Fatalf("pending TAU state retained after send failure: pending_guti=%v pdu_len=%d", ue.PendingGUTI, len(ue.PendingTAUAcceptNAS))
	}
	if ue.AttachStep == uecontext.AttachStepWaitingTAUComplete {
		t.Fatal("entered waiting TAU complete after failed send")
	}
	if ue.DLNASCount != dlBefore+1 {
		t.Fatalf("DL NAS COUNT after ambiguous failed send got %d want %d", ue.DLNASCount, dlBefore+1)
	}
	if ue.EMMState != emm.StateRegistered {
		t.Fatalf("EMM state got %s, want registered after failed TAU Accept send", ue.EMMState)
	}
}

func TestInitialUETAUPreFIFOFailureRestoresIdleAndRetainsExactReleaseOwner(t *testing.T) {
	for _, tc := range []struct {
		name          string
		active        bool
		failedENBID   uint32
		retryENBID    uint32
		wantRetryProc uint8
	}{
		{name: "inactive-present-zero", failedENBID: 0, retryENBID: 2, wantRetryProc: pdu.ProcDownlinkNASTransport},
		{name: "active-ics", active: true, failedENBID: 1, retryENBID: 3, wantRetryProc: pdu.ProcInitialContextSetup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const remote = "192.0.2.209:36412"
			const epoch1 = uint64(91)
			const epoch2 = uint64(92)
			srv.enbs.Store(remote, &ENBContext{RemoteAddr: remote, SetupComplete: true})
			oldWriter := &failFirstTAUOrderedWriter{failures: 1}
			if !srv.installAssociationTransport(remote, epoch1, make(chan []byte, 8), oldWriter) {
				t.Fatal("install old association")
			}

			ue, guti := makeRegisteredUEWithNullKeys(srv, remote)
			ue.Lock()
			ue.SetECMState(emm.ECMIdle)
			ue.ENBS1APID = 0
			ue.ENBGlobalID = ""
			ue.S1AssociationEpoch = 0
			ue.S1BindingGeneration = 7
			ue.S1BindingState = uecontext.S1BindingReleased
			ue.AttachStep = uecontext.AttachStepNone
			if tc.active {
				ue.SGWAddress = "192.0.2.38:2123"
				ue.SGWC_TEID = 0x1001
				ue.SGWU_TEID = 0x2002
				ue.SGWU_IP = net.ParseIP("198.51.100.154").To4()
				ue.DefaultEBI = 5
				ue.APN = "internet"
				ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
					"internet": {
						ServiceSelection: "internet", PDNType: 1, QCI: 9, ARPPriority: 8,
						APNAMBRDown: 100000, APNAMBRUp: 100000,
					},
				}
				ue.PDNs = map[string]*uecontext.PDNContext{
					"internet": {
						APN: "internet", DefaultEBI: 5, SGWC_TEID: 0x1001,
						SGWU_TEID: 0x2002, SGWU_IP: net.ParseIP("198.51.100.154").To4(),
						NASAccepted: true, ModifyBearerSent: true, ModifyBearerAccepted: true, State: "active",
					},
				}
				clearUEAccessPathsLocked(ue)
			}
			if !ueAccessPathsClearedLocked(ue) {
				ue.Unlock()
				t.Fatal("fixture is not a released Registered/ECM-IDLE access owner")
			}
			mmeUEID := ue.MMEUES1APID
			dlBefore := uint32(ue.DLNASCount)
			ue.Unlock()

			temp := srv.ueManager.Allocate()
			temp.Lock()
			temp.ENBGlobalID = remote
			temp.S1AssociationEpoch = epoch1
			temp.ENBS1APID = tc.failedENBID
			temp.Unlock()
			plain := buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypePeriodic, tc.active, guti)
			if tc.active {
				plain = append(plain, 0x57, 0x02, 0x20, 0x00) // UE reports EBI 5 active.
			}
			srv.handleIdleTAUMessage(temp, nil, protectNullTAUNASPDU(t, ue, plain, 1))

			attempts, oldPDUs := oldWriter.snapshot()
			if attempts != 2 || len(oldPDUs) != 1 {
				t.Fatalf("old association attempts/admitted=%d/%d, want failed Accept plus one owned Release", attempts, len(oldPDUs))
			}
			gotMME, hasMME, gotENB, hasENB, gotProc := replacementTestUEIDs(t, oldPDUs[0])
			if gotProc != pdu.ProcUEContextRelease || !hasMME || !hasENB || gotMME != mmeUEID || gotENB != tc.failedENBID {
				t.Fatalf("rollback PDU proc=%d tuple={%d,%t,%d,%t}, want exact Release {%d,true,%d,true}",
					gotProc, gotMME, hasMME, gotENB, hasENB, mmeUEID, tc.failedENBID)
			}
			ue.Lock()
			if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle || ue.AttachStep != uecontext.AttachStepNone ||
				ue.ENBGlobalID != "" || ue.S1AssociationEpoch != 0 || ue.S1BindingState != uecontext.S1BindingReleased ||
				ue.TAUCompletePending || !ueAccessPathsClearedLocked(ue) {
				state := fmt.Sprintf("emm=%s ecm=%s step=%d remote=%q epoch=%d binding=%s pending=%t access_clear=%t",
					ue.EMMState, ue.ECMState, ue.AttachStep, ue.ENBGlobalID, ue.S1AssociationEpoch,
					ue.S1BindingState, ue.TAUCompletePending, ueAccessPathsClearedLocked(ue))
				ue.Unlock()
				t.Fatalf("failed InitialUE TAU stranded state: %s", state)
			}
			if got := uint32(ue.DLNASCount); got != dlBefore+1 {
				ue.Unlock()
				t.Fatalf("failed InitialUE TAU reused/rewound DL COUNT: got %d want %d", got, dlBefore+1)
			}
			if len(ue.ObsoleteS1Releases) != 1 {
				ue.Unlock()
				t.Fatalf("exact failed-binding release owners=%d, want 1", len(ue.ObsoleteS1Releases))
			}
			ue.Unlock()
			if srv.associationTerminal(remote, epoch1) {
				t.Fatal("provable pre-FIFO rejection terminalised an association after the exact rollback Release succeeded")
			}

			newWriter := &failFirstTAUOrderedWriter{}
			if !srv.installAssociationTransport(remote, epoch2, make(chan []byte, 8), newWriter) {
				t.Fatal("install same-address new association")
			}
			// The old exact release owner must be consumable after a same-address
			// reconnect without emitting an Error Indication or touching E2.
			srv.handleUEContextReleaseComplete(remote, &pdu.PDU{AssociationEpoch: epoch1}, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeUEID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(tc.failedENBID)},
			})
			_, newPDUsAfterOldComplete := newWriter.snapshot()
			if len(newPDUsAfterOldComplete) != 0 {
				t.Fatal("late E1 Release Complete emitted an Error Indication or other PDU on E2")
			}
			ue.Lock()
			if len(ue.ObsoleteS1Releases) != 0 || ue.ENBGlobalID != "" || ue.S1BindingState != uecontext.S1BindingReleased {
				ue.Unlock()
				t.Fatal("late E1 Release Complete failed to settle only the obsolete rollback owner")
			}
			ue.Unlock()

			temp2 := srv.ueManager.Allocate()
			temp2.Lock()
			temp2.ENBGlobalID = remote
			temp2.S1AssociationEpoch = epoch2
			temp2.ENBS1APID = tc.retryENBID
			temp2.Unlock()
			retryPlain := buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypePeriodic, tc.active, guti)
			if tc.active {
				retryPlain = append(retryPlain, 0x57, 0x02, 0x20, 0x00)
			}
			srv.handleIdleTAUMessage(temp2, nil, protectNullTAUNASPDU(t, ue, retryPlain, 2))
			_, newPDUsBeforeLate := newWriter.snapshot()
			if len(newPDUsBeforeLate) == 0 {
				t.Fatal("next authenticated TAU did not reach exact E2")
			}
			_, _, _, _, retryProc := replacementTestUEIDs(t, newPDUsBeforeLate[0])
			if retryProc != tc.wantRetryProc {
				t.Fatalf("retry procedure=%d, want %d", retryProc, tc.wantRetryProc)
			}
			ue.Lock()
			if len(ue.ObsoleteS1Releases) != 0 {
				ue.Unlock()
				t.Fatalf("recovered TAU recreated old obsolete owner: %d", len(ue.ObsoleteS1Releases))
			}
			ue.Unlock()
		})
	}
}

func TestActiveFlagResumeICSPreservesKeNBSnapshotAcrossLaterULCountChange(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.67:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 0x4401
	ue.ENBGlobalID = remoteAddr
	ue.S1BindingGeneration = 9
	ue.S1BindingState = uecontext.S1BindingActive
	ue.KASME = bytes.Repeat([]byte{0x11}, 32)
	ue.ULNASCount = security.NASCount(7)
	ue.UENetworkCapability = []byte{0xf0, 0x70}
	ue.UEAMBRDown = 100000000
	ue.UEAMBRUp = 100000000
	if _, _, err := deriveAndStoreASContextLocked(ue); err != nil {
		ue.Unlock()
		t.Fatalf("deriveAndStoreASContextLocked: %v", err)
	}
	expectedKeNB := append([]byte(nil), ue.KeNB...)
	expectedULCount := ue.KeNBULCount
	ue.ULNASCount = security.NASCount(11)
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	if err := srv.SendInitialContextSetupWithBearers(mmeUEID, []byte{0x07, 0x49, 0x01}, []BearerInfo{{
		EBI:         5,
		QCI:         9,
		ARPPriority: 8,
		SGWU_TEID:   0x1cf513e2,
		SGWU_IP:     net.ParseIP("198.51.100.146").To4(),
	}}); err != nil {
		t.Fatalf("SendInitialContextSetupWithBearers: %v", err)
	}

	raw := <-ch
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("decode ICS PDU: %v", err)
	}
	ieList, err := pdu.DecodeIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode ICS IE list: %v", err)
	}
	var gotSecurityKey []byte
	for _, ie := range ieList {
		if ie.ID == pdu.IESecurityKey {
			gotSecurityKey = append([]byte(nil), ie.Value...)
			break
		}
	}
	if len(gotSecurityKey) == 0 {
		t.Fatal("ICS missing SecurityKey IE")
	}
	if want := ies.EncodeSecurityKey(expectedKeNB); !bytes.Equal(gotSecurityKey, want) {
		t.Fatalf("ICS SecurityKey got %x, want %x", gotSecurityKey, want)
	}

	ue.Lock()
	defer ue.Unlock()
	if got := ue.KeNBULCount; got != expectedULCount {
		t.Fatalf("KeNB UL count snapshot got %d, want %d", got, expectedULCount)
	}
	if got := uint32(ue.ULNASCount); got != 11 {
		t.Fatalf("current UL NAS COUNT got %d, want 11", got)
	}
}

func TestActiveFlagTAUSecuritySnapshotLoggingAndICSKeySelection(t *testing.T) {
	srv := newTAUTestServer()
	logger, logs := newObservedLogger()
	srv.log = logger
	const remoteAddr = "192.0.2.68:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = []byte{198, 51, 100, 154}
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	realUE.UEAMBRDown = 100000000
	realUE.UEAMBRUp = 100000000
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                  "internet",
			DefaultEBI:           5,
			SGWC_TEID:            0x1001,
			SGWU_TEID:            0x2002,
			SGWU_IP:              []byte{198, 51, 100, 154},
			NASAccepted:          true,
			ERABEstablished:      true,
			ModifyBearerSent:     true,
			ModifyBearerAccepted: true,
			State:                "active",
		},
	}
	clearUEAccessPathsLocked(realUE)
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 5012
	tempUE.ENBGlobalID = remoteAddr
	tempUE.Unlock()

	nasPDU := protectNullTAUNASPDU(t, realUE,
		append(buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypePeriodic, true, guti), 0x57, 0x02, 0x20, 0x00), 1)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	var raw []byte
	select {
	case raw = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no Initial Context Setup sent for active-flag TAU security snapshot test")
	}
	securityKey := decodeICSSecurityKeyBytes(t, raw)
	created := findObservedEventWhere(t, logs, "as_security_snapshot_created", func(m map[string]interface{}) bool {
		return m["procedure"] == "active_flag_tau"
	})
	selected := findObservedEventWhere(t, logs, "ics_security_key_selected", func(m map[string]interface{}) bool {
		return m["procedure"] == "active_flag_tau"
	})
	if got, want := selected["security_key_source"], "snapshot"; got != want {
		t.Fatalf("security_key_source got %v want %v", got, want)
	}
	_ = created
	if len(securityKey) == 0 {
		t.Fatal("expected ICS SecurityKey IE bytes")
	}
}

func TestResumeSecurityKeyComparisonAndDisabledLogging(t *testing.T) {
	srv := newTAUTestServer()
	logger, logs := newObservedLogger()
	srv.log = logger
	const remoteAddr = "192.0.2.69:36412"
	ch := setupSendCapture(srv, remoteAddr)

	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.ENBS1APID = 0x4402
	ue.ENBGlobalID = remoteAddr
	ue.S1BindingGeneration = 11
	ue.S1BindingState = uecontext.S1BindingActive
	ue.KASME = bytes.Repeat([]byte{0x23}, 32)
	ue.ULNASCount = security.NASCount(7)
	ue.UENetworkCapability = []byte{0xf0, 0x70}
	ue.UEAMBRDown = 100000000
	ue.UEAMBRUp = 100000000
	if err := srv.createASSecuritySnapshotLocked(ue, "active_flag_tau"); err != nil {
		ue.Unlock()
		t.Fatalf("createASSecuritySnapshotLocked: %v", err)
	}
	expected := append([]byte(nil), ue.KeNB...)
	ue.ULNASCount = security.NASCount(15)
	ue.AttachStep = uecontext.AttachStepWaitingICSRespTAU
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	if err := srv.SendInitialContextSetupWithBearers(mmeUEID, []byte{0x07, 0x49, 0x01}, []BearerInfo{{
		EBI:         5,
		QCI:         9,
		ARPPriority: 8,
		SGWU_TEID:   0x11112222,
		SGWU_IP:     net.ParseIP("198.51.100.146").To4(),
	}}); err != nil {
		t.Fatalf("SendInitialContextSetupWithBearers: %v", err)
	}
	raw := <-ch
	if got := decodeICSSecurityKeyBytes(t, raw); !bytes.Equal(got, expected) {
		t.Fatalf("ICS key got %x want %x", got, expected)
	}
	selected := findObservedEvent(t, logs, "ics_security_key_selected")
	reused := findObservedEvent(t, logs, "as_security_snapshot_reused")
	if got, want := selected["security_key_source"], "snapshot"; got != want {
		t.Fatalf("security_key_source got %v want %v", got, want)
	}
	if _, ok := reused["ul_nas_count_at_snapshot"]; !ok {
		t.Fatal("expected ul_nas_count_at_snapshot in snapshot reuse log")
	}
}

func TestServiceRequestSnapshotsKeNBAndStaleReleaseCannotClearIt(t *testing.T) {
	srv := newTAUTestServer()
	logger, logs := newObservedLogger()
	srv.log = logger
	const addr = "192.0.2.72:36412"
	ch := setupSendCapture(srv, addr)

	realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	realUE.Lock()
	realUE.KASME = bytes.Repeat([]byte{0x45}, 32)
	realUE.Unlock()

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 6001
	tempUE.ENBGlobalID = addr
	tempUE.Unlock()

	srv.handleServiceRequest(tempUE, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	raw := <-ch
	created := findObservedEventWhere(t, logs, "as_security_snapshot_created", func(m map[string]interface{}) bool {
		return m["procedure"] == "service_request"
	})
	key1 := decodeICSSecurityKeyBytes(t, raw)
	_ = created
	if len(key1) == 0 {
		t.Fatal("expected service-request ICS SecurityKey IE bytes")
	}

	realUE.Lock()
	mmeUEID := realUE.MMEUES1APID
	enbUEID := realUE.ENBS1APID
	snapshot := append([]byte(nil), realUE.KeNB...)
	if realUE.S1BindingGeneration < 2 {
		realUE.S1BindingGeneration = 2
	}
	realUE.S1ReleasePending = true
	realUE.S1ReleaseENBID = enbUEID
	realUE.S1ReleaseENBAddr = addr
	realUE.S1ReleaseGeneration = realUE.S1BindingGeneration - 1
	realUE.Unlock()

	srv.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbUEID)},
	})

	realUE.Lock()
	defer realUE.Unlock()
	if !bytes.Equal(realUE.KeNB, snapshot) {
		t.Fatalf("stale release changed snapshot: got %x want %x", realUE.KeNB, snapshot)
	}
	stale := findObservedEvent(t, logs, "stale_binding_mutation_rejected")
	if got, want := stale["mutation_type"], "ue-context-release-complete"; got != want {
		t.Fatalf("stale mutation_type got %v want %v", got, want)
	}
}

func markConnectedS1BindingForTest(ue *uecontext.Context) {
	ue.Lock()
	ue.SetECMState(emm.ECMConnected)
	ue.S1BindingState = uecontext.S1BindingActive
	if ue.S1BindingGeneration == 0 {
		ue.S1BindingGeneration = 1
	}
	ue.Unlock()
}

func markIdleReleasedS1BindingForTest(ue *uecontext.Context) {
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID = ""
	ue.ENBS1APID = 0
	ue.S1AssociationEpoch = 0
	ue.S1BindingState = uecontext.S1BindingReleased
	ue.S1ReleasePending = false
	ue.ENBU_TEID = 0
	ue.ENBU_IP = nil
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		pdn.ENBU_TEID = 0
		pdn.ENBU_IP = nil
		pdn.ERABEstablished = false
	}
	for _, bearer := range ue.DedicatedBearers {
		if bearer == nil {
			continue
		}
		bearer.ENBS1UTEID = 0
		bearer.ENBS1UIP = nil
		bearer.ERABEstablished = false
	}
	ue.Unlock()
}

func beginDirectUEOperationForTest(t *testing.T, srv *Server, ue *uecontext.Context) func() {
	t.Helper()
	markConnectedS1BindingForTest(ue)
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	owner, _, release, ok := srv.beginAsyncUEOperation(mmeUEID, "direct-unit-test", func(candidate *uecontext.Context) bool {
		return candidate == ue && hasActiveS1BindingLocked(candidate)
	})
	if !ok || owner != ue {
		t.Fatal("failed to admit direct UE operation fixture")
	}
	return release
}

func TestHandleIdleTAUMessage_SequentialInactiveRetriesRequireExactReleaseComplete(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.79:36412"
	ch := setupSendCapture(srv, remoteAddr)
	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, State: "active"}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	for i := uint32(0); i < 5; i++ {
		enbID := uint32(2040) + i
		tempUE := srv.ueManager.Allocate()
		tempUE.Lock()
		tempUE.ENBS1APID = enbID
		tempUE.ENBGlobalID = remoteAddr
		tempUE.Unlock()
		srv.handleIdleTAUMessage(tempUE, nil,
			buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, i+1))
		select {
		case raw := <-ch: // TAU Accept
			msg, err := pdu.Decode(raw)
			if err != nil || msg.ProcedureCode == pdu.ProcUEContextRelease {
				t.Fatalf("iteration %d: first PDU was not TAU Accept: err=%v pdu=%x", i, err, raw)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no TAU Accept", i)
		}
		select {
		case release := <-ch:
			msg, err := pdu.Decode(release)
			if err != nil || msg.ProcedureCode != pdu.ProcUEContextRelease {
				t.Fatalf("iteration %d: expected UE Context Release Command, err=%v pdu=%x", i, err, release)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("iteration %d: no S1 release", i)
		}
		realUE.Lock()
		mmeID := realUE.MMEUES1APID
		realUE.Unlock()
		srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
			{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
			{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbID)},
		})
		if got, want := srv.ueManager.Count(), 1; got != want {
			t.Fatalf("iteration %d: temporary UE contexts got %d, want %d", i, got, want)
		}
		select {
		case unexpected := <-ch:
			t.Fatalf("iteration %d: unexpected third PDU (possible superseded-binding release): %x", i, unexpected)
		case <-time.After(10 * time.Millisecond):
		}
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 0 || realUE.ENBGlobalID != "" || realUE.ECMState != emm.ECMIdle || realUE.S1BindingGeneration != 5 {
		t.Fatalf("final released binding got enb_ue_id=%d remote=%q ecm=%s generation=%d, want 0/empty/idle/5",
			realUE.ENBS1APID, realUE.ENBGlobalID, realUE.ECMState, realUE.S1BindingGeneration)
	}
	if len(realUE.ObsoleteS1Releases) != 0 {
		t.Fatalf("same-association replacements accumulated obsolete releases: %+v", realUE.ObsoleteS1Releases)
	}
	if realUE.PDNs["internet"] == nil {
		t.Fatal("repeated same-association TAUs removed retained PDN")
	}
}

func TestHandleIdleTAUMessage_CrossAssociationCollisionCannotCreateObsoleteBinding(t *testing.T) {
	srv := newTAUTestServer()
	const oldRemote = "192.0.2.81:36412"
	const incomingRemote = "192.0.2.82:36412"
	oldWrites := setupSendCapture(srv, oldRemote)
	incomingWrites := setupSendCapture(srv, incomingRemote)
	realUE, guti := makeRegisteredUEWithNullKeys(srv, oldRemote)
	realUE.Lock()
	realUE.ENBS1APID = 5000
	realUE.S1BindingGeneration = 7
	realUE.S1BindingState = uecontext.S1BindingActive
	realUE.SetECMState(emm.ECMConnected)
	oldMMEID := realUE.MMEUES1APID
	realUE.Unlock()

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempMMEID := tempUE.MMEUES1APID
	tempUE.ENBS1APID = 5001
	tempUE.ENBGlobalID = incomingRemote
	tempUE.Unlock()
	srv.handleIdleTAUMessage(tempUE, nil,
		buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, guti, 1))
	select {
	case raw := <-incomingWrites:
		mme, hasMME, enb, hasENB, proc := replacementTestUEIDs(t, raw)
		if proc != pdu.ProcUEContextRelease || !hasMME || !hasENB || mme != tempMMEID || enb != 5001 {
			t.Fatalf("cross-association containment got proc=%d tuple={%d,%v,%d,%v}, want temp {%d,true,5001,true}",
				proc, mme, hasMME, enb, hasENB, tempMMEID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("cross-association contender was not released")
	}
	select {
	case raw := <-oldWrites:
		t.Fatalf("cross-association contender disturbed old tuple: %x", raw)
	case <-time.After(25 * time.Millisecond):
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.MMEUES1APID != oldMMEID || realUE.ENBS1APID != 5000 || realUE.ENBGlobalID != oldRemote ||
		realUE.S1BindingGeneration != 7 || uint32(realUE.ULNASCount) != 0 || len(realUE.ObsoleteS1Releases) != 0 {
		t.Fatalf("cross-association contender mutated old owner: mme=%d enb=%d remote=%q generation=%d ul=%d obsolete=%d",
			realUE.MMEUES1APID, realUE.ENBS1APID, realUE.ENBGlobalID, realUE.S1BindingGeneration,
			realUE.ULNASCount, len(realUE.ObsoleteS1Releases))
	}
}

func TestHandleIdleTAUMessage_CompetingActiveFlagTAUWhileICSPendingIsRejected(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.66:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, guti := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.SGWAddress = "192.0.2.38:2123"
	realUE.SGWC_TEID = 0x1001
	realUE.SGWU_TEID = 0x2002
	realUE.SGWU_IP = []byte{198, 51, 100, 154}
	realUE.DefaultEBI = 5
	realUE.APN = "internet"
	realUE.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {
			ServiceSelection:        "internet",
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
		"ims": {
			ServiceSelection:        "ims",
			PDNType:                 1,
			QCI:                     5,
			ARPPriority:             1,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			APNAMBRDown:             100000,
			APNAMBRUp:               100000,
		},
	}
	realUE.PDNs = map[string]*uecontext.PDNContext{
		"internet": {
			APN:                     "internet",
			DefaultEBI:              5,
			PDNType:                 1,
			QCI:                     9,
			ARPPriority:             8,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			SGWC_TEID:               0x1001,
			SGWU_TEID:               0x2002,
			SGWU_IP:                 []byte{198, 51, 100, 154},
			NASAccepted:             true,
			ERABEstablished:         true,
			ModifyBearerSent:        true,
			ModifyBearerAccepted:    true,
		},
		"ims": {
			APN:                     "ims",
			DefaultEBI:              6,
			PDNType:                 1,
			QCI:                     5,
			ARPPriority:             1,
			PreemptionCapability:    false,
			PreemptionVulnerability: false,
			SGWC_TEID:               0x3003,
			SGWU_TEID:               0x4004,
			SGWU_IP:                 []byte{198, 51, 100, 155},
			NASAccepted:             true,
			ERABEstablished:         true,
			ModifyBearerSent:        true,
			ModifyBearerAccepted:    true,
		},
	}
	realUE.Unlock()
	markIdleReleasedS1BindingForTest(realUE)

	tempUE1 := srv.ueManager.Allocate()
	tempUE1.Lock()
	tempUE1.ENBS1APID = 5101
	tempUE1.ENBGlobalID = remoteAddr
	tempUE1.Unlock()

	nasPDU := buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, true, guti, 1)
	srv.handleIdleTAUMessage(tempUE1, nil, nasPDU)

	select {
	case first := <-ch:
		msg, err := pdu.Decode(first)
		if err != nil {
			t.Fatalf("decode first ICS PDU: %v", err)
		}
		if msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcInitialContextSetup {
			t.Fatalf("first PDU got type=%s proc=%d, want InitialContextSetup", msg.Type, msg.ProcedureCode)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no first Initial Context Setup sent for active-flag idle TAU")
	}

	tempUE2 := srv.ueManager.Allocate()
	tempUE2.Lock()
	tempMMEID := tempUE2.MMEUES1APID
	tempUE2.ENBS1APID = 5102
	tempUE2.ENBGlobalID = remoteAddr
	tempUE2.Unlock()

	srv.handleIdleTAUMessage(tempUE2, nil, nasPDU)

	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil || msg.Type != pdu.PDUTypeInitiatingMessage || msg.ProcedureCode != pdu.ProcUEContextRelease {
			t.Fatalf("containment got msg=%+v err=%v, want temporary UE Context Release", msg, err)
		}
		gotMMEID, gotENBID := decodeUES1APIDsFromReleaseCommand(t, msg)
		if gotMMEID != tempMMEID || gotENBID != 5102 {
			t.Fatalf("losing-binding Release IDs=(%d,%d), want (%d,5102)", gotMMEID, gotENBID, tempMMEID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("competing active TAU did not release its temporary tuple")
	}
	select {
	case unexpected := <-ch:
		t.Fatalf("competing active TAU emitted NAS reject or extra PDU: %x", unexpected)
	case <-time.After(25 * time.Millisecond):
	}

	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 5101 {
		t.Fatalf("winning ENBS1APID got %d, want 5101", realUE.ENBS1APID)
	}
	if realUE.AttachStep != uecontext.AttachStepWaitingICSRespTAU {
		t.Fatalf("AttachStep got %d, want WaitingICSRespTAU", realUE.AttachStep)
	}
	if realUE.ECMState != emm.ECMConnected {
		t.Fatalf("ECMState got %v, want ECMConnected", realUE.ECMState)
	}
}

func TestResetAbortsAdmittedT3450BeforeRetransmitOrRearm(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.113:36412"
	ch := setupSendCapture(srv, remoteAddr)
	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.ENBS1APID = 0 // present zero is a valid eNB UE S1AP ID
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 9
	ue.Unlock()
	if err := srv.sendTAUAcceptWithGUTIReallocation(ue, srv.log, "reset-race"); err != nil {
		t.Fatalf("sendTAUAcceptWithGUTIReallocation: %v", err)
	}
	<-ch // initial TAU Accept
	ue.Lock()
	generation := ue.TAUCompleteGeneration
	timerGeneration := ue.TAUCompleteTimerGeneration
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "t3450-expiry" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.retransmitPendingTAUAcceptOwned(ue, generation, timerGeneration, srv.log)
		close(callbackDone)
	}()
	<-admitted
	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remoteAddr, 0, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
	}, "t3450-race")
	if !matched || !deferred || resetDone == nil {
		t.Fatalf("Reset did not defer behind admitted T3450: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	close(resume)
	<-callbackDone
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete after T3450 callback aborted")
	}
	select {
	case raw := <-ch:
		t.Fatalf("T3450 emitted after Reset publication: %x", raw)
	default:
	}
	ue.Lock()
	pending := ue.GUTIReallocPending
	gotGeneration := ue.GUTIReallocGeneration
	retry := ue.GUTIReallocRetry
	ue.Unlock()
	if pending || gotGeneration == generation || retry != 0 {
		t.Fatalf("Reset left old T3450 owner live: pending=%v generation=%d old=%d retry=%d", pending, gotGeneration, generation, retry)
	}
}

func TestT3450OperationLifetimeWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.114:36412"
	ch := setupSendCapture(srv, remoteAddr)
	ue, _ := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	ue.Lock()
	ue.ENBS1APID = 82
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 10
	ue.Unlock()
	if err := srv.sendTAUAcceptWithGUTIReallocation(ue, srv.log, "remove-race"); err != nil {
		t.Fatalf("sendTAUAcceptWithGUTIReallocation: %v", err)
	}
	<-ch
	ue.Lock()
	generation := ue.TAUCompleteGeneration
	timerGeneration := ue.TAUCompleteTimerGeneration
	ue.StopTimer(uecontext.TimerT3450)
	ue.Unlock()

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "t3450-expiry" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.retransmitPendingTAUAcceptOwned(ue, generation, timerGeneration, srv.log)
		close(callbackDone)
	}()
	<-admitted
	removed := make(chan bool, 1)
	go func() { removed <- srv.ueManager.Remove(ue) }()
	deadline := time.After(time.Second)
	for !srv.ueManager.RemovalPending(ue) {
		select {
		case <-deadline:
			t.Fatal("Manager removal did not reach T3450 lifetime drain")
		default:
		}
	}
	if snapshot := srv.ueManager.InvariantSnapshot(); snapshot.ActiveOperationLeases == 0 {
		t.Fatalf("Manager did not retain admitted T3450 operation: %+v", snapshot)
	}
	close(resume)
	<-callbackDone
	if !<-removed {
		t.Fatal("Manager removal lost terminal ownership")
	}
}

func TestHandleIdleTAUMessage_RetransmitOldGUTIDuringPendingReallocation(t *testing.T) {
	srv := newTAUTestServer()
	srv.s11 = newReplacementOwnedS11(srv)
	srv.operCfg.TAU.ReallocateGUTI = true
	const remoteAddr = "192.0.2.36:36412"
	ch := setupSendCapture(srv, remoteAddr)

	realUE, oldGUTI := makeRegisteredUEWithNullKeys(srv, remoteAddr)
	realUE.Lock()
	realUE.SetECMState(emm.ECMIdle)
	realUE.SGWC_TEID = 0x7001
	realUE.SGWU_TEID = 0x7002
	realUE.SGWU_IP = net.ParseIP("192.0.2.70").To4()
	realUE.Unlock()
	configureReplacementPDN(t, srv, realUE)
	markIdleReleasedS1BindingForTest(realUE)
	oldGUTIStr := uecontext.SerialiseGUTI(oldGUTI)

	tempUE1 := srv.ueManager.Allocate()
	tempUE1.Lock()
	tempUE1.ENBS1APID = 5001
	tempUE1.ENBGlobalID = remoteAddr
	tempUE1.Unlock()

	srv.handleIdleTAUMessage(tempUE1, nil,
		buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, oldGUTI, 1))
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no first TAU Accept sent")
	}

	realUE.Lock()
	firstPending := realUE.PendingGUTI
	pending := realUE.GUTIReallocPending
	realUE.Unlock()
	if !pending || firstPending == nil {
		t.Fatalf("first TAU did not create pending GUTI reallocation")
	}
	if found, ok := srv.ueManager.GetByGUTI(oldGUTIStr); !ok || found != realUE {
		t.Fatalf("old GUTI no longer resolves after first TAU Accept")
	}

	tempUE2 := srv.ueManager.Allocate()
	tempUE2.Lock()
	tempUE2.ENBS1APID = 5002
	tempUE2.ENBGlobalID = remoteAddr
	tempUE2.Unlock()

	srv.handleIdleTAUMessage(tempUE2, nil,
		buildProtectedNullTAUNASPDU(t, realUE, emm.EPSUpdateTypePeriodic, false, oldGUTI, 2))
	requireBBMRelease(t, ch, tempUE2.MMEUES1APID, 5002, "retransmitted TAU temporary containment")
	requireBBMRelease(t, ch, realUE.MMEUES1APID, 5001, "retransmitted TAU post-RABR old release")
	select {
	case raw := <-ch:
		t.Fatalf("retransmitted TAU emitted %x before exact old terminal", raw)
	case <-time.After(25 * time.Millisecond):
	}

	// The repeated InitialUE is a distinct logical S1 connection. Break-before-
	// make contains 3/5002 and retires 1/5001; it never splices the retained MME
	// identity onto the already-released incoming tuple.
	realUE.Lock()
	realMMEID := realUE.MMEUES1APID
	realUE.Unlock()
	srv.handleUEContextReleaseComplete(remoteAddr, nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(realMMEID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(5001)},
	})
	select {
	case raw := <-ch:
		t.Fatalf("BBM completion spliced signalling onto the contained incoming tuple: %x", raw)
	default:
	}

	// Drive the retained T3450 owner deterministically. With no S1 binding it
	// must roll back the unacknowledged GUTI allocation without wire traffic.
	srv.retransmitPendingTAUAccept(realUE, srv.log)
	select {
	case raw := <-ch:
		t.Fatalf("bindingless T3450 cleanup emitted signalling: %x", raw)
	default:
	}

	if found, ok := srv.ueManager.GetByGUTI(oldGUTIStr); !ok || found != realUE {
		t.Fatalf("old GUTI no longer resolves after retransmitted TAU")
	}
	realUE.Lock()
	secondPending := realUE.PendingGUTI
	pending = realUE.GUTIReallocPending
	retry := realUE.GUTIReallocRetry
	enbUEID := realUE.ENBS1APID
	ecmState := realUE.ECMState
	realUE.Unlock()
	if pending || secondPending != nil {
		t.Fatalf("bindingless T3450 did not roll back pending GUTI: pending=%v first=%v second=%v", pending, firstPending, secondPending)
	}
	if retry != 0 {
		t.Fatalf("bindingless T3450 cleanup left retry count %d", retry)
	}
	if enbUEID != 0 || ecmState != emm.ECMIdle {
		t.Fatalf("BBM completion did not retain pageable idle state: enb_ue_id=%d ecm=%s", enbUEID, ecmState)
	}
	if _, ok := srv.ueManager.GetByMMEID(tempUE1.MMEUES1APID); ok {
		t.Fatalf("first temp UE context still present")
	}
	if _, ok := srv.ueManager.GetByMMEID(tempUE2.MMEUES1APID); ok {
		t.Fatalf("second temp UE context still present")
	}
}
