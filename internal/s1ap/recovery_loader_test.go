// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/uecontext"
)

// fakeRecoveryStore serves a single, fixed UE/session recovery record for
// loader tests. Everything else falls back to noopStore's not-found/no-op
// behaviour.
type fakeRecoveryStore struct {
	noopStore
	ueRec    *models.UERecoveryRecord
	sessions []models.SessionRecoveryRecord
}

func (f fakeRecoveryStore) GetUERecoveryByGUTI(_ context.Context, guti string) (*models.UERecoveryRecord, error) {
	if f.ueRec == nil || f.ueRec.CurrentGUTI != guti {
		return nil, repository.ErrNotFound
	}
	rec := *f.ueRec
	return &rec, nil
}

func (f fakeRecoveryStore) ListSessionRecoveryRecords(_ context.Context, imsi string) ([]models.SessionRecoveryRecord, error) {
	if f.ueRec == nil || imsi != f.ueRec.IMSI {
		return nil, nil
	}
	return f.sessions, nil
}

func testGUTIRecord(imsi, guti string, recoveryState string) *models.UERecoveryRecord {
	mobileReachableDeadline := time.Now().UTC().Add(time.Hour)
	return &models.UERecoveryRecord{
		IMSI:                    imsi,
		MSISDN:                  "15550001234",
		CurrentGUTI:             guti,
		RecoveryState:           recoveryState,
		MobileReachableDeadline: &mobileReachableDeadline,
		NASIntegrityAlg:         1,
		NASCipheringAlg:         1,
		NASKSI:                  2,
		UplinkNASCount:          10,
		DownlinkNASCount:        20,
		KASME:                   make([]byte, 32),
	}
}

func newLoaderTestServer() *Server {
	s := newTestServer(&mockS11{})
	s.recoveryPersistent = true
	return s
}

func TestRecoverUEFromStore_ReconstructsContextAndArmsTimers(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 42})
	rec := testGUTIRecord("001010000000099", guti, models.RecoveryStateStaleAfterRestart)

	s := newLoaderTestServer()
	s.store = fakeRecoveryStore{ueRec: rec}

	ue, ok := s.recoverUEFromStore(guti)
	if !ok {
		t.Fatal("expected recovery to succeed")
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.IMSI != rec.IMSI {
		t.Errorf("IMSI: got %q, want %q", ue.IMSI, rec.IMSI)
	}
	if ue.EMMState != emm.StateRegistered || ue.ECMState != emm.ECMIdle {
		t.Errorf("expected EMM=Registered/ECM=Idle, got EMM=%s ECM=%s", ue.EMMState, ue.ECMState)
	}
	if ue.NASKSI != rec.NASKSI {
		t.Errorf("NASKSI: got %d, want %d", ue.NASKSI, rec.NASKSI)
	}
	if uint32(ue.ULNASCount) != rec.UplinkNASCount || uint32(ue.DLNASCount) != rec.DownlinkNASCount {
		t.Errorf("NAS counts not restored: UL=%d DL=%d", uint32(ue.ULNASCount), uint32(ue.DLNASCount))
	}
	if len(ue.KNASint) == 0 || len(ue.KNASenc) == 0 {
		t.Error("NAS session keys were not derived from restored KASME")
	}
	if ue.GUTI == nil || uecontext.SerialiseGUTI(ue.GUTI) != guti {
		t.Error("GUTI was not correctly reconstructed")
	}
	// Reachability is a "reachable" default with no persisted deadline in
	// this record; RestoreReachability still runs and should not panic or
	// leave the timer state inconsistent.
	if ue.ReachabilityState == "" {
		t.Error("RestoreReachability did not run against the recovered context")
	}

	if got, ok := s.ueManager.GetByIMSI(rec.IMSI); !ok || got != ue {
		t.Error("recovered UE was not registered by IMSI")
	}
	if got, ok := s.ueManager.GetByGUTI(guti); !ok || got != ue {
		t.Error("recovered UE was not registered by GUTI")
	}
}

func TestRecoveredUEFirstServiceRequestDeliversEMMInformationOnce(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x99, 0xF9, 0x47}, MMEGI: 1, MMEC: 1, MTMSI: 0x4c4f4445})
	rec := testGUTIRecord("001020000954043", guti, models.RecoveryStateStaleAfterRestart)
	rec.NASIntegrityAlg = security.AlgIDEIA0
	rec.NASCipheringAlg = security.AlgIDEEA0

	s := newLoaderTestServer()
	s.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	s.store = fakeRecoveryStore{ueRec: rec}
	ue, ok := s.recoverUEFromStore(guti)
	if !ok {
		t.Fatal("expected recovery to succeed")
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationPending {
		t.Fatalf("recovered delivery state got %d, want pending", got)
	}

	const addr = "192.0.2.104:36412"
	ch := registerTestENBWithChan(s, addr)
	ue.Lock()
	ue.ENBGlobalID = addr
	ue.ENBS1APID = 5001
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()

	s.handleServiceRequestReestablished(ue, s.log)
	if got := len(ch); got != 1 {
		t.Fatalf("first recovered Service Request emitted %d messages, want 1", got)
	}
	plain := decodeDownlinkNASFromRawPDU(t, <-ch)[6:]
	if plain[1] != emm.MsgEMMInformation {
		t.Fatalf("recovery message type got %#x, want EMM Information", plain[1])
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("recovered delivery state after send got %d, want sent", got)
	}

	// A later Service Request is not a new Attach and must not duplicate the
	// one-shot recovery catch-up message.
	s.handleServiceRequestReestablished(ue, s.log)
	if got := len(ch); got != 0 {
		t.Fatalf("second recovered Service Request emitted %d duplicate messages", got)
	}
}

func TestRecoverUEFromStore_RestoresSessionFields(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 43})
	rec := testGUTIRecord("001010000000098", guti, models.RecoveryStateDisconnected)
	sess := models.SessionRecoveryRecord{
		IMSI:       rec.IMSI,
		APN:        "internet",
		DefaultEBI: 5,
		MMES11TEID: 0x1000,
		SGWS11TEID: 0x2000,
		SGWS11IP:   "192.0.2.8",
		UEIPv4:     "198.51.100.170",
	}

	s := newLoaderTestServer()
	s.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{sess}}

	ue, ok := s.recoverUEFromStore(guti)
	if !ok {
		t.Fatal("expected recovery to succeed")
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.APN != "internet" || ue.DefaultEBI != 5 {
		t.Errorf("session APN/EBI not restored: apn=%q ebi=%d", ue.APN, ue.DefaultEBI)
	}
	if ue.LocalS11TEID != 0x1000 || ue.SGWC_TEID != 0x2000 {
		t.Errorf("S11 TEIDs not restored: local=%#x sgw=%#x", ue.LocalS11TEID, ue.SGWC_TEID)
	}
	if ue.SGWAddress != "192.0.2.8:2123" {
		t.Errorf("S11 endpoint not restored: got %q, want %q", ue.SGWAddress, "192.0.2.8:2123")
	}
	if ue.SGWC_IP == nil || ue.SGWC_IP.String() != "192.0.2.8" {
		t.Errorf("SGW IP not restored: got %v", ue.SGWC_IP)
	}
	if ue.UEIPv4 == nil || ue.UEIPv4.String() != "198.51.100.170" {
		t.Errorf("UE IPv4 not restored: got %v", ue.UEIPv4)
	}
}

func TestRecoverUEFromStoreRejectsExactS11SessionCollision(t *testing.T) {
	const (
		peer      = "192.0.2.38:2123"
		localTEID = 0x10101010
		sgwTEID   = 0x20202020
	)
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x9090})
	rec := testGUTIRecord("001010000000090", guti, models.RecoveryStateStaleAfterRestart)
	sess := models.SessionRecoveryRecord{
		IMSI: rec.IMSI, APN: "internet", DefaultEBI: 5,
		MMES11TEID: localTEID, SGWS11TEID: sgwTEID, SGWS11IP: "192.0.2.38",
	}

	s := newLoaderTestServer()
	existing := newS11SessionRegistryUE(t, s)
	addS11SessionRegistryPDN(t, s, existing, "internet", peer, localTEID, sgwTEID, 5)
	s.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{sess}}

	if recovered, ok := s.recoverUEFromStore(guti); ok || recovered != nil {
		t.Fatalf("colliding recovery acquired S11 owner: UE=%p ok=%v", recovered, ok)
	}
	if snapshot := s.S11SessionInvariantSnapshot(); snapshot.SessionGroups != 1 || snapshot.SessionMembers != 1 || snapshot.ActiveClaims != 0 {
		t.Fatalf("collision changed original S11 owner: %+v", snapshot)
	}
	existing.Lock()
	existingPDN := existing.PDNs["internet"]
	existing.Unlock()
	ingress := s.beginS1DDNSessionIngress(peer, localTEID, []uint8{5}, gtpv2.CauseRequestAccepted)
	requireS11SessionIngress(t, ingress, existing, existingPDN, sgwTEID, gtpv2.CauseRequestAccepted)
	s.finishS1DDNSessionIngress(existing, ingress.Lifetime, ingress.Claim)
}

func TestRecoverUEFromStore_BareSGWIPCleanupTargetsStandardS11Port(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 47})
	rec := testGUTIRecord("001010000000094", guti, models.RecoveryStateStaleAfterRestart)
	sess := models.SessionRecoveryRecord{
		IMSI:       rec.IMSI,
		APN:        "internet",
		DefaultEBI: 5,
		MMES11TEID: 0x3000,
		SGWS11TEID: 0x4000,
		SGWS11IP:   "127.0.0.3",
	}

	s11 := &mockS11{}
	s := newTestServer(s11)
	s.recoveryPersistent = true
	s.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{sess}}

	ue, ok := s.recoverUEFromStore(guti)
	if !ok {
		t.Fatal("expected recovery to succeed")
	}
	s.sendDeleteSession(ue)

	if len(s11.dsrCalls) != 1 {
		t.Fatalf("Delete Session calls got %d, want 1", len(s11.dsrCalls))
	}
	if got, want := s11.dsrCalls[0].SGWAddress, "127.0.0.3:2123"; got != want {
		t.Fatalf("Delete Session peer got %q, want %q", got, want)
	}
}

func TestRecoverUEFromStore_RejectsTerminalStates(t *testing.T) {
	for _, state := range []string{models.RecoveryStateDetached, models.RecoveryStateExpired, models.RecoveryStateCleanedUp} {
		guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 44})
		rec := testGUTIRecord("001010000000097", guti, state)

		s := newLoaderTestServer()
		s.store = fakeRecoveryStore{ueRec: rec}

		if _, ok := s.recoverUEFromStore(guti); ok {
			t.Errorf("recovery state %q should not be recoverable", state)
		}
		if s.ueManager.Count() != 0 {
			t.Errorf("recovery state %q left a registered context behind", state)
		}
	}
}

func TestRecoverUEFromStore_MissingRecordReturnsFalse(t *testing.T) {
	s := newLoaderTestServer()
	s.store = fakeRecoveryStore{}

	if _, ok := s.recoverUEFromStore("does-not-exist"); ok {
		t.Fatal("expected recovery to fail for an unknown GUTI")
	}
}

func TestRecoverUEFromStore_NotPersistentModeReturnsFalse(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 45})
	rec := testGUTIRecord("001010000000096", guti, models.RecoveryStateStaleAfterRestart)

	s := newTestServer(&mockS11{})
	s.recoveryPersistent = false
	s.store = fakeRecoveryStore{ueRec: rec}

	if _, ok := s.recoverUEFromStore(guti); ok {
		t.Fatal("expected recovery to be a no-op when recoveryPersistent is false")
	}
}

func TestRecoverUEFromStore_SkipsWhenIMSIAlreadyLive(t *testing.T) {
	guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x02, 0xF8, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 46})
	rec := testGUTIRecord("001010000000095", guti, models.RecoveryStateStaleAfterRestart)

	s := newLoaderTestServer()
	s.store = fakeRecoveryStore{ueRec: rec}

	existing := s.ueManager.Allocate()
	existing.IMSI = rec.IMSI
	s.ueManager.Register(existing)

	if _, ok := s.recoverUEFromStore(guti); ok {
		t.Fatal("expected recovery to yield to the already-live context for this IMSI")
	}
	if s.ueManager.Count() != 1 {
		t.Errorf("expected exactly the pre-existing context to remain, got %d contexts", s.ueManager.Count())
	}
}

// TestHandleIdleTAUMessage_RecoversUEFromPersistedStoreOnGUTIMiss is the
// end-to-end proof that the tau.go wiring point actually uses the loader:
// the UE exists only in the recovery store (simulating "known before an MME
// restart, not yet re-contacted"), never in the in-memory manager, and the
// TAU must still be accepted rather than rejected with CauseImplicitlyDetached.
func TestHandleIdleTAUMessage_RecoversUEFromPersistedStoreOnGUTIMiss(t *testing.T) {
	srv := newTAUTestServer()
	srv.recoveryPersistent = true

	const addr = "192.0.2.84:36412"
	ch := setupSendCapture(srv, addr)

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x1357}
	gutiStr := uecontext.SerialiseGUTI(guti)
	rec := testGUTIRecord("001010000000077", gutiStr, models.RecoveryStateDisconnected)
	mobileDeadline := time.Now().UTC().Add(time.Minute)
	rec.MobileReachableDeadline = &mobileDeadline
	// NASIntegrityAlg/NASCipheringAlg = 1 (EIA1/EEA1, SNOW 3G): this test
	// exercises the real, encrypted+integrity-protected TAU Accept encode
	// path with a genuinely derived (non-null) key, which is exactly the
	// scenario that used to panic in snow3g.Init before it was fixed.
	srv.store = fakeRecoveryStore{ueRec: rec}

	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 4000
	tempUE.ENBGlobalID = addr
	tempUE.Unlock()

	if _, ok := srv.ueManager.GetByGUTI(gutiStr); ok {
		t.Fatal("setup: UE must not be present in memory before recovery")
	}

	nasPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti)
	srv.handleIdleTAUMessage(tempUE, nil, nasPDU)

	select {
	case <-ch:
		// A PDU was sent — since a store-only miss with no recovery would
		// send a TAU Reject too, the real assertion is the manager state below.
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDU sent for TAU against a store-only UE")
	}

	recovered, ok := srv.ueManager.GetByIMSI(rec.IMSI)
	if !ok {
		t.Fatal("UE known only to the persisted store was not recovered into the manager")
	}
	recovered.Lock()
	defer recovered.Unlock()
	if recovered.EMMState != emm.StateTrackingAreaUpdating && recovered.EMMState != emm.StateRegistered {
		t.Errorf("recovered UE EMMState after TAU: got %v, want Updating or Registered", recovered.EMMState)
	}
}
