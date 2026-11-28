// Modified for the Lodestar Networks distribution of VectorCore MME.

package postgres_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/repository"
	store "github.com/vectorcore/mme/internal/repository/postgres"
)

func openSQLiteTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "mme.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	return db
}

func TestSQLiteStoreUERecoveryUpsertAndGUTILookup(t *testing.T) {
	db := openSQLiteTestDB(t)
	s := store.New(db)
	ctx := context.Background()

	first := &models.UERecoveryRecord{
		IMSI:          "204950000954004",
		CallID:        1001,
		CurrentGUTI:   "20495000010100000001",
		RecoveryState: models.RecoveryStateActiveSnapshot,
		RestartEpoch:  "epoch-a",
	}
	if err := s.UpsertUERecoveryRecord(ctx, first); err != nil {
		t.Fatalf("first UpsertUERecoveryRecord: %v", err)
	}

	second := &models.UERecoveryRecord{
		IMSI:          "204950000954004",
		CallID:        1002,
		CurrentGUTI:   "20495000010100000002",
		OldGUTI:       "20495000010100000001",
		RecoveryState: models.RecoveryStateRecovered,
		RestartEpoch:  "epoch-b",
	}
	if err := s.UpsertUERecoveryRecord(ctx, second); err != nil {
		t.Fatalf("second UpsertUERecoveryRecord: %v", err)
	}

	got, err := s.GetUERecoveryByIMSI(ctx, "204950000954004")
	if err != nil {
		t.Fatalf("GetUERecoveryByIMSI: %v", err)
	}
	if got.CallID != 1002 || got.OldGUTI == "" {
		t.Fatalf("recovery row = %+v, want updated call ID and old GUTI", got)
	}
	byOldGUTI, err := s.GetUERecoveryByGUTI(ctx, "20495000010100000001")
	if err != nil {
		t.Fatalf("GetUERecoveryByGUTI old: %v", err)
	}
	if byOldGUTI.IMSI != "204950000954004" {
		t.Fatalf("old GUTI lookup IMSI = %q", byOldGUTI.IMSI)
	}
}

func TestSQLiteStoreMarksOldRecoveryRowsStale(t *testing.T) {
	db := openSQLiteTestDB(t)
	s := store.New(db)
	ctx := context.Background()

	if err := s.UpsertUERecoveryRecord(ctx, &models.UERecoveryRecord{
		IMSI: "204950000954005", RestartEpoch: "old", RecoveryState: models.RecoveryStateActiveSnapshot,
	}); err != nil {
		t.Fatalf("insert old: %v", err)
	}
	if err := s.UpsertUERecoveryRecord(ctx, &models.UERecoveryRecord{
		IMSI: "204950000954006", RestartEpoch: "new", RecoveryState: models.RecoveryStateActiveSnapshot,
	}); err != nil {
		t.Fatalf("insert new: %v", err)
	}

	n, err := s.MarkRecoveryRecordsStaleAfterRestart(ctx, "new")
	if err != nil {
		t.Fatalf("MarkRecoveryRecordsStaleAfterRestart: %v", err)
	}
	if n != 1 {
		t.Fatalf("rows marked = %d, want 1", n)
	}
	old, _ := s.GetUERecoveryByIMSI(ctx, "204950000954005")
	if old.RecoveryState != models.RecoveryStateStaleAfterRestart || old.StaleAt == nil {
		t.Fatalf("old row = %+v, want stale with stale_at", old)
	}
}

func TestSQLiteStoreDeleteRecoveryByIMSI(t *testing.T) {
	db := openSQLiteTestDB(t)
	s := store.New(db)
	ctx := context.Background()
	imsi := "204950000954007"
	if err := s.UpsertUERecoveryRecord(ctx, &models.UERecoveryRecord{
		IMSI: imsi, RecoveryState: models.RecoveryStateDetached,
	}); err != nil {
		t.Fatalf("insert UE: %v", err)
	}
	if err := s.UpsertSessionRecoveryRecord(ctx, &models.SessionRecoveryRecord{
		IMSI: imsi, APN: "internet", RecoveryState: models.RecoveryStateDetached,
	}); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	if err := s.DeleteUERecoveryRecordsByIMSI(ctx, []string{imsi}); err != nil {
		t.Fatalf("DeleteUERecoveryRecordsByIMSI: %v", err)
	}
	if _, err := s.GetUERecoveryByIMSI(ctx, imsi); err != repository.ErrNotFound {
		t.Fatalf("GetUERecoveryByIMSI after delete err = %v, want ErrNotFound", err)
	}
	sessions, err := s.ListSessionRecoveryRecords(ctx, imsi)
	if err != nil {
		t.Fatalf("ListSessionRecoveryRecords: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions after delete = %+v", sessions)
	}
}

func TestSQLiteStoreAtomicallyReconcilesOnlyProofCoveredS11Recovery(t *testing.T) {
	t.Run("mixed-covered-evidence-is-fully-retired", func(t *testing.T) {
		db := openSQLiteTestDB(t)
		s := store.New(db)
		ctx := context.Background()
		cutoff := time.Now().UTC().Truncate(time.Second)
		deadline := cutoff.Add(time.Hour)
		for _, ue := range []*models.UERecoveryRecord{
			{
				IMSI: "204950000954008", RecoveryState: models.RecoveryStateActiveSnapshot,
				TerminalCleanupActive: true, TerminalCleanupDeadline: &deadline,
				MobileReachableDeadline: &deadline, ImplicitDetachDeadline: &deadline,
				UpdatedAt: cutoff.Add(-time.Second),
			},
			{
				IMSI: "204950000954009", RecoveryState: models.RecoveryStateDisconnected,
				UpdatedAt: cutoff.Add(-time.Second),
			},
		} {
			if err := s.UpsertUERecoveryRecord(ctx, ue); err != nil {
				t.Fatal(err)
			}
		}
		rows := []*models.SessionRecoveryRecord{
			{
				IMSI: "204950000954008", APN: "internet", DefaultEBI: 5,
				MMES11TEID: 101, SGWS11TEID: 501, SGWS11IP: "198.51.100.146",
				SessionState: "DELETE_PENDING", RecoveryState: models.RecoveryStateDetached,
				UpdatedAt: cutoff.Add(-time.Second),
			},
			{
				IMSI: "204950000954008", APN: "ims", DefaultEBI: 6,
				MMES11TEID: 0, SGWS11TEID: 0, SGWS11IP: "198.51.100.146",
				SessionState: "INACTIVE", RecoveryState: models.RecoveryStateStaleAfterRestart,
				UpdatedAt: cutoff.Add(-time.Second),
			},
			{
				IMSI: "204950000954009", APN: "__cleanup_pending_csr_7_77",
				SessionState: "CSR_UNKNOWN", RecoveryState: models.RecoveryStateDetached,
				UpdatedAt: cutoff.Add(-time.Second),
			},
			{
				// This historical peer deliberately reuses the same SGW TEID. A valid
				// global proof must retire it too, so restart cannot send a stale DSR
				// to a live tunnel outside the currently pinned topology.
				IMSI: "204950000954010", APN: "internet", DefaultEBI: 5,
				MMES11TEID: 202, SGWS11TEID: 501, SGWS11IP: "198.51.100.167",
				SessionState: "ACTIVE", RecoveryState: models.RecoveryStateActiveSnapshot,
				UpdatedAt: cutoff.Add(-time.Second),
			},
		}
		for _, row := range rows {
			if err := s.UpsertSessionRecoveryRecord(ctx, row); err != nil {
				t.Fatal(err)
			}
		}

		got, err := s.ReconcileS11DrainProof(ctx, cutoff)
		if err != nil || got.SessionRowsRetired != int64(len(rows)) || got.UERowsTerminalized != 2 {
			t.Fatalf("reconcile covered rows = (%+v, %v), want sessions=%d UEs=2", got, err, len(rows))
		}
		if sessions, err := s.ListSessionRecoveryRecords(ctx, ""); err != nil || len(sessions) != 0 {
			t.Fatalf("historical/out-of-topology DSR targets remain replayable: rows=%+v err=%v", sessions, err)
		}
		for _, imsi := range []string{"204950000954008", "204950000954009"} {
			ue, err := s.GetUERecoveryByIMSI(ctx, imsi)
			if err != nil || ue.RecoveryState != models.RecoveryStateCleanedUp || ue.TerminalCleanupActive ||
				ue.TerminalCleanupDeadline != nil || ue.MobileReachableDeadline != nil || ue.ImplicitDetachDeadline != nil || ue.StaleAt == nil {
				t.Fatalf("UE %s was not fully terminalized: ue=%+v err=%v", imsi, ue, err)
			}
		}
	})

	for _, tc := range []struct {
		name string
		seed func(t *testing.T, db *gorm.DB, s *store.Store, cutoff time.Time)
	}{
		{
			name: "newer-session",
			seed: func(t *testing.T, _ *gorm.DB, s *store.Store, cutoff time.Time) {
				t.Helper()
				if err := s.UpsertSessionRecoveryRecord(context.Background(), &models.SessionRecoveryRecord{
					IMSI: "204950000954012", APN: "newer", SGWS11TEID: 777,
					RecoveryState: models.RecoveryStateActiveSnapshot, UpdatedAt: cutoff.Add(time.Second),
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "newer-UE",
			seed: func(t *testing.T, _ *gorm.DB, s *store.Store, cutoff time.Time) {
				t.Helper()
				if err := s.UpsertUERecoveryRecord(context.Background(), &models.UERecoveryRecord{
					IMSI: "204950000954013", RecoveryState: models.RecoveryStateRecovered,
					UpdatedAt: cutoff.Add(time.Second),
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "malformed-CSR_UNKNOWN",
			seed: func(t *testing.T, _ *gorm.DB, s *store.Store, cutoff time.Time) {
				t.Helper()
				if err := s.UpsertSessionRecoveryRecord(context.Background(), &models.SessionRecoveryRecord{
					IMSI: "204950000954014", APN: "not-a-cleanup-marker", SessionState: "CSR_UNKNOWN",
					RecoveryState: models.RecoveryStateDetached, UpdatedAt: cutoff.Add(-time.Second),
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "NULL-UE-updated-at",
			seed: func(t *testing.T, db *gorm.DB, _ *store.Store, cutoff time.Time) {
				t.Helper()
				if err := db.Exec(`INSERT INTO mme_ue_recovery_records (imsi, recovery_state, created_at, updated_at) VALUES (?, ?, ?, NULL)`,
					"204950000954015", models.RecoveryStateActiveSnapshot, cutoff.Add(-time.Second)).Error; err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "NULL-session-updated-at",
			seed: func(t *testing.T, db *gorm.DB, _ *store.Store, cutoff time.Time) {
				t.Helper()
				if err := db.Exec(`INSERT INTO mme_session_recovery_records (imsi, apn, recovery_state, created_at, updated_at) VALUES (?, ?, ?, ?, NULL)`,
					"204950000954016", "ims", models.RecoveryStateActiveSnapshot, cutoff.Add(-time.Second)).Error; err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "NULL-marker-SGW-TEID",
			seed: func(t *testing.T, db *gorm.DB, _ *store.Store, cutoff time.Time) {
				t.Helper()
				if err := db.Exec(`INSERT INTO mme_session_recovery_records (imsi, apn, session_state, recovery_state, sgw_s11_teid, mme_s11_teid, default_ebi, linked_ebi, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, 0, 0, 0, ?, ?)`,
					"204950000954017", "__cleanup_pending_csr_7_77", "CSR_UNKNOWN", models.RecoveryStateDetached, cutoff.Add(-time.Second), cutoff.Add(-time.Second)).Error; err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name+"-rejects-with-zero-mutation", func(t *testing.T) {
			db := openSQLiteTestDB(t)
			s := store.New(db)
			ctx := context.Background()
			cutoff := time.Now().UTC().Truncate(time.Second)
			if err := s.UpsertUERecoveryRecord(ctx, &models.UERecoveryRecord{
				IMSI: "204950000954011", RecoveryState: models.RecoveryStateActiveSnapshot,
				TerminalCleanupActive: true, UpdatedAt: cutoff.Add(-time.Second),
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.UpsertSessionRecoveryRecord(ctx, &models.SessionRecoveryRecord{
				IMSI: "204950000954011", APN: "internet", DefaultEBI: 5,
				MMES11TEID: 120, SGWS11TEID: 520, SGWS11IP: "198.51.100.146",
				RecoveryState: models.RecoveryStateActiveSnapshot, UpdatedAt: cutoff.Add(-time.Second),
			}); err != nil {
				t.Fatal(err)
			}
			tc.seed(t, db, s, cutoff)
			var sessionsBefore, uesBefore int64
			if err := db.Model(&models.SessionRecoveryRecord{}).Count(&sessionsBefore).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Model(&models.UERecoveryRecord{}).Count(&uesBefore).Error; err != nil {
				t.Fatal(err)
			}

			got, err := s.ReconcileS11DrainProof(ctx, cutoff)
			if err != repository.ErrUncoveredS11RecoveryEvidence || got != (repository.S11DrainReconciliation{}) {
				t.Fatalf("reconcile = (%+v, %v), want zero + ErrUncoveredS11RecoveryEvidence", got, err)
			}
			var sessionsAfter, uesAfter int64
			if err := db.Model(&models.SessionRecoveryRecord{}).Count(&sessionsAfter).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Model(&models.UERecoveryRecord{}).Count(&uesAfter).Error; err != nil {
				t.Fatal(err)
			}
			if sessionsAfter != sessionsBefore || uesAfter != uesBefore {
				t.Fatalf("rejected transaction changed row counts: sessions %d->%d UEs %d->%d", sessionsBefore, sessionsAfter, uesBefore, uesAfter)
			}
			ue, getErr := s.GetUERecoveryByIMSI(ctx, "204950000954011")
			if getErr != nil || ue.RecoveryState != models.RecoveryStateActiveSnapshot || !ue.TerminalCleanupActive {
				t.Fatalf("rejected transaction partially terminalized covered UE: ue=%+v err=%v", ue, getErr)
			}
			if sessions, listErr := s.ListSessionRecoveryRecords(ctx, "204950000954011"); listErr != nil || len(sessions) != 1 || sessions[0].SGWS11TEID != 520 {
				t.Fatalf("rejected transaction partially retired covered target: rows=%+v err=%v", sessions, listErr)
			}
		})
	}
}

func TestSQLiteStoreENBRegistration(t *testing.T) {
	db := openSQLiteTestDB(t)
	s := store.New(db)
	ctx := context.Background()

	enb := &models.ENBRegistration{
		GlobalENBID:  "001-01-000001",
		ENBName:      "test-enb",
		SupportedTAs: `[{"mcc":"001","mnc":"01","tac":1}]`,
		RemoteAddr:   "127.0.0.1:36412",
		LastSeen:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.UpsertENBRegistration(ctx, enb); err != nil {
		t.Fatalf("UpsertENBRegistration: %v", err)
	}

	enbs, err := s.ListENBRegistrations(ctx)
	if err != nil {
		t.Fatalf("ListENBRegistrations: %v", err)
	}
	if len(enbs) != 1 || enbs[0].GlobalENBID != enb.GlobalENBID {
		t.Fatalf("unexpected eNB registrations: %+v", enbs)
	}
}
