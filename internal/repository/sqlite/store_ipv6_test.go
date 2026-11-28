// Modified for the Lodestar Networks distribution of VectorCore MME.

package sqlite_test

import (
	"context"
	"testing"

	"github.com/vectorcore/mme/internal/models"
	store "github.com/vectorcore/mme/internal/repository/sqlite"
)

func TestSQLiteSessionRecoveryIPv6AllocationSurvivesUpsert(t *testing.T) {
	db := openSQLiteTestDB(t)
	s := store.New(db)
	ctx := context.Background()
	const imsi = "001010000000091"
	rec := &models.SessionRecoveryRecord{
		IMSI: imsi, APN: "internet", PDNType: "IPv4v6", UEIPv4: "198.51.100.170",
		UEIPv6: "2001:db8:abcd:1::1234", IPv6PrefixLength: 64,
		RecoveryState: models.RecoveryStateActiveSnapshot,
	}
	if err := s.UpsertSessionRecoveryRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSessionRecoveryRecords(ctx, imsi)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list recovery records: rows=%d err=%v", len(rows), err)
	}
	if rows[0].PDNType != "IPv4v6" || rows[0].UEIPv6 != rec.UEIPv6 || rows[0].IPv6PrefixLength != 64 {
		t.Fatalf("database lost IPv6 allocation: %+v", rows[0])
	}
	// A later IPv4 allocation for the same APN must clear the previous IPv6
	// allocation rather than leaving stale v6 state on an upsert.
	if err := s.UpsertSessionRecoveryRecord(ctx, &models.SessionRecoveryRecord{
		IMSI: imsi, APN: "internet", PDNType: "IPv4", UEIPv4: "198.51.100.171",
		RecoveryState: models.RecoveryStateActiveSnapshot,
	}); err != nil {
		t.Fatal(err)
	}
	rows, err = s.ListSessionRecoveryRecords(ctx, imsi)
	if err != nil || len(rows) != 1 || rows[0].UEIPv6 != "" || rows[0].IPv6PrefixLength != 0 {
		t.Fatalf("IPv4 replacement retained stale IPv6: rows=%+v err=%v", rows, err)
	}
}
