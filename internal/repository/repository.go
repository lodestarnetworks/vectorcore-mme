// Modified for the Lodestar Networks distribution of VectorCore MME.

package repository

import (
	"context"
	"time"

	"github.com/vectorcore/mme/internal/models"
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errString("not found")

// ErrUncoveredS11RecoveryEvidence means recovery evidence appeared after the
// offline drain proof (or an unknown-result marker was malformed). Nothing is
// retired in this case.
var ErrUncoveredS11RecoveryEvidence = errString("uncovered S11 recovery evidence remains")

type errString string

func (e errString) Error() string { return string(e) }

// UERecoveryFilter restricts recovery record list queries.
type UERecoveryFilter struct {
	IMSI             string
	GUTI             string
	RecoveryState    string
	StaleOnly        bool
	DisconnectedOnly bool
	Limit            int
	Offset           int
}

// Repository is the only way handlers touch the database.
// Handlers import repository, never gorm. Runtime UE state remains in memory;
// repository methods expose recovery/correlation snapshots only.
type Repository interface {
	// UE recovery records
	UpsertUERecoveryRecord(ctx context.Context, ue *models.UERecoveryRecord) error
	GetUERecoveryByIMSI(ctx context.Context, imsi string) (*models.UERecoveryRecord, error)
	GetUERecoveryByGUTI(ctx context.Context, guti string) (*models.UERecoveryRecord, error)
	ListUERecoveryRecords(ctx context.Context, filter UERecoveryFilter) ([]models.UERecoveryRecord, error)
	DeleteUERecoveryRecordsByIMSI(ctx context.Context, imsis []string) error
	MarkRecoveryRecordsStaleAfterRestart(ctx context.Context, restartEpoch string) (int64, error)

	// Session recovery records
	UpsertSessionRecoveryRecord(ctx context.Context, session *models.SessionRecoveryRecord) error
	ListSessionRecoveryRecords(ctx context.Context, imsi string) ([]models.SessionRecoveryRecord, error)

	// Recovery audit events
	AppendRecoveryEvent(ctx context.Context, event *models.RecoveryEvent) error
	ListRecoveryEvents(ctx context.Context, imsi string, limit int) ([]models.RecoveryEvent, error)

	// eNB registrations
	UpsertENBRegistration(ctx context.Context, enb *models.ENBRegistration) error
	DeleteENBRegistration(ctx context.Context, globalENBID string) error
	ListENBRegistrations(ctx context.Context) ([]models.ENBRegistration, error)
}

// S11DrainReconciliation reports the atomic recovery-state retirement made
// authoritative by a validated stable-empty SGW inventory proof.
type S11DrainReconciliation struct {
	SessionRowsRetired int64
	UERowsTerminalized int64
}

// S11DrainReconciler atomically retires every recovery session row covered by
// a global offline S11 drain proof and terminalizes its pre-proof UE rows. It
// must fail without mutating anything if any UE/session evidence is newer than
// the proof or an unresolved-CSR marker is malformed. This prevents old TEIDs
// (including rows for historical peers) from ever being replayed after reuse.
type S11DrainReconciler interface {
	ReconcileS11DrainProof(ctx context.Context, cutoff time.Time) (S11DrainReconciliation, error)
}
