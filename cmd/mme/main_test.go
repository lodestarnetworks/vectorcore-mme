// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/models"
)

func TestMME21FeatureGateAcceptsOnlyQualifiedTAUAndSGsSurface(t *testing.T) {
	if err := validateMME21FeatureSet(&config.Config{}); err != nil {
		t.Fatalf("qualified feature set rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		cfg  func() *config.Config
		want string
	}{
		{
			name: "sgs",
			cfg: func() *config.Config {
				cfg := &config.Config{}
				cfg.SGs.Enabled = true
				return cfg
			},
			want: "sgs.enabled=true",
		},
		{
			name: "same-mme-guti-reallocation",
			cfg: func() *config.Config {
				cfg := &config.Config{}
				cfg.Operator.TAU.ReallocateGUTI = true
				return cfg
			},
			want: "operator.tau.reallocate_guti=true",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMME21FeatureSet(tc.cfg())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("feature gate error = %v, want substring %q", err, tc.want)
			}
		})
	}
	if err := validateMME21FeatureSet(nil); err == nil {
		t.Fatal("nil configuration accepted")
	}
}

func TestOpenDBSQLite(t *testing.T) {
	db, err := openDB(config.DatabaseConfig{
		Mode:     "persistent",
		Database: filepath.Join(t.TempDir(), "mme.db"),
	})
	if err != nil {
		t.Fatalf("openDB sqlite: %v", err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
}

func TestDatabaseDialectorDefaultsFilename(t *testing.T) {
	if got := databaseDialector(config.DatabaseConfig{}); got == nil {
		t.Fatal("expected a non-nil sqlite dialector for an empty database path")
	}
}

func TestDatabaseModeDefaultsToPersistent(t *testing.T) {
	if got := databaseMode(config.DatabaseConfig{}); got != "persistent" {
		t.Fatalf("databaseMode default got %q, want persistent", got)
	}
}

func TestBuildRepositoryMemoryMode(t *testing.T) {
	repo, err := buildRepository(config.DatabaseConfig{Mode: "memory"}, zap.NewNop(), "test-epoch")
	if err != nil {
		t.Fatalf("buildRepository memory: %v", err)
	}
	if _, ok := repo.(noopRepository); !ok {
		t.Fatalf("repository type got %T, want noopRepository", repo)
	}
}

func TestRuntimeCompatibilityRejectsStaticSQLiteBuild(t *testing.T) {
	if err := validateRuntimeCompatibility(config.DatabaseConfig{Mode: "persistent"}, false); err == nil {
		t.Fatal("CGO-disabled persistent SQLite configuration was accepted")
	}
	if err := validateRuntimeCompatibility(config.DatabaseConfig{Mode: "persistent"}, true); err != nil {
		t.Fatalf("CGO-enabled persistent SQLite configuration rejected: %v", err)
	}
	if err := validateRuntimeCompatibility(config.DatabaseConfig{Mode: "memory"}, false); err != nil {
		t.Fatalf("CGO-disabled memory configuration rejected: %v", err)
	}
}
