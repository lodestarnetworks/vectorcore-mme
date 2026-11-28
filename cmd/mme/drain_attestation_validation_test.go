// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/buildinfo"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

type drainValidationFixture struct {
	proof  s11drainproof.Proof
	policy s11DrainAttestationPolicy
	now    time.Time
}

func newDrainValidationFixture(t *testing.T) drainValidationFixture {
	t.Helper()
	dir := t.TempDir()
	bootPath := filepath.Join(dir, "boot-id")
	configPath := filepath.Join(dir, "sgw.yaml")
	if err := os.WriteFile(bootPath, []byte("boot-validation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("sgw: pinned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := s11drainproof.SHA256File(configPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 5, 0, 0, 0, 0, time.UTC)
	proof := s11drainproof.Proof{
		Schema: s11drainproof.Schema, ProtocolVersion: s11drainproof.ProtocolVersion,
		ToolVersion:          s11drainproof.ToolVersion,
		Nonce:                strings.Repeat("ab", 32),
		BootID:               "boot-validation",
		BindAddress:          "127.0.0.2:2123",
		PeerAddress:          "198.51.100.146:2123",
		InventoryURL:         "http://127.0.0.1:18080/v1/s11/sessions",
		SGWTopologyID:        "pinned-static-sgw",
		SGWConfigPath:        configPath,
		SGWConfigSHA256:      hash,
		QuiesceFor:           "15s",
		QuietFor:             "15s",
		QuiesceStartedAt:     now.Add(-45 * time.Second),
		InventoryCapturedAt:  now.Add(-30 * time.Second),
		StableEmptyStartedAt: now.Add(-15 * time.Second),
		CompletedAt:          now,
		DrainedTargets:       2,
		FinalInventoryTotal:  0,
	}
	return drainValidationFixture{
		proof: proof,
		policy: s11DrainAttestationPolicy{
			bootIDPath: bootPath, expectedBindAddress: proof.BindAddress,
			expectedPeerAddress: proof.PeerAddress, expectedInventoryURL: proof.InventoryURL,
			expectedSGWTopologyID: proof.SGWTopologyID, expectedSGWConfigPath: configPath,
			expectedSGWConfigSHA256: hash, minimumQuiesce: 15 * time.Second,
			minimumQuiet: 15 * time.Second, maximumAge: 2 * time.Minute,
		},
		now: now,
	}
}

func TestValidateS11DrainAttestationAcceptsOnlyExactFreshOrderedProof(t *testing.T) {
	if f := newDrainValidationFixture(t); validateS11DrainAttestation(f.proof, f.policy, f.now) != nil {
		t.Fatalf("valid proof rejected: %v", validateS11DrainAttestation(f.proof, f.policy, f.now))
	}

	tests := []struct {
		name   string
		mutate func(*drainValidationFixture)
	}{
		{name: "wrong-boot", mutate: func(f *drainValidationFixture) { f.proof.BootID = "previous-boot" }},
		{name: "wrong-bind-pin", mutate: func(f *drainValidationFixture) { f.proof.BindAddress = "127.0.0.3:2123" }},
		{name: "wrong-peer-pin", mutate: func(f *drainValidationFixture) { f.proof.PeerAddress = "198.51.100.167:2123" }},
		{name: "wrong-inventory-pin", mutate: func(f *drainValidationFixture) { f.proof.InventoryURL += "?all=true" }},
		{name: "wrong-topology-pin", mutate: func(f *drainValidationFixture) { f.proof.SGWTopologyID = "alternate-sgw" }},
		{name: "wrong-config-path-pin", mutate: func(f *drainValidationFixture) { f.proof.SGWConfigPath += ".other" }},
		{name: "wrong-proof-config-hash", mutate: func(f *drainValidationFixture) { f.proof.SGWConfigSHA256 = strings.Repeat("0", 64) }},
		{name: "current-config-changed-after-proof", mutate: func(f *drainValidationFixture) {
			if err := os.WriteFile(f.policy.expectedSGWConfigPath, []byte("sgw: changed\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "stale", mutate: func(f *drainValidationFixture) {
			f.proof.QuiesceStartedAt = f.now.Add(-4 * time.Minute)
			f.proof.InventoryCapturedAt = f.now.Add(-3*time.Minute - 45*time.Second)
			f.proof.StableEmptyStartedAt = f.now.Add(-3*time.Minute - 15*time.Second)
			f.proof.CompletedAt = f.now.Add(-3 * time.Minute)
		}},
		{name: "future", mutate: func(f *drainValidationFixture) { f.proof.CompletedAt = f.now.Add(time.Second) }},
		{name: "timestamps-out-of-order", mutate: func(f *drainValidationFixture) {
			f.proof.InventoryCapturedAt = f.proof.QuiesceStartedAt.Add(-time.Second)
		}},
		{name: "declared-quiesce-too-short", mutate: func(f *drainValidationFixture) { f.proof.QuiesceFor = "14s" }},
		{name: "actual-quiesce-too-short", mutate: func(f *drainValidationFixture) {
			f.proof.InventoryCapturedAt = f.proof.QuiesceStartedAt.Add(14 * time.Second)
		}},
		{name: "declared-quiet-too-short", mutate: func(f *drainValidationFixture) { f.proof.QuietFor = "14s" }},
		{name: "actual-quiet-too-short", mutate: func(f *drainValidationFixture) {
			f.proof.StableEmptyStartedAt = f.proof.CompletedAt.Add(-14 * time.Second)
		}},
		{name: "nonzero-final-inventory", mutate: func(f *drainValidationFixture) { f.proof.FinalInventoryTotal = 1 }},
		{name: "negative-drained-count", mutate: func(f *drainValidationFixture) { f.proof.DrainedTargets = -1 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newDrainValidationFixture(t)
			tc.mutate(&f)
			if err := validateS11DrainAttestation(f.proof, f.policy, f.now); err == nil {
				t.Fatal("mutated proof accepted")
			}
		})
	}
}

type successfulDrainStore struct {
	noopRepository
	calls  int
	cutoff time.Time
}

func (s *successfulDrainStore) ReconcileS11DrainProof(_ context.Context, cutoff time.Time) (repository.S11DrainReconciliation, error) {
	s.calls++
	s.cutoff = cutoff
	return repository.S11DrainReconciliation{SessionRowsRetired: 2, UERowsTerminalized: 1}, nil
}

func TestConsumeRequiredS11DrainAttestationCommitsExactlyOnce(t *testing.T) {
	f := newDrainValidationFixture(t)
	proofPath := filepath.Join(t.TempDir(), "proof.json")
	f.policy.path = proofPath
	if err := s11drainproof.WriteAtomic(proofPath, f.proof); err != nil {
		t.Fatal(err)
	}

	old := struct {
		path, bind, peer, inventory, topology, configPath, configHash, bootPath, maxAge string
	}{
		buildinfo.S11DrainAttestationPath, buildinfo.S11DrainExpectedBindAddress,
		buildinfo.S11DrainExpectedPeerAddress, buildinfo.S11DrainExpectedInventoryURL,
		buildinfo.S11DrainExpectedSGWTopologyID, buildinfo.S11DrainExpectedSGWConfigPath,
		buildinfo.S11DrainExpectedSGWConfigSHA256, buildinfo.S11DrainBootIDPath,
		buildinfo.S11DrainProofMaxAge,
	}
	t.Cleanup(func() {
		buildinfo.S11DrainAttestationPath = old.path
		buildinfo.S11DrainExpectedBindAddress = old.bind
		buildinfo.S11DrainExpectedPeerAddress = old.peer
		buildinfo.S11DrainExpectedInventoryURL = old.inventory
		buildinfo.S11DrainExpectedSGWTopologyID = old.topology
		buildinfo.S11DrainExpectedSGWConfigPath = old.configPath
		buildinfo.S11DrainExpectedSGWConfigSHA256 = old.configHash
		buildinfo.S11DrainBootIDPath = old.bootPath
		buildinfo.S11DrainProofMaxAge = old.maxAge
	})
	buildinfo.S11DrainAttestationPath = proofPath
	buildinfo.S11DrainExpectedBindAddress = f.policy.expectedBindAddress
	buildinfo.S11DrainExpectedPeerAddress = f.policy.expectedPeerAddress
	buildinfo.S11DrainExpectedInventoryURL = f.policy.expectedInventoryURL
	buildinfo.S11DrainExpectedSGWTopologyID = f.policy.expectedSGWTopologyID
	buildinfo.S11DrainExpectedSGWConfigPath = f.policy.expectedSGWConfigPath
	buildinfo.S11DrainExpectedSGWConfigSHA256 = f.policy.expectedSGWConfigSHA256
	buildinfo.S11DrainBootIDPath = f.policy.bootIDPath
	buildinfo.S11DrainProofMaxAge = f.policy.maximumAge.String()

	cfg := &config.Config{}
	cfg.Database.Mode = "persistent"
	cfg.S11.BindAddress = "127.0.0.2"
	cfg.S11.BindPort = 2123
	cfg.S11.TransactionTimeout = 5 * time.Second
	cfg.S11.MaxRetries = 2
	cfg.GatewaySelection.SGW.SGWAddress = f.policy.expectedPeerAddress
	store := &successfulDrainStore{}
	retired, err := consumeRequiredS11DrainAttestationAt(context.Background(), cfg, store, zap.NewNop(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	if retired != 2 || store.calls != 1 || !store.cutoff.Equal(f.proof.CompletedAt) {
		t.Fatalf("consume result retired=%d calls=%d cutoff=%s", retired, store.calls, store.cutoff)
	}
	if _, err := os.Lstat(proofPath); !os.IsNotExist(err) {
		t.Fatalf("committed proof remains at canonical path: %v", err)
	}
	claimed, err := filepath.Glob(filepath.Join(filepath.Dir(proofPath), ".s11-drain-proof.claimed-*"))
	if err != nil || len(claimed) != 0 {
		t.Fatalf("committed proof left private claims %v err=%v", claimed, err)
	}
	if _, err := consumeRequiredS11DrainAttestationAt(context.Background(), cfg, store, zap.NewNop(), f.now); err == nil {
		t.Fatal("consumed proof was reusable")
	}
	if store.calls != 1 {
		t.Fatalf("second consume reached reconciliation; calls=%d", store.calls)
	}
}
