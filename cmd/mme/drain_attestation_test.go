// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/buildinfo"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

type drainAttestationTestStore struct {
	noopRepository
	reconcileCalls int
	reconcileErr   error
}

func (s *drainAttestationTestStore) ReconcileS11DrainProof(context.Context, time.Time) (repository.S11DrainReconciliation, error) {
	s.reconcileCalls++
	if s.reconcileErr != nil {
		return repository.S11DrainReconciliation{}, s.reconcileErr
	}
	return repository.S11DrainReconciliation{SessionRowsRetired: 1, UERowsTerminalized: 1}, nil
}

func TestS11DrainAttestationCannotAuthorizeDynamicOrAlternateSGWSelection(t *testing.T) {
	oldPath := buildinfo.S11DrainAttestationPath
	oldBind := buildinfo.S11DrainExpectedBindAddress
	oldPeer := buildinfo.S11DrainExpectedPeerAddress
	oldInventory := buildinfo.S11DrainExpectedInventoryURL
	oldTopology := buildinfo.S11DrainExpectedSGWTopologyID
	oldConfigPath := buildinfo.S11DrainExpectedSGWConfigPath
	oldConfigHash := buildinfo.S11DrainExpectedSGWConfigSHA256
	oldBootPath := buildinfo.S11DrainBootIDPath
	oldMaxAge := buildinfo.S11DrainProofMaxAge
	t.Cleanup(func() {
		buildinfo.S11DrainAttestationPath = oldPath
		buildinfo.S11DrainExpectedBindAddress = oldBind
		buildinfo.S11DrainExpectedPeerAddress = oldPeer
		buildinfo.S11DrainExpectedInventoryURL = oldInventory
		buildinfo.S11DrainExpectedSGWTopologyID = oldTopology
		buildinfo.S11DrainExpectedSGWConfigPath = oldConfigPath
		buildinfo.S11DrainExpectedSGWConfigSHA256 = oldConfigHash
		buildinfo.S11DrainBootIDPath = oldBootPath
		buildinfo.S11DrainProofMaxAge = oldMaxAge
	})

	root := t.TempDir()
	bootPath := filepath.Join(root, "boot-id")
	configPath := filepath.Join(root, "sgw.conf")
	if err := os.WriteFile(bootPath, []byte("boot-for-attestation-test\n"), 0o600); err != nil {
		t.Fatalf("write boot ID: %v", err)
	}
	if err := os.WriteFile(configPath, []byte("static-sgw=198.51.100.146\n"), 0o600); err != nil {
		t.Fatalf("write SGW config: %v", err)
	}
	configHash, err := s11drainproof.SHA256File(configPath)
	if err != nil {
		t.Fatalf("hash SGW config: %v", err)
	}
	buildinfo.S11DrainExpectedBindAddress = "127.0.0.2:2123"
	buildinfo.S11DrainExpectedPeerAddress = "198.51.100.146:2123"
	buildinfo.S11DrainExpectedInventoryURL = "http://127.0.0.1:8080/v1/s11/sessions"
	buildinfo.S11DrainExpectedSGWTopologyID = "static-sgw-test"
	buildinfo.S11DrainExpectedSGWConfigPath = configPath
	buildinfo.S11DrainExpectedSGWConfigSHA256 = configHash
	buildinfo.S11DrainBootIDPath = bootPath
	buildinfo.S11DrainProofMaxAge = "2m"

	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name      string
		configure func(*config.Config)
	}{
		{
			name: "DNS-SGW-selection-enabled",
			configure: func(cfg *config.Config) {
				cfg.GatewaySelection.DNS.Enabled = true
				cfg.GatewaySelection.DNS.SGWEnabled = true
			},
		},
		{
			name: "alternate-static-SGW-peer",
			configure: func(cfg *config.Config) {
				cfg.GatewaySelection.SGW.SGWAddress = "198.51.100.167:2123"
			},
		},
		{
			name: "memory-repository",
			configure: func(cfg *config.Config) {
				cfg.Database.Mode = "memory"
			},
		},
		{
			name: "unsupported-repository-mode",
			configure: func(cfg *config.Config) {
				cfg.Database.Mode = "persistnt"
			},
		},
		{
			name: "S11-retry-envelope-overflow",
			configure: func(cfg *config.Config) {
				cfg.S11.TransactionTimeout = time.Duration(1 << 62)
				cfg.S11.MaxRetries = 3
			},
		},
		{
			name: "S11-retry-envelope-exceeds-pinned-quiesce",
			configure: func(cfg *config.Config) {
				cfg.S11.TransactionTimeout = 8 * time.Second
				cfg.S11.MaxRetries = 1
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proofPath := filepath.Join(root, tc.name+".json")
			buildinfo.S11DrainAttestationPath = proofPath
			proof := s11drainproof.Proof{
				Schema: s11drainproof.Schema, ProtocolVersion: s11drainproof.ProtocolVersion,
				ToolVersion:     s11drainproof.ToolVersion,
				Nonce:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				BootID:          "boot-for-attestation-test",
				BindAddress:     buildinfo.S11DrainExpectedBindAddress,
				PeerAddress:     buildinfo.S11DrainExpectedPeerAddress,
				InventoryURL:    buildinfo.S11DrainExpectedInventoryURL,
				SGWTopologyID:   buildinfo.S11DrainExpectedSGWTopologyID,
				SGWConfigPath:   configPath,
				SGWConfigSHA256: configHash,
				QuiesceFor:      "15s", QuietFor: "15s",
				QuiesceStartedAt:     now.Add(-45 * time.Second),
				InventoryCapturedAt:  now.Add(-30 * time.Second),
				StableEmptyStartedAt: now.Add(-15 * time.Second),
				CompletedAt:          now,
				FinalInventoryTotal:  0,
			}
			if err := s11drainproof.WriteAtomic(proofPath, proof); err != nil {
				t.Fatalf("write valid proof: %v", err)
			}
			cfg := &config.Config{}
			cfg.S11.BindAddress = "127.0.0.2"
			cfg.S11.BindPort = 2123
			cfg.S11.TransactionTimeout = 5 * time.Second
			cfg.S11.MaxRetries = 2
			cfg.GatewaySelection.SGW.SGWAddress = buildinfo.S11DrainExpectedPeerAddress
			tc.configure(cfg)
			store := &drainAttestationTestStore{}
			if _, err := consumeRequiredS11DrainAttestationAt(
				context.Background(), cfg, store, zap.NewNop(), now,
			); err == nil {
				t.Fatal("valid static-peer proof authorized an effective runtime SGW selection outside its scope")
			}
			if store.reconcileCalls != 0 {
				t.Fatalf("ineligible SGW configuration reached recovery reconciliation %d time(s)", store.reconcileCalls)
			}
			if _, err := os.Stat(proofPath); err != nil {
				t.Fatalf("ineligible startup claimed/removed proof before eligibility rejection: %v", err)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		timeout time.Duration
		retries uint8
	}{
		{name: "12-second-envelope", timeout: 4 * time.Second, retries: 2},
		{name: "15-second-envelope", timeout: 5 * time.Second, retries: 2},
	} {
		t.Run(tc.name+"-is-eligible-before-proof-claim", func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Database.Mode = "persistent"
			cfg.S11.BindAddress = "127.0.0.2"
			cfg.S11.BindPort = 2123
			cfg.S11.TransactionTimeout = tc.timeout
			cfg.S11.MaxRetries = tc.retries
			cfg.GatewaySelection.SGW.SGWAddress = buildinfo.S11DrainExpectedPeerAddress
			if _, required, err := requiredS11DrainAttestationPolicy(cfg); err != nil || !required {
				t.Fatalf("eligible retry envelope rejected before proof claim: required=%v err=%v", required, err)
			}
		})
	}

	t.Run("reconciliation-rejection-keeps-proof-one-shot", func(t *testing.T) {
		proofPath := filepath.Join(root, "reconciliation-rejection.json")
		buildinfo.S11DrainAttestationPath = proofPath
		proof := s11drainproof.Proof{
			Schema: s11drainproof.Schema, ProtocolVersion: s11drainproof.ProtocolVersion,
			ToolVersion:     s11drainproof.ToolVersion,
			Nonce:           "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			BootID:          "boot-for-attestation-test",
			BindAddress:     buildinfo.S11DrainExpectedBindAddress,
			PeerAddress:     buildinfo.S11DrainExpectedPeerAddress,
			InventoryURL:    buildinfo.S11DrainExpectedInventoryURL,
			SGWTopologyID:   buildinfo.S11DrainExpectedSGWTopologyID,
			SGWConfigPath:   configPath,
			SGWConfigSHA256: configHash,
			QuiesceFor:      "15s", QuietFor: "15s",
			QuiesceStartedAt:     now.Add(-45 * time.Second),
			InventoryCapturedAt:  now.Add(-30 * time.Second),
			StableEmptyStartedAt: now.Add(-15 * time.Second),
			CompletedAt:          now,
			FinalInventoryTotal:  0,
		}
		if err := s11drainproof.WriteAtomic(proofPath, proof); err != nil {
			t.Fatalf("write valid proof: %v", err)
		}
		cfg := &config.Config{}
		cfg.S11.BindAddress = "127.0.0.2"
		cfg.S11.BindPort = 2123
		cfg.S11.TransactionTimeout = 5 * time.Second
		cfg.S11.MaxRetries = 2
		cfg.GatewaySelection.SGW.SGWAddress = buildinfo.S11DrainExpectedPeerAddress
		store := &drainAttestationTestStore{reconcileErr: repository.ErrUncoveredS11RecoveryEvidence}
		if _, err := consumeRequiredS11DrainAttestationAt(
			context.Background(), cfg, store, zap.NewNop(), now,
		); !errors.Is(err, repository.ErrUncoveredS11RecoveryEvidence) {
			t.Fatalf("reconciliation rejection err = %v, want ErrUncoveredS11RecoveryEvidence", err)
		}
		if store.reconcileCalls != 1 {
			t.Fatalf("reconciliation calls = %d, want 1", store.reconcileCalls)
		}
		if _, err := os.Stat(proofPath); !os.IsNotExist(err) {
			t.Fatalf("rejected proof remained reusable at canonical path: %v", err)
		}
		if _, err := consumeRequiredS11DrainAttestationAt(
			context.Background(), cfg, store, zap.NewNop(), now,
		); err == nil {
			t.Fatal("rejected one-shot proof was reusable by a second startup")
		}
		if store.reconcileCalls != 1 {
			t.Fatalf("second startup reached reconciliation; calls = %d, want 1", store.reconcileCalls)
		}
	})
}
