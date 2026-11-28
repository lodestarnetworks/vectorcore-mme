// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/buildinfo"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

func multiMMEFixture(t *testing.T) (*config.Config, s11drainproof.Proof, time.Time) {
	t.Helper()
	pins := []*string{&buildinfo.S11DrainAttestationPath, &buildinfo.S11DrainExpectedBindAddress, &buildinfo.S11DrainExpectedPeerAddress, &buildinfo.S11DrainExpectedInventoryURL, &buildinfo.S11DrainExpectedSGWTopologyID, &buildinfo.S11DrainExpectedSGWConfigPath, &buildinfo.S11DrainExpectedSGWConfigSHA256, &buildinfo.S11DrainExpectedManifestPath, &buildinfo.S11DrainExpectedManifestSHA256, &buildinfo.S11DrainBootIDPath, &buildinfo.S11DrainProofMaxAge}
	old := make([]string, len(pins))
	for i, pin := range pins {
		old[i] = *pin
		*pin = ""
	}
	t.Cleanup(func() {
		for i, pin := range pins {
			*pin = old[i]
		}
	})
	dir := t.TempDir()
	m := s11drainproof.StaticManifest{Schema: s11drainproof.StaticManifestSchema, BindAddress: "192.0.2.227:2123", TopologyID: "normal-home/v1"}
	for i, id := range []string{"normal", "home"} {
		path := filepath.Join(dir, id+".yaml")
		if err := os.WriteFile(path, []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
		hash, _ := s11drainproof.SHA256File(path)
		endpoint := []string{"127.0.0.3:2123", "127.0.20.3:2123"}[i]
		inventory := []string{"http://127.0.0.1:18080/sessions", "http://127.0.0.1:18180/sessions"}[i]
		m.Peers = append(m.Peers, s11drainproof.StaticPeer{ID: id, PeerAddress: endpoint, InventoryURL: inventory, SGWConfigPath: path, SGWConfigSHA256: hash})
	}
	buildinfo.S11DrainExpectedManifestPath = filepath.Join(dir, "manifest.json")
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(buildinfo.S11DrainExpectedManifestPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	buildinfo.S11DrainExpectedManifestSHA256, _ = s11drainproof.SHA256File(buildinfo.S11DrainExpectedManifestPath)
	buildinfo.S11DrainAttestationPath = filepath.Join(dir, "proof.json")
	buildinfo.S11DrainBootIDPath = filepath.Join(dir, "boot_id")
	if err := os.WriteFile(buildinfo.S11DrainBootIDPath, []byte("multi-mme-boot"), 0600); err != nil {
		t.Fatal(err)
	}
	buildinfo.S11DrainExpectedBindAddress = m.BindAddress
	buildinfo.S11DrainProofMaxAge = "2m"
	cfg := config.Config{}
	cfg.Database.Mode = "persistent"
	cfg.S11.BindAddress = "192.0.2.227"
	cfg.S11.BindPort = 2123
	cfg.S11.TransactionTimeout = 3 * time.Second
	cfg.S11.MaxRetries = 3
	cfg.GatewaySelection.DNS.SGWEnabled = false
	cfg.GatewaySelection.SGW.SGWAddress = m.Peers[0].PeerAddress
	tac := uint16(1)
	cfg.GatewaySelection.Sites = []config.GatewaySelectionSiteConfig{{Name: "home", MCC: "001", MNC: "03", TAC: &tac, GlobalENBID: "00103-0-123", SGWAddress: m.Peers[1].PeerAddress, PGWAddresses: map[string]string{"internet": "127.0.20.4:2123", "ims": "127.0.0.4:2123"}}}
	now := time.Now().UTC()
	proof := s11drainproof.Proof{Schema: s11drainproof.MultiSchema, ProtocolVersion: s11drainproof.MultiProtocolVersion, ToolVersion: s11drainproof.MultiToolVersion, Nonce: strings.Repeat("a", 64), BootID: "multi-mme-boot", BindAddress: m.BindAddress, SGWTopologyID: m.TopologyID, StaticManifestPath: buildinfo.S11DrainExpectedManifestPath, StaticManifestSHA256: buildinfo.S11DrainExpectedManifestSHA256, QuiesceFor: "15s", QuietFor: "15s", QuiesceStartedAt: now.Add(-45 * time.Second), InventoryCapturedAt: now.Add(-30 * time.Second), StableEmptyStartedAt: now.Add(-15 * time.Second), CompletedAt: now}
	for _, peer := range m.Peers {
		proof.Peers = append(proof.Peers, s11drainproof.PeerProof{StaticPeer: peer})
	}
	return &cfg, proof, now
}

func TestMultiMMEGuardRequiresExactStaticRuntimePeers(t *testing.T) {
	cases := []struct {
		name   string
		change func(*config.Config)
	}{
		{"missing site", func(c *config.Config) { c.GatewaySelection.Sites = nil }},
		{"changed site peer", func(c *config.Config) { c.GatewaySelection.Sites[0].SGWAddress = "127.0.99.3:2123" }},
		{"changed default peer", func(c *config.Config) { c.GatewaySelection.SGW.SGWAddress = "127.0.99.3:2123" }},
		{"DNS SGW", func(c *config.Config) {
			c.GatewaySelection.DNS.Enabled = true
			c.GatewaySelection.DNS.SGWEnabled = true
		}},
		{"retry envelope", func(c *config.Config) { c.S11.TransactionTimeout = 10 * time.Second }},
		{"memory repository", func(c *config.Config) { c.Database.Mode = "memory" }},
		{"wrong bind", func(c *config.Config) { c.S11.BindAddress = "127.0.0.99" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := multiMMEFixture(t)
			tc.change(cfg)
			if _, required, err := requiredS11DrainAttestationPolicy(cfg); err == nil || !required {
				t.Fatalf("required=%v err=%v", required, err)
			}
		})
	}
	t.Run("complete", func(t *testing.T) {
		cfg, proof, now := multiMMEFixture(t)
		policy, required, err := requiredS11DrainAttestationPolicy(cfg)
		if err != nil || !required || policy.multi == nil {
			t.Fatalf("required=%v err=%v", required, err)
		}
		if err := validateS11DrainAttestation(proof, policy, now); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ambiguous old pins", func(t *testing.T) {
		cfg, _, _ := multiMMEFixture(t)
		buildinfo.S11DrainExpectedPeerAddress = "127.0.0.3:2123"
		if _, _, err := requiredS11DrainAttestationPolicy(cfg); err == nil {
			t.Fatal("accepted mixed build pins")
		}
	})
	t.Run("missing attestation path", func(t *testing.T) {
		cfg, _, _ := multiMMEFixture(t)
		buildinfo.S11DrainAttestationPath = ""
		if _, required, err := requiredS11DrainAttestationPolicy(cfg); err == nil || !required {
			t.Fatal("missing path silently disabled guard")
		}
	})
	t.Run("single peer build rejects sites", func(t *testing.T) {
		cfg, _, _ := multiMMEFixture(t)
		buildinfo.S11DrainExpectedManifestPath = ""
		buildinfo.S11DrainExpectedManifestSHA256 = ""
		if _, _, err := requiredS11DrainAttestationPolicy(cfg); err == nil || !strings.Contains(err.Error(), "cannot cover static site") {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestMultiMMEProofIsConsumedOnceBeforeReconciliation(t *testing.T) {
	cfg, proof, now := multiMMEFixture(t)
	if err := s11drainproof.WriteAtomic(buildinfo.S11DrainAttestationPath, proof); err != nil {
		t.Fatal(err)
	}
	store := &successfulDrainStore{}
	if _, err := consumeRequiredS11DrainAttestationAt(context.Background(), cfg, store, nil, now); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 {
		t.Fatalf("reconcile calls=%d", store.calls)
	}
	if _, err := consumeRequiredS11DrainAttestationAt(context.Background(), cfg, store, nil, now); err == nil {
		t.Fatal("reused proof")
	}
	if store.calls != 1 {
		t.Fatal("reconciled without fresh proof")
	}
}

func TestSubscriberSGWRequiresBothDrainInventories(t *testing.T) {
	cfg, _, _ := multiMMEFixture(t)
	addr := cfg.GatewaySelection.Sites[0].SGWAddress
	cfg.GatewaySelection.Sites = nil
	cfg.GatewaySelection.SubscriberSGWs = []config.SubscriberSGWConfig{{IMSI: "001010000000001", InitialAPN: "test-apn", SGWAddress: addr}}
	if _, required, err := requiredS11DrainAttestationPolicy(cfg); err != nil || !required {
		t.Fatalf("matching subscriber inventory: %v %v", required, err)
	}
	cfg.GatewaySelection.SubscriberSGWs[0].SGWAddress = "198.51.100.169"
	if _, _, err := requiredS11DrainAttestationPolicy(cfg); err == nil {
		t.Fatal("uncovered subscriber peer accepted")
	}
	buildinfo.S11DrainExpectedManifestPath = ""
	buildinfo.S11DrainExpectedManifestSHA256 = ""
	if _, _, err := requiredS11DrainAttestationPolicy(cfg); err == nil || !strings.Contains(err.Error(), "subscriber") {
		t.Fatalf("single-peer guard: %v", err)
	}
}
