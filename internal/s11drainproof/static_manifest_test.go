// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11drainproof

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func manifestFixture(t *testing.T) (StaticManifest, MultiPolicy, Proof) {
	t.Helper()
	dir := t.TempDir()
	m := StaticManifest{Schema: StaticManifestSchema, BindAddress: "127.0.0.2:2123", TopologyID: "normal-and-home/v1"}
	for i, id := range []string{"normal", "home"} {
		path := filepath.Join(dir, id+".yaml")
		if err := os.WriteFile(path, []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
		hash, err := SHA256File(path)
		if err != nil {
			t.Fatal(err)
		}
		endpoints := []string{"127.0.0.3:2123", "127.0.20.3:2123"}
		inventories := []string{"http://127.0.0.1:18080/sessions", "http://127.0.0.1:18180/sessions"}
		m.Peers = append(m.Peers, StaticPeer{ID: id, PeerAddress: endpoints[i], InventoryURL: inventories[i], SGWConfigPath: path, SGWConfigSHA256: hash})
	}
	path := filepath.Join(dir, "manifest.json")
	writeManifest(t, path, m)
	hash, _ := SHA256File(path)
	boot := filepath.Join(dir, "boot_id")
	if err := os.WriteFile(boot, []byte("boot-one"), 0600); err != nil {
		t.Fatal(err)
	}
	policy := MultiPolicy{ManifestPath: path, ManifestSHA256: hash, BootIDPath: boot, MinimumQuiesce: 15 * time.Second, MinimumQuiet: 15 * time.Second, MaximumAge: 2 * time.Minute}
	now := time.Now().UTC()
	proof := Proof{Schema: MultiSchema, ProtocolVersion: MultiProtocolVersion, ToolVersion: MultiToolVersion, Nonce: strings.Repeat("a", 64), BootID: "boot-one", BindAddress: m.BindAddress, SGWTopologyID: m.TopologyID, StaticManifestPath: path, StaticManifestSHA256: hash, QuiesceFor: "15s", QuietFor: "15s", QuiesceStartedAt: now.Add(-31 * time.Second), InventoryCapturedAt: now.Add(-16 * time.Second), StableEmptyStartedAt: now.Add(-15 * time.Second), CompletedAt: now}
	for _, peer := range m.Peers {
		proof.Peers = append(proof.Peers, PeerProof{StaticPeer: peer})
	}
	return m, policy, proof
}

func writeManifest(t *testing.T, path string, m StaticManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStaticManifestFailsClosedOnPinDriftAndAmbiguousOwnership(t *testing.T) {
	cases := []struct {
		name   string
		change func(*StaticManifest)
	}{
		{"schema", func(m *StaticManifest) { m.Schema = "other" }},
		{"wildcard bind", func(m *StaticManifest) { m.BindAddress = "0.0.0.0:2123" }},
		{"duplicate peer", func(m *StaticManifest) { m.Peers[1].PeerAddress = m.Peers[0].PeerAddress }},
		{"duplicate inventory", func(m *StaticManifest) { m.Peers[1].InventoryURL = m.Peers[0].InventoryURL }},
		{"duplicate config", func(m *StaticManifest) { m.Peers[1].SGWConfigPath = m.Peers[0].SGWConfigPath }},
		{"duplicate id", func(m *StaticManifest) { m.Peers[1].ID = m.Peers[0].ID }},
		{"remote inventory", func(m *StaticManifest) { m.Peers[1].InventoryURL = "http://192.0.2.227:18180/sessions" }},
		{"credential inventory", func(m *StaticManifest) { m.Peers[1].InventoryURL = "http://x:y@127.0.0.1:18180/sessions" }},
		{"query inventory", func(m *StaticManifest) { m.Peers[1].InventoryURL += "?imsi=123" }},
		{"no peers", func(m *StaticManifest) { m.Peers = nil }},
		{"changed config hash", func(m *StaticManifest) { m.Peers[1].SGWConfigSHA256 = strings.Repeat("0", 64) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, p, _ := manifestFixture(t)
			tc.change(&m)
			writeManifest(t, p.ManifestPath, m)
			p.ManifestSHA256, _ = SHA256File(p.ManifestPath)
			if _, err := LoadStaticManifest(p.ManifestPath, p.ManifestSHA256); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
	t.Run("manifest hash", func(t *testing.T) {
		_, p, _ := manifestFixture(t)
		if _, err := LoadStaticManifest(p.ManifestPath, strings.Repeat("0", 64)); err == nil {
			t.Fatal("accepted changed manifest")
		}
	})
	t.Run("config contents", func(t *testing.T) {
		m, p, _ := manifestFixture(t)
		if err := os.WriteFile(m.Peers[1].SGWConfigPath, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStaticManifest(p.ManifestPath, p.ManifestSHA256); err == nil {
			t.Fatal("accepted changed SGW config")
		}
	})
}

func TestStaticPeerSetExactCoverage(t *testing.T) {
	m, _, _ := manifestFixture(t)
	if err := ValidateStaticPeerSet(m, m.BindAddress, []string{m.Peers[1].PeerAddress, m.Peers[0].PeerAddress, m.Peers[0].PeerAddress}); err != nil {
		t.Fatal(err)
	}
	for _, peers := range [][]string{{m.Peers[0].PeerAddress}, {m.Peers[0].PeerAddress, "127.0.99.3:2123"}, {m.Peers[0].PeerAddress, m.Peers[1].PeerAddress, "127.0.99.3:2123"}} {
		if err := ValidateStaticPeerSet(m, m.BindAddress, peers); err == nil {
			t.Fatal("accepted uncovered or obsolete inventory")
		}
	}
	if err := ValidateStaticPeerSet(m, "127.0.0.99:2123", []string{m.Peers[0].PeerAddress, m.Peers[1].PeerAddress}); err == nil {
		t.Fatal("accepted wrong bind")
	}
}

func TestMultiProofRequiresExactCompleteFreshEvidence(t *testing.T) {
	_, p, proof := manifestFixture(t)
	if err := ValidateMultiProof(proof, p, proof.CompletedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*Proof)
	}{
		{"single schema", func(p *Proof) { p.Schema = Schema }},
		{"old boot", func(p *Proof) { p.BootID = "other" }},
		{"wrong manifest", func(p *Proof) { p.StaticManifestSHA256 = strings.Repeat("0", 64) }},
		{"wrong bind", func(p *Proof) { p.BindAddress = "127.0.0.99:2123" }},
		{"missing peer", func(p *Proof) { p.Peers = p.Peers[:1] }},
		{"duplicate peer", func(p *Proof) { p.Peers[1] = p.Peers[0] }},
		{"ambiguous single peer", func(p *Proof) { p.PeerAddress = "127.0.0.3:2123" }},
		{"negative drained", func(p *Proof) { p.Peers[1].DrainedTargets = -1 }},
		{"nonzero peer", func(p *Proof) { p.Peers[1].FinalInventoryTotal = 1 }},
		{"mismatched total", func(p *Proof) { p.DrainedTargets = 1 }},
		{"short quiesce", func(p *Proof) { p.QuiesceFor = "1s" }},
		{"short quiet", func(p *Proof) { p.QuietFor = "1s" }},
		{"early inventory", func(p *Proof) { p.InventoryCapturedAt = p.QuiesceStartedAt.Add(time.Second) }},
		{"early completion", func(p *Proof) { p.StableEmptyStartedAt = p.CompletedAt }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, p, proof := manifestFixture(t)
			tc.change(&proof)
			if err := ValidateMultiProof(proof, p, proof.CompletedAt.Add(time.Second)); err == nil {
				t.Fatal("accepted invalid proof")
			}
		})
	}
	if err := ValidateMultiProof(proof, p, proof.CompletedAt.Add(-time.Second)); err == nil {
		t.Fatal("accepted future proof")
	}
	if err := ValidateMultiProof(proof, p, proof.CompletedAt.Add(3*time.Minute)); err == nil {
		t.Fatal("accepted stale proof")
	}
}

func TestPinnedSinglePeerRetirement(t *testing.T) {
	m, policy, proof := manifestFixture(t)
	retired := m.Peers[0]
	m.Peers = m.Peers[1:]
	writeManifest(t, policy.ManifestPath, m)
	if _, err := LoadStaticManifest(policy.ManifestPath, policy.ManifestSHA256); err == nil {
		t.Fatal("unapproved retirement")
	}
	policy.ManifestSHA256, _ = SHA256File(policy.ManifestPath)
	got, err := LoadStaticManifest(policy.ManifestPath, policy.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateStaticPeerSet(got, m.BindAddress, []string{m.Peers[0].PeerAddress}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateStaticPeerSet(got, m.BindAddress, []string{m.Peers[0].PeerAddress, retired.PeerAddress}); err == nil {
		t.Fatal("missed active peer")
	}
	proof.StaticManifestSHA256 = policy.ManifestSHA256
	proof.Peers = proof.Peers[1:]
	if err := ValidateMultiProof(proof, policy, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}
