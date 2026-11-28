// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11drainproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	StaticManifestSchema = "vectorcore-mme-static-sgw-manifest/v1"
	MultiSchema          = "vectorcore-mme-s11-drain-attestation/v2"
	MultiProtocolVersion = 2
	MultiToolVersion     = "s11-drain/2"
	MaxStaticPeers       = 8
)

// Every inventory in a manifest must be exclusively owned by this MME.
// The inventory API cannot distinguish sessions belonging to another MME;
// sharing an SGW-C with a separately running MME is deliberately unsupported.
type StaticManifest struct {
	Schema      string       `json:"schema"`
	BindAddress string       `json:"bind_address"`
	TopologyID  string       `json:"topology_id"`
	Peers       []StaticPeer `json:"peers"`
}

type StaticPeer struct {
	ID              string `json:"id"`
	PeerAddress     string `json:"peer_address"`
	InventoryURL    string `json:"inventory_url"`
	SGWConfigPath   string `json:"sgw_config_path"`
	SGWConfigSHA256 string `json:"sgw_config_sha256"`
}

type PeerProof struct {
	StaticPeer
	DrainedTargets      int `json:"drained_targets"`
	FinalInventoryTotal int `json:"final_inventory_total"`
}

type MultiPolicy struct {
	ManifestPath   string
	ManifestSHA256 string
	BootIDPath     string
	MinimumQuiesce time.Duration
	MinimumQuiet   time.Duration
	MaximumAge     time.Duration
}

func cleanAbsolute(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

func validHash(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func staticEndpoint(raw string) (string, error) {
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("endpoint contains whitespace")
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || portErr != nil || port == 0 {
		return "", errors.New("endpoint requires explicit nonzero IPv4 and port")
	}
	canonical := net.JoinHostPort(ip.To4().String(), strconv.Itoa(int(port)))
	if canonical != raw {
		return "", errors.New("endpoint must be canonical IPv4:port")
	}
	return canonical, nil
}

func staticInventory(raw string) error {
	u, err := url.ParseRequestURI(raw)
	if err != nil || raw != strings.TrimSpace(raw) {
		return errors.New("invalid static inventory URL")
	}
	if u.Scheme != "http" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Path == "" {
		return errors.New("inventory must be loopback HTTP with an explicit path and no credentials, query or fragment")
	}
	if _, err := staticEndpoint(u.Host); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(u.Host)
	if !net.ParseIP(host).IsLoopback() {
		return errors.New("inventory host must be IPv4 loopback")
	}
	return nil
}

// LoadStaticManifest verifies the exact bytes decoded, rejects schema drift,
// ambiguous duplicate ownership and every changed SGW configuration.
func LoadStaticManifest(path, expectedHash string) (StaticManifest, error) {
	var manifest StaticManifest
	if !cleanAbsolute(path) || !validHash(expectedHash) {
		return manifest, errors.New("static manifest requires clean absolute path and lowercase SHA-256")
	}
	f, err := os.Open(path)
	if err != nil {
		return manifest, fmt.Errorf("open static manifest: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil || len(raw) > MaxSize {
		return manifest, errors.New("read static manifest failed or exceeded size limit")
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != expectedHash {
		return manifest, errors.New("static manifest SHA-256 mismatch")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return manifest, fmt.Errorf("decode static manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return manifest, errors.New("static manifest has trailing JSON")
	}
	if manifest.Schema != StaticManifestSchema || manifest.TopologyID == "" || len(manifest.TopologyID) > 256 || strings.TrimSpace(manifest.TopologyID) != manifest.TopologyID {
		return manifest, errors.New("static manifest has invalid schema or topology identity")
	}
	if _, err := staticEndpoint(manifest.BindAddress); err != nil {
		return manifest, fmt.Errorf("static manifest bind: %w", err)
	}
	if len(manifest.Peers) < 1 || len(manifest.Peers) > MaxStaticPeers {
		return manifest, fmt.Errorf("static manifest must contain 1..%d peers", MaxStaticPeers)
	}
	ids, endpoints, inventories, configs := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, peer := range manifest.Peers {
		if peer.ID == "" || len(peer.ID) > 128 || peer.ID != strings.TrimSpace(peer.ID) || ids[peer.ID] {
			return manifest, errors.New("invalid or duplicate static peer identity")
		}
		if _, err := staticEndpoint(peer.PeerAddress); err != nil {
			return manifest, fmt.Errorf("static peer endpoint: %w", err)
		}
		if peer.PeerAddress == manifest.BindAddress || endpoints[peer.PeerAddress] || inventories[peer.InventoryURL] || configs[peer.SGWConfigPath] {
			return manifest, errors.New("static peers must have distinct endpoints, inventories and configurations")
		}
		if err := staticInventory(peer.InventoryURL); err != nil {
			return manifest, err
		}
		if !cleanAbsolute(peer.SGWConfigPath) || !validHash(peer.SGWConfigSHA256) {
			return manifest, errors.New("invalid static SGW config path or hash")
		}
		actual, err := SHA256File(peer.SGWConfigPath)
		if err != nil {
			return manifest, fmt.Errorf("hash static SGW config %s: %w", peer.ID, err)
		}
		if actual != peer.SGWConfigSHA256 {
			return manifest, fmt.Errorf("static SGW config SHA-256 mismatch for %s", peer.ID)
		}
		ids[peer.ID], endpoints[peer.PeerAddress], inventories[peer.InventoryURL], configs[peer.SGWConfigPath] = true, true, true, true
	}
	return manifest, nil
}

// ValidateStaticPeerSet forbids both uncovered runtime peers and stale manifest
// inventories that could otherwise drain sessions outside this MME's topology.
func ValidateStaticPeerSet(manifest StaticManifest, runtimeBind string, runtimePeers []string) error {
	if runtimeBind != manifest.BindAddress {
		return errors.New("runtime S11 bind does not match static manifest")
	}
	seen := map[string]bool{}
	for _, peer := range runtimePeers {
		if _, err := staticEndpoint(peer); err != nil {
			return err
		}
		seen[peer] = true
	}
	if len(seen) != len(manifest.Peers) {
		return errors.New("runtime SGW peer set does not match static manifest")
	}
	for _, peer := range manifest.Peers {
		if !seen[peer.PeerAddress] {
			return errors.New("runtime SGW peer is missing from static manifest")
		}
	}
	return nil
}

// ValidateMultiProof retains the one-shot Claim protocol and requires exact
// complete evidence for a common quiet-empty interval, same boot and fresh time.
func ValidateMultiProof(proof Proof, policy MultiPolicy, now time.Time) error {
	if policy.MinimumQuiesce <= 0 || policy.MinimumQuiet <= 0 || policy.MaximumAge <= 0 {
		return errors.New("invalid multi-peer proof timing policy")
	}
	manifest, err := LoadStaticManifest(policy.ManifestPath, policy.ManifestSHA256)
	if err != nil {
		return err
	}
	if proof.Schema != MultiSchema || proof.ProtocolVersion != MultiProtocolVersion || proof.ToolVersion != MultiToolVersion {
		return errors.New("unsupported multi-peer proof identity")
	}
	if !validHash(proof.Nonce) {
		return errors.New("invalid multi-peer proof nonce")
	}
	boot, err := ReadBootID(policy.BootIDPath)
	if err != nil {
		return err
	}
	if proof.BootID != boot {
		return errors.New("multi-peer proof boot ID mismatch")
	}
	if proof.StaticManifestPath != policy.ManifestPath || proof.StaticManifestSHA256 != policy.ManifestSHA256 || proof.BindAddress != manifest.BindAddress || proof.SGWTopologyID != manifest.TopologyID {
		return errors.New("multi-peer proof manifest, bind or topology mismatch")
	}
	if proof.PeerAddress != "" || proof.InventoryURL != "" || proof.SGWConfigPath != "" || proof.SGWConfigSHA256 != "" {
		return errors.New("multi-peer proof contains ambiguous single-peer fields")
	}
	if len(proof.Peers) != len(manifest.Peers) {
		return errors.New("multi-peer proof does not cover complete peer set")
	}
	total := 0
	for i, peer := range manifest.Peers {
		entry := proof.Peers[i]
		if entry.StaticPeer != peer || entry.DrainedTargets < 0 || entry.FinalInventoryTotal != 0 {
			return errors.New("multi-peer proof peer evidence mismatch or nonempty inventory")
		}
		if entry.DrainedTargets > int(^uint(0)>>1)-total {
			return errors.New("multi-peer proof drained-target count overflows")
		}
		total += entry.DrainedTargets
	}
	if proof.FinalInventoryTotal != 0 || proof.DrainedTargets != total {
		return errors.New("multi-peer proof total evidence mismatch")
	}
	quiesce, err := time.ParseDuration(proof.QuiesceFor)
	if err != nil || quiesce < policy.MinimumQuiesce {
		return errors.New("multi-peer proof quiescence below required duration")
	}
	quiet, err := time.ParseDuration(proof.QuietFor)
	if err != nil || quiet < policy.MinimumQuiet {
		return errors.New("multi-peer proof stable-empty period below required duration")
	}
	if proof.QuiesceStartedAt.IsZero() || proof.InventoryCapturedAt.IsZero() || proof.StableEmptyStartedAt.IsZero() || proof.CompletedAt.IsZero() ||
		proof.InventoryCapturedAt.Before(proof.QuiesceStartedAt) || proof.StableEmptyStartedAt.Before(proof.InventoryCapturedAt) || proof.CompletedAt.Before(proof.StableEmptyStartedAt) {
		return errors.New("multi-peer proof event timestamps are zero or out of order")
	}
	if proof.InventoryCapturedAt.Sub(proof.QuiesceStartedAt) < quiesce || proof.CompletedAt.Sub(proof.StableEmptyStartedAt) < quiet {
		return errors.New("multi-peer proof event durations contradict declared timing")
	}
	if proof.CompletedAt.After(now) || now.Sub(proof.CompletedAt) > policy.MaximumAge {
		return errors.New("multi-peer proof completion is future or stale")
	}
	return nil
}
