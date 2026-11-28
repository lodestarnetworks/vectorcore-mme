// Modified for the Lodestar Networks distribution of VectorCore MME.

// Package s11drainproof defines the one-shot evidence passed from the offline
// S11 drain guard to the MME process it is about to start.
package s11drainproof

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	Schema          = "vectorcore-mme-s11-drain-attestation/v1"
	ProtocolVersion = 1
	ToolVersion     = "s11-drain/1"
	MaxSize         = 64 << 10
)

// Proof is emitted only after the drain process has exclusively bound the
// configured MME S11 socket, waited out the prior transaction lifetime,
// deleted a fully validated SGW inventory, and observed it continuously empty.
type Proof struct {
	Schema               string      `json:"schema"`
	ProtocolVersion      int         `json:"protocol_version"`
	ToolVersion          string      `json:"tool_version"`
	Nonce                string      `json:"nonce"`
	BootID               string      `json:"boot_id"`
	BindAddress          string      `json:"bind_address"`
	PeerAddress          string      `json:"peer_address"`
	InventoryURL         string      `json:"inventory_url"`
	SGWTopologyID        string      `json:"sgw_topology_id"`
	SGWConfigPath        string      `json:"sgw_config_path"`
	SGWConfigSHA256      string      `json:"sgw_config_sha256"`
	QuiesceFor           string      `json:"quiesce_for"`
	QuietFor             string      `json:"quiet_for"`
	QuiesceStartedAt     time.Time   `json:"quiesce_started_at"`
	InventoryCapturedAt  time.Time   `json:"inventory_captured_at"`
	StableEmptyStartedAt time.Time   `json:"stable_empty_started_at"`
	CompletedAt          time.Time   `json:"completed_at"`
	DrainedTargets       int         `json:"drained_targets"`
	FinalInventoryTotal  int         `json:"final_inventory_total"`
	StaticManifestPath   string      `json:"static_manifest_path,omitempty"`
	StaticManifestSHA256 string      `json:"static_manifest_sha256,omitempty"`
	Peers                []PeerProof `json:"peers,omitempty"`
}

func NewNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate drain proof nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func ReadBootID(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read boot ID: %w", err)
	}
	bootID := strings.TrimSpace(string(raw))
	if bootID == "" || len(bootID) > 128 {
		return "", fmt.Errorf("invalid boot ID length %d", len(bootID))
	}
	return bootID, nil
}

func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Invalidate removes a prior unclaimed proof and durably records the directory
// update. A failed drain must never leave a proof reusable by a later process.
func Invalidate(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove prior drain proof: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return syncDir(filepath.Dir(path))
}

// WriteAtomic writes a mode-0600 proof through a same-directory temporary,
// fsyncs its contents, renames it over the canonical path, and fsyncs the
// containing directory. The MME can therefore treat visibility as complete.
func WriteAtomic(path string, proof Proof) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("empty drain proof path")
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	f, err := os.CreateTemp(dir, "."+base+".tmp-")
	if err != nil {
		return fmt.Errorf("create drain proof temporary: %w", err)
	}
	tmp := f.Name()
	keep := false
	defer func() {
		_ = f.Close()
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod drain proof temporary: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(proof); err != nil {
		return fmt.Errorf("encode drain proof: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync drain proof: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close drain proof: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("publish drain proof: %w", err)
	}
	if err := syncDir(dir); err != nil {
		_ = os.Remove(path)
		_ = syncDir(dir)
		return fmt.Errorf("sync drain proof directory: %w", err)
	}
	keep = true
	return nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
