// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"time"

	"github.com/vectorcore/mme/internal/s11drainproof"
)

func runStaticManifest(ctx context.Context, cfg options, out io.Writer) error {
	if cfg.execute && cfg.attestationPath != "" {
		if err := s11drainproof.Invalidate(cfg.attestationPath); err != nil {
			return err
		}
	}
	if cfg.attempts < 1 || cfg.timeout <= 0 || cfg.verifyFor <= 0 || cfg.quietFor <= 0 || cfg.quiesceFor < 0 || cfg.maxSessions < 1 || cfg.verifyFor < cfg.quietFor {
		return errors.New("invalid static manifest drain timing or session bound")
	}
	if cfg.sgwConfigPath != "" || cfg.sgwConfigSHA256 != "" || cfg.sgwTopologyID != "" {
		return errors.New("static manifest mode cannot contain single-peer configuration pins")
	}
	if cfg.attestationPath != "" && (!cfg.execute || cfg.quiesceFor <= 0) {
		return errors.New("attestation requires execute and positive quiescence")
	}
	manifest, err := s11drainproof.LoadStaticManifest(cfg.staticManifestPath, cfg.staticManifestSHA256)
	if err != nil {
		return err
	}
	if cfg.bindAddress != manifest.BindAddress {
		return errors.New("offline S11 bind does not match static manifest")
	}
	peers := make([]*net.UDPAddr, len(manifest.Peers))
	for i, peer := range manifest.Peers {
		peers[i], err = resolveExplicitIPv4Endpoint(peer.PeerAddress)
		if err != nil {
			return err
		}
	}
	local, err := resolveExplicitIPv4Endpoint(manifest.BindAddress)
	if err != nil {
		return err
	}
	var conn *net.UDPConn
	var quiesceStartedAt time.Time
	if cfg.execute {
		conn, err = net.ListenUDP("udp4", local)
		if err != nil {
			return errors.New("offline MME S11 bind unavailable (is the MME still running?)")
		}
		defer conn.Close()
		quiesceStartedAt = time.Now().UTC()
		if err := writeJSON(out, map[string]any{"event": "s11-bound", "quiesce_for": cfg.quiesceFor.String(), "peer_count": len(peers)}); err != nil {
			return err
		}
		if err := waitDrain(ctx, cfg.quiesceFor); err != nil {
			return err
		}
	}
	// Validate EVERY complete inventory before sending ANY deletion. In
	// particular a missing second SGW cannot silently become a partial drain.
	targets := make([][]drainTarget, len(peers))
	targetCount := 0
	for i, peer := range manifest.Peers {
		inventory, err := getPeerInventory(ctx, peer, manifest.BindAddress, cfg.timeout)
		if err != nil {
			return fmt.Errorf("static peer %s inventory: %w", peer.ID, err)
		}
		targets[i], err = validateInventory(inventory, cfg.maxSessions)
		if err != nil {
			return fmt.Errorf("static peer %s inventory: %w", peer.ID, err)
		}
		if len(targets[i]) > cfg.maxSessions-targetCount {
			return errors.New("combined static SGW inventories exceed max-sessions")
		}
		targetCount += len(targets[i])
	}
	inventoryCapturedAt := time.Now().UTC()
	if err := writeJSON(out, map[string]any{"event": "validated", "execute": cfg.execute, "peer_count": len(peers), "target_count": targetCount}); err != nil {
		return err
	}
	if !cfg.execute {
		return nil
	}
	// A config changed while inventories were read must not be used for deletes.
	if _, err := s11drainproof.LoadStaticManifest(cfg.staticManifestPath, cfg.staticManifestSHA256); err != nil {
		return err
	}
	seq, err := initialSequence()
	if err != nil {
		return err
	}
	for i, peer := range peers {
		for j, target := range targets[i] {
			if err := ctx.Err(); err != nil {
				return err
			}
			result, err := deleteSession(conn, peer, local.IP, target, seq, cfg.attempts, cfg.timeout)
			if err != nil {
				return fmt.Errorf("static peer %s target %d: %w", manifest.Peers[i].ID, j+1, err)
			}
			if err := writeJSON(out, map[string]any{"event": "delete-result", "peer_id": manifest.Peers[i].ID, "target_index": j + 1, "cause": result.Cause, "outcome": result.Outcome}); err != nil {
				return err
			}
			seq = nextSequence(seq)
		}
	}
	deadline := time.Now().Add(cfg.verifyFor)
	var emptySince time.Time
	emptyReads := 0
	for {
		allEmpty := true
		var pollErr error
		for _, peer := range manifest.Peers {
			inventory, err := getPeerInventory(ctx, peer, manifest.BindAddress, cfg.timeout)
			if err != nil || inventory.Total != 0 || len(inventory.Sessions) != 0 {
				allEmpty = false
				if err != nil {
					pollErr = fmt.Errorf("static peer %s inventory: %w", peer.ID, err)
				}
			}
		}
		now := time.Now().UTC()
		if allEmpty {
			if emptySince.IsZero() {
				emptySince, emptyReads = now, 1
			} else {
				emptyReads++
			}
			if now.Sub(emptySince) >= cfg.quietFor {
				// Recheck complete configuration ownership before publishing a
				// proof. Any error leaves no reusable canonical attestation.
				if _, err := s11drainproof.LoadStaticManifest(cfg.staticManifestPath, cfg.staticManifestSHA256); err != nil {
					return err
				}
				if err := writeJSON(out, map[string]any{"event": "verified-all-empty", "peer_count": len(peers), "continuous_empty_for": now.Sub(emptySince).String(), "empty_reads": emptyReads}); err != nil {
					return err
				}
				if cfg.attestationPath == "" {
					return nil
				}
				nonce, err := s11drainproof.NewNonce()
				if err != nil {
					return err
				}
				boot, err := s11drainproof.ReadBootID(cfg.bootIDPath)
				if err != nil {
					return err
				}
				proof := s11drainproof.Proof{
					Schema: s11drainproof.MultiSchema, ProtocolVersion: s11drainproof.MultiProtocolVersion, ToolVersion: s11drainproof.MultiToolVersion,
					Nonce: nonce, BootID: boot, BindAddress: manifest.BindAddress, SGWTopologyID: manifest.TopologyID,
					StaticManifestPath: cfg.staticManifestPath, StaticManifestSHA256: cfg.staticManifestSHA256,
					QuiesceFor: cfg.quiesceFor.String(), QuietFor: cfg.quietFor.String(), QuiesceStartedAt: quiesceStartedAt,
					InventoryCapturedAt: inventoryCapturedAt, StableEmptyStartedAt: emptySince, CompletedAt: now, DrainedTargets: targetCount,
				}
				for i, peer := range manifest.Peers {
					proof.Peers = append(proof.Peers, s11drainproof.PeerProof{StaticPeer: peer, DrainedTargets: len(targets[i])})
				}
				return s11drainproof.WriteAtomic(cfg.attestationPath, proof)
			}
		} else {
			emptySince, emptyReads = time.Time{}, 0
		}
		if now.After(deadline) {
			if pollErr != nil {
				return fmt.Errorf("verify all static inventories empty: %w", pollErr)
			}
			return errors.New("static SGW inventories did not remain simultaneously empty")
		}
		if err := waitDrain(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
}

func waitDrain(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Schema URLs are emitted using the serving API origin; each manifest peer
// has its own exact pinned origin, and cross-origin schema replies fail closed.
func getStaticInventory(ctx context.Context, rawURL string, timeout time.Duration) (sessionInventory, error) {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return sessionInventory{}, err
	}
	return getInventoryWithSchema(ctx, rawURL, timeout, parsed.Scheme+"://"+parsed.Host+"/schemas/SessionListOutputBody.json", true)
}
