// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/buildinfo"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

const (
	minimumS11DrainQuiesce = 15 * time.Second
	minimumS11DrainQuiet   = 15 * time.Second
)

type s11DrainAttestationPolicy struct {
	multi                   *s11drainproof.MultiPolicy
	path                    string
	bootIDPath              string
	expectedBindAddress     string
	expectedPeerAddress     string
	expectedInventoryURL    string
	expectedSGWTopologyID   string
	expectedSGWConfigPath   string
	expectedSGWConfigSHA256 string
	minimumQuiesce          time.Duration
	minimumQuiet            time.Duration
	maximumAge              time.Duration
}

func requiredS11DrainAttestationPolicy(cfg *config.Config) (s11DrainAttestationPolicy, bool, error) {
	path := strings.TrimSpace(buildinfo.S11DrainAttestationPath)
	if path == "" {
		if buildinfo.S11DrainExpectedManifestPath != "" || buildinfo.S11DrainExpectedManifestSHA256 != "" {
			return s11DrainAttestationPolicy{}, true, errors.New("static manifest pins require a build-time attestation path")
		}
		return s11DrainAttestationPolicy{}, false, nil
	}
	if cfg == nil {
		return s11DrainAttestationPolicy{}, true, errors.New("nil MME configuration")
	}
	if mode := databaseMode(cfg.Database); mode != "persistent" {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("required S11 drain proof needs database mode persistent, got %q", mode)
	}
	if cfg.GatewaySelection.DNS.Enabled && cfg.GatewaySelection.DNS.SGWEnabled {
		return s11DrainAttestationPolicy{}, true, errors.New("required single-SGW drain proof is incompatible with dynamic DNS SGW selection")
	}
	if buildinfo.S11DrainExpectedManifestPath != "" || buildinfo.S11DrainExpectedManifestSHA256 != "" {
		policy, err := requiredMultiS11DrainPolicy(cfg, path)
		return policy, true, err
	}
	if len(cfg.GatewaySelection.SubscriberSGWs) != 0 {
		return s11DrainAttestationPolicy{}, true, errors.New("single-SGW drain proof cannot cover subscriber SGW overrides; a build-pinned complete manifest is required")
	}
	if len(cfg.GatewaySelection.Sites) != 0 {
		return s11DrainAttestationPolicy{}, true, errors.New("single-SGW drain proof cannot cover static site overrides; a build-pinned complete manifest is required")
	}
	required := map[string]string{
		"S11DrainExpectedBindAddress":     buildinfo.S11DrainExpectedBindAddress,
		"S11DrainExpectedPeerAddress":     buildinfo.S11DrainExpectedPeerAddress,
		"S11DrainExpectedInventoryURL":    buildinfo.S11DrainExpectedInventoryURL,
		"S11DrainExpectedSGWTopologyID":   buildinfo.S11DrainExpectedSGWTopologyID,
		"S11DrainExpectedSGWConfigPath":   buildinfo.S11DrainExpectedSGWConfigPath,
		"S11DrainExpectedSGWConfigSHA256": buildinfo.S11DrainExpectedSGWConfigSHA256,
		"S11DrainBootIDPath":              buildinfo.S11DrainBootIDPath,
		"S11DrainProofMaxAge":             buildinfo.S11DrainProofMaxAge,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			return s11DrainAttestationPolicy{}, true, fmt.Errorf("required build-time drain attestation pin %s is empty", name)
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return s11DrainAttestationPolicy{}, true, errors.New("S11 drain attestation path must be clean and absolute")
	}
	bootIDPath := strings.TrimSpace(buildinfo.S11DrainBootIDPath)
	if !filepath.IsAbs(bootIDPath) || filepath.Clean(bootIDPath) != bootIDPath {
		return s11DrainAttestationPolicy{}, true, errors.New("S11 drain boot ID path must be clean and absolute")
	}
	expectedConfigPath := strings.TrimSpace(buildinfo.S11DrainExpectedSGWConfigPath)
	if !filepath.IsAbs(expectedConfigPath) || filepath.Clean(expectedConfigPath) != expectedConfigPath {
		return s11DrainAttestationPolicy{}, true, errors.New("expected SGW config path must be clean and absolute")
	}
	maxAge, err := time.ParseDuration(strings.TrimSpace(buildinfo.S11DrainProofMaxAge))
	if err != nil || maxAge <= 0 {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("invalid S11 drain proof max age %q", buildinfo.S11DrainProofMaxAge)
	}
	expectedBind, err := canonicalExplicitIPv4Endpoint(buildinfo.S11DrainExpectedBindAddress)
	if err != nil {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("invalid expected S11 drain bind: %w", err)
	}
	expectedPeer, err := canonicalExplicitIPv4Endpoint(buildinfo.S11DrainExpectedPeerAddress)
	if err != nil {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("invalid expected S11 drain peer: %w", err)
	}
	runtimeBind, err := canonicalExplicitIPv4Endpoint(net.JoinHostPort(
		strings.TrimSpace(cfg.S11.BindAddress), strconv.Itoa(cfg.S11.BindPort),
	))
	if err != nil {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("invalid runtime S11 bind for attestation: %w", err)
	}
	runtimePeer, err := canonicalExplicitIPv4Endpoint(cfg.GatewaySelection.SGW.SGWAddress)
	if err != nil {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("invalid runtime SGW peer for attestation: %w", err)
	}
	if runtimeBind != expectedBind {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("runtime S11 bind %s does not match build pin %s", runtimeBind, expectedBind)
	}
	if runtimePeer != expectedPeer {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("runtime SGW peer %s does not match build pin %s", runtimePeer, expectedPeer)
	}
	inventoryURL := strings.TrimSpace(buildinfo.S11DrainExpectedInventoryURL)
	if err := validatePinnedInventoryURL(inventoryURL); err != nil {
		return s11DrainAttestationPolicy{}, true, err
	}
	expectedHash := strings.ToLower(strings.TrimSpace(buildinfo.S11DrainExpectedSGWConfigSHA256))
	if len(expectedHash) != sha256.Size*2 {
		return s11DrainAttestationPolicy{}, true, errors.New("expected SGW config SHA-256 must contain 64 hex characters")
	}
	if _, err := hex.DecodeString(expectedHash); err != nil {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf("decode expected SGW config SHA-256: %w", err)
	}
	retryCount := time.Duration(int(cfg.S11.MaxRetries) + 1)
	const maxDuration = time.Duration(1<<63 - 1)
	if cfg.S11.TransactionTimeout <= 0 || cfg.S11.TransactionTimeout > maxDuration/retryCount {
		return s11DrainAttestationPolicy{}, true, errors.New("runtime S11 transaction retry envelope is invalid or overflows duration")
	}
	transactionEnvelope := cfg.S11.TransactionTimeout * retryCount
	if transactionEnvelope > minimumS11DrainQuiesce {
		return s11DrainAttestationPolicy{}, true, fmt.Errorf(
			"runtime S11 transaction retry envelope %s exceeds pinned drain quiescence %s",
			transactionEnvelope, minimumS11DrainQuiesce,
		)
	}
	return s11DrainAttestationPolicy{
		path: path, bootIDPath: bootIDPath,
		expectedBindAddress: expectedBind, expectedPeerAddress: expectedPeer,
		expectedInventoryURL:    inventoryURL,
		expectedSGWTopologyID:   strings.TrimSpace(buildinfo.S11DrainExpectedSGWTopologyID),
		expectedSGWConfigPath:   expectedConfigPath,
		expectedSGWConfigSHA256: expectedHash,
		minimumQuiesce:          minimumS11DrainQuiesce, minimumQuiet: minimumS11DrainQuiet,
		maximumAge: maxAge,
	}, true, nil
}

func consumeRequiredS11DrainAttestation(
	ctx context.Context,
	cfg *config.Config,
	store repository.Repository,
	log *zap.Logger,
) (int64, error) {
	return consumeRequiredS11DrainAttestationAt(ctx, cfg, store, log, time.Now().UTC())
}

func consumeRequiredS11DrainAttestationAt(
	ctx context.Context,
	cfg *config.Config,
	store repository.Repository,
	log *zap.Logger,
	now time.Time,
) (int64, error) {
	policy, required, err := requiredS11DrainAttestationPolicy(cfg)
	if err != nil || !required {
		return 0, err
	}
	reconciler, ok := store.(repository.S11DrainReconciler)
	if !ok {
		return 0, errors.New("required S11 drain attestation cannot be reconciled by this repository")
	}
	claimed, err := s11drainproof.Claim(policy.path)
	if err != nil {
		return 0, fmt.Errorf("claim required S11 drain attestation: %w", err)
	}
	defer claimed.Close()
	if err := validateS11DrainAttestation(claimed.Proof, policy, now.UTC()); err != nil {
		return 0, fmt.Errorf("validate required S11 drain attestation: %w", err)
	}
	reconciled, err := reconciler.ReconcileS11DrainProof(ctx, claimed.Proof.CompletedAt.UTC())
	if err != nil {
		return 0, fmt.Errorf("atomically reconcile proven-empty S11 recovery state: %w", err)
	}
	if err := claimed.Commit(); err != nil {
		return 0, fmt.Errorf("consume required S11 drain attestation: %w", err)
	}
	if log != nil {
		noncePrefix := claimed.Proof.Nonce
		if len(noncePrefix) > 12 {
			noncePrefix = noncePrefix[:12]
		}
		log.Info("s11: consumed offline drain attestation",
			zap.String("nonce_prefix", noncePrefix),
			zap.Time("completed_at", claimed.Proof.CompletedAt.UTC()),
			zap.Int64("session_rows_retired", reconciled.SessionRowsRetired),
			zap.Int64("ue_rows_terminalized", reconciled.UERowsTerminalized))
	}
	return reconciled.SessionRowsRetired, nil
}

func validateS11DrainAttestation(proof s11drainproof.Proof, policy s11DrainAttestationPolicy, now time.Time) error {
	if policy.multi != nil {
		return s11drainproof.ValidateMultiProof(proof, *policy.multi, now)
	}
	if proof.StaticManifestPath != "" || proof.StaticManifestSHA256 != "" || len(proof.Peers) != 0 {
		return errors.New("single-peer proof contains unexpected multi-peer evidence")
	}
	if proof.Schema != s11drainproof.Schema || proof.ProtocolVersion != s11drainproof.ProtocolVersion || proof.ToolVersion != s11drainproof.ToolVersion {
		return fmt.Errorf("unsupported proof identity schema=%q protocol=%d tool=%q", proof.Schema, proof.ProtocolVersion, proof.ToolVersion)
	}
	if len(proof.Nonce) != 64 {
		return errors.New("proof nonce must contain 64 hex characters")
	}
	if _, err := hex.DecodeString(proof.Nonce); err != nil {
		return fmt.Errorf("decode proof nonce: %w", err)
	}
	bootID, err := s11drainproof.ReadBootID(policy.bootIDPath)
	if err != nil {
		return err
	}
	if proof.BootID != bootID {
		return errors.New("proof boot ID does not match the current kernel boot")
	}
	proofBind, err := canonicalExplicitIPv4Endpoint(proof.BindAddress)
	if err != nil || proofBind != policy.expectedBindAddress {
		return fmt.Errorf("proof bind address %q does not match %s", proof.BindAddress, policy.expectedBindAddress)
	}
	proofPeer, err := canonicalExplicitIPv4Endpoint(proof.PeerAddress)
	if err != nil || proofPeer != policy.expectedPeerAddress {
		return fmt.Errorf("proof peer address %q does not match %s", proof.PeerAddress, policy.expectedPeerAddress)
	}
	if proof.InventoryURL != policy.expectedInventoryURL {
		return fmt.Errorf("proof inventory URL %q does not match build pin", proof.InventoryURL)
	}
	if proof.SGWTopologyID != policy.expectedSGWTopologyID || proof.SGWTopologyID == "" {
		return fmt.Errorf("proof SGW topology identity %q does not match build pin", proof.SGWTopologyID)
	}
	if proof.SGWConfigPath != policy.expectedSGWConfigPath {
		return fmt.Errorf("proof SGW config path %q does not match build pin", proof.SGWConfigPath)
	}
	proofHash := strings.ToLower(proof.SGWConfigSHA256)
	if proofHash != policy.expectedSGWConfigSHA256 {
		return errors.New("proof SGW config SHA-256 does not match build pin")
	}
	actualHash, err := s11drainproof.SHA256File(policy.expectedSGWConfigPath)
	if err != nil {
		return fmt.Errorf("hash pinned SGW config: %w", err)
	}
	if actualHash != policy.expectedSGWConfigSHA256 {
		return errors.New("current SGW config SHA-256 does not match build pin")
	}
	quiesceFor, err := time.ParseDuration(proof.QuiesceFor)
	if err != nil || quiesceFor < policy.minimumQuiesce {
		return fmt.Errorf("proof quiescence %q is below required %s", proof.QuiesceFor, policy.minimumQuiesce)
	}
	quietFor, err := time.ParseDuration(proof.QuietFor)
	if err != nil || quietFor < policy.minimumQuiet {
		return fmt.Errorf("proof stable-empty interval %q is below required %s", proof.QuietFor, policy.minimumQuiet)
	}
	if proof.QuiesceStartedAt.IsZero() || proof.InventoryCapturedAt.IsZero() ||
		proof.StableEmptyStartedAt.IsZero() || proof.CompletedAt.IsZero() {
		return errors.New("proof contains a zero event timestamp")
	}
	if proof.InventoryCapturedAt.Before(proof.QuiesceStartedAt) ||
		proof.StableEmptyStartedAt.Before(proof.InventoryCapturedAt) ||
		proof.CompletedAt.Before(proof.StableEmptyStartedAt) {
		return errors.New("proof event timestamps are out of order")
	}
	if proof.InventoryCapturedAt.Sub(proof.QuiesceStartedAt) < quiesceFor {
		return errors.New("proof inventory was captured before its declared quiescence completed")
	}
	if proof.CompletedAt.Sub(proof.StableEmptyStartedAt) < quietFor {
		return errors.New("proof completed before its declared stable-empty interval elapsed")
	}
	if proof.CompletedAt.After(now) {
		return errors.New("proof completion timestamp is in the future")
	}
	if now.Sub(proof.CompletedAt) > policy.maximumAge {
		return fmt.Errorf("proof is older than maximum age %s", policy.maximumAge)
	}
	if proof.DrainedTargets < 0 {
		return errors.New("proof contains a negative drained-target count")
	}
	if proof.FinalInventoryTotal != 0 {
		return fmt.Errorf("proof final inventory total is %d, require zero", proof.FinalInventoryTotal)
	}
	return nil
}

func canonicalExplicitIPv4Endpoint(raw string) (string, error) {
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("endpoint contains surrounding whitespace")
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return "", fmt.Errorf("host %q is not an explicit non-unspecified IPv4 address", host)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid UDP port %q", portText)
	}
	return net.JoinHostPort(ip.To4().String(), strconv.Itoa(int(port))), nil
}

func validatePinnedInventoryURL(raw string) error {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return errors.New("expected SGW inventory URL is empty or contains surrounding whitespace")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("parse expected SGW inventory URL: %w", err)
	}
	if parsed.Scheme != "http" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return errors.New("expected SGW inventory URL must be an absolute loopback HTTP URL without credentials, query, or fragment")
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return fmt.Errorf("expected SGW inventory URL requires an explicit host and port: %w", err)
	}
	ip := net.ParseIP(host)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if ip == nil || ip.To4() == nil || !ip.IsLoopback() || portErr != nil || port == 0 {
		return errors.New("expected SGW inventory URL host must be an explicit IPv4 loopback address with a nonzero port")
	}
	return nil
}
