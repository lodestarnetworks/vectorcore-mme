// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vectorcore/mme/internal/buildinfo"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

func requiredMultiS11DrainPolicy(cfg *config.Config, path string) (s11DrainAttestationPolicy, error) {
	fail := func(err error) (s11DrainAttestationPolicy, error) { return s11DrainAttestationPolicy{}, err }
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fail(errors.New("S11 drain attestation path must be clean and absolute"))
	}
	boot := buildinfo.S11DrainBootIDPath
	if !filepath.IsAbs(boot) || filepath.Clean(boot) != boot {
		return fail(errors.New("S11 drain boot ID path must be clean and absolute"))
	}
	age, err := time.ParseDuration(buildinfo.S11DrainProofMaxAge)
	if err != nil || age <= 0 {
		return fail(errors.New("invalid multi-peer drain proof max age"))
	}
	// Reject ambiguous builds rather than silently ignoring any old topology pins.
	for _, value := range []string{buildinfo.S11DrainExpectedPeerAddress, buildinfo.S11DrainExpectedInventoryURL, buildinfo.S11DrainExpectedSGWTopologyID, buildinfo.S11DrainExpectedSGWConfigPath, buildinfo.S11DrainExpectedSGWConfigSHA256} {
		if value != "" {
			return fail(errors.New("multi-peer build cannot also contain single-peer topology pins"))
		}
	}
	manifest, err := s11drainproof.LoadStaticManifest(buildinfo.S11DrainExpectedManifestPath, buildinfo.S11DrainExpectedManifestSHA256)
	if err != nil {
		return fail(err)
	}
	bind, err := canonicalExplicitIPv4Endpoint(net.JoinHostPort(strings.TrimSpace(cfg.S11.BindAddress), strconv.Itoa(cfg.S11.BindPort)))
	if err != nil {
		return fail(err)
	}
	if bind != buildinfo.S11DrainExpectedBindAddress {
		return fail(errors.New("runtime S11 bind does not match build pin"))
	}
	peers, err := cfg.StaticSGWPeers()
	if err != nil {
		return fail(err)
	}
	if err := s11drainproof.ValidateStaticPeerSet(manifest, bind, peers); err != nil {
		return fail(err)
	}
	retryCount := time.Duration(int(cfg.S11.MaxRetries) + 1)
	const maxDuration = time.Duration(1<<63 - 1)
	if cfg.S11.TransactionTimeout <= 0 || cfg.S11.TransactionTimeout > maxDuration/retryCount {
		return fail(errors.New("runtime S11 transaction retry envelope is invalid or overflows duration"))
	}
	envelope := cfg.S11.TransactionTimeout * retryCount
	if envelope > minimumS11DrainQuiesce {
		return fail(fmt.Errorf("runtime S11 transaction retry envelope %s exceeds pinned drain quiescence %s", envelope, minimumS11DrainQuiesce))
	}
	multi := &s11drainproof.MultiPolicy{ManifestPath: buildinfo.S11DrainExpectedManifestPath, ManifestSHA256: buildinfo.S11DrainExpectedManifestSHA256, BootIDPath: boot, MinimumQuiesce: minimumS11DrainQuiesce, MinimumQuiet: minimumS11DrainQuiet, MaximumAge: age}
	return s11DrainAttestationPolicy{path: path, bootIDPath: boot, expectedBindAddress: bind, minimumQuiesce: minimumS11DrainQuiesce, minimumQuiet: minimumS11DrainQuiet, maximumAge: age, multi: multi}, nil
}
