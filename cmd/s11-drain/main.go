// Modified for the Lodestar Networks distribution of VectorCore MME.

// Command s11-drain removes every session reported by one SGW-C inventory.
//
// It is an offline maintenance tool, not an MME runtime component.  The tool
// must bind the MME's S11 address, which deliberately makes it fail closed if
// the MME is still running.  It validates the complete inventory before it
// sends the first Delete Session Request and verifies that the inventory is
// empty before returning success.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

const (
	expectedInventorySchema = "http://127.0.0.1:18080/schemas/SessionListOutputBody.json"
	maxInventoryBodyBytes   = 8 << 20
)

var errInventoryRedirect = errors.New("inventory redirect rejected")

type options struct {
	staticManifestPath   string
	staticManifestSHA256 string
	inventoryURL         string
	bindAddress          string
	peerAddress          string
	attempts             int
	timeout              time.Duration
	verifyFor            time.Duration
	quietFor             time.Duration
	quiesceFor           time.Duration
	maxSessions          int
	execute              bool
	attestationPath      string
	bootIDPath           string
	sgwConfigPath        string
	sgwConfigSHA256      string
	sgwTopologyID        string
}

type sessionInventory struct {
	Schema   string        `json:"$schema"`
	Sessions []sessionView `json:"sessions"`
	Total    int           `json:"total"`
}

// rawSessionView and rawBearerView enumerate the authoritative SGW OpenAPI
// fields. Primitive values are strongly typed even when the drain does not use
// them; nested API objects remain raw but are required to be JSON objects.
// DisallowUnknownFields makes an unexpected API revision fail closed instead
// of silently changing the cleanup target set.
type rawSessionView struct {
	Schema                       json.RawMessage `json:"$schema"`
	SessionID                    *string         `json:"session_id"`
	IMSI                         *string         `json:"imsi"`
	APN                          *string         `json:"apn"`
	RATType                      *int64          `json:"rat_type"`
	PDNType                      json.RawMessage `json:"pdn_type"`
	UEIPv6                       json.RawMessage `json:"ue_ipv6"`
	IPv6PrefixLength             json.RawMessage `json:"ipv6_prefix_length"`
	ServingNetwork               *string         `json:"serving_network"`
	State                        *string         `json:"state"`
	PFCPState                    *string         `json:"pfcp_state"`
	PFCPLocalSEID                *string         `json:"pfcp_local_seid"`
	PFCPUPSEID                   *string         `json:"pfcp_up_seid"`
	PFCPReconciliation           json.RawMessage `json:"pfcp_reconciliation"`
	PFCPRepairPlan               json.RawMessage `json:"pfcp_repair_plan"`
	PFCPSGWUAddr                 json.RawMessage `json:"pfcp_sgwu_addr"`
	PFCPSGWUName                 json.RawMessage `json:"pfcp_sgwu_name"`
	SGWS11TEID                   *string         `json:"sgw_s11_teid"`
	MMEControlTEID               *string         `json:"mme_control_teid"`
	BearerCount                  *int64          `json:"bearer_count"`
	Bearers                      json.RawMessage `json:"bearers"`
	SecondaryRATUsageReportCount *int64          `json:"secondary_rat_usage_report_count"`
	SecondaryRATUsageDataReports json.RawMessage `json:"secondary_rat_usage_data_reports"`
	PGWFailure                   json.RawMessage `json:"pgw_failure"`
	MMERestoration               json.RawMessage `json:"mme_restoration"`
	CreatedAt                    *string         `json:"created_at"`
	UpdatedAt                    *string         `json:"updated_at"`
}

type rawBearerView struct {
	EBI                     *int64          `json:"ebi"`
	QCI                     *int64          `json:"qci"`
	ARPPriorityLevel        *int64          `json:"arp_priority_level"`
	ARPPreemptionCapability *bool           `json:"arp_preemption_capability"`
	ARPPreemptionVulnerable *bool           `json:"arp_preemption_vulnerable"`
	State                   *string         `json:"state"`
	Type                    *string         `json:"type"`
	ENBS1UTEID              *string         `json:"enb_s1u_teid"`
	SGWS1UTEID              *string         `json:"sgw_s1u_teid"`
	PGWS5UTEID              *string         `json:"pgw_s5u_teid"`
	SGWS5UTEID              *string         `json:"sgw_s5u_teid"`
	UplinkPDRID             *int64          `json:"uplink_pdr_id"`
	DownlinkPDRID           *int64          `json:"downlink_pdr_id"`
	UplinkFARID             *int64          `json:"uplink_far_id"`
	DownlinkFARID           *int64          `json:"downlink_far_id"`
	MBRUplinkKbps           *int64          `json:"mbr_uplink_kbps"`
	MBRDownlinkKbps         *int64          `json:"mbr_downlink_kbps"`
	GBRUplinkKbps           *int64          `json:"gbr_uplink_kbps"`
	GBRDownlinkKbps         *int64          `json:"gbr_downlink_kbps"`
	CleanupEligible         *bool           `json:"cleanup_eligible"`
	InactiveSince           json.RawMessage `json:"inactive_since"`
	LastControlActivityAt   json.RawMessage `json:"last_control_activity_at"`
	LastUserPlaneActivityAt json.RawMessage `json:"last_user_plane_activity_at"`
	LastActivitySource      json.RawMessage `json:"last_activity_source"`
}

type sessionView struct {
	SessionID      string       `json:"session_id"`
	IMSI           string       `json:"imsi"`
	APN            string       `json:"apn"`
	State          string       `json:"state"`
	SGWS11TEID     string       `json:"sgw_s11_teid"`
	MMEControlTEID string       `json:"mme_control_teid"`
	Bearers        []bearerView `json:"bearers"`
}

type bearerView struct {
	EBI  uint8  `json:"ebi"`
	Type string `json:"type"`
}

type drainTarget struct {
	SessionID string `json:"session_id"`
	IMSI      string `json:"imsi"`
	APN       string `json:"apn"`
	State     string `json:"state"`
	SGWTEID   uint32 `json:"sgw_s11_teid"`
	MMETEID   uint32 `json:"mme_control_teid"`
	EBI       uint8  `json:"linked_ebi"`
}

type drainResult struct {
	drainTarget
	Sequence uint32 `json:"sequence"`
	Cause    uint8  `json:"cause"`
	Outcome  string `json:"outcome"`
}

func main() {
	var cfg options
	flag.StringVar(&cfg.inventoryURL, "inventory-url", "http://127.0.0.1:18080/sessions", "SGW-C session inventory URL")
	flag.StringVar(&cfg.bindAddress, "bind", "127.0.0.1:2123", "offline MME S11 source address")
	flag.StringVar(&cfg.peerAddress, "peer", "127.0.0.3:2123", "SGW-C S11 peer address")
	flag.IntVar(&cfg.attempts, "attempts", 4, "DSR attempts per session")
	flag.DurationVar(&cfg.timeout, "timeout", 3*time.Second, "response timeout per attempt")
	flag.DurationVar(&cfg.verifyFor, "verify-for", 30*time.Second, "maximum time to wait for a stably empty inventory")
	flag.DurationVar(&cfg.quietFor, "quiet-for", 15*time.Second, "continuous empty-inventory period required for success")
	flag.DurationVar(&cfg.quiesceFor, "quiesce-for", 15*time.Second, "time to hold the MME S11 socket before taking the executable inventory snapshot")
	flag.IntVar(&cfg.maxSessions, "max-sessions", 16, "fail if inventory exceeds this bound")
	flag.BoolVar(&cfg.execute, "execute", false, "send DSRs; omission performs validation only")
	flag.StringVar(&cfg.attestationPath, "attestation-file", "", "atomically publish a one-shot stable-zero proof after a successful executable drain")
	flag.StringVar(&cfg.bootIDPath, "boot-id-file", "/proc/sys/kernel/random/boot_id", "kernel boot ID source for the attestation")
	flag.StringVar(&cfg.sgwConfigPath, "sgw-config", "", "SGW-C configuration file pinned by the attestation")
	flag.StringVar(&cfg.sgwConfigSHA256, "sgw-config-sha256", "", "required SHA-256 of the pinned SGW-C configuration")
	flag.StringVar(&cfg.sgwTopologyID, "sgw-topology-id", "", "deployment-specific SGW topology identity recorded in the attestation")
	flag.StringVar(&cfg.staticManifestPath, "static-manifest", "", "build-pinned complete static SGW manifest")
	flag.StringVar(&cfg.staticManifestSHA256, "static-manifest-sha256", "", "required SHA-256 of the complete static SGW manifest")
	flag.Parse()

	if err := run(context.Background(), cfg, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "s11-drain:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg options, out io.Writer) error {
	if cfg.staticManifestPath != "" || cfg.staticManifestSHA256 != "" {
		return runStaticManifest(ctx, cfg, out)
	}
	if cfg.execute && cfg.attestationPath != "" {
		if err := s11drainproof.Invalidate(cfg.attestationPath); err != nil {
			return err
		}
	}
	if cfg.attempts < 1 || cfg.timeout <= 0 || cfg.verifyFor <= 0 || cfg.quietFor <= 0 || cfg.quiesceFor < 0 || cfg.maxSessions < 1 {
		return errors.New("attempts, timeout, verify-for, quiet-for, and max-sessions must be positive; quiesce-for must not be negative")
	}
	if cfg.verifyFor < cfg.quietFor {
		return errors.New("verify-for must be greater than or equal to quiet-for")
	}
	if cfg.attestationPath != "" && (!cfg.execute || cfg.quiesceFor <= 0 || cfg.sgwConfigPath == "" || cfg.sgwConfigSHA256 == "" || cfg.sgwTopologyID == "") {
		return errors.New("attestation-file requires execute, positive quiesce-for, sgw-config, sgw-config-sha256, and sgw-topology-id")
	}
	if cfg.attestationPath != "" {
		if err := validateLoopbackInventoryURL(cfg.inventoryURL); err != nil {
			return err
		}
	}
	actualSGWConfigSHA256, err := verifySGWConfig(cfg.sgwConfigPath, cfg.sgwConfigSHA256)
	if err != nil {
		return err
	}
	if !cfg.execute {
		inventory, err := getInventory(ctx, cfg.inventoryURL, cfg.timeout)
		if err != nil {
			return err
		}
		targets, err := validateInventory(inventory, cfg.maxSessions)
		if err != nil {
			return err
		}
		return writeJSON(out, map[string]any{"event": "validated", "execute": false, "target_count": len(targets)})
	}
	local, err := resolveExplicitIPv4Endpoint(cfg.bindAddress)
	if err != nil {
		return errors.New("invalid offline MME S11 bind endpoint")
	}
	peer, err := resolveExplicitIPv4Endpoint(cfg.peerAddress)
	if err != nil {
		return errors.New("invalid SGW S11 peer endpoint")
	}
	conn, err := net.ListenUDP("udp4", local)
	if err != nil {
		return errors.New("offline MME S11 bind unavailable (is the MME still running?)")
	}
	defer conn.Close()
	quiesceStartedAt := time.Now().UTC()
	if err := writeJSON(out, map[string]any{
		"event": "s11-bound", "quiesce_for": cfg.quiesceFor.String(),
	}); err != nil {
		return err
	}
	if cfg.quiesceFor > 0 {
		timer := time.NewTimer(cfg.quiesceFor)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}

	// The executable inventory must be captured only after this process owns the
	// MME socket and the prior process's complete S11 retry envelope has elapsed.
	// Otherwise a late Create Session retransmission can appear after a one-shot
	// inventory snapshot and strand a newly-created SGW session during startup.
	inventory, err := getInventory(ctx, cfg.inventoryURL, cfg.timeout)
	if err != nil {
		return err
	}
	inventoryCapturedAt := time.Now().UTC()
	targets, err := validateInventory(inventory, cfg.maxSessions)
	if err != nil {
		return err
	}
	if err := writeJSON(out, map[string]any{"event": "validated", "execute": true, "target_count": len(targets)}); err != nil {
		return err
	}

	seq, err := initialSequence()
	if err != nil {
		return err
	}
	localIP := append(net.IP(nil), local.IP...)
	for targetIndex, target := range targets {
		result, err := deleteSession(conn, peer, localIP, target, seq, cfg.attempts, cfg.timeout)
		if err != nil {
			return fmt.Errorf("delete session target %d of %d: %w", targetIndex+1, len(targets), err)
		}
		if err := writeJSON(out, map[string]any{
			"event": "delete-result", "target_index": targetIndex + 1,
			"cause": result.Cause, "outcome": result.Outcome,
		}); err != nil {
			return err
		}
		seq = nextSequence(seq)
	}

	deadline := time.Now().Add(cfg.verifyFor)
	var emptySince time.Time
	emptyReads := 0
	for {
		remaining, err := getInventory(ctx, cfg.inventoryURL, cfg.timeout)
		if err == nil && remaining.Total == 0 && len(remaining.Sessions) == 0 {
			now := time.Now().UTC()
			if emptySince.IsZero() {
				emptySince = now
				emptyReads = 1
			} else {
				emptyReads++
			}
			if now.Sub(emptySince) >= cfg.quietFor {
				if err := writeJSON(out, map[string]any{
					"event": "verified-empty", "continuous_empty_for": now.Sub(emptySince).String(),
					"empty_reads": emptyReads, "total": 0,
				}); err != nil {
					return err
				}
				if cfg.attestationPath == "" {
					return nil
				}
				nonce, err := s11drainproof.NewNonce()
				if err != nil {
					return err
				}
				bootID, err := s11drainproof.ReadBootID(cfg.bootIDPath)
				if err != nil {
					return err
				}
				proof := s11drainproof.Proof{
					Schema: s11drainproof.Schema, ProtocolVersion: s11drainproof.ProtocolVersion,
					ToolVersion: s11drainproof.ToolVersion, Nonce: nonce, BootID: bootID,
					BindAddress: local.String(), PeerAddress: peer.String(), InventoryURL: cfg.inventoryURL,
					SGWTopologyID: cfg.sgwTopologyID, SGWConfigPath: cfg.sgwConfigPath,
					SGWConfigSHA256: actualSGWConfigSHA256,
					QuiesceFor:      cfg.quiesceFor.String(), QuietFor: cfg.quietFor.String(),
					QuiesceStartedAt: quiesceStartedAt, InventoryCapturedAt: inventoryCapturedAt,
					StableEmptyStartedAt: emptySince, CompletedAt: now,
					DrainedTargets: len(targets), FinalInventoryTotal: 0,
				}
				if err := s11drainproof.WriteAtomic(cfg.attestationPath, proof); err != nil {
					return err
				}
				return nil
			}
		} else {
			emptySince = time.Time{}
			emptyReads = 0
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("verify empty inventory: %w", err)
			}
			return fmt.Errorf("SGW inventory still contains %d sessions after drain", len(remaining.Sessions))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func verifySGWConfig(path, requiredSHA256 string) (string, error) {
	path = strings.TrimSpace(path)
	requiredSHA256 = strings.ToLower(strings.TrimSpace(requiredSHA256))
	if path == "" && requiredSHA256 == "" {
		return "", nil
	}
	if path == "" || len(requiredSHA256) != sha256.Size*2 {
		return "", errors.New("sgw-config and a 64-character sgw-config-sha256 must be supplied together")
	}
	if _, err := hex.DecodeString(requiredSHA256); err != nil {
		return "", fmt.Errorf("decode required SGW config SHA-256: %w", err)
	}
	actual, err := s11drainproof.SHA256File(path)
	if err != nil {
		return "", fmt.Errorf("hash SGW config: %w", err)
	}
	if actual != requiredSHA256 {
		return "", fmt.Errorf("SGW config SHA-256 mismatch: got %s, require %s", actual, requiredSHA256)
	}
	return actual, nil
}

func resolveExplicitIPv4Endpoint(raw string) (*net.UDPAddr, error) {
	host, portRaw, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("host %q is not an explicit IPv4 address", host)
	}
	ip = ip.To4()
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("host %q is unspecified", host)
	}
	port, err := strconv.ParseUint(portRaw, 10, 16)
	if err != nil || port == 0 {
		if err == nil {
			err = errors.New("zero port")
		}
		return nil, fmt.Errorf("invalid UDP port %q: %w", portRaw, err)
	}
	return &net.UDPAddr{IP: ip, Port: int(port)}, nil
}

func validateLoopbackInventoryURL(raw string) error {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return errors.New("attested inventory URL is empty or contains surrounding whitespace")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("parse attested inventory URL: %w", err)
	}
	if parsed.Scheme != "http" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return errors.New("attested inventory URL must use plain HTTP without credentials, query, or fragment")
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return fmt.Errorf("attested inventory URL requires an explicit host and port: %w", err)
	}
	ip := net.ParseIP(host)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if ip == nil || ip.To4() == nil || !ip.IsLoopback() || portErr != nil || port == 0 {
		return errors.New("attested inventory URL host must be an explicit IPv4 loopback address with a nonzero port")
	}
	return nil
}

func getInventory(ctx context.Context, url string, timeout time.Duration) (sessionInventory, error) {
	return getInventoryWithSchema(ctx, url, timeout, expectedInventorySchema, false)
}

func getInventoryWithSchema(ctx context.Context, url string, timeout time.Duration, expectedSchema string, pinNested bool) (sessionInventory, error) {
	raw, err := fetchInventoryBody(ctx, url, timeout)
	if err != nil {
		return sessionInventory{}, err
	}
	inventory, err := decodeInventoryWithSchema(raw, expectedSchema, pinNested)
	if err != nil {
		return sessionInventory{}, fmt.Errorf("decode SGW inventory: %w", err)
	}
	if inventory.Total != len(inventory.Sessions) {
		return sessionInventory{}, fmt.Errorf("inventory total %d does not match session count %d", inventory.Total, len(inventory.Sessions))
	}
	return inventory, nil
}

func fetchInventoryBody(ctx context.Context, url string, timeout time.Duration) ([]byte, error) {
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errors.New("build SGW inventory request failed")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	// getInventory intentionally creates a fresh, policy-pinned client per
	// poll. Disable keep-alives so the 200 ms stable-empty loop cannot leave one
	// idle connection behind for every discarded transport.
	transport.DisableKeepAlives = true
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errInventoryRedirect
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errInventoryRedirect) {
			return nil, errInventoryRedirect
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("fetch SGW inventory timed out")
		}
		if errors.Is(err, context.Canceled) {
			return nil, errors.New("fetch SGW inventory canceled")
		}
		return nil, errors.New("fetch SGW inventory failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("fetch SGW inventory: HTTP %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxInventoryBodyBytes+1))
	if err != nil {
		return nil, errors.New("read SGW inventory failed")
	}
	if len(raw) > maxInventoryBodyBytes {
		return nil, fmt.Errorf("SGW inventory exceeds %d-byte limit", maxInventoryBodyBytes)
	}
	return raw, nil
}

func decodeInventory(raw []byte) (sessionInventory, error) {
	return decodeInventoryWithSchema(raw, expectedInventorySchema, false)
}

func decodeInventoryWithSchema(raw []byte, expectedSchema string, pinNested bool) (sessionInventory, error) {
	var envelope struct {
		Schema   *string         `json:"$schema"`
		Sessions json.RawMessage `json:"sessions"`
		Total    *int            `json:"total"`
	}
	if err := decodeStrictJSON(raw, &envelope); err != nil {
		return sessionInventory{}, err
	}
	if envelope.Schema == nil || *envelope.Schema != expectedSchema {
		return sessionInventory{}, errors.New("inventory schema identity is missing or unsupported")
	}
	if envelope.Total == nil || *envelope.Total < 0 || len(envelope.Sessions) == 0 {
		return sessionInventory{}, errors.New("inventory is missing required sessions or total fields")
	}
	var rawSessions []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(envelope.Sessions), []byte("null")) {
		return sessionInventory{}, errors.New("sessions must be an explicit array")
	}
	if err := json.Unmarshal(envelope.Sessions, &rawSessions); err != nil {
		return sessionInventory{}, fmt.Errorf("sessions must be an array: %w", err)
	}
	inventory := sessionInventory{Schema: *envelope.Schema, Total: *envelope.Total, Sessions: make([]sessionView, 0, len(rawSessions))}
	for index, rawSession := range rawSessions {
		if pinNested {
			var nested struct {
				Schema *string `json:"$schema"`
			}
			if err := json.Unmarshal(rawSession, &nested); err != nil {
				return sessionInventory{}, err
			}
			if nested.Schema != nil && *nested.Schema != strings.TrimSuffix(expectedSchema, "SessionListOutputBody.json")+"SessionView.json" {
				return sessionInventory{}, errors.New("session schema identity does not match pinned inventory origin")
			}
		}
		session, err := decodeSessionView(rawSession)
		if err != nil {
			return sessionInventory{}, fmt.Errorf("session %d: %w", index, err)
		}
		inventory.Sessions = append(inventory.Sessions, session)
	}
	if inventory.Total != len(inventory.Sessions) {
		return sessionInventory{}, fmt.Errorf("inventory total %d does not match session count %d", inventory.Total, len(inventory.Sessions))
	}
	return inventory, nil
}

func decodeSessionView(raw []byte) (sessionView, error) {
	var value rawSessionView
	if err := decodeStrictJSON(raw, &value); err != nil {
		return sessionView{}, err
	}
	if value.SessionID == nil || value.IMSI == nil || value.APN == nil || value.State == nil ||
		value.RATType == nil || value.ServingNetwork == nil || value.PFCPState == nil ||
		value.PFCPLocalSEID == nil || value.PFCPUPSEID == nil || value.SGWS11TEID == nil ||
		value.MMEControlTEID == nil || value.BearerCount == nil ||
		value.SecondaryRATUsageReportCount == nil || value.CreatedAt == nil || value.UpdatedAt == nil {
		return sessionView{}, errors.New("missing required OpenAPI session field")
	}
	if *value.RATType < 0 || *value.BearerCount < 0 || *value.SecondaryRATUsageReportCount < 0 {
		return sessionView{}, errors.New("negative OpenAPI session integer")
	}
	// Older inventories omit pdn_type. Preserve that compatibility while
	// requiring an explicit integer LTE enum when a newer SGW supplies it.
	// Raw presence distinguishes omission from JSON null, which is invalid.
	var pdnType int64
	if len(value.PDNType) != 0 {
		if bytes.Equal(bytes.TrimSpace(value.PDNType), []byte("null")) || json.Unmarshal(value.PDNType, &pdnType) != nil {
			return sessionView{}, errors.New("pdn_type must be an integer LTE PDN type")
		}
		switch pdnType {
		case int64(gtpv2.PDNTypeIPv4), int64(gtpv2.PDNTypeIPv6), int64(gtpv2.PDNTypeIPv4v6):
		default:
			return sessionView{}, errors.New("pdn_type must be IPv4 (1), IPv6 (2), or IPv4v6 (3)")
		}
	}
	// The serving SGW publishes the assigned UE IPv6 and its prefix length
	// together. They describe the PDN and never identify a deletion target.
	if len(value.UEIPv6) != 0 || len(value.IPv6PrefixLength) != 0 {
		var ipText string
		var prefix *int
		if (pdnType != int64(gtpv2.PDNTypeIPv6) && pdnType != int64(gtpv2.PDNTypeIPv4v6)) ||
			json.Unmarshal(value.UEIPv6, &ipText) != nil || json.Unmarshal(value.IPv6PrefixLength, &prefix) != nil || prefix == nil || *prefix < 1 || *prefix > 128 {
			return sessionView{}, errors.New("invalid IPv6 assignment in SGW session")
		}
		ip, err := netip.ParseAddr(ipText)
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return sessionView{}, errors.New("invalid assigned UE IPv6 address")
		}
	}
	for name, field := range map[string]json.RawMessage{
		"pfcp_reconciliation": value.PFCPReconciliation,
		"pfcp_repair_plan":    value.PFCPRepairPlan,
		"pgw_failure":         value.PGWFailure,
		"mme_restoration":     value.MMERestoration,
	} {
		if err := requireJSONObject(name, field); err != nil {
			return sessionView{}, err
		}
	}
	for name, field := range map[string]json.RawMessage{
		"$schema":        value.Schema,
		"pfcp_sgwu_addr": value.PFCPSGWUAddr,
		"pfcp_sgwu_name": value.PFCPSGWUName,
	} {
		if err := validateOptionalJSONString(name, field); err != nil {
			return sessionView{}, err
		}
	}
	if err := requireRFC3339("created_at", *value.CreatedAt); err != nil {
		return sessionView{}, err
	}
	if err := requireRFC3339("updated_at", *value.UpdatedAt); err != nil {
		return sessionView{}, err
	}
	var rawBearers []json.RawMessage
	if len(value.Bearers) == 0 {
		return sessionView{}, errors.New("missing required bearers field")
	}
	if bytes.Equal(bytes.TrimSpace(value.Bearers), []byte("null")) {
		return sessionView{}, errors.New("bearers must be an array")
	}
	if err := json.Unmarshal(value.Bearers, &rawBearers); err != nil {
		return sessionView{}, fmt.Errorf("bearers must be an array: %w", err)
	}
	if *value.BearerCount != int64(len(rawBearers)) {
		return sessionView{}, errors.New("bearer_count does not match bearer array")
	}
	if len(value.SecondaryRATUsageDataReports) == 0 {
		return sessionView{}, errors.New("missing required secondary_rat_usage_data_reports field")
	}
	var usageReports []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(value.SecondaryRATUsageDataReports), []byte("null")) {
		return sessionView{}, errors.New("secondary_rat_usage_data_reports must be an array")
	}
	if err := json.Unmarshal(value.SecondaryRATUsageDataReports, &usageReports); err != nil {
		return sessionView{}, fmt.Errorf("secondary_rat_usage_data_reports must be an array: %w", err)
	}
	for index, report := range usageReports {
		if err := requireJSONObject(fmt.Sprintf("secondary_rat_usage_data_reports[%d]", index), report); err != nil {
			return sessionView{}, err
		}
	}
	if *value.SecondaryRATUsageReportCount != int64(len(usageReports)) {
		return sessionView{}, errors.New("secondary_rat_usage_report_count does not match report array")
	}
	bearers := make([]bearerView, 0, len(rawBearers))
	for index, rawBearer := range rawBearers {
		bearer, err := decodeBearerView(rawBearer)
		if err != nil {
			return sessionView{}, fmt.Errorf("bearer %d: %w", index, err)
		}
		bearers = append(bearers, bearer)
	}
	return sessionView{
		SessionID: *value.SessionID, IMSI: *value.IMSI, APN: *value.APN,
		State: *value.State, SGWS11TEID: *value.SGWS11TEID,
		MMEControlTEID: *value.MMEControlTEID, Bearers: bearers,
	}, nil
}

func decodeBearerView(raw []byte) (bearerView, error) {
	var value rawBearerView
	if err := decodeStrictJSON(raw, &value); err != nil {
		return bearerView{}, err
	}
	if value.EBI == nil || value.QCI == nil || value.ARPPriorityLevel == nil ||
		value.ARPPreemptionCapability == nil || value.ARPPreemptionVulnerable == nil ||
		value.State == nil || value.Type == nil || value.ENBS1UTEID == nil ||
		value.SGWS1UTEID == nil || value.PGWS5UTEID == nil || value.SGWS5UTEID == nil ||
		value.UplinkPDRID == nil || value.DownlinkPDRID == nil || value.UplinkFARID == nil ||
		value.DownlinkFARID == nil || value.MBRUplinkKbps == nil || value.MBRDownlinkKbps == nil ||
		value.GBRUplinkKbps == nil || value.GBRDownlinkKbps == nil || value.CleanupEligible == nil {
		return bearerView{}, errors.New("missing required OpenAPI bearer field")
	}
	for name, field := range map[string]*int64{
		"ebi": value.EBI, "qci": value.QCI, "arp_priority_level": value.ARPPriorityLevel,
		"uplink_pdr_id": value.UplinkPDRID, "downlink_pdr_id": value.DownlinkPDRID,
		"uplink_far_id": value.UplinkFARID, "downlink_far_id": value.DownlinkFARID,
		"mbr_uplink_kbps": value.MBRUplinkKbps, "mbr_downlink_kbps": value.MBRDownlinkKbps,
		"gbr_uplink_kbps": value.GBRUplinkKbps, "gbr_downlink_kbps": value.GBRDownlinkKbps,
	} {
		if *field < 0 {
			return bearerView{}, fmt.Errorf("%s must not be negative", name)
		}
	}
	if *value.EBI > 255 {
		return bearerView{}, errors.New("ebi exceeds one octet")
	}
	for name, field := range map[string]json.RawMessage{
		"inactive_since":              value.InactiveSince,
		"last_control_activity_at":    value.LastControlActivityAt,
		"last_user_plane_activity_at": value.LastUserPlaneActivityAt,
	} {
		if len(field) == 0 {
			continue
		}
		var timestamp string
		if err := json.Unmarshal(field, &timestamp); err != nil {
			return bearerView{}, fmt.Errorf("%s must be a string: %w", name, err)
		}
		if err := requireRFC3339(name, timestamp); err != nil {
			return bearerView{}, err
		}
	}
	if err := validateOptionalJSONString("last_activity_source", value.LastActivitySource); err != nil {
		return bearerView{}, err
	}
	return bearerView{EBI: uint8(*value.EBI), Type: *value.Type}, nil
}

func requireJSONObject(name string, raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("missing required %s field", name)
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("%s must be an object", name)
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return fmt.Errorf("%s must be an object: %w", name, err)
	}
	return nil
}

func validateOptionalJSONString(name string, raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%s must not be null", name)
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return fmt.Errorf("%s must be a string: %w", name, err)
	}
	return nil
}

func requireRFC3339(name, raw string) error {
	if _, err := time.Parse(time.RFC3339Nano, raw); err != nil {
		return fmt.Errorf("%s must be an RFC3339 timestamp", name)
	}
	return nil
}

func decodeStrictJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

func validateInventory(inventory sessionInventory, maxSessions int) ([]drainTarget, error) {
	if len(inventory.Sessions) > maxSessions {
		return nil, fmt.Errorf("inventory has %d sessions, exceeding guarded maximum %d", len(inventory.Sessions), maxSessions)
	}
	targets := make([]drainTarget, 0, len(inventory.Sessions))
	seenSessions := make(map[string]struct{}, len(inventory.Sessions))
	seenTargets := make(map[string]struct{}, len(inventory.Sessions))
	for i, session := range inventory.Sessions {
		if strings.TrimSpace(session.SessionID) == "" || strings.TrimSpace(session.IMSI) == "" || strings.TrimSpace(session.APN) == "" {
			return nil, fmt.Errorf("session %d lacks a required identity field", i)
		}
		if _, duplicate := seenSessions[session.SessionID]; duplicate {
			return nil, fmt.Errorf("session %d duplicates a prior session identity", i)
		}
		seenSessions[session.SessionID] = struct{}{}
		sgwTEID, err := parseTEID(session.SGWS11TEID)
		if err != nil {
			return nil, fmt.Errorf("session %d has an invalid SGW S11 TEID", i)
		}
		mmeTEID, err := parseTEID(session.MMEControlTEID)
		if err != nil {
			return nil, fmt.Errorf("session %d has an invalid MME control TEID", i)
		}
		var defaultEBI uint8
		for _, bearer := range session.Bearers {
			if !strings.EqualFold(strings.TrimSpace(bearer.Type), "default") {
				continue
			}
			if bearer.EBI < 5 || bearer.EBI > 15 {
				return nil, fmt.Errorf("session %d has an invalid default bearer identity", i)
			}
			if defaultEBI != 0 {
				return nil, fmt.Errorf("session %d has multiple default bearers", i)
			}
			defaultEBI = bearer.EBI
		}
		if defaultEBI == 0 {
			return nil, fmt.Errorf("session %d has no default bearer", i)
		}
		key := fmt.Sprintf("%08x/%d", sgwTEID, defaultEBI)
		if _, duplicate := seenTargets[key]; duplicate {
			return nil, fmt.Errorf("session %d duplicates a prior S11 cleanup target", i)
		}
		seenTargets[key] = struct{}{}
		targets = append(targets, drainTarget{
			SessionID: session.SessionID,
			IMSI:      session.IMSI,
			APN:       session.APN,
			State:     session.State,
			SGWTEID:   sgwTEID,
			MMETEID:   mmeTEID,
			EBI:       defaultEBI,
		})
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].IMSI != targets[j].IMSI {
			return targets[i].IMSI < targets[j].IMSI
		}
		if targets[i].EBI != targets[j].EBI {
			return targets[i].EBI < targets[j].EBI
		}
		return targets[i].SessionID < targets[j].SessionID
	})
	return targets, nil
}

func parseTEID(raw string) (uint32, error) {
	raw = strings.TrimSpace(raw)
	value, err := strconv.ParseUint(raw, 0, 32)
	if err != nil || value == 0 {
		if err == nil {
			err = errors.New("zero TEID")
		}
		return 0, err
	}
	return uint32(value), nil
}

func deleteSession(conn *net.UDPConn, peer *net.UDPAddr, localIP net.IP, target drainTarget, seq uint32, attempts int, timeout time.Duration) (drainResult, error) {
	req := (&gtpv2.DeleteSessionRequest{
		SGWAddress:          peer.String(),
		SGWC_TEID:           target.SGWTEID,
		EBI:                 target.EBI,
		LocalS11TEID:        target.MMETEID,
		LocalS11IP:          localIP,
		IncludeIndicationOI: true,
	}).Encode(seq)
	buf := make([]byte, 65535)
	for attempt := 1; attempt <= attempts; attempt++ {
		if _, err := conn.WriteToUDP(req, peer); err != nil {
			return drainResult{}, errors.New("send DSR failed")
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return drainResult{}, err
		}
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
					break
				}
				return drainResult{}, errors.New("read DSR response failed")
			}
			if !remote.IP.Equal(peer.IP) || remote.Port != peer.Port {
				continue
			}
			messages, err := gtpv2.DecodeAll(buf[:n])
			if err != nil {
				continue
			}
			for _, message := range messages {
				if message.Type != gtpv2.MsgDeleteSessionResponse || message.SeqNum != seq {
					continue
				}
				cause, err := gtpv2.DecodeDeleteSessionResponse(message)
				if err != nil {
					return drainResult{}, fmt.Errorf("decode DSR response: %w", err)
				}
				if cause == gtpv2.CauseRequestAccepted && message.TEID != target.MMETEID {
					return drainResult{}, errors.New("accepted DSR response has the wrong local control-tunnel identity")
				}
				if cause == gtpv2.CauseContextNotFound && message.TEID != 0 && message.TEID != target.MMETEID {
					return drainResult{}, errors.New("context-not-found DSR response has the wrong local control-tunnel identity")
				}
				result := drainResult{drainTarget: target, Sequence: seq, Cause: cause, Outcome: gtpv2.CauseName(cause)}
				if cause != gtpv2.CauseRequestAccepted && cause != gtpv2.CauseContextNotFound {
					return result, fmt.Errorf("DSR rejected with cause %d (%s)", cause, gtpv2.CauseName(cause))
				}
				return result, nil
			}
		}
	}
	return drainResult{}, fmt.Errorf("DSR timed out after %d attempts", attempts)
}

func initialSequence() (uint32, error) {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, fmt.Errorf("generate GTP sequence: %w", err)
	}
	seq := binary.BigEndian.Uint32(raw[:]) & 0x00ffffff
	if seq == 0 {
		seq = 1
	}
	return seq, nil
}

func nextSequence(seq uint32) uint32 {
	seq = (seq + 1) & 0x00ffffff
	if seq == 0 {
		return 1
	}
	return seq
}

func writeJSON(out io.Writer, value any) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}
