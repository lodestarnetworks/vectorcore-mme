// Modified for the Lodestar Networks distribution of VectorCore MME.

package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/vectorcore/mme/internal/plmn"
)

// GatewaySelectionSiteConfig is an explicit gateway policy for one admitted
// eNB and serving TAI. All selectors are mandatory; there are no wildcards or
// first-match priorities. PGWAddresses applies only to the listed, authorized
// APNs and takes precedence over generic S6a/DNS/static PGW discovery for that
// site. Other APNs retain the ordinary PGW selection policy.
type GatewaySelectionSiteConfig struct {
	Name          string                       `yaml:"name"`
	MCC           string                       `yaml:"mcc"`
	MNC           string                       `yaml:"mnc"`
	TAC           *uint16                      `yaml:"tac"`
	GlobalENBID   string                       `yaml:"global_enb_id"`
	SGWAddress    string                       `yaml:"sgw_address"`
	PGWAddresses  map[string]string            `yaml:"pgw_addresses"`
	LocalBreakout []GatewayLocalBreakoutConfig `yaml:"local_breakout"`
}

// GatewayLocalBreakoutConfig is an opt-in roaming agreement for one home
// PLMN and APN at this exact site. It never overrides HSS authorization.
type GatewayLocalBreakoutConfig struct {
	HomePLMN   plmn.PLMN `yaml:"home_plmn"`
	APN        string    `yaml:"apn"`
	PGWAddress string    `yaml:"pgw_address"`
}

// SubscriberSGWConfig selects a new S11 anchor on a home-network attach
// with an authorized initial APN. Subsequent PDNs use the established S11 peer.
type SubscriberSGWConfig struct {
	IMSI       string `yaml:"imsi"`
	InitialAPN string `yaml:"initial_apn"`
	SGWAddress string `yaml:"sgw_address"`
}

func validateGatewaySites(cfg GatewaySelectionConfig) error {
	if len(cfg.SubscriberSGWs) > 0 && cfg.DNS.Enabled && cfg.DNS.SGWEnabled {
		return fmt.Errorf("config: gateway_selection.subscriber_sgws requires static SGW selection")
	}
	type subscriberAnchor struct{ imsi, apn string }
	anchors := make(map[subscriberAnchor]bool)
	for i, rule := range cfg.SubscriberSGWs {
		field := fmt.Sprintf("config: gateway_selection.subscriber_sgws[%d]", i)
		if len(rule.IMSI) < 6 || len(rule.IMSI) > 15 || strings.Trim(rule.IMSI, "0123456789") != "" {
			return fmt.Errorf("%s.imsi requires an exact numeric IMSI", field)
		}
		if !validGatewaySiteAPN(rule.InitialAPN) {
			return fmt.Errorf("%s.initial_apn requires a canonical APN", field)
		}
		if _, err := staticNumericEndpoint(rule.SGWAddress); err != nil {
			return fmt.Errorf("%s.sgw_address: %w", field, err)
		}
		anchor := subscriberAnchor{rule.IMSI, rule.InitialAPN}
		if anchors[anchor] {
			return fmt.Errorf("%s duplicates a subscriber and initial APN", field)
		}
		anchors[anchor] = true
	}

	if len(cfg.Sites) != 0 && cfg.DNS.Enabled && cfg.DNS.SGWEnabled {
		return fmt.Errorf("config: gateway_selection.sites requires static SGW selection; disable DNS SGW selection")
	}
	names, keys := make(map[string]bool), make(map[string]bool)
	for i, site := range cfg.Sites {
		prefix := fmt.Sprintf("config: gateway_selection.sites[%d]", i)
		if site.Name == "" || strings.TrimSpace(site.Name) != site.Name || names[site.Name] {
			return fmt.Errorf("%s: name must be nonempty, trimmed, and unique", prefix)
		}
		names[site.Name] = true
		if err := (plmn.PLMN{MCC: site.MCC, MNC: site.MNC}).Validate(); err != nil {
			return fmt.Errorf("%s: serving PLMN: %w", prefix, err)
		}
		if site.TAC == nil {
			return fmt.Errorf("%s: tac is required", prefix)
		}
		// Match the format emitted by the S1 Setup GlobalENBID decoder, including
		// macro/home type. In particular a HeNB's ID is not ECGI >> 8.
		parts := strings.Split(site.GlobalENBID, "-")
		if len(parts) != 3 || parts[0] != site.MCC+site.MNC || (parts[1] != "0" && parts[1] != "1") {
			return fmt.Errorf("%s: global_enb_id must be <mcc><mnc>-<0 macro or 1 home>-<decimal ID> for the serving PLMN", prefix)
		}
		bits := 20
		if parts[1] == "1" {
			bits = 28
		}
		id, err := strconv.ParseUint(parts[2], 10, bits)
		if err != nil || strconv.FormatUint(id, 10) != parts[2] {
			return fmt.Errorf("%s: global_enb_id has an invalid or noncanonical eNB ID", prefix)
		}
		key := fmt.Sprintf("%s/%s/%d/%s", site.MCC, site.MNC, *site.TAC, site.GlobalENBID)
		if keys[key] {
			return fmt.Errorf("%s: duplicate serving PLMN/TAC/global_enb_id selector", prefix)
		}
		keys[key] = true
		if _, err := staticNumericEndpoint(site.SGWAddress); err != nil {
			return fmt.Errorf("%s.sgw_address: %w", prefix, err)
		}
		for apn, address := range site.PGWAddresses {
			if !validGatewaySiteAPN(apn) {
				return fmt.Errorf("%s.pgw_addresses: APN %q must contain lowercase DNS labels", prefix, apn)
			}
			endpoint, err := staticNumericEndpoint(address)
			if err != nil {
				return fmt.Errorf("%s.pgw_addresses[%q]: %w", prefix, apn, err)
			}
			_, port, _ := net.SplitHostPort(endpoint)
			if port != "2123" {
				return fmt.Errorf("%s.pgw_addresses[%q]: PGW control port must be 2123 because S11 advertises only the PGW IP", prefix, apn)
			}
		}
		breakoutKeys := make(map[string]bool)
		for j, rule := range site.LocalBreakout {
			rulePrefix := fmt.Sprintf("%s.local_breakout[%d]", prefix, j)
			if err := rule.HomePLMN.Validate(); err != nil {
				return fmt.Errorf("%s.home_plmn: %w", rulePrefix, err)
			}
			if rule.HomePLMN.MCC == site.MCC && rule.HomePLMN.MNC == site.MNC {
				return fmt.Errorf("%s: home PLMN must differ from the visited site PLMN", rulePrefix)
			}
			if !validGatewaySiteAPN(rule.APN) {
				return fmt.Errorf("%s.apn: a canonical APN is required", rulePrefix)
			}
			if _, exists := site.PGWAddresses[rule.APN]; exists {
				return fmt.Errorf("%s: APN must not also have an unconditional pgw_addresses override", rulePrefix)
			}
			key := rule.HomePLMN.MCC + "/" + rule.HomePLMN.MNC + "/" + rule.APN
			if breakoutKeys[key] {
				return fmt.Errorf("%s: duplicate home PLMN/APN policy", rulePrefix)
			}
			breakoutKeys[key] = true
			endpoint, err := staticNumericEndpoint(rule.PGWAddress)
			if err != nil {
				return fmt.Errorf("%s.pgw_address: %w", rulePrefix, err)
			}
			_, port, _ := net.SplitHostPort(endpoint)
			if port != "2123" {
				return fmt.Errorf("%s.pgw_address: PGW control port must be 2123", rulePrefix)
			}
		}
	}
	return nil
}

func validGatewaySiteAPN(apn string) bool {
	if len(apn) == 0 || len(apn) > 100 || apn != strings.ToLower(apn) {
		return false
	}
	for _, label := range strings.Split(apn, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// StaticSGWPeers returns the complete canonical, sorted peer set needed by the
// restart/drain guard. DNS cannot enlarge this set, and numeric endpoints avoid
// hostname changes between attestation and actual selection.
func (cfg Config) StaticSGWPeers() ([]string, error) {
	if cfg.GatewaySelection.DNS.Enabled && cfg.GatewaySelection.DNS.SGWEnabled {
		return nil, fmt.Errorf("static SGW peer inventory cannot include DNS SGW selection")
	}
	if err := validateGatewaySites(cfg.GatewaySelection); err != nil {
		return nil, err
	}
	addresses := []string{cfg.GatewaySelection.SGW.SGWAddress}
	for _, site := range cfg.GatewaySelection.Sites {
		addresses = append(addresses, site.SGWAddress)
	}
	for _, rule := range cfg.GatewaySelection.SubscriberSGWs {
		addresses = append(addresses, rule.SGWAddress)
	}
	peers := make(map[string]bool)
	for _, address := range addresses {
		peer, err := staticNumericEndpoint(address)
		if err != nil {
			return nil, fmt.Errorf("static SGW peer %q: %w", address, err)
		}
		peers[peer] = true
	}
	result := make([]string, 0, len(peers))
	for peer := range peers {
		result = append(result, peer)
	}
	sort.Strings(result)
	return result, nil
}

func staticNumericEndpoint(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("a trimmed numeric IP endpoint is required")
	}
	host, port := raw, "2123"
	if ip := net.ParseIP(raw); ip != nil {
		host = ip.String()
	} else {
		var err error
		host, port, err = net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("numeric IP or IP:port required: %w", err)
		}
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return "", fmt.Errorf("a unicast numeric IP is required")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("port must be in 1..65535")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}
