// Modified for the Lodestar Networks distribution of VectorCore MME.

package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vectorcore/mme/internal/config"
)

const homeSiteConfig = `
nf:
  origin_host: mme.localdomain
  mcc: "001"
  mnc: "03"
gateway_selection:
  sgw:
    sgw_address: "127.0.0.3:2123"
  sites:
    - name: example-site
      mcc: "001"
      mnc: "03"
      tac: 423
      global_enb_id: "00103-1-7777"
      sgw_address: "127.0.20.3:2123"
      pgw_addresses:
        internet: "127.0.20.4:2123"
        ims: "127.0.0.4:2123"
`

func loadSiteConfig(t *testing.T, data string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mme.yaml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return load(t, path)
}

func TestGatewaySitesLoadAndEnumerateAllStaticPeers(t *testing.T) {
	cfg, err := loadSiteConfig(t, homeSiteConfig)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := cfg.StaticSGWPeers()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"127.0.0.3:2123", "127.0.20.3:2123"}; !reflect.DeepEqual(peers, want) {
		t.Fatalf("peers=%v want=%v", peers, want)
	}
	// Equivalent numeric spellings do not create a phantom additional peer.
	cfg.GatewaySelection.Sites[0].SGWAddress = "127.0.0.3"
	peers, err = cfg.StaticSGWPeers()
	if err != nil || !reflect.DeepEqual(peers, []string{"127.0.0.3:2123"}) {
		t.Fatalf("deduplicated peers=%v err=%v", peers, err)
	}
	cfg.GatewaySelection.DNS.Enabled, cfg.GatewaySelection.DNS.SGWEnabled = true, true
	if _, err := cfg.StaticSGWPeers(); err == nil {
		t.Fatal("DNS-enlarged SGW set accepted for static attestation")
	}
}

func TestGatewaySitesRejectAmbiguousOrUnusablePolicy(t *testing.T) {
	cases := map[string]string{
		"missing TAC":            strings.Replace(homeSiteConfig, "      tac: 423\n", "", 1),
		"wildcard PLMN":          strings.Replace(homeSiteConfig, "      mcc: \"001\"", "      mcc: \"*\"", 1),
		"mismatched global PLMN": strings.Replace(homeSiteConfig, "00103-1-7777", "001003-1-7777", 1),
		"noncanonical eNB ID":    strings.Replace(homeSiteConfig, "00103-1-7777", "00103-1-00007777", 1),
		"oversized macro ID":     strings.Replace(homeSiteConfig, "00103-1-7777", "00103-0-1048576", 1),
		"SGW hostname":           strings.Replace(homeSiteConfig, "127.0.20.3:2123", "sgw.example:2123", 1),
		"invalid SGW port":       strings.Replace(homeSiteConfig, "127.0.20.3:2123", "127.0.20.3:0", 1),
		"unusable SGW":           strings.Replace(homeSiteConfig, "127.0.20.3:2123", "0.0.0.0:2123", 1),
		"unsupported PGW port":   strings.Replace(homeSiteConfig, "127.0.20.4:2123", "127.0.20.4:32123", 1),
		"ambiguous APN":          strings.Replace(homeSiteConfig, "        internet:", "        Internet:", 1),
		"duplicate site":         homeSiteConfig + strings.Split(homeSiteConfig, "  sites:\n")[1],
		"duplicate selector":     homeSiteConfig + strings.Replace(strings.Split(homeSiteConfig, "  sites:\n")[1], "example-site", "other-name", 1),
		"dynamic SGW":            strings.Replace(homeSiteConfig, "  sites:\n", "  dns:\n    enabled: true\n    sgw_enabled: true\n  sites:\n", 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadSiteConfig(t, data); err == nil {
				t.Fatal("invalid site policy accepted")
			}
		})
	}
}
