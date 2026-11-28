// Modified for the Lodestar Networks distribution of VectorCore MME.

package config_test

import (
	"reflect"
	"strings"
	"testing"
)

func TestSubscriberSGWRuleAndDrainInventory(t *testing.T) {
	const stanza = `  subscriber_sgws:
    - imsi: "001010000000001"
      initial_apn: test-apn
      sgw_address: "192.0.2.25"
`
	const key = "  sites:"
	data := strings.Replace(homeSiteConfig, key, stanza+key, 1)
	cfg, err := loadSiteConfig(t, data)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := cfg.StaticSGWPeers()
	want := []string{"127.0.0.3:2123", "127.0.20.3:2123", "192.0.2.25:2123"}
	if err != nil || !reflect.DeepEqual(peers, want) {
		t.Fatalf("peers=%v err=%v", peers, err)
	}
	for _, s := range []string{
		strings.Replace(data, "001010000000001", "0010*", 1),
		strings.Replace(data, "test-apn", "", 1),
		strings.Replace(data, "192.0.2.25", "host.test", 1),
		strings.Replace(data, key, strings.Split(stanza, "  subscriber_sgws:\n")[1]+key, 1),
	} {
		if _, err := loadSiteConfig(t, s); err == nil {
			t.Fatal("invalid subscriber SGW selector accepted")
		}
	}
}
