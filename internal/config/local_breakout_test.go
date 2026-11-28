// Modified for the Lodestar Networks distribution of VectorCore MME.

package config_test

import (
	"strings"
	"testing"
)

const localBreakoutRule = `      local_breakout:
        - home_plmn: {mcc: "001", mnc: "02"}
          apn: internet
          pgw_address: "192.0.2.100:2123"
`

func TestLocalBreakoutConfigRejectsAmbiguousPolicy(t *testing.T) {
	base := strings.Replace(homeSiteConfig, "        internet: \"127.0.20.4:2123\"\n", "", 1)
	base += localBreakoutRule
	if _, err := loadSiteConfig(t, base); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"bad home":               strings.Replace(base, `mcc: "001"`, `mcc: "*"`, 1),
		"numeric home":           strings.Replace(base, `mnc: "02"}`, `mnc: 02}`, 1),
		"not roaming":            strings.Replace(base, `mnc: "02"}`, `mnc: "03"}`, 1),
		"wildcard APN":           strings.Replace(base, "apn: internet", "apn: '*'", 1),
		"bad port":               strings.Replace(base, "192.0.2.100:2123", "192.0.2.100:9999", 1),
		"unspecified address":    strings.Replace(base, "192.0.2.100:2123", "0.0.0.0:2123", 1),
		"hostname":               strings.Replace(base, "192.0.2.100:2123", "pgw.example:2123", 1),
		"unconditional override": strings.Replace(base, "      pgw_addresses:\n", "      pgw_addresses:\n        internet: 192.0.2.200\n", 1),
		"duplicate rule":         base + strings.TrimPrefix(localBreakoutRule, "      local_breakout:\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadSiteConfig(t, data); err == nil {
				t.Fatal("invalid local breakout policy accepted")
			}
		})
	}
}
