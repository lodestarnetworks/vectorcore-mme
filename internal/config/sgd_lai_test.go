// Modified for the Lodestar Networks distribution of VectorCore MME.

package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSGdNonBroadcastLAIConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, lai, wantError string
	}{
		{"omitted_legacy_default", "", ""},
		{"reserved_operator_lai", `non_broadcast_lai: {mcc: "001", mnc: "03", lac: 65533}`, ""},
		{"invalid_zero_lac", `non_broadcast_lai: {mcc: "001", mnc: "03", lac: 0}`, "lac"},
		{"invalid_fffe_lac", `non_broadcast_lai: {mcc: "001", mnc: "03", lac: 65534}`, "lac"},
		{"overflow_lac", `non_broadcast_lai: {mcc: "001", mnc: "03", lac: 65536}`, "uint16"},
		{"missing_lac", `non_broadcast_lai: {mcc: "001", mnc: "03"}`, "lac"},
		{"malformed_plmn", `non_broadcast_lai: {mcc: "99a", mnc: "03", lac: 65533}`, "MCC"},
		{"different_plmn", `non_broadcast_lai: {mcc: "001", mnc: "01", lac: 65533}`, "nf.mcc/nf.mnc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mme.yaml")
			data := fmt.Sprintf(`
nf:
  origin_host: mme.localdomain
  mcc: "001"
  mnc: "03"
sgd:
  enabled: true
  smsc_address: "15550101001"
  mme_number_for_mt_sms: "15550101002"
  %s
`, tc.lai)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := load(t, path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("load error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.lai == "" {
				if cfg.SGd.NonBroadcastLAI != nil {
					t.Fatal("omitting non_broadcast_lai must preserve legacy behavior")
				}
			} else if lai := cfg.SGd.NonBroadcastLAI; lai == nil || lai.MCC != "001" || lai.MNC != "03" || lai.LAC != 65533 {
				t.Fatalf("incorrect explicit LAI: %+v", lai)
			}
		})
	}
}
