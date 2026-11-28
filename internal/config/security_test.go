// Modified for the Lodestar Networks distribution of VectorCore MME.

package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadOrdinaryIntegrityPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, security string
		want           []string
		err            bool
	}{
		{name: "legacy omitted security gets safe defaults", want: []string{"EIA2", "EIA1"}},
		{name: "explicit non-null preference", security: "security:\n  integrity_algorithms: [EIA1, EIA2]\n  ciphering_algorithms: [EEA0, EEA1, EEA2]\n", want: []string{"EIA1", "EIA2"}},
		{name: "legacy EIA0 list requires deliberate migration", security: "security:\n  integrity_algorithms: [EIA2, EIA1, EIA0]\n", err: true},
		{name: "only null", security: "security:\n  integrity_algorithms: [EIA0]\n", err: true},
		{name: "empty", security: "security:\n  integrity_algorithms: []\n", err: true},
		{name: "null", security: "security:\n  integrity_algorithms: null\n", err: true},
		{name: "unsupported", security: "security:\n  integrity_algorithms: [EIA3]\n", err: true},
		{name: "duplicate", security: "security:\n  integrity_algorithms: [EIA2, EIA2]\n", err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mme.yaml")
			data := "nf:\n  origin_host: mme.example.test\n  mcc: '001'\n  mnc: '01'\n" + tc.security
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := load(t, path)
			if tc.err {
				if err == nil || !strings.Contains(err.Error(), "security.integrity_algorithms") {
					t.Fatalf("want integrity policy error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cfg.Security.IntegrityAlgorithms, tc.want) {
				t.Fatalf("integrity policy = %v, want %v", cfg.Security.IntegrityAlgorithms, tc.want)
			}
			if tc.security != "" && !reflect.DeepEqual(cfg.Security.CipheringAlgorithms, []string{"EEA0", "EEA1", "EEA2"}) {
				t.Fatalf("cipher preference changed: %v", cfg.Security.CipheringAlgorithms)
			}
		})
	}
}
