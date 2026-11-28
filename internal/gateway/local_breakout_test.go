// Modified for the Lodestar Networks distribution of VectorCore MME.

package gateway

import (
	"context"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/plmn"
	"go.uber.org/zap"
)

func TestLocalBreakoutRequiresExactSiteHomeAPNAndHSSPermission(t *testing.T) {
	cfg := homeSiteSelectorConfig()
	site := &cfg.GatewaySelection.Sites[0]
	delete(site.PGWAddresses, "internet")
	home := plmn.PLMN{MCC: "001", MNC: "02"}
	site.LocalBreakout = []config.GatewayLocalBreakoutConfig{{HomePLMN: home, APN: "internet", PGWAddress: "192.0.2.100:2123"}}
	sel := NewSelector(cfg, zap.NewNop())
	base := PGWRequest{APN: "internet", HPLMN: home, ServingPLMN: plmn.PLMN{MCC: "001", MNC: "03"}, ServingTAC: 423,
		GlobalENBID: "00103-1-7777", SGWAddress: site.SGWAddress, Interface: LogicalInterfaceS8,
		APNConfig: &APNConfiguration{VPLMNAddressAllowed: true}}
	static, dynamic, invalid := int32(0), int32(1), int32(-1)
	for _, tc := range []struct {
		name                 string
		mutate               func(*PGWRequest)
		wantLocal, wantError bool
	}{
		{"allowed", func(*PGWRequest) {}, true, false},
		{"HSS denied", func(r *PGWRequest) { r.APNConfig = &APNConfiguration{} }, false, true},
		{"HSS missing", func(r *PGWRequest) { r.APNConfig = nil }, false, true},
		{"static HSS address", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, MIPHomeAgentAddress: net.ParseIP("192.0.2.200"), PDNGWAllocationType: &static}
		}, false, true},
		{"static HSS hostname", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, MIPHomeAgentHost: "pgw.home.example", PDNGWAllocationType: &static}
		}, false, true},
		{"existing dynamic anchor", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, MIPHomeAgentAddress: net.ParseIP("192.0.2.200"), PDNGWAllocationType: &dynamic}
		}, false, true},
		{"static marker without anchor", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, PDNGWAllocationType: &static}
		}, false, true},
		{"invalid allocation marker", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, PDNGWAllocationType: &invalid}
		}, false, true},
		{"dynamic allocation without required identity", func(r *PGWRequest) {
			r.APNConfig = &APNConfiguration{VPLMNAddressAllowed: true, PDNGWAllocationType: &dynamic}
		}, false, true},
		{"handover", func(r *PGWRequest) { r.Handover = true }, false, true},
		{"other home", func(r *PGWRequest) { r.HPLMN.MNC = "75" }, false, false},
		{"different MNC length", func(r *PGWRequest) { r.HPLMN.MNC = "074" }, false, false},
		{"other APN", func(r *PGWRequest) { r.APN = "other" }, false, false},
		{"other eNB", func(r *PGWRequest) { r.GlobalENBID = "00103-1-7778" }, false, false},
		{"other TAC", func(r *PGWRequest) { r.ServingTAC++ }, false, false},
		{"other serving PLMN", func(r *PGWRequest) { r.ServingPLMN.MNC = "75" }, false, false},
		{"established other SGW", func(r *PGWRequest) { r.SGWAddress = "127.0.0.3:2123" }, false, false},
		{"non-roaming request", func(r *PGWRequest) { r.Interface = LogicalInterfaceS5 }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.mutate(&r)
			got, err := sel.SelectPGWFor(context.Background(), r)
			if tc.wantError {
				if err == nil || got != nil {
					t.Fatalf("unauthorized breakout selected %+v, %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantLocal {
				if got.Source != SourceLocalBreakout || got.Interface != "s5-gtp" || got.UDPAddr() != "192.0.2.100:2123" {
					t.Fatalf("wrong visited selection: %+v", got)
				}
			} else if got.Source == SourceLocalBreakout || got.Address.String() == "192.0.2.100" {
				t.Fatalf("out-of-scope visited selection: %+v", got)
			}
		})
	}
}
