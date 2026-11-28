// Modified for the Lodestar Networks distribution of VectorCore MME.

package gateway

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/plmn"
	"go.uber.org/zap"
)

func homeSiteSelectorConfig() config.Config {
	tac := uint16(423)
	return config.Config{GatewaySelection: config.GatewaySelectionConfig{
		SGW:   config.GatewaySelectionSGWConfig{SGWAddress: "127.0.0.3:2123"},
		PGW:   config.GatewaySelectionPGWConfig{PGWAddress: "127.0.0.4:2123", S8PGWAddress: "127.0.0.4:2123", PreferS6AStatic: true},
		Sites: []config.GatewaySelectionSiteConfig{{Name: "example-site", MCC: "001", MNC: "03", TAC: &tac, GlobalENBID: "00103-1-7777", SGWAddress: "127.0.20.3:2123", PGWAddresses: map[string]string{"internet": "127.0.20.4:2123", "ims": "127.0.0.4:2123"}}},
	}}
}

func TestGatewaySiteExactScopeAndBothPGWInterfaces(t *testing.T) {
	sel := NewSelector(homeSiteSelectorConfig(), zap.NewNop())
	ctx := context.Background()
	homeReq := SGWRequest{ServingPLMN: plmn.PLMN{MCC: "001", MNC: "03"}, ServingTAC: 423, GlobalENBID: "00103-1-7777"}
	for _, tc := range []struct {
		name   string
		mutate func(*SGWRequest)
		home   bool
	}{
		{"home", func(*SGWRequest) {}, true},
		{"same TAC different eNB", func(r *SGWRequest) { r.GlobalENBID = "00103-1-7778" }, false},
		{"same eNB different TAC", func(r *SGWRequest) { r.ServingTAC++ }, false},
		{"different PLMN", func(r *SGWRequest) { r.ServingPLMN.MCC = "901" }, false},
		{"different MNC length", func(r *SGWRequest) { r.ServingPLMN.MNC = "074" }, false},
		{"macro ID must not match HeNB", func(r *SGWRequest) { r.GlobalENBID = "00103-0-7777" }, false},
		{"missing admitted identity", func(r *SGWRequest) { r.GlobalENBID = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := homeReq
			tc.mutate(&r)
			sgw, err := sel.SelectSGWForSite(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			wantSGW, wantSource := "127.0.0.3:2123", SourceStaticYAML
			if tc.home {
				wantSGW, wantSource = "127.0.20.3:2123", SourceSiteYAML
			}
			if sgw.UDPAddr() != wantSGW || sgw.Source != wantSource {
				t.Fatalf("SGW=%+v", sgw)
			}
			for _, iface := range []LogicalInterface{LogicalInterfaceS5, LogicalInterfaceS8} {
				for _, apn := range []string{"internet", "ims", "other"} {
					pgw, err := sel.SelectPGWFor(ctx, PGWRequest{APN: apn, HPLMN: plmn.PLMN{MCC: "001", MNC: "02"}, ServingPLMN: r.ServingPLMN, ServingTAC: r.ServingTAC, GlobalENBID: r.GlobalENBID, SGWAddress: sgw.UDPAddr(), Interface: iface})
					if err != nil {
						t.Fatal(err)
					}
					want := "127.0.0.4:2123"
					if tc.home && apn == "internet" {
						want = "127.0.20.4:2123"
					}
					if pgw.UDPAddr() != want {
						t.Fatalf("%s %s PGW=%s want=%s", iface, apn, pgw.UDPAddr(), want)
					}
				}
			}
		})
	}
}

func TestGatewaySitePGWDoesNotMoveEstablishedLondonSGW(t *testing.T) {
	sel := NewSelector(homeSiteSelectorConfig(), zap.NewNop())
	req := PGWRequest{APN: "internet", ServingPLMN: plmn.PLMN{MCC: "001", MNC: "03"}, ServingTAC: 423, GlobalENBID: "00103-1-7777", Interface: LogicalInterfaceS5}
	for _, peer := range []string{"", "127.0.0.3:2123", "127.0.20.3:32123"} {
		req.SGWAddress = peer
		got, err := sel.SelectPGWFor(context.Background(), req)
		if err != nil || got.UDPAddr() != "127.0.0.4:2123" {
			t.Fatalf("established peer %q selected %+v, %v", peer, got, err)
		}
	}
	req.SGWAddress = "127.0.20.3"
	req.APNConfig = &APNConfiguration{MIPHomeAgentAddress: net.ParseIP("192.0.2.55")}
	got, err := sel.SelectPGWFor(context.Background(), req)
	if err != nil || got.Source != SourceSiteYAML || got.UDPAddr() != "127.0.20.4:2123" {
		t.Fatalf("explicit site policy did not win generic S6a preference: %+v,%v", got, err)
	}
	req.GlobalENBID = "00103-1-7778"
	got, err = sel.SelectPGWFor(context.Background(), req)
	if err != nil || got.Source != SourceS6A || got.UDPAddr() != "192.0.2.55:2123" {
		t.Fatalf("other site S6a policy changed: %+v,%v", got, err)
	}
}

func TestGatewaySiteBypassesAndDoesNotPolluteOrdinaryDNSCache(t *testing.T) {
	cfg := homeSiteSelectorConfig()
	cfg.GatewaySelection.DNS.Enabled = true
	cfg.GatewaySelection.DNS.PGWEnabled = true
	cfg.GatewaySelection.DNS.Cache.Enabled = true
	sel := NewSelector(cfg, zap.NewNop())
	lookups := 0
	sel.lookupNAPTRFn = func(context.Context, string) ([]*dns.NAPTR, time.Duration, error) {
		lookups++
		return []*dns.NAPTR{{Flags: "a", Service: ServicePGWS5GT, Replacement: "london.example."}}, time.Minute, nil
	}
	sel.lookupAddrFn = func(context.Context, string) ([]net.IP, time.Duration, error) {
		return []net.IP{net.ParseIP("192.0.2.44")}, time.Minute, nil
	}
	req := PGWRequest{APN: "internet", ServingPLMN: plmn.PLMN{MCC: "001", MNC: "03"}, ServingTAC: 423, GlobalENBID: "00103-1-7777", SGWAddress: "127.0.20.3:2123", Interface: LogicalInterfaceS5}
	for i := 0; i < 3; i++ {
		got, err := sel.SelectPGWFor(context.Background(), req)
		if err != nil || got.UDPAddr() != "127.0.20.4:2123" {
			t.Fatalf("home=%+v,%v", got, err)
		}
		other := req
		other.GlobalENBID = "00103-1-7778"
		other.SGWAddress = "127.0.0.3:2123"
		got, err = sel.SelectPGWFor(context.Background(), other)
		if err != nil || got.UDPAddr() != "192.0.2.44:2123" {
			t.Fatalf("other=%+v,%v", got, err)
		}
	}
	if lookups != 1 || len(sel.DNSCacheSnapshot()) != 1 {
		t.Fatalf("site policy modified shared DNS cache: lookups=%d cache=%+v", lookups, sel.DNSCacheSnapshot())
	}
}
