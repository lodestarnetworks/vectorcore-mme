// Modified for the Lodestar Networks distribution of VectorCore MME.

package gateway

import (
	"context"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/plmn"
	"go.uber.org/zap"
)

func TestSubscriberSGWRequiresExactInitialAttachIdentityAndAPN(t *testing.T) {
	cfg := homeSiteSelectorConfig()
	const subscriber = "001010000000001"
	cfg.GatewaySelection.SubscriberSGWs = []config.SubscriberSGWConfig{{IMSI: subscriber, InitialAPN: "test-apn", SGWAddress: "192.0.2.25:2123"}}
	selector := NewSelector(cfg, zap.NewNop())
	for _, tc := range []struct{ imsi, apn, enb, want, source string }{
		{subscriber, "test-apn", "", "192.0.2.25:2123", SourceSubscriberYAML},
		{"001010000000002", "test-apn", "", "127.0.0.3:2123", SourceStaticYAML},
		{subscriber, "internet", "", "127.0.0.3:2123", SourceStaticYAML},
		{subscriber, "ims", "", "127.0.0.3:2123", SourceStaticYAML},
		{"", "", "00103-1-7777", "127.0.20.3:2123", SourceSiteYAML},
		{subscriber, "test-apn", "00103-1-7777", "192.0.2.25:2123", SourceSubscriberYAML},
	} {
		got, err := selector.SelectSGWForSite(context.Background(), SGWRequest{ServingTAC: 423, ServingPLMN: plmn.PLMN{MCC: "001", MNC: "03"}, GlobalENBID: tc.enb, InitialAttachIMSI: tc.imsi, InitialAPN: tc.apn})
		if err != nil || got.UDPAddr() != tc.want || got.Source != tc.source {
			t.Errorf("sgw=%+v err=%v want %s", got, err, tc.want)
		}
	}
}
