// Modified for the Lodestar Networks distribution of VectorCore MME.

package gateway

import (
	"net"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/plmn"
)

type SGWRequest struct {
	// Populated only after a home-network attach authenticated the subscriber and
	// established authorization for its initial APN. Handover keeps its anchor.
	InitialAttachIMSI string
	InitialAPN        string
	ServingPLMN       plmn.PLMN
	ServingTAC        uint16
	GlobalENBID       string
}

func (s *Selector) gatewaySite(serving plmn.PLMN, tac uint16, globalENBID string) *config.GatewaySelectionSiteConfig {
	if globalENBID == "" {
		return nil
	}
	for i := range s.cfg.GatewaySelection.Sites {
		site := &s.cfg.GatewaySelection.Sites[i]
		if site.TAC != nil && site.MCC == serving.MCC && site.MNC == serving.MNC && *site.TAC == tac && site.GlobalENBID == globalENBID {
			return site
		}
	}
	return nil
}

func sameEndpoint(a, b string) bool {
	ah, ap, ae := splitHostPortDefault(a, defaultGTPCPort)
	bh, bp, be := splitHostPortDefault(b, defaultGTPCPort)
	leftIP, rightIP := net.ParseIP(ah), net.ParseIP(bh)
	return ae == nil && be == nil && leftIP != nil && rightIP != nil && leftIP.Equal(rightIP) && ap == bp
}
