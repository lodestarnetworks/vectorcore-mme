// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

func confirmedPDNEndpoint(ip net.IP, teid uint32) (net.IP, uint32) {
	v4 := ip.To4()
	if !v4.IsGlobalUnicast() || teid == 0 {
		return nil, 0
	}
	return append(net.IP(nil), v4...), teid
}

// Both locally originated Create Session Request paths send SelectionModeMS.
func recordPDNGatewayEndpoints(pdn *uecontext.PDNContext, resp *gtpv2.CreateSessionResponse) {
	pdn.ConfirmedPGWControl, pdn.ConfirmedPGWTEID = confirmedPDNEndpoint(resp.PGWC_IP, resp.PGWC_TEID)
	pdn.ConfirmedPGWUser, pdn.ConfirmedPGWUserTEID = confirmedPDNEndpoint(resp.PGWU_IP, resp.PGWU_TEID)
	mode := gtpv2.SelectionModeMS
	pdn.SelectionMode = &mode
	pdn.APNRestriction = nil
	if resp.HasAPNRestriction {
		restriction := resp.APNRestriction
		pdn.APNRestriction = &restriction
	}
}
