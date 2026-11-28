// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"
	"strings"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// IMS signalling and voice/video bearers remain IPv4 even if the HSS is
// accidentally provisioned for dual stack. Qualified IMS APNs use the same
// network identifier as the short "ims" service selection.
func ipv4OnlyIMSService(apn string, qci uint8) bool {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(apn)), ".")
	return name == "ims" || strings.HasPrefix(name, "ims.") || qci == 1 || qci == 2 || qci == 5
}

func selectServicePDNType(apn string, qci, policy, configured, requested uint8) (selected, effectivePolicy, rejectCause uint8) {
	if ipv4OnlyIMSService(apn, qci) {
		policy, configured = 0, gtpv2.PDNTypeIPv4
	}
	return selectPDNTypeWithPolicy(policy, configured, requested)
}

func (s *Server) selectServicePDNTypeForSubscriber(imsi, apn string, roaming bool, qci, policy, configured, requested uint8, pco []byte) (uint8, uint8, uint8) {
	dual := policy == 2 && configured == gtpv2.PDNTypeIPv4v6 && requested == esm.PDNTypeIPv4v6
	single := policy == 1 && configured == gtpv2.PDNTypeIPv6 && requested == esm.PDNTypeIPv6
	if !roaming && apn == "ims" && qci == 5 && (dual || single) &&
		requestsIPv6PCSCF(pco) && imsIPv6PolicyAllows(s.nasCfg.IMSIPv6PolicyFile, imsi) {
		return selectPDNTypeWithPolicy(policy, configured, requested)
	}
	return selectServicePDNType(apn, qci, policy, configured, requested)
}

func selectPDNTypeWithPolicy(policy, configured, requested uint8) (selected, effectivePolicy, rejectCause uint8) {
	if requested == 0 {
		// Legacy restored contexts and test callers may not retain the original
		// request. Live requests are decoded and carry an explicit family.
		requested = configured
	}
	if requested < esm.PDNTypeIPv4 || requested > esm.PDNTypeIPv4v6 {
		return 0, policy, esm.ESMCauseUnknownPDNType
	}
	selected = selectedPDNTypeForRequest(policy, configured, requested)
	if selected == 0 {
		cause := esm.ESMCauseUnknownPDNType
		if policy == 0 {
			cause = esm.ESMCausePDNTypeIPv4OnlyAllowed
		} else if policy == 1 {
			cause = esm.ESMCausePDNTypeIPv6OnlyAllowed
		}
		return 0, policy, cause
	}
	return selected, policy, 0
}

func initialRequestedPDNTypeLocked(ue *uecontext.Context, fallback uint8) uint8 {
	if len(ue.PDNRequest) == 0 {
		return fallback
	}
	request := esm.DecodePDNConnectivityRequest(ue.PDNRequest)
	if request == nil {
		return 0
	}
	return request.PDNType
}

func assignedPDNAddress(apn string, qci, selected uint8, response *gtpv2.CreateSessionResponse) (esm.PDNAddress, error) {
	return validateAssignedPDNAddress(apn, qci, selected, false, response)
}

func assignedPendingPDNAddress(pdn *uecontext.PDNContext, response *gtpv2.CreateSessionResponse) (esm.PDNAddress, error) {
	if pdn == nil {
		return esm.PDNAddress{}, fmt.Errorf("missing pending PDN context")
	}
	allowed := pdn.IMSIPv6Allowed && pdn.APN == "ims" && pdn.QCI == 5 &&
		(pdn.PDNType == gtpv2.PDNTypeIPv4v6 || pdn.PDNType == gtpv2.PDNTypeIPv6)
	return validateAssignedPDNAddress(pdn.APN, pdn.QCI, pdn.PDNType, allowed, response)
}

func validateAssignedPDNAddress(apn string, qci, selected uint8, imsIPv6Allowed bool, response *gtpv2.CreateSessionResponse) (esm.PDNAddress, error) {
	if response == nil {
		return esm.PDNAddress{}, fmt.Errorf("missing Create Session response")
	}
	granted := response.PDNType
	if granted == 0 {
		// Older internal callers do not populate PDNType. Wire decoders always
		// obtain it from the mandatory PAA IE.
		switch {
		case response.UEIPv4.To4() != nil && response.UEIPv6.To16() != nil:
			granted = gtpv2.PDNTypeIPv4v6
		case response.UEIPv4.To4() != nil:
			granted = gtpv2.PDNTypeIPv4
		case response.UEIPv6.To16() != nil:
			granted = gtpv2.PDNTypeIPv6
		}
	}
	if granted < gtpv2.PDNTypeIPv4 || granted > gtpv2.PDNTypeIPv4v6 {
		return esm.PDNAddress{}, fmt.Errorf("unsupported assigned PDN type %d", granted)
	}
	if selected != 0 && selected != gtpv2.PDNTypeIPv4v6 && granted != selected {
		return esm.PDNAddress{}, fmt.Errorf("assigned PDN type %d conflicts with selected type %d", granted, selected)
	}
	if imsIPv6Allowed && selected == gtpv2.PDNTypeIPv4v6 && granted == gtpv2.PDNTypeIPv6 {
		return esm.PDNAddress{}, fmt.Errorf("dual-stack IMS requires an IPv4 address for fallback")
	}
	if !imsIPv6Allowed && ipv4OnlyIMSService(apn, qci) && (granted != gtpv2.PDNTypeIPv4 || response.UEIPv6 != nil) {
		return esm.PDNAddress{}, fmt.Errorf("IMS/VoLTE requires an IPv4-only PAA")
	}
	if (granted == gtpv2.PDNTypeIPv4 || granted == gtpv2.PDNTypeIPv4v6) && (response.UEIPv4.To4() == nil || response.UEIPv4.IsUnspecified()) {
		return esm.PDNAddress{}, fmt.Errorf("assigned PAA has no IPv4 address")
	}
	if (granted == gtpv2.PDNTypeIPv6 || granted == gtpv2.PDNTypeIPv4v6) && (response.UEIPv6.To16() == nil || response.UEIPv6.To4() != nil || response.UEIPv6.IsUnspecified() || response.IPv6PrefixLength != 64) {
		return esm.PDNAddress{}, fmt.Errorf("assigned PAA has no valid IPv6 address/prefix")
	}
	if (granted == gtpv2.PDNTypeIPv4 && response.UEIPv6 != nil) || (granted == gtpv2.PDNTypeIPv6 && response.UEIPv4 != nil) {
		return esm.PDNAddress{}, fmt.Errorf("assigned PAA contains an unexpected address family")
	}
	return esm.PDNAddress{PDNType: granted, IPv4: response.UEIPv4, IPv6: response.UEIPv6}, nil
}

func pdnHasIPv6(pdn *uecontext.PDNContext) bool {
	return pdn != nil && (len(pdn.UEIPv6) != 0 || pdn.NetworkPDNType == gtpv2.PDNTypeIPv6 || pdn.NetworkPDNType == gtpv2.PDNTypeIPv4v6 || (pdn.NetworkPDNType == 0 && len(pdn.UEIPv4) == 0 && (pdn.PDNType == gtpv2.PDNTypeIPv6 || pdn.PDNType == gtpv2.PDNTypeIPv4v6)))
}

func voiceBearerRequiresIPv4(qci uint8) bool { return qci == 1 || qci == 2 || qci == 5 }

func voiceBearerRequiresIPv4ForPDN(pdn *uecontext.PDNContext, qci uint8) bool {
	if (qci == 1 || qci == 5) && pdn != nil && pdn.IMSIPv6Allowed && pdn.APN == "ims" && pdn.QCI == 5 &&
		pdn.UEIPv6.To16() != nil && pdn.UEIPv6.To4() == nil {
		if pdn.NetworkPDNType == gtpv2.PDNTypeIPv4v6 && pdn.UEIPv4.To4() != nil ||
			pdn.NetworkPDNType == gtpv2.PDNTypeIPv6 && len(pdn.UEIPv4) == 0 {
			return false
		}
	}
	return voiceBearerRequiresIPv4(qci)
}

func pdnNegotiationCause(requested, policy, granted, gtpCause uint8) uint8 {
	if requested != esm.PDNTypeIPv4v6 || granted == esm.PDNTypeIPv4v6 {
		return 0
	}
	if policy == 0 && granted == esm.PDNTypeIPv4 {
		return esm.ESMCausePDNTypeIPv4OnlyAllowed
	}
	if policy == 1 && granted == esm.PDNTypeIPv6 {
		return esm.ESMCausePDNTypeIPv6OnlyAllowed
	}
	if gtpCause == gtpv2.CauseNewPDNTypeDueToNetworkPref {
		if granted == esm.PDNTypeIPv4 {
			return esm.ESMCausePDNTypeIPv4OnlyAllowed
		}
		return esm.ESMCausePDNTypeIPv6OnlyAllowed
	}
	if gtpCause == gtpv2.CauseNewPDNTypeDueToSingleAddr || policy == 3 || policy == 2 {
		return esm.ESMCauseSingleAddressBearerOnly
	}
	return 0
}
