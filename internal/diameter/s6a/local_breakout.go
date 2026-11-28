// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// TS 29.272 7.3.38: absence is NOTALLOWED. Ambiguous, wrong-vendor,
// wrong-type and unknown values must never authorize visited breakout.
func vplmnAddressAllowed(values []*diam.AVP) bool {
	if len(values) != 1 || values[0] == nil || values[0].Code != avp.VPLMNDynamicAddressAllowed || values[0].VendorID != vendor3GPP || values[0].Flags&avp.Vbit == 0 {
		return false
	}
	value, ok := values[0].Data.(datatype.Enumerated)
	return ok && value == 1
}

func soleVendorGroup(values []*diam.AVP, code uint32) (*diam.GroupedAVP, bool) {
	var found *diam.AVP
	for _, value := range values {
		if value == nil || value.Code != code {
			continue
		}
		if found != nil {
			return nil, false
		}
		found = value
	}
	if found == nil || found.VendorID != vendor3GPP || found.Flags&avp.Vbit == 0 {
		return nil, false
	}
	group, ok := found.Data.(*diam.GroupedAVP)
	return group, ok
}

func unambiguousAPNProfile(message *diam.Message) bool {
	subscription, ok := soleVendorGroup(message.AVP, avp.SubscriptionData)
	if !ok {
		return false
	}
	_, ok = soleVendorGroup(subscription.AVP, avp.APNConfigurationProfile)
	return ok
}

func pgwAllocationType(values []*diam.AVP) *int32 {
	if len(values) == 0 {
		return nil
	}
	invalid := int32(-1)
	if len(values) != 1 || values[0] == nil || values[0].Code != avp.PDNGWAllocationType || values[0].VendorID != vendor3GPP || values[0].Flags&avp.Vbit == 0 {
		return &invalid
	}
	value, ok := values[0].Data.(datatype.Enumerated)
	if !ok || (value != 0 && value != 1) {
		return &invalid
	}
	result := int32(value)
	return &result
}
