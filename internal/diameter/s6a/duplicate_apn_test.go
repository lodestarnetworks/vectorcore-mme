// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
	"testing"
)

func TestReviewConflictingDuplicatedAPNBreakout(t *testing.T) {
	result := &capturingResultHandler{}
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{OriginHost: "mme.example", OriginRealm: "example"}, uecontext.NewManager(), result, zap.NewNop())
	h.pendingULR.Store("sid-review-duplicate", uint32(51))
	m := diam.NewRequest(diam.UpdateLocation, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sid-review-duplicate"))
	m.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	groups := []*diam.AVP{diam.NewAVP(avp.ContextIdentifier, avp.Vbit, vendor3GPP, datatype.Unsigned32(1))}
	for i, permission := range []int32{0, 1} {
		groups = append(groups, diam.NewAVP(avp.APNConfiguration, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Vbit, vendor3GPP, datatype.Unsigned32(i+1)),
			diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("internet")),
			diam.NewAVP(avp.VPLMNDynamicAddressAllowed, avp.Vbit, vendor3GPP, datatype.Enumerated(permission)),
		}}))
	}
	m.NewAVP(avp.SubscriptionData, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.APNConfigurationProfile, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: groups}),
	}})
	h.handleULA(nil, m)
	if result.profile != nil && result.profile.APNs["internet"].VPLMNAddressAllowed {
		t.Fatal("conflicting duplicate APN configurations authorized local breakout")
	}
}
