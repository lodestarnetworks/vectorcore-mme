// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func TestULAVisitedBreakoutPermissionFailsClosed(t *testing.T) {
	permission := func(v uint32, d datatype.Type) *diam.AVP {
		return diam.NewAVP(avp.VPLMNDynamicAddressAllowed, avp.Vbit, v, d)
	}
	allowed := permission(vendor3GPP, datatype.Enumerated(1))
	for _, tc := range []struct {
		name   string
		values []*diam.AVP
		want   bool
	}{
		{"absent", nil, false},
		{"denied", []*diam.AVP{permission(vendor3GPP, datatype.Enumerated(0))}, false},
		{"allowed", []*diam.AVP{allowed}, true},
		{"unknown", []*diam.AVP{permission(vendor3GPP, datatype.Enumerated(2))}, false},
		{"wrong type", []*diam.AVP{permission(vendor3GPP, datatype.Unsigned32(1))}, false},
		{"wrong vendor", []*diam.AVP{permission(12345, datatype.Enumerated(1))}, false},
		{"duplicate allowed", []*diam.AVP{allowed, allowed}, false},
		{"conflicting values", []*diam.AVP{allowed, permission(vendor3GPP, datatype.Enumerated(0))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &capturingResultHandler{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), config.NFConfig{OriginHost: "mme.example", OriginRealm: "example"}, uecontext.NewManager(), result, zap.NewNop())
			h.pendingULR.Store("sid-breakout", uint32(51))
			m := diam.NewRequest(diam.UpdateLocation, appIDS6a, dict.Default)
			m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sid-breakout"))
			m.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
			apn := []*diam.AVP{
				diam.NewAVP(avp.ContextIdentifier, avp.Vbit, vendor3GPP, datatype.Unsigned32(1)),
				diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("internet")),
			}
			apn = append(apn, tc.values...)
			profile := &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.ContextIdentifier, avp.Vbit, vendor3GPP, datatype.Unsigned32(1)),
				diam.NewAVP(avp.APNConfiguration, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: apn}),
			}}
			m.NewAVP(avp.SubscriptionData, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.APNConfigurationProfile, avp.Vbit, vendor3GPP, profile),
			}})
			h.handleULA(nil, m)
			if !result.called || result.profile == nil {
				t.Fatal("ULA profile not delivered")
			}
			got, exists := result.profile.APNs["internet"]
			if !exists || got.VPLMNAddressAllowed != tc.want {
				t.Fatalf("decoded permission %+v, want %v", got, tc.want)
			}
		})
	}
}

func TestPGWAllocationTypePreservesAbsenceAndRejectsMalformedMarkers(t *testing.T) {
	if pgwAllocationType(nil) != nil {
		t.Fatal("absent allocation type became a static assignment")
	}
	for _, tc := range []struct {
		name   string
		values []*diam.AVP
		want   int32
	}{
		{"static", []*diam.AVP{diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Enumerated(0))}, 0},
		{"dynamic", []*diam.AVP{diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Enumerated(1))}, 1},
		{"unknown", []*diam.AVP{diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Enumerated(2))}, -1},
		{"wrong type", []*diam.AVP{diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Unsigned32(1))}, -1},
		{"duplicate", []*diam.AVP{diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Enumerated(1)), diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit, vendor3GPP, datatype.Enumerated(1))}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pgwAllocationType(tc.values)
			if got == nil || *got != tc.want {
				t.Fatalf("allocation type=%v want=%d", got, tc.want)
			}
		})
	}
}
