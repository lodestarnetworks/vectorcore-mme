// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

func TestInitialContextSetupFailureLogsBoundedCauseWithoutRawPayload(t *testing.T) {
	for _, tc := range []struct {
		name             string
		cause            []byte
		present, decoded bool
	}{
		{name: "absent"},
		{name: "malformed", cause: []byte{}, present: true},
		{name: "radio", cause: ies.EncodeCause(ies.CauseGroupRadioNetwork, 26), present: true, decoded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			core, logs := observer.New(zap.WarnLevel)
			srv.log = zap.New(core)
			var list []pdu.ProtocolIE
			if tc.present {
				list = append(list, pdu.ProtocolIE{ID: pdu.IECause, Value: tc.cause})
			}
			// No current UE tuple: the handler logs its bounded diagnostic then
			// follows its existing validation path without creating any owner.
			srv.handleInitialContextSetupFailure("192.0.2.40:36412", nil, list)
			entries := logs.FilterMessage("s1ap: Initial Context Setup Failure").All()
			if len(entries) != 1 {
				t.Fatalf("failure log count=%d, want 1", len(entries))
			}
			fields := entries[0].ContextMap()
			if fields["cause_present"] != tc.present || fields["cause_decoded"] != tc.decoded {
				t.Fatalf("cause presence/decoding diagnostic=%+v", fields)
			}
			if tc.decoded {
				if fields["cause_group_name"] != ies.CauseGroupName(ies.CauseGroupRadioNetwork) ||
					fields["cause"] != uint8(26) || fields["cause_name"] != ies.CauseName(ies.CauseGroupRadioNetwork, 26) {
					t.Fatalf("decoded cause diagnostic=%+v", fields)
				}
			} else if _, exists := fields["cause"]; exists {
				t.Fatal("absent/malformed cause reported an invented enum value")
			}
			for key := range fields {
				switch key {
				case "remote", "mme_ue_id", "enb_ue_id", "cause_present", "cause_decoded", "cause_group_name", "cause_group", "cause", "cause_name":
				default:
					t.Fatalf("unexpected unbounded/sensitive failure log field %q", key)
				}
			}
		})
	}
}
