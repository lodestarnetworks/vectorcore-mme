// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func fleetHome(ue *uecontext.Context) {
	ue.IMSI = "001040000954018"
	ue.Roaming.HPLMN = plmn.PLMN{MCC: "001", MNC: "04"}
	ue.Roaming.ServingPLMN = ue.Roaming.HPLMN
	ue.Roaming.RoamingAllowed = true
}

func fleetAPNIE(apn string) []byte {
	v := gtpv2.EncodeAPN(apn).Value
	return append([]byte{0x28, byte(len(v))}, v...)
}

func TestFleetHomeAPNOnImmediateAndProtectedInitialCSR(t *testing.T) {
	for _, protected := range []bool{false, true} {
		for _, tc := range []struct {
			requested, service string
			qci                uint8
		}{
			{"ims", "ims", 5}, {"IMS.mNc004.mCc001.GPRS", "ims", 5},
			{"internet", "internet", 9}, {"internet.mnc004.mcc001.gprs", "internet", 9},
			{"ims.mnc001.mcc001.gprs", "", 0}, {"ims.mnc04.mcc001.gprs", "", 0},
			{"internet.mnc004.mcc001.gprs.invalid", "", 0},
		} {
			h := initialInformationHarness(t, protected, func(_ *Server, ue *uecontext.Context) {
				fleetHome(ue)
				if !protected {
					ue.PDNRequest = append(ue.PDNRequest, fleetAPNIE(tc.requested)...)
				}
			})
			if protected {
				consumeInitialInformationRequest(t, h)
				p := append([]byte{2, 7, esm.MsgESMInformationResponse}, fleetAPNIE(tc.requested)...)
				if err := sendInitialInformationResponse(t, h, 1, p); err != nil {
					t.Fatal(err)
				}
			}
			checkFleetCSR(t, h.s11.csrCalls, tc.requested, tc.service, tc.qci)
		}
	}
}

func checkFleetCSR(t *testing.T, calls []gtpv2.CreateSessionRequest, requested, service string, qci uint8) {
	t.Helper()
	if service == "" {
		if len(calls) != 0 {
			t.Fatalf("unexpected CSR for %q", requested)
		}
		return
	}
	if len(calls) != 1 || calls[0].APN != service || calls[0].BearerQCI != qci {
		t.Fatalf("%q did not produce authorized %s QCI %d CSR: %#v", requested, service, qci, calls)
	}
}

func TestFleetHomeAPNStandaloneCSRAndEntitlement(t *testing.T) {
	for _, tc := range []struct {
		requested, service string
		entitled, home     bool
	}{
		{"ims.mnc004.mcc001.gprs", "ims", true, true}, {"ims.mnc004.mcc001.gprs", "", false, true},
		{"ims.mnc004.mcc001.gprs", "", true, false}, {"ims.mnc999.mcc001.gprs", "", true, true},
		{"private.mnc004.mcc001.gprs", "", true, true}, {"ims.mnc004.mcc001.gprs.foo", "", true, true},
	} {
		mock := &capturingCSRS11{}
		srv := newTestServer(mock)
		const remote = "192.0.2.80:36412"
		setupSendCapture(srv, remote)
		ue := allocateTestUE(srv, remote, 0, true)
		markConnectedS1BindingForTest(ue)
		ue.KASME, ue.KNASint, ue.KNASenc = make([]byte, 32), make([]byte, 16), make([]byte, 16)
		ue.IntAlg, ue.EncAlg = 2, 0
		t.Cleanup(func() { ue.Lock(); ue.StopAllTimers(); ue.Unlock() })
		fleetHome(ue)
		if !tc.home {
			ue.Roaming.IsRoaming = true
		}
		ue.APN = "internet"
		ue.SGWAddress = "192.0.2.3:2123"
		ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{}
		if tc.entitled {
			ue.SubscriberAPNConfigs["ims"] = uecontext.SubscriberAPNConfig{ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 8, APNAMBRUp: 384, APNAMBRDown: 512}
		}
		p := append([]byte{2, 1, esm.MsgPDNConnectivityRequest, 0x11}, fleetAPNIE(tc.requested)...)
		if err := srv.processESM(ue, &nas.DecodeResult{Plain: p}, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		checkFleetCSR(t, mock.csrCalls, tc.requested, tc.service, 5)
	}
}
