// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestRecoverySnapshotPreservesInternetAddressFamiliesAndIPv4IMS(t *testing.T) {
	for _, pdnType := range []uint8{gtpv2.PDNTypeIPv4, gtpv2.PDNTypeIPv6, gtpv2.PDNTypeIPv4v6} {
		t.Run(recoveryPDNTypeName(pdnType, nil, nil), func(t *testing.T) {
			guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 900}
			internet := &uecontext.PDNContext{
				ConfirmedPGWControl: net.ParseIP("192.0.2.21"), ConfirmedPGWTEID: 201, ConfirmedPGWUser: net.ParseIP("198.51.100.21"), ConfirmedPGWUserTEID: 301,
				APN: "internet", PDNType: pdnType, NetworkPDNType: pdnType,
				RequestedPDNType: gtpv2.PDNTypeIPv4v6, SubscribedPDNType: gtpv2.PDNTypeIPv4v6,
				DefaultEBI: 5, LocalS11TEID: 0x1000, SGWC_TEID: 0x2000,
				SGWAddress: "192.0.2.8:2123", SGWC_IP: net.ParseIP("192.0.2.8"), QCI: 9,
			}
			if pdnType != gtpv2.PDNTypeIPv6 {
				internet.UEIPv4 = net.ParseIP("198.51.100.170").To4()
			}
			if pdnType != gtpv2.PDNTypeIPv4 {
				internet.UEIPv6 = net.ParseIP("2001:db8:abcd:1::1234")
				internet.IPv6PrefixLength = 64
			}
			ims := &uecontext.PDNContext{
				ConfirmedPGWControl: net.ParseIP("192.0.2.22"), ConfirmedPGWTEID: 202, ConfirmedPGWUser: net.ParseIP("198.51.100.22"), ConfirmedPGWUserTEID: 302,
				APN: "ims", PDNType: gtpv2.PDNTypeIPv4, NetworkPDNType: gtpv2.PDNTypeIPv4,
				RequestedPDNType: gtpv2.PDNTypeIPv4v6, SubscribedPDNType: gtpv2.PDNTypeIPv4,
				DefaultEBI: 6, LocalS11TEID: 0x1000, SGWC_TEID: 0x2000,
				SGWAddress: "192.0.2.8:2123", SGWC_IP: net.ParseIP("192.0.2.8"),
				UEIPv4: net.ParseIP("198.51.100.141").To4(), QCI: 5,
			}
			original := &uecontext.Context{
				IMSI: "001010000000091", GUTI: guti, KASME: make([]byte, 32), IntAlg: 1, EncAlg: 1,
				APN: internet.APN, DefaultEBI: internet.DefaultEBI, NetworkPDNType: pdnType,
				LocalS11TEID: internet.LocalS11TEID, SGWC_TEID: internet.SGWC_TEID,
				SGWAddress: internet.SGWAddress, SGWC_IP: internet.SGWC_IP,
				UEIPv4: internet.UEIPv4, UEIPv6: internet.UEIPv6, IPv6PrefixLength: internet.IPv6PrefixLength,
				PDNs: map[string]*uecontext.PDNContext{"internet": internet, "ims": ims},
			}
			s := newLoaderTestServer()
			rec, sess := s.buildRecoveryRecordsLocked(original, models.RecoveryStateDisconnected, "S1_RELEASED")
			if sess.PDNType != recoveryPDNTypeName(pdnType, nil, nil) || sess.IPv6PrefixLength != internet.IPv6PrefixLength {
				t.Fatalf("primary persisted allocation = %+v", sess)
			}
			// An older APN row remains historical; only the exact latest primary
			// snapshot defines the current secondary PDNs.
			stale := models.SessionRecoveryRecord{APN: "retired", DefaultEBI: 7, UEIPv4: "192.0.2.7"}
			s.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{*sess, stale}}
			restored, ok := s.recoverUEFromStore(uecontext.SerialiseGUTI(guti))
			if !ok {
				t.Fatal("mixed-PDN snapshot was not recovered")
			}
			restored.Lock()
			defer restored.Unlock()
			if len(restored.PDNs) != 2 || restored.PDNs["retired"] != nil {
				t.Fatalf("recovered wrong PDN set: %+v", restored.PDNs)
			}
			gotInternet, gotIMS := restored.PDNs["internet"], restored.PDNs["ims"]
			if gotInternet == nil || gotIMS == nil {
				t.Fatalf("missing Internet or IMS PDN: %+v", restored.PDNs)
			}
			if !gotInternet.ConfirmedPGWControl.Equal(internet.ConfirmedPGWControl) || gotInternet.ConfirmedPGWTEID != 201 ||
				!gotIMS.ConfirmedPGWControl.Equal(ims.ConfirmedPGWControl) || gotIMS.ConfirmedPGWTEID != 202 ||
				!gotInternet.ConfirmedPGWUser.Equal(internet.ConfirmedPGWUser) || gotInternet.ConfirmedPGWUserTEID != 301 ||
				!gotIMS.ConfirmedPGWUser.Equal(ims.ConfirmedPGWUser) || gotIMS.ConfirmedPGWUserTEID != 302 ||
				sess.PGWIP != "192.0.2.21" || sess.PGWTEID != 201 {
				t.Fatal("recovery lost the authenticated session's independent PGW endpoints")
			}
			if gotInternet.NetworkPDNType != pdnType || restored.NetworkPDNType != pdnType ||
				!gotInternet.UEIPv4.Equal(internet.UEIPv4) || !gotInternet.UEIPv6.Equal(internet.UEIPv6) ||
				gotInternet.IPv6PrefixLength != internet.IPv6PrefixLength {
				t.Fatalf("Internet allocation changed during recovery: %+v", gotInternet)
			}
			if gotInternet.RequestedPDNType != gtpv2.PDNTypeIPv4v6 || gotInternet.SubscribedPDNType != gtpv2.PDNTypeIPv4v6 {
				t.Fatalf("Internet requested/subscribed policy was lost: %+v", gotInternet)
			}
			if gotIMS.NetworkPDNType != gtpv2.PDNTypeIPv4 || !gotIMS.UEIPv4.Equal(ims.UEIPv4) ||
				len(gotIMS.UEIPv6) != 0 || gotIMS.IPv6PrefixLength != 0 || gotIMS.QCI != 5 {
				t.Fatalf("IPv4 IMS allocation changed during recovery: %+v", gotIMS)
			}
			if gotInternet.SGWU_TEID != 0 || gotIMS.SGWU_TEID != 0 {
				t.Fatal("recovery revived obsolete user-plane bindings")
			}
			if len(gotInternet.UEIPv6) != 0 {
				before := append(net.IP(nil), restored.UEIPv6...)
				gotInternet.UEIPv6[0] ^= 1
				if !restored.UEIPv6.Equal(before) {
					t.Fatal("primary and PDN IPv6 state share a mutable address slice")
				}
			}
		})
	}
}

func TestLegacyRecoveryIPv4TypeCannotInheritIPv6(t *testing.T) {
	sess := &models.SessionRecoveryRecord{
		APN: "ims", PDNType: "IPv4", UEIPv4: "198.51.100.141", UEIPv6: "2001:db8::1234", IPv6PrefixLength: 64,
	}
	pdns := recoveryPDNsFromRecord(sess)
	if len(pdns) != 1 || pdns[0].NetworkPDNType != gtpv2.PDNTypeIPv4 || len(pdns[0].UEIPv6) != 0 || pdns[0].IPv6PrefixLength != 0 {
		t.Fatalf("IPv4-only legacy PDN gained IPv6: %+v", pdns)
	}
}

func TestRecoveryRejectsIPv6IMSBeforePublishingContext(t *testing.T) {
	for _, pdnType := range []string{"IPv6", "IPv4v6"} {
		t.Run(pdnType, func(t *testing.T) {
			guti := uecontext.SerialiseGUTI(&emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 901})
			rec := testGUTIRecord("001010000000092", guti, models.RecoveryStateDisconnected)
			sess := models.SessionRecoveryRecord{
				IMSI: rec.IMSI, APN: "ims.mnc001.mcc001.gprs", PDNType: pdnType, DefaultEBI: 5,
				MMES11TEID: 0x1000, SGWS11TEID: 0x2000, SGWS11IP: "192.0.2.8",
				UEIPv6: "2001:db8::1234", IPv6PrefixLength: 64,
			}
			s := newLoaderTestServer()
			s.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{sess}}
			if restored, ok := s.recoverUEFromStore(guti); ok || restored != nil {
				t.Fatalf("IPv6 IMS recovery was accepted: %+v", restored)
			}
			if s.ueManager.Count() != 0 || s.S11SessionInvariantSnapshot().SessionGroups != 0 {
				t.Fatal("rejected IMS recovery published UE or S11 state")
			}
		})
	}
}

func TestLegacyConfiguredPGWDoesNotConfirmTunnels(t *testing.T) {
	pdns := recoveryPDNsFromRecord(&models.SessionRecoveryRecord{APN: "internet", PGWIP: "192.0.2.21", PGWTEID: 201})
	if len(pdns) != 1 || pdns[0].ConfirmedPGWTEID != 0 || pdns[0].ConfirmedPGWControl != nil || pdns[0].ConfirmedPGWUser != nil || pdns[0].ConfirmedPGWUserTEID != 0 {
		t.Fatal("historical routing hint was promoted to confirmed ownership")
	}
}

func TestPDNConfirmedEndpointPairsAndOptions(t *testing.T) {
	pdn := &uecontext.PDNContext{}
	resp := &gtpv2.CreateSessionResponse{PGWC_IP: net.ParseIP("192.0.2.21"), PGWC_TEID: 201, PGWU_IP: net.ParseIP("198.51.100.22"), PGWU_TEID: 302, HasAPNRestriction: true}
	recordPDNGatewayEndpoints(pdn, resp)
	resp.PGWU_IP[15]++
	if pdn.ConfirmedPGWTEID != 201 || pdn.ConfirmedPGWUserTEID != 302 || !pdn.ConfirmedPGWUser.Equal(net.ParseIP("198.51.100.22")) ||
		pdn.SelectionMode == nil || *pdn.SelectionMode != gtpv2.SelectionModeMS || pdn.APNRestriction == nil || *pdn.APNRestriction != 0 {
		t.Fatalf("lost or aliased gateway metadata: %+v", pdn)
	}
	for _, snap := range []recoveryPDNSnapshot{
		{ConfirmedPGWControl: "192.0.2.21", ConfirmedPGWUserTEID: 302},
		{ConfirmedPGWControl: "224.0.0.1", ConfirmedPGWTEID: 201, ConfirmedPGWUser: "0.0.0.0", ConfirmedPGWUserTEID: 302},
	} {
		got := recoveryPDNFromSnapshot(snap)
		if got.ConfirmedPGWControl != nil || got.ConfirmedPGWUser != nil || got.ConfirmedPGWTEID != 0 || got.ConfirmedPGWUserTEID != 0 {
			t.Fatalf("incomplete endpoint was restored: %+v", got)
		}
	}
}
