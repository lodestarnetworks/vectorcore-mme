// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

func TestPilotIMSExplicitIPv6RANAndRecovery(t *testing.T) {
	for _, family := range []uint8{gtpv2.PDNTypeIPv6, gtpv2.PDNTypeIPv4v6} {
		h := newIPv6IntegrationAttach(t, "internet", "ims", gtpv2.PDNTypeIPv4v6)
		h.respond(t, 0, gtpv2.PDNTypeIPv4v6, gtpv2.CauseRequestAccepted)
		assertIPv6IntegrationNAS(t, h.initialNAS(t), gtpv2.PDNTypeIPv4v6, 0, 9)
		h.registered(t)
		h.srv.nasCfg.IMSIPv6PolicyFile = writeIMSGate(t, `{"version":1,"mode":"hss"}`)
		h.ue.Lock()
		profile := h.ue.SubscriberAPNConfigs["ims"]
		profile.PDNType, profile.PDNTypePolicy = family, family-1
		h.ue.SubscriberAPNConfigs["ims"] = profile
		h.ue.Unlock()
		pco := []byte{0x80, 0, 1, 0}
		request := []byte{0x02, 0x02, esm.MsgPDNConnectivityRequest, family<<4 | 1, 0x28, 4, 3, 'i', 'm', 's', 0x27, 4}
		if err := h.srv.processESM(h.ue, &nas.DecodeResult{Plain: append(request, pco...)}, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		if len(h.s11.csrCalls) != 2 {
			t.Fatal("missing normal S11 IMS request")
		}
		csr := &h.s11.csrCalls[1]
		if csr.PDNType != family || csr.BearerQCI != 5 || !bytes.Equal(csr.PCO, pco) {
			t.Fatal("wrong family, QCI or P-CSCF request in S11")
		}
		pcscf := net.ParseIP("2001:db8:100::102").To16()
		answerPCO := append([]byte{0x80, 0, 1, 16}, pcscf...)
		resp := &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRequestAccepted, PDNType: family, EBI: csr.DefaultEBI,
			SGWC_TEID: 0x1001, SGWC_IP: net.ParseIP("192.0.2.1").To4(), SGWU_TEID: 0x2011, SGWU_IP: net.ParseIP("192.0.2.2").To4(),
			UEIPv6: net.ParseIP("2001:db8:100::101"), IPv6PrefixLength: 64, PCO: answerPCO}
		if family == gtpv2.PDNTypeIPv4v6 {
			resp.UEIPv4 = net.ParseIP("198.51.100.137").To4()
		}
		h.srv.HandleCSRResult(h.ue.MMEUES1APID, csr.CorrelationID, decorateCreateSessionResponseForTest(csr, 2, resp), nil)
		decoded, err := esm.DecodeActivateDefaultEPSBearerContextRequest(h.secondaryNAS(t))
		if err != nil || decoded.PDNType != family || !bytes.Equal(decoded.PCO, answerPCO) ||
			!bytes.Equal(decoded.IPv6InterfaceIdentifier, resp.UEIPv6[8:]) || !decoded.IPv4.Equal(resp.UEIPv4) || decoded.QCI != 5 || decoded.APN != "IMS.mnc001.mcc001.gprs" {
			t.Fatalf("wrong S1 E-RAB/NAS PAA or P-CSCF: %+v err=%v", decoded, err)
		}
		h.ue.Lock()
		ims := h.ue.PDNs["ims"]
		if ims == nil || !ims.IMSIPv6Allowed || voiceBearerRequiresIPv4ForPDN(ims, 1) || !voiceBearerRequiresIPv4ForPDN(ims, 2) {
			h.ue.Unlock()
			t.Fatal("incorrect IMS voice ownership after S1")
		}
		h.ue.GUTI = &emm.GUTI{PLMN: [3]byte{0x00, 0xf1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 988}
		h.ue.Unlock()
		rec, snap := h.srv.buildRecoveryRecordsLocked(h.ue, models.RecoveryStateDisconnected, "S1_RELEASED")
		pdns := recoveryPDNsFromRecord(snap)
		if len(pdns) != 2 || pdns[0].APN != "internet" || !recoverableIMSIPv6(pdns[1]) {
			t.Fatalf("lost previously admitted IMS during snapshot recovery: %+v", pdns)
		}
		pdns[1].IMSIPv6Allowed = false
		if recoverableIMSIPv6(pdns[1]) {
			t.Fatal("legacy snapshot inferred IMS admission")
		}
		restarted := newLoaderTestServer()
		restarted.store = fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{*snap}}
		restored, ok := restarted.recoverUEFromStore(rec.CurrentGUTI)
		if !ok || restored == nil {
			t.Fatal("MME refused the saved healthy secondary IMS association")
		}
		restored.Lock()
		recoveredIMS := restored.PDNs["ims"]
		ok = len(restored.PDNs) == 2 && restored.APN == "internet" && recoveredIMS != nil && recoverableIMSIPv6(recoveredIMS) &&
			!voiceBearerRequiresIPv4ForPDN(recoveredIMS, 1) && recoveredIMS.SGWU_TEID == 0
		restored.StopAllTimers()
		restored.Unlock()
		if !ok {
			t.Fatal("recovery changed the IMS family or revived old radio tunnels")
		}
		t.Logf("S1 internet IPv4v6 and secondary IMS family %d: E-RAB QCI5 and UE IID ::2 with returned IPv6 P-CSCF; recovered only previously authorized secondary PDN", family)
	}
}

func TestPilotIMSIPv6RejectsOtherSubscriptionsAndPeers(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.nasCfg.IMSIPv6PolicyFile = writeIMSGate(t, `{"version":1,"mode":"cohort","imsis":["001010000000214"]}`)
	pco := []byte{0x80, 0, 1, 0}
	for _, row := range []struct {
		imsi, apn               string
		roaming                 bool
		qci, policy, configured uint8
		pco                     []byte
	}{
		{syntheticIMSTwo, "ims", false, 5, 1, 2, pco}, {syntheticIMSOne, "ims", true, 5, 1, 2, pco},
		{syntheticIMSOne, "ims", false, 5, 2, 3, pco}, {syntheticIMSOne, "ims", false, 5, 1, 2, nil},
		{syntheticIMSOne, "ims.invalid", false, 5, 1, 2, pco}, {syntheticIMSOne, "ims", false, 2, 1, 2, pco},
	} {
		got, _, reject := srv.selectServicePDNTypeForSubscriber(row.imsi, row.apn, row.roaming, row.qci, row.policy, row.configured, esm.PDNTypeIPv6, row.pco)
		if got != 0 || reject == 0 {
			t.Fatal("out-of-profile IMS reached single-stack policy")
		}
	}
	pdn := &uecontext.PDNContext{APN: "ims", QCI: 5, PDNType: gtpv2.PDNTypeIPv6, IMSIPv6Allowed: true}
	_, err := assignedPendingPDNAddress(pdn, &gtpv2.CreateSessionResponse{PDNType: gtpv2.PDNTypeIPv4, UEIPv4: net.ParseIP("192.0.2.25")})
	if err == nil {
		t.Fatal("wrong granted family accepted")
	}
}
