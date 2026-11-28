// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestPostRestartContextMissRejectsBeforeS1ReleaseAndRequiresFreshInitialUE(t *testing.T) {
	unknownGUTI := &emm.GUTI{
		PLMN:  [3]byte{0x00, 0xf1, 0x10},
		MMEGI: 1,
		MMEC:  1,
		MTMSI: 0xdecafbad,
	}
	plainTAU := buildPlainTAUNASPDU(emm.EPSUpdateTypeTA, unknownGUTI)
	esrBody := append([]byte{0x70 | emm.ServiceTypeMobileTerminatingCSFallback}, unknownGUTI.Encode()...)
	plainESR := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, esrBody...)

	for _, tc := range []struct {
		name       string
		nasPDU     []byte
		stmsi      []byte
		wantReject []byte
	}{
		{
			name:       "service-request",
			nasPDU:     buildSRPDU(1),
			stmsi:      []byte{0x00, 0x40, 0xde, 0xca, 0xfb, 0xad},
			wantReject: emm.EncodeServiceReject(emm.CauseImplicitlyDetached),
		},
		{
			name:       "idle-tau",
			nasPDU:     minimalIntegrityOnlyPDU(make([]byte, 16), security.AlgIDEIA0, 1, plainTAU),
			wantReject: emm.EncodeTAUReject(emm.CauseImplicitlyDetached),
		},
		{
			name:       "integrity-only-extended-service-request",
			nasPDU:     minimalIntegrityOnlyPDU(make([]byte, 16), security.AlgIDEIA0, 1, plainESR),
			wantReject: emm.EncodeServiceReject(emm.CauseImplicitlyDetached),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			s11 := &mockS11{}
			srv.s11 = s11
			s6a := &minimalAttachS6a{}
			srv.s6a = s6a
			const remoteAddr = "192.0.2.41:36412"
			ch := setupSendCapture(srv, remoteAddr)
			const oldENBUEID uint32 = 410

			srv.handleMessage(remoteAddr, minimalInitialUEMessage(t, oldENBUEID, tc.nasPDU, tc.stmsi))

			first := readCapturedPDU(t, ch)
			if first.ProcedureCode != pdu.ProcDownlinkNASTransport {
				t.Fatalf("first procedure = %d, want DownlinkNASTransport", first.ProcedureCode)
			}
			if got := decodeNASPDUFromPDU(t, first); !bytes.Equal(got, tc.wantReject) {
				t.Fatalf("first NAS = %x, want cause-10 reject %x", got, tc.wantReject)
			}

			second := readCapturedPDU(t, ch)
			if second.ProcedureCode != pdu.ProcUEContextRelease {
				t.Fatalf("second procedure = %d, want UEContextRelease", second.ProcedureCode)
			}
			oldMMEUEID := assertMinimalNormalNASRelease(t, second, oldENBUEID)
			if _, ok := srv.ueManager.GetByMMEID(oldMMEUEID); ok || srv.ueManager.Count() != 0 {
				t.Fatalf("temporary context survived cause-10 release: mme-id=%d count=%d", oldMMEUEID, srv.ueManager.Count())
			}
			if len(s11.dsrCalls) != 0 {
				t.Fatalf("context miss sent %d stale S11 Delete Session requests", len(s11.dsrCalls))
			}

			// An Attach raced onto the just-rejected S1 route must not revive the
			// removed temporary context or begin authentication.
			staleAttach := buildAttachRequestWithGUTIForS1APTest()
			srv.handleMessage(remoteAddr, minimalUplinkNASMessage(t, oldMMEUEID, oldENBUEID, staleAttach))
			if srv.ueManager.Count() != 0 || s6a.airCalls != 0 {
				t.Fatalf("Attach on released route progressed: contexts=%d AIR=%d", srv.ueManager.Count(), s6a.airCalls)
			}
			drainMinimalCapture(ch)

			// The UE-mandated reattach works on a genuinely fresh InitialUE route.
			const freshENBUEID uint32 = 411
			srv.handleMessage(remoteAddr, minimalInitialUEMessage(t, freshENBUEID, staleAttach, nil))
			fresh := readCapturedPDU(t, ch)
			if fresh.ProcedureCode != pdu.ProcDownlinkNASTransport {
				t.Fatalf("fresh InitialUE first response = %d, want DownlinkNASTransport", fresh.ProcedureCode)
			}
			if got := decodeNASPDUFromPDU(t, fresh); !bytes.Equal(got, emm.EncodeIdentityRequest(emm.IdentityTypeIMSI)) {
				t.Fatalf("fresh InitialUE NAS = %x, want IMSI Identity Request", got)
			}
			if srv.ueManager.Count() != 1 {
				t.Fatalf("fresh InitialUE contexts = %d, want 1", srv.ueManager.Count())
			}
		})
	}
}

func TestInitialUEExtendedServiceRequestLiveOwnerRequiresNativeFreshVerifiedNAS(t *testing.T) {
	const remoteAddr = "192.0.2.42:36412"
	key := bytes.Repeat([]byte{0x5a}, 16)

	for _, tc := range []struct {
		name         string
		bodyKSI      uint8
		tsc          uint8
		count        uint32
		corruptMAC   bool
		ciphered     bool
		plain        bool
		allowCause10 bool
		wantResume   bool
	}{
		{name: "valid-native-fresh", bodyKSI: 3, count: 11, wantResume: true},
		{name: "bad-mac", bodyKSI: 3, count: 11, corruptMAC: true},
		{name: "replayed-count-with-valid-mac", bodyKSI: 3, count: 10},
		{name: "mapped-tsc-with-valid-mac", bodyKSI: 3, tsc: 1, count: 11},
		{name: "wrong-ksi-with-valid-mac", bodyKSI: 4, count: 11},
		{name: "ciphered-initialue-is-not-parsed", bodyKSI: 3, count: 11, ciphered: true},
		{name: "plain-live-owner-is-not-trusted", bodyKSI: 3, plain: true, allowCause10: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			ch := setupSendCapture(srv, remoteAddr)
			realUE, _, _ := makeRegisteredIdleUE(srv, remoteAddr)
			realUE.Lock()
			realUE.IntAlg = security.AlgIDEIA2
			realUE.EncAlg = security.AlgIDEEA0
			realUE.KNASint = append([]byte(nil), key...)
			realUE.KNASenc = make([]byte, 16)
			realUE.NASKSI = 3
			realUE.ULNASCount = security.NASCount(10)
			guti := realUE.GUTI
			realUE.Unlock()

			firstOctet := tc.tsc<<7 | tc.bodyKSI<<4 | emm.ServiceTypeMobileTerminatingCSFallback
			body := append([]byte{firstOctet}, guti.Encode()...)
			plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, body...)
			protected := append([]byte(nil), plain...)
			if !tc.plain {
				protected = minimalIntegrityOnlyPDU(key, security.AlgIDEIA2, tc.count, plain)
			}
			if tc.corruptMAC {
				protected[1] ^= 0x80
			}
			if tc.ciphered {
				protected[0] = byte(emm.SecurityHeaderIntegrityAndCipher<<4) | emm.PDEPSMobilityMgmt
			}

			srv.handleMessage(remoteAddr, minimalInitialUEMessage(t, 420, protected, nil))

			realUE.Lock()
			gotCount := uint32(realUE.ULNASCount)
			gotStep := realUE.AttachStep
			gotState := realUE.EMMState
			gotENBUEID := realUE.ENBS1APID
			realUE.Unlock()
			if tc.wantResume {
				msg := readCapturedPDU(t, ch)
				if msg.ProcedureCode != pdu.ProcInitialContextSetup {
					t.Fatalf("valid ESR response = %d, want InitialContextSetup", msg.ProcedureCode)
				}
				if gotCount != tc.count || gotStep != uecontext.AttachStepWaitingICSRespSR || gotENBUEID != 420 {
					t.Fatalf("valid ESR state count=%d step=%d enb=%d", gotCount, gotStep, gotENBUEID)
				}
				return
			}

			select {
			case raw := <-ch:
				if !tc.allowCause10 {
					t.Fatalf("unverified ESR produced downlink %x", raw)
				}
				msg, err := pdu.Decode(raw)
				if err != nil || msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
					t.Fatalf("plain ESR response = %x err=%v, want optional plain cause-10 reject", raw, err)
				}
				if got := decodeNASPDUFromPDU(t, msg); !bytes.Equal(got, emm.EncodeServiceReject(emm.CauseImplicitlyDetached)) {
					t.Fatalf("plain ESR NAS = %x, want cause-10 reject", got)
				}
			case <-time.After(20 * time.Millisecond):
			}
			if gotCount != 10 || gotStep != uecontext.AttachStepNone || gotState != emm.StateRegistered {
				t.Fatalf("unverified ESR mutated owner: count=%d step=%d state=%s", gotCount, gotStep, gotState)
			}
			if _, ok := srv.ueManager.GetByMMEID(realUE.MMEUES1APID); !ok || srv.ueManager.Count() != 1 {
				t.Fatalf("unverified ESR removed/multiplied owner: contexts=%d", srv.ueManager.Count())
			}
		})
	}
}

func TestInitialUEExtendedServiceRequestRevalidatesSecurityAndOwnershipBeforeCommit(t *testing.T) {
	const remoteAddr = "192.0.2.43:36412"
	key := bytes.Repeat([]byte{0x5b}, 16)
	for _, tc := range []struct {
		name       string
		mutate     func(*Server, *uecontext.Context)
		ownerAlive bool
	}{
		{
			name: "algorithms-change",
			mutate: func(_ *Server, ue *uecontext.Context) {
				ue.Lock()
				ue.IntAlg = security.AlgIDEIA1
				ue.EncAlg = security.AlgIDEEA1
				ue.Unlock()
			},
			ownerAlive: true,
		},
		{
			name: "keys-change",
			mutate: func(_ *Server, ue *uecontext.Context) {
				ue.Lock()
				ue.KNASint = bytes.Repeat([]byte{0xa1}, 16)
				ue.KNASenc = bytes.Repeat([]byte{0xa2}, 16)
				ue.Unlock()
			},
			ownerAlive: true,
		},
		{
			name: "primary-owner-removed",
			mutate: func(srv *Server, ue *uecontext.Context) {
				srv.ueManager.Remove(ue)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			ch := setupSendCapture(srv, remoteAddr)
			realUE, _, _ := makeRegisteredIdleUE(srv, remoteAddr)
			realUE.Lock()
			realUE.IntAlg = security.AlgIDEIA2
			realUE.EncAlg = security.AlgIDEEA0
			realUE.KNASint = append([]byte(nil), key...)
			realUE.KNASenc = make([]byte, 16)
			realUE.NASKSI = 3
			realUE.ULNASCount = security.NASCount(10)
			guti := realUE.GUTI
			imsi := realUE.IMSI
			realUE.Unlock()

			srv.postInitialESRVerification = func() { tc.mutate(srv, realUE) }
			body := append([]byte{3<<4 | emm.ServiceTypeMobileTerminatingCSFallback}, guti.Encode()...)
			plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, body...)
			protected := minimalIntegrityOnlyPDU(key, security.AlgIDEIA2, 11, plain)
			srv.handleMessage(remoteAddr, minimalInitialUEMessage(t, 430, protected, nil))

			select {
			case raw := <-ch:
				t.Fatalf("changed ESR context produced downlink %x", raw)
			case <-time.After(20 * time.Millisecond):
			}
			realUE.Lock()
			gotCount := uint32(realUE.ULNASCount)
			gotStep := realUE.AttachStep
			gotState := realUE.EMMState
			realUE.Unlock()
			if gotCount != 10 || gotStep != uecontext.AttachStepNone || gotState != emm.StateRegistered {
				t.Fatalf("changed ESR context committed/resumed: count=%d step=%d state=%s", gotCount, gotStep, gotState)
			}
			owner, byIMSI := srv.ueManager.GetByIMSI(imsi)
			if tc.ownerAlive {
				if !byIMSI || owner != realUE || srv.ueManager.Count() != 1 {
					t.Fatalf("unchanged owner registration lost/replaced: owner=%p want=%p ok=%v count=%d", owner, realUE, byIMSI, srv.ueManager.Count())
				}
			} else if byIMSI || srv.ueManager.Count() != 0 {
				t.Fatalf("removed owner was reinserted: owner=%p ok=%v count=%d", owner, byIMSI, srv.ueManager.Count())
			}
		})
	}
}

func minimalIntegrityOnlyPDU(key []byte, intAlg uint8, count uint32, plain []byte) []byte {
	seq := byte(count)
	mac, err := security.ComputeNASMAC(intAlg, key, count, 0, 0, append([]byte{seq}, plain...))
	if err != nil {
		panic(err)
	}
	out := []byte{byte(emm.SecurityHeaderIntegrityProtected<<4) | emm.PDEPSMobilityMgmt}
	out = append(out, mac...)
	out = append(out, seq)
	return append(out, plain...)
}

// buildVerifiedInitialUEESRForTest upgrades legacy live-owner ESR fixtures to
// the security properties required on the InitialUE path. It does not advance
// UL COUNT; the production verifier commits the strictly newer count.
func buildVerifiedInitialUEESRForTest(t *testing.T, ue *uecontext.Context, body []byte) ([]byte, []byte) {
	t.Helper()
	if len(body) == 0 {
		t.Fatal("empty Extended Service Request body")
	}
	const ksi uint8 = 3
	key := bytes.Repeat([]byte{0x6d}, 16)
	body = append([]byte(nil), body...)
	body[0] = body[0]&0x0f | ksi<<4
	ue.Lock()
	ue.IntAlg = security.AlgIDEIA2
	ue.EncAlg = security.AlgIDEEA0
	ue.KNASint = append([]byte(nil), key...)
	ue.KNASenc = make([]byte, 16)
	ue.NASKSI = ksi
	count := uint32(ue.ULNASCount) + 1
	ue.Unlock()
	plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, body...)
	return body, minimalIntegrityOnlyPDU(key, security.AlgIDEIA2, count, plain)
}

func minimalInitialUEMessage(t *testing.T, enbUEID uint32, nasPDU, stmsi []byte) []byte {
	t.Helper()
	tai, err := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 1})
	if err != nil {
		t.Fatal(err)
	}
	ecgi, err := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: 0x12345})
	if err != nil {
		t.Fatal(err)
	}
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
		{ID: pdu.IETAI, Criticality: aper.CriticalityReject, Value: tai},
		{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: ecgi},
		{ID: pdu.IERRCEstablishmentCause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeRRCEstablishmentCause(3)},
	}
	if len(stmsi) > 0 {
		ieList = append(ieList, pdu.ProtocolIE{ID: pdu.IESTMSI, Criticality: aper.CriticalityReject, Value: stmsi})
	}
	return pdu.BuildInitiatingMessage(pdu.ProcInitialUEMessage, aper.CriticalityIgnore, ieList)
}

func minimalUplinkNASMessage(t *testing.T, mmeUEID, enbUEID uint32, nasPDU []byte) []byte {
	t.Helper()
	tai, err := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 1})
	if err != nil {
		t.Fatal(err)
	}
	ecgi, err := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: 0x12345})
	if err != nil {
		t.Fatal(err)
	}
	return pdu.BuildInitiatingMessage(pdu.ProcUplinkNASTransport, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
		{ID: pdu.IETAI, Criticality: aper.CriticalityIgnore, Value: tai},
		{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: ecgi},
	})
}

func assertMinimalNormalNASRelease(t *testing.T, msg *pdu.PDU, wantENBUEID uint32) uint32 {
	t.Helper()
	ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("decode release IEs: %v", err)
	}
	var mmeUEID uint32
	var sawIDs, sawCause bool
	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEUES1APIDs:
			mme, enb, err := ies.DecodeUES1APIDPair(ie.Value)
			if err != nil {
				t.Fatalf("decode release UE IDs: %v", err)
			}
			if enb != wantENBUEID {
				t.Fatalf("release eNB UE ID = %d, want %d", enb, wantENBUEID)
			}
			mmeUEID, sawIDs = mme, true
		case pdu.IECause:
			group, cause, err := ies.DecodeCause(ie.Value)
			if err != nil {
				t.Fatalf("decode release cause: %v", err)
			}
			if group != ies.CauseGroupNAS || cause != 0 {
				t.Fatalf("release cause = group %d/cause %d, want NAS/normal-release", group, cause)
			}
			sawCause = true
		}
	}
	if !sawIDs || !sawCause {
		t.Fatalf("release missing IDs/cause: ids=%v cause=%v", sawIDs, sawCause)
	}
	return mmeUEID
}

func drainMinimalCapture(ch <-chan []byte) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}
