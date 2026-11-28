// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

func emergencyAttachNASForTest(attachType, requestType uint8) []byte {
	mobileID := emm.EPSMobileIdentityIMSI("001010000000001")
	esmContainer := []byte{esm.PDEPSSessionMgmt, 1, esm.MsgPDNConnectivityRequest, (esm.PDNTypeIPv4 << 4) | requestType}
	body := []byte{0x70 | attachType, byte(len(mobileID))}
	body = append(body, mobileID...)
	body = append(body, 0x01, 0xe0)
	body = append(body, 0x00, byte(len(esmContainer)))
	body = append(body, esmContainer...)
	return append([]byte{emm.PDEPSMobilityMgmt, emm.MsgAttachRequest}, body...)
}

func TestInitialEmergencyAttachAndEmbeddedEmergencyPDNAreRejectedBeforeAuthentication(t *testing.T) {
	tests := []struct {
		name        string
		attachType  uint8
		requestType uint8
		emmCause    uint8
		esmReject   bool
	}{
		{"emergency-attach", emm.AttachTypeEPSEmergency, esm.RequestTypeInitial, emm.CauseNoSuitableCellsInTA, false},
		{"normal-attach-emergency-pdn", emm.AttachTypeEPSOnly, esm.RequestTypeEmergency, emm.CauseESMFailure, true},
		{"normal-attach-handover-emergency-pdn", emm.AttachTypeEPSOnly, esm.RequestTypeHandoverEmergencyBearer, emm.CauseESMFailure, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newTAUTestServer()
			const remoteAddr = "192.0.2.214:36412"
			ch := setupSendCapture(srv, remoteAddr)
			taiValue, err := ies.EncodeTAI(ies.TAI{MCC: "001", MNC: "01", TAC: 1})
			if err != nil {
				t.Fatalf("EncodeTAI: %v", err)
			}
			ecgiValue, err := ies.EncodeECGI(ies.ECGI{MCC: "001", MNC: "01", ECGI: 0x12345})
			if err != nil {
				t.Fatalf("EncodeECGI: %v", err)
			}
			ieList := []pdu.ProtocolIE{
				{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(55)},
				{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(emergencyAttachNASForTest(tt.attachType, tt.requestType))},
				{ID: pdu.IETAI, Criticality: aper.CriticalityReject, Value: taiValue},
				{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: ecgiValue},
				{ID: pdu.IERRCEstablishmentCause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeRRCEstablishmentCause(0)},
			}

			srv.handleInitialUEMessage(remoteAddr, &pdu.PDU{}, ieList)
			select {
			case raw := <-ch:
				nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
				if len(nasPDU) < 3 || nasPDU[0] != emm.PDEPSMobilityMgmt || nasPDU[1] != emm.MsgAttachReject || nasPDU[2] != tt.emmCause {
					t.Fatalf("Attach Reject got %x", nasPDU)
				}
				if tt.esmReject {
					wantSuffix := []byte{0x78, 0x00, 0x04, esm.PDEPSSessionMgmt, 0x01, esm.MsgPDNConnectivityReject, esm.ESMCauseServiceOptionNotSupported}
					if len(nasPDU) != 3+len(wantSuffix) || string(nasPDU[3:]) != string(wantSuffix) {
						t.Fatalf("embedded emergency PDN reject got %x, want suffix %x", nasPDU, wantSuffix)
					}
				} else if len(nasPDU) != 3 {
					t.Fatalf("emergency Attach Reject unexpectedly carried optional IEs: %x", nasPDU)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("no Attach Reject sent")
			}
		})
	}
}
