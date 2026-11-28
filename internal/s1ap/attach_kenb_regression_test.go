// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/uecontext"
)

type attachKeNBS13Client struct {
	NoopS6aClient
	equipmentChecks int
}

func (*attachKeNBS13Client) S13Enabled() bool { return true }
func (c *attachKeNBS13Client) SendEquipmentCheck(string, string, uint32) error {
	c.equipmentChecks++
	return nil
}

// Real integrity protection ensures COUNT publication follows the production
// processNAS path, rather than assigning the Identity Response COUNT directly.
func attachKeNBUplink(t *testing.T, plain, key []byte, count uint32, header uint8) []byte {
	t.Helper()
	input := append([]byte{byte(count)}, plain...)
	mac, err := security.ComputeNASMAC(security.AlgIDEIA2, key, count, 0, 0, input)
	if err != nil {
		t.Fatal(err)
	}
	pdu := []byte{header<<4 | emm.PDEPSMobilityMgmt}
	pdu = append(pdu, mac...)
	return append(pdu, input...)
}

func TestAttachKeNBUsesSMCCompleteCountAcrossEquipmentIdentity(t *testing.T) {
	for _, smcHasIMEISV := range []bool{true, false} {
		name := "IMEISV_in_SMC"
		if !smcHasIMEISV {
			name = "separate_protected_IdentityResponse"
		}
		t.Run(name, func(t *testing.T) {
			srv := newTAUTestServer()
			checker := &attachKeNBS13Client{}
			srv.s6a = checker
			const remote = "192.0.2.44:36412"
			ch := setupSendCapture(srv, remote)
			ue := allocateTestUE(srv, remote, 0, false)
			markConnectedS1BindingForTest(ue)
			kasme := bytes.Repeat([]byte{0x44}, 32)
			knasInt, knasEnc, err := security.DeriveNASKeys(kasme, security.AlgIDEIA2, security.AlgIDEEA0)
			if err != nil {
				t.Fatal(err)
			}
			ue.Lock()
			ue.IMSI = "001010000000044"
			ue.ENBS1APID = 44
			ue.KASME, ue.KNASint, ue.KNASenc = kasme, knasInt, knasEnc
			ue.IntAlg, ue.EncAlg = security.AlgIDEIA2, security.AlgIDEEA0
			ue.UENetworkCapability = []byte{0xf0, 0x70}
			ue.AttachStep = uecontext.AttachStepWaitingSMCCplt
			ue.UEAMBRDown, ue.UEAMBRUp = 100000000, 100000000
			ue.Unlock()

			// Synthetic IMEISV 4901542032375186, standard Mobile Identity BCD.
			identity := []byte{0x43, 0x09, 0x51, 0x24, 0x30, 0x32, 0x57, 0x81, 0xf6}
			smc := []byte{emm.PDEPSMobilityMgmt, emm.MsgSecurityModeComplete}
			if smcHasIMEISV {
				smc = append(smc, 0x23, byte(len(identity)))
				smc = append(smc, identity...)
			}
			if err := srv.processNAS(ue, attachKeNBUplink(t, smc, knasInt, 0, emm.SecurityHeaderNewEPSSecurityCtx)); err != nil {
				t.Fatalf("SMC Complete: %v", err)
			}
			if !smcHasIMEISV {
				readCapturedPDU(t, ch) // protected IMEISV Identity Request
				response := []byte{emm.PDEPSMobilityMgmt, emm.MsgIdentityResponse, byte(len(identity))}
				response = append(response, identity...)
				if err := srv.processNAS(ue, attachKeNBUplink(t, response, knasInt, 1, emm.SecurityHeaderIntegrityProtected)); err != nil {
					t.Fatalf("Identity Response: %v", err)
				}
			}
			if checker.equipmentChecks != 1 {
				t.Fatalf("equipment checks = %d, want 1", checker.equipmentChecks)
			}

			if err := srv.SendInitialContextSetupWithBearers(ue.MMEUES1APID, nil, []BearerInfo{{
				EBI: 5, QCI: 9, ARPPriority: 8, SGWU_TEID: 0x44,
				SGWU_IP: net.ParseIP("192.0.2.45").To4(),
			}}); err != nil {
				t.Fatalf("Initial Context Setup: %v", err)
			}
			got := decodeICSSecurityKeyBytes(t, <-ch)
			want, err := security.DeriveKeNB(kasme, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("ICS KeNB does not use SMC Complete UL COUNT=0: selected COUNT=%d, current COUNT=%d", ue.KeNBULCount, ue.ULNASCount)
			}
		})
	}
}
