// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestAuthResponseRejectsUnusableSecurityBeforeSMC(t *testing.T) {
	for _, tc := range []struct {
		name              string
		capability        []byte
		integrity, cipher []string
	}{
		{"null only UE", []byte{0xe0, 0x80}, []string{"EIA2", "EIA1"}, []string{"EEA2", "EEA1", "EEA0"}},
		{"no common integrity", []byte{0xe0, 0x10}, []string{"EIA2", "EIA1"}, []string{"EEA2", "EEA1", "EEA0"}},
		{"empty capability", nil, []string{"EIA2", "EIA1"}, []string{"EEA0"}},
		{"short capability", []byte{0xe0}, []string{"EIA2", "EIA1"}, []string{"EEA0"}},
		{"no common cipher", []byte{0x10, 0x60}, []string{"EIA2", "EIA1"}, []string{"EEA2", "EEA1", "EEA0"}},
		{"unsafe bypassed null policy", []byte{0xe0, 0xe0}, []string{"EIA0", "EIA2"}, []string{"EEA0"}},
		{"bypassed empty policy", []byte{0xe0, 0xe0}, nil, []string{"EEA0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.secCfg = config.SecurityConfig{IntegrityAlgorithms: tc.integrity, CipheringAlgorithms: tc.cipher}
			const remote = "192.0.2.10:36412"
			ch := setupSendCapture(srv, remote)
			ue := allocateTestUE(srv, remote, 0, false)
			markConnectedS1BindingForTest(ue)
			xres := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			ue.Lock()
			ue.ENBS1APID = 1
			ue.AttachStep = uecontext.AttachStepWaitingAuthResp
			ue.XRES = append([]byte(nil), xres...)
			ue.KASME = bytes.Repeat([]byte{0x33}, 32)
			ue.UENetworkCapability = tc.capability
			id := ue.MMEUES1APID
			ue.Unlock()
			if err := srv.processAuthResponse(ue, append([]byte{byte(len(xres))}, xres...), srv.log); err != nil {
				t.Fatal(err)
			}
			got := decodeNASPDUFromPDU(t, readCapturedPDU(t, ch))
			want := emm.EncodeAttachReject(emm.CauseUESecurityCapabMismatch)
			if !bytes.Equal(got, want) {
				t.Fatalf("got NAS %x, want capability Attach Reject %x", got, want)
			}
			ue.Lock()
			step := ue.AttachStep
			keys := len(ue.KNASint) + len(ue.KNASenc)
			count := ue.DLNASCount
			ue.Unlock()
			if step == uecontext.AttachStepWaitingSMCCplt || keys != 0 || count != 0 {
				t.Fatalf("security context created on rejection: step=%v key bytes=%d count=%d", step, keys, count)
			}
			if _, exists := srv.ueManager.GetByMMEID(id); exists {
				t.Fatal("rejected UE context remains owned")
			}
			select {
			case extra := <-ch:
				t.Fatalf("unexpected PDU after rejection: %x", extra)
			default:
			}
		})
	}
}

func TestAuthResponseNonNullIntegrityPreferenceAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		cap  []byte
		want uint8
	}{
		{"prefer AES", []byte{0x80, 0x60}, security.AlgIDEIA2},
		{"SNOW fallback", []byte{0x80, 0x40}, security.AlgIDEIA1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.secCfg = config.SecurityConfig{IntegrityAlgorithms: []string{"EIA2", "EIA1"}, CipheringAlgorithms: []string{"EEA0"}}
			const remote = "192.0.2.10:36412"
			ch := setupSendCapture(srv, remote)
			ue := allocateTestUE(srv, remote, 0, false)
			markConnectedS1BindingForTest(ue)
			xres := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			kasme := bytes.Repeat([]byte{0x34}, 32)
			ue.Lock()
			ue.ENBS1APID = 1
			ue.AttachStep = uecontext.AttachStepWaitingAuthResp
			ue.XRES = xres
			ue.KASME = kasme
			ue.UENetworkCapability = tc.cap
			ue.Unlock()
			if err := srv.processAuthResponse(ue, append([]byte{8}, xres...), srv.log); err != nil {
				t.Fatal(err)
			}
			got := decodeNASPDUFromPDU(t, readCapturedPDU(t, ch))
			if len(got) < 9 || got[7] != emm.MsgSecurityModeCommand || got[8]&0x0f != tc.want {
				t.Fatalf("unexpected selected SMC: %x", got)
			}
			key, _, err := security.DeriveNASKeys(kasme, tc.want, security.AlgIDEEA0)
			if err != nil {
				t.Fatal(err)
			}
			mac, err := security.ComputeNASMAC(tc.want, key, 0, 0, 1, got[5:])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[1:5], mac) {
				t.Fatalf("invalid non-null SMC integrity: got %x, want %x", got[1:5], mac)
			}
		})
	}
}
