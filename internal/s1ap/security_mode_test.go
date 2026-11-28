// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"testing"

	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

type minimalAttachS6a struct {
	airCalls int
	airIMSI  string
	airMMEID uint32
}

func (s *minimalAttachS6a) SendAIR(imsi string, _ [3]byte, mmeUEID uint32) error {
	s.airCalls++
	s.airIMSI = imsi
	s.airMMEID = mmeUEID
	return nil
}

func (*minimalAttachS6a) SendULR(string, [3]byte, uint32) error { return nil }
func (*minimalAttachS6a) SendPUR(string) error                  { return nil }
func (*minimalAttachS6a) AbortSLgPositioning(uint32)            {}

func decodeNASPDUFromPDU(t *testing.T, msg *pdu.PDU) []byte {
	t.Helper()
	container, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("DecodeProcedureIEContainer: %v", err)
	}
	for _, ie := range container {
		if ie.ID != pdu.IENAS_PDU {
			continue
		}
		nasPDU, err := ies.DecodeNASPDU(ie.Value)
		if err != nil {
			t.Fatalf("DecodeNASPDU: %v", err)
		}
		return nasPDU
	}
	t.Fatal("missing NAS-PDU IE")
	return nil
}

func mustHexForS1AP(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func minLen(a, b int) int {
	if a < b {
		return a
	}
	return b
}
