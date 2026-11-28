// Modified for the Lodestar Networks distribution of VectorCore MME.

package s6a

import (
	"testing"

	"github.com/vectorcore/mme/internal/config"
	smsservice "github.com/vectorcore/mme/internal/sms"
)

func TestMOSessionIDPreservesOpaqueReplayIdentity(t *testing.T) {
	h := &Handlers{diameterCfg: config.DiameterConfig{OriginHost: "mme.localdomain"}}
	req := &smsservice.MORequest{IMSI: "001030000954044", TransactionID: "0123456789abcdef"}
	want := "mme.localdomain;nas-mo;0123456789abcdef"
	if first, second := h.moSessionID(req), h.moSessionID(req); first != want || second != want {
		t.Fatalf("replay session IDs=%q,%q", first, second)
	}
	req.TransactionID = ""
	if first, second := h.moSessionID(req), h.moSessionID(req); first == second {
		t.Fatal("legacy requests lost unique session IDs")
	}
}
