// Modified for the Lodestar Networks distribution of VectorCore MME.

package security_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/vectorcore/mme/internal/nas/security"
)

// These public synthetic vectors were calculated independently with Python
// HMAC-SHA256 and OpenSSL using TS 33.401 Annex A.4: S = 0x12 || SYNC || 0x0020.
// KASME is 00..1f and the initial KeNB is 20..3f. The fixed expected outputs
// deliberately do not use the implementation under test to derive expectations.
func TestDeriveNH33_401KnownAnswerChain(t *testing.T) {
	kasme := make([]byte, 32)
	syncInput := make([]byte, 32)
	for i := range kasme {
		kasme[i] = byte(i)
		syncInput[i] = byte(i + 32)
	}
	for _, hop := range []struct {
		name string
		want string
	}{
		{"initial_NH_NCC1", "67a1bb96da30f88baee6a6e170ac43cd35a23b5f42eddcf70b54858915f7dabc"},
		{"first_PathSwitch_NH_NCC2", "baa407183b3d6171bbffb11275c6899e06f52880d566bad511701770741fdd95"},
		{"second_PathSwitch_NH_NCC3", "f49aafc3b22c9460f0ee1452dd1ca7e0ae8c4276809321e7b2825491dc76fbc8"},
	} {
		want, err := hex.DecodeString(hop.want)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(hop.name, func(t *testing.T) {
			got, err := security.DeriveNH(kasme, syncInput)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("NH differs from TS 33.401 Annex A.4 synthetic vector: got %x, want %x", got, want)
			}
		})
		// Use the independently calculated previous NH to test each hop even
		// if an earlier derivation failed.
		syncInput = want
	}
}
