// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm

import (
	"bytes"
	"testing"
)

func TestAuthResyncFailureDecoder(t *testing.T) {
	auts := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba}
	valid := append([]byte{CauseSynchFailure, 0x30, 14}, auts...)
	for _, cause := range []uint8{CauseMACFailure, CauseNonEPSAuthenticationUnacceptable} {
		got, err := DecodeAuthenticationFailure([]byte{cause})
		if err != nil || got.Cause != cause || got.AUTS != nil {
			t.Fatalf("terminal cause %d failed", cause)
		}
	}
	got, err := DecodeAuthenticationFailure(valid)
	if err != nil || got.Cause != CauseSynchFailure || !bytes.Equal(got.AUTS, auts) {
		t.Fatal("valid AUTS failed")
	}
	saved := got.AUTS[0]
	valid[3] ^= 0xff
	if got.AUTS[0] != saved {
		t.Fatal("decoder retained caller buffer")
	}
	valid[3] ^= 0xff
	bad := [][]byte{nil, {0}, {CauseSynchFailure}, {CauseSynchFailure, 0x30, 14}, {CauseMACFailure, 0x30, 0}, append(append([]byte{}, valid...), 0), append(append([]byte{}, valid...), valid[1:]...)}
	for i := 0; i < len(valid); i++ {
		bad = append(bad, append([]byte{}, valid[:i]...))
	}
	wrong := append([]byte{}, valid...)
	wrong[1] = 0x31
	bad = append(bad, wrong)
	wrong = append([]byte{}, valid...)
	wrong[2] = 13
	bad = append(bad, wrong)
	for i, b := range bad {
		if _, err := DecodeAuthenticationFailure(b); err == nil {
			t.Fatalf("accepted malformed case %d", i)
		}
	}
	for _, n := range []int{0, 1, 3, 17} {
		if _, err := DecodeAuthenticationResponse(append([]byte{byte(n)}, make([]byte, n)...)); err == nil {
			t.Fatalf("accepted RES length %d", n)
		}
	}
	if _, err := DecodeAuthenticationResponse([]byte{4, 1, 2, 3, 4, 5}); err == nil {
		t.Fatal("accepted trailing response")
	}
}
