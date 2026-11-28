// Modified for the Lodestar Networks distribution of VectorCore MME.

package sms

import (
	"bytes"
	"testing"
)

func TestNASContainerRoundTrip(t *testing.T) {
	b, err := EncodeNASContainer([]byte{9, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeNASContainer(b)
	if err != nil || !bytes.Equal(got, []byte{9, 1, 2}) {
		t.Fatalf("%x %v", got, err)
	}
}

func TestDecodeNASContainerLengths(t *testing.T) {
	max := append([]byte{255}, bytes.Repeat([]byte{0x29}, 255)...)
	cases := []struct {
		name    string
		payload []byte
		valid   bool
	}{
		{"minimum", []byte{1, 0x29}, true},
		{"maximum", max, true},
		{"short", nil, false},
		{"declared-too-large", []byte{2, 0x29}, false},
		{"nonzero-no-payload", []byte{1}, false},
		{"trailing-bytes", []byte{1, 0x29, 0x00}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeNASContainer(tc.payload)
			if (err == nil) != tc.valid {
				t.Fatalf("DecodeNASContainer(%x) err=%v", tc.payload, err)
			}
		})
	}
}
