// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm_test

import (
	"strings"
	"testing"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func TestDecodeAttachRequestRejectsEmptyMobileIdentity(t *testing.T) {
	for _, body := range [][]byte{
		{0x01, 0, 0, 0},
		{0x01, 0, 2, 0xe0, 0x60, 0, 0},
	} {
		t.Run(string([]byte{byte('a' + len(body))}), func(t *testing.T) {
			req, err := emm.DecodeAttachRequest(body)
			if err == nil || req != nil || !strings.Contains(err.Error(), "mobile identity") {
				t.Fatalf("empty mobile identity: request=%v, error=%v", req, err)
			}
		})
	}
}

func TestDecodeAttachRequestRejectsTruncatedMobileIdentity(t *testing.T) {
	for n := 3; n <= 255; n++ {
		if req, err := emm.DecodeAttachRequest([]byte{0x01, byte(n), 0x01, 0x21}); err == nil || req != nil {
			t.Fatalf("declared length %d accepted truncated mobile identity", n)
		}
	}
}
