// Modified for the Lodestar Networks distribution of VectorCore MME.

package sls

import (
	"testing"
)

func TestConvertLocationEstimateToGADRejectsUnsupportedShape(t *testing.T) {
	// Root CHOICE index 0 (plain "point", no uncertainty): ext=0, idx bits
	// 000, which this converter must reject rather than silently misparse.
	raw := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := ConvertLocationEstimateToGAD(raw); err != ErrUnsupportedGeographicalArea {
		t.Fatalf("got %v, want ErrUnsupportedGeographicalArea", err)
	}
}
