// Modified for the Lodestar Networks distribution of VectorCore MME.

package ies

import (
	"fmt"

	"github.com/vectorcore/mme/internal/asn1/aper"
)

// DecodeTargetENBID reads the intra-LTE arm of the TargetID CHOICE in
// TS 36.413. The CHOICE and nested TargeteNB-ID headers share a byte with
// the Global-ENB-ID header. The selected TAI can have a different PLMN.
func DecodeTargetENBID(value []byte) (GlobalENBID, TAI, error) {
	r := &sonTransferReader{BitReader: aper.NewBitReader(value), handoverTarget: true}
	if r.bit() != 0 || r.number(0, 2) != 0 {
		return GlobalENBID{}, TAI{}, fmt.Errorf("ies: TargetID does not identify an LTE eNB")
	}
	target := r.endpoint(true)
	if err := r.finish(); err != nil {
		return GlobalENBID{}, TAI{}, fmt.Errorf("ies: TargetID: %w", err)
	}
	return target.GlobalID, target.TAI, nil
}
