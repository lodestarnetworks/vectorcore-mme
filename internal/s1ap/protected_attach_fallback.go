// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
)

// decodeUntrustedIntegrityOnlyAttach exposes only the unciphered Attach body
// needed to start the standards fallback identity/AKA procedure. No MAC result,
// GUTI, IMSI index, or retained keys from this decode are trusted. Ciphered
// Attach Requests cannot use this fallback because their plaintext is unknown.
func decodeUntrustedIntegrityOnlyAttach(raw []byte) (*nas.DecodeResult, bool, error) {
	header, _, err := emm.DecodeSecurityHeader(raw)
	if err != nil || header != emm.SecurityHeaderIntegrityProtected {
		return nil, false, err
	}
	mac, seq, inner, err := emm.ParseSecurityProtected(raw)
	if err != nil {
		return nil, false, err
	}
	decoded, err := nas.Decode(inner, security.AlgIDEIA0, security.AlgIDEEA0, nil, nil, 0)
	if err != nil || decoded.PD != emm.PDEPSMobilityMgmt || decoded.MsgType != emm.MsgAttachRequest {
		return nil, false, err
	}
	decoded.SecHeaderType = header
	decoded.MAC = append([]byte(nil), mac...)
	decoded.Sequence = seq
	return decoded, true, nil
}
