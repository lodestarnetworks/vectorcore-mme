// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm

import "fmt"

// EncodeAuthenticationRequest encodes a NAS Authentication Request.
// rand and autn are each 16 bytes. nasKSI is the key set identifier (0..6).
func EncodeAuthenticationRequest(nasKSI uint8, rand, autn []byte) ([]byte, error) {
	if len(rand) != 16 || len(autn) != 16 {
		return nil, fmt.Errorf("emm: AuthRequest: RAND and AUTN must be 16 bytes each")
	}
	b := make([]byte, 0, 35)
	b = append(b, PDEPSMobilityMgmt|SecurityHeaderPlain<<4)
	b = append(b, MsgAuthenticationRequest)
	b = append(b, nasKSI&0x07) // NAS key set identifier + spare
	b = append(b, rand...)
	// AUTN: mandatory LV field (no IEI), 1-byte length + value
	b = append(b, 0x10) // AUTN length = 16 (LV format, no IEI)
	b = append(b, autn...)
	return b, nil
}

// AuthenticationResponse holds the decoded NAS Authentication Response.
type AuthenticationResponse struct {
	RES []byte // 4..16 bytes
}

// DecodeAuthenticationResponse decodes a NAS Authentication Response body.
func DecodeAuthenticationResponse(data []byte) (*AuthenticationResponse, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("emm: AuthResponse too short: %d bytes", len(data))
	}
	resLen := int(data[0])
	if resLen < 4 || resLen > 16 {
		return nil, fmt.Errorf("emm: AuthResponse RES length must be 4..16")
	}
	if 1+resLen != len(data) {
		return nil, fmt.Errorf("emm: AuthResponse RES truncated")
	}
	return &AuthenticationResponse{RES: data[1 : 1+resLen]}, nil
}

// EncodeAuthenticationReject encodes a NAS Authentication Reject.
func EncodeAuthenticationReject() []byte {
	return []byte{
		PDEPSMobilityMgmt | SecurityHeaderPlain<<4,
		MsgAuthenticationReject,
	}
}

// AuthenticationFailure is the cause and optional AUTS from TS 24.301 8.2.5.
// AUTS is present only for synchronization failure, and is never logged.
type AuthenticationFailure struct {
	Cause uint8
	AUTS  []byte
}

// DecodeAuthenticationFailure decodes the message body, excluding its two-byte
// plain NAS header. TS 24.301 9.9.3.1 defines IEI 0x30 with 14 AUTS octets.
func DecodeAuthenticationFailure(data []byte) (*AuthenticationFailure, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("emm: AuthFailure missing cause")
	}
	failure := &AuthenticationFailure{Cause: data[0]}
	switch failure.Cause {
	case CauseMACFailure, CauseNonEPSAuthenticationUnacceptable:
		if len(data) != 1 {
			return nil, fmt.Errorf("emm: AuthFailure unexpected parameter")
		}
	case CauseSynchFailure:
		if len(data) != 17 || data[1] != 0x30 || data[2] != 14 {
			return nil, fmt.Errorf("emm: AuthFailure invalid AUTS parameter")
		}
		failure.AUTS = append([]byte(nil), data[3:]...)
	default:
		return nil, fmt.Errorf("emm: AuthFailure unsupported cause")
	}
	return failure, nil
}
