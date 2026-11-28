// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// MMContextAMBR holds the two UE aggregate bit rates on S10, in kilobits/s.
type MMContextAMBR struct{ UplinkKbps, DownlinkKbps uint32 }

// MMContextParams represents the current native EPS security context.
// MSISDN and APN come from separate IEs in the Context Response.
type MMContextParams struct {
	KSI, IntAlg, EncAlg, NCC                      uint8
	ULNASCount, DLNASCount                        uint32
	KASME, NH                                     []byte
	SubscribedAMBR, UsedAMBR                      *MMContextAMBR
	UENetworkCapability, MSNetworkCapability, MEI []byte
	AccessRestrictions                            uint16
	MSISDN, APN                                   string
}

// The equipment identity has 15 or 16 decimal digits in swapped BCD.
func validEPSMobileEquipmentIdentity(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	if len(raw) != 8 {
		return false
	}
	for i, v := range raw {
		if v&0x0f > 9 || (v>>4 > 9 && !(i == 7 && v>>4 == 0x0f)) {
			return false
		}
	}
	return true
}

// EncodeMMContext encodes TS 29.274 figure 8.38-5 for an ordinary LTE TAU.
// This profile exports one current native context and no unused AKA vectors.
func EncodeMMContext(p MMContextParams) (IE, error) {
	if p.KSI >= 7 || p.IntAlg > 7 || p.EncAlg > 7 || p.NCC > 7 ||
		p.ULNASCount > 0xffffff || p.DLNASCount > 0xffffff ||
		!validEPSMobileEquipmentIdentity(p.MEI) || len(p.KASME) != 32 || (len(p.NH) != 0 && len(p.NH) != 32) ||
		(len(p.NH) == 0 && p.NCC != 0) || p.AccessRestrictions > 0x1fff {
		return IE{}, errors.New("gtpv2: invalid native EPS security context")
	}
	flags := byte(4<<5) | p.KSI
	if len(p.NH) != 0 {
		flags |= 0x10
	}
	v := []byte{flags, 0, p.IntAlg<<4 | p.EncAlg,
		byte(p.DLNASCount >> 16), byte(p.DLNASCount >> 8), byte(p.DLNASCount),
		byte(p.ULNASCount >> 16), byte(p.ULNASCount >> 8), byte(p.ULNASCount)}
	v = append(v, p.KASME...)
	if len(p.NH) != 0 {
		v = append(v, p.NH...)
		v = append(v, p.NCC)
	}
	if p.SubscribedAMBR != nil {
		v[2] |= 0x80
	}
	if p.UsedAMBR != nil {
		v[1] |= 0x02
	}
	for _, rate := range []*MMContextAMBR{p.SubscribedAMBR, p.UsedAMBR} {
		if rate != nil {
			v = binary.BigEndian.AppendUint32(v, rate.UplinkKbps)
			v = binary.BigEndian.AppendUint32(v, rate.DownlinkKbps)
		}
	}
	for _, field := range [][]byte{p.UENetworkCapability, p.MSNetworkCapability, p.MEI} {
		if len(field) > 255 {
			return IE{}, errors.New("gtpv2: EPS context identity or capability length exceeds one octet")
		}
		v = append(v, byte(len(field)))
		v = append(v, field...)
	}
	v = append(v, byte(p.AccessRestrictions))
	// Optional fields are length-prefixed in the order in figure 8.38-5.
	// Voice domain preference and radio capability for paging are absent.
	v = append(v, 0, 0, 0)
	if extra := byte(p.AccessRestrictions >> 8); extra != 0 {
		v = append(v, 1, extra)
	} else {
		v = append(v, 0)
	}
	// Additional/NR capabilities, APN rate status, CN restrictions, radio
	// capability ID, then an explicit native EPS NAS security context type.
	v = append(v, 0, 0, 0, 0, 0, 0, 1)
	return IE{Type: IETypeMMContext, Instance: 0, Value: v}, nil
}

func DecodeMMContext(ie *IE) (*MMContextParams, error) {
	if ie == nil || ie.Type != IETypeMMContext || ie.Instance != 0 || len(ie.Value) < 41 {
		return nil, errors.New("gtpv2: missing or truncated EPS MM context")
	}
	v := ie.Value
	// Unknown security modes, unused vectors, DRX and non-current contexts
	// require state that this mobility profile cannot import faithfully.
	if v[0]>>5 != 4 || v[0]&0x08 != 0 || v[0]&7 == 7 || v[1]&^byte(2) != 0 || v[2]&0xf > 7 {
		return nil, errors.New("gtpv2: unsupported EPS MM context profile")
	}
	p := &MMContextParams{KSI: v[0] & 7, IntAlg: (v[2] >> 4) & 7, EncAlg: v[2] & 15,
		DLNASCount: uint32(v[3])<<16 | uint32(v[4])<<8 | uint32(v[5]),
		ULNASCount: uint32(v[6])<<16 | uint32(v[7])<<8 | uint32(v[8]),
		KASME:      bytes.Clone(v[9:41])}
	rest := v[41:]
	if v[0]&0x10 != 0 {
		if len(rest) < 33 || rest[32] > 7 {
			return nil, errors.New("gtpv2: invalid EPS next-hop context")
		}
		p.NH, p.NCC, rest = bytes.Clone(rest[:32]), rest[32], rest[33:]
	}
	for _, field := range []struct {
		present bool
		rate    **MMContextAMBR
	}{
		{v[2]&0x80 != 0, &p.SubscribedAMBR}, {v[1]&2 != 0, &p.UsedAMBR},
	} {
		if !field.present {
			continue
		}
		if len(rest) < 8 {
			return nil, errors.New("gtpv2: truncated EPS session bit rates")
		}
		*field.rate = &MMContextAMBR{binary.BigEndian.Uint32(rest[:4]), binary.BigEndian.Uint32(rest[4:8])}
		rest = rest[8:]
	}
	for _, dst := range []*[]byte{&p.UENetworkCapability, &p.MSNetworkCapability, &p.MEI} {
		if len(rest) == 0 || int(rest[0]) >= len(rest) {
			return nil, errors.New("gtpv2: truncated EPS identity or capability")
		}
		n := int(rest[0])
		if n > 0 {
			*dst = bytes.Clone(rest[1 : 1+n])
		}
		rest = rest[1+n:]
	}
	if !validEPSMobileEquipmentIdentity(p.MEI) {
		return nil, errors.New("gtpv2: invalid transferred equipment identity")
	}
	if len(rest) == 0 {
		return nil, errors.New("gtpv2: missing EPS access restrictions")
	}
	p.AccessRestrictions = uint16(rest[0])
	rest = rest[1:]
	// Later releases append length-prefixed optional fields. Accept supported
	// values and empty fields; never discard an unrepresented restriction.
	for i, width := range []int{1, 2, 1, 1, 1, 2, 1, 1} {
		if len(rest) == 0 {
			return p, nil
		}
		if len(rest) < width {
			return nil, errors.New("gtpv2: truncated optional EPS context field")
		}
		n := int(rest[0])
		if width == 2 {
			n = int(binary.BigEndian.Uint16(rest[:2]))
		}
		rest = rest[width:]
		if len(rest) < n {
			return nil, errors.New("gtpv2: truncated optional EPS context value")
		}
		if i == 2 && n == 1 && rest[0]&0xe0 == 0 {
			p.AccessRestrictions |= uint16(rest[0]) << 8
		} else if n != 0 {
			return nil, errors.New("gtpv2: unsupported optional EPS context value")
		}
		rest = rest[n:]
	}
	// A native context can omit the final security-context-type octet.
	if len(rest) > 0 && (len(rest) != 1 || (rest[0] != 0 && rest[0] != 1)) {
		return nil, errors.New("gtpv2: unsupported additional EPS security context information")
	}
	return p, nil
}
