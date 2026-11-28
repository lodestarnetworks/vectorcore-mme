// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

// TS 29.274 section 8.10 carries a single 15-digit IMEI or 16-digit
// IMEISV. If both are known, the software-version identity is more specific.
func encodeS10Equipment(imei, imeisv string) ([]byte, bool) {
	if imei != "" && len(imei) != 15 || imeisv != "" && len(imeisv) != 16 {
		return nil, false
	}
	if imei != "" && imeisv != "" && (imei[:14] != imeisv[:14] || imei[14] < '0' || imei[14] > '9') {
		return nil, false
	}
	digits := imei
	if imeisv != "" {
		digits = imeisv
	}
	if digits == "" {
		return nil, true
	}
	out := make([]byte, 8)
	for i := range digits {
		if digits[i] < '0' || digits[i] > '9' {
			return nil, false
		}
		out[i/2] |= (digits[i] - '0') << uint((i%2)*4)
	}
	if len(digits) == 15 {
		out[7] |= 0xf0
	}
	return out, true
}

func decodeS10Equipment(raw []byte) (imei, imeisv string, ok bool) {
	if len(raw) == 0 {
		return "", "", true
	}
	if len(raw) != 8 {
		return "", "", false
	}
	var digits [16]byte
	for i := range digits {
		d := raw[i/2] >> uint((i%2)*4) & 0xf
		if i == 15 && d == 0xf {
			return string(digits[:15]), "", true
		}
		if d > 9 {
			return "", "", false
		}
		digits[i] = '0' + d
	}
	return "", string(digits[:]), true
}
