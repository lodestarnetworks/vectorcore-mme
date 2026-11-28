// Modified for the Lodestar Networks distribution of VectorCore MME.

package emm

import "fmt"

const (
	// TS 24.301 points to TS 24.008 section 10.5.3.13, which limits an
	// Emergency number list IE to ten numbers and 50 octets in total.
	MaxEmergencyNumbers         = 10
	maxEmergencyNumberListValue = 48 // IEI + length octet account for the other two.
)

// EmergencyNumber is one local emergency number advertised by the network.
// Category uses the five-bit Emergency Service Category value from TS 24.008.
type EmergencyNumber struct {
	Digits   string
	Category uint8
}

// EncodeEmergencyNumberList encodes a complete Emergency number list IE
// (IEI 0x34), including its TLV header.
func EncodeEmergencyNumberList(numbers []EmergencyNumber) ([]byte, error) {
	if len(numbers) == 0 {
		return nil, nil
	}
	if len(numbers) > MaxEmergencyNumbers {
		return nil, fmt.Errorf("emm: emergency number list has %d entries, maximum is %d", len(numbers), MaxEmergencyNumbers)
	}

	value := make([]byte, 0, maxEmergencyNumberListValue)
	seen := make(map[string]struct{}, len(numbers))
	for i, number := range numbers {
		if number.Digits == "" {
			return nil, fmt.Errorf("emm: emergency number %d is empty", i)
		}
		if number.Category&^uint8(0x1f) != 0 {
			return nil, fmt.Errorf("emm: emergency number %d category %#x exceeds five bits", i, number.Category)
		}
		if _, duplicate := seen[number.Digits]; duplicate {
			return nil, fmt.Errorf("emm: emergency number %d duplicates %q", i, number.Digits)
		}
		seen[number.Digits] = struct{}{}

		digitOctets := make([]byte, 0, (len(number.Digits)+1)/2)
		for digitIndex := 0; digitIndex < len(number.Digits); digitIndex += 2 {
			low := number.Digits[digitIndex]
			if low < '0' || low > '9' {
				return nil, fmt.Errorf("emm: emergency number %d contains non-decimal digit %q", i, low)
			}
			high := byte(0x0f)
			if digitIndex+1 < len(number.Digits) {
				next := number.Digits[digitIndex+1]
				if next < '0' || next > '9' {
					return nil, fmt.Errorf("emm: emergency number %d contains non-decimal digit %q", i, next)
				}
				high = next - '0'
			}
			digitOctets = append(digitOctets, (high<<4)|(low-'0'))
		}

		entryLength := 1 + len(digitOctets) // category octet plus BCD digits
		if entryLength > 255 {
			return nil, fmt.Errorf("emm: emergency number %d is too long", i)
		}
		if len(value)+1+entryLength > maxEmergencyNumberListValue {
			return nil, fmt.Errorf("emm: emergency number list exceeds %d value octets", maxEmergencyNumberListValue)
		}
		value = append(value, byte(entryLength), number.Category)
		value = append(value, digitOctets...)
	}

	ie := []byte{0x34, byte(len(value))}
	ie = append(ie, value...)
	return ie, nil
}

// DecodeEmergencyNumberList decodes a complete IEI 0x34 TLV. It is used by
// tests and diagnostics to verify exactly what the MME puts on the wire.
func DecodeEmergencyNumberList(ie []byte) ([]EmergencyNumber, error) {
	if len(ie) < 2 || ie[0] != 0x34 {
		return nil, fmt.Errorf("emm: not an Emergency number list IE")
	}
	valueLength := int(ie[1])
	if valueLength > maxEmergencyNumberListValue || len(ie) != 2+valueLength {
		return nil, fmt.Errorf("emm: invalid Emergency number list length %d", valueLength)
	}

	value := ie[2:]
	numbers := make([]EmergencyNumber, 0, MaxEmergencyNumbers)
	for offset := 0; offset < len(value); {
		if len(numbers) == MaxEmergencyNumbers {
			return nil, fmt.Errorf("emm: Emergency number list exceeds %d entries", MaxEmergencyNumbers)
		}
		entryLength := int(value[offset])
		offset++
		if entryLength < 2 || offset+entryLength > len(value) {
			return nil, fmt.Errorf("emm: invalid Emergency number entry length %d", entryLength)
		}

		category := value[offset]
		if category&^uint8(0x1f) != 0 {
			return nil, fmt.Errorf("emm: emergency service category %#x exceeds five bits", category)
		}
		offset++
		digitOctets := value[offset : offset+entryLength-1]
		offset += entryLength - 1

		digits := make([]byte, 0, len(digitOctets)*2)
		for i, octet := range digitOctets {
			low, high := octet&0x0f, octet>>4
			if low > 9 {
				return nil, fmt.Errorf("emm: invalid low BCD nibble %#x", low)
			}
			digits = append(digits, '0'+low)
			if high == 0x0f {
				if i != len(digitOctets)-1 {
					return nil, fmt.Errorf("emm: BCD filler appears before the final digit octet")
				}
				continue
			}
			if high > 9 {
				return nil, fmt.Errorf("emm: invalid high BCD nibble %#x", high)
			}
			digits = append(digits, '0'+high)
		}
		numbers = append(numbers, EmergencyNumber{Digits: string(digits), Category: category})
	}

	// Reuse the encoder's duplicate and canonical-length checks.
	reencoded, err := EncodeEmergencyNumberList(numbers)
	if err != nil {
		return nil, err
	}
	if len(reencoded) != len(ie) {
		return nil, fmt.Errorf("emm: Emergency number list is not canonical")
	}
	for i := range reencoded {
		if reencoded[i] != ie[i] {
			return nil, fmt.Errorf("emm: Emergency number list is not canonical")
		}
	}
	return numbers, nil
}
