// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

func topLevelIETypes(ies []IE) []uint8 {
	out := make([]uint8, 0, len(ies))
	for _, ie := range ies {
		out = append(out, ie.Type)
	}
	return out
}

func hasTopLevelIE(ies []IE, ieType uint8) bool {
	for _, ie := range ies {
		if ie.Type == ieType {
			return true
		}
	}
	return false
}
