// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// IE represents a single GTPv2-C Information Element (TS 29.274 §8.1).
// Wire format: [type:1][length:2][instance:1][value:N]
type IE struct {
	Type     uint8
	Instance uint8
	Value    []byte
}

// EncodeIEs serialises a slice of IEs into wire format.
func EncodeIEs(ies []IE) []byte {
	var buf []byte
	for _, ie := range ies {
		hdr := make([]byte, 4)
		hdr[0] = ie.Type
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(ie.Value)))
		hdr[3] = ie.Instance & 0x0F
		buf = append(buf, hdr...)
		buf = append(buf, ie.Value...)
	}
	return buf
}

// DecodeIEs parses the IE section of a GTPv2-C message body.
func DecodeIEs(b []byte) ([]IE, error) {
	var ies []IE
	for len(b) >= 4 {
		ieType := b[0]
		length := binary.BigEndian.Uint16(b[1:3])
		instance := b[3] & 0x0F
		b = b[4:]
		if int(length) > len(b) {
			return nil, fmt.Errorf("gtpv2: IE type %d length %d exceeds remaining %d bytes", ieType, length, len(b))
		}
		val := make([]byte, length)
		copy(val, b[:length])
		ies = append(ies, IE{Type: ieType, Instance: instance, Value: val})
		b = b[length:]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("gtpv2: trailing %d byte(s) after IE section", len(b))
	}
	return ies, nil
}

// FindIE returns the first IE with the given type and instance, or nil.
func FindIE(ies []IE, ieType, instance uint8) *IE {
	for i := range ies {
		if ies[i].Type == ieType && ies[i].Instance == instance {
			return &ies[i]
		}
	}
	return nil
}

// FindGroupedIEs parses the value of a grouped IE (e.g. Bearer Context) as a sub-list.
func FindGroupedIEs(ie *IE) ([]IE, error) {
	return DecodeIEs(ie.Value)
}

// --- Per-IE encoders ---

// EncodeIMSI encodes an IMSI string (digits) as BCD with an F filler nibble if odd length.
func EncodeIMSI(imsi string) IE {
	bcd := bcdEncode(imsi)
	return IE{Type: IETypeIMSI, Instance: 0, Value: bcd}
}

// EncodeMSISDN encodes an MSISDN as TBCD digits.
// TS 29.274 §8.11 explicitly excludes the TON/NPI octet; the IE value contains
// only the actual E.164 digits.
func EncodeMSISDN(msisdn string) IE {
	return IE{Type: IETypeMSISDN, Instance: 0, Value: bcdEncode(msisdn)}
}

// EncodeRATType encodes the RAT-Type IE.
func EncodeRATType(rat uint8) IE {
	return IE{Type: IETypeRATType, Instance: 0, Value: []byte{rat}}
}

// EncodeIndicationCRSI encodes an Indication IE with only CRSI set.
// This matches the reference piggybacked Modify Bearer Request used on the IMS path.
func EncodeIndicationCRSI() IE {
	return IE{Type: IETypeIndication, Instance: 0, Value: []byte{0x00, 0x10, 0, 0, 0, 0, 0, 0}}
}

// EncodeIndicationOI encodes an Indication IE with only OI set.
// This matches the Cisco MME Delete Session Request shape captured on S11.
func EncodeIndicationOI() IE {
	return IE{Type: IETypeIndication, Instance: 0, Value: []byte{0x08, 0x00, 0, 0, 0, 0, 0, 0}}
}

// EncodeServingNetwork encodes the Serving Network IE (3-byte PLMN BCD: MCC+MNC TS 24.008 §10.5.1.13).
func EncodeServingNetwork(plmn [3]byte) IE {
	return IE{Type: IETypeServingNetwork, Instance: 0, Value: plmn[:]}
}

// EncodeAPN encodes the APN IE as DNS label format (TS 29.274 §8.6 → TS 23.003 §9.1).
func EncodeAPN(apn string) IE {
	val := encodeDNSLabels(apn)
	return IE{Type: IETypeAPN, Instance: 0, Value: val}
}

// EncodePCO encodes the Protocol Configuration Options IE. TS 29.274 §8.13
// says the value is copied from the NAS PCO value part.
func EncodePCO(pco []byte) IE {
	val := make([]byte, len(pco))
	copy(val, pco)
	return IE{Type: IETypePCO, Instance: 0, Value: val}
}

// EncodePDNType encodes the PDN Type IE.
func EncodePDNType(t uint8) IE {
	return IE{Type: IETypePDNType, Instance: 0, Value: []byte{t & 0x07}}
}

// EncodePAA encodes the PDN Address Allocation IE for an IPv4 address.
func EncodePAA(ip net.IP) IE {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IP{0, 0, 0, 0}
	}
	val := make([]byte, 5)
	val[0] = PDNTypeIPv4
	copy(val[1:], v4)
	return IE{Type: IETypePAA, Instance: 0, Value: val}
}

// PDNAddressAllocation is the complete PAA value from TS 29.274 §8.14.
// UEIPv6 contains the full address, including the interface identifier used by
// NAS; it must not be replaced with a masked network prefix.
type PDNAddressAllocation struct {
	PDNType          uint8
	UEIPv4           net.IP
	UEIPv6           net.IP
	IPv6PrefixLength uint8
}

// EncodePAAAddress encodes an explicitly selected IPv4, IPv6 or IPv4v6 PAA.
// The IPv6 prefix length and 16-byte address precede IPv4 for a dual-stack PAA.
func EncodePAAAddress(address PDNAddressAllocation) (IE, error) {
	val := []byte{address.PDNType}
	switch address.PDNType {
	case PDNTypeIPv4, PDNTypeIPv6, PDNTypeIPv4v6:
	default:
		return IE{}, fmt.Errorf("gtpv2: unsupported PDN type %d in PAA", address.PDNType)
	}
	if address.PDNType == PDNTypeIPv6 || address.PDNType == PDNTypeIPv4v6 {
		if address.IPv6PrefixLength > 128 {
			return IE{}, fmt.Errorf("gtpv2: invalid PAA IPv6 prefix length %d", address.IPv6PrefixLength)
		}
		v6 := address.UEIPv6.To16()
		if v6 == nil || address.UEIPv6.To4() != nil {
			return IE{}, fmt.Errorf("gtpv2: PAA requires an IPv6 address")
		}
		val = append(val, address.IPv6PrefixLength)
		val = append(val, v6...)
	}
	if address.PDNType == PDNTypeIPv4 || address.PDNType == PDNTypeIPv4v6 {
		v4 := address.UEIPv4.To4()
		if v4 == nil {
			return IE{}, fmt.Errorf("gtpv2: PAA requires an IPv4 address")
		}
		val = append(val, v4...)
	}
	return IE{Type: IETypePAA, Instance: 0, Value: val}, nil
}

// encodeRequestedPAA requests dynamic allocation in the selected family. A
// zero prefix length and all-zero address request an IPv6 prefix from the PGW.
func encodeRequestedPAA(pdnType uint8) IE {
	address := PDNAddressAllocation{PDNType: pdnType, UEIPv4: net.IPv4zero, UEIPv6: net.IPv6zero}
	ie, err := EncodePAAAddress(address)
	if err != nil {
		// Retain the requested type for the peer to reject an unsupported value;
		// never silently turn an unsupported request into an IPv4 allocation.
		return IE{Type: IETypePAA, Instance: 0, Value: []byte{pdnType & 0x07}}
	}
	return ie
}

// EncodeAPNRestriction encodes the APN Restriction IE (TS 29.274 §8.57).
func EncodeAPNRestriction(restriction uint8) IE {
	return IE{Type: IETypeAPNRestriction, Instance: 0, Value: []byte{restriction}}
}

// DecodePAAAddress decodes all address families without discarding the IPv6
// prefix or interface identifier. Invalid lengths are errors, including extra
// bytes that could otherwise conceal a mismatched PDN type.
func DecodePAAAddress(ie *IE) (*PDNAddressAllocation, error) {
	if ie == nil || len(ie.Value) < 1 {
		return nil, fmt.Errorf("gtpv2: nil or empty PAA IE")
	}
	pdnType := ie.Value[0] & 0x07
	address := &PDNAddressAllocation{PDNType: pdnType}
	expectedLength := 0
	switch pdnType {
	case PDNTypeIPv4:
		expectedLength = 5
	case PDNTypeIPv6:
		expectedLength = 18
	case PDNTypeIPv4v6:
		expectedLength = 22
	default:
		return nil, fmt.Errorf("gtpv2: unsupported PDN type %d in PAA", pdnType)
	}
	if len(ie.Value) != expectedLength {
		return nil, fmt.Errorf("gtpv2: PAA PDN type %d length %d, expected %d", pdnType, len(ie.Value), expectedLength)
	}
	offset := 1
	if pdnType == PDNTypeIPv6 || pdnType == PDNTypeIPv4v6 {
		address.IPv6PrefixLength = ie.Value[offset]
		if address.IPv6PrefixLength > 128 {
			return nil, fmt.Errorf("gtpv2: invalid PAA IPv6 prefix length %d", address.IPv6PrefixLength)
		}
		address.UEIPv6 = append(net.IP(nil), ie.Value[offset+1:offset+17]...)
		if address.UEIPv6.To4() != nil {
			return nil, fmt.Errorf("gtpv2: IPv4-mapped address in IPv6 PAA")
		}
		offset += 17
	}
	if pdnType == PDNTypeIPv4 || pdnType == PDNTypeIPv4v6 {
		address.UEIPv4 = append(net.IP(nil), ie.Value[offset:offset+4]...)
	}
	return address, nil
}

// DecodePAA preserves the existing IPv4-only interface. New callers handling
// IPv6 or IPv4v6 must use DecodePAAAddress to retain both families.
func DecodePAA(ie *IE) (net.IP, error) {
	address, err := DecodePAAAddress(ie)
	if err != nil {
		return nil, err
	}
	if address.PDNType != PDNTypeIPv4 {
		return nil, fmt.Errorf("gtpv2: unsupported PDN type %d in IPv4 PAA decoder", address.PDNType)
	}
	return address.UEIPv4, nil
}

// EncodeAMBR encodes the Aggregate Maximum Bit Rate IE (TS 29.274 §8.7).
func EncodeAMBR(ulKbps, dlKbps uint32) IE {
	val := make([]byte, 8)
	binary.BigEndian.PutUint32(val[0:4], ulKbps)
	binary.BigEndian.PutUint32(val[4:8], dlKbps)
	return IE{Type: IETypeAMBR, Instance: 0, Value: val}
}

// EncodeEBI encodes the EPS Bearer ID IE.
func EncodeEBI(ebi uint8, instance uint8) IE {
	return IE{Type: IETypeEBI, Instance: instance, Value: []byte{ebi & 0x0F}}
}

// DecodeEBI extracts the EBI value from an EBI IE.
func DecodeEBI(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty EBI IE")
	}
	return ie.Value[0] & 0x0F, nil
}

// EncodeBearerQoS encodes the Bearer QoS IE (TS 29.274 §8.15).
// Each pre-emption flag is encoded as zero when enabled (TS 29.274 §8.15).
// MBR and GBR are all zero (non-GBR bearer).
func EncodeBearerQoS(qci, pl uint8, pci, pvi bool) IE {
	val := make([]byte, 22)
	// byte 0: PCI[6], PL[5:2], PVI[0]
	var b0 uint8
	if !pci {
		b0 |= 0x40
	}
	b0 |= (pl & 0x0F) << 2
	if !pvi {
		b0 |= 0x01
	}
	val[0] = b0
	val[1] = qci
	// bytes 2-9: MBR UL/DL = 0
	// bytes 10-21: GBR UL/DL = 0
	return IE{Type: IETypeBearerQoS, Instance: 0, Value: val}
}

// FTEID holds a decoded F-TEID.
type FTEID struct {
	InterfaceType uint8
	TEID          uint32
	IP            net.IP // IPv4 only in this implementation
}

// EncodeFTEID encodes an F-TEID IE (TS 29.274 §8.22). IPv4 only.
// flags byte = 0x80 | (ifaceType & 0x3F)
func EncodeFTEID(ifaceType uint8, teid uint32, ip net.IP, instance uint8) IE {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IP{0, 0, 0, 0}
	}
	val := make([]byte, 9)
	val[0] = 0x80 | (ifaceType & 0x3F) // V4=1, V6=0
	binary.BigEndian.PutUint32(val[1:5], teid)
	copy(val[5:9], v4)
	return IE{Type: IETypeFTEID, Instance: instance, Value: val}
}

// DecodeFTEID parses an F-TEID IE.
func DecodeFTEID(ie *IE) (*FTEID, error) {
	if ie == nil || len(ie.Value) < 5 {
		return nil, fmt.Errorf("gtpv2: nil or short FTEID IE")
	}
	flags := ie.Value[0]
	ifaceType := flags & 0x3F
	v4bit := (flags & 0x80) != 0
	v6bit := (flags & 0x40) != 0
	teid := binary.BigEndian.Uint32(ie.Value[1:5])
	if v6bit {
		return nil, fmt.Errorf("gtpv2: IPv6 FTEID not supported")
	}
	if !v4bit {
		return nil, fmt.Errorf("gtpv2: FTEID missing address flags")
	}
	if len(ie.Value) != 9 {
		return nil, fmt.Errorf("gtpv2: FTEID IPv4 length got %d, want 9", len(ie.Value))
	}
	var ip net.IP
	ip = make(net.IP, 4)
	copy(ip, ie.Value[5:9])
	return &FTEID{InterfaceType: ifaceType, TEID: teid, IP: ip}, nil
}

// EncodeSelectionMode encodes the Selection Mode IE.
func EncodeSelectionMode(mode uint8) IE {
	return IE{Type: IETypeSelectionMode, Instance: 0, Value: []byte{mode & 0x03}}
}

// EncodeARP encodes the Allocation/Retention Priority IE value.
func EncodeARP(arp uint8) IE {
	return IE{Type: IETypeARP, Instance: 0, Value: []byte{arp}}
}

func DecodeARP(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty ARP IE")
	}
	return ie.Value[0], nil
}

func EncodeDelayValue(v uint8) IE {
	return IE{Type: IETypeDelayValue, Instance: 0, Value: []byte{v}}
}

func DecodeDelayValue(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty Delay Value IE")
	}
	return ie.Value[0], nil
}

func EncodePagingServiceInfo(v []byte) IE {
	out := make([]byte, len(v))
	copy(out, v)
	return IE{Type: IETypePagingSvcInfo, Instance: 0, Value: out}
}

// EncodeNodeType encodes the Node Type IE (TS 29.274 §8.65).
func EncodeNodeType(nodeType uint8) IE {
	return IE{Type: IETypeNodeType, Instance: 0, Value: []byte{nodeType}}
}

// EncodeCause encodes a Cause IE.
func EncodeCause(cause uint8) IE {
	// Short form: cause[0], flags[1]=0. Offending IE fields are omitted unless needed.
	return IE{Type: IETypeCause, Instance: 0, Value: []byte{cause, 0}}
}

// EncodePTI encodes the one-octet Procedure Transaction ID IE.
func EncodePTI(pti uint8) IE {
	return IE{Type: IETypePTI, Instance: 0, Value: []byte{pti}}
}

// DecodePTI extracts the one-octet Procedure Transaction ID IE.
func DecodePTI(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) != 1 {
		return 0, fmt.Errorf("gtpv2: nil or invalid-length PTI IE")
	}
	return ie.Value[0], nil
}

// EncodeRecovery encodes the Recovery IE restart counter.
func EncodeRecovery(restartCounter uint8) IE {
	return IE{Type: IETypeRecovery, Instance: 0, Value: []byte{restartCounter}}
}

// DecodeCause extracts the cause value from a Cause IE.
func DecodeCause(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty Cause IE")
	}
	return ie.Value[0], nil
}

type CauseDetails struct {
	Cause               uint8
	Flags               uint8
	OffendingIEType     uint8
	OffendingIEInstance uint8
}

func DecodeCauseDetails(ie *IE) (*CauseDetails, error) {
	if ie == nil || len(ie.Value) < 1 {
		return nil, fmt.Errorf("gtpv2: nil or empty Cause IE")
	}
	d := &CauseDetails{Cause: ie.Value[0]}
	if len(ie.Value) > 1 {
		d.Flags = ie.Value[1]
	}
	if len(ie.Value) > 2 {
		d.OffendingIEType = ie.Value[2]
	}
	if len(ie.Value) > 3 {
		d.OffendingIEInstance = ie.Value[3] & 0x0F
	}
	return d, nil
}

// EncodeULI encodes a User Location Information IE with TAI + ECGI (TS 29.274 §8.21).
// plmn is the 3-byte PLMN BCD; tac is the 2-byte TAC; eci is the 28-bit E-UTRAN Cell Identity.
func EncodeULI(plmn [3]byte, tac uint16, eci uint32) IE {
	// flags: TAI(bit4=0x08) + ECGI(bit5=0x10)
	val := make([]byte, 1+5+7)
	val[0] = ULIFlagTAI | ULIFlagECGI
	// TAI: PLMN(3) + TAC(2)
	copy(val[1:4], plmn[:])
	val[4] = byte(tac >> 8)
	val[5] = byte(tac)
	// ECGI: PLMN(3) + spare(4bits)+ECI(28bits in 4 bytes)
	copy(val[6:9], plmn[:])
	val[9] = byte(eci >> 24 & 0x0F) // spare=0, top 4 bits of ECI
	val[10] = byte(eci >> 16)
	val[11] = byte(eci >> 8)
	val[12] = byte(eci)
	return IE{Type: IETypeULI, Instance: 0, Value: val}
}

// EncodeULITimestamp encodes the ULI Timestamp IE (TS 29.274 §8.141).
// The value is a 32-bit NTP timestamp in whole seconds.
func EncodeULITimestamp(ts uint32) IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, ts)
	return IE{Type: IETypeULITimestamp, Instance: 0, Value: val}
}

// EncodeGrouped wraps a list of IEs into a grouped IE value (for Bearer Context).
func EncodeGrouped(ieType uint8, instance uint8, grouped []IE) IE {
	return IE{Type: ieType, Instance: instance, Value: EncodeIEs(grouped)}
}

// --- S10 inter-MME context transfer types and helpers ---

// MMContextParams holds the EPS security context transferred over S10.
type MMContextParams struct {
	IntAlg     uint8
	EncAlg     uint8
	NCC        uint8
	ULNASCount uint32
	DLNASCount uint32
	KASME      []byte // 32 bytes
	NH         []byte // 32 bytes; nil/empty decoded as zeros
	MSISDN     string
	APN        string
}

// PDNParams holds the default bearer state transferred over S10.
type PDNParams struct {
	EBI              uint8
	SGWC_FTEID       FTEID // S11 SGW C-plane
	SGWU_FTEID       FTEID // S1-U SGW U-plane
	ENBU_FTEID       FTEID // S1-U eNB U-plane
	UEIPv4           net.IP
	UEIPv6           net.IP
	IPv6PrefixLength uint8
	PDNType          uint8
	APN              string
}

// EncodeMMContext encodes an MM Context IE (type 107) using VectorCore's LTE-only blob:
//
//	[0]=0x01 marker, [1]=IntAlg, [2]=EncAlg, [3]=NCC,
//	[4:8]=ULCount BE, [8:12]=DLCount BE, [12:44]=KASME, [44:76]=NH,
//	[76]=len(MSISDN), [77..]=MSISDN, then APN DNS-label encoded.
func EncodeMMContext(p MMContextParams) IE {
	kasme := make([]byte, 32)
	copy(kasme, p.KASME)
	nh := make([]byte, 32)
	copy(nh, p.NH)

	msisdn := []byte(p.MSISDN)
	apnEnc := encodeDNSLabels(p.APN)

	val := make([]byte, 77+len(msisdn)+len(apnEnc))
	val[0] = 0x01
	val[1] = p.IntAlg
	val[2] = p.EncAlg
	val[3] = p.NCC
	binary.BigEndian.PutUint32(val[4:8], p.ULNASCount)
	binary.BigEndian.PutUint32(val[8:12], p.DLNASCount)
	copy(val[12:44], kasme)
	copy(val[44:76], nh)
	val[76] = uint8(len(msisdn))
	copy(val[77:], msisdn)
	copy(val[77+len(msisdn):], apnEnc)
	return IE{Type: IETypeMMContext, Instance: 0, Value: val}
}

// DecodeMMContext decodes an MM Context IE (type 107).
func DecodeMMContext(ie *IE) (*MMContextParams, error) {
	if ie == nil {
		return nil, fmt.Errorf("gtpv2: nil MMContext IE")
	}
	v := ie.Value
	if len(v) < 77 {
		return nil, fmt.Errorf("gtpv2: MMContext IE too short (%d bytes)", len(v))
	}
	if v[0] != 0x01 {
		return nil, fmt.Errorf("gtpv2: MMContext unknown marker 0x%02x", v[0])
	}
	p := &MMContextParams{
		IntAlg:     v[1],
		EncAlg:     v[2],
		NCC:        v[3],
		ULNASCount: binary.BigEndian.Uint32(v[4:8]),
		DLNASCount: binary.BigEndian.Uint32(v[8:12]),
		KASME:      make([]byte, 32),
		NH:         make([]byte, 32),
	}
	copy(p.KASME, v[12:44])
	copy(p.NH, v[44:76])
	msisdnLen := int(v[76])
	off := 77
	if off+msisdnLen > len(v) {
		return nil, fmt.Errorf("gtpv2: MMContext MSISDN overflow (%d+%d > %d)", off, msisdnLen, len(v))
	}
	if msisdnLen > 0 {
		p.MSISDN = string(v[off : off+msisdnLen])
	}
	off += msisdnLen
	if off < len(v) {
		p.APN = decodeDNSLabels(v[off:])
	}
	return p, nil
}

// EncodePDNConnection encodes a PDN Connection grouped IE (type 109) containing
// EBI, SGW C-plane F-TEID, SGW U-plane F-TEID, eNB U-plane F-TEID, PAA, APN.
func EncodePDNConnection(p PDNParams) IE {
	// Older callers predate PDNType and always transfer IPv4. Preserve their
	// exact encoding while requiring explicit family data from new callers.
	paa := EncodePAA(p.UEIPv4)
	if p.PDNType != 0 || len(p.UEIPv6) > 0 {
		pdnType := p.PDNType
		if pdnType == 0 {
			pdnType = PDNTypeIPv6
			if p.UEIPv4.To4() != nil {
				pdnType = PDNTypeIPv4v6
			}
		}
		var err error
		paa, err = EncodePAAAddress(PDNAddressAllocation{PDNType: pdnType, UEIPv4: p.UEIPv4, UEIPv6: p.UEIPv6, IPv6PrefixLength: p.IPv6PrefixLength})
		if err != nil {
			// This legacy encoder cannot return an error. An empty PAA forces
			// decoding to fail instead of silently transferring IPv4-only state.
			paa = IE{Type: IETypePAA, Instance: 0}
		}
	}
	children := []IE{
		EncodeEBI(p.EBI, 0),
		EncodeFTEID(IFTypeS11S4SGW, p.SGWC_FTEID.TEID, p.SGWC_FTEID.IP, 0),
		EncodeFTEID(IFTypeS1USGW, p.SGWU_FTEID.TEID, p.SGWU_FTEID.IP, 1),
		EncodeFTEID(IFTypeS1UENB, p.ENBU_FTEID.TEID, p.ENBU_FTEID.IP, 2),
		paa,
		EncodeAPN(p.APN),
	}
	return EncodeGrouped(IETypePDNConnection, 0, children)
}

// DecodePDNConnection decodes a PDN Connection grouped IE (type 109).
func DecodePDNConnection(ie *IE) (*PDNParams, error) {
	if ie == nil {
		return nil, fmt.Errorf("gtpv2: nil PDNConnection IE")
	}
	children, err := FindGroupedIEs(ie)
	if err != nil {
		return nil, fmt.Errorf("gtpv2: decode PDNConnection grouped: %w", err)
	}
	p := &PDNParams{}
	if ebiIE := FindIE(children, IETypeEBI, 0); ebiIE != nil {
		p.EBI, _ = DecodeEBI(ebiIE)
	}
	if fteid := FindIE(children, IETypeFTEID, 0); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.SGWC_FTEID = *f
		}
	}
	if fteid := FindIE(children, IETypeFTEID, 1); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.SGWU_FTEID = *f
		}
	}
	if fteid := FindIE(children, IETypeFTEID, 2); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.ENBU_FTEID = *f
		}
	}
	address, err := DecodePAAAddress(FindIE(children, IETypePAA, 0))
	if err != nil {
		return nil, fmt.Errorf("gtpv2: PDNConnection PAA decode: %w", err)
	}
	p.PDNType = address.PDNType
	p.UEIPv4 = address.UEIPv4
	p.UEIPv6 = address.UEIPv6
	p.IPv6PrefixLength = address.IPv6PrefixLength
	if apnIE := FindIE(children, IETypeAPN, 0); apnIE != nil {
		p.APN = decodeDNSLabels(apnIE.Value)
	}
	return p, nil
}

// EncodeCompleteRequestMsg encodes a Complete Request Message IE (type 116).
// The value is the raw NAS PDU bytes (e.g., a TAU Request).
func EncodeCompleteRequestMsg(data []byte) IE {
	v := make([]byte, len(data))
	copy(v, data)
	return IE{Type: IETypeCompleteRequestMsg, Instance: 0, Value: v}
}

// DecodeIMSI decodes an IMSI IE value from BCD encoding.
func DecodeIMSI(ie *IE) (string, error) {
	if ie == nil || len(ie.Value) == 0 {
		return "", fmt.Errorf("gtpv2: nil or empty IMSI IE")
	}
	return bcdDecode(ie.Value), nil
}

func bcdDecode(bcd []byte) string {
	var digits []byte
	for _, b := range bcd {
		lo := b & 0x0F
		hi := (b >> 4) & 0x0F
		digits = append(digits, '0'+lo)
		if hi != 0x0F {
			digits = append(digits, '0'+hi)
		}
	}
	return string(digits)
}

func decodeDNSLabels(b []byte) string {
	var parts []string
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if i+n > len(b) {
			break
		}
		parts = append(parts, string(b[i:i+n]))
		i += n
	}
	return strings.Join(parts, ".")
}

// --- helpers ---

func bcdEncode(digits string) []byte {
	n := len(digits)
	out := make([]byte, (n+1)/2)
	for i, ch := range digits {
		nibble := byte(ch - '0')
		if i%2 == 0 {
			out[i/2] = nibble
		} else {
			out[i/2] |= nibble << 4
		}
	}
	if n%2 != 0 {
		out[n/2] |= 0xF0 // filler nibble
	}
	return out
}

// encodeDNSLabels converts "internet.mnc095.mcc204.gprs" → DNS label encoding.
func encodeDNSLabels(apn string) []byte {
	if len(apn) == 0 {
		return []byte{0}
	}
	var out []byte
	start := 0
	for i := 0; i <= len(apn); i++ {
		if i == len(apn) || apn[i] == '.' {
			label := apn[start:i]
			out = append(out, byte(len(label)))
			out = append(out, []byte(label)...)
			start = i + 1
		}
	}
	return out
}
