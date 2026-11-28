// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// PDNParams is the single default-bearer GTP S5/S8 profile on S10.
// The S11 SGW control F-TEID is a separate Context Response IE.
type PDNParams struct {
	EBI                    uint8
	SGWC_FTEID             FTEID
	SGWU_FTEID             FTEID
	PGWC_FTEID             FTEID
	PGWU_FTEID             FTEID
	ENBU_FTEID             FTEID // An access-leg endpoint never goes into an S10 PDN connection.
	UEIPv4                 net.IP
	UEIPv6                 net.IP
	IPv6PrefixLength       uint8
	PDNType                uint8
	APN                    string
	APNAMBRUp, APNAMBRDown uint32 // kbit/s on the GTP interface
	BearerQoS              []byte
	APNRestriction         *uint8
	SelectionMode          *uint8
}

func validatePDNEndpoint(f FTEID, iface uint8) error {
	if f.InterfaceType != iface || f.TEID == 0 || !f.IP.To4().IsGlobalUnicast() {
		return fmt.Errorf("gtpv2: missing or unsupported IPv4 tunnel for interface %d", iface)
	}
	return nil
}

func validateDefaultBearerPDN(p *PDNParams) error {
	if p.EBI < 5 || p.EBI > 15 || p.APNAMBRUp == 0 || p.APNAMBRDown == 0 {
		return fmt.Errorf("gtpv2: missing default bearer or APN-AMBR")
	}
	if len(p.APN) == 0 || len(p.APN) > 99 {
		return fmt.Errorf("gtpv2: invalid APN length")
	}
	for _, label := range strings.Split(p.APN, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("gtpv2: invalid APN label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("gtpv2: invalid APN character")
			}
		}
	}
	if p.SelectionMode != nil && *p.SelectionMode > 2 {
		return fmt.Errorf("gtpv2: unsupported selection mode")
	}
	v4, v6 := len(p.UEIPv4) != 0, len(p.UEIPv6) != 0
	if !v4 && !v6 || v4 && !p.UEIPv4.To4().IsGlobalUnicast() ||
		v6 && (p.UEIPv6.To4() != nil || !p.UEIPv6.To16().IsGlobalUnicast() || p.IPv6PrefixLength != 64) ||
		!v6 && p.IPv6PrefixLength != 0 {
		return fmt.Errorf("gtpv2: unsupported S10 address allocation")
	}
	if t := s10PDNType(v4, v6); p.PDNType != 0 && p.PDNType != t {
		return fmt.Errorf("gtpv2: PDN type contradicts assigned addresses")
	}
	if err := validatePDNEndpoint(p.PGWC_FTEID, IFTypeS5S8PGWC); err != nil {
		return err
	}
	if err := validatePDNEndpoint(p.PGWU_FTEID, IFTypeS5S8PGWU); err != nil {
		return err
	}
	if err := validatePDNEndpoint(p.SGWU_FTEID, IFTypeS1USGW); err != nil {
		return err
	}
	// Only the classic non-GBR default bearer profile is installed on import.
	q := p.BearerQoS
	if len(q) != 22 || q[0]&0x82 != 0 || q[0]&0x3c == 0 || q[1] < 5 || q[1] > 9 ||
		!bytes.Equal(q[2:], make([]byte, 20)) {
		return fmt.Errorf("gtpv2: unsupported default bearer QoS")
	}
	return nil
}

func s10PDNType(v4, v6 bool) uint8 {
	if v4 && v6 {
		return PDNTypeIPv4v6
	}
	if v6 {
		return PDNTypeIPv6
	}
	return PDNTypeIPv4
}

// EncodePDNConnection implements TS 29.274 tables 7.3.6-2 and 7.3.6-3.
func EncodePDNConnection(p PDNParams) (IE, error) {
	if err := validateDefaultBearerPDN(&p); err != nil {
		return IE{}, err
	}
	children := []IE{EncodeAPN(p.APN)}
	if p.APNRestriction != nil {
		children = append(children, EncodeAPNRestriction(*p.APNRestriction))
	}
	if p.SelectionMode != nil {
		children = append(children, EncodeSelectionMode(*p.SelectionMode))
	}
	if ip := p.UEIPv4.To4(); ip != nil {
		children = append(children, IE{Type: IETypeIPAddress, Value: ip})
	}
	if ip := p.UEIPv6.To16(); ip != nil {
		children = append(children, IE{Type: IETypeIPAddress, Instance: 1, Value: ip})
	}
	bearer := EncodeGrouped(IETypeBearerContext, 0, []IE{
		EncodeEBI(p.EBI, 0),
		EncodeFTEID(IFTypeS1USGW, p.SGWU_FTEID.TEID, p.SGWU_FTEID.IP, 0),
		EncodeFTEID(IFTypeS5S8PGWU, p.PGWU_FTEID.TEID, p.PGWU_FTEID.IP, 1),
		{Type: IETypeBearerQoS, Value: p.BearerQoS},
	})
	children = append(children, EncodeEBI(p.EBI, 0),
		EncodeFTEID(IFTypeS5S8PGWC, p.PGWC_FTEID.TEID, p.PGWC_FTEID.IP, 0),
		bearer, EncodeAMBR(p.APNAMBRUp, p.APNAMBRDown))
	return EncodeGrouped(IETypePDNConnection, 0, children), nil
}

// indexPDNFields rejects unrepresented and repeated fields. In particular,
// a second bearer, a TFT, or a PMIP tunnel must never be imported partially.
func indexPDNFields(ie *IE, supported map[[2]uint8]bool) (map[[2]uint8]*IE, error) {
	fields, err := FindGroupedIEs(ie)
	if err != nil {
		return nil, err
	}
	index := make(map[[2]uint8]*IE, len(fields))
	for i := range fields {
		key := [2]uint8{fields[i].Type, fields[i].Instance}
		if !supported[key] || index[key] != nil {
			return nil, fmt.Errorf("gtpv2: unsupported or repeated IE %d/%d in %d", key[0], key[1], ie.Type)
		}
		index[key] = &fields[i]
	}
	return index, nil
}

func pdnOctet(ie *IE) (*uint8, error) {
	if ie == nil {
		return nil, nil
	}
	if len(ie.Value) != 1 {
		return nil, fmt.Errorf("gtpv2: invalid one-octet IE %d", ie.Type)
	}
	v := ie.Value[0]
	return &v, nil
}

func DecodePDNConnection(ie *IE) (*PDNParams, error) {
	if ie == nil || ie.Type != IETypePDNConnection || ie.Instance != 0 {
		return nil, fmt.Errorf("gtpv2: missing PDN Connection")
	}
	fields, err := indexPDNFields(ie, map[[2]uint8]bool{
		{IETypeAPN, 0}: true, {IETypeAPNRestriction, 0}: true, {IETypeSelectionMode, 0}: true,
		{IETypeIPAddress, 0}: true, {IETypeIPAddress, 1}: true, {IETypeEBI, 0}: true,
		{IETypeFTEID, 0}: true, {IETypeBearerContext, 0}: true, {IETypeAMBR, 0}: true,
	})
	if err != nil {
		return nil, err
	}
	get := func(kind, instance uint8) *IE { return fields[[2]uint8{kind, instance}] }
	apn, ebi, bearer, ambr := get(IETypeAPN, 0), get(IETypeEBI, 0), get(IETypeBearerContext, 0), get(IETypeAMBR, 0)
	if apn == nil || ebi == nil || len(ebi.Value) != 1 || bearer == nil || ambr == nil || len(ambr.Value) != 8 {
		return nil, fmt.Errorf("gtpv2: incomplete default PDN connection")
	}
	pgwc, err := DecodeFTEID(get(IETypeFTEID, 0))
	if err != nil {
		return nil, err
	}
	p := &PDNParams{APN: decodeDNSLabels(apn.Value), EBI: ebi.Value[0], PGWC_FTEID: *pgwc,
		APNAMBRUp: binary.BigEndian.Uint32(ambr.Value[:4]), APNAMBRDown: binary.BigEndian.Uint32(ambr.Value[4:])}
	if !bytes.Equal(encodeDNSLabels(p.APN), apn.Value) {
		return nil, fmt.Errorf("gtpv2: malformed S10 APN")
	}
	if p.APNRestriction, err = pdnOctet(get(IETypeAPNRestriction, 0)); err != nil {
		return nil, err
	}
	if p.SelectionMode, err = pdnOctet(get(IETypeSelectionMode, 0)); err != nil {
		return nil, err
	}
	if v := get(IETypeIPAddress, 0); v != nil {
		if len(v.Value) != net.IPv4len {
			return nil, fmt.Errorf("gtpv2: invalid assigned IPv4 address")
		}
		p.UEIPv4 = append(net.IP(nil), v.Value...)
	}
	if v := get(IETypeIPAddress, 1); v != nil {
		if len(v.Value) != net.IPv6len {
			return nil, fmt.Errorf("gtpv2: invalid assigned IPv6 address")
		}
		p.UEIPv6 = append(net.IP(nil), v.Value...)
		p.IPv6PrefixLength = 64
	}
	p.PDNType = s10PDNType(len(p.UEIPv4) != 0, len(p.UEIPv6) != 0)
	b, err := indexPDNFields(bearer, map[[2]uint8]bool{
		{IETypeEBI, 0}: true, {IETypeFTEID, 0}: true, {IETypeFTEID, 1}: true, {IETypeBearerQoS, 0}: true,
	})
	if err != nil {
		return nil, err
	}
	bid, qos := b[[2]uint8{IETypeEBI, 0}], b[[2]uint8{IETypeBearerQoS, 0}]
	if bid == nil || !bytes.Equal(bid.Value, ebi.Value) || qos == nil {
		return nil, fmt.Errorf("gtpv2: incomplete or unlinked default bearer")
	}
	sgwu, err := DecodeFTEID(b[[2]uint8{IETypeFTEID, 0}])
	if err != nil {
		return nil, err
	}
	pgwu, err := DecodeFTEID(b[[2]uint8{IETypeFTEID, 1}])
	if err != nil {
		return nil, err
	}
	p.SGWU_FTEID, p.PGWU_FTEID = *sgwu, *pgwu
	p.BearerQoS = append([]byte(nil), qos.Value...)
	if err := validateDefaultBearerPDN(p); err != nil {
		return nil, err
	}
	return p, nil
}
