// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"sort"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

func handoverTAAdmitted(areas []SupportedTA, ta ies.TAI) bool {
	for _, area := range areas {
		if area.TAC != ta.TAC {
			continue
		}
		for _, plmn := range area.BroadcastPLMNs {
			if plmn.MCC == ta.MCC && plmn.MNC == ta.MNC {
				return true
			}
		}
	}
	return false
}

func (s *Server) findENBByGlobalID(g ies.GlobalENBID) (string, bool) {
	var remote string
	matches := 0
	s.enbs.Range(func(k, v any) bool {
		enb := v.(*ENBContext)
		enb.mu.Lock()
		match := enb.SetupComplete && enb.GlobalENBID.Serialise() == g.Serialise()
		enb.mu.Unlock()
		if match {
			remote = k.(string)
			matches++
		}
		return matches < 2
	})
	return remote, matches == 1
}

func handoverBearerSetLocked(ue *uecontext.Context) ([]byte, uint16, []uecontext.HandoverSessionOwner, error) {
	generations := make(map[uint8]uint64, len(ue.PDNs))
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.APN == "ims" && !imsActivationCompleteLocked(pdn) {
			return nil, 0, nil, fmt.Errorf("IMS default bearer activation is incomplete")
		}
		generations[pdn.DefaultEBI] = pdn.NetworkBearerSessionGeneration
	}
	bearers, err := retainedResumeBearersLocked(ue, true)
	if err != nil {
		return nil, 0, nil, err
	}
	var mask uint16
	endpoints := make([]pathSwitchBearer, 0, len(bearers))
	for _, b := range bearers {
		if b.EBI < 5 || b.EBI > 15 || mask&(1<<b.EBI) != 0 || net.IP(b.SGWU_IP).To4() == nil || net.IP(b.SGWU_IP).IsUnspecified() || b.SGWU_TEID == 0 || b.QCI == 0 || b.ARPPriority == 0 || b.ARPPriority > 15 {
			return nil, 0, nil, fmt.Errorf("invalid bearer %d", b.EBI)
		}
		if b.QCI <= 4 {
			if _, ok := deriveGBRQosInformation(b.BearerQoS); !ok {
				return nil, 0, nil, fmt.Errorf("missing guaranteed rates for bearer %d", b.EBI)
			}
		}
		mask |= 1 << b.EBI
		endpoints = append(endpoints, pathSwitchBearer{EBI: b.EBI, TEID: b.SGWU_TEID, IP: b.SGWU_IP})
	}
	groups, err := buildX2PathSwitchGroupsLocked(ue, endpoints)
	if err != nil {
		return nil, 0, nil, err
	}
	var owners []uecontext.HandoverSessionOwner
	for _, group := range groups {
		for _, bearer := range group.bearers {
			defaultID := bearer.EBI
			if dedicated := ue.DedicatedBearers[bearer.EBI]; dedicated != nil {
				defaultID = dedicated.LinkedEBI
			}
			owners = append(owners, uecontext.HandoverSessionOwner{EBI: bearer.EBI, SGWPeer: group.sgwAddr, SGWTEID: group.sgwcTEID, LocalTEID: group.mmeS11TEID, SessionGeneration: generations[defaultID]})
		}
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].EBI < owners[j].EBI })
	sort.Slice(bearers, func(i, j int) bool { return bearers[i].EBI < bearers[j].EBI })
	wire, err := encodeHandoverBearers(bearers)
	return wire, mask, owners, err
}

func handoverSessionsUnchangedLocked(ue *uecontext.Context) bool {
	wire, mask, owners, err := handoverBearerSetLocked(ue)
	return err == nil && mask == ue.HORequestedEBIs && bytes.Equal(wire, ue.HORequestBearerList) && slices.Equal(owners, ue.HORequestSessionOwners)
}

// TS 36.413 E-RABToBeSetupItemHOReq carries the address and tunnel ID
// before QoS. This order and its optional-field map differ from the ICS item.
func encodeHandoverBearers(bearers []BearerInfo) ([]byte, error) {
	if len(bearers) == 0 || len(bearers) > 11 {
		return nil, fmt.Errorf("invalid number of handover bearers")
	}
	list := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(list, int64(len(bearers)), 1, 256)
	list.AlignToByte()
	for _, b := range bearers {
		ip := net.IP(b.SGWU_IP).To4()
		if b.EBI < 5 || b.EBI > 15 || ip == nil || b.SGWU_TEID == 0 || b.QCI == 0 || b.ARPPriority == 0 || b.ARPPriority > 15 {
			return nil, fmt.Errorf("invalid handover bearer %d", b.EBI)
		}
		w := aper.NewBitWriter()
		w.WriteBits(0, 3) // sequence extension, extension container and extensible E-RAB-ID
		_ = aper.EncodeConstrainedWholeNumber(w, int64(b.EBI), 0, 15)
		w.WriteBit(0)
		_ = aper.EncodeConstrainedWholeNumber(w, 32, 1, 160)
		w.AlignToByte()
		w.WriteOctets(ip)
		var tunnel [4]byte
		binary.BigEndian.PutUint32(tunnel[:], b.SGWU_TEID)
		w.WriteOctets(tunnel[:])
		gbr, hasGBR := deriveGBRQosInformation(b.BearerQoS)
		w.WriteBit(0)
		if hasGBR {
			w.WriteBit(1)
		} else {
			w.WriteBit(0)
		}
		w.WriteBit(0)
		_ = aper.EncodeConstrainedWholeNumber(w, int64(b.QCI), 0, 255)
		w.WriteBits(0, 2)
		_ = aper.EncodeConstrainedWholeNumber(w, int64(b.ARPPriority), 0, 15)
		if b.PreemptionCapability {
			w.WriteBit(1)
		} else {
			w.WriteBit(0)
		}
		if b.PreemptionVulnerability {
			w.WriteBit(1)
		} else {
			w.WriteBit(0)
		}
		if hasGBR {
			w.WriteBits(0, 2)
			encodeBitRateForERABSetup(w, gbr.MaxBitrateDL)
			encodeBitRateForERABSetup(w, gbr.MaxBitrateUL)
			encodeBitRateForERABSetup(w, gbr.GuaranteedBitrateDL)
			encodeBitRateForERABSetup(w, gbr.GuaranteedBitrateUL)
		}
		container := pdu.EncodeIEContainer([]pdu.ProtocolIE{{ID: pdu.IEERABToBeSetupItemHOReq, Criticality: aper.CriticalityReject, Value: w.Bytes()}})
		list.WriteOctets(container[2:])
	}
	return list.Bytes(), nil
}

// The first release covers no-forwarding intra-LTE handovers with an IPv4
// S1-U endpoint. A target requesting a forwarding tunnel is declined before
// issuing a Handover Command; silently discarding that tunnel would lose data.
func parseHandoverAdmittedBearers(data []byte) ([]uecontext.HandoverBearer, uint16, error) {
	r := aper.NewBitReader(data)
	count, err := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if err != nil || count > 11 {
		return nil, 0, fmt.Errorf("invalid admitted bearer count")
	}
	out := make([]uecontext.HandoverBearer, 0, count)
	var mask uint16
	for i := int64(0); i < count; i++ {
		id, err := aper.DecodeConstrainedWholeNumber(r, 0, 65535)
		if err != nil || id != int64(pdu.IEERABAdmittedItem) {
			return nil, 0, fmt.Errorf("invalid admitted item identifier")
		}
		c, err := aper.DecodeCriticality(r)
		if err != nil || c != aper.CriticalityIgnore {
			return nil, 0, fmt.Errorf("invalid admitted item criticality")
		}
		value, err := aper.ReadOpenType(r)
		if err != nil {
			return nil, 0, err
		}
		ir := aper.NewBitReader(value)
		flags, err := ir.ReadBits(7)
		if err != nil || flags != 0 {
			return nil, 0, fmt.Errorf("forwarding tunnels and extended handover items unsupported")
		}
		ebi, err := aper.DecodeConstrainedWholeNumber(ir, 0, 15)
		if err != nil || ebi < 5 || mask&(1<<ebi) != 0 {
			return nil, 0, fmt.Errorf("invalid or duplicate admitted EBI")
		}
		ext, err := ir.ReadBit()
		if err != nil || ext != 0 {
			return nil, 0, fmt.Errorf("unsupported transport address extension")
		}
		bits, err := aper.DecodeConstrainedWholeNumber(ir, 1, 160)
		if err != nil || bits != 32 {
			return nil, 0, fmt.Errorf("expected IPv4 S1-U address")
		}
		ip, err := ir.ReadOctets(4)
		if err != nil || net.IP(ip).IsUnspecified() {
			return nil, 0, fmt.Errorf("invalid admitted address")
		}
		wire, err := ir.ReadOctets(4)
		if err != nil || ir.Remaining() != 0 {
			return nil, 0, fmt.Errorf("invalid admitted TEID or trailing data")
		}
		teid := binary.BigEndian.Uint32(wire)
		if teid == 0 {
			return nil, 0, fmt.Errorf("zero admitted TEID")
		}
		mask |= 1 << ebi
		out = append(out, uecontext.HandoverBearer{EBI: uint8(ebi), TEID: teid, IP: append(net.IP(nil), ip...)})
	}
	if r.Remaining() != 0 {
		return nil, 0, fmt.Errorf("trailing admitted list bytes")
	}
	return out, mask, nil
}
