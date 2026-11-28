// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

type pathSwitchBearer struct {
	EBI  uint8
	TEID uint32
	IP   net.IP
}

// handlePathSwitchRequest completes a same-MME X2 handover. Each SGW session
// has an exact S11 owner; the target is acknowledged only after every bearer
// update has been accepted and the target association still owns the request.
func (s *Server) handlePathSwitchRequest(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	epoch := s.inboundAssociationEpoch(remoteAddr, p)
	req, err := parseX2PathSwitchRequest(ieList)
	metrics.PathSwitchTotal.WithLabelValues("attempt").Inc()
	if err != nil {
		s.log.Warn("s1ap: PathSwitch: invalid request", zap.Error(err))
		metrics.PathSwitchTotal.WithLabelValues("decode_error").Inc()
		s.sendPathSwitchFailureOnAssociation(remoteAddr, epoch, req.MMEID, req.ENBID)
		return
	}
	if !s.x2PathSwitchAllowed() {
		s.sendPathSwitchFailureOnAssociation(remoteAddr, epoch, req.MMEID, req.ENBID)
		return
	}
	ue, ok := s.ueManager.GetByMMEID(req.MMEID)
	if !ok {
		metrics.PathSwitchTotal.WithLabelValues("ue_not_found").Inc()
		s.sendPathSwitchFailureOnAssociation(remoteAddr, epoch, req.MMEID, req.ENBID)
		return
	}
	lifetime, ok := s.ueManager.AcquireLifetime(ue)
	if !ok {
		return
	}
	tx, dispatches, err := s.reserveX2PathSwitch(ue, lifetime, remoteAddr, epoch, req)
	if err != nil {
		lifetime.Release()
		s.log.Warn("s1ap: PathSwitch: reservation rejected", zap.Error(err))
		metrics.PathSwitchTotal.WithLabelValues("wrong_state").Inc()
		s.sendPathSwitchFailureOnAssociation(remoteAddr, epoch, req.MMEID, req.ENBID)
		return
	}
	if s.afterPathSwitchReserved != nil {
		s.afterPathSwitchReserved(ue, lifetime)
	}
	// The published owners and retained operation fence all later replacement,
	// Reset and disconnect work until every S11 transaction is terminal.
	for _, dispatch := range dispatches {
		dispatch := dispatch
		go func() {
			if err := s.s11.SendMBR(req.MMEID, dispatch.Request); err != nil {
				s.HandleMBRResult(req.MMEID, dispatch.Owner.CorrelationID, nil, err)
			}
		}()
	}
	s.log.Info("s1ap: PathSwitch: Modify Bearer requests sent",
		zap.Uint32("mme_ue_id", req.MMEID), zap.Int("sessions", len(dispatches)),
		zap.Int("bearers", len(tx.Request.Bearers)))
}

func pathSwitchMBRBearersLocked(ue *uecontext.Context, requested []pathSwitchBearer) ([]gtpv2.ModifyBearer, error) {
	ue.Lock()
	defer ue.Unlock()
	return pathSwitchMBRBearersFromContextLocked(ue, requested)
}

func pathSwitchMBRBearersFromContextLocked(ue *uecontext.Context, requested []pathSwitchBearer) ([]gtpv2.ModifyBearer, error) {

	if len(requested) == 0 {
		return nil, fmt.Errorf("path switch E-RAB: empty bearer list")
	}

	known := make(map[uint8]struct{}, len(ue.PDNs)+len(ue.DedicatedBearers)+1)
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI == 0 || !pdn.ERABEstablished || pdn.ModifyBearerFailed {
			continue
		}
		known[pdn.DefaultEBI] = struct{}{}
	}
	if ue.DefaultEBI != 0 && ue.SGWU_TEID != 0 && len(ue.SGWU_IP) != 0 {
		known[ue.DefaultEBI] = struct{}{}
	}
	for _, bearer := range ue.DedicatedBearers {
		if bearer == nil || bearer.AssignedEBI == 0 || !bearer.ERABEstablished || bearer.SGWS1UTEID == 0 || len(bearer.SGWS1UIP) == 0 {
			continue
		}
		known[bearer.AssignedEBI] = struct{}{}
	}

	seen := make(map[uint8]struct{}, len(requested))
	out := make([]gtpv2.ModifyBearer, 0, len(requested))
	for _, bearer := range requested {
		if bearer.TEID == 0 || len(bearer.IP) == 0 {
			return nil, fmt.Errorf("path switch E-RAB: missing transport for EBI %d", bearer.EBI)
		}
		if _, ok := seen[bearer.EBI]; ok {
			return nil, fmt.Errorf("path switch E-RAB: duplicate EBI %d", bearer.EBI)
		}
		if _, ok := known[bearer.EBI]; !ok {
			return nil, fmt.Errorf("path switch E-RAB: unknown EBI %d", bearer.EBI)
		}
		seen[bearer.EBI] = struct{}{}
		out = append(out, gtpv2.ModifyBearer{
			EBI:       bearer.EBI,
			ENBU_TEID: bearer.TEID,
			ENBU_IP:   append(net.IP(nil), bearer.IP...),
		})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].EBI < out[j].EBI })
	return out, nil
}

func clearPathSwitchReservationLocked(ue *uecontext.Context) {
	ue.S1PathSwitchPending = false
	ue.S1PathSwitchFromS1Handover = false
	ue.S1PathSwitchBindingGeneration = 0
	ue.S1PathSwitchRemote = ""
	ue.S1PathSwitchAssociationEpoch = 0
	ue.S1PathSwitchENBID = 0
}

func (s *Server) clearPathSwitchReservation(ue *uecontext.Context, token, bindingGeneration uint64, remote string, epoch uint64, enbID uint32) {
	s.s1ReplacementMu.Lock()
	ue.Lock()
	if ue.S1PathSwitchPending && ue.S1PathSwitchGeneration == token &&
		ue.S1PathSwitchBindingGeneration == bindingGeneration &&
		ue.S1PathSwitchRemote == remote && ue.S1PathSwitchAssociationEpoch == epoch && ue.S1PathSwitchENBID == enbID {
		clearPathSwitchReservationLocked(ue)
	}
	ue.Unlock()
	s.s1ReplacementMu.Unlock()
}

func applyPathSwitchBearersLocked(ue *uecontext.Context, bearers []pathSwitchBearer) {
	for _, bearer := range bearers {
		if ue.DefaultEBI == bearer.EBI {
			ue.ENBU_TEID = bearer.TEID
			ue.ENBU_IP = append(net.IP(nil), bearer.IP...)
		}
		for _, pdn := range ue.PDNs {
			if pdn == nil || pdn.DefaultEBI != bearer.EBI {
				continue
			}
			pdn.ENBU_TEID = bearer.TEID
			pdn.ENBU_IP = append(net.IP(nil), bearer.IP...)
		}
		for _, dedicated := range ue.DedicatedBearers {
			if dedicated == nil || dedicated.AssignedEBI != bearer.EBI {
				continue
			}
			dedicated.ENBS1UTEID = bearer.TEID
			dedicated.ENBS1UIP = append(net.IP(nil), bearer.IP...)
		}
	}
}

// decodePathSwitchERABs parses the E-RABToBeSwitchedDLList IE value
// to extract the first item's E-RAB-ID, eNB S1-U TEID, and IP address.
//
// Wire format:
//
//	SEQUENCE OF (count constrained 1..256), align
//	Each item: IE container [id:2B][criticality:2bits][opentype]
//	Inner E-RABToBeSwitchedDLItem SEQUENCE (same layout as ICS response items):
//	  ext=0(1b), iE-Extensions optional bit(1b), align,
//	  E-RAB-ID(0..15, 4b), transportLayerAddress BIT STRING (1..160,...), GTP-TEID(4B)
func decodePathSwitchERABs(data []byte) (ebi uint8, teid uint32, ip net.IP, err error) {
	bearers, err := decodePathSwitchERABList(data)
	if err != nil {
		return 0, 0, nil, err
	}
	first := bearers[0]
	return first.EBI, first.TEID, first.IP, nil
}

func decodePathSwitchERABList(data []byte) ([]pathSwitchBearer, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("path switch E-RAB: too short")
	}
	r := aper.NewBitReader(data)

	count, decErr := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if decErr != nil || count == 0 {
		return nil, fmt.Errorf("path switch E-RAB: bad count")
	}
	r.AlignToByte()

	bearers := make([]pathSwitchBearer, 0, count)
	for idx := int64(0); idx < count; idx++ {
		// TS 36.413 DL item has its own IE identifier (23).
		itemID, idErr := aper.DecodeConstrainedWholeNumber(r, 0, 65535)
		decErr = idErr
		if decErr != nil || itemID != 23 {
			return nil, fmt.Errorf("path switch E-RAB: unexpected item IE %d", itemID)
		}
		itemCriticality, critErr := aper.DecodeCriticality(r)
		if critErr != nil || itemCriticality != aper.CriticalityReject {
			return nil, fmt.Errorf("path switch E-RAB: criticality decode failed")
		}
		itemBytes, openErr := aper.ReadOpenType(r)
		if openErr != nil {
			return nil, fmt.Errorf("path switch E-RAB: open type read failed")
		}

		// Decode inner E-RABToBeSwitchedDLItem SEQUENCE.
		ir := aper.NewBitReader(itemBytes)
		if flag, err := ir.ReadBit(); err != nil || flag != 0 {
			return nil, fmt.Errorf("path switch E-RAB: unsupported sequence extension")
		}
		if flag, err := ir.ReadBit(); err != nil || flag != 0 {
			return nil, fmt.Errorf("path switch E-RAB: unsupported IE extension container")
		}
		idExtension, idErr := ir.ReadBit()
		if idErr != nil || idExtension != 0 {
			return nil, fmt.Errorf("path switch E-RAB: unsupported extended E-RAB-ID")
		}
		erabID, idErr := aper.DecodeConstrainedWholeNumber(ir, 0, 15)
		if idErr != nil {
			return nil, fmt.Errorf("path switch E-RAB: E-RAB-ID decode failed")
		}

		extBit, bitErr := ir.ReadBit()
		if bitErr != nil || extBit != 0 {
			return nil, fmt.Errorf("path switch E-RAB: unsupported transport address extension")
		}
		addrBits, decErr := aper.DecodeConstrainedWholeNumber(ir, 1, 160)
		if decErr != nil {
			return nil, fmt.Errorf("path switch E-RAB: transport address length decode failed")
		}
		ir.AlignToByte()
		numBytes := int((addrBits + 7) / 8)
		addrBytes, decErr := ir.ReadOctets(numBytes)
		if decErr != nil || (addrBits != 32 && addrBits != 160) {
			return nil, fmt.Errorf("path switch E-RAB: transport address decode failed")
		}
		parsedIP := net.IP(addrBytes[:4]).To4()
		if parsedIP == nil {
			return nil, fmt.Errorf("path switch E-RAB: invalid IPv4 transport address")
		}

		ir.AlignToByte()
		teidBytes, teidErr := ir.ReadOctets(4)
		if teidErr != nil {
			return nil, fmt.Errorf("path switch E-RAB: GTP-TEID decode failed")
		}

		if ir.Remaining() != 0 {
			return nil, fmt.Errorf("path switch E-RAB: trailing item bytes")
		}
		bearers = append(bearers, pathSwitchBearer{
			EBI:  uint8(erabID),
			TEID: binary.BigEndian.Uint32(teidBytes),
			IP:   parsedIP,
		})
	}

	if r.Remaining() != 0 {
		return nil, fmt.Errorf("path switch E-RAB: trailing list bytes")
	}
	return bearers, nil
}

// encodeSecurityContextIE encodes the SecurityContext IE value for Path Switch Ack.
//
// SecurityContext is an extensible SEQUENCE with an optional extension
// container, a three-bit NCC, and an octet-aligned fixed 256-bit NH (APER).
func encodeSecurityContextIE(nh []byte, ncc uint8) []byte {
	out := make([]byte, 33)
	out[0] = (ncc & 7) << 3
	copy(out[1:], nh)
	return out
}

// sendPathSwitchAck sends S1AP Path Switch Request Acknowledge to the target eNB.
func (s *Server) sendPathSwitchAck(enbAddr string, mmeUEID, enbUEID uint32, secCtxValue []byte, accessRestriction gateway.AccessRestrictionData, servingTAI *emm.TAI) {
	s.sendPathSwitchAckOnAssociation(enbAddr, 0, mmeUEID, enbUEID, secCtxValue, accessRestriction, servingTAI)
}

func buildPathSwitchAck(mmeUEID, enbUEID uint32, secCtxValue []byte, accessRestriction gateway.AccessRestrictionData, servingTAI *emm.TAI) []byte {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IESecurityContext, Criticality: aper.CriticalityReject, Value: secCtxValue},
	}
	// Handover Restriction List (TS 36.413 §9.2.1.22): the target eNB just
	// took over this UE via X2; make sure it also learns the HSS's
	// NR-as-secondary-RAT-in-E-UTRAN restriction.
	if servingTAI != nil && accessRestriction.NRAsSecondaryRATInEUTRANNotAllowed() {
		ieList = append(ieList, pdu.ProtocolIE{
			ID:          pdu.IEHandoverRestrictionList,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeHandoverRestrictionList(servingTAI.PLMN, true),
		})
	}
	return pdu.BuildSuccessfulOutcome(pdu.ProcPathSwitchRequest, aper.CriticalityReject, ieList)
}

func (s *Server) sendPathSwitchAckOnAssociation(enbAddr string, epoch uint64, mmeUEID, enbUEID uint32, secCtxValue []byte, accessRestriction gateway.AccessRestrictionData, servingTAI *emm.TAI) {
	if err := s.sendToAssociationConfirmed(enbAddr, epoch, buildPathSwitchAck(mmeUEID, enbUEID, secCtxValue, accessRestriction, servingTAI), s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Warn("s1ap: Path Switch Acknowledge write failed",
			zap.String("remote", enbAddr), zap.Uint64("association_epoch", epoch), zap.Error(err))
	}
}

// sendPathSwitchFailure sends S1AP Path Switch Request Failure to the target eNB.
func (s *Server) sendPathSwitchFailure(enbAddr string, mmeUEID, enbUEID uint32) {
	s.sendPathSwitchFailureOnAssociation(enbAddr, 0, mmeUEID, enbUEID)
}

func (s *Server) sendPathSwitchFailureOnAssociation(enbAddr string, epoch uint64, mmeUEID, enbUEID uint32) {
	causeValue := ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeValue},
	}
	msg := pdu.BuildUnsuccessfulOutcome(pdu.ProcPathSwitchRequest, aper.CriticalityReject, ieList)
	if err := s.sendToAssociationConfirmed(enbAddr, epoch, msg, s1ReplacementSCTPWriteTimeout); err != nil {
		s.log.Warn("s1ap: Path Switch Failure write failed",
			zap.String("remote", enbAddr), zap.Uint64("association_epoch", epoch), zap.Error(err))
	}
}
