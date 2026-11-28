// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// handleENBConfigurationTransfer relays LTE SON information between eNBs
// currently registered with this MME. TS 36.413 sections 8.15/8.16 require an
// unacknowledged, non-UE-associated transfer: only the outer procedure and IE
// identifiers change. X2 addresses and all other RAN contents stay byte-exact.
func (s *Server) handleENBConfigurationTransfer(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var son []byte
	seen := false
	for _, ie := range ieList {
		if ie.ID == pdu.IESONConfigurationTransferECT {
			if seen || ie.Criticality != aper.CriticalityIgnore {
				s.rejectSONTransfer(remoteAddr, p, "duplicate SON IE or incorrect criticality")
				return
			}
			seen, son = true, ie.Value
		} else if ie.Criticality != aper.CriticalityIgnore {
			// EN-DC/inter-system transfer is not implemented by this LTE relay.
			// Unknown ignorable IEs do not prevent an independent LTE transfer.
			s.rejectSONTransfer(remoteAddr, p, "unsupported non-ignorable IE")
			return
		}
	}
	if !seen { // SONConfigurationTransferECT is optional in the ASN.1 schema.
		return
	}
	routing, err := ies.DecodeSONTransferRouting(son)
	if err != nil {
		s.rejectSONTransfer(remoteAddr, p, err.Error())
		return
	}
	incomingEpoch := s.inboundAssociationEpoch(remoteAddr, p)
	sourceValue, ok := s.enbs.Load(remoteAddr)
	if !ok {
		return
	}
	source, ok := sourceValue.(*ENBContext)
	if !ok || !s.sonEndpointCurrent(remoteAddr, incomingEpoch, source, routing.Source) {
		s.rejectSONTransfer(remoteAddr, p, "source identity or selected TAI differs from the sending association")
		return
	}
	var target *ENBContext
	var targetAddr string
	var targetEpoch uint64
	ambiguous := false
	s.enbs.Range(func(key, value any) bool {
		candidate, ok := value.(*ENBContext)
		addr, addressOK := key.(string)
		if !ok || !addressOK || candidate == source {
			return true
		}
		candidate.mu.Lock()
		epoch := candidate.AssociationEpoch
		candidate.mu.Unlock()
		if s.sonEndpointCurrent(addr, epoch, candidate, routing.Target) {
			if target != nil {
				ambiguous = true
				return false
			}
			target, targetAddr, targetEpoch = candidate, addr, epoch
		}
		return true
	})
	if target == nil || ambiguous {
		s.log.Warn("s1ap: SON transfer target is not uniquely registered on this MME",
			zap.String("remote", remoteAddr), zap.String("target", routing.Target.GlobalID.Serialise()), zap.Bool("ambiguous", ambiguous))
		return
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcMMEConfigurationTransfer, aper.CriticalityIgnore, []pdu.ProtocolIE{
		{ID: pdu.IESONConfigurationTransferMCT, Criticality: aper.CriticalityIgnore, Value: append([]byte(nil), son...)},
	})
	// The transport helper pins the target association through the confirmed
	// write. Recheck both registration snapshots at admission so an address
	// reused by a reconnected eNB cannot receive an earlier transfer.
	err = s.sendToAssociationConfirmedWithAdmissionAndCommit(targetAddr, targetEpoch, msg, s1ReplacementSCTPWriteTimeout, func() error {
		if !s.sonEndpointCurrent(remoteAddr, incomingEpoch, source, routing.Source) ||
			!s.sonEndpointCurrent(targetAddr, targetEpoch, target, routing.Target) {
			return fmt.Errorf("SON transfer association or topology changed before forwarding")
		}
		return nil
	}, nil)
	if err != nil {
		s.log.Warn("s1ap: SON configuration transfer forwarding failed", zap.String("source", remoteAddr), zap.String("target", targetAddr), zap.Error(err))
		return
	}
	metrics.S1APMessagesTotal.WithLabelValues("MMEConfigurationTransfer", "outbound", "ok").Inc()
	s.log.Info("s1ap: SON configuration transfer forwarded", zap.String("source", remoteAddr), zap.String("target", targetAddr))
}

func (s *Server) sonEndpointCurrent(remote string, epoch uint64, expected *ENBContext, endpoint ies.SONTransferENB) bool {
	value, ok := s.enbs.Load(remote)
	if !ok || expected == nil || value != expected {
		return false
	}
	expected.mu.Lock()
	defer expected.mu.Unlock()
	id := expected.GlobalENBID
	return expected.SetupComplete && expected.RemoteAddr == remote && expected.AssociationEpoch == epoch &&
		id.MCC == endpoint.GlobalID.MCC && id.MNC == endpoint.GlobalID.MNC && id.ENB == endpoint.GlobalID.ENB &&
		s.servesTAI(endpoint.TAI.MCC, endpoint.TAI.MNC, endpoint.TAI.TAC) &&
		supportsTAI(effectiveRoutingTAs(expected), endpoint.TAI.MCC, endpoint.TAI.MNC, endpoint.TAI.TAC)
}

func (s *Server) rejectSONTransfer(remoteAddr string, trigger *pdu.PDU, reason string) {
	s.log.Warn("s1ap: rejected SON configuration transfer", zap.String("remote", remoteAddr), zap.String("reason", reason))
	s.sendErrorIndication(remoteAddr, trigger, 0, 0, ies.CauseGroupProtocol, ies.CauseProtocolSemanticError,
		criticalityDiagnosticItem{IEID: pdu.IESONConfigurationTransferECT, Criticality: aper.CriticalityIgnore, TypeOfError: typeOfErrorNotUnderstood})
}
