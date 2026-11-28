// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

// gatewayGlobalENBID obtains the identity from the admitted S1 Setup topology,
// scoped to the UE's current SCTP association. Remote address/port and ECGI do
// not uniquely identify an eNB across reconnections or macro/home ID formats.
func (s *Server) gatewayGlobalENBID(remote string, epoch uint64) string {
	if remote == "" || epoch == 0 {
		return ""
	}
	s.associationMu.Lock()
	defer s.associationMu.Unlock()
	if !s.associationIsCurrent(remote, epoch) {
		return ""
	}
	enb := s.getENB(remote)
	if enb == nil {
		return ""
	}
	enb.mu.Lock()
	defer enb.mu.Unlock()
	if !enb.SetupComplete || enb.AssociationEpoch != epoch {
		return ""
	}
	return enb.GlobalENBID.Serialise()
}
