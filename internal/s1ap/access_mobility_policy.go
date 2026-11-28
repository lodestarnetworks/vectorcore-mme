// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

// Each mobility procedure has its own admission policy.
func (s *Server) s1HandoverAllowed() bool { return s.cfg.S1Handover }

// S10 transport can be configured independently of permission to transfer a
// subscriber. Keep the transfer closed until both MMEs can fence ownership.
func (s *Server) interMMETAUAllowed() bool { return false }

// Same-MME X2 handover has its own grouped S11 owner and can be enabled
// independently of the older S1 handover and inter-MME TAU implementations.
func (s *Server) x2PathSwitchAllowed() bool { return true }
