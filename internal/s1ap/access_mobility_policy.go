// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

// `.21` is the emergency break-before-make paging repair. Access-path
// mobility procedures which can originate a competing S11 Modify Bearer are
// deliberately fail-closed until their association/lifetime and multi-session
// ownership state machines land in `.22`.
const s1AccessMobilityEnabled = false

func (s *Server) s1AccessMobilityAllowed() bool {
	return s1AccessMobilityEnabled
}

// Same-MME X2 handover has its own grouped S11 owner and can be enabled
// independently of the older S1 handover and inter-MME TAU implementations.
func (s *Server) x2PathSwitchAllowed() bool { return true }
