// Modified for the Lodestar Networks distribution of VectorCore MME.

package api

import (
	"context"

	"github.com/danielgtaylor/huma/v2"
)

const runtimeInvariantSchema = "lodestar-mme-runtime-invariants/v1"

// ManagerInvariantSnapshot is the identifiers-free Manager registry view.
type ManagerInvariantSnapshot struct {
	Generation              uint64 `json:"generation"`
	PrimaryContexts         int    `json:"primary_contexts"`
	IMSIEntries             int    `json:"imsi_entries"`
	GUTIEntries             int    `json:"guti_entries"`
	PrimaryWithoutLifetime  int    `json:"primary_without_lifetime"`
	LifetimeWithoutPrimary  int    `json:"lifetime_without_primary"`
	IMSIOrphans             int    `json:"imsi_orphans"`
	IMSIWrongPrimaryOwner   int    `json:"imsi_wrong_primary_owner"`
	GUTIOrphans             int    `json:"guti_orphans"`
	GUTIWrongPrimaryOwner   int    `json:"guti_wrong_primary_owner"`
	RemovalPendingContexts  int    `json:"removal_pending_contexts"`
	ActiveLifetimeLeases    int    `json:"active_lifetime_leases"`
	ActiveCancellableLeases int    `json:"active_cancellable_leases"`
	ActiveOperationLeases   int    `json:"active_operation_leases"`
}

// S1APInvariantSnapshot is the identifiers-free S1 ownership view. The two
// final process-life diagnostics are intentionally not quiescence gauges.
type S1APInvariantSnapshot struct {
	Generation                        uint64 `json:"generation"`
	ReplacementOperations             int    `json:"replacement_operations"`
	GenericPagingCycles               int    `json:"generic_paging_cycles"`
	DDNPagingCycles                   int    `json:"ddn_paging_cycles"`
	DDNWakeIntents                    int    `json:"ddn_wake_intents"`
	DDNDispatches                     int    `json:"ddn_dispatches"`
	DDNFailureDispatches              int    `json:"ddn_failure_dispatches"`
	UEAssociationOperations           int    `json:"ue_association_operations"`
	UEDDNDispatchOperations           int    `json:"ue_ddn_dispatch_operations"`
	InitialUEOwnerPending             int    `json:"initial_ue_owner_pending"`
	TerminalRemovalPending            int    `json:"terminal_removal_pending"`
	TerminalNetworkDetachPending      int    `json:"terminal_network_detach_pending"`
	AssociationLossBarriers           int    `json:"association_loss_barriers"`
	AssociationLossRABROperations     int    `json:"association_loss_rabr_operations"`
	S1ReleaseOperations               int    `json:"s1_release_operations"`
	S1ReleaseRABROperations           int    `json:"s1_release_rabr_operations"`
	PendingConfirmedWrites            int    `json:"pending_confirmed_writes"`
	AssociationQueuedWrites           int    `json:"association_queued_writes"`
	ActiveKernelWrites                int    `json:"active_kernel_writes"`
	ClosingAssociationEpochs          int    `json:"closing_association_epochs"`
	CreateBearerOwners                int    `json:"create_bearer_owners"`
	ERABProcedureOwners               int    `json:"erab_procedure_owners"`
	CreateBearerFinalOwners           int    `json:"create_bearer_final_owners"`
	CSROwners                         int    `json:"csr_owners"`
	AccessMBROwners                   int    `json:"access_mbr_owners"`
	ProcedureMBROwners                int    `json:"procedure_mbr_owners"`
	DSROwners                         int    `json:"dsr_owners"`
	LinkedDefaultOwners               int    `json:"linked_default_owners"`
	ObsoleteS1Releases                int    `json:"obsolete_s1_releases"`
	ActiveObsoleteReleaseTimers       int    `json:"active_obsolete_release_timers"`
	ActiveObsoleteReleaseDispatches   int    `json:"active_obsolete_release_dispatches"`
	ResetGates                        int    `json:"reset_gates"`
	AssociationResetAdmissions        int    `json:"association_reset_admissions"`
	PartialResetReservations          int    `json:"partial_reset_reservations"`
	TemporaryReleaseReservations      int    `json:"temporary_release_reservations"`
	ActiveOperationTimers             int    `json:"active_operation_timers"`
	PendingTAUCompletionOwners        int    `json:"pending_tau_completion_owners"`
	ActiveSGsTMSICompletionDispatches int    `json:"active_sgs_tmsi_completion_dispatches"`
	TemporaryReleaseTombstones        int    `json:"temporary_release_tombstones"`
	DuplicatePartialResetOwnerEvents  uint64 `json:"duplicate_partial_reset_owner_events"`
}

// S11InvariantSnapshot is the identifiers-free exact S11 transaction view.
type S11InvariantSnapshot struct {
	Generation          uint64 `json:"generation"`
	PendingCSR          int    `json:"pending_csr"`
	PendingMBR          int    `json:"pending_mbr"`
	PendingDSR          int    `json:"pending_dsr"`
	PendingRABR         int    `json:"pending_rabr"`
	PendingDDNFailure   int    `json:"pending_ddn_failure"`
	ActiveCSRMonitors   int    `json:"active_csr_monitors"`
	ActiveMBRMonitors   int    `json:"active_mbr_monitors"`
	ActiveDSRMonitors   int    `json:"active_dsr_monitors"`
	ActiveRABRMonitors  int    `json:"active_rabr_monitors"`
	ActiveCSRCallbacks  int    `json:"active_csr_callbacks"`
	ActiveMBRCallbacks  int    `json:"active_mbr_callbacks"`
	ActiveDSRCallbacks  int    `json:"active_dsr_callbacks"`
	ActiveRABRCallbacks int    `json:"active_rabr_callbacks"`
	// ActiveTriggeredResponseSends covers the complete resolve-and-write
	// lifetime of triggered S11 responses. It is deliberately separate from
	// pending transactions because a response can still be blocked in the
	// transport after its request owner has otherwise settled.
	ActiveTriggeredResponseSends int `json:"active_triggered_response_sends"`
}

// S6AInvariantSnapshot is the identifiers-free exact S6a/S13 request-owner
// view. A request remains represented by exactly one owner from admission
// through either answer or timeout settlement; this makes late Diameter
// answers and reused MME identifiers observable instead of silently green.
type S6AInvariantSnapshot struct {
	Generation             uint64 `json:"generation"`
	PendingAIR             int    `json:"pending_air"`
	PendingULR             int    `json:"pending_ulr"`
	PendingECR             int    `json:"pending_ecr"`
	ActiveRequestTimers    int    `json:"active_request_timers"`
	ActiveAnswerCallbacks  int    `json:"active_answer_callbacks"`
	ActiveTimeoutCallbacks int    `json:"active_timeout_callbacks"`
	ActiveOwnerLeases      int    `json:"active_owner_leases"`
	ActiveRequestWireSends int    `json:"active_request_wire_sends"`
}

// RuntimeInvariantSnapshot is returned only after the provider has obtained
// two identical per-subsystem samples without holding locks across providers.
type RuntimeInvariantSnapshot struct {
	Manager ManagerInvariantSnapshot `json:"manager"`
	S1AP    S1APInvariantSnapshot    `json:"s1ap"`
	S11     S11InvariantSnapshot     `json:"s11"`
	S6A     S6AInvariantSnapshot     `json:"s6a"`
}

type runtimeInvariantBody struct {
	ContractSchema string                   `json:"schema"`
	Coherent       bool                     `json:"coherent"`
	Quiescent      bool                     `json:"quiescent"`
	Manager        ManagerInvariantSnapshot `json:"manager"`
	S1AP           S1APInvariantSnapshot    `json:"s1ap"`
	S11            S11InvariantSnapshot     `json:"s11"`
	S6A            S6AInvariantSnapshot     `json:"s6a"`
}

type runtimeInvariantOutput struct {
	Body runtimeInvariantBody
}

func (s *Server) getRuntimeInvariants(_ context.Context, _ *struct{}) (*runtimeInvariantOutput, error) {
	if s.invariants == nil {
		return nil, huma.Error503ServiceUnavailable("runtime invariant provider is not available")
	}
	snapshot, coherent := s.invariants.RuntimeInvariantSnapshot()
	if !coherent || !snapshot.valid() {
		return nil, huma.Error503ServiceUnavailable("runtime invariant snapshot is unstable or invalid")
	}
	out := &runtimeInvariantOutput{}
	out.Body.ContractSchema = runtimeInvariantSchema
	out.Body.Coherent = true
	out.Body.Manager = snapshot.Manager
	out.Body.S1AP = snapshot.S1AP
	out.Body.S11 = snapshot.S11
	out.Body.S6A = snapshot.S6A
	out.Body.Quiescent = snapshot.quiescent()
	return out, nil
}

func (s RuntimeInvariantSnapshot) valid() bool {
	if s.Manager.Generation == 0 || s.S1AP.Generation == 0 || s.S11.Generation == 0 ||
		s.S6A.Generation == 0 {
		return false
	}
	manager := []int{
		s.Manager.PrimaryContexts, s.Manager.IMSIEntries, s.Manager.GUTIEntries,
		s.Manager.PrimaryWithoutLifetime, s.Manager.LifetimeWithoutPrimary,
		s.Manager.IMSIOrphans, s.Manager.IMSIWrongPrimaryOwner,
		s.Manager.GUTIOrphans, s.Manager.GUTIWrongPrimaryOwner,
		s.Manager.RemovalPendingContexts, s.Manager.ActiveLifetimeLeases,
		s.Manager.ActiveCancellableLeases, s.Manager.ActiveOperationLeases,
	}
	s1ap := []int{
		s.S1AP.ReplacementOperations, s.S1AP.GenericPagingCycles,
		s.S1AP.DDNPagingCycles, s.S1AP.DDNWakeIntents, s.S1AP.DDNDispatches,
		s.S1AP.DDNFailureDispatches, s.S1AP.UEAssociationOperations,
		s.S1AP.UEDDNDispatchOperations, s.S1AP.InitialUEOwnerPending,
		s.S1AP.TerminalRemovalPending, s.S1AP.TerminalNetworkDetachPending,
		s.S1AP.AssociationLossBarriers,
		s.S1AP.AssociationLossRABROperations, s.S1AP.S1ReleaseOperations,
		s.S1AP.S1ReleaseRABROperations, s.S1AP.PendingConfirmedWrites,
		s.S1AP.AssociationQueuedWrites, s.S1AP.ActiveKernelWrites,
		s.S1AP.ClosingAssociationEpochs,
		s.S1AP.CreateBearerOwners, s.S1AP.ERABProcedureOwners,
		s.S1AP.CreateBearerFinalOwners, s.S1AP.CSROwners,
		s.S1AP.AccessMBROwners, s.S1AP.ProcedureMBROwners, s.S1AP.DSROwners,
		s.S1AP.LinkedDefaultOwners, s.S1AP.ObsoleteS1Releases,
		s.S1AP.ActiveObsoleteReleaseTimers, s.S1AP.ActiveObsoleteReleaseDispatches,
		s.S1AP.ResetGates, s.S1AP.AssociationResetAdmissions,
		s.S1AP.PartialResetReservations, s.S1AP.TemporaryReleaseReservations,
		s.S1AP.ActiveOperationTimers,
		s.S1AP.PendingTAUCompletionOwners,
		s.S1AP.ActiveSGsTMSICompletionDispatches,
		s.S1AP.TemporaryReleaseTombstones,
	}
	s11 := []int{
		s.S11.PendingCSR, s.S11.PendingMBR, s.S11.PendingDSR,
		s.S11.PendingRABR, s.S11.PendingDDNFailure,
		s.S11.ActiveCSRMonitors, s.S11.ActiveMBRMonitors,
		s.S11.ActiveDSRMonitors, s.S11.ActiveRABRMonitors,
		s.S11.ActiveCSRCallbacks, s.S11.ActiveMBRCallbacks,
		s.S11.ActiveDSRCallbacks, s.S11.ActiveRABRCallbacks,
		s.S11.ActiveTriggeredResponseSends,
	}
	s6a := []int{
		s.S6A.PendingAIR, s.S6A.PendingULR, s.S6A.PendingECR,
		s.S6A.ActiveRequestTimers, s.S6A.ActiveAnswerCallbacks,
		s.S6A.ActiveTimeoutCallbacks, s.S6A.ActiveOwnerLeases,
		s.S6A.ActiveRequestWireSends,
	}
	for _, group := range [][]int{manager, s1ap, s11, s6a} {
		for _, value := range group {
			if value < 0 {
				return false
			}
		}
	}
	pendingS6A := s.S6A.PendingAIR + s.S6A.PendingULR + s.S6A.PendingECR
	return s.Manager.ActiveLifetimeLeases ==
		s.Manager.ActiveCancellableLeases+s.Manager.ActiveOperationLeases &&
		s.S1AP.ObsoleteS1Releases == s.S1AP.ActiveObsoleteReleaseTimers+
			s.S1AP.ActiveObsoleteReleaseDispatches &&
		s.S6A.ActiveRequestTimers == pendingS6A &&
		s.S6A.ActiveOwnerLeases == pendingS6A+s.S6A.ActiveAnswerCallbacks+
			s.S6A.ActiveTimeoutCallbacks
}

func (s RuntimeInvariantSnapshot) quiescent() bool {
	manager := s.Manager
	managerQuiescent := manager.PrimaryWithoutLifetime == 0 &&
		manager.LifetimeWithoutPrimary == 0 && manager.IMSIOrphans == 0 &&
		manager.IMSIWrongPrimaryOwner == 0 && manager.GUTIOrphans == 0 &&
		manager.GUTIWrongPrimaryOwner == 0 && manager.RemovalPendingContexts == 0 &&
		manager.ActiveLifetimeLeases == 0 && manager.ActiveCancellableLeases == 0 &&
		manager.ActiveOperationLeases == 0

	s1ap := s.S1AP
	s1apQuiescent := s1ap.ReplacementOperations == 0 && s1ap.GenericPagingCycles == 0 &&
		s1ap.DDNPagingCycles == 0 && s1ap.DDNWakeIntents == 0 &&
		s1ap.DDNDispatches == 0 && s1ap.DDNFailureDispatches == 0 &&
		s1ap.UEAssociationOperations == 0 && s1ap.UEDDNDispatchOperations == 0 &&
		s1ap.InitialUEOwnerPending == 0 && s1ap.TerminalRemovalPending == 0 &&
		s1ap.TerminalNetworkDetachPending == 0 &&
		s1ap.AssociationLossBarriers == 0 && s1ap.AssociationLossRABROperations == 0 &&
		s1ap.S1ReleaseOperations == 0 && s1ap.S1ReleaseRABROperations == 0 &&
		s1ap.PendingConfirmedWrites == 0 && s1ap.AssociationQueuedWrites == 0 &&
		s1ap.ActiveKernelWrites == 0 && s1ap.ClosingAssociationEpochs == 0 &&
		s1ap.CreateBearerOwners == 0 &&
		s1ap.ERABProcedureOwners == 0 && s1ap.CreateBearerFinalOwners == 0 &&
		s1ap.CSROwners == 0 && s1ap.AccessMBROwners == 0 &&
		s1ap.ProcedureMBROwners == 0 && s1ap.DSROwners == 0 &&
		s1ap.LinkedDefaultOwners == 0 && s1ap.ObsoleteS1Releases == 0 &&
		s1ap.ActiveObsoleteReleaseTimers == 0 && s1ap.ActiveObsoleteReleaseDispatches == 0 &&
		s1ap.ResetGates == 0 && s1ap.AssociationResetAdmissions == 0 &&
		s1ap.PartialResetReservations == 0 && s1ap.TemporaryReleaseReservations == 0 &&
		s1ap.ActiveOperationTimers == 0 &&
		s1ap.PendingTAUCompletionOwners == 0 &&
		s1ap.ActiveSGsTMSICompletionDispatches == 0

	s11 := s.S11
	s11Quiescent := s11.PendingCSR == 0 && s11.PendingMBR == 0 &&
		s11.PendingDSR == 0 && s11.PendingRABR == 0 && s11.PendingDDNFailure == 0 &&
		s11.ActiveCSRMonitors == 0 && s11.ActiveMBRMonitors == 0 &&
		s11.ActiveDSRMonitors == 0 && s11.ActiveRABRMonitors == 0 &&
		s11.ActiveCSRCallbacks == 0 && s11.ActiveMBRCallbacks == 0 &&
		s11.ActiveDSRCallbacks == 0 && s11.ActiveRABRCallbacks == 0 &&
		s11.ActiveTriggeredResponseSends == 0

	s6a := s.S6A
	s6aQuiescent := s6a.PendingAIR == 0 && s6a.PendingULR == 0 &&
		s6a.PendingECR == 0 && s6a.ActiveRequestTimers == 0 &&
		s6a.ActiveAnswerCallbacks == 0 && s6a.ActiveTimeoutCallbacks == 0 &&
		s6a.ActiveOwnerLeases == 0 && s6a.ActiveRequestWireSends == 0

	return managerQuiescent && s1apQuiescent && s11Quiescent && s6aQuiescent
}
