// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"github.com/vectorcore/mme/internal/api"
	s6a "github.com/vectorcore/mme/internal/diameter/s6a"
	s11client "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/s1ap"
	"github.com/vectorcore/mme/internal/uecontext"
)

type managerInvariantSource interface {
	TryInvariantSnapshot() (uecontext.ManagerInvariantSnapshot, bool)
}

type s1InvariantSource interface {
	RuntimeInvariantSnapshot() (s1ap.S1RuntimeInvariantSnapshot, bool)
}

type s11InvariantSource interface {
	TransactionSnapshot() s11client.TransactionSnapshot
}

type s6aInvariantSource interface {
	InvariantSnapshot() s6a.S6AInvariantSnapshot
}

func newRuntimeInvariantProvider(
	manager managerInvariantSource,
	s1 s1InvariantSource,
	s11 s11InvariantSource,
	s6aSource s6aInvariantSource,
) api.RuntimeInvariantProvider {
	return api.NewRuntimeInvariantAggregator(
		func() (api.ManagerInvariantSnapshot, bool) {
			if manager == nil {
				return api.ManagerInvariantSnapshot{}, false
			}
			snapshot, ok := manager.TryInvariantSnapshot()
			if !ok {
				return api.ManagerInvariantSnapshot{}, false
			}
			return api.ManagerInvariantSnapshot{
				Generation:              snapshot.Generation,
				PrimaryContexts:         snapshot.PrimaryContexts,
				IMSIEntries:             snapshot.IMSIEntries,
				GUTIEntries:             snapshot.GUTIEntries,
				PrimaryWithoutLifetime:  snapshot.PrimaryWithoutLifetime,
				LifetimeWithoutPrimary:  snapshot.LifetimeWithoutPrimary,
				IMSIOrphans:             snapshot.IMSIOrphans,
				IMSIWrongPrimaryOwner:   snapshot.IMSIWrongPrimaryOwner,
				GUTIOrphans:             snapshot.GUTIOrphans,
				GUTIWrongPrimaryOwner:   snapshot.GUTIWrongPrimaryOwner,
				RemovalPendingContexts:  snapshot.RemovalPendingContexts,
				ActiveLifetimeLeases:    snapshot.ActiveLifetimeLeases,
				ActiveCancellableLeases: snapshot.ActiveCancellableLeases,
				ActiveOperationLeases:   snapshot.ActiveOperationLeases,
			}, snapshot.Generation != 0
		},
		func() (api.S1APInvariantSnapshot, bool) {
			if s1 == nil {
				return api.S1APInvariantSnapshot{}, false
			}
			snapshot, ok := s1.RuntimeInvariantSnapshot()
			if !ok {
				return api.S1APInvariantSnapshot{}, false
			}
			return api.S1APInvariantSnapshot{
				Generation:                        snapshot.Generation,
				ReplacementOperations:             snapshot.ReplacementOperations,
				GenericPagingCycles:               snapshot.GenericPagingCycles,
				DDNPagingCycles:                   snapshot.DDNPagingCycles,
				DDNWakeIntents:                    snapshot.DDNWakeIntents,
				DDNDispatches:                     snapshot.DDNDispatches,
				DDNFailureDispatches:              snapshot.DDNFailureDispatches,
				UEAssociationOperations:           snapshot.UEAssociationOperations,
				UEDDNDispatchOperations:           snapshot.UEDDNDispatchOperations,
				InitialUEOwnerPending:             snapshot.InitialUEOwnerPending,
				TerminalRemovalPending:            snapshot.TerminalRemovalPending,
				TerminalNetworkDetachPending:      snapshot.TerminalNetworkDetachPending,
				AssociationLossBarriers:           snapshot.AssociationLossBarriers,
				AssociationLossRABROperations:     snapshot.AssociationLossRABROperations,
				S1ReleaseOperations:               snapshot.S1ReleaseOperations,
				S1ReleaseRABROperations:           snapshot.S1ReleaseRABROperations,
				PendingConfirmedWrites:            snapshot.PendingConfirmedWrites,
				AssociationQueuedWrites:           snapshot.AssociationQueuedWrites,
				ActiveKernelWrites:                snapshot.ActiveKernelWrites,
				ClosingAssociationEpochs:          snapshot.ClosingAssociationEpochs,
				CreateBearerOwners:                snapshot.CreateBearerOwners,
				ERABProcedureOwners:               snapshot.ERABProcedureOwners,
				CreateBearerFinalOwners:           snapshot.CreateBearerFinalOwners,
				CSROwners:                         snapshot.CSROwners,
				AccessMBROwners:                   snapshot.AccessMBROwners,
				ProcedureMBROwners:                snapshot.ProcedureMBROwners,
				DSROwners:                         snapshot.DSROwners,
				LinkedDefaultOwners:               snapshot.LinkedDefaultOwners,
				ObsoleteS1Releases:                snapshot.ObsoleteS1Releases,
				ActiveObsoleteReleaseTimers:       snapshot.ActiveObsoleteReleaseTimers,
				ActiveObsoleteReleaseDispatches:   snapshot.ActiveObsoleteReleaseDispatches,
				ResetGates:                        snapshot.ResetGates,
				AssociationResetAdmissions:        snapshot.AssociationResetAdmissions,
				PartialResetReservations:          snapshot.PartialResetReservations,
				TemporaryReleaseReservations:      snapshot.TemporaryReleaseReservations,
				ActiveOperationTimers:             snapshot.ActiveOperationTimers,
				PendingTAUCompletionOwners:        snapshot.PendingTAUCompletionOwners,
				ActiveSGsTMSICompletionDispatches: snapshot.ActiveSGsTMSICompletionDispatches,
				TemporaryReleaseTombstones:        snapshot.TemporaryReleaseTombstones,
				DuplicatePartialResetOwnerEvents:  snapshot.DuplicatePartialResetOwnerEvents,
			}, snapshot.Generation != 0
		},
		func() (api.S11InvariantSnapshot, bool) {
			if s11 == nil {
				return api.S11InvariantSnapshot{}, false
			}
			snapshot := s11.TransactionSnapshot()
			return api.S11InvariantSnapshot{
				Generation:                   snapshot.Generation,
				PendingCSR:                   snapshot.PendingCSR,
				PendingMBR:                   snapshot.PendingMBR,
				PendingDSR:                   snapshot.PendingDSR,
				PendingRABR:                  snapshot.PendingRABR,
				PendingDDNFailure:            snapshot.PendingDDNFI,
				ActiveCSRMonitors:            snapshot.ActiveCSRMonitors,
				ActiveMBRMonitors:            snapshot.ActiveMBRMonitors,
				ActiveDSRMonitors:            snapshot.ActiveDSRMonitors,
				ActiveRABRMonitors:           snapshot.ActiveRABRMonitors,
				ActiveCSRCallbacks:           snapshot.ActiveCSRCallbacks,
				ActiveMBRCallbacks:           snapshot.ActiveMBRCallbacks,
				ActiveDSRCallbacks:           snapshot.ActiveDSRCallbacks,
				ActiveRABRCallbacks:          snapshot.ActiveRABRCallbacks,
				ActiveTriggeredResponseSends: snapshot.ActiveTriggeredResponseSends,
			}, snapshot.Generation != 0
		},
		func() (api.S6AInvariantSnapshot, bool) {
			if s6aSource == nil {
				return api.S6AInvariantSnapshot{}, false
			}
			snapshot := s6aSource.InvariantSnapshot()
			return api.S6AInvariantSnapshot{
				Generation:             snapshot.Generation,
				PendingAIR:             snapshot.PendingAIR,
				PendingULR:             snapshot.PendingULR,
				PendingECR:             snapshot.PendingECR,
				ActiveRequestTimers:    snapshot.ActiveRequestTimers,
				ActiveAnswerCallbacks:  snapshot.ActiveAnswerCallbacks,
				ActiveTimeoutCallbacks: snapshot.ActiveTimeoutCallbacks,
				ActiveOwnerLeases:      snapshot.ActiveOwnerLeases,
				ActiveRequestWireSends: snapshot.ActiveRequestWireSends,
			}, snapshot.Generation != 0
		},
	)
}
