// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// Keep two independent sessions while exercising retained-idle Reset recovery.
// The transaction tests separately cover the existing GBR terminal cleanup policy.
func beginX2ResetFixture(t *testing.T) (*x2TransactionFixture, []*gtpv2.ModifyBearerRequest) {
	t.Helper()
	f := newX2TransactionFixture(t)
	f.ue.Lock()
	delete(f.ue.DedicatedBearers, 7)
	f.ue.Unlock()
	list := x2CompleteRequest(t, f.ue.MMEUES1APID, 700, 8128)
	for i := range list {
		if list[i].ID == pdu.IEERABToBeSwitchedInDownlinkList {
			list[i].Value = buildPathSwitchUplinkListBytes(
				pathSwitchBearer{EBI: 5, TEID: 0x11223305, IP: net.ParseIP("198.51.100.163").To4()},
				pathSwitchBearer{EBI: 6, TEID: 0x11223306, IP: net.ParseIP("198.51.100.163").To4()})
		}
	}
	f.srv.handleMessageOnAssociation(f.target, 12, pdu.BuildInitiatingMessage(pdu.ProcPathSwitchRequest, aper.CriticalityReject, list))
	return f, []*gtpv2.ModifyBearerRequest{
		mustReceiveReplacementTest(t, f.s11.mbrCalls, "first X2 MBR"),
		mustReceiveReplacementTest(t, f.s11.mbrCalls, "second X2 MBR")}
}

func TestX2TargetResetWaitsForAllGatewayUpdatesAndRetirement(t *testing.T) {
	for _, kind := range []string{"full", "enb-only", "mme-only", "both"} {
		t.Run(kind, func(t *testing.T) {
			f, reqs := beginX2ResetFixture(t)
			rt := resetType{Kind: resetTypeS1Interface}
			if kind != "full" {
				rt.Kind = resetTypePartOfS1Interface
				rt.Items = []resetConnectionItem{{
					HasMMEUEID: kind != "enb-only", MMEUEID: f.ue.MMEUES1APID,
					HasENBUEID: kind != "mme-only", ENBUEID: 700}}
			}
			encoded, err := encodeResetType(rt)
			if err != nil {
				t.Fatal(err)
			}
			wire := pdu.BuildInitiatingMessage(pdu.ProcReset, aper.CriticalityReject, []pdu.ProtocolIE{
				{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: ies.EncodeCause(ies.CauseGroupProtocol, 0)},
				{ID: pdu.IEResetType, Criticality: aper.CriticalityReject, Value: encoded}})
			returned := make(chan struct{})
			go func() { f.srv.handleMessageOnAssociation(f.target, 12, wire); close(returned) }()
			deadline := time.Now().Add(time.Second)
			for {
				f.ue.Lock()
				pending := f.ue.S1ResetPending
				f.ue.Unlock()
				if pending {
					break
				}
				select {
				case <-returned:
					t.Fatal("Reset returned without joining X2 target")
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("Reset did not claim pending X2 target")
				}
				time.Sleep(time.Millisecond)
			}
			f.complete(reqs[0], x2MBRResponse(reqs[0]), nil)
			if len(f.targetWriter.writes) != 0 || len(f.s11.rabrCalls) != 0 {
				t.Fatal("Reset passed a live MBR")
			}
			f.complete(reqs[1], x2MBRResponse(reqs[1]), nil)
			requireX2Outcome(t, f.targetWriter, pdu.PDUTypeUnsuccessfulOutcome)
			for i := 0; i < 2; i++ {
				call := mustReceiveReplacementTest(t, f.s11.rabrCalls, "Reset RABR")
				if len(f.targetWriter.writes) != 0 {
					t.Fatal("Reset acknowledged before gateway retirement")
				}
				f.s11.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
			}
			ackRaw := mustReceiveReplacementTest(t, f.targetWriter.writes, "Reset Acknowledge")
			ack, err := pdu.Decode(ackRaw)
			if err != nil || ack.ProcedureCode != pdu.ProcReset || ack.Type != pdu.PDUTypeSuccessfulOutcome {
				t.Fatalf("unexpected Reset outcome: %+v %v", ack, err)
			}
			select {
			case <-returned:
			case <-time.After(time.Second):
				t.Fatal("Reset owner did not finish")
			}
			waitX2Operations(t, f, 0)
			f.ue.Lock()
			if f.ue.ECMState != emm.ECMIdle || f.ue.S1PathSwitchPending || f.ue.S1ResetPending || f.ue.ENBGlobalID != "" {
				t.Fatal("Reset left a stale access owner")
			}
			f.ue.Unlock()
			if got := f.srv.S1TupleInvariantSnapshot(); got.PartialResetReservations != 0 || got.AssociationResetAdmissions != 0 {
				t.Fatalf("Reset reservations leaked: %+v", got)
			}
		})
	}
}

func TestX2SourceAndTargetResetJoinSameRetirement(t *testing.T) {
	for _, targetFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "source-first", true: "target-first"}[targetFirst], func(t *testing.T) {
			f, reqs := beginX2ResetFixture(t)
			sourceItem := resetConnectionItem{HasMMEUEID: true, MMEUEID: f.ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 100}
			targetItem := sourceItem
			targetItem.ENBUEID = 700
			firstRemote, secondRemote, firstEpoch, secondEpoch := f.source, f.target, uint64(11), uint64(12)
			firstItem, secondItem := sourceItem, targetItem
			if targetFirst {
				firstRemote, secondRemote, firstEpoch, secondEpoch, firstItem, secondItem = secondRemote, firstRemote, secondEpoch, firstEpoch, secondItem, firstItem
			}
			matched, deferred, firstDone := f.srv.queueCurrentS1Reset(f.ue, firstRemote, firstEpoch, firstItem, "first-reset")
			if !matched || !deferred || firstDone == nil {
				t.Fatal("first Reset not deferred")
			}
			matched, deferred, secondDone := f.srv.queueCurrentS1Reset(f.ue, secondRemote, secondEpoch, secondItem, "second-reset")
			if !matched || !deferred || firstDone != secondDone {
				t.Fatal("second endpoint Reset did not join existing retirement")
			}
			for _, req := range reqs {
				f.complete(req, x2MBRResponse(req), nil)
			}
			requireX2Outcome(t, f.targetWriter, pdu.PDUTypeUnsuccessfulOutcome)
			for i := 0; i < 2; i++ {
				call := mustReceiveReplacementTest(t, f.s11.rabrCalls, "shared Reset RABR")
				select {
				case <-firstDone:
					t.Fatal("Reset completed before all RABRs")
				default:
				}
				f.s11.completeRABR(call, gtpv2.CauseRequestAccepted, call.req.MMES11TEID, nil)
			}
			select {
			case <-firstDone:
			case <-time.After(time.Second):
				t.Fatal("Reset completion did not close")
			}
			waitX2Operations(t, f, 0)
		})
	}
}

func TestX2TargetResetCannotHideTerminalCleanup(t *testing.T) {
	srv := newPathSwitchTestServer(NoopS11Client{})
	ue := srv.ueManager.Allocate()
	lifetime, ok := srv.ueManager.AcquireOperationLifetime(ue)
	if !ok {
		t.Fatal("operation lifetime")
	}
	ue.Lock()
	ue.S1AssociationOperations = 1
	ue.ENBGlobalID = "source"
	ue.S1AssociationEpoch = 11
	ue.ENBS1APID = 100
	ue.S1ResetPending = true
	ue.S1ResetRemote = "target"
	ue.S1ResetAssociationEpoch = 12
	ue.S1ResetMMEID = ue.MMEUES1APID
	ue.S1ResetENBID = 700
	ue.S1ResetDone = make(chan struct{})
	done := ue.S1ResetDone
	ue.S1TerminalRemovalPending = true
	ue.S1TerminalNetworkDetachPending = true
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	srv.finishUEAssociationOperationWithLifetime(ue, lifetime)
	select {
	case <-done:
	default:
		t.Fatal("target Reset completion stranded")
	}
	if _, ok := srv.ueManager.GetByMMEID(mmeID); ok {
		t.Fatal("Reset skip swallowed terminal removal")
	}
}

func TestX2LateResetJoinsRetirementAfterRadioTuplesCleared(t *testing.T) {
	for _, firstTarget := range []bool{false, true} {
		for _, sameEndpoint := range []bool{false, true} {
			for _, kind := range []string{"full", "enb-only", "mme-only", "both"} {
				name := map[bool]string{false: "source-first", true: "target-first"}[firstTarget] + "/" +
					map[bool]string{false: "other-endpoint", true: "duplicate"}[sameEndpoint] + "/" + kind
				t.Run(name, func(t *testing.T) {
					f, reqs := beginX2ResetFixture(t)
					firstRemote, lateRemote, firstEpoch, lateEpoch := f.source, f.target, uint64(11), uint64(12)
					firstENB, lateENB := uint32(100), uint32(700)
					if firstTarget {
						firstRemote, lateRemote, firstEpoch, lateEpoch, firstENB, lateENB = lateRemote, firstRemote, lateEpoch, firstEpoch, lateENB, firstENB
					}
					if sameEndpoint {
						lateRemote, lateEpoch, lateENB = firstRemote, firstEpoch, firstENB
					}
					mmeID := f.ue.MMEUES1APID
					matched, deferred, firstDone := f.srv.queueCurrentS1Reset(f.ue, firstRemote, firstEpoch,
						resetConnectionItem{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: firstENB}, "first-reset")
					if !matched || !deferred || firstDone == nil {
						t.Fatal("first Reset did not join X2")
					}
					for _, req := range reqs {
						f.complete(req, x2MBRResponse(req), nil)
					}
					requireX2Outcome(t, f.targetWriter, pdu.PDUTypeUnsuccessfulOutcome)
					firstRABR := mustReceiveReplacementTest(t, f.s11.rabrCalls, "first held RABR")
					secondRABR := mustReceiveReplacementTest(t, f.s11.rabrCalls, "second held RABR")
					f.ue.Lock()
					if f.ue.S1PathSwitchPending || f.ue.ENBGlobalID != "" || !f.ue.S1ResetPending {
						t.Fatal("test did not reach retirement after clearing radio tuples")
					}
					// A different epoch or explicit contradictory IDs cannot join
					// the preserved Reset owner merely through an old numeric ID.
					for _, invalid := range []struct {
						epoch uint64
						item  resetConnectionItem
					}{
						{lateEpoch + 1, resetConnectionItem{}},
						{lateEpoch, resetConnectionItem{HasENBUEID: true, ENBUEID: lateENB + 1}},
						{lateEpoch, resetConnectionItem{HasMMEUEID: true, MMEUEID: mmeID + 1}},
					} {
						if _, ok := pendingS1ResetEndpointLocked(f.ue, lateRemote, invalid.epoch, invalid.item); ok {
							t.Fatal("stale or contradictory Reset matched")
						}
					}
					f.ue.Unlock()
					var completions []<-chan struct{}
					var reservations []s1TupleResetReservationHandle
					if kind == "full" {
						completions = f.srv.handleENBResetOnAssociation(lateRemote, lateEpoch)
					} else {
						work := f.srv.handlePartialENBResetForAck(lateRemote, lateEpoch, []resetConnectionItem{{
							HasMMEUEID: kind != "enb-only", MMEUEID: mmeID,
							HasENBUEID: kind != "mme-only", ENBUEID: lateENB}})
						completions, reservations = work.completions, work.reservations
					}
					if len(completions) != 1 || completions[0] != firstDone {
						t.Fatalf("late Reset did not join original completion: %v", completions)
					}
					assertWaiting := func() {
						t.Helper()
						select {
						case <-firstDone:
							t.Fatal("Reset completed before all RABRs")
						default:
						}
					}
					assertWaiting()
					f.s11.completeRABR(firstRABR, gtpv2.CauseRequestAccepted, firstRABR.req.MMES11TEID, nil)
					assertWaiting()
					f.s11.completeRABR(secondRABR, gtpv2.CauseRequestAccepted, secondRABR.req.MMES11TEID, nil)
					select {
					case <-firstDone:
					case <-time.After(time.Second):
						t.Fatal("Reset completion did not close")
					}
					f.srv.releasePartialResetReservationsAfterAck(reservations)
					waitX2Operations(t, f, 0)
					f.ue.Lock()
					if f.ue.S1ResetOtherRemote != "" || f.ue.S1ResetOtherAssociationEpoch != 0 || f.ue.S1ResetOtherENBID != 0 {
						t.Fatal("other Reset endpoint leaked after cleanup")
					}
					f.ue.Unlock()
					if got := f.srv.S1TupleInvariantSnapshot(); got.PartialResetReservations != 0 {
						t.Fatalf("late Reset reservation leaked: %+v", got)
					}
				})
			}
		}
	}
}
