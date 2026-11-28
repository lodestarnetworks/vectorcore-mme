// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

func TestT3485ProductionDuration(t *testing.T) {
	if t3485Duration != 8*time.Second {
		t.Fatalf("T3485 duration got %s, want 8s", t3485Duration)
	}
	if t3485MaxRetransmits != 4 {
		t.Fatalf("T3485 retransmissions got %d, want 4", t3485MaxRetransmits)
	}
}

func TestDefaultBearerAcceptStopsT3485(t *testing.T) {
	srv := newTestServer(&mockS11{})
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, ActivationTimerActive: true, ActivationTimerGeneration: 7}
	ue.Unlock()

	if err := srv.handleStandaloneBearerAccept(ue, &esm.ActivateDefaultEPSBearerContextAccept{EPSBearerID: 6}, zap.NewNop()); err != nil {
		t.Fatalf("handleStandaloneBearerAccept: %v", err)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	if pdn.ActivationTimerActive || pdn.ActivationTimerGeneration != 8 {
		ue.Unlock()
		t.Fatalf("T3485 was not invalidated: active=%v generation=%d", pdn.ActivationTimerActive, pdn.ActivationTimerGeneration)
	}
	ue.Unlock()
}

func TestS1ReleaseRetainsCompletedIMSDefaultBearerAfterAccessClear(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN:                            "ims",
		DefaultEBI:                     6,
		SGWAddress:                     "198.51.100.146:2123",
		SGWC_TEID:                      0x01020304,
		LocalS11TEID:                   0x01020305,
		NetworkBearerSessionGeneration: 7,
		NASAccepted:                    true,
		ERABEstablished:                true,
		ModifyBearerSent:               true,
		ModifyBearerAccepted:           true,
		State:                          "active",
		LastSuccessfulS11Procedure:     "modify-bearer-response",
	}
	clearUEAccessPathsLocked(ue)
	ue.Unlock()

	if cleaned := srv.terminateIncompleteIMSActivationForS1Release(ue); cleaned {
		t.Fatal("completed IMS default bearer was classified as incomplete after access clear")
	}
	if len(mock.dsrCalls) != 0 {
		t.Fatalf("completed IMS default bearer caused Delete Session: %+v", mock.dsrCalls)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	ue.Unlock()
	if pdn == nil || !pdn.NASAccepted || pdn.SGWC_TEID == 0 ||
		pdn.NetworkBearerSessionGeneration == 0 || pdn.LastSuccessfulS11Procedure != "modify-bearer-response" {
		t.Fatalf("completed IMS PDN was not retained intact: %+v", pdn)
	}
}

func TestS1ReleaseCleansIMSDefaultBearerWithoutDurableMBRSuccess(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.LocalS11TEID = 0x01020305
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN:                            "ims",
		DefaultEBI:                     6,
		SGWAddress:                     "198.51.100.146:2123",
		SGWC_TEID:                      0x01020304,
		LocalS11TEID:                   0x01020305,
		NetworkBearerSessionGeneration: 7,
		NASAccepted:                    true,
		State:                          "idle",
		LastSuccessfulS11Procedure:     "create-session-response",
	}
	ue.Unlock()

	if cleaned := srv.terminateIncompleteIMSActivationForS1Release(ue); !cleaned {
		t.Fatal("IMS default bearer without a successful MBR was retained")
	}
	if len(mock.dsrCalls) != 1 || mock.dsrCalls[0].EBI != 6 {
		t.Fatalf("incomplete IMS default bearer Delete Session calls got %+v, want one EBI 6", mock.dsrCalls)
	}
}

func TestDefaultBearerRejectStopsT3485AndCleansIMSPDN(t *testing.T) {
	mock := &mockS11{}
	srv := newTestServer(mock)
	ue := srv.ueManager.Allocate()
	mmeID := ue.MMEUES1APID
	ue.Lock()
	ue.LocalS11TEID = 0x01020305
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, NASAccepted: true, State: "active"}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN: "ims", DefaultEBI: 6, SGWAddress: "198.51.100.146:2123", SGWC_TEID: 0x01020304,
		LocalS11TEID:          0x01020305,
		ActivationTimerActive: true, ActivationTimerGeneration: 4, State: "access-established",
	}
	ue.Unlock()

	if err := srv.handleStandaloneBearerReject(ue, &esm.BearerProcedureResponse{EPSBearerID: 6, Cause: 0x1f}, zap.NewNop()); err != nil {
		t.Fatalf("handleStandaloneBearerReject: %v", err)
	}
	if len(mock.dsrCalls) != 1 || mock.dsrCalls[0].EBI != 6 {
		t.Fatalf("Delete Session calls got %+v, want one IMS EBI 6 request", mock.dsrCalls)
	}
	ue.Lock()
	pdn := ue.PDNs["ims"]
	if pdn == nil || pdn.ActivationTimerActive || pdn.ActivationTimerGeneration != 5 || pdn.State != "pdn-disconnect-delete-session-pending" {
		ue.Unlock()
		t.Fatalf("IMS reject state got %+v", pdn)
	}
	ue.Unlock()

	completeOwnedDSRForTest(t, srv, mmeID, 6, nil)
	ue.Lock()
	_, imsPresent := ue.PDNs["ims"]
	internet := ue.PDNs["internet"]
	ue.Unlock()
	if imsPresent || internet == nil || !internet.NASAccepted {
		t.Fatalf("IMS cleanup affected PDNs: ims_present=%v internet=%+v", imsPresent, internet)
	}
}

func TestContextRemoveInvalidatesActivationTimers(t *testing.T) {
	srv := newTestServer(&mockS11{})
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, ActivationTimerActive: true, ActivationTimerGeneration: 2}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{AssignedEBI: 7, ActivationTimerActive: true, ActivationTimerGeneration: 3}
	ue.Unlock()
	srv.ueManager.Remove(ue)
	ue.Lock()
	pdn := ue.PDNs["ims"]
	proc := ue.DedicatedBearers[7]
	if pdn.ActivationTimerActive || pdn.ActivationTimerGeneration != 3 || proc.ActivationTimerActive || proc.ActivationTimerGeneration != 4 {
		ue.Unlock()
		t.Fatalf("terminal removal did not invalidate activation timers: pdn=%+v proc=%+v", pdn, proc)
	}
	ue.Unlock()
}

func TestResetAbortsAdmittedT3485BeforeNASOrTimerRearm(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		install   func(*uecontext.Context)
		invoke    func(*Server, *uecontext.Context)
		active    func(*uecontext.Context) bool
	}{
		{
			name: "default", operation: "default-t3485-expiry",
			install: func(ue *uecontext.Context) {
				ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, ActivationPlainNAS: []byte{0x02, 0x01}, ActivationTimerActive: true, ActivationTimerGeneration: 7}
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onDefaultT3485Expiry(ue.MMEUES1APID, ue, 6, 7) },
			active: func(ue *uecontext.Context) bool { return ue.PDNs["ims"].ActivationTimerActive },
		},
		{
			name: "dedicated", operation: "dedicated-t3485-expiry",
			install: func(ue *uecontext.Context) {
				proc := &uecontext.DedicatedBearerContext{AssignedEBI: 7, ActivationNAS: []byte{0x27, 0x01}, ActivationPlainNAS: []byte{0x02, 0x01}, ActivationTimerActive: true, ActivationTimerGeneration: 9}
				ue.PendingBearerTransactions["tx"] = &uecontext.DedicatedBearerTransaction{ID: "tx", Kind: bearerTxCreate, Bearers: map[uint8]*uecontext.DedicatedBearerContext{7: proc}}
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onDedicatedT3485Expiry(ue.MMEUES1APID, ue, "tx", 7, 9) },
			active: func(ue *uecontext.Context) bool {
				return ue.PendingBearerTransactions["tx"].Bearers[7].ActivationTimerActive
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			const remote = "192.0.2.164:36412"
			out := make(chan []byte, 2)
			srv.sends.Store(remote, (chan<- []byte)(out))
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMConnected)
			ue.ENBGlobalID = remote
			ue.ENBS1APID = 0 // present zero is a valid eNB UE S1AP ID
			ue.S1BindingState = uecontext.S1BindingActive
			ue.S1BindingGeneration = 3
			tc.install(ue)
			ue.Unlock()

			admitted := make(chan struct{})
			resume := make(chan struct{})
			srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
				if name == tc.operation && got == ue {
					close(admitted)
					<-resume
				}
			}
			done := make(chan struct{})
			go func() {
				tc.invoke(srv, ue)
				close(done)
			}()
			<-admitted
			matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
				HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
			}, "t3485-race")
			if !matched || !deferred || resetDone == nil {
				t.Fatalf("Reset did not defer behind admitted T3485: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
			}
			close(resume)
			<-done
			select {
			case <-resetDone:
			case <-time.After(time.Second):
				t.Fatal("Reset did not complete after T3485 aborted")
			}
			select {
			case got := <-out:
				t.Fatalf("T3485 emitted NAS after Reset publication: %x", got)
			default:
			}
			ue.Lock()
			stillActive := tc.active(ue)
			dlCount := uint32(ue.DLNASCount)
			ue.Unlock()
			if stillActive || dlCount != 0 {
				t.Fatalf("Reset left T3485 owner/count live: active=%v dl_count=%d", stillActive, dlCount)
			}
		})
	}
}

func TestT3485OperationLifetimeWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	srv := newTestServer(&mockS11{})
	const remote = "192.0.2.165:36412"
	out := make(chan []byte, 2)
	srv.sends.Store(remote, (chan<- []byte)(out))
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.ENBGlobalID = remote
	ue.ENBS1APID = 8
	ue.S1BindingState = uecontext.S1BindingActive
	ue.S1BindingGeneration = 4
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, ActivationPlainNAS: []byte{0x02, 0x01}, ActivationTimerActive: true, ActivationTimerGeneration: 11}
	ue.Unlock()

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "default-t3485-expiry" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.onDefaultT3485Expiry(ue.MMEUES1APID, ue, 6, 11)
		close(callbackDone)
	}()
	<-admitted
	removed := make(chan bool, 1)
	go func() { removed <- srv.ueManager.Remove(ue) }()
	deadline := time.After(time.Second)
	for !srv.ueManager.RemovalPending(ue) {
		select {
		case <-deadline:
			t.Fatal("Manager removal did not reach lifetime drain")
		default:
		}
	}
	snapshot := srv.ueManager.InvariantSnapshot()
	if snapshot.RemovalPendingContexts != 1 || snapshot.ActiveOperationLeases == 0 {
		t.Fatalf("removal did not wait on admitted T3485 lifetime: %+v", snapshot)
	}
	close(resume)
	<-callbackDone
	if !<-removed {
		t.Fatal("Manager removal lost terminal ownership")
	}
	if _, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
		t.Fatal("UE remained indexed after admitted T3485 drained")
	}
}

func TestT3485RearmsBoundedProcedureWhenS1IsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		install func(*uecontext.Context)
		invoke  func(*Server, *uecontext.Context)
		state   func(*uecontext.Context) (active bool, generation uint64, retries uint8, ebi uint8)
	}{
		{
			name: "default",
			install: func(ue *uecontext.Context) {
				ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, ActivationPlainNAS: []byte{0x02, 0x01}, ActivationTimerActive: true, ActivationTimerGeneration: 7}
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onDefaultT3485Expiry(ue.MMEUES1APID, ue, 6, 7) },
			state: func(ue *uecontext.Context) (bool, uint64, uint8, uint8) {
				pdn := ue.PDNs["ims"]
				return pdn.ActivationTimerActive, pdn.ActivationTimerGeneration, pdn.ActivationRetryCount, pdn.DefaultEBI
			},
		},
		{
			name: "dedicated",
			install: func(ue *uecontext.Context) {
				proc := &uecontext.DedicatedBearerContext{AssignedEBI: 7, ActivationPlainNAS: []byte{0x02, 0x01}, ActivationTimerActive: true, ActivationTimerGeneration: 9}
				ue.PendingBearerTransactions["tx"] = &uecontext.DedicatedBearerTransaction{ID: "tx", Kind: bearerTxCreate, Bearers: map[uint8]*uecontext.DedicatedBearerContext{7: proc}}
			},
			invoke: func(s *Server, ue *uecontext.Context) { s.onDedicatedT3485Expiry(ue.MMEUES1APID, ue, "tx", 7, 9) },
			state: func(ue *uecontext.Context) (bool, uint64, uint8, uint8) {
				proc := ue.PendingBearerTransactions["tx"].Bearers[7]
				return proc.ActivationTimerActive, proc.ActivationTimerGeneration, proc.ActivationRetryCount, proc.AssignedEBI
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.SetEMMState(emm.StateRegistered)
			ue.SetECMState(emm.ECMIdle)
			ue.S1BindingState = uecontext.S1BindingReleased
			ue.S1BindingGeneration = 4
			tc.install(ue)
			ue.Unlock()

			tc.invoke(srv, ue)
			ue.Lock()
			active, generation, retries, ebi := tc.state(ue)
			ue.Unlock()
			if !active || retries != 1 {
				t.Fatalf("unavailable-S1 state active=%t retries=%d, want true/1", active, retries)
			}
			if !ue.HasTimer(t3485TimerName(ebi)) {
				t.Fatalf("generation %d has no rearmed T3485", generation)
			}
			ue.Lock()
			ue.StopAllTimers()
			ue.Unlock()
		})
	}
}
