// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// operCfgWithName returns an OperatorConfig with a full name configured and EMM Information enabled.
func operCfgWithName(full, short string) config.OperatorConfig {
	var cfg config.OperatorConfig
	cfg.Name.Full = full
	cfg.Name.Short = short
	cfg.Name.ShowFull = full != ""
	cfg.Name.ShowShort = short != ""
	cfg.Name.Encoding = "gsm7"
	cfg.Name.AddCountryInitials = false
	cfg.EMMInformation.Enabled = true
	cfg.EMMInformation.SendAfterAttach = true
	cfg.EMMInformation.SendAfterTAU = true
	return cfg
}

// fakeKeys returns a 16-byte slice for use as a fake NAS key in tests.
func fakeKeys() []byte {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// TestSendEMMInformation_NoSecurity verifies that when the UE has no KNASint,
// the function increments the no_security counter and does not attempt a send.
func TestSendEMMInformation_NoSecurity(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("Test Net", "TN")

	const addr = "192.0.2.8:36412"
	registerTestENB(srv, addr)

	ue := allocateTestUE(srv, addr, 0, true)
	// Leave KNASint/KNASenc empty (no security context yet)

	before := counterVecValue(metrics.EMMInformationTotal, "attach", "no_security")
	srv.sendEMMInformation(ue.MMEUES1APID, "attach", srv.log)
	after := counterVecValue(metrics.EMMInformationTotal, "attach", "no_security")

	if after-before != 1 {
		t.Errorf("no_security counter: delta=%.0f, want 1", after-before)
	}
}

// TestSendEMMInformation_Sent verifies that a UE with security keys receives an
// integrity-protected EMM Information PDU and the sent counter is incremented.
func TestSendEMMInformation_Sent(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("Test Net", "TN")

	const addr = "192.0.2.8:36412"
	ch := registerTestENBWithChan(srv, addr)

	ue := allocateTestUE(srv, addr, 0, true)
	ue.Lock()
	ue.ENBS1APID = 101
	ue.S1BindingState = uecontext.S1BindingActive
	ue.IntAlg = security.AlgIDEIA0 // null integrity — computes zero MAC, always succeeds
	ue.EncAlg = security.AlgIDEEA0 // null ciphering
	ue.KNASint = fakeKeys()
	ue.KNASenc = fakeKeys()
	mmeUEID := ue.MMEUES1APID
	startDLCount := uint32(ue.DLNASCount)
	ue.Unlock()

	before := counterVecValue(metrics.EMMInformationTotal, "attach", "sent")
	srv.sendEMMInformation(mmeUEID, "attach", srv.log)
	after := counterVecValue(metrics.EMMInformationTotal, "attach", "sent")

	if after-before != 1 {
		t.Errorf("sent counter: delta=%.0f, want 1", after-before)
	}

	// The PDU should have arrived in the sends channel.
	if len(ch) == 0 {
		t.Fatal("expected a PDU in the sends channel, channel is empty")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, <-ch)
	if len(gotNAS) < 6 {
		t.Fatalf("protected NAS too short: %x", gotNAS)
	}
	if got, want := gotNAS[0], byte(emm.PDEPSMobilityMgmt|(emm.SecurityHeaderIntegrityAndCipher<<4)); got != want {
		t.Fatalf("security header byte got 0x%02x, want 0x%02x", got, want)
	}
	if got, want := gotNAS[5], byte(startDLCount); got != want {
		t.Fatalf("NAS sequence got %d, want %d", got, want)
	}
	ue.Lock()
	if got, want := uint32(ue.DLNASCount), startDLCount+1; got != want {
		ue.Unlock()
		t.Fatalf("DL NAS count after send got %d, want %d", got, want)
	}
	if got, want := ue.LastDownlinkNASMessage, "EMM Information"; got != want {
		ue.Unlock()
		t.Fatalf("last downlink got %q, want %q", got, want)
	}
	ue.Unlock()
	plain := gotNAS[6:]
	if len(plain) < 2 || plain[0] != 0x07 || plain[1] != emm.MsgEMMInformation {
		t.Fatalf("plain NAS is not EMM Information: %x", plain)
	}
	wantPlain := emm.EncodeEMMInformation("Test Net", true, "TN", true, "gsm7", false, false, 0, 0)
	if !bytes.Equal(plain, wantPlain) {
		t.Fatalf("plain EMM Information got %x, want %x", plain, wantPlain)
	}
}

func TestSendEMMInformationAllowsZeroENBUEID(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("Test Net", "TN")

	const addr = "192.0.2.24:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 0)
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	if result := srv.sendEMMInformation(mmeUEID, "zero-enb-ue-id", srv.log); result != emmInformationSent {
		t.Fatalf("zero-ID EMM Information result got %d, want %d", result, emmInformationSent)
	}
	select {
	case raw := <-ch:
		plain := decodeDownlinkNASFromRawPDU(t, raw)[6:]
		if len(plain) < 2 || plain[1] != emm.MsgEMMInformation {
			t.Fatalf("zero-ID downlink is not EMM Information: %x", plain)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for zero-ID EMM Information")
	}
}

// TestSendEMMInformation_UEGone verifies that sendEMMInformation returns without panic
// when the UE has already been removed from the manager.
func TestSendEMMInformation_UEGone(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("Test Net", "TN")

	// Use a MMEUES1APID that was never registered
	srv.sendEMMInformation(0xDEADBEEF, "attach", srv.log) // must not panic
}

// TestSendEMMInformation_NothingToSend verifies that when EncodeEMMInformation returns nil
// (all flags off, empty names) the function returns early without incrementing any counter.
func TestSendEMMInformation_NothingToSend(t *testing.T) {
	srv := newTestServer(&mockS11{})
	// operCfg with enabled=true but no names and nitz=false → EncodeEMMInformation returns nil

	const addr = "192.0.2.8:36412"
	registerTestENB(srv, addr)

	ue := allocateTestUE(srv, addr, 0, true)
	ue.Lock()
	ue.IntAlg = security.AlgIDEIA0
	ue.EncAlg = security.AlgIDEEA0
	ue.KNASint = fakeKeys()
	ue.KNASenc = fakeKeys()
	mmeUEID := ue.MMEUES1APID
	startDLCount := uint32(ue.DLNASCount)
	ue.Unlock()

	before := counterVecValue(metrics.EMMInformationTotal, "attach", "sent")
	srv.sendEMMInformation(mmeUEID, "attach", srv.log)
	after := counterVecValue(metrics.EMMInformationTotal, "attach", "sent")

	if after != before {
		t.Errorf("sent counter should not change when nothing to send: before=%.0f after=%.0f", before, after)
	}
	ue.Lock()
	defer ue.Unlock()
	if uint32(ue.DLNASCount) != startDLCount {
		t.Errorf("DL NAS count changed when nothing was sent: got %d, want %d", ue.DLNASCount, startDLCount)
	}
}

func prepareActiveEMMInformationUE(ue *uecontext.Context, enbUEID uint32) {
	ue.Lock()
	ue.ENBS1APID = enbUEID
	ue.S1BindingState = uecontext.S1BindingActive
	ue.SetECMState(emm.ECMConnected)
	ue.IntAlg = security.AlgIDEIA0
	ue.EncAlg = security.AlgIDEEA0
	ue.KNASint = fakeKeys()
	ue.KNASenc = fakeKeys()
	ue.Unlock()
}

func testAttachCompleteBody(ebi uint8) []byte {
	esmContainer := []byte{(ebi << 4) | esm.PDEPSSessionMgmt, 0x00, esm.MsgActivateDefaultEPSBearerContextAccept}
	body := make([]byte, 2+len(esmContainer))
	binary.BigEndian.PutUint16(body[:2], uint16(len(esmContainer)))
	copy(body[2:], esmContainer)
	return body
}

func attachEMMInformationState(ue *uecontext.Context) uecontext.AttachEMMInformationDeliveryState {
	ue.Lock()
	defer ue.Unlock()
	return ue.AttachEMMInformationState
}

func TestAttachEMMInformationDirectAndDuplicateSuppression(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.85:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4101)
	ue.Lock()
	ue.SubscriberAPNs = []string{"internet"}
	ue.Unlock()

	if err := srv.processAttachComplete(ue, testAttachCompleteBody(5), srv.log); err != nil {
		t.Fatalf("processAttachComplete: %v", err)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("delivery state got %d, want sent", got)
	}
	if got := len(ch); got != 1 {
		t.Fatalf("direct Attach delivery count got %d, want 1", got)
	}
	plain := decodeDownlinkNASFromRawPDU(t, <-ch)[6:]
	if plain[1] != emm.MsgEMMInformation {
		t.Fatalf("direct Attach message type got %#x, want EMM Information", plain[1])
	}

	// A duplicate Attach Complete for the same context must not re-arm the
	// already-sent one-shot.
	if err := srv.processAttachComplete(ue, testAttachCompleteBody(5), srv.log); err != nil {
		t.Fatalf("duplicate processAttachComplete: %v", err)
	}
	if got := len(ch); got != 0 {
		t.Fatalf("duplicate Attach emitted %d extra messages", got)
	}
}

func TestAttachEMMInformationDeferredUntilSecondaryIMSDefaultBearerAccept(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.86:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4201)
	ue.Lock()
	ue.SubscriberAPNs = []string{"internet", "ims"}
	ue.Unlock()

	if err := srv.processAttachComplete(ue, testAttachCompleteBody(5), srv.log); err != nil {
		t.Fatalf("processAttachComplete: %v", err)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationPending {
		t.Fatalf("delivery state after internet Attach got %d, want pending", got)
	}
	if got := len(ch); got != 0 {
		t.Fatalf("deferred Attach emitted %d messages before IMS Accept", got)
	}

	ue.Lock()
	ue.PDNs["ims"] = &uecontext.PDNContext{APN: "ims", DefaultEBI: 6, State: "activating"}
	ue.Unlock()
	accept := &esm.ActivateDefaultEPSBearerContextAccept{EPSBearerID: 6, ProcedureTransactionID: 2}
	if err := srv.handleStandaloneBearerAccept(ue, accept, srv.log); err != nil {
		t.Fatalf("handleStandaloneBearerAccept: %v", err)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("delivery state after IMS Accept got %d, want sent", got)
	}
	if got := len(ch); got != 1 {
		t.Fatalf("post-IMS delivery count got %d, want 1", got)
	}
	ue.Lock()
	accepted := ue.PDNs["ims"].NASAccepted
	ue.Unlock()
	if !accepted {
		t.Fatal("IMS default bearer was not marked NAS-accepted")
	}
	_ = decodeDownlinkNASFromRawPDU(t, <-ch)

	if err := srv.handleStandaloneBearerAccept(ue, accept, srv.log); err != nil {
		t.Fatalf("duplicate handleStandaloneBearerAccept: %v", err)
	}
	if got := len(ch); got != 0 {
		t.Fatalf("duplicate IMS Accept emitted %d extra messages", got)
	}
}

func TestPendingAttachEMMInformationNoSecurityThenRetry(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.87:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	ue.Lock()
	ue.ENBS1APID = 4301
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	srv.markAttachEMMInformationPending(ue, "attach")

	if handled, result := srv.trySendPendingAttachEMMInformation(ue, "test-no-security", srv.log); !handled || result != emmInformationRetryable {
		t.Fatalf("no-security attempt handled=%t result=%d, want handled retryable", handled, result)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationPending {
		t.Fatalf("state after no-security failure got %d, want pending", got)
	}
	if len(ch) != 0 {
		t.Fatal("no-security attempt unexpectedly emitted a message")
	}

	prepareActiveEMMInformationUE(ue, 4301)
	if handled, result := srv.trySendPendingAttachEMMInformation(ue, "test-retry", srv.log); !handled || result != emmInformationSent {
		t.Fatalf("retry handled=%t result=%d, want handled sent", handled, result)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("state after retry got %d, want sent", got)
	}
	if len(ch) != 1 {
		t.Fatalf("retry delivery count got %d, want 1", len(ch))
	}
}

func TestPendingAttachEMMInformationSendFailureThenRetry(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.89:36412"
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4401)
	srv.markAttachEMMInformationPending(ue, "attach")
	ue.Lock()
	startCount := ue.DLNASCount
	ue.Unlock()

	if handled, result := srv.trySendPendingAttachEMMInformation(ue, "test-send-failure", srv.log); !handled || result != emmInformationRetryable {
		t.Fatalf("failed attempt handled=%t result=%d, want handled retryable", handled, result)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationPending {
		t.Fatalf("state after send failure got %d, want pending", got)
	}
	ue.Lock()
	if ue.DLNASCount != startCount+1 {
		ue.Unlock()
		t.Fatalf("DL NAS COUNT after ambiguous failed send got %d want %d", ue.DLNASCount, startCount+1)
	}
	ue.Unlock()

	ch := registerTestENBWithChan(srv, addr)
	select {
	case <-ch:
		// The bounded retry timer consumed the retained pending marker.
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for automatic EMM Information retry")
	}
	// The test eNB channel becomes readable inside sendEMMInformation, just
	// before the retry callback commits the one-shot state to Sent. Do not
	// mistake that valid, tiny scheduling window for a failed retry.
	deadline := time.Now().Add(time.Second)
	for attachEMMInformationState(ue) != uecontext.AttachEMMInformationSent && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("state after automatic retry got %d, want sent", got)
	}
}

func TestPendingAttachEMMInformationContextGoneTerminal(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	ue := allocateTestUE(srv, "192.0.2.95:36412", 0, true)
	srv.markAttachEMMInformationPending(ue, "attach")
	srv.ueManager.Remove(ue)

	if handled, result := srv.trySendPendingAttachEMMInformation(ue, "context-gone", srv.log); !handled || result != emmInformationTerminal {
		t.Fatalf("context-gone attempt handled=%t result=%d, want handled terminal", handled, result)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationTerminal {
		t.Fatalf("state after context disappearance got %d, want terminal", got)
	}
}

func TestPendingAttachEMMInformationNoConfiguredIEsTerminal(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg.EMMInformation.Enabled = true
	srv.operCfg.EMMInformation.SendAfterAttach = true
	const addr = "192.0.2.225:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4511)
	srv.markAttachEMMInformationPending(ue, "attach")

	if handled, result := srv.trySendPendingAttachEMMInformation(ue, "no-ies", srv.log); !handled || result != emmInformationTerminal {
		t.Fatalf("no-IE attempt handled=%t result=%d, want handled terminal", handled, result)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationTerminal {
		t.Fatalf("state after no-IE disposition got %d, want terminal", got)
	}
	if len(ch) != 0 {
		t.Fatal("terminal no-IE disposition unexpectedly emitted a message")
	}
}

func TestPendingAttachEMMInformationConcurrentDuplicateSuppression(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.96:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4601)
	srv.markAttachEMMInformationPending(ue, "attach")

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.trySendPendingAttachEMMInformation(ue, "concurrent", srv.log)
		}()
	}
	wg.Wait()
	if got := len(ch); got != 1 {
		t.Fatalf("concurrent pending delivery emitted %d messages, want 1", got)
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationSent {
		t.Fatalf("state after concurrent delivery got %d, want sent", got)
	}
}

func TestResetAbortsAdmittedEMMInformationBeforeNASOrRetry(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const remote = "10.0.0.461:36412"
	out := registerTestENBWithChan(srv, remote)
	ue := allocateTestUE(srv, remote, 0, true)
	prepareActiveEMMInformationUE(ue, 0)
	ue.Lock()
	ue.S1BindingGeneration = 6
	ue.Unlock()
	srv.markAttachEMMInformationPending(ue, "attach")

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "attach-emm-information" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.trySendPendingAttachEMMInformation(ue, "reset-race", srv.log)
		close(callbackDone)
	}()
	<-admitted
	matched, deferred, resetDone := srv.queueCurrentS1Reset(ue, remote, 0, resetConnectionItem{
		HasMMEUEID: true, MMEUEID: ue.MMEUES1APID, HasENBUEID: true, ENBUEID: 0,
	}, "emm-information-race")
	if !matched || !deferred || resetDone == nil {
		t.Fatalf("Reset did not defer behind admitted EMM Information: matched=%v deferred=%v done=%v", matched, deferred, resetDone != nil)
	}
	close(resume)
	<-callbackDone
	select {
	case <-resetDone:
	case <-time.After(time.Second):
		t.Fatal("Reset did not complete after EMM Information aborted")
	}
	select {
	case raw := <-out:
		t.Fatalf("EMM Information emitted after Reset publication: %x", raw)
	default:
	}
	if got := attachEMMInformationState(ue); got != uecontext.AttachEMMInformationTerminal {
		t.Fatalf("Reset-aborted EMM Information state got %d, want terminal", got)
	}
}

func TestEMMInformationOperationLifetimeWinsBeforeManagerRemoveAndRemovalWaits(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const remote = "10.0.0.462:36412"
	registerTestENBWithChan(srv, remote)
	ue := allocateTestUE(srv, remote, 0, true)
	prepareActiveEMMInformationUE(ue, 462)
	srv.markAttachEMMInformationPending(ue, "attach")

	admitted := make(chan struct{})
	resume := make(chan struct{})
	srv.afterAsyncUEOperationAdmitted = func(name string, got *uecontext.Context, _ *uecontext.LifetimeLease) {
		if name == "attach-emm-information" && got == ue {
			close(admitted)
			<-resume
		}
	}
	callbackDone := make(chan struct{})
	go func() {
		srv.trySendPendingAttachEMMInformation(ue, "remove-race", srv.log)
		close(callbackDone)
	}()
	<-admitted
	removed := make(chan bool, 1)
	go func() { removed <- srv.ueManager.Remove(ue) }()
	deadline := time.After(time.Second)
	for !srv.ueManager.RemovalPending(ue) {
		select {
		case <-deadline:
			t.Fatal("Manager removal did not reach EMM Information lifetime drain")
		default:
		}
	}
	if snapshot := srv.ueManager.InvariantSnapshot(); snapshot.ActiveOperationLeases == 0 {
		t.Fatalf("Manager did not retain admitted EMM Information operation: %+v", snapshot)
	}
	close(resume)
	<-callbackDone
	if !<-removed {
		t.Fatal("Manager removal lost terminal ownership")
	}
}

func TestTAUEMMInformationReleaseQueueOrdering(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.97:36412"
	ch := registerTestENBWithChan(srv, addr)
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4701)

	if err := srv.sendTAUAcceptWithOptions(ue, srv.log, tauAcceptOptions{UpdateResult: emm.EPSUpdateResultTAUpdated}); err != nil {
		t.Fatalf("sendTAUAcceptWithOptions: %v", err)
	}
	srv.sendPostTAUEMMInformation(ue, srv.log)
	srv.beginIdleTAUPostAcceptRelease(ue, srv.log)

	wantProcedures := []uint8{pdu.ProcDownlinkNASTransport, pdu.ProcDownlinkNASTransport, pdu.ProcUEContextRelease}
	for i, want := range wantProcedures {
		select {
		case raw := <-ch:
			msg, err := pdu.Decode(raw)
			if err != nil {
				t.Fatalf("decode queued PDU %d: %v", i, err)
			}
			if msg.ProcedureCode != want {
				t.Fatalf("queued PDU %d procedure got %d, want %d", i, msg.ProcedureCode, want)
			}
			if i < 2 {
				nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
				plain := nasPDU[6:]
				wantType := byte(emm.MsgTrackingAreaUpdateAccept)
				if i == 1 {
					wantType = emm.MsgEMMInformation
				}
				if plain[1] != wantType {
					t.Fatalf("queued NAS %d type got %#x, want %#x", i, plain[1], wantType)
				}
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for queued PDU %d", i)
		}
	}
}

func TestProtectedNASAndEMMInformationSerializeDLCount(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.102:36412"
	registerTestENB(srv, addr)
	ch := make(chan []byte, 256)
	srv.sends.Store(addr, (chan<- []byte)(ch))
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4801)
	ue.Lock()
	startCount := uint32(ue.DLNASCount)
	ue.Unlock()

	const pairs = 32
	errCh := make(chan error, pairs*2)
	var wg sync.WaitGroup
	for i := 0; i < pairs; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := srv.sendProtectedNAS(ue, emm.EncodeServiceReject(emm.CauseNetworkFailure), "race Service Reject"); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if result := srv.sendEMMInformation(ue.MMEUES1APID, "race", srv.log); result != emmInformationSent {
				errCh <- fmt.Errorf("EMM Information result %d", result)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if t.Failed() {
		return
	}

	seen := make(map[byte]bool, pairs*2)
	for i := 0; i < pairs*2; i++ {
		nasPDU := decodeDownlinkNASFromRawPDU(t, <-ch)
		if seen[nasPDU[5]] {
			t.Fatalf("duplicate protected NAS sequence number %d", nasPDU[5])
		}
		seen[nasPDU[5]] = true
	}
	ue.Lock()
	gotCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if want := startCount + pairs*2; gotCount != want {
		t.Fatalf("DL NAS COUNT got %d, want %d", gotCount, want)
	}
}

func TestTAUAndEMMInformationSerializeDLCount(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.operCfg = operCfgWithName("LODESTAR", "LODESTAR")
	const addr = "192.0.2.103:36412"
	registerTestENB(srv, addr)
	ch := make(chan []byte, 128)
	srv.sends.Store(addr, (chan<- []byte)(ch))
	ue := allocateTestUE(srv, addr, 0, true)
	prepareActiveEMMInformationUE(ue, 4901)
	ue.Lock()
	startCount := uint32(ue.DLNASCount)
	ue.Unlock()

	const pairs = 12
	errCh := make(chan error, pairs*2)
	var wg sync.WaitGroup
	for i := 0; i < pairs; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := srv.sendTAUAcceptWithOptions(ue, srv.log, tauAcceptOptions{UpdateResult: emm.EPSUpdateResultTAUpdated}); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if result := srv.sendEMMInformation(ue.MMEUES1APID, "tau-race", srv.log); result != emmInformationSent {
				errCh <- fmt.Errorf("EMM Information result %d", result)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if t.Failed() {
		return
	}

	seen := make(map[byte]bool, pairs*2)
	for i := 0; i < pairs*2; i++ {
		nasPDU := decodeDownlinkNASFromRawPDU(t, <-ch)
		if seen[nasPDU[5]] {
			t.Fatalf("duplicate TAU/EMM NAS sequence number %d", nasPDU[5])
		}
		seen[nasPDU[5]] = true
	}
	ue.Lock()
	gotCount := uint32(ue.DLNASCount)
	ue.Unlock()
	if want := startCount + pairs*2; gotCount != want {
		t.Fatalf("DL NAS COUNT got %d, want %d", gotCount, want)
	}
}

func TestShouldDeferAttachEMMInformationForSecondaryIMS(t *testing.T) {
	ue := &uecontext.Context{
		APN:            "internet",
		SubscriberAPNs: []string{"internet", "IMS"},
	}
	if !shouldDeferAttachEMMInformation(ue) {
		t.Fatal("shouldDeferAttachEMMInformation=false, want true")
	}
}

func TestShouldDeferAttachEMMInformationForIMSDefault(t *testing.T) {
	ue := &uecontext.Context{
		APN:            "ims",
		SubscriberAPNs: []string{"internet", "ims"},
	}
	if shouldDeferAttachEMMInformation(ue) {
		t.Fatal("shouldDeferAttachEMMInformation=true, want false")
	}
}

func decodeDownlinkNASFromRawPDU(t *testing.T, raw []byte) []byte {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("Decode S1AP PDU: %v", err)
	}
	if msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("procedureCode got %d, want DownlinkNASTransport", msg.ProcedureCode)
	}
	container, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("DecodeProcedureIEContainer: %v", err)
	}
	for _, ie := range container {
		if ie.ID != pdu.IENAS_PDU {
			continue
		}
		nasPDU, err := ies.DecodeNASPDU(ie.Value)
		if err != nil {
			t.Fatalf("DecodeNASPDU: %v", err)
		}
		return nasPDU
	}
	t.Fatal("missing NAS-PDU IE")
	return nil
}
