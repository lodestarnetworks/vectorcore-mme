// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
)

type blockingSnapshotResultHandler struct {
	transactionTestHandler
	entered chan struct{}
	release chan struct{}
}

func (h *blockingSnapshotResultHandler) HandleMBRResult(_ uint32, _ string, _ *gtpv2.ModifyBearerResponse, _ error) {
	close(h.entered)
	<-h.release
}

func TestTransactionSnapshotStartsAtExplicitGenerationOne(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	first := client.TransactionSnapshot()
	second := client.TransactionSnapshot()
	if first.Generation != 1 || !first.Quiescent() {
		t.Fatalf("fresh zero-traffic snapshot got %+v, want generation-one quiescent", first)
	}
	if second != first {
		t.Fatalf("zero-traffic double sample changed: first=%+v second=%+v", first, second)
	}
}

func TestTransactionSnapshotGenerationAdvancesForEveryOwnerClass(t *testing.T) {
	t.Run("pending-and-fire-and-forget", func(t *testing.T) {
		client, err := NewClient(config.S11Config{}, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		classes := []struct {
			name  string
			table *sync.Map
			count func(TransactionSnapshot) int
		}{
			{name: "csr", table: &client.pendingCSR, count: func(s TransactionSnapshot) int { return s.PendingCSR }},
			{name: "mbr", table: &client.pendingMBR, count: func(s TransactionSnapshot) int { return s.PendingMBR }},
			{name: "dsr", table: &client.pendingDSR, count: func(s TransactionSnapshot) int { return s.PendingDSR }},
			{name: "rabr", table: &client.pendingRAB, count: func(s TransactionSnapshot) int { return s.PendingRABR }},
			{name: "ddn-fi-transient", table: &client.pendingDDNFI, count: func(s TransactionSnapshot) int { return s.PendingDDNFI }},
		}
		for _, tc := range classes {
			t.Run(tc.name, func(t *testing.T) {
				before := client.TransactionSnapshot()
				seq, owner, reserveErr := client.reservePendingSequence(tc.table, func(uint32) *pending {
					return &pending{done: make(chan struct{})}
				}, nil)
				if reserveErr != nil {
					t.Fatal(reserveErr)
				}
				published := client.TransactionSnapshot()
				if published.Generation != before.Generation+1 || tc.count(published) != 1 {
					t.Fatalf("%s publication snapshot got %+v after %+v", tc.name, published, before)
				}
				if _, ok := client.completePendingExact(tc.table, seq, owner); !ok {
					t.Fatalf("complete exact %s owner", tc.name)
				}
				completed := client.TransactionSnapshot()
				if completed.Generation != published.Generation+1 || tc.count(completed) != 0 {
					t.Fatalf("%s completion snapshot got %+v after %+v", tc.name, completed, published)
				}
			})
		}
	})

	t.Run("monitor", func(t *testing.T) {
		client, err := NewClient(config.S11Config{}, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		classes := []struct {
			procedure string
			count     func(TransactionSnapshot) int
		}{
			{procedure: "csr", count: func(s TransactionSnapshot) int { return s.ActiveCSRMonitors }},
			{procedure: "mbr", count: func(s TransactionSnapshot) int { return s.ActiveMBRMonitors }},
			{procedure: "dsr", count: func(s TransactionSnapshot) int { return s.ActiveDSRMonitors }},
			{procedure: "rabr", count: func(s TransactionSnapshot) int { return s.ActiveRABRMonitors }},
		}
		for _, tc := range classes {
			t.Run(tc.procedure, func(t *testing.T) {
				before := client.TransactionSnapshot()
				client.registerTransactionMonitor(tc.procedure)
				registered := client.TransactionSnapshot()
				if registered.Generation != before.Generation+1 || tc.count(registered) != 1 {
					t.Fatalf("%s monitor registration got %+v after %+v", tc.procedure, registered, before)
				}
				client.finishTransactionMonitor(tc.procedure)
				finished := client.TransactionSnapshot()
				if finished.Generation != registered.Generation+1 || tc.count(finished) != 0 {
					t.Fatalf("%s monitor completion got %+v after %+v", tc.procedure, finished, registered)
				}
			})
		}
	})

	t.Run("response-callback", func(t *testing.T) {
		client, err := NewClient(config.S11Config{}, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		classes := []struct {
			procedure string
			table     *sync.Map
			count     func(TransactionSnapshot) int
		}{
			{procedure: "csr", table: &client.pendingCSR, count: func(s TransactionSnapshot) int { return s.ActiveCSRCallbacks }},
			{procedure: "mbr", table: &client.pendingMBR, count: func(s TransactionSnapshot) int { return s.ActiveMBRCallbacks }},
			{procedure: "dsr", table: &client.pendingDSR, count: func(s TransactionSnapshot) int { return s.ActiveDSRCallbacks }},
			{procedure: "rabr", table: &client.pendingRAB, count: func(s TransactionSnapshot) int { return s.ActiveRABRCallbacks }},
		}
		for _, tc := range classes {
			t.Run(tc.procedure, func(t *testing.T) {
				seq, owner, reserveErr := client.reservePendingSequence(tc.table, func(uint32) *pending {
					return &pending{done: make(chan struct{})}
				}, nil)
				if reserveErr != nil {
					t.Fatal(reserveErr)
				}
				published := client.TransactionSnapshot()
				if _, ok := client.claimPendingResultCallback(tc.table, seq, owner, tc.procedure); !ok {
					t.Fatalf("claim exact %s response callback", tc.procedure)
				}
				claimed := client.TransactionSnapshot()
				if claimed.Generation != published.Generation+1 || tc.count(claimed) != 1 {
					t.Fatalf("%s callback claim got %+v after %+v", tc.procedure, claimed, published)
				}
				client.finishResultCallback(tc.procedure)
				finished := client.TransactionSnapshot()
				if finished.Generation != claimed.Generation+1 || tc.count(finished) != 0 {
					t.Fatalf("%s callback completion got %+v after %+v", tc.procedure, finished, claimed)
				}
			})
		}
	})
}

func TestTransactionSnapshotOwnsPendingAndMonitorLifecycle(t *testing.T) {
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Hour}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	tables := []struct {
		name      string
		table     *sync.Map
		procedure string
	}{
		{name: "csr", table: &client.pendingCSR, procedure: "csr"},
		{name: "mbr", table: &client.pendingMBR, procedure: "mbr"},
		{name: "dsr", table: &client.pendingDSR, procedure: "dsr"},
		{name: "rabr", table: &client.pendingRAB, procedure: "rabr"},
	}
	owners := make([]*pending, 0, len(tables))
	sequences := make([]uint32, 0, len(tables))
	for _, tc := range tables {
		seq, owner, reserveErr := client.reservePendingSequence(tc.table, func(uint32) *pending {
			return &pending{done: make(chan struct{})}
		}, nil)
		if reserveErr != nil {
			t.Fatalf("reserve %s: %v", tc.name, reserveErr)
		}
		owners = append(owners, owner)
		sequences = append(sequences, seq)
		client.registerTransactionMonitor(tc.procedure)
		client.startTransactionMonitor(tc.table, seq, tc.procedure, owner)
	}

	got := client.TransactionSnapshot()
	activeGeneration := got.Generation
	if activeGeneration == 0 || got.PendingCSR != 1 || got.PendingMBR != 1 || got.PendingDSR != 1 || got.PendingRABR != 1 ||
		got.ActiveCSRMonitors != 1 || got.ActiveMBRMonitors != 1 || got.ActiveDSRMonitors != 1 || got.ActiveRABRMonitors != 1 ||
		got.PendingTotal() != 4 || got.ActiveMonitorTotal() != 4 || got.Quiescent() {
		t.Fatalf("active transaction snapshot got %+v", got)
	}

	for i, tc := range tables {
		if _, ok := client.completePendingExact(tc.table, sequences[i], owners[i]); !ok {
			t.Fatalf("complete %s owner", tc.name)
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		got = client.TransactionSnapshot()
		if got.Quiescent() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("transaction snapshot did not converge to quiescent: %+v", got)
		}
		time.Sleep(time.Millisecond)
	}
	if got.Generation <= activeGeneration || got.PendingTotal() != 0 || got.ActiveMonitorTotal() != 0 || got.ActiveCallbackTotal() != 0 {
		t.Fatalf("quiescent transaction snapshot got %+v after generation %d", got, activeGeneration)
	}
	again := client.TransactionSnapshot()
	if again != got {
		t.Fatalf("unchanged double-sample differed: first=%+v second=%+v", got, again)
	}
}

func TestTransactionSnapshotOwnsDDNFailureIndicationThroughWireSend(t *testing.T) {
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Hour}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client.conn = local
	initial := client.TransactionSnapshot()
	if initial.Generation != 1 || !initial.Quiescent() {
		t.Fatalf("initial DDN-FI snapshot got %+v", initial)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	client.beforeDDNFailureSend = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		_, sendErr := client.SendDDNFailureIndication(peer.LocalAddr().String(), 0x11223344, 0x010203, gtpv2.CauseUEIsNotResponding, "")
		done <- sendErr
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("DDN Failure Indication did not publish before send")
	}
	if got := client.TransactionSnapshot(); got.Generation != initial.Generation+1 || got.PendingDDNFI != 1 || got.PendingTotal() != 1 || got.Quiescent() {
		t.Fatalf("DDN Failure Indication send was not visible: %+v", got)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SendDDNFailureIndication: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DDN Failure Indication send did not finish")
	}
	if got := client.TransactionSnapshot(); got.Generation != initial.Generation+2 || !got.Quiescent() {
		t.Fatalf("DDN Failure Indication owner leaked: %+v", got)
	}
}

func TestTransactionSnapshotOwnsTriggeredResponseThroughWireSend(t *testing.T) {
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client.conn = local
	initial := client.TransactionSnapshot()
	entered := make(chan struct{})
	release := make(chan struct{})
	client.beforeTriggeredResponseSend = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		done <- client.SendDDNAck(peer.LocalAddr().String(), 0x11223344, 0x010203, gtpv2.CauseRequestAccepted, nil)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("triggered response did not publish before send")
	}
	active := client.TransactionSnapshot()
	if active.Generation != initial.Generation+1 || active.ActiveTriggeredResponseSends != 1 || active.Quiescent() {
		t.Fatalf("triggered response send was not visible: initial=%+v active=%+v", initial, active)
	}
	close(release)
	select {
	case sendErr := <-done:
		if sendErr != nil {
			t.Fatalf("SendDDNAck: %v", sendErr)
		}
	case <-time.After(time.Second):
		t.Fatal("triggered response send did not finish")
	}
	finished := client.TransactionSnapshot()
	if finished.Generation != active.Generation+1 || finished.ActiveTriggeredResponseSends != 0 || !finished.Quiescent() {
		t.Fatalf("triggered response send owner leaked: active=%+v finished=%+v", active, finished)
	}
}

func TestTransactionSnapshotOwnsDirectDispatchResponsesThroughWireSend(t *testing.T) {
	validCreateBearer := &gtpv2.Message{
		Type: gtpv2.MsgCreateBearerRequest, TEID: 0x11223344, SeqNum: 0x010201,
		IEs: []gtpv2.IE{
			gtpv2.EncodeEBI(5, 0),
			gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{
				gtpv2.EncodeEBI(6, 0),
				gtpv2.EncodeBearerQoS(9, 8, false, true),
				{Type: gtpv2.IETypeTFT, Instance: 0, Value: []byte{0x20}},
				gtpv2.EncodeFTEID(gtpv2.IFTypeS1USGW, 0x01020304, net.ParseIP("127.0.0.2"), 0),
				gtpv2.EncodeFTEID(gtpv2.IFTypeS1USGW, 0x05060708, net.ParseIP("127.0.0.3"), 1),
			}),
		},
	}
	cases := []struct {
		name string
		msg  *gtpv2.Message
	}{
		{name: "echo", msg: &gtpv2.Message{Type: gtpv2.MsgEchoRequest, SeqNum: 0x010200}},
		{name: "create-bearer-decode-error", msg: &gtpv2.Message{Type: gtpv2.MsgCreateBearerRequest, TEID: 0x11223344, SeqNum: 0x010201}},
		{name: "create-bearer-handler-nil", msg: validCreateBearer},
		{name: "update-bearer-decode-error", msg: &gtpv2.Message{Type: gtpv2.MsgUpdateBearerRequest, TEID: 0x11223344, SeqNum: 0x010202}},
		{name: "update-bearer-handler-nil", msg: &gtpv2.Message{
			Type: gtpv2.MsgUpdateBearerRequest, TEID: 0x11223344, SeqNum: 0x010203,
			IEs: []gtpv2.IE{gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{gtpv2.EncodeEBI(6, 0)})},
		}},
		{name: "delete-bearer-decode-error", msg: &gtpv2.Message{Type: gtpv2.MsgDeleteBearerRequest, TEID: 0x11223344, SeqNum: 0x010204}},
		{name: "delete-bearer-handler-nil", msg: &gtpv2.Message{
			Type: gtpv2.MsgDeleteBearerRequest, TEID: 0x11223344, SeqNum: 0x010205,
			IEs: []gtpv2.IE{gtpv2.EncodeEBI(6, 0)},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(config.S11Config{}, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			client.conn = local
			initial := client.TransactionSnapshot()
			entered := make(chan struct{})
			release := make(chan struct{})
			client.beforeTriggeredResponseSend = func() {
				close(entered)
				<-release
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				client.dispatchMessage(tc.msg, gtpv2.Encode(tc.msg), peer.LocalAddr().(*net.UDPAddr))
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("direct triggered response did not publish before send")
			}
			active := client.TransactionSnapshot()
			if active.Generation != initial.Generation+1 || active.ActiveTriggeredResponseSends != 1 || active.Quiescent() {
				t.Fatalf("direct triggered response was not visible: initial=%+v active=%+v", initial, active)
			}
			close(release)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("direct triggered response did not finish")
			}
			finished := client.TransactionSnapshot()
			if finished.Generation != active.Generation+1 || finished.ActiveTriggeredResponseSends != 0 || !finished.Quiescent() {
				t.Fatalf("direct triggered response owner leaked: active=%+v finished=%+v", active, finished)
			}
		})
	}
}

func TestDirectBearerRequestRejectionsUseTEIDZeroWithoutCanonicalOwner(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	client, err := NewClient(config.S11Config{}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	client.conn = local

	cases := []struct {
		name         string
		requestType  uint8
		responseType uint8
		ies          []gtpv2.IE
		wantCause    uint8
	}{
		{
			name: "malformed update PTI", requestType: gtpv2.MsgUpdateBearerRequest, responseType: gtpv2.MsgUpdateBearerResponse,
			ies: []gtpv2.IE{
				gtpv2.EncodePTI(0),
				gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{gtpv2.EncodeEBI(9, 0)}),
			},
			wantCause: gtpv2.CauseMandatoryIEIncorrect,
		},
		{
			name: "malformed delete PTI", requestType: gtpv2.MsgDeleteBearerRequest, responseType: gtpv2.MsgDeleteBearerResponse,
			ies: []gtpv2.IE{gtpv2.EncodePTI(255), gtpv2.EncodeEBI(9, 1)}, wantCause: gtpv2.CauseMandatoryIEIncorrect,
		},
		{
			name: "valid update without handler", requestType: gtpv2.MsgUpdateBearerRequest, responseType: gtpv2.MsgUpdateBearerResponse,
			ies: []gtpv2.IE{
				gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{gtpv2.EncodeEBI(9, 0)}),
			},
			wantCause: gtpv2.CauseServiceNotSupported,
		},
		{
			name: "valid delete without handler", requestType: gtpv2.MsgDeleteBearerRequest, responseType: gtpv2.MsgDeleteBearerResponse,
			ies: []gtpv2.IE{gtpv2.EncodeEBI(9, 1)}, wantCause: gtpv2.CauseServiceNotSupported,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := &gtpv2.Message{
				Type: tc.requestType, TEID: 0x11223344, SeqNum: uint32(0x010210 + i), IEs: tc.ies,
			}
			client.dispatchMessage(msg, gtpv2.Encode(msg), peer.LocalAddr().(*net.UDPAddr))
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2048)
			n, _, err := peer.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			response, err := gtpv2.Decode(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			cause, err := gtpv2.DecodeCause(gtpv2.FindIE(response.IEs, gtpv2.IETypeCause, 0))
			if err != nil {
				t.Fatal(err)
			}
			if response.Type != tc.responseType || response.TEID != 0 || response.SeqNum != msg.SeqNum || cause != tc.wantCause {
				t.Fatalf("response got type=%d TEID=%#x seq=%#x cause=%d", response.Type, response.TEID, response.SeqNum, cause)
			}
		})
	}
}

func TestClientWriteToUDPSitesCannotBypassOwnershipHelpers(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	clientFile := filepath.Join(filepath.Dir(testFile), "client.go")
	parsed, err := parser.ParseFile(token.NewFileSet(), clientFile, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", clientFile, err)
	}
	writeSites := make(map[string]int)
	trackedCalls := make(map[string]int)
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "WriteToUDP":
				writeSites[fn.Name.Name]++
			case "trackTriggeredResponseSend":
				trackedCalls[fn.Name.Name]++
			}
			return true
		})
	}
	wantWrites := map[string]int{"send": 1, "sendResponse": 1, "sendResponseToUDP": 1}
	if len(writeSites) != len(wantWrites) {
		t.Fatalf("WriteToUDP site owners got %+v, want %+v", writeSites, wantWrites)
	}
	for fn, want := range wantWrites {
		if writeSites[fn] != want {
			t.Fatalf("%s WriteToUDP sites got %d, want %d (all triggered writes must use tracked helpers)", fn, writeSites[fn], want)
		}
	}
	for _, fn := range []string{"sendResponse", "sendResponseToUDP"} {
		if trackedCalls[fn] != 1 {
			t.Fatalf("%s trackTriggeredResponseSend calls got %d, want 1", fn, trackedCalls[fn])
		}
	}
}

func TestTransactionSnapshotCannotObserveFalseZeroBetweenDeleteAndCallbackExit(t *testing.T) {
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Hour}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	seq, owner, err := client.reservePendingSequence(&client.pendingMBR, func(uint32) *pending {
		return &pending{done: make(chan struct{})}
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.registerTransactionMonitor("mbr")
	client.startTransactionMonitor(&client.pendingMBR, seq, "mbr", owner)
	if _, ok := client.completePendingExact(&client.pendingMBR, seq, owner); !ok {
		t.Fatal("exact MBR completion lost")
	}
	// Pending removal and monitor completion are independently scheduled. At
	// every observation, either the callback/monitor is visible or the client
	// has genuinely converged; the lifecycle never underflows or races.
	deadline := time.Now().Add(time.Second)
	for {
		got := client.TransactionSnapshot()
		if got.PendingTotal() != 0 {
			t.Fatalf("completed MBR remained pending: %+v", got)
		}
		if got.Quiescent() {
			return
		}
		if got.ActiveMBRMonitors != 1 {
			t.Fatalf("non-quiescent completion gap was not owned: %+v", got)
		}
		if time.Now().After(deadline) {
			t.Fatalf("MBR monitor did not converge: %+v", got)
		}
		runtime.Gosched()
	}
}

func TestTransactionSnapshotOwnsBlockedResponseCallbackAfterPendingDelete(t *testing.T) {
	client, err := NewClient(config.S11Config{TransactionTimeout: time.Hour}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	handler := &blockingSnapshotResultHandler{entered: make(chan struct{}), release: make(chan struct{})}
	client.SetHandler(handler)
	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2123}
	const localTEID = uint32(0x11223344)
	seq, owner, err := client.reservePendingSequence(&client.pendingMBR, func(uint32) *pending {
		return &pending{
			mmeUEID: 7, correlationID: "snapshot/blocked-mbr", remote: remote.String(),
			mmeS11TEID: localTEID, done: make(chan struct{}),
		}
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.registerTransactionMonitor("mbr")
	msg := &gtpv2.Message{
		Type: gtpv2.MsgModifyBearerResponse, TEID: localTEID, SeqNum: seq,
		IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
	}
	dispatched := make(chan struct{})
	go func() {
		client.dispatchMessage(msg, gtpv2.Encode(msg), remote)
		close(dispatched)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("MBR result handler did not block")
	}
	got := client.TransactionSnapshot()
	if got.PendingMBR != 0 || got.ActiveMBRCallbacks != 1 || got.ActiveCallbackTotal() != 1 || got.Quiescent() {
		t.Fatalf("blocked result callback was not owned by snapshot: %+v", got)
	}
	if got.ActiveMBRMonitors != 1 {
		t.Fatalf("response-before-monitor-start lost pre-registered monitor owner: %+v", got)
	}
	// Model the sending goroutine returning from its initial UDP write only
	// after the peer's response goroutine has already claimed the callback.
	client.startTransactionMonitor(&client.pendingMBR, seq, "mbr", owner)
	close(handler.release)
	select {
	case <-dispatched:
	case <-time.After(time.Second):
		t.Fatal("MBR result dispatch did not return")
	}
	deadline := time.Now().Add(time.Second)
	for !client.TransactionSnapshot().Quiescent() {
		if time.Now().After(deadline) {
			t.Fatalf("client did not quiesce after callback: %+v", client.TransactionSnapshot())
		}
		runtime.Gosched()
	}
}
