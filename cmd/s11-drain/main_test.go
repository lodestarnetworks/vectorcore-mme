// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

func writeOpenAPIInventory(w http.ResponseWriter, sessions []sessionView) {
	openAPISessions := make([]map[string]any, 0, len(sessions))
	for _, session := range sessions {
		bearers := make([]map[string]any, 0, len(session.Bearers))
		for _, bearer := range session.Bearers {
			bearers = append(bearers, map[string]any{
				"ebi": bearer.EBI, "qci": 9, "arp_priority_level": 15,
				"arp_preemption_capability": false, "arp_preemption_vulnerable": true,
				"state": "active", "type": bearer.Type,
				"enb_s1u_teid": "0", "sgw_s1u_teid": "0", "pgw_s5u_teid": "0", "sgw_s5u_teid": "0",
				"uplink_pdr_id": 0, "downlink_pdr_id": 0, "uplink_far_id": 0, "downlink_far_id": 0,
				"mbr_uplink_kbps": 0, "mbr_downlink_kbps": 0, "gbr_uplink_kbps": 0, "gbr_downlink_kbps": 0,
				"cleanup_eligible": true,
			})
		}
		openAPISessions = append(openAPISessions, map[string]any{
			"session_id": session.SessionID, "imsi": session.IMSI, "apn": session.APN,
			"rat_type": 6, "serving_network": "00101", "state": session.State,
			"pfcp_state": "active", "pfcp_local_seid": "0", "pfcp_up_seid": "0",
			"pfcp_reconciliation": map[string]any{}, "pfcp_repair_plan": map[string]any{},
			"sgw_s11_teid": session.SGWS11TEID, "mme_control_teid": session.MMEControlTEID,
			"bearer_count": len(bearers), "bearers": bearers,
			"secondary_rat_usage_report_count": 0, "secondary_rat_usage_data_reports": []any{},
			"pgw_failure": map[string]any{}, "mme_restoration": map[string]any{},
			"created_at": "2026-09-04T12:00:00Z", "updated_at": "2026-09-04T12:00:00Z",
		})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"$schema":  expectedInventorySchema,
		"sessions": openAPISessions,
		"total":    len(openAPISessions),
	})
}

func TestValidateInventoryRejectsBeforeMutation(t *testing.T) {
	_, err := validateInventory(sessionInventory{Total: 1, Sessions: []sessionView{{
		SessionID: "one", IMSI: "001020000954043", APN: "ims",
		SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b",
		Bearers: []bearerView{{EBI: 6, Type: "dedicated"}},
	}}}, 8)
	if err == nil || !strings.Contains(err.Error(), "no default bearer") {
		t.Fatalf("error = %v, want no-default-bearer rejection", err)
	}
}

func TestRunDrainsValidatedInventoryAndVerifiesEmpty(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	var mu sync.Mutex
	sessions := []sessionView{
		{SessionID: "internet-id", IMSI: "001020000954043", APN: "internet", State: "active", SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b", Bearers: []bearerView{{EBI: 5, Type: "default"}}},
		{SessionID: "ims-id", IMSI: "001020000954043", APN: "ims", State: "active", SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b", Bearers: []bearerView{{EBI: 6, Type: "default"}}},
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeOpenAPIInventory(w, append([]sessionView(nil), sessions...))
	}))
	defer api.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for i := 0; i < 2; i++ {
			n, remote, readErr := peer.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			request, decodeErr := gtpv2.Decode(buf[:n])
			if decodeErr != nil || request.Type != gtpv2.MsgDeleteSessionRequest {
				return
			}
			ebi, decodeErr := gtpv2.DecodeEBI(gtpv2.FindIE(request.IEs, gtpv2.IETypeEBI, 0))
			if decodeErr != nil {
				return
			}
			mu.Lock()
			for j := range sessions {
				if len(sessions[j].Bearers) == 1 && sessions[j].Bearers[0].EBI == ebi {
					sessions = append(sessions[:j], sessions[j+1:]...)
					break
				}
			}
			mu.Unlock()
			response := gtpv2.Encode(&gtpv2.Message{
				Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000b, SeqNum: request.SeqNum,
				IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
			})
			_, _ = peer.WriteToUDP(response, remote)
		}
	}()

	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bind := local.LocalAddr().String()
	_ = local.Close()
	cfg := options{
		inventoryURL: api.URL,
		bindAddress:  bind,
		peerAddress:  peer.LocalAddr().String(),
		attempts:     2, timeout: time.Second, verifyFor: 2 * time.Second,
		quietFor:    20 * time.Millisecond,
		maxSessions: 8, execute: true,
	}
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) != 0 {
		t.Fatalf("remaining sessions = %d, want 0", len(sessions))
	}
}

func TestRunExecuteRequiresTwoEmptyInventoryReadsWhenInitiallyEmpty(t *testing.T) {
	var mu sync.Mutex
	reads := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		reads++
		mu.Unlock()
		writeOpenAPIInventory(w, nil)
	}))
	defer api.Close()

	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bind := local.LocalAddr().String()
	_ = local.Close()
	cfg := options{
		inventoryURL: api.URL,
		bindAddress:  bind,
		peerAddress:  "127.0.0.1:9",
		attempts:     1, timeout: time.Second, verifyFor: time.Second, quietFor: 20 * time.Millisecond,
		maxSessions: 8, execute: true,
	}
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reads < 3 {
		t.Fatalf("inventory reads = %d, want initial validation plus a stable empty verification period", reads)
	}
}

func TestRunExecuteBindsAndQuiescesBeforeInventorySnapshot(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bind := probe.LocalAddr().String()
	_ = probe.Close()
	bindAddr, err := net.ResolveUDPAddr("udp4", bind)
	if err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	var mu sync.Mutex
	readAt := time.Time{}
	bindWasOwned := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		candidate, listenErr := net.ListenUDP("udp4", bindAddr)
		if candidate != nil {
			_ = candidate.Close()
		}
		mu.Lock()
		if readAt.IsZero() {
			readAt = time.Now()
			bindWasOwned = listenErr != nil
		}
		mu.Unlock()
		writeOpenAPIInventory(w, nil)
	}))
	defer api.Close()

	quiesceFor := 40 * time.Millisecond
	err = run(context.Background(), options{
		inventoryURL: api.URL, bindAddress: bind, peerAddress: "127.0.0.1:9",
		attempts: 1, timeout: time.Second, verifyFor: time.Second,
		quietFor: 20 * time.Millisecond, quiesceFor: quiesceFor,
		maxSessions: 8, execute: true,
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !bindWasOwned {
		t.Fatal("first executable inventory read occurred before the offline MME S11 socket was bound")
	}
	if readAt.Sub(started) < quiesceFor {
		t.Fatalf("first inventory read after %s, want at least %s quiescence", readAt.Sub(started), quiesceFor)
	}
}

func TestRunPublishesProofOnlyAfterStableZeroAndInvalidatesItOnFailure(t *testing.T) {
	temp := t.TempDir()
	bootIDPath := filepath.Join(temp, "boot_id")
	sgwConfigPath := filepath.Join(temp, "sgw-c.yaml")
	attestationPath := filepath.Join(temp, "s11-drain-attestation.json")
	if err := os.WriteFile(bootIDPath, []byte("test-boot-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sgwConfigPath, []byte("control: 127.0.0.3:2123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sgwConfigSHA256, err := s11drainproof.SHA256File(sgwConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAPIInventory(w, nil)
	}))
	defer api.Close()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bind := probe.LocalAddr().String()
	_ = probe.Close()

	cfg := options{
		inventoryURL: api.URL, bindAddress: bind, peerAddress: "127.0.0.1:9",
		attempts: 1, timeout: time.Second, verifyFor: time.Second,
		quietFor: 20 * time.Millisecond, quiesceFor: time.Millisecond,
		maxSessions: 8, execute: true, attestationPath: attestationPath,
		bootIDPath: bootIDPath, sgwConfigPath: sgwConfigPath,
		sgwConfigSHA256: sgwConfigSHA256, sgwTopologyID: "test-single-sgw",
	}
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(attestationPath)
	if err != nil {
		t.Fatal(err)
	}
	var proof s11drainproof.Proof
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	if proof.Schema != s11drainproof.Schema || proof.ProtocolVersion != s11drainproof.ProtocolVersion ||
		proof.BootID != "test-boot-id" || proof.BindAddress != bind || proof.InventoryURL != api.URL ||
		proof.SGWConfigSHA256 != sgwConfigSHA256 || proof.FinalInventoryTotal != 0 ||
		proof.CompletedAt.Sub(proof.StableEmptyStartedAt) < cfg.quietFor ||
		proof.InventoryCapturedAt.Sub(proof.QuiesceStartedAt) < cfg.quiesceFor {
		t.Fatalf("invalid drain proof: %+v", proof)
	}

	cfg.sgwConfigSHA256 = strings.Repeat("0", 64)
	if err := run(context.Background(), cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("bad pinned SGW config error = %v", err)
	}
	if _, err := os.Lstat(attestationPath); !os.IsNotExist(err) {
		t.Fatalf("failed execute left prior proof reusable: %v", err)
	}
}

func TestResolveExplicitIPv4EndpointRejectsUnspecifiedAndHostnames(t *testing.T) {
	for _, endpoint := range []string{"0.0.0.0:2123", "localhost:2123", "127.0.0.1:0"} {
		if _, err := resolveExplicitIPv4Endpoint(endpoint); err == nil {
			t.Fatalf("resolveExplicitIPv4Endpoint(%q) succeeded, want rejection", endpoint)
		}
	}
	got, err := resolveExplicitIPv4Endpoint("192.0.2.227:2123")
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "192.0.2.227:2123" {
		t.Fatalf("resolved endpoint = %s", got)
	}
}

func TestRunRefusesBindConflictBeforeSending(t *testing.T) {
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAPIInventory(w, []sessionView{{
			SessionID: "internet-id", IMSI: "001020000954043", APN: "internet",
			SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b",
			Bearers: []bearerView{{EBI: 5, Type: "default"}},
		}})
	}))
	defer api.Close()
	err = run(context.Background(), options{
		inventoryURL: api.URL, bindAddress: occupied.LocalAddr().String(), peerAddress: "127.0.0.1:9",
		attempts: 1, timeout: 20 * time.Millisecond, verifyFor: 50 * time.Millisecond,
		quietFor: 20 * time.Millisecond, maxSessions: 8, execute: true,
	}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "offline MME S11 bind unavailable") {
		t.Fatalf("run error = %v, want bind-conflict rejection", err)
	}
	if strings.Contains(err.Error(), occupied.LocalAddr().String()) {
		t.Fatalf("bind-conflict error exposed network address: %v", err)
	}
}

func TestRunContextNotFoundStillRequiresEmptyPostcondition(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAPIInventory(w, []sessionView{{
			SessionID: "ims-id", IMSI: "001020000954043", APN: "ims",
			SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b",
			Bearers: []bearerView{{EBI: 6, Type: "default"}},
		}})
	}))
	defer api.Close()
	go func() {
		buf := make([]byte, 2048)
		n, remote, readErr := peer.ReadFromUDP(buf)
		if readErr != nil {
			return
		}
		request, decodeErr := gtpv2.Decode(buf[:n])
		if decodeErr != nil {
			return
		}
		response := gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000b, SeqNum: request.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseContextNotFound)},
		})
		_, _ = peer.WriteToUDP(response, remote)
	}()

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bind := probe.LocalAddr().String()
	_ = probe.Close()
	err = run(context.Background(), options{
		inventoryURL: api.URL, bindAddress: bind, peerAddress: peer.LocalAddr().String(),
		attempts: 1, timeout: 100 * time.Millisecond, verifyFor: 100 * time.Millisecond,
		quietFor: 20 * time.Millisecond, maxSessions: 8, execute: true,
	}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "still contains 1 sessions") {
		t.Fatalf("run error = %v, want surviving-inventory rejection", err)
	}
}

func TestDeleteSessionIgnoresWrongPeerAndSequenceThenRetries(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		n, remote, readErr := peer.ReadFromUDP(buf)
		if readErr != nil {
			return
		}
		request, decodeErr := gtpv2.Decode(buf[:n])
		if decodeErr != nil {
			return
		}
		matching := gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000b, SeqNum: request.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
		_, _ = attacker.WriteToUDP(matching, remote)
		wrongSequence := gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000b, SeqNum: nextSequence(request.SeqNum),
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
		_, _ = peer.WriteToUDP(wrongSequence, remote)
		n, remote, readErr = peer.ReadFromUDP(buf)
		if readErr != nil {
			return
		}
		request, decodeErr = gtpv2.Decode(buf[:n])
		if decodeErr != nil {
			return
		}
		matching = gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000b, SeqNum: request.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
		_, _ = peer.WriteToUDP(matching, remote)
	}()

	result, err := deleteSession(client, peer.LocalAddr().(*net.UDPAddr), net.ParseIP("127.0.0.1"), drainTarget{
		SessionID: "ims-id", IMSI: "001020000954043", APN: "ims",
		SGWTEID: 0x12345678, MMETEID: 0x0000000b, EBI: 6,
	}, 0x10203, 2, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if result.Cause != gtpv2.CauseRequestAccepted || result.Sequence != 0x10203 {
		t.Fatalf("delete result = %+v", result)
	}
}

func TestDeleteSessionRejectsWrongResponseTEID(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() {
		buf := make([]byte, 2048)
		n, remote, readErr := peer.ReadFromUDP(buf)
		if readErr != nil {
			return
		}
		request, decodeErr := gtpv2.Decode(buf[:n])
		if decodeErr != nil {
			return
		}
		response := gtpv2.Encode(&gtpv2.Message{
			Type: gtpv2.MsgDeleteSessionResponse, TEID: 0x0000000c, SeqNum: request.SeqNum,
			IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)},
		})
		_, _ = peer.WriteToUDP(response, remote)
	}()
	_, err = deleteSession(client, peer.LocalAddr().(*net.UDPAddr), net.ParseIP("127.0.0.1"), drainTarget{
		SessionID: "internet-id", IMSI: "001020000954043", APN: "internet",
		SGWTEID: 0x12345678, MMETEID: 0x0000000b, EBI: 5,
	}, 0x10203, 1, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "wrong local control-tunnel identity") {
		t.Fatalf("deleteSession error = %v, want TEID rejection", err)
	}
}

func TestDeleteSessionContextNotFoundResponseTEIDCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseTEID uint32
		wantError    bool
	}{
		{name: "zero-TEID-session-absent", responseTEID: 0},
		{name: "expected-TEID-bearer-owner-absent", responseTEID: 0x0000000b},
		{name: "wrong-nonzero-TEID", responseTEID: 0x0000000c, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			go func() {
				buf := make([]byte, 2048)
				n, remote, readErr := peer.ReadFromUDP(buf)
				if readErr != nil {
					return
				}
				request, decodeErr := gtpv2.Decode(buf[:n])
				if decodeErr != nil {
					return
				}
				response := gtpv2.Encode(&gtpv2.Message{
					Type: gtpv2.MsgDeleteSessionResponse, TEID: tc.responseTEID, SeqNum: request.SeqNum,
					IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseContextNotFound)},
				})
				_, _ = peer.WriteToUDP(response, remote)
			}()
			_, err = deleteSession(client, peer.LocalAddr().(*net.UDPAddr), net.ParseIP("127.0.0.1"), drainTarget{
				SessionID: "redacted", IMSI: "redacted", APN: "redacted",
				SGWTEID: 0x12345678, MMETEID: 0x0000000b, EBI: 5,
			}, 0x10203, 1, 100*time.Millisecond)
			if tc.wantError && (err == nil || !strings.Contains(err.Error(), "wrong local control-tunnel identity")) {
				t.Fatalf("deleteSession error = %v, want wrong-TEID rejection", err)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("deleteSession error = %v, want accepted context absence", err)
			}
		})
	}
}
