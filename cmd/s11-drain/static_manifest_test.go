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
	"sync/atomic"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s11drainproof"
)

func writeStaticInventory(t *testing.T, w http.ResponseWriter, r *http.Request, sessions []sessionView) {
	t.Helper()
	rec := httptest.NewRecorder()
	writeOpenAPIInventory(rec, sessions)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Error(err)
		return
	}
	body["$schema"] = "http://" + r.Host + "/schemas/SessionListOutputBody.json"
	_ = json.NewEncoder(w).Encode(body)
}

func staticOptions(t *testing.T, apis, peers []string) options {
	t.Helper()
	dir := t.TempDir()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	bind := local.LocalAddr().String()
	_ = local.Close()
	m := s11drainproof.StaticManifest{Schema: s11drainproof.StaticManifestSchema, BindAddress: bind, TopologyID: "two-owner-exclusive-sgw/v1"}
	for i, id := range []string{"normal", "home"} {
		config := filepath.Join(dir, id+".yaml")
		if err := os.WriteFile(config, []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
		hash, _ := s11drainproof.SHA256File(config)
		m.Peers = append(m.Peers, s11drainproof.StaticPeer{ID: id, PeerAddress: peers[i], InventoryURL: apis[i] + "/sessions", SGWConfigPath: config, SGWConfigSHA256: hash})
	}
	manifest := filepath.Join(dir, "manifest.json")
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	hash, _ := s11drainproof.SHA256File(manifest)
	boot := filepath.Join(dir, "boot_id")
	if err := os.WriteFile(boot, []byte("boot-static"), 0600); err != nil {
		t.Fatal(err)
	}
	return options{staticManifestPath: manifest, staticManifestSHA256: hash, bindAddress: bind, attempts: 1, timeout: 100 * time.Millisecond, verifyFor: 2 * time.Second, quietFor: 40 * time.Millisecond, quiesceFor: 10 * time.Millisecond, maxSessions: 8, execute: true, attestationPath: filepath.Join(dir, "proof.json"), bootIDPath: boot}
}

func TestStaticDrainValidatesAllInventoriesBeforeAnyDelete(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeStaticInventory(t, w, r, []sessionView{{SessionID: "one", IMSI: "001020000954043", APN: "internet", State: "active", SGWS11TEID: "123", MMEControlTEID: "11", Bearers: []bearerView{{EBI: 5, Type: "default"}}}})
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"invalid":true}`)) }))
	defer second.Close()
	cfg := staticOptions(t, []string{first.URL, second.URL}, []string{peer.LocalAddr().String(), "127.0.0.1:9"})
	if err := os.WriteFile(cfg.attestationPath, []byte("stale proof"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), cfg, io.Discard); err == nil {
		t.Fatal("accepted malformed second inventory")
	}
	if _, err := os.Stat(cfg.attestationPath); !os.IsNotExist(err) {
		t.Fatal("failed drain left reusable proof")
	}
	_ = peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	buf := make([]byte, 2048)
	if _, _, err := peer.ReadFromUDP(buf); err == nil {
		t.Fatal("deleted from first peer before all inventories were validated")
	}
}

func TestStaticDrainPinsInventorySchemaToEachOrigin(t *testing.T) {
	var origin string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin == "" {
			writeStaticInventory(t, w, r, nil)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"$schema": origin + "/schemas/SessionListOutputBody.json", "sessions": []any{}, "total": 0})
	}))
	defer api.Close()
	if _, err := getStaticInventory(context.Background(), api.URL+"/sessions", time.Second); err != nil {
		t.Fatal(err)
	}
	origin = "http://127.0.0.1:18080"
	if _, err := getStaticInventory(context.Background(), api.URL+"/sessions", time.Second); err == nil {
		t.Fatal("accepted other origin schema")
	}
}

func TestStaticDrainPublishesCompleteOneShotProofAndRejectsOccupiedBind(t *testing.T) {
	var count atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1); writeStaticInventory(t, w, r, nil) })
	first := httptest.NewServer(handler)
	defer first.Close()
	second := httptest.NewServer(handler)
	defer second.Close()
	cfg := staticOptions(t, []string{first.URL, second.URL}, []string{"127.0.0.1:9", "127.0.0.1:10"})
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	claimed, err := s11drainproof.Claim(cfg.attestationPath)
	if err != nil {
		t.Fatal(err)
	}
	defer claimed.Close()
	if _, err := s11drainproof.Claim(cfg.attestationPath); err == nil {
		t.Fatal("claimed proof twice")
	}
	policy := s11drainproof.MultiPolicy{ManifestPath: cfg.staticManifestPath, ManifestSHA256: cfg.staticManifestSHA256, BootIDPath: cfg.bootIDPath, MinimumQuiesce: cfg.quiesceFor, MinimumQuiet: cfg.quietFor, MaximumAge: time.Second}
	if err := s11drainproof.ValidateMultiProof(claimed.Proof, policy, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if len(claimed.Proof.Peers) != 2 || count.Load() < 6 {
		t.Fatal("proof lacks complete stable empty evidence")
	}
	bind, _ := net.ResolveUDPAddr("udp4", cfg.bindAddress)
	owner, err := net.ListenUDP("udp4", bind)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	before := count.Load()
	if err := run(context.Background(), cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "bind unavailable") {
		t.Fatalf("error=%v", err)
	}
	if count.Load() != before {
		t.Fatal("read inventory while MME socket occupied")
	}
}

func TestStaticDrainTreatsEqualTEIDsOnDifferentPeersIndependently(t *testing.T) {
	var mu sync.Mutex
	present := []bool{true, true}
	deleted := []int{0, 0}
	var apis, peers []string
	for i := 0; i < 2; i++ {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		peers = append(peers, peer.LocalAddr().String())
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			active := present[i]
			mu.Unlock()
			var sessions []sessionView
			if active {
				sessions = []sessionView{{SessionID: "same-id", IMSI: "001020000954043", APN: "internet", State: "active", SGWS11TEID: "123", MMEControlTEID: "11", Bearers: []bearerView{{EBI: 5, Type: "default"}}}}
			}
			writeStaticInventory(t, w, r, sessions)
		}))
		defer api.Close()
		apis = append(apis, api.URL)
		go func() {
			buf := make([]byte, 2048)
			n, remote, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}
			request, err := gtpv2.Decode(buf[:n])
			if err != nil || request.Type != gtpv2.MsgDeleteSessionRequest {
				return
			}
			mu.Lock()
			present[i] = false
			deleted[i]++
			mu.Unlock()
			response := gtpv2.Encode(&gtpv2.Message{Type: gtpv2.MsgDeleteSessionResponse, TEID: 11, SeqNum: request.SeqNum, IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)}})
			_, _ = peer.WriteToUDP(response, remote)
		}()
	}
	cfg := staticOptions(t, apis, peers)
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if deleted[0] != 1 || deleted[1] != 1 {
		t.Fatalf("per-peer deletes=%v", deleted)
	}
}

func TestStaticDrainRequiresCommonEmptyWindowAfterEitherPeerReturns(t *testing.T) {
	var reads atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeStaticInventory(t, w, r, nil) }))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reads.Add(1)
		if n == 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeStaticInventory(t, w, r, nil)
	}))
	defer second.Close()
	cfg := staticOptions(t, []string{first.URL, second.URL}, []string{"127.0.0.1:9", "127.0.0.1:10"})
	cfg.quietFor = 350 * time.Millisecond
	if err := run(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	if reads.Load() < 6 {
		t.Fatalf("quiet period not restarted after failed inventory poll: %d reads", reads.Load())
	}
}
