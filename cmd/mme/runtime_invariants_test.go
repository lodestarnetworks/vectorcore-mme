// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/api"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/diameter/peer"
	s6a "github.com/vectorcore/mme/internal/diameter/s6a"
	s11client "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/s1ap"
	"github.com/vectorcore/mme/internal/uecontext"
)

type staticManagerInvariantSource struct {
	snapshot uecontext.ManagerInvariantSnapshot
}

func (s staticManagerInvariantSource) TryInvariantSnapshot() (uecontext.ManagerInvariantSnapshot, bool) {
	return s.snapshot, s.snapshot.Generation != 0
}

type staticS1InvariantSource struct {
	snapshot s1ap.S1RuntimeInvariantSnapshot
}

func (s staticS1InvariantSource) RuntimeInvariantSnapshot() (s1ap.S1RuntimeInvariantSnapshot, bool) {
	return s.snapshot, s.snapshot.Generation != 0
}

type staticS11InvariantSource struct{ snapshot s11client.TransactionSnapshot }

func (s staticS11InvariantSource) TransactionSnapshot() s11client.TransactionSnapshot {
	return s.snapshot
}

type staticS6AInvariantSource struct{ snapshot s6a.S6AInvariantSnapshot }

func (s staticS6AInvariantSource) InvariantSnapshot() s6a.S6AInvariantSnapshot {
	return s.snapshot
}

type runtimeInvariantDiamStatus struct{}

func (runtimeInvariantDiamStatus) Connected() bool                  { return false }
func (runtimeInvariantDiamStatus) DiameterPeers() []peer.PeerStatus { return nil }

func TestProductionRuntimeInvariantProviderMakesEndpointAvailableAndQuiescent(t *testing.T) {
	provider := newRuntimeInvariantProvider(
		staticManagerInvariantSource{snapshot: uecontext.ManagerInvariantSnapshot{Generation: 1}},
		staticS1InvariantSource{snapshot: s1ap.S1RuntimeInvariantSnapshot{Generation: 1}},
		staticS11InvariantSource{snapshot: s11client.TransactionSnapshot{Generation: 1}},
		staticS6AInvariantSource{snapshot: s6a.S6AInvariantSnapshot{Generation: 1}},
	)
	apiServer := api.New(
		config.APIConfig{BindAddress: "127.0.0.1", BindPort: 8080},
		config.NFConfig{}, config.OperatorConfig{}, nil, nil,
		uecontext.NewManager(), runtimeInvariantDiamStatus{}, zap.NewNop(),
	)
	apiServer.SetRuntimeInvariantProvider(provider)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/oam/runtime-invariants", nil)
	response := httptest.NewRecorder()
	apiServer.Handler().ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("runtime-invariant endpoint status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body struct {
		Coherent  bool `json:"coherent"`
		Quiescent bool `json:"quiescent"`
		S1AP      struct {
			Generation uint64 `json:"generation"`
		} `json:"s1ap"`
		S11 struct {
			Generation uint64 `json:"generation"`
		} `json:"s11"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode runtime-invariant endpoint: %v", err)
	}
	if !body.Coherent || !body.Quiescent || body.S1AP.Generation == 0 || body.S11.Generation == 0 {
		t.Fatalf("runtime-invariant endpoint did not expose coherent quiescence: %+v", body)
	}
}

func TestProductionRuntimeInvariantProviderFailsClosedWhenS1SnapshotMoves(t *testing.T) {
	provider := newRuntimeInvariantProvider(
		staticManagerInvariantSource{snapshot: uecontext.ManagerInvariantSnapshot{Generation: 1}},
		staticS1InvariantSource{},
		staticS11InvariantSource{snapshot: s11client.TransactionSnapshot{Generation: 1}},
		staticS6AInvariantSource{snapshot: s6a.S6AInvariantSnapshot{Generation: 1}},
	)
	if snapshot, ok := provider.RuntimeInvariantSnapshot(); ok {
		t.Fatalf("provider accepted unavailable S1 source: %+v", snapshot)
	}
}
